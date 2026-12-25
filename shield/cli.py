import argparse
import csv
import io
import json
import os
import secrets
import subprocess
import sys
from collections import deque
from dataclasses import replace
from pathlib import Path

import httpx
import uvicorn

from shield.config import Policy, load_settings
from shield.gateway import create_gateway
from shield.mock_receiver import FAULTS, create_mock
from shield.privacy import MAX_LOG_BYTES, redact

ROOT = Path(__file__).resolve().parent.parent


def private_directory(path: Path):
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        identity = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"], check=True, capture_output=True, text=True
        )
        sid = next(csv.reader(io.StringIO(identity.stdout.strip())))[1]
        # Initialization only permits an empty directory, so explicit grants can be reset
        # without changing permissions on unrelated user files.
        subprocess.run(
            ["icacls", str(path), "/reset"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "icacls",
                str(path),
                "/inheritance:r",
                "/grant:r",
                f"*{sid}:(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        path.chmod(0o700)


def initialize(args):
    state_dir = args.state_dir.resolve()
    credentials = state_dir / "credentials.json"
    if credentials.exists():
        print("配置已存在；未覆盖任何密钥。")
        return 0
    if state_dir.exists() and any(state_dir.iterdir()):
        raise ValueError("Use a dedicated empty state directory")
    # ACL is restricted before secret material is written.
    private_directory(state_dir)
    data = {
        "gateway_token": secrets.token_urlsafe(32),
        "mock_token": secrets.token_urlsafe(32),
        "mock_admin_token": secrets.token_urlsafe(32),
        "gateway_port": args.gateway_port,
        "mock_port": args.mock_port,
    }
    with credentials.open("x", encoding="utf-8") as handle:
        json.dump(data, handle)
    if os.name != "nt":
        credentials.chmod(0o600)
    print("本地凭据已生成并限制目录权限；密钥不会显示在命令行。")
    return 0


def show_error(response):
    try:
        code = response.json()["error"]["code"]
    except (ValueError, KeyError, TypeError):
        code = "UNEXPECTED_RESPONSE"
    # Never print an arbitrary upstream body or validation input.
    if not isinstance(code, str) or not code.replace("_", "").isalnum() or len(code) > 64:
        code = "UNEXPECTED_RESPONSE"
    print(f"请求失败：HTTP {response.status_code} / {code}", file=sys.stderr)


def analyze(args, settings):
    with args.file.open("rb") as handle:
        raw = handle.read(MAX_LOG_BYTES + 1)
    if len(raw) > MAX_LOG_BYTES:
        print("日志超过 16 KiB，请先在本地选择需要分析的片段。", file=sys.stderr)
        return 2
    text = raw.decode("utf-8-sig", errors="strict")
    url = f"http://127.0.0.1:{settings.gateway_port}"
    with httpx.Client(
        base_url=url,
        trust_env=False,
        follow_redirects=False,
        timeout=130,
        headers={"Authorization": f"Bearer {settings.principals[0][1]}"},
    ) as client:
        response = client.post(
            "/v1/log-analyses/prepare", json={"task": args.task, "log_text": text}
        )
        if response.status_code != 200:
            show_error(response)
            return 2
        prepared = response.json()
        print(prepared["risk_notice"])
        if prepared["status"] == "blocked":
            print(f"已阻断：{prepared['reason']}；没有发送至模拟端。")
            return 2
        analysis_id = prepared["analysis_id"]
        print("\n脱敏预览（左侧为原始行号）：")
        for number, line in enumerate(prepared["sanitized_preview"].split("\n"), 1):
            print(f"{number:4d} | {line}")
        print("\n检测结果：" + json.dumps(prepared["findings"], ensure_ascii=False))
        try:
            confirmed = (
                not args.preview_only
                and input("\n确认仅将以上内容发送到本机模拟端？输入 SEND；其他输入取消：") == "SEND"
            )
        except (EOFError, KeyboardInterrupt):
            confirmed = False
        if not confirmed:
            response = client.delete(f"/v1/log-analyses/{analysis_id}")
            if response.status_code != 200:
                show_error(response)
                return 2
            print("已取消；未调用模拟分析。")
            return 0
        try:
            response = client.post(f"/v1/log-analyses/{analysis_id}/run")
        except httpx.HTTPError:
            print(
                "连接中断，执行状态不确定。不会自动重发；请保留此任务编号：" + analysis_id,
                file=sys.stderr,
            )
            return 2
        if response.status_code != 200:
            show_error(response)
            return 2
        print("\n模拟分析结果：")
        # Escaped JSON keeps results inert; no HTML rendering or command execution.
        print(json.dumps(response.json()["report"], ensure_ascii=False, indent=2))
        return 0


def copy_sanitized(text):
    # Called only by explicit --copy. Clipboard access is not an input channel.
    import tkinter

    window = tkinter.Tk()
    window.withdraw()
    try:
        window.clipboard_clear()
        window.clipboard_append(text)
        window.update()
    finally:
        window.destroy()


def offline_scan(args):
    if args.tail is not None and not 1 <= args.tail <= 500:
        raise ValueError("Invalid tail")
    if args.file.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Offline file budget exceeded")
    with args.file.open(encoding=args.encoding, errors="strict") as handle:
        text = (
            "".join(deque(handle, maxlen=args.tail))
            if args.tail
            else handle.read(MAX_LOG_BYTES + 1)
        )
    policy = Policy.read(args.policy)
    scanned = redact(text, policy.sensitive_terms)
    if "blocked" in scanned:
        print("已暂停：" + scanned["blocked"], file=sys.stderr)
        return 2
    print(scanned["text"])
    if args.copy:
        copy_sanitized(scanned["text"])
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Privacy Shield 本地模拟网关（无真实 Ollama）")
    parser.add_argument("--state-dir", type=Path, default=ROOT / ".local")
    parser.add_argument("--policy", type=Path, default=ROOT / "policy.toml")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="生成独立本地凭据并限制目录权限")
    init.add_argument("--gateway-port", type=int, default=8765)
    init.add_argument("--mock-port", type=int, default=18765)
    gateway = commands.add_parser("serve-gateway")
    gateway.add_argument("--model-timeout", type=float, default=120.0)
    commands.add_parser("init-ledger", help="在现有 D 盘状态目录显式初始化合成项目账本")
    commands.add_parser("serve-model-proxy", help="仅合成协议代理，不含官方服务传输")
    mock = commands.add_parser("serve-mock")
    mock.add_argument("--capture", action="store_true", help="仅用合成日志；保存最近8条请求于内存")
    mock.add_argument("--fault", choices=FAULTS, default="none")
    mock.add_argument("--delay", type=float, default=2.0)
    analyze_parser = commands.add_parser("analyze")
    analyze_parser.add_argument("file", type=Path)
    analyze_parser.add_argument(
        "--task", choices=("diagnose_error", "summarize_incident"), default="diagnose_error"
    )
    analyze_parser.add_argument("--preview-only", action="store_true")
    commands.add_parser("status")
    task_status = commands.add_parser("task-status", help="只读查询任务，不重发")
    task_status.add_argument("analysis_id")
    scan = commands.add_parser("scan", help="离线扫描；仅显式 --copy 复制脱敏结果")
    scan.add_argument("file", type=Path)
    scan.add_argument(
        "--encoding", choices=("utf-8", "utf-8-sig", "gbk", "utf-16"), default="utf-8-sig"
    )
    scan.add_argument("--tail", type=int)
    scan.add_argument("--copy", action="store_true")
    commands.add_parser("inspect-mock", help="管理员查看模拟端计数；默认不保存请求内容")
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return offline_scan(args)
        if args.command == "init":
            if not 1024 <= args.gateway_port <= 65535 or not 1024 <= args.mock_port <= 65535:
                raise ValueError
            if args.gateway_port == args.mock_port:
                raise ValueError
            return initialize(args)
        settings = load_settings(args.state_dir, args.policy)
        if args.command in {"init-ledger", "serve-model-proxy"}:
            from shield.kernel import Kernel
            from shield.ledger import Ledger
            from shield.model_proxy import ModelProxy, SyntheticReceiver, create_proxy_app

            ledger = Ledger(
                args.state_dir / "ledger", "synthetic", create=args.command == "init-ledger"
            )
            if args.command == "init-ledger":
                print("合成项目账本已初始化。")
                return 0
            kernel = Kernel(
                {actor: {"synthetic"} for actor, _ in settings.principals},
                {"mock_cloud": False, "local_mock": True},
            )
            service = ModelProxy(kernel, ledger, SyntheticReceiver())
            uvicorn.run(
                create_proxy_app(settings, service),
                host="127.0.0.1",
                port=settings.gateway_port,
                workers=1,
                access_log=False,
                proxy_headers=False,
                log_level="warning",
                server_header=False,
            )
            return 0
        if args.command == "analyze":
            return analyze(args, settings)
        if args.command in ("status", "inspect-mock", "task-status"):
            admin = args.command == "inspect-mock"
            url = settings.mock_url if admin else f"http://127.0.0.1:{settings.gateway_port}"
            token = settings.mock_admin_token if admin else settings.principals[0][1]
            endpoint = "/admin/observations" if admin else "/health/ready"
            if args.command == "task-status":
                import re

                if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", args.analysis_id):
                    raise ValueError("Invalid task identifier")
                endpoint = "/v1/log-analyses/" + args.analysis_id
            with httpx.Client(trust_env=False, follow_redirects=False, timeout=5) as client:
                response = client.get(
                    url + endpoint,
                    headers={"Authorization": f"Bearer {token}"},
                )
            if response.status_code != 200:
                show_error(response)
                return 2
            print(json.dumps(response.json(), ensure_ascii=True, indent=2))
            return 0
        if args.command == "serve-gateway":
            if not 0 < args.model_timeout <= 120:
                raise ValueError
            app = create_gateway(replace(settings, model_timeout=args.model_timeout))
            port = settings.gateway_port
        else:
            if not 0 <= args.delay <= 120:
                raise ValueError
            app = create_mock(settings, capture=args.capture, fault=args.fault, delay=args.delay)
            port = settings.mock_port
        print(f"仅本机模拟模式，监听 127.0.0.1:{port}；Ctrl+C 停止。", flush=True)
        uvicorn.run(
            app,
            host="127.0.0.1",
            port=port,
            workers=1,
            access_log=False,
            log_level="warning",
            proxy_headers=False,
            server_header=False,
            timeout_keep_alive=5,
            limit_concurrency=64,
            h11_max_incomplete_event_size=16384,
        )
        return 0
    except (OSError, ValueError, subprocess.SubprocessError, httpx.HTTPError):
        print(
            "操作失败：请检查本地配置、文件编码、权限与服务状态；未打印敏感错误详情。",
            file=sys.stderr,
        )
        return 2
    except KeyboardInterrupt:
        return 130
