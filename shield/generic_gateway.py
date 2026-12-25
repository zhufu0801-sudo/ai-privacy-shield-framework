"""OpenAI-compatible privacy gateway for other AI tools on this computer (2026-12-23).

Any tool that lets you set an "OpenAI-compatible" address and key can be pointed here:

    address   http://127.0.0.1:8792/v1
    key       the local key of a connection (not the real key of the model service)

A connection has a name, the one model service it forwards to, that service's real key
(kept sealed here, so it is not in the tool's settings) and its own dictionary, ledger and
daily limit. Requests pass the same checks as the 知筑 gateway (shield/zhizhu_gateway.py):
e-mails, phones, credentials, dictionary terms, names, prices and drawing numbers become
stand-ins before anything leaves, and come back as the real values in the answer.

The tool has no place to ask the person, so what needs a confirmation (content after tool
results, confidential terms) opens the confirmation window of this computer; no answer within
30 seconds means "do not send". Only Chat Completions and the model list are served.
"""

import argparse
import asyncio
import datetime
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from starlette.responses import JSONResponse, Response

from shield import sealed
from shield.confirmation import ConfirmationPrompt
from shield.kernel import Denied
from shield.zhizhu_gateway import BODY_LIMIT, GatewayError, ZhizhuGateway

NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
UPSTREAM = re.compile(r"https://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9._/-]*)?")
KEYS_SCOPE = "generic-gateway:upstream-keys"
# What a tool adds to identify its user or to have the service keep the conversation: not
# needed for an answer, so it is left out rather than sent.
DROPPED_FIELDS = frozenset({"user", "metadata", "store", "safety_identifier", "prompt_cache_key"})
DICTIONARY_TEMPLATE = """# 这个连接的保密词典：一行一个要保护的词（客户名、项目代号、内部系统名）。
# 以 # 开头的行是说明。保存后下一次提问起生效。
#   普通写法        换成代号再发出，回答里换回原文
#   机密: 某个词    换成代号，并且每次发出前都要你确认
#   核心: 某个词    不允许发出
"""

BLOCKED = {
    "CORE_REQUIRES_LOCAL": "内容里有“核心”级保密词，不允许发给这个模型服务",
    "EGRESS_DICTIONARY_TERM": "发出前的最后检查发现保密词原文，已阻止",
    "CONTENT_LIMIT": "内容太长，超出隐私盾一次能检查的范围：请分成几份",
    "STRUCTURE_INCOMPLETE": "有一段内容太长或格式不完整，隐私盾没能检查完",
    "STRUCTURE_LIMIT": "内容的层次或条数太多，隐私盾没能检查完",
    "MAPPING_CAPACITY": "这个会话里要遮盖的不同名称和数值太多",
    "INTENT_CAPACITY": "内容的份数太多，隐私盾一次检查不完：请拆成几个文件",
    "EMERGENCY_STOP": "隐私盾已紧急停用",
    "COMPANY_STOPPED": "这个连接已被停用",
    "PRIVATE_KEY_BLOCK": "内容里有私钥，不允许发出",
    "ENCODING_UNSUPPORTED": "内容里有隐私盾检查不了的编码（如 base64）",
}
MESSAGES = {
    "LOCAL_KEY": "本机密钥不对：请把这个连接的本机密钥填进工具的 API Key",
    "NOT_CONFIRMED": "需要你确认的内容没有得到确认（点了“否”或 30 秒内没有点），没有发送",
    "NOT_SERVED": "这个接口不经过隐私盾，已拒绝（只支持 Chat Completions 和模型列表）",
    "SHIELD_UNSUPPORTED_FIELD": "请求里有隐私盾不认识的字段，已拒绝",
    "SHIELD_UNSUPPORTED_CONTENT": (
        "请求里有隐私盾检查不了的内容（图片、文件、声音或文字以外的数值），没有发送"
    ),
    "SHIELD_INVALID_JSON": "请求不是有效的 JSON",
    "SHIELD_INVALID_REQUEST": "请求格式不对",
    "SHIELD_BODY_LIMIT": "请求太大（超过 1 MB）",
    "SHIELD_DAILY_LIMIT": "这个连接今天的发送次数已到上限",
    "SHIELD_STORAGE": "隐私盾写不进外发账本（磁盘可能满了），没有发送",
    "SHIELD_UPSTREAM_UNREACHABLE": "连不上模型服务",
    "SHIELD_UPSTREAM_JSON": "模型服务的回答格式不对",
    "SHIELD_RESPONSE_LIMIT": "模型服务的回答太大",
    "DICTIONARY": "这个连接的保密词典有问题，没有发送：请检查 dictionary.txt",
}


class GenericError(Exception):
    def __init__(self, status, code, message=None):
        super().__init__(code)
        self.status, self.code = status, code
        self.message = message or MESSAGES.get(code, code)


def explain(error):
    """A gateway refusal in words a person can act on."""
    if error.code == "SHIELD_BLOCKED":
        reason = error.detail.get("reason", "")
        return BLOCKED.get(reason, "已阻止发送（" + reason + "）")
    if error.code == "UPSTREAM_STATUS":
        return "模型服务返回 HTTP " + str(error.detail.get("upstream", error.status))
    return MESSAGES.get(error.code, "隐私盾拒绝了这次发送（" + error.code + "）")


class Connections:
    """Names, addresses and keys of the connections, in the state folder."""

    def __init__(self, state_dir):
        self.state = Path(state_dir)
        self.file = self.state / "connections.json"
        self.keys = self.state / "upstream-keys.sealed"

    def all(self):
        if not self.file.exists():
            return []
        try:
            items = json.loads(self.file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise Denied("CONNECTIONS_UNREADABLE") from None
        if not isinstance(items, list) or not all(
            isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and NAME.fullmatch(item["name"])
            and isinstance(item.get("upstream"), str)
            and UPSTREAM.fullmatch(item["upstream"])
            for item in items
        ):
            raise Denied("CONNECTIONS_UNREADABLE")
        return items

    def _upstream_keys(self):
        return sealed.load(self.keys, KEYS_SCOPE) if self.keys.exists() else {}

    def upstream_key(self, name):
        key = self._upstream_keys().get(name)
        if not isinstance(key, str) or not key:
            raise Denied("UPSTREAM_KEY_MISSING")
        return key

    def folder(self, name):
        return self.state / name

    def local_key(self, name):
        return (self.folder(name) / "local-key.txt").read_text(encoding="ascii").strip()

    def _write(self, items):
        part = self.file.with_suffix(".tmp")
        part.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(part, self.file)

    def add(self, name, upstream, upstream_key, *, mask_prices=True):
        if not NAME.fullmatch(name) or not UPSTREAM.fullmatch(upstream):
            raise Denied("CONNECTION_INVALID")
        if not isinstance(upstream_key, str) or not 8 <= len(upstream_key) <= 4000:
            raise Denied("UPSTREAM_KEY_INVALID")
        if re.search(r"\s", upstream_key):
            raise Denied("UPSTREAM_KEY_INVALID")
        items = [item for item in self.all() if item["name"] != name]
        folder = self.folder(name)
        folder.mkdir(parents=True, exist_ok=True)
        keys = self._upstream_keys()
        keys[name] = upstream_key
        sealed.save(self.keys, keys, KEYS_SCOPE)
        key_file = folder / "local-key.txt"
        if not key_file.exists():
            handle = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "w", encoding="ascii") as out:
                out.write("ps-" + secrets.token_urlsafe(32))
        dictionary = folder / "dictionary.txt"
        if not dictionary.exists():
            dictionary.write_text(DICTIONARY_TEMPLATE, encoding="utf-8-sig")
        entry = {"name": name, "upstream": upstream.rstrip("/"), "mask_prices": bool(mask_prices)}
        self._write([*items, entry])
        return key_file

    def remove(self, name):
        """The connection stops working; its ledger and dictionary stay in its folder."""
        items = self.all()
        if not any(item["name"] == name for item in items):
            raise Denied("CONNECTION_NOT_FOUND")
        self._write([item for item in items if item["name"] != name])
        keys = self._upstream_keys()
        keys.pop(name, None)
        sealed.save(self.keys, keys, KEYS_SCOPE)


def dictionary_lines(path):
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8-sig", errors="strict")
    lines = (line.strip() for line in text.splitlines())
    return [line for line in lines if line and not line.startswith("#")]


class Connection:
    def __init__(self, entry, connections, **options):
        self.name, self.upstream = entry["name"], entry["upstream"]
        self.mask_prices = entry.get("mask_prices", True) is not False
        self.folder = connections.folder(self.name)
        self.local_key = connections.local_key(self.name)
        self.upstream_key = connections.upstream_key(self.name)
        self.gateway = ZhizhuGateway(
            self.folder,
            upstream=self.upstream,
            local_key=self.local_key,
            recipient=self.name,
            annotate=False,
            **options,
        )
        self.revision = None

    def headers(self, day):
        """One session a day: a confirmation "for this session" holds until midnight."""
        return {
            "x-shield-tenant": "this-computer",
            "x-shield-user": self.name,
            "x-shield-session": "day-" + day.isoformat(),
            "x-shield-upstream": self.upstream,
            "x-shield-dictionary": self.revision or "",
            "authorization": "Bearer " + self.upstream_key,
        }

    def refresh_dictionary(self, day):
        """Reads dictionary.txt and names.txt again when either has changed."""
        try:
            terms = dictionary_lines(self.folder / "dictionary.txt")
            names = dictionary_lines(self.folder / "names.txt")
        except (OSError, UnicodeError):
            raise GenericError(409, "DICTIONARY") from None
        content = json.dumps([terms, names, self.mask_prices], ensure_ascii=False)
        revision = "g-" + hashlib.sha256(content.encode()).hexdigest()[:24]
        if revision == self.revision:
            return
        body = {"revision": revision, "terms": terms, "names": names}
        body["maskPrices"] = self.mask_prices
        try:
            self.gateway.set_dictionary({**self.headers(day), "x-shield-dictionary": ""}, body)
        except GatewayError as error:
            number = error.detail.get("number")
            where = "（第 " + str(number) + " 条）" if number else ""
            raise GenericError(409, "DICTIONARY", MESSAGES["DICTIONARY"] + where) from None
        self.revision = revision


class GenericGateway:
    def __init__(self, state_dir, *, dialog=None, today=datetime.date.today, **options):
        self.connections = Connections(state_dir)
        self.today = today
        self.items = [
            Connection(entry, self.connections, today=today, **options)
            for entry in self.connections.all()
        ]
        self.prompt = ConfirmationPrompt(dialog) if dialog is not None else ConfirmationPrompt()
        self.asking = asyncio.Lock()

    def connection(self, authorization):
        given = authorization[7:].encode() if authorization.startswith("Bearer ") else b""
        found = None
        for item in self.items:  # every key is compared, whichever matches
            if hmac.compare_digest(given, item.local_key.encode()):
                found = item
        if found is None:
            raise GenericError(401, "LOCAL_KEY")
        return found

    @staticmethod
    def _clean(raw):
        """Leaves out the identifying extras a tool adds; anything else unknown is refused."""
        if len(raw) > BODY_LIMIT:
            raise GenericError(413, "SHIELD_BODY_LIMIT")
        try:
            body = json.loads(raw.decode("utf-8", errors="strict"))
        except (UnicodeError, ValueError):
            raise GenericError(400, "SHIELD_INVALID_JSON") from None
        if not isinstance(body, dict):
            raise GenericError(400, "SHIELD_INVALID_REQUEST")
        if body.get("n") not in (None, 1):
            raise GenericError(400, "SHIELD_UNSUPPORTED_FIELD")
        kept = {key: value for key, value in body.items() if key not in DROPPED_FIELDS}
        return json.dumps(kept, ensure_ascii=False).encode() if kept != body else raw

    async def chat(self, authorization, raw):
        item = self.connection(authorization)
        raw = self._clean(raw)
        day = self.today()
        item.refresh_dictionary(day)
        headers, gateway = item.headers(day), item.gateway
        try:
            return await gateway.chat(headers, raw)
        except GatewayError as error:
            if error.code != "SHIELD_CONFIRM_REQUIRED":
                raise
            operation = error.detail["operation"]
        async with self.asking:  # one window at a time
            # Asked afresh: the session may have been allowed while this request waited.
            await gateway.withdraw(headers, operation)
            try:
                return await gateway.chat(headers, raw)
            except GatewayError as error:
                if error.code != "SHIELD_CONFIRM_REQUIRED":
                    raise
                operation = error.detail["operation"]
            intent = gateway.pending_intent(headers, operation)
            approved = await asyncio.to_thread(self.prompt.ask, intent, timeout=30)
            answer = {"operation": operation, "approve": approved, "remember": approved}
            await gateway.confirm(headers, answer)
            if not approved:
                raise GenericError(403, "NOT_CONFIRMED")
            return await gateway.chat(headers, raw)

    async def models(self, authorization):
        item = self.connection(authorization)
        return await item.gateway.models(item.headers(self.today()))


def create_app(gateway, *, port):
    app = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    def refusal(status, code, message):
        body = {"message": "隐私盾：" + message, "type": "privacy_shield", "code": code}
        return JSONResponse({"error": body}, status_code=status)

    async def checked(request, work):
        if (
            request.client is None
            or request.client.host not in {"127.0.0.1", "::1"}
            or request.headers.get("host") not in hosts
            or "origin" in request.headers  # a web page must not use the connections
        ):
            return refusal(403, "LOCAL_ONLY", "只接受这台电脑上的程序")
        try:
            return await work(request.headers.get("authorization", ""))
        except GenericError as error:
            return refusal(error.status, error.code, error.message)
        except GatewayError as error:
            code = error.detail.get("reason") if error.code == "SHIELD_BLOCKED" else error.code
            return refusal(error.status, code or error.code, explain(error))
        except Denied as error:
            return refusal(
                403, str(error), BLOCKED.get(str(error), "已阻止发送（" + str(error) + "）")
            )
        except OSError:
            return refusal(503, "SHIELD_STORAGE", MESSAGES["SHIELD_STORAGE"])
        except httpx.HTTPError:
            return refusal(
                502, "SHIELD_UPSTREAM_UNREACHABLE", MESSAGES["SHIELD_UPSTREAM_UNREACHABLE"]
            )

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        async def work(authorization):
            media, content = await gateway.chat(authorization, await request.body())
            return Response(content, media_type=media)

        return await checked(request, work)

    @app.get("/v1/models")
    async def models(request: Request):
        async def work(authorization):
            return Response(await gateway.models(authorization), media_type="application/json")

        return await checked(request, work)

    @app.get("/health/live")
    async def live():
        return {"service": "privacy-shield-generic", "connections": len(gateway.items)}

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def other(path: str):
        return refusal(404, "NOT_SERVED", MESSAGES["NOT_SERVED"])

    return app


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI 隐私盾：通用网关（OpenAI 兼容）")
    parser.add_argument("--state-dir", required=True)
    actions = parser.add_subparsers(dest="action", required=True)
    add = actions.add_parser("add", help="新建或更新一个连接")
    add.add_argument("name")
    add.add_argument("--upstream", required=True)
    add.add_argument("--keep-prices", action="store_true", help="金额和图号不遮盖")
    add.add_argument(
        "--key-stdin", action="store_true", help="从标准输入读 API Key（给设置窗口用）"
    )
    actions.add_parser("list", help="列出连接")
    remove = actions.add_parser("remove", help="停用一个连接（账本和词典保留）")
    remove.add_argument("name")
    run = actions.add_parser("run", help="启动网关")
    run.add_argument("--port", type=int, default=8792)
    run.add_argument("--daily-limit", type=int, default=500)
    args = parser.parse_args(argv)
    state = Path(args.state_dir).absolute()
    if os.name == "nt" and state.drive.lower() != "d:":
        raise SystemExit("状态目录必须在 D 盘")
    state.mkdir(parents=True, exist_ok=True)
    connections = Connections(state)
    try:
        if args.action == "add":
            if args.key_stdin:
                key = sys.stdin.readline().strip().lstrip("\ufeff")
            else:
                key = getpass.getpass("请粘贴模型服务的 API Key（不会显示），然后按回车：").strip()
            key_file = connections.add(
                args.name, args.upstream, key, mask_prices=not args.keep_prices
            )
            print("连接已保存：" + args.name + " → " + args.upstream.rstrip("/"))
            print("在 AI 工具里这样填：")
            print("  接口地址（Base URL）：http://127.0.0.1:8792/v1")
            print("  API Key：打开这个文件，复制里面的一行：" + str(key_file))
            print("保密词典：" + str(connections.folder(args.name) / "dictionary.txt"))
            return 0
        if args.action == "list":
            for item in connections.all():
                print(item["name"] + "  →  " + item["upstream"])
            return 0
        if args.action == "remove":
            connections.remove(args.name)
            print("已停用：" + args.name)
            return 0
    except Denied as error:
        raise SystemExit("没有完成（" + str(error) + "）") from None
    if not 1024 <= args.port <= 65535 or not 1 <= args.daily_limit <= 100000:
        raise SystemExit("参数超出范围")
    if os.name != "nt":
        sealed.seal_keys()
    try:
        gateway = GenericGateway(state, daily_limit=args.daily_limit)
    except Denied as error:
        raise SystemExit("启动失败（" + str(error) + "）") from None
    if not gateway.items:
        raise SystemExit("还没有连接：先运行 add")
    import uvicorn

    names = "、".join(item.name for item in gateway.items)
    print(f"AI 隐私盾（通用网关）：http://127.0.0.1:{args.port}/v1  连接：{names}")
    restart = state / "restart.request"
    restart.unlink(missing_ok=True)
    asked = []
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(gateway, port=args.port),
            host="127.0.0.1",
            port=args.port,
            log_level="warning",
            access_log=False,
        )
    )

    def watch():
        while not server.should_exit:
            time.sleep(2)
            if restart.exists():
                try:
                    restart.unlink()
                except OSError:
                    return
                asked.append(True)
                server.should_exit = True

    import threading

    threading.Thread(target=watch, daemon=True).start()
    server.run()
    return 75 if asked else 0


if __name__ == "__main__":
    raise SystemExit(main())
