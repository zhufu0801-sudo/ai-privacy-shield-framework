"""Local service behind the browser side panel for web AI pages (2026-12-23).

The person writes in the extension's side panel instead of in the web page. The panel asks
this service to check the text and put stand-ins for private values; the person then copies
the masked text, or has it put into the page's input box, and sends it on the page as usual.
An answer that holds stand-ins is read in the panel, where they become the real values again.

  * Only the extension may call (its origin and the local key), only from this computer.
  * The service sends nothing anywhere: the web page does, and only what the person took.
  * What each stand-in means is kept sealed on this computer, so that answers can still be
    read later; it can be emptied at any time.

Direct typing into the web page does not pass here and is not protected.
"""

import argparse
import base64
import contextlib
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, Request
from starlette.responses import JSONResponse, Response

from shield import sealed
from shield.file_desk import DeskError, FileDesk
from shield.file_text import windows_ocr
from shield.generic_gateway import BLOCKED, MESSAGES
from shield.kernel import Denied
from shield.local_text import LocalText, angle_form, web_form
from shield.privacy import PLACEHOLDER
from shield.zhizhu_gateway import GatewayError

BODY_LIMIT = 262144
FILE_BODY_LIMIT = 12 * 1024 * 1024  # a file of 8 MiB, written as base64
WAITING_SECONDS = 600
MAP_SCOPE = "browser-panel:stand-ins"
ORIGIN = re.compile(r"chrome-extension://[a-p]{32}")
FILE_NAME = re.compile(r"[^\\/:*?\"<>|\x00-\x1f]{1,120}")


def extension_id(public_key_der):
    """The id Chrome gives an extension whose manifest holds this public key."""
    digest = hashlib.sha256(public_key_der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(char, 16)) for char in digest)


class BrowserService:
    def __init__(self, state_dir, *, today=datetime.date.today, ocr=windows_ocr, **options):
        self.state = Path(state_dir)
        self.state.mkdir(parents=True, exist_ok=True)
        key_file = self.state / "local-key.txt"
        if not key_file.exists():
            handle = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "w", encoding="ascii") as out:
                out.write("pw-" + secrets.token_urlsafe(32))
        self.local_key = key_file.read_text(encoding="ascii").strip()
        self.text = LocalText(
            self.state, recipient="web_ai", user="browser", scope=MAP_SCOPE, today=today, **options
        )
        self.desk = FileDesk(self.text, ocr=ocr)
        for left in (self.state / "incoming").glob("*"):  # copies an earlier run could not remove
            with contextlib.suppress(OSError):
                left.unlink()
        self.waiting = {}  # what was checked and may still be taken: id -> item

    def _keep(self, item):
        now = time.monotonic()
        for key in [key for key, old in self.waiting.items() if old["expires"] <= now]:
            del self.waiting[key]
        operation = "w-" + secrets.token_hex(12)
        self.waiting[operation] = {**item, "expires": now + WAITING_SECONDS}
        return operation

    def _waiting(self, body):
        operation = body.get("operation") if isinstance(body, dict) else None
        item = self.waiting.get(operation) if isinstance(operation, str) else None
        if item is None or item["expires"] <= time.monotonic():
            raise GatewayError(404, "SHIELD_OPERATION_NOT_FOUND")
        return operation, item

    @staticmethod
    def _notice(checked):
        found = [{"type": kind, "count": count} for kind, count in checked.findings.items()]
        return {"decision": checked.decision, "level": checked.level, "findings": found}

    # what the panel asks for ---------------------------------------------------------------
    async def prepare(self, body):
        if not isinstance(body, dict) or set(body) != {"text"} or not isinstance(body["text"], str):
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        if not body["text"].strip():
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        checked = await self.text.mask_all([body["text"]])
        operation = self._keep({"checked": checked})
        text = web_form(checked.texts()[0])
        return {"operation": operation, **self._notice(checked), "text": text}

    async def prepare_file(self, body):
        """A file the person picked in the panel: read here, checked, never passed on itself."""
        if (
            not isinstance(body, dict)
            or set(body) - {"name", "data", "keepNumbers"}
            or not isinstance(body.get("name"), str)
            or not FILE_NAME.fullmatch(body["name"])
            or not isinstance(body.get("data"), str)
            or type(body.get("keepNumbers", False)) is not bool
        ):
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        try:
            data = base64.b64decode(body["data"], validate=True)
        except ValueError:
            raise GatewayError(400, "SHIELD_INVALID_REQUEST") from None
        folder = self.state / "incoming"
        folder.mkdir(exist_ok=True)
        path = folder / (secrets.token_hex(8) + Path(body["name"]).suffix.lower())
        try:
            path.write_bytes(data)
            prepared = await self.desk.prepare(
                path, name=body["name"], keep_numbers=body.get("keepNumbers", False)
            )
        except DeskError as error:
            raise GatewayError(422, "FILE", message=error.text()) from None
        finally:
            with contextlib.suppress(OSError):  # still held open: swept at the next start
                path.unlink(missing_ok=True)
        operation = self._keep({"checked": prepared.checked, "file": prepared})
        files = prepared.outputs(prepared.checked.texts())
        preview = "\n\n".join(text.lstrip("\ufeff") for _, text in files)
        return {
            "operation": operation,
            **self._notice(prepared.checked),
            "text": web_form(preview[:20000]),
            "cut": len(preview) > 20000,
            "files": [name for name, _ in files],
            "notes": prepared.notes,
        }

    async def confirm(self, body):
        if not isinstance(body, dict) or type(body.get("approve")) is not bool:
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        operation, item = self._waiting(body)
        await self.text.confirm_all(item["checked"], body["approve"])
        if not body["approve"]:
            del self.waiting[operation]
        return {"ok": True, "approved": body["approve"]}

    async def release(self, body):
        operation, item = self._waiting(body)
        checked = item["checked"]
        if checked.decision == "confirm":
            raise GatewayError(409, "SHIELD_CONFIRM_REQUIRED")
        del self.waiting[operation]
        texts = await self.text.release_all(checked, client="file" if "file" in item else "browser")
        stand_ins = len({marker for text in texts for marker in PLACEHOLDER.findall(text)})
        if "file" not in item:
            return {"text": web_form(texts[0]), "standIns": stand_ins}
        files = [
            {"name": name, "text": web_form(text)} for name, text in item["file"].outputs(texts)
        ]
        joined = "\n\n".join(entry["text"].lstrip("\ufeff") for entry in files)
        return {"text": joined, "files": files, "standIns": stand_ins}

    def restore(self, body):
        text = body.get("text") if isinstance(body, dict) else None
        if not isinstance(text, str) or len(text.encode()) > BODY_LIMIT:
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        restored, found, unknown = self.text.restore(angle_form(text))
        return {"text": web_form(restored), "restored": found, "unknown": unknown}

    def forget_all(self):
        self.text.forget_all()
        return {"ok": True}

    def status(self):
        return {"service": "privacy-shield-browser", **self.text.status()}


def explain(error):
    if error.code == "SHIELD_BLOCKED":
        reason = error.detail.get("reason", "")
        return BLOCKED.get(reason, "已阻止（" + reason + "）")
    if error.code == "FILE":
        return error.detail.get("message", "这个文件处理不了")
    if error.code == "SHIELD_CONFIRM_REQUIRED":
        return "这段内容需要你确认后才能取走"
    if error.code == "SHIELD_OPERATION_NOT_FOUND":
        return "这次检查已经过期（10 分钟），请重新检查"
    if error.code == "SHIELD_DICTIONARY_STALE":
        return "保密词典刚改过，请重新检查"
    return MESSAGES.get(error.code, "隐私盾拒绝了这次操作（" + error.code + "）")


def create_app(service, *, port, origins):
    """origins: the extension origins that may call, e.g. chrome-extension://<32 letters>."""
    origins = frozenset(origins)
    if not origins or not all(ORIGIN.fullmatch(origin) for origin in origins):
        raise Denied("EXTENSION_ORIGIN_REQUIRED")
    app = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    def answer(value, origin, status=200):
        headers = {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
        return JSONResponse(value, status_code=status, headers=headers)

    async def checked(request, work):
        origin = request.headers.get("origin", "")
        if (
            request.client is None
            or request.client.host not in {"127.0.0.1", "::1"}
            or request.headers.get("host") not in hosts
            or origin not in origins
        ):
            return JSONResponse({"error": {"code": "EXTENSION_ONLY"}}, status_code=403)
        given = request.headers.get("authorization", "")
        given = given[7:].encode() if given.startswith("Bearer ") else b""
        if not hmac.compare_digest(given, service.local_key.encode()):
            return answer({"error": {"code": "LOCAL_KEY", "message": "本机密钥不对"}}, origin, 401)
        try:
            body = None
            if request.method == "POST":
                raw = await request.body()
                if len(raw) > (
                    FILE_BODY_LIMIT if request.url.path == "/panel/file" else BODY_LIMIT
                ):
                    raise GatewayError(413, "SHIELD_BODY_LIMIT")
                try:
                    body = json.loads(raw.decode("utf-8", errors="strict") or "{}")
                except (UnicodeError, ValueError):
                    raise GatewayError(400, "SHIELD_INVALID_JSON") from None
            return answer(await work(body), origin)
        except GatewayError as error:
            detail = {
                key: error.detail[key] for key in ("operation", "level") if key in error.detail
            }
            value = {"code": error.code, "message": explain(error), **detail}
            return answer({"error": value}, origin, error.status)
        except Denied as error:
            code = str(error)
            return answer(
                {"error": {"code": code, "message": BLOCKED.get(code, code)}}, origin, 403
            )
        except OSError:
            value = {"code": "SHIELD_STORAGE", "message": MESSAGES["SHIELD_STORAGE"]}
            return answer({"error": value}, origin, 503)

    def route(path, method, work):
        async def handler(request: Request):
            return await checked(request, work)

        app.add_api_route(path, handler, methods=[method])

    async def status(body):
        return service.status()

    async def restore(body):
        return service.restore(body)

    async def forget(body):
        return service.forget_all()

    route("/panel/prepare", "POST", service.prepare)
    route("/panel/file", "POST", service.prepare_file)
    route("/panel/confirm", "POST", service.confirm)
    route("/panel/release", "POST", service.release)
    route("/panel/restore", "POST", restore)
    route("/panel/forget", "POST", forget)
    route("/panel/status", "POST", status)

    @app.options("/panel/{name}")
    async def preflight(request: Request, name: str):
        origin = request.headers.get("origin", "")
        if origin not in origins or request.headers.get("host") not in hosts:
            return Response(status_code=403)
        headers = {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Headers": "Authorization, Content-Type",
            "Access-Control-Allow-Methods": "POST",
            "Access-Control-Max-Age": "600",
            "Vary": "Origin",
        }
        return Response(status_code=204, headers=headers)

    @app.get("/health/live")
    async def live():
        return {"service": "privacy-shield-browser"}

    return app


def manifest_origin(extension_dir):
    """The origin of the extension in this folder, from the public key in its manifest."""
    manifest = json.loads((Path(extension_dir) / "manifest.json").read_text(encoding="utf-8"))
    return "chrome-extension://" + extension_id(base64.b64decode(manifest["key"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI 隐私盾：网页 AI 输入面板的本机服务")
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--extension-dir", required=True)
    parser.add_argument("--port", type=int, default=8793)
    parser.add_argument("--daily-limit", type=int, default=500)
    args = parser.parse_args(argv)
    state = Path(args.state_dir).absolute()
    if os.name == "nt" and state.drive.lower() != "d:":
        raise SystemExit("状态目录必须在 D 盘")
    if not 1024 <= args.port <= 65535 or not 1 <= args.daily_limit <= 100000:
        raise SystemExit("参数超出范围")
    if os.name != "nt":
        sealed.seal_keys()
    try:
        origin = manifest_origin(args.extension_dir)
        service = BrowserService(state, daily_limit=args.daily_limit)
        app = create_app(service, port=args.port, origins=[origin])
    except (Denied, OSError, ValueError, KeyError) as error:
        raise SystemExit("启动失败（" + str(error) + "）") from None
    import uvicorn

    print(f"AI 隐私盾（网页 AI 面板的本机服务）：http://127.0.0.1:{args.port}")
    print("只接受这个扩展：" + origin)
    print("第一次使用：把这个文件里的一行粘贴到面板的“本机密钥”里：" + str(state / "local-key.txt"))
    print("保密词典：" + str(state / "dictionary.txt"))
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning", access_log=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
