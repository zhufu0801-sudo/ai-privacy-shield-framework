import asyncio
import hashlib
import hmac
import re
import secrets

from starlette.responses import JSONResponse

from shield.audit import AUDIT_CONTEXT
from shield.contracts import APIError


def error_response(error: APIError, request_id: str) -> JSONResponse:
    return JSONResponse(
        {
            "error": {
                "code": error.code,
                "request_id": request_id,
                "delivery": error.delivery,
                "action": "inspect_status_before_new_request"
                if error.delivery != "not_sent"
                else "correct_request_or_check_local_service",
            }
        },
        status_code=error.status,
    )


class LocalBoundary:
    """ASGI boundary: auth + browser restrictions + byte caps before JSON parsing."""

    def __init__(self, app, *, principals, body_limit=131072, diagnostic=None):
        self.app = app
        self.principals = tuple((p, hashlib.sha256(t.encode()).digest()) for p, t in principals)
        self.body_limit = body_limit
        self.diagnostic = diagnostic

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return
        request_id = secrets.token_hex(12)
        scope.setdefault("state", {})["request_id"] = request_id
        response_started = False
        context_token = AUDIT_CONTEXT.set(("anonymous", request_id))

        async def safe_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                message["headers"] += [
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
                    (b"x-request-id", request_id.encode()),
                ]
            await send(message)

        try:
            if scope.get("scheme", "http") not in {"http", "https"}:
                raise APIError(400, "HTTP_REQUIRED")
            headers = {}
            for key, value in scope["headers"]:
                if key in headers and key in {
                    b"host",
                    b"authorization",
                    b"content-length",
                    b"content-type",
                    b"content-encoding",
                }:
                    raise APIError(400, "DUPLICATE_HEADER")
                headers[key] = value
            if not re.fullmatch(
                rb"(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})?", headers.get(b"host", b"")
            ):
                raise APIError(403, "HOST_REJECTED")
            if b"origin" in headers or headers.get(b"sec-fetch-site") in {
                b"cross-site",
                b"same-site",
            }:
                raise APIError(403, "BROWSER_REQUEST_REJECTED")
            if scope.get("query_string"):
                raise APIError(400, "QUERY_NOT_ALLOWED")
            if scope["path"] != "/health/live":
                auth = headers.get(b"authorization", b"")
                if not auth.startswith(b"Bearer ") or len(auth) > 160:
                    raise APIError(401, "AUTH_REQUIRED")
                supplied = hashlib.sha256(auth[7:]).digest()
                principal = None
                for name, token_hash in self.principals:
                    if hmac.compare_digest(supplied, token_hash):
                        principal = name
                if principal is None:
                    raise APIError(401, "AUTH_INVALID")
                scope["state"]["principal"] = principal
                AUDIT_CONTEXT.set((hashlib.sha256(principal.encode()).hexdigest()[:16], request_id))
            if b"content-encoding" in headers:
                raise APIError(415, "CONTENT_ENCODING_UNSUPPORTED")
            try:
                declared = int(headers.get(b"content-length", b"0"))
            except ValueError:
                raise APIError(400, "CONTENT_LENGTH_INVALID") from None
            if declared < 0:
                raise APIError(400, "CONTENT_LENGTH_INVALID")
            if declared > self.body_limit:
                raise APIError(413, "BODY_TOO_LARGE")
            body = bytearray()
            async with asyncio.timeout(5):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > self.body_limit:
                        raise APIError(413, "BODY_TOO_LARGE")
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
            if body:
                content_type = headers.get(b"content-type", b"").lower().replace(b" ", b"")
                if content_type not in {b"application/json", b"application/json;charset=utf-8"}:
                    raise APIError(415, "JSON_REQUIRED")
                if scope["method"] != "POST" or scope["path"].endswith("/run"):
                    raise APIError(422, "BODY_NOT_ALLOWED")
                try:
                    body.decode("utf-8", errors="strict")
                except UnicodeError:
                    raise APIError(422, "UTF8_REQUIRED") from None
            first = True

            async def bounded_receive():
                nonlocal first
                if first:
                    first = False
                    return {"type": "http.request", "body": bytes(body), "more_body": False}
                return await receive()

            return await self.app(scope, bounded_receive, safe_send)
        except TimeoutError:
            response = error_response(APIError(408, "REQUEST_TIMEOUT"), request_id)
        except APIError as error:
            response = error_response(error, request_id)
        except Exception as exc:
            if self.diagnostic:
                self.diagnostic.write(exc, request_id)
            # Do not let server exception logging serialize request-derived exception messages.
            if response_started:
                return
            response = error_response(APIError(503, "SERVICE_ERROR"), request_id)
        finally:
            AUDIT_CONTEXT.reset(context_token)
        await response(scope, receive, safe_send)
