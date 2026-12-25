"""Default mock proxy; an explicit D-only synthetic experiment can use subscriptions."""

import asyncio
import json
import secrets
from dataclasses import dataclass, replace

from fastapi import FastAPI, Request
from starlette.responses import JSONResponse, Response

from shield.audit import AUDIT_CONTEXT, Audit
from shield.budgets import classify_disclosure
from shield.contracts import APIError
from shield.kernel import Denied, digest, identifier
from shield.preserving import STRUCTURED_JSON_LIMITS
from shield.protocol import (
    CLIENT_VERSION,
    checked_message,
    checked_sse,
    sse_encode,
    validate_request,
)
from shield.security import LocalBoundary, error_response


class DeliveryFailure(Denied):
    def __init__(self, code, delivery):
        super().__init__(code)
        self.code, self.delivery = code, delivery


@dataclass(frozen=True)
class Reply:
    status: int
    content_type: str
    chunks: tuple[bytes, ...]


@dataclass(frozen=True)
class ProxyResult:
    operation: str
    body: bytes
    content_type: str
    buffered_until_checked: bool


class SyntheticReceiver:
    mode = "mock_only"

    def __init__(self):
        self.received = []
        self.text = None
        self.chunk_size = 37
        self.fail = False

    async def send(self, payload):
        self.received.append(bytes(payload))
        if len(self.received) > 128:
            self.received.pop(0)
        if self.fail:
            raise TimeoutError
        request = json.loads(payload)
        content = request["messages"][-1]["content"]
        if not isinstance(content, str):
            content = json.dumps(content, ensure_ascii=False)
        # A deterministic reference receiver, never an LLM quality assessment.
        import re

        addition = re.search(r"ADD (-?\d+) (-?\d+)", content)
        answer = str(int(addition[1]) + int(addition[2])) if addition else "Echo: " + content
        answer = self.text if self.text is not None else answer
        message = {
            "id": "msg_synthetic",
            "type": "message",
            "role": "assistant",
            "model": "mock-model",
            "content": [{"type": "text", "text": answer}],
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 0, "output_tokens": 1},
        }
        if request.get("stream"):
            start = {**message, "content": [], "stop_reason": None}
            middle = len(answer) // 2
            events = [
                {"type": "message_start", "message": start},
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "text", "text": ""},
                },
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": answer[:middle]},
                },
                {"type": "ping"},
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": answer[middle:]},
                },
                {"type": "content_block_stop", "index": 0},
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                    "usage": {"output_tokens": 1},
                },
                {"type": "message_stop"},
            ]
            body, content_type = sse_encode(events), "text/event-stream"
        else:
            body, content_type = (
                json.dumps(message, ensure_ascii=False).encode(),
                "application/json",
            )
        return Reply(
            200,
            content_type,
            tuple(body[i : i + self.chunk_size] for i in range(0, len(body), self.chunk_size)),
        )


class ModelProxy:
    def __init__(
        self,
        kernel,
        ledger,
        receiver,
        *,
        audit=None,
        tool_restore=None,
        protocol_profile="synthetic",
        recipient="mock_cloud",
        structured_json_limit=65536,
        response_limit=262144,
    ):
        # Desktop clients send larger native requests; the defaults stay as verified.
        if (
            type(structured_json_limit) is not int
            or structured_json_limit not in STRUCTURED_JSON_LIMITS
            or type(response_limit) is not int
            or not 262144 <= response_limit <= 8 * 1024 * 1024
        ):
            raise Denied("INVALID_PROXY_LIMIT")
        self.structured_json_limit, self.response_limit = structured_json_limit, response_limit
        if not isinstance(receiver, SyntheticReceiver):
            raise Denied("THIS_BUILD_REQUIRES_SYNTHETIC_RECEIVER")
        self.recipient = recipient
        self.kernel, self.ledger, self.receiver = kernel, ledger, receiver
        self.audit = audit or Audit(ledger.directory / "proxy-audit.jsonl")
        self.lock = asyncio.Lock()
        self.operations = {}
        self.client = "codex" if protocol_profile == "codex_responses" else "claude"
        if protocol_profile not in {"synthetic", "claude_code", "codex_responses"}:
            raise Denied("UNSUPPORTED_PROTOCOL_PROFILE")
        self.protocol_profile = protocol_profile
        self.tool_restore = tool_restore
        if tool_restore is not None and tool_restore.kernel is not kernel:
            raise Denied("LOCAL_RESTORE_KERNEL_MISMATCH")

    def _key(self, context, request_id):
        self.kernel._check(context)
        identifier(request_id)
        return context.actor, context.project, context.session, request_id

    def _operation(self, key):
        return digest("\0".join(key))[:32]

    async def request(
        self, context, payload, *, client_version=CLIENT_VERSION, request_id=None, raw_body=None
    ):
        if client_version != CLIENT_VERSION:
            raise Denied("CLIENT_VERSION_NOT_VERIFIED")
        validate_request(payload, profile=self.protocol_profile)
        canonical = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        if raw_body is not None:

            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise Denied("DUPLICATE_JSON_FIELD")
                    result[key] = value
                return result

            try:
                original = raw_body.decode("utf-8", errors="strict")
                parsed = json.loads(original, object_pairs_hook=unique)
                validate_request(parsed, profile=self.protocol_profile)
                if json.dumps(parsed, sort_keys=True) != json.dumps(payload, sort_keys=True):
                    raise Denied("RAW_REQUEST_MISMATCH")
                canonical = original
            except (UnicodeError, ValueError, TypeError, AttributeError):
                raise Denied("INVALID_RAW_REQUEST") from None
        # Missing ID means a new action. Only an explicit ID opts into retry semantics.
        request_id = secrets.token_hex(16) if request_id is None else request_id
        key = self._key(context, request_id)
        async with self.lock:
            now = self.kernel.clock()
            for old_key, old_state in list(self.operations.items()):
                # A rejected operation stays as a content-free tombstone for longer, so
                # the same request ID cannot be revived after the normal expiry.
                if old_state["expires"] <= now and old_state.get("tombstone_until", 0) <= now:
                    self.operations.pop(old_key)
            if key in self.operations:
                state = self.operations[key]
                if state["status"] == "rejected":
                    raise Denied("CONFIRMATION_REJECTED")
                if state["input_hash"] != digest(canonical):
                    raise Denied("IDEMPOTENCY_CONTENT_CHANGED")
                if "result" in state:
                    if state.get("released_tools"):
                        raise Denied("TOOL_RESPONSE_ALREADY_RELEASED")
                    return state["result"]
                raise DeliveryFailure(state.get("code", "OPERATION_PENDING"), state["delivery"])
            operation = self._operation(key)
            previous = next((r for r in self.ledger.records() if r["operation"] == operation), None)
            if previous:
                raise DeliveryFailure("PREVIOUS_OPERATION_EXISTS", previous["delivery"])
            if len(self.operations) >= 256:
                raise Denied("PROXY_CAPACITY")
            if self.protocol_profile == "codex_responses":
                from shield.codex_profile import has_tool_outputs, integer_session_schema_paths

                untrusted = has_tool_outputs(payload)
            else:
                untrusted = any(
                    isinstance(message["content"], list)
                    and any(block["type"] == "tool_result" for block in message["content"])
                    for message in payload["messages"]
                )
            if untrusted:
                # Validated tool output remains untrusted regardless of claims in its text.
                self.kernel.note_untrusted(context)
            scan_options = (
                {
                    "structured_json_limit": self.structured_json_limit,
                    "integer_session_schema_paths": integer_session_schema_paths(payload),
                }
                if self.protocol_profile == "codex_responses"
                else {}
            )
            intent = self.kernel.prepare(
                context, canonical, recipient=self.recipient, **scan_options
            )
            old_id = intent.id
            intent = replace(intent, id=operation)
            del self.kernel.intents[old_id]
            self.kernel.intents[operation] = intent
            if old_id in self.kernel.approved:
                self.kernel.approved.remove(old_id)
                self.kernel.approved.add(operation)
            state = {
                "context": context,
                "intent": intent,
                "input_hash": digest(canonical),
                "status": "prepared",
                "delivery": "not_sent",
                "expires": self.kernel.clock() + 60,
                "payload": intent.text.encode(),
            }
            self.operations[key] = state
            if intent.decision not in {"allow", "redact"}:
                state["code"] = (
                    "CONFIRM_REQUIRED" if intent.decision == "confirm" else intent.reason
                )
                raise DeliveryFailure(state["code"], "not_sent")
            return await self._send(state, key)

    async def approve_and_send(self, context, request_id, *, remember_session=False):
        key = self._key(context, request_id)
        async with self.lock:
            state = self.operations.get(key)
            if not state:
                raise Denied("OPERATION_NOT_FOUND")
            if state["status"] == "rejected":
                raise Denied("CONFIRMATION_REJECTED")
            self.kernel.confirm(context, state["intent"].id, remember_session=remember_session)
            return await self._send(state, key)

    async def _send(self, state, key):
        context, intent, payload = state["context"], state["intent"], state["payload"]
        disclosure = classify_disclosure(intent)
        token = AUDIT_CONTEXT.set((digest(context.actor)[:16], digest(key[-1])[:24]))
        try:
            validate_request(json.loads(payload), profile=self.protocol_profile)
            self.audit.write(
                "prepared",
                intent.id,
                decision=intent.decision,
                finding_count=sum(f["count"] for f in intent.findings),
            )
            from shield.budgets import DisclosureBudget

            budget = DisclosureBudget(self.ledger)
            self.ledger.record(
                context,
                intent,
                self.client,
                payload,
                "not_sent",
                disclosure=disclosure,
                guard=budget.guard(intent, disclosure, intent.decision == "confirm"),
            )
            self.kernel.consume(
                context, intent.id, text=payload.decode(), recipient=intent.recipient
            )
            self.ledger.record(
                context, intent, self.client, payload, "possibly_sent", disclosure=disclosure
            )
            self.audit.write("run_started", intent.id, state="running", delivery="not_sent")
            state.update(status="running", delivery="possibly_sent")
            async with asyncio.timeout(10):
                reply = await self.receiver.send(payload)
            state["delivery"] = "responded"
            self.ledger.record(
                context, intent, self.client, payload, "responded", disclosure=disclosure
            )
            if reply.status != 200:
                raise Denied("UPSTREAM_STATUS")
            body = bytearray()
            for chunk in reply.chunks:
                if len(body) + len(chunk) > self.response_limit:
                    raise Denied("RESPONSE_LIMIT")
                body.extend(chunk)
            state.update(
                reply_body=bytes(body), reply_type=reply.content_type, sent=payload.decode()
            )
            result = self._release_checked(state)
            state.pop("payload", None)
            return result
        except (OSError, APIError, Denied, ValueError, TimeoutError, TypeError) as exc:
            code = str(exc) if isinstance(exc, Denied) else "PROXY_OPERATION_FAILED"
            state.update(
                status="awaiting_tool_approval"
                if code == "TOOL_RESTORE_APPROVAL_REQUIRED"
                else "failed",
                code=code,
            )
            state.pop("payload", None)
            state["violations"] = getattr(exc, "violations", [])
            error = DeliveryFailure(code, state["delivery"])
            error.violations = state["violations"]
            raise error from None
        finally:
            AUDIT_CONTEXT.reset(token)

    def _tool_state(self, context, request_id):
        state = self.operations.get(self._key(context, request_id))
        if not state or state["context"] is not context:
            raise Denied("OPERATION_NOT_FOUND")
        if state["status"] == "rejected":
            raise Denied("CONFIRMATION_REJECTED")
        if self.kernel.clock() >= state["expires"]:
            for field in ("reply_body", "result", "sent", "local_view"):
                state.pop(field, None)
            raise Denied("TOOL_RESPONSE_EXPIRED")
        if state["intent"].snapshot != self.kernel.snapshot(context):
            raise Denied("AUTHORIZATION_EXPIRED_OR_CHANGED")
        if state.get("released_tools") or "result" in state:
            raise Denied("TOOL_RESPONSE_ALREADY_RELEASED")
        if self.tool_restore is None or "reply_body" not in state:
            raise Denied("LOCAL_RESTORE_NOT_AUTHORIZED")
        return state

    def reject_confirmation(self, context, request_id):
        """Trusted local control API: the user declined. Terminal for this operation only.

        Returns False when the caller's context does not own a cancellable operation.
        """
        key = self._key(context, request_id)
        state = self.operations.get(key)
        if not state or state["context"] is not context:
            return False
        if state["status"] == "rejected":
            return True
        if state["status"] in {"running", "completed"} or "result" in state:
            return False
        intent = state["intent"]
        if self.tool_restore is not None:
            self.tool_restore.cancel(context, intent.id)
        for field in ("reply_body", "reply_type", "payload", "result", "sent", "local_view"):
            state.pop(field, None)
        self.kernel.intents.pop(intent.id, None)
        self.kernel.approved.discard(intent.id)
        self.kernel.used.add(intent.id)
        now = self.kernel.clock()
        state.update(
            intent=replace(intent, text=""),
            status="rejected",
            code="CONFIRMATION_REJECTED",
            tombstone_until=now + 3600,
        )
        try:
            self.audit.write("cancelled", intent.id, state="cancelled", delivery=state["delivery"])
        except (OSError, APIError, ValueError):
            pass  # Cancellation is already terminal; a missing audit line never revives it.
        return True

    def pending_tool_calls(self, context, request_id):
        state = self._tool_state(context, request_id)
        return self.tool_restore.pending(context, state["intent"].id)

    def approve_tool_call(self, context, request_id, tool_id):
        """Trusted local control API only; intentionally absent from HTTP routes."""
        state = self._tool_state(context, request_id)
        self.tool_restore.approve(context, state["intent"].id, tool_id)

    async def release_tool_response(self, context, request_id):
        async with self.lock:
            state = self._tool_state(context, request_id)
            return self._release_checked(state)

    def _release_checked(self, state):
        context, intent = state["context"], state["intent"]
        self.kernel._check(context)
        if intent.snapshot != self.kernel.snapshot(context):
            raise Denied("AUTHORIZATION_EXPIRED_OR_CHANGED")
        mapping = self.kernel.mapping(context)
        transaction = (
            self.tool_restore.transaction(context, intent.id) if self.tool_restore else None
        )
        restore = transaction.restore if transaction else None
        if state["reply_type"] == "text/event-stream":
            checked = checked_sse(
                state["reply_body"], mapping, tool_restore=restore, profile=self.protocol_profile
            )
        elif state["reply_type"] == "application/json":
            checked = json.dumps(
                checked_message(
                    json.loads(state["reply_body"]),
                    mapping,
                    tool_restore=restore,
                    profile=self.protocol_profile,
                ),
                ensure_ascii=False,
            ).encode()
        else:
            raise Denied("UNSUPPORTED_RESPONSE_TYPE")
        self.audit.write("run_completed", intent.id, state="completed", delivery="responded")
        if transaction:
            transaction.commit()
        result = ProxyResult(intent.id, checked, state["reply_type"], True)
        state.update(
            status="completed",
            result=result,
            released_tools=bool(transaction and transaction.claims),
            local_view=mapping.restore(state["sent"]),
        )
        state.pop("reply_body", None)
        return result

    def status(self, context, request_id):
        key = self._key(context, request_id)
        if key in self.operations:
            state = self.operations[key]
            return {
                "operation": state["intent"].id,
                "status": state["status"],
                "delivery": state["delivery"],
                "retry_allowed": False,
            }
        previous = next(
            (r for r in self.ledger.records() if r["operation"] == self._operation(key)), None
        )
        if previous:
            return {
                "operation": previous["operation"],
                "status": "historical",
                "delivery": previous["delivery"],
                "retry_allowed": False,
            }
        raise Denied("OPERATION_NOT_FOUND")

    def receipt(self, context, operation):
        self.kernel._check(context)
        for key, state in self.operations.items():
            if key[:3] != self.kernel._key(context) or state["intent"].id != operation:
                continue
            if self.kernel.clock() > state["expires"]:
                for field in ("sent", "local_view", "result"):
                    state.pop(field, None)
                raise Denied("RECEIPT_EXPIRED")
            if "sent" not in state:
                raise Denied("RECEIPT_NOT_AVAILABLE")
            return {
                "operation": operation,
                "sent": state["sent"],
                "local_view": state["local_view"],
                "note": "Credentials removed; restored view is local and inert.",
            }
        raise Denied("OPERATION_NOT_FOUND")


def create_proxy_app(settings, service):
    from shield.codex_proxy import CodexProxy

    codex = CodexProxy(service.kernel, service.ledger)
    app = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(LocalBoundary, principals=settings.principals, body_limit=65536)

    def context(request):
        key = (
            request.state.principal,
            request.headers.get("x-shield-project", "synthetic"),
            request.headers.get("x-shield-session", "synthetic"),
        )
        return service.kernel.context(*key)

    @app.exception_handler(Denied)
    async def denied(request, error):
        delivery = getattr(error, "delivery", "not_sent")
        return error_response(
            APIError(409 if str(error) == "CONFIRM_REQUIRED" else 403, str(error), delivery),
            request.state.request_id,
        )

    @app.get("/health/live")
    async def live():
        return {"mode": "mock_only", "official_service_transport": False}

    @app.post("/v1/messages")
    async def messages(request: Request):
        try:
            payload = await request.json()
            result = await service.request(
                context(request),
                payload,
                client_version=request.headers.get("x-shield-client-version", CLIENT_VERSION),
                request_id=request.headers.get("x-shield-request-id"),
            )
        except json.JSONDecodeError:
            raise Denied("INVALID_REQUEST_JSON") from None
        return Response(
            result.body,
            media_type=result.content_type,
            headers={"x-shield-operation": result.operation},
        )

    @app.get("/shield/status/{request_id}")
    async def status(request_id: str, request: Request):
        return service.status(context(request), request_id)

    @app.post("/v1/responses")
    async def responses(request: Request):
        try:
            result = await codex.request(
                context(request),
                await request.json(),
                request_id=request.headers.get("x-shield-request-id"),
            )
        except json.JSONDecodeError:
            raise Denied("INVALID_REQUEST_JSON") from None
        return Response(
            result.body,
            media_type=result.content_type,
            headers={"x-shield-operation": result.operation},
        )

    @app.get("/shield/receipt/{operation}")
    async def receipt(operation: str, request: Request):
        return JSONResponse(service.receipt(context(request), operation))

    return app
