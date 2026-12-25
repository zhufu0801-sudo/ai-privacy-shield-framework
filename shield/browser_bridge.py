"""Separate extension-origin boundary for synthetic browser panel only."""

import hashlib
from dataclasses import replace

from fastapi import FastAPI, Request
from starlette.responses import JSONResponse

from shield.budgets import DisclosureBudget, classify_disclosure
from shield.kernel import Denied
from shield.security import LocalBoundary


class BrowserBridge:
    def __init__(self, kernel, ledger):
        self.kernel, self.ledger = kernel, ledger
        self.context = kernel.context("test", ledger.project, "browser-test")
        self.received = []

    def prepare(self, text):
        if not isinstance(text, str):
            raise Denied("BROWSER_TEXT_REQUIRED")
        intent = self.kernel.prepare(self.context, text, purpose="upload")
        if intent.decision == "block":
            raise Denied("BROWSER_POLICY_BLOCK")
        disclosure = classify_disclosure(intent)
        budget = DisclosureBudget(self.ledger).decision(intent, disclosure)
        if budget == "block":
            raise Denied("BROWSER_BUDGET_BLOCK")
        if budget == "confirm" and intent.decision != "confirm":
            intent = replace(intent, decision="confirm", reason="DISCLOSURE_BUDGET_CONFIRM")
            self.kernel.intents[intent.id] = intent
            self.kernel.approved.discard(intent.id)
        return {**intent.notice(), "preview": intent.text}

    def confirm(self, operation, approve):
        if not isinstance(operation, str) or type(approve) is not bool:
            raise Denied("BROWSER_CONFIRM_SCHEMA")
        self.kernel.confirm(self.context, operation, approve)
        return {"operation": operation, "confirmed": approve}

    def send(self, operation):
        ctx = self.context
        intent = self.kernel._intent(ctx, operation)
        if operation not in self.kernel.approved:
            raise Denied("AUTHORIZATION_REQUIRED")
        payload = intent.text.encode()
        disclosure = classify_disclosure(intent)
        self.ledger.record(
            ctx,
            intent,
            "browser",
            payload,
            "not_sent",
            disclosure=disclosure,
            guard=DisclosureBudget(self.ledger).guard(
                intent, disclosure, intent.decision == "confirm"
            ),
        )
        self.kernel.consume(ctx, operation)
        self.ledger.record(ctx, intent, "browser", payload, "possibly_sent", disclosure=disclosure)
        self.received.append({"text": intent.text, "sha256": hashlib.sha256(payload).hexdigest()})
        self.received[:] = self.received[-32:]
        self.ledger.record(ctx, intent, "browser", payload, "responded", disclosure=disclosure)
        return {"operation": operation, "sent": intent.text, "target": "local_synthetic_receiver"}


class ExtensionBoundary:
    def __init__(self, app, token, origin):
        self.app = LocalBoundary(app, principals=(("test", token),), body_limit=16384)
        self.origin = origin.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        origins = [v for k, v in scope["headers"] if k == b"origin"]
        if origins != [self.origin]:
            return await JSONResponse({"error": "ORIGIN_DENIED"}, status_code=403)(
                scope, receive, send
            )

        async def cors(message):
            if message["type"] == "http.response.start":
                message["headers"] += [
                    (b"access-control-allow-origin", self.origin),
                    (b"vary", b"Origin"),
                ]
            await send(message)

        if scope["method"] == "OPTIONS":
            return await JSONResponse(
                {},
                headers={
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Access-Control-Allow-Methods": "POST",
                },
            )(scope, receive, cors)
        safe_scope = {
            **scope,
            "headers": [
                (k, v) for k, v in scope["headers"] if k not in {b"origin", b"sec-fetch-site"}
            ],
        }
        return await self.app(safe_scope, receive, cors)


def create_browser_app(bridge, token, *, origin):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(Denied)
    async def denied(request, exc):
        return JSONResponse({"error": "BROWSER_OPERATION_DENIED"}, status_code=403)

    @app.post("/prepare")
    async def prepare(request: Request):
        try:
            body = await request.json()
            if set(body) != {"text"}:
                raise Denied("SCHEMA")
            return bridge.prepare(body["text"])
        except (ValueError, TypeError):
            raise Denied("SCHEMA") from None

    @app.post("/send")
    async def submit(request: Request):
        try:
            body = await request.json()
            if set(body) != {"operation"}:
                raise Denied("SCHEMA")
            return bridge.send(body["operation"])
        except (ValueError, TypeError):
            raise Denied("SCHEMA") from None

    @app.post("/confirm")
    async def confirm(request: Request):
        try:
            body = await request.json()
            if set(body) != {"operation", "approve"}:
                raise Denied("SCHEMA")
            return bridge.confirm(body["operation"], body["approve"])
        except (ValueError, TypeError):
            raise Denied("SCHEMA") from None

    return ExtensionBoundary(app, token, origin)
