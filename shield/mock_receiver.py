import asyncio
import hashlib
import json
from collections import deque

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.responses import Response, StreamingResponse

from shield.config import Settings
from shield.contracts import APIError, MockRequest
from shield.security import LocalBoundary, error_response

FAULTS = (
    "none",
    "delay",
    "http500",
    "redirect",
    "invalid_json",
    "invalid_schema",
    "invalid_evidence",
    "secret_output",
    "unsafe_text",
    "oversized",
    "compressed",
)


def create_mock(settings: Settings, *, capture=False, fault="none", delay=2.0):
    if fault not in FAULTS:
        raise ValueError("Invalid mock fault")
    app = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(
        LocalBoundary,
        principals=(("model", settings.mock_token), ("admin", settings.mock_admin_token)),
    )
    app.state.calls = 0
    app.state.records = deque(maxlen=8)
    app.state.received = asyncio.Event()

    @app.exception_handler(APIError)
    async def api_error(request, exc):
        return error_response(exc, request.state.request_id)

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return error_response(APIError(422, "INVALID_MOCK_REQUEST"), request.state.request_id)

    @app.get("/health/live")
    async def live():
        return {"status": "alive", "mode": "mock_only"}

    @app.get("/health/ready")
    async def ready():
        return {"status": "ready", "mode": "mock_only"}

    @app.get("/admin/observations")
    async def observations(request: Request):
        if request.state.principal != "admin":
            raise APIError(403, "ADMIN_REQUIRED")
        return {
            "calls": app.state.calls,
            "capture_enabled": capture,
            "records": list(app.state.records),
        }

    @app.post("/api/chat")
    async def chat(payload: MockRequest, request: Request):
        if request.state.principal != "model":
            raise APIError(403, "MODEL_CREDENTIAL_REQUIRED")
        if [m.role for m in payload.messages] != ["system", "user"]:
            raise APIError(422, "MOCK_MESSAGE_ORDER")
        try:
            document = json.loads(payload.messages[1].content)
            if set(document) != {"task", "log_lines"}:
                raise ValueError
            lines = document["log_lines"]
            if document["task"] not in ("diagnose_error", "summarize_incident"):
                raise ValueError
            if not isinstance(lines, list) or not 1 <= len(lines) <= 500:
                raise ValueError
            for index, line in enumerate(lines, 1):
                if set(line) != {"line", "text"} or line["line"] != index:
                    raise ValueError
                if not isinstance(line["text"], str):
                    raise ValueError
        except (ValueError, TypeError, KeyError):
            raise APIError(422, "MOCK_DOCUMENT_INVALID") from None
        app.state.calls += 1
        serialized = payload.model_dump_json()
        record = {
            "sequence": app.state.calls,
            "sanitized_request_sha256": hashlib.sha256(serialized.encode()).hexdigest(),
            "line_count": len(lines),
            "task": document["task"],
        }
        if capture:
            record["request"] = payload.model_dump()
        app.state.records.append(record)
        app.state.received.set()
        if fault == "delay":
            await asyncio.sleep(delay)
        if fault == "http500":
            return Response("SYNTHETIC_UPSTREAM_PRIVATE_ERROR", status_code=500)
        if fault == "redirect":
            return Response(status_code=307, headers={"Location": "http://127.0.0.1:1/leak"})
        if fault == "invalid_json":
            return Response("not-json SYNTHETIC_PRIVATE_BODY", media_type="application/json")
        if fault == "compressed":
            return Response(
                b"invalid", headers={"Content-Encoding": "gzip"}, media_type="application/json"
            )
        if fault == "oversized":

            async def chunks():
                for _ in range(80):
                    yield b"X" * 4096

            return StreamingResponse(chunks(), media_type="application/json")
        evidence = [
            line["line"]
            for line in lines
            if any(word in line["text"].lower() for word in ("error", "exception", "timeout"))
        ]
        evidence = evidence[:5] or [1]
        report = {
            "summary": "模拟分析完成；此结果仅验证数据流，不代表真实模型诊断。",
            "possible_causes": [
                {"description": "日志中存在待排查的异常记录。", "evidence_lines": evidence}
            ],
            "next_checks": ["核对异常前后的时间和调用顺序。", "在原系统中确认服务与依赖状态。"],
            "missing_information": ["需要真实模型适配和诊断质量评测。"],
        }
        if fault == "invalid_schema":
            report = {"unexpected": "SYNTHETIC_PRIVATE_BODY"}
        elif fault == "invalid_evidence":
            report["possible_causes"][0]["evidence_lines"] = [len(lines) + 1]
        elif fault == "secret_output":
            report["summary"] = "password=synthetic-output-canary-123"
        elif fault == "unsafe_text":
            report["summary"] = "\x1b[2Junsafe terminal command"
        return {
            "message": {"role": "assistant", "content": json.dumps(report, ensure_ascii=False)},
            "done": True,
        }

    return app
