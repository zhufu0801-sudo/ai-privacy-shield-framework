import asyncio
import contextlib
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException

from shield.audit import Audit
from shield.config import Settings
from shield.contracts import APIError, PrepareRequest
from shield.diagnostics import Diagnostic
from shield.model import MockHTTPAdapter
from shield.scanner import Scanner
from shield.security import LocalBoundary, error_response
from shield.workflow import Workflow


def create_gateway(settings: Settings, *, model=None, scanner=None, audit=None):
    diagnostic = Diagnostic(settings.audit_path.parent / "diagnostic.jsonl")
    workflow = Workflow(
        settings,
        scanner or Scanner(settings.scan_timeout),
        model or MockHTTPAdapter(settings),
        audit or Audit(settings.audit_path),
    )

    @asynccontextmanager
    async def lifespan(app):
        workflow.audit.write("service_started")
        sweeper = asyncio.create_task(workflow.sweep())
        yield
        sweeper.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await sweeper
        await workflow.close()

    app = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.workflow = workflow
    app.add_middleware(
        LocalBoundary,
        principals=settings.principals,
        body_limit=settings.body_limit,
        diagnostic=diagnostic,
    )

    @app.exception_handler(APIError)
    async def api_error(request, exc):
        return error_response(exc, request.state.request_id)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        return error_response(APIError(422, "INVALID_REQUEST"), request.state.request_id)

    @app.exception_handler(HTTPException)
    async def http_error(request, exc):
        return error_response(
            APIError(exc.status_code, "ROUTE_OR_METHOD_NOT_ALLOWED"), request.state.request_id
        )

    @app.exception_handler(Exception)
    async def unexpected(request, exc):
        diagnostic.write(exc, request.state.request_id)
        return error_response(APIError(503, "SERVICE_ERROR"), request.state.request_id)

    @app.get("/health/live")
    async def live():
        return {"status": "alive", "mode": "mock_only"}

    @app.get("/health/ready")
    async def ready():
        await workflow.model.ready()
        return {"status": "ready", "mode": "mock_only"}

    @app.post("/v1/log-analyses/prepare")
    async def prepare(payload: PrepareRequest, request: Request):
        return await workflow.prepare(request.state.principal, payload.log_text, payload.task)

    @app.post("/v1/log-analyses/{analysis_id}/run")
    async def run(analysis_id: str, request: Request):
        return await workflow.run(request.state.principal, analysis_id)

    @app.get("/v1/log-analyses/{analysis_id}")
    async def status(analysis_id: str, request: Request):
        return await workflow.status(request.state.principal, analysis_id)

    @app.delete("/v1/log-analyses/{analysis_id}")
    async def cancel(analysis_id: str, request: Request):
        return await workflow.cancel(request.state.principal, analysis_id)

    return app
