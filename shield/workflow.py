import asyncio
import contextlib
import secrets
import time
from dataclasses import dataclass

from shield.audit import AUDIT_CONTEXT, Audit
from shield.config import Settings
from shield.contracts import APIError
from shield.diagnostics import Diagnostic
from shield.model import validate_result

RISK_NOTICE = (
    "仅检查受支持的文本规则；脱敏不等于匿名化。编码、隐语及未知敏感内容可能漏检。"
    "请核对预览。当前仅发送至本机模拟接收端；分析结果为模拟数据。"
)


@dataclass
class Entry:
    owner: str
    text: str
    task: str
    snapshot: str
    line_count: int
    expires: float
    findings: list
    state: str = "prepared"
    execution: asyncio.Task | None = None
    result: dict | None = None
    error: APIError | None = None
    started: bool = False
    delivery: str = "not_sent"


class Workflow:
    def __init__(self, settings: Settings, scanner, model, audit: Audit):
        self.settings, self.scanner, self.model, self.audit = settings, scanner, model, audit
        self.entries: dict[str, Entry] = {}
        self.lock = asyncio.Lock()
        self.preparing = 0
        self.running = 0

    def _prune(self):
        now = time.monotonic()
        for key, entry in list(self.entries.items()):
            if entry.state != "running" and entry.expires <= now:
                entry.text, entry.result = "", None
                del self.entries[key]

    def _entry(self, principal: str, analysis_id: str) -> Entry:
        self._prune()
        entry = self.entries.get(analysis_id)
        if entry is None or entry.owner != principal:
            raise APIError(404, "ANALYSIS_NOT_FOUND")
        return entry

    async def prepare(self, principal: str, raw: str, task: str) -> dict:
        async with self.lock:
            self._prune()
            if len(self.entries) + self.preparing >= self.settings.capacity or self.preparing >= 2:
                raise APIError(429, "PREPARE_CAPACITY")
            self.preparing += 1
        try:
            scanned = await self.scanner.scan(raw, self.settings.policy)
            # Request objects exist only for request duration; entries never retain raw.
            raw = ""
            if "blocked" in scanned:
                self.audit.write("prepare_blocked", decision="block", code=scanned["blocked"])
                return {
                    "status": "blocked",
                    "decision": "block",
                    "reason": scanned["blocked"],
                    "risk_notice": RISK_NOTICE,
                }
            async with self.lock:
                analysis_id = secrets.token_urlsafe(24)
                decision = (
                    "redact" if scanned["findings"] or scanned["controls_removed"] else "allow"
                )
                self.audit.write(
                    "prepared",
                    analysis_id,
                    decision=decision,
                    finding_count=sum(x["count"] for x in scanned["findings"]),
                )
                self.entries[analysis_id] = Entry(
                    owner=principal,
                    text=scanned["text"],
                    task=task,
                    snapshot=self.settings.snapshot,
                    line_count=scanned["line_count"],
                    expires=time.monotonic() + self.settings.preview_ttl,
                    findings=scanned["findings"],
                )
                return {
                    "analysis_id": analysis_id,
                    "status": "prepared",
                    "decision": decision,
                    "coverage": "supported_text",
                    "policy_version": self.settings.policy.version,
                    "findings": scanned["findings"],
                    "sanitized_preview": scanned["text"],
                    "controls_removed": scanned["controls_removed"],
                    "expires_in_seconds": self.settings.preview_ttl,
                    "risk_notice": RISK_NOTICE,
                    "target": "local_mock",
                    "confirmation_required": True,
                }
        finally:
            async with self.lock:
                self.preparing -= 1

    async def run(self, principal: str, analysis_id: str) -> dict:
        async with self.lock:
            entry = self._entry(principal, analysis_id)
            if entry.state == "completed":
                return entry.result
            if entry.state == "failed":
                raise entry.error
            if entry.state == "running":
                raise APIError(409, "ALREADY_RUNNING", "possibly_sent")
            if entry.state == "cancelled":
                raise APIError(409, "ANALYSIS_CANCELLED", entry.delivery)
            if entry.snapshot != self.settings.snapshot:
                raise APIError(409, "CONFIG_CHANGED")
            if self.running >= 1:
                raise APIError(429, "MODEL_BUSY")
            self.audit.write("run_started", analysis_id, state="running", delivery="not_sent")
            entry.state = "running"
            self.running += 1
            entry.execution = asyncio.create_task(self._execute(analysis_id, entry))
            # Retrieve unexpected exceptions even if the HTTP client disconnects.
            entry.execution.add_done_callback(
                lambda task: None if task.cancelled() else task.exception()
            )
            execution = entry.execution
        # A disconnected/retrying client must not create a second model generation.
        return await asyncio.shield(execution)

    async def _execute(self, analysis_id: str, entry: Entry) -> dict:
        try:
            entry.started = True
            if entry.state == "cancelled":
                raise asyncio.CancelledError

            def delivery(state):
                rank = {"not_sent": 0, "possibly_sent": 1, "responded": 2}
                entry.delivery = max((entry.delivery, state), key=rank.__getitem__)

            reply = await self.model.analyze(entry.text, entry.task, on_delivery=delivery)
            entry.delivery = "responded"
            report = await validate_result(reply, entry.line_count, self.scanner, self.settings)
            async with self.lock:
                if entry.state == "cancelled":
                    raise APIError(409, "ANALYSIS_CANCELLED", "possibly_sent")
                self.audit.write(
                    "run_completed", analysis_id, state="completed", delivery="responded"
                )
                entry.result = {
                    "analysis_id": analysis_id,
                    "status": "completed",
                    "report": report,
                    "security": {
                        "target": "local_mock",
                        "policy_version": self.settings.policy.version,
                        "findings": entry.findings,
                        "risk_notice": RISK_NOTICE,
                    },
                    "delivery": "responded",
                }
                entry.state = "completed"
                return entry.result
        except asyncio.CancelledError:
            entry.state = "cancelled"
            if entry.delivery == "not_sent":
                entry.delivery = "possibly_sent"
            raise APIError(409, "ANALYSIS_CANCELLED", entry.delivery) from None
        except Exception as exc:
            if not isinstance(exc, APIError):
                Diagnostic(self.settings.audit_path.parent / "diagnostic.jsonl").write(
                    exc, AUDIT_CONTEXT.get()[1]
                )
            error = (
                exc
                if isinstance(exc, APIError)
                else APIError(503, "ANALYSIS_FAILED", "possibly_sent")
            )
            async with self.lock:
                if entry.state != "cancelled":
                    entry.state, entry.error = "failed", error
                rank = {"not_sent": 0, "possibly_sent": 1, "responded": 2}
                entry.delivery = max((entry.delivery, error.delivery), key=rank.__getitem__)
                error.delivery = entry.delivery
                try:
                    self.audit.write(
                        "run_failed",
                        analysis_id,
                        state=entry.state,
                        code=error.code,
                        delivery=error.delivery,
                    )
                except APIError:
                    error = APIError(503, "AUDIT_UNAVAILABLE", error.delivery)
                    entry.error = error
            raise error from None
        finally:
            async with self.lock:
                entry.text = ""
                entry.execution = None
                entry.expires = time.monotonic() + self.settings.result_ttl
                self.running -= 1

    async def status(self, principal: str, analysis_id: str) -> dict:
        async with self.lock:
            entry = self._entry(principal, analysis_id)
            return {
                "analysis_id": analysis_id,
                "status": entry.state,
                "delivery": entry.delivery,
                "retry_allowed": False,
            }

    async def cancel(self, principal: str, analysis_id: str) -> dict:
        async with self.lock:
            entry = self._entry(principal, analysis_id)
            was_running = entry.state == "running"
            if was_running and entry.delivery == "not_sent":
                entry.delivery = "possibly_sent"
            entry.state, entry.text, entry.result = "cancelled", "", None
            entry.expires = time.monotonic() + self.settings.result_ttl
            if was_running and entry.execution and entry.started:
                entry.execution.cancel()
            self.audit.write("cancelled", analysis_id, state="cancelled", delivery=entry.delivery)
            return {"analysis_id": analysis_id, "status": "cancelled", "delivery": entry.delivery}

    async def sweep(self):
        while True:
            await asyncio.sleep(self.settings.sweep_interval)
            async with self.lock:
                self._prune()

    async def close(self):
        tasks = []
        for entry in self.entries.values():
            if entry.execution and not entry.execution.done():
                entry.state = "cancelled"
                if entry.started:
                    entry.execution.cancel()
                tasks.append(entry.execution)
            entry.text, entry.result = "", None
        for task in tasks:
            with contextlib.suppress(Exception, asyncio.CancelledError):
                await task
        self.entries.clear()
        await self.model.close()
