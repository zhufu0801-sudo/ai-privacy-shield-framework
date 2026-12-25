import json
import re
import time
from contextvars import ContextVar
from pathlib import Path

from shield.contracts import APIError

AUDIT_CONTEXT = ContextVar("audit_context", default=("service", "0" * 24))
ENUMS = {
    "decision": {"allow", "redact", "block", "confirm"},
    "delivery": {"not_sent", "possibly_sent", "responded"},
    "state": {"prepared", "running", "completed", "failed", "cancelled"},
    "code": set(
        """ANALYSIS_CANCELLED ANALYSIS_FAILED ANALYSIS_NOT_FOUND AUDIT_UNAVAILABLE
        CONFIG_CHANGED MODEL_BUSY PREPARE_CAPACITY ALREADY_RUNNING SCAN_FAILED SCAN_TIMEOUT
        MOCK_UNAVAILABLE UPSTREAM_CONTENT_TYPE UPSTREAM_ENCODING UPSTREAM_INVALID_JSON
        UPSTREAM_IO_ERROR UPSTREAM_STATUS UPSTREAM_TIMEOUT UPSTREAM_TOO_LARGE
        RESULT_EVIDENCE_INVALID RESULT_SCAN_FAILED RESULT_SCHEMA_INVALID RESULT_SENSITIVE_DATA
        RESULT_UNSAFE_TEXT BINARY_CONTENT EMPTY_LOG ENCODED_CONTENT_UNSUPPORTED INVALID_UNICODE
        LOG_BUDGET_EXCEEDED LOG_TOO_LARGE MALFORMED_CREDENTIAL MULTILINE_CREDENTIAL_UNSUPPORTED
        PRIVATE_KEY_BLOCK RESERVED_MARKER_IN_INPUT SANITIZED_BUDGET_EXCEEDED""".split()
    ),
}
EVENTS = {
    "test",
    "service_started",
    "prepare_blocked",
    "prepared",
    "run_started",
    "run_completed",
    "run_failed",
    "cancelled",
}


class Audit:
    """Metadata only; rotation bounds retained bytes. No text, tokens, hashes of raw logs."""

    def __init__(self, path: Path, limit=1048576):
        self.path = path
        self.limit = limit

    def write(self, event: str, analysis_id: str | None = None, **metadata):
        if set(metadata) - {"decision", "code", "delivery", "finding_count", "state"}:
            raise ValueError("Audit field not allowlisted")
        if event not in EVENTS:
            raise ValueError("Audit event not allowlisted")
        if analysis_id is not None and not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", analysis_id):
            raise ValueError("Invalid analysis identifier")
        for key, value in metadata.items():
            if key in ENUMS and value not in ENUMS[key]:
                raise ValueError("Audit value not allowlisted")
            if key == "finding_count" and (type(value) is not int or not 0 <= value <= 65536):
                raise ValueError("Invalid count")
        actor, request_id = AUDIT_CONTEXT.get()
        record = {
            "time": round(time.time(), 3),
            "event": event,
            "analysis_id": analysis_id,
            "actor": actor,
            "request_id": request_id,
            **metadata,
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and self.path.stat().st_size >= self.limit:
                older = self.path.with_suffix(".jsonl.2")
                previous = self.path.with_suffix(".jsonl.1")
                if previous.exists():
                    previous.replace(older)
                self.path.replace(previous)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=True) + "\n")
                handle.flush()
        except OSError:
            raise APIError(503, "AUDIT_UNAVAILABLE") from None
