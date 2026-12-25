"""Bounded local diagnostics; exception messages and locals are never serialized."""

import json
import re
from pathlib import Path


class Diagnostic:
    def __init__(self, path: Path):
        self.path = path

    def write(self, exc: Exception, request_id: str):
        name = type(exc).__name__
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name):
            name = "Exception"
        location = "unknown"
        tb = exc.__traceback__
        while tb:
            filename = Path(tb.tb_frame.f_code.co_filename).name
            if re.fullmatch(r"[a-z_]+\.py", filename):
                location = f"{filename}:{tb.tb_lineno}"
            tb = tb.tb_next
        record = {
            "exception": name,
            "location": location,
            "request_id": request_id if re.fullmatch(r"[0-9a-f]{24}", request_id) else "0" * 24,
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and self.path.stat().st_size > 262144:
                self.path.replace(self.path.with_suffix(".previous"))
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")
        except OSError:
            pass  # Diagnostics are best effort; the affected operation remains rejected.
