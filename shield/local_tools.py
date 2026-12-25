"""Trusted local executor restricted to explicitly marked synthetic D: roots."""

import json
import secrets
from dataclasses import dataclass
from pathlib import Path

from shield.kernel import Denied, digest
from shield.structured import scan_json


@dataclass(frozen=True)
class Grant:
    id: str
    context: object
    tool: str
    arguments: str
    expires: float
    revision: str


class LocalTools:
    def __init__(self, kernel, project, root):
        self.kernel, self.project, self.root = kernel, project, Path(root).resolve()
        if (
            self.root.drive.lower() != "d:"
            or not (self.root / ".shield-synthetic-profile").is_file()
        ):
            raise Denied("SYNTHETIC_ROOT_REQUIRED")
        self.grants = {}

    def _path(self, name):
        path = (self.root / name).resolve()
        if not path.is_relative_to(self.root) or path == self.root or ":" in name:
            raise Denied("LOCAL_PATH_DENIED")
        if any(part.startswith(".") for part in path.relative_to(self.root).parts):
            raise Denied("LOCAL_PATH_DENIED")
        return path

    def approve(self, context, tool, arguments):
        self.kernel._check(context)
        if context.project != self.project or tool not in {"read_file", "write_file"}:
            raise Denied("LOCAL_TOOL_DENIED")
        expected = {"path", "content"} if tool == "write_file" else {"path"}
        if set(arguments) != expected or any(not isinstance(v, str) for v in arguments.values()):
            raise Denied("LOCAL_TOOL_SCHEMA")
        values = {k: self.kernel.mapping(context).restore(v) for k, v in arguments.items()}
        self._path(values["path"])
        raw = json.dumps(values, ensure_ascii=False)
        if len(raw.encode()) > 16384 or len(self.grants) >= 128:
            raise Denied("LOCAL_TOOL_BUDGET")
        grant = Grant(
            secrets.token_hex(16),
            context,
            tool,
            raw,
            self.kernel.clock() + 30,
            digest(str(self.kernel.authority.epoch) + self.kernel.policy.fingerprint),
        )
        self.grants[grant.id] = grant
        return grant

    def execute(self, context, grant):
        self.kernel._check(context)
        if (
            self.grants.pop(grant.id, None) is not grant
            or context is not grant.context
            or self.kernel.clock() >= grant.expires
            or digest(str(self.kernel.authority.epoch) + self.kernel.policy.fingerprint)
            != grant.revision
        ):
            raise Denied("LOCAL_GRANT_INVALID")
        values = json.loads(grant.arguments)
        path = self._path(values["path"])
        if grant.tool == "write_file":
            path.write_text(values["content"], encoding="utf-8")
            return {"written": True}
        if path.stat().st_size > 16384:
            raise Denied("LOCAL_FILE_BUDGET")
        # Read results must be classified before use by any model/egress adapter.
        return path.read_text(encoding="utf-8")

    def network_parameters(self, context, arguments):
        self.kernel._check(context)
        result = scan_json(
            json.dumps(arguments), output=True, mapper=self.kernel.mapping(context).encode
        )
        if "blocked" in result:
            raise Denied("NETWORK_ARGUMENT_CHECK_FAILED")
        return json.loads(result["text"])
