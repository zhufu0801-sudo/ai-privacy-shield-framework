"""Opt-in, one-response tool restoration for isolated synthetic file clients.

Trusted control code approves exact calls. No HTTP approval endpoint, client hook,
command execution or network operation is installed by this module.
"""

import json
import re
import stat
from collections import Counter
from pathlib import Path

from shield.claude_profile import NATIVE_FIELDS, NETWORK_TOOLS, tool_input
from shield.kernel import Denied, digest, identifier
from shield.preserving import detection_view, scan_original
from shield.privacy import PLACEHOLDER

LOCAL_TOOLS = {"read_file", "write_file", "Read", "Write", "Edit"}
RESTORABLE = {
    "EMAIL",
    "PHONE",
    "CN_ID",
    "BANK_CARD",
    "USER_ID",
    "JP_IDENTITY",
    "USER_PATH",
    "HOST",
    "IP",
    "TERM",
    "ASSET",
}
# Ordinary key/log labels are not URI schemes. Check only explicit location forms.
NETWORK = re.compile(
    r"(?i)(?:(?<![a-z0-9+._-])"
    r"(?:https?|ftps?|sftp|wss?|file|mailto|ssh|smb|nfs)\s*:|//|\\\\|www\.)"
)


def fingerprint(value):
    return digest(json.dumps(value, sort_keys=True, ensure_ascii=False))


def has_pending_markers(value):
    """Check all argument keys/values, including normalized or encoded markers."""
    if isinstance(value, dict):
        return any(has_pending_markers(k) or has_pending_markers(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_pending_markers(item) for item in value)
    if isinstance(value, str):
        try:
            return "<PS:" in detection_view(value).text
        except ValueError:
            raise Denied("LOCAL_MAPPING_UNAVAILABLE") from None
    return False


class ClientToolRestore:
    def __init__(self, kernel, project, root):
        self.kernel, self.project = kernel, identifier(project)
        self.root = Path(root).absolute()
        self.pending_calls, self.grants = {}, {}
        if (
            self.root.drive.lower() != "d:"
            or not (self.root / ".shield-synthetic-profile").is_file()
        ):
            raise Denied("SYNTHETIC_ROOT_REQUIRED")
        self.root_identity = (self.root.stat().st_dev, self.root.stat().st_ino)
        self._root_check()

    def _root_check(self):
        for path in (self.root, *self.root.parents, self.root / ".shield-synthetic-profile"):
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise Denied("LOCAL_PATH_DENIED")
        info = self.root.stat()
        if (info.st_dev, info.st_ino) != self.root_identity:
            raise Denied("LOCAL_PATH_DENIED")

    def _path(self, name):
        self._root_check()
        relative = Path(name)
        if (
            not name
            or relative.is_absolute()
            or relative.drive
            or re.search(r'[<>:"|?*\x00-\x1f]', name)
            or any(p.startswith(".") or p != p.rstrip(" .") for p in relative.parts)
            or any(
                re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", p)
                for p in relative.parts
            )
            or relative.suffix.lower() not in {".txt", ".md", ".json", ".csv"}
        ):
            raise Denied("LOCAL_PATH_DENIED")
        path = self.root / relative
        for part in (path, *path.parents):
            if part == self.root:
                break
            if part.exists() or part.is_symlink():
                info = part.lstat()
                if (
                    stat.S_ISLNK(info.st_mode)
                    or getattr(info, "st_file_attributes", 0) & 0x400
                    or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)
                ):
                    raise Denied("LOCAL_PATH_DENIED")
        if not path.resolve().is_relative_to(self.root) or path.is_dir():
            raise Denied("LOCAL_PATH_DENIED")
        return str(path.resolve())

    def _check(self, context):
        self.kernel._check(context)
        if context.project != self.project:
            raise Denied("LOCAL_TOOL_DENIED")
        for key, item in list(self.pending_calls.items()):
            if item["expires"] <= self.kernel.clock():
                self.pending_calls.pop(key, None)
                self.grants.pop(key, None)

    def _values(self, context, block):
        # Server-side code execution is not the trusted local file client.
        if "caller" in block and block["caller"] != {"type": "direct"}:
            raise Denied("LOCAL_TOOL_CALLER_DENIED")
        tool, args = block["name"], block["input"]
        native = tool in NATIVE_FIELDS
        if native:
            tool_input(tool, args)
        else:
            expected = {"path", "content"} if tool == "write_file" else {"path"}
            if set(args) != expected or any(not isinstance(v, str) for v in args.values()):
                raise Denied("LOCAL_TOOL_SCHEMA")
        if len(json.dumps(args).encode()) > 16384:
            raise Denied("LOCAL_TOOL_BUDGET")
        mapping = self.kernel.mapping(context)
        mapping._check()
        values = {}
        for field, text in args.items():
            if not isinstance(text, str):
                values[field] = text
                continue
            if "<PS:" in PLACEHOLDER.sub("", detection_view(text).text):
                raise Denied("LOCAL_MAPPING_UNAVAILABLE")
            markers = [m.group() for m in PLACEHOLDER.finditer(text) if m.group() != "<REMOVED>"]
            if markers and NETWORK.search(detection_view(PLACEHOLDER.sub("", text)).text):
                raise Denied("NETWORK_RESTORE_DENIED")
            for marker in markers:
                if marker.split(":")[2] not in RESTORABLE or marker not in mapping.values:
                    raise Denied("LOCAL_MAPPING_UNAVAILABLE")
                if NETWORK.search(detection_view(mapping.values[marker]).text):
                    raise Denied("NETWORK_RESTORE_DENIED")
            restored = mapping.restore(text)
            if "<PS:" in detection_view(restored).text:
                raise Denied("LOCAL_MAPPING_UNAVAILABLE")
            # A noncredential mapping must not smuggle an embedded credential into a file.
            checked = (
                scan_original(restored, output=True, mapper=lambda kind, value: value)
                if restored.strip()
                else {"text": restored}
            )
            if checked.get("blocked"):
                raise Denied("LOCAL_RESTORED_CONTENT_UNCHECKED")
            values[field] = checked["text"]
        path_field = "file_path" if native else "path"
        name = values[path_field]
        if native and Path(name).is_absolute():
            # Native Claude tools use absolute paths. Convert only an exact child of
            # the already bound D-drive synthetic root, then apply every old check.
            if name.startswith(("//", "\\\\")) or Path(name).drive.lower() != "d:":
                raise Denied("LOCAL_PATH_DENIED")
            try:
                name = str(Path(name).relative_to(self.root))
            except ValueError:
                raise Denied("LOCAL_PATH_DENIED") from None
        values[path_field] = self._path(name)
        return values

    def pending(self, context, operation):
        self._check(context)
        return [
            json.loads(json.dumps(item["block"]))
            for key, item in self.pending_calls.items()
            if key[:2] == (context.id, operation)
        ]

    def _confirmation_state(self, context, operation, tool_id):
        self._check(context)
        key = context.id, identifier(operation), identifier(tool_id)
        item = self.pending_calls.get(key)
        if item is None:
            raise Denied("LOCAL_TOOL_NOT_PENDING")
        values = self._values(context, item["block"])
        binding = fingerprint(
            {
                "context": context.id,
                "operation": operation,
                "tool_id": tool_id,
                "arguments": fingerprint(item["block"]),
                "restored": fingerprint(values),
                "snapshot": self.kernel.snapshot(context),
                "namespace": self.kernel.mapping(context).namespace,
                "expires": item["expires"],
            }
        )
        return item, values, binding

    def confirmation(self, context, operation, tool_id):
        """Prepare a metadata-only UI notice after checking the exact pending call."""
        item, values, binding = self._confirmation_state(context, operation, tool_id)
        block = item["block"]
        field = "file_path" if block["name"] in NATIVE_FIELDS else "path"
        counts = Counter()
        originals = {}
        mapping = self.kernel.mapping(context)
        for value in block["input"].values():
            if isinstance(value, str):
                for marker in PLACEHOLDER.finditer(value):
                    key = marker.group()
                    if key == "<REMOVED>":
                        continue
                    kind = key.split(":")[2]
                    counts[kind] += 1
                    original = mapping.values.get(key)
                    if original:
                        originals.setdefault(original, kind)
        target = values[field]
        if originals:
            # A value restored in content can also occur literally in the path.
            # Replace longest originals once, without scanning generated labels.
            pattern = "|".join(
                re.escape(value) for value in sorted(originals, key=len, reverse=True)
            )
            target = re.sub(pattern, lambda match: "[" + originals[match.group()] + "]", target)
        scanned = scan_original(target, output=True, mapper=lambda kind, original: "[" + kind + "]")
        if scanned.get("blocked"):
            raise Denied("LOCAL_TOOL_TARGET_NOT_DISPLAYABLE")
        summary = {
            "kind": "tool_restore",
            "operation": operation,
            "tool_id": tool_id,
            "tool": block["name"],
            "target": scanned["text"],
            "placeholders": [
                {"type": kind, "count": count} for kind, count in sorted(counts.items())
            ],
            "count": sum(counts.values()),
        }
        from shield.confirmation_ui import tool_confirmation_message

        try:
            tool_confirmation_message(summary)
        except (ValueError, TypeError, KeyError):
            raise Denied("LOCAL_TOOL_TARGET_NOT_DISPLAYABLE") from None
        # Raw-call snapshot taken before the human decides; any later edit is a change,
        # detected before the restore path re-validates the (possibly new) arguments.
        item["confirmation"] = {"binding": binding, "arguments": fingerprint(block)}
        return {"summary": summary, "binding": binding}

    def validate_confirmation(self, context, operation, tool_id, binding):
        self._check(context)
        key = context.id, identifier(operation), identifier(tool_id)
        item = self.pending_calls.get(key)
        if item is None:
            raise Denied("LOCAL_TOOL_NOT_PENDING")
        ticket = item.get("confirmation")
        try:
            unchanged = (
                isinstance(binding, str)
                and isinstance(ticket, dict)
                and binding == ticket["binding"]
                and fingerprint(item["block"]) == ticket["arguments"]
            )
        except (TypeError, ValueError, KeyError):
            unchanged = False
        if not unchanged:
            raise Denied("LOCAL_TOOL_CONFIRMATION_CHANGED")
        _, _, current = self._confirmation_state(context, operation, tool_id)
        if binding != current:
            raise Denied("LOCAL_TOOL_CONFIRMATION_CHANGED")

    def cancel(self, context, operation):
        """Drop every pending call and grant of one rejected operation, nothing else."""
        self.kernel._check(context)
        target = context.id, identifier(operation)
        for store in (self.pending_calls, self.grants):
            for key in [key for key in store if key[:2] == target]:
                store.pop(key, None)

    def has_valid_approval(self, context, operation, tool_id):
        """Skip a duplicate prompt only while the exact existing grant is valid."""
        self._check(context)
        key = context.id, identifier(operation), identifier(tool_id)
        item, grant = self.pending_calls.get(key), self.grants.get(key)
        if item is None or grant is None:
            return False
        values = self._values(context, item["block"])
        return (
            grant["expires"] > self.kernel.clock()
            and grant["arguments"] == fingerprint(item["block"])
            and grant["restored"] == fingerprint(values)
            and grant["snapshot"] == self.kernel.snapshot(context)
            and grant["namespace"] == self.kernel.mapping(context).namespace
        )

    def approve(self, context, operation, tool_id):
        self._check(context)
        key = context.id, operation, tool_id
        item = self.pending_calls.get(key)
        if not item:
            raise Denied("LOCAL_TOOL_NOT_PENDING")
        values = self._values(context, item["block"])
        self.grants[key] = {
            "arguments": fingerprint(item["block"]),
            "restored": fingerprint(values),
            "snapshot": self.kernel.snapshot(context),
            "namespace": self.kernel.mapping(context).namespace,
            "expires": self.kernel.clock() + 30,
        }

    def transaction(self, context, operation):
        self._check(context)
        return RestoreTransaction(self, context, operation)


class RestoreTransaction:
    def __init__(self, owner, context, operation):
        self.owner, self.context, self.operation = owner, context, operation
        self.claims = {}

    def restore(self, block):
        if block["name"] in NETWORK_TOOLS:
            return block["input"]  # Explicit network tools keep markers, never originals.
        if block["name"] not in LOCAL_TOOLS:
            if has_pending_markers(block["input"]):
                raise Denied("TOOL_RESTORE_NOT_SUPPORTED")
            return block["input"]  # Network and command arguments NEVER restore.
        owner, context = self.owner, self.context
        owner._check(context)
        identifier(block["id"])
        key = context.id, self.operation, block["id"]
        if key in self.claims:
            raise Denied("DUPLICATE_TOOL_CALL")
        values = owner._values(context, block)
        if len(owner.pending_calls) >= 128 and key not in owner.pending_calls:
            raise Denied("LOCAL_TOOL_BUDGET")
        existing = owner.pending_calls.get(key)
        if existing and fingerprint(existing["block"]) != fingerprint(block):
            owner.grants.pop(key, None)
            raise Denied("LOCAL_TOOL_ARGUMENTS_CHANGED")
        owner.pending_calls.setdefault(
            key,
            {
                "block": json.loads(json.dumps(block)),
                "expires": owner.kernel.clock() + 60,
            },
        )
        grant = owner.grants.get(key)
        if not grant:
            raise Denied("TOOL_RESTORE_APPROVAL_REQUIRED")
        if (
            grant["expires"] <= owner.kernel.clock()
            or grant["arguments"] != fingerprint(block)
            or grant["restored"] != fingerprint(values)
            or grant["snapshot"] != owner.kernel.snapshot(context)
            or grant["namespace"] != owner.kernel.mapping(context).namespace
        ):
            raise Denied("LOCAL_TOOL_APPROVAL_INVALID")
        self.claims[key] = grant
        return values

    def commit(self):
        self.owner._check(self.context)
        for key, grant in self.claims.items():
            if self.owner.grants.get(key) is not grant:
                raise Denied("LOCAL_TOOL_APPROVAL_INVALID")
        for key in self.claims:
            self.owner.grants.pop(key)
            self.owner.pending_calls.pop(key, None)
