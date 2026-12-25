"""Bounded JSON value scanning. Never run a text substitution across JSON syntax."""

import json
from collections import Counter

from shield.labels import label_key
from shield.privacy import redact


def scan_json(text, terms=(), *, mapper=None, output=False):
    counts = Counter()
    nodes = 0
    controls = False

    def visit(value, depth=0):
        nonlocal nodes, controls
        nodes += 1
        if depth > 16 or nodes > 2048:
            raise ValueError("STRUCTURE_LIMIT")
        if isinstance(value, dict):
            result = {}
            for key, child in value.items():
                named = label_key(key)
                if named == 2 or (named and type(child) in {str, int, float}):
                    result[key] = "<REMOVED>"
                    if not (output and child == "<REMOVED>"):
                        counts["credential"] += 1
                else:
                    checked_key = redact(key, terms, output=output)
                    if checked_key.get("blocked") or checked_key["findings"]:
                        raise ValueError("SENSITIVE_KEY_UNSUPPORTED")
                    result[key] = visit(child, depth + 1)
            return result
        if isinstance(value, list):
            return [visit(child, depth + 1) for child in value]
        if isinstance(value, str):
            if not value.strip():
                return value
            scanned = redact(value, terms, mapper=mapper, output=output)
            if "blocked" in scanned:
                raise ValueError(scanned["blocked"])
            controls |= scanned["controls_removed"]
            counts.update({item["type"]: item["count"] for item in scanned["findings"]})
            return scanned["text"]
        if value is None or type(value) in {int, float, bool}:
            return value
        raise ValueError("STRUCTURE_UNSUPPORTED")

    try:
        result = visit(json.loads(text))
        sanitized = json.dumps(result, ensure_ascii=False, allow_nan=False)
    except (ValueError, RecursionError) as exc:
        allowed = {
            "STRUCTURE_LIMIT",
            "STRUCTURE_UNSUPPORTED",
            "SENSITIVE_KEY_UNSUPPORTED",
            "PRIVATE_KEY_BLOCK",
            "ENCODED_CONTENT_UNSUPPORTED",
            "MALFORMED_CREDENTIAL",
            "MULTILINE_CREDENTIAL_UNSUPPORTED",
            "RESERVED_MARKER_IN_INPUT",
        }
        return {"blocked": str(exc) if str(exc) in allowed else "STRUCTURE_INCOMPLETE"}
    return {
        "text": sanitized,
        "findings": [
            {
                "type": kind,
                "count": count,
                "action": "remove" if kind == "credential" else "replace",
            }
            for kind, count in counts.items()
        ],
        "line_count": 1,
        "controls_removed": controls,
    }
