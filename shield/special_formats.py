"""Versioned specialized extraction; original complex files are never approved."""

import json
import math
import re

from shield.files import FileInspection, inspect_file, localname, zip_xml
from shield.kernel import Denied
from shield.privacy import redact

VERSION = "special-formats-1"


def inspect_special(name, data):
    suffix = name.rsplit(".", 1)[-1].lower()
    if suffix not in {"docx", "pptx", "dwg", "step", "stp", "doc", "ppt", "wav", "mp3"}:
        return inspect_file(name, data)
    if suffix not in {"docx", "pptx"}:
        reason = (
            "audio-transcription-pending-no-model"
            if suffix in {"wav", "mp3"}
            else "no-reliable-parser"
        )
        return FileInspection("", False, reason, VERSION)
    try:
        parts = zip_xml(data)
        prefix = "word/" if suffix == "docx" else "ppt/"
        text = "\n".join(
            node.text or ""
            for path, root in parts.items()
            if path.startswith(prefix)
            for node in root.iter()
            if localname(node) in {"t", "instrText"}
        )
        if len(text.encode()) > 16384:
            raise Denied("OFFICE_TEXT_LIMIT")
        # Text extraction cannot establish coverage of hidden objects, drawing text or revisions.
        return FileInspection(
            text, False, "office-text-only; hidden/visual coverage unverified", VERSION
        )
    except Exception:
        return FileInspection("", False, "office-parse-failed", VERSION)


def transcript(segments):
    if not isinstance(segments, list) or not 1 <= len(segments) <= 100:
        raise Denied("TRANSCRIPT_BUDGET")
    result, previous = [], -1
    for item in segments:
        if (
            not isinstance(item, dict)
            or set(item) != {"speaker", "start", "text"}
            or not re.fullmatch(r"person[0-9]{1,3}", item["speaker"])
            or type(item["start"]) not in {int, float}
            or not math.isfinite(item["start"])
            or item["start"] < previous
        ):
            raise Denied("TRANSCRIPT_SCHEMA")
        scan = redact(item["text"])
        if "blocked" in scan:
            raise Denied("TRANSCRIPT_CHECK_FAILED")
        result.append({**item, "text": scan["text"]})
        previous = item["start"]
    if len(json.dumps(result).encode()) > 16384:
        raise Denied("TRANSCRIPT_BUDGET")
    return result
