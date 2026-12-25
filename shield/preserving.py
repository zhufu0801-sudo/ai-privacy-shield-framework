"""Detection-only Unicode/encoding views with offsets into the untouched input.

JSON is edited at lexical value spans, never reserialized. Unsupported containers
fail closed. No detection view or normalized value is used as outbound content.
"""

import hashlib
import json
import re
import unicodedata
from collections import Counter, OrderedDict
from dataclasses import dataclass
from threading import Lock

from shield.labels import label_key
from shield.privacy import (
    ANSI,
    CONTROLS,
    MAX_LINE_BYTES,
    MAX_LINES,
    MAX_LOG_BYTES,
    MAX_SANITIZED_BYTES,
    PLACEHOLDER,
    redact,
)

# Only text whose first token can begin JSON is parsed as JSON. Plain text that
# merely starts with "[" or "{" (a "[urgent]" prompt, INI/TOML sections, Markdown
# links, templates) goes through the full plain-text detectors instead of being
# blocked whole. Truncated or broken JSON still fails closed.
_JSON_START = re.compile(
    r'\A\s*(?:\{\s*["}]|\[\s*(?:\]\s*\Z|[\[{"\-0-9]|(?:true|false|null)(?![A-Za-z0-9_.-])))'
)


def looks_like_json(text):
    return bool(_JSON_START.match(text))


# Trusted native-protocol callers may opt into this one bounded JSON profile.
# Plain text and ordinary callers retain the existing smaller input budgets.
STRUCTURED_JSON_LIMIT = 65536
STRUCTURED_JSON_SANITIZED_LIMIT = 98304
# 2026-12-13: the Codex desktop pilot sends full desktop requests (instructions, tools,
# history). One additional fixed profile; any other value is still refused.
STRUCTURED_JSON_DESKTOP_LIMIT = 1024 * 1024
STRUCTURED_JSON_LIMITS = frozenset({STRUCTURED_JSON_LIMIT, STRUCTURED_JSON_DESKTOP_LIMIT})
# 2026-12-24: one string of a request is checked up to 64 KiB. A trusted caller that checks
# whole documents (the file desk, the browser panel, the MCP proxy) may ask for this one
# larger limit, so that a document is never cut into pieces: anything that lies across a cut
# would be missed. Any other value is refused.
DOCUMENT_STRING_LIMIT = 1024 * 1024


POINTS = dict.fromkeys(
    [*range(0x2460, 0x249C), *range(0x24EB, 0x2500), *range(0x2776, 0x2794), *range(0x3251, 0x3260)]
    + [*range(0x32B1, 0x32C0)],
    " ",
)


@dataclass
class View:
    text: str
    offsets: list

    def original_span(self, start, end):
        spans = self.offsets[start:end]
        return min(a for a, _ in spans), max(b for _, b in spans)


def _normalize(units):
    groups = []
    for char, start, end in units:
        for part in unicodedata.normalize("NFKD", char):
            if groups and (
                unicodedata.combining(part)
                or unicodedata.normalize("NFC", groups[-1][0] + part)
                != unicodedata.normalize("NFC", groups[-1][0]) + part
            ):
                previous, a, b = groups.pop()
                groups.append((previous + part, min(start, a), max(end, b)))
            else:
                groups.append((part, start, end))
    return [(c, a, b) for group, a, b in groups for c in unicodedata.normalize("NFC", group)]


# 2026-12-22: text that itself holds JSON or source escapes ("\\u682a", "\\x3c", UTF-8 bytes
# as "\\xe6\\xa0\\xaa"), with any number of backslashes, is read like the characters it names.
# Bytes may be hexadecimal or, as git prints file names, octal (only \2xx and \3xx).
_BYTE_FORM = r"\\+(?:x[0-9a-fA-F]{2}|[23][0-7]{2})"
ESCAPED = re.compile(
    # Starting only at the first of several backslashes keeps the search linear.
    r"(?<!\\)(?:"
    r"\\+u\{(?P<brace>[0-9a-fA-F]{1,6})\}"
    r"|\\+U(?P<eight>[0-9a-fA-F]{8})"
    r"|\\+u(?P<high>[dD][89abAB][0-9a-fA-F]{2})\\+u(?P<low>[dD][c-fC-F][0-9a-fA-F]{2})"
    r"|\\+u(?P<four>[0-9a-fA-F]{4})"
    r"|(?P<bytes>(?:" + _BYTE_FORM + r")+))"
)
_BYTE = re.compile(r"\\+(?:x([0-9a-fA-F]{2})|([23][0-7]{2}))")


def _character(code):
    return "\ufffd" if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF else chr(code)


def _escaped_characters(match):
    """[(character, start, end)] named by one ESCAPED match, offsets in the same text."""
    start, end = match.span()
    if match["brace"] or match["eight"]:
        return [(_character(int(match["brace"] or match["eight"], 16)), start, end)]
    if match["high"]:
        high, low = int(match["high"], 16), int(match["low"], 16)
        return [(chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)), start, end)]
    if match["four"]:
        return [(_character(int(match["four"], 16)), start, end)]
    parts = [
        (int(m[1], 16) if m[1] else int(m[2], 8), start + m.start(), start + m.end())
        for m in _BYTE.finditer(match["bytes"])
    ]
    found, at = [], 0
    while at < len(parts):
        first = parts[at][0]
        width = 1 if first < 0xC2 else 2 if first < 0xE0 else 3 if first < 0xF0 else 4
        chunk = parts[at : at + width]
        try:
            char = bytes(value for value, _, _ in chunk).decode("utf-8", errors="strict")
        except UnicodeError:
            char, chunk = chr(first), parts[at : at + 1]
        found.append((char, chunk[0][1], chunk[-1][2]))
        at += len(chunk)
    return found


def unescaped_forms(text, *, layers=5):
    """The text itself, then with its escapes read layer by layer (final egress checks)."""
    forms = [text]
    for _ in range(layers):
        newer = ESCAPED.sub(
            lambda match: "".join(char for char, _, _ in _escaped_characters(match)), forms[-1]
        )
        if newer == forms[-1]:
            break
        forms.append(newer)
    return forms


def contains_needle(payload, needles):
    """True when any needle is in the outgoing bytes, also behind nested escapes.

    ASCII needles are expected in lower case and compared without regard to case.
    """
    for form in unescaped_forms(payload.decode("utf-8", errors="replace")):
        data = form.encode("utf-8", errors="replace")
        lowered = data.lower()
        if any(needle in (lowered if needle.isascii() else data) for needle in needles):
            return True
    return False


# ASCII text without escapes, controls or CR reads as it stands.
UNUSUAL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\\]|%[0-9A-Fa-f]{2}")


def detection_view(raw, *, read_escapes=True):
    if raw.isascii() and not UNUSUAL.search(raw):
        return View(raw, [(i, i + 1) for i in range(len(raw))])
    units = [(c, i, i + 1) for i, c in enumerate(raw)]
    for iteration in range(4):
        units = _normalize(units)
        text = "".join(c for c, _, _ in units)
        hidden = set()
        for match in ANSI.finditer(text):
            hidden.update(range(*match.span()))
        units = [
            (c.translate(str.maketrans("аеросху", "aepocxy")), a, b)
            for i, (c, a, b) in enumerate(units)
            if i not in hidden and not CONTROLS.fullmatch(c)
        ]
        # CRLF is one detection character but still covers both original characters.
        cleaned = []
        for c, a, b in units:
            if c == "\n" and cleaned and cleaned[-1][0] == "\r":
                _, start, _ = cleaned.pop()
                cleaned.append(("\n", start, b))
            else:
                cleaned.append((c, a, b))
        units = _normalize([("\n" if c == "\r" else c, a, b) for c, a, b in cleaned])
        text = "".join(c for c, _, _ in units)
        encoded = list(re.finditer(r"(?:%[0-9a-fA-F]{2})+", text))
        escapes = list(ESCAPED.finditer(text)) if read_escapes and "\\" in text else []
        if not encoded and not escapes:
            break
        if iteration == 3:
            raise ValueError("ENCODING_DEPTH")
        if escapes:
            decoded, cursor = [], 0
            for match in escapes:
                decoded.extend(units[cursor : match.start()])
                decoded.extend(
                    (char, min(a for _, a, _ in units[s:e]), max(b for _, _, b in units[s:e]))
                    for char, s, e in _escaped_characters(match)
                )
                cursor = match.end()
            decoded.extend(units[cursor:])
            units = decoded
            continue
        decoded, cursor = [], 0
        for match in encoded:
            decoded.extend(units[cursor : match.start()])
            data = bytes.fromhex(match.group().replace("%", ""))
            offset = 0
            while offset < len(data):
                first = data[offset]
                width = 1 if first < 128 else 2 if 194 <= first <= 223 else 3 if first <= 239 else 4
                chunk = data[offset : offset + width]
                try:
                    char = chunk.decode("utf-8", errors="strict")
                except UnicodeError:
                    char, width = "\ufffd", 1
                if len(char) != 1:
                    char, width = "\ufffd", 1
                selected = units[match.start() + offset * 3 : match.start() + (offset + width) * 3]
                decoded.append(
                    (char, min(a for _, a, _ in selected), max(b for _, _, b in selected))
                )
                offset += width
            cursor = match.end()
        decoded.extend(units[cursor:])
        units = decoded
    return View("".join(c for c, _, _ in units), [(a, b) for _, a, b in units])


# What stands before each line when a tool prints a file ("     7\t", "7\u2192", "7:|"), when a
# mail quotes ("> ") or a change is shown ("+|", and "+" or "-" below "@@ -1,7 +1,9 @@") is no
# part of the line: with it every line of a program looks like a row of two cells, and a table
# or a value on the line below its label is not seen.
NUMBERED = re.compile(r" {0,9}(\d{1,7})(?:\t|\u2192|:(?=\|))")
QUOTING = re.compile(r"(?:>[ ]?){1,9}")
CHANGED = re.compile(r"[+-](?=[|])")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", re.M)


def without_margins(view):
    """The view without what stands before each line; the offsets still fit the original."""
    text = view.text
    if not re.search(r"(?m)^(?: {0,9}\d{1,7}(?:\t|\u2192|:\|)|>|[+-]\|)", text) and (
        not HUNK.search(text)
    ):
        return view
    lines, start, hunk = [], 0, bool(HUNK.search(text))
    for line in text.split("\n"):
        numbered = NUMBERED.match(line)
        lines.append((start, line, numbered and int(numbered[1]), numbered))
        start += len(line) + 1
    drop = []
    margin = False  # the line before belongs to such a run
    for index, (start, line, number, numbered) in enumerate(lines):
        end = 0
        if numbered:
            before = lines[index - 1] if index else (0, "", None, None)
            after = lines[index + 1][2] if index + 1 < len(lines) else None
            if number == (before[2] or 0) + 1 and before[2] is not None:
                pass  # goes on as the line before
            else:
                # The first of a run. (Below a line of headings with tabs it is a column of
                # numbers: "No.\tName\tPrice" / "1\t...".)
                run = after == number + 1 or line.startswith("  ")
                margin = run and not (before[2] is None and "\t" in before[1])
            if margin:
                end = numbered.end()
        else:
            margin = False
            mark = QUOTING.match(line) or CHANGED.match(line)
            if mark:
                end = mark.end()
            elif hunk and line[:1] in {"+", "-"} and line[:3] not in {"+++", "---"}:
                end = 1
        if end:
            drop.append((start, start + end))
    if not drop:
        return view
    parts, offsets, cursor = [], [], 0
    for start, end in drop:
        parts.append(text[cursor:start])
        offsets.extend(view.offsets[cursor:start])
        cursor = end
    parts.append(text[cursor:])
    offsets.extend(view.offsets[cursor:])
    return View("".join(parts), offsets)


# Encoded content cannot be checked. (Only the word, or a name in a program, is no content:
# "base64 = require(...)", "data:image/png;base64," + data.)
ENCODED = re.compile(
    r"""(?i:base64\s*[:=]\s*["'`]?)(?=[A-Za-z0-9+/]*[0-9+/])[A-Za-z0-9+/]{12,}={0,2}(?![\w(.\[])"""
    r"""|(?i:base64\s*[:=]\s*["'`]?)[A-Za-z0-9+/]{10,}={1,2}(?![\w=])"""
    r"""|(?i:base64\s*[:=]\s*["'`]?)[A-Za-z]{32,}(?![\w(.\[])"""
    r"""|(?i:data:[^\s,]{0,128};base64,)[A-Za-z0-9+/]{12,}"""
)


def _merge(spans):
    merged = []
    for start, end, priority, kind in sorted(spans):
        if merged and start < merged[-1][1]:
            a, b, old_priority, old_kind = merged.pop()
            if old_priority <= priority:
                priority, kind = old_priority, old_kind
            merged.append((a, max(end, b), priority, kind))
        else:
            merged.append((start, end, priority, kind))
    return merged


class Remembered:
    """What the fixed rules found in a text (places and kinds, no text): the whole history of a
    conversation comes again with every request, and only what is new in it has to be read."""

    def __init__(self, most):
        self.most, self.found, self.lock = most, OrderedDict(), Lock()

    def get(self, key):
        with self.lock:
            if key in self.found:
                self.found.move_to_end(key)
            return self.found.get(key)

    def put(self, key, value):
        with self.lock:
            self.found[key] = value
            while len(self.found) > self.most:
                self.found.popitem(last=False)


REMEMBERED = Remembered(4096)


def _fixed_rules(raw, views, terms, string_limit):
    """-> the spans of redact() in the original text; ValueError if it refuses the text."""
    digest = hashlib.blake2b(raw.encode("utf-8", "surrogatepass"), digest_size=32).digest()
    key = digest, tuple(terms), string_limit
    known = REMEMBERED.get(key)
    if known is None:
        spans, blocked = [], None
        for view in views:
            found = []
            result = redact(view.text, terms, output=True, _spans=found, _limit=string_limit)
            if "blocked" in result:
                blocked = result["blocked"]
                break
            spans += [(*view.original_span(a, b), priority, kind) for a, b, priority, kind in found]
        known = blocked or tuple(spans)
        REMEMBERED.put(key, known)
    if isinstance(known, str):
        raise ValueError(known)
    return list(known)


def text_edits(raw, terms=(), *, mapper, output=False, detector=None, string_limit=None):
    if "\x00" in raw:
        raise ValueError("BINARY_CONTENT")
    # Both readings count: "\\u1234567" in C:\\Users\\u1234567 is a name, not an escape.
    views = [detection_view(raw)]
    if "\\" in raw:
        plain = detection_view(raw, read_escapes=False)
        if plain.text != views[0].text:
            views.append(plain)
    # Both readings count here too: a sign like \u2460 is a digit, and it is the number of a point
    # in a list, right before what stands there ("\u246013812345678").
    apart = raw.translate(POINTS)
    if apart != raw:
        views.append(detection_view(apart))
    views = [without_margins(view) for view in views]
    for view in views:
        if not output and PLACEHOLDER.search(view.text):
            raise ValueError("RESERVED_MARKER_IN_INPUT")
        if ENCODED.search(view.text):
            raise ValueError("ENCODING_UNSUPPORTED")
    views = [view for view in views if view.text.strip()]
    spans = _fixed_rules(raw, views, terms, string_limit)
    if detector is not None:
        for view in views:
            spans += [
                (*view.original_span(a, b), priority, kind)
                for a, b, priority, kind in detector(view.text)
            ]
    edits = []
    for start, end, _, kind in _merge(spans):
        value = raw[start:end]
        quoted = (
            kind in {"CREDENTIAL", "JP_IDENTITY", "USER_ID"}
            and value[:1] in {'"', "'"}
            and value[-1:] == value[:1]
        )
        # Map only original semantic values; credentials never reach the map.
        original = value[1:-1] if quoted else value
        replacement = "<REMOVED>" if kind == "CREDENTIAL" else mapper(kind, original)
        if quoted:
            replacement = value[0] + replacement + value[-1]
        edits.append((start, end, replacement, kind.lower()))
    return edits


def _json_string_offsets(text, start, end):
    """Map each decoded JSON scalar to its complete lexical escape(s)."""
    offsets, cursor = [], start + 1
    while cursor < end - 1:
        origin = cursor
        if text[cursor] != "\\":
            cursor += 1
        elif text[cursor + 1] != "u":
            cursor += 2
        else:
            code = int(text[cursor + 2 : cursor + 6], 16)
            cursor += 6
            if 0xD800 <= code <= 0xDBFF and text[cursor : cursor + 2] == "\\u":
                low = int(text[cursor + 2 : cursor + 6], 16)
                if 0xDC00 <= low <= 0xDFFF:
                    cursor += 6
        offsets.append((origin, cursor))
    return offsets


def _integer_session_paths(paths, structured_json_limit):
    """Validate trusted selectors; request content can never manufacture a selector."""
    if type(paths) is not tuple or len(paths) > 64:
        raise ValueError("INVALID_INTEGER_SESSION_SCHEMA_PATHS")
    if paths and structured_json_limit != STRUCTURED_JSON_LIMIT:
        raise ValueError("INVALID_INTEGER_SESSION_SCHEMA_PATHS")
    checked = set()
    for path in paths:
        if (
            type(path) is not tuple
            or not 3 <= len(path) <= 16
            or path[-3:] != ("parameters", "properties", "session_id")
            or any(
                not (
                    (type(part) is str and 1 <= len(part) <= 128)
                    or (type(part) is int and 0 <= part <= 2048)
                )
                for part in path
            )
            or path in checked
        ):
            raise ValueError("INVALID_INTEGER_SESSION_SCHEMA_PATHS")
        checked.add(path)
    return frozenset(checked)


def _json_edits(
    text,
    terms,
    mapper,
    output,
    detector,
    integer_session_schema_paths=(),
    value_detector=None,
    string_limit=None,
):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("STRUCTURE_INCOMPLETE")
            result[key] = value
        return result

    # Validate the whole document before applying any edits.
    document = json.loads(
        text, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError())
    )
    for path in integer_session_schema_paths:
        schema = document
        for part in path:
            if isinstance(schema, dict) and type(part) is str and part in schema:
                schema = schema[part]
            elif isinstance(schema, list) and type(part) is int and part < len(schema):
                schema = schema[part]
            else:
                raise ValueError("INVALID_INTEGER_SESSION_SCHEMA_PATHS")
        if (
            not isinstance(schema, dict)
            or set(schema) - {"type", "description"}
            or not isinstance(schema.get("type"), str)
            or schema["type"] not in {"integer", "number"}
            or ("description" in schema and not isinstance(schema["description"], str))
        ):
            raise ValueError("INVALID_INTEGER_SESSION_SCHEMA_PATHS")
    decoder = json.JSONDecoder()
    edits, nodes = [], 0
    used_schema_paths = set()

    def space(pos):
        while pos < len(text) and text[pos] in " \t\r\n":
            pos += 1
        return pos

    def visit(pos, depth=0, suppressed=False, path=()):
        nonlocal nodes
        nodes += 1
        if depth > 16 or nodes > 2048:
            raise ValueError("STRUCTURE_LIMIT")
        pos = space(pos)
        if text[pos] == "{":
            pos = space(pos + 1)
            while text[pos] != "}":
                key, end = decoder.raw_decode(text, pos)
                key_view = detection_view(key).text
                named = label_key(key_view)
                # A name that is not one of the plain ones counts for a text or a number only
                # ("nextPageToken" in a tool's schema has a description under it).
                scalar = text[space(space(end) + 1)] in '"-0123456789'
                secret = named == 2 or (named == 1 and scalar)
                child_path = path + (key,)
                if child_path in integer_session_schema_paths:
                    if suppressed:
                        raise ValueError("INVALID_INTEGER_SESSION_SCHEMA_PATHS")
                    secret = False
                    used_schema_paths.add(child_path)
                if not secret and text_edits(
                    key, terms, mapper=mapper, output=output, detector=detector
                ):
                    raise ValueError("SENSITIVE_KEY_UNSUPPORTED")
                child_start = space(space(end) + 1)
                child_end = visit(child_start, depth + 1, suppressed or secret, child_path)
                if secret and not suppressed:
                    child = text[child_start:child_end]
                    if not (output and child == '"<REMOVED>"'):
                        edits.append((child_start, child_end, '"<REMOVED>"', "credential"))
                pos = space(child_end)
                if text[pos] == ",":
                    pos = space(pos + 1)
            return pos + 1
        if text[pos] == "[":
            pos = space(pos + 1)
            index = 0
            while text[pos] != "]":
                pos = space(visit(pos, depth + 1, suppressed, path + (index,)))
                index += 1
                if text[pos] == ",":
                    pos = space(pos + 1)
            return pos + 1
        value, end = decoder.raw_decode(text, pos)
        if isinstance(value, str) and not suppressed:
            offsets = _json_string_offsets(text, pos, end)
            if len(offsets) != len(value):
                raise ValueError("STRUCTURE_INCOMPLETE")
            both = detector
            if value_detector is not None:

                def both(fragment):
                    first = detector(fragment) if detector is not None else []
                    return [*first, *value_detector(path, fragment)]

            for a, b, replacement, kind in text_edits(
                value,
                terms,
                mapper=mapper,
                output=output,
                detector=both,
                string_limit=string_limit,
            ):
                edits.append(
                    (
                        offsets[a][0],
                        offsets[b - 1][1],
                        json.dumps(replacement, ensure_ascii=False)[1:-1],
                        kind,
                    )
                )
        return end

    visit(0)
    if used_schema_paths != set(integer_session_schema_paths):
        raise ValueError("INVALID_INTEGER_SESSION_SCHEMA_PATHS")
    return edits


def scan_original(
    raw,
    terms=(),
    *,
    mapper,
    output=False,
    detector=None,
    structured_json_limit=None,
    integer_session_schema_paths=(),
    value_detector=None,  # (path, text) -> spans, for string values of JSON input only
    string_limit=None,  # None or DOCUMENT_STRING_LIMIT, with the 1 MiB JSON limit only
):
    try:
        if string_limit is not None and (
            type(string_limit) is not int
            or string_limit != DOCUMENT_STRING_LIMIT
            or structured_json_limit != STRUCTURED_JSON_DESKTOP_LIMIT
        ):
            raise ValueError("INVALID_STRUCTURED_JSON_LIMIT")
        if structured_json_limit is not None and (
            type(structured_json_limit) is not int
            or structured_json_limit not in STRUCTURED_JSON_LIMITS
            or output
        ):
            raise ValueError("INVALID_STRUCTURED_JSON_LIMIT")
        integer_session_schema_paths = _integer_session_paths(
            integer_session_schema_paths, structured_json_limit
        )
        input_limit = 65536 if output else (structured_json_limit or MAX_LOG_BYTES)
        sanitized_limit = (
            # 1.5x the input, as for the original 64 KiB limit (98304).
            max(STRUCTURED_JSON_SANITIZED_LIMIT, structured_json_limit * 3 // 2)
            if structured_json_limit is not None
            else MAX_SANITIZED_BYTES
        )
        if len(raw.encode("utf-8", errors="strict")) > input_limit:
            raise ValueError("CONTENT_LIMIT")
        if not raw.strip():
            raise ValueError("EMPTY_LOG")
        structured = looks_like_json(raw)
        if structured_json_limit is not None and not structured:
            raise ValueError("STRUCTURED_JSON_REQUIRED")
        if (
            not structured
            and not output
            and (
                raw.count("\n") + 1 > MAX_LINES
                or any(len(line.encode("utf-8")) > MAX_LINE_BYTES for line in raw.split("\n"))
            )
        ):
            raise ValueError("LOG_BUDGET_EXCEEDED")
        edits = (
            _json_edits(
                raw,
                terms,
                mapper,
                output,
                detector,
                integer_session_schema_paths,
                value_detector,
                string_limit,
            )
            if structured
            else text_edits(raw, terms, mapper=mapper, output=output, detector=detector)
        )
        parts, cursor, counts = [], 0, Counter()
        for start, end, replacement, kind in sorted(edits):
            parts.extend((raw[cursor:start], replacement))
            cursor = end
            counts[kind] += 1
        parts.append(raw[cursor:])
        sanitized = "".join(parts)
        if not output and len(sanitized.encode("utf-8")) > sanitized_limit:
            raise ValueError("SANITIZED_BUDGET_EXCEEDED")
        return {
            "text": sanitized,
            "findings": [
                {
                    "type": kind,
                    "count": count,
                    "action": "remove" if kind == "credential" else "replace",
                }
                for kind, count in sorted(counts.items())
            ],
            "line_count": raw.count("\n") + 1,
            "controls_removed": False,
        }
    except (ValueError, RecursionError, IndexError) as exc:
        allowed = {
            "ENCODING_DEPTH",
            "ENCODING_UNSUPPORTED",
            "RESERVED_MARKER_IN_INPUT",
            "BINARY_CONTENT",
            "EMPTY_LOG",
            "CONTENT_LIMIT",
            "INVALID_STRUCTURED_JSON_LIMIT",
            "INVALID_INTEGER_SESSION_SCHEMA_PATHS",
            "STRUCTURED_JSON_REQUIRED",
            "LOG_BUDGET_EXCEEDED",
            "SANITIZED_BUDGET_EXCEEDED",
            "PRIVATE_KEY_BLOCK",
            "MALFORMED_CREDENTIAL",
            "MULTILINE_CREDENTIAL_UNSUPPORTED",
            "STRUCTURE_LIMIT",
            "SENSITIVE_KEY_UNSUPPORTED",
        }
        return {"blocked": str(exc) if str(exc) in allowed else "STRUCTURE_INCOMPLETE"}
