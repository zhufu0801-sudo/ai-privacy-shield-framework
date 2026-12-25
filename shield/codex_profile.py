"""Observed Codex Responses subset; unknown paths fail closed in one batch.

No authorization, history storage, tool execution, or tool restoration is provided.
Request text remains in the original JSON bytes for the shared Kernel scanner.
"""

import copy
import json
import math
import re

from shield.kernel import Denied
from shield.preserving import scan_original
from shield.tool_restore import has_pending_markers

_MISSING = object()
STR = ("scalar", "string")
INT = ("scalar", "integer")
NUM = ("scalar", "number")
BOOL = ("scalar", "boolean")
NULL = ("scalar", "null")
EMPTY_ARRAY = ("empty_array",)
EMPTY_OBJECT = ("object", {}, set())
ID = ("identifier",)
OBSERVED_PLUS_FLAGS = frozenset({"S3+", "V2+", "V4+", "CBRN-B1+", "IMG-V2+", "IMG-V4+"})


def obj(fields, required=()):
    return ("object", fields, set(required))


def arr(item):
    return ("array", item)


def enum(*values):
    return ("enum", values)


def optional(value):
    return ("nullable", value)


def kind(value):
    if value is _MISSING:
        return "missing"
    if value is None:
        return "null"
    return {
        dict: "object",
        list: "array",
        str: "string",
        int: "integer",
        float: "number",
        bool: "boolean",
    }.get(type(value), "invalid")


def child(path, key):
    return (
        path
        + "."
        + (
            key
            if isinstance(key, str)
            and (
                re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$-]{0,80}", key)
                or (path.endswith(".category_flags") and key in OBSERVED_PLUS_FLAGS)
            )
            # A long digit run is a value used as a key (phone, id, key), not a field name.
            and not re.search(r"\d{5}", key)
            else "<invalid-key>"
        )
    )


class Check:
    def __init__(self):
        self.errors = set()

    def bad(self, path, value):
        self.errors.add((path, kind(value)))

    def require(self, condition, path, value):
        if not condition:
            self.bad(path, value)
        return condition

    def walk(self, value, rule, path, depth=0):
        if depth > 24:
            self.bad(path, value)
            return
        if callable(rule):
            rule(self, value, path, depth)
            return
        tag = rule[0]
        if tag == "scalar":
            valid = kind(value) == rule[1]
            if rule[1] == "number":
                valid = type(value) is int or type(value) is float and math.isfinite(value)
            elif rule[1] == "integer":
                valid = type(value) is int and value >= 0
            self.require(valid, path, value)
        elif tag == "enum":
            self.require(
                type(value) in {str, bool, int, type(None)}
                and any(type(value) is type(x) and value == x for x in rule[1]),
                path,
                value,
            )
        elif tag == "identifier":
            self.require(
                isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,160}", value)),
                path,
                value,
            )
        elif tag == "empty_array":
            self.require(isinstance(value, list) and value == [], path, value)
        elif tag == "nullable":
            if value is not None:
                self.walk(value, rule[1], path, depth + 1)
        elif tag == "array":
            if self.require(isinstance(value, list) and len(value) <= 256, path, value):
                for index, item in enumerate(value):
                    self.walk(item, rule[1], f"{path}[{index}]", depth + 1)
        elif tag == "map":
            if self.require(isinstance(value, dict) and len(value) <= 256, path, value):
                for key, item in value.items():
                    self.require(
                        isinstance(key, str)
                        and bool(re.fullmatch(r"[A-Za-z0-9_./:-]{1,160}", key)),
                        path + ".*",
                        key,
                    )
                    self.walk(item, rule[1], path + ".*", depth + 1)
        elif tag == "object":
            if not self.require(isinstance(value, dict), path, value):
                return
            for key in rule[2] - value.keys():
                self.bad(child(path, key), _MISSING)
            for key, item in value.items():
                if key not in rule[1]:
                    self.bad(child(path, key), item)
                else:
                    self.walk(item, rule[1][key], child(path, key), depth + 1)

    def rows(self):
        return [{"path": path, "type": value} for path, value in sorted(self.errors)]

    def reject(self):
        if self.errors:
            error = Denied("CODEX_PROTOCOL_UNSUPPORTED")
            error.violations = self.rows()
            raise error


def schema_type(check, value, path, depth):
    allowed = enum("string", "number", "integer", "boolean", "object", "array", "null")
    if isinstance(value, list):
        check.require(
            1 <= len(value) <= 7
            and all(isinstance(member, str) for member in value)
            and len(set(value)) == len(value),
            path,
            value,
        )
        check.walk(value, arr(allowed), path, depth)
    else:
        check.walk(value, allowed, path, depth)


def schema(check, value, path, depth):
    fields = {
        "type": schema_type,
        "properties": ("map", schema),
        "required": arr(STR),
        "additionalProperties": BOOL,
        "description": STR,
        "title": STR,
        "items": schema,
        "enum": arr(STR),
        "anyOf": arr(schema),
        "oneOf": arr(schema),
        "$defs": ("map", schema),
        "$ref": STR,
        "minimum": NUM,
        "maximum": NUM,
        "exclusiveMinimum": NUM,
        "exclusiveMaximum": NUM,
        "minItems": INT,
        "maxItems": INT,
        "minLength": INT,
        "maxLength": INT,
        "encrypted": BOOL,
    }
    check.walk(value, obj(fields), path, depth)


# Codex declares client-executed tool search for models that support it; the
# declaration is two protocol constants and cannot be disabled from config.
# Only this exact shape is accepted, and only at the top level of a tool list.
# Using it (tool_search_call / tool_search_output items) remains unsupported.
TOOL_SEARCH_DECLARATION = obj(
    {"type": enum("tool_search"), "execution": enum("client")}, {"type", "execution"}
)


def tool(check, value, path, depth):
    if isinstance(value, dict) and value.get("type") == "tool_search":
        check.walk(value, TOOL_SEARCH_DECLARATION, path, depth)
        return
    member(check, value, path, depth)


def member(check, value, path, depth):
    if not isinstance(value, dict):
        check.bad(path, value)
        return
    form = value.get("type")
    fields = {"type": enum("function", "custom", "namespace"), "name": ID, "description": STR}
    required = {"type", "name"}
    if form == "namespace":
        fields["tools"] = arr(member)
        required.add("tools")
    elif form == "custom":
        fields["format"] = obj(
            {"type": enum("text", "grammar"), "syntax": enum("lark", "regex"), "definition": STR},
            {"type"},
        )
    else:
        fields.update(parameters=schema, strict=BOOL, output_schema=NULL)
        required.add("parameters")
    check.walk(value, obj(fields, required), path, depth)


PART = obj(
    {
        "type": enum("input_text", "output_text", "summary_text"),
        "text": STR,
        "annotations": EMPTY_ARRAY,
        "logprobs": EMPTY_ARRAY,
    },
    {"type", "text"},
)
ITEM_META = obj({"turn_id": STR, "content_token_count": INT, "create_time": NUM})


def input_item(check, value, path, depth):
    item(check, value, path, depth, request=True)


def item(check, value, path, depth, request=False):
    if not isinstance(value, dict):
        check.bad(path, value)
        return
    form = value.get("type", "message" if request else None)
    fields = {
        "type": enum(
            "message",
            "function_call",
            "function_call_output",
            "custom_tool_call",
            "custom_tool_call_output",
            "reasoning",
            "additional_tools",
        ),
        "id": ID,
    }
    required = set() if request and form == "message" else {"type"}
    if form == "message":
        fields.update(
            role=enum("user", "assistant", "system", "developer") if request else enum("assistant"),
            content=lambda c, v, p, d: c.walk(
                v, STR if request and isinstance(v, str) else arr(PART), p, d
            ),
            status=enum("in_progress", "completed"),
            phase=enum("commentary", "final_answer"),
            metadata=obj({"turn_id": STR}),
            internal_chat_message_metadata_passthrough=ITEM_META,
        )
        required |= {"role", "content"}
    elif isinstance(form, str) and form in {"function_call", "custom_tool_call"}:
        field = "arguments" if form == "function_call" else "input"
        fields.update(
            name=ID, call_id=ID, namespace=optional(ID), status=enum("in_progress", "completed")
        )
        fields[field] = STR
        # 2026-12-21: Codex desktop 26.1215 (GPT-6.3) returns the freeform custom tool
        # call with the same item metadata as function calls (observed paths only).
        fields.update(
            metadata=obj({"turn_id": STR}),
            internal_chat_message_metadata_passthrough=obj({"turn_id": STR, "create_time": NUM}),
        )
        required |= {"call_id", "name", field}
    elif isinstance(form, str) and form in {"function_call_output", "custom_tool_call_output"}:
        fields.update(
            call_id=ID,
            output=lambda c, v, p, d: c.walk(v, STR if isinstance(v, str) else arr(PART), p, d),
        )
        required |= {"call_id", "output"}
        if not request:
            check.bad(path + ".type", form)
    elif form == "additional_tools":
        fields["role"] = enum("developer")
        fields["tools"] = arr(tool)
        required.add("tools")
        if not request:
            check.bad(path + ".type", form)
    elif form == "reasoning":
        fields.update(
            summary=arr(PART),
            content=arr(PART),
            encrypted_content=enum(None, ""),
            status=enum("in_progress", "completed"),
        )
        required.add("summary")
    check.walk(value, obj(fields, required), path, depth)


EFFORT = enum("none", "minimal", "low", "medium", "high", "xhigh", "max")
REASONING = obj(
    {
        "effort": EFFORT,
        "context": enum("all_turns", "current_turn"),
        "mode": ID,
        "summary": optional(enum("auto", "concise", "detailed")),
    }
)
TEXT = obj(
    {"verbosity": enum("low", "medium", "high"), "format": obj({"type": enum("text")}, {"type"})}
)
CLIENT_FIELDS = (
    "originator root_turn_id session_id thread_id turn_id "
    "ws_request_header_x_openai_internal_codex_responses_lite "
    "x-codex-installation-id x-codex-turn-metadata x-codex-window-id "
    "x-codex-ws-stream-request-start-ms"
).split()
REQUEST = obj(
    {
        "model": ID,
        "input": lambda c, v, p, d: c.walk(v, STR if isinstance(v, str) else arr(input_item), p, d),
        "instructions": STR,
        "tools": arr(tool),
        "stream": BOOL,
        "store": enum(False),
        "parallel_tool_calls": BOOL,
        "tool_choice": enum("auto", "none", "required"),
        "reasoning": REASONING,
        "text": TEXT,
        "include": arr(enum("reasoning.encrypted_content")),
        "prompt_cache_key": STR,
        "client_metadata": obj({key: STR for key in CLIENT_FIELDS}),
        "max_output_tokens": INT,
        "temperature": NUM,
        "top_p": NUM,
        "previous_response_id": NULL,
    },
    {"model", "input"},
)
COUNTERS = {
    key: INT for key in ("input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens")
}
ATTRIBUTION = obj({**COUNTERS, "content": arr(obj(COUNTERS))})
USAGE = obj(
    {
        "input_tokens": INT,
        "output_tokens": INT,
        "total_tokens": INT,
        "input_tokens_details": obj(
            {
                "cached_tokens": INT,
                "cache_write_tokens": INT,
                "cache_write_tokens_details": obj({"ttl_12h_tokens": INT, "ttl_30m_tokens": INT}),
            }
        ),
        "output_tokens_details": obj({"reasoning_tokens": INT}),
        "attribution": obj({"items": ("map", ATTRIBUTION)}),
    },
    {"input_tokens", "output_tokens", "total_tokens"},
)
IMAGE_TOKENS = obj({"image_tokens": INT, "text_tokens": INT})
TOOL_USAGE = obj(
    {
        "image_gen": obj(
            {
                "input_tokens": enum(0),
                "output_tokens": enum(0),
                "total_tokens": enum(0),
                "input_tokens_details": IMAGE_TOKENS,
                "output_tokens_details": IMAGE_TOKENS,
            }
        ),
        "web_search": obj({"num_requests": enum(0)}),
    }
)
RESPONSE_FIELDS = {
    "id": ID,
    "object": enum("response"),
    "status": enum("in_progress", "completed"),
    "model": ID,
    "output": arr(item),
    "usage": optional(USAGE),
    "created_at": INT,
    "completed_at": optional(INT),
    "access_programs": obj({"cyber": ID}),
    "background": enum(False),
    "error": NULL,
    "frequency_penalty": NUM,
    "presence_penalty": NUM,
    "image": obj({"context_compression": ID}),
    "incomplete_details": NULL,
    "input_transformations": EMPTY_ARRAY,
    "instructions": optional(STR),
    "max_output_tokens": optional(INT),
    "max_tool_calls": NULL,
    "metadata": EMPTY_OBJECT,
    "moderation": NULL,
    "parallel_tool_calls": BOOL,
    "previous_response_id": NULL,
    "prompt_cache_key": STR,
    "prompt_cache_retention": ID,
    "reasoning": REASONING,
    "safety_identifier": STR,
    "service_tier": ID,
    "store": enum(False),
    "temperature": NUM,
    "text": TEXT,
    "tool_choice": enum("auto", "none", "required"),
    "tool_usage": TOOL_USAGE,
    "tools": arr(tool),
    "top_logprobs": INT,
    "top_p": NUM,
    "truncation": enum("auto", "disabled"),
    "user": NULL,
    "prompt_cache_diagnostics": obj({"type": ID}),
}
RESPONSE = obj(RESPONSE_FIELDS, {"id", "object", "status", "model", "output", "usage"})


def collect_request_violations(payload):
    check = Check()
    check.walk(payload, REQUEST, "request")
    return check.rows()


def collect_response_violations(payload):
    check = Check()
    check.walk(payload, RESPONSE, "response")
    return check.rows()


def validate_request(payload):
    check = Check()
    check.walk(payload, REQUEST, "request")
    check.reject()


def integer_session_schema_paths(payload):
    """Select exact numeric write_stdin definitions after validating the request.

    These paths describe schema objects, never session handle values. The shared
    scanner must independently verify each target and still scan its description.
    """
    validate_request(payload)
    selected = []

    def visit(definitions, path, namespace=()):
        for index, definition in enumerate(definitions):
            current = path + (index,)
            if definition["type"] == "tool_search":
                continue  # Validated constant declaration; it has no name or schema.
            name = definition["name"]
            if definition["type"] == "namespace":
                visit(definition["tools"], current + ("tools",), namespace + (name,))
                continue
            if definition["type"] != "function":
                continue
            qualified = ".".join((*namespace, name))
            if qualified not in {"write_stdin", "functions.write_stdin"}:
                continue
            schema = definition["parameters"].get("properties", {}).get("session_id")
            if (
                isinstance(schema, dict)
                and {"type"} <= set(schema) <= {"type", "description"}
                and isinstance(schema["type"], str)
                and schema["type"] in {"integer", "number"}
            ):
                selected.append(current + ("parameters", "properties", "session_id"))

    visit(payload.get("tools", []), ("tools",))
    if isinstance(payload["input"], list):
        for index, value in enumerate(payload["input"]):
            if value.get("type") == "additional_tools":
                visit(value["tools"], ("input", index, "tools"))
    return tuple(selected)


def has_tool_outputs(payload):
    return isinstance(payload.get("input"), list) and any(
        isinstance(value, dict)
        and value.get("type") in {"function_call_output", "custom_tool_call_output"}
        for value in payload["input"]
    )


def _text(value, mapping):
    if not value.strip():
        return value
    from shield.protocol import checked_text

    return checked_text(value, mapping)


def _tree(value, mapping):
    if isinstance(value, str):
        return _text(value, mapping)
    if isinstance(value, list):
        return [_tree(item, mapping) for item in value]
    if isinstance(value, dict):
        return {key: _tree(item, mapping) for key, item in value.items()}
    return value


# 2026-12-24: Codex desktop asks to wait for a step that is still running (a tool call that
# waits for the person to confirm, for example). Only a cell number and times, no text.
WAIT_ARGUMENTS = {
    "cell_id": lambda v: (
        (type(v) is int and 0 <= v < 10**9)
        or (type(v) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v) is not None)
    ),
    "yield_time_ms": lambda v: type(v) is int and 0 <= v <= 3_600_000,
    "max_tokens": lambda v: type(v) is int and 0 <= v <= 1_000_000,
    "terminate": lambda v: type(v) is bool,
}


def _once(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("a name twice: only the last would be looked at")
    return dict(pairs)


def _wait_arguments(arguments):
    try:
        parsed = json.loads(arguments, object_pairs_hook=_once)
    except (ValueError, RecursionError):
        raise Denied("CODEX_TOOL_ARGUMENTS_INVALID") from None
    if (
        not isinstance(parsed, dict)
        or "cell_id" not in parsed
        or set(parsed) - set(WAIT_ARGUMENTS)
        or not all(WAIT_ARGUMENTS[key](item) for key, item in parsed.items())
    ):
        raise Denied("CODEX_TOOL_ARGUMENTS_INVALID")


def _safe_item(value, mapping):
    if value["type"] == "function_call":
        if value.get("namespace") in {None, "functions"} and value["name"] in {
            "wait",
            "functions.wait",
        }:
            _wait_arguments(value["arguments"])
            result = _tree({key: val for key, val in value.items() if key != "arguments"}, mapping)
            result["arguments"] = value["arguments"]
            return result
        if value.get("namespace") not in {None, "functions"} or value["name"] not in {
            "exec_command",
            "write_stdin",
            "functions.exec_command",
            "functions.write_stdin",
        }:
            raise Denied("CODEX_TOOL_NOT_SUPPORTED")
        arguments = value["arguments"]
        try:
            parsed = json.loads(arguments)
        except (ValueError, RecursionError):
            raise Denied("CODEX_TOOL_ARGUMENTS_INVALID") from None
        if not isinstance(parsed, dict) or has_pending_markers(parsed):
            raise Denied("TOOL_RESTORE_NOT_SUPPORTED")
        scanned = scan_original(arguments, output=True, mapper=mapping.encode)
        if scanned.get("blocked"):
            raise Denied("CODEX_TOOL_ARGUMENTS_UNCHECKED")
        if has_pending_markers(json.loads(scanned["text"])):
            raise Denied("TOOL_RESTORE_NOT_SUPPORTED")
        if scanned["text"] != arguments:
            raise Denied("CODEX_TOOL_INPUT_CHANGED")
        result = _tree({key: val for key, val in value.items() if key != "arguments"}, mapping)
        result["arguments"] = scanned["text"]
        return result
    if value["type"] == "custom_tool_call":
        # 2026-12-21: the freeform "exec" tool of Codex desktop 26.1215. Same rules as
        # exec_command: hidden values are never written back (fail closed), and the
        # input is scanned exactly like function arguments.
        if value.get("namespace") not in {None, "functions"} or value["name"] not in {
            "exec",
            "functions.exec",
        }:
            raise Denied("CODEX_TOOL_NOT_SUPPORTED")
        if has_pending_markers(value["input"]):
            raise Denied("TOOL_RESTORE_NOT_SUPPORTED")
        scanned = scan_original(value["input"], output=True, mapper=mapping.encode)
        if scanned.get("blocked"):
            raise Denied("CODEX_TOOL_ARGUMENTS_UNCHECKED")
        if has_pending_markers(scanned["text"]):
            raise Denied("TOOL_RESTORE_NOT_SUPPORTED")
        # A command is delivered exactly as the model wrote it or not at all: removing a
        # credential-like piece would run something else (2026-12-22 review, H2).
        if scanned["text"] != value["input"]:
            raise Denied("CODEX_TOOL_INPUT_CHANGED")
        result = _tree({key: val for key, val in value.items() if key != "input"}, mapping)
        result["input"] = scanned["text"]
        return result
    return _tree(value, mapping)


def checked_message(message, mapping, *, tool_restore=None):
    check = Check()
    check.walk(message, RESPONSE, "response")
    if isinstance(message, dict):
        check.require(
            message.get("status") == "completed", "response.status", message.get("status")
        )
    check.reject()
    result = _tree({key: value for key, value in message.items() if key != "output"}, mapping)
    result["output"] = [_safe_item(value, mapping) for value in message["output"]]
    return result


# Metadata paths/types were observed locally; the event discriminator is documented
# in openai/codex codex-rs/codex-api/src/sse/responses.rs::turn_moderation_metadata.
MODERATION_FLAGS = (
    "A1 A2 A3 C1 C11 C2 E1 E2 E3 H1 H2 H3 JB1 K1 K2 K3 K4 "
    "P1 P2 P3 P4 PD1 PD4 REFUSED S1 S4 SH V1 "
    "IMG-C1 IMG-C11 IMG-C2 IMG-S1 IMG-SH IMG-V1 TXT-C3 TXT-C4"
).split() + sorted(OBSERVED_PLUS_FLAGS)
MODERATION_METADATA = obj(
    {
        "openai_chatgpt_moderation_metadata": obj(
            {
                "generation": EMPTY_OBJECT,
                "prompt": obj(
                    {
                        "omnimod": obj(
                            {
                                "outputs": arr(
                                    obj(
                                        {
                                            "is_blocked": BOOL,
                                            "results": arr(
                                                obj(
                                                    {
                                                        "category_flags": obj(
                                                            {key: BOOL for key in MODERATION_FLAGS}
                                                        )
                                                    }
                                                )
                                            ),
                                        }
                                    )
                                ),
                                "protection_type": STR,
                            }
                        )
                    }
                ),
                "tool_call": EMPTY_OBJECT,
                "tool_response": EMPTY_OBJECT,
                "commentary": EMPTY_OBJECT,
            }
        )
    },
    {"openai_chatgpt_moderation_metadata"},
)


_EVENT_CORE = {"type": ID, "sequence_number": INT}
_INDEX = {"output_index": INT, "item_id": ID}
_PART_INDEX = {**_INDEX, "content_index": INT}
EVENTS = {
    "response.metadata": {"response_id": ID, "metadata": MODERATION_METADATA},
    "response.created": {"response": RESPONSE, "safety_buffering": BOOL},
    "response.in_progress": {"response": RESPONSE, "safety_buffering": BOOL},
    "response.completed": {"response": RESPONSE, "safety_buffering": BOOL},
    "response.output_item.added": {"output_index": INT, "item": item},
    "response.output_item.done": {"output_index": INT, "item": item},
    "response.content_part.added": {**_PART_INDEX, "part": PART},
    "response.content_part.done": {**_PART_INDEX, "part": PART},
    "response.output_text.delta": {
        **_PART_INDEX,
        "safety_buffering": BOOL,
        "delta": STR,
        "logprobs": EMPTY_ARRAY,
        "obfuscation": STR,
    },
    "response.output_text.done": {**_PART_INDEX, "text": STR, "logprobs": EMPTY_ARRAY},
    "response.function_call_arguments.delta": {**_INDEX, "delta": STR, "obfuscation": STR},
    "response.function_call_arguments.done": {**_INDEX, "arguments": STR},
    "response.custom_tool_call_input.delta": {**_INDEX, "delta": STR, "obfuscation": STR},
    "response.custom_tool_call_input.done": {**_INDEX, "input": STR},
}


def _parse(body, check):
    result = []
    try:
        text = body.decode("utf-8")
        if not text.endswith("\n\n"):
            check.bad("response.events", "")
        for index, frame in enumerate(text.strip().split("\n\n")):
            lines = frame.replace("\r", "").splitlines()
            header = None
            if len(lines) == 2 and lines[0].startswith("event: "):
                header = lines.pop(0)[7:]
            if len(lines) != 1 or not lines[0].startswith("data: "):
                check.bad(f"response.events[{index}]", "")
                continue
            try:
                value = json.loads(lines[0][6:])
            except (ValueError, RecursionError):
                check.bad(f"response.events[{index}]", "")
                continue
            if header is not None and (not isinstance(value, dict) or value.get("type") != header):
                check.bad(f"response.events[{index}].type", header)
            result.append(value)
    except (UnicodeError, AttributeError):
        check.bad("response.events", body)
    return result


def _inspect_events(body):
    check = Check()
    values = _parse(body, check)
    previous = -1
    for index, value in enumerate(values):
        path = f"response.events[{index}]"
        if not isinstance(value, dict):
            check.bad(path, value)
            continue
        event = value.get("type")
        if not isinstance(event, str) or event not in EVENTS:
            check.bad(path + ".type", event)
            continue
        if (
            event == "response.created"
            and index != 0
            or event == "response.completed"
            and index != len(values) - 1
        ):
            check.bad(path + ".type", event)
        fields = {**_EVENT_CORE, **EVENTS[event]}
        required = {"type", "sequence_number"} | (
            set(EVENTS[event]) - {"safety_buffering", "logprobs", "obfuscation"}
        )
        if event == "response.metadata":
            required.discard("sequence_number")
        check.walk(value, obj(fields, required), path)
        sequence = value.get("sequence_number")
        if type(sequence) is int:
            check.require(sequence > previous, path + ".sequence_number", sequence)
            previous = sequence
    if not values or not isinstance(values[0], dict) or values[0].get("type") != "response.created":
        check.bad("response.events.start", _MISSING)
    if (
        not values
        or not isinstance(values[-1], dict)
        or values[-1].get("type") != "response.completed"
    ):
        check.bad("response.events.completed", _MISSING)
    return values, check


def collect_sse_violations(body):
    return _inspect_events(body)[1].rows()


def _encode(events):
    return "".join(
        "data: " + json.dumps(value, ensure_ascii=False) + "\n\n" for value in events
    ).encode()


def checked_sse(body, mapping, *, tool_restore=None):
    values, check = _inspect_events(body)
    check.reject()
    final = values[-1]["response"]
    output = final["output"]
    seen, closed, parts, done_parts, text_done, accum = {}, set(), set(), set(), set(), {}
    for number, event in enumerate(values):
        event_type = event["type"]
        here = f"response.events[{number}]"
        if "response" in event:
            check.require(
                event["response"]["id"] == final["id"],
                here + ".response.id",
                event["response"]["id"],
            )
            if event_type != "response.completed":
                check.require(
                    event["response"]["output"] == [],
                    here + ".response.output",
                    event["response"]["output"],
                )
        if event_type == "response.metadata":
            check.require(
                event["response_id"] == final["id"], here + ".response_id", event["response_id"]
            )
        index = event.get("output_index")
        if event_type == "response.output_item.added":
            check.require(index not in seen, here + ".output_index", index)
            seen[index] = event["item"]
            check.require(index < len(output), here + ".output_index", index)
            if index < len(output):
                # Clients select the tool and role from the added item, before
                # consuming arguments. Every identity must match the final copy.
                for field in ("id", "type", "role", "name", "call_id", "namespace"):
                    initial = event["item"].get(field, _MISSING)
                    check.require(
                        initial == output[index].get(field, _MISSING),
                        here + ".item." + field,
                        initial,
                    )
            if event["item"]["type"] == "message":
                check.require(
                    event["item"]["content"] == [], here + ".item.content", event["item"]["content"]
                )
            if event["item"]["type"] in {"function_call", "custom_tool_call"}:
                field = "arguments" if event["item"]["type"] == "function_call" else "input"
                check.require(
                    event["item"][field] == "",
                    here + ".item." + field,
                    event["item"][field],
                )
                accum[(index, None)] = ""
        elif event_type == "response.output_item.done":
            check.require(
                index in seen and index not in closed and index < len(output),
                here + ".output_index",
                index,
            )
            if index < len(output):
                check.require(event["item"] == output[index], here + ".item", event["item"])
                check.require(
                    index in seen and seen[index].get("id") == event["item"].get("id"),
                    here + ".item.id",
                    event["item"].get("id"),
                )
            closed.add(index)
        elif "item_id" in event:
            check.require(
                index in seen and seen[index].get("id") == event["item_id"] and index not in closed,
                here + ".item_id",
                event["item_id"],
            )
            key = (index, event.get("content_index"))
            # The event family must match the item it streams into.
            family = (
                "function_call"
                if ".function_call_arguments." in event_type
                else "custom_tool_call"
                if ".custom_tool_call_input." in event_type
                else "message"
            )
            check.require(
                index in seen and seen[index].get("type") == family, here + ".type", event_type
            )
            if event_type == "response.content_part.added":
                check.require(
                    key not in parts and event["part"]["text"] == "", here + ".part", event["part"]
                )
                expected_parts = output[index].get("content", []) if index < len(output) else []
                if key[1] < len(expected_parts):
                    check.require(
                        event["part"]["type"] == expected_parts[key[1]]["type"],
                        here + ".part.type",
                        event["part"]["type"],
                    )
                else:
                    check.bad(here + ".part.type", event["part"]["type"])
                parts.add(key)
                accum[key] = ""
            elif event_type.endswith(".delta"):
                check.require(
                    key in accum and key not in text_done, here + ".delta", event["delta"]
                )
                accum[key] = accum.get(key, "") + event["delta"]
            elif event_type in {
                "response.output_text.done",
                "response.function_call_arguments.done",
                "response.custom_tool_call_input.done",
            }:
                field = next(name for name in ("text", "arguments", "input") if name in event)
                check.require(
                    key in accum and key not in text_done and accum.get(key) == event[field],
                    here + "." + field,
                    event[field],
                )
                text_done.add(key)
            elif event_type == "response.content_part.done":
                check.require(
                    key in text_done
                    and key not in done_parts
                    and event["part"]["text"] == accum.get(key),
                    here + ".part",
                    event["part"],
                )
                if index < len(output) and key[1] < len(output[index].get("content", [])):
                    check.require(
                        event["part"] == output[index]["content"][key[1]],
                        here + ".part",
                        event["part"],
                    )
                else:
                    check.bad(here + ".part", event["part"])
                done_parts.add(key)
    check.require(closed == set(range(len(output))), "response.events.output", output)
    for field in ("id", "call_id"):
        names = [value[field] for value in output if field in value]
        check.require(len(names) == len(set(names)), "response.output." + field, output)
    for index, value in enumerate(output):
        if value["type"] == "message":
            for part_index, part in enumerate(value["content"]):
                key = (index, part_index)
                check.require(
                    key in done_parts and accum.get(key) == part["text"],
                    f"response.output[{index}].content[{part_index}].text",
                    part["text"],
                )
        elif value["type"] in {"function_call", "custom_tool_call"}:
            field = "arguments" if value["type"] == "function_call" else "input"
            key = (index, None)
            check.require(
                key in text_done and accum.get(key) == value[field],
                f"response.output[{index}].{field}",
                value[field],
            )
    check.reject()
    sanitized = checked_message(final, mapping)
    outgoing, first = [], set()
    for event in values:
        event_type = event["type"]
        clean = _tree(copy.deepcopy(event), mapping)
        index = event.get("output_index")
        if event_type == "response.completed":
            clean["response"] = sanitized
        elif event_type == "response.output_item.done":
            clean["item"] = sanitized["output"][index]
        elif event_type == "response.output_item.added":
            clean["item"] = _tree(clean["item"], mapping)
        elif "item_id" in event:
            key = (index, event.get("content_index"))
            value = sanitized["output"][index]
            content = (
                value["arguments"]
                if value["type"] == "function_call"
                else value["input"]
                if value["type"] == "custom_tool_call"
                else value["content"][key[1]]["text"]
            )
            if event_type.endswith(".delta"):
                clean["delta"] = content if key not in first else ""
                first.add(key)
            elif event_type == "response.output_text.done":
                clean["text"] = content
            elif event_type == "response.function_call_arguments.done":
                clean["arguments"] = content
            elif event_type == "response.custom_tool_call_input.done":
                clean["input"] = content
            elif event_type == "response.content_part.done":
                clean["part"] = value["content"][key[1]]
        else:
            clean = _tree(clean, mapping)
        outgoing.append(clean)
    return _encode(outgoing)
