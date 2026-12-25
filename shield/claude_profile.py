"""Opt-in, bounded Claude Code text/tool protocol. Unknown keys fail closed."""

import math
import re

from shield.kernel import Denied
from shield.preserving import scan_original

NETWORK_TOOLS = frozenset({"search", "WebSearch", "WebFetch"})
NATIVE_FIELDS = {
    "Read": ({"file_path"}, {"offset", "limit", "pages", "allow_large"}),
    "Write": ({"file_path", "content"}, set()),
    "Edit": ({"file_path", "old_string", "new_string"}, {"replace_all"}),
    "Bash": (
        {"command"},
        {"description", "timeout", "run_in_background", "dangerouslyDisableSandbox"},
    ),
}
TOOLS = set(NATIVE_FIELDS) | NETWORK_TOOLS | {"read_file", "write_file", "run_command"}
REQUEST_FIELDS = {
    "context_management",
    "max_tokens",
    "messages",
    "metadata",
    "model",
    "output_config",
    "stream",
    "system",
    "thinking",
    "tools",
    "temperature",
    "tool_choice",
}
MESSAGE_FIELDS = {
    "id",
    "type",
    "role",
    "model",
    "content",
    "stop_reason",
    "stop_sequence",
    "usage",
}


CALLER_TYPES = frozenset({"direct", "code_execution_20250825", "code_execution_20260120"})


def finite_number(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def require(condition, code):
    if not condition:
        raise Denied(code)


def fields(value, required, optional=(), code="UNSUPPORTED_PROFILE_FIELD"):
    require(isinstance(value, dict), code)
    require(required <= set(value) <= required | set(optional), code)


def integer(value, minimum=0, maximum=2_000_000):
    return type(value) is int and minimum <= value <= maximum


def model_name(value):
    return isinstance(value, str) and re.fullmatch(
        r"claude-(?:sonnet|opus|haiku|fable)-[0-9]{1,2}(?:[-.][0-9]{1,8}){1,3}", value
    )


def cache_control(value):
    fields(value, {"type"}, {"ttl"})
    require(
        value["type"] == "ephemeral" and value.get("ttl", "5m") in {"5m", "1h"},
        "UNSUPPORTED_CACHE_CONTROL",
    )


def schema(value, depth=0):
    require(depth <= 8, "TOOL_SCHEMA_DEPTH")
    fields(
        value,
        set(),
        {
            "type",
            "properties",
            "required",
            "additionalProperties",
            "description",
            "$schema",
            "$defs",
            "$ref",
            "items",
            "anyOf",
            "oneOf",
            "enum",
            "default",
            "title",
            "format",
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
            "minLength",
            "maxLength",
        },
    )
    for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if key in value:
            require(finite_number(value[key]), "UNSUPPORTED_TOOL_SCHEMA_NUMBER")
    if "properties" in value:
        props = value["properties"]
        require(isinstance(props, dict) and len(props) <= 32, "UNSUPPORTED_TOOL_SCHEMA")
        for name, item in props.items():
            require(
                isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name),
                "UNSUPPORTED_TOOL_SCHEMA",
            )
            schema(item, depth + 1)
    if "required" in value:
        require(
            isinstance(value["required"], list)
            and all(
                isinstance(x, str) and x in value.get("properties", {}) for x in value["required"]
            ),
            "UNSUPPORTED_TOOL_SCHEMA",
        )
    if "$ref" in value:
        require(
            isinstance(value["$ref"], str)
            and re.fullmatch(r"#/\$defs/[A-Za-z0-9_]+", value["$ref"]),
            "UNSUPPORTED_TOOL_SCHEMA_REFERENCE",
        )
    if "$defs" in value:
        require(
            isinstance(value["$defs"], dict) and len(value["$defs"]) <= 32,
            "UNSUPPORTED_TOOL_SCHEMA",
        )
        for item in value["$defs"].values():
            schema(item, depth + 1)
    for name in ("anyOf", "oneOf"):
        if name in value:
            require(
                isinstance(value[name], list) and len(value[name]) <= 8, "UNSUPPORTED_TOOL_SCHEMA"
            )
            for item in value[name]:
                schema(item, depth + 1)
    if "items" in value:
        schema(value["items"], depth + 1)
    if isinstance(value.get("additionalProperties"), dict):
        schema(value["additionalProperties"], depth + 1)


def tool_input(name, args):
    require(name in TOOLS and isinstance(args, dict), "UNSUPPORTED_TOOL")
    if name not in NATIVE_FIELDS:
        return
    required, optional = NATIVE_FIELDS[name]
    fields(args, required, optional, "LOCAL_TOOL_SCHEMA")
    numeric = {"offset", "limit", "timeout"}
    boolean = {"allow_large", "replace_all", "run_in_background", "dangerouslyDisableSandbox"}
    for key, value in args.items():
        if key in numeric:
            require(
                integer(value, 0 if key == "offset" else 1, 120000 if key == "timeout" else 4096),
                "LOCAL_TOOL_SCHEMA",
            )
        elif key in boolean:
            require(type(value) is bool, "LOCAL_TOOL_SCHEMA")
            if key != "replace_all":
                require(value is False, "UNSUPPORTED_TOOL_MODE")
        else:
            require(isinstance(value, str), "LOCAL_TOOL_SCHEMA")
    if "pages" in args:
        require(bool(re.fullmatch(r"[0-9,-]{1,40}", args["pages"])), "LOCAL_TOOL_SCHEMA")


def caller(value):
    fields(value, {"type"}, {"tool_id"})
    kind = value["type"]
    require(isinstance(kind, str) and kind in CALLER_TYPES, "UNSUPPORTED_TOOL_CALLER")
    if kind == "direct":
        fields(value, {"type"})
    else:
        fields(value, {"type", "tool_id"})
        require(
            isinstance(value["tool_id"], str)
            and re.fullmatch(r"srvtoolu_[A-Za-z0-9_]+", value["tool_id"]),
            "UNSUPPORTED_TOOL_CALLER",
        )


def block(value, *, partial=False):
    require(isinstance(value, dict), "UNSUPPORTED_CONTENT")
    kind = value.get("type")
    if kind == "text":
        fields(value, {"type", "text"}, {"cache_control", "citations"})
        require(isinstance(value["text"], str), "UNSUPPORTED_CONTENT")
        require(value.get("citations") in (None, []), "UNSUPPORTED_CITATIONS")
    elif kind == "thinking":
        fields(value, {"type", "thinking", "signature"})
        require(
            isinstance(value["thinking"], str) and isinstance(value["signature"], str),
            "UNSUPPORTED_THINKING_BLOCK",
        )
        require(len(value["signature"]) <= 131072, "UNSUPPORTED_THINKING_BLOCK")
    elif kind == "tool_use":
        fields(value, {"type", "id", "name", "input"}, {"cache_control", "caller"})
        if "caller" in value:
            caller(value["caller"])
        require(
            isinstance(value["id"], str)
            and bool(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value["id"])),
            "UNSUPPORTED_TOOL_ID",
        )
        if partial and value["input"] == {}:
            require(value["name"] in TOOLS, "UNSUPPORTED_TOOL")
        else:
            tool_input(value["name"], value["input"])
    elif kind == "tool_result":
        fields(value, {"type", "tool_use_id", "content"}, {"is_error", "cache_control"})
        require(isinstance(value["tool_use_id"], str), "UNSUPPORTED_TOOL_RESULT")
        require(type(value.get("is_error", False)) is bool, "UNSUPPORTED_TOOL_RESULT")
        content = value["content"]
        if isinstance(content, list):
            require(len(content) <= 64, "UNSUPPORTED_TOOL_RESULT")
            for item in content:
                require(
                    isinstance(item, dict) and item.get("type") == "text", "UNSUPPORTED_TOOL_RESULT"
                )
                block(item)
        else:
            require(isinstance(content, str), "UNSUPPORTED_TOOL_RESULT")
    else:
        raise Denied("UNSUPPORTED_CONTENT_OR_ATTACHMENT")
    if "cache_control" in value:
        cache_control(value["cache_control"])


def context_management(value, *, response=False):
    fields(value, {"applied_edits" if response else "edits"})
    edits = value["applied_edits" if response else "edits"]
    require(isinstance(edits, list) and len(edits) <= 4, "UNSUPPORTED_CONTEXT_MANAGEMENT")
    for edit in edits:
        require(isinstance(edit, dict), "UNSUPPORTED_CONTEXT_MANAGEMENT")
        if response:
            fields(
                edit,
                {"type"},
                {"cleared_thinking_turns", "cleared_tool_uses", "cleared_input_tokens"},
            )
            require(
                edit["type"] in {"clear_thinking_20251015", "clear_tool_uses_20250919"},
                "UNSUPPORTED_CONTEXT_MANAGEMENT",
            )
            require(
                all(integer(v) for k, v in edit.items() if k != "type"),
                "UNSUPPORTED_CONTEXT_MANAGEMENT",
            )
        else:
            fields(edit, {"type"}, {"keep"})
            require(edit["type"] == "clear_thinking_20251015", "UNSUPPORTED_CONTEXT_MANAGEMENT")
            keep = edit.get("keep", "all")
            if keep != "all":
                fields(keep, {"type", "value"})
                require(
                    keep["type"] == "thinking_turns" and integer(keep["value"], 1, 64),
                    "UNSUPPORTED_CONTEXT_MANAGEMENT",
                )


def validate_request(payload):
    fields(payload, {"model", "messages", "max_tokens"}, REQUEST_FIELDS)
    require(model_name(payload["model"]), "UNSUPPORTED_MODEL")
    require(integer(payload["max_tokens"], 1, 128000), "INVALID_TOKEN_LIMIT")
    require(type(payload.get("stream", False)) is bool, "INVALID_STREAM_FLAG")
    messages = payload["messages"]
    require(isinstance(messages, list) and 1 <= len(messages) <= 64, "INVALID_MESSAGES")
    for item in messages:
        fields(item, {"role", "content"}, {"output_config"})
        if "output_config" in item:
            fields(item["output_config"], {"effort"})
            effort = item["output_config"]["effort"]
            require(
                isinstance(effort, str) and effort in {"low", "medium", "high", "xhigh", "max"},
                "UNSUPPORTED_OUTPUT_CONFIG",
            )
        require(
            isinstance(item["role"], str) and item["role"] in {"user", "assistant", "system"},
            "UNSUPPORTED_MESSAGE",
        )
        content = item["content"]
        if not isinstance(content, str):
            require(isinstance(content, list) and len(content) <= 64, "UNSUPPORTED_CONTENT")
            for part in content:
                if item["role"] == "system":
                    require(
                        isinstance(part, dict) and part.get("type") == "text",
                        "UNSUPPORTED_SYSTEM_MESSAGE",
                    )
                block(part)
    system = payload.get("system", "")
    if not isinstance(system, str):
        require(isinstance(system, list) and len(system) <= 16, "UNSUPPORTED_SYSTEM")
        for part in system:
            require(isinstance(part, dict) and part.get("type") == "text", "UNSUPPORTED_SYSTEM")
            block(part)
    if "metadata" in payload:
        fields(payload["metadata"], set(), {"user_id"})
        require(
            all(isinstance(v, str) and len(v) <= 1024 for v in payload["metadata"].values()),
            "UNSUPPORTED_METADATA",
        )
    if "thinking" in payload:
        thinking = payload["thinking"]
        fields(thinking, {"type"}, {"budget_tokens", "display"})
        require(thinking["type"] in {"adaptive", "enabled", "disabled"}, "UNSUPPORTED_THINKING")
        if thinking["type"] == "enabled":
            require(
                integer(thinking.get("budget_tokens"), 1024, payload["max_tokens"]),
                "UNSUPPORTED_THINKING",
            )
        else:
            require("budget_tokens" not in thinking, "UNSUPPORTED_THINKING")
        display = thinking.get("display")
        # Client configuration identifiers still pass through the egress scanner.
        require(
            display is None
            or (isinstance(display, str) and re.fullmatch(r"[a-z][a-z_]{0,31}", display)),
            "UNSUPPORTED_THINKING",
        )
    if "output_config" in payload:
        fields(payload["output_config"], set(), {"effort"})
        require(
            payload["output_config"].get("effort", "high")
            in {"low", "medium", "high", "xhigh", "max"},
            "UNSUPPORTED_OUTPUT_CONFIG",
        )
    if "context_management" in payload:
        context_management(payload["context_management"])
    if "temperature" in payload:
        require(
            type(payload["temperature"]) in {int, float} and 0 <= payload["temperature"] <= 1,
            "INVALID_TEMPERATURE",
        )
    require(
        payload.get("tool_choice", {"type": "auto"}) == {"type": "auto"}, "UNSUPPORTED_TOOL_CHOICE"
    )
    tools = payload.get("tools", [])
    require(isinstance(tools, list) and len(tools) <= 16, "UNSUPPORTED_TOOLS")
    for tool in tools:
        fields(tool, {"name", "description", "input_schema"}, {"cache_control"})
        require(tool["name"] in TOOLS and isinstance(tool["description"], str), "UNSUPPORTED_TOOL")
        schema(tool["input_schema"])
        if tool["name"] in NATIVE_FIELDS:
            required, optional = NATIVE_FIELDS[tool["name"]]
            props = set(tool["input_schema"].get("properties", {}))
            require(required <= props <= required | optional, "UNSUPPORTED_TOOL_SCHEMA")
            require(
                set(tool["input_schema"].get("required", [])) == required, "UNSUPPORTED_TOOL_SCHEMA"
            )
        if "cache_control" in tool:
            cache_control(tool["cache_control"])


def usage(value, *, delta=False):
    required = {"output_tokens"} if delta else {"input_tokens", "output_tokens"}
    fields(
        value,
        required,
        {
            "input_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
            "cache_creation",
            "service_tier",
            "inference_geo",
            "server_tool_use",
        }
        | ({"output_tokens_details"} if delta else set()),
    )
    for key, item in value.items():
        if key in {
            "input_tokens",
            "output_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
        }:
            require(integer(item), "UNSUPPORTED_USAGE")
        elif key == "output_tokens_details":
            fields(item, {"thinking_tokens"})
            require(
                type(item["thinking_tokens"]) is int and item["thinking_tokens"] >= 0,
                "UNSUPPORTED_USAGE",
            )
        elif key == "cache_creation" and item is not None:
            fields(item, {"ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"})
            require(all(integer(n) for n in item.values()), "UNSUPPORTED_USAGE")
        elif key == "server_tool_use" and item is not None:
            fields(item, set(), {"web_search_requests", "web_fetch_requests"})
            require(all(integer(n) and n == 0 for n in item.values()), "SERVER_TOOL_UNSUPPORTED")
        elif key == "service_tier":
            require(item in {None, "standard", "priority", "batch"}, "UNSUPPORTED_USAGE")
        elif key == "inference_geo":
            require(item in {None, "not_available", "global", "us"}, "UNSUPPORTED_USAGE")


def message_fields(value):
    fields(value, MESSAGE_FIELDS, {"context_management", "container"})
    require(
        value["type"] == "message" and value["role"] == "assistant" and model_name(value["model"]),
        "UNSUPPORTED_RESPONSE",
    )
    require(value.get("container") is None, "UNSUPPORTED_CONTAINER")
    usage(value["usage"])
    if value.get("context_management") is not None:
        context_management(value["context_management"], response=True)


def signed_thinking(text, mapping):
    if not text:
        return text
    result = scan_original(text, output=True, mapper=mapping.encode)
    # Signed thinking must round-trip unchanged; modifying it invalidates signatures.
    require("blocked" not in result and result["text"] == text, "SIGNED_THINKING_REQUIRES_CHANGE")
    return text
