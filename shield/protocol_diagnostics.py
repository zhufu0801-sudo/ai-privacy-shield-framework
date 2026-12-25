"""Metadata-only diagnostics; never an authorization or redaction mechanism.

The enforcing protocol remains authoritative. Walk every sibling even after a
violation so a rejected payload yields field paths and JSON types, never values.
Native tool sets/field sets/model validation are shared with claude_profile;
structural additions must update both validators and this diagnostic walker.
"""

import json
import re

from shield import claude_profile as profile

_MISSING = object()
_EFFORTS = {"low", "medium", "high", "xhigh", "max"}
_SCHEMA_FIELDS = {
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
}
_CALLERS = profile.CALLER_TYPES


def _kind(value):
    if value is _MISSING:
        return "missing"
    if value is None:
        return "null"
    return {
        dict: "object",
        list: "array",
        str: "string",
        bool: "boolean",
        int: "integer",
        float: "number",
    }.get(type(value), "invalid")


def _child(path, key):
    # Malicious property names can themselves contain secrets or control text.
    safe = isinstance(key, str) and re.fullmatch(r"\$?[A-Za-z_][A-Za-z0-9_]{0,63}", key)
    return path + "." + (key if safe else "<invalid-key>")


class _Collector:
    def __init__(self):
        self.rows = set()

    def bad(self, path, value):
        self.rows.add((path, _kind(value)))

    def result(self):
        return [{"path": path, "type": kind} for path, kind in sorted(self.rows)]

    def check(self, good, path, value):
        if not good:
            self.bad(path, value)
        return good

    def obj(self, value, path, required=(), optional=()):
        if not self.check(isinstance(value, dict), path, value):
            return False
        allowed = set(required) | set(optional)
        for key in set(required) - value.keys():
            self.bad(_child(path, key), _MISSING)
        for key in value.keys() - allowed:
            self.bad(_child(path, key), value[key])
        return True

    def array(self, value, path, maximum, minimum=0):
        if not self.check(isinstance(value, list), path, value):
            return []
        self.check(minimum <= len(value) <= maximum, path, value)
        return enumerate(value)

    def integer(self, value, path, minimum=0, maximum=2_000_000):
        self.check(profile.integer(value, minimum, maximum), path, value)

    def string(self, value, path, pattern=None, maximum=None):
        good = isinstance(value, str)
        if good and pattern:
            good = bool(re.fullmatch(pattern, value))
        if good and maximum is not None:
            good = len(value) <= maximum
        return self.check(good, path, value)

    def enum(self, value, path, choices):
        self.check((value is None or isinstance(value, str)) and value in choices, path, value)

    def cache(self, value, path):
        if self.obj(value, path, {"type"}, {"ttl"}):
            self.enum(value.get("type", _MISSING), path + ".type", {"ephemeral"})
            if "ttl" in value:
                self.enum(value["ttl"], path + ".ttl", {"5m", "1h"})

    def schema(self, value, path, depth=0):
        if depth > 8:
            self.bad(path, value)
            return
        if not self.obj(value, path, optional=_SCHEMA_FIELDS):
            return
        for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
            if key in value:
                item = value[key]
                self.check(profile.finite_number(item), _child(path, key), item)
        for key in ("properties", "$defs"):
            if key not in value:
                continue
            props = value[key]
            here = _child(path, key)
            if not self.check(isinstance(props, dict), here, props):
                continue
            self.check(len(props) <= 32, here, props)
            for name, item in props.items():
                if key == "properties":
                    self.string(name, _child(here, name), r"[A-Za-z_][A-Za-z0-9_]{0,63}")
                self.schema(item, _child(here, name), depth + 1)
        if "required" in value:
            props = value.get("properties", {})
            for index, item in self.array(value["required"], path + ".required", 32):
                self.check(
                    isinstance(item, str) and isinstance(props, dict) and item in props,
                    f"{path}.required[{index}]",
                    item,
                )
        if "$ref" in value:
            self.string(value["$ref"], path + ".$ref", r"#/\$defs/[A-Za-z0-9_]+")
        for key in ("anyOf", "oneOf"):
            if key in value:
                for index, item in self.array(value[key], _child(path, key), 8):
                    self.schema(item, f"{path}.{key}[{index}]", depth + 1)
        if "items" in value:
            self.schema(value["items"], path + ".items", depth + 1)
        if isinstance(value.get("additionalProperties"), dict):
            self.schema(value["additionalProperties"], path + ".additionalProperties", depth + 1)

    def tool_input(self, name, value, path, partial=False):
        if not self.check(isinstance(value, dict), path, value):
            return
        if not isinstance(name, str) or name not in profile.NATIVE_FIELDS:
            return
        if partial and value == {}:
            return
        required, optional = profile.NATIVE_FIELDS[name]
        self.obj(value, path, required, optional)
        for key in (required | optional) & value.keys():
            item, here = value[key], _child(path, key)
            if key in {"offset", "limit", "timeout"}:
                self.integer(
                    item, here, 0 if key == "offset" else 1, 120000 if key == "timeout" else 4096
                )
            elif key in {
                "allow_large",
                "replace_all",
                "run_in_background",
                "dangerouslyDisableSandbox",
            }:
                self.check(
                    type(item) is bool and (key == "replace_all" or item is False), here, item
                )
            else:
                self.string(item, here, r"[0-9,-]{1,40}" if key == "pages" else None)

    def caller(self, value, path):
        if not isinstance(value, dict):
            self.bad(path, value)
            return
        kind = value.get("type")
        required = (
            {"type", "tool_id"}
            if isinstance(kind, str) and kind in _CALLERS - {"direct"}
            else {"type"}
        )
        self.obj(value, path, required)
        self.enum(kind, path + ".type", _CALLERS)
        if "tool_id" in required:
            self.string(
                value.get("tool_id", _MISSING), path + ".tool_id", r"srvtoolu_[A-Za-z0-9_]+"
            )

    def block(self, value, path, partial=False, text_only=False):
        if not isinstance(value, dict):
            self.bad(path, value)
            return
        kind = value.get("type", _MISSING)
        self.enum(
            kind,
            path + ".type",
            {"text"} if text_only else {"text", "thinking", "tool_use", "tool_result"},
        )
        if kind == "text":
            self.obj(value, path, {"type", "text"}, {"cache_control", "citations"})
            self.string(value.get("text", _MISSING), path + ".text")
            if "citations" in value:
                self.check(
                    value["citations"] in (None, []), path + ".citations", value["citations"]
                )
        elif kind == "thinking":
            self.obj(value, path, {"type", "thinking", "signature"})
            self.string(value.get("thinking", _MISSING), path + ".thinking")
            self.string(value.get("signature", _MISSING), path + ".signature", maximum=131072)
        elif kind == "tool_use":
            self.obj(value, path, {"type", "id", "name", "input"}, {"cache_control", "caller"})
            self.string(value.get("id", _MISSING), path + ".id", r"[A-Za-z0-9_-]{1,128}")
            self.enum(value.get("name", _MISSING), path + ".name", profile.TOOLS)
            self.tool_input(
                value.get("name"), value.get("input", _MISSING), path + ".input", partial
            )
            if "caller" in value:
                self.caller(value["caller"], path + ".caller")
        elif kind == "tool_result":
            self.obj(value, path, {"type", "tool_use_id", "content"}, {"is_error", "cache_control"})
            self.string(value.get("tool_use_id", _MISSING), path + ".tool_use_id")
            if "is_error" in value:
                self.check(type(value["is_error"]) is bool, path + ".is_error", value["is_error"])
            self.content(value.get("content", _MISSING), path + ".content", text_only=True)
        else:
            for key in value.keys() - {"type"}:
                self.bad(_child(path, key), value[key])
        if "cache_control" in value:
            self.cache(value["cache_control"], path + ".cache_control")

    def content(self, value, path, maximum=64, text_only=False):
        if isinstance(value, str):
            return
        for index, item in self.array(value, path, maximum):
            self.block(item, f"{path}[{index}]", text_only=text_only)

    def context(self, value, path, response=False):
        key = "applied_edits" if response else "edits"
        if not self.obj(value, path, {key}):
            return
        for index, edit in self.array(value.get(key, _MISSING), path + "." + key, 4):
            here = f"{path}.{key}[{index}]"
            optional = (
                {"cleared_thinking_turns", "cleared_tool_uses", "cleared_input_tokens"}
                if response
                else {"keep"}
            )
            if not self.obj(edit, here, {"type"}, optional):
                continue
            self.enum(
                edit.get("type", _MISSING),
                here + ".type",
                {"clear_thinking_20251015", "clear_tool_uses_20250919"}
                if response
                else {"clear_thinking_20251015"},
            )
            if response:
                for field in optional & edit.keys():
                    self.integer(edit[field], _child(here, field))
            elif "keep" in edit and edit["keep"] != "all":
                keep = edit["keep"]
                if self.obj(keep, here + ".keep", {"type", "value"}):
                    self.enum(keep.get("type", _MISSING), here + ".keep.type", {"thinking_turns"})
                    self.integer(keep.get("value", _MISSING), here + ".keep.value", 1, 64)

    def output(self, value, path, required=False):
        if self.obj(value, path, {"effort"} if required else (), {"effort"}):
            if "effort" in value:
                self.enum(value["effort"], path + ".effort", _EFFORTS)

    def request(self, value, path="request"):
        if not self.obj(value, path, {"model", "messages", "max_tokens"}, profile.REQUEST_FIELDS):
            return
        self.check(
            bool(profile.model_name(value.get("model"))),
            path + ".model",
            value.get("model", _MISSING),
        )
        self.integer(value.get("max_tokens", _MISSING), path + ".max_tokens", 1, 128000)
        if "stream" in value:
            self.check(type(value["stream"]) is bool, path + ".stream", value["stream"])
        for index, item in self.array(value.get("messages", _MISSING), path + ".messages", 64, 1):
            here = f"{path}.messages[{index}]"
            if self.obj(item, here, {"role", "content"}, {"output_config"}):
                self.enum(
                    item.get("role", _MISSING), here + ".role", {"user", "assistant", "system"}
                )
                self.content(
                    item.get("content", _MISSING),
                    here + ".content",
                    text_only=item.get("role") == "system",
                )
                if "output_config" in item:
                    self.output(item["output_config"], here + ".output_config", required=True)
        if "system" in value:
            self.content(value["system"], path + ".system", 16, True)
        if "metadata" in value and self.obj(
            value["metadata"], path + ".metadata", optional={"user_id"}
        ):
            if "user_id" in value["metadata"]:
                self.string(value["metadata"]["user_id"], path + ".metadata.user_id", maximum=1024)
        if "thinking" in value:
            thinking, here = value["thinking"], path + ".thinking"
            if self.obj(thinking, here, {"type"}, {"budget_tokens", "display"}):
                self.enum(
                    thinking.get("type", _MISSING),
                    here + ".type",
                    {"adaptive", "enabled", "disabled"},
                )
                if thinking.get("type") == "enabled":
                    limit = value.get("max_tokens", 128000)
                    self.integer(
                        thinking.get("budget_tokens", _MISSING),
                        here + ".budget_tokens",
                        1024,
                        limit if type(limit) is int else 128000,
                    )
                elif "budget_tokens" in thinking:
                    self.bad(here + ".budget_tokens", thinking["budget_tokens"])
                if thinking.get("display") is not None:
                    self.string(thinking["display"], here + ".display", r"[a-z][a-z_]{0,31}")
        if "output_config" in value:
            self.output(value["output_config"], path + ".output_config")
        if "context_management" in value:
            self.context(value["context_management"], path + ".context_management")
        if "temperature" in value:
            item = value["temperature"]
            self.check(type(item) in {int, float} and 0 <= item <= 1, path + ".temperature", item)
        if "tool_choice" in value and self.obj(
            value["tool_choice"], path + ".tool_choice", {"type"}
        ):
            self.enum(
                value["tool_choice"].get("type", _MISSING), path + ".tool_choice.type", {"auto"}
            )
        for index, tool in self.array(value.get("tools", []), path + ".tools", 16):
            here = f"{path}.tools[{index}]"
            if not self.obj(tool, here, {"name", "description", "input_schema"}, {"cache_control"}):
                continue
            self.enum(tool.get("name", _MISSING), here + ".name", profile.TOOLS)
            self.string(tool.get("description", _MISSING), here + ".description")
            schema = tool.get("input_schema", _MISSING)
            self.schema(schema, here + ".input_schema")
            name = tool.get("name")
            if isinstance(name, str) and name in profile.NATIVE_FIELDS and isinstance(schema, dict):
                required, optional = profile.NATIVE_FIELDS[name]
                props = schema.get("properties", {})
                if isinstance(props, dict):
                    self.obj(props, here + ".input_schema.properties", required, optional)
                needed = schema.get("required", [])
                self.check(
                    isinstance(needed, list)
                    and all(isinstance(x, str) for x in needed)
                    and set(needed) == required,
                    here + ".input_schema.required",
                    needed,
                )
            if "cache_control" in tool:
                self.cache(tool["cache_control"], here + ".cache_control")

    def usage(self, value, path, delta=False, header=False):
        counters = {
            "input_tokens",
            "output_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
        }
        optional = counters | {"cache_creation", "service_tier", "inference_geo", "server_tool_use"}
        if delta:
            optional.add("output_tokens_details")
        if header:
            optional.add("speed")
        if not self.obj(
            value, path, {"output_tokens"} if delta else {"input_tokens", "output_tokens"}, optional
        ):
            return
        for key in counters & value.keys():
            self.integer(value[key], _child(path, key))
        for key, required, extra in (
            ("cache_creation", {"ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"}, set()),
            ("server_tool_use", set(), {"web_search_requests", "web_fetch_requests"}),
            ("output_tokens_details", {"thinking_tokens"}, set()),
        ):
            if key not in value or value[key] is None and key != "output_tokens_details":
                continue
            item, here = value[key], _child(path, key)
            if self.obj(item, here, required, extra):
                for field in (required | extra) & item.keys():
                    if key == "output_tokens_details":
                        self.check(
                            type(item[field]) is int and item[field] >= 0,
                            _child(here, field),
                            item[field],
                        )
                        continue
                    self.integer(
                        item[field],
                        _child(here, field),
                        maximum=0 if key == "server_tool_use" else 2_000_000,
                    )
        for key, choices in (
            ("service_tier", {None, "standard", "priority", "batch"}),
            ("inference_geo", {None, "not_available", "global", "us"}),
            ("speed", {"standard", "fast"}),
        ):
            if key in value:
                self.enum(value[key], _child(path, key), choices)

    def response(self, value, path="response", header=False):
        optional = {"context_management", "container"}
        if header:
            optional |= {"diagnostics", "stop_details"}
        if not self.obj(value, path, profile.MESSAGE_FIELDS, optional):
            return
        self.string(value.get("id", _MISSING), path + ".id", r"msg_[A-Za-z0-9_]{1,64}")
        self.enum(value.get("type", _MISSING), path + ".type", {"message"})
        self.enum(value.get("role", _MISSING), path + ".role", {"assistant"})
        self.check(
            bool(profile.model_name(value.get("model"))),
            path + ".model",
            value.get("model", _MISSING),
        )
        self.enum(
            value.get("stop_reason", _MISSING),
            path + ".stop_reason",
            {None, "end_turn", "tool_use", "max_tokens"},
        )
        for key in {"stop_sequence", "container", "diagnostics", "stop_details"} & value.keys():
            self.check(value[key] is None, _child(path, key), value[key])
        self.usage(value.get("usage", _MISSING), path + ".usage", header=header)
        if value.get("context_management") is not None:
            self.context(value["context_management"], path + ".context_management", response=True)
        for index, block in self.array(value.get("content", _MISSING), path + ".content", 64):
            self.block(block, f"{path}.content[{index}]")

    def sse(self, body):
        if not isinstance(body, bytes):
            self.bad("response.events", body)
            return
        try:
            frames = body.decode("utf-8").replace("\r\n", "\n").strip().split("\n\n")
        except UnicodeError:
            self.bad("response.events", body)
            return
        started, stopped, blocks = False, False, {}
        for number, frame in enumerate(frames):
            path = f"response.events[{number}]"
            lines = frame.splitlines()
            if (
                len(lines) != 2
                or not lines[0].startswith("event: ")
                or not lines[1].startswith("data: ")
            ):
                self.bad(path, frame)
                continue
            try:
                value = json.loads(lines[1][6:])
            except (ValueError, RecursionError):
                self.bad(path, frame)
                continue
            if not isinstance(value, dict):
                self.bad(path, value)
                continue
            kind = value.get("type", _MISSING)
            self.check(isinstance(kind, str) and kind == lines[0][7:], path + ".type", kind)
            if stopped or not started and kind != "message_start":
                self.bad(path + ".type", kind)
            if kind == "message_start":
                self.obj(value, path, {"type", "message"})
                self.check(not started, path + ".type", kind)
                started = True
                self.response(value.get("message", _MISSING), path + ".message", header=True)
            elif kind == "content_block_start":
                self.obj(value, path, {"type", "index", "content_block"})
                index = value.get("index", _MISSING)
                self.integer(index, path + ".index", 0, 63)
                self.block(
                    value.get("content_block", _MISSING), path + ".content_block", partial=True
                )
                if type(index) is int:
                    self.check(index not in blocks, path + ".index", index)
                    blocks[index] = {
                        "block": value.get("content_block"),
                        "parts": [],
                        "closed": False,
                    }
            elif kind == "content_block_delta":
                self.obj(value, path, {"type", "index", "delta"})
                index, delta = value.get("index", _MISSING), value.get("delta", _MISSING)
                self.integer(index, path + ".index", 0, 63)
                active = blocks.get(index) if type(index) is int else None
                self.check(active is not None and not active["closed"], path + ".index", index)
                field_types = {
                    "text_delta": "text",
                    "input_json_delta": "partial_json",
                    "thinking_delta": "thinking",
                    "signature_delta": "signature",
                }
                dtype = delta.get("type") if isinstance(delta, dict) else None
                field = field_types.get(dtype) if isinstance(dtype, str) else None
                if self.obj(
                    delta,
                    path + ".delta",
                    {"type"} | ({field} if field else set()),
                    {"estimated_tokens"},
                ):
                    if "estimated_tokens" in delta:
                        estimate = delta["estimated_tokens"]
                        self.check(
                            estimate is None or (type(estimate) is int and estimate >= 0),
                            path + ".delta.estimated_tokens",
                            estimate,
                        )
                    self.enum(dtype, path + ".delta.type", set(field_types))
                    if field:
                        self.string(delta.get(field, _MISSING), path + ".delta." + field)
                        if active and field == "partial_json" and isinstance(delta.get(field), str):
                            active["parts"].append(delta[field])
                    block = active["block"] if active else None
                    if isinstance(block, dict) and field:
                        expected = {
                            "text": "text",
                            "partial_json": "tool_use",
                            "thinking": "thinking",
                            "signature": "thinking",
                        }[field]
                        self.check(block.get("type") == expected, path + ".delta.type", dtype)
            elif kind == "content_block_stop":
                self.obj(value, path, {"type", "index"})
                index = value.get("index", _MISSING)
                self.integer(index, path + ".index", 0, 63)
                active = blocks.get(index) if type(index) is int else None
                self.check(active is not None and not active["closed"], path + ".index", index)
                if active:
                    active["closed"] = True
                    block = active["block"]
                    if (
                        isinstance(block, dict)
                        and block.get("type") == "tool_use"
                        and active["parts"]
                    ):
                        try:
                            args = json.loads("".join(active["parts"]))
                        except (ValueError, RecursionError):
                            self.bad(path + ".input", "")
                        else:
                            self.tool_input(block.get("name"), args, path + ".input")
            elif kind == "message_delta":
                self.obj(value, path, {"type", "delta", "usage"}, {"context_management"})
                delta = value.get("delta", _MISSING)
                if self.obj(
                    delta,
                    path + ".delta",
                    {"stop_reason", "stop_sequence"},
                    {"container", "stop_details"},
                ):
                    self.enum(
                        delta.get("stop_reason", _MISSING),
                        path + ".delta.stop_reason",
                        {None, "end_turn", "tool_use", "max_tokens"},
                    )
                    for key in {"stop_sequence", "container", "stop_details"} & delta.keys():
                        self.check(delta[key] is None, path + ".delta." + key, delta[key])
                self.usage(value.get("usage", _MISSING), path + ".usage", delta=True)
                if value.get("context_management") is not None:
                    self.context(
                        value["context_management"], path + ".context_management", response=True
                    )
            elif kind in ("message_stop", "ping"):
                self.obj(value, path, {"type"})
                if kind == "message_stop":
                    stopped = True
                    if any(not block["closed"] for block in blocks.values()):
                        self.bad(path + ".type", kind)
            else:
                self.obj(value, path, {"type"})
                self.bad(path + ".type", kind)
        if not started or not stopped:
            self.bad("response.events", [])


def _collect(method, value, path):
    collector = _Collector()
    try:
        getattr(collector, method)(value)
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        # Diagnostic failure must neither authorize nor expose parser/exception text.
        collector.bad(path, value)
    return collector.result()


def collect_request_violations(payload):
    return _collect("request", payload, "request")


def collect_response_violations(payload):
    return _collect("response", payload, "response")


def collect_sse_violations(body):
    return _collect("sse", body, "response.events")
