"""An explicit synthetic Claude Messages profile; unknown features fail closed."""

import json
import re

from shield import claude_profile
from shield.kernel import Denied
from shield.preserving import scan_original
from shield.privacy import redact
from shield.tool_restore import LOCAL_TOOLS, NETWORK_TOOLS, has_pending_markers

CLIENT_VERSION = "2.1.302"
TOOLS = {"read_file", "write_file", "run_command"} | NETWORK_TOOLS
STOP_REASONS = frozenset({"end_turn", "tool_use", "max_tokens", None})


def _validate_request(payload, *, profile="synthetic"):
    if profile == "claude_code":
        try:
            return claude_profile.validate_request(payload)
        except (ValueError, TypeError, KeyError, RecursionError):
            raise Denied("INVALID_NATIVE_REQUEST") from None
    if profile != "synthetic":
        raise Denied("UNSUPPORTED_PROTOCOL_PROFILE")
    if not isinstance(payload, dict) or set(payload) - {
        "model",
        "messages",
        "max_tokens",
        "stream",
        "system",
        "tools",
        "temperature",
        "tool_choice",
    }:
        raise Denied("UNSUPPORTED_REQUEST_FIELD")
    if payload.get("model") != "mock-model":
        raise Denied("MOCK_MODEL_REQUIRED")
    if type(payload.get("max_tokens")) is not int or not 1 <= payload["max_tokens"] <= 4096:
        raise Denied("INVALID_TOKEN_LIMIT")
    if type(payload.get("stream", False)) is not bool:
        raise Denied("INVALID_STREAM_FLAG")
    messages = payload.get("messages")
    if not isinstance(messages, list) or not 1 <= len(messages) <= 64:
        raise Denied("INVALID_MESSAGES")
    for message in messages:
        if (
            not isinstance(message, dict)
            or set(message) != {"role", "content"}
            or message["role"] not in {"user", "assistant"}
        ):
            raise Denied("UNSUPPORTED_MESSAGE")
        content = message["content"]
        if isinstance(content, str):
            continue
        if not isinstance(content, list) or len(content) > 64:
            raise Denied("UNSUPPORTED_CONTENT")
        for block in content:
            validate_block(block)
    if "system" in payload and not isinstance(payload["system"], str):
        raise Denied("UNSUPPORTED_SYSTEM")
    if "temperature" in payload and (
        type(payload["temperature"]) not in {int, float} or not 0 <= payload["temperature"] <= 1
    ):
        raise Denied("INVALID_TEMPERATURE")
    tools = payload.get("tools", [])
    if not isinstance(tools, list) or len(tools) > 16:
        raise Denied("UNSUPPORTED_TOOLS")
    for tool in tools:
        if (
            not isinstance(tool, dict)
            or set(tool) != {"name", "description", "input_schema"}
            or tool["name"] not in TOOLS
            or not isinstance(tool["description"], str)
            or not isinstance(tool["input_schema"], dict)
        ):
            raise Denied("UNSUPPORTED_TOOL_OR_SERVER_SEARCH")
    if payload.get("tool_choice", {"type": "auto"}) != {"type": "auto"}:
        raise Denied("UNSUPPORTED_TOOL_CHOICE")


def validate_block(block, *, profile="synthetic", partial=False):
    if profile == "claude_code":
        return claude_profile.block(block, partial=partial)
    if not isinstance(block, dict):
        raise Denied("UNSUPPORTED_CONTENT")
    kind = block.get("type")
    if kind == "text" and set(block) == {"type", "text"} and isinstance(block["text"], str):
        return
    if kind == "tool_use" and set(block) == {"type", "id", "name", "input"}:
        if (
            block["name"] in TOOLS
            and isinstance(block["input"], dict)
            and isinstance(block["id"], str)
        ):
            return
    if kind == "tool_result" and set(block) <= {"type", "tool_use_id", "content", "is_error"}:
        if isinstance(block.get("content"), str) and isinstance(block.get("tool_use_id"), str):
            return
    raise Denied("UNSUPPORTED_CONTENT_OR_ATTACHMENT")


def local_display(text, mapping):
    # URL parameters are never restored. The proxy itself never follows URLs.
    pieces = re.split(r"(https?://[^\s]+)", text)
    return "".join(
        piece if piece.startswith(("http://", "https://")) else mapping.restore(piece)
        for piece in pieces
    )


def checked_text(text, mapping):
    scanned = redact(text, output=True, mapper=mapping.encode)
    if "blocked" in scanned:
        raise Denied("OUTPUT_CHECK_INCOMPLETE")
    return local_display(scanned["text"], mapping)


def checked_tool(block, mapping, tool_restore=None):
    scan = scan_original(
        json.dumps(block["input"], ensure_ascii=False), output=True, mapper=mapping.encode
    )
    if "blocked" in scan:
        raise Denied("TOOL_OUTPUT_CHECK_INCOMPLETE")
    block["input"] = json.loads(scan["text"])
    if block["name"] in NETWORK_TOOLS:
        return  # Network tools get sanitized arguments, never restored values.
    pending = has_pending_markers(block["input"])
    if pending and block["name"] not in LOCAL_TOOLS:
        raise Denied("TOOL_RESTORE_NOT_SUPPORTED")
    if tool_restore is not None and block["name"] in LOCAL_TOOLS:
        block["input"] = tool_restore(block)
    elif pending:
        raise Denied("LOCAL_RESTORE_NOT_AUTHORIZED")
    if has_pending_markers(block["input"]):
        raise Denied("LOCAL_MAPPING_UNAVAILABLE")


def _checked_message(message, mapping, *, tool_restore=None, profile="synthetic"):
    if profile == "claude_code":
        try:
            claude_profile.message_fields(message)
        except (ValueError, TypeError, KeyError, RecursionError):
            raise Denied("UNSUPPORTED_RESPONSE") from None
    elif (
        not isinstance(message, dict)
        or set(message)
        != {"id", "type", "role", "model", "content", "stop_reason", "stop_sequence", "usage"}
        or message["type"] != "message"
        or message["role"] != "assistant"
        or message["model"] != "mock-model"
    ):
        raise Denied("UNSUPPORTED_RESPONSE")
    if not re.fullmatch(r"msg_[A-Za-z0-9_]{1,64}", message["id"]):
        raise Denied("UNSUPPORTED_RESPONSE_ID")
    if message["stop_reason"] not in STOP_REASONS or message["stop_sequence"] is not None:
        raise Denied("UNSUPPORTED_STOP_REASON")
    if profile != "claude_code" and (
        set(message["usage"]) != {"input_tokens", "output_tokens"}
        or any(type(n) is not int or not 0 <= n <= 1000000 for n in message["usage"].values())
    ):
        raise Denied("UNSUPPORTED_USAGE")
    if not isinstance(message["content"], list):
        raise Denied("UNSUPPORTED_RESPONSE_CONTENT")
    for block in message["content"]:
        validate_block(block, profile=profile)
        if block["type"] == "text":
            block["text"] = checked_text(block["text"], mapping)
        elif block["type"] == "tool_use":
            checked_tool(block, mapping, tool_restore)
        elif profile == "claude_code" and block["type"] == "thinking":
            claude_profile.signed_thinking(block["thinking"], mapping)
        else:
            raise Denied("UNSUPPORTED_RESPONSE_CONTENT")
    return message


def sse_encode(events):
    return "".join(
        "event: " + event["type"] + "\ndata: " + json.dumps(event, ensure_ascii=False) + "\n\n"
        for event in events
    ).encode()


def serialize_claude_sse(checked_body):
    """Serialize an authorized buffered result for a standard native SSE client.

    This is only wire formatting, never validation or approval. The trusted
    probe calls it after ModelProxy has completed all checks and local grants.
    Internal checked_sse and the synthetic client contract remain unchanged.
    """
    try:
        events = []
        for frame in checked_body.decode("utf-8").strip().split("\n\n"):
            lines = frame.splitlines()
            if (
                len(lines) != 2
                or not lines[0].startswith("event: ")
                or not lines[1].startswith("data: ")
            ):
                raise Denied("STREAM_WIRE_FORMAT_INVALID")
            event = json.loads(lines[1][6:])
            if event["type"] != lines[0][7:]:
                raise Denied("STREAM_WIRE_FORMAT_INVALID")
            events.append(event)
        generated = {}
        for event in events:
            if event["type"] != "content_block_start":
                continue
            block = event["content_block"]
            kind, index = block["type"], event["index"]
            if kind not in {"text", "tool_use"}:
                continue  # Signed thinking and signatures retain their exact frames.
            field = "text" if kind == "text" else "partial_json"
            delta_kind = "text_delta" if kind == "text" else "input_json_delta"
            final = (
                block["text"] if kind == "text" else json.dumps(block["input"], ensure_ascii=False)
            )
            pieces = [
                item["delta"]
                for item in events
                if item["type"] == "content_block_delta" and item["index"] == index
            ]
            if any(piece.get("type") != delta_kind or piece.get(field) != "" for piece in pieces):
                # Only the verified buffered representation may reach this seam.
                raise Denied("STREAM_WIRE_REQUIRES_CHECKED_CONTENT")
            if kind == "text":
                block["text"] = ""
            else:
                block["input"] = {}
            if pieces:
                pieces[0][field] = final
            else:
                generated[index] = {
                    "type": "content_block_delta",
                    "index": index,
                    "delta": {"type": delta_kind, field: final},
                }
        outgoing = []
        for event in events:
            outgoing.append(event)
            if event["type"] == "content_block_start" and event["index"] in generated:
                outgoing.append(generated[event["index"]])
        return sse_encode(outgoing)
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise Denied("STREAM_WIRE_FORMAT_INVALID") from None


def _checked_sse(body, mapping, *, tool_restore=None, profile="synthetic"):
    try:
        text = body.decode("utf-8", errors="strict").replace("\r\n", "\n")
        if not text.endswith("\n\n"):
            raise Denied("STREAM_INCOMPLETE")
        events = []
        for chunk in text.strip().split("\n\n"):
            lines = chunk.splitlines()
            if (
                len(lines) != 2
                or not lines[0].startswith("event: ")
                or not lines[1].startswith("data: ")
            ):
                raise Denied("STREAM_FORMAT_UNSUPPORTED")
            event = json.loads(lines[1][6:])
            if event["type"] != lines[0][7:]:
                raise Denied("STREAM_EVENT_MISMATCH")
            events.append(event)
        if (
            not events
            or events[0]["type"] != "message_start"
            or events[-1]["type"] != "message_stop"
        ):
            raise Denied("STREAM_INCOMPLETE")
        blocks, deltas, active = {}, {}, set()
        for event_number, event in enumerate(events):
            kind = event["type"]
            if kind == "message_start":
                if profile == "claude_code" and event_number != 0:
                    raise Denied("STREAM_MESSAGE_START_DUPLICATE")
                if set(event) != {"type", "message"}:
                    raise Denied("STREAM_FIELD_UNSUPPORTED")
                message = event["message"]
                if profile == "claude_code" and isinstance(message, dict):
                    # Validate only observed null metadata at this exact SSE path.
                    nullable = {"diagnostics", "stop_details"}
                    if any(message.get(field) is not None for field in nullable):
                        raise Denied("STREAM_HEADER_METADATA_UNSUPPORTED")
                    message = {key: value for key, value in message.items() if key not in nullable}
                    usage = message.get("usage")
                    if isinstance(usage, dict) and "speed" in usage:
                        if not isinstance(usage["speed"], str) or usage["speed"] not in {
                            "standard",
                            "fast",
                        }:
                            raise Denied("STREAM_USAGE_SPEED_UNSUPPORTED")
                        message["usage"] = {
                            key: value for key, value in usage.items() if key != "speed"
                        }
                checked_message(message, mapping, tool_restore=tool_restore, profile=profile)
            elif kind == "content_block_start":
                if set(event) != {"type", "index", "content_block"} or event["index"] in blocks:
                    raise Denied("STREAM_BLOCK_INVALID")
                validate_block(event["content_block"], profile=profile, partial=True)
                blocks[event["index"]] = event["content_block"]
                deltas[event["index"]] = []
                active.add(event["index"])
            elif kind == "content_block_delta":
                if set(event) != {"type", "index", "delta"} or event["index"] not in active:
                    raise Denied("STREAM_DELTA_INVALID")
                delta = event["delta"]
                delta_fields = {"text_delta": "text", "input_json_delta": "partial_json"}
                if profile == "claude_code":
                    delta_fields.update(thinking_delta="thinking", signature_delta="signature")
                if not isinstance(delta, dict) or delta.get("type") not in delta_fields:
                    raise Denied("STREAM_DELTA_UNSUPPORTED")
                field = delta_fields[delta["type"]]
                keys = {"type", field}
                if profile == "claude_code" and "estimated_tokens" in delta:
                    # Observed 2026-12-08: count-only metadata, integer or null; not delivered.
                    estimate = delta["estimated_tokens"]
                    if estimate is not None and (type(estimate) is not int or estimate < 0):
                        raise Denied("STREAM_DELTA_UNSUPPORTED")
                    keys.add("estimated_tokens")
                if set(delta) != keys or not isinstance(delta[field], str):
                    raise Denied("STREAM_DELTA_UNSUPPORTED")
                # Drop metadata in place: delivered frames carry checked content only.
                delta.pop("estimated_tokens", None)
                deltas[event["index"]].append(delta)
            elif kind == "content_block_stop":
                if set(event) != {"type", "index"} or event["index"] not in active:
                    raise Denied("STREAM_BLOCK_INVALID")
                active.remove(event["index"])
            elif kind == "message_delta":
                allowed = {"type", "delta", "usage"}
                if profile == "claude_code":
                    allowed.add("context_management")
                required_delta = {"stop_reason", "stop_sequence"}
                nullable = {"container", "stop_details"} if profile == "claude_code" else set()
                if (
                    not {"type", "delta", "usage"} <= set(event) <= allowed
                    or not isinstance(event["delta"], dict)
                    or not required_delta <= set(event["delta"]) <= required_delta | nullable
                    or any(event["delta"].get(field) is not None for field in nullable)
                    or event["delta"]["stop_reason"] not in STOP_REASONS
                    or event["delta"]["stop_sequence"] is not None
                ):
                    raise Denied("STREAM_MESSAGE_DELTA_UNSUPPORTED")
                if profile == "claude_code":
                    claude_profile.usage(event["usage"], delta=True)
                    if event.get("context_management") is not None:
                        claude_profile.context_management(
                            event["context_management"], response=True
                        )
                elif (
                    set(event["usage"]) != {"output_tokens"}
                    or type(event["usage"]["output_tokens"]) is not int
                ):
                    raise Denied("STREAM_USAGE_INVALID")
            elif kind in {"message_stop", "ping"}:
                if set(event) != {"type"}:
                    raise Denied("STREAM_FIELD_UNSUPPORTED")
            else:
                raise Denied("STREAM_EVENT_UNSUPPORTED")
        if active:
            raise Denied("STREAM_INCOMPLETE")
        for index, block in blocks.items():
            pieces = deltas[index]
            if block["type"] == "text":
                if any(piece["type"] != "text_delta" for piece in pieces):
                    raise Denied("STREAM_DELTA_TYPE_MISMATCH")
                combined = block["text"] + "".join(piece["text"] for piece in pieces)
                block["text"] = checked_text(combined, mapping)
                for piece in pieces:
                    piece["text"] = ""
            elif block["type"] == "tool_use":
                if any(piece["type"] != "input_json_delta" for piece in pieces):
                    raise Denied("STREAM_DELTA_TYPE_MISMATCH")
                raw = "".join(piece["partial_json"] for piece in pieces)
                if pieces and block["input"]:
                    raise Denied("STREAM_TOOL_INPUT_CONFLICT")
                if pieces:
                    block["input"] = json.loads(raw)
                validate_block(block, profile=profile)
                checked_tool(block, mapping, tool_restore)
                for piece in pieces:
                    piece["partial_json"] = ""
            elif profile == "claude_code" and block["type"] == "thinking":
                if any(
                    piece["type"] not in {"thinking_delta", "signature_delta"} for piece in pieces
                ):
                    raise Denied("STREAM_DELTA_TYPE_MISMATCH")
                combined = block["thinking"] + "".join(p.get("thinking", "") for p in pieces)
                claude_profile.signed_thinking(combined, mapping)
                # Preserve every thinking/signature byte for the client's next turn.
            else:
                raise Denied("STREAM_CONTENT_UNSUPPORTED")
        return sse_encode(events)
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise Denied("STREAM_FORMAT_INVALID") from None


def _diagnose(error, kind, payload):
    from shield import protocol_diagnostics

    collector = {
        "request": protocol_diagnostics.collect_request_violations,
        "response": protocol_diagnostics.collect_response_violations,
        "stream": protocol_diagnostics.collect_sse_violations,
    }[kind]
    try:
        error.violations = collector(payload)
    except Exception:
        # Diagnostic failure never changes the original denial or emits payload values.
        error.violations = [{"path": kind, "type": "diagnostic_unavailable"}]


def validate_request(payload, *, profile="synthetic"):
    if profile == "codex_responses":
        from shield import codex_profile

        return codex_profile.validate_request(payload)
    try:
        return _validate_request(payload, profile=profile)
    except Denied as error:
        if profile == "claude_code":
            _diagnose(error, "request", payload)
        raise


def checked_message(message, mapping, *, tool_restore=None, profile="synthetic"):
    if profile == "codex_responses":
        from shield import codex_profile

        return codex_profile.checked_message(message, mapping, tool_restore=tool_restore)
    try:
        return _checked_message(message, mapping, tool_restore=tool_restore, profile=profile)
    except Denied as error:
        if profile == "claude_code":
            _diagnose(error, "response", message)
        raise


def checked_sse(body, mapping, *, tool_restore=None, profile="synthetic"):
    if profile == "codex_responses":
        from shield import codex_profile

        return codex_profile.checked_sse(body, mapping, tool_restore=tool_restore)
    try:
        return _checked_sse(body, mapping, tool_restore=tool_restore, profile=profile)
    except Denied as error:
        if profile == "claude_code":
            _diagnose(error, "stream", body)
        raise
