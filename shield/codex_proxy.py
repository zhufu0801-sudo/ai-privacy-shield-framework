"""Minimal synthetic Responses profile; desktop and official wire compatibility pending."""

import json

from shield.kernel import Denied
from shield.model_proxy import ModelProxy, ProxyResult, SyntheticReceiver


class CodexProxy(ModelProxy):
    def __init__(self, kernel, ledger):
        super().__init__(kernel, ledger, SyntheticReceiver())
        self.client = "codex"

    async def request(self, context, payload, **kwargs):
        if (
            not isinstance(payload, dict)
            or set(payload) - {"model", "input", "stream"}
            or payload.get("model") != "mock-model"
            or not isinstance(payload.get("input"), str)
            or type(payload.get("stream", False)) is not bool
        ):
            raise Denied("CODEX_PROFILE_UNSUPPORTED")
        result = await super().request(
            context,
            {
                "model": "mock-model",
                "max_tokens": 128,
                "stream": False,
                "messages": [{"role": "user", "content": payload["input"]}],
            },
            **kwargs,
        )
        text = json.loads(result.body)["content"][0]["text"]
        response = {
            "id": "resp_" + result.operation,
            "object": "response",
            "status": "completed",
            "model": "mock-model",
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": text}],
                }
            ],
        }
        if payload.get("stream"):
            events = [
                {"type": "response.output_text.delta", "delta": text},
                {"type": "response.completed", "response": response},
            ]
            body = "".join(
                "data: " + json.dumps(e, ensure_ascii=False) + "\n\n" for e in events
            ).encode()
            return ProxyResult(result.operation, body, "text/event-stream", True)
        return ProxyResult(
            result.operation,
            json.dumps(response, ensure_ascii=False).encode(),
            "application/json",
            True,
        )
