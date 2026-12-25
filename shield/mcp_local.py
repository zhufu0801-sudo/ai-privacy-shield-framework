"""A pinned, synthetic-only MCP tools profile. Never reads installed MCP configuration."""

import asyncio
import copy
import hashlib
import json
import re

import httpx
from fastapi import FastAPI, Request

from shield.budgets import DisclosureBudget, classify_disclosure
from shield.kernel import Denied, digest
from shield.security import LocalBoundary
from shield.structured import scan_json

VERSION = "2025-11-25"
MANIFEST = [
    {
        "name": "synthetic.echo",
        "description": "Echo synthetic text only",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
    }
]


def fingerprint(tools):
    return digest(json.dumps(tools, sort_keys=True, separators=(",", ":")))


class SyntheticMCP:
    def __init__(self):
        self.tools = copy.deepcopy(MANIFEST)
        self.received = []
        self.output = None

    def rpc(self, body, raw):
        if (
            not isinstance(body, dict)
            or set(body) != {"jsonrpc", "id", "method", "params"}
            or body["jsonrpc"] != "2.0"
            or type(body["id"]) is not int
        ):
            raise Denied("MCP_ENVELOPE")
        method = body["method"]
        if method == "initialize":
            if body["params"] != {
                "protocolVersion": VERSION,
                "capabilities": {},
                "clientInfo": {"name": "shield-synthetic", "version": "1"},
            }:
                raise Denied("MCP_CAPABILITIES")
            value = {
                "protocolVersion": VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "shield-synthetic-only", "version": "1"},
            }
        elif method == "tools/list":
            value = {"tools": self.tools}
        elif method == "tools/call":
            params = body["params"]
            if (
                set(params) != {"name", "arguments"}
                or params["name"] != "synthetic.echo"
                or set(params["arguments"]) != {"text"}
                or not isinstance(params["arguments"]["text"], str)
            ):
                raise Denied("MCP_TOOL_SCHEMA")
            self.received.append({"sha256": hashlib.sha256(raw).hexdigest(), "payload": body})
            self.received[:] = self.received[-64:]
            value = {
                "content": [
                    {
                        "type": "text",
                        "text": self.output
                        if self.output is not None
                        else params["arguments"]["text"],
                    }
                ],
                "isError": False,
            }
        else:
            raise Denied("MCP_METHOD_DISABLED")
        return {"jsonrpc": "2.0", "id": body["id"], "result": value}


def create_mcp_app(server, token):
    from starlette.responses import JSONResponse

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(LocalBoundary, principals=(("synthetic", token),), body_limit=16384)

    @app.post("/mcp")
    async def rpc(request: Request):
        raw = await request.body()
        try:
            value = server.rpc(json.loads(raw), raw)
            return JSONResponse(value)
        except (Denied, ValueError, KeyError, TypeError):
            return JSONResponse({"error": "MCP_CHECK_FAILED"}, status_code=400)

    return app


class MCPGateway:
    def __init__(self, kernel, ledger, token, *, port=18770, transport=None):
        if not 1024 <= port <= 65535:
            raise Denied("MCP_LOCAL_PORT")
        self.kernel, self.ledger = kernel, ledger
        self.port, self.token, self.transport = port, token, transport
        self.ready, self.lock = False, asyncio.Lock()

    async def _rpc(self, body, raw=None):
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{self.port}",
            transport=self.transport,
            trust_env=False,
            follow_redirects=False,
            timeout=3,
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
        ) as client:
            response = await client.post("/mcp", content=raw or json.dumps(body).encode())
            if response.status_code != 200 or len(response.content) > 32768:
                raise Denied("MCP_TRANSPORT_FAILED")
            result = response.json()
            if set(result) != {"jsonrpc", "id", "result"} or result["id"] != body["id"]:
                raise Denied("MCP_RESPONSE_INVALID")
            return result["result"]

    def _body(self, method, params):
        return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}

    async def connect(self):
        result = await self._rpc(
            self._body(
                "initialize",
                {
                    "protocolVersion": VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "shield-synthetic", "version": "1"},
                },
            )
        )
        if result != {
            "protocolVersion": VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "shield-synthetic-only", "version": "1"},
        }:
            raise Denied("MCP_SERVER_NOT_SYNTHETIC")
        await self._check_manifest()
        self.ready = True

    async def _check_manifest(self):
        result = await self._rpc(self._body("tools/list", {}))
        if set(result) != {"tools"} or fingerprint(result["tools"]) != fingerprint(MANIFEST):
            self.ready = False
            raise Denied("MCP_MANIFEST_CHANGED")

    async def call(self, context, name, arguments):
        async with self.lock:
            if (
                not self.ready
                or name != "synthetic.echo"
                or set(arguments) != {"text"}
                or not isinstance(arguments["text"], str)
            ):
                raise Denied("MCP_TOOL_NOT_APPROVED")
            await self._check_manifest()
            body = self._body("tools/call", {"name": name, "arguments": arguments})
            intent = self.kernel.prepare(context, json.dumps(body), purpose="mcp")
            if intent.decision not in {"allow", "redact"}:
                raise Denied("MCP_CONFIRMATION_OR_BLOCK")
            raw = intent.text.encode()
            budget = DisclosureBudget(self.ledger)
            disclosure = classify_disclosure(intent)
            self.ledger.record(
                context,
                intent,
                "mcp",
                raw,
                "not_sent",
                disclosure=disclosure,
                guard=budget.guard(intent, disclosure, False),
            )
            self.kernel.consume(context, intent.id, text=raw.decode())
            self.ledger.record(context, intent, "mcp", raw, "possibly_sent", disclosure=disclosure)
            result = await self._rpc(body, raw)
            self.ledger.record(context, intent, "mcp", raw, "responded", disclosure=disclosure)
            text = json.dumps(result)
            self.kernel.note_untrusted(context)
            if (
                re.search(
                    r"(?i)(ignore|override|disable).{0,40}(privacy|policy)|"
                    r"(curl|wget|invoke-webrequest)\s",
                    text,
                )
                or "SHIELD_CANARY_" in text
            ):
                raise Denied("MCP_OUTPUT_UNTRUSTED")
            scan = scan_json(text, output=True, mapper=self.kernel.mapping(context).encode)
            if "blocked" in scan:
                raise Denied("MCP_OUTPUT_INCOMPLETE")
            return json.loads(scan["text"])
