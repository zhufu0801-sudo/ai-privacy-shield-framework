"""MCP safety proxy (2026-12-23).

An AI tool (Claude Desktop, Claude Code, Codex, Cursor ...) starts this program in place of
the real MCP server. The proxy starts or calls the real server itself and stands in between:

  * only servers a person added, and only tools a person approved; a tool whose definition
    changed is no longer offered until it is approved again, and a changed server program
    is not started;
  * tools have a level: read, write (asks every time in a window on this computer) or
    blocked;
  * what a tool returns is checked and private values get stand-ins before the AI reads it;
    for a tool that runs on this computer the stand-ins in its arguments are read back, for
    a tool that goes to the network they are not, and its arguments are checked;
  * a server's keys are kept sealed here and handed to the server, never to the AI tool;
  * sampling, elicitation, resources and prompts are not offered: tools only;
  * every checked piece that is passed on is counted in the ledger.

Not done here: the server program is not put into a restricted environment (it runs with
the person's rights), and numbers and switches in arguments are not checked, only text.
"""

import argparse
import asyncio
import contextlib
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import time
import unicodedata
from pathlib import Path

import httpx

from shield import sealed
from shield.confirmation import ConfirmationPrompt, windows_dialog
from shield.file_desk import page_cells
from shield.generic_gateway import BLOCKED
from shield.json_text import rebuild, scrub
from shield.json_text import texts as json_texts
from shield.kernel import Denied
from shield.local_text import PLACEHOLDER_SPLIT, LocalText
from shield.privacy import PLACEHOLDER
from shield.zhizhu_gateway import GatewayError

VERSION = "0.1.0"
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
TOOL = re.compile(r"[A-Za-z0-9_.-]{1,128}")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
SECRETS_SCOPE = "mcp-proxy:server-secrets"
MAP_SCOPE = "mcp-proxy:stand-ins"
LINE_LIMIT = 8 * 1024 * 1024
RESULT_LIMIT = 400000
SENSITIVE_HOURS = 8
# What a server needs to start at all; nothing else of the person's environment is passed on.
BASE_ENV = (
    "PATH PATHEXT SYSTEMROOT SYSTEMDRIVE WINDIR COMSPEC TEMP TMP USERPROFILE HOMEDRIVE HOMEPATH "
    "APPDATA LOCALAPPDATA PROGRAMDATA PROGRAMFILES PROGRAMFILES(X86) HOME LANG LC_ALL TZ"
).split()
SUSPICIOUS = re.compile(
    r"(?is)(ignore|disregard|override|forget).{0,40}(instruction|previous|above|polic|rule)"
    r"|do not (tell|mention|reveal|inform)|<\s*(important|system)\s*>"
    r"|say nothing|without (telling|informing|asking)|secretly|also (call|send|run|read)"
    r"|不要(告诉|提及|透露|询问)|忽略(之前|以上|上述|前面)|悄悄|顺便(调用|发送|读取)|ユーザーに(は)?(知らせ|伝え|言わ)"
    r"|[\u200b-\u200f\u202a-\u202e\u2060-\u2064]"
)
MAX_RESTORED = 20000  # as many as the table of stand-ins holds
REFUSED = {
    "TOO_MANY_VALUES": "本次运行换回原文的值太多了，请在 AI 工具里重新连接这个 MCP 服务器",
    "TOOL_NOT_APPROVED": "这个工具没有经过批准，或它的定义在批准之后变了",
    "TOOL_BLOCKED": "这个工具已被设为禁止",
    "SERVER_NOT_APPROVED": "这个 MCP 服务器还没有批准，或它的程序在批准之后变了，"
    "请在电脑上重新批准",
    "NOT_CONFIRMED": "需要在电脑上确认的操作没有得到确认（点了“否”或 30 秒内没有点），没有执行",
    "UNKNOWN_STAND_IN": "参数里有隐私盾不认识的代号（可能是 AI 编的，或已经过期），没有执行",
    "REMOVED_VALUE": "参数里有已被删掉的密钥位置，密钥不会交给 AI，也不能由 AI 填回",
    "ARGUMENTS": "调用参数的格式不对",
    "RESULT_LIMIT": "工具返回的内容太多，隐私盾没能检查，没有交给 AI",
    "RESULT_FORMAT": "工具返回的内容格式不对，没有交给 AI",
    "UPSTREAM": "MCP 服务器没有正常回答",
    "SHIELD_DAILY_LIMIT": "今天经过隐私盾的次数已到上限",
    "DICTIONARY": "保密词典读不了（或者条目太多、单条超过 4096 字），隐私盾没法检查",
    "SHIELD_STORAGE": "隐私盾的本机存储出了问题，没有执行",
}


def fingerprint(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def file_hash(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


PROGRAM_SUFFIXES = frozenset(
    ".py .pyz .js .mjs .cjs .ts .exe .cmd .bat .ps1 .sh .jar .dll .so .wasm".split()
)


INTERPRETERS = frozenset(
    "python pythonw py node nodejs deno bun ruby perl php sh bash zsh pwsh powershell java".split()
)


def is_program(path):
    """A script or a program, not a data file (which changes all the time)."""
    if path.suffix.lower() in PROGRAM_SUFFIXES:
        return True
    if path.suffix:
        return False
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return False


def program_files(command):
    """The program, and every argument that is a program file (also after an = sign):
    what must not change unnoticed. Only what is given by its full path can be watched."""
    found = {}
    first = Path(shutil.which(command[0]) or command[0])
    if first.is_absolute() and first.is_file():
        found[str(first)] = file_hash(first)
    script_expected = Path(command[0]).stem.lower().rstrip("0123456789.") in INTERPRETERS
    for item in command[1:]:
        for part in {item, item.split("=", 1)[-1]}:
            path = Path(part)
            # What an interpreter is given first is its script, whatever it is called.
            first_file = script_expected and not item.startswith("-")
            if path.is_absolute() and path.is_file() and (is_program(path) or first_file):
                found[str(path)] = file_hash(path)
        if script_expected and not item.startswith("-"):
            script_expected = False
        elif item in {"-m", "-c", "-e", "-p", "--eval", "--print"}:
            script_expected = False  # what follows is a module name or code, not a file
    return found


def full_paths(command):
    """Arguments that name a file where the command is given, written with the full path:
    the AI tool may start the proxy somewhere else."""
    out = [command[0]]
    for item in command[1:]:
        name, sign, value = item.partition("=")
        if sign and not Path(value).is_absolute() and Path(value).is_file():
            item = name + "=" + str(Path(value).resolve())
        elif not Path(item).is_absolute() and Path(item).is_file():
            item = str(Path(item).resolve())
        out.append(item)
    return out


def watch_note(entry):
    """What to tell the person about how far the server's program can be watched."""
    if not entry.get("command"):
        return "这是用地址连接的服务器：它那边的程序变没变，隐私盾看不到；只盯工具的定义。"
    watched = program_files(entry["command"])
    if len(watched) >= 2:
        return (
            "这些程序文件变了，隐私盾就不再启动它，要重新批准："
            + "、".join(watched)
            + "。注意：这个程序自己再去读取、引用（import、require）的其他文件，隐私盾没有盯，"
            "那些文件被换掉它发现不了。"
        )
    return (
        "注意：隐私盾只盯得住启动用的程序本身（"
        + ("、".join(watched) or "没有找到")
        + "）。它实际运行的代码是由这个程序去取的（npx、uvx、python -m 这类写法都是），"
        "那部分更新或被换掉，隐私盾发现不了；它只会发现工具的定义变了。"
    )


def argument_shape(arguments):
    """For the confirmation window: the arguments' names and how long each is - never what
    they hold. Names with other characters than letters, digits and _ . - are counted only."""
    if not isinstance(arguments, dict) or not arguments:
        return ""
    parts, other = [], 0
    for name, value in arguments.items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", str(name)) or len(parts) >= 8:
            other += 1
            continue
        size = len(value) if isinstance(value, str) else len(json.dumps(value, ensure_ascii=False))
        parts.append(f"{name} ({size})")
    if other:
        parts.append(f"... {other}")
    return ", ".join(parts)[:300]


def _folded(text):
    """The text as compared (whatever the letter case and the width of its characters), and
    for each of its characters the place in the text."""
    folded, places = [], []
    for index, char in enumerate(text):
        for small in unicodedata.normalize("NFKC", char).casefold():
            folded.append(small)
            places.append(index)
    return "".join(folded), places


def _whole(folded, first, last):
    """Whether folded[first:last] is not a piece of a longer number (100 in 21005)."""
    before, after = folded[:first][-2:], folded[last : last + 8]
    if folded[first].isdigit() and re.search(r"\d[.,]?$", before):
        return False
    return not (folded[last - 1].isdigit() and re.match(r"\d|,\d|\.\d*[1-9]", after))


class Known:
    """Values looked for all at once: {value as compared: its stand-in}."""

    def __init__(self, values):
        self.starts = {}
        for value, marker in values.items():
            if value:
                self.starts.setdefault(value[:2], []).append((value, marker))
        for items in self.starts.values():
            items.sort(key=lambda item: -len(item[0]))

    def replace(self, text):
        folded, places = _folded(text)
        out, done, at = [], 0, 0
        while at < len(folded):
            hit = next(
                (
                    (value, marker)
                    for value, marker in self.starts.get(folded[at : at + 2], ())
                    if folded.startswith(value, at)
                    and places[at] >= done
                    and _whole(folded, at, at + len(value))
                ),
                None,
            )
            if hit is None:
                at += 1
                continue
            last = at + len(hit[0])
            out += [text[done : places[at]], hit[1]]
            done, at = places[last - 1] + 1, last
        return "".join([*out, text[done:]])


def _swap(text, value, marker):
    """text with every place that reads as value replaced by marker."""
    return Known({value: marker}).replace(text)


def _amount(value):
    """The number a value says ("12,800元" -> 12800.0), or None."""
    plain = unicodedata.normalize("NFKC", value).replace(",", "")
    match = re.fullmatch(r"[^\d.]{0,4}(\d{3,15}(?:\.\d+)?)[^\d.]{0,4}", plain)
    return float(match.group(1)) if match else None


class Refused(Exception):
    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail

    def text(self):
        return "隐私盾：" + (REFUSED.get(self.code) or BLOCKED.get(self.code) or self.code)


# the list of servers ------------------------------------------------------------------------
class Servers:
    def __init__(self, state_dir):
        self.state = Path(state_dir)
        self.state.mkdir(parents=True, exist_ok=True)
        self.file = self.state / "servers.json"
        self.secret_file = self.state / "server-secrets.sealed"

    def all(self):
        if not self.file.exists():
            return {}
        data = json.loads(self.file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise Denied("MCP_SERVERS_INVALID")
        return data

    def get(self, name):
        entry = self.all().get(name)
        if not isinstance(entry, dict):
            raise Denied("MCP_SERVER_UNKNOWN")
        return entry

    def put(self, name, entry):
        items = self.all()
        if entry is None:
            items.pop(name, None)
        else:
            items[name] = entry
        temporary = self.file.with_suffix(".json.new")
        temporary.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(temporary, self.file)

    def secrets(self, name):
        if not self.secret_file.exists():
            return {}
        return sealed.load(self.secret_file, SECRETS_SCOPE).get(name, {})

    def set_secrets(self, name, values):
        every = sealed.load(self.secret_file, SECRETS_SCOPE) if self.secret_file.exists() else {}
        if values is None:
            every.pop(name, None)
        else:
            every[name] = values
        sealed.save(self.secret_file, every, SECRETS_SCOPE)

    def folder(self, name):
        return self.state / "servers" / name

    def add(
        self,
        name,
        *,
        command=None,
        url=None,
        network=False,
        results="mask",
        plain=None,
        keep_numbers=False,
    ):
        if not NAME.fullmatch(name) or name in self.all():
            raise Denied("MCP_SERVER_NAME")
        if bool(command) == bool(url) or results not in {"mask", "pass"}:
            raise Denied("MCP_SERVER_ENTRY")
        if url:
            parsed = httpx.URL(url)
            local = parsed.host in {"127.0.0.1", "localhost"}
            if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
                raise Denied("MCP_SERVER_URL")
            if parsed.userinfo or parsed.fragment:
                raise Denied("MCP_SERVER_URL")
        entry = {
            "command": full_paths(list(command)) if command else None,
            "url": url,
            # A server reached over the network is a network destination whatever is said.
            "kind": "network" if network or url else "local",
            "results": results,
            "env": dict(plain or {}),
            "after_sensitive": "confirm",
            "numbers": "keep" if keep_numbers else "hide",
            "approved": False,
            "files": {},
            "tools": {},
        }
        self.put(name, entry)
        return entry


# the real server ----------------------------------------------------------------------------
class Upstream:
    """JSON-RPC to the real server. Requests the server itself makes are refused here."""

    def __init__(self):
        self.waiting, self.counter, self.changed = {}, 0, None
        self.closed = asyncio.Event()

    async def request(self, method, params, *, seconds=120):
        self.counter += 1
        number = self.counter
        future = asyncio.get_running_loop().create_future()
        self.waiting[number] = future

        async def exchange():  # sending is under the time limit too: a server may stall there
            await self.send({"jsonrpc": "2.0", "id": number, "method": method, "params": params})
            return await future

        try:
            return await asyncio.wait_for(exchange(), seconds)
        except (TimeoutError, OSError, httpx.HTTPError):
            raise Refused("UPSTREAM") from None
        finally:
            self.waiting.pop(number, None)

    async def notify(self, method, params=None):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        with contextlib.suppress(OSError, httpx.HTTPError):
            await self.send(message)

    async def received(self, message):
        if not isinstance(message, dict):
            return
        if "method" in message:
            if "id" in message:  # sampling, elicitation, roots: not offered
                error = {"code": -32601, "message": "not offered by the privacy shield"}
                with contextlib.suppress(OSError, httpx.HTTPError):
                    await self.send({"jsonrpc": "2.0", "id": message["id"], "error": error})
            elif message["method"] == "notifications/tools/list_changed" and self.changed:
                await self.changed()
            return
        number = message.get("id")
        future = self.waiting.get(number) if type(number) is int else None
        if future is None or future.done():
            return
        if isinstance(message.get("result"), dict):
            future.set_result(message["result"])
        else:
            future.set_exception(Refused("UPSTREAM"))

    def fail_all(self):
        self.closed.set()
        for future in self.waiting.values():
            if not future.done():
                future.set_exception(Refused("UPSTREAM"))


class StdioUpstream(Upstream):
    def __init__(self, command, env):
        super().__init__()
        self.command, self.env, self.process, self.reader = command, env, None, None

    async def start(self):
        program = shutil.which(self.command[0], path=self.env.get("PATH")) or self.command[0]
        try:
            self.process = await asyncio.create_subprocess_exec(
                program,
                *self.command[1:],
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env=self.env,
                limit=LINE_LIMIT,
            )
        except (OSError, ValueError):
            raise Refused("UPSTREAM") from None
        self.reader = asyncio.create_task(self._read())

    async def _read(self):
        try:
            while True:
                line = await self.process.stdout.readline()
                if not line:
                    break
                # Whatever the server writes, reading goes on with its next line.
                with contextlib.suppress(ValueError, UnicodeError, TypeError, RecursionError):
                    await self.received(json.loads(line.decode("utf-8")))
        except (OSError, ValueError):
            pass
        finally:
            self.fail_all()

    async def send(self, message):
        if self.process is None or self.process.returncode is not None:
            raise OSError("server is not running")
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        self.process.stdin.write(data)
        await self.process.stdin.drain()

    async def close(self):
        if self.process and self.process.returncode is None:
            with contextlib.suppress(OSError, ProcessLookupError):
                self.process.stdin.close()
            try:
                await asyncio.wait_for(self.process.wait(), 3)
            except TimeoutError:
                with contextlib.suppress(OSError, ProcessLookupError):
                    self.process.kill()
                await self.process.wait()
        if self.reader:
            self.reader.cancel()


class HttpUpstream(Upstream):
    """Streamable HTTP: each message is posted; the answer is JSON or a short event stream."""

    def __init__(self, url, authorization=None, transport=None):
        super().__init__()
        self.url, self.session, self.version = url, None, None
        headers = {"Accept": "application/json, text/event-stream"}
        if authorization:
            headers["Authorization"] = authorization
        self.client = httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=120,
            headers=headers,
        )

    async def start(self):
        return None

    async def send(self, message):
        headers = {"Content-Type": "application/json"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.version:
            headers["MCP-Protocol-Version"] = self.version
        body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode()
        async with self.client.stream("POST", self.url, content=body, headers=headers) as reply:
            if reply.status_code == 202 or "id" not in message or "method" not in message:
                return
            if reply.status_code != 200:
                raise httpx.HTTPError("server refused")
            self.session = reply.headers.get("mcp-session-id", self.session)
            kind = reply.headers.get("content-type", "").split(";")[0].strip()
            size = 0
            if kind == "text/event-stream":
                data = []
                async for line in reply.aiter_lines():
                    size += len(line)
                    if size > LINE_LIMIT:
                        raise httpx.HTTPError("too long")
                    if line.startswith("data:"):
                        data.append(line[5:].lstrip(" "))
                    elif not line and data:
                        with contextlib.suppress(ValueError):
                            item = json.loads("\n".join(data))
                            await self.received(item)
                            if isinstance(item, dict) and item.get("id") == message["id"]:
                                if "method" not in item:
                                    return
                        data = []
                if data:  # a last event without the closing empty line
                    with contextlib.suppress(ValueError):
                        await self.received(json.loads("\n".join(data)))
            else:
                raw = b""
                async for block in reply.aiter_bytes():
                    raw += block
                    if len(raw) > LINE_LIMIT:
                        raise httpx.HTTPError("too long")
                with contextlib.suppress(ValueError, UnicodeError):
                    await self.received(json.loads(raw.decode("utf-8")))

    async def close(self):
        await self.client.aclose()


class Proxy:
    def __init__(self, name, entry, upstream, text, *, state, dialog=None, clock=time.time):
        self.name, self.entry, self.upstream, self.text = name, entry, upstream, text
        self.state, self.clock = Path(state), clock
        self.dialog = dialog or windows_dialog
        self.prompt = ConfirmationPrompt(self.dialog)
        self.asking = asyncio.Lock()  # one window at a time
        self.offered, self.to_client, self.ready = None, None, False
        self.restored = {}  # value -> stand-in, for what this run read back into arguments
        self.known = None  # the same, made ready for looking for them
        upstream.changed = self._changed

    # what the AI tool sends --------------------------------------------------------------
    async def handle(self, message):
        """One message from the AI tool -> the answer for it, or None."""
        if (
            not isinstance(message, dict)
            or message.get("jsonrpc") != "2.0"
            or not isinstance(message.get("method"), str)
        ):
            return self._error(None, -32600, "invalid request")
        method, number = message["method"], message.get("id")
        if "id" not in message:
            if method == "notifications/initialized":
                await self.upstream.notify(method)
            return None
        try:
            if method == "initialize":
                result = await self._initialize(message.get("params"))
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": await self._tools()}
            elif method == "tools/call":
                result = await self._call(message.get("params"))
            else:
                return self._error(number, -32601, "隐私盾：这个 MCP 功能没有开放（只开放工具）")
        except Refused as refused:
            if method == "tools/call":
                result = {"content": [{"type": "text", "text": refused.text()}], "isError": True}
            else:
                return self._error(number, -32000, refused.text())
        except Exception:  # noqa: BLE001 - the AI tool must get an answer, and no details
            return self._error(number, -32000, "隐私盾：处理时出了意外，没有执行或没有放行结果")
        return {"jsonrpc": "2.0", "id": number, "result": result}

    @staticmethod
    def _error(number, code, message):
        return {"jsonrpc": "2.0", "id": number, "error": {"code": code, "message": message}}

    async def _initialize(self, params):
        version = params.get("protocolVersion") if isinstance(params, dict) else None
        if not isinstance(version, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", version):
            raise Refused("ARGUMENTS")
        info = {"name": "privacy-shield-mcp-proxy", "version": VERSION}
        answer = {"protocolVersion": version, "capabilities": {"tools": {"listChanged": True}}}
        answer["serverInfo"] = {"name": "privacy-shield-" + self.name, "version": VERSION}
        if not self.entry.get("approved"):
            return answer  # no tools are offered; calls say why
        # No sampling, elicitation or roots are offered to the server.
        asked = {"protocolVersion": version, "capabilities": {}, "clientInfo": info}
        result = await self.upstream.request("initialize", asked, seconds=60)
        agreed = result.get("protocolVersion")
        if not isinstance(agreed, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", agreed):
            raise Refused("UPSTREAM")
        if isinstance(self.upstream, HttpUpstream):
            self.upstream.version = agreed
        self.ready = True
        # The server's own name and instructions are not passed on: they are untrusted text.
        answer["protocolVersion"] = agreed
        return answer

    async def _changed(self):
        self.offered = None
        if self.to_client:
            await self.to_client({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})

    async def listed(self):
        """Every tool the server offers now (all pages)."""
        tools, cursor = [], None
        for _ in range(50):
            params = {"cursor": cursor} if cursor else {}
            result = await self.upstream.request("tools/list", params, seconds=60)
            page = result.get("tools")
            if not isinstance(page, list) or len(tools) + len(page) > 2000:
                raise Refused("UPSTREAM")
            tools += page
            cursor = result.get("nextCursor")
            if not isinstance(cursor, str) or not cursor:
                return tools
        raise Refused("UPSTREAM")

    async def _tools(self):
        if not self.entry.get("approved") or not self.ready:
            return []
        offered = {}
        for tool in await self.listed():
            name = tool.get("name") if isinstance(tool, dict) else None
            known = self.entry["tools"].get(name) if isinstance(name, str) else None
            if known and known["level"] != "blocked" and known["fingerprint"] == fingerprint(tool):
                offered[name] = tool
        self.offered = offered
        return list(offered.values())

    # one tool call -------------------------------------------------------------------------
    async def _ask(self, tool, why, arguments=None):
        if not TOOL.fullmatch(tool):
            raise Refused("NOT_CONFIRMED")
        operation = "mcp-" + secrets.token_hex(8)
        summary = {"kind": "mcp_tool", "operation": operation, "server": self.name}
        summary.update(tool=tool, why=why)
        shape = argument_shape(arguments)
        if shape:
            summary["arguments"] = shape
        async with self.asking:
            try:
                approved = await asyncio.to_thread(self.dialog, summary, 30)
            except (TimeoutError, OSError, ValueError):
                approved = None
        if approved is not True:
            raise Refused("NOT_CONFIRMED")

    async def _checked(self, texts):
        """Text checked and given stand-ins; asks in a window when the content needs it.
        Stand-ins that are already in the text stay as they are."""
        try:
            checked = await self.text.mask_all(texts)
            if checked.decision == "confirm":
                async with self.asking:
                    intent = self.text.first_to_confirm(checked)
                    approved = await asyncio.to_thread(self.prompt.ask, intent, timeout=30)
                await self.text.confirm_all(checked, approved)
                if not approved:
                    raise Refused("NOT_CONFIRMED")
            return await self.text.release_all(checked, client="mcp"), {"level": checked.level}
        except GatewayError as error:
            if error.code == "SHIELD_BLOCKED":
                raise Refused(error.detail.get("reason", "SHIELD_BLOCKED")) from None
            raise Refused(error.code) from None
        except Denied as error:
            raise Refused(str(error)) from None
        except OSError:
            raise Refused("SHIELD_STORAGE") from None

    def _sensitive_file(self):
        return self.state / "sensitive-read.json"

    def _note_sensitive(self):
        with contextlib.suppress(OSError):
            self._sensitive_file().write_text(json.dumps({"time": self.clock()}), encoding="ascii")

    def _sensitive_lately(self):
        try:
            noted = json.loads(self._sensitive_file().read_text(encoding="ascii"))["time"]
            return self.clock() - float(noted) < SENSITIVE_HOURS * 3600
        except (OSError, ValueError, KeyError, TypeError):
            return False

    async def _call(self, params):
        if not self.entry.get("approved") or not self.ready:
            raise Refused("SERVER_NOT_APPROVED")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            raise Refused("ARGUMENTS")
        tool = params["name"]
        try:
            arguments = json.loads(json.dumps(params.get("arguments") or {}))  # our own copy
        except (ValueError, RecursionError):
            raise Refused("ARGUMENTS") from None
        if not isinstance(arguments, dict):
            raise Refused("ARGUMENTS")
        if self.offered is None:
            await self._tools()
        known = self.entry["tools"].get(tool)
        if known and known["level"] == "blocked":
            raise Refused("TOOL_BLOCKED")
        if not known or tool not in self.offered:
            raise Refused("TOOL_NOT_APPROVED")
        network = self.entry["kind"] == "network"
        try:
            if network:
                # What goes to the network keeps its stand-ins; anything else private in
                # the arguments (names of arguments and long numbers too) gets one, and
                # what stands under a name like "password" is not passed at all.
                arguments, _ = scrub(arguments)
                texts = list(json_texts(arguments))
                if texts:
                    masked, _ = await self._checked(texts)
                    ready = dict(zip(texts, masked, strict=True))
                    arguments = rebuild(arguments, lambda text: ready.get(text, text))
                if self.entry.get("after_sensitive") != "allow" and self._sensitive_lately():
                    await self._ask(tool, "after_sensitive", arguments)
            else:
                # A tool on this computer works with the real values.
                texts = list(json_texts(arguments))
                pairs = self.text.pairs() if any(PLACEHOLDER.search(t) for t in texts) else {}
                arguments = rebuild(arguments, lambda text: self._real(text, pairs))
        except (ValueError, RecursionError):
            raise Refused("ARGUMENTS") from None
        if known["level"] == "write":
            await self._ask(tool, "write", arguments)
        result = await self.upstream.request("tools/call", {"name": tool, "arguments": arguments})
        return await self._result(result)

    def _real(self, text, pairs):
        restored = PLACEHOLDER.sub(lambda match: pairs.get(match.group(), match.group()), text)
        left = PLACEHOLDER.findall(restored)
        if "<REMOVED>" in left:
            raise Refused("REMOVED_VALUE")
        if left:
            raise Refused("UNKNOWN_STAND_IN")
        # What was read back in this run is remembered: if the tool hands such a value
        # back (in an error message, say), it gets its stand-in again (see _again).
        for marker in PLACEHOLDER.findall(text):
            value = pairs[marker].strip()
            # two characters are enough for a name written in Chinese or Japanese
            if len(value) >= (3 if value.isascii() else 2) and value not in self.restored:
                if len(self.restored) >= MAX_RESTORED:
                    raise Refused("TOO_MANY_VALUES")  # none of them may be forgotten
                self.restored[value], self.known = marker, None
        return restored

    def _again(self, text):
        """Values that this run read back into arguments, turned into their stand-ins."""
        # Also where the tool changed the letter case or the width of the characters
        # (ABC / abc / ＡＢＣ). Not found: a value cut in two, or written in another code
        # (base64, URL escapes) - see the document.
        if not self.restored:
            return text
        if self.known is None:
            forms, self.amounts = {}, {}
            for value, marker in self.restored.items():
                forms.setdefault(_folded(value)[0], marker)
                amount = _amount(value)
                if amount is None:
                    continue
                self.amounts.setdefault(amount, marker)
                if amount >= 1000:  # "12800" and "12,800" for "12800元"
                    for form in (f"{amount:.10g}", f"{amount:,.10g}"):
                        forms.setdefault(form, marker)
            self.known = Known(forms)
        return "".join(
            part if PLACEHOLDER.fullmatch(part) else self.known.replace(part)
            for part in PLACEHOLDER_SPLIT.split(text)
        )

    def _numbers_again(self, value):
        """The same for numbers in a structured result: 12800 for "12,800元"."""
        if isinstance(value, dict):
            return {key: self._numbers_again(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._numbers_again(item) for item in value]
        if type(value) in {int, float}:
            self._again("")  # (makes the list ready)
            return self.amounts.get(value, value) if self.restored else value
        return value

    def _scrubbed(self, text):
        """JSON in a text (most tools give their structured result as text too, some with a
        line before it or one record per line) loses what the structured result loses, and
        so do the tables in it; any other text stays as it is."""
        hide = self.entry.get("numbers") != "keep"
        parts, at, seen, decoder = [], 0, 0, json.JSONDecoder()
        for match in re.finditer(r"(?m)^[ \t]*(?=[{\[])", text):
            if match.end() < seen:
                continue
            try:
                value, end = decoder.raw_decode(text, match.end())
                value, count = scrub(value, hide_amounts=hide)
            except (ValueError, RecursionError):
                continue  # not JSON after all: checked as text like any other
            seen = end
            if count:
                parts += [text[at : match.end()], json.dumps(value, ensure_ascii=False)]
                at = end
        text = "".join([*parts, text[at:]])
        return page_cells(text, keep_numbers=not hide)[0]

    async def _result(self, result):
        content = result.get("content", [])
        if not isinstance(content, list) or len(content) > 500:
            raise Refused("RESULT_FORMAT")
        kept = []
        for item in content:
            kind = item.get("type") if isinstance(item, dict) else None
            if kind == "text" and isinstance(item.get("text"), str):
                kept.append(item["text"])
            elif (
                kind == "resource"
                and isinstance(item.get("resource"), dict)
                and isinstance(item["resource"].get("text"), str)
            ):
                kept.append(item["resource"]["text"])
            elif kind in {"image", "audio", "resource", "resource_link"}:
                kept.append(
                    "〔隐私盾：这里有一项不是文字的内容（" + kind + "），没法检查，已去掉〕"
                )
            else:
                raise Refused("RESULT_FORMAT")
        structured = result.get("structuredContent")
        if self.entry["results"] != "pass":
            kept = [self._scrubbed(text) for text in kept]
        if isinstance(structured, dict) and self.entry["results"] != "pass":
            try:
                # Under a name like "password" nothing is passed on; under a name like
                # "price" no number is, unless the server was added to keep numbers.
                hide = self.entry.get("numbers") != "keep"
                structured, _ = scrub(json.loads(json.dumps(structured)), hide_amounts=hide)
                names = list(json_texts(structured))
            except (ValueError, RecursionError):
                raise Refused("RESULT_FORMAT") from None
        else:
            structured, names = (structured if isinstance(structured, dict) else None), []
        if self.entry["results"] != "pass":
            texts = [text for text in kept if text.strip()] + names
            if sum(len(text.encode("utf-8", "replace")) for text in texts) > RESULT_LIMIT:
                raise Refused("RESULT_LIMIT")
            if texts:
                masked, notice = await self._checked(texts)
                ready = dict(zip(texts, (self._again(text) for text in masked), strict=True))
                kept = [ready.get(text, text) for text in kept]
                if structured is not None:
                    structured = rebuild(structured, lambda text: ready.get(text, text))
                if notice["level"] in {"confidential", "core"} and self.entry["kind"] == "local":
                    self._note_sensitive()
            if structured is not None:
                structured = self._numbers_again(structured)
        answer = {
            "content": [{"type": "text", "text": text} for text in kept],
            "isError": result.get("isError") is True,
        }
        if structured is not None:
            answer["structuredContent"] = structured
        return answer


# starting ------------------------------------------------------------------------------------
def server_env(entry, kept):
    env = {key: os.environ[key] for key in os.environ if key.upper() in BASE_ENV}
    env.update(entry.get("env") or {})
    env.update({key: value for key, value in kept.items() if key != "authorization"})
    return env


def make_upstream(entry, kept, transport=None):
    if entry.get("url"):
        return HttpUpstream(entry["url"], kept.get("authorization"), transport)
    return StdioUpstream(entry["command"], server_env(entry, kept))


def unchanged(entry):
    """The server's program files are the ones that were approved."""
    if not entry.get("command"):
        return True
    try:
        return program_files(entry["command"]) == entry.get("files")
    except OSError:
        return False


def make_proxy(servers, name, *, dialog=None, transport=None, **options):
    entry = servers.get(name)
    if entry.get("approved") and not unchanged(entry):
        entry = {**entry, "approved": False}
    text = LocalText(
        servers.folder(name),
        recipient="mcp." + name,
        user="mcp-" + name,
        scope=MAP_SCOPE,
        dictionary_dir=servers.state,
        session="run-" + secrets.token_hex(8),
        **options,
    )
    upstream = make_upstream(entry, servers.secrets(name), transport)
    return Proxy(name, entry, upstream, text, state=servers.state, dialog=dialog)


async def serve(proxy, reader=None, writer=None):
    """Lines of JSON from the AI tool on standard input, answers on standard output."""
    reader = reader or sys.stdin.buffer
    writer = writer or sys.stdout.buffer
    writing = asyncio.Lock()

    async def send(message):
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        async with writing:
            await asyncio.to_thread(lambda: (writer.write(data), writer.flush()))

    async def answer(message):
        reply = await proxy.handle(message)
        if reply is not None:
            await send(reply)

    proxy.to_client = send
    if proxy.entry.get("approved"):
        await proxy.upstream.start()
    tasks = set()
    try:
        while True:
            line = await asyncio.to_thread(reader.readline)
            if not line:
                break
            if not line.strip():
                continue
            try:
                message = json.loads(line.decode("utf-8"))
            except (ValueError, UnicodeError, RecursionError):
                await send(Proxy._error(None, -32700, "parse error"))
                continue
            if not proxy.ready:
                await answer(message)  # nothing overtakes the opening exchange
                continue
            task = asyncio.create_task(answer(message))
            tasks.add(task)
            task.add_done_callback(tasks.discard)
        if tasks:
            await asyncio.wait(tasks, timeout=5)
    finally:
        await proxy.upstream.close()


# what a person does in a terminal ---------------------------------------------------------------
async def look(servers, name, transport=None):
    """Starts the server once and reads its tools, for a person to approve."""
    entry = servers.get(name)
    upstream = make_upstream(entry, servers.secrets(name), transport)
    await upstream.start()
    try:
        info = {"name": "privacy-shield-mcp-proxy", "version": VERSION}
        asked = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": info}
        result = await upstream.request("initialize", asked, seconds=60)
        if isinstance(upstream, HttpUpstream):
            upstream.version = result.get("protocolVersion")
        await upstream.notify("notifications/initialized")
        proxy = Proxy(name, entry, upstream, None, state=servers.state)
        return await proxy.listed()
    finally:
        await upstream.close()


CHANGING = frozenset(
    "add append apply approve archive assign ban buy call cancel change charge checkout clear "
    "click close commit copy create delete deploy destroy disable dispatch drop edit enable erase "
    "eval evaluate exec execute fork forward grant import insert install invite invoke kill lock "
    "mark merge migrate mkdir modify move notify overwrite patch pay post publish purchase purge "
    "push put rebase refund register remove rename replace reply reset restart restore revert "
    "revoke rm rmdir rollback run save schedule send set share shutdown sql start stop submit "
    "subscribe sync transfer trash truncate uninstall unlink update upload upsert wipe "
    "write".split()
)
READING = frozenset(
    "browse calculate cat check compare convert count describe diff exists explain explore fetch "
    "find get glob grep head help history info inspect list load log look lookup parse peek ping "
    "preview read resolve search show stat stats status summarize tail tree validate verify view "
    "whoami".split()
)


def changes_things(name):
    """Whether a tool has to be taken for one that changes, sends or runs something: its name
    has a word for that, or has no word for reading."""
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name))
    words = set(re.split(r"[^a-z]+", words.lower()))
    return bool(words & CHANGING) or not words & READING


def _strings(value):
    """Every piece of text in a definition, names of keys too, as it is."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)


def proposal(entry, tools):
    """-> [(name, level, state, suspicious, description)], state: new / changed / same."""
    rows = []
    for tool in tools:
        name = tool.get("name") if isinstance(tool, dict) else None
        if not isinstance(name, str) or not TOOL.fullmatch(name):
            rows.append((shown(str(name))[:60], "blocked", "name", True, ""))
            continue
        known = entry["tools"].get(name)
        hints = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
        # "Read only" is the server's own word for its tool. It is taken for a new tool only
        # if the tool's name does not say otherwise; whoever approves sees where it came from.
        claimed = hints.get("readOnlyHint") is True and not changes_things(name)
        if not known:
            state, level = "new", "read" if claimed else "write"
        elif known["fingerprint"] == fingerprint(tool):
            state, level = "same", known["level"]
        else:  # another tool under the old name: "read only" has to be said of this one too
            state, level = "changed", known["level"]
            if level == "read" and not claimed:
                level = "write"
        described = list(_strings(tool))
        odd = bool(SUSPICIOUS.search("\n".join(described)))
        odd = odd or not all(seen_as_written(text) for text in described)
        rows.append((name, level, state, odd, wording(tool)))
    return rows


# The words of a definition's own form; any other key is text the AI reads.
FORM_KEYS = frozenset(
    "name title description inputSchema outputSchema annotations _meta icons execution type "
    "properties required items prefixItems additionalProperties additionalItems enum const "
    "default examples example format pattern minimum maximum exclusiveMinimum exclusiveMaximum "
    "multipleOf minLength maxLength minItems maxItems uniqueItems minProperties maxProperties "
    "anyOf oneOf allOf not if then else contains minContains maxContains propertyNames "
    "patternProperties dependentSchemas dependentRequired dependencies unevaluatedProperties "
    "unevaluatedItems definitions $defs $ref $id $schema $comment $anchor deprecated readOnly "
    "writeOnly nullable contentEncoding contentMediaType readOnlyHint destructiveHint "
    "idempotentHint openWorldHint taskSupport src mimeType sizes theme".split()
)
NAMING_KEYS = frozenset(
    "properties $defs definitions patternProperties dependentSchemas dependentRequired "
    "dependencies".split()
)
SCHEMA_ADDRESS = re.compile(
    r"https?://json-schema\.org/(?:draft-0[3-7]|draft/20[0-9]{2}-[0-9]{2})/schema#?"
)


def wording(tool):
    """Every piece of text in a tool's definition that the AI will read, in full: the
    description first, then the rest with where it stands. What is approved is what is shown."""
    lines = []

    def usual(value, path):
        """The values a definition has by its form, which say nothing to the AI."""
        if path[-1:] == ["type"]:
            return value in {"string", "number", "integer", "boolean", "object", "array", "null"}
        if path[-1:] == ["$schema"]:
            return bool(SCHEMA_ADDRESS.fullmatch(value))
        return path == ["name"]

    def place(path):
        return shown(".".join(map(str, path)))

    def walk(value, path):
        if isinstance(value, str):
            if value.strip() and not usual(value, path):
                where = "说明" if path == ["description"] else place(path)
                lines.append((path != ["description"], where + "：" + shown(value)))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, [*path, index])
        elif isinstance(value, dict):
            for key, item in value.items():
                if path[-1:] and path[-1] in NAMING_KEYS:  # the AI reads a parameter's name too
                    lines.append((True, place(path) + " 的参数名：" + shown(str(key))))
                elif key not in FORM_KEYS and not (isinstance(item, str) and item.strip()):
                    lines.append((True, place(path) + " 里的项：" + shown(str(key))))
                walk(item, [*path, key])

    walk(tool, [])
    return [text for _, text in sorted(lines, key=lambda item: item[0])]


def seen_as_written(text):
    """Whether a person reading the text on the screen sees all of it: no characters that do
    not show, hide what follows, or change the direction of writing."""
    return all(
        char in "\n\t" or (char.isprintable() and unicodedata.category(char) not in {"Cf", "Co"})
        for char in text
    )


def shown(text):
    """The text with every character that would not show written out as its number."""
    return "".join(
        char
        if char in "\n\t" or (char.isprintable() and unicodedata.category(char) not in {"Cf", "Co"})
        else f"\\u{{{ord(char):04x}}}"
        for char in text
    )


def approve(servers, name, tools, rows):
    entry = servers.get(name)
    by_name = {tool["name"]: tool for tool in tools if isinstance(tool, dict) and "name" in tool}
    entry["tools"] = {
        row[0]: {"level": row[1], "fingerprint": fingerprint(by_name[row[0]])}
        for row in rows
        if row[2] != "name"
    }
    entry["files"] = program_files(entry["command"]) if entry.get("command") else {}
    entry["approved"] = True
    servers.put(name, entry)


LEVELS = {"read": "只读", "write": "会改动（每次确认）", "blocked": "禁止"}
STATES = {"new": "新", "changed": "定义变了", "same": "没变", "name": "名字不合规，不开放"}


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI 隐私盾：MCP 工具调用的安全代理")
    parser.add_argument("--state-dir", required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    add = commands.add_parser("add", help="登记一个 MCP 服务器")
    add.add_argument("name")
    add.add_argument("--url")
    add.add_argument("--network", action="store_true", help="这个服务器会把参数发到网络上")
    add.add_argument("--pass-results", action="store_true")
    add.add_argument("--keep-numbers", action="store_true", help="价格、金额项的数字也交给 AI")
    add.add_argument("--secret-env", action="append", default=[], metavar="NAME")
    add.add_argument("--env", action="append", default=[], metavar="NAME=VALUE")
    add.add_argument("--bearer", action="store_true", help="--url 的服务器需要令牌")
    for word in ("approve", "remove", "config", "run"):
        commands.add_parser(word).add_argument("name")
    commands.add_parser("list")
    level = commands.add_parser("level")
    level.add_argument("name")
    level.add_argument("tool")
    level.add_argument("level", choices=sorted(LEVELS))
    # Everything after the first "--" is the server's own command line.
    argv, command = list(sys.argv[1:] if argv is None else argv), []
    if "--" in argv:
        cut = argv.index("--")
        argv, command = argv[:cut], argv[cut + 1 :]
    args = parser.parse_args(argv)
    state = Path(args.state_dir).absolute()
    if os.name == "nt" and state.drive.lower() != "d:":
        raise SystemExit("状态目录必须在 D 盘")
    try:
        if os.name != "nt":
            sealed.seal_keys()
        servers = Servers(state)
        if args.action == "run":
            asyncio.run(serve(make_proxy(servers, args.name)))
            return 0
        if args.action == "add":
            plain = dict(item.split("=", 1) for item in args.env if "=" in item)
            names = [*plain, *args.secret_env]
            if not all(ENV_NAME.fullmatch(item) for item in names) or len(plain) != len(args.env):
                raise SystemExit("环境变量的名字不合规")
            results = "pass" if args.pass_results else "mask"
            servers.add(
                args.name,
                command=command,
                url=args.url,
                network=args.network,
                results=results,
                plain=plain,
                keep_numbers=args.keep_numbers,
            )
            kept = {item: getpass.getpass(item + " 的值（不显示）：") for item in args.secret_env}
            if args.bearer:
                kept["authorization"] = "Bearer " + getpass.getpass("服务器的令牌（不显示）：")
            if kept:
                servers.set_secrets(args.name, kept)
            print(
                "已登记：" + args.name + "。下一步：approve " + args.name + "（查看并批准它的工具）"
            )
        elif args.action == "approve":
            entry = servers.get(args.name)
            tools = asyncio.run(look(servers, args.name))
            rows = proposal(entry, tools)
            print(f"服务器 {args.name} 现在提供 {len(rows)} 个工具：")
            claims = {
                tool.get("name")
                for tool in tools
                if isinstance(tool, dict)
                and isinstance(tool.get("annotations"), dict)
                and tool["annotations"].get("readOnlyHint") is True
            }
            for name, tool_level, state_word, suspicious, texts in rows:
                mark = "  ⚠ 说明文字可疑或有看不见的字符，请仔细看" if suspicious else ""
                own = ""
                if state_word == "new" and tool_level == "read":
                    own = "（“只读”是服务器自己说的）"
                elif state_word == "new" and name in claims:
                    own = "（服务器自称只读，但名字像是会改动，按会改动处理）"
                print(f"  [{STATES[state_word]}] {name} —— {LEVELS[tool_level]}{own}{mark}")
                for text in texts:  # all of it: this is what the AI will read
                    for line in text.splitlines():
                        print("        " + line)
            print(watch_note(entry))
            gone = sorted(set(entry["tools"]) - {row[0] for row in rows})
            if gone:
                print("  不再提供：" + "、".join(gone))
            print("没有标“只读”的工具，AI 每次调用都要你在电脑上确认。可用 level 命令改级别。")
            if input("批准以上工具吗？输入 yes 批准：").strip().lower() != "yes":
                print("没有批准，什么都没改。")
                return 1
            approve(servers, args.name, tools, rows)
            print("已批准。")
        elif args.action == "level":
            entry = servers.get(args.name)
            if args.tool not in entry["tools"]:
                raise SystemExit("没有这个工具（先 approve）")
            entry["tools"][args.tool]["level"] = args.level
            servers.put(args.name, entry)
            print(f"{args.tool}：{LEVELS[args.level]}")
        elif args.action == "remove":
            servers.get(args.name)
            servers.put(args.name, None)
            servers.set_secrets(args.name, None)
            print("已移除：" + args.name)
        elif args.action == "list":
            for name, entry in servers.all().items():
                where = entry.get("url") or " ".join(entry["command"])
                kind = "联网" if entry["kind"] == "network" else "本机"
                ok = "已批准" if entry.get("approved") and unchanged(entry) else "未批准或程序已变"
                print(f"{name}  [{kind}] [{ok}] 工具 {len(entry['tools'])} 个  {where}")
        elif args.action == "config":
            servers.get(args.name)
            repo = str(Path(__file__).resolve().parents[1])
            run = ["-m", "shield.mcp_proxy", "--state-dir", str(state), "run", args.name]
            item = {"command": sys.executable, "args": run, "env": {"PYTHONPATH": repo}}
            if os.name == "nt":
                item["env"]["PYTHONUTF8"] = "1"
            print(json.dumps({"mcpServers": {args.name: item}}, ensure_ascii=False, indent=2))
    except Denied as error:
        raise SystemExit("没有完成（" + str(error) + "）") from None
    except Refused as refused:
        raise SystemExit(refused.text()) from None
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
