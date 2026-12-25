import asyncio
import sys
import time

import pytest

from shield.config import Policy
from shield.contracts import APIError
from shield.privacy import redact
from shield.scanner import Scanner


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('password="very secret pass"', "very secret pass"),
        ("pwd='two words'", "two words"),
        ('{"api_key":"sensitive-123"}', "sensitive-123"),
        ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
        ("Basic YWxpY2U6cGFzc3dvcmQ=", "YWxpY2U6cGFzc3dvcmQ="),
        ("Cookie: session=topsecret; user=alice", "topsecret"),
        ("postgres://alice:supersecret@db.internal:5432/app", "supersecret"),
        ("sk-abcdefghijklmnopqrstuvwxyz", "sk-abcdefghijklmnopqrstuvwxyz"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature", "eyJhbGciOiJIUzI1NiJ9"),
        ("user_id=customer-42", "customer-42"),
        ("alice@example.test", "alice@example.test"),
        ("phone=13800138000", "13800138000"),
        ("phone=+1-202-555-0123", "+1-202-555-0123"),
        (r"C:\Users\alice\service\app.py", r"C:\Users\alice"),
        ("/home/alice/app.py", "/home/alice"),
        ("10.10.1.20:5432", "10.10.1.20"),
        ("[fd00::1234]:443", "fd00::1234"),
        ("https://db.internal:443", "db.internal"),
        ("ExampleSecretProject timeout", "ExampleSecretProject"),
        ("pass\x1b[31mword=secret123", "secret123"),
        ("token=alice@example.test", "alice@example.test"),
    ],
)
def test_supported_secrets_are_removed(text, secret):
    result = redact(text, ("ExampleSecretProject",))
    assert "blocked" not in result
    assert secret not in result["text"]
    assert result["findings"]
    assert not redact(result["text"], ("ExampleSecretProject",), output=True)["findings"]


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (
            "-----BEGIN RSA PRIVATE KEY-----\nvery-secret\n-----END RSA PRIVATE KEY-----",
            "PRIVATE_KEY_BLOCK",
        ),
        ("binary\x00payload", "BINARY_CONTENT"),
        ("base64=YWxpY2U6cGFzc3dvcmQ=", "ENCODED_CONTENT_UNSUPPORTED"),
        ("password=\nmultiline-password", "MULTILINE_CREDENTIAL_UNSUPPORTED"),
        ("hello <REMOVED>", "RESERVED_MARKER_IN_INPUT"),
        (" ", "EMPTY_LOG"),
        ("\ud800", "INVALID_UNICODE"),
        ("x" * 4097, "LOG_BUDGET_EXCEEDED"),
        ("x\n" * 500, "LOG_BUDGET_EXCEEDED"),
        ("中" * 6000, "LOG_TOO_LARGE"),
    ],
)
def test_blocked_content(text, reason):
    assert redact(text) == {"blocked": reason}


def test_line_numbers_semantics_consistency_and_request_isolation():
    raw = (
        "2026-11-12T09:00:00Z ERROR alice@example.test duration_ms=42\n"
        "alice@example.test code=DB_TIMEOUT at connect:123\n"
    )
    a, b = redact(raw), redact(raw)
    assert a["text"].count("\n") == raw.count("\n")
    assert a["line_count"] == 3
    assert "duration_ms=42" in a["text"] and "code=DB_TIMEOUT" in a["text"]
    assert "2026-11-12T09:00:00Z" in a["text"]
    token = a["text"].split("ERROR ")[1].split(" ")[0]
    assert a["text"].count(token) == 2
    assert a["text"] != b["text"]


def test_overlap_does_not_leave_sensitive_suffix():
    result = redact("password=prefix-SensitiveProject-suffix", ("SensitiveProject",))
    assert result["text"] == "password=<REMOVED>"


def test_terminal_escape_and_bidi_removed():
    result = redact("\x1b]0;title\x07ERROR\u202e\x1b[2J timeout")
    assert result["text"] == "ERROR timeout"
    assert result["controls_removed"]


@pytest.mark.parametrize(
    "text", ['password="first half second half', "pwd='unfinished", "token=\nsecret"]
)
def test_partial_credential_values_are_blocked(text):
    assert "blocked" in redact(text)


def test_placeholder_expansion_is_bounded():
    result = redact(("1.2.3.4 " * 300 + "\n") * 6)
    assert result == {"blocked": "SANITIZED_BUDGET_EXCEEDED"}


async def test_real_scanner_process():
    result = await Scanner(3).scan("ERROR password=synthetic-canary", Policy())
    assert result["text"] == "ERROR password=<REMOVED>"


async def test_scan_deadline_kills_worker(monkeypatch):
    original = asyncio.create_subprocess_exec
    children = []

    async def sleeping_worker(*args, **kwargs):
        process = await original(sys.executable, "-c", "import time; time.sleep(10)", **kwargs)
        children.append(process)
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", sleeping_worker)
    start = time.monotonic()
    with pytest.raises(APIError, match="SCAN_TIMEOUT"):
        await Scanner(0.2).scan("password=private", Policy())
    assert time.monotonic() - start < 3
    assert children and children[0].returncode is not None


async def test_scanner_crash_is_not_clean(monkeypatch):
    original = asyncio.create_subprocess_exec

    async def crashed_worker(*args, **kwargs):
        return await original(sys.executable, "-c", "raise SystemExit(2)", **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", crashed_worker)
    with pytest.raises(APIError, match="SCAN_FAILED"):
        await Scanner(3).scan("password=private", Policy())
