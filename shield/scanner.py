import asyncio
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from shield.config import Policy
from shield.contracts import APIError
from shield.kernel import Denied

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class OfflineScanner:
    """Pinned external Betterleaks binary; no credentials, auto config or validation."""

    def __init__(self, executable, sha256):
        self.executable, self.sha256 = Path(executable).resolve(), sha256

    def scan(self, text):
        try:
            if (
                self.executable.drive.lower() != "d:"
                or len(text.encode()) > 16384
                or hashlib.sha256(self.executable.read_bytes()).hexdigest() != self.sha256
            ):
                raise Denied("SCANNER_BINARY_OR_INPUT_INVALID")
            temp = os.environ.get("TEMP", "")
            if Path(temp).drive.lower() != "d:":
                raise Denied("SCANNER_TEMP_NOT_D")
            env = {
                key: os.environ[key]
                for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP")
                if key in os.environ
            }
            with tempfile.TemporaryDirectory(dir=temp, prefix="offline-scan-") as directory:
                result = subprocess.run(
                    [
                        str(self.executable),
                        "stdin",
                        "--validation=false",
                        "--no-banner",
                        "--no-color",
                        "--redact=100",
                        "--log-level=error",
                        "--ignore-gitleaks-allow",
                        "--timeout=5",
                        "--max-archive-depth=0",
                        "--max-decode-depth=3",
                    ],
                    input=text.encode(),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                    cwd=directory,
                    timeout=8,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
            if result.returncode not in {0, 1}:
                raise Denied("SCANNER_FAILED")
            return {
                "allowed": result.returncode == 0,
                "findings": result.returncode,
                "validation_enabled": False,
            }
        except (OSError, subprocess.TimeoutExpired):
            raise Denied("SCANNER_UNAVAILABLE") from None


class Scanner:
    def __init__(self, timeout: float = 1.0):
        self.timeout = timeout

    async def scan(self, text: str, policy: Policy, *, output: bool = False) -> dict:
        process = None
        try:
            async with asyncio.timeout(self.timeout):
                process = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "shield.scanner_worker",
                    cwd=PROJECT_ROOT,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
                )
                payload = json.dumps(
                    {"text": text, "terms": policy.sensitive_terms, "output": output}
                ).encode()
                stdout, _ = await process.communicate(payload)
                if process.returncode != 0:
                    raise APIError(503, "SCAN_FAILED")
                return json.loads(stdout)
        except TimeoutError:
            raise APIError(503, "SCAN_TIMEOUT") from None
        except (OSError, ValueError):
            raise APIError(503, "SCAN_FAILED") from None
        finally:
            if process is not None and process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
