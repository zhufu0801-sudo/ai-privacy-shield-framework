import base64
import json
import subprocess
import sys
from pathlib import Path

from shield.files import FileInspection


def inspect_safely(name, data, *, timeout=3):
    if len(data) > 2 * 1024 * 1024:
        return FileInspection("", False, "size-limit")
    try:
        value = json.dumps({"name": name, "data": base64.b64encode(data).decode()}).encode()
        result = subprocess.run(
            [sys.executable, "-m", "shield.file_worker"],
            input=value,
            capture_output=True,
            timeout=timeout,
            cwd=Path(__file__).resolve().parents[1],
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode != 0 or len(result.stdout) > 262144:
            raise ValueError
        return FileInspection(**json.loads(result.stdout))
    except (ValueError, OSError, subprocess.TimeoutExpired, TypeError):
        return FileInspection("", False, "worker-timeout-or-failed")
