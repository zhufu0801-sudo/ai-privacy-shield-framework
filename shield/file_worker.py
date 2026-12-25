"""Bounded subprocess entry point; errors never serialize source data."""

import base64
import json
import sys
from dataclasses import asdict

from shield.special_formats import inspect_special

if __name__ == "__main__":
    try:
        value = json.loads(sys.stdin.buffer.read(3 * 1024 * 1024))
        result = inspect_special(value["name"], base64.b64decode(value["data"], validate=True))
        print(json.dumps(asdict(result), ensure_ascii=True))
    except Exception:
        print(
            json.dumps(
                {"text": "", "complete": False, "reason": "worker-failed", "version": "files-1"}
            )
        )
