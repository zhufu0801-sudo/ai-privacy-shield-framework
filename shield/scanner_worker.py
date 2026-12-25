"""Disposable process: stdin raw document -> stdout sanitized document, no logging."""

import json
import sys

from shield.privacy import redact


def main():
    try:
        payload = json.loads(sys.stdin.buffer.read(262145))
        result = redact(payload["text"], tuple(payload["terms"]), output=payload["output"])
        sys.stdout.buffer.write(json.dumps(result, ensure_ascii=True).encode("ascii"))
    except Exception:
        sys.exit(2)


if __name__ == "__main__":
    main()
