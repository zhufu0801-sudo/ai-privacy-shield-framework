import sys

from shield.cli import main

if __name__ == "__main__":
    # Stable UTF-8 output for Windows terminals, pipes and the desktop task runner.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    raise SystemExit(main())
