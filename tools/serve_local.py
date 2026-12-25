"""Foreground supervisor; children are hidden on Windows and stopped on Ctrl+C."""

import argparse
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from shield.config import load_settings  # noqa: E402


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument(
        "--check", action="store_true", help="Check readiness, then stop both services"
    )
    args = parser.parse_args()
    state = args.state_dir.resolve()
    settings = load_settings(state, ROOT / "policy.toml")
    # Fail early if a different service already owns either address.
    for port in (settings.gateway_port, settings.mock_port):
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                print(f"Port {port} is occupied. No existing process was stopped.", file=sys.stderr)
                return 2
    children = []
    try:
        for command in ("serve-mock", "serve-gateway"):
            children.append(
                subprocess.Popen(
                    [sys.executable, "-m", "shield", "--state-dir", str(state), command],
                    cwd=ROOT,
                    env={**os.environ, "PYTHONUTF8": "1"},
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
            )
        with httpx.Client(
            trust_env=False,
            timeout=1,
            headers={"Authorization": "Bearer " + settings.principals[0][1]},
        ) as client:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if any(p.poll() is not None for p in children):
                    print("A local service exited during startup.", file=sys.stderr)
                    return 2
                try:
                    response = client.get(f"http://127.0.0.1:{settings.gateway_port}/health/ready")
                    if response.status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.1)
            else:
                print("Local readiness check timed out.", file=sys.stderr)
                return 2
        print(f"Gateway ready: http://127.0.0.1:{settings.gateway_port}", flush=True)
        print(
            f"Mock receiver: http://127.0.0.1:{settings.mock_port} (capture disabled)", flush=True
        )
        print("Both services are local-only. No real Ollama. Ctrl+C stops both.", flush=True)
        print("In another terminal, run the analyze command documented in README.md.", flush=True)
        if args.check:
            return 0
        while all(p.poll() is None for p in children):
            time.sleep(0.5)
        return 2
    except KeyboardInterrupt:
        return 0
    finally:
        for process in children:
            if process.poll() is None:
                process.terminate()
        for process in children:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
