import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        return server.getsockname()[1]


@contextmanager
def server_process(state, command, port, *options):
    env = {
        **os.environ,
        "PYTHONUTF8": "1",
        "HTTP_PROXY": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "ALL_PROXY": "http://127.0.0.1:1",
    }
    process = subprocess.Popen(
        [sys.executable, "-m", "shield", "--state-dir", str(state), command, *options],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    try:
        deadline = time.monotonic() + 10
        with httpx.Client(trust_env=False, timeout=0.3) as probe:
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    out, err = process.communicate()
                    pytest.fail(f"Server exited: {out!r} {err!r}")
                try:
                    if probe.get(f"http://127.0.0.1:{port}/health/live").status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.04)
            else:
                pytest.fail("Local server failed to start")
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            out, err = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            out, err = process.communicate(timeout=5)
        assert b"synthetic-secret-token" not in out + err
        assert b"synthetic password" not in out + err


def test_real_gateway_mock_cli_faults_restart_and_source_integrity(tmp_path):
    state = tmp_path / "state"
    gateway_port, mock_port = free_port(), free_port()
    while gateway_port == mock_port:
        mock_port = free_port()
    base_command = [sys.executable, "-m", "shield", "--state-dir", str(state)]
    initialized = subprocess.run(
        [*base_command, "init", "--gateway-port", str(gateway_port), "--mock-port", str(mock_port)],
        cwd=ROOT,
        capture_output=True,
        timeout=10,
    )
    assert initialized.returncode == 0, initialized.stderr
    credentials = json.loads((state / "credentials.json").read_text())
    assert credentials["gateway_token"].encode() not in initialized.stdout
    gateway_headers = {"Authorization": "Bearer " + credentials["gateway_token"]}
    admin_headers = {"Authorization": "Bearer " + credentials["mock_admin_token"]}
    sample = ROOT / "examples" / "synthetic.log"
    before = hashlib.sha256(sample.read_bytes()).hexdigest()
    with (
        httpx.Client(
            base_url=f"http://127.0.0.1:{gateway_port}",
            headers=gateway_headers,
            trust_env=False,
            timeout=10,
        ) as client,
        httpx.Client(
            base_url=f"http://127.0.0.1:{mock_port}",
            headers=admin_headers,
            trust_env=False,
            timeout=5,
        ) as observer,
        server_process(state, "serve-gateway", gateway_port, "--model-timeout", "3"),
    ):
        with server_process(state, "serve-mock", mock_port, "--capture"):
            assert client.get("/health/ready").status_code == 200
            assert (
                client.get("/health/ready", headers={"Authorization": "Bearer invalid"}).status_code
                == 401
            )
            preview_cli = subprocess.run(
                [*base_command, "analyze", str(sample), "--preview-only"],
                cwd=ROOT,
                capture_output=True,
                timeout=10,
                env={**os.environ, "PYTHONUTF8": "1"},
            )
            assert preview_cli.returncode == 0, preview_cli.stderr
            assert observer.get("/admin/observations").json()["calls"] == 0
            confirmed_cli = subprocess.run(
                [*base_command, "analyze", str(sample)],
                input=b"SEND\n",
                cwd=ROOT,
                capture_output=True,
                timeout=10,
                env={**os.environ, "PYTHONUTF8": "1"},
            )
            assert confirmed_cli.returncode == 0, confirmed_cli.stderr
            for output in (preview_cli.stdout, confirmed_cli.stdout):
                assert b"synthetic-secret-token" not in output
                assert b"alice@example.test" not in output
            assert observer.get("/admin/observations").json()["calls"] == 1

            response = client.post(
                "/v1/log-analyses/prepare",
                json={"task": "summarize_incident", "log_text": sample.read_text()},
            )
            preview = response.json()
            analysis_id = preview["analysis_id"]
            with ThreadPoolExecutor(max_workers=12) as pool:
                results = list(
                    pool.map(
                        lambda _: client.post(f"/v1/log-analyses/{analysis_id}/run"), range(12)
                    )
                )
            assert all(r.status_code in (200, 409) for r in results)
            assert any(r.status_code == 200 for r in results)
            observations = observer.get("/admin/observations").json()
            assert observations["calls"] == 2
            received = observations["records"][-1]["request"]
            lines = json.loads(received["messages"][1]["content"])["log_lines"]
            assert "\n".join(line["text"] for line in lines) == preview["sanitized_preview"]
            for secret in (
                "alice@example.test",
                "13800138000",
                "synthetic-secret-token-123456",
                "synthetic password with spaces",
                "ExampleSecretProject",
                "10.10.1.20",
            ):
                assert secret not in json.dumps(received)
        # Receiver really stopped: connection refusal and health failure, no fallback or retry.
        assert client.get("/health/ready").status_code == 503
        prepared = client.post(
            "/v1/log-analyses/prepare", json={"task": "diagnose_error", "log_text": "ERROR offline"}
        ).json()
        offline_path = f"/v1/log-analyses/{prepared['analysis_id']}/run"
        assert client.post(offline_path).status_code == 503
        assert client.post(offline_path).json()["error"]["delivery"] == "not_sent"
        # Each fault uses a separate receiver process and real HTTP, with the same gateway.
        for fault, expected in (
            ("delay", 504),
            ("http500", 502),
            ("invalid_json", 502),
            ("invalid_schema", 502),
            ("oversized", 502),
            ("secret_output", 502),
            ("redirect", 502),
        ):
            with server_process(state, "serve-mock", mock_port, "--fault", fault, "--delay", "5"):
                prepared = client.post(
                    "/v1/log-analyses/prepare",
                    json={"task": "diagnose_error", "log_text": "ERROR synthetic"},
                ).json()
                path = f"/v1/log-analyses/{prepared['analysis_id']}/run"
                response = client.post(path)
                assert response.status_code == expected, (fault, response.text)
                assert client.post(path).status_code == expected
                observed = observer.get("/admin/observations").json()
                assert observed["calls"] == 1
                assert observed["capture_enabled"] is False
                assert "request" not in observed["records"][0]
                assert "synthetic-output-canary" not in response.text
    # Old tickets are deliberately invalid after gateway restart.
    with (
        server_process(state, "serve-gateway", gateway_port),
        httpx.Client(
            base_url=f"http://127.0.0.1:{gateway_port}", trust_env=False, headers=gateway_headers
        ) as client,
    ):
        assert client.post(f"/v1/log-analyses/{analysis_id}/run").status_code == 404
    assert hashlib.sha256(sample.read_bytes()).hexdigest() == before
    audit_text = (state / "audit.jsonl").read_text()
    assert "alice@example.test" not in audit_text
    assert "synthetic-secret-token" not in audit_text
    assert credentials["gateway_token"] not in audit_text
    assert set(p.name for p in state.iterdir()) == {"credentials.json", "audit.jsonl"}
