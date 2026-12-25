import base64
import os
from contextlib import asynccontextmanager
from dataclasses import replace

import httpx
import pytest

from shield.config import Settings
from shield.gateway import create_gateway
from shield.mock_receiver import create_mock
from shield.model import MockHTTPAdapter
from shield.privacy import redact


def pytest_collection_modifyitems(items):
    for item in items:
        if os.name != "nt" and item.get_closest_marker("windows_only"):
            item.add_marker(pytest.mark.skip(reason="needs Windows with its state on drive D"))


class InlineScanner:
    """Same pure rules, fast transport for workflow tests. Process isolation has separate tests."""

    async def scan(self, text, policy, *, output=False):
        return redact(text, policy.sensitive_terms, output=output)


@pytest.fixture(autouse=os.name != "nt")
def seal_key(tmp_path_factory, monkeypatch):
    """Windows seals with DPAPI; elsewhere a throwaway key file stands in for the real one."""
    path = tmp_path_factory.mktemp("seal") / "key"
    path.write_bytes(base64.urlsafe_b64encode(os.urandom(32)))
    path.chmod(0o600)
    monkeypatch.setenv("SHIELD_SEAL_KEY_FILE", str(path))


@pytest.fixture
def settings(tmp_path):
    return Settings(
        principals=(("alice", "A" * 43), ("bob", "B" * 43)),
        mock_token="M" * 43,
        mock_admin_token="Z" * 43,
        audit_path=tmp_path / "audit.jsonl",
    )


@pytest.fixture
def system(settings):
    @asynccontextmanager
    async def build(*, fault="none", delay=0.2, scanner=None, audit=None, **overrides):
        config = replace(settings, **overrides)
        mock = create_mock(config, capture=True, fault=fault, delay=delay)
        adapter = MockHTTPAdapter(config, transport=httpx.ASGITransport(app=mock))
        gateway = create_gateway(
            config, model=adapter, scanner=scanner or InlineScanner(), audit=audit
        )
        async with gateway.router.lifespan_context(gateway):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gateway),
                base_url="http://127.0.0.1:8765",
                headers={"Authorization": "Bearer " + "A" * 43},
            ) as client:
                yield client, gateway.state.workflow, mock

    return build


async def prepare(client, text="ERROR connection timeout", **extras):
    return await client.post(
        "/v1/log-analyses/prepare", json={"task": "diagnose_error", "log_text": text, **extras}
    )


async def run(client, analysis_id):
    return await client.post(f"/v1/log-analyses/{analysis_id}/run")
