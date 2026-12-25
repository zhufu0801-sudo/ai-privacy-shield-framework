import json
from dataclasses import replace

import pytest

from shield.kernel import Denied, Kernel, Level
from shield.ledger import Ledger, asset_reference


def test_budget_threshold_persists_across_sessions_and_restart(tmp_path):
    from shield.budgets import DisclosureBudget

    kernel = Kernel({"a": {"p"}}, {"mock_cloud": False})
    kernel.assets.register("p", "formula", "架空配方参数", Level.CONFIDENTIAL)
    ledger = Ledger(tmp_path, "p", create=True)
    for i in range(20):
        ctx = kernel.context("a", "p", f"s{i}")
        intent = kernel.prepare(ctx, "架空配方参数")
        ledger.record(ctx, intent, "claude", intent.text.encode(), "possibly_sent", disclosure=0)
    ctx = kernel.context("a", "p", "next")
    intent = kernel.prepare(ctx, "架空配方参数")
    budget = DisclosureBudget(Ledger(tmp_path, "p"))
    assert budget.decision(intent, 0) == "confirm"
    assert budget.decision(replace(intent, level=Level.CORE), 3) == "block"
    assert budget.decision(replace(intent, level=Level.INTERNAL), 4) == "notify"
    assert ledger.summary()[0]["count"] == 20
    assert ledger.summary()[0]["item"] == asset_reference("p", "formula")


def test_trusted_source_is_recorded_without_dictionary_match(tmp_path):
    kernel = Kernel({"a": {"p"}}, {"mock_cloud": False})
    (tmp_path / "f.txt").write_text("temperature 23.55", encoding="utf-8")
    kernel.sources.trust_root("p", tmp_path, Level.CONFIDENTIAL)
    ctx = kernel.context("a", "p", "one")
    _, proof = kernel.read_source(ctx, tmp_path / "f.txt")
    assert kernel.prepare(ctx, "summarize").asset_ids
    other = kernel.context("a", "p", "two")
    assert kernel.prepare(other, "summary", sources=(proof,)).asset_ids


def test_egress_simulator_never_applies_system_changes():
    from shield.isolation import EgressPolicy, environment_status

    policy = EgressPolicy({"agent": "hash"}, {("127.0.0.1", 8766)})
    assert policy.evaluate("agent", "hash", "127.0.0.1", 8766)["would_allow"]
    assert not policy.evaluate("agent", "changed", "127.0.0.1", 8766)["would_allow"]
    assert not policy.evaluate("agent", "hash", "api.example.test", 443)["would_allow"]
    with pytest.raises(Denied):
        policy.apply()
    for data in [{"WSL_DISTRO_NAME": "fake"}, {"SSH_CONNECTION": "fake"}, {"container": "true"}]:
        assert environment_status(data)["protection"] == "unprotected"


async def test_codex_mock_response_and_unknown_websocket_or_tools(tmp_path):
    from shield.codex_proxy import CodexProxy

    service = CodexProxy(
        Kernel({"a": {"p"}}, {"mock_cloud": False}), Ledger(tmp_path, "p", create=True)
    )
    ctx = service.kernel.context("a", "p", "one")
    result = await service.request(
        ctx, {"model": "mock-model", "input": "ADD 2 3 password=CODEX_FAKE", "stream": False}
    )
    assert json.loads(result.body)["output"][0]["content"][0]["text"] == "5"
    assert b"CODEX_FAKE" not in service.receiver.received[0]
    assert service.ledger.records()[0]["client"] == "codex"
    for patch in [
        {"tools": [{"type": "web_search"}]},
        {"transport": "websocket"},
        {"previous_response_id": "unknown"},
    ]:
        with pytest.raises(Denied):
            await service.request(ctx, {"model": "mock-model", "input": "safe", **patch})
    assert len(service.receiver.received) == 1


def test_commit_and_sync_scan_fail_closed(tmp_path):
    from shield.isolation import scan_export

    (tmp_path / "a.txt").write_text("password=FAKE_ONLY", encoding="utf-8")
    assert not scan_export(tmp_path, [tmp_path / "a.txt"])["allowed"]
    (tmp_path / "b.txt").write_text("ordinary synthetic content", encoding="utf-8")
    assert scan_export(tmp_path, [tmp_path / "b.txt"])["allowed"]
    assert not scan_export(tmp_path, [tmp_path / "../outside"])["allowed"]


def test_scanner_missing_or_changed_binary_fails_closed(tmp_path):
    from shield.scanner import OfflineScanner

    scanner = OfflineScanner(tmp_path / "missing.exe", "0" * 64)
    with pytest.raises(Denied):
        scanner.scan("safe")


async def test_source_only_raw_disclosure_is_not_labelled_as_placeholder(tmp_path):
    from shield.model_proxy import ModelProxy, SyntheticReceiver

    kernel = Kernel({"a": {"p"}}, {"mock_cloud": False})
    source = tmp_path / "source"
    source.mkdir()
    (source / "formula.txt").write_text("temperature 23.55", encoding="utf-8")
    kernel.sources.trust_root("p", source, Level.CONFIDENTIAL)
    ctx = kernel.context("a", "p", "one")
    kernel.read_source(ctx, source / "formula.txt")
    ledger = Ledger(tmp_path / "ledger", "p", create=True)
    service = ModelProxy(kernel, ledger, SyntheticReceiver())
    payload = {
        "model": "mock-model",
        "max_tokens": 128,
        "messages": [{"role": "user", "content": "temperature 23.55"}],
    }
    with pytest.raises(Denied):
        await service.request(ctx, payload, request_id="formula")
    assert not service.receiver.received
    await service.approve_and_send(ctx, "formula")
    assert ledger.records()[0]["disclosure"] == 4
