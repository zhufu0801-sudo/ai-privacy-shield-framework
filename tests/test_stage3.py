import hashlib
import json

import httpx
import pytest


def request(text, *, stream=False):
    return {
        "model": "mock-model",
        "max_tokens": 128,
        "stream": stream,
        "messages": [{"role": "user", "content": text}],
    }


def test_json_string_content_is_redacted_without_breaking_structure():
    from shield.kernel import Kernel

    kernel = Kernel({"alice": {"p"}}, {"mock_cloud": False})
    ctx = kernel.context("alice", "p", "one")
    intent = kernel.prepare(ctx, json.dumps(request("password=JSON_FAKE_VALUE")))
    result = json.loads(intent.text)
    assert "JSON_FAKE_VALUE" not in result["messages"][0]["content"]
    assert result["max_tokens"] == 128


def test_output_url_parameters_never_restore():
    from shield.kernel import Kernel
    from shield.protocol import local_display

    kernel = Kernel({"alice": {"p"}}, {"mock_cloud": False})
    mapping = kernel.mapping(kernel.context("alice", "p", "one"))
    marker = mapping.encode("TERM", "SECRET_SYNTHETIC")
    assert "SECRET_SYNTHETIC" not in local_display("https://example.test/?q=" + marker, mapping)


async def test_restart_does_not_replay_and_changed_request_is_rejected(proxy):
    from shield.kernel import Denied
    from shield.model_proxy import ModelProxy

    service, ctx, receiver = proxy
    await service.request(ctx, request("safe"), request_id="same")
    with pytest.raises(Denied):
        await service.request(ctx, request("changed"), request_id="same")
    restarted = ModelProxy(service.kernel, service.ledger, receiver)
    with pytest.raises(Denied):
        await restarted.request(ctx, request("safe"), request_id="same")
    assert len(receiver.received) == 1


async def test_post_reply_ledger_failure_preserves_responded(proxy, monkeypatch):
    from shield.model_proxy import DeliveryFailure

    service, ctx, receiver = proxy
    original = service.ledger.record

    def fail(*args, **kwargs):
        if args[4] == "responded":
            raise OSError()
        return original(*args, **kwargs)

    monkeypatch.setattr(service.ledger, "record", fail)
    with pytest.raises(DeliveryFailure) as error:
        await service.request(ctx, request("safe"))
    assert error.value.delivery == "responded" and len(receiver.received) == 1


async def test_incomplete_stream_and_cross_project_receipt_fail_closed(proxy, monkeypatch):
    from shield.kernel import Denied
    from shield.model_proxy import Reply

    service, ctx, receiver = proxy
    result = await service.request(ctx, request("safe"))
    other = service.kernel.context("bob", "q", "other")
    with pytest.raises(Denied):
        service.receipt(other, result.operation)

    async def malformed(payload):
        return Reply(200, "text/event-stream", (b"event: message_start\n",))

    monkeypatch.setattr(receiver, "send", malformed)
    with pytest.raises(Denied):
        await service.request(ctx, request("second", stream=True))


@pytest.fixture
def proxy(tmp_path):
    from shield.kernel import Kernel
    from shield.ledger import Ledger
    from shield.model_proxy import ModelProxy, SyntheticReceiver

    kernel = Kernel({"alice": {"p"}, "bob": {"q"}}, {"mock_cloud": False, "local_mock": True})
    ledger = Ledger(tmp_path, "p", create=True)
    receiver = SyntheticReceiver()
    service = ModelProxy(kernel, ledger, receiver)
    ctx = kernel.context("alice", "p", "one")
    return service, ctx, receiver


async def test_proxy_actual_bytes_match_frozen_authorization_and_ledger(proxy):
    service, ctx, receiver = proxy
    result = await service.request(ctx, request("email=alice@example.test password=FAKE_SECRET"))
    assert len(receiver.received) == 1
    payload = receiver.received[0]
    assert b"FAKE_SECRET" not in payload and b"alice@example.test" not in payload
    record = service.ledger.records()[0]
    assert record["payload_hash"] == hashlib.sha256(payload).hexdigest()
    assert record["delivery"] == "responded"
    receipt = service.receipt(ctx, result.operation)
    assert receipt["sent"] == payload.decode()
    assert "FAKE_SECRET" not in receipt["local_view"]
    assert "alice@example.test" in receipt["local_view"]
    assert "FAKE_SECRET" not in json.dumps(service.ledger.events())


async def test_ledger_failure_prevents_any_receiver_call(proxy, monkeypatch):
    from shield.kernel import Denied

    service, ctx, receiver = proxy
    monkeypatch.setattr(service.ledger, "record", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    with pytest.raises(Denied):
        await service.request(ctx, request("safe"))
    assert not receiver.received


async def test_stream_split_secrets_are_checked_before_any_return(proxy):
    service, ctx, receiver = proxy
    receiver.text = "token=STREAM_FAKE;tail next step"
    receiver.chunk_size = 1
    result = await service.request(ctx, request("safe", stream=True))
    assert result.content_type == "text/event-stream"
    assert b"STREAM_FAKE" not in result.body and b"tail" not in result.body
    assert b"message_start" in result.body and b"message_stop" in result.body
    assert result.buffered_until_checked


@pytest.mark.parametrize(
    "patch",
    [
        {"new_api_field": "secret"},
        {"tools": [{"type": "web_search_20250305", "name": "web_search"}]},
        {"messages": [{"role": "user", "content": [{"type": "image", "source": "fake"}]}]},
    ],
)
async def test_unknown_fields_attachments_and_server_search_are_not_forwarded(proxy, patch):
    from shield.kernel import Denied

    service, ctx, receiver = proxy
    with pytest.raises(Denied):
        await service.request(ctx, {**request("safe"), **patch})
    assert not receiver.received


async def test_unknown_client_version_is_not_forwarded(proxy):
    from shield.kernel import Denied

    service, ctx, receiver = proxy
    with pytest.raises(Denied):
        await service.request(ctx, request("safe"), client_version="unreviewed")
    assert not receiver.received


async def test_timeout_never_retries_and_query_is_read_only(proxy):
    from shield.model_proxy import DeliveryFailure

    service, ctx, receiver = proxy
    receiver.fail = True
    with pytest.raises(DeliveryFailure) as failure:
        await service.request(ctx, request("safe"), request_id="retry-test")
    assert failure.value.delivery == "possibly_sent"
    for _ in range(3):
        assert service.status(ctx, "retry-test")["delivery"] == "possibly_sent"
    with pytest.raises(DeliveryFailure):
        await service.request(ctx, request("safe"), request_id="retry-test")
    assert len(receiver.received) == 1


def test_encrypted_ledger_restart_and_tamper_detection(proxy, tmp_path):
    from shield.kernel import Denied
    from shield.ledger import Ledger

    service, ctx, _ = proxy
    intent = service.kernel.prepare(ctx, "password=LEDGER_PRIVATE")
    service.ledger.record(ctx, intent, "claude", intent.text.encode(), "not_sent")
    assert b"LEDGER_PRIVATE" not in service.ledger.path.read_bytes()
    assert b"payload_hash" not in service.ledger.path.read_bytes()
    assert len(Ledger(tmp_path, "p").events()) == 1
    data = bytearray(service.ledger.path.read_bytes())
    data[-5] ^= 1
    service.ledger.path.write_bytes(data)
    with pytest.raises(Denied):
        Ledger(tmp_path, "p")


def test_ledger_missing_file_is_not_silently_reset(proxy, tmp_path):
    from shield.kernel import Denied
    from shield.ledger import Ledger

    service, _, _ = proxy
    service.ledger.path.unlink()
    with pytest.raises(Denied):
        Ledger(tmp_path, "p")


def test_optional_vault_ttl_project_binding_and_no_credentials(proxy, tmp_path):
    from shield.kernel import Denied
    from shield.vault import MappingVault

    service, ctx, _ = proxy
    intent = service.kernel.prepare(ctx, "alice@example.test password=DO_NOT_SAVE")
    mapping = service.kernel.mapping(ctx)
    vault = MappingVault(tmp_path / "mapping.bin", "p", "alice", "one")
    vault.save(mapping, lifetime=60)
    assert b"DO_NOT_SAVE" not in vault.path.read_bytes()
    mapping.clear()
    vault.load(mapping)
    assert "alice@example.test" in mapping.restore(intent.text)
    with pytest.raises(Denied):
        MappingVault(vault.path, "q", "alice", "one").load(mapping)
    vault.clock = lambda: 10**20
    with pytest.raises(Denied):
        vault.load(mapping)


@pytest.mark.windows_only
def test_local_restore_validates_purpose_fields_and_path(proxy, tmp_path):
    from shield.kernel import Denied
    from shield.local_tools import LocalTools

    service, ctx, _ = proxy
    root = tmp_path / "synthetic"
    root.mkdir()
    (root / ".shield-synthetic-profile").write_text("synthetic")
    tool = LocalTools(service.kernel, "p", root)
    marker = service.kernel.mapping(ctx).encode("TERM", "架空客户甲")
    grant = tool.approve(ctx, "write_file", {"path": "sample.txt", "content": marker})
    tool.execute(ctx, grant)
    assert (root / "sample.txt").read_text(encoding="utf-8") == "架空客户甲"
    with pytest.raises(Denied):
        tool.approve(ctx, "write_file", {"path": "../escape.txt", "content": marker})
    with pytest.raises(Denied):
        tool.approve(ctx, "search", {"query": marker})
    assert marker in tool.network_parameters(ctx, {"query": marker})["query"]


@pytest.mark.windows_only
def test_synthetic_client_config_restore_is_exact(tmp_path):
    from shield.client_config import configure, restore
    from shield.kernel import Denied

    (tmp_path / ".shield-synthetic-profile").write_text("synthetic")
    path = tmp_path / "claude-settings.json"
    original = b'{"theme":"synthetic"}\n'
    path.write_bytes(original)
    configure(path, "claude", "http://127.0.0.1:8766")
    assert b"127.0.0.1" in path.read_bytes()
    restore(path)
    assert path.read_bytes() == original
    with pytest.raises(Denied):
        configure(path, "claude", "https://api.anthropic.com")


async def test_http_proxy_is_authenticated_loopback_only(proxy, settings):
    from shield.model_proxy import create_proxy_app

    service, _, receiver = proxy
    app = create_proxy_app(settings, service)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
    ) as client:
        assert (await client.post("/v1/messages", json=request("safe"))).status_code == 401
        headers = {
            "Authorization": "Bearer " + "A" * 43,
            "X-Shield-Project": "p",
            "X-Shield-Session": "http-test",
        }
        assert (
            await client.post("/v1/messages", json=request("safe"), headers=headers)
        ).status_code == 200
        assert (
            await client.post("/v1/unknown", json=request("safe"), headers=headers)
        ).status_code == 404
        assert len(receiver.received) == 1
