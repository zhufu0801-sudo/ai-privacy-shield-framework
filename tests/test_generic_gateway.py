"""Generic OpenAI-compatible gateway (2026-12-23): synthetic data, in-process mock upstream."""

import datetime
import json

import httpx
import pytest

from shield import sealed
from shield.generic_gateway import Connections, GenericGateway, create_app
from shield.kernel import Denied
from tests.test_zhizhu_gateway import Upstream

UPSTREAM = "https://api.example-model.test"
REAL_KEY = "sk-real-upstream-key-not-real-0001"
CUSTOMER = "株式会社サンプル精機"
SECRET = "銀河計画フェーズ二"
CORE = "nozzle-offset-table-7731"
EMAIL = "buyer@example.test"


@pytest.fixture(autouse=True)
def plain_sealed(monkeypatch):
    monkeypatch.setattr(sealed, "crypt", lambda data, scope, decrypt=False: bytes(data))


class Dialog:
    def __init__(self):
        self.answers, self.asked = [], []

    def __call__(self, summary, timeout):
        self.asked.append(summary)
        return self.answers.pop(0) if self.answers else None


@pytest.fixture
def env(tmp_path):
    connections = Connections(tmp_path)
    key_file = connections.add("deepseek", UPSTREAM + "/", REAL_KEY)
    folder = connections.folder("deepseek")
    terms = "# 说明\n" + CUSTOMER + "\n机密: " + SECRET + "\n核心: " + CORE + "\n"
    (folder / "dictionary.txt").write_text(terms, encoding="utf-8-sig")
    upstream, dialog = Upstream(), Dialog()
    upstream.keys = []
    inner = upstream.__call__

    def seen(request):
        upstream.keys.append(request.headers.get("authorization"))
        return inner(request)

    gateway = GenericGateway(tmp_path, dialog=dialog, transport=httpx.MockTransport(seen))
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(gateway, port=8792)),
        base_url="http://127.0.0.1:8792",
    )
    local = key_file.read_text(encoding="ascii")
    return gateway, upstream, client, dialog, {"authorization": "Bearer " + local}, tmp_path


def chat(*messages, **extra):
    return {"model": "deepseek-chat", "messages": list(messages), **extra}


def user(text):
    return {"role": "user", "content": text}


async def test_masks_and_restores_with_the_real_key_kept_here(env):
    gateway, upstream, client, dialog, auth, state = env
    text = f"给{CUSTOMER}的 {EMAIL} 回复：単価 ¥12,500"
    body = chat(user(text), user="tool-user-42", metadata={"a": "b"}, store=True)
    r = await client.post("/v1/chat/completions", headers=auth, json=body)
    assert r.status_code == 200, r.text
    sent = upstream.bodies[0]
    for value in (CUSTOMER, EMAIL, "12,500", "tool-user-42", "metadata", "store"):
        assert value not in sent
    answer = r.json()
    assert answer["choices"][0]["message"]["content"] == "回答：" + text
    assert "shield" not in answer and not dialog.asked
    assert upstream.keys == ["Bearer " + REAL_KEY]
    # The real key is in no file as it stands, and not in the tool's settings at all.
    for path in state.rglob("*"):
        if path.is_file() and path.name != "upstream-keys.sealed":
            assert REAL_KEY.encode() not in path.read_bytes()
    assert (state / "connections.json").read_text("utf-8").count("api.example-model.test") == 1


async def test_wrong_key_browser_page_and_other_routes_are_refused(env):
    gateway, upstream, client, dialog, auth, state = env
    body = chat(user("a"))
    r = await client.post("/v1/chat/completions", json=body)
    assert r.status_code == 401 and r.json()["error"]["type"] == "privacy_shield"
    wrong = {"authorization": "Bearer " + REAL_KEY}
    assert (await client.post("/v1/chat/completions", headers=wrong, json=body)).status_code == 401
    page = {**auth, "origin": "https://evil.example"}
    assert (await client.post("/v1/chat/completions", headers=page, json=body)).status_code == 403
    for path in ("/v1/embeddings", "/v1/responses", "/v1/audio/transcriptions"):
        r = await client.post(path, headers=auth, json={})
        assert r.status_code == 404 and "不经过隐私盾" in r.json()["error"]["message"]
    assert not upstream.bodies
    r = await client.get("/v1/models", headers=auth)
    assert r.json() == {"data": [{"id": "m1"}]}


async def test_what_needs_a_person_opens_the_window_once_a_session(env):
    gateway, upstream, client, dialog, auth, state = env
    tool = {"role": "tool", "tool_call_id": "c1", "content": "file content"}
    call = {"id": "c1", "type": "function", "function": {"name": "read", "arguments": "{}"}}
    history = [user("读文件"), {"role": "assistant", "content": None, "tool_calls": [call]}, tool]
    # No answer in time, then "no": nothing is sent either time.
    for answer in (None, False):
        dialog.answers = [answer]
        r = await client.post("/v1/chat/completions", headers=auth, json=chat(*history))
        assert r.status_code == 403 and r.json()["error"]["code"] == "NOT_CONFIRMED"
    assert not upstream.bodies and len(dialog.asked) == 2
    assert dialog.asked[0]["kind"] == "session_recipient"
    assert dialog.asked[0]["recipient"] == "deepseek"
    dialog.answers = [True]
    r = await client.post("/v1/chat/completions", headers=auth, json=chat(*history))
    assert r.status_code == 200 and len(dialog.asked) == 3
    # Allowed for the session: the next request with tool results is not asked again.
    r = await client.post("/v1/chat/completions", headers=auth, json=chat(*history, user("再说")))
    assert r.status_code == 200 and len(dialog.asked) == 3 and len(upstream.bodies) == 2


async def test_confidential_asks_every_time_and_core_never_leaves(env):
    gateway, upstream, client, dialog, auth, state = env
    for _ in range(2):
        dialog.answers = [True]
        r = await client.post("/v1/chat/completions", headers=auth, json=chat(user(SECRET)))
        assert r.status_code == 200
    assert len(dialog.asked) == 2 and all(SECRET not in body for body in upstream.bodies)
    r = await client.post("/v1/chat/completions", headers=auth, json=chat(user("用 " + CORE)))
    assert r.status_code == 403 and "核心" in r.json()["error"]["message"]
    assert len(upstream.bodies) == 2 and len(dialog.asked) == 2


async def test_streaming_pictures_and_a_changed_dictionary(env):
    gateway, upstream, client, dialog, auth, state = env
    r = await client.post(
        "/v1/chat/completions", headers=auth, json=chat(user(CUSTOMER), stream=True)
    )
    assert r.headers["content-type"].startswith("text/event-stream")
    assert CUSTOMER in r.text and r.text.endswith("data: [DONE]\n\n")
    picture = {"type": "image_url", "image_url": {"url": "https://example.test/a.png"}}
    r = await client.post(
        "/v1/chat/completions", headers=auth, json=chat({"role": "user", "content": [picture]})
    )
    assert r.status_code == 400 and "检查不了" in r.json()["error"]["message"]
    r = await client.post("/v1/chat/completions", headers=auth, json=chat(user("a"), n=3))
    assert r.status_code == 400
    # A new term is used from the next request on, without a restart.
    path = state / "deepseek" / "dictionary.txt"
    path.write_text(path.read_text("utf-8-sig") + "青鸾计划\n", encoding="utf-8-sig")
    r = await client.post("/v1/chat/completions", headers=auth, json=chat(user("青鸾计划 进度")))
    assert r.status_code == 200 and "青鸾计划" not in upstream.bodies[-1]
    path.write_text("x\n", encoding="utf-8-sig")
    r = await client.post("/v1/chat/completions", headers=auth, json=chat(user("a")))
    assert r.status_code == 409 and "dictionary.txt" in r.json()["error"]["message"]


async def test_two_connections_are_kept_apart(tmp_path):
    connections = Connections(tmp_path)
    one = connections.add("deepseek", UPSTREAM, REAL_KEY).read_text("ascii")
    two = connections.add("other_1", "https://api.other.test/v1", "sk-other-key-0002")
    two = two.read_text("ascii")
    (tmp_path / "other_1" / "names.txt").write_text("堺商会\n", encoding="utf-8")
    seen = []

    def upstream(request):
        seen.append((str(request.url), request.headers["authorization"], request.content))
        message = {"role": "assistant", "content": "ok"}
        return httpx.Response(200, json={"choices": [{"index": 0, "message": message}]})

    gateway = GenericGateway(tmp_path, transport=httpx.MockTransport(upstream))
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(gateway, port=8792)),
        base_url="http://127.0.0.1:8792",
    )
    for key in (one, two):
        r = await client.post(
            "/v1/chat/completions",
            headers={"authorization": "Bearer " + key},
            json=chat(user("堺商会")),
        )
        assert r.status_code == 200
    assert [item[:2] for item in seen] == [
        (UPSTREAM + "/chat/completions", "Bearer " + REAL_KEY),
        ("https://api.other.test/v1/chat/completions", "Bearer sk-other-key-0002"),
    ]
    assert "堺商会".encode() in seen[0][2] and "堺商会".encode() not in seen[1][2]
    assert (tmp_path / "deepseek" / "ledger").exists() and (
        tmp_path / "other_1" / "ledger"
    ).exists()
    connections.remove("other_1")
    again = GenericGateway(tmp_path, transport=httpx.MockTransport(upstream))
    assert [item.name for item in again.items] == ["deepseek"]


def test_connection_names_addresses_and_keys_are_checked(tmp_path):
    connections = Connections(tmp_path)
    for name, upstream, key in (
        ("Bad Name", UPSTREAM, REAL_KEY),
        ("ok", "http://api.example.test", REAL_KEY),
        ("ok", UPSTREAM, "short"),
        ("ok", UPSTREAM, "has space in it"),
    ):
        with pytest.raises(Denied):
            connections.add(name, upstream, key)
    with pytest.raises(Denied):
        connections.remove("nothing")
    assert connections.all() == []
    assert GenericGateway(tmp_path, today=datetime.date.today).items == []
    assert json.dumps(connections.all()) == "[]"


def test_the_settings_window_hands_the_key_over_on_standard_input(tmp_path, monkeypatch, capsys):
    import io
    import os

    from shield import generic_gateway

    if os.name == "nt" and tmp_path.drive.lower() != "d:":
        pytest.skip("the state folder has to be on drive D")
    monkeypatch.setattr("sys.stdin", io.StringIO(REAL_KEY + "\n"))
    code = generic_gateway.main(
        ["--state-dir", str(tmp_path), "add", "deepseek", "--upstream", UPSTREAM, "--key-stdin"]
    )
    said = capsys.readouterr()
    assert code == 0 and REAL_KEY not in said.out + said.err
    assert [item["name"] for item in Connections(tmp_path).all()] == ["deepseek"]
    assert Connections(tmp_path)._upstream_keys() == {"deepseek": REAL_KEY}
