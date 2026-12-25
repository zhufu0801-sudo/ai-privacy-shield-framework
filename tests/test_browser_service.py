"""Local service of the browser side panel (2026-12-23): synthetic data only."""

import base64
import json

import httpx
import pytest

from shield import sealed
from shield.browser_service import BrowserService, create_app, extension_id
from shield.kernel import Denied

ORIGIN = "chrome-extension://" + "abcdefghijklmnop" * 2
CUSTOMER = "株式会社サンプル精機"
SECRET = "銀河計画フェーズ二"
CORE = "nozzle-offset-table-7731"
EMAIL = "buyer@example.test"


@pytest.fixture(autouse=True)
def plain_sealed(monkeypatch):
    monkeypatch.setattr(sealed, "crypt", lambda data, scope, decrypt=False: bytes(data))


@pytest.fixture
def env(tmp_path):
    service = BrowserService(tmp_path)
    terms = CUSTOMER + "\n机密: " + SECRET + "\n核心: " + CORE + "\n"
    (tmp_path / "dictionary.txt").write_text(terms, encoding="utf-8-sig")
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(service, port=8793, origins=[ORIGIN])),
        base_url="http://127.0.0.1:8793",
        headers={"origin": ORIGIN, "authorization": "Bearer " + service.local_key},
    )
    return service, client, tmp_path


async def post(client, name, **body):
    return await client.post("/panel/" + name, json=body)


async def test_text_is_masked_taken_and_an_answer_is_read_with_real_values(env):
    service, client, state = env
    text = f"给{CUSTOMER}的 {EMAIL} 写一封回信，単価 ¥12,500"
    r = await post(client, "prepare", text=text)
    assert r.status_code == 200, r.text
    masked = r.json()["text"]
    for value in (CUSTOMER, EMAIL, "12,500"):
        assert value not in masked
    assert r.json()["decision"] == "redact" and "写一封回信" in masked
    assert masked.count("[[PS:") == 3 and "<PS:" not in masked
    assert r.headers["access-control-allow-origin"] == ORIGIN
    # Nothing counts as sent until the person takes it; it can be taken once.
    assert (await client.post("/panel/status", json={})).json()["today"] == 0
    taken = await post(client, "release", operation=r.json()["operation"])
    assert taken.json() == {"text": masked, "standIns": 3}
    assert (await post(client, "release", operation=r.json()["operation"])).status_code == 404
    status = (await client.post("/panel/status", json={})).json()
    assert status["today"] == 1 and status["standIns"] == 3 and status["terms"] == 3
    answer = "好的：" + masked + " [[PS:00000000:EMAIL:9]]"
    restored = (await post(client, "restore", text=answer)).json()
    assert restored == {
        "text": "好的：" + text + " [[PS:00000000:EMAIL:9]]",
        "restored": 3,
        "unknown": 1,
    }
    # Kept sealed for later answers, also after a restart; emptied on request.
    again = BrowserService(state)
    assert again.restore({"text": masked})["text"] == text
    # A page may show the stand-ins as written for HTML, or with < >.
    for shown in (
        masked.replace("[[", "&lt;").replace("]]", "&gt;"),
        masked.replace("[[", "<").replace("]]", ">"),
    ):
        assert again.restore({"text": shown})["text"] == text
    assert CUSTOMER.encode() not in b"".join(
        p.read_bytes()
        for p in state.rglob("*")
        if p.is_file() and p.suffix != ".sealed" and p.name != "dictionary.txt"
    )
    assert (await post(client, "forget")).json() == {"ok": True}
    assert (await post(client, "restore", text=masked)).json()["restored"] == 0


async def test_confidential_needs_a_click_and_core_cannot_be_taken(env):
    service, client, state = env
    r = await post(client, "prepare", text="关于 " + SECRET + " 的进度")
    assert r.json()["decision"] == "confirm" and SECRET not in r.json()["text"]
    operation = r.json()["operation"]
    refused = await post(client, "release", operation=operation)
    assert (
        refused.status_code == 409 and refused.json()["error"]["code"] == "SHIELD_CONFIRM_REQUIRED"
    )
    assert (await post(client, "confirm", operation=operation, approve=True)).status_code == 200
    assert (await post(client, "release", operation=operation)).status_code == 200
    r = await post(client, "prepare", text="关于 " + SECRET + " 的进度")
    await post(client, "confirm", operation=r.json()["operation"], approve=False)
    assert (await post(client, "release", operation=r.json()["operation"])).status_code == 404
    r = await post(client, "prepare", text="参数表 " + CORE)
    assert r.status_code == 403 and "核心" in r.json()["error"]["message"]
    assert (await client.post("/panel/status", json={})).json()["today"] == 1


async def test_only_the_extension_with_the_key_may_call(env):
    service, client, state = env
    body = {"text": "a"}
    for headers in (
        {"origin": "https://chatgpt.com"},
        {"origin": "chrome-extension://" + "b" * 32},
        {"origin": ""},
    ):
        r = await client.post("/panel/prepare", json=body, headers=headers)
        assert r.status_code == 403 and "access-control-allow-origin" not in r.headers
    r = await client.post("/panel/prepare", json=body, headers={"authorization": "Bearer x"})
    assert r.status_code == 401
    r = await client.options("/panel/prepare")
    assert r.status_code == 204 and r.headers["access-control-allow-origin"] == ORIGIN
    r = await client.options("/panel/prepare", headers={"origin": "https://claude.ai"})
    assert r.status_code == 403
    for bad in ({"text": ""}, {"site": "x"}, {"text": "a", "more": 1}):
        assert (await client.post("/panel/prepare", json=bad)).status_code == 400
    r = await client.post("/panel/prepare", content=b"x" * 300000)
    assert r.status_code == 413
    with pytest.raises(Denied):
        create_app(service, port=8793, origins=["https://chatgpt.com"])
    with pytest.raises(Denied):
        create_app(service, port=8793, origins=[])


async def test_a_changed_dictionary_is_used_at_once(env):
    service, client, state = env
    r = await post(client, "prepare", text="青鸾计划 的排期")
    assert "青鸾计划" in r.json()["text"]
    path = state / "dictionary.txt"
    path.write_text(path.read_text("utf-8-sig") + "青鸾计划\n", encoding="utf-8-sig")
    stale = await post(client, "release", operation=r.json()["operation"])
    assert stale.status_code == 409 and "重新检查" in stale.json()["error"]["message"]
    r = await post(client, "prepare", text="青鸾计划 的排期")
    assert "青鸾计划" not in r.json()["text"]
    (state / "names.txt").write_text("堺商会\n", encoding="utf-8")
    r = await post(client, "prepare", text="给堺商会报价")
    assert "堺商会" not in r.json()["text"] and ":PARTY:" in r.json()["text"]


def test_extension_id_from_the_manifest_key():
    # Chrome: sha256 of the public key, first 32 hex digits written with the letters a to p.
    assert extension_id(b"") == "odlameecjipmbmbejkplpemijjgpljce"
    assert json.dumps(extension_id(b"x" * 300)).strip('"').isalpha()


async def test_a_file_picked_in_the_panel(env):
    service, client, state = env
    rows = f"客户,邮箱,单价\r\n{CUSTOMER},{EMAIL},12500\r\n"
    data = base64.b64encode(rows.encode("utf-8")).decode()
    r = await client.post("/panel/file", json={"name": "报价.csv", "data": data})
    assert r.status_code == 200, r.text
    shown = r.json()
    assert shown["files"] == ["报价.遮盖后.csv"] and shown["decision"] == "redact"
    assert CUSTOMER not in shown["text"] and "[[PS:" in shown["text"] and "12500" not in r.text
    assert "1 个数字没有放进去" in " ".join(shown["notes"])
    assert list((state / "incoming").iterdir()) == []  # the copy made for reading is gone
    assert (await client.post("/panel/status", json={})).json()["today"] == 0
    taken = (await post(client, "release", operation=shown["operation"])).json()
    assert taken["files"][0]["name"] == "报价.遮盖后.csv" and taken["standIns"] == 2
    assert taken["files"][0]["text"].startswith("\ufeff客户,邮箱,单价") and EMAIL not in r.text
    back = (await post(client, "restore", text=taken["text"])).json()
    assert CUSTOMER in back["text"] and EMAIL in back["text"]
    kept = await client.post(
        "/panel/file", json={"name": "报价.csv", "data": data, "keepNumbers": True}
    )
    assert "12500" in kept.json()["text"]
    for name, body, word in (
        ("a.exe", "TVo=", "还读不了"),
        ("空.txt", "", "没有读到文字"),
        ("x.csv", base64.b64encode(f"参数,{CORE}".encode()).decode(), "核心"),
    ):
        r = await client.post("/panel/file", json={"name": name, "data": body})
        assert r.status_code in {403, 422} and word in r.json()["error"]["message"], r.text
    for bad in (
        {"name": "a/b.csv", "data": data},
        {"name": "a.csv", "data": "***"},
        {"name": "a.csv"},
    ):
        assert (await client.post("/panel/file", json=bad)).status_code == 400
    big = base64.b64encode(b"x" * (9 * 1024 * 1024)).decode()
    r = await client.post("/panel/file", json={"name": "a.txt", "data": big})
    assert r.status_code == 413
