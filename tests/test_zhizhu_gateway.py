"""知筑 gateway (2026-12-21): synthetic data only, upstream is an in-process mock."""

import json

import httpx
import pytest

from shield import sealed
from shield.kernel import Denied
from shield.zhizhu_gateway import ZhizhuGateway, business_detector, create_app, needles, parse_terms

KEY = "k" * 40
UPSTREAM = "https://api.example-model.test"
CUSTOMER = "株式会社サンプル精機"
SECRET = "銀河計画フェーズ二"
CORE = "nozzle-offset-table-7731"
EMAIL = "buyer@example.test"


@pytest.fixture(autouse=True)
def plain_sealed(monkeypatch):
    # DPAPI exists only on Windows; the ledger logic is the same with a reversible stand-in.
    monkeypatch.setattr(sealed, "crypt", lambda data, scope, decrypt=False: bytes(data))


class Upstream:
    def __init__(self):
        self.bodies = []
        self.reply = None

    def __call__(self, request):
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "m1"}]})
        body = json.loads(request.content)
        self.bodies.append(request.content.decode())
        assert body["stream"] is False
        if self.reply:
            return httpx.Response(200, json=self.reply(body))
        last = body["messages"][-1]["content"]
        return httpx.Response(
            200,
            json={
                "id": "c1",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "回答：" + last},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"total_tokens": 7},
            },
        )


@pytest.fixture
def env(tmp_path):
    upstream = Upstream()
    gateway = ZhizhuGateway(
        tmp_path, upstream=UPSTREAM, local_key=KEY, transport=httpx.MockTransport(upstream)
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(gateway, port=8790)),
        base_url="http://127.0.0.1:8790",
    )
    return gateway, upstream, client


def heads(session="s1", **extra):
    return {
        "x-shield-key": KEY,
        "x-shield-tenant": "tenant-1",
        "x-shield-user": "user-1",
        "x-shield-session": session,
        "x-shield-upstream": UPSTREAM,
        "x-shield-dictionary": "r1",
        "authorization": "Bearer sk-upstream-key-not-real",
        **extra,
    }


async def load(client, **extra):
    terms = [CUSTOMER, "机密: " + SECRET, "核心: " + CORE]
    r = await client.put(
        "/shield/dictionary", headers=heads(), json={"revision": "r1", "terms": terms, **extra}
    )
    assert r.status_code == 200, r.text


def chat(*messages, **extra):
    return {"model": "deepseek-chat", "messages": list(messages), **extra}


def user(text):
    return {"role": "user", "content": text}


async def test_masks_dictionary_email_price_drawing_and_restores_answer(env):
    gateway, upstream, client = env
    await load(client)
    text = f"给{CUSTOMER}的 {EMAIL} 回复：単価 ¥12,500、合计 33,000,000 円、図番 DWG-AB12-CD34"
    r = await client.post("/v1/chat/completions", headers=heads(), json=chat(user(text)))
    assert r.status_code == 200, r.text
    sent = upstream.bodies[0]
    for value in (CUSTOMER, EMAIL, "12,500", "33,000,000", "DWG-AB12-CD34"):
        assert value not in sent
    assert ":PRICE:" in sent and ":DRAWING:" in sent and ":TERM:" in sent
    answer = r.json()["choices"][0]["message"]["content"]
    for value in (CUSTOMER, EMAIL, "¥12,500", "33,000,000 円", "DWG-AB12-CD34"):
        assert value in answer
    status = (await client.get("/shield/status", headers=heads())).json()
    assert status["ledger"]["responded"] == 1 and status["dictionary"]["terms"] == 3


async def test_json_price_fields_inside_tool_results_are_masked(env):
    gateway, upstream, client = env
    await load(client, unattendedAfterRedaction=True)
    tool = json.dumps(
        {"rows": [{"customer": CUSTOMER, "price": 12500, "unitPrice": "8,800"}]}, ensure_ascii=False
    )
    body = chat(
        user("订单？"),
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "q", "arguments": "{}"}}
            ],
        },
        {"role": "tool", "tool_call_id": "c1", "content": tool},
    )
    r = await client.post(
        "/v1/chat/completions", headers=heads(**{"x-shield-unattended": "1"}), json=body
    )
    assert r.status_code == 200, r.text
    sent = upstream.bodies[0]
    assert "12500" not in sent and "8,800" not in sent and CUSTOMER not in sent


async def test_core_term_never_leaves(env):
    gateway, upstream, client = env
    await load(client)
    r = await client.post(
        "/v1/chat/completions", headers=heads(), json=chat(user(f"参数表 {CORE} 的内容"))
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "SHIELD_BLOCKED"
    assert upstream.bodies == []
    status = (await client.get("/shield/status", headers=heads())).json()
    assert status["ledger"]["not_sent"] == 1 and status["ledger"]["responded"] == 0


async def test_confidential_needs_confirmation_then_the_same_request_goes(env):
    gateway, upstream, client = env
    await load(client)
    body = chat(user(f"{SECRET} 的交期"))
    r = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert r.status_code == 409
    error = r.json()["error"]
    assert error["code"] == "SHIELD_CONFIRM_REQUIRED" and error["level"] == "confidential"
    assert error["sessionGrantable"] is False and upstream.bodies == []
    again = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert again.status_code == 409 and again.json()["error"]["operation"] == error["operation"]
    other = await client.post(
        "/shield/confirm",
        headers=heads(session="s2"),
        json={"operation": error["operation"], "approve": True},
    )
    assert other.status_code == 404
    ok = await client.post(
        "/shield/confirm", headers=heads(), json={"operation": error["operation"], "approve": True}
    )
    assert ok.status_code == 200
    sent = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert sent.status_code == 200 and SECRET not in upstream.bodies[0]
    assert SECRET in sent.json()["choices"][0]["message"]["content"]
    # Confidential content asks every time.
    third = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert third.status_code == 409


async def test_declined_confirmation_sends_nothing(env):
    gateway, upstream, client = env
    await load(client)
    body = chat(user(f"{SECRET} 的交期"))
    error = (await client.post("/v1/chat/completions", headers=heads(), json=body)).json()["error"]
    r = await client.post(
        "/shield/confirm", headers=heads(), json={"operation": error["operation"], "approve": False}
    )
    assert r.status_code == 200
    again = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert again.status_code == 409 and again.json()["error"]["operation"] != error["operation"]
    assert upstream.bodies == []


def tool_request(question):
    return chat(
        user(question),
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "q", "arguments": "{}"}}
            ],
        },
        {"role": "tool", "tool_call_id": "c1", "content": '{"rows": 3}'},
    )


async def test_tool_results_ask_once_per_session_when_remembered(env):
    gateway, upstream, client = env
    await load(client)
    r = await client.post("/v1/chat/completions", headers=heads(), json=tool_request("一"))
    error = r.json()["error"]
    assert r.status_code == 409 and error["sessionGrantable"] is True
    await client.post(
        "/shield/confirm",
        headers=heads(),
        json={"operation": error["operation"], "approve": True, "remember": True},
    )
    assert (
        await client.post("/v1/chat/completions", headers=heads(), json=tool_request("一"))
    ).status_code == 200
    assert (
        await client.post("/v1/chat/completions", headers=heads(), json=tool_request("二"))
    ).status_code == 200
    other_session = await client.post(
        "/v1/chat/completions", headers=heads(session="s9"), json=tool_request("三")
    )
    assert other_session.status_code == 409


async def test_unattended_tool_results_are_refused_unless_the_company_allows(env):
    gateway, upstream, client = env
    await load(client)
    h = heads(**{"x-shield-unattended": "1"})
    r = await client.post("/v1/chat/completions", headers=h, json=tool_request("定时"))
    assert r.status_code == 403 and r.json()["error"]["reason"] == "UNATTENDED_CONFIRMATION"
    await load(client, unattendedAfterRedaction=True)
    assert (
        await client.post("/v1/chat/completions", headers=h, json=tool_request("定时"))
    ).status_code == 200
    # Confidential content still needs a person.
    r = await client.post("/v1/chat/completions", headers=h, json=chat(user(SECRET + "は？")))
    assert r.status_code == 403
    assert len(upstream.bodies) == 1


async def test_tool_call_arguments_are_restored_locally(env):
    gateway, upstream, client = env
    await load(client)
    upstream.reply = lambda body: {
        "choices": [
            {
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "t1",
                            "type": "function",
                            "function": {
                                "name": "orders",
                                "arguments": json.dumps(
                                    {"customer": body["messages"][-1]["content"][3:]},
                                    ensure_ascii=False,
                                ),
                            },
                        }
                    ],
                },
            }
        ]
    }
    r = await client.post(
        "/v1/chat/completions", headers=heads(), json=chat(user("查询：" + CUSTOMER))
    )
    assert r.status_code == 200
    arguments = json.loads(
        r.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    )
    assert arguments == {"customer": CUSTOMER}
    assert CUSTOMER not in upstream.bodies[0]


async def test_stream_request_is_buffered_and_streamed_back(env):
    gateway, upstream, client = env
    await load(client)
    r = await client.post(
        "/v1/chat/completions",
        headers=heads(),
        json=chat(user(CUSTOMER + "について"), stream=True, stream_options={"include_usage": True}),
    )
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    events = [json.loads(line[6:]) for line in r.text.split("\n\n") if line.startswith("data: {")]
    text = "".join(e["choices"][0]["delta"].get("content", "") for e in events)
    assert CUSTOMER in text and r.text.endswith("data: [DONE]\n\n")
    assert events[-1]["choices"][0]["finish_reason"] == "stop"


async def test_guards(env):
    gateway, upstream, client = env
    body = chat(user("你好"))
    stale = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "SHIELD_DICTIONARY_STALE"
    await load(client)
    cases = [
        (heads(**{"x-shield-key": "x" * 40}), 403),
        (heads(origin="https://evil.example"), 403),
        (heads(**{"x-shield-upstream": "https://other.example"}), 409),
        ({k: v for k, v in heads().items() if k != "x-shield-tenant"}, 400),
        (heads(**{"x-shield-dictionary": "old"}), 409),
    ]
    for headers, status in cases:
        assert (
            await client.post("/v1/chat/completions", headers=headers, json=body)
        ).status_code == status
    wrong_host = await client.post(
        "http://localhost:9999/v1/chat/completions", headers=heads(), json=body
    )
    assert wrong_host.status_code == 403
    assert (
        await client.post("/v1/chat/completions", headers=heads(), json={**body, "user_script": 1})
    ).status_code == 400
    duplicate = b'{"model":"m","model":"n","messages":[{"role":"user","content":"x"}]}'
    assert (
        await client.post("/v1/chat/completions", headers=heads(), content=duplicate)
    ).status_code == 400
    assert upstream.bodies == []
    ok = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert ok.status_code == 200
    models = await client.get("/v1/models", headers=heads())
    assert models.status_code == 200
    v1 = await client.post(
        "/v1/chat/completions", headers=heads(**{"x-shield-upstream": UPSTREAM + "/v1"}), json=body
    )
    assert v1.status_code == 200


async def test_price_masking_can_be_turned_off(env):
    gateway, upstream, client = env
    await load(client, maskPrices=False)
    r = await client.post("/v1/chat/completions", headers=heads(), json=chat(user("単価 ¥12,500")))
    assert r.status_code == 200 and "12,500" in upstream.bodies[0]


async def test_emergency_stop_applies_to_a_running_gateway(env):
    gateway, upstream, client = env
    await load(client)
    (gateway.state_dir / "emergency.json").write_text("not json", encoding="utf-8")
    r = await client.post("/v1/chat/completions", headers=heads(), json=chat(user("你好")))
    assert r.status_code == 403 and upstream.bodies == []


def test_detectors_and_dictionary_parsing():
    detect = business_detector()

    def kinds(text):
        return [(text[a:b], k) for a, b, _, k in detect(text)]

    assert ("¥12,500", "PRICE") in kinds("単価 ¥12,500")
    assert ("1億2,045万円", "PRICE") in kinds("見積 1億2,045万円")
    assert ("8800", "PRICE") in kinds('"unitPrice": 8800')
    assert ("DWG-AB12-CD34", "DRAWING") in kinds("図面 DWG-AB12-CD34")
    assert kinds("AB-51 は 2 台、2026-12-21 納期") == []
    terms = parse_terms(["A社", "机密: 计划", {"text": "XYZ表", "level": "core"}, "A社"])
    assert [level.name for _, level in terms] == ["INTERNAL", "CONFIDENTIAL", "CORE"]
    with pytest.raises(Denied):
        parse_terms(["x"])
    assert b"abc" not in needles([("abc", None)]) and needles([("株式会社", None)])


async def test_collected_names_are_masked_exactly_and_quickly(env):
    import time

    gateway, upstream, client = env
    names = [f"第{n:04d}商事" for n in range(3000)] + [
        "ACME Tools",
        "ABC",
        "サンプル精機",
        "ﾃｽﾄ工業",
    ]
    r = await client.put(
        "/shield/dictionary",
        headers=heads(),
        json={"revision": "r1", "terms": [], "names": names},
    )
    assert r.json() == {"ok": True, "terms": 0, "names": 3004, "skipped": 0}
    text = "acme tools と サンプル精機、テスト工業、第0042商事。ACMEtoolsx ABC-1"
    start = time.perf_counter()
    r = await client.post(
        "/v1/chat/completions", headers=heads(), json=chat(*[user(text + "あ" * 3000)] * 60)
    )
    assert r.status_code == 200 and time.perf_counter() - start < 10
    sent = upstream.bodies[0]
    for name in ("acme tools", "サンプル精機", "テスト工業", "第0042商事", "ABC"):
        assert name not in sent
    assert "ACMEtoolsx " in sent
    assert text in r.json()["choices"][0]["message"]["content"]
    for bad in ("x", ["名前"] * 20001):
        r = await client.put(
            "/shield/dictionary",
            headers=heads(),
            json={"revision": "r2", "terms": [], "names": bad},
        )
        assert r.status_code == 400
    status = (await client.get("/shield/status", headers=heads())).json()
    assert status["dictionary"]["names"] == 3004


async def test_the_model_is_told_about_stand_ins_and_spellings_share_a_number(env):
    from shield.zhizhu_gateway import STAND_IN_NOTE

    gateway, upstream, client = env
    names = [
        "和泉製缶",
        "和泉製缶(架空)",
        "株式会社和泉製缶(架空)",
        "堺商会",
        "ACME Tools",
        "ACME Tools Ltd",
    ]
    await client.put(
        "/shield/dictionary",
        headers=heads(),
        json={"revision": "r1", "terms": [], "names": names},
    )
    text = "和泉製缶、和泉製缶(架空)、株式会社和泉製缶(架空)、堺商会、ACME Tools Ltd、acme tools"
    system = {"role": "system", "content": "助手"}
    r = await client.post("/v1/chat/completions", headers=heads(), json=chat(system, user(text)))
    assert r.json()["choices"][0]["message"]["content"] == "回答：" + text
    sent = json.loads(upstream.bodies[0])["messages"]
    assert sent[0]["content"] == "助手\n\n" + STAND_IN_NOTE and len(sent) == 2
    numbers = [m.rsplit(":", 1)[1].rstrip(">") for m in sent[1]["content"].split("、")]
    assert numbers == ["1", "1v2", "1v3", "2", "3", "3v2"]
    await client.post("/v1/chat/completions", headers=heads(), json=chat(user("a")))
    assert json.loads(upstream.bodies[1])["messages"][0] == {
        "role": "system",
        "content": STAND_IN_NOTE,
    }


async def test_a_company_can_stop_and_allow_its_sending(env):
    gateway, upstream, client = env
    await load(client)
    body = chat(user(SECRET))
    operation = (await client.post("/v1/chat/completions", headers=heads(), json=body)).json()
    answer = {"operation": operation["error"]["operation"], "approve": True}
    assert (await client.post("/shield/confirm", headers=heads(), json=answer)).status_code == 200
    stop = await client.post("/shield/stop", headers=heads(), json={"stopped": True})
    assert stop.json() == {"ok": True, "stopped": True}
    r = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert r.status_code == 403 and r.json()["error"]["reason"] == "COMPANY_STOPPED"
    # Another company goes on; a restarted gateway still knows.
    other = heads(**{"x-shield-tenant": "t2"})
    await client.put("/shield/dictionary", headers=other, json={"revision": "r1", "terms": []})
    r = await client.post("/v1/chat/completions", headers=other, json=chat(user("a")))
    assert r.status_code == 200
    again = ZhizhuGateway(gateway.state_dir, upstream=UPSTREAM, local_key=KEY)
    assert again.stopped == gateway.stopped != set()
    await client.post("/shield/stop", headers=heads(), json={"stopped": False})
    # The confirmation given before the stop is gone: it asks again.
    r = await client.post("/v1/chat/completions", headers=heads(), json=body)
    assert r.status_code == 409 and len(upstream.bodies) == 1
    assert (
        await client.post("/shield/stop", headers=heads(), json={"stopped": "yes"})
    ).status_code == 400


async def test_recent_ledger_records_hold_no_content(env):
    gateway, upstream, client = env
    await load(client)
    await client.post("/v1/chat/completions", headers=heads(), json=chat(user(CUSTOMER)))
    await client.post("/v1/chat/completions", headers=heads(), json=chat(user(CORE)))
    data = (await client.get("/shield/ledger", headers=heads())).json()
    assert [(r["delivery"], r["level"], r["terms"]) for r in data["records"]] == [
        ("not_sent", "core", 1),
        ("responded", "internal", 1),
    ]
    assert CUSTOMER not in json.dumps(data, ensure_ascii=False) and CORE not in json.dumps(data)
    other = heads(**{"x-shield-tenant": "t2"})
    assert (await client.get("/shield/ledger", headers=other)).json() == {"records": []}
