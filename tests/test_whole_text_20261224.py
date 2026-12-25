"""Long texts are checked whole, never cut (2026-12-24, after the seventh review began).
Until then a text was cut into pieces and every cut "proved" harmless by checking the text
around it; whatever was longer than that, or stood in a tiny piece between two cuts, passed.
The first eight tests are attacks that got through then. Synthetic data only."""

import base64
import json
import time

import pytest

from shield import sealed
from shield.kernel import Level
from shield.local_text import MARK, LocalText, hold_aside, mark_of, put_back, stand_in_of
from shield.similarity import find_fragments
from shield.zhizhu_gateway import GatewayError

CORE, SECRET = "nozzle-offset-table-7731", "銀河計画フェーズ二の全体設計書"
NAME, MAIL = "Yamada Heavy Industries", "buyer@example.test"
FILLER = "lorem ipsum dolor sit amet "
OLD = "<PS:0a0b0c0d:EMAIL:1>"


@pytest.fixture(autouse=True)
def plain_sealed(monkeypatch):
    monkeypatch.setattr(sealed, "crypt", lambda data, scope, decrypt=False: bytes(data))


@pytest.fixture
def text(tmp_path):
    made = LocalText(tmp_path, recipient="web_ai", user="browser", scope="whole", session="s")
    (tmp_path / "dictionary.txt").write_text(f"核心: {CORE}\n机密: {SECRET}\n", "utf-8-sig")
    (tmp_path / "names.txt").write_text(f"{NAME}\n山田商事\n", encoding="utf-8-sig")
    return made


async def go(text, value):
    try:
        checked = await text.mask_all([value])
    except GatewayError as error:
        return "REFUSED:" + str(error.detail.get("reason", error.code))
    if checked.decision == "confirm":
        await text.confirm_all(checked, True)
        return "CONFIRMED:" + (await text.release_all(checked, client="browser"))[0]
    return (await text.release_all(checked, client="browser"))[0]


def words(length):
    return (FILLER * (length // len(FILLER) + 1))[:length]


@pytest.mark.parametrize("lead", [100, 10896, 14990, 21800, 60000])
@pytest.mark.parametrize("gap", ["", "\n", " " * 5000, "\n" * 1500, ("-" * 60 + "\n") * 30])
async def test_a_core_word_is_refused_wherever_it_stands(text, lead, gap):
    for at in (3, 14, 21):
        broken = CORE[:at] + gap + CORE[at:]
        value = words(lead) + " " + broken + " " + words(30000)
        assert await go(text, value) == "REFUSED:CORE_REQUIRES_LOCAL"
    assert text.gateway.pending == {}


@pytest.mark.parametrize("lead", [100, 10890, 14985, 60000])
@pytest.mark.parametrize("gap", ["\n", " " * 3000, "\n" * 1200])
async def test_names_and_confidential_words_across_line_ends(text, lead, gap):
    value = words(lead) + "\nwe met Yamada Heavy" + gap + "Industries there.\n" + words(20000)
    out = await go(text, value)
    assert "Industries" not in out and ":PARTY:" in out
    value = words(lead) + "\n" + SECRET[:8] + gap + SECRET[8:] + " です\n" + words(20000)
    out = await go(text, value)
    assert out.startswith("CONFIRMED:") and SECRET[:8] not in out and SECRET[8:] not in out


async def test_long_secrets_go_whole(text):
    groups = [f"g{number:04d}" for number in range(2000)]
    claims = base64.urlsafe_b64encode(json.dumps({"g": groups}).encode())
    token = "eyJhbGciOiJSUzI1NiJ9." + claims.decode().rstrip("=") + ".SIGsigSIGsig0123456789END"
    for lead in (10, 7904, 12000):
        out = await go(text, words(lead) + " " + token + " " + words(9000))
        assert "SIGsig" not in out and claims.decode()[2000:2040] not in out and "<REMOVED>" in out
    cookie = "Cookie: trk=" + "ab12cd34" * 4000 + "; JSESSIONID=Zx9Qw8Er7Ty6Ui5"
    out = await go(text, words(9000) + "\n" + cookie + "\nnext line")
    assert "JSESSIONID" not in out and out.endswith("\nnext line")


async def test_an_ordinary_long_document_comes_back_as_it_was(text):
    lines = [
        f"山田太郎：第{i}項 納期の件。user{i}@example.test まで、単価 1,2{i % 90 + 10}円。"
        for i in range(900)
    ]
    value = "\n".join(lines)
    out = await go(text, value)
    assert MAIL[5:] not in out and "1,2" not in out and out.count("\n") == 899
    assert text.restore(out)[0] == value


async def test_size_and_time_are_bounded(text):
    big = words(990_000)
    begun = time.monotonic()
    assert await go(text, big) == big
    assert time.monotonic() - begun < 60
    assert await go(text, words(1_100_000)) == "REFUSED:CONTENT_LIMIT"
    begun = time.monotonic()
    for run in ("a.b-c." * 60000, "a+" * 100000):  # patterns that take time by the square
        assert await go(text, "x " + run) == "REFUSED:CONTENT_LIMIT"
    assert time.monotonic() - begun < 5
    assert text.gateway.pending == {}


# stand-ins that are in the text already ------------------------------------------------------
def test_a_mark_says_its_stand_in_and_nothing_a_detector_reads():
    for stand_in in (OLD, "<PS:ffffffff:JP_IDENTITY:120v3>", "<REMOVED>"):
        mark = mark_of(stand_in, ("\u27e6", "\u27e7"))
        assert MARK.fullmatch(mark) and stand_in_of(mark) == stand_in
        assert not any(char.isalnum() or char.isspace() for char in mark)
    given = f"a {OLD} b <REMOVED> c"
    assert put_back(hold_aside(given)) == given
    assert put_back("\u27e6\u2801\u27e7") == "\u27e6\u2801\u27e7"  # not one of ours


@pytest.mark.parametrize(
    "value",
    [
        f"buyer{OLD}@example.test",
        f"138{OLD}12345678",
        f"銀河計画{OLD}フェーズ二の全体設計書",
        f"Yamada {OLD}Heavy Industries",
        f"nozzle-offset-{OLD}table-7731",
        f"nozzle-{OLD}{OLD}offset-table-7731",
    ],
)
async def test_a_stand_in_does_not_hide_the_word_it_stands_in(text, value):
    out = await go(text, value)
    assert out.startswith("REFUSED:") or (out.startswith("CONFIRMED:") and "フェーズ" not in out)
    assert text.gateway.pending == {}


async def test_labels_before_a_stand_in_keep_it_and_restore_the_right_value(text):
    first = await go(text, "担当 " + MAIL)
    marker = first.split(" ")[1]
    for value in (f"氏名: {marker}", f"user_id: {marker} ok", f"客户{marker}的邮箱"):
        out = await go(text, value)
        assert out == value and text.restore(out)[0] == value.replace(marker, MAIL)
    # two texts with different stand-ins in the same place are not mixed up
    other = (await go(text, "担当 other@example.test")).split(" ")[1]
    checked = await text.mask_all([f"氏名: 山田{marker}様", f"氏名: 山田{other}様"])
    outs = await text.release_all(checked, client="browser")
    assert [text.restore(out)[0] for out in outs] == [
        f"氏名: 山田{MAIL}様",
        "氏名: 山田other@example.test様",
    ]
    assert await go(text, f"password: {marker}") == "password: <REMOVED>"


async def test_ordinary_text_with_stand_ins_is_not_refused(text):
    for value in (
        f"联系{OLD}，单价<PS:0a0b0c0d:PRICE:2>，交期 2027-01-15。",
        f"password=<REMOVED>\nhost {OLD} port 8080",
        f"{OLD}さんへ：<PS:0a0b0c0d:PARTY:3>の件、{OLD}に送付しました。",
        f"{OLD}\n{OLD} \u3000 <REMOVED>",
    ):
        assert await go(text, value) == value


# the entry with a line broken inside it ------------------------------------------------------
def test_where_a_line_was_broken_inside_an_entry():
    def found(entry, value):
        return [value[a:b] for a, b, _ in find_fragments(entry, value)]

    assert found("天穹计划", "这是天穹\n计划的预算") == ["天穹\n计划"]
    assert found("Acorn Corp", "the Acorn\n  Corp and acorn-corp") == [
        "Acorn\n  Corp",
        "acorn-corp",
    ]
    assert found("山田", "山 田") == [] and found("ABCD", "AB CD") == []  # too short, plain letters
    assert found("天穹计划", "天空计划 天穹 新计划") == []
    assert Level.CORE > Level.CONFIDENTIAL


# reading files -------------------------------------------------------------------------------
def test_short_files_in_old_encodings_and_cut_off_ones():
    from shield.file_text import decode_text
    from shield.kernel import Denied

    for value in ("天穹计划 abc", "客户 张三 单价", "密码 x", "预算"):  # GBK, a few characters
        try:
            read = decode_text(value.encode("gb18030"))[0]
        except Denied:
            continue  # not plain which it is: refused, not guessed at
        assert read == value or "\ufffd" not in read
    whole = "天穹计划 第一阶段 预算和报价，联系人张三，交期三月。" * 3
    cut = whole.encode()[:-1]
    assert decode_text(cut)[0] == whole[:-1] + "\ufffd"
    with pytest.raises(Denied, match="FILE_ENCODING"):
        decode_text("天穹计划".encode()[:-1])


def test_what_nobody_sees_in_a_form_is_not_read():
    from shield.file_text import read_html

    page = (
        "<p>a</p><input type=password value='Tr0ub4dor3'><INPUT TYPE=Hidden value=tok123>"
        "<input value='typed text'><img alt='picture'>"
    )
    read = read_html(page)
    assert "Tr0ub4dor3" not in read and "tok123" not in read
    assert "typed text" in read and "picture" in read


def test_a_value_given_back_in_another_form_is_found_at_the_right_place():
    import random
    import unicodedata

    from shield.mcp_proxy import _swap

    random.seed(7)
    letters = "aBcß İıſﬁＡＢ１２①㌔が株サ精Σς.-"
    for _ in range(4000):
        text = "".join(random.choice(letters) for _ in range(random.randint(0, 14)))
        start = random.randint(0, max(0, len(text) - 1))
        piece = text[start : start + random.randint(1, 4)]
        value = "".join(unicodedata.normalize("NFKC", char).casefold() for char in piece)
        if len(value) < 2:  # shorter ones are not looked for
            continue
        out = _swap(text, value, "<M>")
        folded = "".join(unicodedata.normalize("NFKC", char).casefold() for char in out)
        if "<M>" not in out:  # a piece of a longer number is not the value
            assert value[0].isdigit() or value[-1].isdigit()
            continue
        if not (value[0].isdigit() or value[-1].isdigit()):
            assert value not in folded.replace("<m>", "\x00")
        # what is left stands in the text in the same order
        rest, at = out.split("<M>"), 0
        for part in rest:
            at = text.index(part, at) + len(part)


@pytest.mark.parametrize(
    ("text", "left"),
    [
        ("password: Tr0ub4dor&3xyz", "password: <REMOVED>"),
        ("密码：P&ss&1 完", "密码:<REMOVED> 完"),
        (
            "https://x.example/?token=abc&next=1&z=2",
            "https://x.example/?token=<REMOVED>&next=1&z=2",
        ),
        ("https://x.example/?token=abc&amp;z=2", "https://x.example/?token=<REMOVED>&amp;z=2"),
        ("token=abc && make", "token=<REMOVED> && make"),
        ("token=abc&&make", "token=<REMOVED>&&make"),
    ],
)
def test_a_password_with_an_ampersand_is_removed_whole(text, left):
    from shield.privacy import redact

    assert redact(text)["text"] == left
