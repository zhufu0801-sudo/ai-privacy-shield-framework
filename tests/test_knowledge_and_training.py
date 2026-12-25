"""Knowledge base with stand-ins only, and the check of training data (2026-12-23)."""

import base64
import json
import os

import pytest

from shield import knowledge, sealed, training_check
from shield.file_text import Extraction
from shield.knowledge import KnowledgeBase, passages
from shield.training_check import TrainingCheck

CUSTOMER = "株式会社サンプル精機"
EMAIL = "buyer@example.test"
SECRET = "銀河計画フェーズ二"
CORE = "nozzle-offset-table-7731"
WORDS = f"{CUSTOMER}\n机密: {SECRET}\n核心: {CORE}\n"


@pytest.fixture(autouse=True)
def plain_sealed(monkeypatch):
    monkeypatch.setattr(sealed, "crypt", lambda data, scope, decrypt=False: bytes(data))


@pytest.fixture
def source(tmp_path):
    folder = tmp_path / "资料"
    (folder / "客户").mkdir(parents=True)
    rows = "客户,邮箱,单价\n" + "".join(f"{CUSTOMER},{EMAIL},{100 + i}\n" for i in range(3))
    (folder / "客户" / "名单.csv").write_text(rows, encoding="utf-8")
    (folder / f"{CUSTOMER}备忘.md").write_text(
        f"{CUSTOMER} 喜欢周五收货。\n联系 {EMAIL}", encoding="utf-8"
    )
    (folder / "计划.txt").write_text(f"{SECRET} 三月启动", encoding="utf-8")
    (folder / "参数.txt").write_text(f"参数表 {CORE}", encoding="utf-8")
    (folder / "忽略.bin").write_bytes(b"\x00\x01")
    return folder


def base(tmp_path):
    state = tmp_path / "kb-state"
    state.mkdir(exist_ok=True)
    (state / "dictionary.txt").write_text(WORDS, encoding="utf-8-sig")
    return KnowledgeBase(state, ocr=None)


def lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


async def test_passages_hold_stand_ins_and_one_value_has_one_stand_in(tmp_path, source):
    out = tmp_path / "out"
    report = await base(tmp_path).build(source, out)
    assert report["files"] == 2 and report["passages"] == 2
    skipped = {item["file"]: item["why"] for item in report["skipped"]}
    assert "机密" in skipped["计划.txt"] and "核心" in skipped["参数.txt"] and len(skipped) == 2
    found = lines(out / "passages.jsonl")
    whole = json.dumps(found, ensure_ascii=False)
    assert CUSTOMER not in whole and EMAIL not in whole and SECRET not in whole
    table = next(item for item in found if item["source"].endswith("名单.csv"))
    note = next(item for item in found if item["source"].endswith("备忘.md"))
    assert note["source"].startswith("<PS:")  # a name in a file name is masked too
    stand_in = table["text"].splitlines()[1].split(",")[0]
    assert stand_in.startswith("<PS:") and stand_in in note["text"] and stand_in in note["source"]
    assert "101" not in table["text"] and "〔数值已隐藏〕" in table["text"]
    kept = b"".join(
        p.read_bytes()
        for p in (tmp_path / "kb-state").rglob("*")
        if p.is_file() and p.suffix != ".sealed" and p.name != "dictionary.txt"
    )
    assert CUSTOMER.encode() not in kept and EMAIL.encode() not in kept

    # Later, in a new run: nothing is redone, and a question gets the same stand-ins.
    later = base(tmp_path)
    again = await later.build(source, out)
    assert (
        again["files"] == 0 and again["unchanged"] == 2 and lines(out / "passages.jsonl") == found
    )
    question = await later.query(f"{CUSTOMER} 的邮箱是什么？")
    assert question == f"{stand_in} 的邮箱是什么？"
    restored, count, unknown = later.restore(f"{stand_in} 的邮箱在名单里")
    assert restored == f"{CUSTOMER} 的邮箱在名单里" and (count, unknown) == (1, 0)
    # A changed file is redone, a new value gets a new stand-in, the old ones stay.
    (source / "客户" / "名单.csv").write_text(
        f"客户,邮箱\n{CUSTOMER},new@example.test\n", encoding="utf-8"
    )
    third = await later.build(source, out, allow_confidential=True)
    assert third["files"] == 2 and third["unchanged"] == 1  # the list, and now the plan
    table = next(
        item for item in lines(out / "passages.jsonl") if item["source"].endswith("名单.csv")
    )
    assert table["text"].splitlines()[1].split(",")[0] == stand_in
    assert any(
        SECRET not in item["text"] and "三月启动" in item["text"]
        for item in lines(out / "passages.jsonl")
    )


async def test_an_earlier_stand_in_never_hides_a_core_word(tmp_path):
    """ "サンプル精機" has a stand-in from an earlier file; a later file holds the core word
    "サンプル精機工業の配合表". It must be seen whole and refused."""
    folder = tmp_path / "资料"
    folder.mkdir()
    (folder / "a.txt").write_text("取引先はサンプル精機です", encoding="utf-8")
    state = tmp_path / "kb-state"
    state.mkdir()
    words = "サンプル精機\n核心: サンプル精機工業の配合表\n"
    (state / "dictionary.txt").write_text(words, encoding="utf-8-sig")
    first = await KnowledgeBase(state, ocr=None).build(folder, tmp_path / "out")
    assert first["files"] == 1 and first["skipped"] == []
    (folder / "b.txt").write_text("これはサンプル精機工業の配合表の写しです", encoding="utf-8")
    second = await KnowledgeBase(state, ocr=None).build(folder, tmp_path / "out")
    assert [item["file"] for item in second["skipped"]] == ["b.txt"]
    assert "核心" in second["skipped"][0]["why"]
    assert "配合表" not in (tmp_path / "out" / "passages.jsonl").read_text(encoding="utf-8")


def test_long_material_is_cut_into_passages():
    rows = [["编号", "备注"], *[[str(i), "x" * 100] for i in range(40)]]
    parts = passages(Extraction("table", sheets=[("表一", rows)]), size=1000)
    assert len(parts) > 3 and all(part.startswith("〔表一〕\n编号,备注\n") for part in parts)
    assert sum(part.count("\n") - 1 for part in parts) == 40
    text = "\n".join(f"第{i}段 " + "字" * 200 for i in range(10)) + "\n" + "长" * 2500
    parts = passages(Extraction("document", pages=[text]), size=1000)
    assert all(len(part) <= 1001 for part in parts) and "".join(parts).count("字") == 2000
    assert "".join(parts).count("长") == 2500


def test_knowledge_command_line(tmp_path, source, monkeypatch, capsys):
    key = tmp_path / "seal-key"
    key.write_text(base64.b64encode(os.urandom(32)).decode())
    key.chmod(0o600)
    monkeypatch.setenv("SHIELD_SEAL_KEY_FILE", str(key))
    state = tmp_path / "state"
    state.mkdir()
    (state / "dictionary.txt").write_text(WORDS, encoding="utf-8-sig")
    args = ["--state-dir", str(state)]
    code = knowledge.main([*args, "build", "--source", str(source), "--out", str(tmp_path / "o")])
    shown = capsys.readouterr().out
    assert code == 1 and "新做了 2 个文件" in shown and "没有放进去：计划.txt" in shown
    assert knowledge.main([*args, "query", f"{CUSTOMER} 的交期"]) == 0
    question = capsys.readouterr().out.strip()
    assert question.startswith("<PS:") and question.endswith(" 的交期")
    answer = tmp_path / "回答.txt"
    answer.write_text("答：" + question, encoding="utf-8")
    assert knowledge.main([*args, "restore", str(answer)]) == 0
    assert (tmp_path / "回答.换回原文.txt").read_text(encoding="utf-8") == f"答：{CUSTOMER} 的交期"


# training data ------------------------------------------------------------------------------
def chat(user, assistant):
    return {
        "messages": [{"role": "user", "content": user}, {"role": "assistant", "content": assistant}]
    }


def test_training_records_are_cleaned_or_left_out(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "dictionary.txt").write_text(WORDS, encoding="utf-8-sig")
    records = [json.dumps(chat(f"问题 {i}", f"回答 {i}"), ensure_ascii=False) for i in range(100)]
    records[10] = json.dumps(chat(f"给 {CUSTOMER} 的 {EMAIL} 回信", "好的"), ensure_ascii=False)
    records[20] = json.dumps(chat("参数", CORE), ensure_ascii=False)
    records[30] = json.dumps(chat("进度", SECRET + " 三月"), ensure_ascii=False)
    records[40] = "{not json"
    records[50] = json.dumps("只有一段文字，电话 13800138000")
    records[60] = json.dumps(chat("配置", "api_key=sk-abcdefghijklmnopqrstuvwxyz123456"))
    source = tmp_path / "train.jsonl"
    source.write_text("\n".join(records) + "\n\n", encoding="utf-8")
    target = tmp_path / "out.jsonl"
    report = TrainingCheck(state).check(source, target)
    assert report["records"] == 100 and report["kept"] == 97
    assert report["dropped"] == [
        {"line": 21, "why": "CORE_REQUIRES_LOCAL"},
        {"line": 31, "why": "CONFIDENTIAL"},
        {"line": 41, "why": "NOT_JSON"},
    ]
    out = target.read_text(encoding="utf-8")
    kept = [json.loads(line) for line in out.splitlines()]
    assert len(kept) == 97 and kept[0] == chat("问题 0", "回答 0")
    assert kept[10]["messages"][0]["content"] == "给 [保密词] 的 [邮箱] 回信"
    assert "<PS:" not in out and CUSTOMER not in out and EMAIL not in out and CORE not in out
    assert "13800138000" not in out and "[电话]" in out and "sk-abcdef" not in out
    assert report["changed"] == 3
    whole = json.dumps(report, ensure_ascii=False)
    assert CUSTOMER not in whole and CORE not in whole and SECRET not in whole
    # Nothing is kept that could turn the marks back into the values.
    assert not (state / "stand-ins.sealed").exists()
    again = TrainingCheck(state).check(source, target, keep_confidential=True)
    assert again["kept"] == 98 and [item["line"] for item in again["dropped"]] == [21, 41]
    assert "[保密词] 三月" in target.read_text(encoding="utf-8")


def test_training_command_line(tmp_path, monkeypatch, capsys):
    key = tmp_path / "seal-key"
    key.write_text(base64.b64encode(os.urandom(32)).decode())
    key.chmod(0o600)
    monkeypatch.setenv("SHIELD_SEAL_KEY_FILE", str(key))
    state = tmp_path / "state"
    state.mkdir()
    (state / "dictionary.txt").write_text(WORDS, encoding="utf-8-sig")
    source = tmp_path / "数据.jsonl"
    source.write_text(
        json.dumps(chat(EMAIL, CORE)) + "\n" + json.dumps(chat(EMAIL, "ok")) + "\n",
        encoding="utf-8",
    )
    assert training_check.main(["--state-dir", str(state), str(source)]) == 0
    assert "保留 1 条" in capsys.readouterr().out
    report = json.loads((tmp_path / "数据.检查报告.json").read_text(encoding="utf-8"))
    assert report["dropped"] == [
        {"line": 1, "why": "内容里有“核心”级保密词，不允许发给这个模型服务"}
    ]
    assert "[邮箱]" in (tmp_path / "数据.检查后.jsonl").read_text(encoding="utf-8")
