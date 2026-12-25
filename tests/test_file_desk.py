"""Files made safe to show an AI (2026-12-23): synthetic files built here."""

import base64
import csv
import io
import os
import zipfile

import pytest

from shield import file_desk, sealed
from shield.file_desk import HIDDEN, DeskError, FileDesk
from shield.file_text import decode_text, read_file, tidy_recognised
from shield.kernel import Denied
from shield.local_text import LocalText, angle_form

CUSTOMER = "株式会社サンプル精機"
EMAIL = "buyer@example.test"
SECRET = "銀河計画フェーズ二"
CORE = "nozzle-offset-table-7731"
NS = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
REL = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'


def packed(parts):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            archive.writestr(name, text)
    return out.getvalue()


def workbook(extra_rows=""):
    strings = ["客户", "邮箱", "単価", "交期", CUSTOMER, EMAIL, "隐藏列", "不该出现", "備考"]
    shared = "".join(f"<si><t>{text}</t></si>" for text in strings)
    shared += "<si><r><t>東京</t></r><rPh><t>トウキョウ</t></rPh><r><t>商事</t></r></si>"  # 9
    sheet = f"""<worksheet {NS}><cols><col min="5" max="5" hidden="1"/></cols><sheetData>
<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c>
 <c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>6</v></c><c r="F1" t="s"><v>8</v></c></row>
<row r="2"><c r="A2" t="s"><v>4</v></c><c r="B2" t="s"><v>5</v></c><c r="C2"><v>12500</v></c>
 <c r="D2" s="1"><v>46023</v></c><c r="E2" t="s"><v>7</v></c>
 <c r="F2" t="inlineStr"><is><t>至急</t></is></c></row>
<row r="3"><c r="A3" t="s"><v>9</v></c><c r="C3"><f>C2*2</f><v>25000</v></c>
 <c r="D3" s="2"><v>46024.5</v></c><c r="F3"><v>3.5</v></c></row>
<row r="4" hidden="1"><c r="A4" t="s"><v>7</v></c></row>{extra_rows}
</sheetData></worksheet>"""
    return packed(
        {
            "[Content_Types].xml": "<Types/>",
            "xl/workbook.xml": f"""<workbook {NS} {REL}><sheets>
<sheet name="見積 {CUSTOMER}" sheetId="1" r:id="rId1"/>
<sheet name="秘密" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>""",
            "xl/_rels/workbook.xml.rels": """<Relationships>
<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>""",
            "xl/sharedStrings.xml": f"<sst {NS}>{shared}</sst>",
            "xl/styles.xml": f"""<styleSheet {NS}><numFmts>
<numFmt numFmtId="170" formatCode="yyyy/mm/dd hh:mm"/></numFmts>
<cellXfs><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="170"/></cellXfs></styleSheet>""",
            "xl/worksheets/sheet1.xml": sheet,
            "xl/worksheets/sheet2.xml": f"""<worksheet {NS}><sheetData><row r="1">
<c r="A1" t="inlineStr"><is><t>不该出现</t></is></c></row></sheetData></worksheet>""",
            "xl/media/image1.png": "x",
        }
    )


def tiny_pdf(texts):
    """A PDF with one page per text; an empty text gives a page without text."""
    objects = ["<< /Type /Catalog /Pages 2 0 R >>", None]
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    kids = []
    for text in texts:
        stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET" if text else ""
        page = len(objects) + 1
        kids.append(f"{page} 0 R")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {page + 1} 0 R"
            " /Resources << /Font << /F1 3 0 R >> >> >>"
        )
        objects.append(f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream")
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>"
    out, offsets = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n".encode("latin-1")
    start = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets)
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()
    )
    return out


@pytest.fixture(autouse=True)
def plain_sealed(monkeypatch):
    monkeypatch.setattr(sealed, "crypt", lambda data, scope, decrypt=False: bytes(data))


@pytest.fixture
def desk(tmp_path):
    text = LocalText(tmp_path / "state", recipient="web_ai", user="browser", scope="test:pairs")
    words = f"{CUSTOMER}\n東京商事\n机密: {SECRET}\n核心: {CORE}\n"
    (tmp_path / "state" / "dictionary.txt").write_text(words, encoding="utf-8-sig")
    return FileDesk(text, ocr=None)


def table(text):
    return list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))


# reading ------------------------------------------------------------------------------------
def test_a_workbook_is_read_as_a_person_sees_it(tmp_path):
    path = tmp_path / "見積.xlsx"
    path.write_bytes(workbook())
    result = read_file(path)
    [(name, rows)] = result.sheets
    assert name == f"見積 {CUSTOMER}"
    assert rows[0] == ["客户", "邮箱", "単価", "交期", "", "備考"]  # the hidden column is empty
    assert rows[1] == [CUSTOMER, EMAIL, "12500", "2026-01-01", "", "至急"]
    assert rows[2] == ["東京商事", "", "25000", "2026-01-02 12:00", "", "3.5"]  # no furigana
    assert len(rows) == 3 and "不该出现" not in str(result.sheets)
    notes = " ".join(result.notes)
    assert "1 个隐藏的工作表" in notes and "1 行隐藏的行" in notes and "1 个公式" in notes
    assert "图片" in notes


def test_text_tables_in_the_encodings_people_really_have(tmp_path):
    for encoding, word in (("utf-8-sig", "UTF-8"), ("cp932", "日文"), ("gb18030", "中文")):
        line = "顧客,メール\r\nサンプル精機,a@example.test\r\n"
        if encoding == "gb18030":
            line = "客户,邮箱\r\n示例精机有限公司,a@example.test\r\n"
        path = tmp_path / f"{encoding}.csv"
        path.write_bytes(line.encode(encoding))
        result = read_file(path)
        assert result.sheets[0][1][1][1] == "a@example.test"
        assert result.sheets[0][1][0][0] in {"顧客", "客户"}
        assert (word in " ".join(result.notes)) == (encoding != "utf-8-sig")
    assert decode_text("価格は100円です".encode("cp932"))[0] == "価格は100円です"
    semi = tmp_path / "semi.csv"
    semi.write_text("a;b\n1;2\n", encoding="utf-8")
    assert read_file(semi).sheets[0][1] == [["a", "b"], ["1", "2"]]


def test_word_powerpoint_pdf_and_pictures(tmp_path):
    w = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    body = f"""<w:document {w}><w:body><w:p><w:r><w:t>致 {CUSTOMER}</w:t></w:r></w:p>
<w:tbl><w:tr><w:tc><w:p><w:r><w:t>表格里</w:t><w:tab/><w:t>{EMAIL}</w:t></w:r></w:p></w:tc></w:tr>
</w:tbl><w:p><w:del><w:r><w:delText>删掉的秘密</w:delText></w:r></w:del></w:p></w:body></w:document>"""
    notes = f"<w:comments {w}><w:comment><w:p><w:r><w:t>批注内容</w:t></w:r></w:p></w:comment>"
    notes += "</w:comments>"
    docx = tmp_path / "信.docx"
    docx.write_bytes(packed({"word/document.xml": body, "word/comments.xml": notes}))
    result = read_file(docx)
    text = "\n".join(result.pages)
    assert f"致 {CUSTOMER}" in text and f"表格里 {EMAIL}" in text and "批注内容" in text
    assert "删掉的秘密" not in text and "已删除" in " ".join(result.notes)

    a = 'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'
    runs = "<a:r><a:t>标题</a:t></a:r><a:r><a:t>一</a:t></a:r>"
    slide = f"<p:sld xmlns:p='p' {a}><a:p>{runs}</a:p></p:sld>"
    spoken = f"<p:notes xmlns:p='p' {a}><a:p><a:r><a:t>讲稿 {EMAIL}</a:t></a:r></a:p></p:notes>"
    pptx = tmp_path / "汇报.pptx"
    parts = {"ppt/slides/slide1.xml": slide, "ppt/notesSlides/notesSlide1.xml": spoken}
    pptx.write_bytes(
        packed({**parts, "ppt/slides/slide10.xml": slide, "ppt/slides/slide2.xml": slide})
    )
    result = read_file(pptx)
    assert len(result.pages) == 3 and "标题一" in result.pages[0] and EMAIL in result.pages[0]
    assert result.pages[2].startswith("〔第 3 页〕")  # slide10 comes after slide2

    pdf = tmp_path / "quote.pdf"
    pdf.write_bytes(tiny_pdf(["Contact buyer@example.test today", "", "Second text page here"]))
    seen = []

    def recognise(path, pages=None):
        seen.append((path.name, pages))
        return {1: "扫 描 件 里 的 字 ABC"} if pages else {0: "图 片 里 的 字"}

    result = read_file(pdf, ocr=recognise)
    assert [page.split("\n")[0] for page in result.pages] == [
        "〔第 1 页〕",
        "〔第 2 页〕",
        "〔第 3 页〕",
    ]
    assert EMAIL in result.pages[0] and seen == [("quote.pdf", [1])]
    assert "识别出来的" in " ".join(result.notes)
    without = read_file(pdf, ocr=None)
    assert len(without.pages) == 2 and "没有可读的文字" in " ".join(without.notes)

    picture = tmp_path / "scan.png"
    picture.write_bytes(b"\x89PNG not really")
    assert read_file(picture, ocr=recognise).pages == ["图 片 里 的 字"]
    with pytest.raises(Denied, match="OCR_NOT_AVAILABLE"):
        read_file(picture, ocr=None)
    assert tidy_recognised("扫 描 件 里 的 字 ABC DEF") == "扫描件里的字 ABC DEF"


def test_files_that_cannot_be_read_say_why(tmp_path):
    cases = {
        "a.exe": (b"MZ", "FILE_KIND"),
        "b.xlsx": (b"not a zip", "FILE_NOT_READABLE"),
        "c.txt": (b"  \n", "FILE_EMPTY"),
        "d.csv": (b"\x00\x01\x02\xff\xfe\x00", "FILE_"),
        "e.pdf": (b"%PDF-1.4 broken", "FILE_NOT_READABLE"),
        "f.docx": (packed({"word/document.xml": "<!DOCTYPE x [<!ENTITY a 'b'>]><x/>"}), "FILE_NOT"),
    }
    for name, (data, code) in cases.items():
        path = tmp_path / name
        path.write_bytes(data)
        with pytest.raises(Denied, match=code):
            read_file(path, ocr=None)
    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * (8 * 1024 * 1024 + 1))
    with pytest.raises(Denied, match="FILE_TOO_LARGE"):
        read_file(big)


# checking and writing the safe copy -----------------------------------------------------------
async def test_a_workbook_becomes_a_csv_with_stand_ins_and_without_prices(desk, tmp_path):
    path = tmp_path / "見積.xlsx"
    path.write_bytes(workbook())
    prepared = await desk.prepare(path)
    assert prepared.decision == "redact" and desk.text.status()["today"] == 0
    [(name, body)] = await desk.take(prepared)
    rows = table(body)
    assert name == "見積.遮盖后.csv" and body.startswith("\ufeff")
    assert CUSTOMER not in body and EMAIL not in body and "東京商事" not in body
    assert rows[0] == ["客户", "邮箱", "単価", "交期", "", "備考"]
    assert rows[1][0].startswith("[[PS:") and rows[1][1].startswith("[[PS:")
    assert rows[1][2] == HIDDEN and rows[2][2] == HIDDEN  # the price column
    assert rows[1][3] == "2026-01-01" and rows[2][5] == "3.5"  # dates and other numbers stay
    assert "2 个数字没有放进去" in " ".join(prepared.notes)
    assert {item["type"] for item in prepared.findings} >= {"term", "email"}
    assert desk.text.status()["today"] == 1
    # The stand-ins can be read back, and the same value has the same stand-in everywhere.
    answer = angle_form(f"请联系 {rows[1][0]}（{rows[1][1]}）")
    restored, found, unknown = desk.text.restore(answer)
    assert restored == f"请联系 {CUSTOMER}（{EMAIL}）" and (found, unknown) == (2, 0)
    kept = await desk.take(await desk.prepare(path, keep_numbers=True))
    assert table(kept[0][1])[1][2] == "12500" and table(kept[0][1])[1][0] == rows[1][0]


async def test_confidential_needs_a_yes_and_core_stops_the_whole_file(desk, tmp_path):
    plan = tmp_path / "计划.txt"
    plan.write_text(f"{SECRET} 的交期是三月，联系 {EMAIL}", encoding="utf-8")
    prepared = await desk.prepare(plan)
    assert prepared.decision == "confirm"
    with pytest.raises(DeskError, match="NOT_CONFIRMED"):
        await desk.take(prepared)
    await desk.confirm(prepared, True)
    [(name, body)] = await desk.take(prepared)
    assert name == "计划.遮盖后.txt" and SECRET not in body and EMAIL not in body
    refused = await desk.prepare(plan)
    await desk.confirm(refused, False)
    with pytest.raises(DeskError):
        await desk.take(refused)
    core = tmp_path / "参数.csv"
    lines = [f"行{i},{'x' * 90}{i}" for i in range(3000)] + [f"参数,{CORE}"]
    core.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(DeskError) as error:
        await desk.prepare(core)
    assert "核心" in error.value.text() and desk.text.gateway.pending == {}


async def test_a_large_table_is_checked_in_parts_and_put_together_again(desk, tmp_path):
    path = tmp_path / "名单.csv"
    lines = ["编号,邮箱,备注"] + [
        f"{i},user{i}@example.test,第{i}行的备注文字" for i in range(2500)
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    prepared = await desk.prepare(path)
    assert len(prepared.checked.operations) > 1
    rows = table((await desk.take(prepared))[0][1])
    assert len(rows) == 2501 and rows[7][0] == "6" and rows[7][2] == "第6行的备注文字"
    assert all(row[1].startswith("[[PS:") for row in rows[1:])
    assert len({row[1] for row in rows[1:]}) == 2500
    assert desk.text.restore(angle_form(rows[2000][1]))[0] == "user1999@example.test"


def test_command_line(tmp_path, monkeypatch, capsys):
    key = tmp_path / "seal-key"
    key.write_text(base64.b64encode(os.urandom(32)).decode())
    key.chmod(0o600)
    monkeypatch.setenv("SHIELD_SEAL_KEY_FILE", str(key))
    state = tmp_path / "state"
    state.mkdir()
    (state / "dictionary.txt").write_text(f"{CUSTOMER}\n机密: {SECRET}\n", encoding="utf-8-sig")
    book, plan, odd = tmp_path / "見積.xlsx", tmp_path / "计划.txt", tmp_path / "x.exe"
    original = workbook()  # (made once: the time of making is written inside a workbook)
    book.write_bytes(original)
    plan.write_text(f"{SECRET} 三月", encoding="utf-8")
    odd.write_bytes(b"MZ")
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    out = tmp_path / "out"
    base = ["--state-dir", str(state)]
    code = file_desk.main([*base, "mask", str(book), str(plan), str(odd), "--out", str(out)])
    shown = capsys.readouterr().out
    assert code == 1 and "还读不了" in shown and "隐藏的工作表" in shown
    assert sorted(p.name for p in out.iterdir()) == ["見積.遮盖后.csv", "计划.遮盖后.txt"]
    masked = (out / "見積.遮盖后.csv").read_text(encoding="utf-8-sig")
    assert CUSTOMER not in masked and book.read_bytes() == original  # the original is untouched
    answer = tmp_path / "回答.txt"
    stand_in = table(masked)[1][0]
    answer.write_text("建议给 " + stand_in + " 回信", encoding="utf-8")
    assert file_desk.main([*base, "restore", str(answer)]) == 0
    assert (tmp_path / "回答.换回原文.txt").read_text(encoding="utf-8") == f"建议给 {CUSTOMER} 回信"


# meeting records, mail, web pages ----------------------------------------------------------------
VTT = """WEBVTT

00:00:01.000 --> 00:00:04.000
<v 田中 太郎>本日の議題は{secret}です。

00:00:05.000 --> 00:00:09.000
<v 李小明>好的，田中さん。报价发到 {email}。

00:00:10.000 --> 00:00:12.000
<v 田中 太郎>了解しました。
"""


def test_meeting_records_mail_and_web_pages_are_read(tmp_path):
    from shield.file_text import speakers

    vtt = tmp_path / "会议.vtt"
    vtt.write_text(VTT.format(secret=SECRET, email=EMAIL), encoding="utf-8")
    result = read_file(vtt, ocr=None)
    assert result.pages[0].splitlines()[0] == f"田中 太郎: 本日の議題は{SECRET}です。"
    assert "-->" not in result.pages[0] and "WEBVTT" not in result.pages[0]
    assert {"田中 太郎", "田中", "太郎"} <= set(result.names) and "李小明" not in result.names
    zoom = "[王建国] 00:01:02\n大家好\n[王建国] 00:01:30\n开始吧\n[Amy Chen] 00:02:00\nok\n"
    zoom += "单价：100\n单价：200\n"
    assert speakers(zoom) == ["王建国"]  # twice at least; a label without a time is no speaker
    srt = tmp_path / "会议.srt"
    cues = "1\n00:00:01,000 --> 00:00:02,000\n王建国: 你好\n\n"
    cues += "2\n00:00:03,000 --> 00:00:04,000\n王建国: 再见\n"
    srt.write_text(cues, encoding="utf-8")
    assert read_file(srt, ocr=None).names == ["王建国"]
    with pytest.raises(Denied, match="FILE_SOUND"):
        read_file(tmp_path / "会议录音.mp3")

    mail = tmp_path / "询价.eml"
    mail.write_bytes(
        (
            "From: =?utf-8?b?5bGx55Sw5aSq6YOO?= <yamada@example.test>\r\nTo: buyer@example.test\r\n"
            "Subject: =?utf-8?b?6K+i5Lu3?=\r\nMIME-Version: 1.0\r\n"
            'Content-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\n'
            'Content-Type: text/plain; charset="utf-8"\r\n\r\n请报价，谢谢。\r\n--b\r\n'
            "Content-Type: application/pdf\r\n"
            'Content-Disposition: attachment; filename="a.pdf"\r\n\r\nxx\r\n--b--\r\n'
        ).encode()
    )
    result = read_file(mail, ocr=None)
    assert (
        "发件人：山田太郎 <yamada@example.test>" in result.pages[0]
        and "主题：询价" in result.pages[0]
    )
    assert "请报价" in result.pages[0] and result.names == ["山田太郎"]
    assert "1 个附件没有读取" in " ".join(result.notes)

    page = tmp_path / "页面.html"
    page.write_text(
        "<html><head><style>p{color:red}</style><script>var k='secret-in-script'</script></head>"
        f"<body><h1>报价</h1><p>联系 {EMAIL}</p>"
        "<table><tr><td>单价</td><td>100</td></tr></table></body></html>",
        encoding="utf-8",
    )
    text = read_file(page, ocr=None).pages[0]
    assert (
        text.splitlines()[0] == "报价"
        and f"联系 {EMAIL}" in text
        and "secret-in-script" not in text
    )


async def test_speakers_of_a_meeting_get_stand_ins_everywhere(desk, tmp_path):
    vtt = tmp_path / "会议.vtt"
    vtt.write_text(VTT.format(secret="来週の納期", email=EMAIL), encoding="utf-8")
    prepared = await desk.prepare(vtt)
    [(name, body)] = await desk.take(prepared)
    assert (
        name == "会议.遮盖后.txt"
        and "田中" not in body
        and "太郎" not in body
        and EMAIL not in body
    )
    assert "李小明" in body  # named once only: not taken for a speaker, and not in the dictionary
    lines = body.splitlines()
    assert lines[0].startswith("[[PS:") and len(lines) == 3
    assert lines[0].split("]]")[0] == lines[2].split("]]")[0]  # one speaker, one stand-in
    assert "名字" in " ".join(prepared.notes)
