import io
import json
import zipfile

import httpx
import pytest

from shield.kernel import Kernel
from shield.ledger import Ledger


def test_tabular_values_formulas_and_hidden_content_fail_closed():
    from shield.files import inspect_file

    csv = inspect_file("bom.csv", b"item,qty,unit,cost\npart,2,mm,23.55\n")
    assert csv.complete and "23.55" in csv.text and "mm" in csv.text
    assert not inspect_file(
        "formula.csv", b'name,value\nx,=HYPERLINK("https://example.test")'
    ).complete
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(
            "xl/worksheets/sheet1.xml",
            '<worksheet><sheetData><row><c r="A1"><v>23.55</v></c>'
            '<c r="B1"><f>SUM(A1:A2)</f><v>23.55</v></c></row></sheetData></worksheet>',
        )
    xlsx = inspect_file("sample.xlsx", out.getvalue())
    assert xlsx.complete and "SUM(A1:A2)" in xlsx.text and "23.55" in xlsx.text
    with zipfile.ZipFile(out, "a") as archive:
        archive.writestr("xl/media/image1.png", b"synthetic")
    assert not inspect_file("hidden.xlsx", out.getvalue()).complete


@pytest.mark.parametrize(
    "name", ["scan.png", "scan.jpg", "legacy.xls", "drawing.dwg", "shape.step"]
)
def test_unknown_or_ocr_pending_is_never_complete(name):
    from shield.files import inspect_file

    result = inspect_file(name, b"synthetic")
    assert not result.complete and result.status == "检查不完整"


def test_zip_bomb_traversal_and_xml_entities_rejected():
    from shield.files import inspect_file

    for name, body in [
        ("../outside.xml", "<x/>"),
        ("xl/worksheets/sheet1.xml", '<!DOCTYPE x [<!ENTITY a "boom">]><x>&a;</x>'),
    ]:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr(name, body)
        assert not inspect_file("test.xlsx", out.getvalue()).complete


def test_pdf_text_is_extracted_but_visual_coverage_not_claimed():
    from pypdf import PdfWriter

    from shield.files import inspect_file

    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    data = io.BytesIO()
    writer.write(data)
    result = inspect_file("blank.pdf", data.getvalue())
    assert not result.complete and "visual" in result.reason


def test_utf16_entities_and_hidden_workbook_fail_closed():
    from shield.files import inspect_file

    for path, data in [
        (
            "xl/worksheets/sheet1.xml",
            '<!DOCTYPE x [<!ENTITY a "boom">]><x>&a;</x>'.encode("utf-16"),
        ),
        ("xl/workbook.xml", b'<workbook><sheet state="hidden"/></workbook>'),
    ]:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr(
                "xl/worksheets/sheet2.xml", '<worksheet><c r="A1"><v>123</v></c></worksheet>'
            )
            archive.writestr(path, data)
        assert not inspect_file("hidden.xlsx", out.getvalue()).complete


async def test_browser_bridge_checks_origin_token_and_ledger(tmp_path):
    from shield.browser_bridge import BrowserBridge, create_browser_app

    kernel = Kernel({"test": {"p"}}, {"mock_cloud": False})
    bridge = BrowserBridge(kernel, Ledger(tmp_path, "p", create=True))
    app = create_browser_app(bridge, "T" * 43, origin="chrome-extension://synthetictest")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
    ) as client:
        body = {"text": "password=BROWSER_FAKE alice@example.test"}
        assert (await client.post("/prepare", json=body)).status_code == 403
        headers = {
            "Origin": "chrome-extension://synthetictest",
            "Authorization": "Bearer " + "T" * 43,
        }
        prepared = await client.post("/prepare", json=body, headers=headers)
        assert prepared.status_code == 200
        assert "BROWSER_FAKE" not in prepared.text and "alice@example.test" not in prepared.text
        sent = await client.post(
            "/send", json={"operation": prepared.json()["operation"]}, headers=headers
        )
        assert sent.status_code == 200
        assert "BROWSER_FAKE" not in json.dumps(bridge.received)
        assert bridge.ledger.records()[0]["client"] == "browser"
        assert (
            await client.post(
                "/send", json={"operation": prepared.json()["operation"]}, headers=headers
            )
        ).status_code == 403
