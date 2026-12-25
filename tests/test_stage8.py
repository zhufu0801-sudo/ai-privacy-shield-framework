import io
import json
import zipfile

import pytest

from shield.kernel import Denied, Kernel
from shield.ledger import Ledger


@pytest.mark.parametrize(
    "suffix,part", [(".docx", "word/document.xml"), (".pptx", "ppt/slides/slide1.xml")]
)
def test_office_extracts_text_but_does_not_overclaim_package_coverage(suffix, part):
    from shield.special_formats import inspect_special

    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(part, "<root><t>password=OFFICE_FAKE</t></root>")
    result = inspect_special("synthetic" + suffix, stream.getvalue())
    assert "OFFICE_FAKE" in result.text
    assert not result.complete and result.status == "检查不完整"
    with pytest.raises(Denied):
        result.sanitized()


@pytest.mark.parametrize("suffix", [".dwg", ".step", ".stp", ".doc", ".ppt", ".wav", ".mp3"])
def test_unreliable_formats_do_not_fall_back_to_plaintext(suffix):
    from shield.special_formats import inspect_special

    assert not inspect_special("fake" + suffix, b"password=FAKE").complete


def test_transcript_preserves_sequence_redacts_and_audio_is_stub():
    from shield.special_formats import transcript

    value = transcript(
        [
            {"speaker": "person1", "start": 0, "text": "password=MEETING_FAKE"},
            {"speaker": "person2", "start": 1.5, "text": "synthetic next"},
        ]
    )
    assert "MEETING_FAKE" not in json.dumps(value)
    assert value[1]["start"] == 1.5
    with pytest.raises(Denied):
        transcript([{"speaker": "x", "start": -1, "text": "safe"}])


def test_training_batch_is_all_or_nothing_and_ledger_matches(tmp_path):
    from shield.datasets import TrainingBatch

    kernel = Kernel({"a": {"p"}}, {"local_mock": True})
    service = TrainingBatch(kernel, Ledger(tmp_path, "p", create=True))
    ctx = kernel.context("a", "p", "training")
    with pytest.raises(Denied):
        service.prepare(ctx, [("safe.txt", b"safe"), ("unparsed.dwg", b"secret")])
    assert not service.received
    batch = service.prepare(
        ctx, [("a.txt", b"password=TRAIN_FAKE"), ("b.jsonl", b'{"text":"ordinary synthetic"}\n')]
    )
    service.send(ctx, batch)
    assert b"TRAIN_FAKE" not in service.received[0]
    import hashlib

    assert (
        service.ledger.records()[0]["payload_hash"]
        == hashlib.sha256(service.received[0]).hexdigest()
    )
    with pytest.raises(Denied):
        service.send(ctx, batch)


def test_training_batch_revocation_and_unknown_json_fields(tmp_path):
    from shield.datasets import TrainingBatch

    kernel = Kernel({"a": {"p"}}, {"local_mock": True})
    service = TrainingBatch(kernel, Ledger(tmp_path, "p", create=True))
    ctx = kernel.context("a", "p", "training")
    with pytest.raises(Denied):
        service.prepare(ctx, [("x.jsonl", b'{"text":"safe","attachment":"unparsed"}')])
    batch = service.prepare(ctx, [("safe.txt", b"safe")])
    kernel.authority.revoke("a", "p")
    with pytest.raises(Denied):
        service.send(ctx, batch)
    assert not service.received


@pytest.mark.windows_only
def test_format_worker_bounded_plaintext_and_unsupported():
    from shield.file_service import inspect_safely

    assert inspect_safely("sample.txt", b"synthetic only").complete
    assert not inspect_safely("sample.dwg", b"unparsed").complete
    assert not inspect_safely("large.txt", b"x" * (2 * 1024 * 1024 + 1)).complete


def test_xlsx_unknown_nodes_never_disappear_and_numeric_formula_fields_stay_separate():
    from shield.files import inspect_file

    def package(xml):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("xl/worksheets/sheet1.xml", xml)
        return out.getvalue()

    unknown = package(
        '<worksheet><unknown>password=HIDDEN_FAKE</unknown><c r="A1"><v>123</v></c></worksheet>'
    )
    assert not inspect_file("unknown.xlsx", unknown).complete
    valid = package(
        '<worksheet><sheetData><row><c r="A1"><f>SUM(A2:A3)</f>'
        "<v>23.55</v></c></row></sheetData></worksheet>"
    )
    result = inspect_file("formula.xlsx", valid)
    assert result.complete
    cell = json.loads(result.text)[0]
    assert cell["value"] == "23.55" and cell["formula"] == ["SUM(A2:A3)"]
