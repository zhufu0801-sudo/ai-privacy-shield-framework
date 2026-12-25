"""Bounded extraction profiles; never forwards original attachments."""

import csv
import io
import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from xml.etree import ElementTree as ET

from shield.kernel import Denied
from shield.privacy import redact


@dataclass(frozen=True)
class FileInspection:
    text: str
    complete: bool
    reason: str
    version: str = "files-1"

    @property
    def status(self):
        return "已检查限定文本" if self.complete else "检查不完整"

    def sanitized(self):
        if not self.complete:
            raise Denied("FILE_CHECK_INCOMPLETE")
        result = redact(self.text)
        if "blocked" in result:
            raise Denied("FILE_SCAN_INCOMPLETE")
        return result["text"]


def zip_xml(data):
    if len(data) > 2 * 1024 * 1024:
        raise Denied("FILE_SIZE")
    result = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        if len(infos) > 100 or sum(i.file_size for i in infos) > 8 * 1024 * 1024:
            raise Denied("ZIP_BUDGET")
        for item in infos:
            path = PurePosixPath(item.filename)
            if (
                path.is_absolute()
                or ".." in path.parts
                or "\\" in item.filename
                or ":" in item.filename
                or item.filename in result
                or item.file_size > max(1, item.compress_size) * 100
            ):
                raise Denied("ZIP_ENTRY")
            if not item.filename.endswith((".xml", ".rels")):
                raise Denied("ZIP_BINARY_OR_UNSUPPORTED_PART")
            raw = archive.read(item)
            decoded = raw.decode("utf-8-sig", errors="strict")
            if "\x00" in decoded or "<!DOCTYPE" in decoded.upper() or "<!ENTITY" in decoded.upper():
                raise Denied("XML_ENTITY")
            node = ET.fromstring(raw)
            if any(n.attrib.get("TargetMode") == "External" for n in node.iter()):
                raise Denied("EXTERNAL_RELATIONSHIP")
            result[item.filename] = node
    return result


def localname(node):
    return node.tag.rsplit("}", 1)[-1]


def inspect_file(name, data):
    suffix = PurePosixPath(name).suffix.lower()
    try:
        if len(data) > 2 * 1024 * 1024:
            raise Denied("FILE_SIZE")
        if suffix in {".txt", ".log", ".md", ".csv", ".tsv"}:
            text = data.decode("utf-8-sig", errors="strict")
            if "\x00" in text or len(text.encode()) > 16384:
                raise Denied("TEXT_BUDGET_OR_ENCODING")
            if suffix in {".csv", ".tsv"}:
                rows = list(
                    csv.reader(io.StringIO(text), delimiter="\t" if suffix == ".tsv" else ",")
                )
                if len(rows) > 1000 or any(len(row) > 100 for row in rows):
                    raise Denied("TABLE_BUDGET")
                if any(cell.lstrip().startswith(("=", "+", "@")) for row in rows for cell in row):
                    raise Denied("CSV_ACTIVE_FORMULA")
                return FileInspection(
                    json.dumps(rows, ensure_ascii=False), True, "tabular-values-only"
                )
            return FileInspection(text, True, "plain-utf8")
        if suffix == ".xlsx":
            parts = zip_xml(data)
            allowed = re.compile(
                r"(?:\[Content_Types\]\.xml|_rels/\.rels|docProps/(core|app)\.xml|xl/(workbook\.xml|_rels/workbook\.xml\.rels|styles\.xml|sharedStrings\.xml|worksheets/sheet\d+\.xml))"
            )
            if any(not allowed.fullmatch(path) for path in parts):
                raise Denied("XLSX_UNSUPPORTED_PART")
            if any(
                node.attrib.get("state") in {"hidden", "veryHidden"} or localname(node) == "numFmt"
                for root in parts.values()
                for node in root.iter()
            ):
                raise Denied("XLSX_HIDDEN_OR_CUSTOM_FORMAT")
            shared = []
            strings = parts.get("xl/sharedStrings.xml")
            if strings is not None:
                shared = ["".join(n.itertext()) for n in strings if localname(n) == "si"]
            cells = []
            for name, root in parts.items():
                if not name.startswith("xl/worksheets/"):
                    continue
                if localname(root) != "worksheet":
                    raise Denied("XLSX_ROOT_UNSUPPORTED")
                for node in root.iter():
                    if localname(node) not in {
                        "worksheet",
                        "sheetData",
                        "row",
                        "c",
                        "v",
                        "f",
                        "is",
                        "t",
                    }:
                        raise Denied("XLSX_UNKNOWN_NODE")
                    if node.attrib.get("hidden") in {"1", "true"} or localname(node) in {
                        "drawing",
                        "oleObjects",
                        "extLst",
                        "hyperlinks",
                    }:
                        raise Denied("XLSX_COVERAGE")
                    if localname(node) == "c":
                        value = "".join(
                            n.text or "" for n in node.iter() if localname(n) in {"v", "t"}
                        )
                        formulas = [n.text or "" for n in node if localname(n) == "f"]
                        if formulas and not all(
                            re.fullmatch(
                                r"(?:SUM|AVERAGE|MIN|MAX)\([A-Z]+\d+:[A-Z]+\d+\)|[A-Z]+\d+[+*/-][A-Z]+\d+",
                                f,
                            )
                            for f in formulas
                        ):
                            raise Denied("XLSX_FORMULA_UNSUPPORTED")
                        if node.attrib.get("t") == "s":
                            value = shared[int(value)]
                        cells.append(
                            {"cell": node.attrib.get("r"), "value": value, "formula": formulas}
                        )
            if not cells or len(cells) > 1000:
                raise Denied("XLSX_EMPTY_OR_LIMIT")
            text = json.dumps(cells, ensure_ascii=False)
            if len(text.encode()) > 16384:
                raise Denied("EXTRACT_LIMIT")
            return FileInspection(
                text, True, "cell-values-and-limited-formulas; original package not approved"
            )
        if suffix == ".pdf":
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(data), strict=True)
            if reader.is_encrypted or len(reader.pages) > 20:
                raise Denied("PDF_ENCRYPTED_OR_LIMIT")
            text = "\n".join(page.extract_text() or "" for page in reader.pages)
            return FileInspection(text[:16384], False, "visual-coverage-unverified")
        if suffix == ".dxf":
            lines = data.decode("utf-8", errors="strict").splitlines()
            text = "\n".join(
                lines[i + 1] for i in range(0, len(lines) - 1, 2) if lines[i].strip() in {"1", "3"}
            )
            return FileInspection(
                text[:16384], False, "DXF text only; geometry coverage unverified"
            )
        if suffix in {".png", ".jpg", ".jpeg", ".tiff", ".bmp"}:
            return FileInspection("", False, "OCR待实测; no model installed or downloaded")
        return FileInspection("", False, "unsupported-format")
    except Exception:
        return FileInspection("", False, "parse-or-coverage-failed")
