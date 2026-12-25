"""Text out of files a person wants to show an AI (2026-12-23): spreadsheets, PDF, Word,
PowerPoint, plain text, and pictures of text.

Only what is read out here is ever passed on (after checking, see file_desk): the file
itself is not. So what this reader does not understand is simply left out, and it says
what it left out; nothing is passed on unread.
"""

import csv
import datetime
import io
import json
import os
import re
import subprocess
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree as ET

from shield.kernel import Denied

FILE_LIMIT = 8 * 1024 * 1024
csv.field_size_limit(FILE_LIMIT)  # (128 KB by default: a cell can hold more)
TEXT_LIMIT = 1_500_000
# (about 150 000 different cells is what one file's checks can hold waiting at a time)
MAX_ROWS, MAX_COLUMNS, MAX_CELLS = 50000, 200, 150000
MAX_PAGES = 300
TABLES = {".xlsx", ".xlsm", ".csv", ".tsv"}
DOCUMENTS = {".pdf", ".docx", ".pptx", ".txt", ".md", ".log", ".json", ".eml", ".html", ".htm"}
DOCUMENTS |= {".srt", ".vtt"}  # meeting records as text
SOUND = {".mp3", ".wav", ".m4a", ".aac", ".flac", ".ogg", ".wma", ".mp4", ".mov", ".mkv", ".webm"}
PICTURES = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".gif"}
SUPPORTED = TABLES | DOCUMENTS | PICTURES
# Built-in number formats that show a date or a time.
DATE_FORMATS = {*range(14, 23), *range(27, 37), *range(45, 48), *range(50, 59)}


@dataclass
class Extraction:
    kind: str  # "table", "document" or "json"
    sheets: list = field(default_factory=list)  # table: [(name, [[cell, ...], ...])]
    pages: list = field(default_factory=list)  # document: [text, ...]
    notes: list = field(default_factory=list)  # what was left out, in plain words
    names: list = field(default_factory=list)  # names seen by their place (speakers, senders)
    data: object = None  # json: the value itself
    length: int = 0  # json: how long the file's text is

    def size(self):
        cells = sum(len(cell) for _, rows in self.sheets for row in rows for cell in row)
        return cells + sum(len(page) for page in self.pages) + self.length


# zip-based office files ---------------------------------------------------------------------
def _local(node):
    return node.tag.rsplit("}", 1)[-1]


class Package:
    def __init__(self, data):
        try:
            self.zip = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            raise Denied("FILE_NOT_READABLE") from None
        infos = self.zip.infolist()
        if len(infos) > 5000 or sum(item.file_size for item in infos) > 256 * 1024 * 1024:
            raise Denied("FILE_TOO_LARGE")
        self.sizes = {item.filename: item for item in infos}

    def names(self, pattern):
        return sorted(
            (name for name in self.sizes if re.fullmatch(pattern, name)),
            key=lambda name: [
                int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)
            ],
        )

    def xml(self, name):
        item = self.sizes.get(name)
        if item is None:
            return None
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or item.file_size > 32 * 1024 * 1024:
            raise Denied("FILE_TOO_LARGE")
        if item.file_size > 1024 * 1024 and item.file_size > max(1, item.compress_size) * 300:
            raise Denied("FILE_NOT_READABLE")  # a packed bomb
        raw = self.zip.read(item)
        head = raw[:4096].upper()
        # Parts of office files are UTF-8; another encoding would hide a DOCTYPE from here.
        if raw[:2] in {b"\xff\xfe", b"\xfe\xff"} or b"\x00" in head:
            raise Denied("FILE_NOT_READABLE")
        if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
            raise Denied("FILE_NOT_READABLE")
        try:
            return ET.fromstring(raw)
        except ET.ParseError:
            raise Denied("FILE_NOT_READABLE") from None


def _column(reference):
    number = 0
    for char in reference:
        if not char.isalpha():
            break
        number = number * 26 + ord(char.upper()) - 64
    return number - 1


def _number(text, is_date, base):
    try:
        value = float(text)
    except ValueError:
        return text
    if value != value or value in {float("inf"), float("-inf")}:
        return text
    if is_date and 0 <= value < 2958466:
        moment = base + datetime.timedelta(days=value)
        if value < 1:
            return moment.strftime("%H:%M:%S")
        return moment.strftime("%Y-%m-%d" if value == int(value) else "%Y-%m-%d %H:%M")
    if value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return format(value, ".15g")


def _shared_string(node):
    # Phonetic guides (furigana, in rPh) are not part of the cell's text.
    parts = []
    for child in node:
        if _local(child) == "t":
            parts.append(child.text or "")
        elif _local(child) == "r":
            parts.extend(part.text or "" for part in child if _local(part) == "t")
    return "".join(parts)


def read_xlsx(data):
    package = Package(data)
    workbook = package.xml("xl/workbook.xml")
    relations = package.xml("xl/_rels/workbook.xml.rels")
    if workbook is None or relations is None:
        raise Denied("FILE_NOT_READABLE")
    targets = {
        node.attrib.get("Id"): node.attrib.get("Target", "")
        for node in relations.iter()
        if _local(node) == "Relationship"
    }
    base = datetime.datetime(1899, 12, 30)
    if any(
        _local(n) == "workbookPr" and n.attrib.get("date1904") in {"1", "true"}
        for n in workbook.iter()
    ):
        base = datetime.datetime(1904, 1, 1)
    strings = package.xml("xl/sharedStrings.xml")
    shared = (
        [_shared_string(n) for n in strings if _local(n) == "si"] if strings is not None else []
    )
    styles, dates = package.xml("xl/styles.xml"), []
    if styles is not None:
        custom = {
            int(n.attrib.get("numFmtId", 0)): n.attrib.get("formatCode", "")
            for n in styles.iter()
            if _local(n) == "numFmt"
        }
        for group in styles:
            if _local(group) == "cellXfs":
                for xf in group:
                    number = int(xf.attrib.get("numFmtId", 0))
                    code = re.sub(r'"[^"]*"|\[[^\]]*\]|\\.', "", custom.get(number, "")).lower()
                    dates.append(number in DATE_FORMATS or bool(re.search(r"[ymdhs]", code)))
    result, cells = Extraction("table"), 0
    hidden_sheets = hidden_rows = hidden_cells = formulas = left_out = headers = 0
    for sheet in (n for n in workbook.iter() if _local(n) == "sheet"):
        if sheet.attrib.get("state") in {"hidden", "veryHidden"}:
            hidden_sheets += 1
            continue
        key = next((v for k, v in sheet.attrib.items() if k.endswith("}id")), None)
        target = targets.get(key, "")
        root = package.xml("xl/" + target.lstrip("/").removeprefix("xl/"))
        if root is None or _local(root) != "worksheet":
            result.notes.append(f"工作表“{sheet.attrib.get('name', '')}”不是普通表格，没有读取")
            continue
        headers += any(
            _local(n) == "headerFooter" and any((part.text or "").strip() for part in n)
            for n in root.iter()
        )
        hidden_columns = set()
        for column in (n for n in root.iter() if _local(n) == "col"):
            if column.attrib.get("hidden") in {"1", "true"}:
                first, last = int(column.attrib.get("min", 1)), int(column.attrib.get("max", 1))
                hidden_columns.update(range(first - 1, min(last, MAX_COLUMNS)))
        rows = []
        for row in (n for n in root.iter() if _local(n) == "row"):
            if row.attrib.get("hidden") in {"1", "true"}:
                hidden_rows += 1
                continue
            values = {}
            for cell in (n for n in row if _local(n) == "c"):
                index = _column(cell.attrib.get("r", ""))
                if index in hidden_columns:
                    hidden_cells += any(_local(n) in {"v", "is"} for n in cell)
                    continue
                if not 0 <= index < MAX_COLUMNS:
                    left_out += any(_local(n) in {"v", "is"} for n in cell)
                    continue
                kind = cell.attrib.get("t", "n")
                raw = next((n.text or "" for n in cell if _local(n) == "v"), "")
                formulas += any(_local(n) == "f" for n in cell)
                if kind == "s":
                    text = shared[int(raw)] if raw.isdigit() and int(raw) < len(shared) else ""
                elif kind == "inlineStr":
                    text = "".join(_shared_string(n) for n in cell if _local(n) == "is")
                elif kind == "b":
                    text = "TRUE" if raw == "1" else "FALSE"
                elif kind in {"str", "e"}:
                    text = raw
                else:
                    style = cell.attrib.get("s", "")
                    is_date = style.isdigit() and int(style) < len(dates) and dates[int(style)]
                    text = _number(raw, is_date, base) if raw else ""
                if text:
                    values[index] = text
            if values:
                rows.append([values.get(i, "") for i in range(max(values) + 1)])
                cells += len(values)
                if len(rows) > MAX_ROWS or cells > MAX_CELLS:
                    raise Denied("FILE_TOO_LARGE")
        if rows:
            result.sheets.append((sheet.attrib.get("name", ""), rows))
    if hidden_sheets:
        result.notes.append(f"跳过了 {hidden_sheets} 个隐藏的工作表")
    if hidden_rows:
        result.notes.append(f"跳过了 {hidden_rows} 行隐藏的行")
    if hidden_cells:
        result.notes.append(f"隐藏的列没有读取（里面有 {hidden_cells} 个格子有内容），位置留空")
    if left_out:
        result.notes.append(
            f"有 {left_out} 个格子没有读取（在第 {MAX_COLUMNS} 列以后，或者文件里没有写明它的位置）"
        )
    if headers:
        result.notes.append("打印用的页眉和页脚没有读取")
    if formulas:
        result.notes.append(f"有 {formulas} 个公式，只取了算出来的结果，没有取公式本身")
    extras = [
        n for n in package.sizes if re.match(r"xl/(media|drawings|charts|comments|embeddings)", n)
    ]
    if extras:
        result.notes.append("表里的图片、图表、批注、嵌入的文件没有读取")
    if not result.sheets:
        raise Denied("FILE_EMPTY")
    return result


def decode_text(data, words=()):
    """-> (text, the name of the encoding in plain words). Where the bytes can be read as
    Japanese or as Chinese, the reading that holds words of the dictionary is the right one."""
    for encoding in ("utf-8-sig", "utf-16"):
        try:
            if encoding == "utf-16" and data[:2] not in {b"\xff\xfe", b"\xfe\xff"}:
                continue
            return data.decode(encoding), "UTF-8" if encoding == "utf-8-sig" else "UTF-16"
        except UnicodeDecodeError:
            continue
    # UTF-8 with a few broken characters (a file cut off in the middle of one) is still
    # UTF-8: read as an old encoding it would turn into other characters throughout, and
    # nothing in it would be recognised. The other way round, a short text in an old
    # encoding read as UTF-8 loses its characters. Where neither is plain, it is refused.
    loose = data.decode("utf-8-sig", "replace")
    broken = loose.count("\ufffd")
    good = sum(char > "\x7f" and char != "\ufffd" for char in loose)
    if good >= 20 * broken:
        return loose, f"UTF-8（有 {broken} 处读不出的字，已用 \ufffd 代替）"
    if good >= broken:
        raise Denied("FILE_ENCODING")
    best = None
    for encoding, label in (("cp932", "日文编码（Shift-JIS）"), ("gb18030", "中文编码（GBK）")):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        # The right reading has kana, common Han characters and punctuation, not rare ones.
        usual = sum(
            char < "\u0080"
            or "\u3000" <= char <= "\u30ff"
            or "\u4e00" <= char <= "\u9fff"
            or "\uff00" <= char <= "\uffef"
            for char in text
        )
        kana = sum("\u3040" <= char <= "\u30ff" for char in text)
        known = sum(word in text for word in words)
        score = (known, usual / max(1, len(text)) + (0.05 if encoding == "cp932" and kana else 0))
        # On a tie the later reading (Chinese) is taken: kana, which only Japanese has,
        # have already decided for Japanese above.
        if best is None or score >= best[0]:
            best = score, text, label
    if best is None:
        raise Denied("FILE_ENCODING")
    return best[1], best[2]


def _open_quote(text, delimiter):
    try:
        for _ in csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True):
            pass
    except csv.Error as error:
        return "unexpected end of data" in str(error)
    return False


def _by_line(text, delimiter):
    for line in text.splitlines():
        marks = csv.QUOTE_NONE if _open_quote(line, delimiter) else csv.QUOTE_MINIMAL
        yield from csv.reader([line], delimiter=delimiter, quoting=marks)


def read_delimited(data, suffix, words=()):
    text, encoding = decode_text(data, words)
    if "\x00" in text:
        raise Denied("FILE_NOT_READABLE")
    delimiter = "\t" if suffix == ".tsv" else ","
    if suffix == ".csv":
        first = text.split("\n", 1)[0]
        delimiter = max(",;\t", key=first.count) if first.count(",") == 0 else ","
    rows, cells = [], 0
    # A quotation mark that is never closed (10") would make one cell of all that follows:
    # such a file is read line by line, a line with such a mark without regard to the marks.
    broken = _open_quote(text, delimiter)
    source = (
        _by_line(text, delimiter)
        if broken
        else csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    )
    for row in source:
        rows.append(row[:MAX_COLUMNS])
        cells += sum(1 for cell in rows[-1] if cell.strip())
        if len(rows) > MAX_ROWS or cells > MAX_CELLS:
            raise Denied("FILE_TOO_LARGE")
    if not any(any(cell.strip() for cell in row) for row in rows):
        raise Denied("FILE_EMPTY")
    result = Extraction("table", sheets=[("", rows)])
    if broken:
        result.notes.append("文件里有没配对的引号，按每行一条记录读取，请看一下格子有没有错位")
    if encoding != "UTF-8":
        result.notes.append(
            "按" + encoding + "读取（如果生成的内容是乱码，请把文件另存为 UTF-8 再试）"
        )
    return result


def _alternative(node):
    """Of mc:AlternateContent (one thing written in two ways, for new and old programs) the
    one to read."""
    ways = {_local(child): child for child in reversed(list(node))}
    return ways.get("Choice", ways.get("Fallback"))


def _table(node, blocks):
    """A table of Word or PowerPoint: a line per row, its cells separated by tabs, so that
    what stands under a heading is still known to stand under it (see file_desk)."""
    lines = []

    def inside(node, wanted, others=("sdt", "sdtContent", "ins", "customXml", "smartTag")):
        # The rows of this table, the cells of this row: not those of a table in a cell.
        for child in node:
            if _local(child) == wanted:
                yield child
            elif _local(child) in others:
                yield from inside(child, wanted)

    for row in inside(node, "tr"):
        cells = []
        if any(_local(n) == "tbl" for n in row.iter()):  # a table that holds another: layout
            for cell in inside(row, "tc"):
                lines += blocks(cell)
            continue
        for cell in inside(row, "tc"):
            text = " ".join(" ".join(blocks(cell)).split())
            span = next((n for n in cell.iter() if _local(n) == "gridSpan"), None)
            wide = next(iter(span.attrib.values()), "1") if span is not None else "1"
            cells += [text, *[""] * (min(int(wide), 60) - 1 if wide.isdigit() else 0)]
        if any(cells):
            lines.append("\t".join(cells))
    return lines


def read_docx(data):
    package, result = Package(data), Extraction("document")
    deleted = readings = 0

    def paragraph(node):
        """-> the lines of a paragraph and of the text boxes that hang on it."""
        parts, boxes = [], []

        def own(node):
            nonlocal deleted, readings
            for child in node:
                name = _local(child)
                if name == "AlternateContent":
                    child = _alternative(child)
                    if child is not None:
                        own(child)
                elif name in {"txbxContent", "p", "tbl"}:  # a text box: read on its own
                    parts.append("\n")
                    boxes.append(child)
                elif name == "rt":
                    readings += 1  # the reading over a word would split the word
                else:
                    if name == "t":
                        parts.append(child.text or "")
                    elif name in {"tab", "br", "cr"}:
                        parts.append("\t" if name == "tab" else "\n")
                    elif name == "noBreakHyphen":
                        parts.append("-")
                    elif name == "delText":
                        deleted += 1
                    own(child)

        own(node)
        line = "".join(parts).strip("\n")
        lines = [line] if line.strip() else []
        for box in boxes:
            lines += one(box)
        return lines

    def one(node):
        name = _local(node)
        if name == "p":
            return paragraph(node)
        return _table(node, blocks) if name == "tbl" else blocks(node)

    def blocks(node):
        lines = []
        for child in node:
            if _local(child) == "AlternateContent":
                child = _alternative(child)
            if child is not None:
                lines += one(child)
        return lines

    def paragraphs(root):
        return "\n".join(blocks(root)) if root is not None else ""

    body = package.xml("word/document.xml")
    if body is None:
        raise Denied("FILE_NOT_READABLE")
    result.pages.append(paragraphs(body))
    extra = [
        *package.names(r"word/header\d*\.xml"),
        *package.names(r"word/footer\d*\.xml"),
        *package.names(r"word/(footnotes|endnotes|comments)\.xml"),
    ]
    more = [paragraphs(package.xml(name)) for name in extra]
    if any(part.strip() for part in more):
        result.pages.append(
            "〔页眉、页脚、脚注和批注〕\n" + "\n".join(p for p in more if p.strip())
        )
    if deleted:
        result.notes.append("修订里已删除的文字没有读取")
    if readings:
        result.notes.append("注音（ふりがな）没有读取")
    if any(name.startswith(("word/media/", "word/embeddings/")) for name in package.sizes):
        result.notes.append("文档里的图片和嵌入的文件没有读取")
    if not any(page.strip() for page in result.pages):
        raise Denied("FILE_EMPTY")
    return result


def read_pptx(data):
    package, result = Package(data), Extraction("document")

    def blocks(node):
        found = []
        for child in node:
            name = _local(child)
            if name == "AlternateContent":
                child = _alternative(child)
                found += blocks(child) if child is not None else []
            elif name == "tbl":
                found += _table(child, blocks)
            elif name == "p":
                parts = []
                for part in child.iter():
                    kind = _local(part)
                    if kind == "t":
                        parts.append(part.text or "")
                    elif kind in {"br", "tab"}:  # a line break inside a paragraph, a tab stop
                        parts.append("\n" if kind == "br" else "\t")
                text = "".join(parts)
                if text.strip():
                    found.append(text)
            else:
                found += blocks(child)
        return found

    def lines(root):
        return "\n".join(blocks(root)) if root is not None else ""

    slides = package.names(r"ppt/slides/slide\d+\.xml")
    if not slides:
        raise Denied("FILE_NOT_READABLE")
    for number, name in enumerate(slides, 1):
        text = lines(package.xml(name))
        # Which notes belong to a slide is said in the slide's relations, not by the numbers.
        relations = package.xml(name.replace("slides/", "slides/_rels/") + ".rels")
        target = None
        for node in relations.iter() if relations is not None else ():
            if node.attrib.get("Type", "").endswith("/notesSlide"):
                target = "ppt/" + node.attrib.get("Target", "").replace("../", "").lstrip("/")
        if relations is None:
            target = name.replace("slides/slide", "notesSlides/notesSlide")
        note = package.xml(target) if target else None
        spoken = lines(note) if note is not None else ""
        page = f"〔第 {number} 页〕\n{text}"
        if spoken.strip():
            page += "\n〔备注〕\n" + spoken
        result.pages.append(page)
    more = []
    for name in package.names(r"ppt/(comments|diagrams)/[^/]+\.xml"):
        root = package.xml(name)
        if root is None:
            continue
        said = [n.text or "" for n in root.iter() if _local(n) == "text"]  # comments
        more += [text for text in [lines(root), *said] if text.strip()]
    if more:
        result.pages.append("〔批注和图示里的文字〕\n" + "\n".join(more))
        result.notes.append("批注和图示（SmartArt）里的文字放在了最后一段")
    if any(name.startswith(("ppt/media/", "ppt/embeddings/")) for name in package.sizes):
        result.notes.append("幻灯片里的图片和嵌入的文件没有读取")
    if not any(page.count("\n") for page in result.pages):
        raise Denied("FILE_EMPTY")
    return result


def _has_pictures(page):
    try:
        objects = page["/Resources"]["/XObject"]
        return any(objects[name].get("/Subtype") == "/Image" for name in objects)
    except (KeyError, AttributeError, TypeError, ValueError):
        return False


def read_pdf(data, path, ocr):
    from pypdf import PdfReader
    from pypdf.errors import PyPdfError

    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise Denied("FILE_PROTECTED")
        if len(reader.pages) > MAX_PAGES:
            raise Denied("FILE_TOO_LARGE")
        texts = [(page.extract_text() or "").strip() for page in reader.pages]
        mixed = sum(
            len(text) >= 10 and _has_pictures(page)
            for page, text in zip(reader.pages, texts, strict=True)
        )
    except (PyPdfError, ValueError, KeyError, RecursionError):
        raise Denied("FILE_NOT_READABLE") from None
    result = Extraction("document")
    if mixed:
        result.notes.append(f"有 {mixed} 页除了文字还有图片，图片里的字没有识别")
    pictures = [index for index, text in enumerate(texts) if len(text) < 10]
    read = {}
    if pictures and ocr is not None:
        try:
            read = ocr(path, pictures)
        except Denied as error:
            result.notes.append(OCR_NOTES.get(str(error), "图片页的文字没能识别"))
    for index, text in enumerate(texts):
        text = text or read.get(index, "").strip()
        if text:
            result.pages.append(f"〔第 {index + 1} 页〕\n{text}")
    recognised = [index for index in pictures if read.get(index, "").strip()]
    if recognised:
        result.notes.append(f"有 {len(recognised)} 页是图片，文字是识别出来的，可能有错字")
    left = len(pictures) - len(recognised)
    if left:
        result.notes.append(f"有 {left} 页没有可读的文字（图片或空白页），没有放进去")
    if not result.pages:
        raise Denied("FILE_EMPTY")
    return result


# reading text in pictures: Windows' own recogniser, nothing is downloaded -------------------------
OCR_NOTES = {
    "OCR_NOT_AVAILABLE": "这台电脑上没有可用的文字识别（需要 Windows 10 或 11）",
    "OCR_NO_LANGUAGE": "Windows 里没有装对应语言的文字识别",
    "OCR_FAILED": "文字识别没有成功",
}


def tidy_recognised(text):
    # The recogniser puts spaces between Chinese and Japanese characters.
    wide = r"[\u3000-\u30ff\u3400-\u9fff\uff00-\uffef]"
    return re.sub(f"(?<={wide}) (?={wide})", "", text)


def windows_ocr(path, pages=None, *, seconds=120):
    """-> {page number from 0: text}. A picture is page 0."""
    if os.name != "nt":
        raise Denied("OCR_NOT_AVAILABLE")
    script = Path(__file__).resolve().parents[1] / "tools" / "ocr_windows.ps1"
    command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    command += ["-File", str(script), "-Path", str(path)]
    if pages:
        command += ["-Pages", ",".join(str(page) for page in pages[:MAX_PAGES])]
    try:
        done = subprocess.run(
            command,
            capture_output=True,
            timeout=seconds,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        answer = json.loads(done.stdout.decode("utf-8-sig"))
    except (OSError, subprocess.TimeoutExpired, ValueError, UnicodeError):
        raise Denied("OCR_FAILED") from None
    if not isinstance(answer, dict) or answer.get("error"):
        code = answer.get("error") if isinstance(answer, dict) else None
        raise Denied(code if code in OCR_NOTES else "OCR_FAILED")
    return {
        int(item["page"]): tidy_recognised(str(item["text"])) for item in answer.get("pages", [])
    }


# meeting records, mail, web pages ----------------------------------------------------------------
_NAME = r"[^\s\d:：<>\[\]()（）,，。.]{1,20}(?:[ \u3000][^\s\d:：<>\[\]()（）,，。.]{1,20}){0,2}"
_TIME = r"\(?\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d+)?\)?"
SPEAKER_LINES = [
    re.compile(rf"(?m)^\[?({_NAME})\]?[ \t\u3000]+{_TIME}[ \t]*$"),  # name, then the time
    re.compile(rf"(?m)^{_TIME}[ \t]+({_NAME})[ \t]*[:：]"),  # the time, then name:
    re.compile(rf"<v[ \t]+({_NAME})>"),  # WebVTT voice
    re.compile(rf"(?m)^({_NAME})[ \t]*[:：](?=[ \t]*\S)"),  # name: at the start of a caption
]
NOT_NAMES = {
    "speaker",
    "unknown",
    "note",
    "notes",
    "主持人",
    "发言人",
    "参会人",
    "未知",
    "备注",
    "司会",
}


def speakers(text, *, captions=False):
    """Names that stand where a meeting record names who speaks; each at least twice."""
    counts = {}
    for pattern in SPEAKER_LINES if captions else SPEAKER_LINES[:3]:
        for match in pattern.finditer(text):
            name = match.group(1).strip()
            counts[name] = counts.get(name, 0) + 1
    found = []
    for name, count in counts.items():
        for part in [name, *re.split(r"[ \u3000]", name)]:
            long_enough = len(part) >= (3 if part.isascii() else 2)
            if count >= 2 and long_enough and part.lower() not in NOT_NAMES and part not in found:
                found.append(part)
    return found[:200]


def read_captions(text):
    """SubRip and WebVTT: the words, with who speaks where the file says so."""
    lines = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.isdigit() or "-->" in line or line.startswith(("WEBVTT", "NOTE")):
            continue
        lines.append(
            re.sub(r"<v[ \t]+([^>]+)>", r"\1: ", re.sub(r"</?[cibu][^>]*>|</v>", "", line))
        )
    return "\n".join(lines)


def read_mail(data):
    import email
    import email.policy
    import email.utils

    message = email.message_from_bytes(data, policy=email.policy.default)
    result, lines = Extraction("document"), []
    for label, key in (("发件人", "From"), ("收件人", "To"), ("抄送", "Cc"), ("主题", "Subject")):
        value = message.get(key)
        if value:
            lines.append(f"{label}：{value}")
            if key != "Subject":
                people = email.utils.getaddresses([str(value)])
                result.names += [name for name, _ in people if len(name) >= 2 and "@" not in name]
    body = message.get_body(preferencelist=("plain", "html"))
    text = body.get_content() if body is not None else ""
    if body is not None and body.get_content_type() == "text/html":
        text = read_html(text)
    attached = [part.get_filename() or "" for part in message.iter_attachments()]
    if attached:
        result.notes.append(f"邮件里的 {len(attached)} 个附件没有读取")
    if not text.strip() and not lines:
        raise Denied("FILE_EMPTY")
    result.pages.append("\n".join(lines) + "\n\n" + text.strip())
    return result


INLINE_TAGS = frozenset(
    "a abbr b bdi bdo big cite code del dfn em font i ins kbd label mark q s samp small span "
    "strike strong sub sup time tt u var wbr ruby rb rt rp rtc".split()
)
HIDDEN_TAGS = frozenset({"script", "style", "template", "noscript"})


def read_html(text):
    """The words of a page. A table is written a line per row, its cells separated by tabs
    (as from Word); a table that only holds other tables is part of the page's layout."""
    from html.parser import HTMLParser

    class Words(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.parts, self.skip, self.reading, self.tables = [], 0, False, []

        def put(self, piece):
            for table in reversed(self.tables):
                if table["cell"] is not None:
                    table["cell"].append(piece)
                    return
            self.parts.append(piece)

        def start_cell(self, attrs):
            table = self.tables[-1]
            if not table["rows"]:
                table["rows"].append([])
            row, spans = table["rows"][-1], table["spans"]
            while spans.get(len(row), 0) > 0:  # a cell of a row above reaches down to here
                spans[len(row)] -= 1
                row.append([])
            sizes = [str(dict(attrs).get(name) or "1") for name in ("colspan", "rowspan")]
            wide, high = (min(int(size), 60) if size.isdigit() else 1 for size in sizes)
            for _ in range(max(1, wide)):
                spans[len(row)] = max(0, high - 1)
                row.append([])
            table["cell"] = row[-max(1, wide)]

        def end_table(self):
            table = self.tables.pop()
            rows = ["".join(cell) for row in table["rows"] for cell in row]
            layout = table["holds"] or any(len(cell) > 2000 for cell in rows)
            self.put("\n")
            for row in table["rows"]:
                if layout:
                    self.put("\n".join("".join(cell) for cell in row) + "\n")
                else:
                    self.put("\x1f".join(" ".join("".join(cell).split()) for cell in row) + "\n")

        def handle_starttag(self, tag, attrs):
            if tag in HIDDEN_TAGS:
                self.skip += 1
            elif tag in {"rt", "rp"}:
                self.reading = True  # the reading over a word would split the word
            elif tag in {"rb", "ruby"}:
                self.reading = False
            elif tag == "table":
                self.put("\n")
                for table in self.tables:
                    table["holds"] = True
                self.tables.append({"rows": [], "cell": None, "spans": {}, "holds": False})
            elif tag == "tr" and self.tables:
                self.tables[-1]["rows"].append([])
                self.tables[-1]["cell"] = None
            elif tag in {"td", "th"}:
                if self.tables:
                    self.start_cell(attrs)
                else:
                    self.put(" ")
            elif tag not in INLINE_TAGS and "-" not in tag:
                self.put("\n")  # whatever starts a new block starts a new line
            if not self.skip:
                kind = str(dict(attrs).get("type") or "").strip().lower()
                for name, value in attrs:  # text a reader sees or hears, kept in attributes
                    if name == "value" and kind in {"password", "hidden"}:
                        continue  # nobody sees these: a password, a token of the page
                    if name in {"alt", "title", "value", "placeholder", "aria-label"} and value:
                        self.put("\n" + value + "\n")

        def handle_endtag(self, tag):
            if tag in HIDDEN_TAGS:
                self.skip = max(0, self.skip - 1)
            elif tag in {"rt", "rp", "ruby"}:
                self.reading = False
            elif tag == "table":
                if self.tables:
                    self.end_table()
            elif tag in {"td", "th"}:
                if self.tables:
                    self.tables[-1]["cell"] = None
            elif tag not in INLINE_TAGS and "-" not in tag:
                self.put("\n")

        def handle_data(self, data):
            if not self.skip and not self.reading:
                self.put(re.sub(r"[\t\x1c-\x1f]", " ", data))

    words = Words()
    words.feed(text)
    words.close()
    while words.tables:
        words.end_table()
    lines = []
    for line in "".join(words.parts).splitlines():
        cells = [" ".join(cell.split()) for cell in line.split("\x1f")]
        if any(cells):
            lines.append("\t".join(cells))
    return "\n".join(lines)


def read_file(path, *, ocr=windows_ocr, words=()):
    """-> Extraction. Raises Denied with a code from PROBLEMS when the file cannot be read.
    words: the dictionary's words, to tell which reading of an old encoding is right."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix in SOUND:
        raise Denied("FILE_SOUND")
    if suffix not in SUPPORTED:
        raise Denied("FILE_KIND")
    try:
        if path.stat().st_size > FILE_LIMIT:
            raise Denied("FILE_TOO_LARGE")
        data = path.read_bytes()
    except OSError:
        raise Denied("FILE_NOT_READABLE") from None
    try:
        if suffix in {".xlsx", ".xlsm"}:
            result = read_xlsx(data)
        elif suffix in {".csv", ".tsv"}:
            result = read_delimited(data, suffix, words)
        elif suffix == ".docx":
            result = read_docx(data)
        elif suffix == ".pptx":
            result = read_pptx(data)
        elif suffix == ".pdf":
            result = read_pdf(data, path, ocr)
        elif suffix == ".eml":
            result = read_mail(data)
        elif suffix in PICTURES:
            if ocr is None:
                raise Denied("OCR_NOT_AVAILABLE")
            text = ocr(path).get(0, "").strip()
            if not text:
                raise Denied("FILE_EMPTY")
            result = Extraction(
                "document", pages=[text], notes=["文字是从图片里识别出来的，可能有错字"]
            )
        else:
            text, encoding = decode_text(data, words)
            if "\x00" in text or not text.strip():
                raise Denied("FILE_EMPTY" if not text.strip() else "FILE_NOT_READABLE")
            value = None
            if suffix == ".json":
                try:
                    value = json.loads(text)
                except ValueError:
                    value = None  # not JSON after all: read as plain text
            if isinstance(value, dict | list):
                if len(text) > TEXT_LIMIT:
                    raise Denied("FILE_TOO_LARGE")
                return Extraction("json", data=value, length=len(text))
            markup = text
            if suffix in {".html", ".htm"}:
                text = read_html(text)
            elif suffix in {".srt", ".vtt"}:
                text = read_captions(text)
            if not text.strip():
                raise Denied("FILE_EMPTY")
            result = Extraction("document", pages=[text])
            if suffix in {".html", ".htm"} and re.search(r"(?i)<rt\b", markup):
                result.notes.append("注音（ふりがな）没有读取")
            if encoding != "UTF-8":
                note = "按" + encoding + "读取（如果生成的内容是乱码，请把文件另存为 UTF-8 再试）"
                result.notes.append(note)
    except (
        zipfile.BadZipFile,
        KeyError,
        IndexError,
        ValueError,
        RecursionError,
        MemoryError,
        OverflowError,
        LookupError,
        AttributeError,
        TypeError,
        csv.Error,
    ):
        raise Denied("FILE_NOT_READABLE") from None
    if result.size() > TEXT_LIMIT:
        raise Denied("FILE_TOO_LARGE")
    if result.kind == "document":
        whole = "\n".join(result.pages)
        result.names += [n for n in speakers(whole, captions=suffix in {".srt", ".vtt"})]
        result.names = list(dict.fromkeys(result.names))
    return result


PROBLEMS = {
    "FILE_KIND": "这种文件还读不了（支持：Excel、CSV、PDF、Word、PowerPoint、文本、邮件、"
    "网页、字幕、图片）",
    "FILE_SOUND": "录音和视频读不了：请先用会议软件自带的转写导出文字（字幕或文本），"
    "再把那个文件拿来",
    "FILE_TOO_LARGE": "文件太大或内容太多，隐私盾读不完",
    "FILE_NOT_READABLE": "文件打不开或已损坏",
    "FILE_PROTECTED": "文件有密码，读不了",
    "FILE_EMPTY": "文件里没有读到文字",
    "FILE_ENCODING": "文件的文字编码认不出来：请用记事本另存为 UTF-8 再试",
    **OCR_NOTES,
}
