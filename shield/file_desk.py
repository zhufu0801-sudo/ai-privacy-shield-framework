"""A file made safe to show an AI (2026-12-23).

The file is read on this computer (file_text), every piece of text in it is checked and
private values get stand-ins, and a new file is written: a CSV per sheet for a spreadsheet,
a text file for anything else. That new file, never the original, is what the person gives
to the AI. An answer that holds stand-ins is read back with `restore`.

Numbers in columns that look like prices or amounts are left out unless asked for: a bare
number carries no mark to recognise it by, and prices are business secrets.
"""

import argparse
import asyncio
import csv
import io
import json
import os
import re
import sys
import unicodedata
from pathlib import Path

from shield import sealed
from shield.file_text import PICTURES, PROBLEMS, read_file, windows_ocr
from shield.generic_gateway import BLOCKED
from shield.json_text import HIDDEN, REMOVED, rebuild, scrub, secret_label
from shield.json_text import texts as json_texts
from shield.kernel import Denied
from shield.labels import (
    amount_cells,
    amount_name,
    loose_secrets,
    loose_tables,
    person_cells,
    secret_cells,
    secret_strength,
    text_tables,
)
from shield.local_text import LocalText, angle_form, web_form
from shield.zhizhu_gateway import GatewayError

MAP_SCOPE = "browser-panel:stand-ins"  # one table with the browser panel: one place to read back


class DeskError(Exception):
    def __init__(self, code):
        self.code = code

    def text(self):
        return (
            PROBLEMS.get(self.code) or BLOCKED.get(self.code) or MESSAGES.get(self.code, self.code)
        )


MESSAGES = {
    "NOT_CONFIRMED": "含“机密”级内容，没有得到确认，没有生成",
    "SHIELD_DAILY_LIMIT": "今天经过隐私盾的次数已到上限",
    "DICTIONARY": "保密词典读不了（或者条目太多、单条超过 4096 字），隐私盾没法检查",
    "SHIELD_STORAGE": "隐私盾的本机存储出了问题",
    "SHIELD_DICTIONARY_STALE": "保密词典刚改过，请重新来一次",
    "SHIELD_OPERATION_NOT_FOUND": "这次检查已经过期（10 分钟），请重新来一次",
}


LABELLED = re.compile(r"^([^:：=]{1,40})[:：=]\s*(\S.*)$", re.S)


def table_cells(rows, *, keep_numbers, headings_in=None):
    """-> (rows with what the headings mark left out, numbers hidden, secrets removed).

    Which cells a heading marks: see labels.secret_cells and labels.amount_cells. A cell that
    holds the label and the value together loses the value."""
    secrets = secret_cells(rows, headings_in=headings_in)
    amounts = set() if keep_numbers else amount_cells(rows, headings_in=headings_in) - secrets
    kept, hidden, removed = [], 0, 0
    for number, row in enumerate(rows):
        line = list(row)
        for index, cell in enumerate(row):
            labelled = LABELLED.match(cell.strip())
            if (number, index) in secrets:
                removed += 1
                line[index] = REMOVED
            elif labelled and secret_label(labelled.group(1)):
                removed += 1
                line[index] = labelled.group(1) + "：" + REMOVED
            elif (number, index) in amounts:
                hidden += 1
                line[index] = HIDDEN
        kept.append(line)
    return kept, hidden, removed


def names_something(page):
    """Whether a line of single words has the name of a secret or an amount among them."""
    lines = [line.split() for line in page.split("\n") if len(line) < 200]
    return any(
        2 <= len(words) <= 15
        and any(secret_strength(word) == 2 or amount_name(word) for word in words)
        for words in lines
    )


def page_cells(page, *, keep_numbers, loose=False):
    """-> (the text of a page with what the headings of its tables mark left out, numbers
    hidden, secrets removed). Tables: lines with tabs (as read from Word, PowerPoint and web
    pages) and Markdown. loose: a PDF or a picture, where nothing says what a table is."""
    edits, hidden, removed = [], 0, 0
    loose_ones = [(table, None) for table in loose_tables(page)] if loose else []
    for table, headings_in in [*text_tables(page), *loose_ones]:
        rows = [[page[start:end] for start, end in row] for row in table]
        kept, more_hidden, more_removed = table_cells(
            rows, keep_numbers=keep_numbers, headings_in=headings_in
        )
        hidden, removed = hidden + more_hidden, removed + more_removed
        for spans, old, new in zip(table, rows, kept, strict=True):
            edits += [(*span, b) for span, a, b in zip(spans, old, new, strict=True) if a != b]
    if loose:
        found = [
            span for span in loose_secrets(page) if not any(e[0] <= span[0] < e[1] for e in edits)
        ]
        edits += [(start, end, REMOVED) for start, end in found]
        removed += len(found)
    after = len(page) + 1
    for start, end, new in sorted(set(edits), reverse=True):
        if end <= after:
            page, after = page[:start] + new + page[end:], start
    return page, hidden, removed


NAME_SIGNS = re.compile(r"[\s_.+\-()\[\]{}<>【】《》〈〉「」『』·・~,、&#@]+")
NAME_JOINTS = re.compile(
    r"(?<=[a-z])(?=[A-Z])|(?<=[A-Za-z])(?=[0-9])|(?<=[0-9])(?=[A-Za-z])"
    r"|(?<=[A-Za-z0-9])(?=[\u3040-\u9fff])|(?<=[\u3040-\u9fff])(?=[A-Za-z0-9])"
)


def name_forms(stem):
    """A file's name as it is, and with its words apart (Sample_Seiki, SampleSeiki2026) and
    joined by hyphens (Titan_77): a word of the dictionary is found however the name is
    written."""
    plain = unicodedata.normalize("NFKC", stem)
    words = " ".join(NAME_SIGNS.split(plain)).strip()
    parts = " ".join(NAME_JOINTS.sub(" ", words).split())
    forms = [stem, plain, words, parts, "-".join(parts.split())]
    return [form for form in dict.fromkeys(forms) if form]


MARKER = re.compile(r"<PS:[a-f0-9]{8}:([A-Z_]+):([0-9]+)(?:v[0-9]+)?>|<REMOVED>")


def checked_name(name, safe):
    """-> the name with stand-ins. Of its forms the one is taken in which everything was
    found that was found in any of them; if there is none, only the stand-ins are left."""
    found = {}
    for form in name_forms(name):
        masked = safe(form)
        if masked != form:
            found[masked] = {match.group(1, 2) for match in MARKER.finditer(masked)}
    if not found:
        return name
    everything = set().union(*found.values())
    whole = [masked for masked, some in found.items() if some == everything]
    if whole:
        return max(whole, key=lambda masked: len(MARKER.findall(masked)))
    first = {}
    for masked in found:
        for match in MARKER.finditer(masked):
            first.setdefault(match.group(1, 2), match.group())
    return "_".join(first.values())


def checked_stem(stem, safe):
    """-> the checked name of a file, fit for a file name."""
    return plain_name(checked_name(stem, safe))


def free_name(name, taken):
    """The name, or the name with a number if it is taken: nothing is ever overwritten."""
    stem, dot, suffix = name.rpartition(".")
    number, free = 2, name
    while free in taken:
        free, number = f"{stem}-{number}{dot}{suffix}", number + 1
    return free


def plain_name(text):
    """A checked name made fit for a file name: a stand-in becomes a short word."""
    text = re.sub(r"<PS:[a-f0-9]{8}:([A-Z_]+):([0-9]+)(?:v[0-9]+)?>", r"\1\2", text)
    text = text.replace(REMOVED, "REMOVED")
    return re.sub(r'[\\/:*?"<>|\s]+', "_", text).strip("_.")[:60]


class Prepared:
    """A file read and checked, waiting to be taken (or confirmed first)."""

    def __init__(self, name, extraction, texts, pieces, checked, notes):
        self.name, self.extraction, self.texts, self.pieces = name, extraction, texts, pieces
        self.checked, self.notes = checked, notes

    @property
    def decision(self):
        return self.checked.decision

    @property
    def findings(self):
        return [{"type": kind, "count": count} for kind, count in self.checked.findings.items()]

    def safe(self, masked):
        """-> a function that gives the checked form of a piece of this file."""
        ready = dict(zip(self.pieces, masked, strict=True))
        return lambda text: ready.get(text, text)

    def outputs(self, masked):
        """-> [(file name, text)] from the checked pieces."""
        safe = self.safe(masked)
        # The file's own name is checked like its content.
        stem = checked_stem(Path(self.name).stem, safe) or "文件"
        if self.extraction.kind == "json":
            value = rebuild(self.texts, safe)
            body = json.dumps(value, ensure_ascii=False, indent=1)
            return [(stem + ".遮盖后.json", body + "\n")]
        if self.extraction.kind != "table":
            body = "\n\n".join(safe(page) for page in self.extraction.pages)
            return [(stem + ".遮盖后.txt", body + "\n")]
        files = []
        for number, (sheet, rows) in enumerate(self.texts, 1):
            out = io.StringIO()
            csv.writer(out, lineterminator="\r\n").writerows(
                [[safe(cell) for cell in row] for row in rows]
            )
            suffix = f".{checked_stem(sheet, safe) or number}" if len(self.texts) > 1 else ""
            # With a byte order mark, so that Excel opens it as UTF-8.
            used = {name for name, _ in files}
            name = free_name(f"{stem}{suffix}.遮盖后.csv", used)
            files.append((name, "\ufeff" + out.getvalue()))
        return files


class FileDesk:
    def __init__(self, text, *, ocr=windows_ocr):
        self.text, self.ocr = text, ocr

    async def prepare(self, path, *, name=None, keep_numbers=False):
        name = name or Path(path).name
        try:
            extraction = read_file(path, ocr=self.ocr, words=self.text.words())
        except Denied as error:
            raise DeskError(str(error)) from None
        notes, hidden, removed = list(extraction.notes), 0, 0
        pieces = name_forms(Path(name).stem)
        if extraction.kind == "json":
            try:
                texts, count = scrub(extraction.data, hide_amounts=not keep_numbers)
                pieces += json_texts(texts)
            except ValueError:
                raise DeskError("STRUCTURE_LIMIT") from None
            if count:
                notes.append(f"名字是密码、密钥或金额的项有 {count} 个，值没有放进去")
        else:
            texts = []
            for sheet, rows in extraction.sheets:
                kept, more_hidden, more_removed = table_cells(rows, keep_numbers=keep_numbers)
                extraction.names += [
                    kept[number][index].strip() for number, index in person_cells(rows)
                ]
                texts.append((sheet, kept))
                hidden += more_hidden
                removed += more_removed
                pieces += [sheet, *name_forms(sheet), *(cell for row in kept for cell in row)]
            loose, unsure = Path(name).suffix.lower() in PICTURES | {".pdf"}, False
            for number, page in enumerate(extraction.pages):
                extraction.pages[number], more_hidden, more_removed = page_cells(
                    page, keep_numbers=keep_numbers, loose=loose
                )
                hidden += more_hidden
                removed += more_removed
                if loose and not (more_hidden or more_removed) and names_something(page):
                    unsure = True
            if unsure:
                notes.append(
                    "PDF 或图片里有“密码、单价”这样的表头，但认不出哪些字在它下面，请自己看一遍"
                )
            pieces += extraction.pages
        if hidden:
            notes.append(f"价格、金额类的列里有 {hidden} 个数字没有放进去（需要的话可以选择保留）")
        if removed:
            notes.append(f"密码、密钥类的列里有 {removed} 个值没有放进去")
        # Each different text once, in order.
        pieces = list(dict.fromkeys(p for p in pieces if p.strip() and p not in {HIDDEN, REMOVED}))
        extraction.names = [
            name for name in dict.fromkeys(extraction.names) if name not in {HIDDEN, REMOVED}
        ]
        if extraction.names and self.text.add_names(extraction.names) is not None:
            notes.append(
                f"姓名、住址、工号、账号这类列里的内容和发言人、收发件人的名字"
                f"（{len(extraction.names)} 个）也换成代号"
            )
        try:
            checked = await self.text.mask_all(pieces)
        except (GatewayError, Denied, OSError) as error:
            raise self._problem(error) from None
        return Prepared(name, extraction, texts, pieces, checked, notes)

    @staticmethod
    def _problem(error):
        if isinstance(error, GatewayError):
            if error.code == "SHIELD_BLOCKED":
                return DeskError(error.detail.get("reason", "SHIELD_BLOCKED"))
            return DeskError(error.code)
        return DeskError("SHIELD_STORAGE" if isinstance(error, OSError) else str(error))

    async def confirm(self, prepared, approve):
        await self.text.confirm_all(prepared.checked, approve)

    async def take(self, prepared, *, client="file", form=web_form):
        """-> [(file name, text)]; from here the ledger counts it as (possibly) sent."""
        masked = await self.released(prepared, client=client)
        # Written the way that survives a web page (see local_text.web_form).
        return [(name, form(text)) for name, text in prepared.outputs(masked)]

    async def released(self, prepared, *, client):
        """-> the checked pieces, in the order of prepared.pieces."""
        if prepared.decision == "confirm":
            raise DeskError("NOT_CONFIRMED")
        try:
            return await self.text.release_all(prepared.checked, client=client)
        except (GatewayError, Denied, OSError) as error:
            raise self._problem(error) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI 隐私盾：把文件做成可以给 AI 看的遮盖版")
    parser.add_argument("--state-dir", required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    mask = commands.add_parser("mask", help="生成遮盖后的文件")
    mask.add_argument("files", nargs="+")
    mask.add_argument("--out", help="放到哪个文件夹（默认放在原文件旁边）")
    mask.add_argument("--keep-numbers", action="store_true", help="保留价格、金额列里的数字")
    restore = commands.add_parser("restore", help="把回答里的代号换回原文")
    restore.add_argument("file", help="存着 AI 回答的文本文件")
    args = parser.parse_args(argv)
    state = Path(args.state_dir).absolute()
    if os.name == "nt" and state.drive.lower() != "d:":
        raise SystemExit("状态目录必须在 D 盘")
    try:
        if os.name != "nt":
            sealed.seal_keys()
        text = LocalText(state, recipient="web_ai", user="browser", scope=MAP_SCOPE)
        if args.action == "restore":
            path = Path(args.file)
            answer = angle_form(path.read_text(encoding="utf-8-sig"))
            restored, found, unknown = text.restore(answer)
            target = path.with_name(path.stem + ".换回原文" + path.suffix)
            target.write_text(restored, encoding="utf-8")
            print(f"换回了 {found} 处，写到：{target}")
            if unknown:
                print(f"还有 {unknown} 个代号不认识（可能是 AI 自己编的）。")
            return 0
        desk, failed = FileDesk(text), 0
        loop = asyncio.new_event_loop()  # one loop for every step: the checks share state
        for name in args.files:
            print(Path(name).name)
            try:
                prepared = loop.run_until_complete(
                    desk.prepare(name, keep_numbers=args.keep_numbers)
                )
                if prepared.decision == "confirm":
                    print("  里面有“机密”级的保密词（会换成代号）。")
                    answer = input("  确认要生成给 AI 看的版本吗？输入 yes 确认：")
                    approve = answer.strip().lower() == "yes"
                    loop.run_until_complete(desk.confirm(prepared, approve))
                folder = Path(args.out) if args.out else Path(name).absolute().parent
                folder.mkdir(parents=True, exist_ok=True)
                for file_name, body in loop.run_until_complete(desk.take(prepared)):
                    target = folder / free_name(file_name, {item.name for item in folder.iterdir()})
                    with open(target, "x", encoding="utf-8", newline="") as out:
                        out.write(body)
                    print("  已生成：" + str(target))
                for note in prepared.notes:
                    print("  注意：" + note)
            except DeskError as error:
                failed += 1
                print("  没有生成：" + error.text())
        loop.close()
        print("把“遮盖后”的文件交给 AI，原文件不要给。")
        print("回答里有代号时，用 restore 或浏览器面板换回原文。")
        return 1 if failed else 0
    except Denied as error:
        raise SystemExit("没有完成（" + str(error) + "）") from None
    except (OSError, UnicodeError):
        raise SystemExit("文件读写出了问题") from None


if __name__ == "__main__":
    sys.exit(main())
