"""A knowledge base that holds stand-ins only (2026-12-23).

Documents are read on this computer, checked, and cut into passages whose private values
are stand-ins; those passages are what goes to an embedding service or a vector store. One
value has one stand-in in every passage, today and later, so that a question (given the
same stand-ins by `query`) still finds its passages. Answers are read back with `restore`.

The original documents never leave; the table of stand-ins is kept sealed on this computer.
"""

import argparse
import asyncio
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import sys
from pathlib import Path

from shield import sealed
from shield.file_desk import MESSAGES, DeskError, FileDesk, checked_name, name_forms
from shield.file_text import PROBLEMS, SUPPORTED, Extraction, windows_ocr
from shield.generic_gateway import BLOCKED
from shield.json_text import rebuild
from shield.kernel import Denied
from shield.local_text import PLACEHOLDER_SPLIT, LocalText, angle_form
from shield.privacy import PLACEHOLDER
from shield.zhizhu_gateway import GatewayError

MAP_SCOPE = "knowledge-base:stand-ins"
PASSAGE = 1200  # characters


def pieces_of(text, size):
    """A text that has no line end to cut at, in pieces; a stand-in is never cut in two."""
    out, current = [], ""
    for token in PLACEHOLDER_SPLIT.split(text):
        steps = (
            [token]
            if PLACEHOLDER.fullmatch(token)
            else [token[start : start + size] for start in range(0, len(token), size)]
        )
        for step in steps:
            if current and len(current) + len(step) > size:
                out.append(current)
                current = ""
            current += step
    if current:
        out.append(current)
    return out


def passages(extraction, *, size=PASSAGE):
    """Text that was checked already, in passages; a table repeats its heading row in each.
    (Cutting comes after checking: nothing can slip through at a cut.)"""
    found = []
    for sheet, rows in extraction.sheets:
        lines = []
        for row in rows:
            out = io.StringIO()
            csv.writer(out, lineterminator="").writerow(row)
            lines.append(out.getvalue())
        heading, current = (lines[0] if lines else ""), []
        title = f"〔{sheet}〕\n" if sheet else ""
        for line in lines[1:] or lines:
            if current and sum(map(len, current)) + len(line) > size:
                found.append(title + "\n".join([heading, *current]))
                current = []
            current.append(line)
        if current:
            found.append(title + "\n".join([heading, *current] if lines[1:] else current))
    for page in extraction.pages:
        current = ""
        for paragraph in page.split("\n"):
            if current and len(current) + len(paragraph) >= size:
                found.append(current)
                current = ""
            if len(paragraph) > size:  # one endless paragraph
                *whole, paragraph = pieces_of(paragraph, size)
                found += whole
            current = (current + "\n" + paragraph).strip("\n")
        if current.strip():
            found.append(current)
    return [text for text in found if text.strip()]


class KnowledgeBase:
    def __init__(self, state_dir, *, ocr=windows_ocr, **options):
        self.state = Path(state_dir)
        options.setdefault("daily_limit", 100000)
        self.text = LocalText(
            self.state,
            recipient="knowledge_base",
            user="knowledge",
            scope=MAP_SCOPE,
            session="knowledge-base",
            stable=True,
            max_pairs=200000,
            **options,
        )
        self.ocr = ocr
        # Which files were built, by name: names can be private, so this list is sealed.
        self.manifest_file = self.state / "built.sealed"

    def _manifest(self):
        """{"key": for passage ids, "outputs": {output folder: {"passages": the hash of its
        passages.jsonl as written, "files": {name: what it was built from}}}}"""
        data = {}
        if self.manifest_file.exists():
            data = sealed.load(self.manifest_file, MAP_SCOPE + ":built")
        if not isinstance(data, dict) or not isinstance(data.get("outputs"), dict):
            data = {"outputs": {}}  # also a list written by an earlier version: all is redone
        if not isinstance(data.get("key"), str):
            data["key"] = secrets.token_hex(32)
        return data

    @staticmethod
    def _old_passages(path):
        """The passages written last time, by the file they came from (the id's first part)."""
        groups = {}
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    item = json.loads(line)
                    groups.setdefault(item["id"].rsplit("-", 1)[0], []).append(item)
        except (OSError, ValueError, KeyError, AttributeError):
            return {}
        return groups

    async def _checked(self, texts, *, allow_confidential, noted=None):
        checked = await self.text.mask_all(texts)
        if checked.decision == "confirm":
            if noted is not None:
                noted.append(True)
            await self.text.confirm_all(checked, allow_confidential)
            if not allow_confidential:
                raise Denied("CONFIDENTIAL_NOT_ALLOWED")
        return await self.text.release_all(checked, client="embedding")

    async def _file(self, path, relative, *, allow_confidential, keep_numbers):
        """-> (the file's name with stand-ins, its checked text in passages, whether it
        is in only because confidential content was allowed)."""
        desk = FileDesk(self.text, ocr=self.ocr)
        prepared = await desk.prepare(path, keep_numbers=keep_numbers)
        confidential = []
        if prepared.decision == "confirm":
            confidential.append(True)
            await desk.confirm(prepared, allow_confidential)
            if not allow_confidential:
                raise Denied("CONFIDENTIAL_NOT_ALLOWED")
        safe = prepared.safe(await desk.released(prepared, client="embedding"))
        source = await self._source(relative, allow_confidential, confidential)
        if prepared.extraction.kind == "json":
            value = rebuild(prepared.texts, safe)
            checked = Extraction(
                "document", pages=[json.dumps(value, ensure_ascii=False, indent=1)]
            )
        elif prepared.extraction.kind == "table":
            sheets = [
                (safe(sheet), [[safe(cell) for cell in row] for row in rows])
                for sheet, rows in prepared.texts
            ]
            checked = Extraction("table", sheets=sheets)
        else:
            checked = Extraction("document", pages=[safe(p) for p in prepared.extraction.pages])
        return source, passages(checked), bool(confidential)

    async def _source(self, relative, allow_confidential, noted):
        """The file's path with stand-ins: every folder's name and the file's own are looked
        at in all the ways a name can be written (see file_desk.name_forms)."""
        *folders, name = relative.split("/")
        stem, dot, suffix = name.rpartition(".")
        parts = [*folders, stem or name]
        pieces = [relative, *(form for part in parts for form in name_forms(part))]
        pieces = [piece for piece in dict.fromkeys(pieces) if piece.strip()]
        checked = await self._checked(pieces, allow_confidential=allow_confidential, noted=noted)
        ready = dict(zip(pieces, checked, strict=True))

        def safe(text):
            return ready.get(text, text)

        new = [checked_name(part, safe) for part in parts]
        if new == parts:
            return safe(relative)
        return "/".join(new) + (dot + suffix if stem else "")

    async def build(self, source, out, *, allow_confidential=False, keep_numbers=False):
        """-> report. Writes out/passages.jsonl; files that did not change are not redone
        (a changed dictionary changes what must be masked, so then all are redone)."""
        source, out = Path(source), Path(out)
        out.mkdir(parents=True, exist_ok=True)
        self.text.refresh_dictionary()
        rules = self.text.revision
        manifest, now, built = self._manifest(), {}, []
        place = str(out.resolve())
        target = out / "passages.jsonl"
        last = manifest["outputs"].get(place) or {}
        before = last.get("files") if isinstance(last.get("files"), dict) else {}
        # What was written is used again only if it is exactly what this program wrote there.
        old_passages = {}
        try:
            if last.get("passages") == hashlib.sha256(target.read_bytes()).hexdigest():
                old_passages = self._old_passages(target)
        except OSError:
            old_passages = {}
        report = {"files": 0, "passages": 0, "unchanged": 0, "skipped": []}
        files = sorted(
            path
            for path in source.rglob("*")
            if path.is_file() and path.suffix.lower() in SUPPORTED and "遮盖后" not in path.name
        )
        for path in files:
            relative = path.relative_to(source).as_posix()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            # The id says nothing about the file to whoever reads passages.jsonl: it is
            # made with a key that stays here. One file, one id (also for two equal files).
            ident = hmac.new(
                bytes.fromhex(manifest["key"]), (relative + "\0" + digest).encode(), "sha256"
            ).hexdigest()[:12]
            entry = {"sha256": digest, "numbers": keep_numbers, "dictionary": rules, "id": ident}
            known = before.get(relative) or {}
            same = {key: known.get(key) for key in entry} == entry
            allowed = allow_confidential or not known.get("confidential")
            if same and allowed and ident in old_passages:
                now[relative] = known
                built += old_passages[ident]
                report["unchanged"] += 1
                continue
            for again in (True, False):
                try:
                    made = await self._file(
                        path,
                        relative,
                        allow_confidential=allow_confidential,
                        keep_numbers=keep_numbers,
                    )
                    break
                except (Denied, GatewayError, DeskError) as error:
                    code = getattr(error, "code", None) or str(error)
                    if code == "SHIELD_BLOCKED":
                        code = error.detail.get("reason", code)
                    if code == "MAPPING_CAPACITY" and again:
                        # This session holds as many different values as one can; a new one
                        # goes on (a value keeps its stand-in, see LocalText.stable).
                        self.text.session = "knowledge-base-" + secrets.token_hex(6)
                        continue
                    report["skipped"].append({"file": relative, "why": explain(code)})
                    made = None
                    break
            if made is None:
                continue
            name, texts, confidential = made
            now[relative] = {**entry, "confidential": confidential}
            built += [
                {"id": f"{ident}-{n}", "source": name, "text": text}
                for n, text in enumerate(texts, 1)
            ]
            report["files"] += 1
        report["passages"] = self._write(target, built)
        report["removed"] = sorted(set(before) - set(now) - {s["file"] for s in report["skipped"]})
        manifest["outputs"][place] = {
            "passages": hashlib.sha256(target.read_bytes()).hexdigest(),
            "files": now,
        }
        sealed.save(self.manifest_file, manifest, MAP_SCOPE + ":built")
        return report

    @staticmethod
    def _write(path, built):
        count = 0
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            for passage in built:
                handle.write(json.dumps(passage, ensure_ascii=False) + "\n")
                count += 1
        return count

    async def query(self, question, *, allow_confidential=False):
        """A question with the same stand-ins as the passages."""
        return (await self._checked([question], allow_confidential=allow_confidential))[0]

    def restore(self, answer):
        return self.text.restore(angle_form(answer))


def explain(code):
    extra = {
        "CONFIDENTIAL_NOT_ALLOWED": "含“机密”级内容，没有放进去"
        "（确实要放时加 --allow-confidential）",
        "SHIELD_DAILY_LIMIT": "今天的次数已到上限",
    }
    return PROBLEMS.get(code) or BLOCKED.get(code) or MESSAGES.get(code) or extra.get(code, code)


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI 隐私盾：只存代号的知识库")
    parser.add_argument("--state-dir", required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    build = commands.add_parser("build", help="把一个文件夹里的资料做成遮盖后的段落")
    build.add_argument("--source", required=True)
    build.add_argument("--out", required=True)
    build.add_argument("--allow-confidential", action="store_true")
    build.add_argument("--keep-numbers", action="store_true")
    query = commands.add_parser("query", help="把问题换成同一套代号")
    query.add_argument("question")
    query.add_argument("--allow-confidential", action="store_true")
    restore = commands.add_parser("restore", help="把回答里的代号换回原文")
    restore.add_argument("file")
    args = parser.parse_args(argv)
    state = Path(args.state_dir).absolute()
    if os.name == "nt" and state.drive.lower() != "d:":
        raise SystemExit("状态目录必须在 D 盘")
    try:
        if os.name != "nt":
            sealed.seal_keys()
        base = KnowledgeBase(state)
        if args.action == "build":
            report = asyncio.run(
                base.build(
                    args.source,
                    args.out,
                    allow_confidential=args.allow_confidential,
                    keep_numbers=args.keep_numbers,
                )
            )
            print(
                f"新做了 {report['files']} 个文件，{report['unchanged']} 个没变；"
                f"共 {report['passages']} 段，写到 {Path(args.out) / 'passages.jsonl'}"
            )
            for item in report["skipped"]:
                print(f"  没有放进去：{item['file']} —— {item['why']}")
            return 1 if report["skipped"] else 0
        if args.action == "query":
            print(
                asyncio.run(base.query(args.question, allow_confidential=args.allow_confidential))
            )
            return 0
        path = Path(args.file)
        restored, found, unknown = base.restore(path.read_text(encoding="utf-8-sig"))
        target = path.with_name(path.stem + ".换回原文" + path.suffix)
        target.write_text(restored, encoding="utf-8")
        print(
            f"换回了 {found} 处，写到：{target}"
            + (f"；有 {unknown} 个代号不认识" if unknown else "")
        )
        return 0
    except GatewayError as error:
        code = (
            error.detail.get("reason", error.code) if error.code == "SHIELD_BLOCKED" else error.code
        )
        raise SystemExit("没有完成：" + explain(code)) from None
    except Denied as error:
        raise SystemExit("没有完成：" + explain(str(error))) from None
    except (OSError, UnicodeError):
        raise SystemExit("文件读写出了问题") from None


if __name__ == "__main__":
    sys.exit(main())
