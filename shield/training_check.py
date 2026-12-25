"""Training data checked before it is uploaded for fine-tuning (2026-12-23).

Each line of a JSONL file is one record. Every piece of text in a record is checked:
private values become plain marks such as [邮箱] (a model must not learn stand-ins that
could be read back, so nothing is kept to read them back), and a record that holds core or
confidential content, or content that cannot be checked, is left out. The result is a new
file and a report of counts and line numbers; the report holds no original text.
"""

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path

from shield import sealed
from shield.generic_gateway import BLOCKED
from shield.json_text import rebuild, scrub
from shield.json_text import texts as json_texts
from shield.kernel import Denied
from shield.local_text import LocalText
from shield.zhizhu_gateway import GatewayError

BATCH = 40
LINE_LIMIT = 2 * 1024 * 1024
MARKS = {
    "TERM": "保密词",
    "PARTY": "公司名",
    "EMAIL": "邮箱",
    "PHONE": "电话",
    "PRICE": "金额",
    "HOST": "主机",
    "USER_PATH": "路径",
    "USER_ID": "账号",
    "CN_ID": "证件号",
    "JP_IDENTITY": "证件号",
    "BANK_CARD": "银行卡",
    "DRAWING": "图号",
}
STAND_IN = re.compile(r"<PS:[a-f0-9]{8}:([A-Z_]+):[0-9]+(?:v[0-9]+)?>")
REASONS = {
    "NOT_JSON": "这一行不是 JSON",
    "TOO_LONG": "这一行太长",
    "CONFIDENTIAL": "含“机密”级内容",
    **BLOCKED,
}


def plain_marks(text):
    text = STAND_IN.sub(lambda match: "[" + MARKS.get(match.group(1), match.group(1)) + "]", text)
    return text.replace("<REMOVED>", "[已删除的密钥]")


class TrainingCheck:
    def __init__(self, state_dir, **options):
        options.setdefault("daily_limit", 100000)
        self.text = LocalText(
            state_dir,
            recipient="model_training",
            user="training",
            scope="training-check:none",
            keep_pairs=False,
            **options,
        )

    async def _records(self, records, *, keep_confidential):
        """[(line, value)] -> ([(line, checked value, changed)], [(line, reason)])."""
        try:
            # What stands under a name like "password" is taken out whatever it looks like.
            scrubbed = [(line, scrub(value)[0]) for line, value in records]
            texts = [text for _, value in scrubbed for text in json_texts(value)]
            checked = await self.text.mask_all(texts) if texts else None
            if checked is not None and checked.decision == "confirm":
                if len(records) > 1 or not keep_confidential:
                    await self.text.confirm_all(checked, False)
                    raise Denied("CONFIDENTIAL")
                await self.text.confirm_all(checked, True)
            masked = await self.text.release_all(checked, client="training") if checked else []
        except (GatewayError, Denied, ValueError, RecursionError) as error:
            if len(records) > 1:  # find out which record it is
                kept, dropped = [], []
                for record in records:
                    one = await self._records([record], keep_confidential=keep_confidential)
                    kept += one[0]
                    dropped += one[1]
                return kept, dropped
            code = getattr(error, "code", None) or str(error)
            if code == "SHIELD_BLOCKED":
                code = error.detail.get("reason", code)
            return [], [(records[0][0], code)]
        ready = {text: plain_marks(safe) for text, safe in zip(texts, masked, strict=True)}
        kept = []
        for (line, original), (_, value) in zip(records, scrubbed, strict=True):
            if isinstance(value, str):  # the record is one piece of text
                new = ready.get(value, value)
            else:
                new = rebuild(value, lambda text: ready.get(text, text))
            kept.append((line, new, plain_marks(json.dumps(new)) != json.dumps(original)))
        return kept, []

    def safe_stem(self, stem):
        """A file name for what is written: the source's name, checked like its content.
        A name that must not go out at all gives a plain one."""
        from shield.file_desk import checked_stem, name_forms

        async def checked():
            forms = name_forms(stem)
            try:
                result = await self.text.mask_all(forms)
                if result.decision == "confirm":
                    await self.text.confirm_all(result, False)
                    return ""
                masked = await self.text.release_all(result, client="training")
            except (GatewayError, Denied, OSError):
                return ""
            ready = dict(zip(forms, masked, strict=True))
            return checked_stem(stem, lambda text: ready.get(text, text))

        return asyncio.run(checked()) or "训练数据"

    def check(self, source, target, *, keep_confidential=False):
        """-> report. Reads source line by line and writes the checked records to target."""
        with (
            open(source, "rb") as lines,
            open(target, "w", encoding="utf-8", newline="\n") as out,
        ):
            return asyncio.run(self._check(lines, out, keep_confidential))

    async def _check(self, lines, out, keep_confidential):
        report = {"records": 0, "kept": 0, "changed": 0, "dropped": []}
        batch = []

        async def flush():
            kept, dropped = await self._records(batch, keep_confidential=keep_confidential)
            for _, value, changed in sorted(kept, key=lambda item: item[0]):
                out.write(json.dumps(value, ensure_ascii=False) + "\n")
                report["kept"] += 1
                report["changed"] += changed
            report["dropped"] += [{"line": line, "why": code} for line, code in dropped]
            batch.clear()

        for number, raw in enumerate(lines, 1):
            if not raw.strip():
                continue
            report["records"] += 1
            if len(raw) > LINE_LIMIT:
                report["dropped"].append({"line": number, "why": "TOO_LONG"})
                continue
            try:
                text = raw.decode("utf-8-sig" if number == 1 else "utf-8")
                batch.append((number, json.loads(text)))
            except (ValueError, UnicodeError, RecursionError):
                report["dropped"].append({"line": number, "why": "NOT_JSON"})
                continue
            if len(batch) >= BATCH:
                await flush()
        if batch:
            await flush()
        report["dropped"].sort(key=lambda item: item["line"])
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI 隐私盾：微调数据上传前的检查")
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("file", help="JSONL 文件，一行一条")
    parser.add_argument("--out", help="放到哪个文件夹（默认放在原文件旁边）")
    parser.add_argument(
        "--keep-confidential", action="store_true", help="含机密级内容的记录遮盖后保留"
    )
    args = parser.parse_args(argv)
    state = Path(args.state_dir).absolute()
    if os.name == "nt" and state.drive.lower() != "d:":
        raise SystemExit("状态目录必须在 D 盘")
    try:
        if os.name != "nt":
            sealed.seal_keys()
        source = Path(args.file).absolute()
        folder = Path(args.out) if args.out else source.parent
        folder.mkdir(parents=True, exist_ok=True)
        check = TrainingCheck(state)
        stem = check.safe_stem(source.stem)
        target = folder / (stem + ".检查后.jsonl")
        report = check.check(source, target, keep_confidential=args.keep_confidential)
        for item in report["dropped"]:
            item["why"] = REASONS.get(item["why"], item["why"])
        (folder / (stem + ".检查报告.json")).write_text(
            json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        print(
            f"共 {report['records']} 条：保留 {report['kept']} 条"
            f"（其中 {report['changed']} 条有内容被换成标记），去掉 {len(report['dropped'])} 条。"
        )
        print("检查后的文件：" + str(target))
        if report["dropped"]:
            print("去掉了哪些行、为什么，见同一文件夹里的“检查报告”。")
        return 0
    except Denied as error:
        raise SystemExit("没有完成（" + str(error) + "）") from None
    except (OSError, UnicodeError):
        raise SystemExit("文件读写出了问题") from None


if __name__ == "__main__":
    sys.exit(main())
