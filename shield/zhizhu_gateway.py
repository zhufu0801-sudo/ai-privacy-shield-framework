"""Chat Completions gateway for 知筑 (zhizhu) and similar local business apps (2026-12-21).

知筑 keeps its own cloud-model settings (address, key, the company's cloud policy). When it is
started with ZHIZHU_SHIELD_URL, every cloud Chat Completions request goes to this gateway on
127.0.0.1 instead. The gateway:

  * accepts only loopback calls carrying the local key (x-shield-key), with no browser Origin;
  * forwards only to the one upstream it was started with (x-shield-upstream must match);
  * puts every request through the kernel: e-mails, phones, credentials, the company's
    dictionary terms (internal / confidential / core) and, by default, prices and drawing
    numbers become placeholders; core terms never leave; confidential content and content
    after tool results need a person's confirmation (once per session where allowed);
  * checks the dictionary terms once more in the exact bytes that would leave;
  * records every outbound request in the egress ledger, sent or not;
  * restores placeholders in the answer and in tool-call arguments locally;
  * turns a streamed request into a buffered one and streams the checked answer back.

Identity (company, person, session) comes from x-shield-* headers set by 知筑's server, never
from the request body. Embeddings, audio and the Responses API are not served (知筑 refuses
them locally when the gateway is on).
"""

import argparse
import asyncio
import datetime
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from starlette.responses import JSONResponse, Response

from shield import sealed
from shield.budgets import DisclosureBudget, classify_disclosure
from shield.incident import EmergencyControl
from shield.kernel import Asset, Denied, Kernel, Level, PolicyPack, digest, normalize
from shield.labels import table_amounts
from shield.ledger import Ledger
from shield.preserving import (
    DOCUMENT_STRING_LIMIT,
    STRUCTURED_JSON_DESKTOP_LIMIT,
    contains_needle,
    detection_view,
    unescaped_forms,
    without_margins,
)
from shield.privacy import PLACEHOLDER, SEPARATORS, VARIANTS, company_spellings, redact

BODY_LIMIT = 1024 * 1024
RESPONSE_LIMIT = 8 * 1024 * 1024
PENDING_SECONDS = 600
MAX_TERMS = 100  # per company
MAX_NAMES = 20000  # customer and supplier names 知筑 collects by itself, per company
DICTIONARY_LIMIT = 16 * 1024 * 1024
MAX_VALUES = 20000  # different masked values in one session
MAX_CONTEXTS = 256
LEDGER_SEGMENT = 1000  # events; a new ledger file is begun after that
ALLOWED_FIELDS = frozenset(
    {
        "model",
        "messages",
        "stream",
        "stream_options",
        "temperature",
        "top_p",
        "max_tokens",
        "max_completion_tokens",
        "tools",
        "tool_choice",
        "reasoning_effort",
        "response_format",
        "stop",
        "seed",
        "parallel_tool_calls",
        "presence_penalty",
        "frequency_penalty",
        "n",
    }
)
ROLES = frozenset({"system", "user", "assistant", "tool", "developer"})
PURPOSES = frozenset({"chat", "analyze"})
LEVELS = {
    "": Level.INTERNAL,
    "内部": Level.INTERNAL,
    "internal": Level.INTERNAL,
    "机密": Level.CONFIDENTIAL,
    "機密": Level.CONFIDENTIAL,
    "confidential": Level.CONFIDENTIAL,
    "核心": Level.CORE,
    "core": Level.CORE,
}

# 2026-12-22 review: what may stand inside messages and tool definitions. The scanner reads
# text; numbers, files, pictures and sound outside text cannot be checked, so they are refused.
MESSAGE_FIELDS = {
    "system": frozenset({"role", "content", "name"}),
    "developer": frozenset({"role", "content", "name"}),
    "user": frozenset({"role", "content", "name"}),
    "tool": frozenset({"role", "content", "name", "tool_call_id"}),
    # An assistant message is sent back as the model service returned it (thinking models
    # need their own extra fields); all text in them is scanned like any other text.
    "assistant": frozenset(
        {
            "role",
            "content",
            "name",
            "tool_calls",
            "refusal",
            "reasoning",
            "reasoning_content",
            "reasoning_details",
            "extra_content",
            "thinking",
        }
    ),
}
SCHEMA_LIMIT_FIELDS = frozenset(
    "minimum maximum exclusiveMinimum exclusiveMaximum multipleOf minItems maxItems "
    "minLength maxLength minProperties maxProperties".split()
)


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _only_text(value, key=None):
    """No numbers in message content structures, except the position "index"."""
    if isinstance(value, dict):
        return all(_only_text(item, name) for name, item in value.items())
    if isinstance(value, list):
        return all(_only_text(item) for item in value)
    return not _number(value) or (key == "index" and type(value) is int and 0 <= value < 1000)


def _schema_numbers(value, key=None):
    """Limits may be any number; defaults, choices and examples only small ones."""
    if isinstance(value, dict):
        return all(_schema_numbers(item, name) for name, item in value.items())
    if isinstance(value, list):
        return all(_schema_numbers(item, key) for item in value)
    return not _number(value) or key in SCHEMA_LIMIT_FIELDS or abs(value) < 1000


def checked_message(message):
    if set(message) - MESSAGE_FIELDS[message["role"]]:
        return False
    content = message.get("content")
    if isinstance(content, list):
        if not all(
            isinstance(part, dict)
            and set(part) == {"type", "text"}
            and part["type"] == "text"
            and isinstance(part["text"], str)
            for part in content
        ):
            return False
    elif content is None:
        if message["role"] != "assistant":
            return False
    elif not isinstance(content, str):
        return False
    return _only_text(message)


def checked_tools(tools):
    return isinstance(tools, list) and all(
        isinstance(tool, dict)
        and set(tool) == {"type", "function"}
        and tool["type"] == "function"
        and isinstance(tool["function"], dict)
        and not set(tool["function"]) - {"name", "description", "parameters", "strict"}
        and _schema_numbers(tool["function"])
        for tool in tools
    )


# Business values (default on): prices and drawing numbers. Common ways of writing them only:
# a table whose heading stands apart from its figures, for example, is not recognised.
# (Of limited length, and beginning only where a run of digits begins: a long list of numbers
# would otherwise be read again from each of its digits.)
_NUMBER = r"(?<!\d)\d{1,18}(?:,\d{2,4}(?!\d)){0,8}(?:\.\d{1,12})?"
_LARGE = r"(?:百万|千万|[千万億亿])"
_COINS = (
    r"(?:円|元|日元|日圆|人民币|美元|美金|欧元|港币|台币|韩元|块钱?|圆|圓|ドル|ユーロ|JPY|CNY"
    r"|RMB|USD|EUR|HKD"
    r"|TWD|KRW|GBP|dollars|yen|yuan|euros)"
)
# The same in Chinese numerals, as on a receipt: 壹拾贰万捌仟元整, 金弐百萬円.
_NUMERALS = r"[〇零一二三四五六七八九十百千万萬亿億两兩壹贰貳叁參肆伍陆陸柒捌玖拾佰仟弐参壱]"
PRICE_MARKED = re.compile(
    # ($1, $2 are places in SQL, in a shell script, in a replacement)
    r"(?!\$[0-9](?![0-9.,]*[0-9]|\s?(?:[0-9万千百]|(?:k|m|million|billion|thousand)\b)))"
    r"[¥￥$＄€£₩]\s?-?" + _NUMBER + r"(?:\s?" + _LARGE + r"|[kKmM](?![A-Za-z0-9]))?"
    r"|" + _NUMBER + r"\s?(?:億|亿)(?:\s?" + _NUMBER + r"\s?万)?\s?" + _COINS + r"(?![A-Za-z])"
    r"|" + _NUMBER + r"\s?" + _LARGE + r"?\s?" + _COINS + r"(?![A-Za-z]|台币|器|素)"
    r"|(?<=[一每1][台套个件式本枚])[^\n0-9]{0,4}" + _NUMBER + r"\s?" + _LARGE + r"(?![人个個件台])"
    r"|(?:CHF|SEK|NOK|DKK)\s?[0-9]{1,3}(?:[ ][0-9]{3}){1,3}(?![0-9])"
    r"|(?:人民币|美元|美金|日元|JPY|CNY|RMB|USD|EUR|HKD|GBP|CHF|SEK|NOK|DKK|AUD|CAD|SGD|INR|THB"
    r"|VND|MYR|PHP)\s?" + _NUMBER + r"(?:\s?" + _LARGE + r")?(?:\s?(?:元|円|圆|圓))?"
    r"|" + _NUMERALS + r"{2,24}(?:元整?|圆整?|圓整?|円)"
    r"|(?<=之前是|原来是|原先是|以前是|现在是)\s?" + _NUMBER + r"\s?" + _LARGE + r"(?![人个個件台])"
    r"|" + _NUMBER + r"\s?" + _LARGE + r"?(?=\s?(?:含税|不含税|未税|税込|税抜))"
    # 4.35 一个, 3,980 一台, 5%引き, 12.5% loyalty discount, 折后 3952, 让到 12.1 万, 一共 8700
    r"|(?:(?<!\d)\d{1,6}\.\d{1,3}|"
    + _NUMBER
    + r"(?<=\d{3}))\s?元?\s?[一/每](?:桌|人|平|㎡|天|小时|月|年|晚|位|hour|month|day|yr|mo|台|个"
    r"|件|套|只|张|米|吨|箱|片|把|块|根|公斤|kg|pcs)"
    r"|(?<![\d.])\d{1,2}(?:\.\d{1,2})?\s?%(?:\s?(?:の?お?値引|引き|割引|オフ|(?i:off)\b)"
    r"|(?=[ ][a-z -]{0,24}(?:discount|margin|markup|bonus|commission|raise|increase)\b))"
    r"|(?<=涨了|降了|贵了|便宜|高出|低了|另批|再批)\s?"
    + _NUMBER
    + r"\s?(?:%|"
    + _LARGE
    + r"|(?<=\d{3}))"
    r"|(?:(?<=[^\n]报)|×)\s?[0-9]{1,3}(?:,[0-9]{3}){1,4}"
    r"(?:\s?=\s?[0-9]{1,3}(?:,[0-9]{3}){1,4})?"
    r"|(?<=折后|折是|让到)\s?" + _NUMBER + r"(?:\s?" + _LARGE + r")?"
    r"|(?<=一共|总共|共计)\s?"
    + _NUMBER
    + r"(?<=\d{3})(?!\s?(?:人|名|个|件|台|次|条|项|行|字|页|家|元))"
    r"|(?<=打)\s?[0-9]{1,2}(?:\.[0-9])?\s?折|(?<![0-9.])[0-9]{3,8}\s?刀(?![具片把架头頭])"
)
# What a number after one of these words says is an amount; in the second list the words also
# stand before other numbers ("合计 5 人"), so a number of things or persons is left alone.
_AMOUNT_NAMES = (
    r"単価|金額|価格|原価|单价|金额|价格|成本价?|报价|報価|見積額|見積金額|見積|仕入れ?値|卸値"
    r"|定価|売価|掛率"
    r"|(?:目录|标|挂牌|市场?|供货?|批发|零售|含税|出货|采购|结算|合同|卖|买)价"
    r"|总价|總價|售价|售價|底价|进价|出厂价|到手价|优惠价|合同额|货款|定金|订金|押金|首付款?|尾款"
    r"|消費税|增值税|采购额|毛利率?|利润率?|利益率?|粗利率?|原価率|売上高?|销售额|营业额|预算"
    r"|予算|费用|費用|手数料"
    r"|送料|運賃|运费|(?:餐|车|油|住宿|差旅|交通|过路|停车|快递|人工|材料|加工|安装|服务|维护"
    r"|模具|水|电|话"
    r"|通信|培训|咨询|设计|开模|打样|包装|仓储|保险|租|管理)费"
    r"|工资|薪资|薪酬|起薪|年终奖?|租金|月薪|年薪|年俸|底薪|时薪|給与|給料|月給|時給|日給|奖金"
    r"|賞与|手当|税込(?:合計|価格"
    r"|金額)?|税抜(?:合計|価格|金額)?"
)
_SUM_NAMES = (
    r"合计|合計|小计|小計|总计|總計|総計|总额|總額|総額|折扣|値引き?"
    r"|高铁|机票|住宿|酒店|打车|现金|微信|支付宝|刷卡|医保|优惠"
)
_THINGS = (
    r"(?!\s?(?:人|名|个|個|件|台|枚|本|次|回|日|天|月|年|页|頁|種|种|条|項|项|つ|社|家|箱|点|行"
    r"|列|分|小时|時間|kg|mm|m\b))"
)
_WIDE = r"(?:[ ]{0,40}|\s{0,8})"  # in a text set in columns the sum stands far from its name
_UNIT = (
    r"(?:\s?(?:" + _LARGE + r"(?:\s?[0-9]{1,8}(?:\s?(?:百万|千万|[千万]))?)?|[kK](?![A-Za-z0-9])"
    r"|[%％折割]))?"
)
PRICE_LABELLED = re.compile(
    r"(?i)(?:(?:" + _AMOUNT_NAMES + r")"
    r"(?:[（(][^（）()\n]{0,12}[)）])?[\"'】\]]?" + _WIDE + r"(?:[:：=]|は|为|是|約|约|大概在?|大约"
    r"|目前|现在|差不多|不超过?|控制在|由|从|[另再]批|只有|仅有?|达到?|每[年月人天件台]|一年"
    r"|一个月|高达"
    r"|不到|超过|接近|还?剩下?|定[为在]|提到"
    r"|改成|[涨降][到至]){0,2}"
    r"|(?:unit[_ ]?price|unitprice|credit[_ ]?limit|declared[_ ]?value|price|amount|cost"
    r"|total(?!_?(?:tokens?|counts?|pages?|items?|rows?|lines?))|salary|budget|discount|fee"
    r"|(?:gross|net|profit|operating)[_ ]?margin(?:[ ][A-Za-z]{2,6}){0,2}|margin(?=[^\n]{0,8}%)"
    r"|revenue|profit)"
    r"(?:_[a-z]{2,8})?(?:[ ]?[(][A-Za-z%]{1,6}[)])?"
    r"(?:[\"'】\]]\s{0,8}[:：=]?|\s{0,8}[:：=]|\s(?:is|was|of)\s|\s))"
    + _WIDE
    + r"[\"']?(?:人民币|约|約)?(?:[¥￥$＄€£₩]\s?)?(?P<value>-?"
    + _NUMBER
    + _UNIT
    + r"(?:\s?(?:[-~→]|[调涨降提加]?到)\s?"
    + _NUMBER
    + _UNIT
    + ")?"
    + r")(?!\s?(?:tokens?|字|[KMG]i?B|m?s\b|秒))(?![0-9]|px|r?em\b|pt\b|v[hw]\b)"
)
PRICE_SUM = re.compile(
    r"(?:"
    + _SUM_NAMES
    + r")(?:[（(][^（）()\n]{0,12}[)）])?"
    + _WIDE
    + r"(?:[:：=]|は|为|是)?"
    + _WIDE
    + r"(?:[¥￥$＄€£₩]\s?)?(?P<value>-?"
    + _NUMBER
    + _UNIT
    + r")(?![0-9.,])"
    + _THINGS
)
# The figures at the ends of the lines of a quotation or an invoice, set in columns.
A_BILL = re.compile(
    r"(?i)\bVAT\b|subtotal|amount due|balance due|合计|合計|小计|小計|总计|總計|総計|消費税"
    r"|增值税|請求金額|見積金額|報價|报价单|invoice"
    r"|quotation"
)
IN_COLUMNS = re.compile(
    r"(?:[ ]{2,}|\t)[¥￥$＄€£₩]?(?P<value>-?[0-9]{1,3}(?:,[0-9]{3}){1,4}(?:\.[0-9]{1,2})?"
    r"|-?[0-9]{1,6}\.[0-9]{2})"
    r"(?=[ \t\n]|\Z)"
)
DRAWING_CODE = re.compile(
    r"(?<![A-Za-z0-9_])(?:DWG|DW|ZU)-[A-Z0-9]{2,}(?:-[A-Z0-9]{2,})+(?![A-Za-z0-9_])"
)
DRAWING_LABELLED = re.compile(
    r"(?i)(?:(?:図番|図面番号|图号|图纸编号|圖號)[\"'】\]]?\s{0,8}[:：=]?"
    r"|drawing[_ ]?(?:number|nos?|code)?(?:[\"'】\]]\s{0,8}[:：=]?|\s{0,8}[:：=]))"
    r"\s{0,8}[\"']?(?P<value>[A-Za-z0-9][A-Za-z0-9\-_./]{1,40})"
)


_FIRST_NAMES = re.compile(
    r"(?i)(?:単価|金額|価格|原価|单价|金额|价格|成本|报价|報価|見積額|見積金額|見積|仕入値"
    r"|unit[_ ]?price|unitprice|price|amount|cost|total)(?![a-z])"
)


def _an_amount(match):
    """A number after a word that also stands before other numbers ("预算 20", "margin: 8")
    counts from three digits on, or with a unit."""
    value = match["value"]
    if not re.search(r"\d", value):
        return False
    return bool(
        _FIRST_NAMES.match(match.group())
        or len(re.findall(r"\d", value)) >= 3
        or re.search(r"[%％折割百千万億亿.kK]", value)
    )


def business_detector(mask_prices=True, mask_drawings=True):
    def detect(text):
        spans = []
        if mask_prices:
            spans += [(m.start(), m.end(), 2, "PRICE") for m in PRICE_MARKED.finditer(text)]
            spans += [(start, end, 2, "PRICE") for start, end in table_amounts(text)]
            if A_BILL.search(text):
                spans += [(*m.span("value"), 2, "PRICE") for m in IN_COLUMNS.finditer(text)]
            spans += [
                (*m.span("value"), 2, "PRICE")
                for m in (*PRICE_LABELLED.finditer(text), *PRICE_SUM.finditer(text))
                if _an_amount(m)
            ]
        if mask_drawings:
            spans += [(m.start(), m.end(), 2, "DRAWING") for m in DRAWING_CODE.finditer(text)]
            spans += [(*m.span("value"), 2, "DRAWING") for m in DRAWING_LABELLED.finditer(text)]
        return spans

    return detect


def parse_terms(items):
    """[{"text", "level"}] or "level: text" lines -> [(text, Level)]; at most 100."""
    terms = []
    for item in items:
        if isinstance(item, str):
            text, level = item, ""
            match = re.match(r"^\s*(机密|機密|核心|confidential|core)\s*[:：]\s*(.+)$", item, re.I)
            if match:
                level, text = match.group(1).lower(), match.group(2)
        elif isinstance(item, dict):
            text, level = item.get("text"), str(item.get("level", "")).lower()
        else:
            raise Denied("DICTIONARY_INVALID")
        if not isinstance(text, str) or level not in LEVELS:
            raise Denied("DICTIONARY_INVALID")
        text = text.strip()
        if not 2 <= len(text) <= 4096:
            raise Denied("DICTIONARY_INVALID")
        # Written twice (also in other letter case), the stricter of the two levels counts.
        same = [n for n, (t, _) in enumerate(terms) if t.casefold() == text.casefold()]
        if any(terms[n][1] >= LEVELS[level] for n in same):
            continue
        for n in reversed(same):
            del terms[n]
        terms.append((text, LEVELS[level]))
    if len(terms) > MAX_TERMS:
        raise Denied("DICTIONARY_TOO_LARGE")
    return terms


def needles(terms):
    """Dictionary terms looked for once more in the outgoing bytes, behind any escapes."""
    return [
        (form.lower() if form.isascii() else form).encode()
        for term, _ in terms
        if not (term.isascii() and len(term) < 6)
        # Second form: as it stands inside JSON when it holds quotes or backslashes.
        for form in {term, json.dumps(term, ensure_ascii=False)[1:-1]}
    ]


def dictionary_asset(project, number, text, level):
    # The leading letter keeps a term that merely starts like JSON or "base64=" plain text.
    try:
        plain = normalize("x" + text)[1:].strip()
    except Denied:
        plain = ""
    if len(plain) < 2:
        raise GatewayError(400, "DICTIONARY_TERM_UNSUPPORTED", number=number)
    return Asset(project, f"dict-{number}", plain, level, "zhizhu-dictionary")


def checked_names(items):
    """(names, skipped): names as they are looked for, normalised like the text, longest
    first, no repeats. A value that cannot be used is left out and counted: one odd cell in
    a table must not stop the company's work."""
    if not isinstance(items, list):
        raise GatewayError(400, "DICTIONARY_INVALID")
    if len(items) > MAX_NAMES:
        raise GatewayError(400, "DICTIONARY_TOO_LARGE")
    names, skipped = set(), 0
    for item in items:
        try:
            if not isinstance(item, str) or len(item) > 200:
                raise ValueError
            plain = normalize("x" + item)[1:].strip()
        except (Denied, ValueError):
            skipped += 1
            continue
        # Two or three plain letters occur in ordinary words and codes; "NEC" does not.
        if len(plain) >= (4 if plain.isascii() else 2) or re.fullmatch("[A-Z]{3}", plain):
            names.add(plain)
    return sorted(names, key=lambda name: (-len(name), name)), skipped


def _fold(char):
    """One character as it is compared: the same for names and for text, so that what is
    found is what was looked for (lower case that changes the length is left alone)."""
    low = char.translate(VARIANTS).lower()
    return low if len(low) == 1 else char


class NameIndex:
    """The company's names, found by their first two characters: thousands of names cost
    little more than a few. Spaces and hyphens inside a name do not matter."""

    def __init__(self, names):
        self.starts, self.exact = {}, {}
        for name in names:
            folded = "".join(_fold(char) for char in SEPARATORS.sub("", name))
            if len(folded) >= 2:
                self.starts.setdefault(folded[:2], []).append((folded, name))
            if not name.isascii():
                self.exact.setdefault(name[:2], []).append(name)

    def __call__(self, text):
        folded, offsets = [], []
        for number, char in enumerate(text):
            if not SEPARATORS.fullmatch(char):
                folded.append(_fold(char))
                offsets.append(number)
        joined, spans = "".join(folded), []
        for start in {joined[i : i + 2] for i in range(len(joined) - 1)} & self.starts.keys():
            for low, name in self.starts[start]:
                at = joined.find(low)
                while at >= 0:
                    first, last = offsets[at], offsets[at + len(low) - 1] + 1
                    if self._fits(text, first, last, low, name):
                        spans.append((first, last, 1, "PARTY"))
                    at = joined.find(low, at + 1)
        return spans

    @staticmethod
    def _fits(text, first, last, low, name):
        found = text[first:last]
        if len(low) < 4 and len(found) != len(low):
            return False  # "中山 田村" is not the short name "山田"
        if not name.isascii():
            return True
        if len(name) == 3 and found != name:
            return False
        before, after = text[first - 1 : first] if first else "", text[last : last + 1]
        if len(low) > 3 and before.isdigit() and not low[0].isdigit():
            before = ""  # "2027Acme"; a shorter name may be a piece of a code
        if len(low) > 3 and after.isdigit() and not low[-1].isdigit():
            after = ""
        if len(low) > 3 and before.islower() and text[first].isupper():
            before = ""  # QuoteSampleSeiki
        if len(low) > 3 and text[last - 1].islower() and after.isupper():
            after = ""
        return not re.search(r"[A-Za-z0-9]", before + after)

    def left_in(self, payload):
        """True when a name (not in plain letters) stands in the outgoing bytes as it is."""
        for form in unescaped_forms(payload.decode("utf-8", errors="replace")):
            starts = {form[i : i + 2] for i in range(len(form) - 1)} & self.exact.keys()
            if any(name in form for start in starts for name in self.exact[start]):
                return True
        return False


# Where a request holds protocol words rather than anybody's text: a customer called "User" or
# "DeepSeek" must not change these. Places are named in full: a field merely called "id"
# somewhere else (in what a model returned, for example) is text like any other.
_CALL_WORDS = (("id",), ("type",), ("function", "name"))
_SCHEMA_WORDS = frozenset({"type", "format", "required", "$ref"})


def _schema_word(path):
    return next((part for part in reversed(path) if isinstance(part, str)), "") in _SCHEMA_WORDS


def protocol_word(path, text, tool_names):
    top, rest = path[0], path[2:]
    if top in {"model", "reasoning_effort"}:
        return True
    if top == "tool_choice":
        return path[1:] in ((), ("type",), ("function", "name"))
    if top == "response_format":
        return path[1:] == ("type",) or (path[1:2] == ("json_schema",) and _schema_word(path))
    if top == "messages" and rest:
        if rest in (("role",), ("tool_call_id",)):
            return True
        if rest == ("name",):
            return text in tool_names
        if rest[0] == "tool_calls":
            return rest[2:] in _CALL_WORDS
        return rest[0] == "content" and rest[2:] == ("type",)
    if top == "tools" and rest:
        if rest in (("type",), ("function", "name")):
            return True
        return rest[:2] == ("function", "parameters") and _schema_word(rest)
    return False


def names_in_request(find, tool_names):
    """The name detector for the text parts of a Chat Completions request only."""

    def detect(path, text):
        if protocol_word(path, text, tool_names):
            return []
        spans = find(text)
        if path == ("messages", 0, "content") and text.endswith(STAND_IN_NOTE):
            limit = len(text) - len(STAND_IN_NOTE)
            spans = [span for span in spans if span[1] <= limit]
        return spans

    return detect


# Without this a model takes a stand-in for blacked-out text and says it cannot help
# (seen with DeepSeek on 2026-12-22). The text itself must not hold the marker's opening.
STAND_IN_NOTE = (
    "[Privacy gateway] Names, prices and other private values in this conversation are written as "
    "stand-ins: codes in angle brackets that begin with PS. Each stand-in is one real value. The "
    "same number means the same thing; an ending such as v2 is another spelling of it. Treat a "
    "stand-in as the value itself. Copy it unchanged into tool arguments (the tools receive the "
    "real value) and into your answer (the reader sees the real value). Do not say that a value "
    "is masked, hidden or unknown, and do not guess, translate or shorten a stand-in, "
    "or write several as a range (list each one). You cannot "
    "calculate with a stand-in for a number: use figures the tools have calculated."
)


def with_note(messages):
    first = messages[0]
    if first["role"] == "system" and isinstance(first.get("content"), str):
        return [{**first, "content": first["content"] + "\n\n" + STAND_IN_NOTE}, *messages[1:]]
    return [{"role": "system", "content": STAND_IN_NOTE}, *messages]


class LiveEmergency(EmergencyControl):
    def check(self, actor, recipient):
        fresh = EmergencyControl(self.path)
        self.stops, self.unreadable = fresh.stops, fresh.unreadable
        super().check(actor, recipient)


class GatewayError(Exception):
    def __init__(self, status, code, **detail):
        super().__init__(code)
        self.status, self.code, self.detail = status, code, detail


# A real value is never put into an address: opening it would hand the value to that site.
# An address runs to the next space, double quote or closing CJK mark; the whole target of a
# Markdown link or picture counts. Only an internal host standing as the host is shown, since
# opening such an address goes to that host itself.
_ADDRESS_PART = r"(?:<PS:[^<>\s]*>|[^\s<>\"。、」』】])*"
ADDRESS = re.compile(
    r"(?i)\]\([^)\n]*\)?"
    r"|(?:\b[a-z][a-z0-9+.-]{0,15}:|(?<![:/\w]))//"
    + _ADDRESS_PART
    + r"|\b(?:www\.|mailto:)"
    + _ADDRESS_PART
)
ADDRESS_HOST = re.compile(
    r"(//)(<PS:[a-f0-9]{8}:(?:HOST|IP):[0-9]+(?:v[0-9]+)?>)(?=(?::\d{1,5})?(?:[/?#)]|$))"
)
REMOVED_TEXT = "[已移除的凭据]"
HIDDEN_TEXT = "[已遮盖]"


class Restorer:
    """Placeholders back to real values; ``used`` tells whether any real value went in."""

    def __init__(self, mapping):
        self.mapping, self.used = mapping, False

    def _plain(self, text):
        restored = self.mapping.restore(text)
        self.used = self.used or restored != text
        return restored

    def text(self, text):
        parts, cursor = [], 0
        for match in ADDRESS.finditer(text):
            parts.append(self._plain(text[cursor : match.start()]))
            parts.append(
                ADDRESS_HOST.sub(lambda m: m[1] + self._plain(m[2]), match.group(), count=1)
            )
            cursor = match.end()
        parts.append(self._plain(text[cursor:]))
        # A marker left in the answer would make the next request with this history unsendable.
        return PLACEHOLDER.sub(
            lambda m: REMOVED_TEXT if m.group() == "<REMOVED>" else HIDDEN_TEXT, "".join(parts)
        )

    def value(self, value):
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, dict):
            return {key: self.value(item) for key, item in value.items()}
        return value


def valid_completion(data):
    choices = data.get("choices")
    if not isinstance(choices, list):
        return False
    for choice in choices:
        message = choice.get("message") if isinstance(choice, dict) else None
        if not isinstance(message, dict):
            return False
        calls = message.get("tool_calls")
        if calls is not None and not (
            isinstance(calls, list)
            and all(isinstance(c, dict) and isinstance(c.get("function"), dict) for c in calls)
        ):
            return False
    return True


def restore_completion(data, mapping):
    """Placeholders back to real values in what 知筑 shows or runs locally.

    Returns the ids of the tool calls that now hold real values: 知筑 must not hand those
    to a tool that reaches outside the company.
    """
    restored = []
    for choice in data["choices"]:
        message = choice["message"]
        for field in set(message) - {"role", "tool_calls"}:
            message[field] = Restorer(mapping).value(message[field])
        for call in message.get("tool_calls") or []:
            function = call["function"]
            arguments = function.get("arguments")
            if isinstance(arguments, str):
                restorer = Restorer(mapping)
                try:
                    function["arguments"] = json.dumps(
                        restorer.value(json.loads(arguments)), ensure_ascii=False
                    )
                except ValueError:
                    function["arguments"] = restorer.text(arguments)
                if restorer.used:
                    restored.append(call.get("id"))
    return restored


def as_stream(data):
    """A checked, complete answer as Chat Completions SSE."""
    base = {k: data.get(k) for k in ("id", "object", "created", "model") if k in data}
    base["object"] = "chat.completion.chunk"
    events = []
    for choice in data.get("choices") or []:
        message = choice.get("message") or {}
        delta = {"role": "assistant"}
        if message.get("reasoning_content"):
            delta["reasoning_content"] = message["reasoning_content"]
        if message.get("content"):
            delta["content"] = message["content"]
        if message.get("tool_calls"):
            delta["tool_calls"] = [
                {**call, "index": index} for index, call in enumerate(message["tool_calls"])
            ]
        events.append({**base, "choices": [{"index": choice.get("index", 0), "delta": delta}]})
        events.append(
            {
                **base,
                "choices": [
                    {
                        "index": choice.get("index", 0),
                        "delta": {},
                        "finish_reason": choice.get("finish_reason") or "stop",
                    }
                ],
                **({"usage": data["usage"]} if "usage" in data else {}),
                **({"shield": data["shield"]} if "shield" in data else {}),
            }
        )
    text = "".join("data: " + json.dumps(e, ensure_ascii=False) + "\n\n" for e in events)
    return (text + "data: [DONE]\n\n").encode()


class ZhizhuGateway:
    def __init__(
        self,
        state_dir,
        *,
        upstream,
        local_key,
        recipient="cloud_model",
        transport=None,
        daily_limit=2000,
        clock=time.monotonic,
        today=datetime.date.today,
        annotate=True,
    ):
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9._/-]*)?", upstream):
            raise Denied("UPSTREAM_MUST_BE_HTTPS")
        if len(local_key) < 32:
            raise Denied("LOCAL_KEY_TOO_SHORT")
        self.state_dir = Path(state_dir)
        self.upstream = upstream.rstrip("/")
        self.local_key = local_key
        self.recipient = recipient
        self.kernel = Kernel(
            {},
            {recipient: False},
            clock=clock,
            policy=PolicyPack(ttl=PENDING_SECONDS),
            context_ttl=8 * 3600,
            emergency=LiveEmergency(self.state_dir / "emergency.json"),
        )
        self.kernel.mapping_capacity = MAX_VALUES
        self.clock, self.today = clock, today
        self.daily_limit = daily_limit
        self.annotate = annotate  # 知筑 reads "shield" in the answer; other clients get none
        self.count_day, self.count, self.company_counts = self._load_count()
        self.ledgers, self.settings, self.pending = {}, {}, {}
        self.closed = {}  # project -> delivery counts of its full ledger files
        self.busy = {}  # context id -> requests waiting for the model service
        self.untrusted = {}  # digests of sessions forgotten while marked untrusted
        self.egress = {}  # project -> counts since the start
        self.stopped = self._load_stopped()
        self.lock = asyncio.Lock()
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(180.0, connect=15.0), follow_redirects=False, transport=transport
        )

    # identity -------------------------------------------------------------------------
    @staticmethod
    def identity(headers):
        tenant, user = headers.get("x-shield-tenant", ""), headers.get("x-shield-user", "")
        session = headers.get("x-shield-session", "") or "default"
        if not tenant or not user or max(map(len, (tenant, user, session))) > 200:
            raise GatewayError(400, "SHIELD_IDENTITY_REQUIRED")
        return tenant, user, session, "t" + digest("zhizhu\0" + tenant)[:24]

    def project(self, headers):
        """The company alone: settings, the stop switch and counts take no session's place."""
        return self.identity(headers)[3]

    def _egress(self, project, kind):
        counts = self.egress.setdefault(
            project, {"sent": 0, "blocked": 0, "confirm": 0, "final_check": 0}
        )
        if kind:
            counts[kind] += 1
        return counts

    def context(self, headers):
        tenant, user, session, project = self.identity(headers)
        actor = "u" + digest(tenant + "\0" + user)[:24]
        authority = self.kernel.authority
        authority.grants[actor] = frozenset({project})
        authority.roles.setdefault(actor, {"member"})
        authority.organizations.setdefault(actor, "local")
        name = "s" + digest(session)[:24]
        key = actor, project, name
        self._make_room(key)
        context = self.kernel.context(actor, project, name)
        if key not in self.kernel.session_risks and digest(repr(key)) in self.untrusted:
            self.kernel.note_untrusted(context)
        return context

    def _make_room(self, key):
        """The longest idle session makes way for a new one (its confirmation is forgotten:
        it is asked again). Risk marks of the oldest sessions no longer held go too; that a
        session was untrusted is remembered."""
        kernel = self.kernel
        if key not in kernel.context_index and len(kernel.contexts) >= MAX_CONTEXTS:
            waiting = {context_id for context_id, _ in self.pending} | set(self.busy)
            idle = [item for item in kernel.context_deadlines.items() if item[0] not in waiting]
            if idle:
                kernel._retire_context(min(idle, key=lambda item: item[1])[0])
        if len(kernel.session_risks) >= 900:
            for old in list(kernel.session_risks):
                if len(kernel.session_risks) < 800:
                    break
                if old not in kernel.context_index and old != key:
                    if kernel.session_risks.pop(old)[1]:
                        self.untrusted[digest(repr(old))] = True
            while len(self.untrusted) > 50000:
                self.untrusted.pop(next(iter(self.untrusted)))

    def _segment(self, project, number):
        base = self.state_dir / "ledger"
        return base if number == 1 else base / f"part-{number:04d}"

    def _open_ledger(self, project):
        """Every file must be there and follow the one before it (a sealed link)."""
        parts = [
            int(path.name[5:])
            for path in (self.state_dir / "ledger").glob("part-[0-9][0-9][0-9][0-9]")
            if Ledger.exists(path, project)
        ]
        last = max(parts, default=1)
        closed = dict.fromkeys(("not_sent", "possibly_sent", "responded"), 0)
        if last > 1 and not all(
            Ledger.exists(self._segment(project, number), project) for number in range(1, last)
        ):
            raise Denied("LEDGER_SEGMENT_MISSING")
        for number in range(1, last):
            earlier = Ledger(self._segment(project, number), project)
            self._add_counts(closed, earlier)
            link = self._segment(project, number + 1) / (digest(project)[:24] + ".link")
            if sealed.load(link, "zhizhu-ledger-link:" + project) != self._link(number, earlier):
                raise Denied("LEDGER_SEGMENT_CHANGED")
        self.closed[project] = closed
        return last, Ledger(self._segment(project, last), project, create=last == 1)

    @staticmethod
    def _link(number, ledger):
        events = ledger.events()
        return {"after": number, "count": len(events), "head": events[-1]["hash"]}

    @staticmethod
    def _add_counts(counts, ledger):
        for record in ledger.records():
            counts[record["delivery"]] += 1

    def ledger(self, project):
        """The company's current ledger file. A full one is kept as it is and a new one begun:
        each file is its own sealed hash chain, linked to the one before."""
        if project not in self.ledgers:
            self.ledgers[project] = self._open_ledger(project)
        number, current = self.ledgers[project]
        waiting = any(
            held and held.project == project for held in map(self.kernel.contexts.get, self.busy)
        )
        if len(current.events()) >= LEDGER_SEGMENT and not waiting:
            folder = self._segment(project, number + 1)
            folder.mkdir(parents=True, exist_ok=True)
            sealed.save(
                folder / (digest(project)[:24] + ".link"),
                self._link(number, current),
                "zhizhu-ledger-link:" + project,
            )
            self._add_counts(self.closed[project], current)
            number, current = number + 1, Ledger(folder, project, create=True)
            self.ledgers[project] = number, current
        return current

    def _load_count(self):
        path = self.state_dir / "daily-count.json"
        if not path.exists():
            return None, 0, {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            day, count = datetime.date.fromisoformat(data["day"]), data["count"]
            companies = dict(data.get("companies", {}))
        except (OSError, ValueError, KeyError, TypeError):
            raise Denied("DAILY_COUNT_UNREADABLE") from None
        if any(type(value) is not int or value < 0 for value in (count, *companies.values())):
            raise Denied("DAILY_COUNT_UNREADABLE")
        return day, count, companies

    # stop switch ------------------------------------------------------------------------
    def _load_stopped(self):
        path = self.state_dir / "stopped-companies.json"
        if not path.exists():
            return set()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise Denied("STOP_STATE_UNREADABLE") from None
        if not isinstance(data, list) or not all(isinstance(item, str) for item in data):
            raise Denied("STOP_STATE_UNREADABLE")
        return set(data)

    async def set_stop(self, headers, body):
        """The company's administrator stops, or allows again, everything it sends."""
        if not isinstance(body, dict) or not isinstance(body.get("stopped"), bool):
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        async with self.lock:
            project = self.project(headers)
            stopped = self.stopped | {project} if body["stopped"] else self.stopped - {project}
            self.stopped = stopped  # at once, whatever the disk says
            if body["stopped"]:
                # What was waiting or already confirmed does not go out later by itself.
                mine = {c.id for c in self.kernel.contexts.values() if c.project == project}
                for key in [key for key in self.pending if key[0] in mine]:
                    self._forget(self.pending.pop(key)["intent"])
                for key in [key for key in self.kernel.session_grants if key[1] == project]:
                    self.kernel.session_grants.pop(key)
            path = self.state_dir / "stopped-companies.json"
            part = path.with_suffix(".tmp")
            try:
                part.write_text(json.dumps(sorted(stopped)), encoding="utf-8")
                os.replace(part, path)
            except OSError:
                # In force now, but a restarted gateway would not know.
                return {"ok": True, "stopped": body["stopped"], "saved": False}
        return {"ok": True, "stopped": body["stopped"]}

    def recent(self, headers, limit=100):
        """The latest operations of the company's ledger: when, how, how much; no content."""
        project = self.project(headers)
        ledger = self.ledger(project)
        records = ledger.records()
        number = self.ledgers[project][0]
        while len(records) < limit and number > 1:
            number -= 1
            records = Ledger(self._segment(project, number), project).records() + records
        levels = {int(level): level.name.lower() for level in Level}
        return {
            "records": [
                {
                    "time": record["time"],
                    "delivery": record["delivery"],
                    "level": levels[record["classification"]],
                    "terms": len(record["items"]),
                    "confirmed": record["authorization"] == "confirmed",
                    "session": record["session"][:8],
                    "actor": record["actor"][:8],
                    "digest": record["payload_hash"][:12],
                }
                for record in sorted(records, key=lambda r: r["time"], reverse=True)[:limit]
            ]
        }

    def _forget(self, intent):
        """A finished operation frees its place; its id cannot be used again."""
        for held in (self.kernel.approved, self.kernel.used):
            held.discard(intent.id)
        self.kernel.intents.pop(intent.id, None)

    # dictionary -------------------------------------------------------------------------
    def set_dictionary(self, headers, body):
        project = self.project(headers)
        if not isinstance(body, dict) or not isinstance(body.get("terms", []), list):
            raise GatewayError(400, "DICTIONARY_INVALID")
        revision = body.get("revision")
        if not isinstance(revision, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", revision):
            raise GatewayError(400, "DICTIONARY_INVALID")
        try:
            terms = parse_terms(body.get("terms", []))
        except Denied as error:
            raise GatewayError(400, str(error)) from None
        assets = self.kernel.assets
        names, skipped = checked_names(body.get("names", []))
        # Every term is checked first; then the company's dictionary is replaced in one step.
        mine = [
            dictionary_asset(project, number, text, level)
            for number, (text, level) in enumerate(terms, 1)
        ]
        items = {key: item for key, item in assets.items.items() if key[0] != project}
        items.update({(project, asset.id): asset for asset in mine})
        assets.items = items
        assets.revision += 1
        if self.settings.get(project, {}).get("unattended") and (
            body.get("unattendedAfterRedaction") is not True
        ):
            # Switched off: grants given to scheduled work end now (people are asked again).
            for key in [k for k in self.kernel.session_grants if k[1] == project]:
                self.kernel.session_grants.pop(key)
        self.settings[project] = {
            "revision": revision,
            "terms": terms,
            "needles": needles(terms),
            "names": len(names),
            "skipped": skipped,
            "find_names": NameIndex(names),
            "company": company_spellings(names),
            "mask_prices": body.get("maskPrices", True) is not False,
            "mask_drawings": body.get("maskDrawings", True) is not False,
            "unattended": body.get("unattendedAfterRedaction") is True,
        }
        return {"ok": True, "terms": len(terms), "names": len(names), "skipped": skipped}

    def _settings(self, context, headers):
        current = self.settings.get(context.project)
        if not current or headers.get("x-shield-dictionary", "") != current["revision"]:
            raise GatewayError(409, "SHIELD_DICTIONARY_STALE")
        return current

    def spans_of(self, headers, text):
        """[(start, end, kind)] of the dictionary's entries, names and personal data in a
        text, for comparing only: nothing is masked, recorded or handed out. (A caller that
        holds stand-ins aside looks with it whether one of them stood inside something.)"""
        settings = self._settings(self.context(headers), headers)
        project, spans = self.project(headers), []
        view = without_margins(detection_view(text))
        found = [
            (start, end, "TERM")
            for _, _, start, end in self.kernel.assets.matches(project, view.text)
        ]
        found += [(start, end, kind) for start, end, _, kind in settings["find_names"](view.text)]
        inner = []
        redact(view.text, output=True, _spans=inner, _limit=DOCUMENT_STRING_LIMIT)
        found += [(start, end, kind) for start, end, _, kind in inner]
        for start, end, kind in found:
            spans.append((*view.original_span(start, end), kind))
        return spans

    # requests ---------------------------------------------------------------------------
    def _check_upstream(self, headers):
        """The address 知筑 is set to must be the one this gateway forwards to (with or
        without a trailing /v1). Returns the base the request is forwarded to."""
        claimed = headers.get("x-shield-upstream", "").rstrip("/")
        root = self.upstream[:-3] if self.upstream.endswith("/v1") else self.upstream
        if claimed not in {root, root + "/v1"}:
            raise GatewayError(409, "SHIELD_UPSTREAM_MISMATCH", expected=self.upstream)
        return claimed

    def _count(self, project):
        day = self.today()
        if day != self.count_day:
            self.count_day, self.count, self.company_counts = day, 0, {}
        # Another program may count in the same folder (a command run beside the service):
        # what is on disk counts too.
        try:
            on_disk = self._load_count()
        except Denied:
            on_disk = (None, 0, {})  # being written this moment: what is known here counts
        if on_disk[0] == day and on_disk[1] > self.count:
            self.count, self.company_counts = on_disk[1], on_disk[2]
        if self.count >= self.daily_limit:
            raise GatewayError(429, "SHIELD_DAILY_LIMIT")
        self.count += 1
        self.company_counts[project] = self.company_counts.get(project, 0) + 1
        path = self.state_dir / "daily-count.json"
        part = path.with_suffix(".tmp")
        data = {"day": day.isoformat(), "count": self.count, "companies": self.company_counts}
        part.write_text(json.dumps(data), encoding="utf-8")
        os.replace(part, path)

    @staticmethod
    def _parse(raw):
        if len(raw) > BODY_LIMIT:
            raise GatewayError(413, "SHIELD_BODY_LIMIT")

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError
                result[key] = value
            return result

        try:
            body = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=unique)
            json.dumps(body, ensure_ascii=False).encode()  # refuses half characters
        except (UnicodeError, ValueError):
            raise GatewayError(400, "SHIELD_INVALID_JSON") from None
        if not isinstance(body, dict) or set(body) - ALLOWED_FIELDS:
            raise GatewayError(400, "SHIELD_UNSUPPORTED_FIELD")
        messages = body.get("messages")
        if (
            not isinstance(body.get("model"), str)
            or not isinstance(messages, list)
            or not 1 <= len(messages) <= 500
            or any(not isinstance(m, dict) or m.get("role") not in ROLES for m in messages)
        ):
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        if not all(checked_message(m) for m in messages) or not checked_tools(
            body.get("tools", [])
        ):
            raise GatewayError(400, "SHIELD_UNSUPPORTED_CONTENT")
        if not _schema_numbers(body.get("response_format")):
            raise GatewayError(400, "SHIELD_UNSUPPORTED_CONTENT")
        return body

    async def chat(self, headers, raw):
        base = self._check_upstream(headers)
        authorization = headers.get("authorization", "")
        if not authorization.startswith("Bearer ") or len(authorization) > 4096:
            raise GatewayError(400, "SHIELD_UPSTREAM_KEY_REQUIRED")
        body = self._parse(raw)
        purpose = headers.get("x-shield-purpose", "chat")
        if purpose not in PURPOSES:
            raise GatewayError(400, "SHIELD_PURPOSE_UNSUPPORTED")
        unattended = headers.get("x-shield-unattended") == "1"
        stream = body.get("stream") is True
        outgoing = {k: v for k, v in body.items() if k not in {"stream", "stream_options"}}
        outgoing["stream"] = False
        outgoing["messages"] = with_note(body["messages"])
        canonical = json.dumps(outgoing, ensure_ascii=False, separators=(",", ":"))
        async with self.lock:
            context = self.context(headers)
            if context.project in self.stopped:
                raise GatewayError(403, "SHIELD_BLOCKED", reason="COMPANY_STOPPED")
            settings = self._settings(context, headers)
            key = context.id, digest(canonical)
            self._expire()
            waiting, agreed = self.pending.get(key), None
            if waiting and waiting["revision"] != settings["revision"]:
                # Masking or dictionary settings changed since: check again, and ask again
                # unless exactly the same text would leave (a new customer elsewhere).
                self._forget(self.pending.pop(key)["intent"])
                agreed = waiting["intent"] if waiting["approved"] else None
                waiting = None
            confirmed = bool(waiting and waiting["approved"])
            if confirmed:
                intent = self.pending.pop(key)["intent"]
            elif waiting:
                raise GatewayError(409, "SHIELD_CONFIRM_REQUIRED", **waiting["notice"])
            else:
                intent = self._prepare(context, canonical, body, settings, purpose, unattended)
                if agreed and intent.decision == "confirm" and self._same(agreed, intent):
                    self._record(context, intent, "not_sent")
                    self.kernel.confirm(context, intent.id, True)
                    confirmed = True
                if not confirmed and intent.decision not in {"allow", "redact"}:
                    self._record(context, intent, "not_sent")
                    if intent.decision == "confirm":
                        self._egress(context.project, "confirm")
                        notice = self._notice(intent)
                        self.pending[key] = {
                            "intent": intent,
                            "approved": False,
                            "notice": notice,
                            "revision": settings["revision"],
                            "expires": self.clock() + PENDING_SECONDS,
                        }
                        raise GatewayError(409, "SHIELD_CONFIRM_REQUIRED", **notice)
                    self._egress(context.project, "blocked")
                    self._forget(intent)
                    raise GatewayError(
                        403,
                        "SHIELD_BLOCKED",
                        reason=intent.reason,
                        level=intent.level.name.lower(),
                    )
            payload = intent.text.encode()
            if contains_needle(payload, settings["needles"]) or settings["find_names"].left_in(
                payload
            ):
                self._egress(context.project, "final_check")
                if not confirmed:
                    self._record(context, intent, "not_sent")
                self._forget(intent)
                raise GatewayError(403, "SHIELD_BLOCKED", reason="EGRESS_DICTIONARY_TERM")
            self._count(context.project)
            disclosure = classify_disclosure(intent)
            ledger = self.ledger(context.project)
            guard = DisclosureBudget(ledger).guard(intent, disclosure, confirmed)
            if confirmed:
                # Already recorded as not sent while it waited for the person.
                guard(ledger.events())
            else:
                ledger.record(
                    context,
                    intent,
                    "zhizhu",
                    payload,
                    "not_sent",
                    disclosure=disclosure,
                    guard=guard,
                )
            self.kernel.consume(context, intent.id, text=intent.text, recipient=intent.recipient)
            ledger.record(
                context, intent, "zhizhu", payload, "possibly_sent", disclosure=disclosure
            )
            self._egress(context.project, "sent")
            self._forget(intent)
            mapping = self.kernel.mapping(context)
            self.busy[context.id] = self.busy.get(context.id, 0) + 1
        try:
            reply = await self.client.post(
                base + "/chat/completions",
                content=payload,
                headers={
                    "Authorization": authorization,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
        finally:
            self.busy[context.id] -= 1
            if not self.busy[context.id]:
                del self.busy[context.id]
        try:
            ledger.record(context, intent, "zhizhu", payload, "responded", disclosure=disclosure)
        except OSError:
            pass  # disk full: it stays "possibly sent", which is true; the answer is not lost
        if len(reply.content) > RESPONSE_LIMIT:
            raise GatewayError(502, "SHIELD_RESPONSE_LIMIT")
        if reply.status_code != 200:
            # The model service's own status goes back so 知筑 can give its usual advice;
            # its body is not passed on (it may quote the request).
            raise GatewayError(reply.status_code, "UPSTREAM_STATUS", upstream=reply.status_code)
        try:
            data = reply.json()
        except ValueError:
            raise GatewayError(502, "SHIELD_UPSTREAM_JSON") from None
        if not isinstance(data, dict) or not valid_completion(data):
            raise GatewayError(502, "SHIELD_UPSTREAM_JSON")
        restored = restore_completion(data, mapping)
        if self.annotate:
            data["shield"] = {"operation": intent.id, "restoredCalls": restored}
        if stream:
            return "text/event-stream", as_stream(data)
        return "application/json", json.dumps(data, ensure_ascii=False).encode()

    def _prepare(
        self, context, canonical, body, settings, purpose, unattended, *, string_limit=None
    ):
        if any(m.get("role") == "tool" for m in body["messages"]):
            # Tool output is untrusted whatever it says (same rule as the other entries).
            self.kernel.note_untrusted(context)
        if unattended and settings["unattended"]:
            # The company let scheduled work send redacted content without a person present;
            # confidential and core content still cannot go (kernel rules).
            grants = self.kernel.session_grants.setdefault(self.kernel._key(context), {})
            grants[self.recipient] = (
                context.id,
                self.kernel.authority.epoch,
                self.clock() + 3600,
            )
        business = business_detector(settings["mask_prices"], settings["mask_drawings"])

        tool_names = {tool["function"].get("name") for tool in body.get("tools", [])}
        self.kernel.mapping(context).party = settings["company"]
        return self.kernel.prepare(
            context,
            canonical,
            recipient=self.recipient,
            purpose=purpose,
            unattended=unattended,
            structured_json_limit=STRUCTURED_JSON_DESKTOP_LIMIT,
            extra_detector=business,
            structured_detector=names_in_request(settings["find_names"], tool_names),
            string_limit=string_limit,
        )

    @staticmethod
    def _same(old, new):
        return (old.text, old.level, old.asset_ids, old.reason, old.findings) == (
            new.text,
            new.level,
            new.asset_ids,
            new.reason,
            new.findings,
        )

    def _record(self, context, intent, delivery):
        try:
            self.ledger(context.project).record(
                context, intent, "zhizhu", intent.text.encode(), delivery
            )
        except (Denied, OSError):
            pass  # an unsent operation is refused either way

    @staticmethod
    def _notice(intent):
        return {
            "operation": intent.id,
            "reason": intent.reason,
            "level": intent.level.name.lower(),
            "sessionGrantable": intent.session_grantable,
            "findings": [{"type": f["type"], "count": f["count"]} for f in intent.findings],
        }

    def _expire(self):
        now = self.clock()
        for key, item in list(self.pending.items()):
            if item["expires"] <= now:
                self.pending.pop(key)
                self._forget(item["intent"])

    # text for a panel -------------------------------------------------------------------
    async def mask_text(self, headers, text):
        """Text a person will take to a web page themselves: checked and given stand-ins.

        Nothing is sent from here. The masked text is handed out by release_text, which is
        what the ledger counts as (possibly) sent."""
        if not isinstance(text, str):
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        result = await self.mask_texts(headers, [text])
        return {**result, "text": result["texts"][0]}

    async def mask_texts(self, headers, texts, *, limit=200000, string_limit=None):
        """Several pieces of text checked as one operation (the text values of a tool call or
        of its result); each keeps its place and stand-ins are shared between them.
        string_limit: for a caller on this computer that checks whole documents."""
        if (
            not isinstance(texts, list)
            or not 1 <= len(texts) <= 600  # the kernel counts the parts of a request
            or any(not isinstance(text, str) or not text.strip() for text in texts)
            or sum(len(text.encode("utf-8", "replace")) for text in texts) > limit
        ):
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        parts = [{"type": "text", "text": text} for text in texts]
        body = {"model": "panel", "messages": [{"role": "user", "content": parts}]}
        try:
            canonical = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
            canonical.encode()
        except (UnicodeError, ValueError):
            raise GatewayError(400, "SHIELD_INVALID_REQUEST") from None
        async with self.lock:
            context = self.context(headers)
            if context.project in self.stopped:
                raise GatewayError(403, "SHIELD_BLOCKED", reason="COMPANY_STOPPED")
            settings = self._settings(context, headers)
            self._expire()
            intent = self._prepare(
                context, canonical, body, settings, "chat", False, string_limit=string_limit
            )
            if intent.decision not in {"allow", "redact", "confirm"}:
                self._record(context, intent, "not_sent")
                self._egress(context.project, "blocked")
                self._forget(intent)
                raise GatewayError(
                    403, "SHIELD_BLOCKED", reason=intent.reason, level=intent.level.name.lower()
                )
            if intent.decision == "confirm":
                self._egress(context.project, "confirm")
            # What each stand-in stands for is noted now: the session's table is kept for an
            # hour only, and the text may be taken later than that.
            values = self.kernel.mapping(context).values
            self.pending[context.id, "panel:" + intent.id] = {
                "intent": intent,
                "approved": intent.decision != "confirm",
                "notice": self._notice(intent),
                "revision": settings["revision"],
                "expires": self.clock() + PENDING_SECONDS,
                "pairs": {
                    marker: values[marker]
                    for marker in set(PLACEHOLDER.findall(intent.text))
                    if marker in values
                },
            }
            masked = [part["text"] for part in json.loads(intent.text)["messages"][0]["content"]]
            return {**self._notice(intent), "decision": intent.decision, "texts": masked}

    async def release_text(self, headers, operation, *, client="browser", count=True):
        """The person takes the masked text. Returns it with what each stand-in stands for,
        so that an answer can be read with the real values on this computer."""
        async with self.lock:
            context = self.context(headers)
            if context.project in self.stopped:
                raise GatewayError(403, "SHIELD_BLOCKED", reason="COMPANY_STOPPED")
            settings = self._settings(context, headers)
            self._expire()
            key = context.id, "panel:" + str(operation)
            item = self.pending.get(key)
            if not item:
                raise GatewayError(404, "SHIELD_OPERATION_NOT_FOUND")
            intent = item["intent"]
            if item["revision"] != settings["revision"]:
                self._forget(self.pending.pop(key)["intent"])
                raise GatewayError(409, "SHIELD_DICTIONARY_STALE")
            if not item["approved"]:
                raise GatewayError(409, "SHIELD_CONFIRM_REQUIRED", **item["notice"])
            self.pending.pop(key)
            payload = intent.text.encode()
            if contains_needle(payload, settings["needles"]) or settings["find_names"].left_in(
                payload
            ):
                self._egress(context.project, "final_check")
                self._record(context, intent, "not_sent")
                self._forget(intent)
                raise GatewayError(403, "SHIELD_BLOCKED", reason="EGRESS_DICTIONARY_TERM")
            if count:  # the later parts of one thing that is handed out in parts do not
                self._count(context.project)
            disclosure = classify_disclosure(intent)
            ledger = self.ledger(context.project)
            guard = DisclosureBudget(ledger).guard(intent, disclosure, intent.decision == "confirm")
            ledger.record(
                context, intent, client, payload, "not_sent", disclosure=disclosure, guard=guard
            )
            self.kernel.consume(context, intent.id, text=intent.text, recipient=intent.recipient)
            # Whether it is really sent on cannot be seen from here.
            ledger.record(context, intent, client, payload, "possibly_sent", disclosure=disclosure)
            self._egress(context.project, "sent")
            self._forget(intent)
            texts = [part["text"] for part in json.loads(intent.text)["messages"][0]["content"]]
            return {"text": texts[0], "texts": texts, "pairs": item["pairs"]}

    def pending_intent(self, headers, operation):
        """The waiting operation itself, for a confirmation window on this computer."""
        context = self.context(headers)
        for key, item in self.pending.items():
            if key[0] == context.id and item["intent"].id == operation:
                return item["intent"]
        raise GatewayError(404, "SHIELD_OPERATION_NOT_FOUND")

    async def withdraw(self, headers, operation):
        """Takes a waiting operation back, so that the same request is checked afresh."""
        async with self.lock:
            context = self.context(headers)
            for key, item in list(self.pending.items()):
                if key[0] == context.id and item["intent"].id == operation:
                    self._forget(self.pending.pop(key)["intent"])

    async def confirm(self, headers, body):
        if not isinstance(body, dict) or not isinstance(body.get("operation"), str):
            raise GatewayError(400, "SHIELD_INVALID_REQUEST")
        async with self.lock:
            context = self.context(headers)
            self._expire()
            for key, item in self.pending.items():
                if key[0] == context.id and item["intent"].id == body["operation"]:
                    break
            else:
                raise GatewayError(404, "SHIELD_OPERATION_NOT_FOUND")
            approve = body.get("approve") is True
            remember = body.get("remember") is True and item["intent"].session_grantable
            try:
                self.kernel.confirm(context, item["intent"].id, approve, remember_session=remember)
            except Denied as error:
                self.pending.pop(key, None)
                raise GatewayError(409, str(error)) from None
            if approve:
                item["approved"] = True
            else:
                self.pending.pop(key, None)
                self._forget(item["intent"])
            return {"ok": True, "approved": approve, "rememberedSession": remember}

    async def models(self, headers):
        base = self._check_upstream(headers)
        self.kernel.emergency.check("model-list", self.recipient)
        authorization = headers.get("authorization", "")
        if not authorization.startswith("Bearer "):
            raise GatewayError(400, "SHIELD_UPSTREAM_KEY_REQUIRED")
        reply = await self.client.get(base + "/models", headers={"Authorization": authorization})
        if reply.status_code != 200 or len(reply.content) > RESPONSE_LIMIT:
            raise GatewayError(reply.status_code or 502, "UPSTREAM_STATUS")
        return reply.content

    def status(self, headers):
        project = self.project(headers)
        settings = self.settings.get(project)
        ledger = self.ledger(project)
        delivery = dict(self.closed[project])
        self._add_counts(delivery, ledger)
        return {
            "upstream": self.upstream,
            "stopped": project in self.stopped,
            "dictionary": {
                "revision": settings["revision"] if settings else None,
                "terms": len(settings["terms"]) if settings else 0,
                "names": settings["names"] if settings else 0,
                "skipped": settings["skipped"] if settings else 0,
                "maskPrices": settings["mask_prices"] if settings else True,
            },
            "today": self.company_counts.get(project, 0) if self.count_day == self.today() else 0,
            "dailyLimit": self.daily_limit,
            "ledger": delivery,
            "egress": dict(self._egress(project, None)),
        }


def create_app(gateway, *, port):
    app = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    async def checked(request, work):
        if (
            request.client is None
            or request.client.host not in {"127.0.0.1", "::1"}
            or request.headers.get("host") not in hosts
            or "origin" in request.headers
            or not hmac.compare_digest(
                request.headers.get("x-shield-key", "").encode(), gateway.local_key.encode()
            )
        ):
            return JSONResponse({"error": {"code": "SHIELD_LOCAL_ONLY"}}, status_code=403)
        try:
            return await work()
        except GatewayError as error:
            return JSONResponse(
                {"error": {"code": error.code, **error.detail}}, status_code=error.status
            )
        except Denied as error:
            return JSONResponse(
                {"error": {"code": "SHIELD_BLOCKED", "reason": str(error)}}, status_code=403
            )
        except OSError:
            # Disk full or not writable: nothing goes out that cannot be recorded.
            return JSONResponse({"error": {"code": "SHIELD_STORAGE"}}, status_code=503)
        except httpx.HTTPError:
            return JSONResponse({"error": {"code": "SHIELD_UPSTREAM_UNREACHABLE"}}, status_code=502)

    async def read_json(request, limit=BODY_LIMIT):
        raw = await request.body()
        if len(raw) > limit:
            raise GatewayError(413, "SHIELD_BODY_LIMIT")
        try:
            return json.loads(raw)
        except ValueError:
            raise GatewayError(400, "SHIELD_INVALID_JSON") from None

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        async def work():
            media, content = await gateway.chat(request.headers, await request.body())
            return Response(content, media_type=media)

        return await checked(request, work)

    @app.get("/v1/models")
    async def models(request: Request):
        async def work():
            return Response(await gateway.models(request.headers), media_type="application/json")

        return await checked(request, work)

    @app.put("/shield/dictionary")
    async def dictionary(request: Request):
        async def work():
            body = await read_json(request, DICTIONARY_LIMIT)
            return JSONResponse(gateway.set_dictionary(request.headers, body))

        return await checked(request, work)

    @app.post("/shield/confirm")
    async def confirm(request: Request):
        async def work():
            return JSONResponse(await gateway.confirm(request.headers, await read_json(request)))

        return await checked(request, work)

    @app.post("/shield/stop")
    async def stop(request: Request):
        async def work():
            return JSONResponse(await gateway.set_stop(request.headers, await read_json(request)))

        return await checked(request, work)

    @app.get("/shield/ledger")
    async def recent(request: Request):
        async def work():
            return JSONResponse(gateway.recent(request.headers))

        return await checked(request, work)

    @app.get("/shield/status")
    async def status(request: Request):
        async def work():
            return JSONResponse(gateway.status(request.headers))

        return await checked(request, work)

    @app.get("/health/live")
    async def live():
        return {"service": "zhizhu-shield", "upstream_host": httpx.URL(gateway.upstream).host}

    return app


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI 隐私盾：知筑网关")
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--upstream", default="https://api.deepseek.com")
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--daily-limit", type=int, default=2000)
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535 or not 1 <= args.daily_limit <= 100000:
        raise SystemExit("参数超出范围")
    state = Path(args.state_dir).absolute()
    if os.name == "nt" and state.drive.lower() != "d:":
        raise SystemExit("状态目录必须在 D 盘")
    state.mkdir(parents=True, exist_ok=True)
    key_file = state / "local-key.txt"
    if not key_file.exists():
        handle = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(handle, "w", encoding="ascii") as out:
            out.write(secrets.token_urlsafe(32))
    if os.name != "nt":
        sealed.seal_keys()  # say so at start, not at the first question
    gateway = ZhizhuGateway(
        state,
        upstream=args.upstream,
        local_key=key_file.read_text(encoding="ascii").strip(),
        daily_limit=args.daily_limit,
    )
    import uvicorn

    # A file "restart.request" in the state folder stops this process with code 75; the start
    # script then begins a new one with the current code. A leftover request is cleared first.
    restart = state / "restart.request"
    restart.unlink(missing_ok=True)
    asked = []

    print(f"AI 隐私盾（知筑网关）：http://127.0.0.1:{args.port}  上游：{gateway.upstream}")
    print(f"本机密钥文件：{key_file}")
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(gateway, port=args.port),
            host="127.0.0.1",
            port=args.port,
            log_level="warning",
            access_log=False,
        )
    )

    def watch():
        while not server.should_exit:
            time.sleep(2)
            if restart.exists():
                try:
                    restart.unlink()
                except OSError:
                    print("重启标记删不掉，不重启。")
                    return
                asked.append(True)
                server.should_exit = True

    threading.Thread(target=watch, daemon=True).start()
    server.run()
    return 75 if asked else 0


if __name__ == "__main__":
    raise SystemExit(main())
