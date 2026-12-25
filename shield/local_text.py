"""Checks, stand-ins, confirmation and ledger for text that leaves through a helper on this
computer (the browser panel, the MCP proxy). Nothing is forwarded from here: the helper, or
the person, passes the checked text on."""

import datetime
import hashlib
import json
import re
import secrets
import unicodedata
from pathlib import Path

from shield import sealed
from shield.generic_gateway import DICTIONARY_TEMPLATE, dictionary_lines
from shield.preserving import DOCUMENT_STRING_LIMIT
from shield.privacy import CONTROLS, JWT, KNOWN_KEY, LEGAL_FORM, PLACEHOLDER
from shield.zhizhu_gateway import GatewayError, ZhizhuGateway

MAX_PAIRS = 20000
# One check takes a limited number of pieces of text (the kernel counts the parts of a
# request) and 1 MiB in all.
PIECES, CHUNK_BYTES = 600, 480000
# A text is never cut (2026-12-24): whatever lies across a cut - a name, a token, a word of
# the dictionary with any number of spaces in it - would not be recognised, and no check of
# the text around a cut can rule that out. A text too long for one check is refused.
TEXT_BYTES = 1_000_000
# Some of the patterns take time that grows with the square of a run like "a.b-c.a.b-c."
# (length times the signs in it); a text for which that gets out of hand is refused.
RUNS = re.compile(r"[A-Za-z0-9_.%+-]{4000,}")
RUN_COST = 300_000_000
# On a web page a stand-in written with < > can be taken for an HTML tag and vanish from the
# answer, so what a person carries to a web page shows stand-ins as [[PS:...]]. Both
# spellings (and the HTML-escaped one) are read back.
WEB_FORM = re.compile(r"(?:\[\[|&lt;|<)(PS:[a-f0-9]{8}:[A-Z_]+:[0-9]+(?:v[0-9]+)?)(?:\]\]|&gt;|>)")


def web_form(text):
    return PLACEHOLDER.sub(
        lambda m: m.group() if m.group() == "<REMOVED>" else f"[[{m.group()[1:-1]}]]", text
    )


def angle_form(text):
    return WEB_FORM.sub(r"<\1>", text)


DECISIONS = ["allow", "redact", "confirm"]
LEVELS = ["public", "internal", "confidential", "core"]


PLACEHOLDER_SPLIT = re.compile("(" + PLACEHOLDER.pattern + ")")
# A stand-in that is already in a text is held aside while the text is checked: in its place
# stands a mark that says which stand-in it is, in signs that no detector takes for a letter
# or a digit (one Braille sign for each byte). So the text around it is checked as one piece,
# and the same stand-in is the same mark in every text.
MARK_SIGNS = [("\u27e6", "\u27e7"), ("\u2983", "\u2984"), ("\u27ec", "\u27ed")]
MARK = re.compile("(?:" + "|".join(a + "[\u2800-\u28ff]+" + b for a, b in MARK_SIGNS) + ")")
# One or more stand-ins with text before and after them: they may stand in the middle of
# something. Between two stand-ins any signs may stand, beside them white space.
_HAIR = r"[\s\u00ad\u200b-\u200f\u2060-\u2064\ufeff]"
INSIDE = re.compile(
    r"(?<=[^\s<>])(?P<before>"
    + _HAIR
    + "{0,4})(?:"
    + PLACEHOLDER.pattern
    + r")(?:[^\w<>]{0,4}(?:"
    + PLACEHOLDER.pattern
    + "))*(?P<after>"
    + _HAIR
    + r"{0,4})(?=[^\s<>])"
)


KEY_SHAPE = re.compile(KNOWN_KEY.pattern + "|" + JWT.pattern)


def mark_of(stand_in, signs):
    if stand_in == "<REMOVED>":
        data = b"-"
    else:
        space, rest = stand_in[4:-1].split(":", 1)
        data = bytes.fromhex(space) + rest.encode("ascii")
    return signs[0] + "".join(chr(0x2800 + byte) for byte in data) + signs[1]


def stand_in_of(mark):
    """The stand-in a mark says, or None if it says none."""
    data = bytes(ord(char) - 0x2800 for char in mark[1:-1])
    if data == b"-":
        return "<REMOVED>"
    text = "<PS:" + data[:4].hex() + ":" + data[4:].decode("ascii", "replace") + ">"
    return text if PLACEHOLDER.fullmatch(text) else None


def hold_aside(text):
    """-> the text with a mark for each stand-in."""
    signs = next((s for s in MARK_SIGNS if s[0] not in text and s[1] not in text), None)
    if signs is None:
        raise GatewayError(403, "SHIELD_BLOCKED", reason="STRUCTURE_INCOMPLETE")
    return PLACEHOLDER.sub(lambda match: mark_of(match.group(), signs), text)


def put_back(text):
    return MARK.sub(lambda match: stand_in_of(match.group()) or match.group(), text)


class Checked:
    """Text checked in one or more operations, waiting to be confirmed or taken."""

    def __init__(self, given, asked):
        # given: the texts as they came; asked: for each, what was checked in its place
        # (stand-ins held aside), or None where there was nothing to check.
        self.given, self.asked = given, asked
        self.unique, self.masked = [], []
        self.operations, self.decision, self.level, self.findings = [], "allow", "public", {}

    def texts(self):
        """The checked texts, in the shape they were given."""
        ready = dict(zip(self.unique, self.masked, strict=True))
        return [
            text if asked is None else (put_back(ready[asked]) if asked != text else ready[asked])
            for text, asked in zip(self.given, self.asked, strict=True)
        ]


def without_legal_form(name):
    """A company's name without 株式会社, 有限公司, Ltd. and the like; the name as it is where
    there is none or where too little would be left."""
    short = " ".join(LEGAL_FORM.sub(" ", unicodedata.normalize("NFKC", name)).split())
    return short if len(short) >= (4 if short.isascii() else 3) else name


def size_of(text):
    """The bytes a text takes in a request."""
    return len(json.dumps(text, ensure_ascii=False).encode("utf-8", "replace"))


def check_size(text):
    # As the checks read it: full-width letters are letters, signs without a width are gone.
    plain = CONTROLS.sub("", unicodedata.normalize("NFKC", text))
    cost = sum(
        len(run) * len(re.findall(r"[.%+-]", run))
        for run in (match.group() for match in RUNS.finditer(plain))
    )
    if size_of(text) > TEXT_BYTES or cost > RUN_COST:
        raise GatewayError(403, "SHIELD_BLOCKED", reason="CONTENT_LIMIT")


def chunks(pieces):
    chunk, size = [], 0
    for piece in pieces:
        length = size_of(piece)
        if chunk and (len(chunk) >= PIECES or size + length > CHUNK_BYTES):
            yield chunk
            chunk, size = [], 0
        chunk.append(piece)
        size += length
    if chunk:
        yield chunk


class LocalText:
    def __init__(
        self,
        folder,
        *,
        recipient,
        user,
        scope,
        dictionary_dir=None,
        session=None,
        today=datetime.date.today,
        stable=False,
        keep_pairs=True,
        max_pairs=MAX_PAIRS,
        **options,
    ):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.words_dir = Path(dictionary_dir) if dictionary_dir else self.folder
        self.words_dir.mkdir(parents=True, exist_ok=True)
        dictionary = self.words_dir / "dictionary.txt"
        if not dictionary.exists():
            dictionary.write_text(DICTIONARY_TEMPLATE, encoding="utf-8-sig")
        self.user, self.session, self.today = user, session, today
        # Used for its checks, dictionary, confirmation and ledger only: its address is
        # never called and its local key is never given out.
        self.gateway = ZhizhuGateway(
            self.folder,
            upstream="https://not-forwarded.invalid",
            local_key="in-" + secrets.token_urlsafe(32),
            recipient=recipient,
            annotate=False,
            today=today,
            **options,
        )
        self.revision = None
        self.map_file, self.scope = self.folder / "stand-ins.sealed", scope
        # stable: a value that already has a stand-in keeps it in every later check (a
        # knowledge base must name one thing one way). Otherwise stand-ins are per session.
        # The text is always checked as it is; the stand-ins are made the same afterwards,
        # so that nothing the dictionary should see is hidden from it by an earlier stand-in.
        self.stable, self.keep_pairs, self.max_pairs = stable, keep_pairs, max_pairs
        self.extra_names = []  # names found in what was read (speakers of a meeting)

    def add_names(self, names):
        new = [name for name in dict.fromkeys(names) if name not in self.extra_names]
        self.extra_names = (self.extra_names + new)[-2000:]
        return len(new)

    def headers(self):
        return {
            "x-shield-tenant": "this-computer",
            "x-shield-user": self.user,
            "x-shield-session": self.session or "day-" + self.today().isoformat(),
            "x-shield-dictionary": self.revision or "",
        }

    def refresh_dictionary(self):
        try:
            terms = dictionary_lines(self.words_dir / "dictionary.txt")
            names = [*dictionary_lines(self.words_dir / "names.txt"), *self.extra_names]
        except (OSError, UnicodeError):
            raise GatewayError(409, "DICTIONARY") from None
        # "株式会社見本製作所" is also written 見本製作所.
        names += [short for name in names if (short := without_legal_form(name)) not in names]
        content = json.dumps([terms, names], ensure_ascii=False)
        revision = "w-" + hashlib.sha256(content.encode()).hexdigest()[:24]
        if revision != self.revision:
            body = {"revision": revision, "terms": terms, "names": names}
            try:
                self.gateway.set_dictionary({**self.headers(), "x-shield-dictionary": ""}, body)
            except GatewayError:
                raise GatewayError(409, "DICTIONARY") from None
            self.revision = revision

    # checking and handing out ---------------------------------------------------------
    async def mask(self, texts, *, limit=200000):
        self.refresh_dictionary()
        return await self.gateway.mask_texts(
            self.headers(), texts, limit=limit, string_limit=DOCUMENT_STRING_LIMIT
        )

    async def confirm(self, operation, approve):
        answer = {"operation": operation, "approve": approve}
        return await self.gateway.confirm(self.headers(), answer)

    def waiting(self, operation):
        return self.gateway.pending_intent(self.headers(), operation)

    async def release(self, operation, *, client, count=True):
        self.refresh_dictionary()  # a dictionary changed since the check makes it stale
        result = await self.gateway.release_text(
            self.headers(), operation, client=client, count=count
        )
        result["same_as"] = {}
        for marker, value in list(result["pairs"].items()):
            if not MARK.search(value):
                continue
            # The value holds a stand-in that was in the text already ("Name: <PS:...>").
            value = put_back(value)
            if PLACEHOLDER.fullmatch(value):  # it is one: that one stays
                result["same_as"][marker] = value
                del result["pairs"][marker]
            else:
                result["pairs"][marker] = value
        if self.stable and result["pairs"]:
            first = {}
            for marker, value in self.pairs().items():
                first.setdefault(value, marker)
            known = {
                marker: first[value]
                for marker, value in result["pairs"].items()
                if first.get(value, marker) != marker
            }
            for marker in known:
                del result["pairs"][marker]
            result["same_as"].update(known)
        self.remember(result["pairs"])
        return result

    def words(self):
        """The dictionary's words as written, for telling which reading of a file is right."""
        try:
            lines = dictionary_lines(self.words_dir / "dictionary.txt")
            lines += dictionary_lines(self.words_dir / "names.txt")
        except (OSError, UnicodeError):
            return []
        found = [*lines, *(re.split(r"[:：]", line, maxsplit=1)[-1].strip() for line in lines)]
        return [word for word in dict.fromkeys(found) if len(word) >= 2]

    def status(self):
        self.refresh_dictionary()
        inner = self.gateway.status(self.headers())
        return {
            "today": inner["today"],
            "dailyLimit": inner["dailyLimit"],
            "terms": inner["dictionary"]["terms"],
            "names": inner["dictionary"]["names"],
            "standIns": len(self.pairs()),
        }

    # any amount of text: checked in as many operations as it takes ----------------------
    async def mask_all(self, texts):
        """-> Checked. Each different text is checked once, whole. If any of them is
        refused, nothing of the whole stays waiting."""
        texts, asked = [angle_form(text) for text in texts], []
        for text in texts:
            if not PLACEHOLDER.sub("", text).strip():  # stand-ins only: nothing to check
                asked.append(None)
                continue
            check_size(text)
            asked.append(hold_aside(text) if PLACEHOLDER.search(text) else text)
        for text in asked:
            if text is not None:
                check_size(text)
        checked = Checked(list(texts), asked)
        checked.unique = list(dict.fromkeys(text for text in asked if text is not None))
        try:
            for chunk in chunks(checked.unique):
                result = await self.mask(chunk, limit=TEXT_BYTES + CHUNK_BYTES)
                checked.operations.append(result["operation"])
                checked.masked += result["texts"]
                checked.decision = max(checked.decision, result["decision"], key=DECISIONS.index)
                checked.level = max(checked.level, result["level"], key=LEVELS.index)
                for item in result["findings"]:
                    kind = item["type"]
                    checked.findings[kind] = checked.findings.get(kind, 0) + item["count"]
            self._nothing_hidden(texts)
        except BaseException:
            for operation in checked.operations:
                await self.gateway.withdraw(self.headers(), operation)
            raise
        return checked

    def _nothing_hidden(self, texts):
        """A stand-in in the middle of a word of the dictionary (of a name, a number) would
        hide the word: without the stand-ins, nothing may be found that runs across the
        place where one stood. Prices and drawing numbers do not count: a number beside a
        price ("单价<PS:...>100个") is an ordinary thing to write."""
        for text in dict.fromkeys(texts):
            parts, joints, cursor, length = [], [], 0, 0
            for match in INSIDE.finditer(text):
                parts.append(PLACEHOLDER.sub(" ", text[cursor : match.start()]))
                length += len(parts[-1])
                joints.append((length, not (match["before"] or match["after"])))
                cursor = match.end()
            if not joints:
                continue
            rest = "".join([*parts, PLACEHOLDER.sub(" ", text[cursor:])])
            for start, end, kind in self.gateway.spans_of(self.headers(), rest):
                if kind in {"JP_IDENTITY", "USER_ID"} or (
                    kind == "CREDENTIAL" and not KEY_SHAPE.fullmatch(rest[start:end])
                ):
                    continue  # what follows a label is masked whole, the stand-in with it
                for joint, tight in joints:
                    if start < joint < end and (tight or kind in {"TERM", "PARTY"}):
                        raise GatewayError(403, "SHIELD_BLOCKED", reason="STRUCTURE_INCOMPLETE")

    def first_to_confirm(self, checked):
        """The waiting operation a confirmation window is shown for."""
        for operation in checked.operations:
            intent = self.waiting(operation)
            if intent.decision == "confirm":
                return intent
        return None

    async def confirm_all(self, checked, approve):
        for operation in checked.operations:
            try:
                intent = self.waiting(operation)
            except GatewayError:
                continue
            if intent.decision == "confirm":
                await self.confirm(operation, approve)
            elif not approve:
                await self.gateway.withdraw(self.headers(), operation)
        if approve and checked.decision == "confirm":
            checked.decision = "redact"

    async def release_all(self, checked, *, client):
        """-> the texts as given to mask_all, checked. Counted in the ledger from here."""
        if checked.decision == "confirm":
            raise GatewayError(409, "SHIELD_CONFIRM_REQUIRED")
        same_as = {}
        for number, operation in enumerate(checked.operations):
            # One thing handed out counts once towards the day's limit, however many
            # parts it was checked in; the limit is looked at before anything is handed out.
            result = await self.release(operation, client=client, count=number == 0)
            same_as.update(result["same_as"])
        if not same_as:
            return checked.texts()
        # (The ledger holds the hash of the text with this run's stand-ins; what is handed
        # out differs from it only in which stand-in names a value.)
        return [
            PLACEHOLDER.sub(lambda match: same_as.get(match.group(), match.group()), text)
            for text in checked.texts()
        ]

    # stand-ins kept sealed, so that they can be read back later --------------------------
    def pairs(self):
        if not self.map_file.exists():
            return {}
        data = sealed.load(self.map_file, self.scope)
        if not isinstance(data, dict):
            return {}
        for marker, value in data.items():  # a value can hold an earlier stand-in
            if PLACEHOLDER.search(value):
                data[marker] = PLACEHOLDER.sub(lambda m: data.get(m.group(), m.group()), value)
        return data

    def remember(self, pairs):
        if not pairs or not self.keep_pairs:
            return
        known = self.pairs()
        known.update(pairs)
        for marker in list(known)[: max(0, len(known) - self.max_pairs)]:
            del known[marker]  # the oldest go first
        sealed.save(self.map_file, known, self.scope)

    def forget_all(self):
        sealed.save(self.map_file, {}, self.scope)

    def restore(self, text):
        """-> (text with the known stand-ins read back, how many, how many unknown)."""
        pairs, found = self.pairs(), 0

        def real(match):
            nonlocal found
            value = pairs.get(match.group())
            found += value is not None
            return match.group() if value is None else value

        restored = PLACEHOLDER.sub(real, text)
        return restored, found, len(PLACEHOLDER.findall(restored))
