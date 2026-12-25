"""Bounded, deterministic text rules. No ML, filesystem reads, or network calls."""

import ipaddress
import re
import secrets
import unicodedata
from collections import Counter
from datetime import date
from urllib.parse import unquote

from shield.labels import (
    CREDENTIAL_WAYS,
    LABELLED,
    MEASURE,
    PLAIN_LABEL,
    VALUE,
    rules_for,
    table_people,
    table_secrets,
)

MAX_LOG_BYTES = 16384
MAX_LINES = 500
MAX_LINE_BYTES = 4096
MAX_SANITIZED_BYTES = 24000

# Controls are removed before detection, so ANSI fragments cannot split a credential label.
ANSI = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]")
CONTROLS = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff"
    # Soft hyphens, variation selectors and fillers: they show nothing or change nothing.
    r"\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u3164\uffa0\ufe00-\ufe0f"
    r"\U000e0100-\U000e01ef]"
)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|OPENSSH PRIVATE KEY)-----", re.I)
# Number, optionally with a spelling suffix: <PS:ns:EMAIL:1v2> is a second spelling of identity 1.
PLACEHOLDER = re.compile(r"<PS:[a-f0-9]{8}:[A-Z_]+:[0-9]+(?:v[0-9]+)?>|<REMOVED>")
# A stand-in as local_text holds it aside while a text is checked.
HELD_ASIDE = re.compile("[\u27e6\u2983\u27ec][\u2800-\u28ff]+[\u27e7\u2984\u27ed]")
# Kinds whose values compare case-insensitively; spellings share one identity number.
CASE_INSENSITIVE_KINDS = frozenset({"EMAIL", "HOST"})


# 2026-12-22: customer and supplier names (kind PARTY). With and without the legal form or a
# remark in brackets they are one company, so the model can match them across texts.
LEGAL_FORM = re.compile(
    r"(?i)株式会社|有限会社|合同会社|合資会社|合名会社|[(（](?:株|有)[)）]|[㈱㈲]|股份有限公司|"
    r"有限责任公司|有限公司|\b(?:co\.?,?\s*ltd|corporation|corp|inc|gmbh|ltd|llc|limited"
    r"|company)\b\.?"
)


def _company(value):
    """(core, legal form, remarks): "株式会社A（大阪）" -> ("a", "株式会社", "大阪")."""
    text = unicodedata.normalize("NFKC", value).casefold()
    form = "".join(sorted({_FORMS.get(f, f) for f in map(_squeeze, LEGAL_FORM.findall(text))}))
    text = LEGAL_FORM.sub(" ", text)
    remarks = "/".join(sorted(filter(None, map(_squeeze, REMARK.findall(text)))))
    core = _squeeze(REMARK.sub(" ", text))
    return (core, form, remarks) if core else (_squeeze(value), "", "")


REMARK = re.compile(r"\([^()]*\)|【[^】]*】")
_FORMS = {"(株)": "株式会社", "(有)": "有限会社", "limited": "ltd", "corporation": "corp"}
_FORMS["coltd"] = "ltd"


# Written either way in the same company's papers; one character each, so offsets stay.
VARIANTS = str.maketrans("髙﨑嵜德邉邊齋齊濵濱澤廣國眞槗", "高崎崎徳辺辺斎斉浜浜沢広国真橋")
SEPARATORS = re.compile(r"[\s_\-\u2010-\u2015\u2212]")


def _squeeze(text):
    return re.sub(r"[,.、・]+", "", SEPARATORS.sub("", text.translate(VARIANTS)))


def company_spellings(names):
    """name -> key; names with one key are spellings of one company.

    A shorter spelling (no legal form, no remark) belongs to a fuller one only when the list
    holds a single fullest one: with "A(大阪)" and "A(東京)", or with "A株式会社" and
    "A(上海)", plain "A" stays by itself, and so does each of the two.
    """
    known = {}
    for name in names:
        core, form, remarks = _company(name)
        known.setdefault(core, set()).add((form, remarks))

    def key(value):
        core, form, remarks = _company(value)
        fuller = {
            (f, r)
            for f, r in known.get(core, ())
            if form in {"", f} and remarks in {"", r} and (f, r) != (form, remarks)
        }
        top = {
            (f, r)
            for f, r in fuller
            if not any((f, r) != o and f in {"", o[0]} and r in {"", o[1]} for o in fuller)
        }
        return (core, *(top.pop() if len(top) == 1 else (form, remarks)))

    return key


def canonical_identity(kind, value):
    if kind == "PARTY":
        return _company(value)
    if kind in CASE_INSENSITIVE_KINDS:
        return unicodedata.normalize("NFKC", value).casefold()
    return value


def identity_marker(namespace, kind, value, existing):
    """Marker for value given existing {(kind, value): marker}; spellings share a number."""
    canonical = canonical_identity(kind, value)
    siblings = [
        marker
        for (other_kind, other), marker in existing.items()
        if other_kind == kind and canonical_identity(other_kind, other) == canonical
    ]
    if siblings:
        base = siblings[0].rsplit(":", 1)[1].rstrip(">").split("v")[0]
        return f"<PS:{namespace}:{kind}:{base}v{len(siblings) + 1}>"
    used = [
        int(marker.rsplit(":", 1)[1].rstrip(">").split("v")[0])
        for marker in existing.values()
        if marker.startswith("<PS:")
    ]
    return f"<PS:{namespace}:{kind}:{max(used, default=0) + 1}>"


# Labels of secrets and their values: see shield/labels.py. A quoted value here may run over
# what follows it (it only tells whether the quotation marks are closed).
QUOTED_VALUE = re.compile(r"""(?:"(?:[^"\\\n]|\\[^\n])*"|'(?:[^'\\\n]|\\[^\n])*')""")
# In Chinese and Japanese nothing stands between a word and what follows it ("邮箱a@b.com请"),
# so what counts as the edge of a value is a Latin letter or a digit, not any letter
# (2026-12-24: until then a value directly beside such text was missed).
EDGE, END = r"(?<![A-Za-z0-9])", r"(?![A-Za-z0-9])"
AUTH = re.compile(
    EDGE + r"(?i:Bearer)\s+(?!\$?\{[\w.$()!\[\]]{1,60}\}|\$[A-Za-z_]\w*|%s)(?P<value>[^\s\"',;]+)"
)
BASIC_AUTH = re.compile(
    EDGE + r"(?i:Basic)\s+(?P<value>(?=[A-Za-z]?[a-z]*[A-Z0-9+/=])[A-Za-z0-9+/_-]{6,}={0,2})"
)

# A credential label followed by *code* is a reference, not a secret: a call or
# subscript on a dotted name (os.environ[...], getpass.getpass(), vault.read(...)),
# an empty call, an environment-variable reference, a type annotation or None.
# Literal values (quoted or bare words) after the label are still removed.
CODE_CONSTANT = re.compile(
    r"None|null|nil|undefined|true|false|True|False|str|int|bool|bytes|string|number"
)
ENV_REFERENCE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%")
DOTTED_ACCESS = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+[\(\[]")
TYPE_GENERIC = re.compile(r"(?:Optional|List|Dict|Union|Literal)\[")
EMPTY_CALL = re.compile(r"[A-Za-z_$][\w$]*\(")


# In a program with Chinese or Japanese messages: `密码：${password}`, "密码：" + password,
# f"密码：{password}", 令牌：/oidc/token - what follows the label is no password.
IN_PROGRAM = re.compile(
    r"""["'`]?(?:\$\{[A-Za-z_$][\w$.()!?\[\] |&]{0,80}\}|\$\(|\$?\{\{|\#\{"""
    r"""|\{[A-Za-z_][\w.]*\}|%[sd]\b|urn:"""
    r"""|\$\w*(?i:pass|pwd|pw|secret|token|key)\w*|/[\w.-]+/[\w./-]*(?=["'`(),;\s]|$))"""
)
# The quotation mark after a label closes a text: 'secret:', '密码：' + x, '密码：'+x+'。'
CLOSED = re.compile(
    r"""["'`](?:["'`]*[,;)\]]+(?=\s|$|["'`(\[]|[^"'`\n]*$)|\s+\+|\+\s|\s*$|\s+[)\]},;])"""
    r"""|(["'`])\+[A-Za-z_$(][^"'`\n]*\+\1"""
    r"""|["'`]\+[A-Za-z_$][\w$.]*(?:\([^"'`\n]*\))?(?=[;),\s]|$)""",
    re.M,
)
# hasKey ? '已有密钥' : '还没有密钥', ok ? "token" : "none": a choice between two texts
CHOICE = re.compile(r"""\?\s{0,20}(["'`])(?:(?!\1)[^\n]){0,100}\1\s{0,20}:\s{0,20}$""")


# After a label without Chinese or Japanese: === x, ?, $1, (req.headers.cookie||'', undefined,id:x,
# !user.token, s.secrets.clientSecret, r.pass,outcome:r.outcome
OPERAND = re.compile(
    # (what follows "Bearer" has a rule of its own)
    r"""f?["'`]?(?:(?i:Bearer)(?=\s)|(?i:Basic|Token)\s+(?:["'`]\s*[+.]|\$?\{[\w.$()!\[\]]{1,60}\}))"""
    r"""|={1,2}(?=\s|$|[A-Za-z_$][\w$.]*[(\[.)]|['"`]{2})|(?:\?|\$\d{1,2})(?=["'`,;)\s]|$)"""
    r"""|[(!]+[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+(?=[|&?,;)\s]|$)"""
    r"""|/\^|[A-Za-z_$]+\([A-Za-z_$][A-Za-z_$.?]*(?=[,)])"""  # hash(body.token)
    r"""|(?:undefined|null|true|false|None)(?=[,;)}\]][^\s]|[)}\]])"""
    r"""|(?:await|new|function|async|typeof|lambda)\s+(?=[A-Za-z_$(])"""
    r"""|(?!top\.|my\.)(?:[A-Za-z_$]+\??\.)+[A-Za-z_$]*(?i:pass|pwd|token|secret|key|credential|cookie|session)"""
    r"""[A-Za-z_$]*(?=[,;)}\]\s|&?]|$)"""
    r"""|\$env:\w+|\((?:Get|New|Read|ConvertTo|Import)-[A-Z]\w+|[\[{(]{1,3}(?=\s|$)"""
    r"""|\$\{[A-Za-z_$][\w$.()!?\[\] |&]{0,80}\}|\$?\{\{"""  # (not ${PASSWORD:-letmein})
)
# Authorization: 'Bearer ' + key, `Bearer ${key}`, f"Bearer {key}", Bearer $TOKEN, authHeader
BEARER_OF = re.compile(
    r"""[^\n:]{0,40}:\s*(?:f?["'`]?(?i:Bearer|Basic|Token)\s+(?:["'`]\s*[+.]|\$?\{[\w.$()!\[\]]{1,60}\}["'`]"""
    r"""|\$\{?[A-Za-z_]\w*\}?["'`]?(?=\s|$)|%s["'`])|[A-Za-z_$][A-Za-z_$.]*\s*[,})])"""
)
# ":param credentials: The credentials in use", "credentials: HTTPBasicCredentials = Depends()"
IN_WORDS = re.compile(
    r"[A-Z][a-z]{0,12}[ ][a-z]{2,}[ ]"
    r"|(?:[A-Z][a-z0-9]*){1,5}(?:Str|Credentials?|Token|Secret|Password|Key|Type|Config|Model"
    r"|Response"
    r"|Request|Schema|Props|Options|Provider|Handler|Service|Manager|Client|Info"
    r"|Data)(?![!-~](?<![,;)|\]=]))"
)
SHORT_NAME = re.compile(r"[(!]*[A-Za-z_$][A-Za-z_$.]*(?=[,;)}\]?|]\S|&&|\|\|)")


SQL_WORD = re.compile(r"(?i)null|default|\?|\$\d{1,2}|[:@]\w+|%s|now\(\)|\w+\([^()]*\)")


NAME = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")


BELOW = re.compile(r"\s*\n(?P<indent>[ \t]*)(?P<line>[^\n]*)")
AN_ENTRY = re.compile(
    r"[-*\s]*[\"'*]{0,3}[^\s:]{1,30}[\"'*]{0,3}[ \t]*:(?:\s|$)|```|~~~|[#|>]|\d+[.)]\s"
)


def value_below(text, start, at):
    """Whether the secret of a label that ends its line may stand on the next line: one word
    does, and what is set further in; the next entry, a fence, a heading or a sentence is none
    ("deploy@app1's password: " / "Last login: ...")."""
    below = BELOW.match(text, at)
    if not below or not below["line"].strip() or AN_ENTRY.match(below["line"]):
        return False
    if len(below["line"].lstrip("-*+ \t").split()) == 1:
        return True
    line = text[text.rfind("\n", 0, start) + 1 : start]
    return len(below["indent"].expandtabs()) > len(line) - len(line.lstrip())


NEXT_ENTRY = re.compile(r"\n[ \t]*(?:-[ \t]+)?[\"']?[A-Za-z_][\w.-]*[\"']?[ \t]*:(?=\s)")
CLOSING = re.compile(r"[\"'][ \t]*(?:[)\]},;<+]|\n|$)")
VERSION = re.compile(r"[\"']?[\^~<>=v]{0,3}\d+(?:\.[\dx*]+){1,3}(?:-[a-z]+[\d.]*)?[\"']?,?")


PLAIN_SETTING = (
    r"(?!(?:string|str|text|bool|boolean|number|any|unknown|undefined|value|password|passwd|pass"
    r"|pwd|token|secret|key|null|none|true|false|optional|required|bytes|object)$)[a-z]{5,24}"
)


def names_code(label, value):
    """After a label that is not one of the plain ones ("userToken", "credentials"): a name
    without a digit that is written like a variable is one ("state_dir", "form.password")."""
    if re.search(r"[^\x00-\x7f]", label):
        return False  # nobody writes a program with 登录密码 for a name
    if not value.isascii():
        return False
    name = re.sub(r"\W+$", "", label)
    ended = value[-1:] in {",", ";"}
    value = value.rstrip(",;").lstrip("!")
    if CODE_CONSTANT.fullmatch(value) or re.match(NAME.pattern + r"[(\[]", value):
        return True
    if SHORT_NAME.match(value) and not name.isupper():
        return True  # pass:r.pass,outcome:r.outcome
    if not NAME.fullmatch(value) or re.search(r"\d", value) or name.isupper():
        return False
    if re.search(r"[_.$]", value):
        return True
    if re.search(r"[a-z][A-Z]", name):  # dbPassword = value - but dbPassword=sunshine is a file
        assigned = re.search(r"\w=$", label) or re.search(r":\s*$", label)
        return not (assigned and not ended and re.fullmatch(PLAIN_SETTING, value))
    if re.search(r"[a-z][A-Z]", value) and ended:
        return True
    return name.lower().endswith(value.lower())  # token = token


def code_reference(text, start, end):
    value = text[start:end]
    if value[:1] in {'"', "'"}:  # (fetch's option, credentials: "include", names no secret)
        return value[1:-1] in {"include", "omit", "same-origin"}
    if text[end : end + 1] in {"(", "["} and NAME.fullmatch(value):
        # A call or a subscript - or a password with a remark behind it: "Zhang12345(区分大小写)"
        return not re.search(r"\d", value) or bool(re.search(r"[._]", value))
    return bool(
        CODE_CONSTANT.fullmatch(value)
        or ENV_REFERENCE.fullmatch(value)
        or DOTTED_ACCESS.match(value)
        or TYPE_GENERIC.match(value)
        or (EMPTY_CALL.fullmatch(value) and text[end : end + 1] == ")")
    )


COOKIE = re.compile(
    r"(?im)(?<![A-Za-z0-9_])(?:set-cookie|cookie|authorization)\s*:\s*(?P<value>[^\n]+)"
)
URL_AUTH = re.compile(r"://(?P<value>[^\s/@:]*:[^\s/]+)@")
KNOWN_KEY = re.compile(
    EDGE + r"(?:sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}"
    r"|AIza[A-Za-z0-9_-]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|(?:npm|hf)_[A-Za-z0-9]{24,}"
    r"|(?:pk|sk|rk|ak|tok|key|token|secret|api"
    r"|whsec)_(?:[a-z]{2,8}_)?(?=[A-Za-z]*[0-9])[A-Za-z0-9]{20,}"
    r"|LTAI[A-Za-z0-9]{12,}|AKID[A-Za-z0-9]{13,})" + END +
    # the hash of a password: $1$salt$..., $2b$10$..., $argon2id$v=19$...
    r"|(?<![A-Za-z0-9$])\$(?:[156y]|2[abxy]|argon2(?:id?|d)|scrypt|pbkdf2[a-z0-9-]{0,10})"
    r"\$[A-Za-z0-9./$=,+-]{12,300}"
)
JWT = re.compile(EDGE + r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
EMAIL = re.compile(
    r"(?:(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+|[\u3040-\u30ff\u4e00-\u9fff]{1,10})"
    r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}" + END
)
PHONE = re.compile(
    r"(?<!\d)(?:(?:\+|00)?86[- ]?)?1[3-9]\d(?:\d{8}|([- ])\d{4}\1\d{4})(?!\d)"
    r"|(?:(?<![A-Za-z0-9])|(?<=[Tt][Ee][Ll])|(?<=[Ff][Aa][Xx]))\+\d(?:[ ()-]{0,2}\d){7,14}(?!\d)"
)
USER_ID = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(?:user[_-]?id|customer[_-]?id|account[_-]?id)["']?\s*[:=]\s*(?P<value>"""
    + VALUE
    + ")"
)
USER_PATH = re.compile(r"""(?i)(?:[a-z]:[\\/]+users[\\/]+|/(?:home|users)/)[^\r\n\\/"':]+""")
# Japanese numbers, and Chinese ones with an area code (021-12345678).
JP_PHONE = re.compile(
    r"(?<!\d)0(?:[789]0[- ]?\d{4}[- ]?\d{4}|[1-9]\d?[- ]\d{3,4}[- ]\d{4}"
    r"|[1-9]\d{0,3}\(\d{1,4}\)\d{4})(?!\d)"
    r"|(?<![0-9a-z.])0(?:\d{3}-\d{2,3}-\d{3,4}|\d{2,3}-(?!20\d\d[01]\d[0-3]\d)\d{7,8})(?!\d)"
    r"|\(0\d{1,4}\)[ -]?\d{1,4}[ -]?\d{4}(?!\d)"
)
JP_LABEL = re.compile(r"""(?:住所|マイナンバー|個人番号)["']?\s*[:=]\s*(?P<value>""" + VALUE + ")")
CN_ID = re.compile(r"(?<!\d)\d{17}[\dXx](?![A-Za-z0-9])")
# In groups of four: only the first digits that card numbers have, and not in a longer list.
BANK_CARD = re.compile(
    r"(?<!\d)(?:\d{13,19}"
    r"|(?<!\d[- ])(?:3[0-9]|4\d|5[1-5]|6[0-9]|2[2-7]|9[0-9])\d{2}([- ])\d{4}\1\d{4}\1"
    r"\d{4}(?:\1\d{1,3})?(?![- ]\d))(?!\d)"
)
IPV4 = re.compile(r"(?<![A-Za-z0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9]|\.\d)")
IPV6 = re.compile(r"(?<![A-Za-z0-9_:])(?:[a-fA-F0-9]{0,4}:){2,7}[a-fA-F0-9]{0,4}(?![A-Za-z0-9_:])")
HOST = re.compile(
    r"(?i)(?<![a-z0-9_-])(?<![a-z0-9_-]\.)(?:[a-z0-9_-]+\.)+(?:internal|local|corp"
    r"|lan)(?![a-z0-9_])"
)


def safe_text(text: str) -> str:
    return CONTROLS.sub("", ANSI.sub("", text.replace("\r\n", "\n").replace("\r", "\n")))


def cn_id_valid(value):
    try:
        date(int(value[6:10]), int(value[10:12]), int(value[12:14]))
    except ValueError:
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    return (
        value[-1].upper()
        == "10X98765432"[sum(int(c) * w for c, w in zip(value[:17], weights, strict=True)) % 11]
    )


def luhn_valid(value):
    digits = [int(c) for c in value]
    return (
        len(set(digits)) > 1
        and sum(
            (n * 2 - 9 if n > 4 else n * 2) if i % 2 else n for i, n in enumerate(reversed(digits))
        )
        % 10
        == 0
    )


def _credentials(text, pattern):
    """-> the values a rule finds, but for those that are program code."""
    at = 0
    while match := pattern.search(text, at):
        start, end = match.span("value")
        if _no_value(text, match, pattern is CREDENTIAL_WAYS[0]):
            # "token = login(user, password='x')": look on inside of it. (Not inside of an
            # endless line: every label in it would read the rest of it again.)
            at = max(start, match.start() + 1) if end - start < 2000 else max(end, at + 1)
        else:
            yield start, end
            at = max(match.end(), match.start() + 1)


def _no_value(text, match, plain):
    value, start = match["value"], match.start("value")
    label = text[match.start() : start]
    wide = bool(re.search(r"[^\x00-\x7f]", label))  # (nobody writes a program with 密码 as a name)
    if MEASURE.fullmatch(value) or CLOSED.match(text, start) or SAMPLE.fullmatch(value):
        return True
    if label.rstrip().endswith(":") and CHOICE.search(text, max(0, start - 160), start):
        return True
    if wide:
        return bool(IN_PROGRAM.match(text, start))
    if VERSION.fullmatch(value) or OPERAND.match(text, start):
        return True
    if code_reference(text, *match.span("value")):
        return True
    if COUNTED.search(label) and re.fullmatch(
        r"[0-9]{1,7}[,;]?|[\"']?<[^<>]{1,20}>[\"']?,?", value
    ):
        return True  # max_tokens, pad_token = "<pad>"
    if not re.search(r"\d", value) and COMPLAINT.search(text, max(0, match.start() - 24), start):
        return True  # "invalid token: signature has expired"
    name = re.sub(r"\W+$", "", label)
    if value.rstrip(",;)}]") == re.split(r"[^A-Za-z]", name)[-1] and (
        re.match(r"[,;)}\]]", text[start + len(value.rstrip(",;)}]")) :][:1]) or "." in name
    ):
        return True  # login(password=password), self.token = token
    if plain:
        return False
    return names_code(label, value) or bool(IN_WORDS.match(text, start))


# In a description of an interface: "token": "string", password: ******, api_key: your_api_key
SAMPLE = re.compile(
    r"""(?i)["'`]?(?:string|your[_-][a-z_-]{2,40}|<(?!PS:|REMOVED)[a-z _-]{1,30}>|\*{3,40}"""
    r"""|x{4,40}|\.{3})"""
    r"""["'`]?[,;]?"""
)
COUNTED = re.compile(
    r"(?i)(?:input|output|prompt|completion|total|max|min|num|n|pad|eos|bos|unk|sep|cls|mask"
    r"|special"
    r"|stop)[_ -]?tokens?[\"']?\s*[:=]\s*$"
)
COMPLAINT = re.compile(
    r"(?i)\b(?:invalid|unexpected|illegal|missing|expired|unknown|bad|malformed|no|wrong"
    r"|incorrect)[ ]"
    r"(?:\w{1,12}[ ])?(?:token|password|credentials?|secret|cookie|session)\s*:\s*$"
)
IBAN = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?)"
    r"(?![A-Za-z0-9])"
)


def iban_valid(value):
    value = value.replace(" ", "")
    turned = value[4:] + value[:4]
    return 15 <= len(value) <= 34 and int("".join(str(int(c, 36)) for c in turned)) % 97 == 1


def redact(
    raw: str,
    terms: tuple[str, ...] = (),
    *,
    output: bool = False,
    mapper=None,
    _spans=None,
    _limit=None,  # a trusted caller's own size limit (2026-12-24, whole documents)
) -> dict:
    limit = _limit or (65536 if output else MAX_LOG_BYTES)
    try:
        size = len(raw.encode("utf-8", errors="strict"))
    except UnicodeError:
        return {"blocked": "INVALID_UNICODE"}
    if size > limit:
        return {"blocked": "LOG_TOO_LARGE"}
    if "\x00" in raw:
        return {"blocked": "BINARY_CONTENT"}
    text = safe_text(unicodedata.normalize("NFKC", raw))
    # Percent encoding is ambiguous in arbitrary logs: inspect a bounded decoded view,
    # and fail closed rather than changing offsets or emitting a partly decoded secret.
    if not output and re.search(r"%[0-9a-fA-F]{2}", text):
        decoded = text
        for _ in range(3):
            decoded = unquote(decoded)
        if decoded != text:
            return {"blocked": "ENCODED_CONTENT_UNSUPPORTED"}
    if not text.strip():
        return {"blocked": "EMPTY_LOG"}
    if not output and (
        text.count("\n") + 1 > MAX_LINES
        or any(len(line.encode("utf-8")) > MAX_LINE_BYTES for line in text.split("\n"))
    ):
        return {"blocked": "LOG_BUDGET_EXCEEDED"}
    if PRIVATE_KEY.search(text):
        return {"blocked": "PRIVATE_KEY_BLOCK"}
    # Encoded blobs cannot be reliably inspected by this text-only profile.
    if not output and re.search(r"(?i)(?:base64\s*[:=]|data:[^\s,]{0,128};base64,)", text):
        return {"blocked": "ENCODED_CONTENT_UNSUPPORTED"}
    if not output and PLACEHOLDER.search(text):
        return {"blocked": "RESERVED_MARKER_IN_INPUT"}
    # A label followed by a newline is not accepted as a clean credential-free line (unless
    # the next line is another entry of a list of settings).
    for label in PLAIN_LABEL.finditer(text):
        at = label.end()
        if text.startswith("\n", at) and not NEXT_ENTRY.match(text, at):
            if not value_below(text, label.start(), at):
                continue
            return {"blocked": "MULTILINE_CREDENTIAL_UNSUPPORTED"}
        if text.startswith(('"', "'"), at) and not QUOTED_VALUE.match(text, at):
            if CLOSING.match(text, at):
                continue  # input("Enter password: ") - the mark ends the text before it
            return {"blocked": "MALFORMED_CREDENTIAL"}

    spans: list[tuple[int, int, int, str]] = []
    protected = [m.span() for m in PLACEHOLDER.finditer(text)] if output else []
    marks = [m.span() for m in HELD_ASIDE.finditer(text)] if output else []

    def add(start: int, end: int, priority: int, kind: str):
        # A stand-in that a caller holds aside is one thing: no value ends in the middle of it.
        for a, b in marks:
            if start < a < end < b:
                end = a
            elif start == a < end < b or (a < start and end <= b):
                return
            elif a < start < b < end:
                start = b
        if output and any(a <= start and end <= b for a, b in protected):
            return
        # Re-checking a credential whose entire value is a generated marker is safe.
        if output and PLACEHOLDER.fullmatch(text[start:end].strip("\"'")):
            return
        spans.append((start, end, priority, kind))

    for pattern in rules_for(text):
        for start, end in _credentials(text, pattern):
            add(start, end, 0, "CREDENTIAL")
    for pattern in (AUTH, BASIC_AUTH, COOKIE, URL_AUTH):
        for match in pattern.finditer(text):
            if pattern is not COOKIE or not BEARER_OF.match(text, match.start()):
                add(*match.span("value"), 0, "CREDENTIAL")
    for start, end in table_secrets(text):
        if not code_reference(text, start, end) and not SQL_WORD.fullmatch(text, start, end):
            add(start, end, 0, "CREDENTIAL")
    for (start, end), kind in table_people(text).items():
        add(start, end, 1, kind)
    for match in JP_LABEL.finditer(text):
        add(*match.span("value"), 1, "JP_IDENTITY")
    for kind, pattern in LABELLED:
        for match in pattern.finditer(text):
            add(*match.span("value"), 1, kind)
    for match in CN_ID.finditer(text):
        if cn_id_valid(match.group()):
            add(*match.span(), 1, "CN_ID")
    for match in BANK_CARD.finditer(text):
        if luhn_valid(re.sub(r"[- ]", "", match.group())):
            add(*match.span(), 2, "BANK_CARD")
    for match in IBAN.finditer(text):
        if iban_valid(match.group()):
            add(*match.span(), 1, "BANK_CARD")
    for pattern in (KNOWN_KEY, JWT):
        for match in pattern.finditer(text):
            add(*match.span(), 0, "CREDENTIAL")
    for pattern, kind in (
        (EMAIL, "EMAIL"),
        (PHONE, "PHONE"),
        (JP_PHONE, "PHONE"),
        (USER_PATH, "USER_PATH"),
        (HOST, "HOST"),
    ):
        for match in pattern.finditer(text):
            add(*match.span(), 2, kind)
    for match in USER_ID.finditer(text):
        add(*match.span("value"), 1, "USER_ID")
    for pattern in (IPV4, IPV6):
        for match in pattern.finditer(text):
            try:
                ipaddress.ip_address(match.group())
            except ValueError:
                continue
            add(*match.span(), 2, "IP")
    for term in terms:
        for match in re.finditer(re.escape(term), text, re.I):
            add(*match.span(), 1, "TERM")

    # Merge intersecting detections. No partially overlapping suffix may escape masking.
    merged: list[tuple[int, int, int, str]] = []
    for start, end, priority, kind in sorted(spans):
        if merged and start < merged[-1][1]:
            old_start, old_end, old_priority, old_kind = merged.pop()
            if old_priority <= priority:
                priority, kind = old_priority, old_kind
            merged.append((old_start, max(old_end, end), priority, kind))
        else:
            merged.append((start, end, priority, kind))
    if _spans is not None:
        _spans.extend(merged)
    counts: Counter = Counter()
    identities: dict[tuple[str, str], str] = {}
    generated: dict[tuple[str, str], str] = {}
    namespace = secrets.token_hex(4)
    parts, cursor = [], 0
    for start, end, _, kind in merged:
        counts[kind] += 1
        key = kind, text[start:end]
        if kind == "CREDENTIAL":
            replacement = "<REMOVED>"
        else:
            if key not in identities:
                value = text[start:end]
                if kind in {"JP_IDENTITY", "USER_ID"}:
                    value = value.strip("\"'")
                if mapper:
                    identities[key] = mapper(kind, value)
                else:
                    identities[key] = identity_marker(namespace, kind, value, generated)
                    generated[kind, value] = identities[key]
            replacement = identities[key]
        original = text[start:end]
        if (
            kind in {"CREDENTIAL", "JP_IDENTITY", "USER_ID"}
            and original[:1] in {'"', "'"}
            and original[-1:] == original[:1]
        ):
            replacement = original[0] + replacement + original[-1]
        parts.extend((text[cursor:start], replacement))
        cursor = end
    parts.append(text[cursor:])
    sanitized = "".join(parts)
    if not merged:
        sanitized = safe_text(raw)
    if not output and len(sanitized.encode("utf-8")) > MAX_SANITIZED_BYTES:
        return {"blocked": "SANITIZED_BUDGET_EXCEEDED"}
    # Raw values and the temporary identity map are never returned or persisted.
    return {
        "text": sanitized,
        "line_count": text.count("\n") + 1,
        "findings": [
            {
                "type": kind.lower(),
                "count": count,
                "action": "remove" if kind == "CREDENTIAL" else "replace",
            }
            for kind, count in sorted(counts.items())
        ],
        "controls_removed": text != raw.replace("\r\n", "\n").replace("\r", "\n"),
    }
