"""Names of secrets and of amounts (2026-12-24): which headings, keys and labels say that
what stands beside or under them is a password, a key, a token - or a price.

One place for all: the kernel's text rules (privacy), JSON keys (json_text, preserving) and
table headings (file_desk). A label counts by what it is the name OF: "登录密码", "DB password",
"apiKey (prod)" name a secret; "密码强度", "Token count", "Password policy", "忘记密码" do not.
"""

import re
import unicodedata

LABEL_LENGTH = 40  # longer than this is a sentence, not a heading

# Chinese and Japanese names of a secret, anywhere in a text -------------------------------
CJK_SECRET = (
    r"密码|密碼|口令|令牌|密钥|密鑰|密匙|秘钥|秘鑰|私钥|私鑰|暗码|暗碼|密语"
    r"|暗号化?キー|助记词|助記詞|恢复码|恢復碼|恢复代码|激活码|授权码|授權碼|注册码|许可证号"
    r"|验证码|驗證碼|认证码|動態碼|动态码|安全码"
    r"|提取码|访问码|解压码|开门码|兑换码|认证号码|登录凭证|登录凭据|访问凭证|访问凭据"
    r"|连接串|连接字符串|接続文字列|解凍パス|開封パス|認証番号|確認番号"
    r"|パスワード|パスコード|パスフレーズ|トークン|秘密鍵|秘匿鍵|暗証番号|合言葉|ニーモニック"
    r"|シークレット(?:キー)?|(?:API|アクセス|ライセンス|プロダクト|認証)キー"
    r"|認証コード|認可コード|確認コード|PINコード|PIN码"
)
# "忘记密码", "パスワード変更": something done with a password, not the password. ("新密码",
# "修改后密码", "重置后的密码" are passwords.)
CJK_ACT = re.compile(
    r"(?:忘记|忘了|忘記|修改|更改|变更|更换|找回|输入|取消|无需|没有"
    r"|扫描|保存|删除|轮换|泄露|查看|获取|申请|生成|复制|使用|保护|管理|检查|验证|校验|加密|解密"
    r"|发送|空"
    r"|变更了|のない|なし|不明な)(?:了|过)?$"
)
CJK_FILLER = re.compile(
    r"(?:的)?(?:確認用?|再入力|确认|值|明文|内容|原文|信息|情報|字符串|文字列|栏|欄|列|一览|列表)$"
)
# "密码-ERP", "密码ERP": which password it is
CJK_WHICH = re.compile(r"(?i)(?:" + CJK_SECRET + r")[A-Za-z0-9]{1,12}$")
CJK_NAME = re.compile(r"(?i)(?P<before>.*?)(?:" + CJK_SECRET + r")$", re.S)

# English names, word by word ----------------------------------------------------------------
SINGLE = {
    *("password", "passwords", "passwd", "passphrase", "passcode", "pwd", "pswd", "psw", "pw"),
    *("secret", "secrets", "token", "apikey", "apikeys", "accesskey", "privatekey", "secretkey"),
    *("credential", "credentials", "cookie", "cookies", "bearer", "jwt", "otp", "totp", "mnemonic"),
    *("psk", "cvv", "cvc", "cvv2", "passkey", "pincode", "ak", "sk", "sessionid", "authkey"),
    "authorization",
}
GLUED = re.compile(
    r"[a-z0-9]+(?:password|passwd|passphrase|passcode|pwd|apikey|accesskey|secretkey|privatekey"
    r"|token|secret)$"
)
KEY_OF = {
    *("api", "access", "private", "secret", "app", "application", "license", "licence", "product"),
    *("activation", "encryption", "decryption", "signing", "ssh", "auth", "account", "storage"),
    *("master", "shared", "service", "session", "webhook", "aes", "rsa", "gpg", "pgp", "deploy"),
    *("subscription", "consumer", "client", "security", "recovery", "backup", "wifi", "wpa", "wep"),
    *("bot", "admin", "server", "hmac", "ssl", "tls", "openai", "deepseek", "azure", "aws"),
}
CODE_OF = {
    *("security", "recovery", "backup", "activation", "verification", "auth", "authorization"),
    *("access", "pin", "login", "otp", "door", "alarm", "unlock", "redeem", "voucher", "entry"),
}
TOKENS_OF = {"access", "api", "auth", "refresh", "bearer", "session", "id", "device", "personal"}
PHRASE_OF = {"seed", "recovery", "pass", "mnemonic", "backup", "secret"}
ACTS = {
    *("has", "is", "needs", "need", "require", "requires", "required", "show", "hide", "forgot"),
    *("forget", "reset", "change", "changed", "update", "enable", "use", "uses", "max", "min"),
    *("no", "without", "next", "page", "total", "continuation", "cancellation", "cancel", "total"),
    *("get", "set", "create", "generate", "parse", "verify", "validate", "check", "find", "load"),
    *("save", "store", "build", "make", "encode", "decode", "issue", "revoke", "missing", "bad"),
    *("input", "output", "prompt", "completion", "count", "used", "usage", "cached", "average"),
}
FILLER = {
    *("value", "values", "string", "text", "plain", "plaintext", "cleartext", "clear", "raw"),
    *("current", "hash", "field", "column", "here", "again", "repeat", "repeated", "confirm"),
    *("confirmation", "confirmed", "new", "old", "previous", "backup", "main", "default", "base"),
    *("prod", "production", "dev", "development", "test", "testing", "staging", "stage", "qa"),
    *("ci", "live", "sandbox", "local", "pem", "v", "us", "eu", "jp", "cn"),
}
OF = {"for", "of", "in", "at", "on", "to", "per", "by", "from", "with", "used"}
# Words that only sometimes name a secret: what stands under them is left out only where it
# looks like one ("Key | Value", "Pass | Fail", "Pin | Signal" are ordinary tables).
WEAK = {"pin", "pins", "pass", "auth", "key", "keys", "session", "tokens", "webhook", "access"}
WEAK_CJK = re.compile(
    r"(?:暗号|凭证|憑證|凭据|認証|登录(?:信息)?|ログイン(?:情報)?|账号信息|アカウント(?:情報)?|鍵)$"
)

REMARK = re.compile(r"[(\[{<【《「『][^()\[\]{}<>【】《》「」『』]*[)\]}>】》」』]")
PARTS = re.compile(r"[/|、,;&+\r\n]| and | or |以及|(?<=[^\s])[和与及或と](?=[^\s])")
WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def _plain(text):
    text = unicodedata.normalize("NFKC", text).strip().strip("*_`#\"' \t").rstrip(":=").strip()
    bare = REMARK.sub(" ", text).strip()
    return bare or text.strip("()[]{}<>【】《》「」『』 ")


def words_of(text):
    """The words of a heading or a key: "dbPassword", "DB_PASSWORD", "db password" alike."""
    return [word.lower() for word in WORDS.findall(text)]


COUNTED = re.compile(
    r"(?i)(?:输入|输出|消耗|剩余|使用|每千|平均|缓存|总|共|入力|出力|消費|合計|合计"
    r"|累计)(?:的)?\s*tokens?$"
)


def _part(part):
    """0: names no secret; 1: may name one; 2: names one."""
    part = part.strip().rstrip("0123456789①②③④⑤ _-.#")
    if part.startswith("/") or COUNTED.search(part):
        return 0  # "/auth/token", "输入Token": a path, a number of tokens
    compact = re.sub(r"[\s_\-.]+", "", part)
    compact = CJK_FILLER.sub("", compact) or compact
    named = CJK_NAME.fullmatch(compact)
    if named:
        return 0 if CJK_ACT.search(named.group("before")) else 2
    if CJK_WHICH.fullmatch(compact):
        return 2
    if re.search(r"[^\x00-\x7f]", re.sub(r"^[^\x00-\x7f]+", "", compact)):
        return 1 if WEAK_CJK.search(compact) else 0  # ends in other than a plain word
    words = words_of(re.sub(r"^[^\x00-\x7f]+", "", part))
    for place, word in enumerate(words):
        if word in OF and place:
            words = words[:place]
            break
    while (
        len(words) > 1
        and words[-2] != "connection"
        and (words[-1] in FILLER or words[-1].isdigit())
    ):
        words.pop()
    if not words:
        return 1 if WEAK_CJK.search(compact) else 0
    last, before = words[-1], words[-2] if len(words) > 1 else ""
    if words[0] in ACTS and len(words) > 1:
        return 0
    if (
        last in SINGLE
        or GLUED.fullmatch(last)
        or (last in {"key", "keys"} and before in KEY_OF)
        or (last in {"code", "codes"} and before in CODE_OF)
        or (last == "tokens" and before in TOKENS_OF)
        or (last in {"phrase", "phrases", "words"} and before in PHRASE_OF)
        or (before, last) in {("connection", "string"), ("session", "id"), ("ssh", "key")}
        or (last == "pass" and before)
        or (last == "pin" and before)
    ):
        return 2
    return 1 if last in WEAK else 0


def secret_strength(text):
    """Of a heading or a key: 0 names no secret, 1 may name one, 2 names one."""
    if not isinstance(text, str) or len(text.strip()) > LABEL_LENGTH:
        return 0
    plain = _plain(text)
    if not plain or len(re.findall(r"[^\x00-\x7f]", plain)) > 18:
        return 0
    parts = PARTS.split(plain)
    if len(parts) > 1 and any(part.strip().lower() == "pass" for part in parts):
        return 2  # "ID/Pass"
    return max(_part(part) for part in parts)


# What a secret looks like --------------------------------------------------------------------
# Not a secret by itself: the name of a procedure, a date, an amount, an address of a page.
PROCEDURE = (
    r"(?:AES|RSA|SHA|MD[245]|HMAC|3?DES|ECC|ECDSA|EdDSA|Ed25519|X25519|SM[234]|UTF|GBK|Base(?:32"
    r"|58|64)"
    r"|OAuth|JWT|PBKDF2|bcrypt|scrypt|argon2|HS|RS|ES|TLS|SSL|WPA|WEP|OAUTH"
    r"|v?\d+\.\d+)[-_./A-Za-z0-9]{0,12}"
    r"(?![!-(*+/-9<-\\^-|~-])"  # (a comma, a full stop or a bracket may follow)
)
LOOKS = re.compile(
    r"(?!(?i:" + PROCEDURE + r"))(?!(?i:https?|ftp)://)(?=[!-~]*[0-9])(?=[!-~]*[A-Za-z])[!-~]{6,}"
)
LOOSE = re.compile(
    r"(?=\S*[a-z])(?=\S*[A-Z])(?=\S*[0-9])[!-~]{8,}"
    r"|(?=\S*[A-Za-z])(?=\S*[0-9])(?=\S*[!#$%^&*])[!-~]{8,}"
)
STRONG = re.compile(r"(?=[!-~]*[0-9])(?=[!-~]*[a-z])(?=[!-~]*[A-Z])[!-~]{12,}|[0-9a-f]{24,}")
DATE = re.compile(
    r"\d{2,4}\s*[-/.年]\s*\d{1,2}(?:\s*[-/.月]\s*\d{1,4}\s*日?)?(?:[ T]\d{1,2}:\d{2}.*)?"
)
NUMBER = re.compile(r"[\s¥$€£]*[-+(]?\d[\d,.\s]*\)?\s*(?:%|円|元|万|萬|千|k|K|[^\W\d]{1,3})?\s*")


def plain_words(cell):
    """A cell with no Latin letter and no digit in it: not a password."""
    text = unicodedata.normalize("NFKC", cell)
    return not re.search(r"[A-Za-z0-9]", text)


def looks_secret(cell):
    """A value that looks like a password or a code when it stands beside such a label."""
    text = unicodedata.normalize("NFKC", cell).strip()
    if prose(text):
        return holds_strong(text)
    if DATE.fullmatch(text) or (NUMBER.fullmatch(text) and not re.fullmatch(r"\d{4,10}", text)):
        return False
    if re.fullmatch(r"\d{4,10}", text):
        return True
    if len(text) < 4 or re.search(r"\s", text) or not re.search(r"[A-Za-z0-9]", text):
        return False
    # letters and digits together, or a sign inside ("ab@cd", "x!y")
    mixed = re.search(r"[0-9]", text) and re.search(r"[A-Za-z]", text)
    return bool(mixed or re.search(r"[!#$%&*+=?@^~]", text))


def prose(cell):
    """A cell that is a sentence, not a value."""
    text = unicodedata.normalize("NFKC", cell)
    return len(re.findall(r"[\u3040-\u30ff\u3400-\u9fff]", text)) >= 6 or len(text.split()) > 6


def holds_strong(cell):
    """A sentence with something in it that looks very much like a password."""
    words = re.findall(r"[!-~]{8,}", unicodedata.normalize("NFKC", cell))
    return any(LOOSE.fullmatch(word) and "://" not in word for word in words)


def looks_strong(cell):
    text = unicodedata.normalize("NFKC", cell).strip()
    return bool(STRONG.fullmatch(text))


# Amounts --------------------------------------------------------------------------------------
CJK_AMOUNT = re.compile(
    r"价|價|価|金额|金額|成本|原価|単価|値段|利润|利益|毛利|粗利|折扣|値引|見積|报价|報價"
    r"|売上|销售额|仕入|合计|合計|小计|小計|总计|總計|総計|总额|總額|総額|费|費|预算|予算"
    r"|工资|给与|給与|薪|报酬|報酬|奖金|賞与|全勤|绩效|月給|日給|時給|基本給|支給|年収|年俸|支払済"
    r"|已付|未付"
    r"|健康保険|厚生年金|雇用保険|介護保険|所得税|住民税|个税|公积金|控除|手取り|实发|应发|手当"
    r"|社保(?!号|卡|编)|医保|养老|失业|工伤|补贴|津贴|提成|扣款|代扣|掛率|料率|折后"
    r"|余额|余額|差额|差額|税额|税額|[购購残価]額|采购额|购买额|交易额|成交额"
)
# "评价", "価値観": not a price. "价格更新日期", "合計人数", "費用負担者": names something else.
CJK_OTHER = re.compile(
    r"(?i:no|id)$|评价|評價|評価|价值|價值|価値|代价|廉价|性价比|物价局|费心|费时|学费生|消费者"
    r"|消費者|经费来源"
    r"|無料|(?:日期|日付|时间|時間|日|人数|人|者|编号|番号|号|號|卡号|中心|部门|部門|部|状态"
    r"|状況|说明"
    r"|备注|備考|名|名称|方式|方法|条件|依据|根拠|等级|来源|理由|原因|件数|個数|数量|単位|单位|科目"
    r"|类型|種類|种类|有无|有無|区分|変更|调整|策略|観|观)$"
)
AMOUNT_WORDS = {
    *("price", "prices", "cost", "costs", "amount", "amounts", "margin", "profit", "discount"),
    *("discounts", "revenue", "salary", "salaries", "wage", "wages", "total", "totals", "subtotal"),
    *("budget", "fee", "fees", "sales", "turnover", "expense", "expenses", "msrp", "rrp", "quote"),
    *("pricing", "payment", "payments", "bonus", "tax", "vat", "charge", "charges", "earnings"),
    *("pay", "disc", "gross", "net", "ltv", "spend", "spent", "payable", "receivable", "owed"),
    *("income", "balance", "unitprice", "totalprice", "totalamount", "totalcost", "deposit"),
}
AMOUNT_FILLER = {
    *("usd", "eur", "jpy", "cny", "rmb", "yen", "gbp", "hkd", "krw", "twd", "k", "m", "mn"),
    *("due", "paid", "rate", "ratio", "estimate", "estimated", "actual", "value"),
    *("excl", "incl", "excluding", "including", "included", "excluded", "ytd", "q", "fy", "h"),
    *("percent", "pct", "plan", "planned", "target", "forecast", "before", "after", "ex", "inc"),
    *("breakdown", "details", "detail", "list", "structure", "history", "sum", "sheet", "table"),
    *("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"),
}
TIMES = re.compile(
    r"(?:19|20)\d\d\s*(?:年度?|财年)?|\d{1,2}\s*月(?:份|分)?|[QqHh][1-4]"
    r"|第?[一二三四1-4]\s*(?:季度|四半期)"
    r"|FY\s*\d{2,4}|上半年|下半年|上期|下期"
)


def amount_name(text):
    """A heading or a key that names a price or an amount."""
    if not isinstance(text, str) or not 0 < len(text.strip()) <= LABEL_LENGTH:
        return False
    plain = TIMES.sub(" ", _plain(text)).strip()
    return any(_amount_part(part) for part in PARTS.split(plain))


def _amount_part(part):
    if re.search(
        r"(?i)(?:hourly|daily|day|bill(?:ing)?|pay|unit|wage|labou?r)[ _]?rate$", part.strip()
    ):
        return True
    if re.search(r"(?:社保|医保|公积金|养老|失业)[^号卡]{0,3}(?:个人|公司|单位)", part):
        return True
    compact = re.sub(r"[\s_\-.:%#0-9]+", "", part)
    if CJK_AMOUNT.search(compact):
        return not CJK_OTHER.search(compact)
    words = [word for word in words_of(part) if not word.isdigit()]
    for place, word in enumerate(words):
        if word in OF | {"per", "after", "before", "excluding", "including"} and place:
            words = words[:place]
            break
    while len(words) > 1 and words[-1] in AMOUNT_FILLER:
        words.pop()
    return bool(words) and words[-1] in AMOUNT_WORDS


# Labels in running text (the kernel's rules; privacy.redact runs them on the NFKC form) -------
# One value: quoted, or up to the next space or closing bracket. An "&" ends it only where the
# next parameter of an address (&name=) or a command (&&) follows: a password may hold an "&".
QUOTED = r"""(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|'(?:[^'\\\r\n]|\\[^\r\n])*')"""
AMP = r"""&(?!&|(?:amp;)?[\w.%\[\]-]*=|[\s"'}\]\)]|$)"""
# A closing bracket belongs to the value where a letter, a digit or a sign goes on after it.
INNER = r"[)\]}](?=[A-Za-z0-9#@!$%^*])"
VALUE = "(?:" + QUOTED + r"|(?:[^\s}&\]\)]|" + INNER + "|" + AMP + ")+)"
# The same in the signs a password is made of: it ends where Chinese or Japanese goes on.
ASCII_VALUE = "(?:" + QUOTED + r"|(?!<|(?i:https?|ftp)://)"
ASCII_VALUE += r"(?:[!-%'(*-\\^-|~]|" + INNER + "|" + AMP + "){3,})"
# "密码是 x", "password x": no sign says that a value follows, so it must look like one.
_MEASURE = (
    r"(?![0-9]+(?:\.[0-9]+)?(?:[umn]s|sec|k?w|[kmg]?hz|[cmkµu]m|mm|kg|[mk]?v|m?a|[kmgt]i?b|px"
    r"|pcs|%)\b)"
)
A_FILE = (
    r"(?![!-~]*\.(?:ps1|json|md|py|txt|js|mjs|ts|tsx|cmd|bat|sh|html?|csv|xlsx?|docx?|pdf|log|toml"
    r"|ya?ml|ini|conf|cfg|java|go|rs|vue|php|sql|xml)\b)"
)
LOOKS_VALUE = (
    _MEASURE + A_FILE + r"(?!(?i:" + PROCEDURE + r"))(?![<:=,.;*`'\"]|(?i:https?|ftp)://)"
    r"(?=[!#-&*-;=-~]{0,64}?[0-9])(?=[!#-&*-;=-~]{0,64}?[A-Za-z])"
    r"(?:[!#-%*-;=-~]|" + AMP + "){6,}"
)
GAP = r"[^\S\r\n]{0,8}"
_KEYED = r"(?:api|access|private|secret|license|encryption|signing|ssh|auth|app|account|master)"
# "password", "DB_PASSWORD", "dbPassword", "API key", "client secret" ...
LATIN = (
    r"(?:[A-Za-z0-9_-]*(?:password|passwd|passphrase|passcode|pwd|token|credentials?"
    r"|secret(?:[ _-]?(?:access[ _-]?)?key)?|" + _KEYED + r"[ _-]?key|client[ _-]?secret)"
    r"|(?:[A-Za-z0-9]+[_-])*(?:cookie|set[_-]cookie|authorization|session(?:[_-]?id)?|pw))"
)
_REMARK = r"""["'`*]{0,3}(?:""" + GAP + r"""[(\[][^()\[\]\r\n]{0,24}[)\]])?["'`*]{0,3}"""
_SIGN = GAP + r"(?::=|=>|[:=])" + GAP
# The labels of the first version: after one of them an empty line or an open quotation mark
# refuses the whole text, and as a JSON key it takes everything under it away.
PLAIN_LABEL = re.compile(
    r"""(?i)(?<![\w-])["']?(?:(?:[A-Za-z0-9]+[_-])*"""
    r"(?:password|passwd|pwd|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|token|client[_-]?secret|secret(?:[_-](?:access[_-])?key)?|"
    r"private[_-]?key|cookie|set[_-]cookie|authorization|session(?:[_-]?id)?)"
    r"""|密码|口令|令牌|密钥|パスワード|トークン|秘密鍵)["']?[ \t]*[:=][ \t]*"""
)


# "密码" and its value with a few words in between, none of them a Latin letter or a digit.
BETWEEN = r"[^\n!-~]{0,12}"
# "密码错误返回 E1001", "密码框 input2", "重置密码接口 /api/v2": about passwords, none of them one.
ITSELF = (
    r"(?!\s{0,2}(?:错误|錯誤|失败|不正确|不符|不一致|长度|强度|复杂度|位数|次数|接口|框|输入框"
    r"|页面|界面"
    r"|按钮|字段|字段名|列|表|功能|模块|组件|格式|类型|规则|策略|校验|验证|加密|哈希|算法|过期"
    r"|有效期|不能"
    r"|必须|至少|最少|最多|不少于|エラー|が違|が間違|が正し|の?長さ|欄|画面|機能|ポリシー"
    r"|の?有効期限|を忘れ"
    r"|を?再設定|が一致|は必ず|リセット))"
)
LOOKS_SHORT = (  # four signs at least: a letter and a digit, or a letter and one of @#!$%^&*
    r"(?!(?i:"
    + PROCEDURE
    + r"))(?![<:=,.;*`'\"/]|(?i:https?|ftp)://|(?i:ietf|urn|oauth):)"
    + A_FILE
    + r""
    r"(?=[!#-&*-;=-~]{0,64}?[A-Za-z])(?=[!#-&*-;=-~]{0,64}?[0-9@#$%^&*!])"
    r"(?:[!#-%*-;=-~]|" + AMP + "){4,64}"
)
PLAIN_WORD = r"(?!(?i:null|none|true|false|string|password|admin|user|root|token|md5)\b)[a-z]{5,24}"
# Digits that can be a password: not a year, a number of things, a telephone number.
DIGITS = (
    r"(?<![0-9.,])(?!(?:19|20)[0-9]{2}(?:[^0-9]|$))[0-9]{4,10}"
    r"(?![0-9]|[.,:/-][0-9]|\s*(?:年|月|日|位|个|次|天|元|円|人|分|秒|字|%|倍))"
)
ABOUT_A_PASSWORD = (
    r"(?:required|needed|incorrect|wrong|invalid|correct|valid|missing|empty|blank|weak|strong"
    r"|never"
    r"|always|stored|hashed|optional|visible|hidden|still|about|given|shown|under|above|below|there"
    r"|where|right|undefined|different|identical|unknown|simple|short|longer|public|private|secret"
    r"|also|same|case|used|only|your|just|being|random|[a-z]+(?:ed|ing|ly|able|ible))\b"
)
# Eight signs or more, letters, digits and one of !@#$%^&* among them, in one word.
UNMISTAKABLE = (
    r"(?-i:(?![A-Za-z0-9._%+-]{1,40}@[A-Za-z0-9-]{1,40}[.][A-Za-z]{2})"
    r"(?=[A-Za-z0-9@#$%^&*!._-]{8,40}(?![A-Za-z0-9/(\[{<=+'\"]))(?=[^\s0-9]{0,40}[0-9])"
    r"(?=[^\sA-Z]{0,40}[A-Z])(?=[^\sa-z]{0,40}[a-z])[A-Za-z0-9._-]{1,30}[@#$%^&*!]"
    r"[A-Za-z0-9@#$%^&*!._-]{1,38})"
)
WORD_IN_QUOTES = r"""["'](?P<value>[^\s"'<>]{3,100})["']"""
# Small and capital letters and digits, twelve at least; or a long number in base 16.
VERY = (
    r"(?P<value>(?-i:(?=[!#-&*-;=-~]{0,64}?[0-9])(?=[!#-&*-;=-~]{0,64}?[a-z])"
    r"(?=[!#-&*-;=-~]{0,64}?[A-Z])[!#-&*-;=-~]{12,}|[0-9a-f]{24,}))"
)


_BOTH = (
    r"(?:(?:账号|帐号|账户|用户名?|ユーザー名?|アカウント|user(?:name)?|ID|login|account)"
    r"[/和、与&]?(?:密码?|パスワード|pass(?:word)?|PW|pwd)|账密|帐密)(?:分别)?"
)


A_CJK_LABEL = re.compile(CJK_SECRET + "|暗号", re.I)
A_LATIN_LABEL = re.compile(
    r"(?i)pass|pwd|pw|token|credential|secret|key|cookie|authorization|session"
)
A_LABEL = re.compile(A_CJK_LABEL.pattern + "|" + A_LATIN_LABEL.pattern.removeprefix("(?i)"), re.I)
BEGINS_WITH = {}


def _rule(pattern):
    parts = {
        "{CJK}": "(?:" + CJK_SECRET + "|暗号)",
        "{LATIN}": "(?<![A-Za-z0-9_-])" + LATIN,
        "{REMARK}": _REMARK,
        "{SIGN}": _SIGN,
        "{JOIN}": GAP
        + r"(?::=|=>|->|[:=|]|[\u2013\u2014]{1,2}|(?<=\s)-(?=\s)|已?(?:改为|改成|设为|是|为|為)"
        + r"|は|が|(?:is|was|are)(?=\s))"
        + GAP,
        "{QUOTE}": r"""["'`*(\[「『“”‘’]{0,3}(?:<(?!PS:|REMOVED))?""",
        "{GAP}": GAP,
        "{VALUE}": "(?P<value>" + VALUE + ")",
        "{ASCII}": "(?P<value>" + ASCII_VALUE + ")",
        "{LOOKS}": "(?P<value>" + LOOKS_VALUE + ")",
        "{VERY}": VERY,
    }
    first = re.sub(r"^(?:\(\?<![^()]*\))*", "", pattern)
    for name, part in parts.items():
        pattern = pattern.replace(name, part)
    rule = re.compile(pattern, re.I)
    if first.startswith("{CJK}"):
        BEGINS_WITH[rule.pattern] = A_CJK_LABEL
    elif first.startswith("{LATIN}"):
        BEGINS_WITH[rule.pattern] = A_LATIN_LABEL
    elif first.startswith("(?:{CJK}|{LATIN})"):
        BEGINS_WITH[rule.pattern] = A_LABEL
    return rule


def rules_for(text):
    """The rules that can find something in a text: most begin with the name of a secret, and
    most texts hold no such name."""
    seen = {None: True}
    for rule in CREDENTIAL_WAYS:
        hint = BEGINS_WITH.get(rule.pattern)
        if hint not in seen:
            seen[hint] = bool(hint.search(text))
        if seen[hint]:
            yield rule


CREDENTIAL_WAYS = (
    # password: x (whatever x is), dbPassword=x
    re.compile(PLAIN_LABEL.pattern + "(?P<value>" + VALUE + ")"),
    # (but not input[type="password"]:focus)
    _rule(r"""{LATIN}["']?(?:\][ \t]*=>?|[ \t]*(?:=>|[:=]))[ \t]*{ASCII}"""),
    # an indented block of YAML; name and value on two lines; define('DB_PASSWORD', 'x')
    _rule(r"""{LATIN}["']?[ \t]*:[ \t]*[|>][-+]?[ \t]*\n[ \t]+(?P<value>[^\n]{3,400})"""),
    _rule(
        r"""name["']?[ \t]*:[ \t]*["']?{LATIN}["']?[ \t]*,?[ \t]*\n[ \t]*["']?value["']?"""
        r"""[ \t]*:[ \t]*{ASCII}"""
    ),
    _rule(
        r"(?:define|set|put|get|getenv|setenv|setProperty|config|env)"
        r"""\([ \t]*["'](?:{LATIN}|(?-i:[A-Z_]{0,30}PASS))["'][ \t]*,"""
        r"""[ \t]*(?P<value>""" + QUOTED + ")"
    ),
    # password: correct horse battery staple
    re.compile(
        r"(?i:password|passphrase|passcode|密码|パスワード)[ \t]*[:=][ \t]*"
        r"(?P<value>[a-z]{3,12}(?:[ ][a-z]{3,12}){2,7})(?=[ \t]*(?:\n|$))"
    ),
    # 登录密码: x, 管理员パスワード(初期): x, "WiFi密码": "x"
    _rule("{CJK}{REMARK}{SIGN}{ASCII}"),
    # password (prod): x, **password**: x, 密码是「x」, パスワードは x, token -> x, API key | x
    _rule("(?:{CJK}|{LATIN}){REMARK}{JOIN}{QUOTE}{LOOKS}"),
    # the value on the next line
    _rule(
        r"(?<![,|\t])(?<![,|] )(?:{CJK}|{LATIN}){REMARK}{GAP}(?:[:=]|は|是)?{GAP}\n"
        r"{GAP}{QUOTE}{LOOKS}"
        r"""[)\]"'`*」』”。、;]{0,3}{GAP}(?=\n|\Z)"""
    ),
    _rule(r"(?:{CJK}|{LATIN}){REMARK}{GAP}(?:[:=]|は|是){GAP}\n{GAP}{QUOTE}{VERY}"),
    # 密码 x, 密码x, 密码改成了 x, 密码我记得是x, パスワードを「x」に: some words in between
    _rule(r"{CJK}" + ITSELF + BETWEEN + r"{QUOTE}{GAP}{QUOTE}(?P<value>" + LOOKS_SHORT + ")"),
    _rule(r"{CJK}[^\n\"'`<>{}=:。]{0,40}[:=]{GAP}{QUOTE}(?P<value>" + LOOKS_SHORT + ")"),
    # 密码是zhimakaimen, パスワードはyamadaです, 密码 88888888
    _rule(
        r"{CJK}{GAP}(?:已?(?:改为|改成|设为|是|为|為)|は|が|→|->){GAP}{QUOTE}"
        r"(?P<value>" + PLAIN_WORD + r")(?![!-~])"
    ),
    _rule(r"{CJK}" + ITSELF + BETWEEN + r"{QUOTE}(?P<value>" + DIGITS + ")"),
    _rule(
        r"(?:用户名?|账号|帐号|账户|root|admin|ID|ユーザー|アカウント)[^\n]{0,40}\s{CJK}\s{1,4}"
        r"(?P<value>" + PLAIN_WORD + r")(?![!-~])"
    ),
    # a name and a password together: 账号密码: admin / x, ID/PW: a / x, 登录 admin x
    _rule(
        r"(?:" + _BOTH + r"){GAP}(?:[:=]|是|为|は){GAP}[!-.0-~]{1,40}"
        r"(?:{GAP}[/,|和、]{GAP}|[ ]{1,4})"
        r"(?P<value>[!-~]{4,64})"
    ),
    _rule(
        r"(?:" + _BOTH + r"){GAP}[!-.0-~]{1,40}(?:{GAP}[/,|和、]{GAP}|[ ]{1,4})"
        r"(?P<value>" + LOOKS_SHORT + ")"
    ),
    _rule(
        r"(?:登录|登陆|管理员|账号|帐号|账户|用户名|ログイン|アカウント|ユーザー名?"
        r"|(?<![A-Za-z0-9_-])(?:user(?:name)?|login)(?=[ \t]*[:=])){GAP}[:=]?{GAP}"
        r"[A-Za-z][!-.0-~]{1,39}?(?:{GAP}[/,|]{GAP}|[ ]{1,4})"
        r"(?![A-Za-z_-]{1,30}[=:])(?P<value>" + LOOKS_SHORT + ")"
    ),
    # it is still root / x; qa@example.com / x; password (currently x)
    _rule(
        r"(?<![A-Za-z0-9_/.-])(?:root|admin|administrator|sa|postgres|[A-Za-z0-9._%+-]{1,40}@"
        r"[A-Za-z0-9-]{1,40}(?:\.[A-Za-z0-9-]{1,40}){1,4})[ ]/[ ](?P<value>" + LOOKS_SHORT + ")"
    ),
    _rule(
        r"(?:{CJK}|password|passcode){GAP}\({GAP}(?:currently|now|当前|目前|现在|現在|是|为)?{GAP}"
        r"[:=]?{GAP}(?P<value>" + LOOKS_SHORT + r")\)"
    ),
    # of two passwords the second: 密码: a 或 b, パスワードがaからbに
    _rule(
        r"{CJK}{REMARK}[^\n!-~。、]{0,12}(?:[:=]{GAP})?{QUOTE}"
        r"(?:(?:(?=[!-.0-~]{0,40}?[0-9@#$%^&*!])[!-.0-~]{3,40}|admin|root|user|sa){GAP}/(?!/)"
        r"|[!-~]{3,40}?[^\n!-~]{0,6}(?:或|和|、|改成|改为|から|→|->|に))"
        r"{GAP}{QUOTE}(?P<value>" + LOOKS_SHORT + ")"
    ),
    # in quotation marks whatever it is: パスワードは「さくら2024」
    _rule(r"{CJK}{GAP}(?:[:=]|是|为|は|が|を)?{GAP}[「『“](?P<value>[^「」『』“”\n]{2,40})[」』”]"),
    # the label on one line, the password alone on the next
    _rule(
        r"(?:^|(?<=\n))[^\n,"
        r"|\t]{0,12}{CJK}{GAP}[:=]?{GAP}\n{GAP}(?P<value>[!-~]{4,40}){GAP}(?=\n|\Z)"
    ),
    _rule(r"(?:^|(?<=[\s,;]))密{GAP}:{GAP}(?P<value>[!-~]{4,64})"),
    # a licence: ABCD1-EFGH2-1234
    _rule(
        r"(?:序列号|注册号|シリアル番号|シリアル|ライセンス番号|(?<![A-Za-z])(?:licen[cs]e(?: key)?"
        r"|serial(?: (?:no|number))?|product key)(?![A-Za-z])){GAP}[:=]?{GAP}"
        r"(?P<value>(?=[A-Z-]{0,60}[0-9])[A-Z0-9]{4,8}(?:-[A-Z0-9]{4,8}){2,7})(?![A-Z0-9])"
    ),
    # password is x, password x, --token x, pass: x
    _rule(
        r"(?:password|passwd|passphrase|passcode|pwd)[ \t]{1,8}(?:(?:is|was|to)[ \t]{1,8})?"
        r"(?![A-Za-z_][\w.-]{0,40}=){QUOTE}{LOOKS}"
    ),
    _rule(
        r"(?<!\S)--?(?:[A-Za-z]{1,20}-){0,3}(?:password|passwd|pass|pwd|token|secret|api-?key|key)"
        r"""(?:[ \t]{1,8}|=)["']?{LOOKS}"""
    ),
    _rule(
        r"(?<!\S)--(?:[A-Za-z]{1,20}-){0,3}(?:password|passwd|pass|pwd)(?:[ \t]{1,8}|=)"
        r"(?P<value>" + QUOTED + r"|(?!(?:option|flag|value|argument|parameter|instead|which|where|"
        r"stdin|prompt|should|would|there)\b)[a-z]{5,24}(?=[ \t]*(?:\n|$|--?[a-z])))"
    ),
    _rule(r"\bdocker[ \t]+login\b[^\n]{0,80}?[ \t]-p[ \t]+(?P<value>[^\s]{3,64})"),
    _rule(r"(?:(?<![A-Za-z0-9])|(?<=_))(?:pass|pw)[ \t]{0,8}[:=][ \t]{0,8}{QUOTE}{LOOKS}"),
    _rule(r"(?:(?<![A-Za-z0-9])|(?<=_))pass[:=](?P<value>[!-~]{4,64})"),
    _rule(
        r"(?:(?<![A-Za-z0-9])|(?<=_))pass:[ \t]*(?P<value>" + PLAIN_WORD + r")(?=[ \t]*(?:\n|$))"
    ),
    _rule(
        r"(?:(?<![A-Za-z0-9])|(?<=_)"
        r"""|(?-i:(?<=[a-z])(?=P)))pass["']?[ \t]*[:=][ \t]*"""
        r"""(?!["'](?:fail|error|ok|success|warn|skip|block|pend)\w*["'])(?P<value>"""
        + QUOTED
        + ")"
    ),
    _rule(r"(?<![A-Za-z0-9])(?-i:AK|SK|PSK|OTP|JWT|CVV){SIGN}{LOOKS}"),
    # 登录密码: 芝麻开门123
    _rule(
        r"{CJK}{GAP}[:=]{GAP}(?=[^\s,。、;()「」\"']{0,24}[A-Za-z0-9])"
        r"(?P<value>[\u3040-\u30ff\u4e00-\u9fff][^\s,。、;()「」\"']{1,23})(?=[\s,。、;()「」\"']|$)"
    ),
    _rule(
        r"(?:^|[ \t(]|ID[ \t:]{0,3}[!-~]{1,40}[ \t])(?:PW"
        r"|PASS)(?![A-Za-z0-9_-])[ \t]{0,4}[:=]?[ \t]{0,4}{LOOKS}"
    ),
    _rule(
        r"\b(?:password|passcode)[ \t]{1,4}(?:is|was)[ \t]{1,4}{QUOTE}"
        r"(?P<value>(?!" + ABOUT_A_PASSWORD + r")[a-z]{5,24})(?=[\s.,;!\"'`]|$)"
    ),
    # on a command line, in XML, in a configuration
    _rule(r"\bmysql(?:dump|admin)?\b[^\n|;]{0,80}?[ \t]-p(?P<value>[^\s'\"-][^\s]{2,64})"),
    _rule(r"\bsshpass[ \t]+-p[ \t]{0,2}(?P<value>" + QUOTED + r"|[^\s]{3,64})"),
    _rule(
        r"\b(?:curl|wget|http)\b[^\n|;]{0,200}?[ \t](?:-u|--user|--proxy-user)[ \t=]{0,2}[\"']?"
        r"[^\s:\"']{1,64}:(?P<value>[^\s\"']{3,64})"
    ),
    _rule(r"\bnet[ \t]+user[ \t]+[^\s/]+[ \t]+(?P<value>[^\s/*][^\s]{3,64})"),
    _rule(
        r"\bnet[ \t]+use\b[^\n]{0,120}?\\\\[^\s]+[ \t]+(?P<value>[^\s/*][^\s]{3,64})"
        r"(?=[^\n]{0,40}/user:)"
    ),
    _rule(r"ConvertTo-SecureString[ \t]+(?:-String[ \t]+)?(?P<value>" + QUOTED + ")"),
    _rule(
        r"<(?P<tag>(?:[\w.-]{0,40}:)?[\w.-]{0,40}(?:password|passwd|pwd|secret|token|apikey|密码))"
        r"(?:\s[^<>]{0,200})?>(?P<value>[^<>\n]{3,200})</(?P=tag)>"
    ),
    _rule(
        r"(?:key|name|id)=[\"'][^\"'\n]{0,60}(?:password|passwd|pwd|secret|token|apikey)[\"']"
        r"[^<>\n]{0,40}?value=[\"'](?![{$<%])(?P<value>[^\"'\n]{3,200})(?=[\"'])"
    ),
    _rule(
        r"\b(?:_auth|client-key-data|\.dockerconfigjson)[\"']?[ \t]*[:=][ \t]*(?P<value>[!-~]{8,})"
    ),
    # access_token x - nothing says that a value follows, so x must look very much like one
    _rule(r"""{LATIN}(?:[ \t]{1,8}|(?=["'`*「“])){QUOTE}{VERY}"""),
    # key: x, 凭证: x - words that often name something else, so x must look very much like one
    re.compile(
        r"(?i:(?<![A-Za-z0-9_-])(?:key|auth|login)|凭证|憑證|凭据|認証|鍵|登录信息|ログイン情報)"
        + _REMARK
        + _SIGN
        + r"""["'`]?"""
        + VERY
    ),
    # in programs: setPassword("x"), auth=("bob", "x"), PASSWORD: string = "x", env.PASSWORD || "x"
    _rule(
        r"(?:(?:password|passwd)[ \t]*\(|(?:PSCredential|\.login|auth=|_auth)\([^()\n]{0,60},)"
        r"[ \t]*" + WORD_IN_QUOTES + r"[ \t]*\)"
    ),
    _rule(r"\b(?:identified[ \t]+by|password)[ \t]+" + WORD_IN_QUOTES),
    _rule(
        r"""{LATIN}["']?[ \t]{0,4}:?[ \t]{0,4}(?:string|str|String|&str)?[ \t]{0,4}"""
        r"(?:=|\|\||\?\?|\bor\b)[ \t]{0,4}"
        r"(?!.(?:default|unknown|none|anonymous|null|undefined|guest|main|memory)\b)"
        + WORD_IN_QUOTES
    ),
    _rule(
        r"{LATIN}[ \t]{0,4}=(?!=)[^\n\"'`=;]{1,60}(?:\|\||\?\?|\bor\b)[ \t]{0,4}"
        r"(?=[^\s]{0,60}[0-9])" + WORD_IN_QUOTES
    ),
    # the password hasn't changed, it is still X; in a chat: 密码换了 / 新的是 X
    _rule(
        r"(?:{CJK}|password|passcode)(?:[^\n]{0,80}\n){0,2}?[^\n]{0,80}?(?<![!-~])(?P<value>"
        + UNMISTAKABLE
        + r")(?![!-~](?<![,.;:)]))"
    ),
    _rule(r"""{LATIN}["'][^{}\n]{0,20}\{[^{}]{0,120}?default[ \t]*[:=][ \t]*""" + WORD_IN_QUOTES),
    _rule(
        r"<(?:entry|property|string|add|setting|param|item|field|value|key|var)\b[^<>\n]{0,60}="
        r"""["']{LATIN}["'][^<>\n]{0,60}>[ \t]*(?:<value>)?(?P<value>[^<>\s]{3,200})</"""
    ),
    _rule(r"""type=["']password["'][^<>\n]{0,120}?value=["'](?![${<])(?P<value>[^"'\n]{3,200})"""),
    _rule(r"\bconnect\((?:[ \t]*" + QUOTED + r"[ \t]*,){2}[ \t]*" + WORD_IN_QUOTES),
    # the hash of a password in an INSERT without the names of the columns
    _rule(r"\binsert\s+into\b[^;]{0,4000}?'(?P<value>[0-9a-f]{32}(?:[0-9a-f]{8}|[0-9a-f]{32})?)'"),
    _rule(r"(?<=[(,])'[^'\n]{1,40}'\s*,\s*'(?P<value>[0-9a-f]{32}(?:[0-9a-f]{8}|[0-9a-f]{32})?)'"),
    # on other command lines
    _rule(r"\b(?:7za?|rar|unrar)\b[^\n|;]{0,120}?[ \t](?-i:-p)(?P<value>[^\s\"'][^\s]{2,64})"),
    _rule(r"\b(?:zip|unzip)\b[^\n|;]{0,120}?[ \t](?-i:-P)[ \t]*(?P<value>[^\s]{3,64})"),
    _rule(r"\bredis-cli\b[^\n|;]{0,80}?[ \t]-a[ \t]+(?P<value>[^\s]{3,64})"),
    _rule(
        r"(?:\brequirepass|[ \t]-storepass|[ \t]-keypass|[ \t]/rp|\brclone[ \t]+obscure)"
        r"[ \t]+(?P<value>[^\s]{4,64})"
    ),
    _rule(r"\bopenssl\b[^\n|;]{0,120}?[ \t](?:-k[ \t]+|pass:)(?P<value>[^\s]{3,64})"),
    _rule(r"freerdp[^\n|;]{0,120}?[ \t]/p:(?P<value>[^\s]{3,64})"),
    _rule(
        r"""\becho[ \t]+["']?(?P<value>[^\s"'|$%][^\s"'|]{2,64})["']?[ \t]*\|[ \t]*"""
        r"(?:sudo[ \t]+-S|[^\n|]{0,80}?--password-stdin)"
    ),
    _rule(
        r"(?:jdbc:oracle:thin:|\b(?:sqlplus|sqlldr|expdp|impdp)[ \t]+)[\w.$#]{1,40}/"
        r"(?P<value>[^\s@/]{3,64})"
    ),
    _rule(r"\blogin[ \t]+[^\s]{1,64}\s+password[ \t]+(?P<value>[^\s]{3,64})"),
    _rule(
        r"(?:^|(?<=\n))[\w.*-]{1,80}:(?:[0-9]{2,5}|\*):[\w.*-]{1,64}:[\w.*-]{1,64}:"
        r"(?P<value>[^\s:]{3,64})(?=[ \t]*(?:\n|\Z))"
    ),
    _rule(
        r"(?<!\S)--(?:[a-z]{1,20}-){0,3}(?:token|secret|api-?key)(?:[ \t]{1,8}|=)"
        r"(?P<value>[a-z0-9]{12,64})(?![!-~])"
    ),
    _rule(r"\bcommunity[ \t]+(?P<value>[^\s]{3,64})(?=[ \t]+R[OW]\b)"),
    _rule(r"\b(?:password|secret)[ \t]+[0579][ \t]+(?P<value>" + LOOKS_SHORT + ")"),
    _rule(r"\b(?:x-)?api-?key[ \t]+" + WORD_IN_QUOTES),
    _rule(r"\bSNMP\b[^\n]{0,20}\bcommunity{REMARK}(?:[ _-]string)?{SIGN}(?P<value>[!-~]{3,64})"),
    # in an address: ?key=x, /services/x
    _rule(r"[?&](?:key|sig|signature|auth|code|pwd|pass)=(?P<value>[!%'-;=?-~]{8,200})"),
    _rule(r"/services/(?P<value>T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Z0-9]{16,40})"),
    _rule(r"hooks\.slack\.com/services/(?P<value>[!-~]{10,100})"),
    _rule(
        r"/(?:reset|verify|confirm|invite|activate|magic|token)[a-z_-]{0,16}/"
        r"(?P<value>(?=[a-z_-]{0,60}[0-9])[A-Z0-9_-]{20,200})"
    ),
    _rule(
        r"(?-i:\b[A-Z_]{0,30}AUTH(?:_CODE)?)[ ]{0,4}[:=]"
        r"[ ]{0,4}[\"'](?P<value>[A-Z0-9_-]{8,80})[\"']"
    ),
    # the password today is m4xq7z; Password for collection is "purple otter"
    _rule(r"\b(?:password|passcode)\b[^\n.,;:]{0,24}?[ ](?:is|was)[ ]{QUOTE}{LOOKS}"),
    _rule(
        r"\b(?:password|passcode|passphrase)\b[^\n.;:\"“]{0,30}[ ](?:is|was)[ ][\"“]"
        r"(?P<value>[^\"”\n]{3,60})[\"”]"
    ),
    _rule(
        r"\b(?:password|passcode|secret|api key)[ ][^\n:=\"'`(){}<>]{1,30}:[ ]{1,3}{QUOTE}{LOOKS}"
    ),
    _rule(
        r"\b(?:alarm|door|gate|keypad|safe"
        r"|lock)\b[^\n0-9]{0,16}\bcode[ :]{1,3}(?P<value>[0-9]{4,8})"
        r"(?![0-9])"
    ),
    _rule(
        r"(?:\bWi-?Fi|SSID|无线网?络?|無線(?:LAN)?){GAP}[:=]{GAP}[!-.0-~]{2,32}{GAP}[/,|]{GAP}"
        r"(?P<value>" + LOOKS_SHORT + ")"
    ),
    _rule(r"{CJK}[^\n\"'`<>{}=:。]{1,20}[:=]{GAP}(?P<value>[0-9]{6,10})(?![0-9年月日-])"),
    _rule(  # 密码是Zhang(123)
        r"{CJK}{GAP}(?:是|为|は|[:=]){GAP}(?P<value>(?=[A-Z(]{0,40}[0-9])[A-Z0-9]{1,30}"
        r"\([A-Z0-9]{1,16}\))(?![!-~])"
    ),
    _rule(
        r"(?:\bWi-?Fi|SSID|无线网?络?"
        r"|無線(?:LAN)?)[^\n:=]{0,10}{GAP}[:=]{GAP}[!-.0-~]{2,32}[ ]{1,4}"
        r"(?P<value>" + LOOKS_SHORT + ")"
    ),
    _rule(
        r"(?<![ァ-ヶー])パス{SIGN}[^\n!-~]{0,20}(?P<value>(?![!-~]{0,64}[\\/])" + LOOKS_SHORT + ")"
    ),
    _rule(  # パスフレーズは kumo no ito 88 です
        r"{CJK}{GAP}(?:は|が){GAP}(?P<value>[!-~]{2,40}(?:[ ][!-~]{1,40}){1,7}){GAP}(?:です"
        r"|になり|だ|。)"
    ),
    # Snowdrop!2026, wherever it stands
    re.compile(
        r"(?<![A-Za-z0-9._%+/@#$-])(?P<value>(?=[a-z]{0,20}[A-Z])(?=[A-Z]{0,20}[a-z])[A-Za-z]{3,20}"
        r"[!@$%^&*][0-9]{3,8}[!@#$%^&*]{0,3})(?![A-Za-z0-9.@/_-])"
    ),
    _rule(r"SSID[^\n]{0,60}(?:KEY|キー|PW|PSK)[ \t]*[:=][ \t]*(?P<value>[!-~]{6,64})"),
    _rule(r"(?:スキー|(?<![ァ-ヶー])キー){SIGN}{LOOKS}"),
    # 登录密码: 芝麻开门
    _rule(
        r"(?:登录|登陆|初始|默认|管理员|开机|Wi-?Fi|数据库|服务器|邮箱|后台|初期|ログイン|管理者"
        r"|新)(?:的)?{CJK}"
        r"{GAP}[:=]{GAP}(?!无|見|见|同|未|不|请|另|必|任意|可选|选填|加密|长度|至少|なし|別途)"
        r"(?P<value>[\u3040-\u30ff\u4e00-\u9fff]{2,10})(?=[\s,。;、)]|$)"
    ),
    # 验证码: 482913, PIN is 4829
    _rule(
        r"(?:验证码|驗證碼|认证码|動態碼|动态码|安全码|暗証番号|認証コード|確認コード|PIN码"
        r"|PINコード"
        r"|(?<![A-Za-z0-9_-])(?:(?-i:PIN)|pin(?:[ _-]?code|(?=[ \t]*(?:[:=]|is\b)))|otp"
        r"|(?:verification|security|auth(?:entication)?)[ _-]code))"
        r"{GAP}(?:[:=是为為はが]|is|was)?{GAP}(?P<value>[0-9]{4,10})"
        r"(?![0-9]|[.,][0-9]{3}(?![0-9])|\s*年)"
    ),
    _rule(r"(?<![A-Za-z0-9])(?:cvv2?|cvc){GAP}[:=]?{GAP}(?P<value>[0-9]{3,4})(?![0-9])"),
    _rule(
        r"(?:接続コード|ダイヤル錠|(?<![A-Za-z0-9])"
        r"(?:[a-z]{2,12}_pin|(?-i:PIN)(?:[ ]?code)?)|(?:door|gate|alarm"
        r"|entry|access|lock|key ?pad)[ ]?code){GAP}[:=]?{GAP}"
        r"(?P<value>[0-9]{3}(?:[ -][0-9]{3}){1,3}[#*]?|[0-9]{4,10}[#*]?)(?![0-9A-Za-z])"
    ),
    _rule(r"{CJK}" + ITSELF + r"[^\n!-~]{0,12}(?P<value>[0-9]{4,10}[#*])"),
    # psk = copper kettle 1947; basic auth: monitor / green-kettle; X-Internal-Auth "x"
    _rule(
        r"(?:^|(?<=\n))[ \t]*(?:wpa_)?(?:psk|passphrase|password|passwd|pass)[ \t]*=[ \t]*"
        r"(?P<value>(?![^\n#;]{0,80}\b(?:await|new|if|or|and|not|lambda|function)\b)"
        r"[^\W\d_][\w -]{4,60}?)(?=[ \t]*(?:[#;]|\n|\Z))"
    ),
    _rule(
        r"(?:basic auth|credentials?|creds|log-?in)[ ]?:[ ]?[A-Za-z0-9._@-]{2,40}[ ]/[ ]"
        r"(?P<value>[!-~]{4,64})"
    ),
    _rule(
        r"(?<![A-Za-z0-9])X-[A-Za-z-]{0,30}(?:Auth|Key|Token"
        r"|Secret)[A-Za-z-]{0,20}[\"']?[ \t]*[:=,]?"
        r"[ \t]*[\"']?(?![$%{<])(?P<value>(?=[!-~]{0,40}[0-9A-Z])[A-Za-z0-9+/=_.-]{12,200})"
        r"(?![A-Za-z0-9(])"
    ),
    _rule(
        r"-Name[ ]+[^\s]{0,40}(?:password|passwd|secret|token)[^\s]{0,20}[ ]+-Value[ ]+"
        r"[\"'](?P<value>[^\"'\n$]{3,100})[\"']"
    ),
    _rule(
        r"(?:password|passcode|passphrase)\b[^\n]{0,60}?\b(?:changed|set|reset"
        r"|updated)\b[^\n]{0,30}?"
        r"[ \n]to[ \n]{0,3}(?P<value>" + LOOKS_SHORT + ")"
    ),
    _rule(
        r"webhook[A-Za-z_-]{0,10}[\"']?[ ]?[:=][ ]?[\"']?(?P<value>https?://[!-~]{20,300}?)(?<!=)(?=[\"',\s]|\Z)"
    ),
    # one long word of small and capital letters and digits
    re.compile(
        r"(?<![A-Za-z0-9+/=_.-])(?P<value>(?=[a-z0-9]{0,40}[A-Z])(?=[A-Z0-9]{0,40}[a-z])"
        r"(?=[A-Za-z]{0,40}[0-9])[A-Za-z0-9]{32,80})(?![A-Za-z0-9+/=_-])"
    ),
    _rule(
        r"(?<![0-9])(?P<value>[0-9]{4,8}){GAP}(?:是您的|为您的|是你的|が|is your)[^\n]{0,20}"
        r"(?:验证码|校验码|動態碼|认证码|認証コード|確認コード|(?:verification|security"
        r"|login) code)"
    ),
    # the words of a wallet, all of them
    _rule(
        r"(?:助记词|助記詞|ニーモニック|mnemonic"
        r"|(?:seed|recovery|secret|backup)[ _-]?(?:phrase|words))"
        r"(?:\s?(?:is|are))?\s{0,4}[:=是为は]\s{0,4}"
        r"""["'“「]?(?P<value>(?:[a-z]{3,8}[ ,]{1,3}){11,23}[a-z]{3,8})(?![a-z])"""
    ),
)


# Numbers and places that only their label (or their form) shows for what they are ---------------
_NO = r"(?:号码|番号|號碼|编号|號|号|記号|[ ]?(?:number|no\.?|num))?"
_IS = GAP + r"\(?(?:[:=]|は|が|是|为|#)?" + GAP
_DASH = r"\-\u2010-\u2015\u2212\u30fc"
LABELLED = tuple(
    (kind, re.compile(pattern, re.I))
    for kind, pattern in (
        (
            "CN_ID",
            "(?:身份证|身分證)"
            + _NO
            + _IS
            + r"(?P<value>[0-9]{6}[ -]?[0-9]{8}[ -]?[0-9]{3}[0-9X])(?![0-9])",
        ),
        (
            "JP_IDENTITY",
            r"(?:护照|護照|パスポート|旅券|passport|在留カード|運転免許証?|免許証|驾驶证|驾照"
            r"|マイナンバー"
            r"|個人番号|社保|社会保险|基礎年金|健康保険証?|保険証|SSN|social security)"
            + _NO
            + _IS
            + r"(?P<value>[A-Z]{0,3}[0-9][0-9A-Z]{0,14}(?:[ -][0-9]{2,6}){0,3}[0-9A-Z])"
            r"(?![0-9A-Z]|[,.][0-9])",
        ),
        (  # 氏名: 山田 太郎 - the second part only if nothing else goes on there
            "JP_IDENTITY",
            r"(?:氏名|姓名|お名前|名前|フリガナ|ふりがな|联系人|担当者名?|收件人|宛先"
            r"|受取人)[\"']?"
            + _REMARK
            + GAP
            + "[:=]"
            + GAP
            + r"[\"']?(?![$`{%\\\[])(?P<value>[^\s,、。;:()\"'<>/|]{1,20}"
            r"(?:[ ][^\s,、。;:()\"'<>/|0-9]{1,12}(?=[\s,、。;()\"']|$))?)",
        ),
        (  # 报价人：x, ご担当：x 様, 議事録作成：x, 氏 名：x (but not "管理员：审核插件")
            "JP_IDENTITY",
            r"(?:(?<![\u4e00-\u9fff])(?![\u4e00-\u9fff]{0,6}(?:管理员|编辑者|使用者|开发者"
            r"|维护人员|成员"
            r"|开发人员|读者|操作员|作者))[\u4e00-\u9fffご御]{0,6}(?:人|员|員|者|担当|作成|负责"
            r"|经理|主管"
            r"|司机|会计|老师|送信元|差出人|宛名|[甲乙丙]方)|(?<![\u4e00-\u9fff])(?:主持|记录"
            r"|司会|書記|記録|制表|审核|复核|领队|後任|前任|司儀"
            r"|ドライバー)|氏[ ]?名|姓[ ]名|抄送)"
            + _REMARK
            + GAP
            + "[:]"
            + GAP
            + r"(?P<value>(?!全员|全員|未定|待定|各自|なし|无|無|同上|所有|本人|见)"
            r"(?:[\u3400-\u9fff]{1,3}|[\u3040-\u30ff\u3400-\u9fff々]{1,5}"
            r"[ ][\u3040-\u30ff\u3400-\u9fff々]{1,6}"
            r"|[\u30a0-\u30ff]{2,8}))"
            r"(?=[ ]{0,8}(?:[,、。;()<0-9A-Za-z/|]|様|殿|さん|\n|\Z)|[ ]{2,})",
        ),
        (  # 参会：a、b、c; 收货人 梁师傅，134...; 担当 稲垣; contact_name = '骆晨'
            "JP_IDENTITY",
            r"(?:参会(?:人员|人)?|出席者?|与会(?:人员)?|参加者|列席)[ ]?:[ ]{0,4}"
            r"(?P<value>(?=[^\n]{0,60}、)[\u3040-\u30ff\u3400-\u9fff々、 ]{3,80}?)(?=[ ]{2,}"
            r"|[\n(,。;]|\Z)",
        ),
        (
            "JP_IDENTITY",
            r"(?:收货人|收件人|联系人|联络人|担当|経手人)(?:[ ]{1,3}"
            r"|=)(?P<value>[\u3400-\u9fff]{1,4}?)"
            r"(?=[ ,]{1,3}[0-9(+A-Za-z]|さん|様|[ ]{0,3}(?:\n|\Z))",
        ),
        ("JP_IDENTITY", r"\b\w{0,20}name\s*=\s*'(?P<value>[\u3400-\u9fff]{2,4})'"),
        (  # 氏名 鳥飼 望 印, 代表取締役 海老原 茂 印, Cc: 柳思琪 <...>
            "JP_IDENTITY",
            r"(?:氏[ ]{0,4}名|代表取締役(?:社長)?|お客様名|代表者)[】\])]?[ ]{1,4}"
            r"(?P<value>[\u3040-\u30ff\u3400-\u9fff々]{1,6}"
            r"(?:[ ][\u3040-\u30ff\u3400-\u9fff々]{1,6})?)"
            r"(?=[ ]{0,4}(?:印|様|殿|[(\n]|\Z))",
        ),
        (
            "JP_IDENTITY",
            r"(?:From|To|Cc|Bcc|发件人|收件人|抄送|宛先|差出人)[ ]?:[ ]{0,4}[\"']?"
            r"(?P<value>[\u3040-\u30ff\u3400-\u9fff々]{1,8}"
            r"(?:[ ][\u3040-\u30ff\u3400-\u9fff々]{1,8})?)"
            r"(?=[\"']?[ ]{0,2}<)",
        ),
        (  # {"full_name": "Callum Strand"}, {"name": "...", "email": ...}
            "JP_IDENTITY",
            r"[\"'](?:(?:full|customer|contact|client|recipient|employee|first|last"
            r"|holder)[_ -]?name"
            r"|cardholder(?:[_ -]?name)?|recipient|name(?=[^{}]{0,300}[\"'](?:e?mail|phone|tel"
            r"|address|mobile)"
            r"[\"']))[\"']\s*:\s*[\"'](?P<value>[^\"'\n<>{}$]{2,40})(?=[\"'])",
        ),
        (  # From: Priya Ramanathan <...>, Requester: Dorothea Lindqvist
            "JP_IDENTITY",
            r"(?-i:(?:^|(?<=\n)|(?<=[\n|,;] )|(?<=- )|(?<=  )|(?<=\t))[ \t]{0,8}(?:From|To|Cc|CC"
            r"|Bcc"
            r"|Author|Name|Full [Nn]ame"
            r"|Contact|Contact [Pp]erson|Attn|ATTN|Attention|Requester|Requested by|Reporter"
            r"|Reported by"
            r"|Assignee|Assigned to|Owner|Buyer|Seller|Prepared by|Approved by|Signed(?: by)?"
            r"|Customer"
            r"|Customer [Nn]ame|Employee|Employee [Nn]ame|Manager|Recipient|Candidate|Patient"
            r"|Tenant"
            r"|Landlord|Approver|Contractor(?: [Nn]ame)?|Passenger|Guest|Student|Doctor"
            r"|Account [Hh]older|Card ?[Hh]older|Chair|Host|Notes(?: by)?|Bill [Tt]o"
            r"|Ship [Tt]o)[ ]?:[ ]{1,20}"
            r"(?P<value>(?:(?:Mr|Mrs|Ms|Dr|Prof)\.?[ ])?[A-Z][a-z\u00c0-\u024f'-]{1,20}"
            r"(?:[ ](?:van|von|de|der|den|da|di|la|al|bin))*"
            r"(?:[ ][A-Z][A-Za-z\u00c0-\u024f.'-]{0,20}){1,3}))"
            r"(?=[ \t]*(?:[<,;(|]|\n|\Z)|[ ]{2,}|\t)",
        ),
        (  # the name on the next line; 氏名 山田太郎 alone on a line
            "JP_IDENTITY",
            r"(?:氏名|姓名|お名前|名前|フリガナ|ふりがな|联系人|担当者名?|收件人|宛先|受取人)"
            + _REMARK
            + GAP
            + "[:=]"
            + GAP
            + r"\n"
            + GAP
            + r"(?P<value>[^\s,、。;:()\"'<>/|]{1,20}(?:[ ][^\s,、。;:()\"'<>/|0-9]{1,12})?)"
            r"(?=[ \t]*(?:\n|\Z))",
        ),
        (
            "JP_IDENTITY",
            r"(?:^|(?<=\n))[ \t]*(?:氏名|姓名|お名前|フリガナ|ふりがな|联系人"
            r"|担当者名?|收件人)[ \t]{1,4}"
            r"(?!年[龄齢]|性别|性別|电话|電話|住所|地址|備考|备注|部[门門署])"
            r"(?P<value>[\u3040-\u30ff\u3400-\u9fff]{1,8}(?:[ ][\u3040-\u30ff\u3400-\u9fff]{1,8})?)"
            r"(?=[ \t]*(?:\n|\Z))",
        ),
        (
            "JP_IDENTITY",
            r"(?:生年月日|出生日期|出生年月日?|生日|誕生日|date of birth|DOB|birthday)"
            + _IS
            + r"(?P<value>(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov"
            r"|Dec)[a-z]{0,6}\.?[ ][0-9]{1,2}"
            r"|[0-9]{1,2}[ ](?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov"
            r"|Dec)[a-z]{0,6}\.?),?[ ][0-9]{4}"
            r"|(?:(?:昭和|平成|令和|[SHR])\s?)?[0-9]{1,4}\s?[-/.年]\s?[0-9]{1,2}"
            r"(?:\s?[-/.月]\s?[0-9]{1,4}\s?日?)?)",
        ),
        (
            "USER_ID",
            r"(?:社員番号|従業員番号|社员编号|员工号|员工编号|工号|工號|学号|学籍番号"
            r"|employee (?:id|no\.?))"
            + _IS
            + r"(?P<value>(?=[A-Z_-]{0,20}[0-9])[A-Z0-9][A-Z0-9_-]{2,20})(?![A-Z0-9])",
        ),
        (
            "USER_ID",
            r"(?:微信号|微信|(?<![A-Za-z0-9.-])(?:WeChat(?: ID)?|QQ号?|LINE ?ID|Skype))"
            + GAP
            + r"(?:[:=]|は|是)"
            + GAP
            + r"(?P<value>[A-Z0-9][A-Z0-9_.-]{4,30})",
        ),
        (
            "USER_ID",
            r"微信号?"
            + _IS
            + r"(?P<value>(?=[A-Z-]{0,19}[0-9_])[A-Z][A-Z0-9_-]{5,19})(?![A-Z0-9_])",
        ),
        (
            "PHONE",
            r"(?:分机号?|内線(?:番号)?|(?<![A-Za-z])(?:ext\.?|extension))"
            + _IS
            + r"(?P<value>[0-9]{2,6})(?![0-9])",
        ),
        (
            "USER_ID",
            r"(?:(?:診察券|患者|会員|病历|住院|门诊|会员|学生|施設|社員)[ ]?(?:番号|No\.?|ID|号"
            r"|编号)"
            r"|(?<![A-Za-z])(?:emp(?:loyee|\.)?|staff)[ ]?(?:id|no\.?|number)"
            r"|TeamViewer(?:[ ]ID)?(?:[ ]is)?)"
            + _IS
            + r"(?P<value>[A-Z]{0,6}-?[0-9][0-9 -]{2,16}[0-9])(?![0-9])",
        ),
        (
            "BANK_CARD",
            r"(?<![A-Za-z])(?:routing|acct\.?|account|a/c|sort code)(?:[ ](?:no\.?"
            r"|number))?[ :#]{1,3}"
            r"(?P<value>[0-9][0-9 -]{4,20}[0-9])(?![0-9])",
        ),
        ("BANK_CARD", r"(?<![0-9])(?P<value>3[47][0-9]{2}[ -][0-9]{6}[ -][0-9]{5})(?![0-9])"),
        (
            "JP_IDENTITY",
            r"(?:マイナンバー|保険証)[^\n0-9]{0,12}"
            r"(?P<value>[0-9]{4}[ -]?[0-9]{4}(?:[ -]?[0-9]{4})?"
            r"(?:[・/-][0-9]{1,6})?)(?![0-9])",
        ),
        (
            "JP_IDENTITY",
            r"(?<![A-Za-z0-9])(?P<value>(?-i:[A-Z]{2}[ ]?[0-9]{2}[ ][0-9]{2}[ ][0-9]{2}[ ]?[A-D]))"
            r"(?![A-Za-z0-9])",
        ),
        ("PHONE", r"(?P<value>\((?:\+|00)?86\)[ ]?[0-9]{2,3}[ -][0-9]{4}[ -][0-9]{4})(?![0-9])"),
        (  # Energieweg 21, 2382 NC Zoeterwoude
            "JP_IDENTITY",
            r"(?<![A-Za-z0-9])(?P<value>(?-i:[A-Z][A-Za-z\u00c0-\u024f.'-]{3,30}"
            r"(?:[ ][A-Za-z\u00c0-\u024f.'-]{1,20}){0,2}"
            r"[ ][0-9]{1,4}[a-z]?,[ ][0-9]{4,5}(?:[ ][A-Z]{2})?"
            r"[ ][A-Z][A-Za-z\u00c0-\u024f-]{2,30}))",
        ),
        ("JP_IDENTITY", r"(?<![0-9-])(?P<value>[0-9]{3}-[0-9]{2}-[0-9]{4})(?![0-9-])"),
        (
            "JP_IDENTITY",
            r"passport[^\n0-9]{0,24}?(?P<value>(?-i:[A-Z]{1,2}[0-9]{6,8}))(?![0-9A-Za-z])",
        ),
        ("PHONE", r"(?<![0-9])(?P<value>0[0-9]{2,3}-[0-9]{4}[ ][0-9]{4})(?![0-9])"),
        ("PHONE", r"(?<![0-9.])(?P<value>[2-9][0-9]{2}\.[0-9]{3}\.[0-9]{4})(?![0-9.])"),
        ("PHONE", r"(?<![0-9-])(?P<value>1-[2-9][0-9]{2}-[0-9]{3}-[0-9]{4})(?![0-9-])"),
        (
            "USER_ID",
            r"(?<![A-Za-z])(?:WeChat|(?-i:LINE)|微信|Telegram|WhatsApp)[ ]?\((?:ID|号)?[ ]?:?[ ]?"
            r"(?P<value>[A-Z0-9_.@-]{4,30})(?=\))",
        ),
        ("PHONE", r"(?<![0-9])(?P<value>0[1-9][0-9]{2,4}[ ][0-9]{3}[ ][0-9]{3,4})(?![0-9])"),
        (
            "BANK_CARD",
            r"(?:普通|当座)(?:預金|口座)?[ ]{0,4}(?:No\.?)?[ ]{0,4}(?P<value>[0-9]{7})(?![0-9])",
        ),
        (
            "USER_ID",
            r"(?:统一社会信用代码|纳税人识别号|税号|法人番号|登録番号|インボイス番号)"
            + _IS
            + r"(?P<value>[A-Z0-9]{13,18})(?![A-Z0-9])",
        ),
        (
            "BANK_CARD",
            r"(?:口座番号|銀行口座|银行账号|银行账户|銀行帳號|银行卡|收款账号|对公账号|对公账户"
            r"|账号|帐号"
            r"|卡号|カード番号|IBAN|account (?:number|no\.?)|A/C(?: no\.?)?)"
            + _NO
            + _IS
            + r"(?:普通|当座)?"
            + GAP
            + r"(?P<value>(?:[A-Z]{2}[0-9]{2}[ ]?)?[0-9](?:[ -]?[0-9]){6,26})(?![0-9])",
        ),
        (
            "USER_ID",
            r"(?<![A-Za-z])(?:customer|client|member|account)[ _-]?(?:id|no\.?|number)"
            + _IS
            + r"(?P<value>[A-Z]{0,4}-?[0-9]{5,20})(?![A-Z0-9])",
        ),
        (
            "BANK_CARD",
            r"(?:支店|銀行|口座|金庫|営業部)[^\n0-9]{0,12}(?:普通|当座|\((?:普|当)\))"
            + _NO
            + _IS
            + r"(?P<value>[0-9]{7})(?![0-9])",
        ),
        (
            "PHONE",
            r"(?:电话|電話|手机|手機|携帯|座机|传真|傳真|FAX|TEL|phone|mobile|cell|联系方式"
            r"|連絡先|热线)"
            + _NO
            + _IS
            + r"(?P<value>[+(]?[0-9](?:[ ().\u30fb"
            + _DASH
            + r"]{0,3}[0-9]){7,14})(?![0-9])",
        ),
        (
            "PHONE",
            r"(?<![0-9])(?P<value>[48]00-[0-9]{3,4}-[0-9]{3,4}"
            r"|(?:1[3-9][0-9]|0[789]0)([. \u30fb" + _DASH + r"])[0-9]{4}\2[0-9]{4}"
            r"|1[3-9][0-9][ -][0-9]{8}"
            r"|(?<![A-Za-z-])0[1-9][0-9]{0,2}([.\u30fb"
            + _DASH
            + r"])[0-9]{2,4}\3[0-9]{4})(?![0-9]|-[0-9A-Za-z])",
        ),
        (
            "HOST",
            r"(?<![0-9A-F:-])(?P<value>(?:[0-9A-F]{2}([:-]))(?:[0-9A-F]{2}\2){4}[0-9A-F]{2})"
            r"(?![0-9A-F:-])",
        ),
        (
            "PHONE",
            r"(?<![0-9A-Za-z-])(?P<value>[2-9][0-9]{2}-[2-9][0-9]{2}-[0-9]{4})(?![0-9A-Za-z-])",
        ),
        ("PHONE", r"(?<![0-9A-Za-z)])(?P<value>\([2-9][0-9]{2}\)[ ]?[0-9]{3}-[0-9]{4})(?![0-9])"),
        (
            "JP_IDENTITY",
            r"(?<![0-9A-Za-z.])(?P<value>[0-9]{1,5}[ ](?:(?-i:[A-Z])[a-z]{1,20}[ ]){1,3}"
            r"(?-i:Crescent|Way|Terrace|Place|Square|Close|Highway|Hwy|Parkway|Pkwy|Street|St"
            r"|Road|Rd|Avenue|Ave|Lane|Ln|Drive|Dr|Boulevard|Blvd|Court|Ct)\b\.?"
            r"(?:,?[ ](?-i:[A-Z][A-Za-z0-9.]{0,15}|[0-9]{1,6}[A-Z]{0,3})(?=[ ,.;\n]|\Z)){0,8})",
        ),
        (  # 904 Juniper St, Boulder, CO 80302 / PO Box 2207, Asheville, NC 28802
            "JP_IDENTITY",
            r"(?<![0-9A-Za-z.])(?P<value>(?:PO Box[ ])?[0-9]{1,5}[ ,](?-i:[^\n,|\"\t]{2,40},[ ]"
            r"(?:[A-Z0-9][A-Za-z0-9 .#-]{1,25},[ ]){0,2}[A-Z]{2}[ ][0-9]{5}"
            r"(?:-[0-9]{4})?))(?![0-9])",
        ),
        (  # 18 Cloth Hall Row, Leeds LS1 4HT
            "JP_IDENTITY",
            r"(?<![0-9A-Za-z.])(?P<value>[0-9]{1,4}[A-Z]?[ ]"
            r"(?-i:(?:[A-Z][A-Za-z'.-]{0,20}[ ,]{1,2}){1,7}"
            r"[A-Z]{1,2}[0-9][A-Z0-9]?[ ][0-9][A-Z]{2}))(?![A-Za-z0-9])",
        ),
        (
            "JP_IDENTITY",
            r"(?<![A-Za-z])address[\"']?[ ]?[:=][ ]?[\"']?"
            r"(?P<value>(?![0-9.]{7,15}[\"',:])(?=[^\n\"']{0,60}[0-9])(?=[^\n\"']{0,60},)"
            r"[A-Z0-9][^\n\"'|;<>{}]{8,90})",
        ),
        ("JP_IDENTITY", r"(?P<value>〒\s?[0-9]{3}[" + _DASH + r"]?[0-9]{4})(?![0-9])"),
        (
            "JP_IDENTITY",
            r"(?P<value>(?:(?:北海道|東京都|京都府|大阪府|[\u4e00-\u9fff]{2,3}県)"
            r"[\u3040-\u30ff\u4e00-\u9fff]{1,12}[市区郡町村]"
            r"|[\u4e00-\u9fff]{1,4}市[\u4e00-\u9fff]{1,4}区)"
            r"[^\s,、。()\n0-9]{0,20}"
            r"[0-9][0-9の丁目番地号" + _DASH + r"]{0,20}"
            r"(?:[ ]?[^\s,、。()\n]{1,20}(?:ビル|マンション|号室|階|棟|タワー|ハイツ|荘|[0-9]F))?"
            r"(?:[ ]?[0-9A-Z]{1,5}(?:F|階|号室|号)|[ ](?=[^\s0-9]{0,12}[ァ-ヶ])"
            r"[^\s,、。()\n0-9]{2,16}"
            r"[0-9]{1,4})?)",
        ),
        (
            "JP_IDENTITY",
            r"(?P<value>(?:[\u4e00-\u9fff]{2,7}(?:省|自治区))?[\u4e00-\u9fff]{2,7}市"
            r"[\u4e00-\u9fff]{1,20}(?:路|街|道|巷|大道|弄|村|镇|园"
            r"|期)[\u4e00-\u9fff]{0,8}[ ]?[0-9]{1,5}[ ]?"
            r"(?:号|弄|栋|幢|室)(?:[ ]?[0-9A-Z\u4e00-\u9fff-]{1,16}){0,6})",
        ),
        (
            "JP_IDENTITY",
            r"(?:住所|所在地|地址|住址|(?:交货|送货|收货|勤務)地点?|納[品入]先|お届け先|送付先"
            r"|寄到|address)"
            + GAP
            + r"[:=]"
            + GAP
            + r"(?P<value>(?=[^\n]{0,60}[省市区县縣都道府県町村路街])[^\s,\n][^\n,;]{3,60})",
        ),
    )
)


def label_key(key):
    """Of a JSON key (its NFKC form): 0 no secret, 1 a secret if a text or a number stands
    under it, 2 a secret whatever stands under it."""
    if PLAIN_LABEL.fullmatch(key + ":"):
        return 2
    return int(secret_strength(key) == 2)


# Tables ------------------------------------------------------------------------------------------
OPEN = 1_000_000  # OPEN + n in a set of columns: column n and every column right of it


def _marked(columns, index):
    return index in columns or any(mark >= OPEN and index >= mark - OPEN for mark in columns)


def _over(row, index):
    """The columns a heading stands over: its own and the empty cells right of it."""
    columns, follower = {index}, index + 1
    while follower < len(row) and not row[follower].strip():
        columns.add(follower)
        follower += 1
    if follower >= len(row):  # the last heading: columns further right in later rows too
        columns.add(OPEN + follower)
    return columns


FILLERS = re.compile(
    r"\s*(?:无|無|没有|なし|空|空白|同上|见附件|見附|见附表|见说明|未设置|未設定|未设|不详|不明"
    r"|待定|保密|秘密|非公開"
    r"|已修改|已更改|已删除|变更済|変更済み?|設定済み?|已设置|需要|不要|必須|任意|另行通知"
    r"|別途連絡|[-—–/*・.]+)\s*"
)
MEASURE = re.compile(
    r"(?i)\s*[0-9.]+\s*(?:[µμumn]s|sec|k?w|[kmg]?hz|[cmkµμu]m|mm|kg|[mk]?v|m?a|px|pcs)\s*"
)
_USERS = re.compile(
    r"(?i)\b(?:user(?:name)?|login|account|id)\b|账号|帐号|账户|用户名?|ユーザー|アカウント"
)


# "password | varchar(64) | required": the row describes a field, no value stands in it.
A_TYPE = re.compile(
    r"(?i)[\s`]*(?:string|str|char|n?varchar2?|int(?:eger|32|64)?|bigint|smallint|float|double"
    r"|decimal|bool(?:ean)?|datetime|timestamp|uuid|jsonb?|blob|bytes|array|enum"
    r"|required|optional|nullable|必填|可选|选填|必須|文字列|字符串)"
    r"(?:\(\d+(?:,\s*\d+)?\)|\[\])?[\s`?]*"
    r"|\s*(?-i:[a-z_]\w*)\s+(?:string|u?int(?:8|16|32|64)?|bool|float(?:32|64)|\[\]byte)\s*"  # Go
)
# Tokens, cookies and keys are made by machines: below such a heading a plain word is no secret
# ("| 对比项 | Cookie | Token |"), as below the name of a password it may well be.
MACHINE_MADE = re.compile(r"(?i)token|cookie|jwt|key|bearer|令牌|密钥|密鑰|秘钥|トークン|キー|鍵")


def _digits(cell):
    return any(char.isdigit() or unicodedata.category(char) in {"Nl", "No"} for char in cell)


def secret_cells(rows, *, headings_in=None):
    """-> {(row, column)} of the cells the headings of a table mark as secrets.

    A heading marks its column from its row down (a cell without a Latin letter or a digit is
    no password and stays); written across ("密码 | x | y") it marks the cells right of it
    that look like values, also in the rows below while its own cell is empty there.
    headings_in: only so many of the first rows can be headings (tables in running text)."""
    found, strong, weak, codes, carried, headings = set(), set(), set(), set(), None, set()
    doubt = set()  # columns under a row that says the same twice: "密码 | password", a word list
    whole = set()  # columns under a heading in a row of headings: Chinese words count there too
    for number, row in enumerate(rows):
        filled = [index for index, cell in enumerate(row) if cell.strip()]
        names = {index: secret_strength(row[index]) for index in filled}
        types = {index for index in filled if A_TYPE.fullmatch(row[index])}
        if any(names[index] == 0 and _USERS.search(row[index]) for index in filled):
            for index in filled:  # "Site | User | Pass"
                if re.fullmatch(r"(?i)\s*(?:pass|pw|pin|key)\s*", row[index]):
                    names[index] = 2
        # "Password123" is a password more likely than a heading.
        label = {index for index in filled if names[index] == 2 and not _digits(row[index])}
        for index in filled:
            cell = row[index]
            if MEASURE.fullmatch(cell) or (prose(cell) and not holds_strong(cell)):
                continue
            if index in types and (len(types) > 1 or any(names.values())):
                continue
            if plain_words(cell):
                if _marked(whole, index) and index not in label and not FILLERS.fullmatch(cell):
                    found.add((number, index))
                continue
            if _marked(doubt, index):
                if index not in label and looks_secret(cell):
                    found.add((number, index))
            elif _marked(strong, index):
                # Another label ("db password" under "root password"), or a heading repeated
                # on the next page, stays; one word alone may be the password.
                name = index in label and (
                    cell.strip() in headings or re.search(r"[^\x00-\x7f]|\S\s+\S", cell.strip())
                )
                if not name:
                    found.add((number, index))
            elif names[index] != 2 and (
                (_marked(weak, index) and looks_strong(cell))
                or (_marked(codes, index) and re.fullmatch(r"\s*\d{4,8}\s*", cell))
            ):
                found.add((number, index))
        if carried is not None:
            if carried < len(row) and not row[carried].strip():
                found |= {
                    (number, index)
                    for index in filled
                    if index > carried and index not in label and looks_secret(row[index])
                }
            elif filled:
                carried = None
        # "用户名 | root | 密码 | x | 端口 | 22": names and values in turn
        wide = [bool(re.search(r"[\u3040-\u30ff\u3400-\u9fff]", row[index])) for index in filled]
        turns = len(filled) >= 4 and len(filled) % 2 == 0 and all(wide[::2]) and not any(wide[1::2])
        for index in filled if not types else ():
            if index not in label and not (names[index] == 2 and not _marked(strong, index)):
                continue
            beside = []
            for other in filled[filled.index(index) + 1 :]:
                cell = row[other]
                if other in label or (beside and plain_words(cell)):
                    break
                near = other == index + 1 and not plain_words(cell)
                if (looks_secret(cell) and not MEASURE.fullmatch(cell)) or (
                    near
                    and (turns or len(filled) <= 3)
                    and not re.search(r"[\u3040-\u30ff\u3400-\u9fff]|\S\s+\S", cell)
                ):
                    beside.append(other)
                elif not plain_words(cell):
                    break
            if any(looks_secret(row[other]) for other in beside):
                carried = index
            found |= {(number, other) for other in beside}
        if len(filled) == 2 and names[filled[1]] == 2 and looks_strong(row[filled[0]]):
            found.add((number, filled[0]))
        others = [row[index] for index in filled if names[index] != 2]
        plain = not any(_digits(TIMES.sub("", cell)) for cell in others)
        if headings_in is not None and number >= headings_in:
            continue
        if not (number == 0 or plain):
            continue  # a row of values, one of which is the word "password"
        if types:
            continue
        same = headings_in is not None and len(filled) > 1 and all(names[i] == 2 for i in filled)
        if same and any(re.search(r"[^\x00-\x7f]", row[index]) for index in filled):
            doubt |= set(filled)
            continue
        for index in filled:
            if names[index] == 2 and MACHINE_MADE.search(row[index]):
                doubt |= _over(row, index)
            elif names[index] == 2:
                strong |= _over(row, index)
                headings.add(row[index].strip())
                if plain and len(filled) > 1 and not any((number, i) in found for i in filled):
                    whole |= _over(row, index)
            elif names[index]:
                weak |= _over(row, index)
                if re.search(r"(?i)pin|pass|暗号", row[index]):
                    codes.add(index)
    return found


SUMS = re.compile(
    r"(?i)(?:合计|合計|小计|小計|总计|總計|総計|总额|總額|総額|(?:grand |sub)?totals?)(?:金额"
    r"|金額)?"
)


def _amount_heading(cell):
    if not amount_name(cell):
        return False
    left = TIMES.sub(" ", unicodedata.normalize("NFKC", cell))
    return len(re.findall(r"\d", left)) <= 1


def amount_cells(rows, *, headings_in=None):
    """-> {(row, column)} of the cells with numbers that stand under or beside the name of a
    price or an amount."""
    found, columns = set(), set()
    for number, row in enumerate(rows):
        filled = [index for index, cell in enumerate(row) if cell.strip()]
        names = {index for index in filled if _amount_heading(row[index])}
        for index in filled:
            if index not in names and _marked(columns, index) and _digits(row[index]):
                if headings_in is None or not prose(TIMES.sub("", row[index])):
                    found.add((number, index))
        if len(filled) < 2:
            continue  # a title such as "报价单", not a heading
        plain = [unicodedata.normalize("NFKC", row[index]).strip() for index in filled]
        values = [
            index not in names and bool(NUMBER.fullmatch(cell) or DATE.fullmatch(cell))
            for index, cell in zip(filled, plain, strict=True)
        ]
        for place, index in enumerate(filled):
            if index not in names:
                continue
            times = []  # "销售额 | 2024年 | 2025年": the columns below are amounts too
            for other in filled[place + 1 :]:
                if TIMES.sub("", row[other]).strip(" -~/"):
                    break
                times.append(other)
            if times:
                columns |= {*times, *_over(row, times[-1])}
                continue
            for after, other in enumerate(filled[place + 1 :], place + 1):
                if other in names or not _digits(row[other]) or DATE.fullmatch(plain[after]):
                    break
                if place and after > place + 1:
                    break  # only a row that begins with the name is a row of amounts
                if headings_in is not None and prose(TIMES.sub("", row[other])):
                    break
                if place == 0 or len(filled) <= 3 or values[after]:
                    found.add((number, other))
            total = number and not place and SUMS.fullmatch(_plain(row[index]))
            sentences = any(len(cell) > LABEL_LENGTH for cell in plain)
            # a row of headings, not of values, not a sum, not a row with whole sentences
            below = headings_in is not None and number >= headings_in
            if not any(values) and not total and not sentences and not below:
                columns |= _over(row, index)
    return found


# Columns that hold what belongs to a person: heading -> (kind, what a value looks like)
_WHOSE = (
    r"(?:客户|顾客|員工|员工|本人|紧急|現|现|家庭|自宅|联系|联络|收货|收件|公司|会社|送付先"
    r"|配送先?|届け先)"
)
PERSONAL = tuple(
    (kind, re.compile(heading, re.I), re.compile(value, re.I))
    for kind, heading, value in (
        (
            "JP_IDENTITY",
            r"(?:" + _WHOSE + r")?(?:人)?(?:氏名|姓名|お名前|联系人|担当者名?|フリガナ|ふりがな"
            r"|(?:生徒|保護者|患者|代表者)?氏名|(?:患者|生徒|保護者|会員|顧客|利用者|代表者|講師"
            r"|社員|受講者|宿泊者)名"
            r"|保護者|(?:姓名)?拼音|英文名|中文名|(?:account |card )?holder(?: name)?|contact name"
            r"|收件人|受取人|收货人|经办人|负责人|責任者|经手人|申请人|报销人|供方联系人|ご?担当"
            r"|(?:full |first |last |given |family |customer |client |employee )?name|surname"
            r"|contact(?: person| name)?|employee(?: name)?|联络人)",
            r"[\u3040-\u30ff\u3400-\u9fffA-Z]"
            r"[\u3040-\u30ff\u3400-\u9fff\u00c0-\u024fA-Z・.'’ -]{1,28}",
        ),
        (
            "JP_IDENTITY",
            r"生年月日|出生日期|出生年月|生日|誕生日|date ?of ?birth|dob|birth ?day|birth ?date",
            r"(?=.*[0-9]).{4,20}",
        ),
        (
            "JP_IDENTITY",
            r"(?:"
            + _WHOSE
            + r")?(?:住所|住址|地址|所在地|(?:home |billing |shipping |delivery |street "
            r"|mailing )?address)|郵便番号|邮编|〒|zip(?: code)?|postcode",
            r"(?=.*[0-9省市区县縣都道府県町村路街]).{5,80}",
        ),
        (
            "JP_IDENTITY",
            r"身份证(?:号码?|编号)?|护照(?:号码?)?|パスポート(?:番号)?|マイナンバー|個人番号"
            r"|社保(?:号|卡号)"
            r"|(?:健康)?保険証(?:番号)?|在留カード(?:番号)?|passport(?: ?(?:no|number))?|ssn"
            r"|social security(?: ?(?:no|number))?|tax ?id",
            r"(?=.*[0-9])[A-Z0-9 -]{6,24}",
        ),
        (
            "BANK_CARD",
            r"口座番号|口座|(?:银行|銀行)(?:账号|帐号|账户|卡号?|口座(?:番号)?)|卡号|收款账号"
            r"|对公账号"
            r"|(?:bank )?account(?: ?(?:no|number))?|routing(?: ?(?:no|number))?|iban|カード番号",
            r"(?=(?:[^0-9]*[0-9]){5})[A-Z0-9 -]{5,34}",
        ),
        (
            "USER_ID",
            r"(?:診察券|患者|会員|病历|住院|门诊|会员|学生|受験|施設|社員)[ ]?(?:番号|No|ID|号"
            r"|编号)"
            r"|(?:社員|従業員|职员|員工)番号|社員 ?ID|员工(?:编号|号|ID)|工号|工號|学号|学籍番号"
            r"|emp(?:loyee)? ?(?:id|no|number)|staff ?(?:id|no|number)",
            r"(?=.*[0-9])[A-Z0-9_-]{2,20}",
        ),
        ("USER_ID", r"微信号?|wechat(?: ?id)?|QQ号?|LINE ?ID", r"[A-Z0-9_.-]{5,30}"),
        (
            "PHONE",
            r"(?:"
            + _WHOSE
            + r")?(?:电话|電話|手机|手機|携帯)(?:号码?|番号)?|TEL|(?:mobile|cell|work"
            r"|home)?(?: ?phone)?(?: ?(?:no|number))?|mobile",
            r"(?=(?:[^0-9]*[0-9]){7})[0-9+() -]{7,24}",
        ),
    )
)


def person_kind(heading):
    """-> (kind, pattern of a value) for the name of a column with personal data, or None."""
    if len(heading) > LABEL_LENGTH:
        return None
    plain = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", _plain(heading))  # "LastName"
    plain = re.sub(r"[\s_.]+", " ", plain).strip()
    return next(((kind, value) for kind, name, value in PERSONAL if name.fullmatch(plain)), None)


def person_cells(rows, *, headings_in=None):
    """-> {(row, column): kind} of the cells below the name of a column with personal data."""
    found, columns = {}, {}
    for number, row in enumerate(rows):
        filled = [index for index, cell in enumerate(row) if cell.strip()]
        kinds = {index: person_kind(row[index]) for index in filled}
        headings = {index: kind for index, kind in kinds.items() if kind}
        if (
            headings
            and len(filled) > 1
            and (headings_in is None or number < headings_in)
            and not any(_digits(TIMES.sub("", row[index])) for index in filled)
        ):
            columns = headings
            continue
        for index in filled:
            if index in columns and index not in headings:
                kind, value = columns[index]
                text = unicodedata.normalize("NFKC", row[index]).strip().strip("\"'*`")
                if value.fullmatch(text) and not FILLERS.fullmatch(text):
                    found[number, index] = kind
        if len(filled) == 2 and filled[0] in headings:
            kind, value = headings[filled[0]]
            text = unicodedata.normalize("NFKC", row[filled[1]]).strip()
            if _digits(text) and value.fullmatch(text):
                found[number, filled[1]] = kind
    return found


SEPARATOR = re.compile(r"\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)*\|?\s*")


SPACES = re.compile(r" {2,}")
COLUMN = re.compile(r"\S+(?: \S+)*")


IN_A_PROGRAM = re.compile(
    r"\s*(?:from|import|export|const|let|var|return|def|class|use|using|package|func|function"
    r"|public|private|static|select|insert|update|delete|if|for|while|print|and|or|the|an?|with)\s",
    re.I,
)


def _comma_cells(line):
    """-> [(start, end)] of the cells of a line of CSV; a quoted cell may hold commas."""
    if '"' not in line:
        cells, at = [], 0
        for part in line.split(","):
            cells.append((at, at + len(part)))
            at += len(part) + 1
        return cells
    cells, at = [], 0
    while at <= len(line):
        match = QUOTED_CELL.match(line, at)
        end = match.end() if match else line.find(",", at)
        end = len(line) if end < 0 else end
        cells.append((at, end))
        at = end + 1
    return cells


QUOTED_CELL = re.compile(r'\s*"(?:[^"]|"")*"\s*(?=,|$)')


def _heading_line(line, sign):
    """Whether a line with commas, "|" or wide gaps is the first line of a table that has
    something to hide."""
    if sign in {",", " "} and IN_A_PROGRAM.match(line):
        return False
    cells = SPACES.split(line) if sign == " " else line.strip("| ").split(sign)
    cells = [cell.strip().strip("\"'*") for cell in cells]
    if sign in {",", " "} and any(A_TYPE.fullmatch(cell) for cell in cells):
        return False
    if sign == " " and any(re.search(r"\d", cell) for cell in cells):
        return False  # "PyJWT   2.8.0": a row, not the headings
    if not 2 <= len(cells) <= 40 or len(line) > 600 or not cells[-1]:
        return False
    if not all(re.fullmatch(r"[\w \u3000()（）/%．.・-]{0,30}", cell) for cell in cells):
        return False  # program code, a sentence
    people = [cell for cell in cells if cell and person_kind(cell)]
    # (one "name" alone is the name of anything)
    if len(people) > 1 or any(re.search(r"[^\x00-\x7f]", cell) for cell in people):
        return True
    return any(secret_strength(cell) == 2 or _amount_heading(cell) for cell in cells if cell)


INSERT = re.compile(
    r"(?i)\binsert\s+(?:ignore\s+)?into\s+(?P<table>[^\s(]{1,128})\s*(?:\((?P<names>[^()]{1,4000})\)\s*)?"
    r"values\s*"
)
CREATE = re.compile(
    r"(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?P<table>[^\s(]{1,128})\s*\((?P<body>[^;]{1,20000});"
)
_COLUMN = re.compile(r"(?m)^[ \t]*[`\"\[]?(?P<name>\w{1,64})[`\"\]]?[ \t]+(?i:[a-z]\w*)")
_NO_COLUMN = {"primary", "unique", "key", "index", "constraint", "foreign", "check", "fulltext"}
_LITERAL = re.compile(
    r"""\s*(?:'(?P<text>(?:[^'\\]|''|\\.)*)'|(?P<bare>[^,()']*(?:\([^()']*\))?))\s*"""
)


def sql_tables(text):
    """INSERT INTO t (a, b) VALUES ('x', 1), ('y', 2): a table with one line of headings."""
    tables, known = [], {}
    if not INSERT.search(text):
        return []
    for match in CREATE.finditer(text):
        known[match["table"].strip('`"[]').lower()] = [
            column.span("name")
            for column in _COLUMN.finditer(text, *match.span("body"))
            if column["name"].lower() not in _NO_COLUMN
        ]
    for match in INSERT.finditer(text):
        at, heading = match.start("names"), []
        if match["names"] is None:
            heading = known.get(match["table"].strip('`"[]').lower())
            if not heading:
                continue
        for name in (match["names"] or "").split(",") if match["names"] else ():
            bare = name.strip().strip('`"[]')
            begin = at + name.find(bare)
            heading.append((begin, begin + len(bare)))
            at += len(name) + 1
        rows, at = [heading], match.end()
        while text.startswith("(", at):
            row, at = [], at + 1
            while True:
                value = _LITERAL.match(text, at)
                group = "text" if value["text"] is not None else "bare"
                row.append(value.span(group))
                at = value.end()
                if not text.startswith(",", at):
                    break
                at += 1
            rows.append(row)
            goes_on = re.compile(r"\)\s*,\s*(?=\()").match(text, at)
            if not goes_on:
                break
            at = goes_on.end()
        tables.append((rows, 1))
    return tables


def text_tables(text):
    """-> [(rows, how many of them are headings, or None)] for each table in a text, each
    row a list of (start, end) of its cells: with "|" and a line of dashes (Markdown), with tabs
    (cells copied from a spreadsheet), or with commas under a line of headings."""
    if not re.search(r"[|\t,]", text):
        return []
    tables, block, kind, size, headed, start = [], [], None, 0, False, 0

    def close():
        nonlocal block, kind
        lines = [line for line in block if line is not None]
        dashes = len(lines) < len(block)
        if (
            (kind == "|" and (dashes or (headed and len(lines) > 1)))
            or (kind == "\t" and lines)
            or (kind == "," and len(lines) > 1)
        ):
            tables.append((lines, max(block.index(None), 1) if dashes else None))
        block, kind = [], None

    for line in text.split("\n"):
        body = line.strip()
        sign = None
        if "\t" in body or (kind == "\t" and "\t" in line and body):
            sign = "\t"
        elif "|" in body:
            sign = "|"
        elif "," in body and line[:1] not in {" ", "\t"}:
            count = len(_comma_cells(line)) - 1
            if count and (
                (kind == "," and count == size) or (kind is None and _heading_line(body, ","))
            ):
                sign, size = ",", count
        if sign is None or (kind and sign != kind):
            close()
        if sign is not None:
            if kind is None and sign == "|":
                headed = body.startswith("|") and _heading_line(body, "|")
            kind = sign
            if sign == "|" and SEPARATOR.fullmatch(body):
                block.append(None)
            else:
                at, row = start, []  # (an empty first cell counts: the line is not stripped)
                if sign == "|":
                    at = start + line.index(body)
                    line_body = body
                    if body.startswith("||"):  # Confluence's headings
                        double = [m.span() for m in re.finditer(r"\|\|", body)]
                        for (_, a), (b, _) in zip(double, double[1:], strict=False):
                            lead = len(body[a:b]) - len(body[a:b].lstrip())
                            row_at = at + a + lead
                            row.append((row_at, row_at + len(body[a:b].strip())))
                        block.append(row)
                        start += len(line) + 1
                        continue
                    if body.startswith("|"):
                        at, line_body = at + 1, body[1:]
                    if body.endswith("|"):
                        line_body = line_body[:-1]
                else:
                    line_body = line
                # (a "|" with a backslash before it belongs to the cell)
                if sign == ",":
                    for a, b in _comma_cells(line):
                        lead = len(line[a:b]) - len(line[a:b].lstrip())
                        row.append((start + a + lead, start + a + lead + len(line[a:b].strip())))
                parts = re.split(r"(?<!\\)\|", line_body) if sign == "|" else line_body.split(sign)
                for part in parts if sign in {"|", "\t"} else ():
                    lead = len(part) - len(part.lstrip())
                    row.append((at + lead, at + lead + len(part.strip())))
                    at += len(part) + 1
                block.append(row)
        start += len(line) + 1
    close()
    return tables


def _places(line, cells):
    """The places of cells on the screen, where a Chinese character is two columns wide."""
    if line.isascii():
        return cells
    at, places = 0, []
    for char in line:
        places.append(at)
        at += 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1
    places.append(at)
    return [(places[a], places[b]) for a, b in cells]


def _apart(line, cells, heads):
    """The cells of a line; one that stands under two headings is cut at the blank between."""
    parted = []
    for (a, b), (left, right) in zip(cells, _places(line, cells), strict=True):
        ends = [end for begin, end in heads[:-1] if left < end < right and line.isascii()]
        for end in ends:
            if a < end < b and line[end] == " " and any(begin > end for begin, _ in heads):
                parted.append((a, end))
                a = end + 1
        parted.append((a, b))
    return parted


def column_tables(text):
    """Tables set in columns with blanks (a printed DataFrame, an invoice): a cell belongs to the
    heading it stands under."""
    tables, rows, heads, start = [], [], None, 0
    for line in [*text.split("\n"), ""]:
        cells = []
        if "  " in line and "\t" not in line:
            cells = [match.span() for match in COLUMN.finditer(line)]
        if len(cells) > 1 and heads is None:
            if _heading_line(line.strip(), " "):
                heads, rows = _places(line, cells), [[(start + a, start + b) for a, b in cells]]
        elif len(cells) > 1:
            cells = _apart(line, cells, heads)
            row = [(start, start)] * len(heads)
            for (a, b), (left, right) in zip(cells, _places(line, cells), strict=True):
                under = min(
                    range(len(heads)), key=lambda n: max(heads[n][0] - right, left - heads[n][1])
                )
                if row[under][0] < row[under][1]:
                    a = row[under][0] - start  # two in one column: one cell
                row[under] = (start + a, start + b)
            rows.append(row)
        elif heads is not None and not re.fullmatch(r"\s*[-=_ ]+", line):
            if len(rows) > 1:
                tables.append((rows, 1))
            rows, heads = [], None
        start += len(line) + 1
    return tables


HEADINGS_IN = 3  # in running text: a title or two may stand above the headings


def _marked_cells(text, marks):
    """-> {(start, end): what marks says} for the cells of all tables in a text."""
    spans = {}
    tables = [(*table, 0) for table in [*text_tables(text), *column_tables(text)]]
    tables += [(*table, 1) for table in sql_tables(text)]  # (its first row is only names)
    for table, headings_in, first in tables:
        rows = [[text[a:b] for a, b in row] for row in table]
        cells = marks(rows, headings_in=headings_in or HEADINGS_IN)
        for number, index in cells:
            start, end = table[number][index]
            if start < end and number >= first:
                spans[start, end] = cells[number, index] if isinstance(cells, dict) else None
    return spans


def table_secrets(text):
    """-> [(start, end)] of the cells of tables in a text that their headings mark."""
    return list(_marked_cells(text, secret_cells))


def table_people(text):
    """-> {(start, end): kind} of the cells below the name of a column with personal data."""
    return _marked_cells(text, person_cells)


def loose_secrets(text):
    """-> [(start, end)] in the text of a PDF or a picture, where a table is only words one
    after another: below a line of headings with the name of a secret in it, whatever looks
    like a password."""
    spans, start, below = [], 0, 0
    for line in text.split("\n"):
        words = list(re.finditer(r"\S+", line))
        if below:
            below -= 1
            spans += [
                (start + word.start(), start + word.end())
                for word in words
                if LOOSE.fullmatch(word.group())
                and not re.search(r"://|@.+\.", word.group())
                and secret_strength(word.group()) != 2
            ]
        if 2 <= len(words) <= 12 and any(secret_strength(w.group()) == 2 for w in words):
            below = 200
        start += len(line) + 1
    return spans


def loose_tables(text):
    """-> tables as from text_tables, for the text of a PDF or a picture: below a line of
    headings with something to hide in it, the lines with just as many words."""
    tables, block, start = [], [], 0
    for line in [*text.split("\n"), ""]:
        words = [(start + m.start(), start + m.end()) for m in re.finditer(r"\S+", line)]
        if block and len(words) == len(block[0]):
            block.append(words)
        else:
            if len(block) > 1:
                tables.append(block)
            cells = [text[a:b] for a, b in words]
            heading = 2 <= len(words) <= 15 and not any(map(_digits, cells)) and ":" not in line
            named = heading and any(
                secret_strength(cell) == 2 or _amount_heading(cell) for cell in cells
            )
            block = [words] if named else []
        start += len(line) + 1
    return tables


def table_amounts(text):
    """-> [(start, end)] of the numbers in tables of a text that stand under the name of a
    price or an amount."""
    return list(_marked_cells(text, amount_cells))
