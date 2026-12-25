"""Text inside a JSON value (a tool's arguments or result, a training record, a JSON file):
what has to be checked, and the value put together again afterwards.

Checked as text: every string value, every key, and every long number (a phone, card or
identity number is often stored as a number). Removed without looking further: whatever
stands under a key that names a secret (password, token ...), because such a value shows
nothing by itself that would give it away. Left out on request: numbers under a key that
names a price or an amount. Other numbers and switches pass as they are.
"""

import math
import re
import unicodedata

from shield.labels import amount_cells, amount_name, looks_secret, secret_cells, secret_strength

REMOVED = "<REMOVED>"
HIDDEN = "〔数值已隐藏〕"
LONG_NUMBER = re.compile(r"-?\d{7,}")
DEPTH = 32


# {"name": "DB_PASSWORD", "value": ...}: the name stands in one item, the secret in another.
LABEL_KEYS = {
    *("name", "key", "label", "field", "item", "k", "id", "title", "param", "parameter", "prop"),
    *("property", "variable", "var", "env", "setting", "attribute", "column", "caption"),
    *("名称", "名字", "项目", "项", "键", "項目", "字段", "参数", "标题", "標題", "設定", "属性"),
}
VALUE_KEYS = {
    *("value", "val", "values", "content", "data", "text", "v", "default", "current", "setting"),
    *("值", "内容", "値", "默认值", "設定値", "当前值"),
}
HEADER_KEYS = {"columns", "headers", "header", "fields", "cols", "columnnames", "表头", "列"}


def secret_label(text):
    """A heading or a key that names a secret, however it is written: with other words before
    it ("登录密码", "DB_PASSWORD", "client secret"), in one word ("secretKey")."""
    return secret_strength(text) == 2


def _number_text(value):
    """The text of a number that is long enough to be somebody's number, else None."""
    if type(value) is float and not math.isfinite(value):
        return None
    if type(value) is int or (type(value) is float and value == int(value) and abs(value) < 1e17):
        text = str(int(value))
        return text if LONG_NUMBER.fullmatch(text) else None
    return None


def _grid(rows, heads=None):
    """Rows of a table in JSON as text cells, or None if they are not such rows."""
    if not isinstance(rows, list) or not rows or not all(isinstance(row, list) for row in rows):
        return None
    if any(isinstance(cell, (list, dict)) for row in rows for cell in row):
        return None
    lines = rows if heads is None else [heads, *rows]
    return [["" if cell is None else str(cell) for cell in row] for row in lines]


def _scrub_grid(rows, heads, hide_amounts):
    grid, first = _grid(rows, heads), 0 if heads is None else 1
    secrets = secret_cells(grid)
    hidden = amount_cells(grid) - secrets if hide_amounts else set()
    out, count = [], 0
    for number, row in enumerate(rows, first):
        line = list(row)
        for index in range(len(row)):
            if (number, index) in secrets or (number, index) in hidden:
                line[index] = REMOVED if (number, index) in secrets else HIDDEN
                count += 1
        out.append(line)
    return out, count


def _heads(value):
    """The column names of {"columns": [...], "rows": [[...]]}, or None."""
    for key, item in value.items():
        if str(key).strip().lower().replace("_", "") in HEADER_KEYS and isinstance(item, list):
            names = [
                next((part[k] for k in ("name", "title", "label", "key") if k in part), None)
                if isinstance(part, dict)
                else part
                for part in item
            ]
            if names and all(isinstance(name, str) for name in names):
                return names
    return None


def scrub(value, *, hide_amounts=False, depth=0):
    """-> (the value without what its keys mark as secret, how many were removed or hidden)."""
    if depth > DEPTH:
        raise ValueError("STRUCTURE_LIMIT")
    count = 0
    if isinstance(value, list):
        if _grid(value) is not None:
            return _scrub_grid(value, None, hide_amounts)
        if len(value) == 2 and secret_label(value[0]) and _scalar(value[1]):
            if looks_secret(str(value[1])):  # ["password", "x"]
                return [value[0], REMOVED], 1
        out = []
        for item in value:
            item, more = scrub(item, hide_amounts=hide_amounts, depth=depth + 1)
            out.append(item)
            count += more
        return out, count
    if isinstance(value, dict):
        out, heads = {}, _heads(value)
        named = any(
            str(key).strip().lower() in LABEL_KEYS and secret_label(item)
            for key, item in value.items()
        )
        for key, item in value.items():
            plain = str(key).strip().lower()
            if secret_label(key) and item not in (None, "", [], {}):
                out[key], more = REMOVED, 1
            elif (
                named
                and item not in (None, "", [], {})
                and not secret_label(item)
                and (
                    plain in VALUE_KEYS
                    or (plain not in LABEL_KEYS and _scalar(item) and looks_secret(str(item)))
                )
            ):
                out[key], more = REMOVED, 1
            elif heads and _grid(item) is not None:
                out[key], more = _scrub_grid(item, heads, hide_amounts)
            elif hide_amounts and amount_name(key):
                out[key], more = _without_numbers(item, depth + 1)
            else:
                out[key], more = scrub(item, hide_amounts=hide_amounts, depth=depth + 1)
            count += more
        return out, count
    return value, 0


def _scalar(item):
    return isinstance(item, str) or type(item) in {int, float}


def has_digit(text):
    return any(char.isdigit() or unicodedata.category(char) in {"Nl", "No"} for char in text)


def _without_numbers(item, depth):
    """What stands under a key that names an amount, at any depth: numbers, and texts with
    a number in them ("1200/pc", "约1200"), are left out."""
    if depth > DEPTH:
        raise ValueError("STRUCTURE_LIMIT")
    if type(item) in {int, float}:
        return HIDDEN, 1
    if isinstance(item, str):
        return (HIDDEN, 1) if has_digit(item) else (item, 0)
    if isinstance(item, list):
        pairs = [_without_numbers(part, depth + 1) for part in item]
        return [pair[0] for pair in pairs], sum(pair[1] for pair in pairs)
    if isinstance(item, dict):
        out, count = {}, 0
        for key, part in item.items():
            if secret_label(key) and part not in (None, "", [], {}):
                out[key], more = REMOVED, 1
            else:
                out[key], more = _without_numbers(part, depth + 1)
            count += more
        return out, count
    return item, 0


def texts(value, depth=0):
    """Every piece of text to check, in a fixed order (values, keys, long numbers)."""
    if depth > DEPTH:
        raise ValueError("STRUCTURE_LIMIT")
    if isinstance(value, str):
        if value.strip():
            yield value
    elif isinstance(value, list):
        for item in value:
            yield from texts(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key.strip():
                yield key
            yield from texts(item, depth + 1)
    else:
        number = _number_text(value)
        if number:
            yield number


def rebuild(value, change):
    """The value with every checked text put through change(text) -> text."""
    if isinstance(value, str):
        return change(value) if value.strip() else value
    if isinstance(value, list):
        return [rebuild(item, change) for item in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            new = change(key) if key.strip() else key
            while new in out:  # two keys must stay two keys
                new += "_"
            out[new] = rebuild(item, change)
        return out
    number = _number_text(value)
    if number:
        new = change(number)
        return value if new == number else new
    return value
