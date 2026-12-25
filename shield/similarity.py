"""Bounded character-window matching; no model or whole-request similarity."""

import bisect
import math
import re
import unicodedata
from difflib import SequenceMatcher
from functools import lru_cache


def _flat(text):
    chars, offsets = [], []
    for index, char in enumerate(text):
        if char.isspace() or unicodedata.category(char).startswith("P"):
            continue
        for folded in char.casefold():
            chars.append(folded)
            offsets.append(index)
    return "".join(chars), offsets


def _grams(text):
    return {text[i : i + 3] for i in range(max(0, len(text) - 2))}


@lru_cache(maxsize=4)
def _prepared(text):
    """The text as compared, and where each three characters stand in it: made once for all
    entries of the dictionary."""
    haystack, offsets = _flat(text)
    places = {}
    for index in range(len(haystack) - 2):
        places.setdefault(haystack[index : index + 3], []).append(index)
    return haystack, offsets, places


def _starts(places, grams, width, step, needed):
    """The windows (by where they start) with at least so many of the entry's three-character
    pieces in them; the others cannot be alike enough."""
    hits = sorted(at for gram in grams for at in places.get(gram, ()))
    found = set()
    for first in range(len(hits) - needed + 1):
        low, high = hits[first], hits[first + needed - 1]
        begin = max(0, -(-(high + 3 - width) // step))
        found.update(range(begin, low // step + 1))
    return sorted(start * step for start in found)


_WIDE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")


# The ways a hyphen is written (some of them stay different after normalising).
_HYPHEN = r"[\-\u2010-\u2015\u2212]"


@lru_cache(maxsize=4096)
def broken_form(asset):
    """2026-12-24: the entry as it looks where a line was broken inside it (text taken from
    a PDF, a mail, a table cell), or where its spaces and hyphens are written another way.
    Next to a Chinese or Japanese character any white space may stand; between plain letters
    only where the entry itself has a space or a hyphen, or where a hyphen divides the word
    at the end of a line. Such a form counts only where no letter goes on before or after a
    letter of it, and no digit before or after a digit. Entries of fewer than four
    characters are left alone (a short name would turn up between two other words)."""
    if sum(not char.isspace() for char in asset) < 4:
        return None
    short = sum(char.isalnum() for char in asset) < 5
    pattern, last, gap = [], "", False
    for char in asset:
        if char.isspace():
            gap = True
            continue
        if last:
            if _WIDE.match(last) and _WIDE.match(char):  # also 玄武_计划, but not "玄武\n- 计划"
                pattern.append(r"(?:\s*|[ _\-\u2010-\u2015]{1,3})")
            elif _WIDE.match(last) or _WIDE.match(char) or "-" in (last, char):
                pattern.append(r"\s*")
            elif gap:
                pattern.append(r"[\s\-\u2010-\u2015_]*")
            elif last.isalnum() and char.isalnum():
                pattern.append("(?:" + _HYPHEN + r"[ \t]*\n\s*)?")
        if char in "-\u2010\u2011":  # ML3015X, ML_3015X for ML-3015X; not for one as short as A-12
            pattern.append(_HYPHEN if short else "(?:" + _HYPHEN + "|_)?")
        else:
            pattern.append(re.escape(char))
        last, gap = char, False
    first, final = asset.strip()[0], asset.strip()[-1]
    # (A capital after a small letter begins a word: TitanLaserV2. A plural is the word too.)
    joint = "(?-i:(?<=[a-z])(?=[A-Z]))"
    start = "(?:(?<![A-Za-z])|" + joint + ")" if re.match("[A-Za-z]", first) else ""
    start = "(?<![0-9])" if re.match("[0-9]", first) else start
    end = "(?:(?=(?:e?s)?(?![A-Za-z]))|" + joint + ")" if re.match("[A-Za-z]", final) else ""
    end = "(?![0-9])" if re.match("[0-9]", final) else end
    return re.compile(start + "".join(pattern) + end, re.I)


def _apart(spans, taken):
    """Of the spans those that touch none of the taken ones (which do not overlap)."""
    starts = [item[0] for item in taken]
    free = []
    for start, end in spans:
        at = bisect.bisect_left(starts, end)  # the taken ones that begin before this one ends
        if not at or taken[at - 1][1] <= start:
            free.append((start, end))
    return free


def find_fragments(asset, text):
    """Return (start, end, exact); offsets refer to the detection view.

    Windows are 1–1.25 times the entry length, every 1/8 entry length.
    Jaccard >= .45 and ordered character coverage >= .65 are both required.
    Alignment trims unrelated window edges; strongest overlapping hit wins.
    """
    exact = [(m.start(), m.end(), True) for m in re.finditer(re.escape(asset), text, re.I)]
    needle, _ = _flat(asset)
    broken = broken_form(asset)
    if broken is not None:
        found = _apart([(m.start(), m.end()) for m in broken.finditer(text)], exact)
        exact = sorted([*exact, *((start, end, True) for start, end in found)])
    if len(needle) < 16:
        return exact
    haystack, offsets, places = _prepared(text)
    n, grams = len(needle), _grams(needle)
    candidates = []
    needed = max(1, math.ceil(0.45 * len(grams)))
    for width in (n, n + max(2, n // 4)):
        for start in _starts(places, grams, width, max(1, n // 8), needed):
            window = haystack[start : start + width]
            if len(window) < n * 0.65:
                continue
            other = _grams(window)
            if len(grams & other) / max(1, len(grams | other)) < 0.45:
                continue
            blocks = [
                b
                for b in SequenceMatcher(None, needle, window, autojunk=False).get_matching_blocks()
                if b.size
            ]
            coverage = sum(b.size for b in blocks) / n
            if coverage < 0.65:
                continue
            first, last = blocks[0], blocks[-1]
            a = max(0, start + first.b - first.a)
            b = min(len(haystack), start + last.b + last.size + n - last.a - last.size)
            actual = _grams(haystack[a:b])
            score = len(grams & actual) / max(1, len(grams | actual))
            if score < 0.45:
                continue
            begin, end = offsets[a], offsets[b - 1] + 1
            candidates.append((coverage, score, begin, end))
    selected = list(exact)
    for _, _, start, end in sorted(candidates, key=lambda c: (-c[0], -c[1], c[3] - c[2], c[2])):
        if not any(start < b and a < end for a, b, _ in selected):
            selected.append((start, end, False))
    return sorted(selected)
