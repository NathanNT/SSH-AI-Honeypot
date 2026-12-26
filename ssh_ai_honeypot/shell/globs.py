"""Shell wildcards, matched by RE2: linear time, and a small cache.

The standard `fnmatch` keeps tens of thousands of compiled patterns for the life of the process, and
here the visitor chooses them.
"""

from __future__ import annotations

import re
from functools import lru_cache

import re2

MAX_PATTERN = 1000


def plain(text: str) -> str:
    """Same length, without the lone surrogates that stand for raw bytes."""
    return text.encode("utf-8", "replace").decode("utf-8")


def options(ignore: bool = False):
    made = re2.Options()
    made.case_sensitive, made.log_errors, made.max_mem = not ignore, False, 1 << 18
    made.dot_nl = True
    return made


def translate(pattern: str, by_line: bool = False) -> str:
    """`by_line`: nothing in the pattern crosses the end of a line."""
    one = r"[^\n]" if by_line else "."
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        i += 1
        if c == "*":
            if out[-1:] != [one + "*"]:
                out.append(one + "*")
        elif c == "?":
            out.append(one)
        elif c == "[":
            start = i + (pattern[i : i + 1] == "!")
            end = pattern.find("]", start + 1)
            if end < 0:
                out.append(r"\[")
                continue
            out.append(one_of(pattern[start:end], start > i, one))
            i = end + 1
        else:
            out.append(re2.escape(c))
    return "".join(out)


def one_of(inside: str, negated: bool, one: str) -> str:
    """A bracket expression. A range written backwards matches nothing."""
    cells, i = [], 0
    while i < len(inside):
        if i + 2 < len(inside) and inside[i + 1] == "-":
            low, high = inside[i], inside[i + 2]
            if low <= high:
                cells.append(f"\\x{{{ord(low):x}}}-\\x{{{ord(high):x}}}")
            i += 3
        else:
            cells.append(f"\\x{{{ord(inside[i]):x}}}")
            i += 1
    if not cells:
        return one if negated else r"[^\x00-\x{10FFFF}]"
    if negated and one != ".":
        cells.append(r"\n")
    return f"[{'^' if negated else ''}{''.join(cells)}]"


@lru_cache(maxsize=64)
def compiled(pattern: str, shape: str):
    """None when the pattern is too large: then nothing matches."""
    if len(pattern) > MAX_PATTERN:
        return None
    body = translate(plain(pattern), shape == "lines")
    text = {
        "": rf"\A(?:{body})\z",
        "lines": rf"(?m)^(?:{body})$",
        "##": rf"\A(?:{body})",
        "#": rf"\A(?:{body.replace('.*', '.*?')})",
        "%%": rf"(?:{body})\z",
        "%": rf"\A(.*)(?:{body})\z",
    }[shape]
    try:
        return re2.compile(text, options())
    except re2.error:
        return None


def matches(text: str, pattern: str) -> bool:
    found = compiled(pattern, "")
    return found is not None and found.search(plain(text)) is not None


def select(names: list[str], pattern: str) -> list[str]:
    """The names that match, in one call: each call lets the other visitors' threads in."""
    found = compiled(pattern, "lines")
    if found is None:
        return []
    if any("\n" in name for name in names):
        return [name for name in names if matches(name, pattern)]
    text, out, at = plain("\n".join(names)) + "\n", [], 0
    hits = {m.start() for m in found.finditer(text)}
    for name in names:
        if at in hits:
            out.append(name)
        at += len(name) + 1
    return out


def cut(text: str, pattern: str, shape: str) -> str:
    """${text#pattern}, ##, % and %%: remove the shortest or longest beginning or end."""
    found = compiled(pattern, shape)
    match = found.search(plain(text)) if found is not None else None
    if match is None:
        return text
    if shape in ("#", "##"):
        return text[match.end() :]
    return text[: match.end(1) if shape == "%" else match.start()]


def special(text: str) -> bool:
    return re.search(r"[*?\[]", text) is not None
