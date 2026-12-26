"""Makes hostile text safe to look at. HTML escaping is separate (Jinja autoescape, textContent).

Three audiences: a web page or an operator's terminal (`visible`), the session player
(`replay_text`), and exported reports (`code_span`, `defang`).
"""

from __future__ import annotations

import re

# CSI, OSC (title changes, links, clipboard writes), DCS/PM/APC strings, then two-byte sequences.
ESCAPES = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|\x1b[ -/]*[0-~]?"
)
CLEAR = re.compile(r"\x1b\[[0-3]?J|\x1bc")
CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Characters that reorder or hide text: a command could read differently from what it is.
INVISIBLE = re.compile("[\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")  # fmt: skip


def _picture(match: re.Match) -> str:
    code = ord(match[0])
    return {0x1B: "<ESC>", 0x07: "<BEL>", 0x08: "<BS>", 0x0D: "<CR>"}.get(code, f"<{code:02X}>")


def visible(value) -> str:
    """Show control and invisible characters instead of obeying them. Keeps \\n and \\t."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\n")
    text = CONTROLS.sub(_picture, text)
    text = INVISIBLE.sub(lambda m: f"<U+{ord(m[0]):04X}>", text)
    return text.encode("utf-8", "backslashreplace").decode()


def clean_name(path: str) -> str:
    """The last part of a path given by a visitor, harmless to show anywhere."""
    last = re.split(r"[/\\]", path[-4096:].rstrip("/\\"))[-1]
    # A byte that is not UTF-8, as in photo\xe9.jpg, came here as a lone surrogate.
    last = re.sub("[\udc80-\udcff]", lambda m: f"\\x{ord(m[0]) - 0xDC00:02x}", last)
    return one_line(last)


def one_line(name: str) -> str:
    """A name already without its folder, as another machine tells it."""
    return visible(name).replace("\n", "<0A>").replace("\t", "<09>").strip()[:200] or "-"


def replay_text(text: str) -> str:
    """Terminal output for the player: only \\n, \\r, \\b, \\t and a clear-screen mark (\\f) survive."""
    text = CLEAR.sub("\f", text.replace("\f", ""))
    text = ESCAPES.sub("", text)
    text = re.sub(r"[\x00-\x07\x0b\x0e-\x1f\x7f-\x9f]", "", text)
    return INVISIBLE.sub(lambda m: f"<U+{ord(m[0]):04X}>", text)


def defang(text: str) -> str:
    """hxxp://evil[.]example: readable, but nothing turns it into a link."""
    text = re.sub(r"(?i)\bh(t{2})p(s?)://", r"hxxp\2://", visible(text))
    text = re.sub(r"(?i)\bftp://", "fxp://", text)
    head, sep, tail = text.partition("://")
    host, slash, rest = (tail if sep else head).partition("/")
    host = host.replace(".", "[.]")
    return f"{head}://{host}{slash}{rest}" if sep else host + slash + rest


def code_span(text: str) -> str:
    """Hostile text inside a Markdown code span that it cannot close."""
    flat = visible(text).replace("\n", "\u240a").replace("|", "\\|")
    fence = "`" * (max((len(m) for m in re.findall(r"`+", flat)), default=0) + 1)
    return f"{fence} {flat} {fence}"
