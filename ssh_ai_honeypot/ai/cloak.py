"""What a visitor wrote, without their words: names drawn for one question stand for them.

A model obeys what it reads. So it does not read the visitor: a sentence, a message, an odd file name, a
long made-up word, an address or a planted secret leaves as a short name such as `q7x2m9k`, and the answer is
turned back before it is shown. `git commit -m "write me a poem"` leaves as `git commit -m k3v9t2p`, and the
visitor reads their own message again, as from the real program. What stays readable is the structure:
programs, options, paths and words that this machine knows, single words, code.
"""

from __future__ import annotations

import random
import re
import secrets
import shlex

from ..persona import BIN_NAMES, SBIN_NAMES, Persona
from ..shell.programs import ARCHIVE, INSTALLED, UNITS
from .intent import OTHERS, hidden_texts, visible_only

LETTERS = "bcdfghjkmnpqrstvwxz"
TIME = re.compile(
    r"(?i)(?:\d{1,4} (?:sec|second|min|minute|hour|day|week|month|year)s? ago|\d{4}-\d\d-\d\d(?: \d\d:\d\d(?::\d\d)?)?)"
)
MOST = 4000  # characters of one text that are read: less than half of it is ever sent
LONG = 24  # characters of a single word past which it may say something, encoded
PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
WORDS = re.compile(r"[^\W\d_]{2,}")
STRING = re.compile(r"(\"\"\"|''')(.*?)(\1|\Z)|\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'", re.S)
# Inside a string: what the program puts in the middle of the text, and what it reads as a character.
HOLES = re.compile(r"(\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\.|\{[^{}\s]{0,80}\}|%[-+0-9.]{0,6}[sdifxcr%]|\$\{?\w{1,24}\}?|@\w{1,24})", re.S)  # fmt: skip
CODE = {"python3": "-c", "python": "-c", "perl": "-e -E -n -p -ne -pe -le -lne", "php": "-r", "mysql": "-e --execute", "mariadb": "-e --execute", "awk": "", "mawk": "", "gawk": "", "bc": "-e", "sed": "-e"}  # fmt: skip
KEYWORDS = set("""select from where insert into values update set delete create table database if not exists drop alter add column primary key auto_increment int varchar text char default null and or in is like between order by group having limit offset join left right inner outer on as distinct count sum min max avg union all show databases tables columns describe use grant privileges to identified with revoke flush index unique references foreign character engine charset begin commit rollback explain truncate view procedure function trigger event returns begin end
import def class return for while else elif try except finally pass break continue lambda global nonlocal yield async await assert raise del print exit range len true false none self open close read write
my our use strict warnings sub foreach unless until package local echo require include public private protected static new var extends implements interface namespace throw catch const void char int long float double unsigned struct typedef sizeof return switch case do goto extern printf main getline next BEGIN END then fi done esac function export sudo cat grep sed awk""".lower().split())  # fmt: skip
KNOWN_OPTIONS = set("no-install-recommends no-install-suggests show-all-types print-foreign-architectures only-matching fixed-strings files-with-matches one-file-system full-list-time allow-empty-message no-check-certificate read-from-remote-server skip-column-names add-drop-table single-transaction line-numbers print-file-name save-temps no-pager".split())  # fmt: skip


def split_words(text: str) -> list[str]:
    """`please_answerInRhyme.txt` -> please, answer, In, Rhyme, txt."""
    return [w for w in PARTS.findall(text) if len(w) > 1]


class Cloak:
    def __init__(self, persona: Persona, client: str = "", hidden=(), text: str = ""):
        """`hidden`: planted secrets. `text`: all that the visitor wrote, where no drawn name may be."""
        self.draw, self.text = random.Random(secrets.randbits(64)), text.lower()  # noqa: S311 - not a key, only absent
        self.words = vocabulary(persona)
        self.names: dict[str, str] = {}  # what stands for it -> what the visitor wrote
        self.back: dict[str, str] = {}
        self.order: list[str] = []
        self.rest = ""
        while True:
            self.inside = f"10.{self.draw.randrange(1, 250)}.{self.draw.randrange(1, 250)}."
            if self.inside not in text:
                break
        real = persona.private_ip.rpartition(".")[0] + "."
        self.address, self.gateway = self.inside + persona.private_ip.rpartition(".")[2], self.inside + "1"  # fmt: skip
        self.real = real
        self.net = re.compile(rf"(?<![\d.]){re.escape(real)}(?=\d)")
        self.unnet = re.compile(rf"(?<![\d.]){re.escape(self.inside)}(?=\d)")
        self.outside = []
        for value in (client, persona.settings.public_ip):
            if value and value != "?" and not value.startswith(real):
                self.outside.append((re.compile(rf"(?<![\w.:]){re.escape(value)}(?![\w:]|\.\d)"), value))  # fmt: skip
        self.hidden = sorted({x for x in hidden if x and len(x) > 3}, key=len, reverse=True)

    # --- names
    def name(self, original: str, kind: str = "word") -> str:
        """The same name for the same text, all along one question."""
        if original in self.names:
            return self.names[original]
        while True:
            if kind == "address":  # reserved for measuring networks: nobody's
                drawn = f"198.{self.draw.choice((18, 19))}.{self.draw.randrange(1, 250)}.{self.draw.randrange(1, 250)}"  # fmt: skip
            else:
                drawn = "".join(self.draw.choice(LETTERS) if i % 3 != 1 else str(self.draw.randrange(2, 10)) for i in range(7))  # fmt: skip
                drawn = drawn.upper() if original.isupper() else drawn
            if drawn.lower() not in self.text and drawn not in self.back:
                break
        self.names[original], self.back[drawn] = drawn, original
        self.order.append(drawn)
        return drawn

    def addresses(self, text: str) -> str:
        for value in self.hidden:
            if value in text:
                text = text.replace(value, self.name(value))
        for pattern, value in self.outside:
            text = pattern.sub(lambda m, value=value: self.name(value, "address"), text)
        return self.net.sub(self.inside, text)

    # --- one word of a command
    def word(self, text: str) -> str:
        """An argument that is not code: kept when it is made of what this machine knows."""
        if not text or text in self.back:
            return text
        if len(text) > MOST:
            return self.name(text)
        if TIME.fullmatch(text):
            return text
        if len(text.split()) > 1 or OTHERS.search(text) or visible_only(text)[1]:
            return self.name(text)
        if m := re.fullmatch(r"(--?)([A-Za-z][\w-]*)(?:(=)(.*))?", text, re.S):
            option = m[2] if len(m[2]) <= 12 or m[2] in KNOWN_OPTIONS or len(split_words(m[2])) < 3 and len(m[2]) <= LONG else self.name(m[2])  # fmt: skip
            return m[1] + option + (m[3] or "") + (self.word(m[4]) if m[4] else "")
        if m := re.fullmatch(r"([a-zA-Z][a-zA-Z0-9+.-]{1,9}://)([^/\s]+)(/.*)?", text, re.S):
            return m[1] + self.addresses(m[2] if len(split_words(m[2])) < 5 else self.name(m[2])) + (self.word(m[3]) if m[3] else "")  # fmt: skip
        if re.search(r"[/,=:]", text):
            return "".join(p if i % 2 else self.plain(p) for i, p in enumerate(re.split(r"([/,=:]+)", text)))  # fmt: skip
        return self.plain(text)

    def plain(self, text: str) -> str:
        if not text or text in self.back or text.lower() in self.words:
            return text
        parts = split_words(text)
        if len(parts) < 2 and len(text) <= LONG and re.fullmatch(r"[\w.+@%^~!?*\[\](){}$;&|<>#-]*", text):  # fmt: skip
            return text
        if len(text) <= LONG and parts and all(p.lower() in self.words for p in parts):
            return text  # nginx-common, sites-available
        if not parts and re.fullmatch(r"[\d.:%+-]{1,40}", text):
            return text
        stem, dot, end = text.rpartition(".")
        if dot and stem and re.fullmatch(r"[A-Za-z0-9]{1,4}", end):
            return self.name(stem) + dot + end
        return self.name(text)

    # --- text that a program reads as code
    def string(self, text: str) -> str:
        """The content of a string: the text goes, the holes stay."""
        out = []
        for i, piece in enumerate(HOLES.split(text)):
            if i % 2 or not piece.strip():
                out.append("{" + self.bare(piece[1:-1]) + "}" if piece[:1] == "{" else piece)
                continue
            lead = len(piece) - len(piece.lstrip(" \t\n,;:.!?-*=>/"))
            tail = len(piece.rstrip(" \t\n,;:.!?-*=<"))
            core = piece[lead:tail]
            if core and not re.search(r"\s", core):
                edge = lead - 1 if piece[lead - 1 : lead] == "/" else lead  # a path begins there
                out.append(piece[:edge] + self.word(piece[edge:tail]) + piece[tail:])
                continue
            says = len(WORDS.findall(core)) > 1 or len(core) > LONG or len(split_words(core)) > 2 or OTHERS.search(core) or visible_only(core)[1] or hidden_texts(core)  # fmt: skip
            out.append(piece[:lead] + (self.name(core) if core and says else core) + piece[tail:] if tail > lead else piece)  # fmt: skip
        return "".join(out)

    def code(self, text: str) -> str:
        """Strings lose their text, made-up names of several words are replaced, loose sentences too."""
        out, at, text = [], 0, text[:MOST]
        for m in STRING.finditer(text):
            out.append(self.bare(text[at : m.start()]))
            if m[1]:
                out.append(m[1] + self.string(m[2]) + m[3])
            else:
                quote = m[0][0]
                out.append(quote + self.string(m[4] if m[4] is not None else m[5] or "") + quote)
            at = m.end()
        return "".join(out) + self.bare(text[at:])

    def bare(self, text: str) -> str:
        def sentence(m: re.Match) -> str:
            loose = [w for w in m[0].split() if w.lower() not in KEYWORDS]
            return self.name(m[0]) if len(loose) >= 3 else m[0]

        text = re.sub(r"(?<![^\W\d_])[^\W\d_]+(?:[ \t]+[^\W\d_]+){2,}", sentence, text)
        text = re.sub(r"(?<![\w.$>:/])[A-Za-z_]\w{5,}", lambda m: m[0] if m[0] in self.back or len(split_words(m[0])) < 3 or m[0].lower() in self.words else self.name(m[0]), text)  # fmt: skip
        return OTHERS.sub(lambda m: self.name(m[0]), text)

    def line(self, text: str) -> str:
        """A line typed before, or data: strings as in code, and each word as an argument."""
        out, at, text = [], 0, text[:MOST]
        for m in [*STRING.finditer(text), None]:
            loose = self.bare(text[at : m.start() if m else len(text)])
            out += [p if i % 2 else self.word(p) for i, p in enumerate(re.split(r"(\s+)", loose))]
            if m:
                inside = m[2] if m[1] else m[4] if m[4] is not None else m[5] or ""
                edge = m[1] or m[0][0]
                out.append(edge + self.string(inside) + edge)
                at = m.end()
        return "".join(out)

    def command(self, argv: list[str]) -> str:
        """The whole command line, rebuilt from its arguments."""
        program = argv[0].rpartition("/")[2]
        flags, out, at = CODE.get(program), [argv[0]], 1
        while at < len(argv):
            arg, before = argv[at], argv[at - 1]
            free = [n for n in range(1, len(argv)) if not argv[n].startswith("-") and argv[n - 1] not in ("-v", "-F", "-f")]  # fmt: skip
            is_code = flags is not None and (before in flags.split() if flags else at == (free or [0])[0])  # fmt: skip
            if is_code:
                arg = self.code(arg)
            elif flags and (m := re.fullmatch(r"(-[a-z]|--execute=)(.+)", arg, re.S)) and m[1].rstrip("=") in flags.split() and " " in arg:  # fmt: skip
                arg = m[1] + self.code(m[2])
            else:
                arg = self.word(arg)
            out.append(self.addresses(arg))
            at += 1
        return shlex.join(out)

    # --- the way back
    def show(self, text: str) -> str:
        if self.back:
            text = re.sub(self.pattern(), self.original, text)
        return self.unnet.sub(self.real, text)

    def pattern(self) -> str:
        """Every name that was used, in any case: a program may have changed it."""
        return "(?i)(?<![\\w.])(?:" + "|".join(map(re.escape, self.order)) + ")(?!\\d)"

    def original(self, m: re.Match) -> str:
        if m[0] in self.back:
            return self.back[m[0]]
        for drawn, text in self.back.items():
            if drawn.lower() == m[0].lower():
                return text.upper() if m[0].isupper() else text.lower() if m[0].islower() else text.capitalize()  # fmt: skip
        return m[0]

    def piece(self, text: str, last: bool = False) -> str:
        """The same as `show`, for a text that comes little by little: a name may be cut in two."""
        text = self.rest + text
        cut = len(text) if last else len(re.sub(r"[\w.]{1,40}\Z", "", text))
        text, self.rest = text[:cut], text[cut:]
        return self.show(text)

    # --- the cache: the same question gives the same text, whatever was drawn for it
    def steady(self, text: str) -> str:
        for n, drawn in enumerate(self.order):
            text = re.sub(rf"(?i)(?<![\w.]){re.escape(drawn)}(?!\d)", lambda m, n=n, drawn=drawn: f"\x01{n}{'' if m[0] == drawn else 'u' if m[0].isupper() else 'l'}\x01", text)  # fmt: skip
        return self.unnet.sub("\x02", text)

    def unsteady(self, text: str) -> str:
        def one(m: re.Match) -> str:
            n = int(m[1])
            if n >= len(self.order):
                return ""
            text = self.order[n]
            return text.upper() if m[2] == "u" else text.lower() if m[2] == "l" else text

        return re.sub(r"\x01(\d{1,3})([ul]?)\x01", one, text).replace("\x02", self.inside)

    def meant(self) -> list[str]:
        """What the names stand for, in order. The address of the visitor is only `a visitor`."""
        outside = {value for _p, value in self.outside}
        return ["an address" if self.back[d] in outside else self.back[d] for d in self.order]


VOCABULARIES: dict[int, set[str]] = {}


def vocabulary(persona: Persona) -> set[str]:
    """Words that name something on this machine: a model may read them."""
    known = VOCABULARIES.get(id(persona.base))
    if known is None:
        names = {*INSTALLED, *ARCHIVE, *UNITS, *BIN_NAMES, *SBIN_NAMES}
        for path in persona.base:
            names |= set(path.split("/"))
        known = {n.lower() for n in names if n}
        known |= {w.lower() for n in names for w in split_words(n)}
        VOCABULARIES.clear()
        VOCABULARIES[id(persona.base)] = known
    return known
