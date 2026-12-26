"""Names drawn for one question, in place of what a visitor wrote, and the way back.

grammar.py decides what a model may read; here is what stands for the rest. A text of the visitor leaves as
`k3vt9pd`, an address as another one, and the answer is turned back before it is shown. Every text is
bounded before it comes here, and the work grows with its length only.
"""

from __future__ import annotations

import random
import re
import secrets

from ..persona import Persona

LETTERS = "bcdfghjkmnpqrstvwxz"
MOST_NAMES = 60
MOST_SHOWN = 200_000  # characters of one answer, once the names are replaced


class Torn(Exception):
    """A piece of a drawn name is left in the answer: it would show."""


class Cloak:
    def __init__(self, persona: Persona, client: str = "", text: str = ""):
        """`text`: what the visitor wrote, where no drawn name may be."""
        self.draw, self.text = random.Random(secrets.randbits(64)), text.lower()  # noqa: S311 - not a key, only absent
        self.names: dict[str, str] = {}  # what the visitor wrote -> what stands for it
        self.back: dict[str, str] = {}
        self.outside: set[str] = set()
        self.rest = ""
        self.shown = 0
        while True:
            self.inside = f"10.{self.draw.randrange(1, 250)}.{self.draw.randrange(1, 250)}."
            if self.inside not in text:
                break
        network, _, last = persona.private_ip.rpartition(".")
        self.real = network + "."
        self.address, self.gateway = self.inside + last, self.inside + "1"
        self.net = re.compile(rf"(?<![\d.]){re.escape(self.real)}(?=\d)")
        self.unnet = re.compile(rf"(?<![\d.]){re.escape(self.inside)}(?=\d)")
        self.away = []
        for value in (client, persona.settings.public_ip):
            if value and value != "?" and not value.startswith(self.real):
                self.away.append((re.compile(rf"(?<![\w.:]){re.escape(value)}(?![\w:]|\.\d)"), value))  # fmt: skip

    def name(self, original: str) -> str:
        """The same name for the same text, all along one question."""
        if original not in self.names:
            if len(self.names) >= MOST_NAMES:
                raise ValueError("too many names")
            drawn = ""
            while not drawn or drawn in self.text or drawn in self.back:
                drawn = "".join(str(self.draw.randrange(2, 10)) if i in (1, 4) else self.draw.choice(LETTERS) for i in range(7))  # fmt: skip
            self.names[original], self.back[drawn] = drawn, original
        return self.names[original]

    def addresses(self, text: str) -> str:
        def other(m: re.Match) -> str:
            if m[0] not in self.names:
                drawn = f"198.18.{self.draw.randrange(1, 250)}.{self.draw.randrange(1, 250)}"
                self.names[m[0]], self.back[drawn] = drawn, m[0]
                self.outside.add(m[0])
            return self.names[m[0]]

        for pattern, _value in self.away:
            text = pattern.sub(other, text)
        return self.net.sub(self.inside, text)

    # --- the way back
    def show(self, text: str) -> str:
        if self.back:
            text = re.sub("(?i)" + "|".join(map(re.escape, self.back)), self.original, text)
        return self.unnet.sub(self.real, text)

    def original(self, m: re.Match) -> str:
        """The text, in the case that the program gave to its name."""
        text = self.back[m[0].lower()]
        return text if m[0].islower() or m[0][0].isdigit() else text.upper() if m[0].isupper() else text[:1].upper() + text[1:]  # fmt: skip

    def torn(self, text: str) -> bool:
        """Whether part of a name is left: cut in two, or shortened by a column."""
        low = text.lower()
        return any(drawn[i : i + 5] in low for drawn in self.back if drawn[0].isalpha() for i in range(3))  # fmt: skip

    def piece(self, text: str, last: bool = False) -> str:
        """The same as `show`, for a text that comes little by little: a name may be cut in two."""
        text = self.rest + text
        cut = len(text) if last else len(text) - len(re.search(r"[\w.]{0,40}\Z", text[-40:])[0])
        text, self.rest = text[:cut], text[cut:]
        out = self.show(text)
        self.shown += len(out)
        if self.shown > MOST_SHOWN or self.torn(out):
            raise Torn
        return out

    # --- the cache: the same question gives the same text, whatever was drawn for it
    def steady(self, text: str) -> str:
        order = {drawn: n for n, drawn in enumerate(self.back)}

        def one(m: re.Match) -> str:
            case = "u" if m[0].isupper() and not m[0][0].isdigit() else "l" if m[0] == m[0].lower() else "c"  # fmt: skip
            return f"\x01{order[m[0].lower()]}{case}\x01"

        if order:
            text = re.sub("(?i)" + "|".join(map(re.escape, order)), one, text)
        return self.unnet.sub("\x02", text)

    def unsteady(self, text: str) -> str:
        order = list(self.back)

        def one(m: re.Match) -> str:
            n = int(m[1])
            if n >= len(order):
                return ""
            return {"u": order[n].upper(), "l": order[n], "c": order[n].capitalize()}[m[2]]

        return re.sub(r"\x01(\d{1,3})([ulc])\x01", one, text).replace("\x02", self.inside)

    def meant(self) -> list[str]:
        """What the names stand for, in order. The address of the visitor is only `an address`."""
        return ["an address" if x in self.outside else x for x in self.back.values()]
