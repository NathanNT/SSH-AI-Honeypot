"""Integer arithmetic of the shell: $((...)). A small parser on 64 bits, never eval()."""

from __future__ import annotations

import re
from collections.abc import Callable

from ..meter import watch

TOKEN = re.compile(r"\s*(?:([A-Za-z_]\w*)|(\d[\w#@]*)|(<<=|>>=|\*\*|\+\+|--|<<|>>|&&|\|\||[-+*/%&|^<>=!]=|[-+*/%&|^<>=!~?:,()]))")  # fmt: skip
LEVELS = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", ">", "<=", ">="), ("<<", ">>"), ("+", "-"), ("*", "/", "%"), ("**",))  # fmt: skip
PRECEDENCE = {op: n for n, ops in enumerate(LEVELS) for op in ops}
ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|="}
MAX_DEPTH = 40  # parentheses, signs, variables that name others


def wrap(value: int) -> int:
    return (value + 2**63) % 2**64 - 2**63


def number(text: str) -> int:
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", text):
        return wrap(int(text[:40], 16))
    if "#" in text:
        base, _, digits = text.partition("#")
        return wrap(int(digits[:80], int(base) if 2 <= int(base) <= 36 else 1))
    return wrap(int(text[:80], 8 if text.startswith("0") else 10))


def apply(op: str, a: int, b: int) -> int:
    if op in ("/", "%"):
        q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)  # towards zero
        return wrap(q if op == "/" else a - q * b)
    if op == "**":
        if b < 0:
            raise ValueError("exponent less than 0")
        return wrap(pow(a, b, 2**64))
    if op in ("<<", ">>"):
        return wrap(a << (b & 63) if op == "<<" else a >> (b & 63))
    table = {"+": a + b, "-": a - b, "*": a * b, "&": a & b, "|": a | b, "^": a ^ b}
    table |= {"==": a == b, "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}
    return wrap(int(table[op]))


class Arith:
    """Raises ValueError or ZeroDivisionError when the expression is wrong."""

    def __init__(self, get: Callable[[str], str], put: Callable[[str, str], None]):
        self.get, self.put, self.depth = get, put, 0

    def value(self, text: str) -> int:
        """Also used for variables: their text is an expression too."""
        if not text.strip():
            return 0
        saved = getattr(self, "tokens", []), getattr(self, "at", 0)
        self.tokens, self.at, end = [], 0, 0
        text = text.rstrip()
        while end < len(text):
            m = TOKEN.match(text, end)
            if not m:
                raise ValueError(text[end : end + 20])
            self.tokens.append(m[0].strip())
            end = m.end()
        try:
            result = self.comma(True)
            if self.at < len(self.tokens):
                raise ValueError(self.tokens[self.at])
            return result
        finally:
            self.tokens, self.at = saved

    def peek(self, ahead: int = 0) -> str:
        at = self.at + ahead
        return self.tokens[at] if at < len(self.tokens) else ""

    def take(self) -> str:
        token = self.peek()
        self.at += 1
        return token

    def need(self, token: str) -> None:
        if self.take() != token:
            raise ValueError(f"expected {token}")

    def comma(self, live: bool) -> int:
        result = self.choice(live)
        while self.peek() == ",":
            self.take()
            result = self.choice(live)
        return result

    def choice(self, live: bool) -> int:
        """Assignment and a ? b : c. `live` is False in the branch that is not taken: no effect there."""
        watch()
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ValueError("expression recursion level exceeded")
        try:
            name, op = self.peek(), self.peek(1)
            if op in ASSIGN and (name[0].isalpha() or name[0] == "_"):
                self.at += 2
                former = self.read(name) if live and op != "=" else 0
                result = self.choice(live)
                if live and op != "=":
                    result = apply(op[:-1], former, result)
                return self.store(name, result) if live else 0
            result = self.binary(0, live)
            if self.peek() == "?":
                self.take()
                yes = self.comma(live and bool(result))
                self.need(":")
                no = self.choice(live and not result)
                result = yes if result else no
            return result
        finally:
            self.depth -= 1

    def binary(self, level: int, live: bool) -> int:
        left = self.unary(live)
        while True:
            if self.peek() in ("++", "--"):  # 1--1
                self.tokens[self.at : self.at + 1] = list(self.peek())
            op = self.peek()
            found = PRECEDENCE.get(op, -1)
            if found < level:
                return left
            self.take()
            needed = live and not (op == "&&" and not left or op == "||" and left)
            right = self.binary(found + (op != "**"), needed)
            if op in ("&&", "||"):
                left = int(bool(left and right if op == "&&" else left or right))
            elif live:
                left = apply(op, left, right)

    def unary(self, live: bool) -> int:
        signs = []
        while self.peek() in ("+", "-", "!", "~", "++", "--"):
            op = self.take()
            if len(op) == 2 and re.match(r"[A-Za-z_]", self.peek()):
                name = self.take()
                result = self.read(name) + (1 if op == "++" else -1) if live else 0
                result = self.store(name, result) if live else 0
                break
            if len(op) == 2 and self.peek() == op[0]:  # ---b is -(--b)
                self.tokens[self.at], op = op, op[0]
            signs += op
        else:
            result = self.primary(live)
        for sign in reversed(signs):
            result = {"-": -result, "+": result, "~": ~result, "!": int(not result)}[sign]
        return wrap(result)

    def primary(self, live: bool) -> int:
        token = self.take()
        if token == "(":
            result = self.comma(live)
            self.need(")")
            return result
        if token[:1].isdigit():
            return number(token)
        if not re.match(r"[A-Za-z_]", token):
            raise ValueError(token)
        value = self.read(token) if live else 0
        if self.peek() in ("++", "--") and not re.match(r"[\w(]", self.peek(1) or " "):
            change = 1 if self.take() == "++" else -1
            if live:
                self.store(token, value + change)
        return value

    def read(self, name: str) -> int:
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                raise ValueError("expression recursion level exceeded")
            return self.value(self.get(name)[:200])
        finally:
            self.depth -= 1

    def store(self, name: str, value: int) -> int:
        value = wrap(value)
        self.put(name, str(value))
        return value
