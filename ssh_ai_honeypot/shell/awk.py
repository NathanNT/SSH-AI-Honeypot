"""awk, as people and robots type it: patterns, fields, sums, loops, arrays, printf and text functions.

A program is read once and turned into Python functions, so that a long input stays cheap. What is not
here (functions of the user, `getline`, output to a command) raises Unknown before anything is shown, and
the caller decides. Every loop, text and array is counted by the meter of the line.
"""

from __future__ import annotations

import math
import re

from .commands import (
    COMMANDS,
    MAX_PROGRAM,
    Nowhere,
    cmd,
    encodable,
    inputs,
    lines_of,
    safe_regex,
    unescape,
)
from .interp import DELEGATE, IO

MAX_FIELDS = 5000
MAX_WIDTH = 5000
MAX_NEST = 40
NUMBER = re.compile(r"\s*[-+]?(?:\d{1,300}(?:\.\d{0,300})?|\.\d{1,300})(?:[eE][-+]?\d{1,3})?")
FUNCTIONS = {"length": (0, 1), "substr": (2, 3), "index": (2, 2), "split": (2, 3), "sub": (2, 3), "gsub": (2, 3), "match": (2, 2), "sprintf": (1, 99), "toupper": (1, 1), "tolower": (1, 1), "int": (1, 1), "sqrt": (1, 1), "exp": (1, 1), "log": (1, 1), "sin": (1, 1), "cos": (1, 1), "atan2": (2, 2), "system": (1, 1)}  # fmt: skip
WORDS = {"BEGIN", "END", "if", "else", "while", "for", "do", "break", "continue", "next", "exit", "delete", "in", "print", "printf", "function", "func", "getline", "return", "nextfile"}  # fmt: skip
TOKEN = re.compile(
    r"(?P<space>(?:[ \t\r]|\\\n)+)|(?P<comment>#[^\n]*)|(?P<newline>\n)"
    r"|(?P<number>0[xX][0-9a-fA-F]{1,12}|(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)"
    r'|(?P<string>"(?:[^"\\\n]|\\.)*")|(?P<name>[A-Za-z_]\w*)'
    r"|(?P<op>\+\+|--|\+=|-=|\*=|/=|%=|\^=|\*\*|&&|\|\||==|!=|<=|>=|!~|>>|[{}()\[\];,+\-*/%^!<>|?:~$=])",
    re.S,
)


class Unknown(Exception):
    """Not understood here."""


class Input(str):
    """A text that came from outside: it counts as a number when it looks like one."""

    __slots__ = ()


UNSET = Input("")


class Next(Exception):
    pass


class Exit(Exception):
    pass


class Break(Exception):
    pass


class Continue(Exception):
    pass


def number(value) -> float:
    if isinstance(value, float):
        return value
    m = NUMBER.match(value[:700])
    return float(m[0]) if m else 0.0


def text(value, form: str = "%.6g") -> str:
    if not isinstance(value, float):
        return str(value)
    if value.is_integer() and abs(value) < 1e16:
        return str(int(value))
    if math.isnan(value) or math.isinf(value):
        return ("-" if value < 0 else "") + ("nan" if math.isnan(value) else "inf")
    return form % value


def numeric(value) -> bool:
    if isinstance(value, float):
        return True
    if not isinstance(value, Input):
        return False
    m = NUMBER.match(value[:700])
    return value == "" and value is UNSET or bool(m) and not value[m.end() :].strip()


def true(value) -> bool:
    if isinstance(value, float):
        return value != 0
    return number(value) != 0 if value and numeric(value) else bool(value)


def compare(a, op: str, b) -> float:
    if numeric(a) and numeric(b):
        a, b = number(a), number(b)
    else:
        a, b = text(a), text(b)
    return float({"==": a == b, "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op])  # fmt: skip


def power(a: float, b: float) -> float:
    try:
        made = a**b
    except OverflowError:
        return math.inf
    except ZeroDivisionError:
        return math.inf
    return math.nan if isinstance(made, complex) else made


def divide(a: float, b: float) -> float:
    return a / b if b else math.nan if not a else math.copysign(math.inf, a)


def rest(a: float, b: float) -> float:
    return math.fmod(a, b) if b and not math.isinf(a) else math.nan


ARITHMETIC = {"+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b, "/": divide, "%": rest, "^": power, "**": power}  # fmt: skip


def tokens(source: str) -> list[tuple[str, str]]:
    out, i = [], 0
    while i < len(source):
        before = next((t for t in reversed(out)), ("", ""))
        operand = before[0] in ("number", "string", "regex") or before[0] == "name" and before[1] not in WORDS or before[1] in (")", "]", "$", "++", "--")  # fmt: skip
        if source[i] == "/" and not operand:
            end, inside = i + 1, False
            while end < len(source) and (source[end] != "/" or inside):
                if source[end] == "\n":
                    raise Unknown
                if source[end] == "\\":
                    end += 1
                elif source[end] == "[" and not inside:
                    inside = True
                    end += source[end + 1 : end + 2] == "^"
                    end += source[end + 1 : end + 2] == "]"
                elif source[end] == "]":
                    inside = False
                end += 1
            if end >= len(source):
                raise Unknown
            out.append(("regex", source[i + 1 : end].replace(r"\/", "/")))
            i = end + 1
            continue
        m = TOKEN.match(source, i)
        if not m:
            raise Unknown
        if m.lastgroup not in ("space", "comment"):
            out.append((m.lastgroup, m[0]))
        i = m.end()
    return [*out, ("end", "")]


class Program:
    """Reads the text, then runs it. An expression becomes a function without argument."""

    def __init__(self, sh, io, source: str, name: str):
        self.sh, self.io, self.name = sh, io, name
        self.vars: dict = {"FS": " ", "OFS": " ", "ORS": "\n", "RS": "\n", "SUBSEP": "\x1c", "OFMT": "%.6g", "CONVFMT": "%.6g", "RSTART": 0.0, "RLENGTH": -1.0, "NR": 0.0, "FNR": 0.0, "FILENAME": ""}  # fmt: skip
        self.arrays: dict[str, dict] = {"ENVIRON": {k: Input(v) for k, v in sh.env.items()}}
        self.line, self.cells, self.count = UNSET, [], 0
        self.regexes: dict[str, object] = {}
        self.files: set[str] = set()
        self.tokens, self.at, self.depth, self.status, self.over = tokens(source), 0, 0, 0, False
        self.begin, self.end, self.rules = [], [], []
        self.read()

    # --- the text
    @property
    def now(self) -> str:
        kind, value = self.tokens[self.at]
        return value if kind in ("op", "name") else {"newline": "\n", "end": ""}.get(kind, " " + kind)  # fmt: skip

    def take(self, wanted: str = "") -> str:
        if wanted and self.now != wanted:
            raise Unknown
        self.at += 1
        return self.tokens[self.at - 1][1]

    def blank(self, marks: str = "\n") -> None:
        while self.now and self.now in marks:
            self.at += 1

    def read(self) -> None:
        self.blank("\n;")
        while self.now:
            tests = None
            if self.now in ("BEGIN", "END"):
                where = self.begin if self.take() == "BEGIN" else self.end
                where.append(self.block())
            else:
                if self.now != "{":
                    tests = [self.expression()]
                    if self.now == ",":
                        self.take()
                        self.blank()
                        tests.append(self.expression())
                body = self.block() if self.now == "{" else self.printing(None, "")
                self.rules.append([tests, body, False])
            self.blank("\n;")

    def block(self):
        self.take("{")
        steps = []
        self.blank("\n;")
        while self.now != "}":
            if not self.now:
                raise Unknown
            steps.append(self.statement())
            self.blank("\n;")
        self.take()
        if len(steps) == 1:
            return steps[0]

        def run() -> None:
            for step in steps:
                step()

        return run

    def nest(self) -> None:
        self.depth += 1
        if self.depth > MAX_NEST:
            raise Unknown

    def statement(self):
        self.nest()
        try:
            return self.one_statement()
        finally:
            self.depth -= 1

    def one_statement(self):
        word = self.now
        if word == "{":
            return self.block()
        if word == ";":
            self.take()
            return lambda: None
        if word == "if":
            return self.choice()
        if word in ("while", "do", "for"):
            return self.looping(word)
        if word in ("next", "break", "continue"):
            self.take()
            self.stop()
            kind = {"next": Next, "break": Break, "continue": Continue}[word]

            def leave() -> None:
                raise kind

            return leave
        if word == "exit":
            self.take()
            value = None if self.now in (";", "}", "\n", "") else self.expression()
            self.stop()

            def finish() -> None:
                if value:
                    self.status = int(number(value())) & 255
                raise Exit

            return finish
        if word == "delete":
            self.take()
            name = self.array()
            key = self.key() if self.now == "[" else None
            self.stop()
            return lambda: self.table(name).pop(key(), None) if key else self.table(name).clear()
        made = self.simple()
        self.stop()
        return made

    def stop(self) -> None:
        """The end of a statement."""
        if self.now in (";", "\n"):
            self.take()
        elif self.now not in ("}", ""):
            raise Unknown

    def simple(self):
        if self.now in ("print", "printf"):
            word = self.take()
            values = []
            if self.now == "(" and self.closes():
                self.take()
                values = self.several(")")
                self.take(")")
            elif self.now not in (";", "}", "\n", "", ">", ">>", "|"):
                values = [self.expression(True)]
                while self.now == ",":
                    self.take()
                    self.blank()
                    values.append(self.expression(True))
            target, mode = None, ""
            if self.now in (">", ">>"):
                mode = self.take()
                target = self.joined(True)
            if self.now == "|" or word == "printf" and not values:
                raise Unknown
            return self.printing(target, mode, values, word == "printf")
        value = self.expression()

        def run() -> None:
            value()

        return run

    def closes(self) -> bool:
        """Whether the parenthesis that opens here holds everything that is printed."""
        i, depth = self.at, 0
        while self.tokens[i][0] != "end":
            value = self.tokens[i][1] if self.tokens[i][0] == "op" else ""
            depth += (value == "(") - (value == ")")
            if not depth:
                return self.tokens[i + 1][0] in ("newline", "end") or self.tokens[i + 1][1] in (";", "}", ">", ">>", "|")  # fmt: skip
            i += 1
        raise Unknown

    def printing(self, target, mode: str, values=(), formatted: bool = False):
        charge, special = self.sh.meter.charge, self.vars

        def run() -> None:
            if formatted:
                made = self.format([v() for v in values])
            else:
                form = text(special["OFMT"])
                made = text(special["OFS"]).join([text(v(), form) for v in values]) if values else str(self.line)  # fmt: skip
                made += text(special["ORS"])
            charge(len(made))
            if target is None:
                self.io.out.write(made)
            else:
                self.save(text(target()), made, mode)

        return run

    def save(self, name: str, made: str, mode: str) -> None:
        if name in ("/dev/stdout", "/dev/stderr", "-"):
            (self.io.err if name == "/dev/stderr" else self.io.out).write(made)
            return
        path = self.sh.path(name)
        fresh = mode == ">" and path not in self.files
        self.files.add(path)
        if fresh:
            self.sh.vfs.write(path, "", self.sh.user)
        self.sh.vfs.write(path, made, self.sh.user, append=True)

    def choice(self):
        self.take()
        self.take("(")
        test = self.expression()
        self.take(")")
        self.blank()
        yes, no = self.statement(), None
        back = self.at
        self.blank("\n;")
        if self.now == "else":
            self.take()
            self.blank()
            no = self.statement()
        else:
            self.at = back

        def run() -> None:
            if true(test()):
                yes()
            elif no:
                no()

        return run

    def looping(self, word: str):
        self.take()
        first = step = test = None
        after = word == "do"
        if word == "do":
            self.blank()
            body = self.statement()
            self.blank("\n;")
            self.take("while")
            self.take("(")
            test = self.expression()
            self.take(")")
        elif word == "while":
            self.take("(")
            test = self.expression()
            self.take(")")
            self.blank()
            body = self.statement()
        else:
            self.take("(")
            if [self.tokens[self.at][0], self.tokens[self.at + 1][1]] == ["name", "in"] and self.tokens[self.at + 3][1] == ")":  # fmt: skip
                return self.each()
            first = None if self.now == ";" else self.simple()
            self.take(";")
            self.blank()
            test = None if self.now == ";" else self.expression()
            self.take(";")
            self.blank()
            step = None if self.now == ")" else self.simple()
            self.take(")")
            self.blank()
            body = self.statement()
        charge = self.sh.meter.charge

        def run() -> None:
            if first:
                first()
            begun = after
            while begun or test is None or true(test()):
                begun = False
                charge(1)
                try:
                    body()
                except Break:
                    return
                except Continue:
                    pass
                if step:
                    step()

        return run

    def each(self):
        name = self.take()
        self.take("in")
        table = self.array()
        self.take(")")
        self.blank()
        body, charge = self.statement(), self.sh.meter.charge

        def run() -> None:
            keys = list(self.table(table))
            charge(len(keys))
            for key in keys:
                charge(1)
                self.vars[name] = Input(key)
                try:
                    body()
                except Break:
                    return
                except Continue:
                    continue

        return run

    # --- expressions, from the loosest to the tightest
    def several(self, end: str) -> list:
        out = []
        self.blank()
        while self.now != end:
            out.append(self.expression())
            self.blank()
            if self.now == ",":
                self.take()
                self.blank()
            elif self.now != end:
                raise Unknown
        return out

    def expression(self, printed: bool = False):
        """`printed`: `>` is a file, not a comparison."""
        self.nest()
        try:
            return self.assignment(printed)
        finally:
            self.depth -= 1

    def assignment(self, printed: bool):
        start = self.at
        place = self.place()
        if place and self.now in ("=", "+=", "-=", "*=", "/=", "%=", "^="):
            op = self.take()[:-1]
            self.blank()
            value, (get, put) = self.expression(printed), place
            if not op:
                return lambda: put(value())
            work = ARITHMETIC[op]
            return lambda: put(work(number(get()), number(value())))
        self.at = start
        test = self.either(printed)
        if self.now != "?":
            return test
        self.take()
        self.blank()
        yes = self.expression(printed)
        self.blank()
        self.take(":")
        self.blank()
        no = self.expression(printed)
        return lambda: yes() if true(test()) else no()

    def place(self):
        """(read, write) of a variable, a cell or a field, or None."""
        kind, name = self.tokens[self.at]
        if kind == "name" and name not in WORDS and name not in FUNCTIONS:
            self.take()
            if self.now == "[":
                self.at -= 1
                name = self.array()
                key = self.key()
                return lambda: self.table(name).setdefault(key(), UNSET), lambda v: self.put(name, key(), v)  # fmt: skip
            if self.now == "(":
                raise Unknown
            if name == "NF":
                return lambda: float(len(self.fields())), self.resize
            special = self.vars
            special.setdefault(name, UNSET)

            def write(value, name=name):
                special[name] = value
                return value

            return lambda: special[name], write
        if (kind, name) == ("op", "$"):
            self.take()
            self.nest()
            which = self.prefix()
            self.depth -= 1
            return lambda: self.field(number(which())), lambda v: self.change(number(which()), v)
        return None

    def either(self, printed: bool):
        left = self.both(printed)
        while self.now == "||":
            self.take()
            self.blank()
            left = (lambda a, b: lambda: float(true(a()) or true(b())))(left, self.both(printed))
        return left

    def both(self, printed: bool):
        left = self.member(printed)
        while self.now == "&&":
            self.take()
            self.blank()
            left = (lambda a, b: lambda: float(true(a()) and true(b())))(left, self.member(printed))
        return left

    def member(self, printed: bool):
        left = self.matching(printed)
        while self.now == "in":
            self.take()
            name = self.array()
            left = (lambda a, n: lambda: float(text(a()) in self.table(n)))(left, name)
        return left

    def matching(self, printed: bool):
        left = self.comparison(printed)
        while self.now in ("~", "!~"):
            wanted = self.take() == "~"
            regex = self.pattern(self.comparison(printed), self.tokens[self.at - 1])
            left = (lambda a, r, w: lambda: float((r().search(text(a())) is not None) == w))(left, regex, wanted)  # fmt: skip
        return left

    def comparison(self, printed: bool):
        left = self.joined(printed)
        if self.now in ("==", "!=", "<", "<=", ">=") or self.now == ">" and not printed:
            op = self.take()
            right = self.joined(printed)
            return lambda: compare(left(), op, right())
        return left

    def joined(self, printed: bool):
        parts = [self.sum()]
        while self.tokens[self.at][0] in ("number", "string") or self.now in ("$", "!", "(") or self.tokens[self.at][0] == "name" and self.now not in WORDS or self.now in ("-", "+", "++", "--"):  # fmt: skip
            parts.append(self.sum())
        if len(parts) == 1:
            return parts[0]
        charge = self.sh.meter.charge

        def run() -> str:
            made = [text(p()) for p in parts]
            charge(sum(map(len, made)))
            return "".join(made)

        return run

    def chain(self, ops: tuple, below):
        left = below()
        while self.now in ops:
            work = ARITHMETIC[self.take()]
            left = (lambda a, b, w: lambda: w(number(a()), number(b())))(left, below(), work)
        return left

    def sum(self):
        return self.chain(("+", "-"), lambda: self.chain(("*", "/", "%"), self.unary))

    def unary(self):
        if self.now in ("!", "-", "+"):
            op = self.take()
            self.nest()
            value = self.unary()
            self.depth -= 1
            if op == "!":
                return lambda: float(not true(value()))
            return lambda: -number(value()) if op == "-" else number(value())
        base = self.prefix()
        if self.now in ("^", "**"):
            self.take()
            self.nest()
            above = self.unary()
            self.depth -= 1
            return lambda: power(number(base()), number(above()))
        return base

    def prefix(self):
        if self.now in ("++", "--"):
            step = 1.0 if self.take() == "++" else -1.0
            place = self.place()
            if not place:
                raise Unknown
            return lambda: place[1](number(place[0]()) + step)
        if self.now == "-":  # $-1
            raise Unknown
        place = self.place()
        if place is None:
            return self.primary()
        get, put = place
        if self.now in ("++", "--"):
            step = 1.0 if self.take() == "++" else -1.0

            def after() -> float:
                old = number(get())
                put(old + step)
                return old

            return after
        return get

    def primary(self):
        kind, value = self.tokens[self.at]
        if kind == "number":
            self.take()
            fixed = float(int(value, 16)) if value[:2] in ("0x", "0X") else float(value)
            return lambda: fixed
        if kind == "string":
            self.take()
            plain = literal(value[1:-1])
            return lambda: plain
        if kind == "regex":
            self.take()
            regex = self.regex(value)
            return lambda: float(regex.search(self.line) is not None)
        if value == "(" and kind == "op":
            self.take()
            values = self.several(")")
            self.take(")")
            if len(values) == 1:
                return values[0]
            if self.now != "in" or not values:
                raise Unknown
            return lambda: text(self.vars["SUBSEP"]).join([text(v()) for v in values])
        if kind == "name" and value in FUNCTIONS:
            return self.function(self.take())
        raise Unknown

    # --- what a program works on
    def array(self) -> str:
        kind, name = self.tokens[self.at]
        if kind != "name" or name in WORDS or name in FUNCTIONS:
            raise Unknown
        self.take()
        self.arrays.setdefault(name, {})
        return name

    def table(self, name: str) -> dict:
        return self.arrays[name]

    def key(self):
        self.take("[")
        values = self.several("]")
        self.take("]")
        if len(values) == 1:
            one = values[0]
            return lambda: text(one())
        return lambda: text(self.vars["SUBSEP"]).join([text(v()) for v in values])

    def put(self, name: str, key: str, value):
        table = self.arrays[name]
        self.sh.meter.charge(len(key) + 60 if key not in table else 0)
        table[key] = value
        return value

    def pattern(self, value, token: tuple[str, str]):
        """A regular expression, written as one or made by the program."""
        if token[0] == "regex":
            fixed = self.regex(token[1])
            return lambda: fixed
        return lambda: self.regex(text(value()), False)

    def regex(self, source: str, reading: bool = True):
        found = self.regexes.get(source)
        if found is None:
            found = safe_regex(source, True, False)
            if found is None:
                if reading:
                    raise Unknown
                raise Failure(f"{self.name}: regular expression compile failed (syntax error)\n{source[:200]}")  # fmt: skip
            if len(self.regexes) < 100:
                self.regexes[source] = found
            self.sh.meter.look()
        return found

    def cut(self, line: str, separator: str) -> list[str]:
        if separator == " ":
            cells = line.split()
        elif separator == "":
            cells = list(line)
        elif len(separator) == 1 and separator != "\\":
            cells = line.split("\t" if separator == "\t" else separator) if line else []
        else:
            cells = self.regex(separator, False).split(line) if line else []
        self.sh.meter.charge(len(cells))
        return [Input(c) for c in cells[:MAX_FIELDS]]

    def load(self, line: str) -> None:
        self.line, self.cells = Input(line), None

    def fields(self) -> list:
        if self.cells is None:
            self.cells = self.cut(self.line, text(self.vars["FS"]))
        return self.cells

    def field(self, n: float):
        if n == 0:
            return self.line
        if not 0 < n < 1e9:
            raise Failure(f"{self.name}: run time error: negative field index ${text(n)}")
        cells, i = self.fields(), int(n)
        return cells[i - 1] if i <= len(cells) else UNSET

    def rebuild(self) -> None:
        made = [text(c) for c in self.cells]
        self.sh.meter.charge(sum(map(len, made)) + len(made))
        self.line = Input(text(self.vars["OFS"]).join(made))

    def resize(self, value):
        cells, n = self.fields(), int(max(0, min(number(value), MAX_FIELDS)))
        self.cells = cells[:n] + [UNSET] * (n - len(cells))
        self.rebuild()
        return value

    def change(self, n: float, value):
        if n == 0:
            self.load(text(value))
            return value
        cells, i = self.fields(), int(n)
        if not 0 < i <= MAX_FIELDS:
            raise Failure(f"{self.name}: program limit exceeded: maximum number of fields size=32767")  # fmt: skip
        cells += [UNSET] * (i - len(cells))
        cells[i - 1] = Input(text(value))
        self.rebuild()
        return value

    # --- functions
    def function(self, name: str):
        if self.now != "(":
            if name == "length":
                return lambda: float(len(self.line))
            raise Unknown
        self.take()
        args, given, places = [], [], []
        self.blank()
        while self.now != ")":
            given.append(self.tokens[self.at])
            if name == "split" and len(args) == 1 or name == "length" and given[-1][0] == "name" and given[-1][1] in self.arrays and self.tokens[self.at + 1][1] == ")":  # fmt: skip
                args.append(self.array())
            else:
                start = self.at
                if name in ("sub", "gsub") and len(args) == 2:
                    places.append(self.place())
                    self.at = start
                args.append(self.expression())
            if self.tokens[self.at - 1] != given[-1]:
                given[-1] = ("", "")  # longer than one word
            self.blank()
            if self.now == ",":
                self.take()
                self.blank()
        self.take(")")
        low, high = FUNCTIONS[name]
        if not low <= len(args) <= high:
            raise Unknown
        if name in ("sub", "gsub"):
            regex = self.pattern(args[0], given[0])
            place = places[0] if places else (lambda: self.line, lambda v: self.change(0.0, v))
            if place is None:
                raise Unknown
            return lambda: self.replace(regex(), text(args[1]()), place, name == "gsub")
        if name == "match":
            return self.matcher(args[0], self.pattern(args[1], given[1]))
        if name == "split":
            by = given[2][1] if len(args) == 3 and given[2][0] == "regex" else None
            return lambda: self.split(text(args[0]()), args[1], by if by is not None else text(args[2]()) if len(args) == 3 else text(self.vars["FS"]))  # fmt: skip
        if name == "length" and args and isinstance(args[0], str):
            return lambda: float(len(self.table(args[0])))
        return getattr(self, "do_" + name, None) and (lambda: getattr(self, "do_" + name)(*[a() for a in args])) or self.maths(name, args)  # fmt: skip

    def do_length(self, value=None) -> float:
        return float(len(self.line if value is None else text(value)))

    def do_substr(self, value, start, size=math.inf) -> str:
        whole, start, size = text(value), number(start), number(size)
        if math.isnan(start) or math.isnan(size):
            return ""
        a = max(1.0, float(round(start))) if abs(start) < 1e15 else math.copysign(1e15, start)
        b = min(len(whole) + 1.0, round(start) + round(size) if abs(size) < 1e15 else math.inf)
        return whole[int(a) - 1 : max(0, int(b) - 1)] if 1 <= a <= len(whole) else ""

    def do_index(self, value, wanted) -> float:
        return float(text(value).find(text(wanted)) + 1) if text(wanted) else 0.0

    def do_toupper(self, value) -> str:
        return text(value).upper()

    def do_tolower(self, value) -> str:
        return text(value).lower()

    def do_sprintf(self, *values) -> str:
        return self.format(list(values))

    def do_system(self, value) -> float:
        inside = IO("", self.io.out, self.io.err, self.io.piped)
        return float(COMMANDS["bash"](self.sh, ["bash", "-c", text(value)], inside) or 0)

    def maths(self, name: str, args: list):
        work = {"int": math.trunc, "sqrt": math.sqrt, "exp": math.exp, "log": math.log, "sin": math.sin, "cos": math.cos, "atan2": math.atan2}[name]  # fmt: skip

        def run() -> float:
            values = [number(a()) for a in args]
            try:
                return float(work(*values))
            except (ValueError, OverflowError):
                if name == "int":
                    return values[0]
                return -math.inf if name == "log" and values[0] == 0 else math.inf if name == "exp" else math.nan  # fmt: skip

        return run

    def matcher(self, value, regex):
        def run() -> float:
            m = regex().search(text(value()))
            self.vars["RSTART"] = float(m.start() + 1) if m else 0.0
            self.vars["RLENGTH"] = float(m.end() - m.start()) if m else -1.0
            return self.vars["RSTART"]

        return run

    def split(self, line: str, name: str, by: str) -> float:
        cells = self.cut(line, by)
        self.sh.meter.charge(len(line) + 60 * len(cells))
        table = self.arrays[name]
        table.clear()
        table.update({str(i): c for i, c in enumerate(cells, 1)})
        return float(len(cells))

    def replace(self, regex, made: str, place, every: bool) -> float:
        pieces = [x[1] if x[1] else True if x[0] == "&" else x[0] for x in re.finditer(r"\\([&\\])|&|\\|[^\\&]+", made)]  # fmt: skip
        whole = text(place[0]())
        head, out, last, count = encodable(whole[:4000]), [], 0, 0
        for m in regex.each(head):
            new = [m[0] if p is True else p for p in pieces]
            self.sh.meter.charge(sum(map(len, new)) + len(new))
            out += (head[last : m.start()], *new)
            last, count = m.end(), count + 1
            if not every:
                break
        if count:
            place[1]("".join(out) + head[last:] + whole[4000:])
        return float(count)

    def format(self, values: list) -> str:
        form, values, out, last = text(values[0]), values[1:], [], 0
        for m in re.finditer(r"%([-+ #0]*)(\d*|\*)(?:\.(\d*|\*))?(?:l|h)*([a-zA-Z%])", form):
            out.append(form[last : m.start()])
            last = m.end()
            if m[4] == "%":
                out.append("%")
                continue
            sizes = [str(int(number(values.pop(0) if values else UNSET))) if x == "*" else x or "" for x in (m[2], m[3])]  # fmt: skip
            if any(s.lstrip("-") and int(s) > MAX_WIDTH or len(s) > 6 for s in sizes):
                raise Failure(f"{self.name}: program limit exceeded: sprintf buffer size=8192")
            if not values:
                shown = form[:200].replace("\n", "\\n")
                raise Failure(f"{self.name}: run time error: not enough arguments passed to printf(\"{shown}\")\n\tFILENAME=\"{text(self.vars['FILENAME'])}\" FNR={text(self.vars['FNR'])} NR={text(self.vars['NR'])}")  # fmt: skip
            value, kind = values.pop(0), m[4]
            spec = f"%{m[1]}{sizes[0]}" + (f".{sizes[1] or 0}" if m[3] is not None else "")
            self.sh.meter.charge(int(sizes[0].lstrip("-") or 0) + 20)
            if kind == "s":
                out.append((spec + "s") % text(value))
            elif kind == "c":
                shown = chr(int(number(value)) % 0x110000) if isinstance(value, float) else text(value)[:1]  # fmt: skip
                out.append((spec + "s") % (shown if not "\ud800" <= shown <= "\udfff" else "?"))
            elif kind in "di":
                n = number(value)
                out.append((spec + "d") % (int(n) if math.isfinite(n) else 0 if math.isnan(n) else int(math.copysign(2**63 - 1, n))))  # fmt: skip
            elif kind in "oxXu":
                n = number(value)
                n = int(n) if math.isfinite(n) and abs(n) < 2**64 else 0
                out.append((spec + kind.replace("u", "d")) % (n % 2**64))
            elif kind in "eEfFgG":
                out.append((spec + kind) % number(value))
            else:
                raise Failure(f'{self.name}: bad conversion in format "{form[:200]}"')
        return "".join([*out, form[last:]])

    # --- the run
    def run(self, names: list[str]) -> int:
        try:
            self.play(names)
        except Exit:
            pass
        except Failure as exc:
            self.io.err.write(f"{exc}\n")
            return 2
        return self.status

    def play(self, names: list[str]) -> None:
        try:
            for body in self.begin:
                body()
            if self.rules or self.end:
                self.feed(names)
        except Exit:
            if self.over or not self.end:
                raise
        self.over = True
        for body in self.end:
            body()

    def feed(self, names: list[str]) -> None:
        special, files = self.vars, [n for n in names if not re.match(r"[A-Za-z_]\w*=", n)]
        while names and names[0] not in files:
            self.set(names.pop(0))
        quiet = IO(self.io.source, self.io.out, Nowhere(), self.io.piped)
        for name, whole in inputs(self.sh, files, quiet, self.name) if files else [("", self.io.stdin or "")]:  # fmt: skip
            if whole is None:
                why = "No such file or directory" if not self.sh.vfs.exists(self.sh.path(name)) else "Permission denied"  # fmt: skip
                self.io.err.write(f'{self.name}: cannot open "{name}" ({why})\n')
                self.status = 2
                continue
            while names and names[0] != name:
                self.set(names.pop(0))
            names = names[1:]
            special["FILENAME"], special["FNR"] = name, 0.0
            for line in self.sh.meter.each(self.records(whole)):
                special["NR"] = number(special["NR"]) + 1
                special["FNR"] = number(special["FNR"]) + 1
                self.load(line)
                try:
                    for rule in self.rules:
                        if self.wanted(rule):
                            rule[1]()
                except Next:
                    continue
        for item in names:
            self.set(item)

    def records(self, whole: str) -> list[str]:
        by = text(self.vars["RS"])
        if by == "\n":
            return lines_of(whole)
        self.sh.meter.charge(len(whole))
        whole = whole.removesuffix("\n")
        if by == "":
            return [p for p in re.split(r"\n\n+", whole.strip("\n")) if p]
        return whole.split(by) if len(by) == 1 else self.regex(by, False).split(whole)

    @staticmethod
    def wanted(rule: list) -> bool:
        tests = rule[0]
        if tests is None:
            return True
        if len(tests) == 1:
            return true(tests[0]())
        if not rule[2] and not true(tests[0]()):
            return False
        rule[2] = not true(tests[1]())  # a range goes on until its second test
        return True

    def set(self, item: str) -> None:
        name, _, value = item.partition("=")
        self.vars[name] = Input(literal(value))


class Failure(Exception):
    """What awk says when it stops."""


def literal(value: str) -> str:
    return unescape(value.replace(r"\"", '"').replace(r"\/", "/"))[0]


@cmd("awk", "gawk", "mawk")
def awk(sh, argv, io):
    words, sets, separator, source = argv[1:], [], None, None
    while words and len(words[0]) > 1 and words[0][0] == "-":
        word = words.pop(0)
        if word == "--":
            break
        if word[:2] not in ("-F", "-v", "-f") or not (word[2:] or words):
            return DELEGATE
        value = word[2:] or words.pop(0)
        if word[1] == "v":
            sets.append(value)
        elif word[1] == "F":
            separator = value
        else:
            source = (source + "\n" if source else "") + sh.read(value)[: MAX_PROGRAM + 1]
    if source is None:
        if not words:
            return DELEGATE
        source = words.pop(0)
    if len(source) > MAX_PROGRAM:
        io.err.write(f"{argv[0]}: line 1: syntax error at or near end of file\n")
        return 2
    if any(not re.match(r"[A-Za-z_]\w*=", s) for s in sets):
        return DELEGATE
    try:
        program = Program(sh, io, source, argv[0])
    except (Unknown, IndexError):
        return DELEGATE
    if separator is not None:
        program.vars["FS"] = "\t" if separator == "t" else literal(separator)
    for item in sets:
        program.set(item)
    return program.run(words)
