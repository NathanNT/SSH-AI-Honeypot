"""A small bash grammar: enough for what attackers actually type.

Handles quoting, expansions, pipelines, `;`, `&&`, `||`, `&`, redirections, here-documents,
groups, subshells, `if`, `for`, `while`, `case`, `[[ ]]`, `(( ))` and functions. Anything else raises `Unsupported`, and the
caller decides what to do with the whole line. Input is hostile: sizes and nesting are bounded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..meter import Control

MAX_INPUT = 64 * 1024
MAX_DEPTH = 24
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\+?)=")
OPERATORS = ("&>>", "<<<", "<<-", "&&", "||", ";;", "<<", ">>", ">&", "<&", "&>", ">|", "<>", "|&")
SINGLE = "|&;()<>"
REDIRECTS = {"<", ">", ">>", ">&", "<&", "&>", "&>>", ">|", "<<", "<<-", "<<<", "<>"}
RESERVED = {"if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while", "until", "{", "}", "!", "case", "esac", "function", "select", "[["}  # fmt: skip


class ShellSyntaxError(Control):
    def __init__(self, token: str):
        super().__init__(token)
        self.token = token


class Incomplete(Control):
    """More input is needed (open quote, here-document, `then` without `fi`...)."""

    def __init__(self, wanted: str = ""):
        super().__init__(wanted)
        self.wanted = wanted

    @property
    def message(self) -> str:
        """What bash says when there is no more input."""
        if self.wanted and self.wanted in "'\"`)}":
            return f"unexpected EOF while looking for matching `{self.wanted}'"
        return "syntax error: unexpected end of file"


class Unsupported(Control):
    """Valid shell that this grammar does not cover."""


@dataclass
class Part:
    kind: str  # lit | var | cmd | arith
    text: str
    quoted: bool = False
    op: str = ""  # for ${var<op>arg}
    arg: str = ""


@dataclass
class Word:
    parts: list[Part]
    raw: str = ""

    @property
    def plain(self) -> str | None:
        """Text when the word is one unquoted literal (keywords, operators)."""
        if len(self.parts) == 1 and self.parts[0].kind == "lit" and not self.parts[0].quoted:
            return self.parts[0].text
        return None


@dataclass
class Token:
    kind: str  # word | op | nl | eof
    text: str
    word: Word | None = None
    start: int = 0
    end: int = 0
    body: str | None = None  # here-document
    body_quoted: bool = False


@dataclass
class Redirect:
    fd: int
    op: str
    target: Word | None
    body: str | None = None
    body_quoted: bool = False


@dataclass
class Simple:
    assigns: list[tuple[str, bool, Word]]
    words: list[Word]
    redirects: list[Redirect]
    source: str = ""


@dataclass
class Group:
    body: Script
    subshell: bool
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class If:
    branches: list[tuple[Script, Script]]
    otherwise: Script | None
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class For:
    var: str
    words: list[Word]
    body: Script
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class While:
    test: Script
    body: Script
    until: bool
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class ForArith:
    """`for ((start; test; step))`"""

    parts: list[str]
    body: Script
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class Case:
    word: Word
    branches: list[tuple[list[Word], Script]]
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class Cond:
    """`[[ ... ]]`: ("or"|"and", a, b), ("not", a) or ("test", words)."""

    test: tuple
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class Arithmetic:
    text: str
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class Function:
    name: str
    body: object
    source: str
    redirects: list[Redirect] = field(default_factory=list)


@dataclass
class Pipeline:
    commands: list
    negated: bool = False


@dataclass
class AndOr:
    items: list[tuple[str, Pipeline]]
    background: bool = False


@dataclass
class Script:
    lists: list[AndOr]


def find_close(text: str, start: int, opener: str, closer: str) -> int:
    """Index of the matching closer, skipping quotes. `start` is just after the opener."""
    depth, i = 1, start
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            i = text.find("'", i + 1)
            if i < 0:
                raise Incomplete("'")
        elif ch == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            if i >= len(text):
                raise Incomplete('"')
        elif ch == opener:
            depth += 1
            if depth > MAX_DEPTH:
                raise Unsupported("nesting")
        elif ch == closer:
            depth -= 1
            if not depth:
                return i
        i += 1
    raise Incomplete(closer)


def parse_dollar(text: str, i: int, quoted: bool) -> tuple[Part, int]:
    """Parse the expansion starting at text[i] == '$'."""
    rest = text[i + 1 : i + 2]
    if text.startswith("$((", i):
        inner_end = find_close(text, i + 3, "(", ")")
        if text[inner_end + 1 : inner_end + 2] == ")":
            return Part("arith", text[i + 3 : inner_end], quoted), inner_end + 2
    if rest == "(":
        end = find_close(text, i + 2, "(", ")")
        return Part("cmd", text[i + 2 : end], quoted), end + 1
    if rest == "{":
        end = find_close(text, i + 2, "{", "}")
        inner = text[i + 2 : end]
        if inner.startswith("#") and NAME.fullmatch(inner[1:]):
            return Part("var", inner[1:], quoted, "#"), end + 1
        m = re.match(r"([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[?$!#@*])(.*)", inner, re.S)
        if not m:
            raise Unsupported("expansion")
        name, tail = m.group(1), m.group(2)
        if not tail:
            return Part("var", name, quoted), end + 1
        for op in (":-", ":=", ":+", ":?", "##", "%%", "-", "=", "+", "#", "%", ":", "//", "/"):
            if tail.startswith(op):
                return Part("var", name, quoted, op, tail[len(op) :]), end + 1
        raise Unsupported("expansion")
    if rest and rest in "?$!#@*0123456789-":
        return Part("var", rest, quoted), i + 2
    m = NAME.match(text, i + 1)
    if m:
        return Part("var", m.group(), quoted), m.end()
    return Part("lit", "$", quoted), i + 1


ANSI_C = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b", "e": "\x1b", "0": "\0"}  # fmt: skip


def byte_char(value: int) -> str:
    """One byte as text; bytes above 0x7f use the surrogateescape convention."""
    value &= 0xFF
    return chr(value) if value < 0x80 else chr(0xDC00 + value)


def parse_word(text: str, i: int) -> tuple[Word, int]:
    parts: list[Part] = []
    start = i

    def lit(value: str, quoted: bool) -> None:
        if parts and parts[-1].kind == "lit" and parts[-1].quoted == quoted:
            parts[-1].text += value
        else:
            parts.append(Part("lit", value, quoted))

    while i < len(text):
        ch = text[i]
        if ch in " \t\n" or ch in SINGLE:
            break
        if ch == "\\":
            if i + 1 >= len(text):
                raise Incomplete("\\")
            if text[i + 1] != "\n":
                lit(text[i + 1], True)
            i += 2
        elif ch == "'":
            end = text.find("'", i + 1)
            if end < 0:
                raise Incomplete("'")
            lit(text[i + 1 : end], True)
            i = end + 1
        elif text.startswith("$'", i):
            i += 2
            out = []
            while i < len(text) and text[i] != "'":
                if text[i] == "\\" and i + 1 < len(text):
                    m = re.compile(r"\\x([0-9a-fA-F]{1,2})|\\([0-7]{1,3})").match(text, i)
                    if m:
                        out.append(byte_char(int(m[1], 16) if m[1] else int(m[2], 8)))
                        i = m.end()
                    else:
                        out.append(ANSI_C.get(text[i + 1], "\\" + text[i + 1]))
                        i += 2
                else:
                    out.append(text[i])
                    i += 1
            if i >= len(text):
                raise Incomplete("'")
            lit("".join(out), True)
            i += 1
        elif ch == '"':
            i += 1
            lit("", True)
            while True:
                if i >= len(text):
                    raise Incomplete('"')
                c = text[i]
                if c == '"':
                    i += 1
                    break
                if c == "\\" and i + 1 < len(text):
                    nxt = text[i + 1]
                    if nxt != "\n":
                        lit(nxt if nxt in '$`"\\' else "\\" + nxt, True)
                    i += 2
                elif c == "$":
                    part, i = parse_dollar(text, i, True)
                    lit(part.text, True) if part.kind == "lit" else parts.append(part)
                elif c == "`":
                    end = text.find("`", i + 1)
                    if end < 0:
                        raise Incomplete("`")
                    parts.append(Part("cmd", text[i + 1 : end].replace("\\`", "`"), True))
                    i = end + 1
                else:
                    lit(c, True)
                    i += 1
        elif ch == "$":
            part, i = parse_dollar(text, i, False)
            lit(part.text, False) if part.kind == "lit" else parts.append(part)
        elif ch == "`":
            end = text.find("`", i + 1)
            if end < 0:
                raise Incomplete("`")
            parts.append(Part("cmd", text[i + 1 : end], False))
            i = end + 1
        else:
            lit(ch, False)
            i += 1
    return Word(parts, text[start:i]), i


def tokenize(text: str) -> list[Token]:
    if len(text) > MAX_INPUT:
        raise Unsupported("too long")
    tokens: list[Token] = []
    pending: list[Token] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in " \t\r":
            i += 1
        elif text.startswith("\\\n", i):
            i += 2
        elif ch == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            while i < len(text) and text[i] != "\n":
                i += 1
        elif ch == "\n":
            tokens.append(Token("nl", "\n", start=i, end=i + 1))
            i += 1
            for heredoc in pending:
                strip = heredoc.text == "<<-"
                word = heredoc.word
                delim = "".join(p.text for p in word.parts)
                heredoc.body_quoted = any(p.quoted for p in word.parts)
                lines = []
                while True:
                    if i >= len(text):
                        raise Incomplete("heredoc")
                    end = text.find("\n", i)
                    line = text[i:] if end < 0 else text[i:end]
                    i = len(text) if end < 0 else end + 1
                    if strip:
                        line = line.lstrip("\t")
                    if line == delim:
                        break
                    lines.append(line + "\n")
                heredoc.body = "".join(lines)
            pending = []
        else:
            op = next((o for o in OPERATORS if text.startswith(o, i)), None)
            if op is None and ch in SINGLE:
                op = ch
            if op:
                tokens.append(Token("op", op, start=i, end=i + len(op)))
                i += len(op)
                if op in ("<<", "<<-"):
                    while i < len(text) and text[i] in " \t":
                        i += 1
                    word, i = parse_word(text, i)
                    if not word.parts:
                        raise ShellSyntaxError("newline")
                    tokens[-1].word = word
                    pending.append(tokens[-1])
                continue
            word, end = parse_word(text, i)
            tokens.append(Token("word", word.raw, word, i, end))
            i = end
    if pending:
        raise Incomplete("heredoc")
    tokens.append(Token("eof", "newline", start=len(text), end=len(text)))
    return tokens


class Parser:
    def __init__(self, text: str):
        self.text = text
        self.tokens = tokenize(text)
        self.pos = 0
        self.depth = 0

    @property
    def tok(self) -> Token:
        return self.tokens[self.pos]

    def next(self) -> Token:
        token = self.tokens[self.pos]
        if token.kind != "eof":
            self.pos += 1
        return token

    def keyword(self, *names: str) -> bool:
        return self.tok.kind == "word" and self.tok.word.plain in names

    def expect(self, name: str) -> None:
        if self.keyword(name):
            self.next()
        elif self.tok.kind == "eof":
            raise Incomplete(name)
        else:
            raise ShellSyntaxError(self.tok.text.replace("\n", "newline"))

    def skip_newlines(self) -> None:
        while self.tok.kind == "nl":
            self.next()

    def parse(self) -> Script:
        script = self.script(())
        if self.tok.kind != "eof":
            raise ShellSyntaxError(self.tok.text)
        return script

    def script(self, stop: tuple[str, ...]) -> Script:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Unsupported("nesting")
        lists: list[AndOr] = []
        while True:
            self.skip_newlines()
            if self.tok.kind == "eof":
                if stop:
                    raise Incomplete(stop[0])
                break
            if (self.tok.kind == "word" and self.tok.word.plain in stop) or (
                self.tok.kind == "op" and self.tok.text in stop
            ):
                break
            item = self.and_or()
            lists.append(item)
            if self.tok.kind == "op" and self.tok.text in (";", "&"):
                item.background = self.next().text == "&"
                if self.tok.kind == "op" and self.tok.text in (";", "&"):
                    raise ShellSyntaxError(self.tok.text)
            elif self.tok.kind not in ("nl", "eof") and not (
                self.tok.kind == "op" and self.tok.text in stop
            ):
                raise ShellSyntaxError(self.tok.text)
        self.depth -= 1
        return Script(lists)

    def and_or(self) -> AndOr:
        items = [("", self.pipeline())]
        while self.tok.kind == "op" and self.tok.text in ("&&", "||"):
            op = self.next().text
            self.skip_newlines()
            if self.tok.kind == "eof":
                raise Incomplete(op)
            items.append((op, self.pipeline()))
        return AndOr(items)

    def pipeline(self) -> Pipeline:
        negated = False
        while self.keyword("!"):
            self.next()
            negated = not negated
        commands = [self.command()]
        while self.tok.kind == "op" and self.tok.text in ("|", "|&"):
            op = self.next()
            if op.text == "|&":
                commands[-1].redirects.append(Redirect(2, ">&", Word([Part("lit", "1")])))
            self.skip_newlines()
            if self.tok.kind == "eof":
                raise Incomplete("|")
            commands.append(self.command())
        return Pipeline(commands, negated)

    def redirect(self, fd: int | None) -> Redirect:
        token = self.next()
        op = token.text
        default = 0 if op.startswith("<") else 1
        fd = default if fd is None else fd
        if op in ("<<", "<<-"):
            return Redirect(fd, "<<", None, token.body or "", token.body_quoted)
        if self.tok.kind != "word":
            raise ShellSyntaxError(self.tok.text.replace("\n", "newline"))
        return Redirect(fd, op, self.next().word)

    def trailing_redirects(self) -> list[Redirect]:
        out = []
        while True:
            fd = self.leading_fd()
            if self.tok.kind == "op" and self.tok.text in REDIRECTS:
                out.append(self.redirect(fd))
            else:
                return out

    def leading_fd(self) -> int | None:
        """`2` directly followed by `>`: a file descriptor, not an argument."""
        token = self.tok
        if token.kind == "word" and token.text.isdigit() and len(token.text) == 1:
            after = self.tokens[self.pos + 1]
            if after.kind == "op" and after.text in REDIRECTS and after.start == token.end:
                self.next()
                return int(token.text)
        return None

    def command(self):
        token = self.tok
        if token.kind == "op" and token.text == "(":
            if (inside := self.double()) is not None:
                return Arithmetic(inside, self.trailing_redirects())
            self.next()
            body = self.script((")",))
            self.next()
            if not body.lists:
                raise ShellSyntaxError(")")
            return Group(body, True, self.trailing_redirects())
        if self.keyword("{"):
            self.next()
            body = self.script(("}",))
            self.next()
            return Group(body, False, self.trailing_redirects())
        if self.keyword("if"):
            return self.if_clause()
        if self.keyword("for"):
            return self.for_clause()
        if self.keyword("while", "until"):
            until = self.next().text == "until"
            test = self.script(("do",))
            self.next()
            body = self.script(("done",))
            self.next()
            return While(test, body, until, self.trailing_redirects())
        if self.keyword("case"):
            return self.case_clause()
        if self.keyword("[["):
            self.next()
            test = self.condition("||")
            self.expect("]]")
            return Cond(test, self.trailing_redirects())
        if self.keyword("function"):
            self.next()
            if self.tok.kind != "word":
                raise ShellSyntaxError(self.tok.text.replace("\n", "newline"))
            return self.function(self.next().text, token.start)
        if self.keyword("select"):
            raise Unsupported(token.text)
        if token.kind == "word" and token.word.plain in RESERVED - {"in"}:
            raise ShellSyntaxError(token.text)
        return self.simple()

    def double(self) -> str | None:
        """What is between `((` and `))`, or None when these are two groups."""
        i, depth = self.pos, 0
        if self.tokens[i + 1].text != "(" or self.tokens[i + 1].start != self.tokens[i].end:
            return None
        while self.tokens[i].kind != "eof":
            token = self.tokens[i]
            if token.kind == "op":
                depth += (token.text == "(") - (token.text == ")")
                if depth == 0:
                    if self.tokens[i - 1].text != ")" or self.tokens[i - 1].end != token.start:
                        return None
                    begin, end = self.tokens[self.pos + 1].end, self.tokens[i - 1].start
                    self.pos = i + 1
                    return self.text[begin:end]
            i += 1
        return None

    def function(self, name: str, begin: int) -> Function:
        start = self.tok.start
        if self.tok.kind == "op" and self.tok.text == "(":
            self.next()
            if self.tok.text != ")":
                raise ShellSyntaxError(self.tok.text.replace("\n", "newline"))
            self.next()
        self.skip_newlines()
        if self.tok.kind == "eof":
            raise Incomplete("{")
        body = self.command()
        if isinstance(body, Simple | Function):
            raise ShellSyntaxError(self.text[start : start + 1] or "newline")
        return Function(name, body, self.text[begin : self.tokens[self.pos - 1].end])

    def case_clause(self) -> Case:
        self.next()
        if self.tok.kind == "eof":
            raise Incomplete("case")
        if self.tok.kind != "word":
            raise ShellSyntaxError(self.tok.text.replace("\n", "newline"))
        word, branches = self.next().word, []
        self.skip_newlines()
        self.expect("in")
        while True:
            self.skip_newlines()
            if self.keyword("esac"):
                self.next()
                return Case(word, branches, self.trailing_redirects())
            if self.tok.kind == "op" and self.tok.text == "(":
                self.next()
            patterns = []
            while True:
                if self.tok.kind == "eof":
                    raise Incomplete("esac")
                if self.tok.kind != "word":
                    raise ShellSyntaxError(self.tok.text.replace("\n", "newline"))
                patterns.append(self.next().word)
                if self.tok.kind == "op" and self.tok.text in ("|", ")"):
                    if self.next().text == ")":
                        break
                elif self.tok.kind == "eof":
                    raise Incomplete("esac")
                else:
                    raise ShellSyntaxError(self.tok.text.replace("\n", "newline"))
            branches.append((patterns, self.script((";;", "esac"))))
            if not self.keyword("esac"):
                self.next()

    def condition(self, level: str) -> tuple:
        """`||` first, then `&&`, then one test."""
        if level == "":
            return self.one_test()
        below = "&&" if level == "||" else ""
        left = self.condition(below)
        while True:
            self.skip_newlines()
            if self.tok.kind != "op" or self.tok.text != level:
                return left
            self.next()
            self.skip_newlines()
            left = ("or" if level == "||" else "and", left, self.condition(below))

    def one_test(self) -> tuple:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Unsupported("nesting")
        try:
            if self.keyword("!"):
                self.next()
                return ("not", self.one_test())
            if self.tok.kind == "op" and self.tok.text == "(":
                self.next()
                inside = self.condition("||")
                if self.tok.text != ")":
                    raise ShellSyntaxError(self.tok.text.replace("\n", "newline"))
                self.next()
                return inside
        finally:
            self.depth -= 1
        words: list[Word] = []
        while self.tok.kind != "eof" and not self.keyword("]]"):
            token = self.tok
            if token.kind == "op" and token.text in ("<", ">") and len(words) == 1:
                words.append(Word([Part("lit", self.next().text)], token.text))
            elif len(words) == 2 and words[1].plain == "=~":
                words.append(self.expression())
            elif token.kind == "word":
                words.append(self.next().word)
            else:
                break
        if self.tok.kind == "eof":
            raise Incomplete("]]")
        if not 1 <= len(words) <= 3:
            raise ShellSyntaxError(words[-1].raw if words else self.tok.text)
        return ("test", words)

    def expression(self) -> Word:
        """The right side of `=~`, where `(` and `|` belong to the pattern."""
        first = last = self.next()
        while self.tok.kind != "eof" and self.tok.start == last.end:
            last = self.next()
        if first is last and first.word:
            return first.word
        raw = self.text[first.start : last.end]
        return Word([Part("lit", raw)], raw)

    def if_clause(self) -> If:
        branches, otherwise = [], None
        self.next()
        while True:
            test = self.script(("then",))
            self.next()
            body = self.script(("elif", "else", "fi"))
            branches.append((test, body))
            word = self.next().text
            if word == "elif":
                continue
            if word == "else":
                otherwise = self.script(("fi",))
                self.next()
            return If(branches, otherwise, self.trailing_redirects())

    def for_clause(self) -> For:
        self.next()
        if self.tok.kind == "eof":
            raise Incomplete("for")
        if self.tok.kind == "op" and self.tok.text == "(":
            inside = self.double()
            if inside is None or inside.count(";") != 2:
                raise ShellSyntaxError("(")
            if self.tok.kind == "op" and self.tok.text == ";":
                self.next()
            self.skip_newlines()
            self.expect("do")
            body = self.script(("done",))
            self.next()
            return ForArith(inside.split(";"), body, self.trailing_redirects())
        name = self.next()
        if not NAME.fullmatch(name.text):
            raise ShellSyntaxError(name.text)
        words: list[Word] = []
        self.skip_newlines()
        if self.keyword("in"):
            self.next()
            while self.tok.kind == "word":
                words.append(self.next().word)
        if self.tok.kind == "op" and self.tok.text == ";":
            self.next()
        self.skip_newlines()
        self.expect("do")
        body = self.script(("done",))
        self.next()
        return For(name.text, words, body, self.trailing_redirects())

    def simple(self) -> Simple:
        first = self.tok
        node = Simple([], [], [])
        end = first.start
        while True:
            fd = self.leading_fd()
            token = self.tok
            if token.kind == "op" and token.text in REDIRECTS:
                node.redirects.append(self.redirect(fd))
            elif token.kind == "word":
                m = ASSIGN.match(token.text) if not node.words else None
                if m and token.word.parts[0].kind == "lit" and not token.word.parts[0].quoted:
                    head = token.word.parts[0]
                    parts = [Part("lit", head.text[m.end() :], False), *token.word.parts[1:]]
                    node.assigns.append((m[1], bool(m[2]), Word(parts, token.text[m.end() :])))
                else:
                    node.words.append(token.word)
                self.next()
            else:
                break
            end = self.tokens[self.pos - 1].end
        if token.kind == "op" and token.text == "(" and node.words:
            if (
                len(node.words) == 1
                and not node.assigns
                and not node.redirects
                and node.words[0].plain
            ):
                return self.function(node.words[0].plain, first.start)
            raise ShellSyntaxError("(")
        if not (node.words or node.assigns or node.redirects):
            raise ShellSyntaxError(token.text.replace("\n", "newline"))
        node.source = self.text[first.start : end]
        return node


def parse(text: str) -> Script:
    try:
        return Parser(text).parse()
    except RecursionError as exc:
        raise Unsupported("nesting") from exc
