"""sed, as GNU: addresses, blocks, s, y, d, p, a, i, c, q, n, N, D, P, h, H, g, G, x, r, =, labels, -i, -n, -E.

A script is read once into a list of commands. Expressions are run by RE2, and what a line costs is
counted by its meter. `w` and `e` are left out: the caller decides.
"""

from __future__ import annotations

import re

from ..vfs import VfsError
from .commands import MAX_PROGRAM, cmd, encodable, joined, lines_of, safe_regex
from .interp import DELEGATE

MAX_BLOCKS = 20


class Unknown(Exception):
    """Not understood here."""


class Wrong(Exception):
    """An error of the script, in the words of sed."""

    def __init__(self, why: str, status: int = 1):
        super().__init__(why)
        self.status = status


class Step:
    """One command, with the lines that it applies to."""

    def __init__(self, name: str, addresses: list, inverted: bool):
        self.name, self.addresses, self.inverted = name, addresses, inverted
        self.until: int | None = (
            None  # of the range in progress: a line number, or 0 for an expression
        )
        self.regex = self.pieces = None
        self.text, self.flags, self.which = "", set(), 1
        self.end = 0  # where the block that starts here ends
        self.table: dict = {}


class Script:
    def __init__(self, source: str, extended: bool):
        self.source, self.extended, self.at = source, extended, 0
        self.empty = re.search(r"s([/|,#:@!])\1|//", source) is not None
        self.steps: list[Step] = []
        self.labels: dict[str, int] = {}
        blocks: list[int] = []
        while True:
            self.skip(" \t\n;")
            if self.at >= len(source):
                break
            step = self.step()
            if step.name == "}":
                if not blocks:
                    self.wrong("unexpected `}'")
                self.steps[blocks.pop()].end = len(self.steps)
                self.finish()
                continue
            if step.name == ":":
                self.labels[self.word()] = len(self.steps)
                continue
            self.steps.append(step)
            if step.name == "{":
                blocks.append(len(self.steps) - 1)
                if len(blocks) > MAX_BLOCKS:
                    raise Unknown
                continue
            self.rest(step)
        if blocks:
            raise Wrong("-e expression #1, char 0: unmatched `{'")
        for step in self.steps:
            if step.name in "btT" and step.text and step.text not in self.labels:
                raise Wrong(f"can't find label for jump to `{step.text[:200]}'", 4)

    def wrong(self, why: str):
        raise Wrong(f"-e expression #1, char {min(self.at, len(self.source))}: {why}")

    @property
    def now(self) -> str:
        return self.source[self.at : self.at + 1]

    def skip(self, marks: str) -> None:
        while self.now and self.now in marks:
            self.at += 1

    def find(self, pattern: str) -> str:
        m = re.compile(pattern).match(self.source, self.at)
        self.at = m.end() if m else self.at
        return m[0] if m else ""

    def word(self) -> str:
        self.skip(" \t")
        return self.find(r"[^\s;}]*")

    def finish(self) -> None:
        self.skip(" \t")
        if self.now == "#":
            self.find(r"[^\n]*")
        if self.now not in ("", "\n", ";", "}"):
            self.at += 1
            self.wrong("extra characters after command")

    def until(self, mark: str, ends: str) -> str:
        """The text before the next mark that is not escaped, nor between brackets in an expression."""
        out, start, inside = [], self.at, False
        while self.at < len(self.source):
            c = self.now
            if c == "\\" and not inside:
                after = self.source[self.at + 1 : self.at + 2]
                out.append(after if after == mark and mark not in "\\&" else c + after)
                self.at += 2
                continue
            if c == mark and not inside:
                self.at += 1
                return "".join(out)
            if ends == "regex" and c == "[" and not inside:
                inside = True
                extra = self.find(r"\[\^?\]?")
                out.append(extra)
                continue
            if inside and c == "[" and (piece := self.find(r"\[[:.=]\w+[:.=]\]")):
                out.append(piece)
                continue
            if c == "]":
                inside = False
            out.append(c)
            self.at += 1
        self.at = start + len(self.source)
        return self.wrong("unterminated address regex" if ends == "regex" else "unterminated `s' command")  # fmt: skip

    def regex(self, source: str, ignore: bool = False, groups: bool = False):
        if not source:
            return None  # the last one that was used
        found = safe_regex(source, self.extended, ignore, groups=groups or self.empty)
        if found is None:
            mark = re.sub(r"\\\\|\[\^?\]?[^\]]*\]", "", source)
            opened, closed = (len(re.findall(p, mark)) for p in ((r"(?<!\\)\(", r"(?<!\\)\)") if self.extended else (r"\\\(", r"\\\)")))  # fmt: skip
            if opened != closed:
                self.wrong("Unmatched ( or \\(" if opened > closed else "Unmatched ) or \\)")
            if len(source) >= 200:
                self.wrong("Regular expression too big")
            raise Unknown
        return found

    def address(self):
        if m := self.find(r"\d{1,9}~\d{1,9}"):
            return ("step", *map(int, m.split("~")))
        if m := self.find(r"\d{1,9}"):
            return ("line", int(m))
        if self.now == "$":
            self.at += 1
            return ("last",)
        if self.now == "/" or self.source.startswith("\\", self.at) and self.source[self.at + 1 : self.at + 2] not in ("", "\n"):  # fmt: skip
            self.at += self.now == "\\"
            mark = self.now
            self.at += 1
            source = self.until(mark, "regex")
            return ("regex", self.regex(source, "I" in self.find(r"[IM]*")))
        return None

    def step(self) -> Step:
        addresses = []
        if (first := self.address()) is not None:
            addresses.append(first)
            self.skip(" \t")
            if self.now == ",":
                self.at += 1
                self.skip(" \t")
                if m := self.find(r"\+\d{1,9}"):
                    addresses.append(("more", int(m)))
                elif (second := self.address()) is not None:
                    addresses.append(second)
                else:
                    self.at += 1
                    self.wrong("unexpected `,'")
            if first == ("line", 0) and (len(addresses) < 2 or addresses[1][0] != "regex"):
                self.wrong("invalid usage of line address 0")
        self.skip(" \t")
        inverted = self.now == "!"
        while self.now == "!":
            self.at += 1
            self.skip(" \t")
        name = self.now
        self.at += 1
        if not name or name in "\n;":
            self.wrong("missing command")
        if name in "we" or name in "lLFzWvR":
            raise Unknown
        if name not in "{}:=dDgGhHnNpPqQxsyaicbtTr#":
            self.wrong(f"unknown command: `{name}'")
        if name == "#":
            self.find(r"[^\n]*")
            return self.step() if self.skip(" \t\n;") or self.now else Step("=", [("line", -1)], False)  # fmt: skip
        if name in "}:" and addresses:
            self.wrong(f"{name if name == ':' else 'unexpected `}' + chr(39)} doesn't want any addresses")  # fmt: skip
        return Step(name, addresses, inverted)

    def rest(self, step: Step) -> None:
        name = step.name
        if name in "aic":
            self.skip(" \t")
            if self.now == "\\":
                self.at += 1
                self.find(r"[ \t]*\n")
            if not self.now:
                self.wrong("expected \\ after `a', `c' or `i'")
            made = self.find(r"(?:[^\\\n]|\\(?:.|\n)|\\$)*")
            step.text = re.sub(r"\\(.|\n|$)", lambda m: "\t" if m[1] == "t" else m[1], made, flags=re.S) + "\n"  # fmt: skip
            return
        if name in "btTr":
            self.skip(" \t")
            step.text = self.find(r"[^\n]+" if name == "r" else r"[^\s;}]*")
            if name == "r" and not step.text:
                self.wrong("missing filename in r/R/w/W commands")
        elif name in "qQ":
            self.skip(" \t")
            step.which = int(self.find(r"\d{1,3}") or 0)
        elif name in "sy":
            mark = self.now
            self.at += 1
            if mark in ("", "\n", "\\"):
                self.wrong(f"unterminated `{name}' command")
            left, right = self.until(mark, "regex" if name == "s" else ""), self.until(mark, "")
            if name == "y":
                a, b = ([x.replace("\\n", "\n").replace("\\\\", "\\") for x in re.findall(r"\\.|[^\\]", side)] for side in (left, right))  # fmt: skip
                if len(a) != len(b):
                    self.wrong("strings for `y' command are different lengths")
                step.table = {ord(x): y for x, y in zip(a, b, strict=True) if len(x) == 1}
            else:
                self.substitution(step, left, right)
        self.finish()

    def substitution(self, step: Step, left: str, right: str) -> None:
        flags = self.find(r"[gpIi\d]*")
        if self.now in ("e", "w", "m", "M"):
            raise Unknown
        if self.now not in ("", "\n", ";", "}", " ", "\t", "#"):
            self.at += 1
            self.wrong("unknown option to `s'")
        step.flags = set(flags)
        step.which = int("".join(c for c in flags if c.isdigit())[:6] or 1)
        step.regex = self.regex(left, bool(step.flags & set("Ii")), True)
        step.pieces = []
        for m in re.finditer(r"\\(\d)|\\([nt])|\\([LUElu])|\\(.|\n)|(&)|[^\\&]+|\\", right, re.S):
            if m[1] or m[5]:
                group = int(m[1] or 0)
                if step.regex and group > step.regex.compiled.groups:
                    self.wrong(f"invalid reference \\{group} on `s' command's RHS")
                step.pieces.append(group)
            elif m[3]:
                step.pieces.append((m[3],))
            else:
                step.pieces.append({"n": "\n", "t": "\t"}[m[2]] if m[2] else m[4] or m[0])


def cased(pieces: list) -> str:
    """The replacement, after \\U, \\L, \\u, \\l and \\E."""
    out, mode, once = [], "", ""
    for piece in pieces:
        if isinstance(piece, tuple):
            if piece[0] in "ul":
                once = piece[0]
            else:
                mode = piece[0].replace("E", "")
            continue
        if not piece:
            continue
        piece = piece.upper() if mode == "U" else piece.lower() if mode == "L" else piece
        if once:
            piece, once = (piece[0].upper() if once == "u" else piece[0].lower()) + piece[1:], ""
        out.append(piece)
    return "".join(out)


def substitute(step: Step, regex, line: str, meter) -> str | None:
    """The new line, or None when nothing matches."""
    head, out, last, count = encodable(line[:4000]), [], 0, 0
    plain = not any(isinstance(p, tuple) for p in step.pieces)
    for m in regex.each(head):
        count += 1
        if count < step.which:
            continue
        made = [(m[p] if p <= regex.compiled.groups else "") or "" if isinstance(p, int) else p for p in step.pieces]  # fmt: skip
        meter.charge(sum(map(len, made)) + len(made))
        out += (head[last : m.start()], "".join(made) if plain else cased(made))
        last = m.end()
        if "g" not in step.flags:
            break
    return "".join(out) + head[last:] + line[4000:] if out else None


class Run:
    """A script on one series of lines."""

    def __init__(self, sh, script: Script, quiet: bool, write):
        self.sh, self.script, self.quiet, self.put = sh, script, quiet, write
        self.bare = self.owed = False  # the last line has no end, so the next text owes it one
        self.hold, self.status, self.over, self.number, self.last = "", 0, False, 0, None

    def write(self, text: str) -> None:
        self.put(("\n" if self.owed else "") + text)
        self.owed = False

    def line(self, space: str, last: bool) -> None:
        end = last and self.bare
        self.write(space if end else space + "\n")
        self.owed = end

    def recent(self, regex):
        """An empty expression is the last one that was used."""
        self.last = regex or self.last
        if self.last is None:
            raise Wrong("-e expression #1, char 0: no previous regular expression")
        return self.last

    def applies(self, step: Step, n: int, last: bool, space: str) -> bool:
        def fits(address: tuple) -> bool:
            kind = address[0]
            if kind == "line":
                return n == address[1]
            if kind == "last":
                return last
            if kind == "step":
                return n == address[1] if not address[2] else n >= address[1] and (n - address[1]) % address[2] == 0  # fmt: skip
            return self.recent(address[1]).search(space) is not None

        where = step.addresses
        if not where:
            return not step.inverted
        if len(where) == 1:
            return fits(where[0]) != step.inverted
        first, second = where
        if step.until is None:
            if first == ("line", 0) and n == 1:
                step.until = 0
                hit = True
                if fits(second):
                    step.until = None
            else:
                hit = fits(first)
                if hit:
                    kind = second[0]
                    end = second[1] if kind == "line" else n + second[1] if kind == "more" else 0
                    step.until = None if kind in ("line", "more") and end <= n or kind == "last" and last else end  # fmt: skip
        else:
            hit = True
            if step.until and n > step.until:  # lines were skipped
                step.until, hit = None, fits(first)
            elif step.until and n == step.until or not step.until and fits(second):
                step.until = None
        return hit != step.inverted

    def lines(self, rows: list[str]) -> None:
        steps, meter, total = self.script.steps, self.sh.meter, len(rows)
        at, space, again = 0, "", False
        while (at < total or again) and not self.over:
            if not again:
                space, at = rows[at], at + 1
                self.number += 1
            again, shown, after, changed, i = False, True, [], False, 0
            meter.charge(1)
            while i < len(steps):
                step, i = steps[i], i + 1
                meter.charge(1)
                if not self.applies(step, self.number, at >= total, space):
                    i = step.end if step.name == "{" else i
                    continue
                name = step.name
                if name == "s":
                    made = substitute(step, self.recent(step.regex), space, meter)
                    if made is not None:
                        space, changed = made, True
                        if "p" in step.flags:
                            self.line(space, at >= total)
                elif name == "p":
                    self.line(space, at >= total)
                elif name == "d":
                    shown = False
                    break
                elif name == "D":
                    shown = False
                    if "\n" in space:
                        space, again = space.partition("\n")[2], True
                    break
                elif name == "P":
                    self.write(space.partition("\n")[0] + "\n")
                elif name in "ar":
                    after.append((name, step.text))
                elif name == "i":
                    self.write(step.text)
                elif name == "c":
                    shown = False
                    if len(step.addresses) < 2 or step.inverted or step.until is None:
                        self.write(step.text)
                    break
                elif name in "nN":
                    if at >= total:
                        shown = not self.quiet
                        i = len(steps)
                        self.over = True
                        break
                    if name == "n":
                        if not self.quiet:
                            self.line(space, at >= total)
                        space = rows[at]
                    else:
                        meter.charge(len(space))
                        space += "\n" + rows[at]
                    self.add(after)
                    after = []
                    at += 1
                    self.number += 1
                elif name in "qQ":
                    shown = name == "q"
                    self.status, self.over = step.which, True
                    break
                elif name == "=":
                    self.write(f"{self.number}\n")
                elif name == "y":
                    space = space.translate(step.table)
                elif name in "hHgGx":
                    meter.charge(len(space) + len(self.hold))
                    if name == "x":
                        space, self.hold = self.hold, space
                    elif name in "hH":
                        self.hold = space if name == "h" else self.hold + "\n" + space
                    else:
                        space = self.hold if name == "g" else space + "\n" + self.hold
                elif name in "btT" and (name == "b" or changed == (name == "t")):
                    i = self.script.labels[step.text] if step.text else len(steps)
                    changed = False
                elif name == "T":
                    changed = False
            if shown and not self.quiet:
                self.line(space, at >= total)
            self.add(after)

    def add(self, after: list) -> None:
        for name, value in after:
            if name == "a":
                self.write(value)
                continue
            try:
                self.write(self.sh.read(value))
            except VfsError:
                pass


def arguments(argv: list[str]) -> tuple[set, str | None, list[str], list[str], str] | None:
    """(flags, suffix of -i, scripts, files, wrong option)."""
    flags, suffix, scripts, files, i = set(), None, [], [], 1
    longs = {"--quiet": "n", "--silent": "n", "--regexp-extended": "E", "--separate": "s", "--posix": "", "--unbuffered": "u", "--debug": "?"}  # fmt: skip
    while i < len(argv):
        word, i = argv[i], i + 1
        if word == "--":
            files += argv[i:]
            break
        if word.startswith("--"):
            name, eq, value = word.partition("=")
            if name == "--in-place":
                suffix = value
            elif name in ("--expression", "--file"):
                if not eq and i >= len(argv):
                    return None
                scripts.append((name[2], value if eq else argv[i]))
                i += not eq
            elif name in longs and not eq:
                flags.update(longs[name])
            else:
                return None
            continue
        if word[:1] != "-" or word == "-":
            files.append(word)
            continue
        for at, letter in enumerate(word[1:], 2):
            if letter == "i":
                suffix = word[at:]
                break
            if letter in "ef":
                if not word[at:] and i >= len(argv):
                    return None
                scripts.append((letter, word[at:] or argv[i]))
                i += not word[at:]
                break
            if letter not in "nrEsu":
                return None
            flags.add("E" if letter == "r" else letter)
    return flags, suffix, scripts, files, ""


@cmd("sed")
def sed(sh, argv, io):
    try:
        return edit(sh, argv, io)
    except Wrong as exc:
        io.err.write(f"{argv[0]}: {exc}\n")
        return exc.status


def edit(sh, argv, io):
    parsed = arguments(argv)
    if parsed is None or "?" in parsed[0]:
        return DELEGATE
    flags, suffix, scripts, files, _ = parsed
    if not scripts:
        if not files:
            return DELEGATE
        scripts = [("e", files.pop(0))]
    source = "\n".join(sh.read(x)[: MAX_PROGRAM + 1] if kind == "f" else x for kind, x in scripts)
    if len(source) > MAX_PROGRAM:
        io.err.write(f"{argv[0]}: -e expression #1, char {len(source)}: unterminated `s' command\n")
        return 1
    try:
        script = Script(source, "E" in flags)
    except Unknown:
        return DELEGATE
    if suffix is not None and not files:
        io.err.write(f"{argv[0]}: no input files\n")
        return 1
    status, texts = 0, []
    for name in files or ["-"]:
        if name == "-" and suffix is None:
            texts.append((name, io.stdin or ""))
            continue
        try:
            if sh.vfs.is_dir(sh.path(name)):
                io.err.write(f"{argv[0]}: couldn't edit {name}: not a regular file\n" if suffix is not None else f"{argv[0]}: read error on {name}: Is a directory\n")  # fmt: skip
                status = 4 if suffix is not None else 2
                continue
            texts.append((name, sh.read(name)))
        except VfsError as exc:
            io.err.write(f"{argv[0]}: can't read {name}: {exc.message}\n")
            status = 2
    if suffix is None and "s" not in flags:
        run = Run(sh, script, "n" in flags, io.out.write)
        whole = "".join(text if text.endswith("\n") or not text else text + "\n" for _n, text in texts)  # fmt: skip
        sh.meter.charge(len(whole))
        run.bare = not "".join(t for _n, t in texts[-1:]).endswith("\n")
        run.lines(lines_of(whole))
        return run.status or status
    for name, text in texts:
        out: list[str] = []

        def write(piece: str, out=out) -> None:
            sh.meter.charge(len(piece))
            out.append(piece)

        for step in script.steps:
            step.until = None
        run = Run(sh, script, "n" in flags, io.out.write if suffix is None else write)
        rows = lines_of(text)
        run.bare = not text.endswith("\n")
        run.lines(rows)
        if suffix is None:
            continue
        if run.over and run.number < len(rows):
            write(joined(rows[run.number :]).removesuffix("\n" if run.bare else "\0"))
        made, path = "".join(out), sh.path(name)
        try:
            if suffix:
                folder, _, base = path.rpartition("/")
                copy = suffix.replace("*", base) if "*" in suffix else base + suffix
                sh.vfs.write(copy if "/" in copy else f"{folder}/{copy}", text, sh.user)
            sh.vfs.write(path, made, sh.user)
        except VfsError as exc:
            io.err.write(f"{argv[0]}: couldn't open temporary file {name.rpartition('/')[0] or '.'}/sedq7Kx2M: {exc.message}\n")  # fmt: skip
            return 4
        status = run.status or status
        if run.status:
            break
    return status
