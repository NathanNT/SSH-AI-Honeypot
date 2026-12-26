"""Runs parsed command lines against the virtual machine. Nothing is ever executed for real."""

from __future__ import annotations

import os
import re
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ..meter import LimitReached, Meter, Metered, active
from ..persona import BASE_USERS, Persona
from ..vfs import Vfs, VfsError
from . import globs
from . import parser as P
from .arith import Arith
from .blobs import Blob, blob_of

BARE = (".programs", ".python", ".processes", ".awk", ".sed")  # what `bare` leaves to a model
MAX_STEPS = 30_000
MAX_OUTPUT = 2 * 1024 * 1024  # in a pipe or $(...); a file has its own limit
MAX_BINARY = 512 * 1024  # of a program, for a command that wants all of it at once
MAX_CALL_DEPTH = 12
MAX_NESTED = 100  # programs that start one another: sudo sudo sudo...
MAX_LOOP = 4000
MAX_VAR = 32 * 1024
MAX_VARS = 1000
MAX_FUNCTIONS = 64 * 1024  # characters of source kept by a session
MAX_ENV = 256 * 1024  # names, values and arguments kept from one line to the next, all shells
MAX_WORD = 128 * 1024  # as Linux: one argument cannot be longer
MAX_ARGV = 512 * 1024
MAX_ARGS = 16384
MAX_ARITH = 2000


class ExitShell(P.Control):
    def __init__(self, status: int = 0):
        super().__init__(status)
        self.status = status


class Interrupted(P.Control):
    """Ctrl-C, or the visitor left."""


class LoopControl(P.Control):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class ReturnControl(P.Control):
    """`return`, inside a function."""

    def __init__(self, status: int):
        super().__init__(status)
        self.status = status


DELEGATE = object()  # a local command returns this when it cannot answer faithfully


class Buffer:
    def __init__(self, limit: int = MAX_OUTPUT, meter: Meter | None = None):
        self.parts: list[str] = []
        self.size = 0
        self.limit = limit
        self.meter = meter

    def write(self, text: str) -> None:
        if self.meter:
            self.meter.charge(len(text))
        room = self.limit - self.size
        if room > 0:
            self.parts.append(text[:room])
            self.size += len(text)

    def blob(self, blob: Blob) -> None:
        """A program goes through a pipe without being built: see Stdin."""
        if self.meter:
            self.meter.charge(16)
        if self.limit:
            self.parts.append(blob)

    def value(self) -> str:
        return joined(self.parts)

    def content(self):
        """For the next command of the pipe."""
        return self.parts if any(isinstance(p, Blob) for p in self.parts) else "".join(self.parts)


def joined(parts: list) -> str:
    """At once, cut when programs are part of it."""
    out, size = [], 0
    for part in parts:
        if isinstance(part, Blob):
            part = part.text(max(0, 2 * MAX_BINARY - size))
        out.append(part)
        size += len(part)
    return "".join(out)


def replace(value: str, old: str, new: str, every: bool) -> str:
    """${value//old/new}, cut at the size of a variable while it is being built."""
    out, size, at = [], 0, 0
    while size < MAX_VAR:
        found = value.find(old, at)
        if found < 0:
            break
        out += (value[at:found], new)
        size += found - at + len(new)
        at = found + len(old)
        if not every:
            break
    out.append(value[at:])
    return "".join(out)[:MAX_VAR]


class FileSink:
    """Collects a redirection, then writes the file once."""

    def __init__(self, meter: Meter | None = None) -> None:
        self.buffer = Buffer(meter=meter)

    def write(self, text: str) -> None:
        self.buffer.write(text)


class Stdin:
    """Standard input shared by the commands of a line: what one reads, the next does not see."""

    def __init__(self, source):
        self.source = source  # text, or a function called the first time someone reads
        self.text = ""

    def _open(self) -> None:
        if self.source is not None:
            text = self.source() if callable(self.source) else self.source
            text = joined(text) if isinstance(text, list) else text
            self.text, self.source = text or "", None

    def take(self) -> str:
        self._open()
        text, self.text = self.text, ""
        return text

    def parts(self) -> list:
        """Like take, in pieces: texts, and programs that are not built (Blob)."""
        if isinstance(self.source, list):
            parts, self.source = self.source, None
            return parts
        return [self.take()]

    def line(self) -> str | None:
        self._open()
        if not self.text:
            return None
        line, _, self.text = self.text.partition("\n")
        return line

    def known(self) -> str | None:
        """What is already there, without waiting for the visitor."""
        if callable(self.source):
            return None
        self._open()
        return self.text


class IO:
    """Streams of one command."""

    def __init__(self, stdin, out, err, piped: bool = False, tty_in: bool = False):
        self.source = stdin if isinstance(stdin, Stdin) or stdin is None else Stdin(stdin)
        self.taken: str | None = None
        self.out, self.err = out, err  # .write(str)
        self.piped = piped  # stdout is not the terminal
        self.tty_in = tty_in  # stdin is the terminal

    @property
    def stdin(self) -> str | None:
        """All of the input. Reading it uses it up for the other commands."""
        if self.taken is None and self.source is not None:
            self.taken = self.source.take()
        return self.taken

    def parts(self) -> list:
        """All of the input, for the commands that read it piece by piece."""
        if self.taken is None and self.source is not None:
            return self.source.parts()
        return [self.taken or ""]

    @stdin.setter
    def stdin(self, value: str | None) -> None:
        self.taken, self.source = None, None if value is None else Stdin(value)


@dataclass
class External:
    """A command the local emulation does not cover, handed to the answer engine."""

    argv: list[str]
    line: str
    stdin: str | None
    io: IO
    simple: bool  # a lone command: no pipe, redirection, assignment or expansion trick
    user: str
    cwd: str
    whole: str = ""  # fingerprint of the input, when only its beginning is above


@dataclass
class Shell:
    persona: Persona
    vfs: Vfs
    user: str
    cwd: str = "/"
    login: bool = True
    interactive: bool = True
    external: Callable[[Shell, External], int] | None = None
    emit: Callable[[str, dict], None] = lambda kind, data: None
    sleep: Callable[[float], None] = time.sleep
    check_cancel: Callable[[], None] = lambda: None
    defect: Callable[[str, Exception], None] = lambda where, exc: None
    ask: Callable[[str], str | None] = lambda prompt: ""  # password-style prompt
    readline: Callable[[str], str | None] = lambda prompt: None  # prompt of a program, with echo
    client: str = "192.0.2.10"
    client_port: int = 50000
    started: float = field(default_factory=time.time)
    env: dict[str, str] = field(default_factory=dict)
    history: list[str] = field(default_factory=list)
    transcript: list[tuple[str, str]] = field(
        default_factory=list
    )  # (command, output) for the model
    status: int = 0
    steps: int = 0
    depth: int = 0
    captured: int | None = None  # status of the last $(...) of a command
    halted: bool = False  # the machine restarts: nothing survives this line
    forks: int = 0  # subshells around the current command
    nested: int = 0  # programs around the current one
    loops: int = 0  # around the current command, in the same process
    stack: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)
    args: list[str] = field(default_factory=lambda: ["-bash"])
    functions: dict[str, str] = field(default_factory=dict)  # name -> source
    read_functions: dict[str, tuple[str, object]] = field(default_factory=dict)
    limits: dict[str, str] = field(default_factory=dict)  # `ulimit`, by letter
    frames: list[dict[str, str | None]] = field(default_factory=list)  # `local` of each call
    line_no: int = 1
    current: str = ""  # the line being run, which `history` shows too
    meter: Meter = field(default_factory=Meter)
    bare: bool = False  # to measure models: they get what programs.py answers here
    raw: object | None = None  # the bytes of the channel, for a file transfer: see transfer.py
    channel: IO | None = None  # the streams of this line, when they are the channel itself
    touched: bool = False  # this line read a file that the visitor had sent
    # Told when it does: from then on, nothing of the session goes to a model.
    private: Callable[[], None] = lambda: None
    # Told the processor time of each line, and whether to wait now if it was too much.
    pace: Callable[[float, bool], None] = lambda seconds, wait: None

    def __post_init__(self) -> None:
        if not self.env:
            self.env = self.fresh_env(self.user)
            self.cwd = self.env["HOME"]
        if not self.login:
            self.args = ["bash"]

    # --- identity
    def home_of(self, user: str) -> str:
        for name, _u, _g, _c, home, _s in BASE_USERS:
            if name == user:
                return home
        return f"/home/{user}"

    def fresh_env(self, user: str) -> dict[str, str]:
        root = user == "root"
        return {
            "SHELL": "/bin/bash",
            "PWD": self.home_of(user),
            "LOGNAME": user,
            "HOME": self.home_of(user),
            "LANG": "en_US.UTF-8",
            "USER": user,
            "SHLVL": "1",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            if root
            else "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games",
            "SSH_CLIENT": f"{self.client} {self.client_port} 22",
            "SSH_CONNECTION": f"{self.client} {self.client_port} {self.persona.private_ip} 22",
        }

    def ids(self, user: str | None = None) -> tuple[int, int] | None:
        user = user or self.user
        for name, uid, gid, *_ in BASE_USERS:
            if name == user:
                return uid, gid
        for line in self.passwd().splitlines():
            cols = line.split(":")
            if len(cols) >= 4 and cols[0] == user and cols[2].isdigit():
                return int(cols[2]), int(cols[3]) if cols[3].isdigit() else int(cols[2])
        self.vfs.seen.add("nouser", user[:60])
        return None

    def passwd(self) -> str:
        node = self.vfs.peek("/etc/passwd")
        return node.content if node else ""

    @property
    def prefix(self) -> str:
        """How bash introduces its own error messages in this context."""
        if self.interactive:
            return "-bash" if self.login and not self.stack else "bash"
        return f"bash: line {self.line_no}"

    def prompt(self) -> str:
        custom = self.persona.settings.prompt
        if custom:
            return custom
        home = self.env.get("HOME", "/")
        shown = self.cwd
        if shown == home or shown.startswith(home.rstrip("/") + "/") and home != "/":
            shown = "~" + shown[len(home) :]
        mark = "#" if self.user == "root" else "$"
        return f"{self.user}@{self.persona.hostname}:{shown}{mark} "

    def push(self, user: str, login: bool) -> None:
        """Nested interactive shell (su, sudo -i, bash)."""
        if len(self.stack) >= MAX_CALL_DEPTH:
            raise LimitReached
        self.stack.append((self.user, self.cwd, dict(self.env)))
        try:
            self.hold()
        except LimitReached:
            self.stack.pop()
            raise
        if user != self.user or login:
            keep = self.cwd
            self.user = user
            self.env = self.fresh_env(user)
            self.cwd = self.env["HOME"] if login else keep
        self.env["PWD"] = self.cwd

    def pop(self, status: int) -> None:
        if not self.stack:
            raise ExitShell(status)
        self.user, self.cwd, self.env = self.stack.pop()

    def assign(self, values: dict[str, str]) -> None:
        """Set variables, within a total size: they stay in memory for the whole session."""
        self.env.update({k: v[:MAX_VAR] for k, v in values.items()})
        try:
            self.hold()
        except LimitReached:
            for name in values:
                self.env.pop(name, None)
            raise

    def hold(self) -> None:
        """What the session keeps, names included, for this shell and those around it."""
        levels = [self.env, *(env for _user, _cwd, env in self.stack)]
        size = sum(len(k) + len(v) for env in levels for k, v in env.items())
        if len(self.env) > MAX_VARS or size + sum(map(len, self.args)) > MAX_ENV:
            raise LimitReached

    # --- files
    def path(self, name: str) -> str:
        return self.vfs.norm(name, self.cwd)

    def read(self, name: str) -> str:
        content = self.open(name)
        if isinstance(content, Blob):
            self.meter.charge(min(content.size, MAX_BINARY))
            return content.text(MAX_BINARY)
        return content

    def open(self, name: str, private: bool = True, user: str = "") -> str | Blob:
        """The content of a file. A program is not built: the command goes through it piece by piece.

        `private`: the content may be shown. False for a fingerprint or a count.
        """
        path = self.vfs.resolve(self.path(name))
        node = self.vfs.read(path, user or self.user)
        self.meter.charge(0 if node.binary else len(node.content))
        if private:
            self.disclose(node)
        dynamic = self.persona.dynamic_file(path)
        if dynamic is not None:
            return dynamic
        if path in ("/dev/urandom", "/dev/random"):
            return os.urandom(65536).decode("utf-8", "surrogateescape")
        if path == "/dev/zero":
            return "\0" * 65536
        if node.binary:
            return blob_of(path, node)
        return node.content

    def disclose(self, node) -> str:
        """The content of a file, about to be used or shown. Every command that reads one comes here."""
        if node.sent and not self.touched:
            self.touched = self.vfs.mixing = True
            self.private()
        return node.content

    def which(self, name: str) -> str | None:
        if "/" in name:
            return name if self.vfs.exists(self.path(name)) else None
        for folder in self.env.get("PATH", "").split(":"):
            if not folder:
                continue
            try:
                node = self.vfs.get(self.vfs.norm(folder + "/" + name))
            except VfsError:
                continue
            if node and node.kind == "file" and node.mode & 0o111:
                return f"{folder}/{name}"
        return None

    # --- entry points
    def renew(self, wait: bool = True) -> None:
        """The end of a line, or of a statement typed in a client: tell its time, start a new budget."""
        self.steps = 0
        self.pace(self.meter.renew(), wait)

    def tick(self) -> None:
        self.steps += 1
        self.meter.charge()
        if self.steps > MAX_STEPS:
            raise LimitReached
        self.check_cancel()

    def run_line(self, text: str, io: IO) -> int:
        """Run one line typed by the visitor. May raise Incomplete, ExitShell or Interrupted."""
        self.steps, self.touched, self.vfs.mixing = 0, False, False
        before, active.meter = getattr(active, "meter", None), self.meter
        self.meter.renew()
        screen = io.err
        io = IO(io.source, Metered(io.out, self.meter), Metered(io.err, self.meter), io.piped, io.tty_in)  # fmt: skip
        self.channel = None if io.tty_in else io
        try:
            status = self.run_text(text, io)
            if self.halted:  # rebooted from a subshell
                raise ExitShell(0)
            return status
        except LoopControl:  # from a place that is not a loop after all
            return 0
        except P.Incomplete as exc:
            if not self.steps:
                raise  # the line itself is not finished: the visitor goes on typing
            screen.write(f"{self.prefix}: {exc.message}\n")
            self.status = 2
            return 2
        except VfsError as exc:
            screen.write(f"{self.prefix}: {exc.message}\n")
        except (LimitReached, MemoryError):  # the whole line ends, not only a part of it
            screen.write(f"{self.prefix}: fork: retry: Resource temporarily unavailable\n")
            self.status = 254
            return 254
        except P.ShellSyntaxError as exc:  # found late, inside a here-document or ${x:-...}
            io.err.write(f"{self.prefix}: syntax error near unexpected token `{exc.token}'\n")
        except P.Unsupported:
            io.err.write(f"{self.prefix}: bad substitution\n")
        except (P.Control, OSError):
            raise
        except Exception as exc:
            self.defect("line", exc)
            screen.write(f"{self.prefix}: bad substitution\n")
        finally:
            active.meter = before
            self.renew(wait=False)  # the next line waits, once this one has shown its result
        self.status = 1
        return 1

    def run_text(self, text: str, io: IO) -> int:
        try:
            script = P.parse(text)
        except P.ShellSyntaxError as exc:
            io.err.write(f"{self.prefix}: syntax error near unexpected token `{exc.token}'\n")
            self.status = 2
            return 2
        except P.Unsupported:
            self.status = self.delegate([text.split()[0] if text.split() else ""], text, io, False)
            return self.status
        try:
            return self.script(script, io)
        except (RecursionError, MemoryError):
            raise LimitReached from None

    def script(self, script: P.Script, io: IO) -> int:
        for item in script.lists:
            if item.background:
                quiet = IO("", io.out, io.err, io.piped)
                if self.interactive and self.depth == 0 and not self.stack:
                    io.err.write(f"[1] {self.persona.next_pid()}\n")
                wait, self.sleep = self.sleep, lambda seconds: None
                saved = (self.cwd, dict(self.env), self.user)
                self.forks += 1
                try:
                    self.and_or(item, quiet)
                except ExitShell:
                    pass  # it only ends the background job
                finally:
                    self.forks -= 1
                    self.sleep = wait
                    self.cwd, self.env, self.user = saved
                self.status = 0
            else:
                self.and_or(item, io)
        return self.status

    def and_or(self, item: P.AndOr, io: IO) -> None:
        for op, pipeline in item.items:
            if (op == "&&" and self.status != 0) or (op == "||" and self.status == 0):
                continue
            self.status = self.pipeline(pipeline, io)

    def pipeline(self, node: P.Pipeline, io: IO) -> int:
        stdin, status = io.source, 0
        for i, command in enumerate(node.commands):
            last = i == len(node.commands) - 1
            tty = io.tty_in and i == 0
            if len(node.commands) == 1:
                status = self.command(command, IO(stdin, io.out, io.err, io.piped, tty))
                break
            buffer = Buffer(meter=self.meter)
            step = IO(stdin, io.out if last else buffer, io.err, io.piped or not last, tty)
            saved = (self.cwd, dict(self.env), self.user, self.loops)
            self.loops = 0
            self.forks += 1
            try:  # each stage runs in a subshell
                status = self.command(command, step, True)
            except ExitShell as exc:
                status = exc.status
            finally:
                self.forks -= 1
                self.cwd, self.env, self.user, self.loops = saved
            stdin = buffer.content()
        return int(not status) if node.negated else status

    # --- redirections
    def with_redirects(self, redirects, io: IO, body: Callable[[IO], int]) -> int:
        if not redirects:
            return body(io)
        new = IO(io.source, io.out, io.err, io.piped, io.tty_in)
        files: list[tuple[FileSink, str, bool]] = []
        opened: dict[str, FileSink] = {}
        for r in redirects:
            if r.op == "<<":
                new.stdin = r.body if r.body_quoted else self.expand_text(r.body or "")
                new.tty_in = False
                continue
            target = "".join(self.expand(r.target, split=False))
            try:
                if r.op == "<<<":
                    new.stdin, new.tty_in = target + "\n", False
                elif target.startswith(("/dev/tcp/", "/dev/udp/")):
                    self.emit("url", {"url": target.replace("/dev/", "", 1), "tool": "bash"})
                    raise VfsError("Connection refused")
                elif r.op in ("<", "<>"):
                    found = self.open(target)
                    # A program is not built: whoever reads the input goes through it by pieces.
                    new.stdin, new.tty_in = [found] if isinstance(found, Blob) else found, False
                elif r.op in (">&", "<&") and (target.isdigit() or target == "-"):
                    sink = Buffer(0) if target == "-" else {"1": new.out, "2": new.err}.get(target)
                    if sink is None:
                        raise VfsError("Bad file descriptor")
                    if r.fd == 2:
                        new.err = sink
                    elif r.fd == 1:
                        new.out, new.piped = sink, True
                else:
                    path = self.vfs.resolve(self.path(target))
                    append = r.op in (">>", "&>>")
                    if path not in opened:
                        node = self.vfs.get(path)
                        self.vfs.write(path, "", self.user, append=True) if (
                            append or node and path.startswith("/dev/")
                        ) else self.vfs.write(path, "", self.user)
                        opened[path] = FileSink(self.meter)
                        files.append((opened[path], path, append))
                    sink = opened[path]
                    if r.op in (">&", "&>", "&>>"):
                        new.out = new.err = sink
                        new.piped = True
                    elif r.fd == 2:
                        new.err = sink
                    else:
                        new.out, new.piped = sink, True
            except VfsError as exc:
                io.err.write(f"{self.prefix}: {target}: {exc.message}\n")
                return 1
        try:
            return body(new)
        finally:
            for sink, path, _append in files:
                try:
                    if sink.buffer.size:
                        self.vfs.write(path, sink.buffer.value(), self.user, append=True)
                except VfsError as exc:
                    io.err.write(f"{self.prefix}: {path}: {exc.message}\n")

    # --- commands
    def command(self, node, io: IO, in_pipe: bool = False) -> int:
        self.tick()
        if isinstance(node, P.Simple):
            return self.simple(node, io, in_pipe)
        if isinstance(node, P.Function):
            kept = {**self.functions, node.name: node.source}
            if sum(len(f) + 100 for f in kept.values()) > MAX_FUNCTIONS:
                raise LimitReached
            self.functions = kept
            return 0
        self.depth += 1
        try:
            if self.depth > MAX_CALL_DEPTH:
                raise LimitReached
            return self.with_redirects(node.redirects, io, lambda new: self.compound(node, new))
        finally:
            self.depth -= 1

    def compound(self, node, io: IO) -> int:
        if isinstance(node, P.Group):
            if not node.subshell:
                return self.script(node.body, io)
            saved = (self.cwd, dict(self.env), self.user, list(self.stack), self.args)
            try:
                return self.script(node.body, io)
            except ExitShell as exc:
                return exc.status
            finally:
                self.cwd, self.env, self.user, self.stack, self.args = saved
        if isinstance(node, P.Case):
            text = "".join(self.expand(node.word, split=False))
            for patterns, body in node.branches:
                for word in patterns:
                    self.tick()
                    if self.like(text, word):
                        self.status = 0
                        return self.script(body, io)
            return 0
        if isinstance(node, P.Cond):
            return 0 if self.condition(node.test, io) else 1
        if isinstance(node, P.Arithmetic):
            return 0 if self.arith(node.text) != "0" else 1
        if isinstance(node, P.If):
            for test, body in node.branches:
                if self.script(test, io) == 0:
                    self.status = 0
                    return self.script(body, io)
            self.status = 0
            return self.script(node.otherwise, io) if node.otherwise else 0
        self.loops += 1
        try:
            return self.loop(node, io)
        finally:
            self.loops -= 1

    def like(self, text: str, word: P.Word) -> bool:
        """Against a pattern, whose quoted parts mean themselves."""
        pattern = self.expand(word, split=False, pattern=True)
        self.meter.charge(len(text) + sum(map(len, pattern)))
        return globs.matches(text, "".join(pattern))

    def condition(self, test: tuple, io: IO) -> bool:
        self.tick()
        kind = test[0]
        if kind == "not":
            return not self.condition(test[1], io)
        if kind != "test":
            left = self.condition(test[1], io)
            return left if left == (kind == "or") else self.condition(test[2], io)
        from .commands import matched
        from .commands import test as single

        words = test[1]
        op = words[1].plain if len(words) == 3 else ""
        if op in ("=", "==", "!="):
            return self.like("".join(self.expand(words[0], split=False)), words[2]) == (op != "!=")
        values = ["".join(self.expand(w, split=False)) for w in words]
        if op == "=~":
            return matched(values[2], values[0])
        if op in ("<", ">"):
            return values[0] != values[2] and (values[0] < values[2]) == (op == "<")
        if op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
            values[0], values[2] = self.arith(values[0]), self.arith(values[2])
        return single(self, ["test", *values], io) == 0

    def call(self, source: str, argv: list[str], io: IO) -> int:
        known = self.read_functions.get(argv[0])
        if known is None or known[0] != source:
            self.meter.charge(len(source))
            function = P.parse(source).lists[0].items[0][1].commands[0]
            known = self.read_functions[argv[0]] = (source, function)
        function = known[1]
        saved, frame = self.args, {}
        self.args = [saved[0], *argv[1:]]
        self.frames.append(frame)
        try:
            self.hold()
            return self.command(function.body, io)
        except ReturnControl as exc:
            return exc.status
        finally:
            self.args = saved
            self.frames.pop()
            for name, old in frame.items():
                if old is None:
                    self.env.pop(name, None)
                else:
                    self.env[name] = old

    def loop(self, node, io: IO) -> int:
        status = 0
        if isinstance(node, P.ForArith):
            start, test, step = node.parts
            self.arith(start or "0")
            for _ in range(MAX_LOOP):
                self.tick()
                if test.strip() and self.arith(test) == "0":
                    return status
                try:
                    status = self.script(node.body, io)
                except LoopControl as exc:
                    if exc.kind == "break":
                        return status
                self.arith(step or "0")
            self.sleep(self.persona.settings.max_sleep)
            return status
        if isinstance(node, P.For):
            values = [v for w in node.words for v in self.expand(w)]
            for value in values[:MAX_LOOP]:
                self.tick()
                self.assign({node.var: value})
                try:
                    status = self.script(node.body, io)
                except LoopControl as exc:
                    if exc.kind == "break":
                        break
            return status
        for _ in range(MAX_LOOP):  # While
            self.tick()
            try:
                if (self.script(node.test, io) == 0) == node.until:
                    return status
                status = self.script(node.body, io)
            except LoopControl as exc:
                if exc.kind == "break":
                    return status
        # An endless loop: a real machine would keep going, so wait until the visitor gives up.
        self.sleep(self.persona.settings.max_sleep)
        return status

    def simple(self, node: P.Simple, io: IO, in_pipe: bool) -> int:
        self.captured = None
        argv = [value for word in node.words for value in self.expand(word)]
        if len(argv) > MAX_ARGS or sum(map(len, argv)) > MAX_ARGV:
            raise LimitReached
        assigns = {}
        for name, append, word in node.assigns:
            value = "".join(self.expand(word, split=False))[:MAX_VAR]
            assigns[name] = (self.env.get(name, "") if append else "") + value
        if not argv:
            self.assign(assigns)
            status = self.captured or 0  # x=$(command) has the status of the command
            return self.with_redirects(node.redirects, io, lambda _io: status)
        tricky = in_pipe or node.redirects or assigns or self.depth
        literal = all(p.kind == "lit" for w in node.words for p in w.parts)
        simple = not tricky and literal
        # The model has no access to variables: it must see their values, and so must the cache.
        line = node.source if literal else ""  # then written from argv, if somebody needs it
        saved = {k: self.env.get(k) for k in assigns}
        self.assign(assigns)
        try:
            return self.with_redirects(
                node.redirects, io, lambda new: self.execute(argv, new, line, simple)
            )
        finally:
            for key, old in saved.items():
                if old is None:
                    self.env.pop(key, None)
                else:
                    self.env[key] = old

    def execute(self, argv: list[str], io: IO, line: str = "", simple: bool = False) -> int:
        self.nested += 1
        try:
            if self.nested > MAX_NESTED:
                raise LimitReached
            return self.start(argv, io, line, simple)
        finally:
            self.nested -= 1

    def start(self, argv: list[str], io: IO, line: str, simple: bool) -> int:
        from . import archives, database, programs, transfer  # noqa: F401 - register their commands
        from .commands import BUILTINS, COMMANDS

        self.tick()
        self.meter.charge(8 * len(argv))
        name = argv[0]
        if not name:
            io.err.write(f"{self.prefix}: : command not found\n")
            return 127
        handler = None
        if name in self.functions and io is not None:
            return self.call(self.functions[name], argv, io)
        if "/" in name:
            status = self.run_path(argv, io)
            if status is not None:
                return status
            name = argv[0].rsplit("/", 1)[-1]
            handler = COMMANDS.get(name)
        elif name in BUILTINS:
            handler = BUILTINS[name]
        elif self.which(name):
            handler = COMMANDS.get(name)
        else:
            io.err.write(f"{self.prefix}: {name[:200]}: command not found\n")
            return 127
        if handler and not (self.bare and handler.__module__.endswith(BARE)):
            try:
                result = handler(self, [name, *argv[1:]], io)
            except VfsError as exc:
                io.err.write(f"{name}: {exc.message}\n")
                return 1
            except (P.Control, OSError, RecursionError, MemoryError):
                raise
            except Exception as exc:  # a defect in one command must not close the session
                self.defect(name, exc)
                io.err.write(f"{name}: invalid argument\n")
                return 1
            if result is not DELEGATE:
                return int(result or 0)
        if not line:
            self.meter.charge(sum(map(len, argv)))
            line = shlex.join(argv) if len(argv) > 1 else argv[0]
        return self.delegate(argv, line, io, simple)

    def delegate(self, argv: list[str], line: str, io: IO, simple: bool) -> int:
        if self.external is None:
            io.err.write(f"{self.prefix}: fork: Cannot allocate memory\n")
            return 254
        stdin = io.taken if io.taken is not None else io.source.known() if io.source else None
        return self.external(self, External(argv, line, stdin, io, simple, self.user, self.cwd))

    def run_path(self, argv: list[str], io: IO) -> int | None:
        """`/bin/ls` falls through to the command table; `./x` is judged as a file."""
        name = argv[0]
        try:
            path = self.vfs.resolve(self.path(name))
            node = self.vfs.get(path)
        except VfsError as exc:
            io.err.write(f"{self.prefix}: {name}: {exc.message}\n")
            return 126
        if node is None:
            io.err.write(f"{self.prefix}: {name}: No such file or directory\n")
            return 127
        if node.kind == "dir":
            io.err.write(f"{self.prefix}: {name}: Is a directory\n")
            return 126
        if not self.vfs.allowed(node, self.user, 1):
            io.err.write(f"{self.prefix}: {name}: Permission denied\n")
            return 126
        if node.binary and not node.origin:
            if node.target:  # a copy of a system program keeps its behaviour
                argv[0] = node.target
            return None
        self.emit("execute", {"path": path, "origin": node.origin})
        return self.run_file(node, argv, io)

    def run_file(self, node, argv: list[str], io: IO) -> int:
        """Attacker files: what they typed goes through this same emulator, the rest does nothing.

        A file that was sent is never read here, whatever it holds: running it is a fiction.
        """
        if (
            node.binary
            or node.origin.startswith(("url:", "upload:"))
            or node.content.startswith("\x7fELF")
        ):
            self.sleep(0.4)
            if node.origin == "built here" and node.content:  # see `printed` in programs.py
                status, _, shown = node.content.partition("\n")
                io.out.write(shown)
                return int(status)
            return 0
        return self.run_script(node.content, argv, io)

    def run_script(self, text: str, argv: list[str], io: IO) -> int:
        self.depth += 1
        saved = (self.cwd, dict(self.env), self.user, self.args, self.interactive, self.loops)
        around, self.functions = self.functions, {}
        frames, self.frames = self.frames, []
        try:
            if self.depth > MAX_CALL_DEPTH:
                raise LimitReached
            self.args, self.interactive, self.loops = list(argv), False, 0
            return self.run_text(text, io)
        except P.Incomplete as exc:
            io.err.write(f"{argv[0]}: line 1: {exc.message}\n")
            return 2
        except ExitShell as exc:
            return exc.status
        finally:
            self.cwd, self.env, self.user, self.args, self.interactive, self.loops = saved
            self.functions, self.frames = around, frames
            self.depth -= 1

    def capture(self, text: str) -> str:
        """$(...) and backquotes."""
        self.depth += 1
        saved = (self.cwd, dict(self.env), self.user, self.loops, self.args)
        self.loops = 0
        buffer = Buffer(meter=self.meter)
        try:
            if self.depth > MAX_CALL_DEPTH:
                raise LimitReached
            self.run_text(text, IO("", buffer, Buffer(0), True))
        except P.Incomplete:
            pass
        except ExitShell as exc:
            self.status = exc.status
        finally:
            self.cwd, self.env, self.user, self.loops, self.args = saved
            self.depth -= 1
        self.captured = self.status
        return buffer.value().rstrip("\n")

    # --- expansions
    def variable(self, name: str) -> str:
        if name == "?":
            return str(self.status)
        if name == "$":
            return str(1000 + int(self.started) % 28000)
        if name == "!":
            return ""
        if name == "#":
            return str(len(self.args) - 1)
        if name in "@*":
            return " ".join(self.args[1 : MAX_VAR // 2])[:MAX_VAR]
        if name == "-":
            return "himBHs" if self.interactive else "hBc"
        if name.isdigit():
            return self.args[int(name)] if int(name) < len(self.args) else ""
        if name == "RANDOM":
            return str(time.time_ns() // 1000 % 32768)
        if name in ("UID", "EUID"):
            return str((self.ids() or (1001, 1001))[0])
        if name == "HOSTNAME":
            return self.persona.hostname
        if name == "PWD":
            return self.cwd
        if name == "BASH_VERSION":
            return "5.2.15(1)-release"
        if name == "OSTYPE":
            return "linux-gnu"
        if name == "SECONDS":
            return str(int(time.time() - self.started))
        return self.env.get(name, "")

    def part_value(self, part: P.Part) -> str:
        if part.kind == "cmd":
            return self.capture(part.text)
        if part.kind == "arith":
            return self.arith(part.text)
        value = self.variable(part.text)
        self.meter.charge(len(value))
        op = part.op
        if not op:
            return value
        if op == "#" and not part.arg:
            return str(len(value))
        arg = self.expand_text(part.arg)
        # Without a colon, only a variable that does not exist counts as missing.
        there = bool(value) or not op.startswith(":") and part.text in self.env
        if op in (":-", "-"):
            return value if there else arg
        if op in (":=", "="):
            if not there:
                value = arg
                self.assign({part.text: arg})
            return value
        if op in (":+", "+"):
            return arg if there else ""
        if op in ("#", "##", "%", "%%"):
            return globs.cut(value, arg, op)
        if op in ("/", "//"):
            old, _, new = arg.partition("/")
            return replace(value, old, new, op == "//") if old else value
        if op == ":":
            nums = arg.split(":")
            try:
                start = int(nums[0] or 0)
                start = start if start >= 0 else max(0, len(value) + start)
                size = int(nums[1]) if len(nums) > 1 else None
                stop = None if size is None else start + size if size >= 0 else len(value) + size
                return value[start:stop]
            except ValueError:
                return value
        return value

    def expand_text(self, text: str) -> str:
        """Expansions inside a here-document or ${x:-default}: no splitting, no globbing."""
        if "$" not in text and "\\" not in text and "`" not in text:
            return text[:MAX_VAR]
        self.meter.charge(len(text))
        out, i, size = [], 0, 0
        while i < len(text) and size < MAX_VAR:
            if text[i] == "\\" and text[i + 1 : i + 2] in ("$", "`", "\\"):
                out.append(text[i + 1])
                i += 2
            elif text[i] == "$":
                part, i = P.parse_dollar(text, i, True)
                out.append(part.text if part.kind == "lit" else self.part_value(part))
                size += len(out[-1])
            elif text[i] == "`" and text.find("`", i + 1) > 0:
                end = text.find("`", i + 1)
                out.append(self.capture(text[i + 1 : end]))
                size += len(out[-1])
                i = end + 1
            else:
                out.append(text[i])
                i += 1
        return "".join(out)[:MAX_VAR]

    def expand(self, word: P.Word, split: bool = True, pattern: bool = False) -> list[str]:
        """The words that come out. `pattern`: as one pattern, where quoted text means itself."""
        fields: list[tuple[str, str]] = []  # (text, glob pattern)
        current: list[str] = []
        shape: list[str] = []
        open_field, size = False, 0
        # Brace expansion only applies when the braces themselves are unquoted literals.
        bracey = any(p.kind == "lit" and not p.quoted and "{" in p.text for p in word.parts)
        bracey = bracey and not any("{" in p.text for p in word.parts if p.quoted)

        def close() -> None:
            nonlocal open_field, size
            if open_field:
                self.meter.charge(size + 16)
                fields.append(("".join(current), "".join(shape)))
            current.clear()
            shape.clear()
            open_field, size = False, 0

        def escape(text: str) -> str:
            return re.sub(r"([*?\[])", r"[\1]", text) if globs.special(text) else text

        def add(text: str, glob: str) -> None:
            nonlocal size
            size += len(text)
            if size > MAX_WORD:
                raise LimitReached
            current.append(text)
            shape.append(glob)

        for index, part in enumerate(word.parts):
            if part.kind == "lit":
                text = part.text
                if index == 0 and not part.quoted and text.startswith("~"):
                    head, slash, tail = text.partition("/")
                    if head == "~":
                        text = self.env.get("HOME", "/") + slash + tail
                    elif self.ids(head[1:]):
                        text = self.home_of(head[1:]) + slash + tail
                add(text, escape(text) if part.quoted else text)
                open_field = open_field or bool(text) or part.quoted
                continue
            value = self.part_value(part)[:MAX_VAR]
            if part.quoted or not split:
                add(value, value if pattern and not part.quoted else escape(value))
                open_field = open_field or part.quoted or bool(value)
                continue
            pieces = re.split(r"[ \t\n]+", value)
            for i, piece in enumerate(pieces):
                if i:
                    close()
                if piece:
                    add(piece, piece)
                    open_field = True
        close()
        if not split:
            return [glob if pattern else text for text, glob in fields]
        out: list[str] = []
        for text, pat in fields:
            self.tick()
            braces = self.braces(text) if bracey and text == pat else [text]
            self.meter.charge(sum(map(len, braces)))
            for item in braces:
                if text == pat and re.search(r"[*?\[]", item):
                    out.extend(self.glob(item) or [item])
                elif text != pat and re.search(r"[*?]|\[[^*?\[]", pat):
                    out.extend(self.glob(pat) or [text])
                else:
                    out.append(item)
        if len(out) > 4096:
            raise LimitReached
        return out

    @staticmethod
    def braces(text: str) -> list[str]:
        m = re.search(r"\{([^{}]*)\}", text)
        if not m or len(text) > 1000:
            return [text]
        inner, items = m[1], None
        r = re.fullmatch(r"(-?\d{1,6}|[A-Za-z])\.\.(-?\d{1,6}|[A-Za-z])(?:\.\.-?(\d{1,6}))?", inner)
        if r and r[1].isalpha() == r[2].isalpha():
            letters = r[1].isalpha()
            a, b = (ord(r[1]), ord(r[2])) if letters else (int(r[1]), int(r[2]))
            step = int(r[3] or 1) or 1
            numbers = range(a, b + 1, step) if b >= a else range(a, b - 1, -step)
            zeros = max(len(x) for x in (r[1], r[2])) if re.search(r"(?:^|\.|-)0\d", inner) else 0
            items = [chr(n) if letters else f"{n:0{zeros}d}" for n in numbers[:MAX_LOOP]]
        elif "," in inner:
            items = inner.split(",")
        if items is None:
            return [text]
        out = []
        for item in items:
            out.extend(Shell.braces(text[: m.start()] + item + text[m.end() :]))
            if len(out) > 4096:
                break
        return out

    def glob(self, pattern: str) -> list[str]:
        try:
            return self.find_paths(pattern)
        except VfsError:  # too long a name, or links in a circle: nothing matches
            return []

    def find_paths(self, pattern: str) -> list[str]:
        absolute = pattern.startswith("/")
        parts = [p for p in pattern.split("/") if p]
        found = ["/" if absolute else ""]
        for part in parts:
            self.tick()
            after = []
            for prefix in found[:200]:
                if not re.search(r"[*?\[]", part):
                    candidate = prefix + part
                    if self.vfs.exists(self.path(candidate)):
                        after.append(candidate + "/")
                    continue
                folder = self.path(prefix or ".")
                if not self.vfs.is_dir(folder):
                    continue
                try:
                    names = self.vfs.listdir(folder)
                except VfsError:
                    continue
                if not part.startswith("."):
                    names = [n for n in names if not n.startswith(".")]
                self.meter.charge(sum(map(len, names)))
                after += [prefix + name + "/" for name in globs.select(names, part)]
            found = after
        return sorted(f.rstrip("/") or "/" for f in found)

    def arith(self, text: str) -> str:
        text = self.expand_text(text)
        if len(text) > MAX_ARITH:
            raise LimitReached
        try:
            return str(Arith(self.variable, lambda k, v: self.assign({k: v})).value(text))
        except (ValueError, ZeroDivisionError, RecursionError):
            return "0"
