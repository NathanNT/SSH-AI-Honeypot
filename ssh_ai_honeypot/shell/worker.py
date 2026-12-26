"""The process where the lines of one visitor run. Started and killed by workers.py.

It knows the invented machine and the files of its visitor: no key, no seed, no address of a database. It
has two pipes, and asks the server for everything else: what the visitor types, a wait, an answer of a
model. One line at a time, one thread, and nothing kept that the server does not have too.
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys
import time

from .. import confine, wire
from ..director.scene import Scene, Stage
from ..meter import Metered
from ..persona import Persona
from ..vfs import Vfs
from . import archives, database, programs, transfer  # noqa: F401 - register their commands: nothing can be imported once confined
from .complete import complete
from .interp import IO, ExitShell, External, Interrupted, Shell
from .parser import Incomplete

FLUSH_SIZE, FLUSH_SECONDS = 16 * 1024, 0.05
MAX_REQUEST = 256 * 1024  # characters of a command for the answer engine
SHOWN_INPUT = 4000  # characters of its input: the models read less than that


class Link:
    """The pipes. What goes to the screen is sent in groups, always before a question."""

    def __init__(self, source, target):
        self.source, self.target = source, target
        self.pending: list[list[str]] = []
        self.size, self.flushed = 0, 0.0

    def send(self, t: str, /, **fields) -> None:
        self.target.write(wire.pack({"t": t, **fields}))
        self.target.flush()

    def show(self, name: str, text: str) -> None:
        for at in range(0, len(text), FLUSH_SIZE):
            piece = text[at : at + FLUSH_SIZE]
            if self.pending and self.pending[-1][0] == name:
                self.pending[-1].append(piece)
            else:
                self.pending.append([name, piece])
            self.size += len(piece)
            if self.size >= FLUSH_SIZE or time.monotonic() - self.flushed > FLUSH_SECONDS:
                self.flush()

    def flush(self) -> None:
        pending, self.pending, self.size = self.pending, [], 0
        for name, *pieces in pending:
            self.send("show", to=name, text="".join(pieces))
        self.flushed = time.monotonic()

    def read(self) -> dict:
        return wire.read(self.source)

    def ask(self, t: str, /, **fields) -> dict:
        self.flush()
        self.send(t, **fields)
        reply = self.read()
        if reply.get("stop"):
            raise Interrupted
        return reply


class Screen:
    def __init__(self, link: Link, name: str):
        self.link, self.name = link, name

    def write(self, text: str) -> None:
        if text:
            self.link.show(self.name, text)


class History:
    """The server keeps it: asked for when somebody types `history`."""

    def __init__(self, link: Link):
        self.link = link

    def __iter__(self):
        return iter(self.link.ask("history")["lines"])

    def clear(self) -> None:
        self.link.send("forget")


class Raw:
    """The bytes of the channel, and the sealed files: all of it happens in the server."""

    def __init__(self, worker: Worker):
        self.worker, self.link = worker, worker.link

    def read(self) -> bytes:
        self.worker.sync()  # the other sessions of this visitor see what was just sent
        reply = self.worker.current(self.link.ask("raw"))
        confine.allow(self.worker.cpu)
        return base64.b64decode(reply["data"])

    def write(self, data: bytes) -> None:
        self.link.flush()
        self.link.send("sent", data=base64.b64encode(data).decode())

    def begin(self, path: str, via: str, size: int | None) -> int | None:
        return self.link.ask("begin", path=path, via=via, size=size)["id"]

    def chunk(self, number: int, at: int, data: bytes) -> bool:
        return self.link.ask("chunk", id=number, at=at, data=base64.b64encode(data).decode())["ok"]

    def resize(self, number: int, size: int) -> bool:
        return self.link.ask("resize", id=number, size=size)["ok"]

    def graft(self, number: int, sha256: str, start: int, end: int) -> bool:
        return self.link.ask("graft", id=number, sha256=sha256, start=start, end=end)["ok"]

    def finish(self, number: int) -> dict | None:
        return self.link.ask("finish", id=number)["prints"]

    def drop(self, number: int) -> None:
        self.link.send("drop", id=number)


def screen_of(stream) -> str:
    """out or err when this is the screen itself, or nothing: a pipe, a file, $(...)."""
    target = stream.target if isinstance(stream, Metered) else stream
    return target.name if isinstance(target, Screen) else ""


class Worker:
    def __init__(self, link: Link):
        self.link = link
        self.persona: Persona | None = None
        self.vfs: Vfs | None = None
        self.sent = 0  # the changes of files up to this one are known to the server
        self.nodes: dict = {}
        self.running: Shell | None = None  # the shell of this line
        self.cpu = 3.0  # seconds for a line, told by the server

    def loop(self) -> None:
        while True:
            message = self.link.read()
            getattr(self, "on_" + message["t"])(message)

    # --- what the server says
    def on_base(self, m: dict) -> None:
        """The machine, once."""
        self.nodes.update(map(wire.unpack_node, m["files"]))
        if "facts" in m:
            self.persona = Persona.rebuilt(m["facts"], self.nodes)
            self.vfs, self.nodes = Vfs(self.nodes), {}

    def on_files(self, m: dict) -> None:
        """What changed in the files of the visitor since the last line that ran here."""
        wire.accept(self.vfs, m["files"])
        self.sent = self.vfs.turn

    def on_prepared(self, m: dict) -> None:
        self.nodes.update(map(wire.unpack_node, m["files"]))

    def on_stage(self, m: dict) -> None:
        """What the director prepared for this visitor. Complete: the former one is forgotten."""
        self.vfs.prepared, self.nodes = self.nodes, {}
        scene = Scene(hosts=m["hosts"], databases=m["databases"]) if m["there"] else None
        self.vfs.stage = Stage(scene, 0, {}, {}) if scene else None

    def on_complete(self, m: dict) -> None:
        shell = self.shell(m)
        shell.sleep = shell.check_cancel = lambda *_: None
        found = complete(shell, m["text"])
        self.sync()
        self.link.send("completed", text=found)

    def on_run(self, m: dict) -> None:
        self.cpu = m["cpu"]
        confine.allow(self.cpu)
        shell, link = self.shell(m), self.link
        io = IO(lambda: link.ask("stdin")["text"], Screen(link, "out"), Screen(link, "err"), m["piped"], m["tty_in"])  # fmt: skip
        end, wanted = "done", ""
        try:
            status = shell.run_line(m["text"], io)
        except Incomplete as exc:
            end, status, wanted = "incomplete", 2, exc.wanted
        except ExitShell as exc:
            end, status = "exit", exc.status
        except Interrupted:
            end, status = "interrupted", 130
        except BrokenPipeError:
            raise
        except OSError as exc:  # a library that wants a file: refused by the system
            self.defect("line", exc)
            status = shell.status = 1
        link.flush()
        self.sync()
        link.send("end", how=end, status=int(status), wanted=wanted, state=wire.pack_state(shell))

    # --- the shell of this line
    def shell(self, m: dict) -> Shell:
        link = self.link
        made = Shell(
            self.persona,
            self.vfs,
            "root",
            login=m["login"],
            interactive=m["interactive"],
            external=self.external,
            emit=self.emit,
            sleep=lambda seconds: link.ask("sleep", seconds=float(seconds)),
            defect=self.defect,
            ask=lambda prompt: link.ask("ask", prompt=prompt[:1000])["text"],
            readline=lambda prompt: link.ask("readline", prompt=prompt[:1000])["text"],
            pace=self.pace,
            client=m["client"],
            client_port=m["client_port"],
            started=m["started"],
            history=History(link),
            raw=Raw(self) if m.get("raw") else None,
            private=lambda: link.send("private"),
            env={"HOME": "/"},
        )  # fmt: skip
        wire.unpack_state(made, m["state"])
        made.line_no, made.current = m["line_no"], m["text"]
        self.vfs.seen.on, self.vfs.mixing = m["seen"], False
        self.running = made
        return made

    def emit(self, kind: str, data: dict) -> None:
        if self.running.touched:  # this line read a file that was sent, and may quote it anywhere
            data = data | {"quoted": "yes"}
        self.link.flush()  # in the order of what happened
        self.link.send("event", kind=kind, data=data)

    def defect(self, where: str, exc: Exception) -> None:
        self.link.send("defect", where=str(where)[:100], kind=type(exc).__name__[:100], what=str(exc)[:200])  # fmt: skip

    def pace(self, seconds: float, wait: bool) -> None:
        if wait:  # the end of a statement in a client: a new budget here too
            self.link.ask("pace")
            confine.allow(self.cpu)

    def sync(self) -> None:
        """The changes of files, and what the visitor was shown, before the server needs them."""
        for batch in wire.batches(self.vfs.since(self.sent)):
            self.link.send("files", files=batch)
        self.sent = self.vfs.turn
        news, self.vfs.seen.news = self.vfs.seen.news, []
        for at in range(0, len(news), 2000):
            self.link.send("seen", news=news[at : at + 2000])

    def current(self, reply: dict) -> dict:
        """Before the answer, the files that changed elsewhere: a program got installed, another session."""
        while reply["t"] == "files":
            wire.accept(self.vfs, reply["files"])
            self.sent = self.vfs.turn
            reply = self.link.read()
            if reply.get("stop"):
                raise Interrupted
        return reply

    def external(self, shell: Shell, request: External) -> int:
        """A command for the answer engine, which lives in the server."""
        name = request.argv[0][:200]
        if sum(map(len, request.argv)) + len(request.line) > MAX_REQUEST:
            request.io.err.write(f"{shell.prefix}: {name}: Argument list too long\n")
            return 126
        given, whole = request.stdin, ""
        if given is not None and len(given) > SHOWN_INPUT:
            whole = hashlib.sha256(given.encode("utf-8", "surrogatepass")).hexdigest()
            given = given[:SHOWN_INPUT]
        self.sync()
        state = wire.pack_state(shell)
        reply = self.current(self.link.ask("external", argv=request.argv, line=request.line, stdin=given, whole=whole, piped=request.io.piped, simple=request.simple, user=request.user, cwd=request.cwd, out=screen_of(request.io.out), err=screen_of(request.io.err), state=state, interactive=shell.interactive))  # fmt: skip
        for to, text in reply["shown"]:
            (request.io.err if to == "err" else request.io.out).write(text)
        return reply["status"]


def main() -> None:
    """Arguments: bytes of memory."""
    source, target = os.fdopen(0, "rb"), os.fdopen(1, "wb")
    time.localtime()  # reads the time zone, while files can still be opened
    link = Link(source, target)
    try:
        link.send("hello", limits=confine.enter(int(sys.argv[1])))
        Worker(link).loop()
    except (EOFError, BrokenPipeError):
        pass  # the server is gone, or does not want this worker any more
    except Exception as exc:  # the server shows it to the operator, and starts another one
        try:
            link.send(
                "broken",
                kind=type(exc).__name__,
                detail=str(exc)[:200] if isinstance(exc, OSError) else "",
            )
        except Exception:
            os._exit(1)
    os._exit(0)
