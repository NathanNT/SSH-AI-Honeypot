"""Runs the lines of visitors in other processes, which the server can lose at any time.

The server keeps the network, the database, the keys, the models and the state of every visitor. A worker
receives one line with the state it needs, asks for what only the server can do, and gives the state back.
It serves a single address in its life. When it takes too much, the system or the watchdog below ends it:
the visitor reads `Killed`, as on a machine short of memory, and finds the session as it was.
"""

from __future__ import annotations

import base64
import binascii
import copy
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import wire
from .config import ConfigError, Settings
from .confine import MB, Cage
from .meter import Control
from .persona import Persona
from .shell import IO, ExitShell, External, Incomplete, Interrupted, Shell
from .vfs import Vfs

LINE_CPU = 3.0  # seconds of processor for one line; the budget inside the worker ends sooner
SERVER_CPU = 1.5  # seconds of our own for one line: a worker must not make the server work either
LINE_SILENCE = 30.0  # seconds without a word from a worker that has all it needs
UNWIND = 1.0  # seconds to finish properly after Ctrl-C or a hang-up
SPARES = 2  # started ahead, so that nobody waits for a process to start
IDLE = 30.0  # seconds before a worker without work is ended
RETIRED_CPU = 60.0  # seconds of processor in the life of a worker
WAIT = 10.0  # seconds for a free worker, before the visitor sees an error
RESTING = 1.0  # seconds: a line that has waited longer than that can lose its place to a new one,
HEAVY = 0.3  # and so can one that has used that much processor,
RECENT = 2.0  # but not a worker that was busy this recently: its visitor is typing
BIRTH = 20.0  # seconds for a worker to be ready, on a machine that is very slow
LOSS = 0.3  # seconds added to the account of whoever makes us start another worker
MAX_TRAFFIC = 64 * 1024 * 1024  # characters shown by one line
LOOK = 0.05  # seconds between two looks of the watchdog, and at the keyboard of the visitor
QUESTIONS = ("stdin", "ask", "readline", "sleep", "pace", "history", "external", "raw", "begin", "chunk", "resize", "graft", "finish")  # fmt: skip
NOTES = ("show", "files", "seen", "event", "forget", "defect", "sent", "drop", "private")
MAX_SENT = 256 * 1024 * 1024  # bytes that a visitor can download in one transfer
START = (
    "import sys; sys.path[:0] = [sys.argv[2]]; "
    "sys.path += [p for p in sys.argv[3:] if p not in sys.path]; "
    "from ssh_ai_honeypot.shell.worker import main; main()"
)


class Gone(Exception):
    """The worker ended, or said something it never should."""


class Busy(Exception):
    """No worker is free, and none can be taken."""


def command(memory: int) -> tuple[list[str], dict[str, str]]:
    """How to start one, with an environment that holds nothing of ours."""
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "LD_LIBRARY_PATH") if k in os.environ}
    program = sys.executable
    if os.name == "nt":  # the python.exe of a virtual environment starts another one: call that one
        real = getattr(sys, "_base_executable", program)
        if real != program:
            program, env["__PYVENV_LAUNCHER__"] = real, program
    root = str(Path(__file__).resolve().parent.parent)
    paths = [p for p in sys.path if p and os.path.isabs(p) and os.path.exists(p)]
    return [program, "-I", "-B", "-c", START, str(memory), root, *paths], env


class Worker:
    def __init__(self, base: list[bytes], memory: int):
        self.unit = ""  # the address it serves, for its whole life
        self.vfs: Vfs | None = None
        self.stage: object | None = None
        self.turn = 0  # changes of the visitor's files that it knows
        self.leased = self.asking = False  # asking: it waits for us, not the opposite
        self.since = time.monotonic()  # when it was last taken, given back, or began to wait
        self.line_from = self.last_cpu = 0.0
        self.fate = ""  # why we ended it
        self.limits: list[str] = []
        self.ready, self.over = threading.Event(), threading.Event()
        self.messages: queue.Queue = queue.Queue(maxsize=2)
        argv, env = command(memory)
        # 0x8 on Windows: no console.
        options = {"creationflags": 0x8} if os.name == "nt" else {"start_new_session": True}  # fmt: skip
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=os.path.abspath(os.sep), **options)  # fmt: skip  # noqa: S603 - our own program
        try:
            self.cage = Cage(self.process, memory)  # before it receives anything
            threading.Thread(target=self.listen, args=(base,), daemon=True, name="worker").start()
        except (OSError, RuntimeError):
            self.process.kill()
            self.process.wait()
            raise

    def listen(self, base: list[bytes]) -> None:
        """Everything it says goes through here, two messages at a time at most."""
        try:
            for data in base:
                self.process.stdin.write(data)
            self.process.stdin.flush()
            hello = wire.read(self.process.stdout)
            if hello.get("t") != "hello":
                self.fate = "not confined: " + str(hello.get("detail") or hello.get("kind"))[:200]
                return
            self.limits = wire.texts(hello.get("limits"), 20, 100)
            missing = self.cage.proven()
            if missing:
                self.fate = f"not confined: {missing}"
                return
            self.ready.set()
            while True:
                message = wire.read(self.process.stdout)
                while not self.fate:
                    try:
                        self.messages.put(message, timeout=1)
                        break
                    except queue.Full:
                        continue
        except wire.WireError as exc:
            self.fate = self.fate or f"protocol: {exc}"
        except (EOFError, OSError, ValueError):
            pass
        finally:
            self.spent()
            self.process.kill()
            code = self.process.wait()
            self.fate = self.fate or f"ended by the system, code {code}"
            self.over.set()
            self.ready.set()
            for stream in (self.process.stdin, self.process.stdout):
                try:
                    stream.close()
                except OSError:
                    pass
            self.cage.close()

    def end(self, fate: str) -> None:
        self.fate = self.fate or fate
        self.spent()
        self.process.kill()

    def spent(self) -> float:
        """Processor time since its birth, still known after its end."""
        if not self.over.is_set():
            self.last_cpu = max(self.last_cpu, self.cage.cpu())
        return self.last_cpu

    def send(self, t: str, /, **fields) -> None:
        try:
            self.process.stdin.write(wire.pack({"t": t, **fields}))
            self.process.stdin.flush()
        except (OSError, ValueError) as exc:  # closed, or too large for a message
            raise Gone(type(exc).__name__) from exc

    def receive(self, timeout: float) -> dict | None:
        """The next message, or None when nothing came in that time."""
        try:
            return self.messages.get(timeout=timeout)
        except queue.Empty:
            if self.over.is_set() and self.messages.empty():
                raise Gone(self.fate) from None
            return None


class Workers:
    def __init__(self, settings: Settings, persona: Persona):
        self.total, self.memory = max(1, settings.shell_workers), settings.shell_worker_mb * MB
        self.all_memory = settings.shell_total_mb * MB
        self.base = [wire.pack({"t": "base", "files": batch}) for batch in wire.batches(persona.base)]  # fmt: skip
        self.base.append(wire.pack({"t": "base", "files": [], "facts": persona.facts()}))
        self.lock = threading.Lock()
        self.workers: list[Worker] = []
        self.starting = 0  # being born
        self.waiting: list[list[str]] = []  # the address of each line without a place, in order
        self.wake, self.closed = threading.Event(), threading.Event()
        self.limits: list[str] = []  # what the system holds
        self.lost: dict[str, int] = {}  # by reason, for the tests and the operator

    # --- life
    def start(self) -> list[str]:
        """Starts the first one, and refuses to go on if the system does not hold it."""
        try:
            first = Worker(self.base, self.memory)
        except (OSError, RuntimeError) as exc:
            raise ConfigError(f"shell worker: {exc}; refusing to start") from exc
        if not first.ready.wait(BIRTH) or first.over.is_set() or not {"memory", "cpu"} <= set(first.limits):  # fmt: skip
            first.end("not confined")
            raise ConfigError(f"shell worker not ready or not confined ({first.fate}); refusing to start")  # fmt: skip
        self.workers.append(first)
        self.limits = first.limits
        threading.Thread(target=self.watch, daemon=True, name="workers").start()
        return first.limits

    def close(self) -> None:
        self.closed.set()
        self.wake.set()
        with self.lock:
            workers, self.workers = self.workers, []
        for worker in workers:
            worker.end("server stopped")
        for worker in workers:
            worker.over.wait(5)

    def watch(self) -> None:
        while not self.closed.is_set():
            try:
                busy = self.look()
            except Exception as exc:  # the watchdog survives everything
                print(f"[defect] watchdog: {type(exc).__name__}: {str(exc)[:200]!r}", flush=True)
                busy = True
            self.wake.wait(LOOK if busy else 1.0)
            self.wake.clear()

    def look(self) -> bool:
        """One look at every worker, from outside."""
        now, sizes = time.monotonic(), []
        with self.lock:
            self.workers = [w for w in self.workers if not w.over.is_set()]
            workers = list(self.workers)
        for w in workers:
            size = w.cage.memory()
            if w.leased and w.spent() - w.line_from > LINE_CPU:
                w.end("processor time")
            elif w.leased and size > self.memory:
                w.end("memory")
            elif not w.leased and w.unit and now - w.since > IDLE:
                w.end("idle")
            else:
                sizes.append((not w.leased, size, w))
        used = sum(size for _idle, size, _w in sizes)
        # All of them together: those without work first, then the largest.
        for _idle, size, w in sorted(sizes, key=lambda s: s[:2], reverse=True):
            if used <= self.all_memory:
                break
            w.end("memory of all workers")
            used -= size
        with self.lock:
            free = sum(not w.unit and not w.leased for w in self.workers)
            missing = min(SPARES - free, self.total - len(self.workers) - self.starting)
        if missing > 0 and used < self.all_memory * 0.8 and not self.closed.is_set():
            self.grow()
        return any(w.leased for w in workers)

    def grow(self) -> Worker | None:
        """Starts one more, if there is still room: somebody else may have used it meanwhile."""
        with self.lock:
            if self.closed.is_set() or len(self.workers) + self.starting >= self.total:
                return None
            self.starting += 1
        made = None
        try:
            made = Worker(self.base, self.memory)
        except (OSError, RuntimeError) as exc:  # no process or no thread left on this machine
            print(f"[defect] worker: {type(exc).__name__}: {str(exc)[:200]!r}", flush=True)
        finally:
            with self.lock:
                self.starting -= 1
                if made and not self.closed.is_set():
                    self.workers.append(made)
        if made and self.closed.is_set():
            made.end("server stopped")
        return made

    # --- who gets one
    def lease(self, unit: str, vfs: Vfs, cancel=None) -> Worker:
        """A worker for this address. With `cancel`, waits for one, and calls it meanwhile."""
        turn = [unit]
        with self.lock:
            self.waiting.append(turn)
        try:
            return self.wait(turn, vfs, cancel)
        finally:
            with self.lock:
                self.waiting = [t for t in self.waiting if t is not turn]

    def first(self) -> list[str]:
        """Whose turn it is: the address that holds the fewest places, then the first to ask."""
        held = self.held()
        return min(self.waiting, key=lambda turn: held.get(turn[0], 0))

    def held(self) -> dict[str, int]:
        count: dict[str, int] = {}
        for w in self.workers:
            if w.unit and w.leased and not w.fate:
                count[w.unit] = count.get(w.unit, 0) + 1
        return count

    def wait(self, turn: list[str], vfs: Vfs, cancel) -> Worker:
        unit = turn[0]
        end = time.monotonic() + (WAIT if cancel else 0)
        while not self.closed.is_set():
            with self.lock:
                worker = self.pick(unit, vfs, self.first() is turn)
                room = len(self.workers) + self.starting < self.total
                if not worker and not room and cancel:
                    self.make_room()
            if not worker and room:
                self.grow()
                continue
            if worker:
                self.wake.set()
                if worker.ready.wait(BIRTH) and not worker.over.is_set():
                    worker.line_from = worker.spent()
                    return worker
                worker.end("not ready")
            if time.monotonic() > end:
                break
            if cancel:
                cancel()
            time.sleep(0.02)
        raise Busy

    def pick(self, unit: str, vfs: Vfs, new: bool) -> Worker | None:
        """The one that already serves this address, or a `new` one."""
        spare = None
        for w in self.workers:
            if w.leased or w.fate:
                continue
            if w.unit == unit:
                if w.vfs is vfs:
                    return self.take(w, unit, vfs)
                w.end("forgotten files")  # this visitor starts again with a new machine
            elif not w.unit and (spare is None or w.ready.is_set() and not spare.ready.is_set()):
                spare = w
        return self.take(spare, unit, vfs) if spare and new else None

    @staticmethod
    def take(worker: Worker, unit: str, vfs: Vfs) -> Worker:
        worker.unit, worker.vfs = unit, vfs
        worker.leased, worker.asking, worker.since = True, False, time.monotonic()
        return worker

    def make_room(self) -> None:
        """All taken, and a line waits. Ends the worker that will be missed the least.

        Most lines that last only wait, for `sleep` or for input: the address that holds the most places
        loses one. Then the line that has used the most processor. An ordinary line takes milliseconds.
        """
        # Those on their way out, those that nobody has taken yet, and those that are being born: the
        # watchdog starts some too.
        coming = self.starting + sum(bool(w.fate) or not w.unit for w in self.workers)
        if coming >= len(self.waiting):
            return
        now, held = time.monotonic(), self.held()
        left = [w for w in self.workers if not w.fate]
        idle = [w for w in left if not w.leased and now - w.since > RECENT]
        resting = [w for w in left if w.leased and w.asking and now - w.since > RESTING]
        heavy = [w for w in left if w.leased and w.spent() - w.line_from > HEAVY]
        if idle:
            min(idle, key=lambda w: w.since).end("place needed")
        elif resting:
            max(resting, key=lambda w: (held[w.unit], now - w.since)).end("place needed")
        elif heavy:
            max(heavy, key=lambda w: (held[w.unit], w.spent() - w.line_from)).end("place needed")

    def release(self, worker: Worker) -> None:
        if not worker.fate and (worker.spent() > RETIRED_CPU or worker.cage.memory() > self.memory / 2):  # fmt: skip
            worker.end("retired")
        worker.since, worker.leased = time.monotonic(), False

    # --- what the server asks for
    def run(self, unit: str, shell: Shell, text: str, io: IO) -> int:
        """Like shell.run_line, elsewhere. The callbacks of the shell are called here, by this thread."""
        try:
            worker = self.lease(unit, shell.vfs, shell.check_cancel)
        except Busy:
            io.err.write(f"{shell.prefix}: fork: retry: Resource temporarily unavailable\n")
            shell.status = 254
            return 254
        line = Line(worker, shell, io)
        try:
            return line.run(text)
        except Gone as exc:
            worker.end(str(exc) or "protocol")
            if line.stopped:
                raise line.stopped from None
            return self.killed(worker, shell, text, io)
        finally:
            lost = bool(worker.fate)
            self.release(worker)
            used = worker.spent() - worker.line_from + time.thread_time() - line.counted
            shell.pace(used + (LOSS if lost else 0), False)

    def killed(self, worker: Worker, shell: Shell, text: str, io: IO) -> int:
        worker.over.wait(2)
        self.lost[worker.fate] = self.lost.get(worker.fate, 0) + 1
        shell.defect("worker", RuntimeError(f"{worker.fate}, running {text[:80]}"))
        first = text.strip().split("\n", 1)[0][:200]
        where = "" if shell.interactive else f"bash: line 1: {shell.persona.next_pid():5d} "
        io.err.write("Killed\n" if not where else f"{where}Killed                  {first}\n")
        shell.status = 137
        return 137

    def complete(self, unit: str, shell: Shell, text: str) -> str:
        """The Tab key. Nothing happens when no worker is free."""
        try:
            worker = self.lease(unit, shell.vfs)
        except Busy:
            return ""
        line = Line(worker, shell, IO(None, None, None))
        try:
            return line.complete(text)
        except Gone as exc:
            worker.end(str(exc) or "protocol")
            return ""
        finally:
            self.release(worker)
            shell.pace(worker.spent() - worker.line_from + (LOSS if worker.fate else 0), False)


class Line:
    """One line in a worker: a conversation where the server decides."""

    def __init__(self, worker: Worker, shell: Shell, io: IO):
        self.worker, self.shell, self.io, self.vfs = worker, shell, io, shell.vfs
        self.stopped: Control | None = None  # Ctrl-C, a hang-up...: to raise at the end
        self.limit = self.polled = 0.0
        self.own, self.defects = time.thread_time(), 0
        self.counted = self.own  # our own time up to this moment is on the account of the visitor
        self.traffic = 0

    # --- towards the worker
    def catch_up(self) -> None:
        """Files that changed since it last ran, on another connection or by the director."""
        with self.vfs.lock:
            rows, self.worker.turn = self.vfs.since(self.worker.turn), self.vfs.turn
        for batch in wire.batches(rows):
            self.worker.send("files", files=batch)
        stage = self.vfs.stage
        if stage is not self.worker.stage:
            for batch in wire.batches(self.vfs.prepared):
                self.worker.send("prepared", files=batch)
            scene = stage.scene if stage else None
            self.worker.send("stage", there=bool(stage), hosts=scene.hosts if scene else {}, databases=scene.databases if scene else {})  # fmt: skip
            self.worker.stage = stage

    def session(self) -> dict:
        s = self.shell
        return {"state": wire.pack_state(s), "login": s.login, "interactive": s.interactive, "client": s.client, "client_port": s.client_port, "started": s.started, "line_no": s.line_no, "seen": self.vfs.seen.on, "raw": s.raw is not None}  # fmt: skip

    # --- one line
    def run(self, text: str) -> int:
        self.catch_up()
        self.worker.send("run", text=text, piped=self.io.piped, tty_in=self.io.tty_in, cpu=LINE_CPU, **self.session())  # fmt: skip
        try:
            while (message := self.next())["t"] != "end":
                self.hear(message)
            return self.finish(message)
        except (wire.WireError, KeyError, TypeError) as exc:
            raise Gone(f"protocol: {type(exc).__name__}") from exc

    def complete(self, text: str) -> str:
        self.catch_up()
        self.worker.send("complete", text=text, **self.session())
        limit = time.monotonic() + 2
        try:
            while time.monotonic() < limit:
                message = self.worker.receive(0.5)
                if message and message["t"] == "completed":
                    return wire.text(message["text"], 1100)
                if message and message["t"] in ("files", "seen"):
                    getattr(self, "on_" + message["t"])(message)
        except (wire.WireError, KeyError, TypeError) as exc:
            raise Gone("protocol") from exc
        raise Gone("silent")

    def next(self) -> dict:
        """The next message. Looks at the keyboard and at the clock while waiting."""
        since = time.monotonic()
        while True:
            if time.thread_time() - self.own > SERVER_CPU:
                raise Gone("work for the server")
            message, now = self.worker.receive(LOOK), time.monotonic()
            if self.stopped and now > self.limit:
                raise Gone("interrupted")
            if now - self.polled > LOOK and not self.stopped:
                self.polled = now
                try:
                    self.shell.check_cancel()
                except Control as exc:
                    self.stop(exc)
            if message is not None:
                return message
            if now - since > LINE_SILENCE:
                raise Gone("silent")

    def stop(self, exc: Control) -> None:
        """Nothing more reaches the visitor. The worker has a moment to give the session back."""
        self.stopped, self.limit = exc, time.monotonic() + UNWIND

    def hear(self, message: dict) -> None:
        kind = message["t"]
        if kind in NOTES:
            getattr(self, "on_" + kind)(message)
            return
        if kind == "broken":
            raise Gone(f"defect: {wire.text(message['kind'], 100)}")
        if kind not in QUESTIONS:
            raise Gone(f"protocol: {kind[:40]!r}")
        worker, reply = self.worker, {"stop": True}
        if not self.stopped:
            worker.asking, worker.since = True, time.monotonic()
            try:
                reply = getattr(self, "on_" + kind)(message)
            except Control as exc:
                self.stop(exc)
            finally:
                worker.asking, worker.since = False, time.monotonic()
        worker.send("answer", **reply)

    def finish(self, message: dict) -> int:
        status, how = wire.whole(message["status"], -(2**31)), message["how"]
        wire.unpack_state(self.shell, message["state"])
        if self.stopped:
            raise self.stopped
        if how == "interrupted":
            raise Interrupted
        if how == "incomplete":
            raise Incomplete(wire.text(message["wanted"], 100))
        if how == "exit":
            raise ExitShell(status)
        return status

    # --- what it says without waiting for an answer
    def on_show(self, m: dict) -> None:
        text = wire.text(m["text"])
        self.traffic += len(text)
        if self.traffic > MAX_TRAFFIC:
            raise Gone("too much output")
        if not self.stopped:
            try:
                (self.io.err if m["to"] == "err" else self.io.out).write(text)
            except Control as exc:
                self.stop(exc)

    def on_files(self, m: dict) -> None:
        with self.vfs.lock:
            before = self.vfs.turn
            wire.accept(self.vfs, m["files"])
            if self.worker.turn == before:  # nobody else changed anything: it knows them all
                self.worker.turn = self.vfs.turn

    def on_seen(self, m: dict) -> None:
        seen = self.vfs.seen
        for row in m["news"]:
            kind, name, value = wire.texts(row, 3, 2000)
            if kind != "full":
                seen.add(kind[:40], name, value)
            elif not seen.full:
                seen.full = True
                seen.news.append(("full", "", ""))

    def on_event(self, m: dict) -> None:
        if not isinstance(m["data"], dict):
            raise wire.WireError("event expected")
        data = {str(k): wire.text(v)[:4000] for k, v in m["data"].items()}
        self.careful("event", lambda: self.shell.emit(wire.text(m["kind"], 40), data), None)

    def on_forget(self, m: dict) -> None:
        self.shell.history.clear()

    def on_defect(self, m: dict) -> None:
        self.defects += 1
        if self.defects > 10:  # one line repeats them at will
            return
        what = type(wire.text(m["kind"], 100), (Exception,), {})(wire.text(m["what"], 300))
        self.shell.defect(wire.text(m["where"], 100), what)

    def careful(self, where: str, call, instead):
        """A defect of the server costs an answer, not the session."""
        try:
            return call()
        except Control:
            raise
        except Exception as exc:
            self.shell.defect(where, exc)
            return instead

    # --- its questions
    def on_stdin(self, m: dict) -> dict:
        return {"text": self.careful("stdin", lambda: self.io.source.take() if self.io.source else "", "")}  # fmt: skip

    def on_ask(self, m: dict) -> dict:
        return {"text": self.careful("ask", lambda: self.shell.ask(wire.text(m["prompt"], 1000)), None)}  # fmt: skip

    def on_readline(self, m: dict) -> dict:
        return {"text": self.careful("readline", lambda: self.shell.readline(wire.text(m["prompt"], 1000)), None)}  # fmt: skip

    def on_sleep(self, m: dict) -> dict:
        self.shell.sleep(wire.number(m["seconds"]))
        return {}

    def on_pace(self, m: dict) -> dict:
        """A statement in a client is a line of its own."""
        now = self.worker.spent()
        used, self.worker.line_from = now - self.worker.line_from, now
        self.own = time.thread_time()
        self.shell.pace(used, True)
        return {}

    def on_history(self, m: dict) -> dict:
        return {"lines": list(self.shell.history)}

    def on_external(self, m: dict) -> dict:
        """A command for the engine, with a view of the session as it is in the middle of the line."""
        view = copy.copy(self.shell)
        wire.unpack_state(view, m["state"])
        view.interactive = m["interactive"] is True
        shown: list[list[str]] = []
        screens = {"out": self.io.out, "err": self.io.err}
        out = screens.get(m["out"]) or Aside(shown, "out")
        err = screens.get(m["err"]) or Aside(shown, "err")
        given = None if m["stdin"] is None else wire.text(m["stdin"])
        argv = wire.texts(m["argv"])
        if not argv:
            raise wire.WireError("command expected")
        request = External(argv, wire.text(m["line"]), given, IO(None, out, err, m["piped"] is True), m["simple"] is True, wire.text(m["user"], 300), wire.text(m["cwd"], 1024), wire.text(m["whole"], 64))  # fmt: skip

        def answer() -> int:
            if self.shell.external is None:
                err.write(f"{view.prefix}: fork: Cannot allocate memory\n")
                return 254
            return self.shell.external(view, request)

        status = self.careful("external", answer, None)
        if status is None:
            err.write(f"{argv[0][:200]}: invalid argument\n")
            status = 1
        self.changed()
        return {"status": int(status), "shown": shown}

    def changed(self) -> None:
        """Files that this worker does not know yet, in the middle of a line."""
        with self.vfs.lock:
            rows, self.worker.turn = self.vfs.since(self.worker.turn), self.vfs.turn
        for batch in wire.batches(rows):
            self.worker.send("files", files=batch)

    # --- file transfers: bytes go through here, nobody reads them
    @property
    def raw(self):
        if self.shell.raw is None:
            raise wire.WireError("no transfer here")
        return self.shell.raw

    @staticmethod
    def data(m: dict) -> bytes:
        try:
            return base64.b64decode(wire.text(m["data"]), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise wire.WireError("bytes expected") from exc

    def on_raw(self, m: dict) -> dict:
        """Each piece is a line of its own, and counts for the visitor, our part included."""
        now, mine = self.worker.spent(), time.thread_time()
        used = now - self.worker.line_from + mine - self.counted
        self.worker.line_from, self.own, self.counted = now, mine, mine
        self.shell.pace(used, True)
        while (data := self.raw.read()) is None:
            if self.worker.over.is_set():
                raise Gone(self.worker.fate)
        self.changed()
        return {"data": base64.b64encode(data).decode()}

    def on_sent(self, m: dict) -> None:
        data = self.data(m)
        self.traffic += len(data)
        if self.traffic > MAX_SENT:
            raise Gone("too much output")
        if not self.stopped:
            try:
                self.raw.write(data)
            except Control as exc:
                self.stop(exc)

    def on_begin(self, m: dict) -> dict:
        size = None if m["size"] is None else wire.whole(m["size"], 0, 2**64)
        path, via = wire.text(m["path"], 4096), wire.text(m["via"], 10)
        if via not in ("sftp", "scp"):
            raise wire.WireError("transfer expected")
        return {"id": self.careful("begin", lambda: self.raw.begin(path, via, size), None)}

    def on_chunk(self, m: dict) -> dict:
        number, at, data = wire.whole(m["id"]), wire.whole(m["at"], 0, 2**64), self.data(m)
        return {"ok": self.careful("chunk", lambda: self.raw.chunk(number, at, data), False)}

    def on_resize(self, m: dict) -> dict:
        number, size = wire.whole(m["id"]), wire.whole(m["size"], 0, 2**64)
        return {"ok": self.careful("resize", lambda: self.raw.resize(number, size), False)}

    def on_graft(self, m: dict) -> dict:
        """Bytes sent before, from a sealed file to the new one. Our own work: it counts for the visitor."""
        number, sha256 = wire.whole(m["id"]), wire.text(m["sha256"], 64)
        start, end = wire.whole(m["start"], 0, 2**62), wire.whole(m["end"], 0, 2**62)
        done = self.careful("graft", lambda: self.raw.graft(number, sha256, start, end), False)
        self.own = time.thread_time()
        return {"ok": done}

    def on_finish(self, m: dict) -> dict:
        number = wire.whole(m["id"])
        return {"prints": self.careful("finish", lambda: self.raw.finish(number), None)}

    def on_drop(self, m: dict) -> None:
        number = wire.whole(m["id"])
        self.careful("drop", lambda: self.raw.drop(number), None)

    def on_private(self, m: dict) -> None:
        self.vfs.private = True
        self.careful("private", self.shell.private, None)


class Aside:
    """Text of an answer that goes back to the worker, for a pipe or a file."""

    def __init__(self, shown: list[list[str]], name: str):
        self.shown, self.name = shown, name

    def write(self, text: str) -> None:
        if sum(len(t) for _name, t in self.shown) < 1024 * 1024:
            self.shown.append([self.name, text[: 1024 * 1024]])
