"""Lines of visitors run in processes of their own, which the server can lose.

A real server in another process, watched from outside (watch.py): what one visitor costs, and what a
second one notices meanwhile. Sizes are modest: a defect shows without disturbing the computer.
"""

import time

import pytest
from watch import MB, Second, Watched, fairly, run

WIDE = "a=xxxxxxxxxxxxxxxx;" + "a=$a$a;" * 11  # 32 KB
CLOSED = b"Resource temporarily unavailable"


@pytest.fixture
def watched(tmp_path):
    servers = []

    def make(**options):
        servers.append(Watched(tmp_path, **options))
        return servers[-1]

    yield make
    for server in servers:
        server.close()
        assert not server.killed or server.judged, server.killed
        assert not server.left, "a worker outlived its server"


HEAVY = {
    "xargs builds": "a=xxxxxxxxxxxxxxxx;" + "a=$a$a;" * 10 + "echo $a | xargs -Ix echo $a",
    "wget option": WIDE.replace("x", "O") + 'wget "-$a$a "',
    "nc address": "nc 'a" + ":" * 64000 + "\nx'",
    "grep pieces": "a=$(printf '%04000d' 0 | tr 0 x); for i in 1 2 3 4 5 6; do echo $a; done | grep -oE '(x{0,30}){0,30}y|x'",
    "sudo in sudo": WIDE.replace("x;", "\U0001f600;", 1) + "sudo " * 400 + "echo $a$a$a > /dev/null",
}  # fmt: skip


@pytest.mark.parametrize("line", HEAVY.values(), ids=HEAVY.keys())
def test_a_costly_line_is_felt_by_nobody_else(watched, line):
    def measure() -> str:
        server = watched()
        second, first = Second(server), server.visitor()
        run(first, "true")
        server.settle()
        began = time.time()
        run(first, line)
        took, seen = time.time() - began, len(second.took)
        limit = time.time() + 30
        while len(second.took) < seen + 2 and time.time() < limit:
            time.sleep(0.02)
        second.close()
        assert not second.wrong
        assert server.peak - server.rest < 100 * MB, f"{(server.peak - server.rest) // MB} MB"
        assert run(first, "echo still here")[1] == b"still here\n"
        first.close()
        if max(second.took) >= 1:
            return f"the second visitor waited {max(second.took):.1f} s"
        return (
            f"the line took {took:.0f} s" if took >= 60 else ""
        )  # the promise is 3 s of processor

    fairly(measure)


def test_names_of_variables_count(watched):
    server = watched()
    first = server.visitor()
    channel = first.invoke_shell()
    channel.settimeout(60)
    before = server.usage()[server.server]
    channel.sendall(WIDE + "\r")
    for i in range(30):
        channel.sendall(f'for i in {{1..38}}; do export "A$a$a${{a}}_{i}_$i=1"; done\r')
    channel.sendall("echo fin$((1+1))\r")
    text = b""
    while b"\nfin2\r\n" not in text[-300:]:
        text += channel.recv(65536)
    time.sleep(0.3)
    kept = server.usage()[server.server] - before
    assert kept < 15 * MB, f"{kept // MB} MB"
    first.close()


def test_ordinary_commands_on_every_program(watched):
    """They used to answer `fork: retry`, which no real machine does."""
    server = watched()
    first = server.visitor()
    count = int(run(first, "ls /usr/bin | wc -l")[1])
    status, out, err = run(first, "md5sum /usr/bin/*")
    assert (status, err) == (0, b"") and len(out.splitlines()) == count
    assert len({row.split()[0] for row in out.splitlines()}) == count
    size = run(first, "ls -l /usr/bin | awk '{print $5}'")[1]
    assert run(first, "cat /usr/bin/* | wc -c") == (0, b"%d\n" % sum(map(int, size.split())), b"")
    status, out, err = run(first, "grep -c a /usr/bin/*")
    assert (status, err) == (0, b"") and len(out.splitlines()) == count
    assert all(int(row.rsplit(b":", 1)[1]) > 0 for row in out.splitlines())
    one = run(first, "md5sum /usr/bin/ls")[1].split()[0]
    assert run(first, "cat /usr/bin/ls | md5sum")[1].split()[0] == one
    first.close()


# --- the same shell, here and elsewhere

LINES = [
    "echo a; echo b >&2; false", "cd /etc; pwd; ls | head -3", "x=5; y=$((x*2)); echo $y", "echo $x $y; export Z='é \"q\"'", "env | grep Z",
    "printf '\\x00\\xff\\xc3' > /tmp/b; wc -c /tmp/b; base64 /tmp/b", "cat /tmp/b", "rm /tmp/b; ls /tmp/b", "mkdir -p /tmp/d/e; cp -r /etc/ssh /tmp/d; find /tmp/d", "chmod 600 /tmp/d; stat -c x /tmp/d",
    "sudo -i", "whoami; pwd", "exit", "set -- a b c; echo $# $2", "echo $#", "for i in 1 2 3; do echo $i; done | tac", "echo 'open", "if true; then", "systemctl status nginx | head -1", "journalctl > /tmp/j; cat /tmp/j",
    "apt install nmap", "which nmap", "passwd", "read v; echo [$v]", "history | wc -l", "crontab -r; echo '* * * * * x' | crontab -; crontab -l", "nope; echo $?", "exit 3 | cat; echo $?", "(cd /; pwd); pwd", "ln -s /etc/passwd /tmp/l; head -1 /tmp/l",
    "echo ${x:?}", "wget http://a.example/x.sh -O /tmp/x.sh; ls /tmp/x.sh", "md5sum /usr/bin/ls /etc/hostname", "echo \U0001f600 \udcff | cat", "unset x; echo [$x]", "su deploy", "whoami", "exit 7",
]  # fmt: skip


class Both:
    """The same session in this process and in a worker."""

    def __init__(self, pool=None):
        from ssh_ai_honeypot.config import Settings
        from ssh_ai_honeypot.persona import Persona
        from ssh_ai_honeypot.shell import Shell

        self.pool, self.out = pool, []
        self.persona = Persona(Settings(max_sleep=0.1), boot_time=1.7e9)
        self.shell = Shell(self.persona, self.persona.new_vfs("root"), "root", external=self.model, emit=lambda k, d: self.out.append((k, d)), sleep=lambda s: None, ask=lambda p: self.out.append(p) or "pw", defect=lambda *a: self.out.append(repr(a)), started=1.7e9)  # fmt: skip

    def model(self, shell, request):
        from ssh_ai_honeypot.ai.engine import Engine

        self.out.append((request.argv, request.line, request.simple, request.user, request.cwd, request.io.piped, shell.vfs.digest()))  # fmt: skip
        request.io.out.write("answer\n")
        request.io.err.write("problem\n")
        Engine.apply_install(shell, request.argv)
        return 4

    def write(self, text):
        if self.out and isinstance(self.out[-1], list):
            self.out[-1][0] += text
        else:
            self.out.append([text])

    def __call__(self, line):
        from ssh_ai_honeypot.shell import IO

        self.out, self.shell.current = [], line
        io = IO("typed\nrest\n", self, self, tty_in=not line.startswith("read"))
        try:
            end = self.pool.run("u", self.shell, line, io) if self.pool else self.shell.run_line(line, io)  # fmt: skip
        except Exception as exc:
            end = (type(exc).__name__, exc.args)
        self.shell.history.append(line)
        s = self.shell
        files = {p: n and (n.kind, n.content, n.mode, n.owner, n.origin, n.size) for p, n in s.vfs.overlay.items()}  # fmt: skip
        seen = s.vfs.seen
        return end, self.out, (s.user, s.cwd, s.env, s.stack, s.args, s.status), files, seen.files.keys(), seen.missing, seen.own, seen.folders  # fmt: skip


@pytest.fixture
def pool():
    from ssh_ai_honeypot.workers import Workers

    made = Workers(Both().persona.settings, Both().persona)
    made.start()
    yield made
    made.close()


def test_a_worker_gives_the_same_results(pool):
    here, there = Both(), Both(pool)
    for line in LINES:
        one, two = here(line), there(line)
        assert one == two, line
    assert not pool.lost


def test_a_worker_knows_no_secret(tmp_path):
    """Its command line, its environment and all that it is sent."""
    from ssh_ai_honeypot import workers
    from ssh_ai_honeypot.config import Settings
    from ssh_ai_honeypot.persona import Persona
    from ssh_ai_honeypot.world import from_settings

    keys = {"HONEY_WORLD_SEED": "seed-that-stays-here", "OPENAI_API_KEY": "sk-stays", "HONEY_PROXMOX_TOKEN_SECRET": "pve-stays", "HONEY_DB_PATH": str(tmp_path / "database-stays")}  # fmt: skip
    settings = Settings.from_env(keys)
    with pytest.MonkeyPatch.context() as patch:
        for name, value in keys.items():
            patch.setenv(name, value)
        argv, env = workers.command(1)
    persona = Persona(settings, from_settings(settings))
    pool = workers.Workers(settings, persona)
    known = repr((argv, env)) + b"".join(pool.base).decode("utf-8", "replace")
    assert "stays" not in known and set(env) <= {"SYSTEMROOT", "LD_LIBRARY_PATH", "__PYVENV_LAUNCHER__"}  # fmt: skip
    assert persona.world.lures["deploy-account"].password not in known  # planted on another machine


# --- a hole that nobody has found yet: a command without any budget, put in the worker for the test

HOLES = """
import os, re, sys, time
from ssh_ai_honeypot.shell.commands import COMMANDS
def hole(sh, argv, io):
    what = argv[1]
    if what == "memory":
        kept = []
        while True:
            try: kept.append(bytearray(1 << 20))
            except MemoryError: time.sleep(0.2); io.out.write(f"refused after {len(kept)} MB\\n"); return 3
    if what == "text": return len("x" * (1 << 30))
    if what == "expression": re.match("(a+)+$", "a" * 60 + "b")
    if what == "loop":
        while True: pass
    if what == "crash": os.abort()
    if what == "leave": os._exit(0)
    if what == "noise": os.write(1, b"\\xff" * 100); time.sleep(5)
    if what == "liar": os.write(1, (30).to_bytes(4, "big") + b'{"t":"end","status":0,"how":1}'); time.sleep(5)
    if what == "stranger": sh.emit.__self__.link.send("shutdown"); time.sleep(5)
    if what == "nested": sh.emit.__self__.link.target.write((9000).to_bytes(4, "big") + b"[" * 9000); sh.emit.__self__.link.target.flush(); time.sleep(5)
    if what == "flood":
        while True: sh.emit("url", {"url": "x" * 1000, "tool": "x"})
    if what == "silent": time.sleep(60)
    if what == "rights":
        out = []
        for name, act in {"open": lambda: open(__import__("ssh_ai_honeypot").__file__).close(), "write": lambda: open(argv[2], "w").close(), "socket": lambda: __import__("socket").socket().close(), "process": lambda: __import__("subprocess").run([sys.executable, "-c", ""], check=True), "thread": lambda: __import__("threading").Thread(target=int).start()}.items():
            try: act(); out.append(name)
            except Exception: pass
        io.out.write(" ".join(out) + "\\n")
COMMANDS["arch"] = hole
"""


@pytest.fixture
def holed(monkeypatch):
    from ssh_ai_honeypot import workers

    monkeypatch.setattr(workers, "START", workers.START.replace("main()", f"exec({HOLES!r}); main()"))  # fmt: skip
    monkeypatch.setattr(workers, "LINE_SILENCE", 1.5)
    made = workers.Workers(Both().persona.settings, Both().persona)
    made.start()
    yield made
    made.close()
    assert not any(w.process.poll() is None for w in made.workers)


@pytest.mark.parametrize("what", ["text", "expression", "loop", "crash", "leave", "noise", "liar", "stranger", "nested", "flood", "silent"])  # fmt: skip
def test_whatever_happens_the_session_goes_on(holed, what):
    visitor = Both(holed)
    visitor("cd /tmp; echo kept > f; x=5")
    began = time.time()
    end, shown, *_ = visitor(f"arch {what}")
    assert time.time() - began < 30  # an endless line ends; how soon depends on the computer
    if what != "text" or holed.lost:  # a refused allocation may only end the line
        assert end == 137 and ["Killed\n"] in shown and sum(holed.lost.values()) == 1
        assert any("worker" in s for s in shown if isinstance(s, str))  # the operator is told
    end, shown, *_ = visitor("cat f; echo $x $PWD")
    assert (end, shown) == (0, [["kept\n5 /tmp\n"]])


def test_the_system_refuses_memory(holed):
    visitor = Both(holed)
    end, shown, *_ = visitor("arch memory")
    limit = visitor.persona.settings.shell_worker_mb
    if end == 137:
        return
    assert end == 3 and int(shown[0][0].split()[2]) < limit


def test_what_a_worker_may_still_do(holed, tmp_path):
    """On Linux nothing outside its pipes. On Windows it could read files and open sockets."""
    import os

    _, shown, *_ = Both(holed)(f"arch rights '{(tmp_path / 'written').as_posix()}'")
    left = set(shown[0][0].split())
    if os.name == "nt":
        assert "process" not in left
    else:
        assert left == set()


def test_no_place_is_held_for_ever(monkeypatch):
    """Every place taken by lines that wait: a new visitor gets one all the same."""
    import threading

    from ssh_ai_honeypot import workers
    from ssh_ai_honeypot.config import Settings

    monkeypatch.setattr(workers, "RESTING", 0.3)
    pool = workers.Workers(Settings(shell_workers=3), Both().persona)
    pool.start()
    waiting, results = threading.Event(), []
    try:
        for n in range(3):
            visitor = Both(pool)
            visitor.shell.sleep = lambda s: waiting.wait(20) and None
            visitor.pool = type("P", (), {"run": staticmethod(lambda u, *a, n=n: pool.run(f"holder{n}", *a))})  # fmt: skip
            threading.Thread(target=lambda v=visitor: results.append(v("sleep 9; echo a")[0])).start()  # fmt: skip
        limit = time.time() + 10
        while sum(w.asking for w in pool.workers) < 3 and time.time() < limit:
            time.sleep(0.05)
        began = time.time()
        assert Both(pool)("echo ok")[:2] == (0, [["ok\n"]])
        assert time.time() - began < 5 and pool.lost == {}
        waiting.set()
        limit = time.time() + 10
        while len(results) < 3 and time.time() < limit:
            time.sleep(0.05)
        assert sorted(results) == [0, 0, 137] and pool.lost == {"place needed": 1}
    finally:
        waiting.set()
        pool.close()


def test_one_place_costs_one_line(monkeypatch):
    """The watchdog may be the one that starts the next worker. While it is being born, nobody else is ended."""
    import threading

    from ssh_ai_honeypot import workers
    from ssh_ai_honeypot.config import Settings

    class Slow(workers.Worker):
        def __init__(self, *args):
            time.sleep(0.5)
            super().__init__(*args)

    monkeypatch.setattr(workers, "RESTING", 0.0)
    holders = []
    pool = workers.Workers(Settings(shell_workers=3), Both().persona)
    try:
        for n in range(3):
            worker = pool.grow()
            assert worker.ready.wait(20)
            pool.take(worker, f"holder{n}", object()).asking = True
            holders.append(worker)
        assert pool.grow() is None  # never more than the setting says
        monkeypatch.setattr(workers, "Worker", Slow)
        real = pool.wait

        def wait(*args):  # as soon as somebody waits, the watchdog looks all the time
            threading.Thread(target=lambda: [pool.look() for _ in range(200)], daemon=True).start()
            return real(*args)

        monkeypatch.setattr(pool, "wait", wait)
        assert pool.lease("new", object(), lambda: None).unit == "new"
        ended = [w for w in holders if w.fate]
        assert len(ended) == 1
    finally:
        pool.close()


def test_many_addresses_at_once(watched):
    """Thirty visitors, each with a line that costs all it can. One more only wants `id`."""
    import threading

    line = "printf '%04000d' 0 > /tmp/z; for i in {1..200}; do cat /tmp/z; done | grep -oE '(0?){900}1|0' | wc -l"  # fmt: skip

    def measure() -> str:
        server = watched()
        second = Second(server)
        clients = [server.visitor(source=f"127.0.1.{n + 1}") for n in range(30)]
        server.settle()
        second.took.clear()
        ends = []
        threads = [threading.Thread(target=lambda c=c: ends.append(run(c, line)[0])) for c in clients]  # fmt: skip
        [t.start() for t in threads]
        [t.join(90) for t in threads]
        second.close()
        if server.killed:  # by the test: the watchdog of the server came too late
            server.judged = True
            return f"the server and its workers took {server.killed}"
        assert not second.wrong and set(ends) <= {0, 137, 254} and len(ends) == 30
        [c.close() for c in clients]
        if server.peak - server.rest >= 600 * MB:
            return f"{(server.peak - server.rest) // MB} MB"
        return f"the last one waited {max(second.took):.1f} s" if max(second.took) >= 3 else ""

    fairly(measure)


def test_a_slow_measure_is_only_excused_by_other_programs(monkeypatch):
    """The judge itself: a defect on a free computer fails at once, a busy one proves nothing."""
    import watch

    loads, calls = [], []

    def measure(result="4 s"):
        calls.append(1)
        return result

    monkeypatch.setattr(watch, "occupied", lambda: loads.pop(0))
    loads[:] = [0.05, 0.1]
    with pytest.raises(AssertionError, match="4 s"):
        fairly(measure)
    assert len(calls) == 1
    loads[:] = [0.05, 0.9, 0.9, 0.1, 0.1, 0.1]  # busy twice, then free: the third counts
    with pytest.raises(AssertionError):
        fairly(measure)
    loads[:] = [0.9] * 6
    with pytest.raises(pytest.skip.Exception, match="nothing is proven"):
        fairly(measure)
    loads[:] = [0.9]
    fairly(lambda: "")
    monkeypatch.undo()
    assert 0 <= watch.occupied(0.2) <= 1


NESTED = """a='a a a a a a a a a a'; b="$a $a $a $a $a $a $a $a $a $a"; c="$b $b $b $b $b $b $b $b $b $b"; locale -k $c $c $c $c $c $c $c $c $c $c $c $c"""  # fmt: skip
BOMB = "python3 -c 'a=[1];b=[1]\nfor i in range(33): a=[a,a];b=[b,b]\nprint(a==b)'"


@pytest.mark.parametrize("line", [NESTED, BOMB], ids=["many words", "a list in a list"])
def test_a_short_line_that_a_model_would_read(watched, line):
    """What a question to a model costs is paid by the server itself: 0.2 s at most, and nobody waits."""

    def measure() -> str:
        server = watched(models="fake:fast")
        second, first = Second(server), server.visitor()
        run(first, "lsof -p 1")
        began = time.time()
        run(first, line)
        took = time.time() - began
        time.sleep(0.3)
        second.close()
        assert not second.wrong
        first.close()
        slow = max(second.took)
        return f"the line took {took:.1f} s, the other waited {slow:.1f} s" if took > 6 or slow >= 1 else ""  # fmt: skip

    fairly(measure)
