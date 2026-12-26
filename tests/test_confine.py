"""The process of a visitor asks the system for what it must never get. Each request must be refused.

These processes are ours, made for the test. On Linux only: elsewhere there is no such filter.
"""

import errno
import json
import os
import platform
import re
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from ssh_ai_honeypot import seccomp
from ssh_ai_honeypot.config import ConfigError, Settings

linux = pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
HEADERS = {"x86_64": ("/usr/include/x86_64-linux-gnu/asm/unistd_64.h",), "aarch64": ("/usr/include/asm-generic/unistd.h", "/usr/include/aarch64-linux-gnu/asm/unistd_64.h")}  # fmt: skip
ROOT = Path(__file__).parent.parent
PROBES = (335, 336)  # uretprobe, uprobe

INSIDE = """
import ctypes, errno, json, mmap, os, signal, socket, subprocess, sys, threading, time
sys.path[:0] = [{root!r}]
from ssh_ai_honeypot import confine, seccomp
{before}
os.environ["LEFT"] = "behind"
libc = ctypes.CDLL(None, use_errno=True)
limits = confine.enter(256 * 1024 * 1024)
out = {{"limits": limits, "env": dict(os.environ)}}
def ask(*words):
    ctypes.set_errno(0)
    done = libc.syscall(*[ctypes.c_long(w) if isinstance(w, int) else w for w in words])
    return [done, ctypes.get_errno()]
def attempt(act):
    try: act()
    except OSError as exc: return exc.errno
    except Exception as exc: return type(exc).__name__
    return "done"
{act}
os.write(1, json.dumps(out).encode())
os._exit(0)
"""


def confined(act: str, before: str = "", code: int = 0) -> dict:
    """What a process sees of the system once it is confined as a worker is."""
    done = subprocess.run([sys.executable, "-c", INSIDE.format(root=str(ROOT), act=act, before=before)], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)  # fmt: skip
    assert done.returncode in (0, code), (done.returncode, done.stderr.decode()[-1500:])
    return json.loads(done.stdout or "{}")


# --- each forbidden request, by its ordinary name


@linux
def test_what_a_program_would_try_is_refused(tmp_path):
    """Files, network, processes, signals, memory of others: the ways out, through Python itself."""
    target = tmp_path / "made"
    out = confined(f"""
me, father = os.getpid(), os.getppid()
out["tries"] = {{
    "read a file": attempt(lambda: open("/etc/passwd").close()),
    "write a file": attempt(lambda: open({str(target)!r}, "w").close()),
    "open once an output is closed": attempt(lambda: (os.close(2), os.open("/etc/passwd", os.O_RDONLY))),
    "make a folder": attempt(lambda: os.mkdir({str(tmp_path / "folder")!r})),
    "look at a file": attempt(lambda: os.stat("/etc/passwd")),
    "list a folder": attempt(lambda: os.listdir("/")),
    "remove a file": attempt(lambda: os.unlink({str(tmp_path / "x")!r})),
    "memory as a file": attempt(lambda: os.memfd_create("x")),
    "socket": attempt(lambda: socket.socket()),
    "local socket": attempt(lambda: socket.socket(socket.AF_UNIX)),
    "pair of sockets": attempt(lambda: socket.socketpair()),
    "pipe": attempt(lambda: os.pipe()),
    "copy of an output": attempt(lambda: os.dup(1)),
    "another process": attempt(lambda: os.fork()),
    "a program": attempt(lambda: os.execv(sys.executable, [sys.executable, "-c", ""])),
    "signal to its server": attempt(lambda: os.kill(father, 0)),
    "signal to itself": attempt(lambda: os.kill(me, signal.SIGTERM)),
    "limits of its server": attempt(lambda: __import__("resource").prlimit(father, 7)),
    "priority": attempt(lambda: os.setpriority(os.PRIO_PROCESS, father, 19)),
    "another root": attempt(lambda: os.chroot("/")),
    "another identity": attempt(lambda: os.setuid(1)),
    "runnable memory": attempt(lambda: mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)),
}}
""")
    tries = out["tries"]
    wrong = {k: v for k, v in tries.items() if v not in (errno.EPERM, "PermissionError")}
    assert not wrong and not target.exists()
    assert out["env"] == {} and {"memory", "cpu", "system calls"} <= set(out["limits"])


@linux
def test_every_call_that_is_not_on_the_list_is_refused():
    """All the numbers there are, and those that will come. With empty arguments: nothing could happen anyway."""
    mine = set(seccomp.CALLS[platform.machine()].values())
    if platform.machine() == "x86_64":
        mine |= set(PROBES)
    out = confined(f"""
mine = set({sorted(mine)!r})
out["wrong"] = [n for n in range(0, 700) if n not in mine and ask(n, 0, 0, 0, 0, 0, 0) != [-1, errno.EPERM]]
out["third set"] = ask(0x40000000 | 39)
""")
    assert out["wrong"] == []
    if platform.machine() == "x86_64":
        assert out["third set"] == [-1, errno.EPERM]


@linux
@pytest.mark.skipif(platform.machine() != "x86_64", reason="x86-64 only")
@pytest.mark.parametrize("number", PROBES)
def test_the_two_calls_that_no_filter_sees_give_nothing(number):
    """Recent kernels let the return path of their own probes through, before any filter. Called by

    a program, one ends it and the other answers with an error."""
    out = confined(f"out['answer'] = ask({number}, 0, 0, 0, 0, 0, 0)", code=-4)  # SIGILL
    answer, why = out.get("answer", (-1, errno.EPERM))
    assert answer == -1 and why in (errno.EPERM, errno.ENOSYS, errno.EPROTO, errno.ENXIO)


@linux
def test_calls_on_the_list_have_conditions():
    n = seccomp.CALLS[platform.machine()]
    out = confined(
        f"""
import resource
out["tries"] = {{
    "read elsewhere": ask({n["read"]}, spare, None, 0),
    "write elsewhere": ask({n["write"]}, spare, b"x", 1),
    "memory of a file": ask({n["mmap"]}, 0, 4096, 1, 2, 0, 0),
    "runnable": ask({n["mprotect"]}, address & ~4095, 4096, 7),
    "limits of another": ask({n["prlimit64"]}, os.getppid(), 7, None, None),
}}
out["still works"] = [ask({n["mprotect"]}, address & ~4095, 4096, 3)[0], len(os.urandom(8)), time.time() > 0]
""",
        before="room = mmap.mmap(-1, 8192); address = ctypes.addressof(ctypes.c_char.from_buffer(room)); spare = os.dup(1)",
    )
    assert {k: v[1] for k, v in out["tries"].items()} == dict.fromkeys(out["tries"], errno.EPERM)
    assert out["still works"] == [0, 8, True]


@linux
def test_nothing_is_inherited(tmp_path):
    """A descriptor that somebody forgot to close, and the rights to gain rights."""
    out = confined(
        """
out["spare"] = attempt(lambda: os.read(spare, 1))
""",
        before="spare = os.open('/etc/passwd', os.O_RDONLY)",
    )
    assert out["spare"] in (errno.EPERM, errno.EBADF)


# --- the real worker, and the server that refuses to do without


@linux
def test_the_kernel_says_that_every_worker_is_confined(tmp_path):
    from ssh_ai_honeypot.confine import status_of
    from ssh_ai_honeypot.persona import Persona
    from ssh_ai_honeypot.workers import Workers

    pool = Workers(Settings(), Persona(Settings()))
    pool.start()
    try:
        for _ in range(3):
            pool.grow()
        assert len(pool.workers) >= 4
        for worker in pool.workers:
            assert worker.ready.wait(20) and not worker.over.is_set(), worker.fate
            status = status_of(worker.process.pid)
            assert (status["Seccomp"], status["NoNewPrivs"]) == ("2", "1")
            assert "system calls" in worker.limits
            with pytest.raises(PermissionError):  # not readable by others of the same account
                if os.geteuid() == 0:
                    raise PermissionError
                Path(f"/proc/{worker.process.pid}/environ").read_bytes()
    finally:
        pool.close()


@linux
@pytest.mark.parametrize("missing", ["install", "give_up_privileges"])
def test_no_worker_without_its_filter(missing, monkeypatch):
    """The first one, and the next ones: what they claim is not enough."""
    from ssh_ai_honeypot import workers
    from ssh_ai_honeypot.persona import Persona

    start = workers.START
    pool = workers.Workers(Settings(), Persona(Settings()))
    pool.start()
    hole = f"from ssh_ai_honeypot import seccomp; seccomp.{missing} = lambda: None; main()"
    monkeypatch.setattr(workers, "START", start.replace("main()", hole))
    try:
        late = pool.grow()
        assert late.ready.wait(20) and late.over.wait(5) and late.fate.startswith("not confined")
    finally:
        pool.close()
    with pytest.raises(ConfigError, match="not confined"):
        workers.Workers(Settings(), Persona(Settings())).start()


def outer(code: str) -> subprocess.CompletedProcess:
    """Run `code` under a filter that lets everything through, as a container puts on all it holds."""
    around = """
import ctypes, struct, sys
from ssh_ai_honeypot import seccomp, workers
from ssh_ai_honeypot.confine import status_of
from ssh_ai_honeypot.config import Settings
from ssh_ai_honeypot.persona import Persona
seccomp.give_up_privileges()
lines = ctypes.create_string_buffer(seccomp.step(seccomp.RETURN, seccomp.ALLOW), 8)
header = struct.pack("@HP", 1, ctypes.addressof(lines))
import platform
assert seccomp.libc().syscall(seccomp.SECCOMP[platform.machine()], 1, 0, header) == 0
assert status_of("self")["Seccomp"] == "2"
"""
    return subprocess.run([sys.executable, "-c", around + code], capture_output=True, text=True, cwd=ROOT, timeout=60)  # fmt: skip


@linux
def test_the_filter_of_the_place_is_not_the_one_of_the_worker():
    """In a container every process shows `Seccomp: 2`, filtered by us or not."""
    start = """
pool = workers.Workers(Settings(), Persona(Settings()))
try: print("started", pool.start()); pool.close()
except Exception as exc: print("refused", exc)
"""
    assert outer(start).stdout.startswith("started")
    hole = "workers.START = workers.START.replace('main()', 'from ssh_ai_honeypot import seccomp; seccomp.install = lambda: None; main()')"  # fmt: skip
    done = outer(hole + start)
    assert done.stdout.startswith("refused") and "no system call filter of its own" in done.stdout, done  # fmt: skip


def test_how_a_worker_is_compared_with_its_server():
    from ssh_ai_honeypot.confine import unfiltered

    good, bare = {"Seccomp": "2", "NoNewPrivs": "1"}, {"Seccomp": "0", "NoNewPrivs": "0"}
    counted = good | {"Seccomp_filters": "2"}
    assert unfiltered(counted, good | {"Seccomp_filters": "1"}) == ""
    assert unfiltered(counted, bare | {"Seccomp_filters": "0"}) == ""
    assert "of its own" in unfiltered(counted, good | {"Seccomp_filters": "2"})
    # An old kernel that does not count: believed only where nothing else could have filtered.
    assert unfiltered(good, bare) == "" and "cannot be told" in unfiltered(good, good)
    assert unfiltered(bare, bare) and unfiltered(good | {"NoNewPrivs": "0"}, bare)


# --- Landlock, the second lock


def landlock() -> int:
    import ctypes

    return ctypes.CDLL(None).syscall(seccomp.LANDLOCK[0], None, ctypes.c_size_t(0), 1)


@linux
@pytest.mark.skipif(sys.platform == "linux" and landlock() < 1, reason="no Landlock here")
def test_landlock_is_on_where_the_kernel_has_it():
    assert "landlock" in confined("")["limits"]


@linux
@pytest.mark.skipif(sys.platform == "linux" and landlock() < 1, reason="no Landlock here")
def test_landlock_alone_keeps_the_files_away(tmp_path):
    """Without the other two locks: the call filter, and the limit of open files."""
    before = "import resource; seccomp.install = lambda: None; real = resource.setrlimit; resource.setrlimit = lambda what, v: None if what == resource.RLIMIT_NOFILE else real(what, v)"  # fmt: skip
    listener = "import socket as s; door = s.create_server(('127.0.0.1', 0)); port = door.getsockname()[1]"  # fmt: skip
    out = confined(
        f"""
out["tries"] = [attempt(lambda: open("/etc/passwd").close()), attempt(lambda: os.listdir("/")), attempt(lambda: open({str(tmp_path / "x")!r}, "w").close())]
out["port"] = attempt(lambda: socket.create_connection(("127.0.0.1", port), 2).close())
""",
        before=before + "\n" + listener,
    )
    assert out["tries"] == [errno.EACCES] * 3
    assert out["port"] == errno.EACCES or landlock() < 4  # ports came later


@linux
def test_an_unknown_machine_has_no_worker(monkeypatch):
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    with pytest.raises(OSError, match="no system call filter"):
        seccomp.install()


# --- the numbers


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_the_numbers_are_those_of_the_kernel(machine):
    text = "".join(Path(p).read_text() for p in HEADERS[machine] if Path(p).exists())
    known = {name: int(number) for name, number in re.findall(r"#define __NR(?:3264)?_(\w+)\s+(\d+)\b", text)}  # fmt: skip
    if not known:
        pytest.skip("no kernel headers here")
    mine = seccomp.CALLS[machine]
    assert {k: known.get(k) for k in mine} == mine


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_the_filter_is_well_formed(machine):
    """Every jump lands inside, the last step refuses, and no allowed name opens, starts or sends."""
    code = seccomp.program(machine)
    steps = [struct.unpack("=HBBI", code[i : i + 8]) for i in range(0, len(code), 8)]
    assert len(steps) < 4096 and steps[-1] == (seccomp.RETURN, 0, 0, seccomp.REFUSE)
    for at, (kind, yes, no, _value) in enumerate(steps):
        if kind != seccomp.RETURN and kind != seccomp.LOAD:
            assert at + 1 + max(yes, no) < len(steps)
    assert not {n for n in seccomp.CALLS[machine] if re.search(r"open|exec|clone|fork|socket|kill|trace|process_vm|mount|bpf|uring|dup|link|stat|ioctl|fcntl", n)}  # fmt: skip
    assert set(seccomp.CALLS["x86_64"]) == set(seccomp.CALLS["aarch64"])


# --- the server itself


@linux
def test_the_server_gives_up_what_it_does_not_need():
    code = """
import json, os, sys
from ssh_ai_honeypot.confine import harden, status_of
import resource, ctypes
harden()
s = status_of("self")
print(json.dumps([s["NoNewPrivs"], ctypes.CDLL(None).prctl(3, 0, 0, 0, 0), resource.getrlimit(resource.RLIMIT_CORE)]))
"""
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT)
    assert json.loads(done.stdout) == ["1", 0, [0, 0]], done.stderr


@linux
@pytest.mark.skipif(sys.platform == "linux" and os.geteuid() != 0, reason="only root can check it")
def test_root_has_to_be_asked_for(tmp_path):
    env = {**os.environ, "HONEY_DB_PATH": str(tmp_path / "x.db"), "HONEY_HOSTKEY_DIR": str(tmp_path / "k"), "HONEY_QUARANTINE_DIR": str(tmp_path / "q"), "HONEY_PORT": "0"}  # fmt: skip
    done = subprocess.run([sys.executable, "-m", "ssh_ai_honeypot", "serve"], capture_output=True, text=True, cwd=ROOT, env=env, timeout=30)  # fmt: skip
    assert done.returncode == 2 and "refusing to run as root" in done.stderr
    assert not (tmp_path / "x.db").exists()


def test_windows_says_that_it_is_for_a_trial(monkeypatch):
    from ssh_ai_honeypot import confine

    monkeypatch.setattr(confine.sys, "platform", "win32")
    assert "trial" in confine.harden()[0]
