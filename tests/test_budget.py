"""One line typed by a visitor has a budget: time, memory, output. Found by an audit on 26 December 2026.

Sizes are modest on purpose: enough to go past the limits, not enough to disturb the computer.
"""

import fnmatch
import random
import time
import tracemalloc

import pytest
from test_ssh import Terminal, login, start  # noqa: F401 - fixture

from ssh_ai_honeypot.config import Settings
from ssh_ai_honeypot.persona import Persona
from ssh_ai_honeypot.shell import IO, Shell

A = "a=xxxxxxxxxxxxxxxx;" + "a=$a$a;" * 9  # 8 KB
MB = 1024 * 1024


class Sink:
    size = 0

    def write(self, text):
        self.size += len(text)


@pytest.fixture
def shell():
    persona, defects = Persona(Settings()), []
    made = Shell(persona, persona.new_vfs("root"), "root", sleep=lambda s: None, external=lambda sh, r: 0, defect=lambda where, exc: defects.append((where, exc)))  # fmt: skip
    yield made
    assert not defects


def run(shell, line):
    sink = Sink()
    return shell.run_line(line, IO("", sink, sink, tty_in=False)), sink.size


GROWS = {
    "replace": A + "b=${a//x/$a}",
    "default values": A + 'echo "' + "${z:-$a}" * 3000 + '"',
    "here-document": A + "cat <<E\n" + "$a" * 5000 + "\nE",
    "arithmetic": A + "echo $((" + "a+" * 5000 + "a))",
    "printf width": "printf '" + "%9999d" * 4000 + "'",
    "printf rounds": "printf '" + "x" * 60000 + "%s' " + "a " * 1500,
    "sed whole match": A + "echo $a | sed 's/.*/" + "&" * 9000 + "/'",
    "sed everywhere": A + 'echo $a | sed "s/x/$a/g"',
    "awk fields": A + "echo $a | awk '{print " + "$1," * 600 + "$1}'",
    "repeated words": A + "echo " + "$a " * 5000,
    "all arguments": "bash -c 'echo \"" + "$*" * 4000 + "\"' " + "b " * 9000,
    "tr sets": "tr '" + "\\001-\\377" * 5000 + "' b < /etc/passwd",
    "xargs of xargs": "seq 2000 | " + "xargs " * 300 + "echo",
    "nested output": A + "b=$(" + "echo $a;" * 3000 + ")",
}


@pytest.mark.parametrize("line", GROWS.values(), ids=GROWS.keys())
def test_sizes_are_bounded_before_the_text_is_built(shell, line):
    tracemalloc.start()
    try:
        _status, shown = run(shell, line)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 32 * MB, f"{peak // MB} MB"
    assert shown < 5 * MB


TAKES = {
    "long word": A + 'echo "' + "$a" * 1000 + '"',
    "many files": A + "echo $a > /tmp/f; tr x '\\n' < /tmp/f > /tmp/g; grep zz " + "/tmp/g " * 900,
    "head of programs": "head -c5 " + "/usr/bin/bash " * 60,
    "cut lists": A
    + "echo $a$a$a$a > /tmp/f; cut -c"
    + ",".join(f"{i}-{i}" for i in range(1, 16))
    + " /tmp/f" * 60,  # fmt: skip
    "tr delete": A + "echo $a$a$a$a > /tmp/f; tr -d '" + "a-w" * 160 + "' < /tmp/f",
    "awk blanks": "echo a | awk '{print" + " " * 40000 + "x}'",
    "defaults": A + "echo " + "${z:-$a}" * 3000,
    "wildcards": "echo " + "/*/*/../../" * 60,
    "find tests": "find / " + "-name '*a*b*c*d' " * 2000,
    "du": "du -s " + "/ " * 1500,
    "cut from the left": A + "for i in {1..200}; do b=${a#" + "*x" * 200 + "y}; done",
}


@pytest.mark.parametrize("line", TAKES.values(), ids=TAKES.keys())
def test_time_is_bounded(shell, line):
    began = time.process_time()
    run(shell, line)
    assert time.process_time() - began < 3


def test_a_command_that_nobody_thought_of_is_contained(shell, monkeypatch):
    """The last line of defence: whatever goes through the machine of the visitor ends."""
    from ssh_ai_honeypot.shell.commands import COMMANDS

    def forgotten(sh, argv, io):
        while True:
            sh.vfs.get("/etc/passwd")

    monkeypatch.setitem(COMMANDS, "arch", forgotten)
    began = time.process_time()
    status, _ = run(shell, "arch; arch; for i in 1 2 3; do arch; done; bash -c arch")
    assert status == 254 and time.process_time() - began < 4
    assert run(shell, "echo ok") == (0, 3)  # the next line has a budget of its own


def test_ordinary_lines_keep_their_results(shell):
    def out(line):
        parts = []
        sink = type("S", (), {"write": lambda self, t: parts.append(t)})()
        shell.run_line(line, IO("", sink, sink, tty_in=False))
        return "".join(parts)

    assert out("a=foo.tar.gz; echo ${a#*.} ${a##*.} ${a%.*} ${a%%.*} ${a//o/0} ${a/o/00}") == "tar.gz gz foo.tar foo f00.tar.gz f00o.tar.gz\n"  # fmt: skip
    assert out("a='x[1]y'; echo ${a#x[[]} ${a%?} ${a#[a-z]} ${a#[!a-z]}") == "1]y x[1] [1]y x[1]y\n"
    assert (
        out("printf '%5s|%-5s|%05d|%.2f|%x\\n' ab cd 42 3.14159 255")
        == "   ab|cd   |00042|3.14|ff\n"
    )
    assert out("echo abcabc | sed 's/b\\(c\\)/[&\\1]/g'") == "a[bcc]a[bcc]\n"
    assert out("echo 'a:b c' | sed -E 's/(\\w):(\\w)/\\2:\\1/'") == "b:a c\n"
    assert out("echo hello | tr a-y b-z; echo aabbcc | tr -s a-c; echo a1b2 | tr -cd 0-9; echo") == "ifmmp\nabc\n12\n"  # fmt: skip
    assert out("echo 'a b c d' | cut -d' ' -f2-3; echo abcdef | cut -c1,3-4; echo abcdef | cut -c4-") == "b c\nacd\ndef\n"  # fmt: skip
    assert out("printf 'a b\\nc d\\n' | awk '{print $2, NR, \"x\"}'") == "b 1 x\nd 2 x\n"
    assert out("head -c4 /etc/hostname; echo; tail -c3 /etc/hostname") == "web0\nb01\n"[:5] + "01\n"  # fmt: skip
    assert out("echo $((2**10 + 0x10 - 010)) $((3 > 2 && 1))") == "1032 1\n"
    assert out("for i in {1..3} {a,b}; do printf $i; done; echo") == "123ab\n"
    assert len(out("seq 5000 | base64 | base64 -d | tail -1")) == 5


def test_wildcards_match_as_before():
    from ssh_ai_honeypot.shell.globs import cut, matches, select

    rng = random.Random(4)
    for _ in range(1500):
        pattern = "".join(rng.choice(["a", "b", "*", "?", "[ab]", "[!a]", ".", "-", "(", "+"]) for _ in range(rng.randint(0, 6)))  # fmt: skip
        text = "".join(rng.choice("abc.-(+") for _ in range(rng.randint(0, 8)))
        assert matches(text, pattern) == fnmatch.fnmatchcase(text, pattern), (text, pattern)
        names = [text, "a", text + "b", "", "ab.c"]
        assert select(names, pattern) == [n for n in names if fnmatch.fnmatchcase(n, pattern)]
        sizes = [n for n in range(len(text) + 1) if fnmatch.fnmatchcase(text[:n], pattern)]
        assert cut(text, pattern, "#") == (text[min(sizes) :] if sizes else text)
        assert cut(text, pattern, "##") == (text[max(sizes) :] if sizes else text)
        sizes = [n for n in range(len(text) + 1) if fnmatch.fnmatchcase(text[n:], pattern)]
        assert cut(text, pattern, "%") == (text[: max(sizes)] if sizes else text), (text, pattern)
        assert cut(text, pattern, "%%") == (text[: min(sizes)] if sizes else text)


def test_patterns_do_not_pile_up_in_memory(shell):
    """`fnmatch` keeps 32768 patterns for the life of the process: a visitor chooses them."""
    from pathlib import Path

    from ssh_ai_honeypot.shell import globs

    for i in range(300):
        run(shell, f"echo ${{HOME#*{i}x}}")
    assert globs.compiled.cache_info().maxsize <= 128
    for path in Path(globs.__file__).parent.glob("*.py"):
        assert "import fnmatch" not in path.read_text("utf-8"), path.name


def test_a_repeated_column_does_not_multiply_the_database(shell):
    from ssh_ai_honeypot.shell.database import LostConnection, Session, as_table

    rows = [["x" * 500] for _ in range(400)]
    session = Session({"d": {"tables": {"t": {"columns": ["c"], "rows": rows}}}}, "u", "h", "c", "d")  # fmt: skip
    with pytest.raises(LostConnection):
        session.run("select " + "c," * 300 + "c from t")
    assert len(as_table(*session.run("select c, c from t"))) < MB


# --- between visitors


def test_the_time_of_one_address_is_shared_fairly():
    from ssh_ai_honeypot.limits import CpuShare

    now = [1000.0]
    share = CpuShare(burst=6, rate=0.15, clock=lambda: now[0])
    assert share.spend("a", 5) == 0
    assert share.spend("a", 4) == pytest.approx(3 / 0.15)  # 3 seconds too many
    assert share.spend("b", 1) == 0
    now[0] += 3600
    assert share.spend("a", 1) == 0


def test_history_is_bounded(shell):
    from ssh_ai_honeypot.server import remember

    for i in range(3000):
        remember(shell.history, f"{i} " + "x" * 60000)
    assert len(shell.history) <= 1000 and sum(map(len, shell.history)) < MB
    assert shell.history[-1].startswith("2999 ")


def test_two_connections_do_not_share_a_meter(shell):
    """Same visitor, same files, two threads: each one is counted on its own clock."""
    import threading

    other = Shell(shell.persona, shell.vfs, "root", sleep=lambda s: None)
    took = []

    def busy():
        began = time.thread_time()
        run(other, "echo " + "/*/*/../../" * 60)
        took.append(time.thread_time() - began)

    thread = threading.Thread(target=busy)
    thread.start()
    while thread.is_alive():
        assert run(shell, "cat /etc/hostname")[0] == 0
        time.sleep(0.005)
    assert took[0] < 3


def test_keys_that_make_much_work_are_counted(start):  # noqa: F811
    """Tab looks through the programs, Ctrl-A and Ctrl-E move over the line: a few bytes, much work."""
    server = start()
    spent = []
    real = server.share.spend
    server.share.spend = lambda unit, seconds: spent.append(seconds) or real(unit, seconds)
    t = Terminal(login(server))
    t.channel.sendall("\t" * 1500 + "\x15" + "a" * 4000 + "\x01\x05" * 1500 + "\x15echo done\r")
    t.channel.settimeout(60)
    assert "done" in t.until("# ")
    assert sum(spent) > 0.2 and max(spent) < 2
    t.channel.close()


def test_a_heavy_visitor_waits_and_the_others_do_not(start):  # noqa: F811
    server = start()
    server.share.burst, server.share.rate = 0.3, 0.2
    t = Terminal(login(server))
    t.channel.settimeout(60)
    began = time.time()
    t("echo " + "/*/*/../../" * 40 + "\r")
    assert time.time() - began > 1.5
    assert server.share.spend("another", 0.1) == 0
    t.channel.close()


def test_lines_at_the_same_time_are_limited(start, monkeypatch):  # noqa: F811
    from ssh_ai_honeypot import server as module

    monkeypatch.setattr(module, "MAX_LINES", 2)
    server = start()
    client = login(server)
    channels = [client.get_transport().open_session() for _ in range(4)]
    most = []
    real = server.lines.enter
    server.lines.enter = lambda unit: real(unit) and (most.append(server.lines.count[unit]) or True)
    for channel in channels:
        channel.settimeout(20)
        channel.exec_command("sleep 0.2; echo ok")
    assert [c.recv(100) for c in channels] == [b"ok\n"] * 4
    assert max(most) <= 2
    client.close()


RUNAWAY = {
    "sed backslashes": "sed 's/" + "\\" * 60 + "!'",
    "awk backslashes": "awk '/" + "\\" * 60 + "!'",
    "bash flags": "bash -" + "c" * 60000 + "! x",
    "nc flags": "nc -" + "v" * 60000 + "! 10.0.0.1 80",
    "address": "ping " + ":" * 60000 + "!",
    "curl address": "curl " + "a:" * 30000 + "!",
    "awk strings": "awk '{print \"" + "\\" * 1500 + "}'",
    "sed numbers": "sed -n '" + "1" * 1900 + "'",
    "wget option": "wget -" + "q" * 60000 + "O",
}


@pytest.mark.parametrize("line", RUNAWAY.values(), ids=RUNAWAY.keys())
def test_no_expression_runs_away(line):
    """In a process of its own: a runaway expression cannot be interrupted from inside."""
    import subprocess
    import sys

    code = (
        "import sys, time\n"
        "from ssh_ai_honeypot.config import Settings\nfrom ssh_ai_honeypot.persona import Persona\n"
        "from ssh_ai_honeypot.shell import IO, Buffer, Shell\n"
        "p = Persona(Settings())\nsh = Shell(p, p.new_vfs('root'), 'root', sleep=lambda s: None, external=lambda s, r: 0)\n"
        "t = time.process_time()\nsh.run_line(sys.stdin.read(), IO('', Buffer(), Buffer()))\nprint(time.process_time() - t)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], input=line, capture_output=True, text=True, timeout=20)  # fmt: skip
    assert done.returncode == 0, done.stderr[-300:]
    assert float(done.stdout) < 1


def test_break_outside_a_loop(shell):
    """It used to close the connection."""
    for line in ("break", "continue 2", "echo a | break", "eval continue", "bash -c break", "(break)", "while break; do echo a; done"):  # fmt: skip
        assert run(shell, line)[0] == 0, line
    assert run(shell, "for i in 1 2 3; do echo $i; if [ $i = 2 ]; then break; fi; done") == (0, 4)
    assert run(shell, "for i in 1 2; do bash -c break 2> /dev/null; echo $i; done") == (0, 4)
    assert run(shell, "for i in 1 2; do for j in 1 2; do continue; done; echo $i; done") == (0, 4)


def test_tab_on_a_hostile_line_is_cheap(shell):
    from ssh_ai_honeypot.server import complete

    began = time.process_time()
    for text in ("; " * 4000, "a" * 8000, "ls /" + "a/" * 4000, "|" * 8000 + "un", " " * 8000):
        complete(shell, text)
    assert time.process_time() - began < 0.5
    assert complete(shell, "true; unam") == "e " and complete(shell, "cat /etc/hostn") == "ame "
    assert complete(shell, "ls unam") == ""
