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
    t("echo " + "/*/*/../../" * 40 + "\r")
    owed = server.share.spend("127.0.0.1", 0)
    assert owed > 0  # the line used more than the reserve
    server.share.spend("127.0.0.1", 0.4)  # two more seconds at this rate, whatever this machine
    began = time.time()
    t("echo ok\r")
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


# --- findings of the hostile review of 26 December 2026


def out(shell, line):
    parts = []
    sink = type("S", (), {"write": lambda self, t: parts.append(t)})()
    status = shell.run_line(line, IO("", sink, sink, tty_in=False))
    return status, "".join(parts)


@pytest.mark.parametrize("tool", ["grep -E '{0}' /tmp/f", "sed -E 's/{0}/x/' /tmp/f", "awk '/{0}/ {{print $1}}' /tmp/f", "awk -F '{0}' '{{print $1}}' /tmp/f", "sed -E 's/" + "(x)" * 12 + "/{0}/' /tmp/f"])  # fmt: skip
def test_huge_expressions_are_refused(shell, tool):
    began = time.process_time()
    run(shell, "a=$(printf '%0900d' 0); for i in 1 2 3 4; do echo $a >> /tmp/f; done")
    run(shell, tool.format("(0?){200}" * 40))
    assert time.process_time() - began < 1


def test_unread_data_is_bounded(start):  # noqa: F811
    """A client that ignores the window fills the memory of a server that does not check it."""
    server = start()
    client = login(server)
    channel = client.get_transport().open_session()
    channel.out_window_size = 1 << 30
    sent = 0
    try:
        for _ in range(160):  # 5 MB
            sent += channel.send(b"x" * 32000)
            time.sleep(0.002)
    except (OSError, EOFError):
        pass
    limit = time.time() + 5
    while client.get_transport().is_active() and time.time() < limit:
        time.sleep(0.05)
    assert not client.get_transport().is_active()


def test_oversized_packets_are_refused_before_login(start):  # noqa: F811
    import socket

    server = start()
    with socket.create_connection(("127.0.0.1", server.port), 5) as raw:
        raw.recv(200)
        raw.sendall(b"SSH-2.0-x\r\n" + (40_000_000).to_bytes(4, "big") + b"\x00" * 60000)
        raw.settimeout(5)
        data = b"x"
        try:
            while data:
                data = raw.recv(4096)
        except (ConnectionError, TimeoutError) as exc:
            assert not isinstance(exc, TimeoutError), "still waiting for 40 MB"


def test_reconnecting_does_not_escape_the_share(start):  # noqa: F811
    server = start()
    server.share.spend("127.0.0.1", server.share.burst + 0.3)  # in debt: 2 seconds at this rate
    client = login(server)
    began = time.time()
    _in, shown, _err = client.exec_command("echo ok", timeout=20)
    assert shown.read() == b"ok\n" and time.time() - began > 1.2
    client.close()


def test_large_commands_are_not_kept(start):  # noqa: F811
    server = start()
    client = login(server)
    with pytest.raises(Exception, match=r".*"):
        client.exec_command("x" * 200_000, timeout=5)
    client.close()
    client = login(server)
    client.exec_command("x" + "y" * 100_000, timeout=10)[1].read()
    state = next(iter(server.states.values()))
    assert sum(len(a) + len(b) for a, b in state.transcript) < 5000
    client.close()


def test_enter_during_cat_is_linear_and_counted(start):  # noqa: F811
    server = start()
    spent = []
    real = server.share.spend
    server.share.spend = lambda unit, seconds: spent.append(seconds) or real(unit, 0)
    t = Terminal(login(server))
    t.channel.settimeout(60)
    t.channel.sendall("cat > /dev/null\r" + "\r" * 20000 + "\x04")
    t.channel.sendall("\r" * 5000 + "echo done\r")
    text = ""
    while "\r\ndone\r\n" not in text:
        text = (text + t.channel.recv(65536).decode())[-200:]
    assert 0.2 < sum(spent) < 6
    t.channel.close()


def test_tab_in_a_deep_folder_is_cheap(shell):
    from ssh_ai_honeypot.server import complete

    run(shell, "mkdir -p /tmp" + "/d" * 400 + "; cd /tmp" + "/d" * 400 + "; for i in {1..400}; do echo > f$i; done")  # fmt: skip
    began = time.process_time()
    for _ in range(5):
        complete(shell, "ls /tmp" + "/d" * 400 + "/f")
    assert time.process_time() - began < 1.5


def test_owners_and_links_count_in_the_file_system(shell):
    from ssh_ai_honeypot.vfs import MAX_OVERLAY_BYTES

    assert out(shell, "touch /tmp/f; chown " + "x" * 5000 + " /tmp/f")[1].count("invalid user") == 1
    assert out(shell, "chown nobody:nogroup /tmp/f && chown 1000:1000 /tmp/f && chgrp mail /tmp/f")[0] == 0  # fmt: skip
    for n in range(12):
        run(shell, A + f"for i in {{1..200}}; do ln -s ${{a:0:1000}} /tmp/l{n}.$i; done")
    kept = sum(len(p) + len(n.target) + len(n.owner) for p, n in shell.vfs.overlay.items() if n)
    assert kept < MAX_OVERLAY_BYTES * 1.2 and shell.vfs.used >= kept
    assert "File name too long" in out(shell, "ln -s " + "x" * 3000 + " /tmp/long")[1]


def test_a_bad_path_does_not_close_the_session(shell):
    assert out(shell, "echo /" + "a" * 1100 + "/*")[0] == 0
    assert out(shell, "ln -s loop /tmp/loop; echo /tmp/loop/*") == (0, "/tmp/loop/*\n")
    assert out(shell, "ls < /tmp/" + "a" * 2000)[0] != 0


def test_a_quote_left_open_inside_runs_once(shell):
    for line in ("echo RUN; eval 'echo \"'", "echo RUN; echo ${zz:-$(}", "echo RUN; bash -c 'echo \"'"):  # fmt: skip
        status, text = out(shell, line)
        assert status and text.startswith("RUN\n") and "unexpected" in text, line


def test_subsystem_requests_are_capped(start):  # noqa: F811
    import paramiko

    server = start()
    client = login(server)
    channel = client.get_transport().open_session()
    for _ in range(60):
        try:
            channel.invoke_subsystem("sftp")
        except (paramiko.SSHException, OSError, EOFError):
            pass
    time.sleep(0.3)
    assert len(server.store.rows("SELECT 1 FROM events WHERE kind='subsystem'")) <= 10
    client.close()


def test_exit_in_a_pipe_or_in_the_background_stays(shell):
    assert out(shell, "exit 3 | cat; echo here") == (0, "here\n")
    assert out(shell, "echo a | exit 3; echo $?") == (0, "3\n")
    assert "here" in out(shell, "exit & echo here")[1]


def test_installing_on_a_full_disk(start, monkeypatch):  # noqa: F811
    from ssh_ai_honeypot.ai.engine import Engine

    server = start()
    vfs = server.persona.new_vfs("root")
    shell = Shell(server.persona, vfs, "root")
    monkeypatch.setattr("ssh_ai_honeypot.vfs.MAX_OVERLAY_NODES", 0)
    Engine.apply_install(shell, ["apt", "install", "nmap"])  # no exception
    assert not shell.which("nmap")


def test_what_was_seen_is_bounded_in_size(shell):
    for i in range(3000):
        shell.vfs.seen.add("missing", f"/tmp/{i}" + "x" * 900)
    assert sum(map(len, shell.vfs.seen.missing)) < MB and shell.vfs.seen.full


def test_techniques_are_cached_by_their_short_form():
    from ssh_ai_honeypot import analysis

    analysis.techniques_of("id " + "y" * 3990)
    before = analysis.techniques_of_text.cache_info()
    analysis.techniques_of("id " + "y" * 3500)  # the same once shortened
    after = analysis.techniques_of_text.cache_info()
    assert after.hits == before.hits + 1 and after.maxsize <= 20_000


def test_interrupted_su_gives_the_prompt_back(shell):
    from ssh_ai_honeypot.shell import Interrupted

    def ask(prompt):
        raise Interrupted

    shell.ask = ask
    sink = Sink()
    with pytest.raises(Interrupted):
        shell.run_line("sudo -u deploy su", IO("", sink, sink, tty_in=True))
    assert shell.user == "root"


def test_closer_to_bash(shell):
    for line, wanted in {
        "x=$(false); echo $?": "1\n", "set -- a b; echo $1 $2 $#": "a b 2\n", "echo {a..c} {1..7..3} {08..10} {3..1}": "a b c 1 4 7 08 09 10 3 2 1\n",
        "echo a b | xargs -I{} echo x{}y": "xa by\n", "printf 'a\\nb\\n' | xargs -I % echo %%": "aa\nbb\n", "echo a b c | xargs -n2 echo +": "+ a b\n+ c\n",
        "v=1; echo 2 | read v; echo $v": "1\n", "x=abcde; echo ${x:1:-1} ${x: -2}": "bcd de\n", "echo $((1?2:3)) $((0?2:3)) $((!0)) $((!5)) $((3,4)) $((1!=2))": "2 3 1 0 4 1\n",
        "x=; echo [${x-d}] [${x:-d}] [${y-d}]": "[] [d] [d]\n", "cat <<E\n`echo in`\nE": "in\n",
    }.items():  # fmt: skip
        assert out(shell, line)[1] == wanted, line


# --- second review


def test_xargs_counts_before_building(shell):
    import tracemalloc

    double = "a=xxxxxxxxxxxxxxxx; " + "a=$a$a; " * 9  # 8192 characters
    tracemalloc.start()
    assert "too long" in out(shell, double + "echo $a | xargs -Ix echo $a")[1]
    status, _ = out(shell, "for i in {1..400}; do echo $a; done | cut -c1-900 | xargs -Iy echo " + "y" * 100)  # fmt: skip
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert status == 254 and peak < 20 * MB


@pytest.mark.parametrize("tool", ["grep -oE '{0}' /tmp/f", "awk -F '{0}' '{{print $1}}' /tmp/f", "grep -E '{0}c' /tmp/f"])  # fmt: skip
def test_an_expression_that_matches_everywhere(shell, tool):
    run(shell, "a=$(printf '%01500d' 0); echo z > /tmp/f; for i in 1 2 3 4; do echo $a >> /tmp/f; done")  # fmt: skip
    began = time.process_time()
    run(shell, tool.format("(0?){700}b|0"))
    assert time.process_time() - began < 2.5


def test_a_burst_of_lines_waits_too(start):  # noqa: F811
    """The debt is looked at when a line starts, not only when it arrives."""
    server = start()
    server.share.burst, server.share.rate = 0.2, 0.0001  # what is used never comes back
    ran = []
    real = Shell.run_line

    def costly(self, text, io):
        ran.append(text)
        time.sleep(1)
        server.share.spend("127.0.0.1", 1)
        return real(self, "true", io)

    client = login(server)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Shell, "run_line", costly)
        channels = [client.get_transport().open_session() for _ in range(9)]
        for channel in channels:  # kept: a channel nobody holds is closed
            channel.exec_command("x")
        time.sleep(2.5)
        assert 1 <= len(ran) <= 6  # MAX_LINES at the same time, then nobody
        client.close()


@pytest.mark.parametrize("flood", ["keys", "requests"])
def test_floods_of_protocol_messages_are_slowed(start, flood):  # noqa: F811
    import paramiko

    server = start()
    server.share.burst, server.share.rate = 0.1, 0.05
    client = login(server) if flood == "requests" else None
    transport = client.get_transport() if client else paramiko.Transport(("127.0.0.1", server.port))
    if not client:
        transport.start_client(timeout=20)
    before, end = time.process_time(), time.time() + 3
    try:
        while time.time() < end and transport.is_active():
            if flood == "keys":
                transport.renegotiate_keys()
            else:
                transport.global_request("x", wait=True)
    except (paramiko.SSHException, EOFError, OSError):
        pass
    used = time.process_time() - before  # client and server together
    transport.close()
    assert used < 1.5


def test_a_binary_counts_for_its_real_size(shell):
    data = "\udcff" * 262144
    for name in ("a", "b", "c", "d"):  # two architectures, twice
        shell.vfs.write(f"/tmp/{name}", data, "root", origin="attacker")
    assert shell.vfs.used < 2.5 * MB
    for name in ("a", "b", "c", "d"):
        shell.vfs.remove(f"/tmp/{name}", "root")
    assert shell.vfs.used < 20_000


def test_closer_to_bash_again(shell):
    end = "unexpected end of file"
    for line, wanted in {
        "echo $((a=1,b=2)) $a $b": "2 1 2\n", "echo $(((1?2:3)+1)) $((1?0?4:5:6))": "3 5\n", "x=5; echo $((x+=2)) $((x++)) $x $((--x)) $((x<<2|1))": "7 7 8 7 29\n",
        "echo $((2**3**2)) $((-2**2)) $((~0)) $((010)) $((0x1f)) $((16#ff)) $((7/-2)) $((-7%3))": "512 4 -1 8 31 255 -3 -1\n", "y=z+1; z=4; echo $((y*2))": "10\n",
        "echo $((0&&(q=9))) [$q] $((1||1/0)) $((9223372036854775807+1))": "0 [] 1 -9223372036854775808\n", "echo $((1--1)) $((3>2>1)) $((5!=5))": "2 0 0\n", "b=5; echo $((---b)) $b $((b*=(b=3)))": "-4 4 12\n",
        "(set -- x y; echo $1); echo [$1]": "x\n[]\n", "touch /tmp/o; chown nobody /tmp/o; chown :mail /tmp/o; ls -l /tmp/o | cut -d ' ' -f 3,4; chown bin. /tmp/o; ls -l /tmp/o | cut -d ' ' -f 3,4": "nobody mail\nbin bin\n",
    }.items():  # fmt: skip
        assert out(shell, line)[1] == wanted, line
    assert end in out(shell, "echo RUN; eval 'if true; then echo a'")[1]
    assert end in out(shell, "echo RUN; eval 'cat <<E'")[1]


@pytest.mark.parametrize("line", ["reboot | cat", "reboot &", "(reboot)", "echo $(reboot)", "bash -c reboot"])  # fmt: skip
def test_a_reboot_from_a_subshell_disconnects(shell, line):
    from ssh_ai_honeypot.shell import ExitShell

    with pytest.raises(ExitShell):
        out(shell, line)


def test_arithmetic_is_bounded(shell):
    began = time.process_time()
    run(shell, "a=b+b; b=c+c; c=d+d; d=e+e; e=f+f; f=g+g; g=h+h; h=i+i; i=j+j; j=k+k; k=l+l; l=m+m; m=n+n; n=o+o; o=p+p; p=q+q; q=r+r; r=s+s; s=t+t; t=1; echo $((a))")  # fmt: skip
    run(shell, "a=a+a; echo $((a))")
    for text in ("(" * 900 + "1" + ")" * 900, "-" * 1900 + "1", "1?" * 900 + "1", "a=" * 900 + "1", "2**" * 600 + "2", "9" * 1900):  # fmt: skip
        assert out(shell, f"echo $(({text}))")[0] in (0, 1, 254)
    assert time.process_time() - began < 4
