"""Files that visitors send and take: real clients against a real server on 127.0.0.1.

Every file is made here, small and harmless.
"""

# ruff: noqa: F811 - fixtures of the other tests

import hashlib
import io
import json
import os
import random
import re
import shutil
import stat
import struct
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path

import paramiko
import pytest
from test_answers import WIRE, configured
from test_dashboard import XSS, assert_inert, client, signed  # noqa: F401
from test_ssh import Terminal, connect, login, run, start, wait_rows  # noqa: F401
from watch import MB, Watched, fairly

from ssh_ai_honeypot import analysis
from ssh_ai_honeypot.cli import main
from ssh_ai_honeypot.config import ConfigError, Settings
from ssh_ai_honeypot.director.trigger import candidate
from ssh_ai_honeypot.events import validate
from ssh_ai_honeypot.ingest import Ingestor
from ssh_ai_honeypot.persona import Persona
from ssh_ai_honeypot.quarantine import (
    HEAD,
    MARK,
    Intake,
    Quarantine,
    Refused,
    Tally,
    extract,
    pieces,
)
from ssh_ai_honeypot.sanitize import clean_name
from ssh_ai_honeypot.sensors.native import NativeReader
from ssh_ai_honeypot.shell import IO, Shell
from ssh_ai_honeypot.store import Store

SCRIPT = b"#!/bin/sh\necho SENT-BY-A-VISITOR\ntouch /tmp/ran\n"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def folder(server) -> Path:
    return Path(server.settings.quarantine_dir)


def left(server) -> list[str]:
    return sorted(p.name for p in folder(server).iterdir() if not p.name.startswith("."))


def rows(server, where="1=1"):
    return server.store.rows(f"SELECT * FROM files WHERE {where} ORDER BY id")


def content(server, sha: str) -> bytes:
    return b"".join(p for _, p in pieces(server.quarantine.path(sha)))


def put(sftp, data: bytes, path: str) -> None:
    sftp.putfo(io.BytesIO(data), path)


def get(sftp, path: str) -> bytes:
    out = io.BytesIO()
    sftp.getfo(path, out)
    return out.getvalue()


# --- a file arrives


@pytest.mark.parametrize("data", [b"", b"x", bytes(range(256)) * 500, random.Random(1).randbytes(5_000_000)], ids=["empty", "one", "binary", "large"])  # fmt: skip
def test_what_is_sent_is_sealed_and_shown(start, data):
    server = start()
    client = login(server)
    sftp, sha = client.open_sftp(), digest(data)
    put(sftp, data, "/tmp/sample")
    assert sftp.stat("/tmp/sample").st_size == len(data)
    # The invented machine agrees with itself, whatever the size.
    assert run(client, "sha256sum /tmp/sample")[1].split()[0].decode() == sha
    assert run(client, "md5sum < /tmp/sample; wc -c < /tmp/sample")[1].split()[-1] == b"%d" % len(data)  # fmt: skip
    assert run(client, "stat /tmp/sample")[1].split()[3] == b"%d" % len(data)
    if len(data) < 200_000:
        assert run(client, "cat /tmp/sample")[1] == data and get(sftp, "/tmp/sample") == data
        assert run(client, "md5sum /tmp/sample")[1].split()[0].decode() == hashlib.md5(data).hexdigest()  # fmt: skip
    client.close()
    # On disk: our name, encoded, readable by its owner only, and the same bytes once decoded.
    assert left(server) == [f"{sha}.quarantine"] and content(server, sha) == data
    sealed = folder(server) / f"{sha}.quarantine"
    raw = sealed.read_bytes()
    assert raw.startswith(MARK) and len(raw) == HEAD + len(data)
    assert len(data) < 64 or data[:64] not in raw
    if os.name == "posix":
        assert stat.S_IMODE(sealed.stat().st_mode) == 0o400
        assert stat.S_IMODE(folder(server).stat().st_mode) == 0o700
    row = rows(server)[0]
    assert (row["way"], row["via"], row["name"], row["path"], row["size"], row["sha256"], row["state"]) == ("in", "sftp", "sample", "/tmp/sample", len(data), sha, "kept")  # fmt: skip


def test_pieces_out_of_order_and_written_twice(start):
    server = start()
    client = login(server)
    data = random.Random(2).randbytes(100_000)
    with client.open_sftp().open("/tmp/x", "wb") as f:
        f.seek(50_000)
        f.write(data[50_000:])
        f.seek(0)
        f.write(b"\0" * 50_000)
        f.seek(0)
        f.write(data[:50_000])
    assert run(client, "sha256sum /tmp/x")[1].split()[0].decode() == digest(data)
    assert content(server, digest(data)) == data
    client.close()


def test_a_file_written_with_a_gap(start):
    """What was never written reads as zeros, and counts as if it had been sent."""
    server = start(capture_file_mb=1, capture_session_mb=1)
    client = login(server)
    sftp = client.open_sftp()
    for size in (100, 600_000):  # shown whole, and too large for the invented disk
        data = b"start" + bytes(size) + b"end"
        with sftp.open("/tmp/gap", "wb") as f:
            f.write(b"start")
            f.seek(5 + size)
            f.write(b"end")
        assert run(client, "sha256sum /tmp/gap")[1].split()[0].decode() == digest(data)
        assert content(server, digest(data)) == data
    with pytest.raises(OSError), sftp.open("/tmp/more", "wb") as f:
        f.seek(600_000)
        f.write(b"x")
    assert rows(server, "state='refused'")[0]["reason"] == "size per session"
    client.close()


def test_a_file_changed_and_not_replaced(start):
    server = start()
    client = login(server)
    sftp = client.open_sftp()
    before = get(sftp, "/etc/hostname")
    with sftp.open("/etc/hostname", "ab") as f:
        f.write(b"more\n")
    assert get(sftp, "/etc/hostname") == before + b"more\n"
    sftp.open("/etc/hosts", "r+").close()  # opened, and left alone: nothing was sent
    assert [r["path"] for r in rows(server, "way='in'")] == ["/etc/hostname"]
    assert content(server, digest(before + b"more\n")) == before + b"more\n"
    client.close()


def test_the_same_file_twice_is_kept_once(start):
    server = start()
    clients = [login(server) for _ in range(3)]
    data, errors = random.Random(3).randbytes(700_000), []

    def send(client, name):
        try:
            put(client.open_sftp(), data, f"/tmp/{name}")
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=send, args=(c, i)) for i, c in enumerate(clients)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert not errors and len(rows(server, "state='kept'")) == 3
    assert left(server) == [f"{digest(data)}.quarantine"] and content(server, digest(data)) == data
    assert server.quarantine.count == 1 and server.quarantine.held == 0
    [c.close() for c in clients]


def test_another_session_sees_the_file_at_once(start):
    server = start()
    first, second = login(server), login(server)
    sftp = first.open_sftp()
    put(sftp, b"hello\n", "/tmp/shared")
    assert run(second, "cat /tmp/shared; echo mine > /tmp/other")[1] == b"hello\n"
    assert get(sftp, "/tmp/other") == b"mine\n"  # in the middle of this one
    first.close()
    second.close()


# --- what is sent stays a fiction, and between us


def test_a_file_that_was_sent_never_runs(start):
    server = start()
    client = login(server)
    sftp = client.open_sftp()
    put(sftp, SCRIPT, "/tmp/s.sh")
    sftp.chmod("/tmp/s.sh", 0o755)
    ways = ["/tmp/s.sh", "bash /tmp/s.sh", ". /tmp/s.sh", "sh < /tmp/s.sh", "cat /tmp/s.sh | sh", 'eval "$(cat /tmp/s.sh)"', 'bash -c "$(cat /tmp/s.sh)"', "cp /tmp/s.sh /tmp/t.sh; /tmp/t.sh"]  # fmt: skip
    for line in ways:
        assert run(client, line) == (0, b"", b""), line
        if (
            len(rows(server)) and line == ways[5]
        ):  # ten channels per connection, as on a real server
            client.close()
            client = login(server)
    assert run(client, "ls /tmp/ran")[0] == 2
    assert run(client, "echo still here")[1] == b"still here\n"
    client.close()
    done = server.store.rows("SELECT value,detail FROM events WHERE kind='execute'")
    assert done and all(x["detail"].startswith("upload:" + digest(SCRIPT)) for x in done)


def test_the_content_goes_to_no_model(start, api, settings):
    api.reply = (200, WIRE["openai"][1])
    models = configured(settings, api, "openai")
    server = start(ai_models=models.ai_models, secrets=models.secrets)
    client = login(server)
    run(client, "lsof -c nginx")
    assert len(api.requests) == 1  # the model does answer, until then
    put(client.open_sftp(), SCRIPT, "/tmp/s.sh")
    run(client, "sha256sum /tmp/s.sh; wc -c /tmp/s.sh; file /tmp/s.sh; /tmp/s.sh; lsof -c a")  # fmt: skip
    assert len(api.requests) == 2 and "SENT-BY-A-VISITOR" not in json.dumps(api.requests)
    assert server.store.one("SELECT private FROM sessions")["private"] == 0
    assert run(client, "cat /tmp/s.sh | lsof -c b")[0] == 1  # in the very line that reads it
    run(client, "lsof -c c")
    client.close()
    again = login(server)  # another session of the same visitor, who kept the files and variables
    run(again, "lsof -c d")
    again.close()
    assert len(api.requests) == 2
    assert all(s["private"] for s in server.store.rows("SELECT private FROM sessions"))


def test_no_event_quotes_a_file_that_was_sent(start):
    """Neither the line that reads it, nor a later one that carries it in a variable or another file."""
    server = start()
    secret = "SENT-BY-A-VISITOR"
    job, users = f"* * * * * curl http://{secret}.example/x\n", f"root:{secret}\n"
    lines = [
        "crontab /tmp/job",
        "crontab < /tmp/job",
        "cat /tmp/job | crontab -",
        "cat /tmp/job > /tmp/copy",
        "crontab /tmp/copy",
        "chpasswd < /tmp/users",
        "wget http://$(cat /tmp/word).example/a",
        "nc $(cat /tmp/word).example 80",
        "su $(cat /tmp/word) -c id",
        'lsof "$(cat /tmp/word)"',
        'x=$(cat /tmp/job); echo "$x" | crontab -',
        "bash /tmp/copy",
    ]
    for n in range(0, len(lines), 6):
        client = login(server)
        sftp = client.open_sftp()
        put(sftp, job.encode(), "/tmp/job")
        put(sftp, users.encode(), "/tmp/users")
        put(sftp, secret.encode(), "/tmp/word")
        for line in lines[n : n + 6]:
            run(client, line)
        client.close()
    events = server.store.rows("SELECT kind,value,detail FROM events")
    assert {e["kind"] for e in events} >= {"crontab", "credential", "url", "execute"}
    assert secret not in json.dumps(events)
    assert secret not in json.dumps(server.store.rows("SELECT * FROM answers"))
    whole = hashlib.sha256(job.encode()).hexdigest()
    assert any(whole in e["value"] for e in events if e["kind"] == "crontab")
    sent, _ = NativeReader(server.store.path, "web01-ssh").read({})
    assert secret not in json.dumps([e for e in sent if e["type"] not in ("command", "output")])


def test_what_is_typed_is_still_recorded(start):
    server = start()
    client = login(server)
    put(client.open_sftp(), SCRIPT, "/tmp/s")
    run(client, "echo '* * * * * typed' | crontab -; echo 'root:typed' | chpasswd; wget http://typed.example/a")  # fmt: skip
    client.close()
    events = {e["kind"]: e["value"] for e in server.store.rows("SELECT kind,value FROM events")}
    assert events["crontab"] == "* * * * * typed\n" and events["credential"] == "root:typed"
    assert events["url"] == "http://typed.example/a"


def test_what_a_variable_carries_is_not_recorded(start):
    """The file was read on another line: only what the visitor typed is told as it is."""
    server = start()
    client = login(server)
    put(client.open_sftp(), b"sent.example/MARK", "/tmp/u")
    put(client.open_sftp(), b"markuser", "/tmp/n")
    channel = client.invoke_shell()
    lines = ["u=$(cat /tmp/u); n=$(cat /tmp/n)", 'wget "http://$u"', "useradd $n", 'echo "$n:x" | chpasswd', "useradd typed", "wget typed.example/a"]  # fmt: skip
    channel.sendall("".join(line + "\n" for line in lines).encode())
    wait_rows(server, "SELECT 1 FROM events WHERE value='http://typed.example/a'")
    client.close()
    told = [(e["kind"], e["value"]) for e in server.store.rows("SELECT kind,value FROM events")]
    assert "MARK" not in str(told) and "markuser" not in str(told)
    assert [k for k, v in told if "SHA-256" in v] == ["url", "account", "credential"]
    assert ("account", "typed") in told


PATHS = {
    "/tmp/a": ["cat /tmp/a", "head -1 /tmp/a", "grep SENT /tmp/a", "grep -r SENT /tmp", "base64 /tmp/a", "wc -l < /tmp/a", "x=$(cat /tmp/a)", "while read l; do echo $l; done < /tmp/a", "cp /tmp/a /tmp/b; cat /tmp/b", "mv /tmp/a /tmp/c; cat /tmp/c", "echo x >> /tmp/a; cat /tmp/a", "touch /tmp/a; cat /tmp/a", "ln -s /tmp/a /tmp/l; cat /tmp/l", "dd if=/tmp/a", "tee /tmp/z < /tmp/a", "sort /tmp/a", "sed s/a/b/ /tmp/a", "awk '{print}' /tmp/a", "xargs echo < /tmp/a", "tail -f /tmp/a"],
    "/var/spool/cron/crontabs/root": ["crontab -l"],
    "/var/www/html/p.txt": ["curl -s http://localhost/p.txt", "wget -qO- http://127.0.0.1/p.txt"],
    "/etc/passwd": ["getent passwd", "cat /etc/passwd"],
}  # fmt: skip


@pytest.mark.parametrize(("path", "line"), [(p, x) for p, lines in PATHS.items() for x in lines])
def test_every_way_to_show_it_closes_the_door(path, line):
    """Whatever prints the content, or keeps it for later, is noticed before the model could be asked."""
    persona, order = Persona(Settings(max_sleep=0)), []
    pipe = Pipe(HELLO + opening(path.encode()) + writing(0, b"SENT-BY-A-VISITOR:x:0:0::/:/bin/sh\n") + packet(4, struct.pack(">I", 3) + text(b"\0\0\0\0")))  # fmt: skip
    shell = Shell(persona, persona.new_vfs("root"), "root", login=False, interactive=False, raw=pipe, sleep=lambda s: None, private=lambda: order.append("private"), external=lambda sh, r: order.append("model") or 0)  # fmt: skip
    out = []

    class Sink:
        write = staticmethod(out.append)

    shell.run_line("/usr/lib/openssh/sftp-server", IO(None, Sink, Sink, True))
    assert shell.vfs.get(path).sent and not order
    shell.run_line(line + "; lsof -c x", IO("", Sink, Sink, True))
    assert order[0] == "private" or ("SENT" not in "".join(out) and "x" not in shell.env)
    shell.run_line("adduser --disabled-password --gecos '' bob; touch " + path, IO("", Sink, Sink))
    persona.ensure_user(shell.vfs, "carol")
    if path == "/etc/passwd":
        assert shell.vfs.get(path).sent  # with two more accounts at the end


def test_the_content_goes_to_no_agent(settings, store):
    from ssh_ai_honeypot.director.toolbox import Refused as Closed
    from ssh_ai_honeypot.director.toolbox import Toolbox

    store.open_session("s1", "192.0.2.1", 1)
    store.update_session("s1", unit="u")
    for _ in range(4):
        store.add_command("s1", "shell", "cat /var/www/portail/.env; mysql", 0, "local", 1, "x")
    assert candidate(store, settings)["sid"] == "s1"
    store.mark_private("s1")
    assert candidate(store, settings) is None
    box = Toolbox.__new__(Toolbox)
    box.run, box.store = {"session_id": "s1"}, store
    with pytest.raises(Closed):
        box.read_session()


# --- nothing half received stays


def raw_sftp(client):
    """A channel where the messages are written by hand."""
    channel = client.get_transport().open_session()
    channel.settimeout(10)
    channel.invoke_subsystem("sftp")
    return channel


def packet(kind: int, body: bytes) -> bytes:
    return struct.pack(">IB", len(body) + 1, kind) + body


def text(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def opening(path: bytes, number: int = 1) -> bytes:
    return packet(3, struct.pack(">I", number) + text(path) + struct.pack(">II", 0x1A, 0))


def writing(at: int, data: bytes, handle: int = 0) -> bytes:
    return packet(6, struct.pack(">I", 2) + text(struct.pack(">I", handle)) + struct.pack(">Q", at) + text(data))  # fmt: skip


HELLO = packet(1, struct.pack(">I", 3))


def test_a_transfer_that_stops_leaves_nothing(start):
    server = start()
    client = login(server)
    channel = raw_sftp(client)
    channel.sendall(HELLO + opening(b"/tmp/half") + writing(0, b"z" * 30_000))
    limit = time.time() + 5
    while not left(server) and time.time() < limit:
        time.sleep(0.02)
    assert [n.rsplit(".", 1)[1] for n in left(server)] == ["part"]
    client.close()  # as when the cable is pulled
    assert wait_rows(server, "SELECT * FROM files")[0]["state"] == "interrupted"
    assert not left(server) and server.quarantine.held == 0

    client = login(server)
    channel = client.get_transport().open_session()
    channel.exec_command("scp -t /tmp/old")
    channel.sendall(b"C0644 1000 half\n" + b"z" * 500)
    channel.shutdown_write()
    while channel.recv(100):
        pass
    client.close()
    found = wait_rows(server, "SELECT * FROM files", 2)[1]
    assert (found["state"], found["size"], found["via"]) == ("interrupted", 500, "scp")
    assert not left(server)


def test_a_worker_lost_in_the_middle_leaves_nothing(start):
    server = start()
    client = login(server)
    channel = raw_sftp(client)
    channel.sendall(HELLO + opening(b"/tmp/half") + writing(0, b"z" * 30_000))
    limit = time.time() + 5
    while not left(server) and time.time() < limit:
        time.sleep(0.02)
    [w.end("test") for w in server.workers.workers if w.unit]
    assert wait_rows(server, "SELECT * FROM files")[0]["state"] == "interrupted"
    assert not left(server)
    client.close()
    client = login(server)
    put(client.open_sftp(), b"ok", "/tmp/after")
    client.close()


def test_a_crash_leaves_nothing_for_long(settings, store):
    first = Quarantine(settings, store)
    old, new = first.folder / ("a" * 32 + ".part"), first.folder / ("b" * 32 + ".part")
    old.write_bytes(b"x"), new.write_bytes(b"x")
    (first.folder / "notes.txt").write_text("not ours")
    os.utime(old, (1, 1))
    Quarantine(settings, store)
    assert not old.exists() and new.exists() and (first.folder / "notes.txt").exists()


# --- names chosen by an intruder

NAMES = ["../../../../../../tmp/up", "/tmp/../../../../etc/cron.d/x", "/tmp/CON", "/tmp/aux.txt", "/tmp/a:b", "/tmp/back\\slash\\..\\x", "/tmp/\u202egpj.exe", "/tmp/\u00e9\u4e2d\U0001f600", "/tmp/  ", "/tmp/-rf", "/tmp/$(id)", "/tmp/a\nb\x1b[31m", "/tmp/" + XSS.replace("/", "|"), "/tmp/nul.", "/tmp/x" + "y" * 250]  # fmt: skip


def test_hostile_names_never_reach_the_disk(start, tmp_path):
    server = start()
    before = {p for p in tmp_path.rglob("*") if folder(server) not in p.parents}
    client = login(server)
    sftp = client.open_sftp()
    for n, name in enumerate(NAMES):
        put(sftp, b"%d" % n, name)
        assert get(sftp, name) == b"%d" % n
    with pytest.raises(OSError):
        put(sftp, b"x", "/tmp/" + "y" * 300)
    with pytest.raises(OSError):
        put(sftp, b"x", "/tmp" + "/y" * 5000)
    client.close()
    assert all(re.fullmatch(r"[0-9a-f]{64}\.quarantine", n) for n in left(server))
    assert len(left(server)) == len(NAMES)
    assert {p for p in tmp_path.rglob("*") if folder(server) not in p.parents} == before
    for row in rows(server, "way='in'"):
        assert "/" not in row["name"] and "\n" not in row["name"] and "\x1b" not in row["name"]
        assert row["name"] not in ("", ".", "..") and len(row["name"]) <= 200


def test_a_name_with_a_zero_byte_ends_the_program(start):
    server = start()
    client = login(server)
    channel = raw_sftp(client)
    channel.sendall(HELLO + opening(b"/tmp/a\0/../../x"))
    while channel.recv(1000):
        pass
    assert channel.recv_exit_status() == 255 and not left(server)
    assert run(client, "echo ok")[1] == b"ok\n"
    client.close()


@pytest.mark.parametrize("line", [b"C0644 5 ../x\n", b"C0644 5 /etc/x\n", b"C0644 5 ..\n", b"C0644 5 \n", b"C0644 5 a\0b\n", b"C9999 5 x\n", b"C0644 -5 x\n", b"C0644 x\n", b"Zoo\n", b"\n", b"D0755 0 dir\n"], ids=repr)  # fmt: skip
def test_scp_refuses_what_openssh_refuses(start, line):
    server = start()
    client = login(server)
    channel = client.get_transport().open_session()
    channel.settimeout(10)
    channel.exec_command("scp -t /tmp")
    assert channel.recv(1) == b"\0"
    channel.sendall(line)
    assert channel.recv(1) == b"\x01" and channel.recv(5) == b"scp: "
    assert channel.recv_exit_status() == 1 and not left(server)
    client.close()


def test_scp_in_a_pipe_reads_its_pipe(start):
    """In a terminal, or not: what the visitor types next is a command, not a file."""
    server = start()
    client = login(server)
    t = Terminal(client)
    said = t("echo hi | scp -t /tmp/zz\r")
    assert "protocol error" in said and said.endswith("# ")
    assert "\r\nnext\r\n" in t("echo next\r")
    said = t("printf 'C0644 2 a\\nok\\0' | scp -t /tmp/zz\r")
    assert "ok" in t("cat /tmp/zz\r")
    t.channel.close()
    assert run(client, "echo hi | scp -t /tmp/yy")[0] == 1
    assert run(client, "scp -f /etc/hostname | cat")[0] == 0  # nobody answers: it stops
    client.close()
    assert [r["path"] for r in rows(server)] == ["/tmp/zz"]


def test_a_name_that_is_not_text(start):
    server = start()
    client = login(server)
    channel = raw_sftp(client)
    channel.sendall(HELLO + opening(b"/tmp/photo\xe9.jpg") + packet(4, struct.pack(">I", 3) + text(b"\0\0\0\0")))  # fmt: skip
    assert wait_rows(server, "SELECT * FROM files")[0]["name"] == "photo\\xe9.jpg"
    client.close()


def test_clean_names():
    assert clean_name("/a\\b/photo\udce9.jpg") == "photo\\xe9.jpg"
    assert clean_name("/a/b/c.sh") == "c.sh" and clean_name("C:\\x\\y.exe") == "y.exe"
    assert clean_name("") == clean_name("/") == "-"
    assert clean_name("a\u202eb\nc") == "a<U+202E>b<0A>c" and len(clean_name("x" * 5000)) == 200


# --- limits


def refused(server, reason):
    return [r for r in rows(server, "state='refused'") if r["reason"] == reason]


@pytest.mark.parametrize(
    ("changes", "sizes", "reason"),
    [
        ({"capture_file_mb": 1}, [2 * MB], "file size"),
        ({"capture_session_mb": 1}, [600_000, 600_000], "size per session"),
        ({"capture_ip_mb": 1}, [600_000, 600_000], "size per address"),
        ({"capture_total_mb": 1}, [600_000, 600_000], "quarantine full"),
        ({"capture_session_files": 1}, [5, 5], "files per session"),
        ({"capture_ip_files": 1}, [5, 5], "files per address"),
        ({"capture_total_files": 1}, [5, 5], "quarantine full"),
    ],
    ids=lambda v: next(iter(v)) if isinstance(v, dict) else None,
)
def test_each_limit_looks_like_a_full_disk(start, changes, sizes, reason):
    server = start(**changes)
    client = login(server)
    sftp = client.open_sftp()
    for size in sizes[:-1]:
        put(sftp, os.urandom(size), "/tmp/first")
    with pytest.raises(OSError):  # "Failure", or a size that is not the right one
        put(sftp, os.urandom(sizes[-1]), "/tmp/last")
    kept = left(server)
    assert len(kept) == len(sizes) - 1 and refused(server, reason)
    assert server.quarantine.held == 0
    assert run(client, "echo still here")[1] == b"still here\n"
    client.close()


def test_scp_announces_too_much(start):
    server = start()
    client = login(server)
    channel = client.get_transport().open_session()
    channel.settimeout(10)
    channel.exec_command("scp -t /tmp/")
    channel.sendall(b"C0644 9999999999999999999 huge\n")
    said = b""
    while not said.endswith(b"\n"):
        said += channel.recv(100)
    assert said == b"\0\x01scp: /tmp/huge: No space left on device\n"
    channel.sendall(b"C0644 2 small\nok\0")  # the client goes to its next file
    while said[-2:] != b"\0\0":
        said += channel.recv(10)
    channel.shutdown_write()
    assert channel.recv_exit_status() == 1
    client.close()
    assert content(server, digest(b"ok")) == b"ok" and refused(server, "file size")


def test_a_slow_transfer_is_ended(start):
    server = start(capture_seconds=1)
    client = login(server)
    with client.open_sftp().open("/tmp/slow", "wb") as f:
        f.write(b"a" * 1000)
        f.flush()
        time.sleep(1.2)
        with pytest.raises(OSError):
            f.write(b"b" * 1000)
            f.flush()
            f.stat(), f.close()
    assert refused(server, "time") and not left(server)
    client.close()


def test_the_limit_of_a_day_survives_a_restart(settings, store):
    small = replace(settings, capture_ip_mb=1)
    store.open_session("s1", "192.0.2.1", 1)

    def send(quarantine, unit, size):
        intake = Intake(quarantine, "s1", unit, Tally())
        number = intake.begin("/tmp/x", "sftp")
        intake.chunk(number, 0, os.urandom(size))
        intake.finish(number)

    send(Quarantine(small, store), "192.0.2.1", 700_000)
    again = Quarantine(small, store)
    with pytest.raises(Refused, match="size per address"):
        send(again, "192.0.2.1", 700_000)
    send(again, "192.0.2.2", 700_000)  # the others are not concerned
    assert "192.0.2" not in json.dumps(store.rows("SELECT * FROM spend"))
    store.delete_ip("192.0.2.1")
    assert not store.rows("SELECT 1 FROM spend WHERE scope LIKE ?", (store.ip_scope("192.0.2.1") + "%",))  # fmt: skip


def test_many_at_once_never_exceed_the_total(settings, store):
    quarantine = Quarantine(replace(settings, capture_total_mb=1), store)
    store.open_session("s1", "192.0.2.1", 1)
    results = []

    def send(n):
        intake = Intake(quarantine, "s1", f"192.0.2.{n}", Tally())
        try:
            number = intake.begin("/tmp/x", "sftp")
            for at in range(0, 300_000, 30_000):
                intake.chunk(number, at, os.urandom(30_000))
            results.append(intake.finish(number))
        except Refused as exc:
            results.append(exc.why)
        intake.close()

    threads = [threading.Thread(target=send, args=(n,)) for n in range(12)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert len(results) == 12 and "quarantine full" in results
    size = sum(p.stat().st_size for p in quarantine.folder.glob("*.quarantine"))
    assert size <= MB and size == quarantine.kept and quarantine.held == 0 and not quarantine.parts
    assert not list(quarantine.folder.glob("*.part"))
    if quarantine.kept < 600_000:  # what the others gave up can be used again
        send(20)
        assert isinstance(results[-1], dict)


def test_refusals_do_not_fill_the_database(settings, store):
    store.open_session("s1", "192.0.2.1", 1)
    intake = Intake(Quarantine(replace(settings, capture_session_files=1), store), "s1", "192.0.2.1", Tally())  # fmt: skip
    intake.finish(intake.begin("/x", "sftp"))
    for _ in range(500):
        with pytest.raises(Refused):
            intake.begin("/x", "sftp")
    assert store.one("SELECT COUNT(*) AS n FROM files")["n"] <= 21


def test_a_full_disk_of_ours(settings, store, monkeypatch):
    quarantine = Quarantine(settings, store)
    store.open_session("s1", "192.0.2.1", 1)
    intake = Intake(quarantine, "s1", "192.0.2.1", Tally())
    number = intake.begin("/x", "sftp")
    part = intake.parts[number]

    class Full:
        def __getattr__(self, name):
            if name == "close":
                return part_handle.close
            raise OSError(28, "No space left on device")

    part_handle, part.handle = part.handle, Full()
    with pytest.raises(Refused, match="storage"):
        intake.chunk(number, 0, b"x")
    assert not list(quarantine.folder.glob("*.part"))
    assert store.one("SELECT state,reason FROM files") == {"state": "refused", "reason": "storage"}


def test_a_large_file_costs_little_memory(tmp_path):
    def measure() -> str:
        server = Watched(tmp_path)
        try:
            client = server.visitor()
            sftp = client.open_sftp()
            put(sftp, b"warm", "/tmp/warm")
            server.settle()
            for n in range(3):
                put(sftp, os.urandom(9 * MB), f"/tmp/{n}")
            assert server.peak - server.rest < 90 * MB, f"{(server.peak - server.rest) // MB} MB"
            client.close()
        except EOFError:  # the server, or this test, found that it took too long
            return f"the transfer was cut {server.killed}"
        finally:
            server.close()
        assert not server.killed and not server.left
        return ""

    fairly(measure)


# --- erasing


def test_content_goes_with_the_last_session_that_brought_it(start):
    server = start()
    for data in (b"shared", b"own"):
        client = login(server)
        put(client.open_sftp(), b"shared", "/tmp/a")
        put(client.open_sftp(), data, "/tmp/b")
        client.close()
    first, second = (r["id"] for r in wait_rows(server, "SELECT id FROM sessions ORDER BY started", 2))  # fmt: skip
    assert len(left(server)) == 2
    server.store.delete_session(second)
    assert server.quarantine.sweep() == 1 and left(server) == [f"{digest(b'shared')}.quarantine"]
    server.store.write("UPDATE sessions SET started=1 WHERE id=?", (first,))
    server.store.purge()  # the retention period
    server.quarantine.sweep()
    assert not left(server) and server.quarantine.count == 0 and server.quarantine.kept == 0


def test_a_session_erased_during_the_transfer(settings, store):
    quarantine = Quarantine(settings, store)
    store.open_session("s1", "192.0.2.1", 1)
    intake = Intake(quarantine, "s1", "192.0.2.1", Tally())
    number = intake.begin("/x", "sftp")
    intake.chunk(number, 0, b"abc")
    store.delete_session("s1")
    intake.finish(number)
    assert not [p for p in quarantine.folder.iterdir() if not p.name.startswith(".")]


# --- walking around


def test_folders_and_files_are_the_invented_ones(start):
    server = start()
    client = login(server)
    sftp = client.open_sftp()
    assert sftp.normalize(".") == "/root" and sftp.normalize("/tmp/../etc") == "/etc"
    assert "passwd" in sftp.listdir("/etc") and get(sftp, "/etc/hostname") == b"web01\n"
    assert len(get(sftp, "/usr/bin/ls")) == sftp.stat("/usr/bin/ls").st_size
    assert get(sftp, "/usr/bin/ls")[:4] == b"\x7fELF"
    listed = {a.filename: a for a in sftp.listdir_attr("/")}
    assert stat.S_ISDIR(listed["etc"].st_mode) and stat.S_ISLNK(listed["bin"].st_mode)
    sftp.mkdir("/tmp/d")
    put(sftp, b"1", "/tmp/d/one")
    with pytest.raises(OSError):
        sftp.rmdir("/tmp/d")
    sftp.rename("/tmp/d", "/tmp/e")
    assert sftp.listdir("/tmp/e") == ["one"] and "d" not in sftp.listdir("/tmp")
    with pytest.raises(OSError):
        sftp.rename("/tmp/e/one", "/etc/passwd")  # it exists
    sftp.posix_rename("/tmp/e/one", "/etc/motd")
    assert get(sftp, "/etc/motd") == b"1"
    sftp.symlink("/etc/passwd", "/tmp/l")
    assert sftp.readlink("/tmp/l") == "/etc/passwd"
    assert stat.S_ISLNK(sftp.lstat("/tmp/l").st_mode) and stat.S_ISREG(sftp.stat("/tmp/l").st_mode)
    sftp.truncate("/etc/hostname", 3)
    sftp.utime("/etc/hostname", (5, 1000))
    assert get(sftp, "/etc/hostname") == b"web" and sftp.stat("/etc/hostname").st_mtime == 1000
    sftp.chown("/etc/hostname", 33, 33)
    assert run(client, "ls -l /etc/hostname")[1].split()[2:4] == [b"www-data", b"www-data"]
    sftp.remove("/tmp/l"), sftp.rmdir("/tmp/e")
    for call in (lambda: sftp.stat("/nope"), lambda: sftp.listdir("/etc/passwd"), lambda: sftp.open("/nope/x", "w"), lambda: sftp.remove("/tmp"), lambda: sftp.open("/etc")):  # fmt: skip
        with pytest.raises(OSError):
            call()
    client.close()


def test_rights_of_an_ordinary_account(start):
    server = start()
    client = login(server, user="guest")
    sftp = client.open_sftp()
    assert sftp.normalize(".") == "/home/guest"
    put(sftp, b"x", "mine")
    assert run(client, "ls -l mine")[1].split()[2] == b"guest"
    for call in (lambda: sftp.listdir("/root"), lambda: sftp.open("/etc/shadow"), lambda: sftp.open("/etc/passwd", "w"), lambda: sftp.open("/etc/new", "w"), lambda: sftp.chown("mine", 0, 0), lambda: sftp.chmod("/etc/passwd", 0o777), lambda: sftp.remove("/etc/passwd"), lambda: sftp.rename("/etc/hosts", "/tmp/h")):  # fmt: skip
        with pytest.raises(OSError):
            call()
    client.close()
    assert [r["path"] for r in rows(server, "way='in'")] == ["/home/guest/mine"]


def test_what_is_taken_is_noted_and_planted_accounts_are_seen(start):
    server = start(world_seed="a-test-seed-of-20-chars")
    lure = next(x for x in server.world.lures.values() if any(h == "web01" for h, _ in x.planted))
    path = next(p for h, p in lure.planted if h == "web01")
    client = login(server)
    assert lure.password.encode() in get(client.open_sftp(), path)
    client.close()
    assert wait_rows(server, "SELECT * FROM files")[0]["state"] == "taken"
    seen = server.store.rows("SELECT lure,action FROM lure_uses")
    assert {"lure": lure.id, "action": "seen"} in seen


# --- noise


class Pipe:
    """The channel, played from memory."""

    def __init__(self, data: bytes, step: int = 4096):
        self.pieces = [data[i : i + step] for i in range(0, len(data), step)][::-1]
        self.sent, self.open, self.count = bytearray(), {}, 0

    def read(self):
        return self.pieces.pop() if self.pieces else b""

    def write(self, data):
        self.sent += data

    def begin(self, path, via, size):
        self.count += 1
        self.open[self.count] = bytearray()
        return self.count

    def chunk(self, number, at, data):
        return at < 10**6

    def finish(self, number):
        data = self.open.pop(number)
        return {n: hashlib.new(n, data).hexdigest() for n in ("md5", "sha1", "sha224", "sha256", "sha512")}  # fmt: skip

    def resize(self, number, size):
        return size < 10**6

    def graft(self, number, sha256, start, end):
        return True

    def drop(self, number):
        self.open.pop(number)


def play(data: bytes, line: str = "/usr/lib/openssh/sftp-server"):
    persona, wrong = Persona(Settings(max_sleep=0)), []
    pipe = Pipe(data)
    shell = Shell(persona, persona.new_vfs("root"), "root", login=False, interactive=False, raw=pipe, sleep=lambda s: None, defect=lambda *a: wrong.append(a))  # fmt: skip
    out = []

    class Sink:
        write = staticmethod(out.append)

    status = shell.run_line(line, IO(None, Sink, Sink, True))
    assert not wrong, wrong
    assert not pipe.open  # everything begun was finished or dropped
    return status, bytes(pipe.sent), "".join(out), shell


def test_random_messages_break_nothing():
    rng, paths = random.Random(4), [b"/tmp", b"/etc/passwd", b"", b"\xff\xfe", b"/tmp/x", b"../..", b"/usr", b"~", b"/bin/ls"]  # fmt: skip
    for _ in range(60):
        data = HELLO
        for _ in range(60):
            kind = rng.choice([*range(2, 22), 200, 201, 0, 255])
            fields = [rng.choice([struct.pack(">I", rng.choice([0, 1, 5, 2**32 - 1])), struct.pack(">Q", rng.choice([0, 9, 2**64 - 1])), text(struct.pack(">I", rng.randint(0, 3))), text(rng.choice(paths)), text(rng.choice([b"statvfs@openssh.com", b"copy-data", b"hardlink@openssh.com", b"users-groups-by-id@openssh.com", b"posix-rename@openssh.com", b"limits@openssh.com"]))]) for _ in range(rng.randint(3, 7))]  # fmt: skip
            data += packet(kind, struct.pack(">I", rng.randint(0, 9)) + b"".join(fields))
        assert play(data + rng.randbytes(20))[0] in (0, 11, 255)


def test_messages_that_lie():
    assert play(b"\xff\xff\xff\xff" + b"x" * 100)[0] == 11
    assert play(b"\0\0\0\0")[0] == 11
    assert play(packet(3, b"\0\0\0\1" + struct.pack(">I", 2**31) + b"x"))[0] == 255
    _, sent, _, _ = play(HELLO + b"".join(opening(b"/tmp/%d" % i, i) for i in range(150)))
    assert sent.count(b"\0\0\0\x0d\x66") == 100  # as many as OpenSSH opens
    _, _, _, shell = play(HELLO + opening(b"/tmp/x") + writing(2**63, b"x") + writing(10**5, b"end"))  # fmt: skip
    assert shell.vfs.get("/tmp/x").length == 0


def test_scp_noise():
    rng = random.Random(5)
    for _ in range(300):
        words = [rng.choice([b"C0644 3 a\n", b"abc", b"\0", b"\1no\n", b"\2", b"D0755 0 d\n", b"E\n", b"T1 0 1 0\n", b"\n", rng.randbytes(5)]) for _ in range(30)]  # fmt: skip
        assert play(b"".join(words), rng.choice(["scp -r -t /tmp", "scp -t /tmp/x", "scp -rpt .", "scp -f /etc/passwd", "scp -rf /etc"]))[0] in (0, 1)  # fmt: skip
    status, sent, _, _ = play(b"\0" * 9, "scp -p -f /etc/hostname")
    assert status == 0 and re.fullmatch(rb"T\d+ 0 \d+ 0\nC0644 6 hostname\nweb01\n\0", sent)


def test_a_flood_of_messages_is_felt_by_the_visitor_only(start):
    server = start()
    client = login(server)
    channel = raw_sftp(client)
    stats = b"".join(packet(17, struct.pack(">I", i) + text(b"/usr/bin/ls")) for i in range(5000))
    channel.sendall(HELLO + stats)
    size, limit = 0, time.time() + 30
    while size < 5000 * 41 and time.time() < limit:
        size += len(channel.recv(65536))
    assert size >= 5000 * 41
    assert not server.workers.lost
    client.close()


# --- told to the operator


def filled(store, sid="evil01", path="/tmp/" + XSS):
    store.open_session(sid, "203.0.113.9", 4242)
    store.update_session(sid, username="root", ended=time.time() + 5, mode="sftp")
    store.add_auth(sid, "password", "root", "x", None, True)
    store.add_file(sid, "in", "sftp", path, 1234, "ab" * 32, "kept")
    store.add_file(sid, "in", "scp", path, 10**12, None, "refused", "file size")
    store.add_file(sid, "out", "sftp", "/etc/passwd", 900, None, "taken")


def test_pages_show_hostile_names_as_text(signed, store):
    filled(store)
    for path in ("/files", "/sessions/evil01", "/", "/sessions", "/campaigns"):
        for lang in ("fr", "en"):
            signed.cookies.set("lang", lang)
            page = signed.get(path)
            assert page.status_code == 200
            assert_inert(page.text)
    page = signed.get("/files").text
    assert "ab" * 32 in page and "Refused" in page and "file size" in page
    signed.cookies.set("lang", "fr")
    page = signed.get("/files").text
    assert "Fichiers reçus" in page and "fichier trop gros" in page and "1,2\u00a0Ko" in page
    told = signed.get("/api/sessions/evil01/story").json()["chapters"]
    assert [c["title"] for c in told] == ["Arrivée", "Envoie un fichier", "Emporte un fichier", "Coupe la connexion"]  # fmt: skip
    assert signed.get("/sessions/evil01").text.count("data-until") == 0  # nothing to see on screen


def test_starting_what_was_sent_is_told_as_such(store):
    from ssh_ai_honeypot.dashboard import story

    now = time.time()
    store.open_session("s1", "192.0.2.1", 1, started=now)
    store.add_auth("s1", "password", "root", "x", None, True)
    store.add_file("s1", "in", "sftp", "/tmp/kw", 9, "ab" * 32, "kept", None, now + 1)
    for n, line in enumerate(("id", "chmod +x /tmp/kw", "/tmp/kw")):
        store.add_command("s1", "exec", line, 0, "local", 1, "", now + 2 + n)
    told = story.chapters(analysis.analyse(store, "s1"))
    assert [c["key"] for c in told] == ["arrival.in", "phase.drop", "phase.look", "phase.run"]
    assert story.opening(told) == pytest.approx(2, abs=0.01)  # a command, never the file


def test_the_page_says_when_files_are_refused(settings, store):
    from starlette.testclient import TestClient
    from test_dashboard import PASSWORD

    from ssh_ai_honeypot.dashboard.app import Dashboard

    for on in (True, False):
        app = Dashboard(replace(settings, capture_files=on), store, PASSWORD).app
        with TestClient(app, base_url="http://127.0.0.1", follow_redirects=False) as browser:
            browser.post("/login", data={"user": "admin", "password": PASSWORD})
            for lang, words in (("fr", "est coupée"), ("en", "is turned off")):
                browser.cookies.set("lang", lang)
                assert (words in browser.get("/files").text) is not on


def test_the_content_cannot_be_downloaded(signed, store, settings):
    quarantine = Quarantine(settings, store)
    store.open_session("s1", "192.0.2.1", 1)
    intake = Intake(quarantine, "s1", "192.0.2.1", Tally())
    number = intake.begin("/tmp/x", "sftp")
    intake.chunk(number, 0, SCRIPT)
    sha = intake.finish(number)["sha256"]
    for path in (f"/files/{sha}", f"/files/{sha}.quarantine", f"/static/../../../quarantine/{sha}.quarantine", f"/data/quarantine/{sha}.quarantine"):  # fmt: skip
        assert signed.get(path).status_code == 404
    assert b"SENT-BY-A-VISITOR" not in signed.get("/sessions/s1").content


def test_reports_tell_the_files(store):
    filled(store)
    report = analysis.analyse(store, "evil01")
    assert (report["intent"], report["severity"]) == ("drop", "medium")
    assert {"T1105"} <= {t["id"] for t in report["techniques"]}
    assert {"kind": "hash", "value": "ab" * 32, "note": "sftp, " + clean_name("/tmp/" + XSS)} in report["indicators"]  # fmt: skip
    made = json.loads(analysis.as_json(report))["files"]
    assert [f["state"] for f in made] == ["kept", "refused", "taken"] and made[0]["size"] == 1234
    for lang in ("fr", "en"):
        text = analysis.as_markdown(report, lang, lambda key: key)
        assert "| 1234 |" in text and "file.refused" in text
    assert "file.kept  1234  " + "ab" * 32 in analysis.as_terminal(report, lambda key: key)
    store.open_session("s2", "192.0.2.1", 1)
    store.add_file("s2", "in", "scp", "/root/.ssh/authorized_keys", 5, "cd" * 32, "kept")
    assert analysis.analyse(store, "s2")["intent"] == "persistence"


def test_the_console_gets_the_description_only(start, settings, tmp_path):
    server = start(capture_file_mb=1)
    client = login(server)
    sftp = client.open_sftp()
    put(sftp, SCRIPT, "/tmp/s.sh")
    put(sftp, SCRIPT, b"/tmp/photo\xe9.jpg")
    with pytest.raises(OSError):
        put(sftp, b"\0" * (2 * MB), "/tmp/big")
    get(sftp, "/etc/hostname")
    client.close()
    with pytest.raises(paramiko.SSHException):
        channel = login(server).get_transport().open_session()
        channel.invoke_subsystem("netconf")
    wait_rows(server, "SELECT 1 FROM sessions WHERE ended IS NOT NULL")
    events, _ = NativeReader(server.store.path, "web01-ssh").read({})
    [validate(e) for e in events]
    assert "SENT-BY" not in json.dumps(events)
    files = [e["data"] for e in events if e["type"] == "file"]
    assert [(f["direction"], f["outcome"], f["name"]) for f in files] == [("upload", "kept", "s.sh"), ("upload", "kept", "photo\\xe9.jpg"), ("upload", "refused", "big"), ("read", "taken", "hostname")]  # fmt: skip
    console = Store(Settings(db_path=str(tmp_path / "console.db")))
    done, _, error = Ingestor(console).accept(events, "web01-ssh")
    assert done == len(events) and not error
    there = console.rows("SELECT way,via,name,path,size,sha256,state,reason FROM files ORDER BY id")
    here = server.store.rows("SELECT way,via,name,path,size,sha256,state,reason FROM files ORDER BY id")  # fmt: skip
    assert there == here
    console.close()


def test_the_command_line(settings, store, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HONEY_DB_PATH", settings.db_path)
    monkeypatch.setenv("HONEY_QUARANTINE_DIR", settings.quarantine_dir)
    target, sha = tmp_path / "out.bin", digest(SCRIPT)
    assert main(["files", "extract", sha, "--to", str(target), "--yes"]) == 2  # no quarantine yet
    quarantine = Quarantine(settings, store)
    store.open_session("s1", "192.0.2.1", 1)
    intake = Intake(quarantine, "s1", "192.0.2.1", Tally())
    number = intake.begin("/tmp/\x1b]0;x\x07evil", "sftp")
    intake.chunk(number, 0, SCRIPT)
    intake.finish(number)
    capsys.readouterr()
    assert main(["files", "list"]) == 0
    listed = capsys.readouterr().out
    assert sha in listed and "\x1b" not in listed
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert main(["files", "extract", sha, "--to", str(target)]) == 1 and not target.exists()
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    assert main(["files", "extract", sha, "--to", str(target)]) == 0
    assert "malware" in capsys.readouterr().err and target.read_bytes() == SCRIPT
    if os.name == "posix":
        assert not target.stat().st_mode & 0o111
    assert main(["files", "extract", sha, "--to", str(target), "--yes"]) == 2  # never over a file
    for wrong in ("../../etc/passwd", "zz" * 32, "ab" * 32, ""):
        assert main(["files", "extract", wrong, "--to", str(tmp_path / "other"), "--yes"]) == 2
    assert not (tmp_path / "other").exists()
    assert main(["forget", "192.0.2.1"]) == 0
    assert not list(quarantine.folder.glob("*.quarantine"))


def sealed(settings, store, data: bytes, sid: str = "s1") -> Path:
    """A file that a session of this database sent."""
    quarantine = Quarantine(settings, store)
    if not store.one("SELECT 1 AS x FROM sessions WHERE id=?", (sid,)):
        store.open_session(sid, "192.0.2.1", 1)
    intake = Intake(quarantine, sid, "192.0.2.1", Tally())
    number = intake.begin("/tmp/x", "sftp")
    intake.chunk(number, 0, data)
    return quarantine.path(intake.finish(number)["sha256"])


def test_the_wrong_database_erases_nothing(settings, store, tmp_path, monkeypatch, capsys):
    file = sealed(settings, store, SCRIPT)
    monkeypatch.setenv("HONEY_DB_PATH", str(tmp_path / "another.db"))
    monkeypatch.setenv("HONEY_QUARANTINE_DIR", settings.quarantine_dir)
    for command in (["purge"], ["forget", "192.0.2.1"]):
        assert main(command) == 2
        assert "belongs to another database" in capsys.readouterr().err
        assert file.exists()
    monkeypatch.setenv("HONEY_DB_PATH", settings.db_path)
    assert main(["purge"]) == 0 and file.exists()


def test_a_server_does_not_start_on_the_files_of_another(settings, store, start, tmp_path):
    """Two decoys on one folder, or a new database: neither may touch what is there."""
    file = sealed(settings, store, SCRIPT)
    with pytest.raises(ConfigError, match="belongs to another database"):
        start(db_path=str(tmp_path / "new.db"))
    assert file.exists()


def test_a_database_that_knows_less_erases_nothing(settings, store, tmp_path, capsys):
    """Attached on purpose, or restored from a backup: what it does not know stays until its age settles it."""
    file = sealed(settings, store, SCRIPT)
    (file.parent / ".owner").unlink()  # what the message tells to do
    other = Store(replace(settings, db_path=str(tmp_path / "new.db")))
    quarantine = Quarantine(replace(settings, db_path=str(tmp_path / "new.db")), other)
    assert file.exists() and quarantine.unknown == 1 and quarantine.removed == 0
    with pytest.raises(ConfigError):
        Quarantine(settings, store)  # there is a new owner
    os.utime(file, (time.time() - 31 * 86400,) * 2)
    assert quarantine.sweep() == 1 and not file.exists()
    other.close()


def test_a_backup_put_back_erases_nothing(settings, store, tmp_path):
    first = sealed(settings, store, b"before")
    store._compact()
    shutil.copy(settings.db_path, tmp_path / "backup.db")
    second = sealed(settings, store, b"after")
    old = Store(replace(settings, db_path=str(tmp_path / "backup.db")))
    assert Quarantine(settings, old).unknown == 1 and first.exists() and second.exists()
    old.delete_session("s1")
    assert Quarantine(settings, old).removed == 1 and not first.exists() and second.exists()
    old.close()


def test_a_sealed_file_travels_alone(settings, store, tmp_path, monkeypatch):
    """Copied to the machine where it is studied: no database there, and nothing around it is touched."""
    files = [sealed(settings, store, data) for data in (SCRIPT, b"another")]
    away = tmp_path / "usb"
    shutil.copytree(files[0].parent, away)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HONEY_DB_PATH", str(tmp_path / "nowhere" / "x.db"))
    monkeypatch.setenv("HONEY_QUARANTINE_DIR", str(away))
    before = sorted(p.name for p in away.iterdir())
    assert main(["files", "extract", digest(SCRIPT), "--to", "one.bin", "--yes"]) == 0
    monkeypatch.setenv("HONEY_QUARANTINE_DIR", str(tmp_path / "none"))
    assert main(["files", "extract", str(away / files[1].name), "--to", "two.bin", "--yes"]) == 0
    assert (tmp_path / "one.bin").read_bytes() == SCRIPT
    assert (tmp_path / "two.bin").read_bytes() == b"another"
    assert sorted(p.name for p in away.iterdir()) == before
    assert not (tmp_path / "nowhere").exists() and not (tmp_path / "none").exists()


def test_extraction_that_cannot_be_done_says_so(settings, store, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HONEY_QUARANTINE_DIR", settings.quarantine_dir)
    file = sealed(settings, store, SCRIPT)
    assert main(["files", "extract", file.stem, "--to", str(tmp_path / "no" / "x"), "--yes"]) == 2
    assert "cannot be written" in capsys.readouterr().err
    for problem in (EOFError(), RuntimeError("input(): lost sys.stdin")):

        def closed(prompt, problem=problem):
            raise problem

        monkeypatch.setattr("builtins.input", closed)
        assert main(["files", "extract", file.stem, "--to", str(tmp_path / "x")]) == 2
        assert "--yes" in capsys.readouterr().err
    assert not (tmp_path / "x").exists()


def test_what_a_crash_left_is_erased_even_alone(settings, store, tmp_path, monkeypatch, start):
    """Nothing sealed, captures off: an unfinished file still goes."""
    folder = Path(settings.quarantine_dir)
    monkeypatch.setenv("HONEY_DB_PATH", settings.db_path)
    monkeypatch.setenv("HONEY_QUARANTINE_DIR", settings.quarantine_dir)
    for way in ("purge", "server"):
        folder.mkdir(exist_ok=True)
        part = folder / ("a" * 32 + ".part")
        part.write_bytes(b"x")
        os.utime(part, (1, 1))
        if way == "purge":
            assert main(["purge"]) == 0
        else:
            start(capture_files=False)
        assert not part.exists(), way


def test_erasing_where_nothing_was_ever_sent(settings, store, tmp_path, monkeypatch):
    """On a console, the folder of the image is there, empty, and cannot be written."""
    monkeypatch.setenv("HONEY_DB_PATH", settings.db_path)
    monkeypatch.setenv("HONEY_QUARANTINE_DIR", str(tmp_path / "image"))
    (tmp_path / "image").mkdir()
    store.open_session("s1", "192.0.2.1", 1)
    assert main(["forget", "192.0.2.1"]) == 0 and main(["purge"]) == 0
    assert not list((tmp_path / "image").iterdir())


def test_files_still_expire_when_captures_are_turned_off(start, settings, store):
    quarantine = Quarantine(settings, store)
    store.open_session("s1", "192.0.2.1", 1)
    intake = Intake(quarantine, "s1", "192.0.2.1", Tally())
    intake.finish(intake.begin("/x", "sftp"))
    server = start(capture_files=False)
    assert len(left(server)) == 1
    server.store.delete_session("s1")
    assert server.quarantine.sweep() == 1 and not left(server)


def test_a_damaged_file_is_not_extracted(settings, store, tmp_path):
    quarantine = Quarantine(settings, store)
    sealed = quarantine.path("ab" * 32)
    sealed.write_bytes(MARK + bytes(48) + b"something else")
    with pytest.raises(ConfigError, match="damaged"):
        extract(sealed, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_settings_of_the_captures():
    for name in ("capture_file_mb", "capture_total_mb", "capture_seconds"):
        with pytest.raises(ConfigError):
            Settings(**{name: 0}).validate()


# --- the reference clients


@pytest.fixture
def openssh(start, tmp_path):
    """scp and sftp of OpenSSH, which get the password from a program."""
    if not shutil.which("scp") or not shutil.which("sftp"):
        pytest.skip("OpenSSH clients not installed")
    windows = "system32" in shutil.which("scp").lower()
    ask = tmp_path / ("ask.cmd" if windows else "ask.sh")
    ask.write_text("@echo hunter2\r\n" if windows else "#!/bin/sh\necho hunter2\n", newline="")
    ask.chmod(0o755)
    (tmp_path / "work").mkdir()
    server = start(capture_file_mb=2, access_after_attempts=1)
    env = {**os.environ, "SSH_ASKPASS": str(ask).replace("\\", "/"), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "x"}  # fmt: skip
    options = ["-F", "none", "-P", str(server.port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=known", "-o", "LogLevel=ERROR", "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1"]  # fmt: skip

    def call(tool, *words):
        return subprocess.run([tool, *options, *words], cwd=tmp_path / "work", env=env, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)  # fmt: skip

    return server, call, tmp_path / "work"


@pytest.mark.parametrize("old", [False, True], ids=["sftp", "legacy"])
def test_scp_of_openssh(openssh, old):
    server, call, work = openssh
    way = ["-O"] if old else []
    (work / "dir" / "sub").mkdir(parents=True)
    data = random.Random(6).randbytes(1_500_000)
    (work / "dir" / "big.bin").write_bytes(data)
    (work / "dir" / "empty").write_bytes(b"")
    (work / "dir" / "sub" / "a b.txt").write_bytes(b"small\n")
    done = call("scp", *way, "-rp", "dir", "root@127.0.0.1:/tmp/")
    assert (done.returncode, done.stderr) == (0, "")
    assert {digest(data), digest(b""), digest(b"small\n")} == {n.split(".")[0] for n in left(server)}  # fmt: skip
    assert {r["via"] for r in rows(server)} == {"scp" if old else "sftp"}
    done = call("scp", *way, "-r", "root@127.0.0.1:/tmp/dir", "back")
    assert done.returncode == 0, done.stderr
    assert (work / "back" / "sub" / "a b.txt").read_bytes() == b"small\n"
    assert (work / "back" / "big.bin").stat().st_size == len(data)
    (work / "huge").write_bytes(b"\0" * 3_000_000)
    done = call("scp", *way, "huge", "root@127.0.0.1:/tmp/huge")
    assert done.returncode == 1 and ("No space left on device" if old else "Failure") in done.stderr
    assert len(refused(server, "file size")) == 1 and len(left(server)) == 3
    assert not server.store.rows("SELECT 1 FROM commands")


def test_sftp_of_openssh(openssh):
    server, call, work = openssh
    (work / "x").write_bytes(b"content")
    (work / "batch").write_text("pwd\nput x /tmp/x\nchmod 700 /tmp/x\nrename /tmp/x /tmp/y\nls -l /tmp\ndf\nmkdir /tmp/z\nrmdir /tmp/z\nln -s /etc/passwd /tmp/l\nget /etc/hostname\nget /tmp/y back\n")  # fmt: skip
    done = call("sftp", "-o", "BatchMode=no", "-b", "batch", "root@127.0.0.1")
    assert done.returncode == 0, done.stderr
    assert "Remote working directory: /root" in done.stdout
    assert (
        "-rwx------" in done.stdout or "-rwx******" in done.stdout
    )  # as Microsoft's client shows it
    assert (work / "hostname").read_bytes() == b"web01\n"
    assert (work / "back").read_bytes() == b"content" == content(server, digest(b"content"))
