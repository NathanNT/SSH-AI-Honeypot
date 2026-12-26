"""Files written again, continued, cut: compared with the sftp-server of OpenSSH when it is there."""

# ruff: noqa: F811 - fixtures of the other tests

import io
import os
import random
import struct
import subprocess
import threading
from dataclasses import replace
from pathlib import Path

import pytest
from test_ssh import connect, login, run, start, wait_rows  # noqa: F401
from test_transfer import HELLO, content, digest, get, left, openssh, packet, put, rows, text  # noqa: F401
from watch import MB

from ssh_ai_honeypot.persona import Persona
from ssh_ai_honeypot.quarantine import Gate, Intake, Quarantine, Tally, pieces
from ssh_ai_honeypot.shell import IO, Shell

REAL = next((p for p in ("/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server", "C:/Program Files/Git/usr/lib/ssh/sftp-server.exe") if Path(p).exists()), None)  # fmt: skip
READ, WRITE, APPEND, CREATE, EMPTY = 1, 2, 4, 8, 16
LARGE = 300_000  # more than the invented disk holds of one file


# --- the clients


@pytest.mark.parametrize("old", [False, True], ids=["sftp", "legacy"])
def test_scp_over_a_file_that_is_there(openssh, old):
    """The new content alone, whatever was there: longer, shorter, too large for the invented disk."""
    server, call, work = openssh
    way = ["-O"] if old else []
    sizes = [100, 10, LARGE, LARGE + 5, 400, LARGE, 0, 7]
    sent = [random.Random(n).randbytes(size) for n, size in enumerate(sizes)]
    for data in sent:
        (work / "x").write_bytes(data)
        done = call("scp", *way, "x", "root@127.0.0.1:/tmp/x")
        assert (done.returncode, done.stderr) == (0, ""), len(data)
        last = rows(server)[-1]
        assert (last["state"], last["size"], last["sha256"]) == ("kept", len(data), digest(data))
        assert content(server, digest(data)) == data
    assert len(rows(server)) == len(sizes)


def test_reput_goes_on_where_it_stopped(openssh):
    server, call, work = openssh
    data = random.Random(1).randbytes(LARGE * 3)
    for size in (1000, LARGE, len(data)):
        (work / "x").write_bytes(data[:size])
        (work / "batch").write_text("reput x /tmp/x\n" if size > 1000 else "put x /tmp/x\n")
        done = call("sftp", "-o", "BatchMode=no", "-b", "batch", "root@127.0.0.1")
        assert done.returncode == 0, done.stderr
        assert rows(server)[-1]["sha256"] == digest(data[:size])
        assert content(server, digest(data[:size])) == data[:size]


def test_a_large_file_is_changed_in_place(start):
    """Beginning, middle, end, shorter, longer: what was sealed before is the starting point."""
    server = start()
    client = login(server)
    sftp, data = client.open_sftp(), bytearray(random.Random(2).randbytes(LARGE))
    put(sftp, bytes(data), "/tmp/x")
    for step in ("append", "middle", "start", "shorter", "longer", "small"):
        with sftp.open("/tmp/x", "ab" if step == "append" else "r+b") as f:
            if step == "append":
                f.write(b"end")
                data += b"end"
            elif step == "middle":
                f.seek(150_000)
                f.write(b"MIDDLE")
                data[150_000:150_006] = b"MIDDLE"
            elif step == "start":
                f.write(b"START")
                data[:5] = b"START"
            else:
                size = {"shorter": LARGE - 9, "longer": LARGE + 9, "small": 70_000}[step]
                f.truncate(size)
                data = bytearray(bytes(data[:size]).ljust(size, b"\0"))
        assert sftp.stat("/tmp/x").st_size == len(data), step
        assert run(client, "sha256sum /tmp/x")[1].split()[0].decode() == digest(data), step
        assert content(server, digest(data)) == data, step
        if step == "middle":
            client.close()
            client = login(server)
            sftp = client.open_sftp()
    assert get(sftp, "/tmp/x")[:32_000] == data[:32_000]
    client.close()
    assert [r["state"] for r in rows(server, "way='in'")] == ["kept"] * 7


def test_a_program_of_the_machine_is_changed(start):
    server = start()
    client = login(server)
    sftp = client.open_sftp()
    before = get(sftp, "/usr/bin/ls")
    with sftp.open("/usr/bin/ls", "ab") as f:
        f.write(b"more")
    assert get(sftp, "/usr/bin/ls") == before + b"more"
    client.close()
    assert content(server, digest(before + b"more")) == before + b"more"


def test_the_size_of_an_open_file(start):
    server = start()
    client = login(server)
    sftp = client.open_sftp()
    with sftp.open("/tmp/a", "wb") as f:
        f.write(b"0123456789")
        f.truncate(4)
    with sftp.open("/tmp/b", "wb") as f:
        f.truncate(100)
    with sftp.open("/tmp/c", "w+b") as f:
        f.write(b"abcdef")
        f.flush()
        assert sftp.stat("/tmp/c").st_size == 6 == f.stat().st_size
        f.seek(2)
        assert f.read(3) == b"cde"
    assert get(sftp, "/tmp/a") == b"0123" and get(sftp, "/tmp/b") == bytes(100)
    assert run(client, "wc -c /tmp/a /tmp/b")[1].split()[::2] == [b"4", b"100", b"104"]
    sftp.truncate("/tmp/a", 2)
    assert get(sftp, "/tmp/a") == b"01"
    client.close()
    assert [r["size"] for r in rows(server, "way='in'")] == [4, 100, 6, 2]


# --- limits hold there too


def test_a_file_cannot_grow_past_the_limits(start):
    server = start(capture_file_mb=1, capture_session_mb=3)
    client = login(server)
    sftp = client.open_sftp()
    with pytest.raises(OSError):
        sftp.open("/tmp/a", "wb").truncate(2 * MB)
    with pytest.raises(OSError):
        sftp.open("/tmp/a", "wb").truncate(2**62)
    put(sftp, os.urandom(900_000), "/tmp/big")
    for _ in range(3):  # each byte added costs the whole file again
        try:
            with sftp.open("/tmp/big", "ab") as f:
                f.write(b"x")
        except OSError:
            break
    client.close()
    reasons = [r["reason"] for r in rows(server, "state='refused'")]
    assert reasons == ["file size", "file size", "size per session"]
    assert server.quarantine.held == 0 and not [n for n in left(server) if n.endswith(".part")]


def test_what_is_cut_is_given_back(settings, store):
    quarantine = Quarantine(settings, store)
    store.open_session("s1", "192.0.2.1", 1)
    intake = Intake(quarantine, "s1", "192.0.2.1", Tally())
    number = intake.begin("/x", "sftp")
    intake.chunk(number, 0, b"a" * 1000)
    intake.resize(number, 10)
    assert quarantine.held == 10
    intake.chunk(number, 10, b"b" * 5)
    assert intake.finish(number)["sha256"] == digest(b"a" * 10 + b"b" * 5)
    assert quarantine.held == 0 and len(left_in(quarantine)) == 1


def left_in(quarantine):
    return [p.name for p in quarantine.folder.iterdir() if not p.name.startswith(".")]


def test_a_visitor_only_continues_their_own_file(settings, store):
    """The confined process names the sealed file to start from: it cannot name anybody's."""
    quarantine = Quarantine(settings, store)
    store.open_session("s1", "192.0.2.1", 1)
    store.open_session("s2", "192.0.2.2", 1)
    first = Intake(quarantine, "s1", "192.0.2.1", Tally())
    number = first.begin("/x", "sftp")
    first.chunk(number, 0, b"secret of another")
    sha = first.finish(number)["sha256"]

    class Terminal:
        take = give = None

    for sid, wanted in (("s1", True), ("s2", False)):
        gate = Gate(Terminal, Intake(quarantine, sid, "192.0.2.9", Tally()))
        number = gate.begin("/y", "sftp", None)
        assert gate.graft(number, sha, 0, 6) is wanted
        gate.intake.close()
    assert store.one("SELECT reason FROM files WHERE state='refused'")["reason"] == "original gone"


def test_the_original_is_gone(start):
    """A refusal that a full disk explains, and that the operator reads."""
    server = start()
    client = login(server)
    sftp, data = client.open_sftp(), os.urandom(LARGE)
    put(sftp, data, "/tmp/x")
    server.quarantine.path(digest(data)).unlink()
    with pytest.raises(OSError), sftp.open("/tmp/x", "ab") as f:
        f.write(b"x")
    client.close()
    assert rows(server)[-1]["reason"] == "original gone"


# --- against the real one


def opening(name: str, flags: int, number: int) -> bytes:
    return packet(3, struct.pack(">I", number) + text(name.encode()) + struct.pack(">II", flags, 0))


def on_handle(kind: int, number: int, body: bytes = b"") -> bytes:
    return packet(kind, struct.pack(">I", number) + text(struct.pack(">I", 0)) + body)


def script(rng: random.Random, small: bool) -> bytes:
    """Files opened in every way, written anywhere, cut, looked at. One at a time."""
    out, number, scale = HELLO, 10, 60 if small else 400_000
    for _ in range(rng.randint(2, 6)):
        name = rng.choice(["one", "two"])
        flags = rng.choice([WRITE | CREATE, WRITE | CREATE, READ | WRITE | CREATE, WRITE | CREATE | EMPTY, WRITE | CREATE | APPEND, WRITE])  # fmt: skip
        out += opening(name, flags, number)
        for _ in range(rng.randint(0, 6)):
            number += 1
            what = rng.choice("wwwwcsr")
            at, size = rng.choice([0, 0, rng.randint(0, scale)]), rng.randint(0, scale // 2)
            if what == "w":
                data = rng.randbytes(size)
                for begin in range(0, max(1, size), 200_000):
                    part = data[begin : begin + 200_000]
                    out += on_handle(6, number, struct.pack(">Q", at + begin) + text(part))
            elif what == "c":
                out += on_handle(10, number, struct.pack(">IQ", 1, rng.randint(0, scale)))
            elif what == "s":
                out += on_handle(8, number)
            elif small:
                out += on_handle(5, number, struct.pack(">QI", at, size))
        number += 1
        out += on_handle(4, number)
        number += 1
        if rng.random() < 0.3:
            out += packet(9, struct.pack(">I", number) + text(name.encode()) + struct.pack(">IQ", 1, rng.randint(0, scale)))  # fmt: skip
        number += 1
        out += packet(17, struct.pack(">I", number) + text(name.encode()))
        number += 1
    return out


def answers(data: bytes) -> list[tuple]:
    """What matters in the replies: statuses, sizes, bytes."""
    out = []
    while data:
        size = int.from_bytes(data[:4], "big")
        kind, body, data = data[4], data[5 : 4 + size], data[4 + size :]
        number = int.from_bytes(body[:4], "big")
        if kind == 101:
            out.append((number, "status", int.from_bytes(body[4:8], "big")))
        elif kind == 105:
            out.append((number, "size", int.from_bytes(body[8:16], "big")))
        elif kind == 103:
            out.append((number, "data", body[8:]))
        elif kind != 2:
            out.append((number, kind))
    return out


def replies(sent: bytes, place: Path) -> bytes:
    """All that the real one says. It forgets its last words when its input ends: wait for them."""
    server = subprocess.Popen([REAL], stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=place)
    threading.Thread(target=lambda: (server.stdin.write(sent), server.stdin.flush())).start()
    out, last = b"", sent[-11:-7]  # the number in the last message, STAT of a name of three letters
    while True:
        head = server.stdout.read(4)
        body = server.stdout.read(int.from_bytes(head, "big"))
        out += head + body
        if body[1:5] == last:
            break
    server.stdin.close()
    server.wait(10)
    server.stdout.close()
    return out


@pytest.mark.skipif(not REAL, reason="no sftp-server of OpenSSH here")
@pytest.mark.parametrize("small", [True, False], ids=["small", "large"])
def test_like_the_real_sftp_server(settings, store, tmp_path, small):
    plenty = replace(settings, capture_session_mb=1000, capture_ip_mb=1000, capture_session_files=5000, capture_ip_files=5000)  # fmt: skip
    quarantine, persona = Quarantine(plenty, store), Persona(plenty)
    store.open_session("s1", "192.0.2.1", 1)
    for seed in range(150 if small else 25):
        sent = script(random.Random(seed), small)
        place = tmp_path / f"real{seed}"
        place.mkdir()
        real = replies(sent, place)

        class Terminal:
            left, said = io.BytesIO(sent), bytearray()

            @classmethod
            def take(cls):
                return cls.left.read(65536)

            @classmethod
            def give(cls, data):
                cls.said += data

        intake = Intake(quarantine, "s1", "192.0.2.1", Tally())
        shell = Shell(persona, persona.new_vfs("root"), "root", login=False, interactive=False, raw=Gate(Terminal, intake), sleep=lambda s: None)  # fmt: skip
        shell.run_line("/usr/lib/openssh/sftp-server", IO(None, Terminal, Terminal, True))
        intake.close()
        assert answers(bytes(Terminal.said)) == answers(real), seed
        for name in ("one", "two"):
            node, there = shell.vfs.get(f"/root/{name}"), place / name
            assert (node is not None) == there.exists(), seed
            if node is None:
                continue
            data = there.read_bytes()
            assert node.length == len(data), seed
            if node.origin.count(":") and len(node.origin) > 70 or data:
                sha = node.origin.split(":")[1]
                assert sha == digest(data), (seed, name)
                assert b"".join(p for _, p in pieces(quarantine.path(sha))) == data
            if not node.binary:
                assert node.content.encode("utf-8", "surrogateescape") == data
        assert quarantine.held == 0
