"""Common event format, adapters for real engine logs, authenticated collection."""

import json
import shutil
import time
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from ssh_ai_honeypot.analysis import analyse
from ssh_ai_honeypot.collector import Collector, add_sensor, inflate, pack, sign
from ssh_ai_honeypot.config import ConfigError
from ssh_ai_honeypot.events import InvalidEvent, cut, make, validate
from ssh_ai_honeypot.forward import Forwarder
from ssh_ai_honeypot.ingest import Ingestor, session_key
from ssh_ai_honeypot.sensors import BeelzebubReader, CowrieReader, NativeReader
from ssh_ai_honeypot.store import Store

FIXTURES = Path(__file__).parent / "fixtures"


def read_all(reader):
    events, cursor = [], {}
    while True:
        more, cursor = reader.read(cursor, 7)
        if not more:
            return events, cursor
        events += more


# --- format


def test_every_event_carries_a_stable_id():
    a = make("s1", "native", "ssh", "x", "192.0.2.1", 1, 10.0, "tunnel", {"destination": "a:1"})
    b = make("s1", "native", "ssh", "x", "192.0.2.1", 1, 10.0, "tunnel", {"destination": "a:1"})
    c = make("s2", "native", "ssh", "x", "192.0.2.1", 1, 10.0, "tunnel", {"destination": "a:1"})
    assert validate(a)["id"] == b["id"] != c["id"]


@pytest.mark.parametrize(
    "change",
    [
        {"v": 2},
        {"id": "x"},
        {"sensor": "Bad Name"},
        {"sensor": "../x"},
        {"type": "shell"},
        {"extra": 1},
        {"data": {}},
        {"data": {"destination": "x" * 501}},
        {"data": {"destination": "x", "more": 1}},
        {"src": {}},
        {"src": {"ip": "1.2.3.4", "port": 70000}},
        {"ts": "now"},
    ],
)
def test_schema_refuses(change):
    good = make("s1", "native", "ssh", "x", "192.0.2.1", 1, 10.0, "tunnel", {"destination": "a:1"})
    with pytest.raises(InvalidEvent):
        validate(good | change)


# --- adapters, on real logs


def test_cowrie_log():
    events, cursor = read_all(CowrieReader(str(FIXTURES / "cowrie.json"), "files01"))
    for event in events:
        validate(event)
    assert cursor.get("skipped", 0) == 0
    telnet = [e for e in events if e["protocol"] == "telnet"]
    kinds = [e["type"] for e in telnet]
    assert kinds[0] == "session.start" and kinds[-1] == "session.end"
    auth = [e["data"] for e in telnet if e["type"] == "auth"]
    assert [a["accepted"] for a in auth] == [False, True] and auth[1]["username"] == "svc-backup"
    assert "uname -a; cat /etc/hostname" in [
        e["data"]["line"] for e in telnet if e["type"] == "command"
    ]
    assert [e["data"]["url"] for e in telnet if e["type"] == "file"] == ["http://198.51.100.7/a.sh"]
    ssh = [e["data"] for e in events if e["protocol"] == "ssh" and e["type"] == "client"]
    assert any(d.get("hassh") for d in ssh) and any(
        "OpenSSH" in (d.get("version") or "") for d in ssh
    )


def test_beelzebub_log():
    events, cursor = read_all(BeelzebubReader(str(FIXTURES / "beelzebub.log"), "web01"))
    for event in events:
        validate(event)
    assert cursor.get("skipped", 0) == 0
    assert len({e["session"] for e in events}) == 1  # three requests, one visit
    requests = [e["data"] for e in events if e["type"] == "request"]
    assert [(r["method"], r["path"]) for r in requests] == [
        ("GET", "/"),
        ("GET", "/.env"),
        ("POST", "/login"),
    ]
    form = next(e["data"] for e in events if e["type"] == "auth")
    assert form == {"method": "form", "username": "admin", "password": "letmein", "accepted": False}


def test_web_visits_end_after_a_quiet_quarter(tmp_path):
    line = json.loads((FIXTURES / "beelzebub.log").read_text("utf-8").splitlines()[-1])
    late = json.loads(json.dumps(line))
    line["event"]["DateTime"], late["event"]["DateTime"] = (
        "2026-12-25T10:00:00Z",
        "2026-12-25T10:20:00Z",
    )
    late["event"]["ID"] = "other"
    log = tmp_path / "b.log"
    log.write_text(json.dumps(line) + "\n" + json.dumps(late) + "\n", "utf-8")
    events, _ = read_all(BeelzebubReader(str(log), "web01"))
    assert len({e["session"] for e in events}) == 2
    # The first when the second visit begins, the second because nothing came since.
    assert [e["type"] for e in events].count("session.end") == 2


def test_a_log_being_written_rotated_or_damaged(tmp_path):
    log, lines = tmp_path / "c.json", (FIXTURES / "cowrie.json").read_text("utf-8").splitlines(True)
    reader = CowrieReader(str(log), "s1")
    assert reader.read({}) == ([], {})  # not created yet
    log.write_text(lines[0] + lines[1][:30], "utf-8")
    first, cursor = reader.read({})
    assert len(first) == 1
    log.write_text(
        lines[0] + lines[1] + "{broken\n[]\nnull\n" + "x" * 600_000 + "\n" + lines[2], "utf-8"
    )
    second, cursor = reader.read(cursor)
    assert not {e["id"] for e in first} & {e["id"] for e in second} and cursor["skipped"] >= 2
    log.write_text(lines[-1], "utf-8")  # rotated
    third, cursor = reader.read(cursor)
    assert len(third) == 1 and cursor["rotations"] == 1


# --- collection


@pytest.fixture
def console(settings, store):
    collector = Collector(settings, store)
    client = TestClient(collector.app, base_url="http://127.0.0.1:8789")
    client.collector = collector
    return client


def tunnel(sensor="s1", n=0, ts=None, **kw):
    return make(
        sensor,
        "native",
        "ssh",
        "sess",
        "203.0.113.5",
        1,
        ts or time.time(),
        "tunnel",
        {"destination": f"h:{n}"},
        **kw,
    )


def post(client, secret, events, name="s1", stamp=None, nonce="n" * 32, body=None, signature=None):
    body = pack(events) if body is None else body
    stamp = stamp or str(int(time.time()))
    headers = {
        "X-Sensor": name,
        "X-Time": stamp,
        "X-Nonce": nonce,
        "X-Signature": signature or sign(secret, stamp, nonce, body),
    }
    return client.post("/v1/events", content=body, headers=headers)


def test_collection_requires_a_valid_signature(console, store):
    secret, other = add_sensor(store, "s1"), add_sensor(store, "s2")
    assert console.post("/v1/events", content=b"").status_code == 401
    assert post(console, "wrong", [tunnel()]).status_code == 401
    assert post(console, secret, [tunnel()], name="nobody").status_code == 401
    assert post(console, other, [tunnel()], name="s1").status_code == 401
    old = str(int(time.time()) - 900)
    assert post(console, secret, [tunnel()], stamp=old).status_code == 401
    assert post(console, secret, [tunnel()], nonce="short").status_code == 401
    assert not store.rows("SELECT * FROM events")
    good = post(console, secret, [tunnel()])
    assert good.json() == {"stored": 1, "known": 0, "rejected": 0}
    assert post(console, secret, [tunnel()]).status_code == 401  # same nonce: a replayed request
    store.write("UPDATE sensors SET enabled=0 WHERE name='s1'")
    assert post(console, secret, [tunnel()], nonce="m" * 32).status_code == 401


def test_a_sensor_only_writes_under_its_own_name(console, store):
    secret = add_sensor(store, "s1")
    now = time.time()
    batch = [
        tunnel("s2"),
        tunnel("s1", ts=now + 9999),
        tunnel("s1", ts=now - 90 * 86400),
        {"v": 1},
        "x",
        tunnel("s1"),
    ]
    answer = post(console, secret, batch).json()
    assert answer["stored"] == 1 and answer["rejected"] == 5 and "sensor" in answer["error"]
    assert [s["sensor"] for s in store.rows("SELECT sensor FROM sessions")] == ["s1"]


def test_sending_twice_is_harmless(console, store):
    secret, events = add_sensor(store, "s1"), [tunnel(n=i, ts=1.0 + time.time()) for i in range(3)]
    assert post(console, secret, events).json()["stored"] == 3
    assert post(console, secret, events, nonce="m" * 32).json() == {
        "stored": 0,
        "known": 3,
        "rejected": 0,
    }
    assert len(store.rows("SELECT * FROM events")) == 3


def test_oversized_and_malformed_batches(console, store):
    import gzip

    secret = add_sensor(store, "s1")
    bomb = gzip.compress(b"0" * 60_000_000)
    assert len(bomb) < 1024 * 1024
    for i, body in enumerate(
        (bomb, b"not gzip", gzip.compress(b"{}"), gzip.compress(b"[" * 100_000), pack([1] * 1001))
    ):
        assert post(console, secret, [], body=body, nonce=f"{i}" * 32).status_code == 400
    assert post(console, secret, [], body=b"x" * 1_100_000, nonce="z" * 32).status_code == 413
    with pytest.raises(ValueError):
        inflate(bomb)


def forwarder(settings, client, tmp_path, engine, source):
    s = replace(settings, sensor_name="s1", sensor_secret=client.secret, sensor_engine=engine, sensor_source=str(source), sensor_state=str(tmp_path / f"{engine}.cursor"), console_url="http://127.0.0.1:8789")  # fmt: skip
    return Forwarder(s, client)


def test_forwarding_survives_a_restart_and_an_outage(console, store, settings, tmp_path):
    console.secret = add_sensor(store, "s1")
    log = tmp_path / "cowrie.json"
    shutil.copy(FIXTURES / "cowrie.json", log)
    assert forwarder(settings, console, tmp_path, "cowrie", log).once() > 5
    count = len(store.rows("SELECT * FROM commands"))
    assert forwarder(settings, console, tmp_path, "cowrie", log).once() == 0  # position kept

    class Down:
        def post(self, *args, **kwargs):
            raise httpx.ConnectError("down")

    (tmp_path / "cowrie.cursor").unlink()
    broken = forwarder(settings, console, tmp_path, "cowrie", log)
    broken.client = Down()
    with pytest.raises(httpx.ConnectError):
        broken.once()
    assert not (tmp_path / "cowrie.cursor").exists()  # nothing is marked as sent
    forwarder(settings, console, tmp_path, "cowrie", log).once()
    assert len(store.rows("SELECT * FROM commands")) == count  # and nothing is stored twice


def test_reports_work_for_every_engine(store):
    ingest = Ingestor(store)
    now = time.time()
    for reader in (
        CowrieReader(str(FIXTURES / "cowrie.json"), "files01"),
        BeelzebubReader(str(FIXTURES / "beelzebub.log"), "web01"),
    ):
        events, _ = read_all(reader)
        shift = now - events[-1]["ts"] - 5
        events = [e | {"ts": e["ts"] + shift} for e in events]
        assert ingest.accept(events, reader.sensor)[2] == ""
    rows = store.rows("SELECT * FROM sessions ORDER BY started")
    assert {(r["protocol"], r["engine"]) for r in rows} >= {
        ("telnet", "cowrie"),
        ("http", "beelzebub"),
    }
    telnet = next(r for r in rows if r["protocol"] == "telnet")
    report = analyse(store, telnet["id"])
    assert "T1105" in {t["id"] for t in report["techniques"]}


def test_native_engine_as_a_remote_sensor(settings, tmp_path):
    source = Store(settings, str(tmp_path / "sensor.db"))
    source.open_session("abc", "203.0.113.9", 5)
    source.update_session("abc", client="SSH-2.0-x", hassh="h" * 32)
    source.add_auth("abc", "password", "root", "pw", None, True)
    source.add_command("abc", "shell", "id", 0, "model", 12.5, "uid=0")
    source.add_answer("abc", "id", "model", "local:x", 5, 9, (10, 5, 3), 0.001)
    source.add_frames("abc", [(0.5, "o", "uid=0\r\n")])
    source.add_event("abc", "url", "http://e.example/x", "wget")
    source.add_decision("abc", "proposal", "id", False, None, "no")
    source.close()
    target = Store(settings, str(tmp_path / "console.db"))
    reader = NativeReader(str(tmp_path / "sensor.db"), "ssh01")
    events, cursor = reader.read({})
    assert Ingestor(target).accept(events, "ssh01")[1:] == (0, "")
    sid = session_key("ssh01", "abc")
    row = target.one("SELECT * FROM sessions WHERE id=?", (sid,))
    assert (
        row["sensor"] == "ssh01" and row["username"] == "root" and row["hassh"] and not row["ended"]
    )
    for table in ("auth", "commands", "answers", "frames", "events", "decisions"):
        assert len(target.rows(f"SELECT * FROM {table} WHERE session_id=?", (sid,))) == 1, table
    reader.store.update_session("abc", ended=time.time(), end_reason="closed")
    more, cursor = reader.read(cursor)
    assert [e["type"] for e in more] == ["client", "session.end"] and reader.read(cursor)[0] == []
    reader.store.close()
    target.close()


def test_forwarder_settings(settings):
    base = replace(settings, sensor_name="a", sensor_secret="b", sensor_engine="native")
    with pytest.raises(ConfigError, match="https"):
        Forwarder(replace(base, console_url="http://console.example"))
    with pytest.raises(ConfigError):
        Forwarder(replace(base, sensor_engine="other"))
    shown = repr(replace(base, sensor_secret="SECRET-1", proxmox_token_secret="SECRET-2"))
    assert "SECRET" not in shown


def test_old_databases_are_upgraded(settings, tmp_path):
    import sqlite3

    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE sessions(id TEXT PRIMARY KEY, started REAL NOT NULL, ended REAL, ip TEXT NOT NULL, port INTEGER, client TEXT, hassh TEXT, username TEXT, mode TEXT, end_reason TEXT, country TEXT, city TEXT, lat REAL, lon REAL, demo INTEGER NOT NULL DEFAULT 0)")  # fmt: skip
    db.execute("INSERT INTO sessions(id,started,ip) VALUES('old',?, '192.0.2.1')", (time.time(),))
    db.commit()
    db.close()
    store = Store(settings, str(path))
    row = store.one("SELECT * FROM sessions")
    assert row["sensor"] == "local" and row["protocol"] == "ssh"
    store.close()


def test_cut_makes_text_storable():
    assert cut("a\udcffb", 10) == "a\\udcffb" and cut(None) is None and len(cut("x" * 999)) == 500
