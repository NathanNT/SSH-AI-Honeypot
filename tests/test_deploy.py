"""The platform's files against its documentation: a setting that is promised must arrive."""

import json
import re
import time
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from ssh_ai_honeypot.cli import main
from ssh_ai_honeypot.config import Settings
from ssh_ai_honeypot.ingest import Ingestor, session_key
from ssh_ai_honeypot.sensors import BeelzebubReader, CowrieReader, NativeReader
from ssh_ai_honeypot.sensors.clean import clean
from ssh_ai_honeypot.store import Store
from ssh_ai_honeypot.world import World

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
FILES = ("deploy/docker-compose.yml", "deploy/director.yml")
SEED = "a-seed-for-the-tests-0001"


def services() -> dict[str, dict]:
    """name -> merged definition over both files, as `docker compose -f a -f b` does for environments."""
    out = {}
    for name in FILES:
        for service, made in yaml.safe_load((ROOT / name).read_text("utf-8"))["services"].items():
            known = out.setdefault(service, {"environment": {}})
            known["environment"] |= made.get("environment") or {}
            out[service] = {**made, **known}
    return out


def given() -> dict[str, set[str]]:
    """Setting of .env -> services that receive it, under the same name."""
    out = {}
    for service, made in services().items():
        for key, value in made["environment"].items():
            if re.match(r"\$\{" + key + r"\b", str(value)):
                out.setdefault(key, set()).add(service)
    return out


def table(lang: str) -> dict[str, set[str]]:
    text = (ROOT / f"docs/{lang}/platform.md").read_text("utf-8")
    rows = re.findall(r"(?m)^\| ((?:`[A-Z_]+`(?:, )?)+) \| ((?:`[a-z0-9-]+`(?:, )?)+) \|", text)
    return {name: set(re.findall(r"`([a-z0-9-]+)`", where)) for names, where in rows for name in re.findall(r"`([A-Z_]+)`", names)}  # fmt: skip


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_documented_settings_reach_the_services(lang):
    assert table(lang) == given()


def test_every_other_setting_named_on_the_page_is_used_by_the_files():
    text = "".join((ROOT / name).read_text("utf-8") for name in FILES)
    for lang in ("en", "fr"):
        page = (ROOT / f"docs/{lang}/platform.md").read_text("utf-8")
        for name in set(re.findall(r"HONEY_[A-Z_]+[A-Z]", page)):
            assert "${" + name in text, name


def test_privacy_settings_reach_everything_that_stores_visitors():
    """Every service that opens a database of visitors follows the same rules."""
    found = given()
    keepers = {n for n, s in services().items() if s["environment"].get("HONEY_DB_PATH", "").endswith(("honeypot.db", "console.db"))}  # fmt: skip
    assert keepers == {"web01-ssh", "collector", "dashboard", "director", "alerts"}
    for name in ("HONEY_STORE_PASSWORDS", "HONEY_ANONYMIZE_IP", "HONEY_RETENTION_DAYS"):
        reached = found[name] | {n for n, s in services().items() if s["environment"].get(name)}
        assert keepers <= reached, name
    assert "web01-ssh" in found["HONEY_WORLD_AGENT_MARKER"]


# --- what the settings then do


def test_the_agent_marker_can_be_removed():
    from ssh_ai_honeypot.persona import Persona
    from ssh_ai_honeypot.world import from_settings

    for on in (True, False):
        s = Settings(world_seed=SEED, world_marker=on)
        text = Persona(s, from_settings(s)).base["/srv/doc/LISEZMOI.txt"].content
        assert ("qf-inventaire" in text) is on


def test_planted_accounts_are_followed_without_clear_passwords(tmp_path):
    """With HONEY_STORE_PASSWORDS=none the sensor sends no password: it tells itself what it recognised."""
    world = World(SEED)
    settings = Settings(db_path=str(tmp_path / "d.db"), store_passwords="none", anonymize_ip=True)
    decoy = Store(settings)
    lure = world.lures["deploy-account"]
    decoy.open_session("s1", "203.0.113.77", 1)
    decoy.add_auth("s1", "password", "deploy", lure.password, None, True)
    world.on_auth(decoy, "s1", None, "deploy", lure.password, True)
    events, _ = NativeReader(settings.db_path, "web01-ssh").read({})
    assert lure.password not in json.dumps(events) and "203.0.113.77" not in json.dumps(events)
    console = Store(Settings(db_path=":memory:"))
    done, _, error = Ingestor(console, lures=world).accept(events, "web01-ssh")
    assert done == len(events) and not error
    uses = console.rows("SELECT lure,action FROM lure_uses WHERE session_id=?", (session_key("web01-ssh", "s1"),))  # fmt: skip
    assert uses == [{"lure": "deploy-account", "action": "used"}]
    decoy.close()


def test_forwarding_goes_on_after_an_erasure(tmp_path):
    """SQLite gives the numbers of erased rows again: the position of the forwarder must follow."""
    decoy = Store(Settings(db_path=str(tmp_path / "d.db")))
    console = Store(Settings(db_path=":memory:"))
    ingest, reader = Ingestor(console), NativeReader(str(tmp_path / "d.db"), "web01-ssh")

    def visit(sid, ip, count):
        decoy.open_session(sid, ip, 1)
        for i in range(count):
            decoy.add_command(sid, "shell", f"echo {sid} {i}", 0, "local", 1.0, "")

    visit("one", "203.0.113.1", 2)
    visit("two", "203.0.113.2", 5)
    events, cursor = reader.read({})
    ingest.accept(events, "web01-ssh")
    decoy.delete_ip("203.0.113.2")
    console.delete_ip("203.0.113.2")
    visit("three", "203.0.113.3", 9)
    events, cursor = reader.read(cursor)
    _done, _known, error = ingest.accept(events, "web01-ssh")
    assert not error
    lines = [r["line"] for r in console.rows("SELECT line FROM commands ORDER BY line")]
    assert lines == sorted([f"echo one {i}" for i in range(2)] + [f"echo three {i}" for i in range(9)])  # fmt: skip
    assert not console.rows("SELECT 1 FROM sessions WHERE ip='203.0.113.2'")  # does not come back
    decoy.close()


# --- the logs of the other engines


@pytest.fixture
def logs(tmp_path):
    (tmp_path / "log/cowrie").mkdir(parents=True)
    (tmp_path / "lib/cowrie/tty").mkdir(parents=True)
    a, b = "203.0.113.40", "198.51.100.9"

    def row(ip, session, day, **more):
        return json.dumps({"session": session, "src_ip": ip, "timestamp": f"2026-12-{day:02d}T10:00:00.000000Z", "protocol": "ssh", **more})  # fmt: skip

    lines = [
        row(a, "aaaaaaaaaaaa", 20, eventid="cowrie.login.failed", username="x", password="p-of-a"),
        row(b, "bbbbbbbbbbbb", 1, eventid="cowrie.login.failed", username="x", password="old-b"),
        row(b, "cccccccccccc", 21, eventid="cowrie.login.failed", username="x", password="p-of-b"),
        json.dumps({"session": "aaaaaaaaaaaa", "eventid": "cowrie.log.closed", "ttylog": "var/lib/cowrie/tty/feed01", "timestamp": "2026-12-20T10:01:00Z"}),
    ]  # fmt: skip
    (tmp_path / "log/cowrie/cowrie.json").write_text("\n".join(lines) + "\n")
    (tmp_path / "log/cowrie/cowrie.json.2026-12-01").write_text(lines[0] + "\n")
    (tmp_path / "log/cowrie/cowrie.log").write_text(f"New connection: {a}:1 [session: aaaaaaaaaaaa]\n[aaaaaaaaaaaa] CMD: id\nNew connection: {b}:2 [session: cccccccccccc]\nfrom 1{a}0 stays\n")  # fmt: skip
    (tmp_path / "lib/cowrie/tty/feed01").write_bytes(b"recording")
    (tmp_path / "lib/cowrie/tty/other").write_bytes(b"recording")
    web = {"event": {"DateTime": "2026-12-21T10:00:00Z", "SourceIp": a, "RemoteAddr": a + ":1", "Protocol": "HTTP", "ID": "1"}}  # fmt: skip
    (tmp_path / "beelzebub.log").write_text(json.dumps(web) + "\n" + '{"level":"info","msg":"ready"}\n')  # fmt: skip
    (tmp_path / "userdb.txt").write_text(a + "\n")
    return tmp_path


def everything(folder) -> str:
    return "".join(p.read_text("utf-8", "replace") for p in folder.rglob("*") if p.is_file() and p.name != "userdb.txt")  # fmt: skip


def test_an_address_is_erased_from_the_other_engines(logs):
    removed = clean(logs, ip="203.0.113.40")
    text = everything(logs)
    assert "203.0.113.40:" not in text and "p-of-a" not in text and "aaaaaaaaaaaa" not in text
    assert (
        "p-of-b" in text and "old-b" in text and "ready" in text and "1203.0.113.400 stays" in text
    )
    assert not (logs / "lib/cowrie/tty/feed01").exists() and (logs / "lib/cowrie/tty/other").exists()  # fmt: skip
    assert (logs / "userdb.txt").read_text() == "203.0.113.40\n"  # a setting, not a log
    assert removed["lines"] == 6 and removed["files"] == 1
    assert clean(logs, ip="203.0.113.40") == {"lines": 0, "files": 0}


def test_old_lines_are_erased(logs):
    from datetime import UTC, datetime

    now = datetime(2026, 12, 26, tzinfo=UTC).timestamp()
    clean(logs, days=10, now=now)
    text = everything(logs)
    assert "old-b" not in text and "p-of-b" in text and "p-of-a" in text


def record(session, ip="198.51.100.9", day=21, **more):
    return json.dumps({"session": session, "src_ip": ip, "timestamp": f"2026-12-{day:02d}T10:00:00Z", **more}, ensure_ascii=False)  # fmt: skip


NOW = 1798243200.0  # 26 December 2026


@pytest.mark.parametrize("cut", ["\r", "\x85", "\x0c", "\u2028"])
def test_a_visitor_cannot_choose_what_is_erased(logs, cut):
    """Only a line feed ends a line: what a visitor typed is not a record of its own."""
    log = logs / "log/cowrie/cowrie.log"
    fake = '{"session":"cccccccccccc","timestamp":"2001-01-01T00:00:00Z","ttylog":"tty/other"}'
    log.write_text(f"2026-12-21T10:00:00.000000Z [HoneyPotSSHTransport,1,192.0.2.7] CMD: echo {cut}{fake}\n", "utf-8", newline="")  # fmt: skip
    clean(logs, days=10, now=NOW)
    assert "p-of-b" in everything(logs) and (logs / "lib/cowrie/tty/other").exists()


def test_the_whole_line_is_erased(logs):
    web = {"event": {"DateTime": "2026-12-21T10:00:00Z", "SourceIp": "203.0.113.40", "Password": "one\x85secret-end"}}  # fmt: skip
    (logs / "beelzebub.log").write_text(json.dumps(web, ensure_ascii=False) + "\n", "utf-8")
    clean(logs, ip="203.0.113.40")
    assert "secret-end" not in everything(logs)


def test_a_hostile_line_does_not_stop_the_cleaning(logs):
    with (logs / "log/cowrie/cowrie.json").open("a", newline="") as f:
        f.write('{"a":' + "[" * 200_000 + "\n" + "[" * 200_000 + "\n")
    clean(logs, ip="203.0.113.40")
    assert "p-of-a" not in everything(logs)


def test_a_shared_recording_stays(logs):
    """Cowrie names recordings after their content: two visitors can have the same one."""
    with (logs / "log/cowrie/cowrie.json").open("a") as f:
        f.write(record("cccccccccccc", ttylog="tty/feed01") + "\n")
    assert clean(logs, ip="203.0.113.40")["files"] == 0
    assert (logs / "lib/cowrie/tty/feed01").exists()


def test_mapped_addresses_are_the_same(logs):
    with (logs / "log/cowrie/cowrie.json").open("a") as f:
        f.write(record("eeeeeeeeeeee", "::ffff:203.0.113.40", password="p-mapped") + "\n")
    (logs / "log/cowrie/cowrie.log").write_text("from ::ffff:203.0.113.40 here\nfrom 1203.0.113.40\n")  # fmt: skip
    clean(logs, ip="::ffff:203.0.113.40")
    text = everything(logs)
    assert "p-mapped" not in text and "p-of-a" not in text and text.count("113.40") == 1


def test_old_text_lines_are_erased_with_what_follows(logs):
    """The text log names no session in most lines, and shows the passwords."""
    (logs / "log/cowrie/cowrie.log").write_text(
        "2026-12-01T10:00:00.000000Z [HoneyPotSSHTransport,1,192.0.2.7] login attempt [b'x'/b'old-pass'] failed\n"
        "rest-of-it\n"
        "2026-12-21T10:00:00+0000 [HoneyPotSSHTransport,1,192.0.2.7] login attempt [b'x'/b'new-pass'] failed\n"
    )  # fmt: skip
    clean(logs, days=10, now=NOW)
    text = everything(logs)
    assert "old-pass" not in text and "rest-of-it" not in text and "new-pass" in text


def test_large_logs_do_not_fill_the_memory(logs):
    import tracemalloc

    row = record("cccccccccccc", password="x" * 200) + "\n"
    with (logs / "log/cowrie/cowrie.json").open("a") as f:
        for i in range(30_000):
            f.write(row if i % 3 else row.replace("198.51.100.9", "203.0.113.40"))
    size = (logs / "log/cowrie/cowrie.json").stat().st_size
    tracemalloc.start()
    done = clean(logs, ip="192.0.2.200")
    assert done["lines"] == 0 and (logs / "log/cowrie/cowrie.json").stat().st_size == size
    done = clean(logs, days=300, now=NOW)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 3_000_000 and done["lines"] == 0


def test_the_forwarder_reads_on_after_the_retention(tmp_path):
    """When every session is erased, SQLite numbers the next ones from 1 again."""
    path = str(tmp_path / "decoy.db")
    store, now = Store(Settings(db_path=path)), time.time()
    reader = NativeReader(path, "web01-ssh")

    def visit(sid, started):
        store.open_session(sid, "203.0.113.5", 1, {}, started=started)
        store.add_command(sid, "exec", f"echo {sid}", 0, "local", 1.0, "", started)

    for i in range(5):
        visit(f"old{i}", now - 90 * 86400)
    _events, cursor = reader.read({})
    assert store.purge() == 5
    for i in range(3):
        visit(f"new{i}", now)
    events, cursor = reader.read(cursor)
    assert {e["session"] for e in events} == {"new0", "new1", "new2"}
    visit("older", now - 90 * 86400)
    reader.read(cursor)
    before = store.meta("erasures")
    visit("last", now)
    store.purge()  # what remains is newer: nothing to send again
    assert store.meta("erasures") == before
    store.close()


def test_the_forwarder_carries_on_after_a_cleaning(logs):
    reader = CowrieReader(str(logs / "log/cowrie/cowrie.json"), "files01")
    first, cursor = reader.read({})
    clean(logs, ip="203.0.113.40")
    with (logs / "log/cowrie/cowrie.json").open("a") as f:
        f.write(json.dumps({"session": "dddddddddddd", "src_ip": "192.0.2.1", "timestamp": "2026-12-22T10:00:00Z", "eventid": "cowrie.session.connect"}) + "\n")  # fmt: skip
    again, _ = reader.read(cursor)
    ids = {e["id"] for e in first}
    assert [e["session"] for e in again if e["id"] not in ids] == ["dddddddddddd"]


def test_the_command(logs, capsys, monkeypatch):
    monkeypatch.chdir(logs)
    assert main(["clean-logs", str(logs)]) == 2  # neither an address nor an age
    assert main(["clean-logs", str(logs), "--ip", "203.0.113.40"]) == 0
    assert "6 lines" in capsys.readouterr().out
    assert main(["clean-logs", str(logs), "--ip", "not-an-address"]) == 2


def test_quiet_web_visits_do_not_keep_an_address(tmp_path):
    """The forwarder's position file held the address of the last visitors until somebody else came."""
    log = tmp_path / "beelzebub.log"
    log.write_text((FIXTURES / next(p.name for p in FIXTURES.glob("*eelzebub*"))).read_text("utf-8"))  # fmt: skip
    events, cursor = [], {}
    reader = BeelzebubReader(str(log), "web01-http")
    while True:
        more, cursor = reader.read(cursor)
        if not more:
            break
        events += more
    assert "203.0.113." not in json.dumps(cursor)
    starts = [e for e in events if e["type"] == "session.start"]
    assert starts and len(starts) == len([e for e in events if e["type"] == "session.end"])


def test_the_data_page_says_where_else_to_erase(settings, store):
    from starlette.testclient import TestClient

    from ssh_ai_honeypot.collector import add_sensor
    from ssh_ai_honeypot.dashboard.app import Dashboard

    client = TestClient(Dashboard(replace(settings, dash_lang="en"), store, "test only password").app, base_url="http://127.0.0.1:8787")  # fmt: skip
    client.post("/login", data={"user": "admin", "password": "test only password"})
    assert "keeps its own data" not in client.get("/data").text
    add_sensor(store, "files01")
    assert "keeps its own data" in client.get("/data").text
