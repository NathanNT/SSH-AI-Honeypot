"""Alerts, against a local server that plays Discord and Telegram. Nothing leaves this computer."""

import json
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_dashboard import XSS

from ssh_ai_honeypot import alerts
from ssh_ai_honeypot.alerts import Discord, Telegram, Undelivered, Watcher, tame
from ssh_ai_honeypot.cli import main
from ssh_ai_honeypot.config import ConfigError, Settings

SECRET = "S3cr3t-T0ken_abcdefghijklmnop"
WEBHOOK = f"https://discord.com/api/webhooks/123456789/{SECRET}"
BOT = f"12345678:{SECRET}"


class Service:
    """Answers with what the test asks for, and remembers what it got."""

    def __init__(self):
        self.got, self.replies = [], []
        service = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                size = int(self.headers["Content-Length"])
                service.got.append((self.path, json.loads(self.rfile.read(size))))
                status, headers, body, wait = service.replies.pop(0) if service.replies else (204, {}, "", 0)  # fmt: skip
                time.sleep(wait)
                try:
                    self.send_response(status)
                    for name, value in headers.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body.encode())
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def service():
    made = Service()
    yield made
    made.close()


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


@pytest.fixture
def watching(settings, store, service):
    client = alerts.make_client()

    def make(target="discord", **changes):
        chosen = replace(settings, **changes)
        there = Discord(client, WEBHOOK, service.url) if target == "discord" else Telegram(client, BOT, "-100123", service.url)  # fmt: skip
        return Watcher(chosen, store, [there], Clock())

    yield make
    client.close()


def visit(store, sid="s1", ip="192.0.2.1", **extra):
    store.open_session(sid, ip, 1, **extra)


def later(watcher, seconds=alerts.GATHER + 1):
    """Look, wait, then look and send."""
    watcher.turn()
    watcher.clock.now += seconds
    watcher.turn()


def test_a_file_is_told_once(watching, store, service):
    watcher = watching()
    visit(store)
    store.add_file("s1", "in", "sftp", "/tmp/kworker", 1234, "ab" * 32, "kept")
    store.add_file("s1", "in", "sftp", "/tmp/big", 10**9, None, "refused", "file size")
    store.add_file("s1", "in", "sftp", "/tmp/half", 5, None, "interrupted")
    store.add_file("s1", "out", "sftp", "/etc/passwd", 5, None, "taken")
    later(watcher)
    later(watcher)
    assert len(service.got) == 1
    path, body = service.got[0]
    assert path == f"/api/webhooks/123456789/{SECRET}"
    assert body["allowed_mentions"] == {"parse": []} and body["flags"] == 4
    said = body["content"]
    assert "a envoyé 1 fichier, 1 fichier refusé" in said and "`kworker`, 1234 octets" in said
    assert "ab" * 32 in said and "`192.0.2.1`" in said and "`s1`" in said
    assert "half" not in said and "passwd" not in said
    again = Watcher(watcher.settings, store, watcher.targets, watcher.clock)  # a restart
    later(again)
    assert len(service.got) == 1


def test_which_visits_are_told(watching, store, service, monkeypatch):
    watcher = watching(alerts_lang="en")
    now = time.time()
    visit(store, "guesses")
    for _ in range(300):
        store.add_auth("guesses", "password", "root", "hunter2", None, False)
    visit(store, "short")
    store.add_command("short", "exec", "id", 0, "local", 1, "")
    visit(store, "seen")
    store.add_lure_use("seen", "backup-account", "seen")
    visit(store, "marker")
    store.add_lure_use("marker", "agent-marker", "used")
    visit(store, "invented", demo=1)
    store.add_lure_use("invented", "backup-account", "used")
    later(watcher)
    assert not service.got  # nothing here deserves a message, a flood of passwords least of all
    visit(store, "lured")
    store.add_lure_use("lured", "backup-account", "used", "password hunter2")
    visit(store, "stays", started=now - 700)
    store.add_command("stays", "shell", "id", 0, "local", 1, "", now - 690)
    visit(store, "person")
    for n in range(5):
        store.add_command("person", "shell", "ls", 0, "local", 1, "", now + n)
    kinds = {"person": "human"}
    monkeypatch.setattr(alerts, "classify", lambda _s, sid: {"kind": kinds.get(sid, "unknown")})
    later(watcher)
    said = service.got[0][1]["content"]
    assert "3 visits to look at" in said
    for sid, reason in {"lured": "used a planted account", "stays": "long or active visit", "person": "probably a real person"}.items():  # fmt: skip
        part = next(p for p in said.split("•") if f"`{sid}`" in p)
        assert reason in part
    assert "hunter2" not in said


def test_reasons_can_be_chosen(watching, store, service):
    watcher = watching(alerts_on="lure")
    visit(store)
    store.add_file("s1", "in", "sftp", "/tmp/x", 1, "ab" * 32, "kept")
    later(watcher)
    assert not service.got
    for wrong in ("everything", "file,password"):
        with pytest.raises(ConfigError):
            Settings(alerts_on=wrong).validate()


# --- a flood


def test_a_flood_becomes_a_few_messages(watching, store, service):
    watcher = watching(alerts_per_hour=2)
    for n in range(80):
        visit(store, f"s{n}", f"192.0.2.{n}")
        store.add_file(f"s{n}", "in", "sftp", "/tmp/x", 1, "ab" * 32, "kept")
    later(watcher)
    assert len(service.got) == 1
    said = service.got[0][1]["content"]
    assert "80 visites à regarder" in said and "et 75 autres visites" in said
    assert len(said) <= 2000 and said.count("•") == alerts.PER_MESSAGE
    for n in range(80, 90):  # one by one, all along the hour
        visit(store, f"s{n}", f"192.0.2.{n}")
        store.add_file(f"s{n}", "in", "sftp", "/tmp/x", 1, "ab" * 32, "kept", ts=watcher.clock())
        later(watcher)
    assert len(service.got) == 2
    restarted = Watcher(watcher.settings, store, watcher.targets, watcher.clock)
    visit(store, "s99")
    store.add_file("s99", "in", "sftp", "/tmp/x", 1, "ab" * 32, "kept", ts=watcher.clock())
    later(restarted)
    assert len(service.got) == 2  # the cap survives a restart
    watcher.clock.now += 3600
    watcher.turn()
    assert len(service.got) == 3 and "10 visites à regarder" in service.got[2][1]["content"]


def test_visits_are_counted_and_not_their_files(watching, store, service):
    watcher = watching()
    for n in range(60):
        visit(store, f"s{n}", f"192.0.2.{n}")
        for k in range(3):
            store.add_file(f"s{n}", "in", "sftp", f"/tmp/{k}", 1, "ab" * 32, "kept")
    later(watcher)
    said = service.got[0][1]["content"]
    assert "60 visites à regarder" in said and "et 55 autres visites" in said


def test_a_visit_cut_by_a_crash_is_not_a_long_one(watching, store, service):
    watcher = watching()
    now = watcher.clock.now
    for n, sid in enumerate(("done", "cut", "idle")):
        visit(store, sid, started=now - 3000 + n)
        store.add_auth(sid, "password", "root", "x", None, True, ts=now - 2990)
    store.update_session("done", ended=now - 2900, end_reason="closed")
    store.add_command("cut", "shell", "id", 0, "local", 1, "", now - 2800)
    assert store.close_left() == 2 and store.close_left() == 0
    ends = [r["ended"] for r in store.rows("SELECT ended FROM sessions ORDER BY ended")]
    assert ends[0] < ends[1] < ends[2] < now - 2790  # a forwarder reads them in this order
    later(watcher)
    assert not service.got


def test_a_restart_loses_nothing_and_repeats_nothing(watching, store, service):
    """Stopped while visits are gathered, then while the hour allows no message any more."""

    def again(old):
        return Watcher(old.settings, store, old.targets, old.clock)

    watcher = watching(alerts_per_hour=1)
    visit(store, "first")
    store.add_file("first", "in", "sftp", "/x", 1, "ab" * 32, "kept")
    watcher.turn()
    assert not service.got
    watcher = again(watcher)  # within the 20 seconds
    watcher.clock.now += alerts.GATHER + 1
    watcher.turn()
    assert len(service.got) == 1 and "`first`" in service.got[0][1]["content"]
    for sid in ("second", "third"):
        visit(store, sid, started=watcher.clock())
        store.add_file(sid, "in", "sftp", "/x", 1, "ab" * 32, "kept", ts=watcher.clock())
        later(watcher)
        watcher = again(watcher)  # the cap is reached
    watcher.clock.now += 3000
    watcher = again(watcher)
    watcher.turn()
    assert len(service.got) == 1
    watcher.clock.now += 700
    watcher.turn()
    assert len(service.got) == 2
    said = service.got[1][1]["content"]
    assert "2 visites à regarder" in said and "`second`" in said and "`third`" in said
    watcher.clock.now += 3700
    again(watcher).turn()
    assert len(service.got) == 2


def test_two_processes_tell_it_once(watching, store, service):
    first, second = watching(), watching()
    visit(store)
    store.add_file("s1", "in", "sftp", "/x", 1, "ab" * 32, "kept")
    for watcher in (first, second):
        watcher.look()
    for watcher in (first, second):
        watcher.clock.now += alerts.GATHER + 1
        watcher.turn()
    assert len(service.got) == 1


def test_an_erased_visit_is_not_told(watching, store, service):
    watcher = watching()
    visit(store)
    store.add_file("s1", "in", "sftp", "/x", 1, "ab" * 32, "kept")
    watcher.turn()
    store.delete_session("s1")
    later(watcher)
    assert not service.got


def test_somebody_who_stays_without_a_command(watching, store, service):
    watcher = watching()
    now = time.time()
    visit(store, "silent", started=now - 900)
    store.add_auth("silent", "password", "root", "x", None, True)
    visit(store, "outside", started=now - 900)
    store.add_auth("outside", "password", "root", "x", None, False)
    later(watcher)
    said = service.got[0][1]["content"]
    assert "`silent`" in said and "visite longue" in said and "outside" not in said


def test_many_files_of_one_visit_are_one_message(watching, store, service):
    watcher = watching()
    visit(store)
    for n in range(40):
        store.add_file("s1", "in", "sftp", f"/tmp/{n}", 1, f"{n:064x}", "kept")
    later(watcher)
    said = service.got[0][1]["content"]
    assert "a envoyé 40 fichiers" in said and "et 37 autres" in said and len(service.got) == 1


# --- hostile text

NASTY = ["@everyone", "@here", "<@123456>", "<#1>", "```\n**bold**\n```", "`x`", "https://evil.example/x", "[click](https://evil.example)", "evil.sh", "||spoiler||", "\u202egnp.exe", "a\nb\r\x1b[31m", XSS, "</code><a href='https://evil.example'>x</a>", "&lt;b&gt;", "x" * 900, "t.me/evil", "/start", "\\` \\"]  # fmt: skip


@pytest.mark.parametrize("target", ["discord", "telegram"])
def test_hostile_text_stays_text(watching, store, service, target):
    watcher = watching(target)
    for n, name in enumerate(NASTY):
        visit(store, f"s{n}", sensor="@everyone.example")
        store.add_file(f"s{n}", "in", "sftp", name, 1, "ab" * 32, "kept")
        watcher.look()
        body = watcher.targets[0].request(watcher.message([watcher.visit(f"s{n}")], 0))[1]
        said = body.get("content") or body.get("text")
        assert len(said) < 2000 and "@" not in said and "\u202e" not in said and "\x1b" not in said
        assert "https://" not in said and "evil.example" not in said and "evil.sh" not in said
        assert "t.me" not in said
        if target == "discord":
            assert body["allowed_mentions"] == {"parse": []}
            # Outside the code spans, only our own words.
            assert said.count("`") % 2 == 0
            ours = "".join(said.split("`")[::2])
        else:
            assert body["parse_mode"] == "HTML" and body["link_preview_options"]["is_disabled"]
            pieces = said.replace("</code>", "<code>").split("<code>")
            assert len(pieces) % 2 == 1 and "<" not in "".join(pieces)
            ours = "".join(pieces[::2])
        assert not set(ours) & set("*_[]()|<>@#") - set("()"), ours


def test_tame():
    assert tame("192.0.2.1") == "192.0.2.1" and tame("x.tar.gz") == "x[.]tar[.]gz"
    assert tame(None) == "" and len(tame("é" * 500)) == 61


def test_the_address_follows_the_setting(settings, tmp_path, service):
    from ssh_ai_honeypot.store import Store

    hidden = replace(settings, anonymize_ip=True, db_path=str(tmp_path / "other.db"))
    store = Store(hidden)
    visit(store, ip="198.51.100.77")
    store.add_file("s1", "in", "sftp", "/x", 1, "ab" * 32, "kept")
    client = alerts.make_client()
    later(Watcher(hidden, store, [Discord(client, WEBHOOK, service.url)], Clock()))
    assert "`198.51.100.0`" in service.got[0][1]["content"] and "77" not in service.got[0][1]["content"]  # fmt: skip
    client.close()
    store.close()


def test_the_address_is_cut_even_if_it_was_stored_whole(settings, store, service):
    """The setting was turned on afterwards, or for the alerts only."""
    from ssh_ai_honeypot.store import Store

    visit(store, ip="198.51.100.77")
    visit(store, "s2", ip="2001:db8:1:2::77")
    for sid in ("s1", "s2"):
        store.add_file(sid, "in", "sftp", "/x", 1, "ab" * 32, "kept")
    chosen = replace(settings, anonymize_ip=True)
    mine, client = Store(chosen), alerts.make_client()
    later(Watcher(chosen, mine, [Discord(client, WEBHOOK, service.url)], Clock()))
    said = service.got[0][1]["content"]
    assert "`198.51.100.0`" in said and "`2001:db8:1::`" in said and "77" not in said
    client.close()
    mine.close()


# --- a service that is slow, full, wrong or gone


def one_alert(watcher, store):
    visit(store)
    store.add_file("s1", "in", "sftp", "/x", 1, "ab" * 32, "kept")
    later(watcher)


@pytest.mark.parametrize("reply", [(429, {"Retry-After": "30"}, "{}", 0), (429, {}, '{"retry_after": 30.0}', 0), (429, {}, '{"parameters": {"retry_after": 30}}', 0)])  # fmt: skip
def test_a_service_that_asks_to_wait_is_obeyed(watching, store, service, reply):
    watcher = watching()
    service.replies = [reply]
    one_alert(watcher, store)
    for _ in range(5):
        watcher.clock.now += 5
        watcher.turn()
    assert len(service.got) == 1
    watcher.clock.now += 6
    watcher.turn()
    assert len(service.got) == 2 and service.got[0] == service.got[1] and not watcher.outbox


def test_an_absurd_wait_is_not_obeyed(watching):
    import httpx

    for value in ("1e99", "nan", "-5", "soon", "99999999999"):
        answer = httpx.Response(429, headers={"Retry-After": value}, text="[]")
        assert 1 <= Discord.patience(answer) <= alerts.LONGEST


def test_tries_are_bounded(watching, store, service, capsys):
    watcher = watching()
    service.replies = [(500, {}, "", 0)] * 50
    one_alert(watcher, store)
    for _ in range(100):
        watcher.clock.now += 60
        watcher.turn()
    assert len(service.got) == alerts.TRIES and not watcher.outbox
    out = capsys.readouterr().out
    assert "message dropped" in out and SECRET not in out


@pytest.mark.parametrize("status", [301, 302, 307, 400, 401, 403, 404])
def test_a_refusal_is_not_repeated_and_a_redirection_not_followed(watching, store, service, status, capsys):  # fmt: skip
    watcher = watching()
    service.replies = [(status, {"Location": service.url + "/elsewhere"}, "", 0)]
    one_alert(watcher, store)
    watcher.clock.now += 60
    watcher.turn()
    assert [path for path, _ in service.got] == [f"/api/webhooks/123456789/{SECRET}"]
    out = capsys.readouterr().out
    assert "check its settings" in out and SECRET not in out


def test_the_queue_is_bounded(watching, store, service):
    watcher = watching(alerts_per_hour=1000)
    watcher.targets[0].closed_until = watcher.clock() + 10**6  # out for days
    for n in range(300):
        visit(store, f"s{n}")
        store.add_file(f"s{n}", "in", "sftp", "/x", 1, "ab" * 32, "kept", ts=watcher.clock())
        later(watcher)
    assert len(watcher.outbox) <= alerts.WAITING and not service.got


def test_one_service_does_not_hold_the_other(settings, store, service):
    client = alerts.make_client()
    gone = Discord(client, WEBHOOK, "http://127.0.0.1:9")
    there = Telegram(client, BOT, "@channel", service.url)
    watcher = Watcher(settings, store, [gone, there], Clock())
    one_alert(watcher, store)
    assert [path for path, _ in service.got] == [f"/bot{BOT}/sendMessage"]
    assert service.got[0][1]["chat_id"] == "@channel" and len(watcher.outbox) == 1
    client.close()


def test_a_slow_service_is_given_up(service, monkeypatch):
    monkeypatch.setattr(alerts, "TIMEOUT", 0.2)
    client = alerts.make_client()
    service.replies = [(204, {}, "", 2)]
    began = time.time()
    with pytest.raises(Undelivered) as caught:
        Discord(client, WEBHOOK, service.url).send([("x", False)])
    assert time.time() - began < 1.5 and SECRET not in repr(caught.value) + str(caught.value)
    client.close()


def test_the_watcher_survives_its_database(watching, monkeypatch, capsys):
    watcher = watching()
    monkeypatch.setattr(alerts, "EVERY", 0.01)

    def broken():
        broken.count += 1
        raise RuntimeError(f"https://discord.com/{SECRET}")

    broken.count = 0
    watcher.turn = broken
    thread = threading.Thread(target=watcher.run)
    thread.start()
    time.sleep(0.3)
    watcher.stop.set()
    thread.join(5)
    out = capsys.readouterr().out
    assert broken.count > 3 and not thread.is_alive()
    assert out.count("[alerts]") == 1 and SECRET not in out


# --- secrets and settings


def test_secrets_are_never_written(settings, monkeypatch, capsys, caplog):
    chosen = replace(settings, alerts_discord=WEBHOOK, alerts_telegram=BOT, alerts_chat="-1")
    chosen.validate()
    assert SECRET not in repr(chosen)
    for name, value in (("HONEY_ALERTS_DISCORD_WEBHOOK", WEBHOOK.replace("discord.com", "evil.example")), ("HONEY_ALERTS_DISCORD_WEBHOOK", WEBHOOK.replace("https", "http")), ("HONEY_ALERTS_DISCORD_WEBHOOK", WEBHOOK + "/../../x"), ("HONEY_ALERTS_DISCORD_WEBHOOK", "https://discord.com@evil.example/api/webhooks/123456/" + SECRET), ("HONEY_ALERTS_TELEGRAM_TOKEN", f"{BOT}/../x"), ("HONEY_ALERTS_TELEGRAM_TOKEN", BOT)):  # fmt: skip
        with pytest.raises(ConfigError) as caught:
            Settings.from_env({name: value})
        assert SECRET not in str(caught.value)
    import logging

    caplog.set_level(logging.DEBUG)
    client = alerts.make_client()
    with pytest.raises(Undelivered):
        Discord(client, WEBHOOK, "http://127.0.0.1:9").send([("x", False)])
    assert SECRET not in caplog.text
    client.close()


def test_the_command_tries_once(settings, service, monkeypatch, capsys):
    monkeypatch.setenv("HONEY_ALERTS_DISCORD_WEBHOOK", "")
    monkeypatch.setenv("HONEY_ALERTS_TELEGRAM_TOKEN", "")
    assert main(["alerts", "test"]) == 2 and "alerts are off" in capsys.readouterr().err
    client = alerts.make_client()
    good, bad = Discord(client, WEBHOOK, service.url), Telegram(client, BOT, "1", "http://127.0.0.1:9")  # fmt: skip
    assert alerts.test(settings, [good]) == 0 and alerts.test(settings, [good, bad]) == 1
    out = capsys.readouterr().out
    assert "Discord: sent" in out and "Telegram: not sent" in out and SECRET not in out
    assert "Message d'essai" in service.got[0][1]["content"]
    client.close()


def test_the_real_hosts_are_fixed():
    client = alerts.make_client()
    assert Discord(client, WEBHOOK).url.startswith("https://discord.com/api/webhooks/")
    assert Telegram(client, BOT, "1").url.startswith("https://api.telegram.org/bot")
    assert not client.follow_redirects and not client.trust_env
    client.close()


def test_the_exposed_server_does_not_need_them():
    """The module is only imported by the command that sends alerts."""
    import subprocess
    import sys

    code = "import sys, ssh_ai_honeypot.server, ssh_ai_honeypot.dashboard.app; print('ssh_ai_honeypot.alerts' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout.strip() == "False"  # fmt: skip
