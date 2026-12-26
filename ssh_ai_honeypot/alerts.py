"""A few messages to Discord or Telegram when a visit deserves it: `ssh-ai-honeypot alerts run`.

This is a process of its own, which reads the database like the dashboard does. The exposed server never
waits for it, does not know its secrets, and goes on when it stops. On a platform with several decoys, it
runs next to the console and speaks for all of them.

What a visitor wrote is hostile here too: a message holds little of it, cleaned, cut, inside a code span,
so that it calls nobody, formats nothing and opens nothing. No password is ever part of a message.
"""

from __future__ import annotations

import html
import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from .actors import classify
from .ai.intent import KEPT
from .config import DISCORD, ConfigError, Settings, words
from .sanitize import visible
from .store import Store

DISCORD_HOST, TELEGRAM_HOST = "https://discord.com", "https://api.telegram.org"
EVERY = 5.0  # seconds between two looks at the database
WINDOW = 3600  # seconds: older events are no news, for instance after a stop
GATHER = 20  # seconds during which what a visit does goes into the same message
ENOUGH = 4  # commands before saying who it may be
BUSY = 40  # commands that make a visit active, however short
PER_MESSAGE = 5  # visits described in one message
WAITING = 50  # messages that a silent service has not taken yet; past it, the oldest go
TRIES = 5  # for one message
TIMEOUT = 5.0  # seconds for the service to answer
LONGEST = 900  # seconds that we accept to wait when a service asks for it
SLEEP = 600  # seconds without a try after a refusal that will not change by itself
MAX_TEXT = 1800  # characters, under the limit of both services
SHOWN_FILES = 3

WORDS = {
    "fr": {
        "file.1": "a envoyé 1 fichier", "file.n": "a envoyé {n} fichiers", "refused.1": "1 fichier refusé", "refused.n": "{n} fichiers refusés",
        "person": "probablement une vraie personne", "lure": "a utilisé un compte piège", "long": "visite longue ou active", "model": "a parlé au modèle",
        "head.1": "Une visite à regarder", "head.n": "{n} visites à regarder", "more.1": "et 1 autre visite", "more.n": "et {n} autres visites",
        "session": "session", "on": "leurre", "test": "Message d'essai du leurre SSH. Les alertes fonctionnent.",
        "bytes": "octets", "others": "et {n} autres",
    },
    "en": {
        "file.1": "sent 1 file", "file.n": "sent {n} files", "refused.1": "1 file refused", "refused.n": "{n} files refused",
        "person": "probably a real person", "lure": "used a planted account", "long": "long or active visit", "model": "spoke to the model",
        "head.1": "A visit to look at", "head.n": "{n} visits to look at", "more.1": "and 1 more visit", "more.n": "and {n} more visits",
        "session": "session", "on": "decoy", "test": "Test message from the SSH decoy. Alerts work.",
        "bytes": "bytes", "others": "and {n} more",
    },
}  # fmt: skip


def tame(value, limit: int = 60) -> str:
    """Hostile text for a chat: one short line, no mention, no link, nothing that closes a code span."""
    text = visible(str(value or ""))[: limit * 4]
    text = re.sub(r"\s+", " ", text).replace("`", "'").replace("@", "\uff20")
    text = re.sub(r"(?i)h(tt)p(s?):", r"hxxp\2:", text)
    text = text.replace(".", "[.]") if re.search(r"\.[^\W\d]{2,}", text) else text
    return text[:limit] + ("…" if len(text) > limit else "")


@dataclass
class Visit:
    """What there is to say of one session."""

    sid: str
    ip: str
    sensor: str
    reasons: list[str] = field(default_factory=list)
    files: list[dict] = field(default_factory=list)


class Undelivered(Exception):
    """`wait` seconds before another try; None when trying again is useless."""

    def __init__(self, why: str, wait: float | None = 0.0):
        super().__init__(why)
        self.wait = wait


class Channel:
    """One service. An address with a secret in it never leaves this class, not even in an error."""

    name = ""

    def __init__(self, client: httpx.Client):
        self.client = client
        self.closed_until = 0.0

    def request(self, lines: list[tuple[str, bool]]) -> tuple[str, dict]:
        raise NotImplementedError

    def send(self, lines: list[tuple[str, bool]]) -> None:
        """`lines`: pieces of text, and whether each one comes from a visitor."""
        url, body = self.request(lines)
        try:
            answer = self.client.post(url, json=body)
        except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
            # Its text may quote the address: only the kind of failure is kept.
            raise Undelivered(type(exc).__name__) from None
        if answer.status_code == 429:
            raise Undelivered("429", self.patience(answer))
        if answer.status_code in (408, 425) or answer.status_code >= 500:
            raise Undelivered(str(answer.status_code))
        if not 200 <= answer.status_code < 300:  # a redirection is a refusal too
            raise Undelivered(str(answer.status_code), None)

    @staticmethod
    def patience(answer: httpx.Response) -> float:
        """How long the service asks us to wait, within reason."""
        found: list = [answer.headers.get("retry-after")]
        try:
            body = answer.json()
            found += [body.get("retry_after"), (body.get("parameters") or {}).get("retry_after")]
        except (ValueError, AttributeError):
            pass
        seconds = []
        for value in found:
            try:
                seconds.append(float(value))
            except (TypeError, ValueError):
                continue
        return min(LONGEST, max([1.0, *(s for s in seconds if s == s)]))


class Discord(Channel):
    name = "Discord"

    def __init__(self, client: httpx.Client, webhook: str, host: str = DISCORD_HOST):
        super().__init__(client)
        number, token = DISCORD.fullmatch(webhook).groups()
        self.url = f"{host}/api/webhooks/{number}/{token}"

    def request(self, lines):
        text = "".join(f"`{x}`" if hostile and x else x for x, hostile in lines)
        # 4: no preview of a link, if one ever got through.
        return self.url, {"content": text[:MAX_TEXT + 200], "allowed_mentions": {"parse": []}, "flags": 4}  # fmt: skip


class Telegram(Channel):
    name = "Telegram"

    def __init__(self, client: httpx.Client, token: str, chat: str, host: str = TELEGRAM_HOST):
        super().__init__(client)
        self.url, self.chat = f"{host}/bot{token}/sendMessage", chat

    def request(self, lines):
        text = "".join(f"<code>{html.escape(x)}</code>" if hostile and x else html.escape(x) for x, hostile in lines)  # fmt: skip
        return self.url, {"chat_id": self.chat, "text": text, "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}  # fmt: skip


def channels(settings: Settings, client: httpx.Client) -> list[Channel]:
    out: list[Channel] = []
    if settings.alerts_discord:
        out.append(Discord(client, settings.alerts_discord))
    if settings.alerts_telegram:
        out.append(Telegram(client, settings.alerts_telegram, settings.alerts_chat))
    return out


def make_client() -> httpx.Client:
    # At level INFO, these libraries write whole addresses: here, that would be the secret.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    return httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False)


class Watcher:
    """Looks at the database, decides, writes, sends. What waits and what was said stay in the database."""

    def __init__(self, settings: Settings, store: Store, targets: list[Channel], clock: Callable[[], float] = time.time):  # fmt: skip
        self.settings, self.store, self.targets, self.clock = settings, store, targets, clock
        self.words = WORDS[settings.alerts_lang]
        self.wanted = words(settings.alerts_on)
        # A restart goes on from the last look; a first start does not tell the past.
        self.looked = float(store.meta("alerts") or clock() - 600)
        self.known: set[str] = set()  # spares the database a question
        self.judged: dict[str, tuple[int, str]] = {}  # session -> (commands, who), read once
        # (target, message, tries, not before): in memory, for a message is sent once at most.
        self.outbox: list[tuple[Channel, list, int, float]] = []
        self.stop = threading.Event()
        self.said = ""

    # --- what to tell
    def look(self) -> None:
        """What is new since the last look: each file, and once per visit for the other reasons."""
        now = self.clock()
        since = max(self.looked - 60, now - WINDOW)
        if "file" in self.wanted:
            for f in self.store.rows("SELECT f.id, f.session_id FROM files f JOIN sessions s ON s.id=f.session_id WHERE s.demo=0 AND way='in' AND state!='interrupted' AND ts>? AND NOT EXISTS(SELECT 1 FROM alerts a WHERE a.key='file:'||f.id||':'||f.session_id) ORDER BY f.id LIMIT 500", (since,)):  # fmt: skip
                self.add(f["session_id"], "file", f"file:{f['id']}:{f['session_id']}")
        if "lure" in self.wanted:
            for u in self.store.rows("SELECT DISTINCT session_id FROM lure_uses u JOIN sessions s ON s.id=u.session_id WHERE s.demo=0 AND action!='seen' AND ts>? AND lure NOT LIKE 'scene:%' AND lure!='agent-marker' LIMIT 500", (since,)):  # fmt: skip
                self.add(u["session_id"], "lure", f"lure:{u['session_id']}")
        if "model" in self.wanted:
            for a in self.store.rows("SELECT DISTINCT session_id FROM answers w JOIN sessions s ON s.id=w.session_id WHERE s.demo=0 AND w.error LIKE ? AND w.ts>? LIMIT 500", (KEPT + "%", since)):  # fmt: skip
                self.add(a["session_id"], "model", f"model:{a['session_id']}")
        if {"person", "long"} & set(self.wanted):
            self.visits(now, since)
        if now - self.looked > 30:
            self.looked = now
            self.store.set_meta("alerts", str(now))

    def visits(self, now: float, since: float) -> None:
        """Those who came in, even if they typed nothing: somebody may only look at files, or wait."""
        rows = self.store.rows(
            "SELECT s.id, s.started, s.ended, (SELECT COUNT(*) FROM commands c WHERE c.session_id=s.id) AS n FROM sessions s "
            "WHERE s.demo=0 AND (s.ended IS NULL OR s.ended>?) AND s.started>? AND (EXISTS(SELECT 1 FROM commands c WHERE c.session_id=s.id) "
            "OR EXISTS(SELECT 1 FROM auth a WHERE a.session_id=s.id AND a.accepted=1)) ORDER BY s.started DESC LIMIT 300",
            (since, now - 86400),
        )
        for s in rows:
            length = (s["ended"] or now) - s["started"]
            if "long" in self.wanted and (length >= self.settings.alerts_long * 60 or s["n"] >= BUSY):  # fmt: skip
                self.add(s["id"], "long", f"long:{s['id']}")
            if "person" in self.wanted and s["n"] >= ENOUGH:
                known = self.judged.get(s["id"])
                if known is None or known[0] != s["n"]:
                    known = self.judged[s["id"]] = (s["n"], classify(self.store, s["id"])["kind"])
                if known[1] == "human":
                    self.add(s["id"], "person", f"person:{s['id']}")
        if len(self.judged) > 2000:
            self.judged.clear()

    def add(self, sid: str, reason: str, key: str) -> None:
        """Waits for its message from now on, whatever happens to this process."""
        if key in self.known:
            return
        if len(self.known) > 20000:
            self.known.clear()
        self.known.add(key)
        self.store.write("INSERT OR IGNORE INTO alerts VALUES(?,?,?,?,NULL)", (key, sid, reason, self.clock()))  # fmt: skip

    # --- how to tell it
    def left(self) -> int:
        """Messages that this hour still allows, counted in the database: a restart changes nothing."""
        used = self.store.one("SELECT COUNT(*) AS n FROM alerts WHERE session_id IS NULL AND said>?", (self.clock() - 3600,))["n"]  # fmt: skip
        return self.settings.alerts_per_hour - used

    def visit(self, sid: str) -> Visit:
        s = self.store.one("SELECT ip, sensor FROM sessions WHERE id=?", (sid,))
        told = self.store.rows("SELECT key, reason FROM alerts WHERE session_id=? AND said IS NULL ORDER BY ts", (sid,))  # fmt: skip
        reasons = list(dict.fromkeys(a["reason"] for a in told))
        wanted = [int(a["key"].split(":")[1]) for a in told if a["reason"] == "file"]
        files = [f for n in wanted if (f := self.store.one("SELECT name,size,sha256,state FROM files WHERE id=?", (n,)))]  # fmt: skip
        # The setting of this process counts too: the addresses may have been stored whole.
        return Visit(sid, self.store.ip(s["ip"]), s["sensor"], reasons, files)

    def message(self, visits: list[Visit], more: int) -> list[tuple[str, bool]]:
        w, count = self.words, len(visits) + more
        out = [(w["head.1"] if count == 1 else w["head.n"].format(n=count), False)]
        for v in visits:
            out += [("\n• ", False), (tame(v.ip, 45), True), (" ", False)]
            if v.sensor != "local":
                out += [(f"({w['on']} ", False), (tame(v.sensor, 40), True), (") ", False)]
            kept = [f for f in v.files if f["state"] == "kept"]
            others = len(v.files) - len(kept)
            said = []
            if kept:
                said.append(w["file.1"] if len(kept) == 1 else w["file.n"].format(n=len(kept)))
            if others:
                said.append(w["refused.1"] if others == 1 else w["refused.n"].format(n=others))
            said += [w[r] for r in v.reasons if r != "file"]
            out.append((", ".join(said), False))
            for f in kept[:SHOWN_FILES]:
                out += [("\n   ", False), (tame(f["name"]), True), (f", {f['size']} {w['bytes']}, SHA-256 ", False), (tame(f["sha256"], 64), True)]  # fmt: skip
            if len(kept) > SHOWN_FILES:
                out.append(("\n   " + w["others"].format(n=len(kept) - SHOWN_FILES), False))
            out += [(f"\n   {w['session']} ", False), (tame(v.sid, 40), True)]
        if more:
            out.append(("\n" + (w["more.1"] if more == 1 else w["more.n"].format(n=more)), False))
        return out

    def write(self) -> bool:
        """One message for every visit that waited long enough, best first, if the hour allows it.

        Written and marked as told in one step: another process, or this one after a restart, has nothing
        left to tell twice.
        """
        now = self.clock()
        with self.store.exclusive():
            waiting = self.store.rows("SELECT session_id FROM alerts WHERE said IS NULL GROUP BY session_id HAVING MIN(ts)<=? ORDER BY COUNT(DISTINCT reason) DESC, MIN(ts)", (now - GATHER,))  # fmt: skip
            if not waiting or self.left() <= 0:
                return False
            shown = [self.visit(w["session_id"]) for w in waiting[:PER_MESSAGE]]
            text = self.message(shown, len(waiting) - len(shown))
            while len("".join(x for x, _ in text)) > MAX_TEXT and len(shown) > 1:
                shown.pop()
                text = self.message(shown, len(waiting) - len(shown))
            db = self.store.db
            db.executemany("UPDATE alerts SET said=? WHERE session_id=? AND said IS NULL", [(now, w["session_id"]) for w in waiting])  # fmt: skip
            db.execute("INSERT INTO alerts VALUES(?,NULL,'message',?,?)", (f"message:{now:.6f}", now, now))  # fmt: skip
        self.post(text)
        return True

    def post(self, text: list[tuple[str, bool]]) -> None:
        self.outbox += [(target, text, 0, 0.0) for target in self.targets]
        del self.outbox[:-WAITING]

    # --- how to send it
    def deliver(self) -> None:
        """One try for each message whose time has come."""
        now, kept = self.clock(), []
        for target, text, tries, after in self.outbox:
            if now < max(after, target.closed_until):
                kept.append((target, text, tries, after))
                continue
            try:
                target.send(text)
            except Undelivered as exc:
                tries += 1
                if exc.wait is None:
                    target.closed_until = now + SLEEP
                    self.say(f"{target.name} refuses the message ({exc}): check its settings")
                elif tries >= TRIES:
                    self.say(f"{target.name} does not answer ({exc}): message dropped")
                else:
                    wait = max(exc.wait, 2.0 * 3 ** (tries - 1))
                    if exc.wait:  # the service limits us: nothing at all goes there meanwhile
                        target.closed_until = now + wait
                    kept.append((target, text, tries, now + wait))
        self.outbox = kept

    def say(self, text: str) -> None:
        if text != self.said:
            print(f"[alerts] {text}", flush=True)
        self.said = text

    def turn(self) -> None:
        self.look()
        self.write()
        self.deliver()

    def run(self) -> None:
        purged = 0.0
        while not self.stop.wait(EVERY):
            try:
                self.turn()
                if self.clock() - purged > 3600:
                    purged = self.clock()
                    self.store.write("DELETE FROM alerts WHERE said<?", (purged - 2 * 86400,))
            except Exception as exc:  # a locked database, an odd row: the next look may do better
                self.say(f"{type(exc).__name__}, next look in a moment")


def need(settings: Settings) -> list[Channel]:
    found = channels(settings, make_client())
    if not found:
        raise ConfigError("alerts are off: set HONEY_ALERTS_DISCORD_WEBHOOK, or HONEY_ALERTS_TELEGRAM_TOKEN and HONEY_ALERTS_TELEGRAM_CHAT")  # fmt: skip
    return found


def test(settings: Settings, targets: list[Channel] | None = None) -> int:
    """One harmless message to each service, at once, and what each of them answered."""
    failed = 0
    for target in targets or need(settings):
        try:
            target.send([(WORDS[settings.alerts_lang]["test"], False)])
            print(f"{target.name}: sent")
        except Undelivered as exc:
            failed = 1
            print(f"{target.name}: not sent ({exc})")
    return failed


def run(settings: Settings) -> None:
    import signal

    targets = need(settings)
    store = Store(settings)
    watcher = Watcher(settings, store, targets)
    for name in ("SIGINT", "SIGTERM"):
        signal.signal(getattr(signal, name), lambda *_: watcher.stop.set())
    print(f"Alerts to {', '.join(t.name for t in targets)}: {', '.join(watcher.wanted)}, {settings.alerts_per_hour} messages per hour at most", flush=True)  # fmt: skip
    watcher.run()
    store.close()
