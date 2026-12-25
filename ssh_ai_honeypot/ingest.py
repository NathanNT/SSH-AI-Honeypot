"""Files the events of any sensor into the database."""

from __future__ import annotations

import hashlib
import time

from .events import InvalidEvent, validate
from .geo import GeoLookup
from .store import Store

FUTURE = 300  # seconds of clock difference tolerated


def session_key(sensor: str, session: str) -> str:
    """Two sensors may use the same session id: the console has its own."""
    return hashlib.sha256(f"{sensor}\0{session}".encode()).hexdigest()[:16]


class Ingestor:
    def __init__(self, store: Store, geo: GeoLookup | None = None, lures=None):
        self.store, self.geo, self.lures = store, geo or GeoLookup(), lures

    def accept(self, events: list, sensor: str) -> tuple[int, int, str]:
        """Store a batch sent by `sensor`. Returns (stored, already known, first error)."""
        done = known = 0
        error = ""
        now = time.time()
        oldest = now - self.store.settings.retention_days * 86400
        with self.store.group():
            for event in events:
                try:
                    validate(event)
                    if event["sensor"] != sensor:
                        raise InvalidEvent("sensor: not the name of the authenticated sender")
                    if not oldest <= event["ts"] <= now + FUTURE:
                        raise InvalidEvent("ts: outside the retention period or in the future")
                except InvalidEvent as exc:
                    error = error or str(exc)
                    continue
                if self._remember(event):
                    self.apply(event)
                    done += 1
                else:
                    known += 1
        return done, known, error

    def _remember(self, event: dict) -> bool:
        """False if this event was already received: a sensor may send a batch twice."""
        self.store.write(
            "INSERT OR IGNORE INTO seen_events VALUES(?,?)", (event["id"], event["ts"])
        )
        return self.store.one("SELECT changes() AS n")["n"] == 1

    def apply(self, event: dict) -> None:
        store, data, ts, kind = self.store, event["data"], event["ts"], event["type"]
        sid = session_key(event["sensor"], event["session"])
        if store.one("SELECT 1 AS x FROM sessions WHERE id=?", (sid,)) is None:
            ip = event["src"]["ip"]
            store.open_session(
                sid,
                ip,
                event["src"].get("port", 0),
                self.geo.find(ip),
                started=ts,
                sensor=event["sensor"],
                engine=event["engine"],
                protocol=event["protocol"],
                demo=event["engine"] == "simulator",
            )
        handler = getattr(self, "_" + kind.replace(".", "_"))
        handler(sid, ts, data, event)

    # --- one method per event type
    def _session_start(self, sid, ts, d, event):
        self.store.write("UPDATE sessions SET started=MIN(started,?) WHERE id=?", (ts, sid))
        self.store.update_session(sid, **{k: v for k, v in d.items() if v is not None})

    def _session_end(self, sid, ts, d, event):
        self.store.update_session(sid, ended=ts, end_reason=d.get("reason") or "closed")

    def _client(self, sid, ts, d, event):
        names = {"version": "client", "hassh": "hassh"}
        self.store.update_session(sid, **{names[k]: v for k, v in d.items() if v})

    def _auth(self, sid, ts, d, event):
        self.store.add_auth(sid, d["method"], d["username"], d.get("password"), d.get("fingerprint"), d["accepted"], ts)  # fmt: skip
        if d["accepted"]:
            self.store.update_session(sid, username=d["username"] or "")
        if self.lures:
            self.lures.on_auth(self.store, sid, ts, d["username"], d.get("password"), d["accepted"])

    def _command(self, sid, ts, d, event):
        self.store.update_session(sid, mode=d.get("mode") or "shell")
        self.store.add_command(sid, d.get("mode") or "shell", d["line"], d.get("status"), d.get("answer", "local"), d.get("duration_ms"), d.get("output"), ts)  # fmt: skip
        if self.lures:
            self.lures.on_text(self.store, sid, ts, d["line"], d.get("output") or "")

    def _request(self, sid, ts, d, event):
        """A web request is shown and analysed like a command."""
        line = f"{d['method']} {d['path']}"
        if d.get("body"):
            line += "\n" + d["body"]
        self.store.update_session(sid, mode="http")
        self.store.add_command(sid, "http", line, d.get("status"), "local", None, None, ts)
        if self.lures:
            self.lures.on_text(self.store, sid, ts, line, "")

    def _output(self, sid, ts, d, event):
        self.store.add_frames(sid, [(d["t"], d.get("kind", "o"), d["text"])])

    def _file(self, sid, ts, d, event):
        if d["direction"] == "download":
            self.store.add_event(sid, "url", d.get("url") or "", d.get("tool") or event["engine"], ts)  # fmt: skip
        if d["direction"] == "execute":
            self.store.add_event(sid, "execute", d.get("name") or "", d.get("url"), ts)
        if d.get("sha256"):
            self.store.add_event(sid, "upload", d["sha256"], d.get("name") or d["direction"], ts)

    def _tunnel(self, sid, ts, d, event):
        self.store.add_event(sid, "tunnel", d["destination"] or "", None, ts)

    def _persistence(self, sid, ts, d, event):
        self.store.add_event(sid, d["kind"], d.get("value") or "", d.get("note"), ts)

    def _answer(self, sid, ts, d, event):
        self.store.add_answer(sid, d["command"], d["source"], d.get("model"), d.get("ttft_ms"), d.get("total_ms"), d.get("tokens"), d.get("cost") or 0.0, d.get("error"), ts)  # fmt: skip

    def _decision(self, sid, ts, d, event):
        self.store.add_decision(sid, d["stage"], d["command"], d["allowed"], d.get("rule"), d["reason"], d.get("exit"), d.get("duration_ms"), d.get("bytes"), ts)  # fmt: skip
