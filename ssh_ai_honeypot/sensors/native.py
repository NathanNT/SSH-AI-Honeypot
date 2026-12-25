"""This project's own SSH engine, from its database."""

from __future__ import annotations

from ..config import Settings
from ..events import cut, make
from ..store import Store

BATCH = 400


class NativeReader:
    engine = "native"

    def __init__(self, path: str, sensor: str):
        self.sensor = sensor
        self.store = Store(Settings(db_path=path), path)

    def read(self, cursor: dict, limit: int = BATCH) -> tuple[list[dict], dict]:
        """Rows added since the cursor, one position per table. A session is sent before its rows."""
        cursor, events = dict(cursor), []
        rows = self.store.rows(
            "SELECT rowid AS n, * FROM sessions WHERE rowid>? AND sensor='local' ORDER BY rowid LIMIT ?",
            (cursor.get("sessions", 0), 100),
        )
        for s in rows:
            events.append(self.event(s, s["started"], "session.start", {"arm": s["arm"]}))
            events.append(self.event(s, s["started"], "client", {"version": s["client"], "hassh": s["hassh"]}))  # fmt: skip
            cursor["sessions"] = s["n"]
        for table, build in self.TABLES.items():
            rows = self.store.rows(
                f"SELECT t.*, s.ip, s.port, s.started FROM {table} t JOIN sessions s ON s.id=t.session_id "  # noqa: S608 - constant names
                "WHERE t.id>? AND s.rowid<=? AND s.sensor='local' ORDER BY t.id LIMIT ?",
                (cursor.get(table, 0), cursor.get("sessions", 0), limit),
            )
            for r in rows:
                kind, data = build(r)
                ts = r["ts"] if "ts" in r else r["started"] + r["t"]
                events.append(self.event({**r, "id": r["session_id"]}, ts, kind, data, f"{table}{r['id']}"))  # fmt: skip
                cursor[table] = r["id"]
        ended = self.store.rows(
            "SELECT * FROM sessions WHERE ended>? AND rowid<=? AND sensor='local' ORDER BY ended LIMIT 200",
            (cursor.get("ended", 0), cursor.get("sessions", 0)),
        )
        for s in ended:
            events.append(self.event(s, s["started"], "client", {"version": s["client"], "hassh": s["hassh"]}, "end"))  # fmt: skip
            events.append(self.event(s, s["ended"], "session.end", {"reason": s["end_reason"]}))
            cursor["ended"] = s["ended"]
        return events, cursor

    def event(self, s: dict, ts: float, kind: str, data: dict, key: str = "") -> dict:
        return make(self.sensor, self.engine, "ssh", s["id"], s["ip"], s["port"], ts, kind, data, key)  # fmt: skip

    @staticmethod
    def _event_row(r: dict) -> tuple[str, dict]:
        kind, value, detail = r["kind"], r["value"], r["detail"]
        if kind == "tunnel":
            return "tunnel", {"destination": cut(value)}
        if kind in ("crontab", "account", "credential"):
            return "persistence", {"kind": kind, "value": cut(value, 20000), "note": cut(detail)}
        if kind == "url":
            return "file", {"direction": "download", "url": cut(value, 4000), "tool": cut(detail)}
        if kind == "upload":
            return "file", {"direction": "upload", "sha256": cut(value)}
        return "file", {"direction": "execute", "name": cut(value), "url": cut(detail, 4000)}

    TABLES = {  # noqa: RUF012 - fixed table
        "auth": lambda r: ("auth", {"method": r["method"], "username": cut(r["username"]), "password": cut(r["password"]), "fingerprint": cut(r["fingerprint"]), "accepted": bool(r["accepted"])}),
        "commands": lambda r: ("command", {"line": r["line"], "output": r["output"], "mode": r["mode"], "status": r["status"], "duration_ms": r["duration_ms"], "answer": r["source"]}),
        "answers": lambda r: ("answer", {"command": r["command"], "source": r["source"], "model": cut(r["model"]), "ttft_ms": r["ttft_ms"], "total_ms": r["total_ms"], "tokens": [r["tokens_in"], r["tokens_cached"], r["tokens_out"]], "cost": r["cost"], "error": cut(r["error"])}),
        "frames": lambda r: ("output", {"t": max(0, r["t"]), "text": r["data"], "kind": r["kind"]}),
        "events": lambda r: NativeReader._event_row(r),
        "decisions": lambda r: ("decision", {"stage": r["stage"], "command": r["command"], "allowed": bool(r["allowed"]), "rule": r["rule"], "reason": r["reason"], "exit": r["exit"], "duration_ms": r["duration_ms"], "bytes": r["bytes"]}),
    }  # fmt: skip
