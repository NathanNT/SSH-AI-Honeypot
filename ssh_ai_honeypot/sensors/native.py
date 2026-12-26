"""This project's own SSH engine, from its database."""

from __future__ import annotations

import json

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
        erased = self.store.meta("erasures") or "0"
        if cursor.get("erasures", erased) != erased:
            # The numbers of erased rows are given again: start over. The console knows what it has.
            cursor = {}
        cursor["erasures"] = erased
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
                cursor[table] = r["id"]
                built = build(r)
                if built is None:
                    continue
                kind, data = built
                ts = r["ts"] if "ts" in r else r["started"] + r["t"]
                events.append(self.event({**r, "id": r["session_id"]}, ts, kind, data, f"{table}{r['id']}"))  # fmt: skip
        events += self.director(cursor)
        ended = self.store.rows(
            "SELECT * FROM sessions WHERE ended>? AND rowid<=? AND sensor='local' ORDER BY ended LIMIT 200",
            (cursor.get("ended", 0), cursor.get("sessions", 0)),
        )
        for s in ended:
            events.append(self.event(s, s["started"], "client", {"version": s["client"], "hassh": s["hassh"]}, "end"))  # fmt: skip
            events.append(
                self.event(
                    s,
                    s["ended"],
                    "session.end",
                    {"reason": s["end_reason"]} | ({"spoke": True} if s["spoke"] else {}),
                )
            )
            cursor["ended"] = s["ended"]
        return events, cursor

    def director(self, cursor: dict) -> list[dict]:
        """Runs once finished, actions, and every change of a version. The content stays here."""
        out, known = [], cursor.get("sessions", 0)

        def rows(table: str, field: str, order: str) -> list[dict]:
            return self.store.rows(
                f"SELECT t.*, s.ip, s.port FROM {table} t JOIN sessions s ON s.id=t.session_id "  # noqa: S608 - constant names
                f"WHERE t.{field}>? AND s.rowid<=? AND s.sensor='local' ORDER BY t.{order} LIMIT 200",
                (cursor.get(table, 0), known),
            )

        def add(r: dict, ts: float, kind: str, data: dict, key: str) -> None:
            out.append(self.event({**r, "id": r["session_id"]}, ts, kind, data, key))

        for r in rows("director_actions", "id", "id"):
            add(r, r["ts"], "director.action", {"run": r["run_id"], "tool": r["tool"], "summary": cut(r["summary"]), "ok": bool(r["ok"]), "result": cut(r["result"], 1000)}, f"act{r['id']}")  # fmt: skip
            cursor["director_actions"] = r["id"]
        for r in rows("director_versions", "changed", "changed"):
            problems = [{k: cut(v, 300) for k, v in p.items()} for p in json.loads(r["problems"])[:60]]  # fmt: skip
            add(r, r["changed"], "director.version", {"run": r["run_id"], "created": r["created"], "state": r["state"], "note": cut(r["note"]), "shown": r["shown"], "items": [cut(i, 600) for i in json.loads(r["items"])[:80]], "problems": problems}, f"ver{r['id']}")  # fmt: skip
            cursor["director_versions"] = r["changed"]
        for r in rows("director_runs", "ended", "ended"):
            add(r, r["ended"], "director.run", {"run": r["id"], "harness": r["harness"], "model": cut(r["model"]), "state": r["state"], "reason": cut(r["reason"]), "started": r["started"], "cost": r["cost"], "error": cut(r["error"])}, "run" + r["id"])  # fmt: skip
            cursor["director_runs"] = r["ended"]
        return out

    def event(self, s: dict, ts: float, kind: str, data: dict, key: str = "") -> dict:
        return make(self.sensor, self.engine, "ssh", s["id"], s["ip"], s["port"], ts, kind, data, key)  # fmt: skip

    @staticmethod
    def _lure(r: dict) -> tuple[str, dict]:
        return "lure", {"lure": cut(r["lure"], 60), "action": r["action"], "detail": cut(r["detail"])}  # fmt: skip

    @staticmethod
    def _file(r: dict) -> tuple[str, dict]:
        """What is known of a file, never its content."""
        direction = "upload" if r["way"] == "in" else "read"
        return "file", {"direction": direction, "name": cut(r["name"]), "path": cut(r["path"], 1000), "sha256": r["sha256"], "size": r["size"], "tool": r["via"], "outcome": r["state"], "reason": cut(r["reason"])}  # fmt: skip

    @staticmethod
    def _event_row(r: dict) -> tuple[str, dict] | None:
        kind, value, detail = r["kind"], r["value"], r["detail"]
        if kind == "tunnel":
            return "tunnel", {"destination": cut(value)}
        if kind in ("crontab", "account", "credential"):
            return "persistence", {"kind": kind, "value": cut(value, 20000), "note": cut(detail)}
        if kind == "url":
            return "file", {"direction": "download", "url": cut(value, 4000), "tool": cut(detail)}
        if kind == "upload":
            return "file", {"direction": "upload", "sha256": cut(value)}
        if kind != "execute":
            return None  # a subsystem that was refused: nothing for the console
        return "file", {"direction": "execute", "name": cut(value), "url": cut(detail, 4000)}

    TABLES = {  # noqa: RUF012 - fixed table
        "auth": lambda r: ("auth", {"method": r["method"], "username": cut(r["username"]), "password": cut(r["password"]), "fingerprint": cut(r["fingerprint"]), "accepted": bool(r["accepted"])}),
        "commands": lambda r: ("command", {"line": r["line"], "output": r["output"], "mode": r["mode"], "status": r["status"], "duration_ms": r["duration_ms"], "answer": r["source"]}),
        "answers": lambda r: ("answer", {"command": r["command"], "source": r["source"], "model": cut(r["model"]), "ttft_ms": r["ttft_ms"], "total_ms": r["total_ms"], "tokens": [r["tokens_in"], r["tokens_cached"], r["tokens_out"]], "cost": r["cost"], "error": cut(r["error"])}),
        "frames": lambda r: ("output", {"t": max(0, r["t"]), "text": r["data"], "kind": r["kind"]}),
        "lure_uses": lambda r: NativeReader._lure(r),
        "events": lambda r: NativeReader._event_row(r),
        "files": lambda r: NativeReader._file(r),
        "decisions": lambda r: ("decision", {"stage": r["stage"], "command": r["command"], "allowed": bool(r["allowed"]), "rule": r["rule"], "reason": r["reason"], "exit": r["exit"], "duration_ms": r["duration_ms"], "bytes": r["bytes"]}),
    }  # fmt: skip
