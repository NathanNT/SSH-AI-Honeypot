"""Everything the director and the actor exchange, in the database. Nothing else links them."""

from __future__ import annotations

import json
import time

from ..store import Store, clip
from ..vfs import Seen
from .scene import Scene

MAX_SEEN = 8000


class Ledger:
    def __init__(self, store: Store):
        self.store = store

    # --- runs
    def open_run(self, run: str, sid: str, unit: str, harness: str, model: str, reason: str, after: int) -> None:  # fmt: skip
        self.store.write(
            "INSERT INTO director_runs(id,session_id,unit,started,harness,model,state,reason,after) VALUES(?,?,?,?,?,?,'running',?,?)",
            (run, sid, unit, time.time(), harness, model, clip(reason, 300), after),
        )

    def close_run(self, run: str, state: str, cost: float = 0.0, error: str | None = None) -> bool:
        """True the first time only: a late report changes nothing."""
        with self.store.lock:
            before = self.run(run)
            if before is None or before["state"] != "running":
                return False
            self.store.write(
                "UPDATE director_runs SET state=?, ended=?, cost=?, error=? WHERE id=?",
                (state, time.time(), cost, clip(error, 300), run),
            )
        return True

    def run(self, run: str) -> dict | None:
        return self.store.one("SELECT * FROM director_runs WHERE id=?", (run,))

    def add_action(self, run: dict, tool: str, summary: str, ok: bool, result: str) -> None:
        self.store.write(
            "INSERT INTO director_actions(session_id,run_id,ts,tool,summary,ok,result) VALUES(?,?,?,?,?,?,?)",
            (run["session_id"], run["id"], time.time(), tool, clip(summary, 500), int(ok), clip(result, 1000)),
        )  # fmt: skip
        self.store.write("UPDATE director_runs SET actions=actions+1 WHERE id=?", (run["id"],))

    # --- versions
    def save_draft(self, run: dict, version: int | None, scene: Scene, note: str = "", problems=()) -> int:  # fmt: skip
        now, items = time.time(), json.dumps(scene.summary(), ensure_ascii=False)
        found = json.dumps([p.as_dict() for p in problems], ensure_ascii=False)
        if version is None:
            return self.store.write(
                "INSERT INTO director_versions(session_id,unit,run_id,created,changed,state,note,scene,items,problems) VALUES(?,?,?,?,?,'draft',?,?,?,?)",
                (run["session_id"], run["unit"], run["id"], now, now, clip(note, 300), scene.dump(), items, found),
            )  # fmt: skip
        self.store.write(
            "UPDATE director_versions SET changed=?, note=?, scene=?, items=?, problems=? WHERE id=? AND state='draft'",
            (now, clip(note, 300), scene.dump(), items, found, version),
        )
        return version

    def set_state(self, version: int, state: str, problems=None) -> None:
        self.store.write("UPDATE director_versions SET state=?, changed=? WHERE id=?", (state, time.time(), version))  # fmt: skip
        if problems is not None:
            text = json.dumps([p.as_dict() for p in problems], ensure_ascii=False)
            self.store.write("UPDATE director_versions SET problems=? WHERE id=?", (text, version))

    def publish(self, run: str, version: int) -> bool:
        """In one step with the state of the run: a run that is over publishes nothing."""
        with self.store.lock:
            self.store.write(
                "UPDATE director_versions SET state='published', changed=? WHERE id=? AND state='draft' "
                "AND EXISTS(SELECT 1 FROM director_runs WHERE id=? AND state='running')",
                (time.time(), version, run),
            )
            row = self.store.one("SELECT state FROM director_versions WHERE id=?", (version,))
        return bool(row and row["state"] == "published")

    def withdraw(self, version: int) -> bool:
        """Undo a publication: the visitor falls back on the version before."""
        row = self.store.one("SELECT state FROM director_versions WHERE id=?", (version,))
        if not row or row["state"] != "published":
            return False
        self.set_state(version, "withdrawn")
        return True

    def published(self, unit: str) -> dict | None:
        return self.store.one(
            "SELECT * FROM director_versions WHERE unit=? AND state='published' ORDER BY id DESC LIMIT 1",
            (unit,),
        )

    def published_id(self, unit: str) -> int:
        row = self.store.one("SELECT MAX(id) AS n FROM director_versions WHERE unit=? AND state='published'", (unit,))  # fmt: skip
        return (row and row["n"]) or 0

    def mark_shown(self, version: int) -> None:
        self.store.write("UPDATE director_versions SET shown=?, changed=? WHERE id=?", (time.time(), time.time(), version))  # fmt: skip

    # --- what the visitor has seen
    def add_seen(self, sid: str, unit: str, news: list[tuple[str, str, str]]) -> None:
        with self.store.group():
            for kind, name, value in news:
                self.store.write(
                    "INSERT OR IGNORE INTO director_seen(session_id,unit,kind,name,value) VALUES(?,?,?,?,?)",
                    (sid, unit, kind, clip(name, 1100), value),
                )

    def seen(self, unit: str) -> Seen:
        rows = self.store.rows("SELECT kind,name,value FROM director_seen WHERE unit=? ORDER BY id LIMIT ?", (unit, MAX_SEEN + 1))  # fmt: skip
        out = Seen(full=len(rows) > MAX_SEEN)
        for r in rows:
            if r["kind"] == "full":
                out.full = True
            else:
                out.add(r["kind"], r["name"], r["value"])
        return out

    # --- commands proposed for the disposable VM
    def propose(self, run: dict, argv: list[str]) -> int:
        return self.store.write(
            "INSERT INTO director_proposals(session_id,run_id,ts,argv,state) VALUES(?,?,?,?,'waiting')",
            (run["session_id"], run["id"], time.time(), json.dumps(argv)),
        )

    def proposal(self, number: int) -> dict | None:
        return self.store.one("SELECT * FROM director_proposals WHERE id=?", (number,))

    def waiting(self, sid: str) -> dict | None:
        return self.store.one(
            "SELECT * FROM director_proposals WHERE session_id=? AND state='waiting' AND ts>? ORDER BY id LIMIT 1",
            (sid, time.time() - 30),
        )

    def answer(self, number: int, state: str, output: str = "", status: int | None = None) -> None:
        self.store.write(
            "UPDATE director_proposals SET state=?, output=?, exit=? WHERE id=?",
            (state, clip(output, 8000), status, number),
        )
