"""Read queries behind the pages."""

from __future__ import annotations

import json
import time

from ..actors import classify
from ..analysis import intent_of, techniques_in
from ..store import Store

DAY = 86400
SOURCES = ("local", "cache", "model", "sandbox", "fallback")


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def enrich(store: Store, sessions: list[dict]) -> list[dict]:
    """Add the command count, intent and severity to rows of `sessions`."""
    for s in sessions:
        commands = store.rows("SELECT line FROM commands WHERE session_id=? ORDER BY id LIMIT 300", (s["id"],))  # fmt: skip
        events = store.rows("SELECT kind,value FROM events WHERE session_id=? LIMIT 300", (s["id"],))  # fmt: skip
        auth = store.one("SELECT COUNT(*) AS n, COALESCE(MAX(accepted),0) AS ok FROM auth WHERE session_id=?", (s["id"],))  # fmt: skip
        seen = set().union(*techniques_in([c["line"] for c in commands]))
        s["intent"], s["severity"] = intent_of(seen, commands, events, bool(auth["ok"]))
        s["actor"] = classify(store, s["id"])["kind"]
        s["commands"], s["tries"] = len(commands), auth["n"]
        s["last"] = commands[-1]["line"] if commands else ""
        if not s["username"]:
            last = store.one("SELECT username FROM auth WHERE session_id=? ORDER BY id DESC LIMIT 1", (s["id"],))  # fmt: skip
            s["username"] = last["username"] if last else ""
    return sessions


def live(store: Store) -> list[dict]:
    return enrich(store, store.rows("SELECT * FROM sessions WHERE ended IS NULL ORDER BY started DESC LIMIT 50"))  # fmt: skip


def sessions(store: Store, search: str = "", only_shell: bool = False, page: int = 0, size: int = 40):  # fmt: skip
    where, args = ["1=1"], []
    if search:
        like = "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append(
            "(ip LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR id=? OR EXISTS("
            "SELECT 1 FROM commands c WHERE c.session_id=sessions.id AND c.line LIKE ? ESCAPE '\\'))"
        )
        args += [like, like, search, like]
    if only_shell:
        where.append("EXISTS(SELECT 1 FROM commands c WHERE c.session_id=sessions.id)")
    # `where` only holds the constant fragments above; every value is bound.
    sql = (
        f"SELECT * FROM sessions WHERE {' AND '.join(where)} ORDER BY started DESC LIMIT ? OFFSET ?"  # noqa: S608
    )
    rows = store.rows(sql, (*args, size + 1, page * size))
    return enrich(store, rows[:size]), len(rows) > size


def figures(store: Store) -> dict:
    now, since = time.time(), time.time() - DAY
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    row = store.one("SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM sessions WHERE started>?", (since,))  # fmt: skip
    return {
        "live": store.one("SELECT COUNT(*) AS n FROM sessions WHERE ended IS NULL")["n"],
        "sessions": row["n"],
        "sources": row["ips"],
        "logins": store.one("SELECT COUNT(*) AS n FROM auth WHERE ts>?", (since,))["n"],
        "cost": store.spent("global", day),
        "cost_month": store.spent("global", day[:7]),
    }


def activity(store: Store) -> list[dict]:
    start = int(time.time() // 3600 - 23) * 3600
    counts = {
        int(r["h"]): r["n"]
        for r in store.rows(
            "SELECT CAST(started/3600 AS INTEGER) AS h, COUNT(*) AS n FROM sessions WHERE started>=? GROUP BY h",
            (start,),
        )
    }
    return [
        {"hour": time.strftime("%H:00", time.gmtime(start + i * 3600)), "n": counts.get(start // 3600 + i, 0)}
        for i in range(24)
    ]  # fmt: skip


def answer_sources(store: Store) -> list[dict]:
    rows = store.rows("SELECT source, COUNT(*) AS n FROM commands WHERE ts>? GROUP BY source", (time.time() - 7 * DAY,))  # fmt: skip
    counts = {r["source"]: r["n"] for r in rows}
    total = sum(counts.values())
    return [{"key": k, "n": counts.get(k, 0), "share": counts.get(k, 0) / total if total else 0} for k in SOURCES]  # fmt: skip


def places(store: Store) -> list[dict]:
    return store.rows(
        "SELECT country, city, lat, lon, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM sessions "
        "WHERE started>? AND lat IS NOT NULL GROUP BY country, city, lat, lon ORDER BY n DESC LIMIT 200",
        (time.time() - 7 * DAY,),
    )


def top_commands(store: Store, limit: int = 8) -> list[dict]:
    return store.rows("SELECT line, COUNT(*) AS n FROM commands WHERE ts>? GROUP BY line ORDER BY n DESC, line LIMIT ?", (time.time() - 7 * DAY, limit))  # fmt: skip


def credentials(store: Store) -> dict:
    base = (
        "FROM auth WHERE method='password'"  # constant fragment, nothing is interpolated from input
    )
    return {
        "passwords": store.rows(f"SELECT password AS a, COUNT(*) AS n, SUM(accepted) AS ok {base} GROUP BY password ORDER BY n DESC, a LIMIT 25"),
        "users": store.rows(f"SELECT username AS a, COUNT(*) AS n, SUM(accepted) AS ok {base} GROUP BY username ORDER BY n DESC, a LIMIT 25"),
        "pairs": store.rows(f"SELECT username AS a, password AS b, COUNT(*) AS n, SUM(accepted) AS ok, COUNT(DISTINCT session_id) AS s {base} GROUP BY username,password ORDER BY n DESC, a, b LIMIT 60"),
    }  # fmt: skip


def models(store: Store) -> list[dict]:
    rows = store.rows("SELECT * FROM answers WHERE model IS NOT NULL AND source='model' ORDER BY id DESC LIMIT 20000")  # fmt: skip
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(r["model"], []).append(r)
    out = []
    for name, items in groups.items():
        good = [r for r in items if not r["error"]]
        first = [r["ttft_ms"] for r in good if r["ttft_ms"] is not None]
        total = [r["total_ms"] for r in good if r["total_ms"] is not None]
        out.append(
            {
                "model": name,
                "calls": len(items),
                "errors": len(items) - len(good),
                "ttft50": percentile(first, 0.5),
                "ttft95": percentile(first, 0.95),
                "total50": percentile(total, 0.5),
                "total95": percentile(total, 0.95),
                "tokens": [sum(r[k] or 0 for r in items) for k in ("tokens_in", "tokens_cached", "tokens_out")],
                "cost": sum(r["cost"] or 0 for r in items),
            }
        )  # fmt: skip
    return sorted(out, key=lambda m: -m["calls"])


def failures(store: Store) -> list[dict]:
    return store.rows("SELECT * FROM answers WHERE error IS NOT NULL OR source IN ('fallback','budget') ORDER BY ts DESC, id DESC LIMIT 30")  # fmt: skip


def decisions(store: Store, sid: str | None = None) -> list[dict]:
    if sid:
        return store.rows("SELECT * FROM decisions WHERE session_id=? ORDER BY id", (sid,))
    return store.rows("SELECT * FROM decisions ORDER BY ts DESC, id DESC LIMIT 200")


# --- the director
def director_runs(store: Store, sid: str | None = None) -> list[dict]:
    where, args = ("WHERE r.session_id=?", (sid,)) if sid else ("", ())
    rows = store.rows(
        "SELECT r.*, s.ip, s.sensor, s.demo, "  # noqa: S608 - constant fragments
        "(SELECT COUNT(*) FROM director_versions v WHERE v.run_id=r.id AND v.state='published') AS published, "
        "(SELECT COUNT(*) FROM director_versions v WHERE v.run_id=r.id AND v.problems!='[]') AS blocked, "
        "(SELECT COUNT(*) FROM director_actions a WHERE a.run_id=r.id) AS steps "
        f"FROM director_runs r JOIN sessions s ON s.id=r.session_id {where} ORDER BY r.started DESC LIMIT 100",
        args,
    )
    for r in rows:
        r["reasons"] = [x for x in (r["reason"] or "").split(", ") if x]
    return rows


def director(store: Store) -> dict:
    since = time.time() - DAY
    row = store.one("SELECT COUNT(*) AS n, COALESCE(SUM(cost),0) AS cost FROM director_runs WHERE started>?", (since,))  # fmt: skip
    versions = store.one("SELECT COALESCE(SUM(state='published'),0) AS yes, COALESCE(SUM(problems!='[]'),0) AS no FROM director_versions WHERE created>?", (since,))  # fmt: skip
    return {"runs": director_runs(store), "day": row, "versions": versions}


def director_run(store: Store, run: str) -> dict | None:
    row = store.one("SELECT r.*, s.ip, s.sensor, s.demo FROM director_runs r JOIN sessions s ON s.id=r.session_id WHERE r.id=?", (run,))  # fmt: skip
    if row is None:
        return None
    row["reasons"] = [x for x in (row["reason"] or "").split(", ") if x]
    versions = store.rows("SELECT * FROM director_versions WHERE run_id=? ORDER BY id DESC", (run,))
    for v in versions:
        v["items"], v["problems"] = json.loads(v["items"]), json.loads(v["problems"])
        v["scene"] = json.loads(v["scene"]) if v["scene"] else None
    actions = store.rows("SELECT * FROM director_actions WHERE run_id=? ORDER BY id LIMIT 300", (run,))  # fmt: skip
    return {"run": row, "versions": versions, "actions": actions}
