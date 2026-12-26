"""Read queries behind the pages."""

from __future__ import annotations

import json
import time

from ..actors import classify
from ..ai.intent import HELD, KEPT
from ..analysis import intent_of, sent, techniques_in, techniques_of_file
from ..journeys import AGENT, journeys
from ..store import Store
from . import story

DAY = 86400
SCALE = 180  # seconds that a rhythm shows: the same for all, so that rows compare
QUIET = 86400  # seconds without news from a decoy before we say so
MAX_WATCHED = 1000  # sessions of a day that are read one by one
REMEMBERED = 900  # seconds during which a finished session is not read again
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
    real = store.one("SELECT 1 AS x FROM sessions WHERE demo=0 LIMIT 1")
    for s in sessions:
        s["day"] = time.strftime("%Y-%m-%d", time.gmtime(min(max(s["started"], 0), 4e9)))
        s["invented"] = bool(real and s["demo"])  # said on each row only where both kinds are mixed
        commands = store.rows("SELECT line, ts FROM commands WHERE session_id=? ORDER BY id LIMIT 300", (s["id"],))  # fmt: skip
        events = store.rows("SELECT kind,value FROM events WHERE session_id=? LIMIT 300", (s["id"],))  # fmt: skip
        auth = store.one("SELECT COUNT(*) AS n, COALESCE(MAX(accepted),0) AS ok FROM auth WHERE session_id=?", (s["id"],))  # fmt: skip
        files = store.rows("SELECT way,path FROM files WHERE session_id=? ORDER BY id LIMIT 300", (s["id"],))  # fmt: skip
        seen = set().union(*techniques_in([c["line"] for c in commands]), *map(techniques_of_file, files))  # fmt: skip
        s["intent"], s["severity"] = intent_of(seen, commands, [*events, *sent(files)], bool(auth["ok"]))  # fmt: skip
        s["file"] = bool(sent(files))
        s["actor"] = classify(store, s["id"])["kind"]
        s["commands"], s["tries"] = len(commands), auth["n"]
        s["last"] = commands[-1]["line"] if commands else ""
        s["telling"] = story.telling([c["line"] for c in commands]) or (files[0]["path"][:300] if files else "")  # fmt: skip
        used = store.rows("SELECT DISTINCT lure, action FROM lure_uses WHERE session_id=? AND lure NOT LIKE 'scene:%'", (s["id"],))  # fmt: skip
        s["lure"] = any(u["action"] != "seen" and u["lure"] != AGENT for u in used)
        s["marker"] = any(u["action"] != "seen" and u["lure"] == AGENT for u in used)
        s["prepared"] = bool(store.one("SELECT 1 AS x FROM director_versions WHERE session_id=? AND state='published' LIMIT 1", (s["id"],)))  # fmt: skip
        times = [c["ts"] - s["started"] for c in commands]
        s["length"] = (s["ended"] or max([time.time(), *(c["ts"] for c in commands)])) - s[
            "started"
        ]
        s["rhythm"] = story.rhythm(times, SCALE)
        s["reasons"] = story.reasons(s)
        s["score"] = story.weigh(s)
        if not s["username"]:
            last = store.one("SELECT username FROM auth WHERE session_id=? ORDER BY id DESC LIMIT 1", (s["id"],))  # fmt: skip
            s["username"] = last["username"] if last else ""
    return sessions


# Inside: past the login, or reading the site, which has none. The others are still at the door.
ACTED = "(EXISTS(SELECT 1 FROM commands c WHERE c.session_id=sessions.id) OR EXISTS(SELECT 1 FROM files f WHERE f.session_id=sessions.id))"  # fmt: skip
ENTERED = "(s.protocol='http' OR EXISTS(SELECT 1 FROM auth a WHERE a.session_id=s.id AND a.accepted=1) OR EXISTS(SELECT 1 FROM commands c WHERE c.session_id=s.id))"  # fmt: skip


def inside(store: Store) -> tuple[int, int]:
    """(in the decoy, at the door)"""
    row = store.one(f"SELECT COUNT(*) AS n, COALESCE(SUM({ENTERED}),0) AS yes FROM sessions s WHERE s.ended IS NULL")  # fmt: skip  # noqa: S608 - constant
    return row["yes"], row["n"] - row["yes"]


def live(store: Store) -> list[dict]:
    return enrich(store, store.rows(f"SELECT * FROM sessions s WHERE s.ended IS NULL AND {ENTERED} ORDER BY s.started DESC LIMIT 50"))  # fmt: skip  # noqa: S608 - constant


def watch(store: Store, group_of: dict[str, str], memory: dict[str, tuple[float, dict]] | None = None) -> dict:  # fmt: skip
    """The last day: what deserves a look, and what the rest is made of.

    `memory` keeps the finished sessions that were read before: on a busy day, only the new ones cost.
    """
    since, memory = time.time() - DAY, {} if memory is None else memory
    rows = store.rows(f"SELECT * FROM sessions WHERE started>? AND {ACTED} ORDER BY started DESC LIMIT ?", (since, MAX_WATCHED))  # fmt: skip  # noqa: S608 - constant
    limit = time.time() - REMEMBERED
    for sid in [k for k, (made, _) in memory.items() if made < limit]:
        del memory[sid]
    fresh = enrich(store, [s for s in rows if s["id"] not in memory])
    memory |= {s["id"]: (time.time(), s) for s in fresh if s["ended"]}
    read = {s["id"]: s for s in fresh}
    rows = [read.get(s["id"]) or memory[s["id"]][1] for s in rows]
    total = store.one("SELECT COUNT(*) AS n FROM sessions WHERE started>?", (since,))["n"]
    silent = store.one(f"SELECT COUNT(*) AS n FROM sessions WHERE started>? AND NOT {ACTED}", (since,))["n"]  # fmt: skip  # noqa: S608 - constant
    found = story.worth([s for s in rows if s["ended"]], group_of)
    chosen = sum(1 + s["alike"] for s in found)
    live = sum(1 for s in rows if not s["ended"])
    last = store.one("SELECT ended FROM sessions WHERE ended IS NOT NULL ORDER BY ended DESC LIMIT 1")  # fmt: skip
    return {"found": found, "rest": max(0, silent + len(rows) - chosen - live), "silent": silent, "unread": total - silent - len(rows), "total": total, "last": last["ended"] if last else None}  # fmt: skip


def tail(store: Store, s: dict, lines: int = 3) -> list[dict]:
    """The end of what a visitor has on screen, for a small live view."""
    rows = store.rows("SELECT line, output FROM commands WHERE session_id=? ORDER BY id DESC LIMIT ?", (s["id"], lines))  # fmt: skip
    return [{"line": r["line"][:200], "output": "\n".join((r["output"] or "").rstrip().split("\n")[-5:])[-400:]} for r in reversed(rows)]  # fmt: skip


def elsewhere(store: Store, s: dict) -> dict:
    """Where else this visitor was seen: same address, or a planted account carried along."""
    same = store.rows("SELECT id, started, sensor, protocol FROM sessions WHERE ip=? AND id!=? ORDER BY started DESC LIMIT 6", (s["ip"], s["id"]))  # fmt: skip
    count = store.one("SELECT COUNT(*) AS n FROM sessions WHERE ip=? AND id!=?", (s["ip"], s["id"]))["n"]  # fmt: skip
    carries = store.one("SELECT 1 AS x FROM lure_uses WHERE session_id=? AND lure!=? AND lure NOT LIKE 'scene:%' LIMIT 1", (s["id"], AGENT))  # fmt: skip
    path = next((j for j in journeys(store) if any(x["id"] == s["id"] for x in j["steps"])), None) if carries else None  # fmt: skip
    return {"same": same, "count": count, "path": path if path and len(path["steps"]) > 1 else None}


def health(store: Store, settings) -> list[dict]:
    """What the operator has to fix. Empty when the decoy is fine."""
    now, out = time.time(), []
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    for scope, spent, cap in (
        ("day", store.spent("global", day), settings.budget_global_day),
        ("month", store.spent("global", day[:7]), settings.budget_global_month),
    ):
        if cap and spent >= cap * 0.9:
            out.append({"key": f"health.cap.{scope}", "value": "", "href": "/answers"})
    calls = store.one("SELECT COUNT(*) AS n, COALESCE(SUM(error IS NOT NULL OR source='fallback'),0) AS bad FROM (SELECT error, source FROM answers WHERE ts>? AND source IN ('model','fallback') AND COALESCE(error,'') NOT LIKE ? AND COALESCE(error,'') NOT LIKE ? ORDER BY id DESC LIMIT 50)", (now - 3600, KEPT + "%", HELD + "%"))  # fmt: skip
    if calls["n"] >= 5 and calls["bad"] * 2 >= calls["n"]:
        out.append({"key": "health.models", "value": "", "href": "/answers"})
    for x in store.rows("SELECT name, last_seen, rejected FROM sensors WHERE enabled=1 ORDER BY name"):  # fmt: skip
        if not x["last_seen"] or now - x["last_seen"] > QUIET:
            out.append({"key": "health.silent", "value": x["name"], "href": "/data"})
    return out


def decoys(store: Store) -> list[dict]:
    """Every decoy that sent something or should, with its state and its last sign of life.

    Only "silent" is a problem, and health() reports it too: a decoy that is switched on and says nothing.
    """
    known = {x["name"]: x for x in store.rows("SELECT name, last_seen, enabled FROM sensors")}
    seen = {x["sensor"]: x["t"] for x in store.rows("SELECT sensor, MAX(started) AS t FROM sessions GROUP BY sensor")}  # fmt: skip
    real = {x["sensor"] for x in store.rows("SELECT DISTINCT sensor FROM sessions WHERE demo=0")}
    out = []
    for name in sorted({*known, *seen}, key=lambda n: (n != "local", n)):
        x = known.get(name)
        last = (x and x["last_seen"]) or seen.get(name)
        if name == "local":
            state = "local"  # nobody tells us whether it runs
        elif not x:
            state = "invented" if name not in real else "unknown"
        elif not x["enabled"]:
            state = "off"
        else:
            state = "silent" if not x["last_seen"] or time.time() - x["last_seen"] > QUIET else "good"  # fmt: skip
        out.append({"name": name, "last": last, "state": state})
    return out


def parts(store: Store) -> list[dict]:
    """The optional parts of the decoy, and when each of them last did something."""
    queries = {"decoy.models": ("SELECT MAX(ts) AS t FROM answers WHERE model IS NOT NULL", "/answers"), "nav.sandbox": ("SELECT MAX(ts) AS t FROM decisions", "/sandbox"), "nav.director": ("SELECT MAX(started) AS t FROM director_runs", "/director")}  # fmt: skip
    return [{"key": k, "last": store.one(q)["t"], "href": href} for k, (q, href) in queries.items()]


def sessions(store: Store, search: str = "", only_shell: bool = False, page: int = 0, size: int = 40, live: bool = False):  # fmt: skip
    where, args = ["1=1"], []
    if search:
        like = "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append(
            "(ip LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR id=? OR EXISTS("
            "SELECT 1 FROM commands c WHERE c.session_id=sessions.id AND c.line LIKE ? ESCAPE '\\'))"
        )
        args += [like, like, search, like]
    if live:
        where.append("ended IS NULL")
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
        "live": inside(store)[0],
        "sessions": row["n"],
        "sources": row["ips"],
        "logins": store.one("SELECT COUNT(*) AS n FROM auth WHERE ts>?", (since,))["n"],
        "spoke": store.one(
            "SELECT COUNT(DISTINCT session_id) AS n FROM answers WHERE error LIKE ?", (KEPT + "%",)
        )["n"],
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
    peak = max(1, *counts.values()) if counts else 1
    return [
        {"hour": time.strftime("%H:00", time.gmtime(start + i * 3600)), "n": counts.get(start // 3600 + i, 0), "share": counts.get(start // 3600 + i, 0) / peak}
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


def files(store: Store, limit: int = 200) -> list[dict]:
    """Files that visitors sent, newest first, with how many times each content came."""
    rows = store.rows(
        "SELECT f.*, s.ip, s.sensor, s.demo, CASE WHEN f.sha256 IS NULL THEN 1 ELSE "
        "(SELECT COUNT(*) FROM files g WHERE g.sha256=f.sha256 AND g.way='in') END AS times "
        "FROM files f JOIN sessions s ON s.id=f.session_id WHERE f.way='in' ORDER BY f.ts DESC, f.id DESC LIMIT ?",
        (limit,),
    )
    return rows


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
