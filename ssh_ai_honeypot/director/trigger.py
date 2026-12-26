"""Decides, by fixed rules, which session deserves a run of the director. Most do not."""

from __future__ import annotations

import time

import re2

from ..actors import classify
from ..ai.intent import KEPT
from ..config import Settings
from ..store import Store

NEW_COMMANDS = 3  # since the last run on the same session
RULES = [
    # points, what the visitor did, pattern on the typed line
    (3, "database", re2.compile(r"\b(?:mysql|mariadb|mysqldump|psql|mongo)\b")),
    (3, "settings with credentials", re2.compile(r"\.env\b|wp-config|config\.(?:php|ya?ml|json|ini)|settings\.py|\.my\.cnf|\.pgpass|credentials")),
    (2, "other machines", re2.compile(r"\b(?:ssh|scp|nc|ncat|telnet|ping|curl|wget)\b[^\n]*(?:quervalis|10\.20\.0\.|\bdb0?1\b|\bfiles0?1\b)|/etc/hosts\b")),
    (2, "search for secrets", re2.compile(r"\bgrep\b[^\n]*(?:pass|secret|token|key)|\bfind\b[^\n]*(?:\.env|\.conf|\.sql|\.key|id_rsa|backup)")),
    (1, "company files", re2.compile(r"/srv\b|/var/www\b|/opt\b|/var/backups\b|/home/\w+")),
    (1, "history of others", re2.compile(r"\.bash_history")),
]  # fmt: skip


def score(store: Store, sid: str) -> tuple[int, list[str]]:
    lines = [r["line"] for r in store.rows("SELECT line FROM commands WHERE session_id=? ORDER BY id DESC LIMIT 60", (sid,))]  # fmt: skip
    points, reasons = 0, []
    for value, reason, pattern in RULES:
        if any(pattern.search(line[:2000]) for line in lines):
            points += value
            reasons.append(reason)
    if len(lines) >= 8:
        points += 1
        reasons.append("stays")
    if classify(store, sid)["kind"] == "script":
        points -= 3
        reasons.append("looks like a script")
    return points, reasons


def limits(store: Store, settings: Settings, sid: str, unit: str, now: float | None = None) -> str:
    """Why no run may start now, or an empty string."""
    now = now or time.time()
    day = now - 86400

    def one(what: str, where: str, *args) -> float:
        return store.one(f"SELECT COALESCE({what},0) AS n FROM director_runs WHERE {where} AND session_id IN (SELECT id FROM sessions WHERE sensor='local')", args)["n"]  # noqa: S608 - constant fragments  # fmt: skip

    if one("COUNT(*)", "session_id=?", sid) >= settings.director_runs_session:
        return "runs per session"
    if one("COUNT(*)", "unit=? AND started>?", unit, day) >= settings.director_runs_ip_day:
        return "runs per address per day"
    if one("COUNT(*)", "started>?", day) >= settings.director_runs_day:
        return "runs per day"
    if settings.director != "fake":
        # The worst case of the run to come must fit in both caps.
        if one("SUM(cost)", "session_id=?", sid) + settings.director_usd_run > settings.director_usd_session + 1e-9:  # fmt: skip
            return "cost per session"
        if one("SUM(cost)", "started>?", day) + settings.director_usd_run > settings.director_usd_day + 1e-9:  # fmt: skip
            return "cost per day"
    return ""


def candidate(store: Store, settings: Settings, memo: dict[str, int] | None = None) -> dict | None:
    """The live session most worth preparing for, if any. `memo`: those already found too dull."""
    best, memo = None, {} if memo is None else memo
    if len(memo) > 1000:
        memo.clear()
    for s in store.rows("SELECT id,unit FROM sessions WHERE unit IS NOT NULL AND ended IS NULL AND sensor='local' AND demo=0 AND private=0 AND NOT EXISTS (SELECT 1 FROM answers a WHERE a.session_id=sessions.id AND a.error LIKE ?) ORDER BY started DESC LIMIT 50", (KEPT + "%",)):  # fmt: skip
        last = store.one("SELECT COALESCE(MAX(after),-1) AS n FROM director_runs WHERE session_id=?", (s["id"],))["n"]  # fmt: skip
        count = store.one("SELECT COUNT(*) AS n FROM commands WHERE session_id=?", (s["id"],))["n"]
        if count < NEW_COMMANDS or last >= 0 and count - last < NEW_COMMANDS:
            continue
        if memo.get(s["id"]) == count:
            continue
        points, reasons = score(store, s["id"])
        if points < settings.director_threshold:
            memo[s["id"]] = count
            continue
        if limits(store, settings, s["id"], s["unit"]):
            continue
        if best is None or points > best["points"]:
            best = {"sid": s["id"], "unit": s["unit"], "points": points, "reason": ", ".join(reasons), "after": count}  # fmt: skip
    return best
