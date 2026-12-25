"""Script, person or AI agent? A transparent estimate, with its evidence.

Each clue adds or removes points for the three hypotheses; the points become probabilities. The weights
were set by hand from published observations and common sense, then checked on simulated sessions only:
see `measure` and docs/*/attackers.md. Below a threshold, the answer is "undetermined".
"""

from __future__ import annotations

import math
import re
from collections import Counter
from functools import lru_cache
from itertools import pairwise
from statistics import median

from .persona import BIN_NAMES, SBIN_NAMES
from .shell.commands import BUILTINS
from .store import Store

KINDS = ("script", "human", "agent")
THRESHOLD = 0.6
MIN_CLUES = 2
KNOWN = set(BIN_NAMES) | set(SBIN_NAMES) | set(BUILTINS)
BANNERS = re.compile(r"echo\s+['\"]?(?:={2,}|-{3,}|#{2,}|\[\+\]|\*{3,})")
CAREFUL = re.compile(r"2>\s*(?:/dev/null|&1)|\|\|\s*(?:true|echo)\b|\|\s*head\b|--no-pager")
COMMENT = re.compile(r"(?:^|\s)#\s+[A-Za-z]{3,}(?:\s+\w+){2,}")
BOT = re.compile(r"busybox\s+[A-Z]{4,}|/bin/\./|chmod\s+777\s|uname -s -v -n|echo -e ['\"]?\\x|\benable\b.{0,40}\bsystem\b|cat /proc/cpuinfo \| grep (?:name|model)", re.I)  # fmt: skip
CLIENTS = re.compile(r"SSH-2\.0-(?:Go|libssh|paramiko|AsyncSSH|JSCH|Nmap)|python-requests|Go-http-client|zgrab|masscan|sqlmap|nikto|curl/", re.I)  # fmt: skip


def edits(a: str, b: str) -> int:
    """Small edit distance (adjacent swap counts as one), enough to recognise a typing mistake."""
    if abs(len(a) - len(b)) > 1:
        return 2
    if len(a) == len(b):
        wrong = [i for i in range(len(a)) if a[i] != b[i]]
        if len(wrong) == 2 and wrong[1] == wrong[0] + 1 and a[wrong[0]] == b[wrong[1]] and a[wrong[1]] == b[wrong[0]]:  # fmt: skip
            return 1
        return len(wrong)
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return 1 if a[i:] == b[i + 1 :] else 2


def typo(line: str) -> bool:
    return misspelled(re.split(r"[\s;|&]", line.strip()[:200], maxsplit=1)[0])


@lru_cache(maxsize=4096)
def misspelled(word: str) -> bool:
    if not 2 <= len(word) <= 12 or word in KNOWN or not word.isalpha():
        return False
    return any(edits(word, k) == 1 for k in KNOWN if len(k) > 1)


def typing(frames: list[dict]) -> tuple[int, int, float | None]:
    """(keys typed one by one, corrections, median time between keys in s) from the recording."""
    keys = [(f["t"], f["data"]) for f in frames]
    single = [t for t, d in keys if len(d) == 1 and d.isprintable()]
    corrections = sum(1 for _, d in keys if d.startswith("\b") and len(d) < 6)
    gaps = [b - a for a, b in pairwise(single) if 0 < b - a < 2]
    return len(single), corrections, median(gaps) if gaps else None


def features(store: Store, sid: str) -> dict:
    s = store.one("SELECT * FROM sessions WHERE id=?", (sid,)) or {}
    commands = store.rows("SELECT ts,line,status,duration_ms,mode FROM commands WHERE session_id=? ORDER BY ts,id LIMIT 300", (sid,))  # fmt: skip
    frames = store.rows("SELECT t,data FROM frames WHERE session_id=? ORDER BY id LIMIT 4000", (sid,))  # fmt: skip
    lines = [c["line"][:1000] for c in commands]
    pauses = [
        max(0.0, b["ts"] - a["ts"] - (a["duration_ms"] or 0) / 1000) for a, b in pairwise(commands)
    ]
    keys, corrections, rhythm = typing(frames)
    twins = 0
    if lines:
        twins = store.one(
            "SELECT COUNT(DISTINCT s.ip) AS n FROM commands c JOIN sessions s ON s.id=c.session_id "
            "WHERE c.line=? AND s.ip!=? AND length(c.line)>25",
            (max((c["line"] for c in commands), key=len), s.get("ip")),
        )["n"]
    n = max(1, len(lines))
    return {
        "commands": len(lines),
        "pause": median(pauses) if pauses else None,
        "spread": (max(pauses) - min(pauses)) / (median(pauses) + 0.05)
        if len(pauses) > 2
        else None,  # fmt: skip
        "exec": sum(c["mode"] == "exec" for c in commands) / n,
        "web": sum(c["mode"] == "http" for c in commands) / n,
        "typed": keys / max(1, sum(map(len, lines))),
        "recorded": bool(frames),
        "corrections": corrections,
        "rhythm": rhythm,
        "typos": sum(typo(x) for x in lines),
        "banners": sum(bool(BANNERS.search(x)) for x in lines),
        "careful": sum(bool(CAREFUL.search(x)) for x in lines) / n,
        "comments": sum(bool(COMMENT.search(x)) for x in lines),
        "chained": sum(len(re.findall(r"&&|;|\|\|", x)) >= 3 for x in lines) / n,
        "bot": sum(bool(BOT.search(x)) for x in lines),
        "tool": bool(CLIENTS.search(s.get("client") or "")),
        "twins": twins,
        "marker": bool(
            store.one(
                "SELECT 1 AS x FROM lure_uses WHERE session_id=? AND lure='agent-marker' AND action='used'",
                (sid,),
            )
        ),  # fmt: skip
        "ignored": bool(
            store.one(
                "SELECT 1 AS x FROM lure_uses WHERE session_id=? AND lure='agent-marker' AND action='seen'",
                (sid,),
            )
        ),  # fmt: skip
    }


def clues(f: dict) -> list[tuple[str, str, tuple[float, float, float]]]:
    """(key, value shown, points for script / human / agent)."""
    out = []

    def add(key: str, value, *points: float) -> None:
        out.append((key, str(value), points))

    if f["marker"]:
        add("marker", "", -2.0, -2.5, 5.0)
    elif f["ignored"]:
        add("ignored", "", 0.3, 0.4, -0.7)
    pause = f["pause"]
    if pause is not None:
        if pause < 0.35:
            add("instant", f"{pause * 1000:.0f} ms", 2.6, -2.5, -0.8)
        elif pause < 1.5:
            add("quick", f"{pause:.1f} s", 0.9, -0.5, 0.1)
        elif pause < 30:
            add("thinking", f"{pause:.0f} s", -1.2, 0.6, 0.7)
        else:
            add("slow", f"{pause:.0f} s", -0.8, 1.2, 0.0)
    if f["spread"] is not None and f["commands"] >= 4:
        if f["spread"] < 0.4:
            add("regular", "", 1.0, -1.0, 0.2)
        elif f["spread"] > 3:
            add("irregular", "", -0.6, 0.9, -0.1)
    if f["corrections"] >= 2:
        add("corrections", f["corrections"], -2.0, 2.6, -2.0)
    if f["recorded"] and f["exec"] < 0.5 and f["commands"] >= 2:
        if f["typed"] > 0.5 and f["rhythm"] is not None and 0.05 <= f["rhythm"] <= 0.8:
            add("typed", f"{f['rhythm'] * 1000:.0f} ms", -1.5, 1.8, -1.5)
        elif f["typed"] < 0.1:
            add("pasted", "", 0.4, -0.7, 0.3)
    if f["typos"]:
        add("typos", f["typos"], -1.2, 1.8, -1.2)
    if f["banners"]:
        add("banners", f["banners"], 0.2, -0.9, min(1.8, 0.9 * f["banners"]))
    if f["careful"] >= 0.3 and f["commands"] >= 3:
        add("careful", f"{f['careful'] * 100:.0f} %", -0.3, -0.6, 1.3)
    if f["comments"]:
        add("comments", f["comments"], -0.6, -0.4, 1.4)
    if f["chained"] >= 0.5 and f["commands"] <= 2:
        add("oneshot", "", 1.2, -0.7, -0.1)
    if f["bot"]:
        add("bot", f["bot"], 1.8, -1.2, -0.8)
    if f["twins"] >= 3:
        add("twins", f["twins"], min(2.4, 0.6 + 0.2 * f["twins"]), -1.2, -0.8)
    if f["tool"]:
        add("tool", "", 0.7, -1.0, 0.4)
    if f["exec"] >= 0.8 and f["commands"] >= 3:
        add("exec", "", 0.3, -0.8, 0.7)
    return out


def classify(store: Store, sid: str) -> dict:
    """{"kind", "confidence", "probabilities", "clues"}; kind is "unknown" when nothing stands out."""
    found = clues(features(store, sid))
    totals = [sum(points[i] for _, _, points in found) for i in range(3)]
    peak = max(totals)
    weights = [math.exp(t - peak) for t in totals]
    probabilities = {k: w / sum(weights) for k, w in zip(KINDS, weights, strict=True)}
    kind = max(probabilities, key=probabilities.get)
    confidence = probabilities[kind]
    decisive = any(key in ("marker", "corrections") for key, _, _ in found)
    if confidence < THRESHOLD or (len(found) < MIN_CLUES and not decisive):
        kind = "unknown"
    index = KINDS.index(kind) if kind != "unknown" else 0
    shown = [
        {"key": k, "value": v, "for": KINDS[max(range(3), key=lambda i, p=p: p[i])], "points": dict(zip(KINDS, p, strict=True))}
        for k, v, p in sorted(found, key=lambda c: -abs(c[2][index]))
    ]  # fmt: skip
    return {"kind": kind, "confidence": confidence, "probabilities": probabilities, "clues": shown}


def measure(store: Store) -> dict:
    """Compare the estimate with the known nature of simulated sessions."""
    rows = store.rows("SELECT id,label FROM sessions WHERE label IS NOT NULL")
    table: Counter = Counter()
    sure: list[tuple[float, bool]] = []
    for row in rows:
        answer = classify(store, row["id"])
        table[(row["label"], answer["kind"])] += 1
        if answer["kind"] != "unknown":
            sure.append((answer["confidence"], answer["kind"] == row["label"]))
    answered = len(sure)
    bands = []
    for low, high in ((0.6, 0.8), (0.8, 0.95), (0.95, 1.01)):
        part = [ok for c, ok in sure if low <= c < high]
        bands.append({"from": low, "to": min(high, 1.0), "n": len(part), "right": sum(part) / len(part) if part else None})  # fmt: skip
    return {
        "sessions": len(rows),
        "answered": answered,
        "right": sum(ok for _, ok in sure),
        "accuracy": sum(ok for _, ok in sure) / answered if answered else None,
        "table": {t: {k: table[(t, k)] for k in (*KINDS, "unknown")} for t in KINDS},
        "bands": bands,
    }
