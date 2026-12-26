"""Turns what was recorded into what an operator asks: what deserves a look, and what happened.

Nothing here is written by a model or by a visitor: a few fixed rules choose among sentences of
`i18n.py`. Whatever a visitor typed travels apart, as evidence, and is escaped by the page.
"""

from __future__ import annotations

import re

from ..analysis import DATABASE, techniques_of
from ..journeys import AGENT

# What a technique says of the visitor, from the most to the least telling. Those left out say too little
# on their own: the command stays in the chapter it is in.
PHASES = {
    "impact": ("T1485", "T1496.001"),
    "stay": ("T1053.003", "T1098", "T1098.004", "T1136.001", "T1543.002"),
    "secrets": ("T1003.008", "T1552.001", "T1552.004"),
    "database": (),
    "move": ("T1021.004", "T1046", "T1572"),
    "tools": ("T1105",),
    "hide": ("T1070.003", "T1070.004", "T1685.006"),
    "disarm": ("T1685", "T1686", "T1489"),
    "run": ("T1059.004", "T1059.006"),
    "test": ("T1497.001",),
    "look": (
        "T1016",
        "T1033",
        "T1049",
        "T1057",
        "T1082",
        "T1083",
        "T1087.001",
        "T1518",
        "T1548.003",
    ),
}
ORDER = tuple(PHASES)
OF = {technique: phase for phase, found in PHASES.items() for technique in found}
ELSEWHERE = re.compile(r"(?:^|[\s;|&(/])(?:ssh|scp|nc|ncat|telnet|ping|nmap)\s+(?!(?:-V|--version|--help)\b)\S")  # fmt: skip
VERSION = re.compile(r"^\s*[\w./+-]{1,60}\s+(?:--version|-version|-V|-v|--help)\s*$")
OWN = ("phase.drop", "phase.take")  # chapters of files: a command never belongs to them
MAX_CHAPTERS = 14
SHOWN = 4  # commands of a chapter, the others are counted

# What makes a session worth a look, with its weight. From 2 points on, it is on the home page.
REASONS = {"high": 3, "file": 3, "lure": 3, "prepared": 3, "marker": 3, "medium": 2, "agent": 2, "human": 1, "long": 1}  # fmt: skip
WORTH = 2
LONG = 600  # seconds
ENDS = {"rate limit": "cut", "session timeout": "time", "too many attempts": "tries", "login timeout": "tries", "interrupted": "lost"}  # fmt: skip


def phase_of(line: str) -> str:
    """The most telling thing that a command does."""
    head = line[:2000]
    if VERSION.match(head):
        return "look"
    found = {OF[t] for t in techniques_of(line) if t in OF}
    if DATABASE.search(head):
        found.add("database")
    if ELSEWHERE.search(head):
        found.add("move")
    return min(found, key=ORDER.index) if found else ""


def telling(lines: list[str]) -> str:
    """The one command to quote. The first of the most telling kind, or the last one typed."""
    ranked = [(ORDER.index(p), i) for i, p in enumerate(map(phase_of, lines)) if p]
    return lines[min(ranked)[1]] if ranked else (lines[-1] if lines else "")


def reasons(s: dict) -> list[str]:
    """Why a session deserves a look, strongest first."""
    found = [s["severity"]] if s["severity"] in REASONS else []
    found += [k for k in ("file", "lure", "prepared", "marker") if s.get(k)]
    if s["actor"] in ("agent", "human"):
        found.append(s["actor"])
    if s["ended"] and s["ended"] - s["started"] > LONG and s["commands"]:
        found.append("long")
    return sorted(found, key=lambda k: -REASONS[k])


def weigh(s: dict) -> int:
    return sum(REASONS[k] for k in s["reasons"])


def worth(sessions: list[dict], group_of: dict[str, str]) -> list[dict]:
    """What to look at, best first. Sessions of one campaign count as one: the best, then "and N alike"."""
    kept, seen = [], {}
    ranked = sorted((s for s in sessions if s["score"] >= WORTH), key=lambda s: (-s["score"], -s["started"]))  # fmt: skip
    for s in ranked:
        campaign = group_of.get(s["id"])
        if campaign and campaign in seen:
            seen[campaign]["alike"] += 1
            continue
        s["alike"], s["campaign"] = 0, campaign
        if campaign:
            seen[campaign] = s
        kept.append(s)
    return kept


def chapters(report: dict, runs: list[dict] = (), lures: list[dict] = ()) -> list[dict]:
    """Arrival, what was done in order, what the director prepared, departure.

    `at` counts seconds since the arrival, so that a click can bring the replay to that moment.
    """
    s, auth = report["session"], report["auth"]
    start = s["started"]

    def chapter(key: str, at: float, **more) -> dict:
        return {"key": key, "at": max(0.0, at - start), "count": 0, "user": "", "lines": [], "more": 0, "files": 0, "link": "", "baits": [], "prepared": 0} | more  # fmt: skip

    entry = next((a for a in auth if a["accepted"]), None)
    refused = sum(not a["accepted"] for a in auth)
    web = not auth and s["protocol"] == "http"  # a site has no login: opening it is coming in
    out = [chapter("arrival.web" if web else "arrival.in" if entry else "arrival.out", start, count=refused, user=entry["username"] if entry else "")]  # fmt: skip
    current, arrived = None, set()
    marks = [(c["ts"], 0, "command", c) for c in report["commands"]]
    marks += [(x["ts"], 1, "lure", x) for x in lures if x["action"] == "seen"]
    marks += [(r["started"], 2, "run", r) for r in runs]
    marks += [(f["ts"], 3, "file", f) for f in report.get("files", ())]
    for ts, _, what, item in sorted(marks, key=lambda m: m[:2]):
        if what == "run":
            state = "published" if item["published"] else "stopped" if item["blocked"] else "tried"
            out.append(chapter(f"backstage.{state}", ts, link=item["id"]))
            current = None
        elif what == "file":  # what was sent, or taken: it has no picture on the screen
            key = "phase.drop" if item["way"] == "in" else "phase.take"
            if item["way"] == "in" and len(item["path"]) > 3:
                arrived.add(item["path"][:300])
            if current is None or current["key"] != key and len(out) < MAX_CHAPTERS:
                current = chapter(key, ts)
                out.append(current)
            if len(current["lines"]) < SHOWN:
                current["lines"].append({"at": max(0.0, ts - start), "text": item["path"][:300], "file": True})  # fmt: skip
            else:
                current["files"] += 1
        elif what == "lure":  # read in the output of the command just before
            if current is None or item["lure"] == AGENT:
                continue
            if item["lure"].startswith("scene:"):
                current["prepared"] += 1
            elif item["lure"] not in current["baits"]:
                current["baits"].append(item["lure"])
        else:
            before = current["key"] if current else ""
            phase = phase_of(item["line"])
            if not phase and any(path in item["line"] for path in arrived):
                phase = "run"  # what was just sent is made executable, moved or started
            phase = phase or (before.partition(".")[2] if before and before not in OWN else "look")
            full = len(out) >= MAX_CHAPTERS and current is not None
            if current is None or (current["key"] != f"phase.{phase}" and not full):
                current = chapter(f"phase.{phase}", ts)
                out.append(current)
            current["count"] += 1
            if len(current["lines"]) < SHOWN:
                current["lines"].append({"at": max(0.0, ts - start), "text": item["line"][:300]})
            else:
                current["more"] += 1
    if s["ended"]:
        lines = report["commands"]
        left = bool(lines) and lines[-1]["line"].strip() in ("exit", "logout")
        key = ENDS.get(s["end_reason"] or "", "exit" if left else "closed")
        out.append(chapter(f"end.{key}", s["ended"]))
    # Until when the replay runs to show what a command answered: the next command, or the end.
    times = sorted({max(0.0, c["ts"] - start) for c in report["commands"]})
    for c in out:
        for line in c["lines"]:
            line["until"] = next((t for t in times if t > line["at"]), 10.0**9)
    return out


def opening(told: list[dict]) -> float | None:
    """The moment to show first: that of the most telling command which the story quotes."""
    lines = [x for c in told for x in c["lines"] if not x.get("file")]
    best = telling([x["text"] for x in lines])
    return next((x["at"] for x in lines if x["text"] == best), None)


def rhythm(times: list[float], total: float, width: int = 100) -> str:
    """One stroke per command, at its moment, as the path of an SVG `width` wide."""
    scale = width / total if total > 0 else 0
    spots = sorted({round(min(width - 0.5, max(0.5, t * scale)), 1) for t in times[:400]})
    return "".join(f"M{x} 2V14" for x in spots)
