"""Groups sessions that look like the work of the same operation.

Three reasons join two sessions, from strongest to weakest: they share something that nobody types by
accident (an SSH key, a file fingerprint, a wallet, a download address), a planted account leads from one
to the other, or their commands are nearly the same once addresses, numbers and names are set aside.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import Counter, defaultdict

from .actors import classify
from .analysis import URL, analyse, techniques_in
from .journeys import links
from .store import Store

SIMILAR = 0.6
MIN_SHINGLES = 3
STRONG = ("ssh-key", "hash", "wallet", "url")
MAX_SESSIONS = 5000
MAX_PIECES = 300


def ranked(counts: Counter) -> list[tuple]:
    """Most frequent first. Ties in alphabetical order, so that a restart names and groups things alike."""
    return sorted(counts.items(), key=lambda x: (-x[1], x[0]))


def skeleton(line: str) -> str:
    """The command without what changes from one victim to the next."""
    text = URL.sub("URL", line[:2000])
    text = re.sub(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", "IP", text)
    text = re.sub(r"\b[0-9a-fA-F]{12,}\b|\b[A-Za-z0-9+/]{30,}={0,2}", "BLOB", text)
    text = re.sub(r"\b[\w-]{1,80}\.(sh|bin|elf|tgz|gz|py|pl)\b", r"FILE.\1", text)
    text = re.sub(r"\d+", "N", text)
    return re.sub(r"\s+", " ", text).strip()


def shingles(lines: list[str]) -> frozenset[str]:
    """Set of simple commands, without order: robust to a step added or skipped. Bounded work."""
    pieces = {p.strip() for line in lines[:200] for p in re.split(r"&&|\|\||[;\n]", line[:2000])}
    texts = (skeleton(p) for p in sorted(pieces)[:MAX_PIECES])
    return frozenset(t for t in texts if len(t) > 2)


COMMON = shingles(["cat /etc/hosts", "netstat -tlnp", "df -h", "history", "sudo -l", "cat /etc/crontab", "cd ..", "ls", "ls -la", "id", "whoami", "pwd", "uname -a", "exit", "w", "ps aux", "cat /etc/passwd", "GET /", "GET /robots.txt", "GET /favicon.ico"])  # fmt: skip


class Groups:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}
        self.reasons: dict[frozenset, tuple[str, str]] = {}

    def root(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def join(self, a: str, b: str, kind: str, detail: str) -> None:
        ra, rb = self.root(a), self.root(b)
        if ra != rb:
            self.parent[ra] = rb
            self.reasons[frozenset((a, b))] = (kind, detail)


def strong_markers(store: Store, sessions: list[dict]) -> dict[str, set[tuple[str, str]]]:
    """Per session: keys, fingerprints, wallets and download addresses."""
    out = {}
    for s in sessions:
        report = analyse(store, s["id"])
        out[s["id"]] = {(i["kind"], i["value"]) for i in report["indicators"] if i["kind"] in STRONG}  # fmt: skip
        s["indicators"], s["intent"], s["severity"] = report["indicators"], report["intent"], report["severity"]  # fmt: skip
    return out


def campaigns(store: Store, days: int = 30, minimum: int = 2) -> list[dict]:
    since = time.time() - days * 86400
    sessions = store.rows(
        "SELECT * FROM sessions s WHERE started>=? AND COALESCE(label,'')!='simulated' AND (EXISTS(SELECT 1 FROM commands c WHERE c.session_id=s.id) "
        "OR EXISTS(SELECT 1 FROM files f WHERE f.session_id=s.id AND f.way='in') OR EXISTS(SELECT 1 FROM lure_uses l WHERE l.session_id=s.id)) ORDER BY started DESC LIMIT ?",
        (since, MAX_SESSIONS),
    )
    by_id = {s["id"]: s for s in sessions}
    lines: dict[str, list[str]] = defaultdict(list)
    for row in store.rows("SELECT session_id,line FROM commands WHERE ts>=? ORDER BY id", (since,)):
        if row["session_id"] in by_id:
            lines[row["session_id"]].append(row["line"])
    groups = Groups()
    markers = strong_markers(store, sessions)

    owner: dict[tuple[str, str], str] = {}
    for sid, found in markers.items():
        for marker in sorted(found):
            if marker in owner:
                groups.join(sid, owner[marker], marker[0], marker[1])
            owner.setdefault(marker, sid)
    for link in links(store, since):
        if link["from"] in by_id and link["to"] in by_id:
            groups.join(link["to"], link["from"], "lure", link["lure"])

    sets = {sid: shingles(x) - COMMON for sid, x in lines.items()}
    index: dict[str, list[str]] = defaultdict(list)
    for sid, own in sets.items():
        if len(own) < MIN_SHINGLES:
            continue
        shared = Counter(other for piece in own for other in index[piece][-200:])
        for other, count in ranked(shared)[:20]:
            score = count / len(own | sets[other])
            if score >= SIMILAR:
                groups.join(sid, other, "commands", f"{score * 100:.0f} %")
                break
        for piece in own:
            index[piece].append(sid)

    members: dict[str, list[dict]] = defaultdict(list)
    for sid in list(groups.parent):
        members[groups.root(sid)].append(by_id[sid])
    out = [describe(store, m, groups, lines, markers) for m in members.values() if len(m) >= minimum]  # fmt: skip
    names: set[str] = set()
    for c in sorted(out, key=lambda c: c["first"]):  # the older one keeps the name
        if c["id"] in names:
            c["id"] = "C-" + hashlib.sha256(c["sessions"][0]["id"].encode()).hexdigest()[:8]
        names.add(c["id"])
    return sorted(out, key=lambda c: (-c["last"], c["id"]))


def describe(store, sessions, groups, lines, markers) -> dict:
    sessions = sorted(sessions, key=lambda s: s["started"])
    ids = {s["id"] for s in sessions}
    shared = Counter(m for s in sessions for m in markers[s["id"]])
    reasons = Counter(kind for pair, (kind, _d) in groups.reasons.items() if pair <= ids)
    wanted = {s["id"]: shingles(lines[s["id"]]) - COMMON for s in sessions}
    pieces = Counter(p for s in sessions for p in wanted[s["id"]])
    # The name depends on what is characteristic, so that it stays the same as the campaign grows.
    anchors = [f"{k}:{v}" for (k, v), n in ranked(shared) if n > 1][:1] or [p for p, _ in ranked(pieces)[:1]] or [sessions[0]["id"]]  # fmt: skip
    if "lure" in reasons and not any(n > 1 for n in shared.values()):
        anchors = [sessions[0]["id"]]  # a journey is identified by where it starts
    severity = min((s["severity"] for s in sessions), key=("high", "medium", "low").index)
    techniques: Counter = Counter()
    for s in sessions:
        techniques.update(frozenset().union(*techniques_in(lines[s["id"]])))
    kinds = Counter(classify(store, s["id"])["kind"] for s in sessions[-60:])
    return {
        "id": "C-" + hashlib.sha256(anchors[0].encode("utf-8", "replace")).hexdigest()[:8],
        "sessions": sessions,
        "count": len(sessions),
        "addresses": len({s["ip"] for s in sessions}),
        "sensors": sorted({s["sensor"] for s in sessions}),
        "first": sessions[0]["started"],
        "last": sessions[-1]["started"],
        "intent": Counter(s["intent"] for s in sessions).most_common(1)[0][0],
        "severity": severity,
        "actors": dict(kinds.most_common()),
        "techniques": dict(ranked(techniques)),
        "reasons": dict(reasons.most_common()),
        "shared": [{"kind": k, "value": v, "sessions": n} for (k, v), n in ranked(shared)[:30]],
        "commands": [{"text": p, "sessions": n} for p, n in ranked(pieces)[:12]],
        "simulated": all(s["engine"] == "simulator" for s in sessions),
        "demo": any(s["demo"] for s in sessions),
    }


def find(store: Store, cid: str, days: int = 30) -> dict | None:
    return next((c for c in campaigns(store, days) if c["id"] == cid), None)
