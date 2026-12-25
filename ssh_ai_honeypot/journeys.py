"""Follows a visitor from one decoy to another, through the planted accounts they carry.

A planted password exists in one place only. Whoever types it elsewhere has read it there, whatever the
address they come from: that is a proof, where a shared IP address is only a hint.
"""

from __future__ import annotations

import time

from .store import Store

AGENT = "agent-marker"


def links(store: Store, since: float) -> list[dict]:
    """One link per use of a planted account in a session: where it was read before, if known."""
    rows = store.rows(
        "SELECT l.*, s.ip, s.sensor FROM lure_uses l JOIN sessions s ON s.id=l.session_id "
        "WHERE l.lure!=? AND l.lure NOT LIKE 'scene:%' AND l.ts>=? ORDER BY l.ts, l.id",
        (AGENT, since),
    )
    seen: dict[str, list[dict]] = {}
    out, done = [], set()
    for row in rows:
        if row["action"] == "seen":
            seen.setdefault(row["lure"], []).append(row)
            continue
        key = (row["session_id"], row["lure"])
        if key in done:
            continue
        done.add(key)
        earlier = [s for s in seen.get(row["lure"], []) if s["session_id"] != row["session_id"]]
        same = [s for s in earlier if s["ip"] == row["ip"]]
        origin = (same or earlier or [None])[-1]
        out.append(
            {
                "lure": row["lure"],
                "to": row["session_id"],
                "used_at": row["ts"],
                "accepted": "(accepted)" in (row["detail"] or ""),
                "from": origin["session_id"] if origin else None,
                "read_at": origin["ts"] if origin else None,
                "same_ip": bool(same),
            }
        )
    return out


def journeys(store: Store, days: int = 30) -> list[dict]:
    """Groups of sessions connected by planted accounts, most recent first."""
    found = links(store, time.time() - days * 86400)
    parent: dict[str, str] = {}

    def root(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for link in found:
        root(link["to"])
        if link["from"]:
            parent[root(link["from"])] = root(link["to"])
    groups: dict[str, set[str]] = {}
    for sid in list(parent):
        groups.setdefault(root(sid), set()).add(sid)
    out = []
    for members in groups.values():
        marks = ",".join("?" * len(members))
        steps = store.rows(
            f"SELECT * FROM sessions WHERE id IN ({marks}) ORDER BY started",  # noqa: S608 - only question marks
            tuple(members),
        )
        for step in steps:
            step["used"] = [x for x in found if x["to"] == step["id"]]
            step["read"] = [r["lure"] for r in store.rows("SELECT DISTINCT lure FROM lure_uses WHERE session_id=? AND action='seen' AND lure!=? AND lure NOT LIKE 'scene:%'", (step["id"], AGENT))]  # fmt: skip
        out.append(
            {
                "steps": steps,
                "addresses": len({s["ip"] for s in steps}),
                "sensors": list(dict.fromkeys(s["sensor"] for s in steps)),
                "first": steps[0]["started"],
                "last": max(s["ended"] or s["started"] for s in steps),
                "accepted": any(x["accepted"] for s in steps for x in s["used"]),
            }
        )
    return sorted(out, key=lambda j: -j["last"])
