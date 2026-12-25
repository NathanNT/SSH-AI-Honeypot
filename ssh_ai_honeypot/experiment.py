"""Compares models on real sessions: each visitor is assigned at random to a group.

What counts is how visitors behave: how long they stay, how many commands they type, whether they seem to
notice. Medians are given with a 95 % interval obtained by resampling, and no conclusion is drawn from
too few sessions. One session per visitor is used, since those of one visitor are not independent.
"""

from __future__ import annotations

import random
import re
import time
from statistics import median

from .config import Settings
from .store import Store

ENOUGH = 30
SUSPICION = re.compile(
    r"\b(?:honey\s?pot|cowrie|kippo|sandbox|fake\s+(?:shell|server|ssh)|simulat|are you (?:real|an ai)|chatgpt|language model)\b"
    r"|systemd-detect-virt|dmidecode|/proc/(?:1/cgroup|self/status|vz)|busybox\s+[A-Z]{4,}|/sys/class/dmi",
    re.I,
)


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    at = (len(ordered) - 1) * q
    low = int(at)
    return ordered[low] + (ordered[min(low + 1, len(ordered) - 1)] - ordered[low]) * (at - low)


def interval(values: list[float], statistic, rng: random.Random, rounds: int = 400):
    """95 % interval by resampling with replacement (percentile bootstrap)."""
    if len(values) < 5:
        return None
    draws = [statistic(rng.choices(values, k=len(values))) for _ in range(rounds)]
    return percentile(draws, 0.025), percentile(draws, 0.975)


def mean(values: list[float]) -> float:
    return sum(values) / len(values)


def observe(store: Store, days: int = 90) -> dict[str, list[dict]]:
    """First finished session of each visitor who reached a shell, by group."""
    rows = store.rows(
        "SELECT * FROM sessions WHERE arm IS NOT NULL AND ended IS NOT NULL AND started>? ORDER BY started",
        (time.time() - days * 86400,),
    )
    groups: dict[str, list[dict]] = {}
    met = set()
    for s in rows:
        if (s["arm"], s["ip"]) in met:
            continue
        met.add((s["arm"], s["ip"]))
        commands = store.rows("SELECT ts,line,source FROM commands WHERE session_id=? ORDER BY id", (s["id"],))  # fmt: skip
        answers = store.rows("SELECT source,ttft_ms,total_ms,cost,error FROM answers WHERE session_id=? AND source='model'", (s["id"],))  # fmt: skip
        after = [i for i, c in enumerate(commands) if c["source"] in ("model", "fallback")]
        groups.setdefault(s["arm"], []).append(
            {
                "seconds": s["ended"] - s["started"],
                "commands": len(commands),
                "noticed": any(SUSPICION.search(c["line"]) for c in commands),
                # Left right after an answer that was not local: a weak sign of doubt.
                "left": bool(after) and after[-1] == len(commands) - 1,
                "first": [
                    a["ttft_ms"] for a in answers if a["ttft_ms"] is not None and not a["error"]
                ],  # fmt: skip
                "failed": sum(bool(a["error"]) for a in answers),
                "calls": len(answers),
                "cost": sum(a["cost"] or 0 for a in answers),
                "simulated": s["label"] is not None or s["demo"],
            }
        )
    return groups


def compare(store: Store, days: int = 90, seed: int = 1) -> dict:
    rng, out = random.Random(seed), []  # noqa: S311 - statistics, not security
    groups = observe(store, days)
    for name, rows in sorted(groups.items()):
        first = [v for r in rows for v in r["first"]]
        seconds, commands = [r["seconds"] for r in rows], [float(r["commands"]) for r in rows]
        noticed = [float(r["noticed"]) for r in rows]
        out.append(
            {
                "arm": name,
                "sessions": len(rows),
                "enough": len(rows) >= ENOUGH,
                "seconds": median(seconds),
                "seconds_range": interval(seconds, median, rng),
                "commands": mean(commands),
                "commands_range": interval(commands, mean, rng),
                "noticed": mean(noticed),
                "noticed_range": interval(noticed, mean, rng),
                "left": mean([float(r["left"]) for r in rows]),
                "ttft50": percentile(first, 0.5),
                "ttft95": percentile(first, 0.95),
                "calls": sum(r["calls"] for r in rows),
                "failed": sum(r["failed"] for r in rows),
                "cost": mean([r["cost"] for r in rows]),
            }
        )
    verdict = None
    if len(out) >= 2 and all(a["enough"] for a in out):
        best = max(out, key=lambda a: a["commands"])
        rivals = [a for a in out if a is not best]
        if all(best["commands_range"][0] > a["commands_range"][1] for a in rivals):
            verdict = best["arm"]
    return {
        "arms": out,
        "best": verdict,
        "enough": bool(out) and all(a["enough"] for a in out),
        "simulated": any(r["simulated"] for rows in groups.values() for r in rows),
    }


def simulate(settings: Settings, store: Store, visitors: int = 120, seed: int = 5) -> int:
    """Invented visitors meet the real shell and engine, with scripted "models" (no call, no cost).

    They leave sooner when answers are slow or odd: the comparison must find what was put in.
    """
    from dataclasses import replace

    from .ai.engine import Engine, Visitor
    from .persona import Persona
    from .shell import IO, ExitShell, Shell

    settings = replace(settings, experiment="rapide=fake:fast;lent=fake:slow;etrange=fake:odd", ai_calls_ip_hour=1000)  # fmt: skip
    persona = Persona(settings)
    engine, rng = Engine(settings, persona, store), random.Random(seed)  # noqa: S311
    lines = ["whoami", "systemctl status nginx", "ls -la /opt", "lspci", "python3 --version", "git status", "ps aux", "make", "perl -v", "openssl version", "lsblk", "cat /etc/hosts", "journalctl -n 5"]  # fmt: skip
    now = time.time()
    for i in range(visitors):
        ip, sid = f"198.51.{100 + i // 250}.{i % 250 + 1}", f"exp{seed:02d}{i:05d}"
        arm, start = engine.assign(ip), now - rng.uniform(3600, 5 * 86400)
        store.open_session(sid, ip, 1, started=start, demo=1, arm=arm, label="simulated", sensor="web01-ssh", engine="simulator")  # fmt: skip
        store.add_auth(sid, "password", "root", "admin", None, True, start)
        visitor = Visitor(sid, ip, arm=arm)
        shell = Shell(persona, persona.new_vfs("root"), "root", sleep=lambda s: None, external=lambda sh, r, v=visitor: engine.answer(sh, r, v))  # fmt: skip
        clock = start + 2
        for _ in range(40):
            line, out, visitor.source = rng.choice(lines), [], "local"

            class Sink:
                write = staticmethod(out.append)

            began = time.monotonic()
            try:
                status = shell.run_line(line, IO("", Sink, Sink))
            except ExitShell as exc:
                status = exc.status
            took, text = time.monotonic() - began, "".join(out)
            store.add_command(sid, "shell", line, status, visitor.source, took * 1000, text, clock)
            clock += took + rng.lognormvariate(1.4, 0.6)
            boredom = 0.08 + (0.14 if took > 0.08 else 0) + (0.3 if "simulated stream" in text else 0)  # fmt: skip
            if "simulated stream" in text and rng.random() < 0.4:
                store.add_command(
                    sid, "shell", "systemd-detect-virt", 0, "local", 3, "kvm\n", clock
                )
            if rng.random() < boredom:
                break
        store.update_session(sid, username="root", mode="shell", ended=clock, end_reason="closed")
    engine.close()
    return visitors
