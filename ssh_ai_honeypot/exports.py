"""Shares a campaign in the formats other tools read: STIX 2.1, Sigma, and a report for people.

STIX objects are built with the OASIS `stix2` library, which refuses invalid ones. Sigma rules are only
written for something specific (an address, a wallet, a key): a rule on `uname -a` would help nobody.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime

from .analysis import TECHNIQUES, defang, iso
from .campaigns import skeleton
from .config import ConfigError
from .sanitize import code_span, visible

SPACE = uuid.UUID("6f1d3c52-6f0b-4a53-8d55-0b1d1c1f7d8e")  # makes rule identifiers repeatable
HASHES = {32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'"}


def stamp(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, UTC)


def quoted(text: str) -> str:
    """A STIX pattern string."""
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def pattern(kind: str, value: str) -> str | None:
    if kind == "url":
        return f"[url:value = {quoted(value)}]"
    if kind == "domain":
        return f"[domain-name:value = {quoted(value)}]"
    if kind == "ip":
        return f"[{'ipv6' if ':' in value else 'ipv4'}-addr:value = {quoted(value)}]"
    if kind == "hash" and len(value) in HASHES:
        return f"[file:hashes.{HASHES[len(value)]} = {quoted(value)}]"
    if kind == "wallet":
        return f"[process:command_line LIKE {quoted('%' + value + '%')}]"
    return None


def stix(campaign: dict, include_sources: bool = False) -> str:
    """A STIX 2.1 bundle. Source addresses are personal data: they are left out unless asked for."""
    try:
        import stix2
    except ImportError as exc:
        raise ConfigError('STIX export needs an extra: pip install ".[intel]"') from exc

    first, last = stamp(campaign["first"]), stamp(campaign["last"])

    def name(kind: str, text: str) -> str:
        digest = hashlib.sha256((kind + text).encode("utf-8", "replace")).digest()
        # Random in form (version 4, as STIX recommends), repeatable in fact.
        return f"{kind}--{uuid.UUID(bytes=digest[:16], version=4)}"

    author = stix2.Identity(id=name("identity", "ssh-ai-honeypot"), name="ssh-ai-honeypot", identity_class="system", created=first, modified=first)  # fmt: skip
    common = {"created_by_ref": author.id, "created": first, "modified": last, "object_marking_refs": [stix2.TLP_AMBER]}  # fmt: skip
    label = {"labels": ["simulated"]} if campaign["demo"] else {}
    note = "SIMULATED DATA. " if campaign["demo"] else ""
    subject = stix2.Campaign(
        id=name("campaign", campaign["id"]), name=campaign["id"],
        description=f"{note}{campaign['count']} sessions on decoys {', '.join(campaign['sensors'])}. Main intent: {campaign['intent']}.",
        first_seen=first, last_seen=max(last, first), **label, **common,
    )  # fmt: skip
    objects = [author, stix2.TLP_AMBER, subject]
    for tid in campaign["techniques"]:
        technique = stix2.AttackPattern(
            id=name("attack-pattern", tid), name=TECHNIQUES[tid][0],
            external_references=[stix2.ExternalReference(source_name="mitre-attack", external_id=tid, url=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}")],
            **common,
        )  # fmt: skip
        objects += [technique, link(stix2, name, subject, "uses", technique, common)]
    seen = set()
    markers = [(m["kind"], m["value"]) for m in campaign["shared"]]
    for s in campaign["sessions"]:
        for i in s["indicators"]:
            if i["kind"] == "ip" and i["note"] == "source" and not include_sources:
                continue
            markers.append((i["kind"], i["value"]))
    for kind, value in markers:
        text = pattern(kind, value)
        if text is None or text in seen or len(seen) >= 200:
            continue
        seen.add(text)
        indicator = stix2.Indicator(id=name("indicator", text), name=f"{kind}: {defang(value)[:120]}", description=f"{note}Seen on decoys in campaign {campaign['id']}.", pattern=text, pattern_type="stix", valid_from=first, indicator_types=["malicious-activity"], **label, **common)  # fmt: skip
        objects += [indicator, link(stix2, name, indicator, "indicates", subject, common)]
    bundle = stix2.Bundle(objects=objects, id=name("bundle", campaign["id"]), allow_custom=False)
    return json.dumps(json.loads(bundle.serialize()), indent=2, ensure_ascii=True)


def link(stix2, name, source, kind: str, target, common: dict):
    return stix2.Relationship(id=name("relationship", source.id + kind + target.id), relationship_type=kind, source_ref=source.id, target_ref=target.id, **common)  # fmt: skip


# --- Sigma


def distinctive(campaign: dict) -> tuple[list[str], list[str]]:
    """(strings for command lines, paths for web servers) that no administrator would produce."""
    lines, paths = [], []
    for m in campaign["shared"]:
        value = m["value"]
        if m["kind"] == "url":
            lines.append(re.sub(r"^[a-z+]+://", "", value)[:200])
        elif m["kind"] in ("wallet", "ssh-key"):
            lines.append(value.split("…")[-1] if m["kind"] == "ssh-key" else value)
    for c in campaign["commands"]:
        if c["text"].startswith(("GET ", "POST ")) and c["sessions"] >= 2 and re.search(r"\.env|/\.|\.php|\.bak|/admin", c["text"]):  # fmt: skip
            paths.append(c["text"].split(" ", 2)[1][:200])
    return list(dict.fromkeys(lines))[:20], list(dict.fromkeys(paths))[:20]


def sigma(campaign: dict) -> str:
    """Zero, one or two rules, as YAML documents. A JSON string is also a YAML string."""
    lines, paths = distinctive(campaign)
    tags = [f"attack.{t.lower()}" for t in campaign["techniques"]]
    day = f"{stamp(campaign['last']):%Y-%m-%d}"
    rules = []

    def rule(kind: str, title: str, source: list[str], field: str, values: list[str]) -> None:
        note = "SIMULATED DATA. " if campaign["demo"] else ""
        about = f"{note}Markers of campaign {campaign['id']}, seen in {campaign['count']} decoy sessions. Generated: review before use."
        text = [
            f"title: {json.dumps(title)}",
            f"id: {uuid.uuid5(SPACE, 'sigma' + kind + campaign['id'])}",
            "status: experimental",
            f"description: {json.dumps(about)}",
            "references:",
            "  - https://attack.mitre.org",
            "author: ssh-ai-honeypot",
            f"date: {day}",
            *(["tags:", *(f"  - {t}" for t in tags)] if tags else []),
            "logsource:",
            *(f"  {x}" for x in source),
            "detection:",
            "  selection:",
            f"    {field}|contains:",
            # The console shows such values raw: control characters are escaped by JSON.
            *(f"      - {json.dumps(sigma_literal(v))}" for v in values),
            "  condition: selection",
            "falsepositives:",
            "  - Security researchers studying the same campaign",
            f"level: {campaign['severity']}",
        ]
        rules.append("\n".join(text) + "\n")

    if lines:
        rule("process", f"Honeypot Campaign {campaign['id']} Command Line Markers", ["category: process_creation", "product: linux"], "CommandLine", lines)  # fmt: skip
    if paths:
        rule("web", f"Honeypot Campaign {campaign['id']} Web Requests", ["category: webserver"], "cs-uri-stem", paths)  # fmt: skip
    return "---\n".join(rules)


def sigma_literal(text: str) -> str:
    """`*` and `?` are wildcards in Sigma, a backslash protects them."""
    return re.sub(r"([\\*?])", r"\\\1", text)


# --- report for people

WORDS = {
    "fr": {"title": "Campagne", "sim": "**Données simulées.** Ce rapport décrit des visiteurs inventés.", "sum": "En bref", "s1": "{n} sessions, depuis {a} adresses, entre le {f} et le {l} (UTC).", "s2": "Intention principale : {i}. Gravité : {g}.", "s3": "Leurres visités : {d}.", "why": "Pourquoi ces sessions vont ensemble", "who": "Qui, probablement", "how": "Déroulé type", "mitre": "Techniques MITRE ATT&CK", "ioc": "Indicateurs partagés", "day": "Chronologie", "what": "Que faire", "tips": ["Rechercher ces indicateurs dans vos propres journaux.", "Bloquer les adresses de téléchargement, plutôt que les adresses sources, qui changent.", "Ne pas ouvrir ces adresses : elles peuvent être actives."], "share": "Cette estimation vient de règles fixes. Elle peut se tromper.", "col": ("Indicateur", "Type", "Sessions"), "tcol": ("Tactique", "Technique", "Sessions"), "none": "aucun"},
    "en": {"title": "Campaign", "sim": "**Simulated data.** This report describes invented visitors.", "sum": "In short", "s1": "{n} sessions, from {a} addresses, between {f} and {l} (UTC).", "s2": "Main intent: {i}. Severity: {g}.", "s3": "Decoys visited: {d}.", "why": "Why these sessions belong together", "who": "Who, probably", "how": "Typical course", "mitre": "MITRE ATT&CK techniques", "ioc": "Shared indicators", "day": "Timeline", "what": "What to do", "tips": ["Search for these indicators in your own logs.", "Block the download addresses rather than the source addresses, which change.", "Do not open these addresses: they may be live."], "share": "This estimate comes from fixed rules. It can be wrong.", "col": ("Indicator", "Type", "Sessions"), "tcol": ("Tactic", "Technique", "Sessions"), "none": "none"},
}  # fmt: skip


def report(campaign: dict, lang: str, label) -> str:
    """Markdown in French or English. Everything a visitor wrote sits in a code span."""
    w, c = WORDS[lang], campaign
    lines = [f"# {w['title']} {c['id']}", ""]
    if c["demo"]:
        lines += [w["sim"], ""]
    lines += [
        f"## {w['sum']}", "",
        w["s1"].format(n=c["count"], a=c["addresses"], f=iso(c["first"])[:16].replace("T", " "), l=iso(c["last"])[:16].replace("T", " ")),
        w["s2"].format(i=label("intent." + c["intent"]), g=label("severity." + c["severity"])),
        w["s3"].format(d=", ".join(visible(s) for s in c["sensors"])), "",
        f"## {w['why']}", "",
    ]  # fmt: skip
    lines += [f"- {label('reason.' + k)} ({n})" for k, n in c["reasons"].items()]
    lines += ["", f"## {w['who']}", ""]
    lines += [f"- {label('actor.' + k)}: {n}" for k, n in c["actors"].items()] + ["", w["share"], ""]  # fmt: skip
    lines += [f"## {w['how']}", ""]
    longest = max(c["commands"], key=lambda x: x["sessions"], default=None)
    lines += [f"{i}. {code_span(x['text'])} ({x['sessions']})" for i, x in enumerate(c["commands"][:10], 1)] if longest else [w["none"]]  # fmt: skip
    lines += ["", f"## {w['mitre']}", "", "| " + " | ".join(w["tcol"]) + " |", "|---|---|---|"]
    lines += [f"| {TECHNIQUES[t][1]} | {t} {TECHNIQUES[t][0]} | {n} |" for t, n in c["techniques"].items()]  # fmt: skip
    lines += ["", f"## {w['ioc']}", "", "| " + " | ".join(w["col"]) + " |", "|---|---|---|"]
    lines += [f"| {code_span(defang(m['value']))} | {m['kind']} | {m['sessions']} |" for m in c["shared"] if m["sessions"] > 1][:25]  # fmt: skip
    lines += ["", f"## {w['day']}", ""]
    days: dict[str, int] = {}
    for s in c["sessions"]:
        day = f"{stamp(s['started']):%Y-%m-%d}"
        days[day] = days.get(day, 0) + 1
    lines += [f"- {day}: {n}" for day, n in days.items()]
    lines += ["", f"## {w['what']}", ""] + [f"- {t}" for t in w["tips"]]
    return "\n".join(lines) + "\n"


__all__ = ["distinctive", "report", "sigma", "skeleton", "stix"]
