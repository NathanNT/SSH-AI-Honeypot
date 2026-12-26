"""Deterministic report on a session: intent, ATT&CK techniques, indicators.

No model is involved: the same session always gives the same report, for free, and a visitor
cannot talk their way out of it. Technique names and tactics were checked on attack.mitre.org on
2026-12-25 (T1562.* and T1070.002 have become T1685, T1686 and T1685.006).
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from datetime import UTC, datetime
from functools import lru_cache
from urllib.parse import urlsplit

from .sanitize import code_span, defang, visible
from .store import Store

# id -> (name, tactic)
TECHNIQUES = {
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1078.003": ("Valid Accounts: Local Accounts", "Initial Access"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1059.006": ("Command and Scripting Interpreter: Python", "Execution"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1543.002": ("Create or Modify System Process: Systemd Service", "Persistence"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "Privilege Escalation"),
    "T1070.003": ("Indicator Removal: Clear Command History", "Stealth"),
    "T1070.004": ("Indicator Removal: File Deletion", "Stealth"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Stealth"),
    "T1497.001": ("Virtualization/Sandbox Evasion: System Checks", "Stealth"),
    "T1222.002": ("File and Directory Permissions Modification: Linux and Mac Permissions", "Defense Impairment"),
    "T1685": ("Disable or Modify Tools", "Defense Impairment"),
    "T1685.006": ("Disable or Modify Tools: Clear Linux or Mac System Logs", "Defense Impairment"),
    "T1686": ("Disable or Modify System Firewall", "Defense Impairment"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1552.004": ("Unsecured Credentials: Private Keys", "Credential Access"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1018": ("Remote System Discovery", "Discovery"),
    "T1033": ("System Owner/User Discovery", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1049": ("System Network Connections Discovery", "Discovery"),
    "T1057": ("Process Discovery", "Discovery"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1087.001": ("Account Discovery: Local Account", "Discovery"),
    "T1518": ("Software Discovery", "Discovery"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1572": ("Protocol Tunneling", "Command and Control"),
    "T1485": ("Data Destruction", "Impact"),
    "T1489": ("Service Stop", "Impact"),
    "T1496.001": ("Resource Hijacking: Compute Hijacking", "Impact"),
}  # fmt: skip
TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement", "Command and Control", "Impact"]  # fmt: skip

START = r"(?:^|[;&|(\n`] ?|\b(?:sudo|nohup|busybox|exec|then|do) )(?:(?:/[^\s/]{1,40}){0,4}/)?"


def command(names: str) -> str:
    return START + rf"(?:{names})(?=\s|$|[;&|)])"


PATTERNS = [(t, re.compile(p, re.I)) for t, p in (
    ("T1059.004", command("sh|bash|dash|ash") + r"|\|\s*(?:ba|da|a)?sh\b|(?:^|[;&|]\s*)\./\S+"),
    ("T1059.006", command(r"python[23]?(?:\.\d+)?")),
    # Writing a schedule, not reading one: `crontab file`, `| crontab -`, `> /etc/cron.d/x`, `cp x /etc/cron.d`.
    ("T1053.003", r"\bcrontab\s+(?:-(?=\s|$|[;&|)])|-[eri]|-u\s*\S{1,40}\s+(?!-l)|[^-\s;&|<>)0-9])|(?:>|\btee(?:\s+-a)?|\b(?:cp|mv|ln|install|rm|sed\s+-i|vi|vim|nano|chmod)\s[^;&|\n]{0,160}?)\s*[\"']?/(?:etc/cron|var/spool/cron)"),
    ("T1098", command("passwd|chpasswd|usermod")),
    ("T1098.004", r"authorized_keys"),
    ("T1136.001", command("useradd|adduser")),
    ("T1543.002", r"/etc/systemd/system|systemctl\s+(?:--now\s+)?enable\b|/etc/init\.d/|/etc/rc\.local"),
    ("T1548.003", r"(?:^|[;&|]\s*)sudo\b"),
    ("T1070.003", r"history\s+-c|unset\s+hist|histfile\s*=|histsize\s*=\s*0|(?:rm|>|shred).{0,30}\.bash_history"),
    ("T1070.004", r"\brm\s+(?:-\w+\s+)*\S"),
    ("T1140", r"base64\s+(?:-\w*d|--decode)|xxd\s+-r|openssl\s+enc\s+-d"),
    ("T1497.001", r"busybox\s+[A-Z]{4,}\b|\bdmidecode\b|systemd-detect-virt|/sys/class/dmi"),
    ("T1222.002", r"\bch(?:mod|own|attr)\s"),
    ("T1685", r"(?:systemctl|service) .{0,40}(?:stop|disable).{0,40}(?:auditd|apparmor|fail2ban|rsyslog|aegis|cloudmonitor|falcon)|setenforce\s+0|(?:pkill|killall|kill) .{0,40}(?:aegis|falcon|clamd|auditd)"),
    ("T1685.006", r"(?:rm|>|shred|truncate|cat\s+/dev/null).{0,40}/var/log/"),
    ("T1686", r"\bufw\s+disable|iptables\s+(?:-t\s+\w+\s+)?-[FXPAI]\b|nft\s+flush|systemctl .{0,40}firewalld"),
    ("T1003.008", r"/etc/shadow"),
    ("T1552.001", r"(?:cat|grep|find|less|head)\b.{0,120}(?:\.env\b|wp-config|\.aws/credentials|\.my\.cnf|password|\.git-credentials)"),
    ("T1552.004", r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.pem\b"),
    ("T1016", command("ifconfig|ip|route") + r"|/etc/resolv\.conf|ifconfig\.me|ipinfo\.io|icanhazip|api\.ipify"),
    ("T1018", r"\barp\b|/etc/hosts\b|known_hosts"),
    ("T1033", command("whoami|id|w|who|last|users")),
    ("T1046", command("nmap|masscan|zmap|nc|ncat")),
    ("T1049", command("netstat|ss|lsof")),
    ("T1057", command("ps|top|pgrep|pidof|htop")),
    ("T1082", command("uname|lscpu|free|df|nproc|uptime|hostnamectl|lsblk|dmesg|arch|hostname|lspci") + r"|/proc/(?:cpuinfo|meminfo|version|uptime)|/etc/(?:os-release|issue|debian_version)"),
    ("T1083", command("ls|find|du|tree|locate")),
    ("T1087.001", r"/etc/passwd|\bgetent\s+passwd|\blastlog\b"),
    ("T1518", r"\b(?:which|whereis|command\s+-v|dpkg\s+-l|rpm\s+-qa)\b"),
    ("T1021.004", command("ssh|sshpass|scp")),
    ("T1105", command("wget|curl|tftp|ftpget|ftp|sftp|rsync|lwp-download|scp") + r"|/dev/tcp/"),
    ("T1485", r"\brm\s+-\w*r\w*\s+(?:-\S+\s+)*/(?:(?:var|home|etc|usr|boot)/?)?(?:\s|$|\*)|\bdd\b.{0,80}of=/dev/[sv]d|mkfs"),
    ("T1489", r"(?:systemctl|service) .{0,40}\bstop\b"),
    ("T1496.001", r"xmrig|minerd|cpuminer|stratum\+(?:tcp|ssl)|cryptonight|randomx|nicehash|kdevtmpfsi|\bpool\.\S+:\d+|--donate-level|c3pool|nanopool|supportxmr"),
)]  # fmt: skip

URL = re.compile(r"(?i)\b(?:https?|ftp|tftp|stratum\+(?:tcp|ssl))://[^\s'\"<>|;)`\\]{3,400}")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
HASHES = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)
SSH_KEY = re.compile(
    r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+)\s+([A-Za-z0-9+/=]{40,})(?:\s+(\S{1,80}))?"
)
WALLETS = (
    ("monero", re.compile(r"\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")),
    ("bitcoin", re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,60}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b")),
    ("ethereum", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
)
DOWNLOAD_RUN = {"T1105", "T1059.004"}


def techniques_of(line: str) -> frozenset[str]:
    """Runs of blanks are collapsed and the length is bounded, which keeps every pattern fast."""
    text = re.sub(r"[ \t\r]+", " ", re.sub(r"\s*\n\s*", "\n", line[:4000]))
    return techniques_of_text(re.sub(r"\n+", "\n", text)[:1500])


@lru_cache(maxsize=20_000)
def techniques_of_text(text: str) -> frozenset[str]:
    """Cached under the short form: the dashboard asks again for the same lines every few seconds."""
    return frozenset(tid for tid, pattern in PATTERNS if pattern.search(text))


def techniques_in(lines: list[str]) -> list[frozenset[str]]:
    """One set per line of a session. After 60,000 characters, only the start of each line is read."""
    out, budget = [], 60_000
    for line in lines:
        part = line[: max(200, budget)]
        budget -= len(part)
        out.append(techniques_of(part))
    return out


# A file put in one of these places does by itself what a command would have done.
PLACES = (
    ("T1098.004", re.compile(r"/\.ssh/authorized_keys2?$")),
    ("T1053.003", re.compile(r"^/etc/cron|^/var/spool/cron/|^/etc/anacrontab$")),
    ("T1543.002", re.compile(r"/systemd/(?:system|user)/[^/]+\.(?:service|timer)$|^/etc/init\.d/")),
)


def techniques_of_file(f: dict) -> list[str]:
    """What a file tells of its visitor, from where it went. Its content is not read."""
    if f["way"] != "in":
        return []
    return ["T1105", *(t for t, place in PLACES if place.search(f["path"][-300:]))]


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def indicators(session: dict, commands: list[dict], events: list[dict], files: list[dict] = ()) -> list[dict]:  # fmt: skip
    found: dict[tuple[str, str], str] = {}

    def add(kind: str, value: str, note: str = "") -> None:
        if value and len(found) < 300:
            found.setdefault((kind, value[:500]), note)

    add("ip", session["ip"], "source")
    if session.get("hassh"):
        add("hassh", session["hassh"], session.get("client") or "")
    for f in files:
        if f["way"] == "in" and f["sha256"] and f["size"] != 0:  # an empty file identifies nobody
            add("hash", f["sha256"], f"{f['via']}, {f['name']}")
    texts = [(c["line"], "command") for c in commands]
    for e in events:
        if e["kind"] == "url":
            texts.append((e["value"], e["detail"] or "download"))
        elif e["kind"] == "tunnel":
            add("tunnel", e["value"], "direct-tcpip")
        elif e["kind"] == "upload":
            add("hash", e["value"], f"stdin, {e['detail']}")
        elif e["kind"] in ("crontab", "account"):
            add("persistence", e["value"], e["kind"])
    budget = 60_000  # characters examined per session: a flood of long lines must stay cheap
    for text, note in dict.fromkeys(texts):
        text = text[: max(0, budget)]
        budget -= len(text)
        if not text:
            break
        for url in URL.findall(text):
            add("url", url, note)
            try:
                host = urlsplit(url).hostname or ""
            except ValueError:
                continue
            if host and not IPV4.fullmatch(host):
                add("domain", host, note)
        for ip in IPV4.findall(text):
            if is_public(ip):
                add("ip", ip, note)
        for digest in HASHES.findall(text):
            add("hash", digest.lower(), note)
        for key, comment in SSH_KEY.findall(text):
            add("ssh-key", key[:24] + "…" + key[-24:], comment)
        for name, pattern in WALLETS:
            for wallet in pattern.findall(text):
                add("wallet", wallet, name)
    return [{"kind": k, "value": v, "note": n} for (k, v), n in found.items()]


# Opening a database, or copying one. The client alone can be a look: a query or a dump is not.
DATABASE = re.compile(r"(?:^|[\s;|&(/])(?:mysql|mysqldump|mariadb|mariadb-dump|psql|pg_dump|pg_dumpall|redis-cli|mongo|mongosh|mongodump|sqlite3)\b(?!\s+(?:--version|-V)\b)")  # fmt: skip
DUMP = re.compile(r"\b(?:mysqldump|mariadb-dump|pg_dump|pg_dumpall|mongodump)\b(?!\s+(?:--version|-V)\b)|\bselect\b.{1,200}\bfrom\b", re.I)  # fmt: skip


def intent_of(seen: set[str], commands: list[dict], events: list[dict], accepted: bool) -> tuple[str, str]:  # fmt: skip
    """(intent, severity). First match wins, from the most to the least damaging."""
    kinds = {e["kind"] for e in events}
    ran = "execute" in kinds
    if "T1496.001" in seen:
        return "mining", "high"
    if "T1485" in seen:
        return "destruction", "high"
    if (seen >= DOWNLOAD_RUN or "T1105" in seen) and (ran or "T1222.002" in seen or "T1059.004" in seen):  # fmt: skip
        return "malware", "high"
    if seen & {"T1098.004", "T1053.003", "T1136.001", "T1543.002"}:
        return "persistence", "high"
    if "tunnel" in kinds:
        return "proxy", "medium"
    if "sent" in kinds and "T1105" in seen:
        return "drop", "medium"
    lines = [c["line"][:2000] for c in commands]
    if any(DATABASE.search(x) for x in lines) and any(DUMP.search(x) for x in lines):
        return "database", "medium"
    if seen & {"T1003.008", "T1552.001", "T1552.004"}:
        return "credentials", "medium"
    if seen & {"T1046", "T1021.004"}:
        return "pivot", "medium"
    if "T1105" in seen:
        return "download", "medium"
    if seen & {"T1098", "T1685", "T1685.006", "T1686"}:
        return "takeover", "medium"
    if commands:
        return "recon", "low"
    return ("access", "low") if accepted else ("bruteforce", "low")


def sent(files: list[dict]) -> list[dict]:
    """The files that arrived, or tried to, as events for `intent_of`."""
    return [{"kind": "sent", "value": f["path"]} for f in files if f["way"] == "in"][:1]


def analyse(store: Store, sid: str) -> dict | None:
    session = store.one("SELECT * FROM sessions WHERE id=?", (sid,))
    if session is None:
        return None
    commands = store.rows("SELECT * FROM commands WHERE session_id=? ORDER BY id", (sid,))
    events = store.rows("SELECT * FROM events WHERE session_id=? ORDER BY id", (sid,))
    files = store.rows("SELECT * FROM files WHERE session_id=? ORDER BY id LIMIT 1000", (sid,))
    auth = store.rows("SELECT * FROM auth WHERE session_id=? ORDER BY id", (sid,))
    accepted = any(a["accepted"] for a in auth)

    evidence: dict[str, list[str]] = {}
    for c, found in zip(commands, techniques_in([c["line"] for c in commands]), strict=True):
        c["techniques"] = sorted(found)
        for tid in c["techniques"]:
            evidence.setdefault(tid, []).append(c["line"])
    tries = [a for a in auth if not a["accepted"]]
    if tries:
        evidence["T1110.001"] = [f"{a['username']} ({a['method']})" for a in tries]
    if accepted:
        evidence["T1078.003"] = [a["username"] for a in auth if a["accepted"]]
    for e in events:
        if e["kind"] == "tunnel":
            evidence.setdefault("T1572", []).append(e["value"])
    for f in files:
        for tid in techniques_of_file(f):
            evidence.setdefault(tid, []).append(f["path"])

    seen = set(evidence)
    intent, severity = intent_of(seen, commands, [*events, *sent(files)], accepted)
    techniques = [
        {"id": t, "name": TECHNIQUES[t][0], "tactic": TECHNIQUES[t][1], "count": len(evidence[t]), "evidence": evidence[t][:3]}
        for t in sorted(seen, key=lambda t: (TACTICS.index(TECHNIQUES[t][1]), t))
    ]  # fmt: skip
    return {
        "session": session,
        "auth": auth,
        "commands": commands,
        "events": events,
        "files": files,
        "intent": intent,
        "severity": severity,
        "techniques": techniques,
        "indicators": indicators(session, commands, events, files),
        "sources": dict(Counter(c["source"] for c in commands)),
    }


def iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds") if ts else None


def as_json(report: dict) -> str:
    s = report["session"]
    out = {
        "session": {**s, "started": iso(s["started"]), "ended": iso(s["ended"])},
        "intent": report["intent"],
        "severity": report["severity"],
        "techniques": report["techniques"],
        "indicators": report["indicators"],
        "authentication": [{**a, "ts": iso(a["ts"])} for a in report["auth"]],
        "files": [
            {k: (iso(f[k]) if k == "ts" else f[k]) for k in ("ts", "way", "via", "name", "path", "size", "sha256", "state", "reason")}
            for f in report["files"]
        ],
        "commands": [
            {k: (iso(c[k]) if k == "ts" else c[k]) for k in ("ts", "line", "status", "source", "techniques")}
            for c in report["commands"]
        ],
    }  # fmt: skip
    return json.dumps(out, ensure_ascii=True, indent=2)  # ASCII: no invisible character survives


MARKDOWN = {
    "fr": ("Rapport de session", "Source", "Client", "Début (UTC)", "Fin (UTC)", "Intention", "Gravité", "Techniques ATT&CK", "Indicateurs", "Commandes", "Tactique", "Technique", "Preuve", "Type", "Valeur", "Note", "Fichiers", "Chemin", "Taille", "Issue"),
    "en": ("Session report", "Source", "Client", "Start (UTC)", "End (UTC)", "Intent", "Severity", "ATT&CK techniques", "Indicators", "Commands", "Tactic", "Technique", "Evidence", "Type", "Value", "Note", "Files", "Path", "Size", "Outcome"),
}  # fmt: skip


def as_markdown(report: dict, lang: str, label) -> str:
    """`label` translates intent and severity keys. Every hostile value sits in a code span."""
    w, s = MARKDOWN[lang], report["session"]
    lines = [
        f"# {w[0]} {s['id']}", "",
        f"- {w[1]}: {code_span(s['ip'])}",
        f"- {w[2]}: {code_span(s['client'] or '-')}",
        f"- {w[3]}: {iso(s['started'])}", f"- {w[4]}: {iso(s['ended']) or '-'}",
        f"- {w[5]}: {label('intent.' + report['intent'])}",
        f"- {w[6]}: {label('severity.' + report['severity'])}", "",
        f"## {w[7]}", "", f"| {w[10]} | {w[11]} | {w[12]} |", "|---|---|---|",
    ]  # fmt: skip
    for t in report["techniques"]:
        proof = code_span(t["evidence"][0][:160])
        lines.append(f"| {t['tactic']} | {t['id']} {t['name']} | {proof} |")
    lines += ["", f"## {w[8]}", "", f"| {w[13]} | {w[14]} | {w[15]} |", "|---|---|---|"]
    for i in report["indicators"]:
        lines.append(
            f"| {i['kind']} | {code_span(defang(i['value']))} | {code_span(i['note'] or '-')} |"
        )
    if report["files"]:
        lines += ["", f"## {w[16]}", "", f"| {w[17]} | {w[18]} | SHA-256 | {w[19]} |", "|---|---|---|---|"]  # fmt: skip
        for f in report["files"]:
            size = "-" if f["size"] is None else f["size"]
            lines.append(f"| {code_span(f['path'])} | {size} | {code_span(f['sha256'] or '-')} | {label('file.' + f['state'])} |")  # fmt: skip
    lines += ["", f"## {w[9]}", ""]
    lines += [f"{n}. {code_span(c['line'])}" for n, c in enumerate(report["commands"], 1)]
    return "\n".join(lines) + "\n"


def as_terminal(report: dict, label) -> str:
    """Summary for an operator's own terminal: escape sequences are shown, never sent."""
    s = report["session"]
    rows = [f"{s['id']}  {visible(s['ip'])}  {iso(s['started'])}  {label('intent.' + report['intent'])}"]  # fmt: skip
    rows += [f"  {t['id']:<10} {t['tactic']:<21} {t['name']}" for t in report["techniques"]]
    rows += [f"  {i['kind']:<10} {defang(i['value'])}" for i in report["indicators"]]
    rows += [f"  {label('file.' + f['state'])}  {f['size'] if f['size'] is not None else '-'}  {f['sha256'] or '-'}  {visible(f['path'])}" for f in report["files"]]  # fmt: skip
    rows += [f"  $ {visible(c['line'])}" for c in report["commands"]]
    return "\n".join(rows)
