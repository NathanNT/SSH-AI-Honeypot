"""Erases an address, or what is too old, from the logs that Cowrie and Beelzebub write.

Those programs keep clear passwords and whole addresses, whatever this project's settings say, and never
delete anything. Stop them first: a line written during the cleaning would be lost.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from pathlib import Path

from ..config import ConfigError
from .base import iso_to_unix

LOGS = ("cowrie.json*", "cowrie.log*", "beelzebub.log*")


def facts(line: str) -> tuple[str, str, float | None, str]:
    """(address, session, time, recording) of a line, as far as it says."""
    try:
        r = json.loads(line)
    except ValueError:
        return "", "", None, ""
    if not isinstance(r, dict):
        return "", "", None, ""
    inner = r["event"] if isinstance(r.get("event"), dict) else r
    address = str(inner.get("src_ip") or inner.get("SourceIp") or "")
    try:
        when = iso_to_unix(inner.get("timestamp") or inner.get("DateTime") or "")
    except ValueError:
        when = None
    return address, str(r.get("session") or ""), when, str(r.get("ttylog") or "")


def clean(folder: Path | str, ip: str = "", days: int | None = None, now: float | None = None) -> dict[str, int]:  # fmt: skip
    """Rewrites the logs under `folder`. Other files are left alone."""
    folder = Path(folder)
    if not ip and days is None:
        raise ConfigError("give an address (--ip), an age (--days), or both")
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
        except ValueError as exc:
            raise ConfigError(f"not an address: {ip[:60]}") from exc
    limit = None if days is None else (now or time.time()) - days * 86400
    files = sorted({p for pattern in LOGS for p in folder.rglob(pattern) if p.is_file() and not p.is_symlink()})  # fmt: skip
    # The address as a whole word: 203.0.113.4 is not part of 203.0.113.40.
    named = re.compile(r"(?<![\d.:a-fA-F])" + re.escape(ip) + r"(?![\da-fA-F]|\.\d)") if ip else None  # fmt: skip
    texts = {p: p.read_text(encoding="utf-8", errors="surrogateescape").splitlines(True) for p in files}  # fmt: skip
    gone: set[str] = set()
    for lines in texts.values():
        for line in lines:
            address, session, when, _tty = facts(line)
            if session and (ip and address == ip or limit is not None and when is not None and when < limit):  # fmt: skip
                gone.add(session)
    count, recordings = 0, set()
    for path, lines in texts.items():
        kept = []
        for line in lines:
            _address, session, when, tty = facts(line)
            old = limit is not None and when is not None and when < limit
            plain = not session and any(s in line for s in re.findall(r"\b[0-9a-f]{12}\b", line) if s in gone)  # fmt: skip
            if session in gone or old or plain or named and named.search(line):
                count += 1
                if tty:
                    recordings.add(Path(tty).name)
            else:
                kept.append(line)
        if len(kept) < len(lines):
            # Same file, not a new one: the engine may hold it open.
            with path.open("r+", encoding="utf-8", errors="surrogateescape", newline="") as f:
                f.write("".join(kept))
                f.truncate()
    removed = 0
    for path in folder.rglob("*"):
        if path.name in recordings and path.parent.name == "tty" and path.is_file():
            path.unlink()
            removed += 1
    return {"lines": count, "files": removed}
