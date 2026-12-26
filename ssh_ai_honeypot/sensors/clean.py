"""Erases an address, or what is too old, from the logs that Cowrie and Beelzebub write.

Those programs keep clear passwords and whole addresses, whatever this project's settings say, and never
delete anything. Stop them first: a line written during the cleaning would be lost.

The logs hold what visitors typed. Only a line feed ends a line, and only the files written as JSON are read
as JSON: nobody can write a record that names the lines or the recording of somebody else.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from ..config import ConfigError
from .base import iso_to_unix

LOGS = ("cowrie.json*", "cowrie.log*", "beelzebub.log*")


@dataclass(slots=True)
class Facts:
    """What a line says of itself."""

    address: str = ""
    session: str = ""
    when: float | None = None
    recording: str = ""


def plain(address: str) -> str:
    """192.0.2.1 for ::ffff:192.0.2.1, as it is the same visitor."""
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        return address
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def moment(text: object) -> float | None:
    try:
        return iso_to_unix(text or "")
    except (ValueError, OverflowError):
        return None


def facts(line: str, name: str) -> Facts:
    if name.startswith("cowrie.log"):
        return Facts(when=moment(line.split(" ", 1)[0][:40]))
    try:
        r = json.loads(line) if line.startswith("{") else None
    except (ValueError, RecursionError):
        r = None
    if not isinstance(r, dict):
        return Facts()
    if name.startswith("beelzebub"):
        inner = r["event"] if isinstance(r.get("event"), dict) else r
        return Facts(plain(str(inner.get("SourceIp") or "")), when=moment(inner.get("DateTime")))
    recording = Path(str(r.get("ttylog") or "")).name
    return Facts(plain(str(r.get("src_ip") or "")), str(r.get("session") or ""), moment(r.get("timestamp")), recording)  # fmt: skip


def lines_of(path: Path) -> Iterator[tuple[bytes, str]]:
    with path.open("rb") as f:
        for raw in f:
            yield raw, raw.decode("utf-8", "surrogateescape")


def clean(folder: Path | str, ip: str = "", days: int | None = None, now: float | None = None) -> dict[str, int]:  # fmt: skip
    """Rewrites the logs under `folder`. Other files are left alone."""
    folder = Path(folder)
    if not ip and days is None:
        raise ConfigError("give an address (--ip), an age (--days), or both")
    if ip:
        try:
            ip = plain(str(ipaddress.ip_address(ip.strip())))
        except ValueError as exc:
            raise ConfigError(f"not an address: {ip[:60]}") from exc
    limit = None if days is None else (now or time.time()) - days * 86400
    files = sorted({p for pattern in LOGS for p in folder.rglob(pattern) if p.is_file() and not p.is_symlink()})  # fmt: skip
    # The address as a whole word: 203.0.113.4 is not part of 203.0.113.40.
    named = re.compile(r"(?<![\d.:a-fA-F])(?:::ffff:)?" + re.escape(ip) + r"(?![\da-fA-F]|\.\d)", re.I) if ip else None  # fmt: skip

    def old(when: float | None) -> bool:
        return limit is not None and when is not None and when < limit

    gone: set[str] = set()
    for path in files:
        for _raw, line in lines_of(path):
            f = facts(line, path.name)
            if f.session and (ip and f.address == ip or old(f.when)):
                gone.add(f.session)
    count, erased, used = 0, set(), set()
    for path in files:
        dated = before = False

        def leaves(line: str, f: Facts, text: bool = path.name.startswith("cowrie.log")) -> bool:
            nonlocal dated, before
            says = f.session in gone or old(f.when) or bool(ip) and f.address == ip
            says = says or bool(named and named.search(line))
            if text:
                says = says or any(s in gone for s in re.findall(r"\b[0-9a-f]{12}\b", line))
                if f.when is not None:
                    dated, before = True, says
                elif dated:  # the rest of the line above
                    says = says or before
            return says

        count += rewrite(path, leaves, erased, used)
    removed = 0
    for path in folder.rglob("*") if erased - used else ():
        if path.name in erased - used and path.parent.name == "tty" and path.is_file() and not path.is_symlink():  # fmt: skip
            path.unlink()
            removed += 1
    return {"lines": count, "files": removed}


def rewrite(path: Path, leaves, erased: set[str], used: set[str]) -> int:
    """Takes lines out in place, line by line: the same file, as the engine may hold it open.

    What is written is always behind what is read. A file with nothing to take out is not touched.
    """
    count = end = 0
    out = None
    try:
        for raw, line in lines_of(path):
            f = facts(line, path.name)
            if leaves(line, f):
                count += 1
                erased.add(f.recording)
                if out is None:
                    out = path.open("r+b", buffering=0)
                    out.seek(end)
                continue
            used.add(f.recording)
            end += len(raw)
            if out:
                out.write(raw)
        if out:
            out.truncate(end)
    finally:
        if out:
            out.close()
    return count
