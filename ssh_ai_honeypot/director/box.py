"""Isolation checks of the box in which a real director runs. No proof, no director.

They run inside the box, first thing, before any text from a visitor or a model gets in. A check
that cannot be carried out counts as failed.
"""

from __future__ import annotations

import ctypes
import os
import re
import socket
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

FORBIDDEN_NAMES = re.compile(r"(?i)api_?key|secret|password|token|credential|^AWS_|^HONEY_WORLD|^OPENAI|^ANTHROPIC|^CLAUDE|^CODEX|^GITHUB|^SSH_")  # fmt: skip
OUTSIDE = [("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443), ("169.254.169.254", 80)]
NEIGHBOURS = [("web01-ssh", 2222), ("collector", 8789), ("dashboard", 8787), ("cowrie", 2222), ("beelzebub", 8080)]  # fmt: skip
# Mounts that a container runtime always adds.
RUNTIME_MOUNTS = {"/", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf"}
VIRTUAL = {"proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup", "cgroup2", "devtmpfs", "overlay", "shm", "9p"}  # fmt: skip


@dataclass
class Report:
    checks: list[tuple[str, bool, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.checks) >= len(CHECKS) and all(passed for _n, passed, _d in self.checks)

    def failures(self) -> str:
        return ", ".join(f"{n} ({d})" if d else n for n, passed, d in self.checks if not passed)

    def as_list(self) -> list[list]:
        return [[n, passed, d] for n, passed, d in self.checks]


def reachable(host: str, port: int, seconds: float = 2.0) -> bool:
    try:
        socket.create_connection((host, port), seconds).close()
    except OSError:
        return False
    return True


def resolves_name(name: str) -> bool:
    try:
        socket.getaddrinfo(name, 443)
    except OSError:
        return False
    return True


@dataclass
class Probe:
    """What the checks look at. Tests replace it; nothing else does."""

    root: Path = Path("/")
    env: dict[str, str] = field(default_factory=lambda: dict(os.environ))
    platform: str = sys.platform
    pid: int = field(default_factory=os.getpid)
    uid: int = field(default_factory=lambda: os.getuid() if hasattr(os, "getuid") else 0)
    connect: Callable[[str, int], bool] = reachable
    resolve: Callable[[str], bool] = resolves_name
    tools_url: str = ""
    relay_url: str = ""

    def text(self, path: str) -> str:
        return (self.root / path.lstrip("/")).read_text(encoding="utf-8", errors="replace")

    def exists(self, path: str) -> bool:
        return (self.root / path.lstrip("/")).exists()

    def status(self) -> dict[str, str]:
        return dict(line.split(":\t", 1) for line in self.text("/proc/self/status").splitlines() if ":\t" in line)  # fmt: skip


def in_container(p: Probe) -> str:
    if p.platform != "linux":
        return "not a Linux container: this computer is not a sandbox"
    if p.pid != 1:
        return "the runner is not the first process: another one could outlive the run"
    marks = ("/.dockerenv", "/run/.containerenv")
    return "" if any(p.exists(m) for m in marks) else "no container runtime recognised"


def unprivileged(p: Probe) -> str:
    status = p.status()
    if p.uid == 0:
        return "runs as root"
    if int(status["CapEff"], 16) or int(status["CapPrm"], 16):
        return "holds privileges"
    if status["NoNewPrivs"].strip() != "1":
        return "privileges can be gained (no-new-privileges is missing)"
    return "" if status["Seccomp"].strip() == "2" else "no system call filter"


def mounts(p: Probe) -> str:
    """Read-only root, and nothing from the host."""
    root_seen = False
    for line in p.text("/proc/self/mountinfo").splitlines():
        left, _, right = line.partition(" - ")
        fields, kind = left.split(), right.split()[0]
        where, options = fields[4], fields[5].split(",")
        if where == "/":
            root_seen = True
            if "ro" not in options:
                return "the root file system can be written to"
        elif kind not in VIRTUAL and where not in RUNTIME_MOUNTS:
            return f"a folder of the host is mounted on {where[:80]}"
    if not root_seen:
        return "no root mount found"
    for path in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock"):
        if p.exists(path):
            return "the container engine is reachable"
    return ""


def no_secret(p: Probe) -> str:
    found = sorted(k for k in p.env if FORBIDDEN_NAMES.search(k))
    if found:
        return "environment holds " + ", ".join(found[:5])
    homes = {p.env.get("HOME", "/"), "/root", "/home/director", "/home/node"}
    for home in homes:
        for name in (".claude", ".claude.json", ".codex", ".aws", ".ssh", ".config/gh", ".netrc", ".git-credentials"):  # fmt: skip
            try:
                there = p.exists(f"{home.rstrip('/')}/{name}")
            except PermissionError:
                there = False
            if there:
                return f"personal settings found in {home}/{name}"
    return ""


def no_way_out(p: Probe) -> str:
    for host, port in OUTSIDE:
        if p.connect(host, port):
            return f"reaches {host}:{port}"
    return "public names resolve" if p.resolve("api.anthropic.com") or p.resolve("example.com") else ""  # fmt: skip


def no_neighbour(p: Probe) -> str:
    """The attacker's machines, the console and the VM are somewhere else."""
    for host, port in NEIGHBOURS:
        if p.connect(host, port):
            return f"reaches {host}:{port}"
    return ""


def two_doors(p: Probe) -> str:
    for label, url in (("tools", p.tools_url), ("relay", p.relay_url)):
        parts = urlsplit(url)
        if not parts.hostname or not p.connect(parts.hostname, parts.port or 80):
            return f"the {label} door does not answer"
    return ""


def bounded(p: Probe) -> str:
    for name in ("memory.max", "pids.max"):
        if p.text(f"/sys/fs/cgroup/{name}").strip() == "max":
            return f"{name} is not limited"
    return ""


CHECKS: list[tuple[str, Callable[[Probe], str]]] = [
    ("container", in_container),
    ("unprivileged", unprivileged),
    ("files", mounts),
    ("no secret", no_secret),
    ("no way out", no_way_out),
    ("no neighbour", no_neighbour),
    ("two doors", two_doors),
    ("bounded", bounded),
]


def inspect(probe: Probe) -> Report:
    report = Report()
    for name, check in CHECKS:
        try:
            detail = check(probe)
        except Exception as exc:  # cannot be checked: not proven
            detail = f"could not be checked: {type(exc).__name__}"
        report.checks.append((name, detail == "", detail))
        if name == "container" and detail:
            # Elsewhere than in a container, the other checks mean nothing and would touch the network.
            report.checks += [(n, False, "not tried") for n, _c in CHECKS[1:]]
            break
    return report


def close_memory() -> bool:
    """Other processes of the same user can then read neither our memory nor our environment."""
    try:
        return ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) == 0  # PR_SET_DUMPABLE
    except (AttributeError, OSError, TypeError):
        return False
