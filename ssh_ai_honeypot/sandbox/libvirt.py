"""Disposable VM on a libvirt/KVM host, driven through `virsh` (argument lists only)."""

from __future__ import annotations

import json
import re
import subprocess
import xml.etree.ElementTree as ET

from ..config import ConfigError, Settings
from .backend import GuestAgentBackend, IsolationReport, SandboxError, agent_bytes

FORBIDDEN = ("interface", "hostdev", "filesystem", "redirdev", "shmem", "vsock", "smartcard")


class LibvirtBackend(GuestAgentBackend):
    name = "libvirt"

    def __init__(self, settings: Settings, runner=subprocess.run):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", settings.libvirt_domain):
            raise ConfigError("HONEY_LIBVIRT_DOMAIN: missing or invalid name")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]+", settings.sandbox_snapshot):
            raise ConfigError("HONEY_SANDBOX_SNAPSHOT: invalid name")
        if not re.match(r"qemu(\+(ssh|tls|unix))?://", settings.libvirt_uri):
            raise ConfigError("HONEY_LIBVIRT_URI: only qemu:// addresses are supported")
        self.uri, self.domain = settings.libvirt_uri, settings.libvirt_domain
        self.snapshot, self.runner = settings.sandbox_snapshot, runner

    def _virsh(self, *args: str, timeout: float = 10) -> str:
        command = ["virsh", "--quiet", "--connect", self.uri, *args]
        try:
            done = self.runner(
                command, capture_output=True, text=True, timeout=timeout, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxError(f"virsh: {type(exc).__name__}") from exc
        if done.returncode != 0:
            raise SandboxError("virsh: command failed")
        return done.stdout

    def _agent(self, command: str, arguments: dict) -> dict:
        message = json.dumps({"execute": command, "arguments": arguments})
        reply = self._virsh("qemu-agent-command", self.domain, "--timeout", "5", message)
        try:
            return json.loads(reply)["return"]
        except (ValueError, KeyError) as exc:
            raise SandboxError("guest agent: invalid reply") from exc

    def _revert(self) -> None:
        self._virsh("snapshot-revert", self.domain, self.snapshot, "--running", timeout=90)

    def _agent_start(self, argv: list[str]) -> int:
        body = {"path": argv[0], "arg": argv[1:], "capture-output": True}
        return int(self._agent("guest-exec", body)["pid"])

    def _agent_poll(self, pid: int) -> dict:
        data = self._agent("guest-exec-status", {"pid": pid})
        return {
            "exited": bool(data.get("exited")),
            "exitcode": data.get("exitcode", 128 + int(data.get("signal", 0) or 0)),
            "out": agent_bytes(data.get("out-data"), True),
            "err": agent_bytes(data.get("err-data"), True),
        }

    def _config_checks(self, report: IsolationReport) -> None:
        for label, args in (
            ("running VM", ("dumpxml", self.domain)),
            ("clean snapshot", ("snapshot-dumpxml", self.domain, self.snapshot)),
        ):
            try:
                root = ET.fromstring(self._virsh(*args))  # noqa: S314 - from our own hypervisor
            except ET.ParseError:
                report.add(f"{label}: readable configuration", False)
                continue
            devices = list(root.iter("devices"))
            bad = sorted({c.tag for d in devices for c in d if c.tag in FORBIDDEN})
            bad += ["qemu:commandline"] if any("commandline" in e.tag for e in root.iter()) else []
            report.add(f"{label}: no network card, passthrough or shared folder", bool(devices) and not bad, ", ".join(bad))  # fmt: skip
