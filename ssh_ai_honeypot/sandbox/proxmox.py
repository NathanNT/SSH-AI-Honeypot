"""Disposable VM on a Proxmox VE host, driven through its REST API with a restricted token."""

from __future__ import annotations

import re
import time

import httpx

from ..config import ConfigError, Settings
from .backend import GuestAgentBackend, IsolationReport, SandboxError, agent_bytes

# Any of these keys in the VM configuration opens a path to the host or to a network.
FORBIDDEN = re.compile(r"(?:net|hostpci|usb|virtiofs|serial|parallel|ivshmem|ipconfig)\d*$")


class ProxmoxBackend(GuestAgentBackend):
    name = "proxmox"

    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None):
        s = settings
        required = (s.proxmox_url, s.proxmox_node, s.proxmox_vmid, s.proxmox_token_id, s.proxmox_token_secret)  # fmt: skip
        if not all(required):
            raise ConfigError("proxmox: URL, node, VM id and API token are all required")
        if not s.proxmox_url.startswith("https://"):
            raise ConfigError("HONEY_PROXMOX_URL must use https")
        if not re.fullmatch(r"[A-Za-z0-9-]+", s.proxmox_node):
            raise ConfigError("HONEY_PROXMOX_NODE: invalid name")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]+", s.sandbox_snapshot):
            raise ConfigError("HONEY_SANDBOX_SNAPSHOT: invalid name")
        self.snapshot = s.sandbox_snapshot
        self.base = f"/api2/json/nodes/{s.proxmox_node}"
        self.vm = f"{self.base}/qemu/{s.proxmox_vmid}"
        self.client = httpx.Client(
            base_url=s.proxmox_url.rstrip("/"),
            headers={"Authorization": f"PVEAPIToken={s.proxmox_token_id}={s.proxmox_token_secret}"},
            verify=self._tls(s),
            timeout=10,
            trust_env=False,
            transport=transport,
        )

    @staticmethod
    def _tls(settings: Settings):
        """Always verified: against the given CA file, or the public authorities."""
        if not settings.proxmox_ca_file:
            return True
        import ssl

        return ssl.create_default_context(cafile=settings.proxmox_ca_file)

    def _api(self, method: str, path: str, **kwargs):
        try:
            response = self.client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise SandboxError(f"proxmox: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise SandboxError(f"proxmox: HTTP {response.status_code}")
        return response.json().get("data")

    def _revert(self) -> None:
        task = self._api("POST", f"{self.vm}/snapshot/{self.snapshot}/rollback", data={"start": 1})
        limit = time.monotonic() + 90
        while time.monotonic() < limit:
            state = self._api("GET", f"{self.base}/tasks/{task}/status")
            if state.get("status") == "stopped":
                if state.get("exitstatus") != "OK":
                    raise SandboxError("proxmox: snapshot rollback failed")
                break
            time.sleep(0.3)
        else:
            raise SandboxError("proxmox: snapshot rollback timed out")
        if self._api("GET", f"{self.vm}/status/current").get("status") != "running":
            self._api("POST", f"{self.vm}/status/start")

    def _agent_start(self, argv: list[str]) -> int:
        return int(self._api("POST", f"{self.vm}/agent/exec", json={"command": argv})["pid"])

    def _agent_poll(self, pid: int) -> dict:
        data = self._api("GET", f"{self.vm}/agent/exec-status", params={"pid": pid})
        return {
            "exited": bool(data.get("exited")),
            "exitcode": data.get("exitcode", 128 + int(data.get("signal", 0) or 0)),
            "out": agent_bytes(data.get("out-data"), False),
            "err": agent_bytes(data.get("err-data"), False),
        }

    def _config_checks(self, report: IsolationReport) -> None:
        config = self._api("GET", f"{self.vm}/config") or {}
        bad = sorted(k for k in config if FORBIDDEN.fullmatch(k))
        report.add("no network card, passthrough or shared folder", bool(config) and not bad, ", ".join(bad))  # fmt: skip
        report.add("no custom QEMU arguments", bool(config) and "args" not in config)
        snapshot = self._api("GET", f"{self.vm}/snapshot/{self.snapshot}/config") or {}
        bad = sorted(k for k in snapshot if FORBIDDEN.fullmatch(k) or k == "args")
        report.add("clean snapshot has no network either", bool(snapshot) and not bad, ", ".join(bad))  # fmt: skip
