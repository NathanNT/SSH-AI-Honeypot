"""Cowrie (BSD-3-Clause, https://github.com/cowrie/cowrie): SSH and Telnet, from cowrie.json.

Event names and attributes: https://docs.cowrie.org/en/latest/OUTPUT.html (read on 2026-12-25).
Terminal recordings (`ttylog`) stay on the sensor: only their fingerprint is known here.
"""

from __future__ import annotations

from ..events import cut, make
from .base import JsonLines, iso_to_unix


class CowrieReader(JsonLines):
    engine = "cowrie"

    def convert(self, r: dict, state: dict) -> list[dict]:
        name = r.get("eventid", "")
        if not name.startswith("cowrie.") or "session" not in r:
            return []
        protocol = r.get("protocol", "ssh")
        protocol = protocol if protocol in ("ssh", "telnet") else "ssh"
        ts = iso_to_unix(r["timestamp"])

        def event(kind: str, data: dict, extra: str = "") -> dict:
            return make(self.sensor, self.engine, protocol, r["session"], r.get("src_ip", ""), r.get("src_port"), ts, kind, data, name + extra)  # fmt: skip

        if name == "cowrie.session.connect":
            return [event("session.start", {})]
        if name == "cowrie.session.closed":
            return [event("session.end", {"reason": "closed"})]
        if name == "cowrie.client.version":
            return [event("client", {"version": cut(r.get("version"))})]
        if name == "cowrie.client.kex":
            return [event("client", {"hassh": cut(r.get("hassh"))})]
        if name in ("cowrie.login.success", "cowrie.login.failed"):
            data = {"method": "password", "username": cut(r.get("username", "")), "password": cut(r.get("password")), "accepted": name.endswith("success")}  # fmt: skip
            return [event("auth", data)]
        if name == "cowrie.client.fingerprint":
            data = {"method": "publickey", "username": cut(r.get("username", "")), "fingerprint": cut(r.get("fingerprint")), "accepted": False}  # fmt: skip
            return [event("auth", data)]
        if name == "cowrie.command.input":
            return [event("command", {"line": cut(r.get("input", ""), 20000), "answer": "local"})]
        if name in ("cowrie.session.file_download", "cowrie.session.file_download.failed"):
            data = {"direction": "download", "url": cut(r.get("url", ""), 4000), "sha256": cut(r.get("shasum"))}  # fmt: skip
            return [event("file", data)]
        if name == "cowrie.session.file_upload":
            data = {"direction": "upload", "name": cut(r.get("filename")), "sha256": cut(r.get("shasum"))}  # fmt: skip
            return [event("file", data)]
        if name == "cowrie.direct-tcpip.request":
            return [event("tunnel", {"destination": cut(f"{r.get('dst_ip')}:{r.get('dst_port')}")})]
        return []
