"""Beelzebub (GPL-3.0, https://github.com/beelzebub-labs/beelzebub): HTTP, from its JSON log.

The program runs unmodified as a separate process; only its log format is read here. It logs one
record per request, so requests from one address are grouped into a visit until 15 minutes pass.
"""

from __future__ import annotations

import time
from hashlib import sha256
from urllib.parse import parse_qsl

from ..events import cut, make
from .base import JsonLines, iso_to_unix

VISIT_GAP = 900
USER_FIELDS = ("username", "user", "login", "email", "log")
PASSWORD_FIELDS = ("password", "pass", "passwd", "pwd")


class BeelzebubReader(JsonLines):
    engine = "beelzebub"

    def convert(self, record: dict, state: dict) -> list[dict]:
        r = record.get("event")
        if not isinstance(r, dict) or r.get("Protocol") != "HTTP":
            return []
        ip, ts = r["SourceIp"], iso_to_unix(r["DateTime"])
        visits, out = state.setdefault("visits", {}), []

        def event(session: str, kind: str, data: dict, when: float = ts) -> dict:
            port = int(r["SourcePort"]) if str(r.get("SourcePort", "")).isdigit() else None
            return make(self.sensor, self.engine, "http", session, ip, port, when, kind, data, r["ID"])  # fmt: skip

        out += self.expire(state, ts)
        visit = visits.get(ip)
        if visit is None:
            sid = sha256(f"{ip}|{r['ID']}".encode()).hexdigest()[:16]
            visit = visits[ip] = {"id": sid, "last": ts}
            out.append(event(sid, "session.start", {"host": cut(r.get("Description"))}))
            out.append(event(sid, "client", {"version": cut(r.get("UserAgent"))}))
        visit["last"] = ts
        body = r.get("Body") or ""
        data = {"method": cut(r.get("HTTPMethod", ""), 20), "path": cut(r.get("RequestURI", ""), 4000), "host": cut(r.get("HostHTTPRequest")), "user_agent": cut(r.get("UserAgent")), "body": cut(body, 20000)}  # fmt: skip
        out.append(event(visit["id"], "request", data))
        if r.get("HTTPMethod") == "POST" and len(body) < 20000:
            fields = {k.lower(): v for k, v in parse_qsl(body, max_num_fields=50)} if "=" in body else {}  # fmt: skip
            user = next((fields[f] for f in USER_FIELDS if f in fields), None)
            password = next((fields[f] for f in PASSWORD_FIELDS if f in fields), None)
            if user is not None and password is not None:
                form = {"method": "form", "username": cut(user), "password": cut(password), "accepted": False}  # fmt: skip
                out.append(event(visit["id"], "auth", form))
        return out

    def quiet(self, state: dict) -> list[dict]:
        return self.expire(state, time.time())

    def expire(self, state: dict, now: float) -> list[dict]:
        """Close visits that went quiet."""
        out, visits = [], state.setdefault("visits", {})
        for ip in [ip for ip, v in visits.items() if now - v["last"] > VISIT_GAP]:
            v = visits.pop(ip)
            out.append(make(self.sensor, self.engine, "http", v["id"], ip, None, v["last"], "session.end", {"reason": "quiet"}, v["id"]))  # fmt: skip
        return out
