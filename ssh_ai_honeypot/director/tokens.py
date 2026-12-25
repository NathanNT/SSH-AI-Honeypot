"""Passes for one run: signed, short-lived, and good for one door only."""

from __future__ import annotations

import hashlib
import hmac
import re
import time

DOORS = ("tools", "relay")


def _sign(secret: str, body: str) -> str:
    return hmac.new(secret.encode(), f"honeypot-director\0{body}".encode(), hashlib.sha256).hexdigest()[:43]  # fmt: skip


def issue(secret: str, door: str, run: str, seconds: float, usd: float = 0.0) -> str:
    body = f"{door}.{run}.{int(time.time() + seconds)}.{round(usd * 1e6)}"
    return f"{body}.{_sign(secret, body)}"


def check(secret: str, door: str, token: str, now: float | None = None) -> dict | None:
    """{"run", "usd"}, or None. The same answer for every kind of failure."""
    match = re.fullmatch(r"([a-z]{1,10})\.([0-9a-f]{16})\.(\d{1,12})\.(\d{1,12})\.([0-9a-f]{43})", token or "", re.A)  # fmt: skip
    if len(secret) < 24 or not match:
        return None
    body = ".".join(match.groups()[:4])
    good = hmac.compare_digest(_sign(secret, body), match[5])
    if not good or match[1] != door or int(match[3]) < (now or time.time()):
        return None
    return {"run": match[2], "usd": int(match[4]) / 1e6}


def bearer(headers) -> str:
    """The token of a request, from either header that the two agent programs use."""
    value = (headers or {}).get("authorization", "")
    return value[7:].strip() if value.lower().startswith("bearer ") else (headers or {}).get("x-api-key", "")  # fmt: skip
