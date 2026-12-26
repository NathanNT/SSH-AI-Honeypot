"""Passes for one run: signed, short-lived, and good for one door only."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time

DOORS = ("tools", "relay")
FRESH = 60  # seconds during which a sealed request is accepted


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


def _mac(secret: str, head: str, data: bytes) -> str:
    return hmac.new(secret.encode(), f"honeypot-models\0{head}\0".encode() + data, hashlib.sha256).hexdigest()  # fmt: skip


def seal(secret: str, data: bytes) -> str:
    """Proves who wrote a request to the model broker, and that nothing in it was changed."""
    head = f"{round(time.time() * 1000)}.{secrets.token_hex(16)}"
    return f"{head}.{_mac(secret, head, data)}"


def opened(secret: str, value: str, data: bytes, now: float) -> tuple[str, float] | None:
    """The number used once, for the caller to remember, and when it was sealed. None for any failure."""
    match = re.fullmatch(r"((\d{1,15})\.([0-9a-f]{32}))\.([0-9a-f]{64})", value or "", re.A)
    if len(secret) < 24 or not match or abs(now - int(match[2]) / 1000) > FRESH:
        return None
    good = hmac.compare_digest(_mac(secret, match[1], data), match[4])
    return (match[3], int(match[2]) / 1000) if good else None
