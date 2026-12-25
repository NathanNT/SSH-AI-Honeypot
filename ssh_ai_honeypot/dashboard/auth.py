"""Password hashing, server-side sessions, and the checks applied to every request."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field

COOKIE = "honeypot_dash"
SESSION_SECONDS = 8 * 3600
N, R, P = 2**15, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=2**27)
    return ":".join(["scrypt", str(N), str(R), str(P), _b64(salt), _b64(key)])


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def check_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, key = stored.split(":")
        if kind != "scrypt":
            return False
        got = hashlib.scrypt(password.encode("utf-8", "replace"), salt=_unb64(salt), n=int(n), r=int(r), p=int(p), maxmem=2**27)  # fmt: skip
        return hmac.compare_digest(got, _unb64(key))
    except ValueError:
        return False


@dataclass
class Login:
    user: str
    expires: float
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(24))


class Sessions:
    """Kept in memory: restarting the dashboard signs everybody out."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.items: dict[bytes, Login] = {}
        self.failures: dict[str, list[float]] = {}

    @staticmethod
    def _key(token: str) -> bytes:
        return hashlib.sha256(token.encode()).digest()

    def create(self, user: str) -> str:
        token, now = secrets.token_urlsafe(32), time.time()
        with self.lock:
            self.items = {k: v for k, v in self.items.items() if v.expires > now}
            self.items[self._key(token)] = Login(user, now + SESSION_SECONDS)
        return token

    def find(self, token: str) -> Login | None:
        with self.lock:
            login = self.items.get(self._key(token)) if token else None
        return login if login and login.expires > time.time() else None

    def remove(self, token: str) -> None:
        with self.lock:
            self.items.pop(self._key(token), None)

    # --- password guessing
    def attempt(self, address: str) -> bool:
        """Count an attempt. False when there were too many in the last five minutes."""
        now = time.time()
        with self.lock:
            for key in list(self.failures):
                self.failures[key] = [t for t in self.failures[key] if now - t < 300]
                if not self.failures[key]:
                    del self.failures[key]
            mine = self.failures.setdefault(address, [])
            if len(mine) >= 5 or sum(map(len, self.failures.values())) >= 50:
                return False
            mine.append(now)
            return True

    def forgive(self, address: str) -> None:
        with self.lock:
            self.failures.pop(address, None)
