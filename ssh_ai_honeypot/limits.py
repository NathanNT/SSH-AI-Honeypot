"""Per-visitor counters. Every table is bounded: the number of source addresses is not."""

from __future__ import annotations

import hashlib
import ipaddress
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

MAX_ENTRIES = 20000


def ip_unit(ip: str) -> str:
    """One visitor: an IPv4 address, or a whole IPv6 /64."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False).network_address)
    return ip


class Table(OrderedDict):
    """Dictionary that forgets the least recently used entry when full."""

    def touch(self, key, default):
        value = self.pop(key, None)
        if value is None:
            value = default()
        self[key] = value
        while len(self) > MAX_ENTRIES:
            self.popitem(last=False)
        return value


class AuthGate:
    """Lets a visitor in after N attempts, then keeps accepting the same credentials."""

    def __init__(self, required: int, window: float, clock: Callable[[], float] = time.time):
        self.required, self.window, self.clock = max(1, required), window, clock
        self.lock = threading.Lock()
        self.tries: Table = Table()
        self.accepted: Table = Table()
        self.granted: set[bytes] = set()

    @staticmethod
    def _digest(username: str, password: str) -> bytes:
        return hashlib.sha256(f"{username}\0{password}".encode("utf-8", "replace")).digest()

    def grant(self, username: str, password: str) -> None:
        """Credentials that open the door at the first try, for anyone (planted accounts)."""
        self.granted.add(self._digest(username, password))

    def attempt(self, unit: str, username: str, password: str) -> bool:
        now, key = self.clock(), self._digest(username, password)
        with self.lock:
            known = self.accepted.touch(unit, set)
            if key in known or key in self.granted:
                return True
            state = self.tries.touch(unit, lambda: [0, now])
            if now - state[1] > self.window:
                state[0] = 0
            state[0] += 1
            state[1] = now
            if state[0] < self.required or not password:
                return False
            state[0] = 0
            if len(known) < 20:
                known.add(key)
            return True


class RateLimiter:
    def __init__(self, limit: int, window: float, clock: Callable[[], float] = time.time):
        self.limit, self.window, self.clock = max(1, limit), window, clock
        self.lock = threading.Lock()
        self.events: Table = Table()

    def allow(self, unit: str) -> bool:
        now = self.clock()
        with self.lock:
            recent = self.events.touch(unit, deque)
            while recent and now - recent[0] > self.window:
                recent.popleft()
            if len(recent) >= self.limit:
                return False
            recent.append(now)
            return True


class CpuShare:
    """Processor time of the local emulation, by visitor: a reserve, refilled slowly.

    All visitors share one interpreter. Somebody who uses up their reserve waits, as on a slow machine.
    """

    def __init__(self, burst: float = 6.0, rate: float = 0.15, clock: Callable[[], float] = time.time):  # fmt: skip
        self.burst, self.rate, self.clock = burst, rate, clock
        self.lock = threading.Lock()
        self.reserve: Table = Table()

    def spend(self, unit: str, seconds: float) -> float:
        """Count what was used. Returns how long this visitor has to wait."""
        now = self.clock()
        with self.lock:
            state = self.reserve.touch(unit, lambda: [self.burst, now])
            left = min(self.burst, state[0] + (now - state[1]) * self.rate) - seconds
            state[0], state[1] = left, now
        return max(0.0, -left / self.rate)


class BanList:
    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock, self.lock = clock, threading.Lock()
        self.until: Table = Table()

    def ban(self, unit: str, seconds: float) -> None:
        with self.lock:
            self.until.touch(unit, lambda: [0.0])[0] = self.clock() + seconds

    def banned(self, unit: str) -> bool:
        with self.lock:
            entry = self.until.get(unit)
            return bool(entry and entry[0] > self.clock())


class ConnectionSlots:
    def __init__(self, total: int, per_unit: int):
        self.total, self.per_unit = total, per_unit
        self.lock = threading.Lock()
        self.count: dict[str, int] = {}

    def enter(self, unit: str) -> bool:
        with self.lock:
            mine = self.count.get(unit, 0)
            if sum(self.count.values()) >= self.total or mine >= self.per_unit:
                return False
            self.count[unit] = mine + 1
            return True

    def leave(self, unit: str) -> None:
        with self.lock:
            left = self.count.get(unit, 0) - 1
            if left > 0:
                self.count[unit] = left
            else:
                self.count.pop(unit, None)
