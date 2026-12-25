"""Spending caps, checked before every call.

The worst case is reserved first, then replaced by the real cost. If a call is cut short and
the provider sends no usage, the reservation is kept: the error is always on the safe side.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from ..config import Settings
from ..store import Store


class BudgetExceeded(Exception):
    pass


@dataclass
class Reservation:
    scopes: list[str]
    amount: float
    day: str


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


class Budget:
    def __init__(self, store: Store, settings: Settings, clock: Callable[[], float] = time.time):
        self.store, self.settings, self.clock = store, settings, clock
        self.lock = threading.Lock()
        self.pending: dict[str, float] = {}
        self.calls: dict[str, deque[float]] = {}

    def reserve(self, ip: str, amount: float) -> Reservation:
        now, s = self.clock(), self.settings
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        scope = self.store.ip_scope(ip_unit(ip))
        with self.lock:
            recent = self.calls.setdefault(scope, deque())
            while recent and now - recent[0] > 3600:
                recent.popleft()
            if len(recent) >= s.ai_calls_ip_hour:
                raise BudgetExceeded("calls per IP per hour")
            if amount > 0:
                waiting = self.pending.get("global", 0.0)
                checks = (
                    ("global per day", "global", day, s.budget_global_day, waiting),
                    ("global per month", "global", day[:7], s.budget_global_month, waiting),
                    ("per IP per day", scope, day, s.budget_ip_day, self.pending.get(scope, 0.0)),
                )
                for label, key, period, cap, held in checks:
                    if self.store.spent(key, period) + held + amount > cap:
                        raise BudgetExceeded(label)
            recent.append(now)
            if len(self.calls) > 20000:
                self.calls = {k: v for k, v in self.calls.items() if v and now - v[-1] < 3600}
            for key in ("global", scope):
                self.pending[key] = self.pending.get(key, 0.0) + amount
        return Reservation(["global", scope], amount, day)

    def settle(self, held: Reservation, actual: float | None) -> float:
        cost = held.amount if actual is None else actual
        with self.lock:
            if cost:
                self.store.add_spend(held.scopes, cost, held.day)
            for key in held.scopes:
                left = self.pending.get(key, 0.0) - held.amount
                if left > 1e-12:
                    self.pending[key] = left
                else:
                    self.pending.pop(key, None)
        return cost
