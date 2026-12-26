"""What one line may cost. Everything that a visitor can make grow or repeat reports here.

The sizes are counted before a text is built. The time is that of the processor, so that waiting for a
model or for a `sleep` is free. Past a limit, every later step of the same line fails at once.
"""

from __future__ import annotations

import threading
import time

MAX_BUILT = 4 * 1024 * 1024  # characters read, written and expanded by one line
MAX_CPU = 1.5  # seconds
STEPS = 2_000_000  # of an expression on a text, between two looks at the clock: some milliseconds


class Control(Exception):
    """Exceptions the shell uses on purpose. Any other one is a defect of ours."""


class LimitReached(Control):
    pass


active = threading.local()


def watch() -> None:
    """Called by the operations on files, which do not know who asks: count for the line of this thread."""
    meter = getattr(active, "meter", None)
    if meter is not None:
        meter.charge()


def work(units: int) -> None:
    """Steps of a library that cannot be interrupted, told before it runs."""
    meter = getattr(active, "meter", None)
    if meter is not None:
        meter.steps += units
        if meter.steps > STEPS:
            meter.steps, meter.calls = 0, meter.calls | 31  # look at the clock now
            meter.charge()


class Meter:
    def __init__(self, cpu: float = MAX_CPU) -> None:
        self.calls, self.steps, self.cpu = 0, 0, cpu
        self.renew()

    def renew(self) -> float:
        """Start a new line. Returns the processor time of the former one."""
        now = time.thread_time()
        used = now - getattr(self, "began", now)
        self.began, self.built, self.over = now, 0, False
        return used

    def charge(self, size: int = 0) -> None:
        """Call it before building `size` characters, or to look at the clock."""
        self.built += size
        if self.over or self.built > MAX_BUILT:
            self.over = True
            raise LimitReached
        self.calls += 1
        if (size > 4096 or not self.calls & 31) and time.thread_time() - self.began > self.cpu:
            self.over = True
            raise LimitReached

    def each(self, items):
        """Go through a long list with an eye on the clock."""
        for n, item in enumerate(items):
            if not n & 255:
                self.charge()
                self.calls |= 31  # the next call looks at the clock
            yield item


class Metered:
    """An output whose text counts."""

    def __init__(self, target, meter: Meter):
        self.target, self.meter = target, meter

    def write(self, text: str) -> None:
        self.meter.charge(len(text))
        self.target.write(text)
