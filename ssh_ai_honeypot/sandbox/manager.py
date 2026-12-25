"""Ties policy, limits, logging and the backend together."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass

from ..config import ConfigError, Settings
from ..limits import ip_unit
from ..store import Store
from .backend import Backend, FakeBackend, SandboxError
from .policy import Policy, Verdict


class IsolationFailure(ConfigError):
    """The VM is not provably isolated: the whole program refuses to start."""


@dataclass
class Lease:
    """One visitor's use of the VM. Only one lease exists at a time."""

    sid: str
    ready: bool = False
    failed: str = ""
    released: bool = False
    runs: int = 0


def make_backend(settings: Settings) -> Backend:
    if settings.sandbox_backend == "proxmox":
        from .proxmox import ProxmoxBackend

        return ProxmoxBackend(settings)
    if settings.sandbox_backend == "libvirt":
        from .libvirt import LibvirtBackend

        return LibvirtBackend(settings)
    return FakeBackend()


class Sandbox:
    def __init__(self, settings: Settings, store: Store, backend: Backend, policy: Policy | None = None):  # fmt: skip
        self.settings, self.store, self.backend = settings, store, backend
        self.policy = policy or Policy()
        self.lock = threading.Lock()  # protects the fields below
        self.vm = threading.Lock()  # held while the hypervisor is working
        self.lease: Lease | None = None
        self.disabled = ""
        self.recent: deque[float] = deque()
        self.recent_ip: dict[str, deque[float]] = {}

    @classmethod
    def start(cls, settings: Settings, store: Store, backend: Backend | None = None) -> Sandbox | None:  # fmt: skip
        """None when the feature is off. Raises when it is on but isolation is not proven."""
        if not settings.sandbox_enabled:
            return None
        backend = backend or make_backend(settings)
        try:
            backend.reset()
            report = backend.check_isolation(full=True)
        except SandboxError as exc:
            raise IsolationFailure(f"sandbox: {exc}; refusing to start") from exc
        if not report.ok:
            raise IsolationFailure(
                f"sandbox isolation check failed: {report.failures() or 'no check ran'}; refusing to start"
            )
        return cls(settings, store, backend)

    # --- one VM per visitor, prepared ahead so that nobody waits for a snapshot
    def acquire(self, sid: str) -> Lease | None:
        with self.lock:
            if self.disabled or self.lease:
                return None
            lease = self.lease = Lease(sid)
        threading.Thread(target=self._prepare, args=(lease,), daemon=True).start()
        return lease

    def _prepare(self, lease: Lease) -> None:
        try:
            with self.vm:
                self.backend.reset()
                report = self.backend.check_isolation(full=False)
            if not report.ok:
                self._disable(f"isolation lost: {report.failures()}", lease)
            else:
                with self.lock:  # the visitor may have left meanwhile
                    lease.ready = self.lease is lease and not lease.released
        except SandboxError as exc:
            lease.failed = str(exc)

    def _disable(self, reason: str, lease: Lease) -> None:
        """Isolation can no longer be trusted: stop using the VM until a restart."""
        with self.lock:
            self.disabled = lease.failed = reason
        self.store.add_decision(lease.sid, "isolation", "", False, None, reason)
        print(f"[sandbox] disabled: {reason}")

    def release(self, lease: Lease | None) -> None:
        if lease is None:
            return
        with self.lock:
            lease.ready, lease.released = False, True

        def clean() -> None:
            try:
                with self.vm:
                    if lease.runs:
                        self.backend.reset()
            except SandboxError:
                pass  # the next lease resets again before use
            finally:
                with self.lock:
                    if self.lease is lease:
                        self.lease = None

        threading.Thread(target=clean, daemon=True).start()

    # --- decisions
    def precheck(self, request, visitor) -> Verdict | None:
        """Before the model is asked: may this command be offered for delegation at all?"""
        verdict = self.policy.judge(request.argv, request.simple)
        lease = visitor.sandbox
        if verdict.allowed and not lease.ready:
            verdict = Verdict(False, lease.failed or "sandbox not ready", verdict.rule)
        self.store.add_decision(
            visitor.sid, "eligibility", request.line, verdict.allowed, verdict.rule, verdict.reason
        )
        return verdict if verdict.allowed else None

    def _rate(self, visitor) -> str:
        now, s = time.time(), self.settings
        if visitor.sandbox.runs >= s.sandbox_per_session:
            return "limit per session"
        mine = self.recent_ip.setdefault(ip_unit(visitor.ip), deque())
        for q in (self.recent, mine):
            while q and now - q[0] > 3600:
                q.popleft()
        if len(mine) >= s.sandbox_per_ip_hour:
            return "limit per IP per hour"
        if len(self.recent) >= s.sandbox_per_hour:
            return "global limit per hour"
        mine.append(now)
        self.recent.append(now)
        if len(self.recent_ip) > 5000:
            self.recent_ip = {k: v for k, v in self.recent_ip.items() if v}
        return ""

    def run(self, offered: Verdict, request, visitor) -> tuple[str, int] | None:
        """The model asked. Judge again from scratch, apply the limits, then run."""
        lease = visitor.sandbox
        verdict = self.policy.judge(request.argv, request.simple)
        if verdict.allowed and verdict.argv != offered.argv:
            verdict = Verdict(False, "command changed since the first check", verdict.rule)
        if verdict.allowed:
            with self.lock:
                usable = lease.ready and self.lease is lease
                problem = self.disabled or ("" if usable else "sandbox not ready")
                problem = problem or self._rate(visitor)
                if not problem:
                    lease.runs += 1
            if problem:
                verdict = Verdict(False, problem, verdict.rule)
        log = self.store.add_decision
        if not verdict.allowed:
            log(visitor.sid, "proposal", request.line, False, verdict.rule, verdict.reason)
            return None
        s = self.settings
        try:
            with self.vm:
                done = self.backend.execute(verdict.argv, s.sandbox_timeout, s.sandbox_max_output)
        except SandboxError as exc:
            log(visitor.sid, "execution", request.line, False, verdict.rule, f"failed: {exc}")
            return None
        reason = "executed, output cut" if done.truncated else "executed"
        size = len(done.output.encode("utf-8", "replace"))
        log(visitor.sid, "execution", request.line, True, verdict.rule, reason, done.status, done.duration_ms, size)  # fmt: skip
        return done.output, done.status
