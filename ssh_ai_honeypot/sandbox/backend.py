"""The sandbox contract, a fake for tests and demos, and the logic shared by real VMs."""

from __future__ import annotations

import base64
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


class SandboxError(Exception):
    """The sandbox is unusable. The caller must fall back, never run elsewhere."""


@dataclass
class ExecResult:
    output: str
    status: int
    duration_ms: float
    truncated: bool = False


@dataclass
class IsolationReport:
    checks: list[tuple[str, bool, str]] = field(default_factory=list)  # name, passed, detail

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append((name, bool(passed), detail))

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(passed for _, passed, _ in self.checks)

    def failures(self) -> str:
        return "; ".join(f"{n} ({d})" if d else n for n, passed, d in self.checks if not passed)


class Backend(ABC):
    name = "abstract"

    @abstractmethod
    def reset(self) -> None:
        """Return the VM to its clean snapshot, running, with the guest agent answering."""

    @abstractmethod
    def execute(self, argv: tuple[str, ...], timeout: float, max_output: int) -> ExecResult:
        """Run an argument vector (no shell) as an unprivileged user inside the VM."""

    @abstractmethod
    def check_isolation(self, full: bool = True) -> IsolationReport:
        """Prove that the VM has no way out. `full` adds the active probes."""


class FakeBackend(Backend):
    """Runs nothing. Scripted answers for the tests and the demo."""

    name = "fake"

    def __init__(self, answers: dict | None = None, isolated: bool = True, delay: float = 0.0):
        self.answers, self.isolated, self.delay = answers or {}, isolated, delay
        self.resets = 0
        self.executed: list[tuple[str, ...]] = []

    def reset(self) -> None:
        self.resets += 1

    def execute(self, argv, timeout, max_output) -> ExecResult:
        self.executed.append(argv)
        if self.delay > timeout:
            raise SandboxError("timeout")
        text, status = self.answers.get(argv[0].rsplit("/", 1)[-1], ("ok (fake sandbox)\n", 0))
        return ExecResult(text[:max_output], status, 1.0, len(text) > max_output)

    def check_isolation(self, full: bool = True) -> IsolationReport:
        report = IsolationReport()
        report.add("fake backend, nothing is executed", self.isolated)
        return report


# Run inside the guest by the start-up check. Constant text: nothing from a visitor enters it.
# Each probe must print an explicit result; silence or an error counts as a failure.
PROBE = r"""
for t in timeout bash getent tail wc grep; do command -v $t >/dev/null 2>&1 || { echo "missing=$t"; exit 3; }; done
# Positive control: a closed local port must answer "refused". Otherwise the probes prove nothing.
case "$(timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>&1)" in *refused*) echo "control=ok";; esac
n=0; for i in /sys/class/net/*; do [ "${i##*/}" = lo ] || n=$((n+1)); done; echo "interfaces=$n"
echo "routes4=$(tail -n +2 /proc/net/route | wc -l)"
if [ -e /proc/net/ipv6_route ]; then echo "routes6=$(grep -vc ' lo$' /proc/net/ipv6_route)"; else echo "routes6=0"; fi
if [ "$1" = full ]; then
  for t in 1.1.1.1/443 8.8.8.8/53 10.0.0.1/80 172.16.0.1/80 192.168.0.1/80 192.168.1.1/80 169.254.169.254/80; do
    if timeout 2 bash -c "exec 3<>/dev/tcp/$t" 2>/dev/null; then echo "tcp:$t=open"; else echo "tcp:$t=blocked"; fi
  done
  if timeout 3 getent ahostsv4 example.com >/dev/null 2>&1; then echo "dns=open"; else echo "dns=blocked"; fi
fi
echo "end=1"
"""
PROBE_TARGETS = 7


class GuestAgentBackend(Backend):
    """Common part of the real backends: everything goes through the QEMU guest agent.

    The agent uses a virtio serial channel, so the VM needs no network card at all. That is the
    isolation model: there is no interface to filter, rather than rules that must be right.
    """

    guest_user = "sandbox"

    # --- provided by Proxmox and libvirt
    @abstractmethod
    def _revert(self) -> None: ...

    @abstractmethod
    def _agent_start(self, argv: list[str]) -> int:
        """guest-exec with captured output; returns the pid in the guest."""

    @abstractmethod
    def _agent_poll(self, pid: int) -> dict:
        """guest-exec-status normalised to {exited, exitcode, out, err} (bytes)."""

    @abstractmethod
    def _config_checks(self, report: IsolationReport) -> None:
        """Checks on the hypervisor side: no network card, no passthrough, no shared folder."""

    # --- shared logic
    def reset(self) -> None:
        self._revert()
        limit = time.monotonic() + 60
        while time.monotonic() < limit:
            try:
                if self._run(["/bin/true"], 5)[1] == 0:
                    return
            except SandboxError:
                time.sleep(0.5)
        raise SandboxError("guest agent not answering after the reset")

    def _run(self, argv: list[str], timeout: float) -> tuple[bytes, int]:
        limit = time.monotonic() + timeout
        pid = self._agent_start(argv)
        while time.monotonic() < limit:
            state = self._agent_poll(pid)
            if state["exited"]:
                return state["out"] + state["err"], int(state["exitcode"])
            time.sleep(0.05)
        raise SandboxError("timeout")

    def execute(self, argv, timeout, max_output) -> ExecResult:
        start = time.monotonic()
        # `runuser` drops privileges, `timeout -s KILL` and `prlimit` bound the process in the
        # guest too, and `env -i` gives it an empty environment. Arguments stay a list throughout.
        wrapped = [
            "/usr/sbin/runuser", "-u", self.guest_user, "--",
            "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "TERM=dumb",
            "/usr/bin/prlimit", "--nproc=32", "--fsize=0", "--cpu=5", "--as=536870912",
            "/usr/bin/timeout", "-s", "KILL", str(max(1, int(timeout))), *argv,
        ]  # fmt: skip
        data, status = self._run(wrapped, timeout + 1)
        text = data[:max_output].decode("utf-8", "replace")
        took = (time.monotonic() - start) * 1000
        return ExecResult(text, status, took, len(data) > max_output)

    def check_isolation(self, full: bool = True) -> IsolationReport:
        report = IsolationReport()
        try:
            self._config_checks(report)
            mode = "full" if full else "quick"
            data, status = self._run(["/bin/bash", "-c", PROBE, "probe", mode], 40 if full else 8)
        except SandboxError as exc:
            report.add("isolation probe", False, str(exc))
            return report
        found = dict(
            line.split("=", 1)
            for line in data.decode("utf-8", "replace").splitlines()
            if "=" in line
        )
        report.add("probe completed", status == 0 and found.get("end") == "1")
        report.add("probe works (positive control)", found.get("control") == "ok")
        report.add("no network interface in the guest", found.get("interfaces") == "0")
        report.add("no IPv4 route in the guest", found.get("routes4") == "0")
        report.add("no IPv6 route in the guest", found.get("routes6") == "0")
        if full:
            probes = {k: v for k, v in found.items() if k.startswith("tcp:")}
            blocked = [v == "blocked" for v in probes.values()]
            report.add("no TCP connection leaves the guest", len(blocked) == PROBE_TARGETS and all(blocked))  # fmt: skip
            report.add("no name resolution in the guest", found.get("dns") == "blocked")
        return report


def agent_bytes(value, encoded: bool) -> bytes:
    if not value:
        return b""
    return base64.b64decode(value) if encoded else str(value).encode("utf-8", "replace")
