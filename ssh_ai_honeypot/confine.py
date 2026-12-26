"""Limits of a worker that the system enforces, whatever the worker does.

Linux: the worker gives up its own rights at birth, before it reads anything (`enter`), and cannot take
them back: limits, then a filter that refuses every system call but a few (seccomp.py). The server checks
in /proc that the filter is there, for each worker, and does without those where it is not.
Windows: the server puts the worker in a job object (`Cage`), which does not keep it from files and
sockets: for a trial on this computer only. In both cases the server also looks at the time and the memory
of each worker from outside.
"""

from __future__ import annotations

import os
import sys

from .config import ConfigError

MB = 1024 * 1024
LOOPBACK = ("127.0.0.1", "::1", "localhost")
LIFETIME = 120  # seconds of processor for a whole worker; the server retires it long before


def status_of(pid: int | str) -> dict[str, str]:
    """/proc/<pid>/status, as the kernel writes it."""
    with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace") as f:
        return {k: v.strip() for k, _, v in (line.partition(":") for line in f)}


def unfiltered(worker: dict[str, str], server: dict[str, str]) -> str:
    """What is missing from a worker, or "". Compared with the server, which started it.

    A container puts a filter of its own on everything: `Seccomp: 2` alone proves nothing there. The
    worker must have one more than the server.
    """
    if worker.get("NoNewPrivs") != "1":
        return "it could gain rights"
    if worker.get("Seccomp") != "2":
        return "no system call filter"
    try:
        more = int(worker["Seccomp_filters"]) > int(server["Seccomp_filters"])
    except (KeyError, ValueError):  # Linux before 5.9 does not count them
        if server.get("Seccomp") == "0":
            return ""
        return "its filter cannot be told from the one of this place: Linux 5.9 or later is needed"
    return "" if more else "no system call filter of its own"


def harden(allow_root: bool = True) -> list[str]:
    """For our own long-lived processes. Returns what is worth telling to the operator."""
    if sys.platform != "linux":
        return ["this system does not keep a worker from files and sockets: for a trial on this computer only"]  # fmt: skip
    if os.geteuid() == 0 and not allow_root:
        raise ConfigError("refusing to run as root: use another account, or set HONEY_ALLOW_ROOT=1 if you must")  # fmt: skip
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # a crash writes no memory on the disk
    seccomp.give_up_privileges()
    return ["running as root"] if os.geteuid() == 0 else []


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    PROCESS_TIME, ACTIVE_PROCESS, PROCESS_MEMORY = 0x2, 0x8, 0x100
    DIE_ON_ERROR, KILL_ON_CLOSE = 0x400, 0x2000

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("Basic", BasicLimits),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class MemoryCounters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
            (name, ctypes.c_size_t)
            for name in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage", "PrivateUsage")
        ]  # fmt: skip

    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]  # fmt: skip
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE, *[ctypes.POINTER(ctypes.c_uint64)] * 4]
    kernel32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]

    class Cage:
        """A job object that holds one process: no child, a ceiling of memory and of time."""

        def __init__(self, process, memory: int):
            self.handle = int(process._handle)
            self.job = kernel32.CreateJobObjectW(None, None)
            self.limits = ExtendedLimits()
            self.limits.Basic.LimitFlags = PROCESS_TIME | ACTIVE_PROCESS | PROCESS_MEMORY | DIE_ON_ERROR | KILL_ON_CLOSE  # fmt: skip
            self.limits.Basic.ActiveProcessLimit = 1
            self.limits.ProcessMemoryLimit = memory
            if not self.job or not self.allow(LIFETIME) or not kernel32.AssignProcessToJobObject(self.job, self.handle):  # fmt: skip
                code = ctypes.get_last_error()
                self.close()
                raise OSError(f"job object refused by Windows (error {code})")

        def allow(self, seconds: float) -> bool:
            """New ceiling of processor time, counted since the birth of the process."""
            self.limits.Basic.PerProcessUserTimeLimit = int(seconds * 1e7)
            size = ctypes.sizeof(self.limits)
            return bool(kernel32.SetInformationJobObject(self.job, 9, ctypes.byref(self.limits), size))  # fmt: skip

        def proven(self) -> str:
            """What is missing from the confinement. Windows has no filter, and says so when it starts."""
            return ""

        def cpu(self) -> float:
            born, died, system, user = (ctypes.c_uint64() for _ in range(4))
            if not kernel32.GetProcessTimes(self.handle, born, died, system, user):
                return 0.0
            return (system.value + user.value) / 1e7

        def memory(self) -> int:
            info = MemoryCounters(cb=ctypes.sizeof(MemoryCounters))
            kernel32.K32GetProcessMemoryInfo(self.handle, ctypes.byref(info), info.cb)
            return info.PrivateUsage

        def close(self) -> None:
            job, self.job = self.job, None
            if job:
                kernel32.CloseHandle(job)  # the last handle: the process dies with it

    def enter(memory: int) -> list[str]:
        """The limits come from outside, see Cage. Only the priority is lowered here, once started."""
        kernel32.SetPriorityClass(wintypes.HANDLE(-1), 0x4000)
        return ["memory", "cpu", "children"]

    def allow(seconds: float) -> None:
        pass

else:
    import resource

    from . import seccomp

    TICKS = os.sysconf("SC_CLK_TCK")
    PAGE = os.sysconf("SC_PAGE_SIZE")

    class Cage:
        """The view from outside. The limits themselves were set by the worker, in `enter`."""

        def __init__(self, process, memory: int):
            self.pid = process.pid

        def allow(self, seconds: float) -> bool:
            return True

        def proven(self) -> str:
            """What is missing from the confinement, as the kernel tells it: nobody is believed."""
            if sys.platform != "linux":
                return ""  # as on Windows
            try:
                return unfiltered(status_of(self.pid), status_of("self"))
            except (OSError, ValueError) as exc:
                return f"its state cannot be read ({type(exc).__name__})"

        def cpu(self) -> float:
            try:
                with open(f"/proc/{self.pid}/stat") as f:
                    fields = f.read().rsplit(")", 1)[1].split()
                return (int(fields[11]) + int(fields[12])) / TICKS
            except (OSError, IndexError):  # gone, or a system without /proc
                return 0.0

        def memory(self) -> int:
            try:
                with open(f"/proc/{self.pid}/statm") as f:
                    _size, resident, shared, *_ = map(int, f.read().split())
                return (resident - shared) * PAGE
            except (OSError, ValueError):
                return 0

        def close(self) -> None:
            pass

    def enter(memory: int) -> list[str]:
        """Give up what a worker does not need, for good. Returns what the system accepted.

        On Linux, raises when the filter cannot be put on: there is no worker without it.
        """
        os.nice(10)  # the network and the other visitors go first
        try:  # the kernel, when short of memory, starts with the workers
            with open("/proc/self/oom_score_adj", "w") as f:
                f.write("1000")
        except OSError:
            pass
        done = []
        os.environ.clear()
        if sys.platform == "linux":
            os.closerange(3, 4096)
            seccomp.give_up_privileges()
            if seccomp.no_files():  # needs one more descriptor: before the limit below
                done.append("landlock")
        wanted = {
            "memory": (resource.RLIMIT_AS, memory),
            "cpu": (resource.RLIMIT_CPU, LIFETIME),
            "children": (getattr(resource, "RLIMIT_NPROC", None), 0),
            "file size": (resource.RLIMIT_FSIZE, 0),
            "core": (resource.RLIMIT_CORE, 0),
            "files and sockets": (resource.RLIMIT_NOFILE, 3),  # those already open, no other
        }
        for name, (what, value) in wanted.items():
            try:
                resource.setrlimit(what, (value, value))
                done.append(name)
            except (OSError, ValueError, TypeError):
                pass
        if sys.platform == "linux":
            seccomp.install()
            done.append("system calls")
        return done

    def allow(seconds: float) -> None:
        """Seconds of processor from now on, called by the worker before each line."""
        used = resource.getrusage(resource.RUSAGE_SELF)
        ceiling = int(used.ru_utime + used.ru_stime + seconds) + 1
        resource.setrlimit(resource.RLIMIT_CPU, (min(ceiling, LIFETIME), LIFETIME))
