"""A honeypot in a process of its own, watched from outside: memory, time, and what a second visitor feels.

Used by the tests of the workers. The watchdog kills everything past a modest limit, so that a defect
cannot disturb the computer.
"""

from __future__ import annotations

import ctypes
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import paramiko
import pytest

ROOT = Path(__file__).parent.parent
MB = 1024 * 1024
SERVE = """
import sys, threading
from ssh_ai_honeypot.config import Settings
from ssh_ai_honeypot.server import HoneypotServer
folder = sys.argv[1]
server = HoneypotServer(Settings(port=0, db_path=folder + "/h.db", hostkey_dir=folder + "/keys", quarantine_dir=folder + "/quarantine", max_sleep=float(sys.argv[2]), ai_models=sys.argv[3],
    rate_max_commands=100000, max_connections_per_ip=40, access_after_attempts=1))
server.auth_delay = 0
import os
print(server.bind(), os.getpid(), flush=True)
sys.setswitchinterval(0.001)
threading.Thread(target=lambda: (sys.stdin.read(), server.stop()), daemon=True).start()
server.serve_forever()
"""

if os.name == "nt":
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    class Entry(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD), ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD), ("parent", wintypes.DWORD), ("pri", wintypes.LONG), ("flags", wintypes.DWORD), ("name", ctypes.c_wchar * 260)]  # fmt: skip

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD), *((n, ctypes.c_size_t) for n in ("peak_ws", "ws", "a", "b", "c", "d", "pagefile", "peak_pagefile", "private"))]  # fmt: skip

    kernel.OpenProcess.restype = kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]  # fmt: skip
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]

    def parents() -> dict[int, int]:
        snap, found = kernel.CreateToolhelp32Snapshot(2, 0), {}
        entry = Entry(size=ctypes.sizeof(Entry))
        more = kernel.Process32FirstW(snap, ctypes.byref(entry))
        while more:
            found[entry.pid] = entry.parent
            more = kernel.Process32NextW(snap, ctypes.byref(entry))
        kernel.CloseHandle(snap)
        return found

    def memory(pid: int) -> int:
        """Private bytes."""
        handle = kernel.OpenProcess(0x1000 | 0x10, False, pid)
        if not handle:
            return 0
        info = Counters(cb=ctypes.sizeof(Counters))
        psapi.GetProcessMemoryInfo(handle, ctypes.byref(info), ctypes.sizeof(info))
        kernel.CloseHandle(handle)
        return info.private

else:

    def parents() -> dict[int, int]:
        found = {}
        for name in os.listdir("/proc"):
            if name.isdigit():
                try:
                    text = Path(f"/proc/{name}/stat").read_text()
                except OSError:
                    continue
                found[int(name)] = int(text.rsplit(")", 1)[1].split()[1])
        return found

    def memory(pid: int) -> int:
        """Anonymous memory: what the process costs beyond the shared libraries."""
        try:
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith("RssAnon"):
                    return int(line.split()[1]) * 1024
        except OSError:
            pass
        return 0


def tree(pid: int) -> list[int]:
    table, out = parents(), [pid]
    for one in out:
        out += [p for p, parent in table.items() if parent == one and p not in out]
    return out


class Watched:
    """A server process, killed past `limit` bytes above its start or after `seconds`."""

    def __init__(
        self,
        folder,
        limit: int = 700 * MB,
        seconds: float = 120,
        max_sleep: float = 0.2,
        models: str = "",
    ):
        env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), *filter(None, [os.environ.get("PYTHONPATH")])])}  # fmt: skip
        self.process = subprocess.Popen([sys.executable, "-c", SERVE, str(folder), str(max_sleep), models], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)  # fmt: skip
        self.port, self.server = map(int, self.process.stdout.readline().split())
        self.said: list[str] = []
        threading.Thread(target=lambda: self.said.extend(self.process.stdout), daemon=True).start()
        self.judged = False  # whether the test has dealt with `killed` itself
        self.limit, self.end, self.killed = limit, time.time() + seconds, ""
        self.done = threading.Event()
        self.settle()
        self.thread = threading.Thread(target=self.watch, daemon=True)
        self.thread.start()

    def usage(self) -> dict[int, int]:
        return {pid: memory(pid) for pid in tree(self.process.pid)}

    def settle(self) -> None:
        self.rest = self.peak = sum(self.usage().values())
        self.each: dict[int, int] = {}

    def watch(self) -> None:
        while not self.done.wait(0.01):
            now = self.usage()
            total = sum(now.values())
            self.peak = max(self.peak, total)
            for pid, size in now.items():
                self.each[pid] = max(size, self.each.get(pid, 0))
            if total > self.limit or time.time() > self.end:
                self.killed = f"{total // MB} MB" if total > self.limit else "time"
                self.kill()
                return

    def kill(self) -> None:
        for pid in reversed(tree(self.process.pid)):
            try:
                os.kill(pid, signal.SIGTERM if os.name == "nt" else signal.SIGKILL)
            except OSError:
                pass

    def visitor(self, user: str = "root", source: str = "") -> paramiko.SSHClient:
        """`source`: another address of this machine, such as 127.0.0.9, hence another visitor."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        sock = socket.create_connection(("127.0.0.1", self.port), 30, (source or "127.0.0.1", 0))
        client.connect("127.0.0.1", self.port, user, "hunter2", look_for_keys=False, allow_agent=False, sock=sock, timeout=20, banner_timeout=30, auth_timeout=30)  # fmt: skip
        return client

    def close(self) -> None:
        try:
            self.process.stdin.close()
            self.process.wait(15)
        except (OSError, subprocess.TimeoutExpired):
            pass
        self.done.set()
        self.kill()
        self.process.wait(10)
        limit = time.time() + 5
        while time.time() < limit and self.server in parents().values():
            time.sleep(0.05)
        # By their parent: Windows gives the numbers of dead processes to new ones.
        self.left = [p for p, parent in parents().items() if parent == self.server]


def run(client, command: str, timeout: float = 60) -> tuple[int, bytes, bytes]:
    channel = client.get_transport().open_session(timeout=timeout)
    channel.settimeout(timeout)
    channel.exec_command(command)
    channel.shutdown_write()
    out, err = bytearray(), bytearray()
    while piece := channel.recv(65536):
        out += piece
    while piece := channel.recv_stderr(65536):
        err += piece
    return channel.recv_exit_status(), bytes(out), bytes(err)


def processor() -> tuple[int, int]:
    """Time that this computer has spent since it started: working, and in all."""
    if os.name == "nt":
        idle, system, user = (ctypes.c_uint64() for _ in range(3))
        kernel.GetSystemTimes(ctypes.byref(idle), ctypes.byref(system), ctypes.byref(user))
        whole = system.value + user.value  # the idle time is counted in `system`
        return whole - idle.value, whole
    cells = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
    return sum(cells) - cells[3] - cells[4], sum(cells)


def occupied(seconds: float = 1.0) -> float:
    """The part of the computer that other programs take, from 0 to 1. To ask while ours do nothing."""
    before = processor()
    time.sleep(seconds)
    after = processor()
    return (after[0] - before[0]) / max(1, after[1] - before[1])


def fairly(measure, tries: int = 3) -> None:
    """Judge a time or a size measured by `measure`, which returns "" or what is wrong.

    On a computer that is free, once is enough: it fails at once. When other programs take a good part of
    it, the measure says nothing of ours: it is made again, and in the end skipped, never passed.
    """
    for _ in range(tries):
        load, wrong = occupied(), measure()
        if not wrong:
            return
        load = max(load, occupied())
        assert load > 0.25, wrong
    pytest.skip(
        f"{wrong}, while other programs took {load:.0%} of this computer: nothing is proven"
    )


class Second:
    """Another visitor who types a small command over and over. What matters is the longest wait."""

    def __init__(
        self, server: Watched, line: str = "id; ls /etc | wc -l", source: str = "127.0.0.200"
    ):
        self.client, self.line = server.visitor(source=source), line
        self.channel = self.client.invoke_shell()
        self.channel.settimeout(90)
        self.took: list[float] = []
        self.wrong: list = []
        self.stop = threading.Event()
        self.read()
        self.expected = self.once()
        self.thread = threading.Thread(target=self.type, daemon=True)
        self.thread.start()

    def read(self) -> bytes:
        text = b""
        while not text.endswith((b"# ", b"$ ")):
            piece = self.channel.recv(65536)
            if not piece:
                raise EOFError(text[-200:])
            text += piece
        return text

    def once(self) -> bytes:
        self.channel.sendall(self.line + "\r")
        return self.read()

    def type(self) -> None:
        try:
            while not self.stop.wait(0.03):
                began = time.perf_counter()
                got = self.once()
                self.took.append(time.perf_counter() - began)
                if got != self.expected:
                    self.wrong.append(got)
        except Exception as exc:
            self.wrong.append(exc)

    def close(self) -> None:
        self.stop.set()
        self.thread.join(95)
        self.client.close()
