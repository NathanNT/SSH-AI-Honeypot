"""What a worker may still ask of Linux once it is ready: read its input, write its output, use memory.

A list of what is allowed, not of what is dangerous: everything else is refused by the kernel, including
what will exist one day. The filter cannot be taken off, and holds whatever runs in the process.
No library: a few numbers from the kernel headers, checked by the tests against those headers.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import struct

NO_NEW_PRIVS, DUMPABLE = 38, 4  # prctl
SET_FILTER, ALL_THREADS = 1, 1  # seccomp
ALLOW, REFUSE, KILL = 0x7FFF0000, 0x00050000 | errno.EPERM, 0x80000000
X32 = 0x40000000  # the third set of calls of x86-64, that nothing here uses
EXECUTABLE = 0x4  # PROT_EXEC
ANYTHING = None

# Name -> number, by architecture. The same names in both.
CALLS = {
    "x86_64": {
        "read": 0, "write": 1, "mmap": 9, "mprotect": 10, "munmap": 11, "brk": 12, "rt_sigaction": 13, "rt_sigprocmask": 14,
        "rt_sigreturn": 15, "sched_yield": 24, "mremap": 25, "madvise": 28, "nanosleep": 35, "getpid": 39, "exit": 60, "gettimeofday": 96,
        "getrusage": 98, "sigaltstack": 131, "gettid": 186, "futex": 202, "restart_syscall": 219, "clock_gettime": 228,
        "clock_getres": 229, "clock_nanosleep": 230, "exit_group": 231, "prlimit64": 302, "getrandom": 318,
    },
    "aarch64": {
        "read": 63, "write": 64, "mmap": 222, "mprotect": 226, "munmap": 215, "brk": 214, "rt_sigaction": 134, "rt_sigprocmask": 135,
        "rt_sigreturn": 139, "sched_yield": 124, "mremap": 216, "madvise": 233, "nanosleep": 101, "getpid": 172, "exit": 93, "gettimeofday": 169,
        "getrusage": 165, "sigaltstack": 132, "gettid": 178, "futex": 98, "restart_syscall": 128, "clock_gettime": 113,
        "clock_getres": 114, "clock_nanosleep": 115, "exit_group": 94, "prlimit64": 261, "getrandom": 278,
    },
}  # fmt: skip
AUDIT = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
SECCOMP = {"x86_64": 317, "aarch64": 277}
LANDLOCK = (444, 445, 446)  # create, add a rule, restrict: the same everywhere

# Conditions on the arguments: (which one, test, value). All of them must hold.
WHEN = {
    "read": [(0, "is", 0)],  # its input, and nothing else that would be open
    "write": [(0, "in", (1, 2))],
    "mmap": [
        (2, "without", EXECUTABLE),
        (4, "is", 0xFFFFFFFF),
    ],  # memory, never a file nor a program
    "mprotect": [(2, "without", EXECUTABLE)],
    "prlimit64": [(0, "is", 0)],  # its own limits, which it can only lower
}

# The small language of the filter (linux/filter.h, linux/bpf_common.h).
LOAD, JUMP_EQUAL, JUMP_ABOVE, JUMP_BITS, RETURN = 0x20, 0x15, 0x35, 0x45, 0x06


def step(code: int, value: int, yes: int = 0, no: int = 0) -> bytes:
    return struct.pack("=HBBI", code, yes, no, value)


def argument(number: int, high: bool = False) -> int:
    """Where an argument is in what the kernel shows to the filter, on these little-endian machines."""
    return 16 + 8 * number + (4 if high else 0)


def allowed(conditions) -> list[bytes]:
    """The steps that end with ALLOW when every condition holds, and with REFUSE otherwise."""
    out: list[bytes] = []
    for which, test, value in conditions:
        out.append(step(LOAD, argument(which)))
        if test == "is":
            out += [step(JUMP_EQUAL, value, 1, 0), step(RETURN, REFUSE)]
        elif test == "in":
            for n, one in enumerate(value):
                out.append(step(JUMP_EQUAL, one, len(value) - n, 0))
            out.append(step(RETURN, REFUSE))
        else:
            out += [step(JUMP_BITS, value, 0, 1), step(RETURN, REFUSE)]
    return [*out, step(RETURN, ALLOW)]


def program(machine: str) -> bytes:
    """The whole filter for one architecture."""
    out = [step(LOAD, 4), step(JUMP_EQUAL, AUDIT[machine], 1, 0), step(RETURN, KILL), step(LOAD, 0)]
    if machine == "x86_64":
        out += [step(JUMP_ABOVE, X32, 0, 1), step(RETURN, REFUSE)]
    for name, number in CALLS[machine].items():
        body = allowed(WHEN.get(name, ()))
        out += [step(JUMP_EQUAL, number, 0, len(body)), *body]
    return b"".join([*out, step(RETURN, REFUSE)])


def libc():
    return ctypes.CDLL(None, use_errno=True)


def give_up_privileges() -> None:
    """Nothing that is started from here can gain rights, and nobody else reads this memory."""
    c = libc()
    if c.prctl(NO_NEW_PRIVS, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "no_new_privs refused")
    if c.prctl(DUMPABLE, 0, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "this process stays readable by others")


def no_files() -> bool:
    """Landlock: no file, no port, by name. A second lock on the same door, on kernels that have it."""
    c = libc()
    version = c.syscall(LANDLOCK[0], None, ctypes.c_size_t(0), 1)
    if version < 1:
        return False
    files = (1 << {1: 13, 2: 14, 3: 15, 4: 15}.get(version, 16)) - 1
    fields = [files] + ([3] if version >= 4 else []) + ([3] if version >= 6 else [])
    rules = struct.pack(f"={len(fields)}Q", *fields)
    handle = c.syscall(LANDLOCK[0], rules, ctypes.c_size_t(len(rules)), 0)
    if handle < 0:
        return False
    done = c.syscall(LANDLOCK[2], handle, 0) == 0
    os.close(handle)
    return done


def install() -> None:
    """From now on, only CALLS. OSError when the kernel does not take the filter."""
    machine = platform.machine()
    if machine not in CALLS or struct.calcsize("P") != 8:
        raise OSError(errno.ENOSYS, f"no system call filter for {machine}")
    code = program(machine)
    lines = ctypes.create_string_buffer(code, len(code))
    header = struct.pack("@HP", len(code) // 8, ctypes.addressof(lines))
    done = libc().syscall(SECCOMP[machine], SET_FILTER, ALL_THREADS, header)
    if done:
        raise OSError(ctypes.get_errno(), "system call filter refused")
