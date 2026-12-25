"""The deterministic gate in front of the sandbox.

Default deny. A command is a list of already parsed arguments, matched against a short table of
read-only programs with their allowed options and operand shapes. No string is ever handed to a
shell. The model has no say here: it can only ask, with a marker that carries no command.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

MAX_ARGS = 8
MAX_ARG_LENGTH = 128
SAFE_ARG = re.compile(r"[A-Za-z0-9_./:@%+=,-]+")


@dataclass(frozen=True)
class Rule:
    path: str
    flags: frozenset[str] = frozenset()  # exact options, none of which takes a value
    operand: Callable[[str], bool] | None = None
    max_operands: int = 0
    min_operands: int = 0
    verbs: frozenset[str] = frozenset()  # first operand must be one of these


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reason: str
    rule: str | None = None
    argv: tuple[str, ...] = ()


def shape(pattern: str) -> Callable[[str], bool]:
    regex = re.compile(pattern)
    return lambda text: regex.fullmatch(text) is not None


def words(text: str) -> frozenset[str]:
    return frozenset(text.split())


READABLE = words(
    "/etc/os-release /etc/debian_version /etc/issue /etc/fstab /etc/shells /etc/protocols "
    "/etc/services /proc/cpuinfo /proc/meminfo /proc/version /proc/filesystems /proc/modules "
    "/proc/partitions /proc/interrupts /proc/devices /proc/cmdline"
)
PACKAGE = shape(r"[a-z0-9][a-z0-9.+-]{0,60}")
UNIT = shape(r"[A-Za-z0-9][A-Za-z0-9_-]{0,60}(?:\.(?:service|socket|timer|target))?")

RULES: dict[str, Rule] = {
    "cat": Rule("/usr/bin/cat", words("-n"), READABLE.__contains__, 2, 1),
    "dpkg": Rule("/usr/bin/dpkg", words("-l -s -L --list --status --listfiles --print-architecture"), PACKAGE, 2),
    "findmnt": Rule("/usr/bin/findmnt", words("-l -a --list --all")),
    "gcc": Rule("/usr/bin/gcc", words("--version -dumpversion -dumpmachine")),
    "getconf": Rule("/usr/bin/getconf", words("-a"), shape(r"[A-Z][A-Z0-9_]{1,40}"), 1),
    "ldd": Rule("/usr/bin/ldd", words("--version")),
    "locale": Rule("/usr/bin/locale", words("-a")),
    "lsblk": Rule("/usr/bin/lsblk", words("-f -a -p -l --fs --all")),
    "lscpu": Rule("/usr/bin/lscpu", words("-e -p -J --extended")),
    "lsmem": Rule("/usr/bin/lsmem", words("-a -b --all")),
    "lsmod": Rule("/usr/sbin/lsmod"),
    "lspci": Rule("/usr/bin/lspci", words("-v -k -n -nn -t")),
    "perl": Rule("/usr/bin/perl", words("-v --version")),
    "python3": Rule("/usr/bin/python3", words("-V --version")),
    "systemctl": Rule(
        "/usr/bin/systemctl", words("--no-pager --all --failed -a"), UNIT, 2, 1,
        words("status is-active is-enabled list-units list-timers list-sockets"),
    ),
    "uname": Rule("/usr/bin/uname", words("-a -s -n -r -v -m -o -p -i --all")),
}  # fmt: skip
ALWAYS = {"systemctl": ("--no-pager",)}


@dataclass
class Policy:
    rules: dict[str, Rule] = field(default_factory=lambda: dict(RULES))

    def judge(self, argv: list[str], simple: bool) -> Verdict:
        """`simple` is computed by our parser: a lone command, no pipe, redirection or expansion."""
        if not argv or not simple:
            return Verdict(False, "not a single plain command")
        if len(argv) > MAX_ARGS:
            return Verdict(False, "too many arguments")
        for arg in argv:
            if not isinstance(arg, str) or not arg or len(arg) > MAX_ARG_LENGTH:
                return Verdict(False, "argument size")
            if not SAFE_ARG.fullmatch(arg) or ".." in arg:
                return Verdict(False, "forbidden character in an argument")
        name = argv[0]
        rule = self.rules.get(name)
        if rule is None:  # a path such as ./uname or /tmp/uname is not in the table either
            return Verdict(False, "program not in the allowlist")
        flags = [a for a in argv[1:] if a.startswith("-")]
        operands = [a for a in argv[1:] if not a.startswith("-")]
        for flag in flags:
            if flag not in rule.flags:
                return Verdict(False, "option not allowed", name)
        if not rule.min_operands <= len(operands) <= rule.max_operands:
            return Verdict(False, "number of operands", name)
        checked = operands
        if rule.verbs:
            if operands[0] not in rule.verbs:
                return Verdict(False, "action not allowed", name)
            checked = operands[1:]
        if any(rule.operand is None or not rule.operand(o) for o in checked):
            return Verdict(False, "operand not allowed", name)
        extra = tuple(f for f in ALWAYS.get(name, ()) if f not in flags)
        return Verdict(True, "allowed", name, (rule.path, *extra, *flags, *operands))
