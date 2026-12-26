"""Local answers for the commands attackers use most.

Each function gets (shell, argv, io) and returns an exit status, or DELEGATE when the
options are outside what it can reproduce faithfully.
"""

from __future__ import annotations

import base64
import getopt
import hashlib
import re
import stat as stat_mod
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import re2

from ..meter import LimitReached, work
from ..persona import (
    BIN_NAMES,
    CPU_COUNT,
    CPU_MODEL,
    PROCESSES,
    SBIN_NAMES,
    stable_int,
)
from ..vfs import MAX_OVERLAY_NODES, VfsError
from . import globs
from .blobs import FILL_TEXT, PIECE, ZEROS_TEXT, Blob
from .interp import DELEGATE, IO, MAX_BINARY, ExitShell, LoopControl, ReturnControl
from .parser import byte_char

COMMANDS: dict = {}
BUILTINS: dict = {}


def is_number(text: str) -> bool:
    """Plain digits, of a reasonable length: `str.isdigit` also accepts characters like ²."""
    return text.isascii() and text.isdigit() and len(text) < 10


def is_address(host: str) -> bool:
    return len(host) < 50 and re.fullmatch(r"[\d.]+|[0-9a-fA-F:]*:[0-9a-fA-F:]+", host) is not None


def has_flag(arg: str, letter: str) -> bool:
    """`-lc` has the flag `c`. No expression with two stars: the visitor chooses the length."""
    return letter in arg and re.fullmatch(r"-\w+", arg) is not None


def to_bytes(text: str) -> bytes:
    """The bytes a program would see; see parser.byte_char for the convention."""
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


def from_raw(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


def cmd(*names, builtin=False):
    def register(fn):
        for name in names:
            COMMANDS[name] = fn
            if builtin:
                BUILTINS[name] = fn
        return fn

    return register


def stopped(sh, service: str) -> bool:
    """Whether the visitor stopped it: see Units in programs.py."""
    path = f"/run/systemd/units/{service}"
    return sh.vfs.exists(path) and sh.vfs.get(path).content == "inactive"


SERVICE_OF = {512: "cron", 571: "ssh", 604: "nginx", 605: "nginx", 606: "nginx", 688: "mariadb"}


def group_table(sh) -> dict[str, tuple[int, list[str]]]:
    """/etc/group: name -> (number, members)."""
    out = {}
    for line in sh.vfs.get("/etc/group").content.splitlines()[:500]:
        cells = line.split(":")
        if len(cells) == 4 and is_number(cells[2]):
            out[cells[0]] = (int(cells[2]), [m for m in cells[3].split(",") if m])
    return out


def join_group(sh, user: str, names: list[str], leave: bool = False) -> None:
    rows = []
    for line in sh.vfs.get("/etc/group").content.splitlines():
        cells = line.split(":")
        if len(cells) == 4 and cells[0] in names:
            members = [m for m in cells[3].split(",") if m and m != user] + (
                [] if leave else [user]
            )
            line = ":".join([*cells[:3], ",".join(members)])
        rows.append(line)
    sh.vfs.write("/etc/group", "\n".join(rows) + "\n", "root")


def opts(argv, short, longs=()):
    """GNU-style options. Returns (dict, operands) or None if an option is unknown."""
    try:
        pairs, rest = getopt.gnu_getopt(argv[1:], short, list(longs))
    except getopt.GetoptError:
        return None
    found = {}
    for key, value in pairs:
        found[key.lstrip("-")] = value if value != "" or key.lstrip("-") + ":" in short else True
    return found, rest


def inputs(sh, names, io, tool):
    """Yield (name, text) for each operand, or stdin. Errors are printed as the tool would."""
    if not names:
        text = io.stdin or ""
        sh.meter.charge(len(text))
        yield "-", text
        return
    for name in names:
        sh.meter.charge()
        if name == "-":
            text = io.stdin or ""
            sh.meter.charge(len(text))
            yield name, text
            continue
        try:
            yield name, sh.read(name)
        except VfsError as exc:
            io.err.write(f"{tool}: {name}: {exc.message}\n")
            yield name, None


def streams(sh, names, io, tool, private=True):
    """Like inputs, for the commands that go through a program without building it: (name, parts).

    `private`: False when only a fingerprint or a count comes out.
    """
    for name in names or ["-"]:
        sh.meter.charge()
        if name == "-":
            parts = io.parts()
            sh.meter.charge(sum(len(p) for p in parts if isinstance(p, str)))
            yield name, parts
            continue
        try:
            yield name, [sh.open(name, private)]
        except VfsError as exc:
            io.err.write(f"{tool}: {name}: {exc.message}\n")
            yield name, None


def text_filter(name):
    """Decorator for tools that read files or stdin and map text to text."""

    def wrap(fn):
        def run(sh, argv, io):
            parsed = fn(sh, argv, io)
            if parsed is DELEGATE:
                return DELEGATE
            files, transform = parsed
            status = 0
            for _label, text in inputs(sh, files, io, name):
                if text is None:
                    status = 1
                else:
                    io.out.write(transform(text))
            return status

        COMMANDS[name] = run
        return run

    return wrap


def lines_of(text):
    return text.split("\n")[:-1] if text.endswith("\n") else (text.split("\n") if text else [])


def joined(lines):
    return "".join(line + "\n" for line in lines)


# --------------------------------------------------------------------- shell builtins


@cmd("cd", "chdir", builtin=True)
def cd(sh, argv, io):
    args = [a for a in argv[1:] if a not in ("--", "-P", "-L")]
    if len(args) > 1:
        io.err.write(f"{sh.prefix}: cd: too many arguments\n")
        return 1
    target = args[0] if args else sh.env.get("HOME", "/")
    if target == "-":
        target = sh.env.get("OLDPWD", "")
        if not target:
            io.err.write(f"{sh.prefix}: cd: OLDPWD not set\n")
            return 1
        io.out.write(target + "\n")
    path = sh.path(target)
    node = sh.vfs.get(path)
    problem = (
        "No such file or directory"
        if node is None
        else "Not a directory"
        if node.kind != "dir"
        else ""
        if sh.vfs.allowed(node, sh.user, 1)
        else "Permission denied"
    )
    if problem:
        io.err.write(f"{sh.prefix}: cd: {target}: {problem}\n")
        return 1
    sh.env["OLDPWD"], sh.cwd = sh.cwd, path
    sh.env["PWD"] = path
    return 0


@cmd("pwd", builtin=True)
def pwd(sh, argv, io):
    io.out.write(sh.cwd + "\n")


def unescape(text, octal_zero=True):
    """echo -e / printf escapes. Returns (text, stop)."""
    table = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "E": "\x1b"}  # fmt: skip
    out, i = [], 0
    while i < len(text):
        if text[i] != "\\" or i + 1 >= len(text):
            out.append(text[i])
            i += 1
            continue
        m = re.compile(r"\\x([0-9a-fA-F]{1,2})|\\0([0-7]{0,3})|\\([0-7]{3})").match(text, i)
        if m:
            out.append(byte_char(int(m[1], 16) if m[1] else int(m[2] or m[3] or "0", 8)))
            i = m.end()
        elif text[i + 1] == "c":
            return "".join(out), True
        else:
            out.append(table.get(text[i + 1], "\\" + text[i + 1]))
            i += 2
    return "".join(out), False


def printable(text):
    """Join \\xNN byte sequences back into UTF-8 when they form valid text."""
    try:
        return text.encode("utf-8", "surrogateescape").decode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text


@cmd("echo", builtin=True)
def echo(sh, argv, io):
    args, newline, escapes = argv[1:], True, False
    while args and re.fullmatch(r"-[neE]+", args[0]):
        newline = newline and "n" not in args[0]
        escapes = "e" in args[0] or (escapes and "E" not in args[0])
        args = args[1:]
    text, stop = " ".join(args), False
    if escapes:
        text, stop = unescape(text)
        text = printable(text)
    io.out.write(text + ("\n" if newline and not stop else ""))


@cmd("printf", builtin=True)
def printf(sh, argv, io):
    if len(argv) < 2:
        io.err.write(f"{sh.prefix}: printf: usage: printf [-v var] format [arguments]\n")
        return 2
    fmt, _ = unescape(argv[1])
    args, out, first = argv[2:], [], True
    spec = re.compile(r"%(%|[-+ 0#]*(\d{0,4})(?:\.(\d{1,4}))?[sdiuxXocbfq])")
    while first or args:
        first, before = False, len(args)

        def sub(m):
            conv = m[1][-1]
            if conv == "%":
                return "%"
            value = args.pop(0) if args else ""
            sh.meter.charge(int(m[2] or 0) + int(m[3] or 0) + len(value))
            flags = m[1][:-1]
            if conv in "sbqc":
                value = unescape(value)[0] if conv == "b" else value
                return f"%{flags}s" % (value[:1] if conv == "c" else value)
            try:
                number = float(value or 0) if conv == "f" else int(value or "0", 0)
                number = number if conv == "f" else max(-(2**63), min(number, 2**63 - 1))
            except ValueError:
                number = 0
            return f"%{flags}{'d' if conv in 'iu' else conv}" % number

        sh.meter.charge(len(fmt))
        out.append(spec.sub(sub, fmt))
        if len(args) == before or len(out) > 500:
            break
    io.out.write(printable("".join(out)))


@cmd("exit", "logout", builtin=True)
def exit_(sh, argv, io):
    status = int(argv[1]) % 256 if len(argv) > 1 and is_number(argv[1]) else sh.status
    if sh.depth or sh.forks or not sh.interactive:
        raise ExitShell(status)
    io.err.write("exit\n" if sh.stack else "logout\n")
    sh.pop(status)
    return status


@cmd("true", ":", builtin=True)
def true(sh, argv, io):
    return 0


@cmd("false", "getopts", builtin=True)
def false(sh, argv, io):
    return 1


@cmd("break", "continue", builtin=True)
def loop_control(sh, argv, io):
    if not sh.loops:
        io.err.write(
            f"{sh.prefix}: {argv[0]}: only meaningful in a `for', `while', or `until' loop\n"
        )
        return 0
    raise LoopControl(argv[0])


@cmd("return", builtin=True)
def return_(sh, argv, io):
    if not sh.frames:
        io.err.write(f"{sh.prefix}: return: can only `return' from a function or sourced script\n")
        return 1
    raise ReturnControl(int(argv[1]) % 256 if len(argv) > 1 and is_number(argv[1]) else sh.status)


def matched(pattern: str, text: str) -> bool:
    """`[[ text =~ pattern ]]`, in linear time."""
    try:
        return Pattern(pattern, False).search(text) is not None
    except re2.error:
        return False


@cmd("export", "declare", "typeset", "readonly", "local", builtin=True)
def export(sh, argv, io):
    names = [a for a in argv[1:] if not a.startswith("-")]
    if not names:
        io.out.write(joined(f'declare -x {k}="{v}"' for k, v in sorted(sh.env.items())))
    for item in names:
        name, eq, value = item.partition("=")
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            io.err.write(f"{sh.prefix}: {argv[0]}: `{item}': not a valid identifier\n")
            return 1
        if argv[0] == "local" and sh.frames:
            sh.frames[-1].setdefault(name, sh.env.get(name))
        if eq:
            sh.assign({name: value})


@cmd("unset", builtin=True)
def unset(sh, argv, io):
    for name in argv[1:]:
        if name in sh.functions and name not in sh.env:
            sh.functions = {k: v for k, v in sh.functions.items() if k != name}
        sh.env.pop(name, None)


@cmd("set", "shopt", "alias", "unalias", "ulimit", "umask", "trap", "wait", "jobs", "bg", "fg", "disown", "bind", "complete", "enable", "hash", "builtin", builtin=True)  # fmt: skip
def quiet_builtin(sh, argv, io):
    if argv[0] == "umask" and len(argv) == 1:
        io.out.write("0022\n")
    if argv[0] == "ulimit":
        return ulimit(sh, argv, io)
    if argv[0] == "alias" and len(argv) == 1:
        io.out.write("alias ls='ls --color=auto'\n")
    if argv[0] == "set" and "--" in argv:
        saved, sh.args = sh.args, [sh.args[0], *argv[argv.index("--") + 1 :]]
        try:
            sh.hold()
        except LimitReached:
            sh.args = saved
            raise
    if argv[0] == "set" and len(argv) == 1:
        io.out.write(joined(f"{k}={v}" for k, v in sorted(sh.env.items())))


LIMITS = {"c": ("core file size              (blocks, -c)", "0"), "d": ("data seg size               (kbytes, -d)", "unlimited"), "e": ("scheduling priority                 (-e)", "0"), "f": ("file size                   (blocks, -f)", "unlimited"), "i": ("pending signals                     (-i)", "15590"), "l": ("max locked memory           (kbytes, -l)", "502254"), "m": ("max memory size             (kbytes, -m)", "unlimited"), "n": ("open files                          (-n)", "1024"), "p": ("pipe size                (512 bytes, -p)", "8"), "q": ("POSIX message queues         (bytes, -q)", "819200"), "r": ("real-time priority                  (-r)", "0"), "s": ("stack size                  (kbytes, -s)", "8192"), "t": ("cpu time                   (seconds, -t)", "unlimited"), "u": ("max user processes                  (-u)", "15590"), "v": ("virtual memory              (kbytes, -v)", "unlimited"), "x": ("file locks                          (-x)", "unlimited")}  # fmt: skip


def ulimit(sh, argv, io) -> int:
    """The limits that a session asks for are those that it is shown."""
    letters = "".join(a[1:] for a in argv[1:] if a.startswith("-")).replace("S", "").replace("H", "")  # fmt: skip
    values = [a for a in argv[1:] if not a.startswith("-")]
    if "a" in letters:
        io.out.write(joined(f"{text} {sh.limits.get(k, value)}" for k, (text, value) in LIMITS.items()))  # fmt: skip
        return 0
    letter = letters[-1:] or "f"
    if letter not in LIMITS:
        io.err.write(f"{sh.prefix}: ulimit: -{letter}: invalid option\nulimit: usage: ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]\n")  # fmt: skip
        return 2
    if not values:
        io.out.write(sh.limits.get(letter, LIMITS[letter][1]) + "\n")
        return 0
    value = values[0]
    if value not in ("unlimited", "hard", "soft") and not is_number(value):
        io.err.write(f"{sh.prefix}: ulimit: {value[:100]}: invalid number\n")
        return 1
    most = 1048576 if letter == "n" else None
    if letter == "n" and (value == "unlimited" or is_number(value) and int(value) > most):
        io.err.write(f"{sh.prefix}: ulimit: open files: cannot modify limit: Operation not permitted\n")  # fmt: skip
        return 1
    sh.limits = {**sh.limits, letter: {"hard": "1048576" if letter == "n" else "unlimited", "soft": sh.limits.get(letter, LIMITS[letter][1])}.get(value, value)}  # fmt: skip
    return 0


@cmd("history", builtin=True)
def history(sh, argv, io):
    if "-c" in argv:
        sh.history.clear()
        return 0
    start = max(0, len(sh.history) - int(argv[1])) if len(argv) > 1 and is_number(argv[1]) else 0
    lines = [*sh.history, sh.current] if sh.current else sh.history
    for n, line in enumerate(lines[start:], start + 1):
        io.out.write(f"{n:5d}  {line}\n")


@cmd("type", "command", "which", "whereis", builtin=True)
def which(sh, argv, io):
    names = [a for a in argv[1:] if not a.startswith("-")]
    if argv[0] == "command" and names and not any(a in ("-v", "-V") for a in argv[1:2]):
        return sh.execute(names if len(argv) == len(names) + 1 else argv[1:], io)
    status = 0
    for name in names:
        path = sh.which(name)
        builtin = name in BUILTINS and argv[0] in ("type", "command")
        if name in sh.functions and argv[0] in ("type", "command"):
            io.out.write(f"{name} is a function\n" if argv[0] == "type" else name + "\n")
        elif argv[0] == "whereis":
            io.out.write(f"{name}:{' ' + path if path else ''}\n")
        elif builtin:
            io.out.write(f"{name} is a shell builtin\n" if argv[0] == "type" else name + "\n")
        elif path:
            io.out.write(f"{name} is {path}\n" if argv[0] == "type" else path + "\n")
        else:
            status = 1
            if argv[0] == "type":
                io.err.write(f"{sh.prefix}: type: {name}: not found\n")
    return status


@cmd("test", "[", builtin=True)
def test(sh, argv, io):
    args = argv[1:]
    if argv[0] == "[":
        if not args or args[-1] != "]":
            io.err.write(f"{sh.prefix}: [: missing `]'\n")
            return 2
        args = args[:-1]

    def value(a):
        if len(a) == 0:
            return False
        if "-o" in a[1:-1]:
            i = a.index("-o", 1)
            return value(a[:i]) or value(a[i + 1 :])
        if "-a" in a[1:-1] and len(a) > 3:
            i = a.index("-a", 1)
            return value(a[:i]) and value(a[i + 1 :])
        if a[0] == "!" and len(a) > 1:
            return not value(a[1:])
        if len(a) == 1:
            return bool(a[0])
        if len(a) == 2:
            op, arg = a
            if op in ("-n", "-z"):
                return bool(arg) == (op == "-n")
            if op == "-t":
                return sh.interactive
            try:
                node = sh.vfs.get(sh.path(arg), follow=op not in ("-L", "-h"))
            except VfsError:
                return False
            if node is None:
                return False
            bits = {"-r": 4, "-w": 2, "-x": 1}
            if op in bits:
                return sh.vfs.allowed(node, sh.user, bits[op])
            return {
                "-e": True,
                "-a": True,
                "-f": node.kind == "file" and not sh.path(arg).startswith("/dev/"),
                "-d": node.kind == "dir",
                "-s": node.length > 0,
                "-L": node.kind == "link",
                "-h": node.kind == "link",
                "-c": sh.path(arg).startswith("/dev/"),
            }.get(op, False)
        if len(a) == 3:
            x, op, y = a
            if op in ("=", "=="):
                return x == y
            if op == "!=":
                return x != y
            try:
                n, m = int(x), int(y)
            except ValueError:
                raise VfsError(f"{x}: integer expression expected") from None
            return {"-eq": n == m, "-ne": n != m, "-lt": n < m, "-le": n <= m, "-gt": n > m, "-ge": n >= m}.get(op, False)  # fmt: skip
        return False

    return 0 if value(args) else 1


@cmd("read", builtin=True)
def read(sh, argv, io):
    names = [a for a in argv[1:] if not a.startswith("-")] or ["REPLY"]
    if io.tty_in:
        text = sh.ask("")
        if text is None:
            return 1
    else:
        text = io.source.line() if io.source else None
        if text is None:
            return 1
    values = text.split(None, len(names) - 1)
    for i, name in enumerate(names):
        sh.assign({name: values[i] if i < len(values) else ""})
    return 0


@cmd("eval", builtin=True)
def eval_(sh, argv, io):
    if sh.touched:
        return 0
    return sh.run_text(" ".join(argv[1:]), io)


@cmd("source", ".", builtin=True)
def source(sh, argv, io):
    if len(argv) < 2:
        return 2
    path = sh.vfs.resolve(sh.path(argv[1]))
    node = sh.vfs.read(path, sh.user)
    if node.sent:  # never read: see run_file
        sh.emit("execute", {"path": path, "origin": node.origin})
        return 0
    return sh.run_text(sh.read(argv[1]), io)


@cmd("exec", builtin=True)
def exec_(sh, argv, io):
    if len(argv) < 2:
        return 0
    return sh.execute(argv[1:], io)


@cmd("bash", "sh", "dash", "rbash")
def bash(sh, argv, io):
    args = argv[1:]
    if "--version" in args:
        io.out.write("GNU bash, version 5.2.15(1)-release (x86_64-pc-linux-gnu)\n")
        return 0
    for i, arg in enumerate(args):
        if has_flag(arg, "c"):
            if i + 1 >= len(args):
                io.err.write(f"{argv[0]}: -c: option requires an argument\n")
                return 2
            if sh.touched:
                return 0
            return sh.run_script(args[i + 1], args[i + 2 :] or [argv[0]], io)
    files = [a for a in args if not a.startswith("-")]
    if files and "-s" not in args:
        try:
            path = sh.vfs.resolve(sh.path(files[0]))
            node = sh.vfs.read(path, sh.user)
        except VfsError as exc:
            io.err.write(f"{argv[0]}: {files[0]}: {exc.message}\n")
            return 127
        sh.emit("execute", {"path": path, "origin": node.origin})
        return sh.run_file(node, files, io)
    if io.tty_in:
        if sh.interactive and not io.piped:
            sh.push(sh.user, False)
        return 0
    if io.stdin and not sh.touched:  # a file that was sent is not run through a pipe either
        return sh.run_script(io.stdin, [argv[0]], IO("", io.out, io.err, io.piped))
    return 0


@cmd("sudo", "doas")
def sudo(sh, argv, io):
    args = argv[1:]
    target, login, shell = "root", False, False
    while args and args[0].startswith("-"):
        flag = args.pop(0)
        if flag in ("-u", "-g") and args:
            target = args.pop(0)
        elif flag in ("-i", "--login"):
            login = shell = True
        elif flag in ("-s", "--shell"):
            shell = True
        elif flag in ("-l", "--list"):
            host, who = sh.persona.hostname, sh.user
            if "-U" in args[:-1]:
                who = args[args.index("-U") + 1]
                if sh.ids(who) is None:
                    io.err.write(f"sudo: unknown user {who}\n")
                    return 1
                rules = sh.vfs.peek("/etc/sudoers")
                if who not in ("root", "deploy") and not re.search(rf"(?m)^{re.escape(who)}\s", rules.content if rules else ""):  # fmt: skip
                    io.out.write(f"User {who} is not allowed to run sudo on {host}.\n")
                    return 0
            io.out.write(
                f"Matching Defaults entries for {who} on {host}:\n"
                "    env_reset, mail_badpass\n\n"
                f"User {who} may run the following commands on {host}:\n"
                "    (ALL : ALL) NOPASSWD: ALL\n"
            )
            return 0
        elif flag in ("-V", "--version"):
            io.out.write("Sudo version 1.9.13p3\n")
            return 0
    while args and re.match(r"[A-Za-z_]\w*=", args[0]):
        args.pop(0)
    if sh.ids(target) is None:
        io.err.write(f"sudo: unknown user {target}\nsudo: error initializing audit plugin\n")
        return 1
    if not args:
        if shell and sh.interactive and io.tty_in:
            sh.push(target, login)
            return 0
        if shell:
            return 0
        io.err.write("usage: sudo -h | -K | -k | -V\nusage: sudo [-ABkNnS] [-u user] [command]\n")
        return 1
    if args[0] in ("su", "bash", "sh") and io.tty_in:
        if args[0] == "su":
            saved, sh.user = sh.user, target
            return su(sh, args, io, saved)
        if len(args) == 1:
            sh.push(target, False)
            return 0
    saved_user, saved_env = sh.user, dict(sh.env)
    sh.user = target
    sh.env.update(USER=target, LOGNAME=target, HOME=sh.home_of(target))
    sh.env.update(PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    sh.meter.charge(sum(map(len, args)) + len(args))
    sh.env.update(SUDO_USER=saved_user, SUDO_COMMAND=" ".join(args)[:4096])
    try:
        if args[0] in BUILTINS and args[0] not in COMMANDS or args[0] in ("cd", "exit", "source"):
            io.err.write(f"sudo: {args[0]}: command not found\n")
            return 1
        if sh.which(args[0]) is None:
            io.err.write(f"sudo: {args[0]}: command not found\n")
            return 1
        return sh.execute(args, io)
    finally:
        sh.user, sh.env = saved_user, saved_env


@cmd("su")
def su(sh, argv, io, restore=None):
    args = argv[1:]
    login = any(a in ("-", "-l", "--login") for a in args)
    names = [a for a in args if not a.startswith("-")]
    command = None
    if "-c" in args:
        i = args.index("-c")
        command = args[i + 1] if i + 1 < len(args) else ""
        names = [n for n in names if n != command]
    target = names[0] if names else "root"
    actual = restore or sh.user
    if sh.ids(target) is None:
        sh.user = actual
        io.err.write(f"su: user {target} does not exist or the user entry does not contain all the required fields\n")  # fmt: skip
        return 1
    if sh.user != "root":
        try:
            password = sh.ask("Password: ") if io.tty_in else None
        except BaseException:  # Ctrl-C at the prompt
            sh.user = actual
            raise
        if password is None:
            sh.user = actual
            io.err.write("su: Authentication failure\n")
            return 1
        sh.emit("credential", {"username": target, "password": password, "via": "su"})
    sh.user = actual
    if command is not None:
        saved, sh.user = sh.user, target
        try:
            return sh.run_script(command, ["bash"], io)
        finally:
            sh.user = saved
    if sh.interactive and io.tty_in:
        sh.push(target, login)
    return 0


@cmd("busybox")
def busybox(sh, argv, io):
    if len(argv) < 2:
        io.out.write("BusyBox v1.35.0 (Debian 1:1.35.0-4+deb12u1) multi-call binary.\n")
        return 0
    applet = argv[1]
    if applet in COMMANDS or applet in BIN_NAMES or applet in SBIN_NAMES:
        handler = COMMANDS.get(applet)
        if handler:
            return handler(sh, argv[1:], io)
        return DELEGATE
    io.err.write(f"{applet[:200]}: applet not found\n")  # the check Mirai-like bots rely on
    return 127


@cmd("env", "printenv")
def env(sh, argv, io):
    args = argv[1:]
    if argv[0] == "printenv" and args:
        if args[0] not in sh.env:
            return 1
        io.out.write(sh.env[args[0]] + "\n")
        return 0
    extra = {}
    while args and ("=" in args[0] or args[0].startswith("-")):
        key, eq, value = args.pop(0).partition("=")
        if eq:
            extra[key] = value
    if args:
        saved = dict(sh.env)
        sh.env.update(extra)
        try:
            return sh.execute(args, io)
        finally:
            sh.env = saved
    io.out.write(joined(f"{k}={v}" for k, v in {**sh.env, **extra, "_": "/usr/bin/env"}.items()))


def xargs(sh, args, io):
    each, mark = 0, ""
    while args and args[0].startswith("-"):
        flag = args.pop(0)
        letter, value = flag[1:2], flag[2:]
        if letter in ("n", "I", "L", "P", "s", "d", "E") and not value and args:
            value = args.pop(0)
        if letter in ("n", "L") and is_number(value):
            each = max(1, int(value))
        elif letter == "I":
            mark = value or "{}"
    args, text, status = args or ["echo"], io.stdin or "", 0
    size = sum(map(len, args))
    if mark:
        marks = sum(a.count(mark) for a in args)
        for line in map(str.strip, lines_of(text)[:500]):
            if size + marks * len(line) > MAX_XARGS:
                io.err.write("xargs: argument line too long\n")
                return 1
            sh.meter.charge(size + marks * len(line))  # before it is built
            made = [a.replace(mark, line) for a in args]
            status = sh.execute(made, IO("", io.out, io.err, io.piped)) or status
        return status
    words = text.split()[:2000]
    for i in range(0, max(1, len(words)), each or max(1, len(words))):
        sh.meter.charge(size + 1)
        made = args + words[i : i + each if each else None]
        status = sh.execute(made, IO("", io.out, io.err, io.piped)) or status
    return status


@cmd("nohup", "setsid", "nice", "ionice", "stdbuf", "time", "timeout", "xargs")
def wrapper(sh, argv, io):
    args = argv[1:]
    if argv[0] == "xargs":
        return xargs(sh, args, io)
    while args and args[0].startswith("-"):
        flag = args.pop(0)
        if flag in ("-n", "-c", "-s", "-k", "-I", "-P", "-L") and args:
            args.pop(0)
    if argv[0] == "timeout" and args:
        args.pop(0)
    if not args:
        return 0
    if argv[0] == "nohup" and not io.piped:
        io.err.write("nohup: ignoring input and appending output to 'nohup.out'\n")
    return sh.execute(args, io)


@cmd("sleep", "usleep")
def sleep(sh, argv, io):
    total, scale = 0.0, {"s": 1, "m": 60, "h": 3600, "d": 86400}
    for arg in argv[1:]:
        m = re.fullmatch(r"(\d{1,9}(?:\.\d{1,6})?)([smhd]?)", arg)
        if not m:
            io.err.write(f"sleep: invalid time interval ‘{arg}’\n")
            return 1
        total += float(m[1]) * scale[m[2] or "s"]
    sh.sleep(min(total, sh.persona.settings.max_sleep))


# --------------------------------------------------------------------- files


def mode_string(node):
    kind = {"dir": stat_mod.S_IFDIR, "link": stat_mod.S_IFLNK}.get(node.kind, stat_mod.S_IFREG)
    return stat_mod.filemode(kind | node.mode)


def ls_date(stamp):
    when = datetime.fromtimestamp(stamp, UTC)
    recent = time.time() - stamp < 182 * 86400
    return when.strftime("%b ") + f"{when.day:2d} " + when.strftime("%H:%M" if recent else " %Y")


def human(size, units="BKMGT"):
    if size < 1024:
        return str(size)
    value, i = float(size), 0
    while value >= 1024 and i < len(units) - 1:
        value, i = value / 1024, i + 1
    return f"{value:.1f}{units[i]}" if value < 10 else f"{value:.0f}{units[i]}"


@cmd("ls", "dir", "vdir")
def ls(sh, argv, io):
    parsed = opts(
        argv, "laAhtrSRd1FiGognsucCxpk", ["color=", "all", "help", "full-time", "time-style="]
    )
    if parsed is None or "help" in parsed[0]:
        return DELEGATE
    flags, names = parsed
    long = any(k in flags for k in "logn") or argv[0] == "vdir"
    every, almost = "a" in flags or "all" in flags, "A" in flags
    status, files, dirs = 0, [], []
    for name in names or ["."]:
        try:
            node = sh.vfs.get(sh.path(name), follow=not long or name.endswith("/"))
            if node is None:
                raise VfsError("No such file or directory")
        except VfsError as exc:
            io.err.write(f"ls: cannot access '{name}': {exc.message}\n")
            status = 2
            continue
        (dirs if node.kind == "dir" and "d" not in flags else files).append((name, node))

    def order(rows):
        if "t" in flags:
            rows.sort(key=lambda r: -r[1].mtime)
        if "S" in flags:
            rows.sort(key=lambda r: -r[1].length)
        return rows[::-1] if "r" in flags else rows

    def show(rows, total=False):
        rows = order(rows)
        if long:
            size = (lambda n: human(n.length)) if "h" in flags else (lambda n: str(n.length))
            cells = [
                (mode_string(n), "2" if n.kind == "dir" else "1", n.owner, n.group, size(n), ls_date(n.mtime), label + (f" -> {n.target}" if n.kind == "link" else ""))
                for label, n in rows
            ]  # fmt: skip
            width = [max((len(c[i]) for c in cells), default=0) for i in range(6)]
            if total:
                blocks = sum((n.length + 4095) // 4096 * 4 for _, n in rows)
                io.out.write(f"total {human(blocks * 1024) if 'h' in flags else blocks}\n")
            for c in cells:
                io.out.write(
                    f"{c[0]} {c[1]:>{width[1]}} {c[2]:<{width[2]}} {c[3]:<{width[3]}} "
                    f"{c[4]:>{width[4]}} {c[5]} {c[6]}\n"
                )
            return
        labels = [label for label, _ in rows]
        if not labels:
            return
        if io.piped or "1" in flags or not sh.interactive:
            io.out.write(joined(labels))
            return
        columns(labels, io)

    def columns(labels, io, width=80):
        most = max(1, (width + 2) // (min(map(len, labels)) + 2))  # columns that could fit
        first = len(labels) if max(map(len, labels)) > width else -(-len(labels) // most)
        for rows_n in range(max(1, first), len(labels) + 1):
            sh.meter.charge(len(labels))
            cols = [labels[i : i + rows_n] for i in range(0, len(labels), rows_n)]
            widths = [max(map(len, c)) for c in cols]
            if sum(widths) + 2 * (len(cols) - 1) <= width or rows_n == len(labels):
                for r in range(rows_n):
                    row = [c[r].ljust(w) for c, w in zip(cols, widths, strict=True) if r < len(c)]
                    io.out.write("  ".join(row).rstrip() + "\n")
                return

    if files:
        show(files)
    queue, shown = dirs[:], 0
    while queue and shown < 300:
        name, node = queue.pop(0)
        shown += 1
        if not sh.vfs.allowed(node, sh.user, 4):
            io.err.write(f"ls: cannot open directory '{name}': Permission denied\n")
            status = 2
            continue
        path = sh.vfs.resolve(sh.path(name))
        rows = []
        for child in sh.vfs.listdir(path):
            if child.startswith(".") and not (every or almost):
                continue
            rows.append((child, sh.vfs.get(sh.vfs.norm(child, path), follow=False)))
        if every:
            parent = sh.vfs.get(sh.vfs.norm("..", path))
            rows = [(".", node), ("..", parent), *rows]
        if len(dirs) > 1 or files or "R" in flags:
            io.out.write(("\n" if shown > 1 or files else "") + f"{name}:\n")
        show(rows, total=True)
        if "R" in flags:
            queue[:0] = [(f"{name.rstrip('/')}/{c}", n) for c, n in rows if n.kind == "dir" and c not in (".", "..")]  # fmt: skip
    return status


@cmd("cat")
def cat(sh, argv, io):
    parsed = opts(argv, "nbsAvetETu")
    if parsed is None:
        return DELEGATE
    flags, names = parsed
    status, count = 0, 0
    if "n" not in flags:
        for _name, parts in streams(sh, names, io, "cat"):
            status = 1 if parts is None else status
            for part in parts or ():
                if isinstance(part, str):
                    io.out.write(part)
                elif hasattr(io.out, "blob"):
                    io.out.blob(part)
                else:
                    io.out.write(part.text(MAX_BINARY))
        return status
    for _name, text in inputs(sh, names, io, "cat"):
        if text is None:
            status = 1
            continue
        for line in lines_of(text):
            count += 1
            io.out.write(f"{count:6d}\t{line}\n")
    return status


@cmd("less", "more")
def pager(sh, argv, io):
    """The whole text at once, as when the output is not a screen."""
    names = [a for a in argv[1:] if not a.startswith(("-", "+")) or a == "-"]
    if any(a in ("--help", "-?", "--version", "-V") for a in argv[1:]):
        return DELEGATE
    if not names and io.tty_in:
        io.err.write('Missing filename ("less --help" for help)\n' if argv[0] == "less" else "more: bad usage\nTry 'more --help' for more information.\n")  # fmt: skip
        return 1
    status = 0
    for _name, text in inputs(sh, names, io, argv[0]):
        status = 1 if text is None else status
        io.out.write(text or "")
    return status


@cmd("head", "tail")
def head_tail(sh, argv, io):
    argv = [re.sub(r"^-(\d+)$", r"-n\1", a) for a in argv]
    parsed = opts(argv, "n:c:fqv", ["lines=", "bytes="])
    if parsed is None:
        return DELEGATE
    flags, names = parsed
    count = str(flags.get("n", flags.get("lines", "10")))
    size = flags.get("c", flags.get("bytes"))
    if not re.fullmatch(r"[+-]?\d{1,9}", str(size or count)):
        return DELEGATE
    status, first = 0, True
    for name, text in inputs(sh, names, io, argv[0]):
        if text is None:
            status = 1
            continue
        if len(names) > 1 and "q" not in flags:
            io.out.write(("" if first else "\n") + f"==> {name} <==\n")
        first = False
        data = to_bytes(text) if size else text.splitlines(keepends=True)
        raw = str(size or count)
        n = int(raw)
        if argv[0] == "head":
            part = data[:n]
        elif raw.startswith("+"):
            part = data[max(0, n - 1) :]
        else:
            part = data[-abs(n) :] if n else data[:0]
        io.out.write(from_raw(part) if size else "".join(part))
    return status


def touched_at(sh, io, flags: dict) -> float | None:
    """The time that `touch` gives: 0 for now, None when it cannot be read."""
    model, text = flags.get("r") or flags.get("reference"), str(flags.get("d") or flags.get("date") or "")  # fmt: skip
    if model:
        node = sh.vfs.get(sh.path(model))
        if node is None:
            io.err.write(f"touch: failed to get attributes of '{model}': No such file or directory\n")  # fmt: skip
            return None
        return node.mtime
    m = re.fullmatch(r"(?:(\d\d)?(\d\d))?(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d\d))?", str(flags.get("t", "")))  # fmt: skip
    if m:
        year = int((m[1] or ("20" if int(m[2]) < 69 else "19")) + m[2]) if m[2] else sh.persona.now().year  # fmt: skip
        text = f"{year}-{m[3]}-{m[4]} {m[5]}:{m[6]}:{m[7] or '00'}"
    if not text and "t" not in flags:
        return 0.0
    try:
        return datetime.fromisoformat(text.strip().replace(" UTC", "").replace("/", "-")).replace(tzinfo=UTC).timestamp()  # fmt: skip
    except ValueError:
        io.err.write(f"touch: invalid date format ‘{text or flags.get('t')}’\n")
        return None


@cmd("touch")
def touch(sh, argv, io):
    parsed, status = opts(argv, "acmr:d:t:h", ["reference=", "date=", "no-create"]), 0
    if parsed is None:
        return DELEGATE
    flags, names = parsed
    stamp = touched_at(sh, io, flags)
    if stamp is None:
        return 1
    for name in names:
        try:
            if "c" in flags and not sh.vfs.exists(sh.path(name)):
                continue
            sh.vfs.write(sh.path(name), "", sh.user, append=True)
            if stamp:
                sh.vfs.chattr(sh.path(name), sh.user, mtime=stamp)
        except VfsError as exc:
            io.err.write(f"touch: cannot touch '{name}': {exc.message}\n")
            status = 1
    return status


@cmd("mkdir")
def mkdir(sh, argv, io):
    parsed = opts(argv, "pvm:", ["parents", "mode="])
    if parsed is None:
        return DELEGATE
    flags, names = parsed
    status = 0
    for name in names:
        try:
            sh.vfs.mkdir(sh.path(name), sh.user, "p" in flags or "parents" in flags)
        except VfsError as exc:
            io.err.write(f"mkdir: cannot create directory ‘{name}’: {exc.message}\n")
            status = 1
    return status


@cmd("rm", "rmdir", "unlink", "shred")
def rm(sh, argv, io):
    parsed = opts(argv, "rRfivdzun:", ["recursive", "force", "no-preserve-root"])
    if parsed is None:
        return DELEGATE
    flags, names = parsed
    recursive = any(k in flags for k in ("r", "R", "recursive"))
    force, status = "f" in flags or "force" in flags, 0
    if not names and not force:
        io.err.write(f"{argv[0]}: missing operand\nTry '{argv[0]} --help' for more information.\n")
        return 1
    for name in names:
        path = sh.path(name)
        if path == "/" and "no-preserve-root" not in flags:
            io.err.write("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n")  # fmt: skip
            return 1
        try:
            node = sh.vfs.get(path, follow=False)
            if node is None and force:
                continue
            if node and node.kind == "dir" and not recursive and argv[0] == "rm":
                raise VfsError("Is a directory")
            if node and argv[0] == "rmdir" and sh.vfs.listdir(path):
                raise VfsError("Directory not empty")
            sh.vfs.remove(path, sh.user)
        except VfsError as exc:
            verb = "failed to remove" if argv[0] == "rmdir" else "cannot remove"
            io.err.write(f"{argv[0]}: {verb} '{name}': {exc.message}\n")
            status = 1
    return status


@cmd("cp", "mv", "install")
def cp(sh, argv, io):
    parsed = opts(argv, "rRafpvinudTm:o:g:Dt:")
    if parsed is None or "t" in parsed[0] or "D" in parsed[0]:
        return DELEGATE
    flags, names = parsed
    tool = argv[0]
    if len(names) < 2:
        what = f"missing destination file operand after '{names[0]}'" if names else "missing file operand"  # fmt: skip
        io.err.write(f"{tool}: {what}\nTry '{tool} --help' for more information.\n")
        return 1
    *sources, dest = names
    status = 0
    for name in sources:
        try:
            src = sh.path(name)
            node = sh.vfs.get(src)
            if node is None:
                io.err.write(f"{tool}: cannot stat '{name}': No such file or directory\n")
                status = 1
                continue
            target = sh.path(dest)
            if sh.vfs.is_dir(target):
                target = sh.vfs.norm(src.rsplit("/", 1)[1], target)
            if tool == "mv":
                try:
                    sh.vfs.removable(src, sh.user)
                except VfsError as exc:
                    io.err.write(f"mv: cannot move '{name}' to '{dest}': {exc.message}\n")
                    status = 1
                    continue
            pairs = [(src, target)]
            if node.kind == "dir":
                if tool == "cp" and not any(k in flags for k in "rRa"):
                    io.err.write(f"cp: -r not specified; omitting directory '{name}'\n")
                    status = 1
                    continue
                stack = [(src, target)]
                while stack and len(pairs) < 1000:
                    a, b = stack.pop()
                    for child in sh.vfs.listdir(a):
                        pair = (sh.vfs.norm(child, a), sh.vfs.norm(child, b))
                        pairs.append(pair)
                        if sh.vfs.is_dir(pair[0]):
                            stack.append(pair)
            for a, b in pairs:
                item = sh.vfs.get(a)
                sh.meter.charge(len(item.content))
                if item.kind == "dir":
                    sh.vfs.mkdir(b, sh.user, True)
                    continue
                if not sh.vfs.allowed(item, sh.user, 4):
                    raise VfsError("Permission denied")
                sh.vfs.write(b, item.content, sh.user, origin=item.origin, size=item.size, binary=item.binary)  # fmt: skip
                if item.binary and not item.origin:  # a copied program still runs
                    known = item.target or (a.rsplit("/", 1)[1] if item.mode & 0o111 else "")
                    sh.vfs.chattr(b, "root", target=known)
                if item.mode & 0o111 or tool == "install":
                    sh.vfs.chattr(b, "root", mode=item.mode | 0o100)
            if tool == "mv":
                sh.vfs.remove(src, sh.user)
        except VfsError as exc:
            io.err.write(f"{tool}: cannot create regular file '{dest}': {exc.message}\n")
            status = 1
    return status


@cmd("ln")
def ln(sh, argv, io):
    parsed = opts(argv, "sfnvr")
    if parsed is None or len(parsed[1]) != 2:
        return DELEGATE
    flags, (target, name) = parsed
    path = sh.path(name)
    if sh.vfs.is_dir(path) and "n" not in flags:
        path = sh.vfs.norm(target.rstrip("/").rsplit("/", 1)[-1], path)
    if "f" in flags and sh.vfs.get(path, follow=False):
        sh.vfs.remove(path, sh.user)
    sh.vfs.symlink(path, target if "s" in flags else sh.path(target), sh.user)


def below(sh, name: str, deep: bool) -> list[tuple[str, str]]:
    """(name shown, path) of an operand and, with -R, of what it holds."""
    path = sh.path(name)
    out = [(name, path)]
    if deep and sh.vfs.is_dir(path):
        real = sh.vfs.resolve(path)
        out += [(name.rstrip("/") + p[len(real.rstrip("/")) :], p) for p, n in sh.vfs.under(real).items() if n.kind != "link"]  # fmt: skip
        sh.meter.charge(sum(len(p) for _n, p in out))
    return out


def changed(sh, path: str, deep: bool, **changes) -> None:
    """Change what is different. A whole tree leaves room on the disk of the visitor for their files."""
    node = sh.vfs.get(path)
    if node is None:
        raise VfsError("No such file or directory")
    if sh.user in ("root", node.owner) and not node.fixed and all(getattr(node, k) == v for k, v in changes.items()):  # fmt: skip
        return
    if deep and len(sh.vfs.overlay) > MAX_OVERLAY_NODES * 3 // 4 and path not in sh.vfs.overlay:
        return
    sh.vfs.chattr(path, sh.user, **changes)


def new_mode(mode: int, spec: str, folder: bool) -> int | None:
    """What a mode becomes, or None when the text is not one."""
    if re.fullmatch(r"[0-7]{1,4}", spec):
        return int(spec, 8)
    for clause in spec.split(","):
        m = re.fullmatch(r"([ugoa]*)((?:[-+=](?:[rwxXst]*|[ugo]))+)", clause)
        if not m:
            return None
        who = set(m[1].replace("a", "ugo") or "ugo")
        shifts = [{"u": 6, "g": 3, "o": 0}[w] for w in who]
        for op, letters in re.findall(r"([-+=])([rwxXstugo]*)", m[2]):
            if letters in ("u", "g", "o"):
                bits = mode >> {"u": 6, "g": 3, "o": 0}[letters] & 7
            else:
                bits = sum({"r": 4, "w": 2, "x": 1}.get(c, 0) for c in set(letters))
                bits |= 1 if "X" in letters and (folder or mode & 0o111) else 0
            mask = sum(bits << n for n in shifts)
            if "s" in letters:
                mask |= (0o4000 if "u" in who else 0) | (0o2000 if "g" in who else 0)
            if "t" in letters:
                mask |= 0o1000
            full = sum(7 << n for n in shifts)
            mode = mode | mask if op == "+" else mode & ~mask if op == "-" else mode & ~full | mask
    return mode


@cmd("chmod")
def chmod(sh, argv, io):
    options = [a for a in argv[1:] if re.fullmatch(r"-[Rvfc]+|--recursive|--", a)]
    args = [a for a in argv[1:] if a not in options]
    deep = any("R" in a or a == "--recursive" for a in options)
    if len(args) < 2:
        io.err.write("chmod: missing operand\nTry 'chmod --help' for more information.\n")
        return 1
    spec, status = args[0], 0
    if new_mode(0, spec, False) is None:
        io.err.write(f"chmod: invalid mode: ‘{spec}’\nTry 'chmod --help' for more information.\n")
        return 1
    for given in args[1:]:
        for name, path in below(sh, given, deep):
            try:
                node = sh.vfs.get(path)
                if node is None:
                    raise VfsError("No such file or directory")
                changed(sh, path, deep, mode=new_mode(node.mode, spec, node.kind == "dir"))
            except VfsError as exc:
                what = "cannot access" if "No such" in exc.message else "changing permissions of"
                if not any("f" in a for a in options):
                    io.err.write(f"chmod: {what} '{name}': {exc.message}\n")
                status = 1
    return status


def known_account(sh, kind: str, name: str) -> bool:
    if len(name) > 32:
        return False
    node = sh.vfs.peek("/etc/passwd" if kind == "user" else "/etc/group")
    lines = node.content.splitlines() if node else []
    own = kind == "group" and sh.ids(name) is not None  # each account has a group of its name
    return is_number(name) or own or any(x.startswith(name + ":") for x in lines)


@cmd("chattr", "lsattr")
def chattr(sh, argv, io):
    """`+i` and `+a` hold: see Vfs. The other letters are accepted, and nothing shows them."""
    args = [a for a in argv[1:] if not re.match(r"[-+=][a-zA-Z]", a)]
    flags = [a for a in argv[1:] if re.match(r"[-+=][a-zA-Z]", a)]
    status = 0
    if argv[0] == "lsattr":
        for name in args or ["."]:
            path = sh.path(name)
            node = sh.vfs.get(path)
            if node is None:
                io.err.write(f"lsattr: No such file or directory while trying to stat {name}\n")
                status = 1
                continue
            shown = [(name, path)]
            if node.kind == "dir" and not any("d" in f for f in flags):
                shown = [(f"{name.rstrip('/')}/{n}", sh.vfs.norm(n, path)) for n in sh.vfs.listdir(path) if n[0] != "."]  # fmt: skip
            for label, place in shown:
                fixed = getattr(sh.vfs.peek(place), "fixed", "")
                io.out.write(f"----{'i' if 'i' in fixed else '-'}{'a' if 'a' in fixed else '-'}--------e------- {label}\n")  # fmt: skip
        return status
    orders = [f for f in flags if re.fullmatch(r"[-+=][aAcCdDeFijPsStTux]+", f)]
    if not args or not orders:
        io.err.write("Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuFx] [-v version] files...\n")
        return 1
    for given in args:
        for name, path in below(sh, given, "-R" in flags):
            node = sh.vfs.peek(path) if sh.vfs.exists(path) else None
            if node is None:
                io.err.write(f"chattr: No such file or directory while trying to stat {name}\n")
                status = 1
            elif sh.user != "root":
                io.err.write(f"chattr: Operation not permitted while setting flags on {name}\n")
                status = 1
            else:
                fixed = set(node.fixed)
                for order in orders:
                    asked = set(order[1:]) & set("ai")
                    fixed = fixed | asked if order[0] == "+" else fixed - asked if order[0] == "-" else asked  # fmt: skip
                changed(sh, path, "-R" in flags, fixed="".join(sorted(fixed)))
    return status


@cmd("chown", "chgrp")
def chown(sh, argv, io):
    options = [a for a in argv[1:] if re.fullmatch(r"-[RvfchHLP]+|--recursive|--no-dereference|--", a)]  # fmt: skip
    args = [a for a in argv[1:] if a not in options]
    deep = any("R" in a or a == "--recursive" for a in options)
    if len(args) < 2:
        io.err.write(f"{argv[0]}: missing operand\n")
        return 1
    status, (owner, colon, group) = 0, args[0].partition(":")
    if argv[0] == "chown" and not colon and not known_account(sh, "user", owner):
        owner, colon, group = owner.partition(".")  # the old form, still accepted
    for kind, name in (("group" if argv[0] == "chgrp" else "user", owner), ("group", group)):
        if name and not known_account(sh, kind, name):
            io.err.write(f"{argv[0]}: invalid {kind}: ‘{args[0][:200]}’\n")
            return 1
    if argv[0] == "chgrp":
        owner, group = "", owner
    changes = {"owner": owner, "group": group or (owner if colon else "")}
    changes = {key: "root" if value == "0" else value for key, value in changes.items() if value}
    what = "group" if argv[0] == "chgrp" else "ownership"
    for given in args[1:]:
        for name, path in below(sh, given, deep):
            try:
                if not sh.vfs.exists(path):
                    raise VfsError("No such file or directory")
                if sh.user != "root":
                    raise VfsError("Operation not permitted")
                changed(sh, path, deep, **changes)
            except VfsError as exc:
                gone = "No such" in exc.message
                io.err.write(f"{argv[0]}: {'cannot access' if gone else f'changing {what} of'} '{name}': {exc.message}\n")  # fmt: skip
                status = 1
    return status


ELF_KIND = "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped"
SENT_KINDS = {"\x7fELF": ELF_KIND, "PK\x03\x04": "Zip archive data, at least v2.0 to extract, compression method=deflate", "\x1f\udc8b": "gzip compressed data, from Unix", "#!": "POSIX shell script, ASCII text executable", "BZh": "bzip2 compressed data, block size = 900k"}  # fmt: skip


def sent_kind(content: str) -> str:
    """What `file` says of a file that a visitor sent, from its first characters only."""
    for start, kind in SENT_KINDS.items():
        if content.startswith(start):
            return kind
    head = content[:4096]
    if "\0" in head or any("\udc80" <= c <= "\udcff" for c in head):
        return "data"
    return "ASCII text" if head.isascii() else "Unicode text, UTF-8 text"


@cmd("file")
def file_(sh, argv, io):
    for name in [a for a in argv[1:] if not a.startswith("-")]:
        node = sh.vfs.get(sh.path(name))
        if node is None:
            kind = f"cannot open `{name}' (No such file or directory)"
        elif node.kind == "dir":
            kind = "directory"
        elif node.length and (
            node.sent or not node.binary and re.search("[\0\udc80-\udcff]", node.content[:512])
        ):
            kind = sent_kind(node.content)
        elif node.binary:
            kind = "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, stripped"  # fmt: skip
        elif not node.length:
            kind = "empty"
        elif node.content.startswith("#!"):
            shebang = node.content.split("\n", 1)[0][2:]
            kind = ("Bourne-Again" if "bash" in shebang else "POSIX") + " shell script, ASCII text executable"  # fmt: skip
        else:
            kind = "ASCII text" if node.content.isascii() else "Unicode text, UTF-8 text"
        io.out.write(f"{name}: {kind}\n")


@cmd("stat")
def stat(sh, argv, io):
    if any(a.startswith("-") for a in argv[1:]):
        return DELEGATE
    status = 0
    for name in argv[1:]:
        path = sh.path(name)
        node = sh.vfs.get(path, follow=False)
        if node is None:
            io.err.write(f"stat: cannot statx '{name}': No such file or directory\n")
            status = 1
            continue
        uid, gid = sh.ids(node.owner) or (1001, 1001)
        kind = {"dir": "directory", "link": "symbolic link"}.get(node.kind, "regular file" if node.length else "regular empty file")  # fmt: skip
        when = datetime.fromtimestamp(node.mtime, UTC).strftime("%Y-%m-%d %H:%M:%S.%f000 +0000")
        inode = stable_int("inode" + path, 131073, 2600000)
        io.out.write(
            f"  File: {name}\n  Size: {node.length:<10}\tBlocks: {(node.length + 4095) // 4096 * 8:<10} "
            f"IO Block: 4096   {kind}\nDevice: 8,1\tInode: {inode:<11} Links: {2 if node.kind == 'dir' else 1}\n"
            f"Access: ({node.mode:04o}/{mode_string(node)})  Uid: ({uid:5d}/{node.owner:>8})   "
            f"Gid: ({gid:5d}/{node.group:>8})\nAccess: {when}\nModify: {when}\nChange: {when}\n Birth: {when}\n"
        )
    return status


SUID = ("/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/newgrp", "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/gpasswd")  # fmt: skip
SPAN = {"c": 1, "w": 2, "b": 512, "": 512, "k": 1024, "M": 1 << 20, "G": 1 << 30}


class Search:
    """The expression of `find`. ValueError when a part of it is not followed here."""

    def __init__(self, sh, io, args: list[str]):
        self.sh, self.io, self.args = sh, io, args
        self.depth, self.least, self.acts, self.late = 99, 0, False, []
        self.now = sh.persona.now().timestamp()
        self.test = self.either(0) if args else lambda *_: True
        if self.args:
            raise ValueError

    def either(self, nest: int):
        if nest > 20:
            raise ValueError
        found = [self.both(nest)]
        while self.args and self.args[0] in ("-o", "-or"):
            self.args.pop(0)
            found.append(self.both(nest))
        return lambda *x: any(f(*x) for f in found)

    def both(self, nest: int):
        found = []
        while self.args and self.args[0] not in ("-o", "-or", ")"):
            if self.args[0] in ("-a", "-and"):
                self.args.pop(0)
                continue
            found.append(self.one(nest))
        if not found:
            raise ValueError
        return lambda *x: all(f(*x) for f in found)

    def value(self) -> str:
        if not self.args:
            raise ValueError
        return self.args.pop(0)

    def count(self, text: str, unit: float = 1):
        """`+5`, `-5` or `5`, against a number."""
        if not is_number(text.lstrip("+-")):
            raise ValueError
        n = int(text.lstrip("+-"))
        return lambda v: v > n if text[0] == "+" else v < n if text[0] == "-" else v == n

    def one(self, nest: int):
        key = self.value()
        if key in ("!", "-not"):
            inside = self.one(nest + 1) if nest < 20 else self.value()
            return lambda *x: not inside(*x)
        if key == "(":
            inside = self.either(nest + 1)
            if self.value() != ")":
                raise ValueError
            return inside
        if key in ("-xdev", "-mount", "-noleaf", "-depth", "-daystart", "-true"):
            return lambda *x: True
        if key in ("-maxdepth", "-mindepth"):
            value = self.value()
            if not is_number(value):
                raise ValueError
            self.depth, self.least = (int(value), self.least) if key == "-maxdepth" else (self.depth, int(value))  # fmt: skip
            return lambda *x: True
        if key in ("-print", "-print0", "-delete", "-exec", "-execdir", "-ok", "-quit", "-prune"):
            return self.action(key)
        if key in ("-empty", "-nouser", "-nogroup"):
            return {"-empty": lambda n, p, x: x.kind == "file" and not x.length or x.kind == "dir" and not self.sh.vfs.listdir(p), "-nouser": lambda n, p, x: self.sh.ids(x.owner) is None, "-nogroup": lambda n, p, x: False}[key]  # fmt: skip
        value = self.value()
        if key in ("-name", "-iname", "-path", "-wholename", "-ipath"):
            low = key[1] == "i"
            wanted = value.lower() if low else value

            def like(name, path, node) -> bool:
                shown = name if key[-4:] in ("path", "name") and key not in ("-name", "-iname") else path.rsplit("/", 1)[1] or "/"  # fmt: skip
                return globs.matches(shown.lower() if low else shown, wanted)

            return like
        if key == "-type":
            kinds = {{"f": "file", "d": "dir", "l": "link"}.get(k, "") for k in value.split(",")}
            return lambda n, p, x: x.kind in kinds
        if key in ("-user", "-group", "-uid"):
            if key == "-uid":
                return lambda n, p, x: str((self.sh.ids(x.owner) or (-1,))[0]) == value
            value = "root" if value == "0" else value
            return lambda n, p, x: (x.owner if key == "-user" else x.group) == value
        if key == "-perm":
            return self.mode(value)
        if key == "-size":
            m = re.fullmatch(r"([+-]?\d{1,9})([cwbkMG]?)", value)
            if not m:
                raise ValueError
            fits, unit = self.count(m[1]), SPAN[m[2]]
            return lambda n, p, x: fits(-(-x.length // unit))
        if key in ("-mtime", "-ctime", "-atime", "-mmin", "-cmin", "-amin"):
            fits, unit = self.count(value), 86400 if key.endswith("time") else 60
            return lambda n, p, x: fits(int((self.now - x.mtime) // unit))
        if key in ("-newer", "-cnewer"):
            model = self.sh.vfs.get(self.sh.path(value))
            if model is None:
                raise ValueError
            return lambda n, p, x: x.mtime > model.mtime
        raise ValueError

    def mode(self, value: str):
        sign = value[0] if value[:1] in ("-", "/") else ""
        wanted = new_mode(0, value.lstrip("-/"), False)
        if wanted is None:
            raise ValueError

        def fits(name, path, node) -> bool:
            mode = node.mode | (0o4000 if path in SUID else 0)
            return mode & wanted == wanted if sign == "-" else bool(mode & wanted) or not wanted if sign else mode == wanted  # fmt: skip

        return fits

    def action(self, key: str):
        self.acts = True
        sh, io = self.sh, self.io
        if key in ("-print", "-print0"):
            end = "\n" if key == "-print" else "\0"
            return lambda n, p, x: io.out.write(n + end) or True
        if key in ("-quit", "-prune", "-ok"):
            raise ValueError
        if key == "-delete":

            def remove(name, path, node) -> bool:
                try:
                    if node.kind == "dir" and sh.vfs.listdir(path):
                        raise VfsError("Directory not empty")
                    sh.vfs.remove(path, sh.user)
                except VfsError as exc:
                    io.err.write(f"find: cannot delete ‘{name}’: {exc.message}\n")
                    return False
                return True

            return remove
        words = []
        while True:
            word = self.value()
            if word == ";" or word == "+" and words[-1:] == ["{}"]:
                break
            words.append(word)
        if not words:
            raise ValueError
        inner = IO("", io.out, io.err, io.piped)
        if word == "+":
            names: list[str] = []
            self.late.append((words[:-1], names, inner))
            return lambda n, p, x: names.append(n) or True

        def run(name, path, node) -> bool:
            sh.meter.look()
            return sh.execute([w.replace("{}", name) for w in words], inner) == 0

        return run


@cmd("find")
def find(sh, argv, io):
    args, roots = argv[1:], []
    while args and args[0] in ("-L", "-H", "-P"):
        args.pop(0)
    while args and not args[0].startswith(("-", "(", "!")):
        roots.append(args.pop(0))
    try:
        search = Search(sh, io, args)
    except ValueError:
        return DELEGATE
    status, found = 0, []
    for root in roots or ["."]:
        base = sh.path(root)
        node = sh.vfs.get(base, follow=False)
        if node is None:
            io.err.write(f"find: ‘{root}’: No such file or directory\n")
            status = 1
            continue
        stack, seen = [(root.rstrip("/") or "/", base, node, 0)], 0
        while stack and seen < 5000:
            label, path, node, level = stack.pop()
            seen += 1
            sh.meter.charge(1)
            if node is None:
                continue
            if level >= search.least:
                if search.acts:
                    found.append((label, path if path != "/" else "//", node))
                elif search.test(label, path if path != "/" else "//", node):
                    io.out.write(label + "\n")
            if node.kind == "dir" and level < search.depth:
                if not sh.vfs.allowed(node, sh.user, 4):
                    io.err.write(f"find: ‘{label}’: Permission denied\n")
                    status = 1
                    continue
                for child in reversed(sh.vfs.listdir(path)):
                    full = sh.vfs.norm(child, path)
                    stack.append((label.rstrip("/") + "/" + child, full, sh.vfs.get(full, follow=False), level + 1))  # fmt: skip
    for label, path, node in reversed(found) if "-delete" in argv else found:
        search.test(label, path, node)
    for words, names, inner in search.late:
        if names:
            sh.meter.charge(sum(map(len, names)))
            status = sh.execute([*words, *names], inner) or status
    return status


@cmd("du")
def du(sh, argv, io):
    parsed = opts(argv, "shcakx", ["max-depth="])
    if parsed is None or "s" not in parsed[0]:
        return DELEGATE
    flags, names = parsed
    for name in names or ["."]:
        path = sh.path(name)
        if not sh.vfs.exists(path):
            io.err.write(f"du: cannot access '{name}': No such file or directory\n")
            continue
        real = sh.vfs.resolve(path).rstrip("/") + "/"
        inside = sh.vfs.under(real.rstrip("/") or "/")
        for p in inside:
            sh.vfs.get(p)  # its size has been shown
        size = sum(n.length for n in inside.values())
        kb = max(4, size // 1024) if real != "/" else 11832004
        io.out.write(f"{human(kb * 1024) if 'h' in flags else kb}\t{name}\n")


@cmd("basename", "dirname", "readlink", "realpath")
def basename(sh, argv, io):
    names = [a for a in argv[1:] if not a.startswith("-")]
    if not names:
        io.err.write(f"{argv[0]}: missing operand\n")
        return 1
    if argv[0] == "basename":
        base = names[0].rstrip("/").rsplit("/", 1)[-1]
        io.out.write((base.removesuffix(names[1]) if len(names) > 1 else base) + "\n")
    elif argv[0] == "dirname":
        head = names[0].rstrip("/").rsplit("/", 1)
        io.out.write(((head[0] or "/") if len(head) > 1 else ".") + "\n")
    elif argv[0] == "readlink" and len(argv) == 2:
        node = sh.vfs.get(sh.path(names[0]), follow=False)
        if not node or node.kind != "link":
            return 1
        io.out.write(node.target + "\n")
    else:
        io.out.write(sh.vfs.resolve(sh.path(names[0])) + "\n")


@cmd("dd")
def dd(sh, argv, io):
    args = dict(a.split("=", 1) for a in argv[1:] if "=" in a)
    size = re.fullmatch(r"(\d{1,9})([cwbkKMG]?)B?", args.get("bs", "512"))
    if not size:
        return DELEGATE
    unit = {"": 1, "c": 1, "w": 2, "b": 512, "k": 1024, "K": 1024, "M": 1 << 20, "G": 1 << 30}
    block = int(size[1]) * unit[size[2]]
    source = args.get("if")
    if source in ("/dev/zero", "/dev/urandom", "/dev/random"):
        count = int(args["count"]) if is_number(args.get("count", "")) else 2048
        total, data = min(block * count, 20 << 30), ""
        if "of" not in args:
            sample = sh.read(source)
            data = (sample * 4)[: min(total, 256 * 1024)]
    else:
        content = to_bytes(sh.read(source) if source else io.stdin or "")
        count = int(args["count"]) if is_number(args.get("count", "")) else 1 << 30
        content = content[: block * count]
        data, total = from_raw(content), len(content)
        count = (total + block - 1) // block if block else 0
    if "of" in args:
        sh.vfs.write(sh.path(args["of"]), data, sh.user, size=total if not data else None)
    else:
        io.out.write(data)
    speed = 1.1e9 if source == "/dev/zero" else 4.1e8
    took = max(total / speed, 0.000031)
    sh.sleep(min(took, 3))
    full, part = (total // block, int(bool(total % block))) if block else (0, 0)
    size_text = f"{total} bytes copied"
    if total >= 1000:
        dec, bin_ = total, total
        for u_dec, u_bin, d, b in (("GB", "GiB", 1e9, 1 << 30), ("MB", "MiB", 1e6, 1 << 20), ("kB", "KiB", 1e3, 1 << 10)):  # fmt: skip
            if total >= d:
                show = lambda v: f"{v:.1f}" if v < 10 else f"{v:.0f}"  # noqa: E731
                dec, bin_ = f"{show(total / d)} {u_dec}", f"{show(total / b)} {u_bin}"
                break
        size_text = f"{total} bytes ({dec}, {bin_}) copied"
    io.err.write(f"{full}+{part} records in\n{full}+{part} records out\n{size_text}, {took:.6g} s, {total / took / 1e6:.0f} MB/s\n")  # fmt: skip


# --------------------------------------------------------------------- text tools


@text_filter("sort")
def sort(sh, argv, io):
    parsed = opts(argv, "nrufhVk:t:")
    if parsed is None or "k" in parsed[0] or "t" in parsed[0] or "V" in parsed[0]:
        return DELEGATE
    flags, names = parsed

    def number(line):
        m = re.match(r"\s*(-?\d+(?:\.\d+)?)([KMGT]?)", line)
        return float(m[1]) * 1024 ** " KMGT".index(m[2] or " ") if m else 0.0

    def run(text):
        rows = lines_of(text)
        rows = sorted(set(rows)) if "u" in flags else sorted(rows)
        if "n" in flags or "h" in flags:
            rows.sort(key=number)
        return joined(rows[::-1] if "r" in flags else rows)

    return names, run


@text_filter("uniq")
def uniq(sh, argv, io):
    parsed = opts(argv, "cdui")
    if parsed is None:
        return DELEGATE
    flags, names = parsed

    def run(text):
        rows = []
        for line in sh.meter.each(lines_of(text)):
            if rows and rows[-1][1] == line:
                rows[-1][0] += 1
            else:
                rows.append([1, line])
        if "d" in flags:
            rows = [r for r in rows if r[0] > 1]
        if "u" in flags:
            rows = [r for r in rows if r[0] == 1]
        return joined(f"{n:7d} {line}" if "c" in flags else line for n, line in rows)

    return names[:1], run


@text_filter("cut")
def cut(sh, argv, io):
    parsed = opts(argv, "d:f:c:b:s")
    if parsed is None:
        return DELEGATE
    flags, names = parsed
    spec = flags.get("f") or flags.get("c") or flags.get("b")
    if not spec or not re.fullmatch(r"[\d,-]{1,60}", spec):
        return DELEGATE
    ranges = []
    for item in spec.split(","):
        a, dash, b = item.partition("-")
        if not a and not b:
            return DELEGATE
        ranges.append((int(a or 1), int(b) if b else (10**9 if dash else int(a))))
    # The tool prints in the order of the input, each part once, whatever the order of the list.
    merged: list[list[int]] = []
    for a, b in sorted(ranges):
        if merged and a <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], b)
        elif a <= b:
            merged.append([a, b])
    delim = flags.get("d", "\t")
    if len(delim) != 1:
        io.err.write("cut: the delimiter must be a single character\n")
        return [], lambda text: ""

    def run(text):
        out = []
        for line in sh.meter.each(lines_of(text)):
            if "f" in flags and delim not in line:
                if "s" not in flags:
                    out.append(line)
                continue
            if "f" in flags:
                cells = line.split(delim)
                out.append(delim.join(c for a, b in merged for c in cells[max(0, a - 1) : b]))
            else:
                out.append("".join(line[max(0, a - 1) : b] for a, b in merged))
        return joined(out)

    return names, run


MAX_SET = 300


@cmd("tr")
def tr(sh, argv, io):
    parsed = opts(argv, "dsc")
    if parsed is None or not parsed[1] or "c" in parsed[0] and "d" not in parsed[0]:
        return DELEGATE
    flags, sets = parsed

    def expand(text):
        text = unescape(text[:MAX_SET])[0]
        for name, chars in (("lower", "a-z"), ("upper", "A-Z"), ("digit", "0-9"), ("space", " \t\n\r"), ("alnum", "a-zA-Z0-9"), ("alpha", "a-zA-Z")):  # fmt: skip
            text = text.replace(f"[:{name}:]", chars)
        return re.sub(r"(.)-(.)", lambda m: "".join(map(chr, range(ord(m[1]), min(ord(m[2]), ord(m[1]) + 300) + 1))), text, flags=re.S)  # fmt: skip

    text, first = io.stdin or "", expand(sets[0])
    sh.meter.charge(len(text))
    if "d" in flags:
        members = set(first)
        text = "".join(c for c in text if (c in members) == ("c" in flags))
    elif len(sets) > 1:
        second = expand(sets[1])
        if not second:
            return DELEGATE
        second += second[-1] * (len(first) - len(second))
        text = text.translate({ord(a): b for a, b in zip(first, second, strict=False)})
        first = second
    if "s" in flags:
        members = set(first)
        text = re.sub(r"(.)\1+", lambda m: m[1] if m[1] in members else m[0], text, flags=re.S)
    io.out.write(text)


def count_text(text: str) -> tuple[int, int]:
    """(lines, words)"""
    return text.count("\n"), len(text.split())


@cmd("wc")
def wc(sh, argv, io):
    parsed = opts(argv, "lwcm")
    if parsed is None:
        return DELEGATE
    flags, names = parsed
    status, rows = 0, []
    whole = {p: count_text(p) for p in (FILL_TEXT, ZEROS_TEXT)} if set(flags) != {"c"} else {}
    for name, parts in streams(sh, names, io, "wc", False):
        if parts is None:
            status = 1
            continue
        data = {"l": 0, "w": 0, "c": 0, "m": 0}
        inside = False  # a word goes on from the piece before
        for part in parts:
            if isinstance(part, Blob):
                data["c"] += part.size
                pieces = part.texts() if whole else ()
            else:
                data["c"] += len(to_bytes(part))
                pieces = (part,)
            for piece in sh.meter.each(pieces):
                lines, words = whole.get(piece) or count_text(piece) if len(piece) == PIECE else count_text(piece)  # fmt: skip
                data["l"] += lines
                data["w"] += words - (inside and bool(piece) and not piece[0].isspace())
                data["m"] += len(piece)
                inside = not piece[-1].isspace() if piece else inside
        rows.append(([data[k] for k in "lwmc" if (k in flags if flags else k != "m")], name))
    if len(rows) > 1:
        rows.append(([sum(c) for c in zip(*(r[0] for r in rows), strict=True)], "total"))
    for values, name in rows:
        width = 1 if len(values) == 1 else 7
        tail = f" {name}" if names else ""
        io.out.write(" ".join(f"{v:>{width}}" for v in values) + tail + "\n")
    return status


MAX_PROGRAM = 2000  # characters of a sed or awk program
MAX_XARGS = 128 * 1024  # characters of a command that xargs builds, as GNU
MAX_REGEX = 3000  # size of a compiled expression: the time per character grows with it


class Pattern:
    """A pattern typed by a visitor, run by RE2: its time is linear, `re` can take hours."""

    def __init__(self, pattern: str, ignore: bool, groups: bool = False):
        options = re2.Options()
        options.case_sensitive, options.log_errors, options.max_mem = not ignore, False, 1 << 18
        options.never_capture = not groups  # each group multiplies the work
        self.source, self.ignore = pattern, ignore
        self.compiled = re2.compile(encodable(pattern), options)
        if self.compiled.programsize > MAX_REGEX or self.compiled.groups > 9:
            raise re2.error("Regular expression too big")

    def cost(self, size: int) -> int:
        return (size + 20) * self.compiled.programsize

    def search(self, line: str):
        head = encodable(line[:4000])
        work(self.cost(len(head)))
        return self.compiled.search(head)

    def each(self, head: str):
        """Every match. The search for the next one can read the whole rest of the line."""
        for m in self.compiled.finditer(head):
            work(self.cost(len(head) - m.end()))
            yield m

    def pieces(self, line: str) -> list[str]:
        return [m[0] for m in self.each(encodable(line[:4000])) if m[0]]

    def replace(self, pieces: list, line: str, every: bool, meter) -> str:
        """Substitution whose size is counted before it is built."""
        head, out, last = encodable(line[:4000]), [], 0
        for m in self.each(head):
            groups = [m[p] or "" if isinstance(p, int) else p for p in pieces]
            meter.charge(sum(map(len, groups)) + len(groups))
            out += (head[last : m.start()], *groups)
            last = m.end()
            if not every:
                break
        return "".join(out) + head[last:] + line[4000:]

    def split(self, line: str) -> list[str]:
        cells, last = [], 0
        for m in self.each(encodable(line[:4000])):
            if m.end() > m.start():
                cells.append(line[last : m.start()])
                last = m.end()
        return [*cells, line[last:]]


def encodable(text: str) -> str:
    return text.encode("utf-8", "replace").decode("utf-8")


def basic(pattern: str) -> str:
    """An expression of grep and sed written as an extended one: `\\(`, `\\+` and `\\|` are the special ones."""

    def swap(m) -> str:
        if m[1]:
            return m[1]
        if m[2]:  # a star that has nothing to repeat
            return (m[3] or "") + r"\*"
        return "\\" + m[4] if m[4] else m[0]

    return re.sub(r"\\([|(){}+?])|((?:(?<![\s\S])(\^)?|(?<=\\\()|(?<=\\\|))\*)|\\.|\[\^?\]?(?:\[[:.=]\w+[:.=]\]|[^\]])*\]|([|(){}+?])", swap, pattern, flags=re.S)  # fmt: skip


def safe_regex(pattern, extended, ignore, fixed=False, groups=False) -> Pattern | None:
    """Translate a grep pattern; None if it is not supported (back-references, huge repeats)."""
    if len(pattern) > 1000:
        return None
    if fixed:
        pattern = re2.escape(encodable(pattern))
    else:
        if not extended:
            pattern = basic(pattern)
        pattern = pattern.replace(r"\<", r"\b").replace(r"\>", r"\b")
    try:
        return Pattern(pattern, ignore, groups)
    except re2.error:
        return None


@cmd("grep", "egrep", "fgrep")
def grep(sh, argv, io):
    parsed = opts(argv, "EFGPivcnlqosrRwxhHae:A:B:C:m:", ["color=", "include="])
    if parsed is None or any(k in parsed[0] for k in "PABCmx") or "include" in parsed[0]:
        return DELEGATE
    flags, names = parsed
    if "e" in flags:
        pattern = flags["e"]
    elif names:
        pattern = names.pop(0)
    else:
        io.err.write("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")  # fmt: skip
        return 2
    regex = safe_regex(pattern, "E" in flags or argv[0] == "egrep", "i" in flags, "F" in flags or argv[0] == "fgrep")  # fmt: skip
    if regex is None:
        return too_big(argv, pattern, io)
    if "w" in flags:
        try:
            regex = Pattern(rf"\b(?:{regex.source})\b", regex.ignore)
        except re2.error:
            return DELEGATE
    if "r" in flags or "R" in flags:
        roots, names = names or ["."], []
        for root in roots:
            base = sh.vfs.resolve(sh.path(root))
            node = sh.vfs.get(base)
            if node and node.kind == "file":
                names.append(root)
                continue
            for p, n in sh.vfs.under(base).items():
                if n.kind == "file" and not n.binary and sh.vfs.allowed(n, sh.user, 4):
                    names.append(root.rstrip("/") + p[len(base.rstrip("/")) :])
    hit, many = False, len(names) > 1 or "r" in flags or "H" in flags
    status, known = 0, {}  # programs share their lines: each one is looked at once
    for name, parts in streams(sh, names, io, "grep"):
        if parts is None:
            status = 2
            continue
        tag = f"{name}:" if many and "h" not in flags else ""
        binary = "a" not in flags and any(isinstance(p, Blob) or "\0" in p for p in parts)
        if any(isinstance(p, Blob) for p in parts):
            found = []
            for n, line in enumerate(sh.meter.each(lines_of_parts(parts)), 1):
                fits = known.get(line)
                if fits is None:
                    fits = bool(regex.search(line))
                    if len(known) < 5000:
                        known[line] = fits
                if fits != ("v" in flags):
                    found.append((n, line))
                    if "q" in flags or "l" in flags or binary and "c" not in flags:
                        break
        else:
            rows = enumerate(sh.meter.each(lines_of("".join(parts))), 1)
            found = [(n, line) for n, line in rows if bool(regex.search(line)) != ("v" in flags)]
        hit = hit or bool(found)
        if "q" in flags:
            continue
        if "l" in flags:
            if found:
                io.out.write(name + "\n")
        elif "c" in flags:
            io.out.write(f"{tag}{len(found)}\n")
        elif binary:
            io.out.write(f"grep: {name if name != '-' else '(standard input)'}: binary file matches\n" if found else "")  # fmt: skip
        else:
            for n, line in found:
                mark = f"{tag}{n}:" if "n" in flags else tag
                for piece in regex.pieces(line) if "o" in flags else [line]:  # fmt: skip
                    io.out.write(f"{mark}{piece}\n")
    return 0 if hit and ("q" in flags or not status) else status or 1


def lines_of_parts(parts):
    """The lines of texts and programs, one at a time."""
    rest = ""
    for part in parts:
        for piece in part.texts() if isinstance(part, Blob) else (part,):
            rows = (rest + piece if len(rest) < MAX_BINARY else piece).split("\n")
            rest = rows.pop()
            yield from rows
    if rest:
        yield rest


def too_big(argv, pattern: str, io):
    """An expression that RE2 refuses: a long one gets the message of the tool, a short one a model."""
    if len(pattern) < 200:
        return DELEGATE
    io.err.write(f"{argv[0]}: regular expression too big\n")
    return 2


@cmd("tee")
def tee(sh, argv, io):
    text = io.stdin or ""
    for name in [a for a in argv[1:] if not a.startswith("-")]:
        sh.meter.charge(len(text))
        try:
            sh.vfs.write(sh.path(name), text, sh.user, append="-a" in argv)
        except VfsError as exc:
            io.err.write(f"tee: {name}: {exc.message}\n")
    io.out.write(text)


@cmd("rev", "tac")
def rev(sh, argv, io):
    for _name, text in inputs(sh, [a for a in argv[1:] if not a.startswith("-")], io, argv[0]):
        rows = lines_of(text or "")
        io.out.write(joined(rows[::-1] if argv[0] == "tac" else [r[::-1] for r in rows]))


@cmd("seq")
def seq(sh, argv, io):
    nums = argv[1:]
    if not nums or len(nums) > 3 or not all(re.fullmatch(r"-?\d{1,9}", n) for n in nums):
        return DELEGATE
    values = list(map(int, nums))
    first, step, last = (1, 1, values[0]) if len(values) == 1 else (values[0], 1, values[1]) if len(values) == 2 else values  # fmt: skip
    if not step:
        return DELEGATE
    io.out.write(joined(map(str, range(first, last + (1 if step > 0 else -1), step)[:200_000])))


@cmd("yes")
def yes(sh, argv, io):
    line = (" ".join(argv[1:]) or "y") + "\n"
    for _ in range(200):
        io.out.write(line)


@cmd("base64")
def b64(sh, argv, io):
    parsed = opts(argv, "dDw:i", ["decode", "wrap="])
    if parsed is None:
        return DELEGATE
    flags, names = parsed
    for _name, text in inputs(sh, names, io, "base64"):
        if text is None:
            return 1
        if any(k in flags for k in ("d", "D", "decode")):
            clean = re.sub(r"\s", "", text)
            good = re.match(r"[A-Za-z0-9+/]*={0,2}", clean)[0]
            data = base64.b64decode(good[: len(good) // 4 * 4])
            io.out.write(data.decode("utf-8", "surrogateescape"))
            if good != clean or len(clean) % 4:
                io.err.write("base64: invalid input\n")
                return 1
        else:
            data = base64.b64encode(text.encode("utf-8", "surrogateescape")).decode()
            asked = str(flags.get("w", flags.get("wrap", 76)))
            if not is_number(asked):
                io.err.write(f"base64: invalid wrap size: ‘{asked}’\n")
                return 1
            wrap = int(asked)
            rows = [data[i : i + wrap] for i in range(0, len(data), wrap)] if wrap else [data]
            io.out.write("\n".join(rows) + ("\n" if wrap and data else ""))


@cmd("md5sum", "sha1sum", "sha224sum", "sha256sum", "sha512sum")
def hashes(sh, argv, io):
    names, status = [a for a in argv[1:] if not a.startswith("-") or a == "-"], 0
    if len(names) + 1 != len(argv):
        return DELEGATE
    for name, parts in streams(sh, names, io, argv[0], False):
        if parts is None:
            status = 1
            continue
        known = getattr(parts[0], "prints", {}).get(argv[0][:-3]) if len(parts) == 1 else None
        if known:  # a file too large to be held here, whose bytes the server has seen
            io.out.write(f"{known}  {name}\n")
            continue
        digest = hashlib.new(argv[0][:-3], usedforsecurity=False)
        for part in parts:
            for piece in sh.meter.each(part.raw() if isinstance(part, Blob) else (to_bytes(part),)):
                digest.update(piece)
        io.out.write(f"{digest.hexdigest()}  {name}\n")
    return status


# --------------------------------------------------------------------- system facts


@cmd("uname")
def uname(sh, argv, io):
    parsed = opts(
        argv, "asnrvmpio", ["all", "kernel-name", "nodename", "kernel-release", "machine"]
    )
    if parsed is None:
        return DELEGATE
    flags = {{"all": "a", "kernel-name": "s", "nodename": "n", "kernel-release": "r", "machine": "m"}.get(k, k) for k in parsed[0]}  # fmt: skip
    facts = {**sh.persona.uname, "p": "unknown", "i": "unknown"}
    keys = "snrvmo" if "a" in flags else [k for k in "snrvmpio" if k in (flags or {"s"})]
    io.out.write(" ".join(facts[k] for k in keys) + "\n")


@cmd("arch")
def arch(sh, argv, io):
    io.out.write("x86_64\n")


@cmd("hostname", "dnsdomainname", "domainname")
def hostname(sh, argv, io):
    if argv[0] != "hostname" or "-d" in argv:
        io.out.write(sh.persona.domain + "\n")
    elif "-I" in argv or "-i" in argv:
        io.out.write(sh.persona.private_ip + " \n")
    elif "-f" in argv or "--fqdn" in argv:
        io.out.write(f"{sh.persona.hostname}.{sh.persona.domain}\n")
    elif len(argv) > 1 and not argv[1].startswith("-"):
        if sh.user != "root":
            io.err.write("hostname: you must be root to change the host name\n")
            return 1
    else:
        io.out.write(sh.persona.hostname + "\n")


@cmd("whoami", "logname")
def whoami(sh, argv, io):
    io.out.write(sh.user + "\n")


@cmd("id", "groups")
def id_(sh, argv, io):
    names = [a for a in argv[1:] if not a.startswith("-")]
    user = names[0] if names else sh.user
    ids = sh.ids(user)
    if ids is None:
        io.err.write(f"{argv[0]}: ‘{user}’: no such user\n")
        return 1
    uid, gid = ids
    table = group_table(sh)
    group = next((n for n, (number, _m) in table.items() if number == gid), user)
    extra = [(number, n) for n, (number, members) in table.items() if user in members and number != gid]  # fmt: skip
    flags = {c for a in argv[1:] if a.startswith("-") for c in a[1:]}
    if argv[0] == "groups":
        io.out.write(" ".join([group, *(n for _, n in extra)]) + "\n")
    elif "u" in flags:
        io.out.write((user if "n" in flags else str(uid)) + "\n")
    elif "g" in flags:
        io.out.write((group if "n" in flags else str(gid)) + "\n")
    elif "G" in flags:
        io.out.write(" ".join([group if "n" in flags else str(gid), *(n if "n" in flags else str(g) for g, n in extra)]) + "\n")  # fmt: skip
    else:
        groups = ",".join(f"{g}({n})" for g, n in [(gid, group), *extra])
        io.out.write(f"uid={uid}({user}) gid={gid}({group}) groups={groups}\n")


def uptime_text(sh):
    up = int(time.time() - sh.persona.boot_time)
    days, hours, minutes = up // 86400, up % 86400 // 3600, up % 3600 // 60
    return f"{days} day{'s' if days != 1 else ''}, {hours:2d}:{minutes:02d}"


def uptime_line(sh):
    load = sh.persona.load().replace(" ", ", ")
    return f" {sh.persona.now():%H:%M:%S} up {uptime_text(sh)},  1 user,  load average: {load}\n"


@cmd("uptime")
def uptime(sh, argv, io):
    if "-p" in argv:
        up = int(time.time() - sh.persona.boot_time)
        weeks, days = divmod(up // 86400, 7)
        parts = [(weeks, "week"), (days, "day"), (up % 86400 // 3600, "hour"), (up % 3600 // 60, "minute")]  # fmt: skip
        io.out.write("up " + ", ".join(f"{n} {w}{'s' if n != 1 else ''}" for n, w in parts if n) + "\n")  # fmt: skip
    elif "-s" in argv:
        io.out.write(f"{datetime.fromtimestamp(sh.persona.boot_time, UTC):%Y-%m-%d %H:%M:%S}\n")
    else:
        io.out.write(uptime_line(sh))


@cmd("w", "who", "users")
def who(sh, argv, io):
    start = datetime.fromtimestamp(sh.started, UTC)
    if argv[0] == "users":
        io.out.write(sh.user + "\n")
    elif argv[0] == "who":
        io.out.write(f"{sh.user:<8} pts/0        {start:%Y-%m-%d %H:%M} ({sh.client})\n")
    else:
        io.out.write(
            uptime_line(sh)
            + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            f"{sh.user:<8} pts/0    {sh.client:<16} {start:%H:%M}    0.00s  0.03s  0.00s w\n"
        )


@cmd("last", "lastlog")
def last(sh, argv, io):
    start = datetime.fromtimestamp(sh.started, UTC)
    boot = datetime.fromtimestamp(sh.persona.boot_time, UTC)
    rows = [f"{sh.user:<8} pts/0        {sh.client:<16} {start:%a %b %e %H:%M}   still logged in"]
    when = start
    for i in range(1, 5):
        when -= timedelta(hours=stable_int(f"last{i}", 20, 60))
        minutes = stable_int(f"dur{i}", 2, 58)
        rows.append(f"deploy   pts/0        {sh.persona.gateway:<16} {when:%a %b %e %H:%M} - {when + timedelta(minutes=minutes):%H:%M}  (00:{minutes:02d})")  # fmt: skip
    if argv[0] == "lastlog":
        seen = {"root" if sh.user == "root" else sh.user: (sh.client, start)}
        if sh.user != "deploy":
            seen["deploy"] = (sh.persona.gateway, start - timedelta(hours=stable_int("last1", 20, 60)))  # fmt: skip
        only = argv[argv.index("-u") + 1] if "-u" in argv[:-1] else ""
        io.out.write(
            "Username         Port     From                                       Latest\n"
        )
        for line in sh.passwd().splitlines()[:200]:
            name = line.split(":")[0]
            if only and name != only:
                continue
            at = seen.get(name)
            io.out.write(f"{name:<16} pts/0    {at[0]:<42} {at[1]:%a %b %e %H:%M:%S +0000 %Y}\n" if at else f"{name:<16} {'':8} {'':42} **Never logged in**\n")  # fmt: skip
        return 0
    rows.append(f"reboot   system boot  6.1.0-40-amd64   {boot:%a %b %e %H:%M}   still running")
    limit = next((int(a[1:]) for a in argv[1:] if re.fullmatch(r"-\d{1,4}", a)), None)
    if "-n" in argv and is_number(argv[-1]):
        limit = int(argv[-1])
    io.out.write(joined(rows[:limit]) + f"\nwtmp begins {boot - timedelta(days=30):%a %b %e %H:%M:%S %Y}\n")  # fmt: skip


@cmd("date")
def date(sh, argv, io):
    now = sh.persona.now()
    args = [a for a in argv[1:] if a not in ("-u", "--utc")]
    if not args:
        io.out.write(f"{now:%a %b %e %H:%M:%S UTC %Y}\n")
    elif len(args) == 1 and args[0].startswith("+"):
        text = args[0][1:].replace("%s", str(int(now.timestamp()))).replace("%N", f"{now.microsecond}000")  # fmt: skip
        text = re.sub(r"%([^aAbBcdDeFHIjklmMnpPrRStTuUwWxXyYzZ%])", r"%%\1", text)
        text = text.replace("%F", "%Y-%m-%d").replace("%T", "%H:%M:%S").replace("%R", "%H:%M")
        text = text.replace("%D", "%m/%d/%y").replace("%e", f"{now.day:2d}").replace("%n", "\n")
        text = text.replace("%k", f"{now.hour:2d}").replace("%P", f"{now:%p}".lower())
        try:
            io.out.write(now.strftime(re.sub(r"%[lrtu]", "", text)) + "\n")
        except ValueError:
            return DELEGATE
    else:
        return DELEGATE


@cmd("top")
def top(sh, argv, io):
    if "-b" not in "".join(argv[1:]) and "-bn" not in " ".join(argv):
        if sh.interactive and io.tty_in:
            return DELEGATE
        io.err.write("top: failed tty get\n")
        return 1
    m = {k: v / 1024 for k, v in sh.persona.memory().items()}
    io.out.write(
        f"top -{uptime_line(sh)}Tasks: {len(PROCESSES) + 4:3d} total,   1 running, {len(PROCESSES) + 3:3d} sleeping,   0 stopped,   0 zombie\n"  # fmt: skip
        "%Cpu(s):  0.0 us,  3.1 sy,  0.0 ni, 96.9 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st \n"
        f"MiB Mem : {m['total']:8.1f} total, {m['free']:8.1f} free, {m['used']:8.1f} used, {m['cache']:8.1f} buff/cache     \n"  # fmt: skip
        f"MiB Swap:      0.0 total,      0.0 free,      0.0 used. {m['available']:8.1f} avail Mem \n\n"
        "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
    )
    for p in PROCESSES:
        name = p[8].strip("[]").split()[0].rsplit("/", 1)[-1].rstrip(":")
        io.out.write(f"{p[0]:7d} {p[1]:<8}  20   0 {p[6]:7d} {p[7]:6d} {p[7] * 2 // 3:6d} S   {p[4]}   {p[5]}   0:{stable_int(name, 0, 59):02d}.{stable_int(name + 'c', 0, 99):02d} {name}\n")  # fmt: skip


@cmd("free")
def free(sh, argv, io):
    parsed = opts(argv, "bkmghtwls:c:", ["mega", "giga", "human"])
    if parsed is None:
        return DELEGATE
    flags, m = parsed[0], sh.persona.memory()
    if "h" in flags or "human" in flags:

        def show(kb):
            return (
                "0B" if not kb else f"{kb / 1048576:.1f}Gi" if kb >= 1048576 else f"{kb // 1024}Mi"
            )
    else:
        div = 1024 if "m" in flags else 1048576 if "g" in flags else 1

        def show(kb):
            return str(kb * 1024 if "b" in flags else kb // div)

    io.out.write(
        "               total        used        free      shared  buff/cache   available\n"
    )
    row = [m["total"], m["used"], m["free"], 1120, m["cache"], m["available"]]
    io.out.write("Mem:    " + "".join(f"{show(v):>12}" for v in row) + "\n")
    io.out.write("Swap:   " + "".join(f"{show(0):>12}" for _ in range(3)) + "\n")


@cmd("nproc")
def nproc(sh, argv, io):
    io.out.write(f"{CPU_COUNT}\n")


@cmd("lscpu")
def lscpu(sh, argv, io):
    if len(argv) > 1:
        return DELEGATE
    rows = [("Architecture", "x86_64"), ("  CPU op-mode(s)", "32-bit, 64-bit"), ("  Address sizes", "40 bits physical, 48 bits virtual"), ("  Byte Order", "Little Endian"), ("CPU(s)", CPU_COUNT), ("  On-line CPU(s) list", f"0-{CPU_COUNT - 1}"), ("Vendor ID", "GenuineIntel"), ("  Model name", CPU_MODEL), ("    CPU family", 6), ("    Model", 85), ("    Thread(s) per core", 1), ("    Core(s) per socket", CPU_COUNT), ("    Socket(s)", 1), ("    Stepping", 7), ("    BogoMIPS", "4190.15"), ("Virtualization features", ""), ("  Hypervisor vendor", "KVM"), ("  Virtualization type", "full"), ("Caches (sum of all)", ""), ("  L1d", "64 KiB (2 instances)"), ("  L1i", "64 KiB (2 instances)"), ("  L2", "8 MiB (2 instances)"), ("  L3", "16 MiB (1 instance)"), ("NUMA", ""), ("  NUMA node(s)", 1), ("  NUMA node0 CPU(s)", f"0-{CPU_COUNT - 1}")]  # fmt: skip
    io.out.write("".join(f"{k + ':':<26}{v}".rstrip() + "\n" for k, v in rows))


@cmd("df")
def df(sh, argv, io):
    parsed = opts(argv, "hTkmiaP", ["human-readable", "total"])
    if parsed is None or any(k in parsed[0] for k in ("i", "T", "total")):
        return DELEGATE
    rows = [("udev", 1980692, 0, "/dev"), ("tmpfs", 401804, 1120, "/run"), ("/dev/sda1", 41105468, 11832004, "/"), ("tmpfs", 2009016, 0, "/dev/shm"), ("tmpfs", 5120, 0, "/run/lock"), ("tmpfs", 401800, 0, "/run/user/0")]  # fmt: skip
    if parsed[1]:
        rows = [r for r in rows if r[3] == "/"]
    easy = "h" in parsed[0] or "human-readable" in parsed[0]
    io.out.write("Filesystem      Size  Used Avail Use% Mounted on\n" if easy else "Filesystem     1K-blocks     Used Available Use% Mounted on\n")  # fmt: skip
    for name, size, used, where in rows:
        avail = size - used - (size // 20 if where == "/" else 0)
        percent = f"{-(-used * 100 // (used + avail))}%"
        if easy:
            show = lambda kb: human(kb * 1024) if kb else "0"  # noqa: E731
            io.out.write(f"{name:<15} {show(size):>4} {show(used):>5} {show(avail):>5} {percent:>4} {where}\n")  # fmt: skip
        else:
            io.out.write(f"{name:<14} {size:>9} {used:>8} {avail:>9} {percent:>4} {where}\n")


@cmd("mount")
def mount(sh, argv, io):
    if len(argv) > 1:
        if sh.user != "root":
            io.err.write("mount: only root can do that\n")
            return 32
        return DELEGATE
    for line in sh.read("/proc/mounts").splitlines():
        dev, where, kind, flags, *_ = line.split()
        io.out.write(f"{dev} on {where} type {kind} ({flags})\n")


@cmd("ifconfig", "ip")
def ifconfig(sh, argv, io):
    p, words = sh.persona, [a for a in argv[1:] if not a.startswith("-")]
    net = p.private_ip.rsplit(".", 1)[0]
    if argv[0] == "ip":
        if not words:
            return DELEGATE
        if "addr".startswith(words[0]) or words[0] == "address":
            if len(words) > 2:
                return DELEGATE
            io.out.write(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"
                "2: ens18: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                f"    link/ether {p.mac} brd ff:ff:ff:ff:ff:ff\n    altname enp0s18\n"
                f"    inet {p.private_ip}/24 brd {net}.255 scope global ens18\n"
                "       valid_lft forever preferred_lft forever\n"
            )
            return 0
        if words[0] in ("r", "ro", "route") and len(words) < 3:
            io.out.write(f"default via {p.gateway} dev ens18 onlink \n{net}.0/24 dev ens18 proto kernel scope link src {p.private_ip} \n")  # fmt: skip
            return 0
        return DELEGATE
    if words and words[0] not in ("ens18",):
        return DELEGATE
    rx = int((time.time() - p.boot_time) * 911)
    io.out.write(
        f"ens18: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {p.private_ip}  netmask 255.255.255.0  broadcast {net}.255\n"
        f"        ether {p.mac}  txqueuelen 1000  (Ethernet)\n        RX packets {rx // 420}  bytes {rx} ({rx / 1048576:.1f} MiB)\n"
        "        RX errors 0  dropped 0  overruns 0  frame 0\n"
        f"        TX packets {rx // 610}  bytes {rx // 3} ({rx / 3145728:.1f} MiB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
    )
    if not words:
        io.out.write(
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        loop  txqueuelen 1000  (Local Loopback)\n"
            "        RX packets 18230  bytes 1922040 (1.8 MiB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n"
            "        TX packets 18230  bytes 1922040 (1.8 MiB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
        )


@cmd("netstat", "ss")
def netstat(sh, argv, io):
    flags = "".join(argv[1:]).replace("-", "")
    if not re.fullmatch(r"[tulnpaH46]*", flags):
        return DELEGATE
    peer, mine, root = f"{sh.client}:{sh.client_port}", f"{sh.persona.private_ip}:22", sh.user == "root"  # fmt: skip
    listen = [("0.0.0.0:22", 571, "sshd"), ("0.0.0.0:80", 604, "nginx"), ("0.0.0.0:443", 604, "nginx"), ("127.0.0.1:3306", 688, "mariadbd")]  # fmt: skip
    listen = [x for x in listen if not stopped(sh, SERVICE_OF[x[1]])]
    if argv[0] == "ss":
        io.out.write("State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process\n")
        for addr, pid, name in listen if "l" in flags or "a" in flags else []:
            who = f'  users:(("{name}",pid={pid},fd=3))' if root and "p" in flags else ""
            io.out.write(f"LISTEN  0       128     {addr:>19}    {'0.0.0.0:*':>17}{who}\n")
        if "l" not in flags:
            io.out.write(f"ESTAB   0       0       {mine:>19}    {peer:>17}\n")
        return 0
    head = "Active Internet connections " + ("(only servers)" if "l" in flags else "(servers and established)" if "a" in flags else "(w/o servers)")  # fmt: skip
    prog = "p" in flags
    io.out.write(f"{head}\nProto Recv-Q Send-Q Local Address           Foreign Address         State      {' PID/Program name' if prog else ''}\n")  # fmt: skip
    for addr, pid, name in listen if "l" in flags or "a" in flags else []:
        who = (f" {pid}/{name}" if root else " -") if prog else ""
        io.out.write(f"tcp        0      0 {addr:<23} {'0.0.0.0:*':<23} LISTEN     {who}\n")
    if "l" not in flags:
        io.out.write(
            f"tcp        0      0 {mine:<23} {peer:<23} ESTABLISHED{' -' if prog else ''}\n"
        )


@cmd("crontab")
def crontab(sh, argv, io):
    path = f"/var/spool/cron/crontabs/{sh.user}"
    node = sh.vfs.get(path)
    args = argv[1:]
    if "-l" in args:
        if node is None:
            io.err.write(f"no crontab for {sh.user}\n")
            return 1
        io.out.write(sh.disclose(node))
        return 0
    if "-r" in args:
        if node:
            sh.vfs.remove(path, "root")
        else:
            io.err.write(f"no crontab for {sh.user}\n")
        return int(node is None)
    if "-e" in args:
        return DELEGATE
    names = [a for a in args if a != "-"]
    text = sh.read(names[0]) if names else io.stdin or ""
    sh.vfs.write(path, text, "root")
    sh.vfs.chattr(path, "root", mode=0o600, owner=sh.user, group="crontab")
    sh.emit("persistence", {"kind": "crontab", "content": text[:2000]})


@cmd("passwd")
def passwd(sh, argv, io):
    names = [a for a in argv[1:] if not a.startswith("-")]
    user = names[0] if names else sh.user
    if user != sh.user and sh.user != "root":
        io.err.write(f"passwd: You may not view or modify password information for {user}.\n")
        return 1
    if sh.ids(user) is None:
        io.err.write(f"passwd: user '{user}' does not exist\n")
        return 1
    if not io.tty_in and io.stdin:
        rows = [*io.stdin.split("\n"), "", ""]
        io.err.write("New password: Retype new password: ")
        first, second = rows[-4:-2] if sh.user != "root" and len(rows) > 4 else rows[:2]
    else:
        if sh.user != "root":
            io.out.write(f"Changing password for {user}.\n")
            if sh.ask("Current password: ") is None:
                return 10
        first = sh.ask("New password: ")
        second = sh.ask("Retype new password: ")
    if not first or first != second:
        io.err.write("Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n")  # fmt: skip
        return 10
    sh.emit("credential", {"username": user, "password": first, "via": "passwd"})
    io.err.write("passwd: password updated successfully\n")


@cmd("chpasswd")
def chpasswd(sh, argv, io):
    if sh.user != "root":
        io.err.write("chpasswd: Permission denied.\nchpasswd: cannot lock /etc/passwd; try again later.\n")  # fmt: skip
        return 1
    for n, line in enumerate((io.stdin or "").splitlines(), 1):
        user, colon, password = line.partition(":")
        if not colon:
            io.err.write(f"chpasswd: line {n}: missing new password\n")
            return 1
        if sh.ids(user) is None:
            io.err.write(f"chpasswd: (user {user}) pam_chauthtok() failed, error:\nAuthentication token manipulation error\n")  # fmt: skip
            return 1
        sh.emit("credential", {"username": user, "password": password, "via": "chpasswd"})


@cmd("useradd", "adduser")
def useradd(sh, argv, io):
    values, args, extra, extra_flags = {}, argv[1:], [], ""
    while args:
        arg = args.pop(0)
        if m := re.fullmatch(r"-([mMNorUD]+)([dsgGupce]?)(.*)", arg):  # `-ou 0`, `-mk`
            extra_flags += m[1]
            if not m[2]:
                continue
            arg = "-" + m[2]
            if m[3]:
                args.insert(0, m[3])
        if arg in ("-d", "-s", "-g", "-G", "-u", "-p", "-c", "-e", "--gecos", "--home", "--shell"):
            values[arg] = args.pop(0) if args else ""
        elif not arg.startswith("-"):
            extra.append(arg)
    if not extra:
        return DELEGATE
    user = extra[0]
    if sh.user != "root":
        io.err.write("useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.\n" if argv[0] == "useradd" else "adduser: Only root may add a user or group to the system.\n")  # fmt: skip
        return 1
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}\$?", user):
        io.err.write(f"useradd: invalid user name '{user}': use --badname to ignore\n")
        return 3
    if sh.ids(user):
        io.err.write(f"useradd: user '{user}' already exists\n")
        return 9
    taken = {line.split(":")[2] for line in sh.passwd().splitlines() if line.count(":") >= 3}
    if values.get("-u") in taken and "o" not in extra_flags:
        io.err.write(f"useradd: UID {values['-u']} is not unique\n")
        return 4
    table = group_table(sh)
    main = values.get("-g", "")
    if main and not is_number(main) and main not in table:
        io.err.write(f"useradd: group '{main[:100]}' does not exist\n")
        return 6
    uid = values.get("-u") if is_number(values.get("-u", "")) else str(1002 + len(sh.vfs.overlay) % 50)  # fmt: skip
    gid = uid if not main else main if is_number(main) else str(table[main][0])
    home, shell = values.get("-d") or f"/home/{user}", values.get("-s") or ("/bin/bash" if argv[0] == "adduser" else "/bin/sh")  # fmt: skip
    sh.vfs.write("/etc/passwd", f"{user}:x:{uid}:{gid}:{values.get('-c', '')}:{home}:{shell}\n", "root", append=True)  # fmt: skip
    if argv[0] == "adduser" or "m" in extra_flags:
        sh.vfs.mkdir(home, "root", True)
        sh.vfs.chattr(home, "root", owner=user, group=user)
    if user not in table and not main:
        sh.vfs.write("/etc/group", f"{user}:x:{uid}:\n", "root", append=True)
    wanted = [g for g in values.get("-G", "").split(",") if g in table]
    if wanted:
        join_group(sh, user, wanted)
    sh.emit("persistence", {"kind": "account", "content": user})
    if argv[0] == "adduser":
        io.out.write(f"Adding user `{user}' ...\nAdding new group `{user}' ({uid}) ...\nAdding new user `{user}' ({uid}) with group `{user} ({uid})' ...\nCreating home directory `{home}' ...\nCopying files from `/etc/skel' ...\n")  # fmt: skip


@cmd("getent")
def getent(sh, argv, io):
    if len(argv) < 2 or argv[1] not in ("passwd", "group", "hosts"):
        return DELEGATE
    if argv[1] == "hosts" and len(argv) > 2:
        found = neighbour(sh, argv[2])
        if found:
            io.out.write(f"{found[1]:<15} {found[0]}.{sh.persona.domain} {found[0]}\n")
            return 0
    rows = lines_of(sh.read("/etc/" + argv[1]))
    if len(argv) > 2:
        rows = [r for r in rows if r.split(":")[0] == argv[2]]
    io.out.write(joined(rows))
    return 0 if rows else 2


@cmd("clear", "reset")
def clear(sh, argv, io):
    if not io.piped:
        io.out.write("\x1b[H\x1b[2J\x1b[3J")


@cmd("sync", "mesg", "stty")
def noop(sh, argv, io):
    return 0


@cmd("tty")
def tty(sh, argv, io):
    io.out.write("/dev/pts/0\n" if sh.interactive else "not a tty\n")
    return 0 if sh.interactive else 1


@cmd("reboot", "poweroff", "halt", "shutdown")
def reboot(sh, argv, io):
    if sh.user != "root":
        io.err.write("Failed to set wall message, ignoring: Interactive authentication required.\nCall to Reboot failed: Interactive authentication required.\n")  # fmt: skip
        return 1
    sh.stack.clear()
    sh.halted = True
    raise ExitShell(0)


# --------------------------------------------------------------------- downloads: recorded, never made


def parse_url(text):
    if "://" not in text:
        text = "http://" + text
    try:
        url = urlsplit(text)
        port = url.port or {"https": 443, "ftp": 21}.get(url.scheme, 80)
    except ValueError:
        return None
    return (url, port) if url.hostname else None


def resolves(host: str) -> bool:
    """Names that no resolver answers must fail here too (RFC 2606, RFC 6761), or it shows."""
    if is_address(host) or host == "localhost":
        return True
    return "." in host.strip(".") and not host.lower().rstrip(".").endswith(
        (".invalid", ".test", ".local", ".localhost", ".internal")
    )


def is_self(sh, host: str) -> bool:
    me = sh.persona.hostname
    return host in ("localhost", "127.0.0.1", "::1", sh.persona.private_ip, me, f"{me}.{sh.persona.domain}")  # fmt: skip


def neighbour(sh, host: str) -> tuple[str, str, list[dict]] | None:
    """(name, address, services) of a machine of the fictional company."""
    stage = sh.vfs.stage
    if stage:
        found = stage.host(host)
    else:
        short = host.lower().rstrip(".").removesuffix("." + sh.persona.domain)
        known = sh.persona.neighbours()
        found = next(((n, a, []) for n, a in known.items() if short in (n, a)), None)
    if found and found[0] == sh.persona.hostname:
        return None
    if found:
        sh.vfs.seen.add("host", found[0])
    elif not is_self(sh, host) and (not resolves(host) or absent(sh, host) or host.endswith("." + sh.persona.domain)):  # fmt: skip
        sh.vfs.seen.add("nohost", host[:200])
    return found


def absent(sh, host: str) -> bool:
    """An address of the company's own network where nothing answers. The router does not say so: ARP does."""
    net = sh.persona.private_ip.rsplit(".", 1)[0]
    return (
        bool(sh.persona.neighbours())
        and re.fullmatch(re.escape(net) + r"\.\d{1,3}", host) is not None
    )


REASON = {200: "OK", 403: "Forbidden", 404: "Not Found"}


def web_page(sh, found, url, port) -> tuple[int, str] | None:
    """(status, body) from a machine prepared by the director; None if nothing listens there."""
    service = next((s for s in found[2] if s["port"] == port and (s["pages"] or s["name"].startswith("http"))), None)  # fmt: skip
    if service is None:
        return None
    if not service["pages"]:
        return 403, "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx/1.22.1</center>\r\n</body>\r\n</html>\r\n"  # fmt: skip
    body = service["pages"].get(url.path or "/")
    if body is None:
        return 404, "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.22.1</center>\r\n</body>\r\n</html>\r\n"  # fmt: skip
    return 200, body


def own_page(sh, url) -> str | None:
    """What this machine's own web server would answer."""
    try:
        page = sh.vfs.read("/var/www/html/" + (url.path.strip("/") or "index.html"), "root")
        return sh.disclose(page)
    except VfsError:
        return None


def fake_address(host):
    if is_address(host):
        return host
    first = (23, 45, 51, 80, 91, 104, 141, 151, 185, 193)[stable_int(host, 0, 9)]
    return f"{first}." + ".".join(str(stable_int(host + k, 2, 253)) for k in "abc")


def store_download(sh, url, path):
    size = stable_int("size" + url, 9000, 180000)
    text = url.split("?")[0].endswith((".sh", ".txt", ".py", ".pl", ".html"))
    if text:
        size = stable_int("size" + url, 700, 6200)
    return sh.vfs.write(
        path, "", sh.user, origin="url:" + url[:500], size=size, binary=not text
    ).size


@cmd("wget")
def wget(sh, argv, io):
    args, urls, target, quiet, folder = argv[1:], [], None, False, ""
    while args:
        arg = args.pop(0)
        if arg in ("-O", "--output-document", "-P", "-T", "-t", "-U", "-o", "--timeout", "--tries", "--header") and args:  # fmt: skip
            value = args.pop(0)
            target = value if arg in ("-O", "--output-document") else target
            folder = value if arg == "-P" else folder
        elif "O" in re.match(r"-?[a-zA-Z]*", arg)[0] and arg[0] == "-" and " " not in arg:
            quiet = quiet or "q" in arg.split("O")[0]
            target = arg.split("O", 1)[1] or (args.pop(0) if args else None)
        elif re.fullmatch(r"-(q|nv)[a-zA-Z]*", arg) or arg in ("--quiet", "--no-verbose"):
            quiet = True
        elif not arg.startswith("-"):
            urls.append(arg)
    if not urls:
        io.err.write("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")  # fmt: skip
        return 1
    for raw in urls:
        parsed = parse_url(raw)
        if not parsed:
            io.err.write(f"{raw}: Invalid host name.\n")
            return 1
        url, port = parsed
        full = url.geturl() if url.path else url.geturl() + "/"
        sh.emit("url", {"url": full, "tool": "wget"})
        found = neighbour(sh, url.hostname)
        page = web_page(sh, found, url, port) if found else None
        if not page and (found or absent(sh, url.hostname)):
            sh.sleep(0.2)
            if not found or found[0] in sh.persona.neighbours():
                why = "Connection timed out" if found else "No route to host"
                if not quiet:
                    io.err.write(f"--{sh.persona.now():%Y-%m-%d %H:%M:%S}--  {full}\nConnecting to {url.hostname}:{port}... failed: {why}.\n")  # fmt: skip
                return 4
            if not quiet:
                io.err.write(f"--{sh.persona.now():%Y-%m-%d %H:%M:%S}--  {full}\nConnecting to {url.hostname} ({url.hostname})|{found[1]}|:{port}... failed: Connection refused.\n")  # fmt: skip
            return 4
        if not found and not resolves(url.hostname) and not is_self(sh, url.hostname):
            if not quiet:
                io.err.write(f"--{sh.persona.now():%Y-%m-%d %H:%M:%S}--  {full}\nResolving {url.hostname} ({url.hostname})... failed: Name or service not known.\n")  # fmt: skip
                io.err.write(f"wget: unable to resolve host address ‘{url.hostname}’\n")
            return 4
        name = target or url.path.rsplit("/", 1)[-1] or "index.html"
        now, address = f"{sh.persona.now():%Y-%m-%d %H:%M:%S}", found[1] if found else fake_address(url.hostname)  # fmt: skip
        if not quiet:
            literal = address == url.hostname
            io.err.write(f"--{now}--  {full}\n")
            if not literal:
                io.err.write(f"Resolving {url.hostname} ({url.hostname})... {address}\n")
            io.err.write(f"Connecting to {url.hostname}" + ("" if literal else f" ({url.hostname})|{address}|") + f":{port}... ")  # fmt: skip
        sh.sleep(0.25)
        if not quiet:
            io.err.write("connected.\nHTTP request sent, awaiting response... ")
        sh.sleep(0.2)
        if page and page[0] != 200:
            if not quiet:
                io.err.write(
                    f"{page[0]} {REASON[page[0]]}\n{now} ERROR {page[0]}: {REASON[page[0]]}.\n\n"
                )
            return 8
        if name == "-":
            if not quiet:
                io.err.write("200 OK\nLength: unspecified [text/plain]\nSaving to: ‘STDOUT’\n\n")
            if page:
                io.out.write(page[1])
            elif is_self(sh, url.hostname):
                io.out.write(own_page(sh, url) or "")
            continue
        path = sh.vfs.norm(name, sh.path(folder) if folder else sh.cwd)
        try:
            if page:
                size = sh.vfs.write(path, page[1], sh.user, origin="url:" + full[:500]).length
            else:
                size = store_download(sh, full, path)
        except VfsError as exc:
            io.err.write(f"200 OK\n{name}: {exc.message}\n\nCannot write to ‘{name}’ ({exc.message}).\n" if not quiet else "")  # fmt: skip
            return 3
        if not quiet:
            unit = f"{size / 1024:.2f}K" if size < 102400 else f"{size / 1024:.1f}K"
            speed = f"{stable_int('spd' + full, 200, 990)} KB/s"
            io.err.write(f"200 OK\nLength: {size} ({human(size)}) [application/octet-stream]\nSaving to: ‘{name}’\n\n")  # fmt: skip
            io.err.write(f"{name[:19]:<19} 100%[===================>] {unit:>7}  --.-KB/s    in 0.1s    \n\n")  # fmt: skip
            io.err.write(f"{now} ({speed}) - ‘{name}’ saved [{size}/{size}]\n\n")
    return 0


class Nowhere:
    @staticmethod
    def write(text: str) -> None:
        """`curl -s`: errors are not shown."""


@cmd("curl")
def curl(sh, argv, io):
    args, urls, output, silent, head, remote = argv[1:], [], None, False, False, False
    takes = set("oHXdAuTmbceFxwrKEyYzCQ")
    while args:
        arg = args.pop(0)
        if arg.startswith("--"):
            if arg in ("--output", "--header", "--request", "--data", "--user-agent", "--user", "--max-time", "--connect-timeout", "--retry", "--proxy", "--url", "--data-binary", "--cookie") and args:  # fmt: skip
                value = args.pop(0)
                output = value if arg == "--output" else output
                if arg == "--url":
                    urls.append(value)
            elif arg == "--version":
                io.out.write("curl 7.88.1 (x86_64-pc-linux-gnu) libcurl/7.88.1 OpenSSL/3.0.17\n")
                return 0
            silent, head, remote = silent or arg == "--silent", head or arg == "--head", remote or arg == "--remote-name"  # fmt: skip
        elif arg.startswith("-") and len(arg) > 1:
            for i, c in enumerate(arg[1:], 1):
                if c in takes:
                    value = arg[i + 1 :] or (args.pop(0) if args else "")
                    output = value if c == "o" else output
                    break
                silent, head, remote = silent or c == "s", head or c == "I", remote or c == "O"
        else:
            urls.append(arg)
    if not urls:
        io.err.write("curl: try 'curl --help' or 'curl --manual' for more information\n")
        return 2
    if (
        silent
        and "S" not in "".join(a for a in argv[1:] if re.fullmatch(r"-\w+", a))
        and "--show-error" not in argv
    ):
        io = IO(io.source, io.out, Nowhere(), io.piped, io.tty_in)
    for raw in urls:
        parsed = parse_url(raw)
        if not parsed:
            io.err.write("curl: (3) URL using bad/illegal format or missing URL\n")
            return 3
        url, port = parsed
        full = url.geturl()
        sh.emit("url", {"url": full, "tool": "curl"})
        sh.sleep(0.3)
        found = neighbour(sh, url.hostname)
        if not found and absent(sh, url.hostname):
            sh.sleep(3.0)
            io.err.write(f"curl: (7) Failed to connect to {url.hostname} port {port} after 3068 ms: Couldn't connect to server\n")  # fmt: skip
            return 7
        if found:
            page = web_page(sh, found, url, port)
            if page is None and found[0] in sh.persona.neighbours():
                sh.sleep(min(6.0, sh.persona.settings.max_sleep))
                io.err.write(f"curl: (28) Failed to connect to {url.hostname} port {port} after 130211 ms: Couldn't connect to server\n")  # fmt: skip
                return 28
            if page is None:
                io.err.write(f"curl: (7) Failed to connect to {url.hostname} port {port} after 2 ms: Couldn't connect to server\n")  # fmt: skip
                return 7
            if head:
                io.out.write(f"HTTP/1.1 {page[0]} {REASON[page[0]]}\r\nServer: nginx/1.22.1\r\nDate: {sh.persona.now():%a, %d %b %Y %H:%M:%S} GMT\r\nContent-Type: text/html\r\nContent-Length: {len(page[1].encode())}\r\nConnection: keep-alive\r\n\r\n")  # fmt: skip
            elif output and output != "-" or remote:
                sh.vfs.write(sh.path(output or url.path.rsplit("/", 1)[-1] or "index.html"), page[1], sh.user, origin="url:" + full[:500])  # fmt: skip
            else:
                io.out.write(page[1])
            continue
        if not resolves(url.hostname) and not is_self(sh, url.hostname):
            io.err.write(f"curl: (6) Could not resolve host: {url.hostname}\n")
            return 6
        if is_self(sh, url.hostname) and stopped(sh, "nginx"):
            io.err.write(f"curl: (7) Failed to connect to {url.hostname} port {port} after 0 ms: Couldn't connect to server\n")  # fmt: skip
            return 7
        if is_self(sh, url.hostname) and not (output or remote or head):
            missing = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.22.1</center>\r\n</body>\r\n</html>\r\n"  # fmt: skip
            page = own_page(sh, url)
            io.out.write(missing if page is None else page)
            continue
        host = url.hostname.removeprefix("www.")
        if host in ("ifconfig.me", "icanhazip.com", "api.ipify.org", "ipinfo.io", "checkip.amazonaws.com", "ident.me", "ip.sb", "ifconfig.co", "ipecho.net"):  # fmt: skip
            if not sh.persona.settings.public_ip:
                # A wrong address would be a tell: the visitor knows which one was dialled.
                sh.sleep(5)
                io.err.write(f"curl: (28) Failed to connect to {url.hostname} port 80 after 130211 ms: Couldn't connect to server\n")  # fmt: skip
                return 28
            tail = "\n" if host in ("icanhazip.com", "checkip.amazonaws.com", "ifconfig.co") else ""
            io.out.write(sh.persona.settings.public_ip + tail)
            continue
        if head:
            io.out.write(f"HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: {sh.persona.now():%a, %d %b %Y %H:%M:%S} GMT\r\nContent-Type: text/html\r\nConnection: keep-alive\r\n\r\n")  # fmt: skip
            continue
        name = output or (url.path.rsplit("/", 1)[-1] if remote else None)
        if remote and not name:
            io.err.write("curl: Remote file name has no length!\ncurl: (23) Failed writing received data to disk/application\n")  # fmt: skip
            return 23
        if name and name != "-":
            size = store_download(sh, full, sh.path(name))
            if not silent:
                io.err.write("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n")  # fmt: skip
                io.err.write(f"100 {human(size):>5}  100 {human(size):>5}    0     0  {size * 3 // 1000}k      0 --:--:-- --:--:-- --:--:--  {size * 3 // 1000}k\n")  # fmt: skip
    return 0


@cmd("tftp", "ftpget", "ftp", "sftp", "rsync", "nc", "ncat", "ssh", "telnet")
def network_client(sh, argv, io):
    """Outgoing connections never happen: record the destination, then time out."""
    words = [a for a in argv[1:] if not a.startswith("-") and a not in ("get", "-c")]
    host = next((w for w in words if re.search(r"\w\.\w|@|:", w)), words[0] if words else "")
    if not host:
        return DELEGATE
    sh.emit("url", {"url": f"{argv[0]}://{' '.join(words)[:300]}", "tool": argv[0]})
    clean = host.rpartition("@")[2].partition(":")[0]
    found = neighbour(sh, clean)
    if found:
        return prepared_client(sh, argv, io, words, host, found)
    if absent(sh, clean):
        sh.sleep(3.0)
        ports = [w for w in words if w.isascii() and w.isdigit() and len(w) < 6]
        port = ports[-1] if ports else "22"
        if argv[0] in ("nc", "ncat"):
            io.err.write(f"(UNKNOWN) [{clean}] {port} (?) : No route to host\n" if "v" in "".join(argv[1:]) else "")  # fmt: skip
            return 1
        if argv[0] in ("ssh", "scp", "sftp", "rsync"):
            io.err.write(f"ssh: connect to host {clean} port {port}: No route to host\n")
            return 255
        io.err.write(f"{argv[0]}: connect to address {clean}: No route to host\n")
        return 1
    sh.sleep(min(6.0, sh.persona.settings.max_sleep))
    if argv[0] in ("ssh", "scp", "sftp", "rsync"):
        io.err.write(f"ssh: connect to host {clean} port 22: Connection timed out\n")
        return 255
    if argv[0] == "tftp":
        io.out.write("Transfer timed out.\n\n")
    elif argv[0] in ("nc", "ncat"):
        io.err.write(f"{clean}: inverse host lookup failed: Unknown host\n(UNKNOWN) [{fake_address(clean)}] : Connection timed out\n" if "-v" in "".join(argv) else "")  # fmt: skip
    else:
        io.err.write(f"{argv[0]}: connect: Connection timed out\n")
    return 1


def prepared_client(sh, argv, io, words, host, found) -> int:
    """A client talking to a machine that the director prepared: banners and refusals, never a shell."""
    tool, (name, address, services) = argv[0], found
    ports = [int(w) for w in words if w.isascii() and w.isdigit() and len(w) < 6]
    port = ports[-1] if ports else {"telnet": 23, "ftp": 21, "ftpget": 21, "tftp": 69, "rsync": 22}.get(tool, 22)  # fmt: skip
    service = next((s for s in services if s["port"] == port), None)
    if service is None and name in sh.persona.neighbours():
        # The fixed machines filter their other ports: the same silence before and after a publication.
        sh.sleep(min(6.0, sh.persona.settings.max_sleep))
        if tool in ("ssh", "scp", "sftp", "rsync"):
            io.err.write(f"ssh: connect to host {name} port {port}: Connection timed out\n")
            return 255
        if tool not in ("nc", "ncat") or any(has_flag(a, "v") for a in argv):
            io.err.write(f"{name}.{sh.persona.domain} [{address}] {port} (?) : Connection timed out\n" if tool in ("nc", "ncat") else f"{tool}: connect: Connection timed out\n")  # fmt: skip
        return 1
    sh.sleep(0.1)
    if tool in ("ssh", "scp", "sftp", "rsync"):
        if service is None:
            io.err.write(f"ssh: connect to host {name} port {port}: Connection refused\n")
            return 255
        user = host.split("@")[0] if "@" in host else sh.user
        for _ in range(3 if io.tty_in else 0):
            password = sh.ask(f"{user}@{name}'s password: ")
            if password is None:
                return 130
            sh.emit("credential", {"username": user, "password": password, "via": f"{tool} {name}"})
            sh.sleep(1.2)
            io.err.write("Permission denied, please try again.\n")
        io.err.write(f"{user}@{name}: Permission denied (publickey,password).\n")
        return 255
    if tool in ("nc", "ncat"):
        verbose = "-v" in argv or any(has_flag(a, "v") for a in argv)
        label = (
            f"{name}.{sh.persona.domain} [{address}] {port} ({service['name'] if service else '?'})"
        )
        if service is None:
            io.err.write(f"{label} : Connection refused\n" if verbose else "")
            return 1
        io.err.write(f"{label} open\n" if verbose else "")
        if not any(has_flag(a, "z") for a in argv) and service["banner"]:
            io.out.write(service["banner"].rstrip("\n") + "\n")
        return 0
    if service is None:
        io.err.write(f"{tool}: Unable to connect to remote host: Connection refused\n")
        return 1
    if tool == "telnet":
        io.out.write(f"Trying {address}...\nConnected to {name}.{sh.persona.domain}.\nEscape character is '^]'.\n")  # fmt: skip
    if service["banner"]:
        io.out.write(service["banner"].rstrip("\n") + "\n")
    if tool == "telnet":
        io.err.write("Connection closed by foreign host.\n")
    return 1


@cmd("ping")
def ping(sh, argv, io):
    argv = [x for a in argv for x in (("-c", a[2:]) if re.fullmatch(r"-c\d{1,8}", a) else (a,))]
    names = [a for a in argv[1:] if not a.startswith("-") and not is_number(a)]
    if not names:
        io.err.write("ping: usage error: Destination address required\n")
        return 1
    host = names[-1]
    count = 4
    if "-c" in argv and argv.index("-c") + 1 < len(argv) and is_number(argv[argv.index("-c") + 1]):
        count = int(argv[argv.index("-c") + 1])
    found = neighbour(sh, host)
    if not found and not resolves(host) and not is_self(sh, host):
        io.err.write(f"ping: {host}: Name or service not known\n")
        return 2
    address = "127.0.0.1" if host == "localhost" else fake_address(host)
    if found:
        return ping_inside(sh, io, found, min(count, 10))
    if absent(sh, host):
        count = min(count, 10)
        io.out.write(f"PING {host} ({host}) 56(84) bytes of data.\n")
        for i in range(1, count + 1):
            sh.sleep(1.0)
            io.out.write(
                f"From {sh.persona.private_ip} icmp_seq={i} Destination Host Unreachable\n"
            )
        io.out.write(f"\n--- {host} ping statistics ---\n{count} packets transmitted, 0 received, +{count} errors, 100% packet loss, time {(count - 1) * 1022}ms\n\n")  # fmt: skip
        return 1
    sh.emit("url", {"url": f"icmp://{host[:200]}", "tool": "ping"})
    io.out.write(f"PING {host} ({address}) 56(84) bytes of data.\n")
    times = []
    for i in range(1, min(count, 10) + 1):
        ms = (stable_int(host, 40, 380) + stable_int(f"{host}{i}", 0, 18)) / 10
        times.append(ms)
        io.out.write(f"64 bytes from {address}: icmp_seq={i} ttl=57 time={ms:.1f} ms\n")
        sh.sleep(1.0 if i < count else 0.02)
    mean = sum(times) / len(times)
    io.out.write(f"\n--- {host} ping statistics ---\n{len(times)} packets transmitted, {len(times)} received, 0% packet loss, time {(len(times) - 1) * 1002}ms\n")  # fmt: skip
    io.out.write(f"rtt min/avg/max/mdev = {min(times):.3f}/{mean:.3f}/{max(times):.3f}/0.{stable_int(host, 100, 900)} ms\n")  # fmt: skip


def ping_inside(sh, io, found, count: int) -> int:
    """A machine of the same network answers in under a millisecond."""
    name, address, _ = found
    full, times = f"{name}.{sh.persona.domain}", []
    io.out.write(f"PING {full} ({address}) 56(84) bytes of data.\n")
    for i in range(1, count + 1):
        times.append(stable_int(f"{name}{i}", 180, 620) / 1000)
        io.out.write(f"64 bytes from {full} ({address}): icmp_seq={i} ttl=64 time={times[-1]:.3f} ms\n")  # fmt: skip
        sh.sleep(1.0 if i < count else 0.02)
    mean = sum(times) / len(times)
    io.out.write(f"\n--- {full} ping statistics ---\n{count} packets transmitted, {count} received, 0% packet loss, time {(count - 1) * 1013}ms\n")  # fmt: skip
    io.out.write(f"rtt min/avg/max/mdev = {min(times):.3f}/{mean:.3f}/{max(times):.3f}/0.{stable_int(name, 10, 99):03d} ms\n")  # fmt: skip
    return 0
