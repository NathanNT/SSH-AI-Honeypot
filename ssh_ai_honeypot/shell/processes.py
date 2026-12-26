"""The programs that run, and the services that a visitor adds.

`ps` reads one table, whatever its options: the processes of the persona without the services that were
stopped, those of the session, and the units that the visitor wrote and started.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ..persona import PROCESSES, stable_int
from ..vfs import VfsError
from .commands import SERVICE_OF, cmd, is_number, stopped
from .interp import DELEGATE

UNIT_FOLDERS = ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system")
STATES = "/run/systemd/units"
WANTED = "/etc/systemd/system/{}.wants"


# --- units written by the visitor


@dataclass
class Own:
    """A unit file that is not one of the machine."""

    name: str  # with its suffix
    path: str
    about: str
    command: str
    kind: str
    wanted: str
    state: str = "inactive"  # active, inactive or failed
    pid: int = 0
    since: float = 0.0
    enabled: bool = False

    @property
    def program(self) -> str:
        return self.command.lstrip("-@:+!").split(" ")[0]


def own_unit(sh, name: str) -> Own | None:
    full = name if re.search(r"\.(?:service|timer|socket|path|mount|target)$", name) else name + ".service"  # fmt: skip
    if "/" in full or len(full) > 200:
        return None
    path = next((f"{d}/{full}" for d in UNIT_FOLDERS if sh.vfs.exists(f"{d}/{full}")), "")
    node = sh.vfs.get(path) if path else None
    if node is None or node.kind != "file" or not node.origin or node.sent:
        return None
    values = dict(re.findall(r"(?m)^[ \t]*(Description|ExecStart|Type|WantedBy)[ \t]*=[ \t]*([^\n]{0,500})", node.content[:20_000]))  # fmt: skip
    made = Own(full, path, values.get("Description", "") or full, values.get("ExecStart", ""), values.get("Type", "simple"), values.get("WantedBy", ""))  # fmt: skip
    if sh.vfs.exists(f"{STATES}/{full}"):
        cells = sh.vfs.get(f"{STATES}/{full}").content.split()
        if len(cells) == 3 and is_number(cells[1]) and is_number(cells[2].partition(".")[0][:9]):
            made.state, made.pid, made.since = cells[0], int(cells[1]), float(cells[2])
    folder = WANTED.format(made.wanted.split(" ")[0] or "multi-user.target")
    made.enabled = sh.vfs.get(f"{folder}/{full}", follow=False) is not None
    return made


def own_units(sh) -> list[Own]:
    names = sorted({p.rsplit("/", 1)[1] for p in list(sh.vfs.overlay) if p.rpartition("/")[0] in UNIT_FOLDERS})  # fmt: skip
    return [u for n in names[:50] if n.endswith((".service", ".timer")) and (u := own_unit(sh, n))]


def change(sh, io, unit: Own, verb: str, now: bool) -> int:
    """start, stop, enable... as systemctl does it, by root."""

    def write(state: str) -> None:
        if not sh.vfs.exists(STATES):
            sh.vfs.mkdir(STATES, "root", parents=True)
        pid = stable_int(f"unit{unit.name}{sh.persona.next_pid()}", 0, 300) + sh.persona.next_pid()
        sh.vfs.write(f"{STATES}/{unit.name}", f"{state} {pid} {sh.persona.now().timestamp():.0f}", "root")  # fmt: skip

    if verb in ("enable", "disable"):
        folder = WANTED.format(unit.wanted.split(" ")[0])
        link = f"{folder}/{unit.name}"
        if verb == "enable" and not unit.wanted:
            io.err.write("The unit files have no installation config (WantedBy=, RequiredBy=, Also=,\nAlias= settings in the [Install] section, and DefaultInstance= for template\nunits). This means they are not meant to be enabled using systemctl.\n")  # fmt: skip
        elif verb == "enable" and not unit.enabled:
            sh.vfs.mkdir(folder, "root", parents=True)
            sh.vfs.symlink(link, unit.path, "root")
            io.err.write(f"Created symlink {link} → {unit.path}.\n")
        elif verb == "disable" and unit.enabled:
            sh.vfs.remove(link, "root")
            io.err.write(f'Removed "{link}".\n')
        if not now:
            return 0
        verb = "start" if verb == "enable" else "stop"
    if verb in ("stop", "kill"):
        if unit.state == "active":
            write("inactive")
        return 0
    if verb in ("start", "restart", "try-restart", "reload-or-restart"):
        if unit.name.endswith(".service") and not unit.program.startswith("/"):
            io.err.write(f"Failed to {verb} {unit.name}: Unit {unit.name} has a bad unit file setting.\nSee system logs and 'systemctl status {unit.name}' for details.\n")  # fmt: skip
            return 1
        if unit.state == "active" and verb == "start":
            return 0
        node = sh.vfs.get(unit.program) if unit.program.startswith("/") else None
        runs = node is not None and node.kind == "file" and node.mode & 0o111
        done = unit.kind == "oneshot"
        write("inactive" if done and runs else "active" if runs or not unit.command else "failed")
        if done and not runs:
            io.err.write(f"Job for {unit.name} failed because the control process exited with error code.\nSee \"systemctl status {unit.name}\" and \"journalctl -xeu {unit.name}\" for details.\n")  # fmt: skip
            return 1
        return 0
    if verb in ("mask", "unmask", "reload"):
        if verb == "reload":
            io.err.write(f"Failed to reload {unit.name}: Job type reload is not applicable for unit {unit.name}.\n")  # fmt: skip
        return int(verb == "reload")
    return DELEGATE


def describe(sh, io, unit: Own) -> int:
    now = sh.persona.now()
    since = datetime.fromtimestamp(unit.since or now.timestamp(), UTC)
    seconds = max(0, int((now - since).total_seconds()))
    ago = f"{seconds}s" if seconds < 60 else f"{seconds // 60}min {seconds % 60}s" if seconds < 3600 else f"{seconds // 3600}h {seconds % 3600 // 60}min" if seconds < 86400 else f"{seconds // 86400} days"  # fmt: skip
    when = f" since {since:%a %Y-%m-%d %H:%M:%S UTC}; {ago} ago"
    enabled = "enabled" if unit.enabled else "disabled" if unit.wanted else "static"
    preset = "" if enabled == "static" else "; preset: enabled"
    mark = {"active": "●", "failed": "×"}.get(unit.state, "○")
    io.out.write(f"{mark} {unit.name}{f' - {unit.about}' if unit.about != unit.name else ''}\n     Loaded: loaded ({unit.path}; {enabled}{preset})\n")  # fmt: skip
    short = unit.program.rsplit("/", 1)[-1][:15]
    if unit.state == "active" and unit.command:
        io.out.write(f"     Active: active (running){when}\n   Main PID: {unit.pid} ({short})\n      Tasks: 1 (limit: 4627)\n     Memory: {stable_int(unit.name, 300, 990)}.0K\n        CPU: {stable_int(unit.name, 2, 9)}ms\n     CGroup: /system.slice/{unit.name}\n             └─{unit.pid} {unit.command}\n")  # fmt: skip
        return 0
    if unit.state == "active":
        io.out.write(f"     Active: active (waiting){when}\n")
        return 0
    if unit.state == "failed":
        io.out.write(f"     Active: failed (Result: exit-code){when}\n   Duration: 1ms\n    Process: {unit.pid} ExecStart={unit.command} (code=exited, status=203/EXEC)\n   Main PID: {unit.pid} (code=exited, status=203/EXEC)\n        CPU: 1ms\n")  # fmt: skip
        return 3
    io.out.write(f"     Active: inactive (dead){when if unit.since else ''}\n")
    return 3


# --- processes


@dataclass
class Row:
    pid: int
    ppid: int
    user: str
    tty: str
    stat: str
    cpu: str
    mem: str
    vsz: int
    rss: int
    args: str
    start: datetime

    @property
    def comm(self) -> str:
        if self.args.startswith("["):
            return self.args.strip("[]")
        return self.args.lstrip("-").split()[0].rsplit("/", 1)[-1].rstrip(":")[:15]


def running(sh) -> list[Row]:
    """Everything that runs. The last three are the session of the visitor, then `ps` itself."""
    boot, now = datetime.fromtimestamp(sh.persona.boot_time, UTC), sh.persona.now()
    pid = 1000 + int(sh.started) % 28000
    rows = []
    for p in PROCESSES:
        if p[0] in SERVICE_OF and stopped(sh, SERVICE_OF[p[0]]):
            continue
        parent = 0 if p[0] < 3 else 2 if p[8].startswith("[") else 604 if p[0] in (605, 606) else 1
        rows.append(Row(p[0], parent, *p[1:], boot))
    for unit in own_units(sh):
        if unit.state == "active" and unit.command:
            rows.append(Row(unit.pid, 1, "root", "?", "Ss", "0.0", "0.0", stable_int(unit.name, 2300, 9000), stable_int(unit.name + "r", 700, 3000), unit.command.lstrip("-@:+!"), datetime.fromtimestamp(unit.since, UTC)))  # fmt: skip
    began = datetime.fromtimestamp(sh.started, UTC)
    rows += [
        Row(pid - 9, 571, "root", "?", "Ss", "0.0", "0.2", 17716, 10988, f"sshd: {sh.user} [priv]", began),
        Row(pid - 1, pid - 9, sh.user, "?", "S", "0.0", "0.1", 17976, 6700, f"sshd: {sh.user}@pts/0", began),
        Row(pid, pid - 1, sh.user, "pts/0", "Ss", "0.0", "0.1", 8088, 4944, "-bash", began),
        Row(pid + 7, pid, sh.user, "pts/0", "R+", "0.0", "0.1", 11492, 4776, "ps", now),
    ]  # fmt: skip
    return rows


def spent(row: Row, now: datetime) -> int:
    """Seconds of processor."""
    return int(float(row.cpu) / 100 * (now - row.start).total_seconds())


def clock(seconds: int) -> str:
    return f"{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"


def elapsed(row: Row, now: datetime) -> str:
    seconds = max(0, int((now - row.start).total_seconds()))
    days, rest = divmod(seconds, 86400)
    if days:
        return f"{days}-{clock(rest)}"
    return clock(rest) if rest >= 3600 else clock(rest)[3:]


def begun(row: Row, now: datetime) -> str:
    return f"{row.start:%H:%M}" if now - row.start < timedelta(days=1) else f"{row.start:%b%d}"


def named(user: str) -> str:
    return user if len(user) <= 8 else user[:7] + "+"


# column: (heading, width, left or right, value of a row at a time, how it is sorted)
COLUMNS = {
    "pid": ("PID", 7, ">", lambda r, n: r.pid),
    "ppid": ("PPID", 7, ">", lambda r, n: r.ppid),
    "pgid": ("PGID", 7, ">", lambda r, n: r.pid),
    "sid": ("SID", 7, ">", lambda r, n: r.pid),
    "user": ("USER", 8, "<", lambda r, n: named(r.user)),
    "group": ("GROUP", 8, "<", lambda r, n: named(r.user)),
    "%cpu": ("%CPU", 4, ">", lambda r, n: r.cpu),
    "c": ("C", 2, ">", lambda r, n: int(float(r.cpu))),
    "%mem": ("%MEM", 4, ">", lambda r, n: r.mem),
    "vsz": ("VSZ", 6, ">", lambda r, n: r.vsz),
    "rss": ("RSS", 5, ">", lambda r, n: r.rss),
    "tty": ("TT", 8, "<", lambda r, n: r.tty),
    "tname": ("TTY", 8, "<", lambda r, n: r.tty),
    "stat": ("STAT", 4, "<", lambda r, n: r.stat),
    "s": ("S", 1, "<", lambda r, n: r.stat[0]),
    "start": ("STARTED", 8, ">", lambda r, n: f"{r.start:%H:%M:%S}" if n - r.start < timedelta(days=1) else f"{r.start:%b %d}"),
    "lstart": ("STARTED", 24, ">", lambda r, n: f"{r.start:%a %b %e %H:%M:%S %Y}"),
    "stime": ("STIME", 5, "<", begun),
    "bsdstart": ("START", 5, "<", begun),
    "etime": ("ELAPSED", 11, ">", elapsed),
    "etimes": ("ELAPSED", 7, ">", lambda r, n: max(0, int((n - r.start).total_seconds()))),
    "time": ("TIME", 8, ">", lambda r, n: clock(spent(r, n))),
    "bsdtime": ("TIME", 6, ">", lambda r, n: f"{spent(r, n) // 60}:{spent(r, n) % 60:02d}"),
    "comm": ("COMMAND", 15, "<", lambda r, n: r.comm),
    "ucmd": ("CMD", 15, "<", lambda r, n: r.comm),
    "args": ("COMMAND", 27, "<", lambda r, n: r.args),
    "cmd": ("CMD", 27, "<", lambda r, n: r.args),
    "ni": ("NI", 3, ">", lambda r, n: -20 if "<" in r.stat else 0),
    "pri": ("PRI", 3, ">", lambda r, n: 39 if "<" in r.stat else 19),
    "nlwp": ("NLWP", 4, ">", lambda r, n: 9 if "l" in r.stat else 1),
    "psr": ("PSR", 3, ">", lambda r, n: r.pid % 2),
    "wchan": ("WCHAN", 6, "<", lambda r, n: "-"),
}  # fmt: skip
SAME = {"pcpu": "%cpu", "pmem": "%mem", "command": "args", "ucomm": "comm", "euser": "user", "ruser": "user", "uname": "user", "egroup": "group", "rgroup": "group", "state": "s", "tt": "tty", "rssize": "rss", "rsz": "rss", "vsize": "vsz", "cputime": "time", "start_time": "stime", "nice": "ni", "sess": "sid", "session": "sid", "pgrp": "pgid", "cp": "c", "thcount": "nlwp", "size": "vsz", "uid": "user", "euid": "user"}  # fmt: skip
BSD = ["user", "pid", "%cpu", "%mem", "vsz", "rss", "tname", "stat", "bsdstart", "bsdtime", "args"]
FULL = ["user=UID", "pid", "ppid", "c", "stime", "tname", "time", "cmd"]
USAGE = "\n\nUsage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1).\n"  # fmt: skip


class Asked:
    """What the options ask for. ValueError when one of them is not followed here."""

    def __init__(self, argv: list[str]):
        self.columns: list[str] = []
        self.sorts: list[str] = []
        self.pick: list = []
        self.all = self.any_tty = self.heading_off = self.tree = False
        self.style = ""
        words = argv[1:]
        while words:
            word = words.pop(0)
            name, eq, value = word.partition("=")
            if name in ("--no-headers", "--no-heading", "--no-headings", "--noheader", "--noheaders"):  # fmt: skip
                self.heading_off = True
            elif name == "--forest":
                self.tree = True
            elif name in ("--headers", "--width", "--cols", "--columns", "--deselect"):
                if name != "--headers":
                    raise ValueError
            elif name in ("--sort", "--format", "--pid", "--ppid", "--user", "--User"):
                self.take(name[2:], value if eq else self.pull(words))
            elif word.startswith("--"):
                raise ValueError
            elif is_number(word.partition(",")[0]):
                self.take("pid", word)
            else:
                self.cluster(word, words)

    @staticmethod
    def pull(words: list[str]) -> str:
        if not words:
            raise ValueError
        return words.pop(0)

    def take(self, name: str, value: str) -> None:
        if name == "sort":
            self.sorts += value.split(",")
            return
        if name in ("format", "o"):
            head, eq, title = value.partition("=")
            cells = re.split(r"[\s,]+", head.strip())
            self.columns += [*cells[:-1], cells[-1] + eq + title]
            return
        wanted = set(re.split(r"[\s,]+", value.strip()))
        if name == "pid":
            self.pick.append(lambda r: str(r.pid) in wanted)
        elif name == "ppid":
            self.pick.append(lambda r: str(r.ppid) in wanted)
        elif name == "comm":
            self.pick.append(lambda r: r.comm in {w[:15] for w in wanted})
        else:
            wanted = {"root" if w == "0" else w for w in wanted}
            self.pick.append(lambda r: r.user in wanted)

    def cluster(self, word: str, words: list[str]) -> None:
        unix = word[0] == "-" and word != "-aux" and not re.fullmatch(r"-a?u?x[a-z]*", word)
        letters = word.lstrip("-")
        for at, letter in enumerate(letters, 1):
            rest = letters[at:]
            if letter == "o" or unix and letter in "pCuU" or not unix and letter in "pU":
                kind = {"o": "o", "p": "pid", "C": "comm"}.get(letter, "user")
                self.take(kind, rest or self.pull(words))
                return
            if letter == "k" and not unix:
                self.take("sort", rest or self.pull(words))
                return
            if letter in "wm":
                continue
            if unix and letter in "eA":
                self.all = True
            elif unix and letter in "ad":
                self.any_tty = True
            elif letter == "f" and unix:
                self.style = "full"
            elif letter in "fH":
                self.tree = True
            elif not unix and letter == "a":
                self.any_tty = self.all if self.all else True
            elif not unix and letter == "x":
                self.all = True
            elif not unix and letter == "u":
                self.style = "user"
            elif not unix and letter == "h":
                self.heading_off = True
            elif not unix and letter == "e":
                continue
            else:
                raise ValueError
        if not unix:
            self.style = self.style or "bsd"
            if self.all and not self.any_tty:  # `ps x`: those of the user
                self.any_tty = False


def ordered(rows: list[Row], sorts: list[str], now: datetime) -> list[Row] | None:
    for key in reversed(sorts):
        down, name = key.startswith("-"), key.lstrip("+-").lower()
        name = SAME.get(name, name)
        if name not in COLUMNS:
            return None

        def value(row: Row, name=name):
            if name in ("start", "stime", "lstart", "bsdstart"):
                return row.start
            if name in ("etime", "etimes"):
                return now - row.start
            if name in ("time", "bsdtime"):
                return spent(row, now)
            found = COLUMNS[name][3](row, now)
            return float(found) if name[0] == "%" else found

        rows = sorted(rows, key=value, reverse=down)
    return rows


def forest(rows: list[Row]) -> list[tuple[str, Row]]:
    """Children under their parent, with the branches that ps draws."""
    there, below = {r.pid for r in rows}, {}
    for row in rows:
        below.setdefault(row.ppid if row.ppid in there and row.ppid != 1 else 0, []).append(row)
    out = []

    def add(row: Row, lead: str, last: bool, depth: int) -> None:
        out.append((lead + " \\_ " if depth else "", row))
        children = below.get(row.pid, []) if depth < 10 else []
        for i, child in enumerate(children):
            add(child, (lead + ("    " if last else " |  ")) if depth else "", i == len(children) - 1, depth + 1)  # fmt: skip

    for row in below.get(0, []):
        add(row, "", True, 0)
    return out


@cmd("ps")
def ps(sh, argv, io):
    try:
        asked = Asked(argv)
    except ValueError:
        return DELEGATE
    now, rows = sh.persona.now(), running(sh)
    rows[-1].args = " ".join(argv)[:4000]
    bsd = asked.style in ("bsd", "user")
    if asked.pick:
        rows = [r for r in rows if any(p(r) for p in asked.pick)]
    elif asked.all and bsd and not asked.any_tty:
        rows = [r for r in rows if r.user == sh.user]
    elif asked.any_tty and not asked.all:
        rows = [r for r in rows if r.tty != "?"]
    elif not asked.all:
        rows = [r for r in rows if r.tty == "pts/0"]
    columns = asked.columns or {"user": BSD, "full": FULL, "bsd": ["pid", "tname", "stat", "bsdtime", "args"]}.get(asked.style, ["pid", "tname", "time", "ucmd"])  # fmt: skip
    cells = []
    for item in columns[:40]:
        name, eq, title = item.partition("=")
        name = SAME.get(name.lower(), name.lower())
        if name not in COLUMNS:
            io.err.write(f'error: unknown user-defined format specifier "{item[:200]}"{USAGE}')
            return 1
        head, width, side, value = COLUMNS[name]
        head = title if eq else {"pcpu": "%CPU", "command": "COMMAND", "cmd": "CMD", "uid": "UID"}.get(item.lower(), head)  # fmt: skip
        if item.lower() in ("uid", "euid"):
            side, width, value = ">", 5, lambda r, n: (sh.ids(r.user) or (1001, 1001))[0]
        cells.append((head, max(width, len(head)), side, value, name))
    rows = ordered(rows, asked.sorts, now)
    if rows is None:
        io.err.write(f"error: unknown sort specifier{USAGE}")
        return 1

    def line(values: list[str]) -> str:
        sh.meter.charge(len(values) * 10)
        shown = [f"{v:{c[2]}{c[1]}}" for v, c in zip(values[:-1], cells[:-1], strict=True)]
        last = values[-1] if cells[-1][2] == "<" else f"{values[-1]:>{cells[-1][1]}}"
        return " ".join([*shown, last]) + "\n"

    if not asked.heading_off and any(c[0] for c in cells):
        io.out.write(line([c[0] for c in cells]))
    for lead, row in forest(rows) if asked.tree else [("", r) for r in rows]:
        io.out.write(line([(lead if c[4] in ("args", "cmd", "comm", "ucmd") else "") + str(c[3](row, now)) for c in cells]))  # fmt: skip
    return 0 if rows else 1


@cmd("pidof", "pgrep", "pkill", "killall", "kill")
def kill(sh, argv, io):
    names, i = [], 1
    while i < len(argv):
        if argv[i] in ("-s", "--signal", "-n") and argv[0] in ("kill", "killall", "pkill"):
            i += 1
        elif not argv[i].startswith("-") or argv[i] == "-":
            names.append(argv[i])
        i += 1
    rows = running(sh)[:-1]
    if argv[0] == "kill":
        if "-l" in argv[1:]:
            return DELEGATE
        status = 0
        known = {r.pid: r for r in rows}
        known[int(sh.variable("$"))] = rows[-1]
        for name in names:
            if not is_number(name) or int(name) not in known:
                why = f"({name}) - No such process" if re.fullmatch(r"-?\d+", name) else f"{name}: arguments must be process or job IDs"  # fmt: skip
                io.err.write(f"{sh.prefix}: kill: {why}\n")
                status = 1
            elif known[int(name)].user != sh.user and sh.user != "root":
                io.err.write(f"{sh.prefix}: kill: ({name}) - Operation not permitted\n")
                status = 1
            else:
                end(sh, int(name))
        return status
    if not names:
        return 2
    whole = any(re.fullmatch(r"-\w*f\w*", a) for a in argv[1:])
    found = [r for r in rows if (names[-1] in (r.args if whole else r.comm) if argv[0] in ("pgrep", "pkill") else r.comm in names)]  # fmt: skip
    if argv[0] in ("pidof", "pgrep") and found:
        long = argv[0] == "pgrep" and any(a in ("-a", "-l", "-fa", "-af", "-fl", "-la") for a in argv)  # fmt: skip
        pids = [str(r.pid) + (f" {r.args if 'a' in ''.join(argv[1:-1]) else r.comm}" if long else "") for r in found]  # fmt: skip
        io.out.write(" ".join(pids[::-1]) + "\n" if argv[0] == "pidof" else "".join(p + "\n" for p in pids))  # fmt: skip
    elif found:
        for row in found:
            end(sh, row.pid)
    if argv[0] == "killall" and not found and "-q" not in argv[1:]:
        io.err.write("".join(f"{n}: no process found\n" for n in names))
    return 0 if found else 1


def end(sh, pid: int) -> None:
    """A unit of the visitor stops when it is killed. The services of the machine come back."""
    for unit in own_units(sh):
        if unit.pid == pid and unit.state == "active":
            try:
                sh.vfs.write(f"{STATES}/{unit.name}", f"inactive {pid} {sh.persona.now().timestamp():.0f}", "root")  # fmt: skip
            except VfsError:
                pass
