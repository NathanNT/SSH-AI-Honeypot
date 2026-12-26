"""`mysql` and `mysqldump` against the databases that the director prepared.

A small reader of SQL over lists in memory: no engine, no file, no write. What it does not know ends
in a lost connection, as an overloaded server would do.
"""

from __future__ import annotations

import hashlib
import re
from functools import cmp_to_key

from . import globs
from .commands import cmd, neighbour, resolves
from .interp import DELEGATE

VERSION = "10.11.14-MariaDB-0+deb12u2"
MAX_STATEMENT, MAX_STATEMENTS, MAX_SHOWN, MAX_PICKED = 4000, 200, 400, 24
TOKEN = re.compile(r"\s*(?:('(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.|\"\")*\")|(`[^`]*`|@@[\w.]+|[A-Za-z_][\w$]*)|(-?\d+(?:\.\d+)?)|(<>|!=|<=|>=|[=<>(),.*]))")  # fmt: skip
KNOWN_VERBS = ("select", "show", "describe", "desc", "explain", "use", "insert", "update", "delete", "drop", "create", "alter", "truncate", "grant", "revoke", "set", "replace", "load", "call", "with", "flush", "lock", "handler", "status", "exit", "quit", "help")  # fmt: skip


class SqlError(Exception):
    pass


class LostConnection(Exception):
    pass


def tokens(text: str) -> list[tuple[str, str]]:
    """(kind, value): str, name, number or sign."""
    out, at = [], 0
    text = text.strip()
    while at < len(text):
        match = TOKEN.match(text, at)
        if not match:
            raise LostConnection
        quoted, name, number, sign = match.groups()
        if quoted is not None:
            out.append(("str", re.sub(r"\\(.)", r"\1", quoted[1:-1])))
        elif name is not None:
            out.append(("name", name.strip("`")))
        elif number is not None:
            out.append(("number", number))
        else:
            out.append(("sign", sign))
        at = match.end()
        if text[at:].strip() == "":
            break
    return out


class Session:
    """One connection. `databases` maps a name to {"tables": {name: {"columns", "rows"}}}."""

    def __init__(self, databases: dict, user: str, host: str, client: str, current: str | None):
        self.databases, self.user, self.host = databases, user, host
        self.client, self.current = client, current

    # --- tables
    def table(self, name: str, schema: str | None) -> tuple[list[str], list[list]]:
        if (schema or self.current or "").lower() == "information_schema":
            return self.information(name.lower())
        schema = schema or self.current
        if schema is None:
            raise SqlError("ERROR 1046 (3D000): No database selected")
        if schema not in self.databases:
            raise SqlError(f"ERROR 1044 (42000): Access denied for user '{self.user}'@'%' to database '{schema}'")  # fmt: skip
        found = self.databases[schema]["tables"].get(name)
        if found is None:
            raise SqlError(f"ERROR 1146 (42S02): Table '{schema}.{name}' doesn't exist")
        return found["columns"], found["rows"]

    def information(self, name: str) -> tuple[list[str], list[list]]:
        if name == "schemata":
            return ["CATALOG_NAME", "SCHEMA_NAME"], [["def", d] for d in self.schemas()]
        if name == "tables":
            rows = [["def", d, t, "BASE TABLE", "InnoDB", len(v["rows"])] for d, db in self.databases.items() for t, v in db["tables"].items()]  # fmt: skip
            return ["TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "TABLE_TYPE", "ENGINE", "TABLE_ROWS"], rows  # fmt: skip
        if name == "columns":
            rows = [["def", d, t, c, self.kind(v, i)] for d, db in self.databases.items() for t, v in db["tables"].items() for i, c in enumerate(v["columns"])]  # fmt: skip
            return ["TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "COLUMN_TYPE"], rows  # fmt: skip
        raise SqlError(f"ERROR 1109 (42S02): Unknown table '{name}' in information_schema")

    def schemas(self) -> list[str]:
        return sorted(["information_schema", *self.databases])

    @staticmethod
    def kind(table: dict, index: int) -> str:
        values = [r[index] for r in table["rows"] if r[index] is not None]
        if values and all(isinstance(v, int) for v in values):
            return "int(11)"
        if values and all(isinstance(v, int | float) for v in values):
            return "decimal(10,2)"
        text = [str(v) for v in values]
        if text and all(re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", v) for v in text):
            return "datetime"
        if text and all(re.fullmatch(r"\d{4}-\d\d-\d\d", v) for v in text):
            return "date"
        return "varchar(255)"

    # --- statements: (columns, rows), or a message
    def run(self, text: str) -> tuple[list[str], list[list]] | str:
        try:
            return self.execute(text)
        except (LookupError, ValueError, TypeError, RecursionError) as exc:
            raise LostConnection from exc  # an unexpected shape: the visitor stays in the client

    def execute(self, text: str) -> tuple[list[str], list[list]] | str:
        text = re.sub(r"(?m)(?:^|\s)(?:--\s|#).*$", " ", text).strip().rstrip(";").strip()
        text = re.sub(r"\\[gG]$", "", text).strip()
        if not text:
            return ""
        first = re.match(r"[a-zA-Z]*", text)[0].lower()
        if first not in KNOWN_VERBS:
            raise SqlError("ERROR 1064 (42000): You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '" + text[:80] + "' at line 1")  # fmt: skip
        words = tokens(text[:MAX_STATEMENT])
        lower = [w.lower() if k == "name" else w for k, w in words]
        if first == "use" and len(words) == 2:
            return self.use(words[1][1])
        if first == "show":
            return self.show(words, lower)
        if first in ("describe", "desc", "explain") and len(words) >= 2:
            if lower[1] == "select":
                raise LostConnection
            return self.describe(words[1:])
        if first == "set":
            return "Query OK, 0 rows affected (0.000 sec)\n"
        if first == "select":
            return self.select(words, lower)
        if first in ("insert", "update", "delete", "drop", "create", "alter", "truncate", "replace"):  # fmt: skip
            skip = {"into", "from", "table", "if", "exists", "not", "database", "ignore", "temporary", first}  # fmt: skip
            target = next((w for (k, w), x in zip(words, lower, strict=True) if k == "name" and x not in skip), "")  # fmt: skip
            verb = first.upper()
            if "database" in lower[:3]:
                raise SqlError(f"ERROR 1044 (42000): Access denied for user '{self.user}'@'%' to database '{target}'")  # fmt: skip
            raise SqlError(f"ERROR 1142 (42000): {verb} command denied to user '{self.user}'@'{self.client}' for table `{self.current or ''}`.`{target}`")  # fmt: skip
        raise LostConnection

    def use(self, name: str) -> str:
        if name not in self.schemas():
            raise SqlError(f"ERROR 1044 (42000): Access denied for user '{self.user}'@'%' to database '{name}'")  # fmt: skip
        self.current = name
        return "Database changed\n"

    def show(self, words, lower) -> tuple[list[str], list[list]]:
        like = next((words[i + 1][1] for i, w in enumerate(lower[:-1]) if w == "like"), None)
        rest = [w for w in lower if w not in ("full", "extended")]
        what = rest[1] if len(rest) > 1 else ""
        source = next((words[i + 1][1] for i, w in enumerate(lower[:-1]) if w in ("from", "in")), None)  # fmt: skip
        if what in ("databases", "schemas"):
            return ["Database"], [[d] for d in self.schemas() if matches(d, like)]
        if what == "tables":
            name = source or self.current
            if name is None:
                raise SqlError("ERROR 1046 (3D000): No database selected")
            if name not in self.databases:
                self.use(name)
                return [f"Tables_in_{name}"], []
            return [f"Tables_in_{name}"], [[t] for t in sorted(self.databases[name]["tables"]) if matches(t, like)]  # fmt: skip
        if what in ("columns", "fields") and source:
            return self.describe([("name", source)])
        if what == "grants":
            mark = hashlib.sha1(f"{self.user}{self.host}".encode()).hexdigest().upper()  # noqa: S324 - decor
            rows = [[f"GRANT USAGE ON *.* TO `{self.user}`@`%` IDENTIFIED BY PASSWORD '*{mark}'"]]
            rows += [[f"GRANT SELECT ON `{d}`.* TO `{self.user}`@`%`"] for d in self.databases]
            return [f"Grants for {self.user}@%"], rows
        if what == "variables":
            values = {"hostname": self.host, "version": VERSION, "datadir": "/var/lib/mysql/", "port": "3306"}  # fmt: skip
            return ["Variable_name", "Value"], [[k, v] for k, v in sorted(values.items()) if matches(k, like)]  # fmt: skip
        if what == "processlist":
            return ["Id", "User", "Host", "db", "Command", "Time", "State", "Info", "Progress"], [[41, self.user, f"{self.client}:50212", self.current, "Query", 0, "starting", "show processlist", "0.000"]]  # fmt: skip
        if rest[1:3] == ["create", "table"] and len(words) > 3:
            name = words[-1][1]
            columns, rows = self.table(name, None)
            return ["Table", "Create Table"], [[name, create_table(name, columns, rows)]]
        raise LostConnection

    def describe(self, words) -> tuple[list[str], list[list]]:
        schema, name = (words[0][1], words[2][1]) if len(words) > 2 else (None, words[0][1])
        columns, rows = self.table(name, schema)
        t = {"rows": rows}
        return ["Field", "Type", "Null", "Key", "Default", "Extra"], [[c, self.kind(t, i), "NO" if i == 0 else "YES", "PRI" if i == 0 else "", None, "auto_increment" if c == "id" else ""] for i, c in enumerate(columns)]  # fmt: skip

    def select(self, words, lower) -> tuple[list[str], list[list]]:
        if any(w in ("join", "union", "group", "having", "sleep", "benchmark", "into", "load_file", "distinct", "or", "not", "between") and k == "name" for (k, _), w in zip(words, lower, strict=True)) or lower.count("select") > 1:  # fmt: skip
            raise LostConnection
        end = lower.index("from") if "from" in lower else len(words)
        wanted = split(words[1:end])
        if "from" not in lower:
            names = ["".join(w for _k, w in item) for item in wanted]
            return names, [[self.constant(item) for item in wanted]]
        at = end + 1
        if at >= len(words):
            raise LostConnection
        schema, name = None, words[at][1]
        at += 1
        if at + 1 < len(words) and lower[at] == ".":
            schema, name, at = name, words[at + 1][1], at + 2
        columns, rows = self.table(name, schema)
        index = {c.lower(): i for i, c in enumerate(columns)}

        def column(token) -> int:
            if token[0] != "name" or token[1].lower() not in index:
                raise SqlError(f"ERROR 1054 (42S22): Unknown column '{token[1]}' in 'field list'")
            return index[token[1].lower()]

        if at < len(words) and lower[at] == "where":
            at += 1
            while True:
                if at + 2 >= len(words):
                    raise LostConnection
                i, sign, value = column(words[at]), lower[at + 1], words[at + 2]
                if sign == "is":
                    raise LostConnection
                rows = [r for r in rows if compare(r[i], sign, value)]
                at += 3
                if at < len(words) and lower[at] == "and":
                    at += 1
                    continue
                break
        if at + 2 < len(words) and lower[at : at + 2] == ["order", "by"]:
            i, at = column(words[at + 2]), at + 3
            rows = sorted(rows, key=cmp_to_key(lambda a, b: order(a[i], b[i])))
            if at < len(words) and lower[at] in ("asc", "desc"):
                rows = rows[::-1] if lower[at] == "desc" else rows
                at += 1
        if at < len(words) and lower[at] == "limit":
            numbers = [int(w) for k, w in words[at + 1 :] if k == "number" and w.isdigit()]
            if not numbers:
                raise LostConnection
            skip, count = (numbers[0], numbers[1]) if len(numbers) > 1 and lower[at + 2] == "," else (numbers[1] if len(numbers) > 1 else 0, numbers[0])  # fmt: skip
            rows, at = rows[skip : skip + count], len(words)
        if at != len(words):
            raise LostConnection
        if [w for _k, w in wanted[0]] == ["*"] and len(wanted) == 1:
            return columns, rows
        if len(wanted) == 1 and len(wanted[0]) == 4 and lower[1:3] == ["count", "("]:
            return ["".join(w for _k, w in wanted[0])], [[len(rows)]]
        if any(len(item) != 1 for item in wanted):
            raise LostConnection
        if len(wanted) > MAX_PICKED:
            raise LostConnection
        picked = [column(item[0]) for item in wanted]
        return [columns[i] for i in picked], [[r[i] for i in picked] for r in rows]

    def constant(self, item) -> str | None:
        text = "".join(w for _k, w in item).lower()
        if len(item) == 1 and item[0][0] in ("str", "number"):
            return item[0][1]
        values = {
            "version()": VERSION, "@@version": VERSION, "user()": f"{self.user}@{self.client}",
            "current_user()": f"{self.user}@%", "current_user": f"{self.user}@%", "database()": self.current,
            "@@hostname": self.host, "@@datadir": "/var/lib/mysql/", "@@port": "3306",
        }  # fmt: skip
        if text not in values:
            raise LostConnection
        return values[text]


def split(words) -> list[list]:
    """Comma-separated items, parentheses kept together."""
    out, depth = [[]], 0
    for token in words:
        depth += {"(": 1, ")": -1}.get(token[1], 0) if token[0] == "sign" else 0
        if token == ("sign", ",") and depth == 0:
            out.append([])
        else:
            out[-1].append(token)
    if any(not item for item in out):
        raise LostConnection
    return out


def matches(text, pattern: str | None) -> bool:
    if pattern is None:
        return True
    glob = pattern[:200].replace("[", "[[]").replace("*", "[*]").replace("?", "[?]")
    return globs.matches(str(text).lower(), glob.replace("%", "*").replace("_", "?").lower())


def order(a, b) -> int:
    if a is None or b is None:
        return (a is not None) - (b is not None)
    if isinstance(a, int | float) and isinstance(b, int | float):
        return (a > b) - (a < b)
    return (str(a).lower() > str(b).lower()) - (str(a).lower() < str(b).lower())


def compare(cell, sign: str, token) -> bool:
    kind, value = token
    if kind == "name" or cell is None:
        return False
    if sign == "like":
        return matches(cell, value)
    if isinstance(cell, int | float):
        try:
            value = float(value)
        except ValueError:
            value = 0.0
    result = order(cell, value)
    table = {"=": result == 0, "!=": result != 0, "<>": result != 0, "<": result < 0, ">": result > 0, "<=": result <= 0, ">=": result >= 0}  # fmt: skip
    if sign not in table:
        raise LostConnection
    return table[sign]


def show_cell(value) -> str:
    return "NULL" if value is None else str(value)


def as_table(columns, rows, meter=None) -> str:
    shown = [[show_cell(v) for v in r] for r in rows[:MAX_SHOWN]]
    widths = [max(len(c), *(len(r[i]) for r in shown)) if shown else len(c) for i, c in enumerate(columns)]  # fmt: skip
    if meter:
        meter.charge((sum(widths) + 3 * len(widths)) * (len(shown) + 4))
    rule = "+" + "+".join("-" * (w + 2) for w in widths) + "+\n"
    numeric = [bool(rows) and all(isinstance(r[i], int | float) or r[i] is None for r in rows) for i in range(len(columns))]  # fmt: skip
    head = "|" + "|".join(f" {c:<{w}} " for c, w in zip(columns, widths, strict=True)) + "|\n"
    body = "".join("|" + "|".join(f" {v:>{w}} " if n else f" {v:<{w}} " for v, w, n in zip(r, widths, numeric, strict=True)) + "|\n" for r in shown)  # fmt: skip
    return rule + head + rule + body + rule


def create_table(name: str, columns, rows) -> str:
    lines = [f"  `{c}` {Session.kind({'rows': rows}, i)}" + (" NOT NULL" if i == 0 else " DEFAULT NULL") for i, c in enumerate(columns)]  # fmt: skip
    lines.append(f"  PRIMARY KEY (`{columns[0]}`)")
    return f"CREATE TABLE `{name}` (\n" + ",\n".join(lines) + "\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci"  # fmt: skip


def parse(argv) -> dict:
    out = {"host": "", "user": "", "password": None, "ask": False, "run": [], "words": [], "names": True, "batch": False, "port": 3306}  # fmt: skip
    args = list(argv[1:])
    long = {"--host": "host", "--user": "user", "--execute": "run", "--database": "words", "--port": "port"}  # fmt: skip
    short = {"h": "host", "u": "user", "e": "run", "D": "words", "P": "port"}
    while args:
        arg = args.pop(0)
        key, eq, value = arg.partition("=")
        if key in long:
            name, value = long[key], value if eq else (args.pop(0) if args else "")
        elif key == "--password" or arg.startswith("-p") and not arg.startswith("--"):
            value = value if key == "--password" else arg[2:]
            out["password"], out["ask"] = value or None, not value
            continue
        elif arg.startswith("-") and not arg.startswith("--") and arg[1:2] in short:
            name, value = short[arg[1]], arg[2:] or (args.pop(0) if args else "")
        elif arg.startswith("-"):
            out["names"] &= not (arg == "--skip-column-names" or re.fullmatch(r"-[sB]*N[sB]*", arg) is not None)  # fmt: skip
            out["batch"] |= arg in ("--batch", "--silent") or re.fullmatch(r"-[sBN]+", arg) is not None  # fmt: skip
            continue
        else:
            name, value = "words", arg
        if isinstance(out[name], list):
            out[name].append(value)
        else:
            out[name] = value
    return out


def connect(sh, io, o) -> Session | int:
    """The connection, or an exit status after the usual error message."""
    found = neighbour(sh, o["host"])
    user, tool = o["user"] or sh.user, "ERROR"
    if found is None and (not resolves(o["host"]) or o["host"].endswith("." + sh.persona.domain)):
        io.err.write(f"{tool} 2005 (HY000): Unknown server host '{o['host']}' (-2)\n")
        return 1
    password = o["password"]
    if o["ask"]:
        password = sh.ask("Enter password: ")
        if password is None:
            return 130
    host = found[0] if found else ""
    stage = sh.vfs.stage
    there = {k.partition("/")[2]: v for k, v in (stage.scene.databases if stage else {}).items() if k.startswith(host + "/")}  # fmt: skip
    sh.emit("credential", {"username": user, "password": password or "", "via": f"mysql {o['host']}"[:200]})  # fmt: skip
    if not host or not there or str(o["port"]) != "3306":
        sh.sleep(min(6.0, sh.persona.settings.max_sleep))
        io.err.write(f"{tool} 2002 (HY000): Can't connect to server on '{o['host']}' (110)\n")
        return 1
    sh.sleep(0.05)
    mine = {n: d for n, d in there.items() if (d["user"], d["password"]) == (user, password)}
    if not mine:
        from ..director.checks import login_print

        sh.vfs.seen.add("refused", f"{host}|{login_print(user, password or '')}")
        io.err.write(f"{tool} 1045 (28000): Access denied for user '{user}'@'{sh.persona.private_ip}' (using password: {'YES' if password else 'NO'})\n")  # fmt: skip
        return 1
    for name in there:
        sh.vfs.seen.add("db", f"{host}/{name}")
    wanted = o["words"][0] if o["words"] else None
    if wanted and wanted not in mine and wanted != "information_schema":
        sh.vfs.seen.add("nodb", f"{host}/{wanted[:60]}")
        io.err.write(f"{tool} 1044 (42000): Access denied for user '{user}'@'%' to database '{wanted}'\n")  # fmt: skip
        return 1
    return Session(mine, user, host, sh.persona.private_ip, wanted)


def show_result(io, result, table: bool, names: bool, meter) -> None:
    if isinstance(result, str):
        io.out.write(result if table else "")
        return
    columns, rows = result
    if table:
        if rows:
            io.out.write(as_table(columns, rows, meter))
    elif rows:
        if names:
            io.out.write("\t".join(columns) + "\n")
        for r in rows[:MAX_SHOWN]:
            io.out.write("\t".join(show_cell(v).replace("\\", "\\\\").replace("\n", "\\n") for v in r) + "\n")  # fmt: skip


@cmd("mysql", "mariadb")
def mysql(sh, argv, io):
    o = parse(argv)
    if "--version" in argv or "-V" in argv:
        io.out.write(f"{argv[0]}  Ver 15.1 Distrib 10.11.14-MariaDB, for debian-linux-gnu (x86_64) using  EditLine wrapper\n")  # fmt: skip
        return 0
    if not o["host"] or o["host"] in ("localhost", "127.0.0.1", "::1"):
        return DELEGATE
    session = connect(sh, io, o)
    if isinstance(session, int):
        return session
    if o["run"] or not io.tty_in:
        text = ";".join(o["run"]) if o["run"] else io.stdin or ""
        table = not io.piped and io.tty_in and not o["batch"]
        for statement in statements(text):
            sh.tick()
            try:
                show_result(io, session.run(statement), table, o["names"], sh.meter)
            except SqlError as exc:
                io.err.write(str(exc).replace("): ", ") at line 1: ", 1) + "\n")
                return 1
            except LostConnection:
                io.err.write("ERROR 2013 (HY000) at line 1: Lost connection to server during query\n")  # fmt: skip
                return 1
        return 0
    return interact(sh, io, session)


def statements(text: str) -> list[str]:
    """Split on semicolons outside quotes."""
    parts = re.findall(r"(?:[^;'\"]|'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|['\"])+", text[:MAX_STATEMENT])  # fmt: skip
    return [p for p in parts if p.strip()][:MAX_STATEMENTS]


def interact(sh, io, session: Session) -> int:
    io.out.write(
        "Welcome to the MariaDB monitor.  Commands end with ; or \\g.\n"
        f"Your MariaDB connection id is 41\nServer version: {VERSION} Debian 12\n\n"
        "Copyright (c) 2000, 2018, Oracle, MariaDB Corporation Ab and others.\n\n"
        "Type 'help;' or '\\h' for help. Type '\\c' to clear the current input statement.\n\n"
    )
    buffer, lost = "", False
    for _ in range(MAX_STATEMENTS):
        sh.tick()
        line = sh.readline(f"MariaDB [{session.current or '(none)'}]> " if not buffer else "    -> ")  # fmt: skip
        sh.renew()  # each statement is a line of its own
        if (
            line is None
            or not buffer
            and line.strip().rstrip(";").rstrip() in ("exit", "quit", "\\q")
        ):
            break
        if line.rstrip().endswith("\\c"):
            buffer = ""
            continue
        buffer = f"{buffer}\n{line}" if buffer else line
        plain = buffer.strip()
        if not plain:
            buffer = ""
            continue
        if not re.search(r"(?:;|\\[gG])\s*$", plain) and not re.match(r"(?i)use\s+\S+$", plain):
            if len(buffer) > MAX_STATEMENT:
                buffer = ""
            continue
        buffer = ""
        for statement in statements(plain) if plain.endswith(";") else [plain]:
            try:
                if lost:
                    io.out.write("ERROR 2006 (HY000): Server has gone away\nNo connection. Trying to reconnect...\nConnection id:    42\n" f"Current database: {session.current or '*** NONE ***'}\n\n")  # fmt: skip
                    lost = False
                result = session.run(statement)
                show_result(io, result, True, True, sh.meter)
                if isinstance(result, tuple):
                    n = len(result[1])
                    io.out.write(f"{n} row{'s' if n != 1 else ''} in set (0.001 sec)\n\n" if n else "Empty set (0.001 sec)\n\n")  # fmt: skip
            except SqlError as exc:
                io.out.write(str(exc) + "\n")
            except LostConnection:
                io.out.write("ERROR 2013 (HY000): Lost connection to server during query\n")
                lost = True
    io.out.write("Bye\n")
    return 0


@cmd("mysqldump", "mariadb-dump")
def mysqldump(sh, argv, io):
    o = parse(argv)
    if not o["host"] or o["host"] in ("localhost", "127.0.0.1", "::1"):
        return DELEGATE
    o["words"], picked = o["words"][:1], o["words"][1:]
    session = connect(sh, io, o)
    if isinstance(session, int):
        return session
    if not session.current:
        if "--all-databases" not in argv and "-A" not in argv:
            io.out.write(f"Usage: {argv[0]} [OPTIONS] database [tables]\nOR     {argv[0]} [OPTIONS] --databases DB1 [DB2 DB3...]\nOR     {argv[0]} [OPTIONS] --all-databases\n")  # fmt: skip
            return 1
        session.current = next(iter(session.databases))
    if session.current not in session.databases:
        io.err.write(f"{argv[0]}: Dumping '{session.current}' DB content is not supported\n")
        return 2
    io.out.write(f"-- MariaDB dump 10.19  Distrib 10.11.14-MariaDB, for debian-linux-gnu (x86_64)\n--\n-- Host: {session.host}    Database: {session.current}\n-- ------------------------------------------------------\n-- Server version\t{VERSION}\n\n")  # fmt: skip
    for name, t in sorted(session.databases[session.current]["tables"].items()):
        if picked and name not in picked:
            continue
        sh.tick()
        io.out.write(f"--\n-- Table structure for table `{name}`\n--\n\nDROP TABLE IF EXISTS `{name}`;\n{create_table(name, t['columns'], t['rows'])};\n\n")  # fmt: skip
        values = ",\n".join("(" + ",".join(literal(v) for v in r) + ")" for r in t["rows"])
        if values:
            io.out.write(f"INSERT INTO `{name}` VALUES\n{values};\n\n")
    io.out.write(f"-- Dump completed on {sh.persona.now():%Y-%m-%d %H:%M:%S}\n")
    return 0


def literal(value) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, int | float):
        return str(value)
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"
