"""What the director prepares for one visitor: files, accounts, machines and databases.

A scene is plain data. Secrets never appear in it: the director writes {{secret:label}}, and the
value, derived from HONEY_WORLD_SEED, is filled in when the scene reaches the visitor.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import posixpath
import re
import time
from dataclasses import dataclass, field

from ..vfs import Node
from ..world import ADDRESSES, DOMAIN, World

MAX_FILES, MAX_FILE, MAX_TOTAL = 40, 64 * 1024, 512 * 1024
MAX_HOSTS, MAX_SERVICES, MAX_USERS, MAX_SECRETS = 6, 8, 6, 12
MAX_SCENE = 1024 * 1024  # everything together, once written as JSON
MAX_DATABASES, MAX_TABLES, MAX_COLUMNS, MAX_ROWS, MAX_CELL = 3, 12, 16, 400, 500
DAY = 86400
PLACEHOLDER = re.compile(r"\{\{secret:([a-z0-9-]{1,30})\}\}")
NAME = re.compile(r"[a-z][a-z0-9_-]{0,30}")
KINDS = ("password", "token", "hash")
# Folders the director may write in. The rest of the machine is fixed.
ROOTS = ("/srv/", "/home/", "/opt/", "/mnt/", "/root/", "/var/www/", "/var/log/", "/var/backups/")
SYSTEM_USERS = ("root", "www-data", "mysql")
BCRYPT = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


class SceneError(ValueError):
    """An element that a scene cannot hold. The message is shown to the director."""


def need(ok: bool, message: str) -> None:
    if not ok:
        raise SceneError(message)


@dataclass
class Scene:
    files: dict[str, dict] = field(default_factory=dict)
    users: dict[str, str] = field(default_factory=dict)
    hosts: dict[str, dict] = field(default_factory=dict)
    databases: dict[str, dict] = field(default_factory=dict)  # "host/name"
    secrets: dict[str, str] = field(default_factory=dict)  # label -> kind

    @classmethod
    def load(cls, text: str | None) -> Scene:
        return cls(**json.loads(text)) if text else cls()

    def dump(self) -> str:
        return json.dumps(self.__dict__, ensure_ascii=False, sort_keys=True)

    def copy(self) -> Scene:
        return Scene(**copy.deepcopy(self.__dict__))

    def empty(self) -> bool:
        return not any(self.__dict__.values())

    # --- changes, each with its own bounds
    def put_file(self, path: str, content: str, owner: str, mode: str, days_ago: float) -> None:
        need(posixpath.normpath(path) == path and len(path) <= 200, "path: absolute and normalised")
        need(path.startswith(ROOTS), "path: only under " + " ".join(ROOTS))
        need(re.fullmatch(r"[\w./ @+-]+", path, re.A) is not None, "path: unusual character")
        need("/.ssh" not in path, "path: SSH keys are not part of a scene")
        need(re.fullmatch(r"0?[0-7]{3}", mode) is not None, "mode: three octal digits, such as 640")
        need(0 <= days_ago <= 1500, "days_ago: between 0 and 1500")
        size = len(content.encode("utf-8", "replace"))
        need(size <= MAX_FILE, f"content: {MAX_FILE} bytes at most")
        need(path in self.files or len(self.files) < MAX_FILES, f"files: {MAX_FILES} at most")
        others = sum(len(f["content"].encode("utf-8", "replace")) for p, f in self.files.items() if p != path)  # fmt: skip
        need(others + size <= MAX_TOTAL, f"files: {MAX_TOTAL} bytes in total at most")
        self.files[path] = {"content": content, "owner": owner, "mode": int(mode, 8), "mtime": time.time() - days_ago * DAY}  # fmt: skip

    def put_user(self, login: str, full_name: str) -> None:
        need(NAME.fullmatch(login) is not None, "login: lower case letters, digits, - and _")
        need(re.fullmatch(r"[\w .'-]{0,60}", full_name) is not None, "full_name: plain words")
        need(login in self.users or len(self.users) < MAX_USERS, f"users: {MAX_USERS} at most")
        self.users[login] = full_name

    def put_host(self, name: str, address: str, role: str, services: list[dict]) -> None:
        need(re.fullmatch(r"[a-z][a-z0-9-]{1,20}", name) is not None, "name: a short host name")
        need(name not in ADDRESSES, "name: this machine already exists and is fixed")
        try:
            inside = ipaddress.ip_address(address) in ipaddress.ip_network("10.20.0.0/24")
        except ValueError:
            inside = False
        last = int(address.rsplit(".", 1)[1]) if inside else 0
        need(inside and 1 < last < 255, "address: in 10.20.0.0/24, and not the gateway")
        need(name in self.hosts or len(self.hosts) < MAX_HOSTS, f"hosts: {MAX_HOSTS} at most")
        need(len(services) <= MAX_SERVICES, f"services: {MAX_SERVICES} at most")
        need(len(role) <= 200, "role: 200 characters at most")
        clean = []
        for s in services:
            port, kind = s.get("port"), s.get("name", "")
            need(isinstance(port, int) and 0 < port < 65536, "port: between 1 and 65535")
            need(NAME.fullmatch(kind) is not None, "service name: such as http or mysql")
            banner, pages = str(s.get("banner") or ""), s.get("pages") or {}
            need(len(banner) <= 300, "banner: 300 characters at most")
            need(isinstance(pages, dict) and len(pages) <= 10, "pages: 10 at most, by path")
            for path, body in pages.items():
                need(
                    re.fullmatch(r"/[\w./-]{0,100}", path) is not None,
                    "pages: paths such as /login",
                )
                need(isinstance(body, str) and len(body) <= 20000, "page: 20000 characters at most")
            clean.append({"port": port, "name": kind, "banner": banner, "pages": dict(pages)})
        self.hosts[name] = {"address": address, "role": role, "services": clean}

    def put_database(self, host: str, name: str, user: str, secret: str) -> None:
        need(NAME.fullmatch(name) is not None and NAME.fullmatch(user) is not None, "name and user: plain words")  # fmt: skip
        key = f"{host}/{name}"
        need(key in self.databases or len(self.databases) < MAX_DATABASES, f"databases: {MAX_DATABASES} at most")  # fmt: skip
        tables = self.databases.get(key, {}).get("tables", {})
        self.databases[key] = {"user": user, "secret": secret, "tables": tables}

    def put_table(self, key: str, table: str, columns: list[str], rows: list[list]) -> int:
        need(key in self.databases, "database: create it first, then name it host/name")
        need(NAME.fullmatch(table) is not None, "table: a plain name")
        need(1 <= len(columns) <= MAX_COLUMNS and len(set(columns)) == len(columns), f"columns: 1 to {MAX_COLUMNS}, all different")  # fmt: skip
        need(all(NAME.fullmatch(c) for c in columns), "columns: plain names")
        tables = self.databases[key]["tables"]
        need(table in tables or len(tables) < MAX_TABLES, f"tables: {MAX_TABLES} at most")
        known = tables.get(table)
        need(known is None or known["columns"] == columns, "columns: differ from those already set")
        kept = known["rows"] if known else []
        need(len(kept) + len(rows) <= MAX_ROWS, f"rows: {MAX_ROWS} per table at most")
        for row in rows:
            need(isinstance(row, list) and len(row) == len(columns), "rows: one value per column")
            need(all(v is None or isinstance(v, str | int | float) for v in row), "rows: text, numbers or null")  # fmt: skip
            need(not any(isinstance(v, bool) or isinstance(v, float) and not math.isfinite(v) or isinstance(v, int) and abs(v) > 10**15 for v in row), "rows: ordinary numbers")  # fmt: skip
            need(all(len(str(v)) <= MAX_CELL for v in row), f"rows: {MAX_CELL} characters per value")  # fmt: skip
        tables[table] = {"columns": list(columns), "rows": kept + rows}
        return len(tables[table]["rows"])

    def put_secret(self, label: str, kind: str) -> str:
        need(re.fullmatch(r"[a-z][a-z0-9-]{1,29}", label) is not None, "label: lower case letters, digits and -")  # fmt: skip
        need(label not in Secrets.RESERVED, "label: reserved")
        need(kind in KINDS, "kind: " + ", ".join(KINDS))
        need(label in self.secrets or len(self.secrets) < MAX_SECRETS, f"secrets: {MAX_SECRETS} at most")  # fmt: skip
        self.secrets[label] = kind
        return "{{secret:" + label + "}}"

    def drop(self, kind: str, name: str) -> None:
        table = {"file": self.files, "user": self.users, "host": self.hosts, "database": self.databases, "secret": self.secrets}.get(kind)  # fmt: skip
        need(table is not None, "kind: file, user, host, database or secret")
        need(name in table, f"{kind}: no such item")
        del table[name]

    # --- reading
    def texts(self):
        """(where, text) for everything the visitor could read."""
        for path, item in self.files.items():
            yield path, item["content"]
        for login, name in self.users.items():
            yield f"user {login}", name
        for name, host in self.hosts.items():
            for s in host["services"]:
                yield f"{name}:{s['port']}", s["banner"]
                for path, body in s["pages"].items():
                    yield f"http://{name}:{s['port']}{path}", body
        for key, db in self.databases.items():
            for table, t in db["tables"].items():
                yield f"{key}.{table}", "\n".join("\t".join("" if v is None else str(v) for v in r) for r in t["rows"])  # fmt: skip

    def names(self):
        """(where, text) for the names the visitor could read, which are text too."""
        for path in self.files:
            yield path, path
        for login in self.users:
            yield f"user {login}", login
        for name, host in self.hosts.items():
            words = [name, host["role"], *(s["name"] for s in host["services"])]
            words += [p for s in host["services"] for p in s["pages"]]
            yield f"machine {name}", "\n".join(words)
        for key, db in self.databases.items():
            words = [key, db["user"], *db["tables"]]
            words += [c for t in db["tables"].values() for c in t["columns"]]
            yield key, "\n".join(words)

    def summary(self) -> list[str]:
        """One line per item: for the log, the dashboard and the actor's model."""
        out = [f"file {p} ({len(f['content'])} characters)" for p, f in sorted(self.files.items())]
        out += [f"account {u}" for u in sorted(self.users)]
        for name, h in sorted(self.hosts.items()):
            ports = ", ".join(f"{s['port']}/{s['name']}" for s in h["services"])
            out.append(f"machine {name} {h['address']} ({ports or 'no service'})")
        for key, db in sorted(self.databases.items()):
            tables = ", ".join(f"{t} ({len(v['rows'])} rows)" for t, v in db["tables"].items())
            out.append(f"database {key}: {tables or 'no table'}")
        return out + [f"planted secret {label}" for label in sorted(self.secrets)]


class Secrets:
    """Values behind the placeholders. Only code that serves the visitor holds one of these."""

    SHARED = ("db",)  # already visible to a visitor who read the portal's settings
    RESERVED = ("db", "backup-account", "deploy-account", "portal-account", "marker")

    def __init__(self, world: World, unit: str):
        self.world, self.unit = world, unit

    def value(self, label: str, kind: str = "password") -> str:
        if label in self.SHARED:
            return self.world.secret(label)
        name = f"scene:{self.unit}:{label}"
        if kind == "token":
            return "qf_" + self.world.token(name, 32)
        if kind == "hash":
            digest = hashlib.sha512(self.world.token(name, 40).encode()).digest()
            return "$2y$10$" + "".join(BCRYPT[b % 64] for b in digest[:53])
        return self.world.secret(name)

    def fill(self, text: str, scene: Scene) -> str:
        def one(match: re.Match) -> str:
            label = match[1]
            if label not in scene.secrets and label not in self.SHARED:
                return match[0]
            return self.value(label, scene.secrets.get(label, "password"))

        return PLACEHOLDER.sub(one, text)

    def hide(self, text: str, scene: Scene) -> str:
        """The opposite: what the director reads back holds placeholders, never values."""
        for label in (*self.SHARED, *scene.secrets):
            text = text.replace(self.value(label, scene.secrets.get(label, "password")), "{{secret:" + label + "}}")  # fmt: skip
        for lure in self.world.lures.values():
            text = text.replace(lure.password, "(planted secret, not shown)")
        return text.replace(self.world.marker, "(marker, not shown)")


@dataclass
class Stage:
    """A scene as one visitor meets it: secrets filled in, ready for the local shell."""

    scene: Scene
    version: int
    nodes: dict[str, Node]
    secrets: dict[str, str]  # label -> value

    @classmethod
    def build(cls, scene: Scene, secrets: Secrets, persona, version: int = 0) -> Stage:
        nodes: dict[str, Node] = {}
        old = persona.boot_time - 60 * DAY

        def folders(path: str, owner: str, stamp: float) -> None:
            parts = path.strip("/").split("/")[:-1]
            for i in range(1, len(parts) + 1):
                folder = "/" + "/".join(parts[:i])
                if folder not in persona.base and folder not in nodes:
                    nodes[folder] = Node("dir", "", 0o755, owner, owner, stamp)

        if scene.users:
            text, uid = persona.base["/etc/passwd"].content, 1010
            for login, name in sorted(scene.users.items()):
                text += f"{login}:x:{uid}:{uid}:{name},,,:/home/{login}:/bin/bash\n"
                nodes[f"/home/{login}"] = Node("dir", "", 0o755, login, login, old)
                for skel in (".bashrc", ".profile", ".bash_logout"):
                    skeleton = persona.base[f"/etc/skel/{skel}"].content
                    nodes[f"/home/{login}/{skel}"] = Node("file", skeleton, 0o644, login, login, old)  # fmt: skip
                uid += 1
            nodes["/etc/passwd"] = Node("file", text, 0o644, mtime=old)
        for path, item in sorted(scene.files.items()):
            stamp = item["mtime"]
            folders(path, item["owner"], stamp)
            content = secrets.fill(item["content"], scene)
            nodes[path] = Node("file", content, item["mode"], item["owner"], item["owner"], stamp)
        values = {k: secrets.value(k, kind) for k, kind in scene.secrets.items()}
        filled = scene.copy()
        for host in filled.hosts.values():
            for s in host["services"]:
                s["banner"] = secrets.fill(s["banner"], scene)
                s["pages"] = {p: secrets.fill(b, scene) for p, b in s["pages"].items()}
        for db in filled.databases.values():
            db["password"] = secrets.value(db["secret"], scene.secrets.get(db["secret"], "password"))  # fmt: skip
            for t in db["tables"].values():
                t["rows"] = [[secrets.fill(v, scene) if isinstance(v, str) else v for v in r] for r in t["rows"]]  # fmt: skip
        return cls(filled, version, nodes, values)

    def host(self, name: str) -> tuple[str, str, list[dict]] | None:
        """(name, address, services) of a machine of the company, by name or address."""
        short = name.lower().rstrip(".").removesuffix("." + DOMAIN)
        for known, address in {**ADDRESSES, **{n: h["address"] for n, h in self.scene.hosts.items()}}.items():  # fmt: skip
            if short in (known, address):
                services = list(self.scene.hosts.get(known, {}).get("services", []))
                if any(k.startswith(known + "/") for k in self.scene.databases) and all(s["port"] != 3306 for s in services):  # fmt: skip
                    services.append({"port": 3306, "name": "mysql", "banner": "", "pages": {}})
                return known, address, services
        return None

    def track(self, store, sid: str, line: str, output: str, ts: float | None = None) -> None:
        """Note when a secret made for this visitor is read, then used."""
        for label, value in self.secrets.items():
            if value in line:
                store.add_lure_use(sid, f"scene:{label}", "used", "typed in a command", ts)
            elif value in output:
                store.add_lure_use(sid, f"scene:{label}", "seen", line[:300], ts)
