"""In-memory filesystem: a shared read-only base plus a per-visitor overlay.

Nothing here touches the real disk. Sizes are bounded so that an attacker cannot
exhaust the honeypot's memory.
"""

from __future__ import annotations

import hashlib
import posixpath
import sys
import threading
import time
from dataclasses import dataclass, field, replace

from .meter import watch

MAX_FILE_BYTES = 256 * 1024
MAX_OVERLAY_BYTES = 4 * 1024 * 1024
MAX_OVERLAY_NODES = 2000
MAX_PATH = 1024
SENT = (
    "upload:"  # origin of a file that a visitor sent (shell/transfer.py), before its fingerprints
)


class VfsError(OSError):
    """Carries the message a real shell command would print."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass
class Node:
    kind: str  # dir | file | link
    content: str = ""
    mode: int = 0o644
    owner: str = "root"
    group: str = "root"
    mtime: float = 0.0
    size: int | None = None  # advertised size, for binaries we do not store
    target: str = ""
    binary: bool = False
    # Where the content came from: "" (system), "attacker" (typed here), "url:<...>", "upload:<...>".
    origin: str = ""
    # `chattr`: "i" (nothing changes) or "a" (it only grows).
    fixed: str = ""

    @property
    def weight(self) -> int:
        """Memory it takes. A character costs 1, 2 or 4 bytes, by the widest one of its text."""
        return sum(map(sys.getsizeof, (self.content, self.target, self.owner, self.group, self.origin)))  # fmt: skip

    @property
    def sent(self) -> bool:
        """Holds something that a visitor sent with scp or sftp: no model may see it."""
        return self.origin.startswith(SENT)

    @property
    def print(self) -> str:
        """Fingerprint of everything `ls -l` and `cat` show."""
        text = f"{self.mode} {self.owner} {self.group} {int(self.mtime)} {self.size} {self.content}"
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]

    @property
    def length(self) -> int:
        if self.size is not None:
            return self.size
        return 4096 if self.kind == "dir" else len(self.content.encode("utf-8", "replace"))


def login_print(user: str, password: str) -> str:
    """How a refused login is remembered, without the password."""
    return Node("file", f"{user}\0{password}").print


@dataclass
class Seen:
    """What the visitor has been shown, so that nobody can change it behind their back.

    It errs on the side of "shown": an internal lookup counts too. Past the limit, everything does.
    """

    files: dict[str, str] = field(default_factory=dict)  # path -> fingerprint
    folders: set[str] = field(default_factory=set)  # listed
    missing: set[str] = field(default_factory=set)
    own: set[str] = field(default_factory=set)  # created, changed or deleted by the visitor
    facts: set[str] = field(default_factory=set)  # "db:db01/portail", "host:intra01", ...
    news: list[tuple[str, str, str]] = field(default_factory=list)  # not yet sent to the director
    full: bool = False
    on: bool = True  # False when no director is there to read it
    weight: int = 0

    LIMIT, WEIGHT = 6000, 500_000

    def add(self, kind: str, name: str, value: str = "") -> None:
        table = {"file": self.files, "folder": self.folders, "missing": self.missing, "own": self.own}.get(kind, self.facts)  # fmt: skip
        key = f"{kind}:{name}" if table is self.facts else name
        if not self.on or self.full or key in table:
            return
        self.weight += len(name)
        if sum(map(len, (self.files, self.folders, self.missing, self.own, self.facts))) >= self.LIMIT or self.weight > self.WEIGHT:  # fmt: skip
            self.full = True
            self.news.append(("full", "", ""))
            return
        if kind == "file":
            self.files[key] = value
        else:
            table.add(key)
        self.news.append((kind, name, value))


@dataclass
class Vfs:
    base: dict[str, Node]
    overlay: dict[str, Node | None] = field(default_factory=dict)  # None = deleted
    used: int = 0
    costs: dict[str, int] = field(default_factory=dict)  # what each path counts in `used`
    # The copy that a worker holds is brought up to date with what changed since: see `since`.
    turn: int = 0
    turns: dict[str, int] = field(default_factory=dict)  # path -> when it last changed
    lock: object = field(default_factory=threading.Lock, repr=False)
    # Between the two: what the director prepared for this visitor (director/scene.py).
    stage: object | None = None
    prepared: dict[str, Node] = field(default_factory=dict)
    seen: Seen = field(default_factory=Seen)
    # The line being run read a file that was sent: what it writes may hold it.
    mixing: bool = False
    # This visitor displayed a file they had sent: no model sees the session again.
    private: bool = False
    # This visitor spoke to the model, or tried several times: none answers them any more.
    muted: bool = False
    doubts: int = 0

    # --- paths
    @staticmethod
    def norm(path: str, cwd: str = "/") -> str:
        if len(path) > MAX_PATH:
            raise VfsError("File name too long")
        full = posixpath.normpath(posixpath.join(cwd, path or "."))
        return "/" + full.lstrip("/")

    def _raw(self, path: str) -> Node | None:
        watch()
        if path in self.overlay:
            return self.overlay[path]
        return self.prepared.get(path) or self.base.get(path)

    def resolve(self, path: str, follow: bool = True) -> str:
        """Follow symlinks in every component (bounded)."""
        for _ in range(16):
            parts = [p for p in path.split("/") if p]
            current, changed = "", False
            for i, part in enumerate(parts):
                candidate = f"{current}/{part}"
                node = self._raw(candidate)
                last = i == len(parts) - 1
                if node and node.kind == "link" and (follow or not last):
                    rest = "/".join(parts[i + 1 :])
                    path = self.norm(node.target, current or "/")
                    path = self.norm(rest, path) if rest else path
                    changed = True
                    break
                current = candidate
            if not changed:
                return current or "/"
        raise VfsError("Too many levels of symbolic links")

    def get(self, path: str, follow: bool = True) -> Node | None:
        real = self.resolve(path, follow)
        node = self._raw(real)
        if node is None:
            self.seen.add("missing", real)
        elif node.kind == "file" and real not in self.seen.files:
            self.seen.add("file", real, node.print)
        return node

    def peek(self, path: str) -> Node | None:
        """Like get, for our own needs: the visitor is not shown anything."""
        return self._raw(self.resolve(path))

    def exists(self, path: str) -> bool:
        return self.get(path) is not None

    def is_dir(self, path: str) -> bool:
        node = self.get(path)
        return bool(node and node.kind == "dir")

    def listdir(self, path: str) -> list[str]:
        path = self.resolve(path)
        self.seen.add("folder", path)
        prefix = path.rstrip("/") + "/"
        names = set()
        for source in (self.base, self.prepared, self.overlay):
            for p in list(source):
                if p.startswith(prefix) and p != prefix and "/" not in p[len(prefix) :]:
                    if self._raw(p) is not None:
                        names.add(p[len(prefix) :])
        return sorted(names, key=lambda n: (n.lstrip(".").lower(), n))

    # --- permissions
    @staticmethod
    def allowed(node: Node, user: str, bit: int) -> bool:
        """bit: 4 read, 2 write, 1 execute."""
        if user == "root":
            return bit != 1 or node.kind == "dir" or bool(node.mode & 0o111)
        if node.owner == user:
            return bool((node.mode >> 6) & bit)
        if node.group == user:
            return bool((node.mode >> 3) & bit)
        return bool(node.mode & bit)

    def read(self, path: str, user: str) -> Node:
        node = self.get(path)
        if node is None:
            raise VfsError("No such file or directory")
        if node.kind == "dir":
            raise VfsError("Is a directory")
        if not self.allowed(node, user, 4):
            raise VfsError("Permission denied")
        return node

    # --- changes
    def mark(self, path: str) -> None:
        """This path of the overlay changed."""
        self.turn += 1
        self.turns[path] = self.turn

    def since(self, turn: int) -> dict[str, Node | None]:
        """What changed in the overlay after that moment."""
        if turn >= self.turn:
            return {}
        return {p: self.overlay[p] for p, t in list(self.turns.items()) if t > turn and p in self.overlay}  # fmt: skip

    def accept(self, path: str, node: Node | None) -> None:
        """A change made on another copy, by the same visitor. What does not fit is dropped."""
        try:
            self._store(path, node)
        except VfsError:
            pass

    def _put(self, path: str, node: Node | None) -> None:
        self._store(path, node)
        self.seen.add("own", path)

    def _store(self, path: str, node: Node | None) -> None:
        cost = sys.getsizeof(path) + (node.weight if node else 0)
        delta = cost - self.costs.get(path, 0)
        if self.used + delta > MAX_OVERLAY_BYTES or (
            path not in self.overlay and len(self.overlay) >= MAX_OVERLAY_NODES
        ):
            raise VfsError("No space left on device")
        self.overlay[path] = node
        self.costs[path] = cost
        self.used += delta
        self.mark(path)

    def under(self, folder: str) -> dict[str, Node]:
        """Everything below a folder, as the visitor finds it. Counts as listed, folder by folder."""
        prefix = folder.rstrip("/") + "/"
        merged = {**self.base, **self.prepared, **self.overlay}
        out = {p: n for p, n in sorted(merged.items()) if n and p.startswith(prefix)}
        for path in (folder, *(p for p, n in out.items() if n.kind == "dir")):
            self.seen.add("folder", path)
        return out

    @staticmethod
    def _free(*nodes: Node | None) -> None:
        if any(n and n.fixed for n in nodes):
            raise VfsError("Operation not permitted")

    def _parent_writable(self, path: str, user: str) -> None:
        parent = self.get(posixpath.dirname(path))
        if parent and "i" in parent.fixed:
            raise VfsError("Operation not permitted")
        if parent is None:
            raise VfsError("No such file or directory")
        if parent.kind != "dir":
            raise VfsError("Not a directory")
        if not self.allowed(parent, user, 2):
            raise VfsError("Permission denied")

    def write(
        self,
        path: str,
        content: str,
        user: str,
        *,
        append: bool = False,
        origin: str = "attacker",
        size: int | None = None,
        binary: bool = False,
    ) -> Node:
        if self.mixing and origin == "attacker":
            origin = SENT
        path = self.resolve(path)
        node = self._raw(path)
        if node and node.kind == "dir":
            raise VfsError("Is a directory")
        if node:
            if not self.allowed(node, user, 2):
                raise VfsError("Permission denied")
            if node.fixed != "a" or not append:
                self._free(node)
        else:
            self._parent_writable(path, user)
        if path.startswith("/dev/") and node:
            return node  # /dev/null and friends swallow everything
        if append and node:
            if not content:  # `touch`: the same file, more recent
                self._put(path, replace(node, mtime=time.time()))
                return self.overlay[path]
            content = node.content + content
            if node.sent:
                origin = SENT  # it still holds what came from outside
        content = content[:MAX_FILE_BYTES]
        now = time.time()
        if node:
            new = replace(node, content=content, mtime=now, origin=origin, size=size, binary=binary)
        else:
            new = Node("file", content, 0o644, user, user, now, size, origin=origin, binary=binary)
        self._put(path, new)
        return new

    def mkdir(self, path: str, user: str, parents: bool = False) -> None:
        path = self.resolve(path)
        node = self._raw(path)
        if node:
            if parents and node.kind == "dir":
                return
            raise VfsError("File exists")
        parent = posixpath.dirname(path)
        if parents and self._raw(parent) is None:
            self.mkdir(parent, user, True)
        self._parent_writable(path, user)
        self._put(path, Node("dir", "", 0o755, user, user, time.time()))

    def symlink(self, path: str, target: str, user: str) -> None:
        path = self.resolve(path, follow=False)
        if len(target) > MAX_PATH:
            raise VfsError("File name too long")
        if self._raw(path):
            raise VfsError("File exists")
        self._parent_writable(path, user)
        self._put(path, Node("link", "", 0o777, user, user, time.time(), len(target), target))

    def removable(self, path: str, user: str) -> tuple[str, Node]:
        """The real path of what may go, and what it is."""
        path = self.resolve(path, follow=False)
        node = self._raw(path)
        if node is None:
            raise VfsError("No such file or directory")
        self._parent_writable(path, user)
        prefix = path.rstrip("/") + "/"
        self._free(node, *(n for p, n in self.overlay.items() if n and n.fixed and p.startswith(prefix)))  # fmt: skip
        return path, node

    def remove(self, path: str, user: str) -> None:
        path, node = self.removable(path, user)
        prefix = path.rstrip("/") + "/"
        if node.kind == "dir":
            for p in [p for p in {**self.base, **self.prepared, **self.overlay} if p.startswith(prefix)]:  # fmt: skip
                self._put(p, None)
        self._put(path, None)

    def rename(self, a: str, b: str, user: str) -> None:
        """Move a file, or a folder with what it holds. Replaces a file, or an empty folder."""
        a, b = self.resolve(a, follow=False), self.resolve(b, follow=False)
        node, there = self._raw(a), self._raw(b)
        if node is None:
            raise VfsError("No such file or directory")
        if a == b:
            return
        if (b + "/").startswith(a + "/"):
            raise VfsError("Invalid argument")
        self._parent_writable(a, user)
        self._parent_writable(b, user)
        self._free(node, there)
        if there and (there.kind == "dir") != (node.kind == "dir"):
            raise VfsError("Is a directory" if there.kind == "dir" else "Not a directory")
        if there and there.kind == "dir" and self.listdir(b):
            raise VfsError("Directory not empty")
        inside = self.under(a) if node.kind == "dir" else {}
        if len(self.overlay) + 2 * len(inside) + 2 > MAX_OVERLAY_NODES:
            raise VfsError("No space left on device")
        name = a.rsplit("/", 1)[-1]
        if node.binary and not node.origin and not node.target and node.mode & 0o111:
            node = replace(node, target=name)  # a program keeps its behaviour under another name
        for path, child in inside.items():
            self._put(b + path[len(a) :], child)
            self._put(path, None)
        self._put(b, node)
        self._put(a, None)

    def chattr(self, path: str, user: str, **changes) -> None:
        path = self.resolve(path)
        node = self._raw(path)
        if node is None:
            raise VfsError("No such file or directory")
        if user != "root" and node.owner != user:
            raise VfsError("Operation not permitted")
        if "fixed" not in changes:
            self._free(node)
        self._put(path, replace(node, **changes))

    def digest(self) -> str:
        """Fingerprint of what the visitor changed (timestamps excluded)."""
        h = hashlib.sha256()
        if self.stage:
            h.update(f"stage {self.stage.scene.dump()}\0".encode("utf-8", "replace"))
        for path in sorted(self.overlay):
            node = self.overlay[path]
            h.update(path.encode("utf-8", "replace") + b"\0")
            if node:
                h.update(
                    f"{node.kind}{node.mode}{node.owner}{node.target}{node.length}{node.fixed}\0".encode()
                )
                h.update(node.content.encode("utf-8", "replace"))
        return h.hexdigest()[:24]
