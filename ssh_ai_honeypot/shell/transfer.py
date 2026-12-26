"""File transfers of a visitor: the server side of SFTP (version 3) and of the old scp protocol.

This runs in the confined process of the visitor, like any command. Folders and files are those of the
invented machine; nothing here can open a real one. The bytes of a file that arrives go back to the server,
which seals them (quarantine.py), and their beginning is kept in the invented machine so that `ls`, `cat`
and `sha256sum` agree. Messages and refusals follow OpenSSH 9.2: a full disk is the only excuse we need.
"""

from __future__ import annotations

import posixpath
import re
import struct
from contextlib import contextmanager

from ..meter import LimitReached
from ..vfs import MAX_FILE_BYTES, SENT, Node, VfsError
from .blobs import Blob
from .commands import COMMANDS, cmd, ls_date, mode_string, network_client, to_bytes

MAX_MESSAGE = 256 * 1024  # as OpenSSH
MAX_HANDLES = 100  # as OpenSSH
MAX_READ = MAX_MESSAGE - 1024
KEPT = 32 * 1024  # bytes shown of a file too large for the invented disk
MAX_ANSWERS = 128 * 1024  # bytes of answers sent together
FULL = "No space left on device"
NEVER = 2**64


def text_of(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


class Piped:
    """`echo x | scp -t y`: the command talks to its pipe, not to the visitor's keyboard."""

    def __init__(self, raw, io):
        self.io, self.over = io, False
        self.begin, self.chunk, self.resize = raw.begin, raw.chunk, raw.resize
        self.graft, self.finish, self.drop = raw.graft, raw.finish, raw.drop

    def read(self) -> bytes:
        data, self.over = b"" if self.over else to_bytes(self.io.stdin or ""), True
        return data

    def write(self, data: bytes) -> None:
        self.io.out.write(text_of(data))


@contextmanager
def connected(sh, io):
    """Reads the channel itself, or the pipe that the command was put in."""
    channel, raw = sh.channel, sh.raw
    direct = channel is not None and io.source is channel.source and io.out is channel.out
    sh.raw = raw if direct else Piped(raw, io)
    try:
        yield
    finally:
        sh.raw = raw


class Stream:
    """The bytes of the visitor, read as needed."""

    def __init__(self, sh):
        self.sh, self.raw, self.buffer, self.over = sh, sh.raw, bytearray(), False

    def fill(self) -> bool:
        if not self.over:
            data = self.raw.read()
            self.sh.meter.renew()  # each piece is a line of its own; the server counts all of them
            self.over = not data
            self.buffer += data
        return not self.over

    def take(self, size: int) -> bytes | None:
        """Exactly that many, or None at the end."""
        while len(self.buffer) < size:
            if not self.fill():
                return None
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def some(self, most: int) -> bytes:
        """What is there, at least one byte unless this is the end."""
        if not self.buffer:
            self.fill()
        data = bytes(self.buffer[:most])
        del self.buffer[:most]
        return data


class Arriving:
    """A file being written: to the server for the real bytes, and in the invented machine.

    `base` is what the file already held, when it was opened without being emptied: `scp` does so, writes
    from the start, then cuts the file at its new size. The old bytes are fetched only if they remain.
    """

    def __init__(self, sh, path: str, via: str, size: int | None = None, base: bytes | Blob | None = None):  # fmt: skip
        self.sh, self.path, self.via, self.announced = sh, path, via, size
        self.number: int | None = None
        self.head = bytearray()  # the beginning, for the invented machine
        self.blind = NEVER  # from there on, `head` is not the real content
        self.end = 0  # what the server holds of it
        self.base = b"" if base is None else base
        self.rest = self.base.size if isinstance(self.base, Blob) else len(self.base)  # its old end
        self.changed = base is None  # opened, and left as it was: nothing was sent
        self.failed = self.append = self.readable = False
        self.mtime: float | None = None

    @property
    def size(self) -> int:
        return max(self.end, self.rest)

    def begin(self) -> bool:
        self.changed = True
        if self.number is None and not self.failed:
            self.number = self.sh.raw.begin(self.path, self.via, self.announced)
            self.failed = self.number is None
        return not self.failed

    def put(self, at: int, data: bytes) -> bool:
        if not self.begin() or not self.sh.raw.chunk(self.number, at, data):
            self.failed = True
            return False
        self.end = max(self.end, at + len(data))
        self.show(at, data)
        return True

    def show(self, at: int, data: bytes) -> None:
        if at < MAX_FILE_BYTES:
            piece = data[: MAX_FILE_BYTES - at]
            self.head += bytes(max(0, at - len(self.head)))
            self.head[at : at + len(piece)] = piece

    def settle(self) -> bool:
        """The old content that is still there after what was written."""
        start, self.rest = self.end, max(self.end, self.rest)
        if start >= self.rest:
            return True
        known = self.base.prints.get("sha256") if isinstance(self.base, Blob) else None
        if known:  # sent before, and too large to be held here: the server has it
            if not self.begin() or not self.sh.raw.graft(self.number, known, start, self.rest):
                self.failed = True
                return False
            self.end = self.rest
            self.show(start, self.base.head[start : self.rest])
            self.blind = min(self.blind, max(start, len(self.base.head)))
            return True
        while self.end < self.rest:
            if not self.put(self.end, piece_of(self.base, self.end, min(self.rest - self.end, MAX_READ))):  # fmt: skip
                return False
        return True

    def write(self, at: int, data: bytes) -> bool:
        if not data:  # changes nothing, even past the end
            return not self.failed
        if at > self.end and not self.settle():
            return False
        return self.put(at, data)

    def cut(self, size: int) -> bool:
        """The file gets this size: shorter, or longer with zeros."""
        if size == self.size:
            return not self.failed
        self.changed = True
        if size > self.size and not self.settle():
            return False
        if size > self.end and size < self.rest:
            self.rest = size  # some of the old content goes, that nobody had asked for yet
            return True
        if not self.begin() or not self.sh.raw.resize(self.number, size):
            self.failed = True
            return False
        self.end, self.rest = size, min(self.rest, size)
        del self.head[size:]
        return True

    def read(self, at: int, size: int) -> bytes | None:
        """What a handle open both ways reads back. None when only the server knows."""
        size = max(0, min(size, self.size - at))
        if at >= self.end:
            return piece_of(self.base, at, size)
        here = min(size, self.end - at)
        if at + here > min(self.blind, MAX_FILE_BYTES):
            return None
        data = bytes(self.head[at : at + here]).ljust(here, b"\0")
        return data + (piece_of(self.base, self.end, size - here) if size > here else b"")

    def finish(self) -> bool:
        if not self.changed:
            return True
        prints = self.sh.raw.finish(self.number) if self.settle() and self.begin() else None
        if prints is None:
            self.failed = True
            return False
        whole = self.size <= min(MAX_FILE_BYTES, self.blind)
        content = bytes(self.head[: self.blind])
        content = content.ljust(self.size, b"\0") if whole else content[:KEPT]
        names = ("sha256",) if whole else ("sha256", "md5", "sha1", "sha224", "sha512")
        origin = SENT + ":".join(prints[n] for n in names)
        for most in (len(content), 512):  # less of it when the invented disk is nearly full
            part = whole and most >= len(content)
            try:
                self.sh.vfs.write(self.path, text_of(content[:most]), self.sh.user, origin=origin, size=None if part else self.size, binary=not part)  # fmt: skip
                if self.mtime is not None:
                    self.sh.vfs.chattr(self.path, "root", mtime=self.mtime)
                return True
            except VfsError as exc:
                if exc.message != FULL:
                    return False
        return False


def open_for_writing(sh, path: str, mode: int, via: str, size: int | None = None) -> Arriving:
    """The file appears at once, empty, as on a real machine. VfsError when it cannot."""
    if len(to_bytes(path.rsplit("/", 1)[-1])) > 255:
        raise VfsError("File name too long")
    new = sh.vfs.get(path) is None
    sh.vfs.write(path, "", sh.user, origin=SENT)
    if new:
        sh.vfs.chattr(path, "root", mode=mode & 0o777 & ~0o022)
    return Arriving(sh, path, via, size)


def content_of(sh, path: str) -> bytes | Blob:
    """What a visitor may take away: an invented file, or their own."""
    found = sh.open(path, private=False)
    return found if isinstance(found, Blob) else to_bytes(found)


def piece_of(content: bytes | Blob, at: int, size: int) -> bytes:
    return content.slice(at, size) if isinstance(content, Blob) else content[at : at + size]


# ------------------------------------------------------------------------------ SFTP

INIT, VERSION, OPEN, CLOSE, READ, WRITE, LSTAT, FSTAT, SETSTAT, FSETSTAT = range(1, 11)
OPENDIR, READDIR, REMOVE, MKDIR, RMDIR, REALPATH, STAT, RENAME, READLINK, SYMLINK = range(11, 21)
STATUS, HANDLE, DATA, NAME, ATTRS = 101, 102, 103, 104, 105
EXTENDED, EXTENDED_REPLY = 200, 201
OK, EOF, NO_FILE, DENIED, FAILURE, BAD, UNSUPPORTED = 0, 1, 2, 3, 4, 5, 8
SAID = {OK: "Success", EOF: "End of file", NO_FILE: "No such file", DENIED: "Permission denied", FAILURE: "Failure", BAD: "Bad message", UNSUPPORTED: "Operation unsupported"}  # fmt: skip
CODES = {"No such file or directory": NO_FILE, "Not a directory": NO_FILE, "Too many levels of symbolic links": NO_FILE, "Permission denied": DENIED, "Operation not permitted": DENIED, "File name too long": BAD}  # fmt: skip
EXTENSIONS = (
    ("posix-rename@openssh.com", "1"), ("statvfs@openssh.com", "2"), ("fstatvfs@openssh.com", "2"),
    ("hardlink@openssh.com", "1"), ("fsync@openssh.com", "1"), ("lsetstat@openssh.com", "1"),
    ("limits@openssh.com", "1"), ("expand-path@openssh.com", "1"), ("copy-data", "1"),
    ("home-directory", "1"), ("users-groups-by-id@openssh.com", "1"),
)  # fmt: skip
A_SIZE, A_OWNER, A_MODE, A_TIME, A_MORE = 0x1, 0x2, 0x4, 0x8, 0x80000000
F_READ, F_WRITE, F_APPEND, F_CREATE, F_EMPTY, F_NEW = 0x1, 0x2, 0x4, 0x8, 0x10, 0x20
KINDS = {"dir": 0o040000, "link": 0o120000, "file": 0o100000}


class Malformed(Exception):
    """OpenSSH ends the program at the first message it cannot read, and so do we."""


class Reader:
    """The fields of one message."""

    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        if size > len(self.data) - self.at:
            raise Malformed
        self.at += size
        return self.data[self.at - size : self.at]

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def string(self) -> bytes:
        return self.take(self.u32())

    def path(self) -> str:
        data = self.string()
        if b"\0" in data:  # a name in C ends there: OpenSSH refuses the message
            raise Malformed
        return text_of(data)

    def attributes(self) -> dict[str, int]:
        flags, out = self.u32(), {}
        if flags & A_SIZE:
            out["size"] = self.u64()
        if flags & A_OWNER:
            out["uid"], out["gid"] = self.u32(), self.u32()
        if flags & A_MODE:
            out["mode"] = self.u32()
        if flags & A_TIME:
            out["atime"], out["mtime"] = self.u32(), self.u32()
        if flags & A_MORE:
            for _ in range(min(self.u32(), 1000)):
                self.string(), self.string()
        return out


def packed(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


class Taking:
    """A file being read by the visitor."""

    def __init__(self, path: str, content: bytes | Blob, size: int):
        self.path, self.content, self.size, self.read = path, content, size, 0


class Listing:
    def __init__(self, path: str, names: list[str]):
        self.path, self.names = path, names


class Sftp:
    def __init__(self, sh):
        self.sh, self.vfs, self.stream = sh, sh.vfs, Stream(sh)
        self.handles: dict[int, Taking | Listing | Arriving] = {}
        self.answers = bytearray()
        self.owners: dict[str, tuple[int, int]] = {}

    def serve(self) -> int:
        """One message after the other, until the visitor closes the channel."""
        try:
            while True:
                if len(self.stream.buffer) < 4 or len(self.answers) > MAX_ANSWERS:
                    self.flush()
                head = self.stream.take(4)
                if head is None:
                    return 0
                size = int.from_bytes(head, "big")
                if not 0 < size <= MAX_MESSAGE:
                    return 11
                if len(self.stream.buffer) < size:
                    self.flush()
                body = self.stream.take(size)
                if body is None:
                    return 0
                self.handle(Reader(body))
        except Malformed:
            return 255
        finally:
            for left in self.handles.values():
                if isinstance(left, Arriving) and left.number is not None:
                    self.sh.raw.drop(left.number)

    def flush(self) -> None:
        if self.answers:
            data, self.answers = bytes(self.answers), bytearray()
            self.sh.raw.write(data)

    def reply(self, kind: int, number: int, body: bytes) -> None:
        self.answers += packed(struct.pack(">BI", kind, number) + body)

    def status(self, number: int, code: int) -> None:
        self.reply(STATUS, number, struct.pack(">I", code) + packed(SAID[code].encode()) + packed(b""))  # fmt: skip

    def handle(self, m: Reader) -> None:
        kind = m.take(1)[0]
        if kind == INIT:
            m.u32()
            extra = b"".join(packed(k.encode()) + packed(v.encode()) for k, v in EXTENSIONS)
            self.answers += packed(struct.pack(">BI", VERSION, 3) + extra)
            return
        number = m.u32()
        method = METHODS.get(kind)
        if method is None:
            self.status(number, UNSUPPORTED)
            return
        try:
            code = method(self, number, m)
        except VfsError as exc:
            code = CODES.get(exc.message, FAILURE)
        except LimitReached:  # a folder of a thousand files moved again and again
            code = FAILURE
        if code is not None:
            self.status(number, code)

    # --- what an entry looks like
    def ids(self, owner: str, group: str) -> tuple[int, int]:
        for name in (owner, group):
            if name not in self.owners:
                self.owners[name] = self.sh.ids(name) or group_of(self.sh, name)
        return self.owners[owner][0], self.owners[group][1]

    def attributes(self, node: Node, size: int | None = None) -> bytes:
        uid, gid = self.ids(node.owner, node.group)
        stamp = int(max(0, min(node.mtime, 2**32 - 1)))
        length = node.length if size is None else size
        return struct.pack(">IQIIIII", A_SIZE | A_OWNER | A_MODE | A_TIME, length, uid, gid, KINDS[node.kind] | node.mode, stamp, stamp)  # fmt: skip

    def path(self, name: str) -> str:
        if not name:
            raise VfsError("No such file or directory")
        return self.sh.path(name)

    def node(self, path: str, follow: bool = True) -> Node:
        node = self.vfs.get(path, follow)
        if node is None:
            raise VfsError("No such file or directory")
        return node

    # --- handles
    def hold(self, number: int, what) -> int | None:
        free = next((n for n in range(MAX_HANDLES) if n not in self.handles), None)
        if free is None:
            return FAILURE
        self.handles[free] = what
        self.reply(HANDLE, number, packed(free.to_bytes(4, "big")))
        return None

    def held(self, m: Reader, kind):
        name = m.string()
        found = self.handles.get(int.from_bytes(name, "big")) if len(name) == 4 else None
        if not isinstance(found, kind):
            raise VfsError("Bad handle")
        return int.from_bytes(name, "big"), found

    def open(self, number: int, m: Reader) -> int | None:
        path, flags, wanted = self.path(m.path()), m.u32(), m.attributes()
        if len(self.handles) >= MAX_HANDLES:
            return FAILURE
        path = self.vfs.resolve(path)
        node = self.vfs.get(path)
        if node and flags & F_CREATE and flags & F_NEW:
            return FAILURE
        if node is None and not flags & F_CREATE:
            return NO_FILE
        if node and node.kind == "dir":
            return FAILURE
        if not flags & F_WRITE:
            content = content_of(self.sh, path)
            size = content.size if isinstance(content, Blob) else len(content)
            return self.hold(number, Taking(path, content, size))
        if node and not flags & F_EMPTY and node.length:
            made = self.reopen(path, node)
        else:
            made = open_for_writing(self.sh, path, wanted.get("mode", 0o666), "sftp")
        made.append, made.readable = bool(flags & F_APPEND), bool(flags & F_READ)
        return self.hold(number, made)

    def reopen(self, path: str, node: Node) -> Arriving:
        """A file that keeps what it holds, until something is written over it."""
        if node.kind != "file":
            raise VfsError("Is a directory")
        if not self.vfs.allowed(node, self.sh.user, 2):
            raise VfsError("Permission denied")
        found = self.sh.open(path, private=False, user="root")
        return Arriving(self.sh, path, "sftp", base=found if isinstance(found, Blob) else to_bytes(found))  # fmt: skip

    def close(self, number: int, m: Reader) -> int:
        try:
            name, what = self.held(m, (Taking, Listing, Arriving))
        except VfsError:
            return NO_FILE  # as OpenSSH says for a handle that it never gave
        del self.handles[name]
        if isinstance(what, Arriving):
            return OK if what.finish() else FAILURE
        if isinstance(what, Taking) and (what.read or not what.size):
            self.sh.emit("taken", {"path": what.path, "size": str(what.size), "via": "sftp"})
        return OK

    def read(self, number: int, m: Reader) -> int | None:
        _, what = self.held(m, (Taking, Arriving))
        at, size = m.u64(), min(m.u32(), MAX_READ)
        if not size:  # "weird, but not strictly disallowed", says OpenSSH
            self.reply(DATA, number, packed(b""))
            return None
        if isinstance(what, Arriving):
            if not what.readable:
                return NO_FILE  # what OpenSSH makes of "Bad file descriptor"
            data = what.read(at, size) if at < what.size else b""
            if data is None:
                return FAILURE
            if data:
                self.reply(DATA, number, packed(data))
            return None if data else EOF
        data = piece_of(what.content, at, size) if at < what.size else b""
        if not data:
            return EOF
        what.read += len(data)
        self.reply(DATA, number, packed(data))
        return None

    def write(self, number: int, m: Reader) -> int:
        _, what = self.held(m, Arriving)
        at, data = m.u64(), m.string()
        return OK if what.write(what.size if what.append else at, data) else FAILURE

    # --- entries
    def growing(self, path: str) -> int | None:
        """The size of a file that is still being written on this channel."""
        real = self.vfs.resolve(path)
        return next((h.size for h in self.handles.values() if isinstance(h, Arriving) and h.path == real), None)  # fmt: skip

    def stat(self, number: int, m: Reader) -> None:
        path = self.path(m.path())
        self.reply(ATTRS, number, self.attributes(self.node(path), self.growing(path)))

    def lstat(self, number: int, m: Reader) -> None:
        path = self.path(m.path())
        node = self.node(path, False)
        self.reply(ATTRS, number, self.attributes(node, self.growing(path) if node.kind == "file" else None))  # fmt: skip

    def fstat(self, number: int, m: Reader) -> None:
        _, what = self.held(m, (Taking, Listing, Arriving))
        size = what.size if isinstance(what, Arriving) else None
        self.reply(ATTRS, number, self.attributes(self.node(what.path), size))

    def change(self, path: str, wanted: dict[str, int], arriving: Arriving | None = None) -> int:
        node, new = self.node(path), {}
        if "size" in wanted:
            if arriving is None:  # by its name: as if it was opened, cut and closed
                path = self.vfs.resolve(path)
                made = self.reopen(path, node)
                if not made.cut(wanted["size"]) or not made.finish():
                    return FAILURE
            elif not arriving.cut(wanted["size"]):
                return FAILURE
        if "mode" in wanted:
            new["mode"] = wanted["mode"] & 0o7777
        if "mtime" in wanted:
            new["mtime"] = float(wanted["mtime"])
        if "uid" in wanted and (wanted["uid"], wanted["gid"]) != self.ids(node.owner, node.group):
            if self.sh.user != "root":
                return DENIED
            new["owner"] = name_of(self.sh, wanted["uid"], "/etc/passwd")
            new["group"] = name_of(self.sh, wanted["gid"], "/etc/group")
        if new:
            self.vfs.chattr(path, self.sh.user, **new)
        if arriving and "mtime" in new:
            arriving.mtime = new["mtime"]  # put back once the last bytes are written
        return OK

    def setstat(self, number: int, m: Reader) -> int:
        return self.change(self.path(m.path()), m.attributes())

    def fsetstat(self, number: int, m: Reader) -> int:
        _, what = self.held(m, (Taking, Listing, Arriving))
        return self.change(what.path, m.attributes(), what if isinstance(what, Arriving) else None)

    def opendir(self, number: int, m: Reader) -> int | None:
        path = self.path(m.path())
        node = self.node(path)
        if node.kind != "dir":
            return NO_FILE
        if not self.vfs.allowed(node, self.sh.user, 4):
            return DENIED
        path = self.vfs.resolve(path)
        return self.hold(number, Listing(path, [".", "..", *self.vfs.listdir(path)]))

    def readdir(self, number: int, m: Reader) -> int | None:
        _, what = self.held(m, Listing)
        if not what.names:
            return EOF
        names, what.names = what.names[:100], what.names[100:]
        rows = []
        for name in names:
            path = self.vfs.norm(name, what.path)
            node = self.vfs.get(path, False)
            if node is None:
                continue
            links = 2 if node.kind == "dir" else 1
            row = f"{mode_string(node)} {links:3d} {node.owner:<8} {node.group:<8} {node.length:>8} {ls_date(node.mtime)} {name}"  # fmt: skip
            rows.append(packed(to_bytes(name)) + packed(to_bytes(row)) + self.attributes(node))
        self.reply(NAME, number, struct.pack(">I", len(rows)) + b"".join(rows))
        return None

    def named(self, number: int, name: str) -> None:
        data = packed(to_bytes(name))
        self.reply(NAME, number, struct.pack(">I", 1) + data + data + struct.pack(">I", 0))

    def realpath(self, number: int, m: Reader) -> None:
        self.named(number, self.real(m.path() or "."))

    def real(self, name: str) -> str:
        path = self.vfs.resolve(self.sh.path(name))
        self.node(posixpath.dirname(path))
        return path

    def remove(self, number: int, m: Reader) -> int:
        path = self.path(m.path())
        if self.node(path, False).kind == "dir":
            return FAILURE
        self.vfs.remove(path, self.sh.user)
        return OK

    def mkdir(self, number: int, m: Reader) -> int:
        path, wanted = self.path(m.path()), m.attributes()
        self.vfs.mkdir(path, self.sh.user)
        self.vfs.chattr(path, "root", mode=wanted.get("mode", 0o777) & 0o777 & ~0o022)
        return OK

    def rmdir(self, number: int, m: Reader) -> int:
        path = self.path(m.path())
        if self.node(path, False).kind != "dir":
            return NO_FILE
        if self.vfs.listdir(path):
            return FAILURE
        self.vfs.remove(path, self.sh.user)
        return OK

    def rename(self, number: int, m: Reader) -> int:
        a, b = self.path(m.path()), self.path(m.path())
        self.node(a, False)
        if self.vfs.get(b, False) is not None:
            return FAILURE
        self.vfs.rename(a, b, self.sh.user)
        return OK

    def readlink(self, number: int, m: Reader) -> int | None:
        node = self.node(self.path(m.path()), False)
        if node.kind != "link":
            return BAD
        self.named(number, node.target)
        return None

    def symlink(self, number: int, m: Reader) -> int:
        target, name = m.path(), self.path(m.path())  # in this order, whatever the draft says
        self.vfs.symlink(name, target, self.sh.user)
        return OK

    # --- extensions of OpenSSH, which its own scp relies on
    def extended(self, number: int, m: Reader) -> int | None:
        name = m.string().decode("ascii", "replace").partition("@")[0]
        if name == "posix-rename":
            a, b = self.path(m.path()), self.path(m.path())
            self.node(a, False)
            self.vfs.rename(a, b, self.sh.user)
            return OK
        if name in ("statvfs", "fstatvfs"):
            if name == "statvfs":
                self.node(self.path(m.path()))
            else:
                self.held(m, (Taking, Listing, Arriving))
            blocks, used = 41105468 // 4, 11832004 // 4  # what `df` shows
            free = blocks - used
            values = (4096, 4096, blocks, free, free - blocks // 20, 2621440, 2483012, 2483012, 0x3F1D3A52, 0, 255)  # fmt: skip
            self.reply(EXTENDED_REPLY, number, struct.pack(">11Q", *values))
            return None
        if name == "hardlink":
            a, b = self.path(m.path()), self.path(m.path())
            node = self.node(a)
            if node.kind == "dir":
                return DENIED
            if self.vfs.get(b, False) is not None:
                return FAILURE
            if not self.vfs.allowed(node, self.sh.user, 4):
                return DENIED
            self.vfs.write(b, node.content, self.sh.user, origin=node.origin, size=node.size, binary=node.binary)  # fmt: skip
            self.vfs.chattr(b, "root", mode=node.mode, target=node.target)
            return OK
        if name == "fsync":
            self.held(m, Arriving)
            return OK
        if name == "lsetstat":
            return self.change(self.path(m.path()), m.attributes())
        if name == "limits":
            self.reply(EXTENDED_REPLY, number, struct.pack(">4Q", MAX_MESSAGE, MAX_READ, MAX_READ, MAX_HANDLES - 5))  # fmt: skip
            return None
        if name == "expand-path":
            path = m.path()
            found = re.fullmatch(r"~([^/]*)(/?.*)", path, re.S)
            if found:
                if found[1] and self.sh.ids(found[1]) is None:
                    return NO_FILE
                path = self.sh.home_of(found[1] or self.sh.user) + found[2]
            self.named(number, self.real(path or "."))
            return None
        if name == "home-directory":
            user = m.path() or self.sh.user
            if self.sh.ids(user) is None:
                return NO_FILE
            self.named(number, self.sh.home_of(user))
            return None
        if name == "users-groups-by-id":
            lists = []
            for data, file in ((m.string(), "/etc/passwd"), (m.string(), "/etc/group")):
                ids = [int.from_bytes(data[i : i + 4], "big") for i in range(0, min(len(data), 1024), 4)]  # fmt: skip
                names = [name_of(self.sh, i, file) for i in ids]
                lists.append(packed(b"".join(packed(b"" if n.isdigit() else to_bytes(n)) for n in names)))  # fmt: skip
            self.reply(EXTENDED_REPLY, number, b"".join(lists))
            return None
        if name == "copy-data":
            _, source = self.held(m, Taking)
            at, size = m.u64(), m.u64()
            _, target = self.held(m, Arriving)
            to = m.u64()
            left = max(0, source.size - at)
            left = min(left, size) if size else left
            while left > 0:
                data = piece_of(source.content, at, min(left, MAX_READ))
                if not data or not target.write(to, data):
                    return FAILURE
                at, to, left = at + len(data), to + len(data), left - len(data)
            return OK
        return UNSUPPORTED


METHODS = {
    OPEN: Sftp.open, CLOSE: Sftp.close, READ: Sftp.read, WRITE: Sftp.write, LSTAT: Sftp.lstat,
    FSTAT: Sftp.fstat, SETSTAT: Sftp.setstat, FSETSTAT: Sftp.fsetstat, OPENDIR: Sftp.opendir,
    READDIR: Sftp.readdir, REMOVE: Sftp.remove, MKDIR: Sftp.mkdir, RMDIR: Sftp.rmdir,
    REALPATH: Sftp.realpath, STAT: Sftp.stat, RENAME: Sftp.rename, READLINK: Sftp.readlink,
    SYMLINK: Sftp.symlink, EXTENDED: Sftp.extended,
}  # fmt: skip


def accounts(sh, file: str) -> list[list[str]]:
    node = sh.vfs.peek(file)
    lines = node.content.splitlines()[:2000] if node and node.kind == "file" else []
    return [cols for line in lines if len(cols := line.split(":")) >= 3 and cols[2].isdigit()]


def group_of(sh, name: str) -> tuple[int, int]:
    """The number of a group that is not an account."""
    number = next((int(c[2][:9]) for c in accounts(sh, "/etc/group") if c[0] == name), 0)
    return (int(name), int(name)) if name.isascii() and name.isdigit() and len(name) < 10 else (0, number)  # fmt: skip


def name_of(sh, number: int, file: str) -> str:
    return next((c[0][:32] for c in accounts(sh, file) if int(c[2][:9]) == number), str(number))


@cmd("sftp-server")
def sftp_server(sh, argv, io):
    if sh.raw is None or io.tty_in:
        return 1 if sh.raw is None else 0
    with connected(sh, io):
        return Sftp(sh).serve()


# ------------------------------------------------------------------------------- scp


class Scp:
    """`scp -t` receives, `scp -f` sends: what an old client starts on the other side."""

    def __init__(self, sh, flags: set[str]):
        self.sh, self.flags, self.stream = sh, flags, Stream(sh)
        self.wrong = 0

    def say(self, data: bytes) -> None:
        self.sh.raw.write(data)

    def error(self, message: str) -> None:
        self.wrong = 1
        self.say(b"\x01scp: " + to_bytes(message[:1500]) + b"\n")

    def line(self) -> bytes | None:
        out = bytearray()
        while len(out) < 4096:
            byte = self.stream.take(1)
            if byte is None:
                return None
            if byte == b"\n":
                return bytes(out)
            out += byte
        return bytes(out)

    def answer(self) -> bool:
        """What the client thinks of what was just sent. False to stop."""
        byte = self.stream.take(1)
        if byte == b"\0":
            return True
        if byte == b"\x01":  # a warning: this file only
            self.wrong = 1
            return self.line() is not None
        return False

    # --- receiving
    def receive(self, target: str) -> int:
        folder = self.sh.path(target)
        if "d" in self.flags and not self.sh.vfs.is_dir(folder):
            self.error(f"{target}: Not a directory" if self.sh.vfs.exists(folder) else f"{target}: No such file or directory")  # fmt: skip
            return 1
        self.say(b"\0")
        stack, times = [folder], None
        while True:
            kind = self.stream.take(1)
            if kind is None:
                return self.wrong
            if kind == b"\n":
                self.error("protocol error: unexpected <newline>")
                return 1
            line = self.line()
            if line is None:
                return 1
            if kind in (b"\x01", b"\x02"):  # the client gives up, on this file or on all
                self.wrong = 1
                if kind == b"\x02":
                    return 1
                continue
            if kind == b"E":
                self.say(b"\0")
                if len(stack) == 1:
                    return self.wrong
                stack.pop()
                continue
            if kind == b"T":
                found = re.fullmatch(rb"(\d{1,12}) \d{1,9} \d{1,12} \d{1,9}", line)
                if not found:
                    self.error("protocol error: mtime.sec not delimited")
                    return 1
                times = float(found[1])
                self.say(b"\0")
                continue
            found = re.fullmatch(rb"([0-7]{4}) (\d{1,19}) (.*)", line, re.S)
            if kind not in (b"C", b"D") or not found:
                self.error("protocol error: expected control record")
                return 1
            mode, size, name = int(found[1], 8), int(found[2]), text_of(found[3])
            if name in ("", ".", "..") or "/" in name or "\0" in name:
                self.error(f"error: unexpected filename: {name}")
                return 1
            inside = len(stack) > 1 or self.sh.vfs.is_dir(stack[-1])
            path = self.sh.vfs.norm(name, stack[-1]) if inside else stack[-1]
            if kind == b"D":
                if not self.folder(path, mode):
                    return 1
                stack.append(path)
                if len(stack) > 60:
                    return 1
            elif not self.file(path, mode, size, times):
                return 1
            times = None

    def folder(self, path: str, mode: int) -> bool:
        if "r" not in self.flags:
            self.error("received directory without -r")
            return False
        try:
            if not self.sh.vfs.is_dir(path):
                self.sh.vfs.mkdir(path, self.sh.user)
                self.sh.vfs.chattr(path, "root", mode=mode & 0o777 | 0o700)
        except VfsError as exc:
            self.error(f"{path}: {exc.message}")
            return False
        self.say(b"\0")
        return True

    def file(self, path: str, mode: int, size: int, times: float | None) -> bool:
        """One file. False when the channel ended before it did."""
        try:
            made = open_for_writing(self.sh, path, mode, "scp", size)
            if "p" in self.flags:
                self.sh.vfs.chattr(path, "root", mode=mode & 0o777)
            if not made.begin():
                raise VfsError(FULL)
        except VfsError as exc:
            self.error(f"{path}: {exc.message}")  # and the client goes to its next file
            return True
        self.say(b"\0")
        made.mtime, at = times, 0
        while at < size:
            data = self.stream.some(min(size - at, 256 * 1024))
            if not data:
                self.sh.raw.drop(made.number)
                return False
            if not made.failed:
                made.write(at, data)
            at += len(data)
        if not self.answer():
            self.sh.raw.drop(made.number)
            return False
        if made.failed or not made.finish():
            self.error(f"{path}: {FULL}")
        else:
            self.say(b"\0")
        return True

    # --- sending
    def send(self, names: list[str]) -> int:
        if not self.answer():
            return 1
        for name in names:
            path = self.sh.path(name)
            try:
                node = self.sh.vfs.get(path)
                if node is None:
                    raise VfsError("No such file or directory")
                if node.kind == "dir":
                    if "r" not in self.flags:
                        self.error(f"{name}: not a regular file")
                        continue
                    if not self.tree(path, node, 0):
                        return 1
                elif not self.one(path, node):
                    return 1
            except VfsError as exc:
                self.error(f"{name}: {exc.message}")
        return self.wrong

    def one(self, path: str, node: Node) -> bool:
        content = content_of(self.sh, path)
        size = content.size if isinstance(content, Blob) else len(content)
        if "p" in self.flags:
            self.say(b"T%d 0 %d 0\n" % (node.mtime, node.mtime))
            if not self.answer():
                return False
        self.say(b"C%04o %d %s\n" % (node.mode & 0o7777, size, to_bytes(path.rsplit("/", 1)[-1])))
        if not self.answer():
            return False
        for at in range(0, size, 64 * 1024):
            self.sh.meter.look()
            self.say(piece_of(content, at, 64 * 1024))
        self.say(b"\0")
        self.sh.emit("taken", {"path": path, "size": str(size), "via": "scp"})
        return self.answer()

    def tree(self, path: str, node: Node, depth: int) -> bool:
        self.say(b"D%04o 0 %s\n" % (node.mode & 0o7777, to_bytes(path.rsplit("/", 1)[-1])))
        if not self.answer():
            return False
        for name in self.sh.vfs.listdir(path):
            below = self.sh.vfs.norm(name, path)
            child = self.sh.vfs.get(below)
            if child is None or child.kind == "dir" and depth > 30:
                continue
            try:
                good = self.tree(below, child, depth + 1) if child.kind == "dir" else self.one(below, child)  # fmt: skip
            except VfsError as exc:
                self.error(f"{below}: {exc.message}")
                continue
            if not good:
                return False
        self.say(b"E\n")
        return self.answer()


@cmd("scp")
def scp(sh, argv, io):
    flags, names, rest = set(), [], argv[1:]
    while rest and rest[0].startswith("-") and rest[0] != "-":
        word = rest.pop(0)
        if word == "--":
            break
        flags |= set(word[1:])
    names = rest
    if not flags & {"t", "f"}:
        return network_client(sh, argv, io)  # used from here towards another machine
    if sh.raw is None or io.tty_in or not names:
        io.err.write("scp: ambiguous target\n" if not names else f"scp: {names[0][:200]}: Permission denied\n")  # fmt: skip
        return 1
    with connected(sh, io):
        side = Scp(sh, flags)
        return side.receive(names[-1]) if "t" in flags else side.send(names)


assert COMMANDS["scp"] is scp  # registered after the client, which it falls back on
