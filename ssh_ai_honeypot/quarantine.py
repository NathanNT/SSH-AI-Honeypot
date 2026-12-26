"""Files that visitors send, kept on disk in a form that nothing can run or open by mistake.

The server only moves bytes here: it never looks at what they mean. The protocols that carry them are read
in the confined process of the visitor (shell/transfer.py), which cannot open a file. What is written is
encoded from the first byte, with a key stored beside it: the aim is not secrecy, it is that no program,
antivirus or curious double-click takes a sample for something else. The name on disk is a fingerprint that
we computed, never a name that the visitor chose.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .config import ConfigError, Settings
from .limits import Table
from .store import Store

MB = 1024 * 1024
MARK = b"SSH-AI-HONEYPOT QUARANTINE 1. Sent by an intruder, encoded on purpose. Do not run.\n"
KEY, COUNTER = 32, 16
HEAD = len(MARK) + KEY + COUNTER
PIECE = 256 * 1024
SUFFIX = ".quarantine"
OWNER = ".owner"  # names the database whose sessions refer to the files of the folder
SEALED = re.compile(r"[0-9a-f]{64}\.quarantine")
PRINTS = (
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha512",
)  # what the visitor can ask the fake shell for
MAX_OPEN = 64  # transfers at the same moment, all visitors
MAX_OPEN_CHANNEL = 8  # and on one channel
MAX_REFUSALS = 20  # refusals noted for one session: past them, only the first ones tell something


class Refused(Exception):
    """This file is not taken. The visitor sees a full disk."""

    def __init__(self, why: str):
        super().__init__(why)
        self.why = why


class Foreign(ConfigError):
    """The folder belongs to another database: nothing there may be erased, nor added."""

    def __init__(self, folder: Path):
        super().__init__(
            f"the quarantine {folder} belongs to another database: nothing was erased or added there. "
            "Use the HONEY_DB_PATH it was filled with, or another HONEY_QUARANTINE_DIR. "
            f"To attach its files to this database for good, delete {folder / OWNER}"
        )


def in_use(folder: str) -> bool:
    """Whether something is there, finished or not. The console has the setting too, and an empty folder."""
    return any(p.suffix in (SUFFIX, ".part") for p in Path(folder).glob("*"))


def stream(key: bytes, counter: bytes, at: int, data: bytes) -> bytes:
    """Encode or decode a piece that starts at any place of the file (AES-256, counter mode)."""
    start = (int.from_bytes(counter, "big") + at // 16) % 2**128
    cipher = Cipher(algorithms.AES(key), modes.CTR(start.to_bytes(16, "big"))).encryptor()
    skip = at % 16
    return cipher.update(b"\0" * skip + data)[skip:]


def pieces(file: Path, start: int = 0, end: int | None = None):
    """The content of a sealed file, decoded: (place, bytes)."""
    with file.open("rb") as handle:
        if handle.read(len(MARK)) != MARK:
            raise ConfigError("not a sealed file")
        key, counter, at = handle.read(KEY), handle.read(COUNTER), start
        handle.seek(HEAD + start)
        while data := handle.read(PIECE if end is None else min(PIECE, end - at)):
            yield at, stream(key, counter, at, data)
            at += len(data)


def extract(source: Path, target: Path) -> int:
    """Write the real bytes somewhere, for an analysis on an isolated machine. Never over a file.

    Needs the sealed file only: no database, and nothing around it is touched.
    """
    if not SEALED.fullmatch(source.name):
        raise ConfigError("a sealed file is named after its SHA-256: 64 hexadecimal digits, then .quarantine")  # fmt: skip
    if not source.is_file():
        raise ConfigError("no such file in the quarantine: erased, or kept by another decoy")
    digest, size = hashlib.sha256(), 0
    handle = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)  # fmt: skip
    try:
        with os.fdopen(handle, "wb") as out:
            for _at, piece in pieces(source):
                digest.update(piece)
                size += len(piece)
                out.write(piece)
        if digest.hexdigest() != source.name.partition(".")[0]:
            raise ConfigError("damaged: the content no longer matches its fingerprint")
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return size


@dataclass
class Tally:
    """What one session has sent, on all its channels."""

    bytes: int = 0
    files: int = 0
    refusals: int = 0


@dataclass
class Part:
    """A file being received."""

    path: str
    via: str
    file: Path
    handle: object
    key: bytes
    counter: bytes
    began: float
    size: int = 0
    reserved: int = 0  # counted in the total of the quarantine
    sent: int = 0  # more than the size when the same place is written twice
    follows: int = 0  # where the next piece starts when they come in order
    ordered: bool = True
    prints: dict = field(default_factory=dict)


class Quarantine:
    def __init__(self, settings: Settings, store: Store):
        self.settings, self.store = settings, store
        self.folder = Path(settings.quarantine_dir)
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(self.folder, 0o700)
            # Wherever the folder is, no repository takes its content.
            (self.folder / ".gitignore").write_text("*\n", encoding="ascii")
            self.claim()
        except OSError as exc:
            raise ConfigError(f"HONEY_QUARANTINE_DIR cannot be written ({type(exc).__name__})") from exc  # fmt: skip
        self.lock = threading.RLock()
        self.parts: dict[Path, Part] = {}
        self.today: Table = Table()  # visitor -> [day, bytes, files]
        self.held = 0  # bytes of the files being received
        self.kept = self.count = 0
        self.removed = self.sweep()

    def claim(self) -> None:
        """One folder, one database. Whoever erases by looking at the wrong one would erase everything."""
        mine = self.store.meta("quarantine")
        if not mine:
            self.store.write("INSERT OR IGNORE INTO meta VALUES('quarantine',?)", (secrets.token_hex(16),))  # fmt: skip
            mine = self.store.meta("quarantine")
        try:
            with (self.folder / OWNER).open("x", encoding="ascii") as out:
                out.write(
                    f"{mine}\nThe database that these files belong to. Do not copy or edit.\n"
                )
        except FileExistsError:
            said = (self.folder / OWNER).read_text(encoding="utf-8", errors="replace")[:200]
            if said.partition("\n")[0].strip() != mine:
                raise Foreign(self.folder) from None

    # --- what is there
    def measure(self) -> None:
        sizes = []
        for file in self.folder.iterdir():
            if SEALED.fullmatch(file.name):
                with suppress(OSError):
                    sizes.append(file.stat().st_size)
        self.kept, self.count = sum(sizes), len(sizes)

    def sweep(self) -> int:
        """Erase what lost its last session, what is past the retention, and what a crash left unfinished.

        A file that this database never heard of stays until its age settles it: the database may be new,
        or come from a backup.
        """
        gone, now = 0, time.time()
        old, abandoned = now - self.settings.retention_days * 86400, now - self.settings.capture_seconds - 60  # fmt: skip
        with self.lock:
            wanted = {r["sha256"] for r in self.store.rows("SELECT DISTINCT sha256 FROM files WHERE state='kept'")}  # fmt: skip
            erased = {r["sha256"] for r in self.store.rows("SELECT sha256 FROM files_gone")}
            self.unknown = 0
            for file in list(self.folder.iterdir()):
                with suppress(OSError):
                    if SEALED.fullmatch(file.name) and file.stem not in wanted:
                        if file.stem in erased or file.stat().st_mtime < old:
                            gone += self.forget(file)
                        else:
                            self.unknown += 1
                    elif file.suffix == ".part" and file not in self.parts:
                        if file.stat().st_mtime < abandoned:
                            file.unlink()
            self.measure()
        return gone

    def forget(self, file: Path) -> bool:
        """Under the lock of the database: a row written meanwhile by another process saves the file."""
        with self.store.exclusive():
            if self.store.one("SELECT 1 AS x FROM files WHERE sha256=? AND state='kept' LIMIT 1", (file.stem,)):  # fmt: skip
                return False
            file.unlink()
            self.store.db.execute("DELETE FROM files_gone WHERE sha256=?", (file.stem,))
        return True

    # --- one visitor today
    def day(self, unit: str) -> list:
        """[day, bytes, files] received from this visitor, also before a restart."""
        now, scope = time.strftime("%Y-%m-%d", time.gmtime()), self.store.ip_scope(unit)
        known = self.today.touch(unit, lambda: ["", 0, 0])
        if known[0] != now:
            known[:] = [now, int(self.store.spent(scope + ":bytes", now)), int(self.store.spent(scope + ":files", now))]  # fmt: skip
        return known

    def note(self, unit: str, size: int, files: int) -> None:
        scope, day = self.store.ip_scope(unit), time.strftime("%Y-%m-%d", time.gmtime())
        self.store.add_spend([scope + ":bytes"], size, day)
        self.store.add_spend([scope + ":files"], files, day)

    def path(self, sha256: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ConfigError("a SHA-256 fingerprint has 64 hexadecimal digits")
        return self.folder / (sha256 + SUFFIX)


class Gate:
    """What the confined process of a visitor may ask of the server during a transfer (shell/transfer.py)."""

    def __init__(self, terminal, intake: Intake):
        self.read, self.write, self.drop = terminal.take, terminal.give, intake.drop
        self.intake = intake

    def begin(self, path: str, via: str, size: int | None) -> int | None:
        try:
            return self.intake.begin(path, via, size)
        except Refused:
            return None

    def chunk(self, number: int, at: int, data: bytes) -> bool:
        try:
            self.intake.chunk(number, at, data)
        except Refused:
            return False
        return True

    def resize(self, number: int, size: int) -> bool:
        try:
            self.intake.resize(number, size)
        except Refused:
            return False
        return True

    def graft(self, number: int, sha256: str, start: int, end: int) -> bool:
        try:
            self.intake.graft(number, sha256, start, end)
        except Refused:
            return False
        return True

    def finish(self, number: int) -> dict[str, str] | None:
        try:
            return self.intake.finish(number)
        except Refused:
            return None


class Intake:
    """The files arriving on one channel. Whatever ends the channel, nothing half received stays."""

    def __init__(self, quarantine: Quarantine, sid: str, unit: str, tally: Tally):
        self.quarantine, self.sid, self.unit, self.tally = quarantine, sid, unit, tally
        self.parts: dict[int, Part] = {}
        self.number = 0

    def begin(self, path: str, via: str, size: int | None = None) -> int:
        """`size`: what the visitor announces, when the protocol does."""
        q, s = self.quarantine, self.quarantine.settings
        with q.lock:
            day = q.day(self.unit)
            total = q.kept + q.held
            announced = size or 0
            if self.tally.files >= s.capture_session_files:
                why = "files per session"
            elif day[2] >= s.capture_ip_files:
                why = "files per address"
            elif announced > s.capture_file_mb * MB:
                why = "file size"
            elif self.tally.bytes + announced > s.capture_session_mb * MB:
                why = "size per session"
            elif day[1] + announced > s.capture_ip_mb * MB:
                why = "size per address"
            elif total + announced > s.capture_total_mb * MB or q.count + len(q.parts) >= s.capture_total_files:  # fmt: skip
                why = "quarantine full"
            elif len(q.parts) >= MAX_OPEN or len(self.parts) >= MAX_OPEN_CHANNEL:
                why = "too many at once"
            else:
                why = ""
            if not why:
                self.tally.files += 1
                day[2] += 1
                self.number += 1
                try:
                    part = self.parts[self.number] = self.create(path, via)
                except OSError:
                    why = "storage"
            if why:
                self.refuse(path, via, size, why)
                raise Refused(why)
            q.parts[part.file] = part
        return self.number

    def create(self, path: str, via: str) -> Part:
        file = self.quarantine.folder / (secrets.token_hex(16) + ".part")
        key, counter = secrets.token_bytes(KEY), secrets.token_bytes(COUNTER)
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)  # fmt: skip
        handle = os.fdopen(os.open(file, flags, 0o600), "r+b")
        try:
            handle.write(MARK + key + counter)
        except OSError:
            handle.close()
            file.unlink(missing_ok=True)
            raise
        prints = {name: hashlib.new(name, usedforsecurity=False) for name in PRINTS}
        return Part(path, via, file, handle, key, counter, time.monotonic(), prints=prints)

    def refuse(self, path: str, via: str, size: int | None, why: str) -> None:
        self.tally.refusals += 1
        if self.tally.refusals <= MAX_REFUSALS:
            self.quarantine.store.add_file(self.sid, "in", via, path, size, None, "refused", why)

    def part(self, number: int) -> Part:
        part = self.parts.get(number)
        if part is None:
            raise Refused("unknown")
        if time.monotonic() - part.began > self.quarantine.settings.capture_seconds:
            self.end(part, "refused", "time")
            raise Refused("time")
        return part

    def chunk(self, number: int, at: int, data: bytes) -> None:
        """Bytes at a place of the file, which may come in any order."""
        part = self.part(number)
        if not data:
            return
        self.allow(part, at + len(data), len(data))
        try:
            self.fill(part, at)
            self.seal(part, at, data)
        except OSError:
            self.end(part, "refused", "storage")
            raise Refused("storage") from None

    def resize(self, number: int, size: int) -> None:
        """Cut the file, or make it longer with zeros."""
        part, q = self.part(number), self.quarantine
        self.allow(part, size, 0)
        try:
            self.fill(part, size)
            if size < part.size:
                part.handle.flush()
                part.handle.truncate(HEAD + size)
                part.ordered = part.ordered and part.follows <= size
                with q.lock:
                    q.held -= part.reserved - size
                    part.reserved = part.size = size
        except OSError:
            self.end(part, "refused", "storage")
            raise Refused("storage") from None

    def graft(self, number: int, sha256: str, start: int, end: int) -> None:
        """Bytes of a file that this visitor sent before, still sealed here. They count as sent again."""
        part, q = self.part(number), self.quarantine
        mine = q.store.one("SELECT 1 AS x FROM files f JOIN sessions s ON s.id=f.session_id WHERE f.sha256=? AND f.state='kept' AND s.ip=(SELECT ip FROM sessions WHERE id=?) LIMIT 1", (sha256, self.sid))  # fmt: skip
        try:
            if not mine:
                raise FileNotFoundError
            for at, data in pieces(q.path(sha256), start, end):
                self.chunk(number, at, data)
            if part.size < end:
                raise FileNotFoundError
        except (OSError, ConfigError):
            self.end(part, "refused", "original gone")
            raise Refused("original gone") from None

    def allow(self, part: Part, end: int, size: int) -> None:
        """Count `size` bytes sent, and what the file grows by, which costs as much: refuse past a limit."""
        q, s = self.quarantine, self.quarantine.settings
        grows = max(0, end - part.size)
        cost = max(size, grows)
        with q.lock:
            day = q.day(self.unit)
            why = (
                "file size" if end > s.capture_file_mb * MB
                else "size per session" if self.tally.bytes + cost > s.capture_session_mb * MB
                else "size per address" if day[1] + cost > s.capture_ip_mb * MB
                else "quarantine full" if q.kept + q.held + grows > s.capture_total_mb * MB
                else ""
            )  # fmt: skip
            if why:
                cost = size  # zeros that were asked for and refused were never sent
            else:
                q.held += grows
                part.reserved += grows
            part.sent += cost
            self.tally.bytes += cost
            day[1] += cost
        if why:
            self.end(part, "refused", why)
            raise Refused(why)

    def fill(self, part: Part, until: int) -> None:
        """What was never written before that place: zeros, as on a real disk."""
        while part.size < until:
            self.seal(part, part.size, bytes(min(PIECE, until - part.size)))

    @staticmethod
    def seal(part: Part, at: int, data: bytes) -> None:
        part.handle.seek(HEAD + at)
        part.handle.write(stream(part.key, part.counter, at, data))
        part.size = max(part.size, at + len(data))
        if at == part.follows and part.ordered:
            for digest in part.prints.values():
                digest.update(data)
            part.follows += len(data)
        else:
            part.ordered = False

    def finish(self, number: int) -> dict[str, str]:
        """The file is complete: name it after its content. Returns its fingerprints."""
        part, q = self.part(number), self.quarantine
        try:
            part.handle.flush()
            if not part.ordered or part.follows != part.size:
                self.reread(part)
            os.fsync(part.handle.fileno())
            part.handle.close()
            if os.name == "posix":
                os.chmod(part.file, 0o400)
        except OSError:
            self.end(part, "refused", "storage")
            raise Refused("storage") from None
        prints = {name: digest.hexdigest() for name, digest in part.prints.items()}
        final = q.path(prints["sha256"])
        with q.lock:
            # The row first: from then on, nobody erases the file that it names.
            row = q.store.add_file(self.sid, "in", part.via, part.path, part.size, prints["sha256"], "kept")  # fmt: skip
            known = final.exists()
            try:
                if row:  # no row: the session was erased meanwhile, and its files go with it
                    os.replace(part.file, final)
            except OSError:
                if not known:  # else the same content is there already
                    q.store.write("UPDATE files SET state='refused', reason='storage' WHERE id=?", (row,))  # fmt: skip
                    self.end(part, "")
                    raise Refused("storage") from None
            if row and not known:
                q.kept += HEAD + part.size
                q.count += 1
            self.end(part, "")
        return prints

    def reread(self, part: Part) -> None:
        """Pieces came out of order: fingerprint the file as it ended."""
        part.prints = {name: hashlib.new(name, usedforsecurity=False) for name in PRINTS}
        part.handle.seek(HEAD)
        at = 0
        while data := part.handle.read(PIECE):
            plain = stream(part.key, part.counter, at, data)
            if not at % (4 * PIECE):
                time.sleep(0)  # the other visitors share this processor
            for digest in part.prints.values():
                digest.update(plain)
            at += len(data)

    def drop(self, number: int, why: str = "interrupted") -> None:
        part = self.parts.get(number)
        if part:
            self.end(part, "interrupted", "" if why == "interrupted" else why)

    def end(self, part: Part, state: str, why: str = "") -> None:
        """Leave nothing behind, and note what happened unless it is already noted."""
        q = self.quarantine
        self.parts = {n: p for n, p in self.parts.items() if p is not part}
        with suppress(OSError):
            part.handle.close()
        with suppress(OSError):
            part.file.unlink(missing_ok=True)
        with q.lock:
            if q.parts.pop(part.file, None):
                q.held -= part.reserved
                q.note(self.unit, part.sent, 1)
        if state == "refused":
            self.refuse(part.path, part.via, part.size, why)
        elif state:
            q.store.add_file(self.sid, "in", part.via, part.path, part.size, None, state, why or None)  # fmt: skip

    def close(self) -> None:
        for number in list(self.parts):
            self.drop(number)
