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


def in_use(folder: str) -> bool:
    """Whether something is kept there. The console has the setting too, and no such folder to write in."""
    return any(Path(folder).glob("*" + SUFFIX))


def stream(key: bytes, counter: bytes, at: int, data: bytes) -> bytes:
    """Encode or decode a piece that starts at any place of the file (AES-256, counter mode)."""
    start = (int.from_bytes(counter, "big") + at // 16) % 2**128
    cipher = Cipher(algorithms.AES(key), modes.CTR(start.to_bytes(16, "big"))).encryptor()
    skip = at % 16
    return cipher.update(b"\0" * skip + data)[skip:]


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
        except OSError as exc:
            raise ConfigError(f"HONEY_QUARANTINE_DIR cannot be written ({type(exc).__name__})") from exc  # fmt: skip
        self.lock = threading.RLock()
        self.parts: dict[Path, Part] = {}
        self.today: Table = Table()  # visitor -> [day, bytes, files]
        self.held = 0  # bytes of the files being received
        self.kept = self.count = 0
        self.removed = self.sweep()

    # --- what is there
    def measure(self) -> None:
        sizes = []
        for file in self.folder.iterdir():
            if SEALED.fullmatch(file.name):
                with suppress(OSError):
                    sizes.append(file.stat().st_size)
        self.kept, self.count = sum(sizes), len(sizes)

    def sweep(self) -> int:
        """Erase what no session refers to any more, and what a crash left unfinished."""
        gone, abandoned = 0, self.settings.capture_seconds + 60
        with self.lock:
            wanted = {r["sha256"] for r in self.store.rows("SELECT DISTINCT sha256 FROM files WHERE state='kept'")}  # fmt: skip
            for file in list(self.folder.iterdir()):
                if SEALED.fullmatch(file.name):
                    if file.stem not in wanted:
                        gone += self.forget(file)
                elif file.name.endswith(".part") and file not in self.parts:
                    with suppress(OSError):
                        if time.time() - file.stat().st_mtime > abandoned:
                            file.unlink()
            self.measure()
        return gone

    def forget(self, file: Path) -> bool:
        """Under the lock of the database: a row written meanwhile by another process saves the file."""
        with self.store.exclusive():
            if self.store.one("SELECT 1 AS x FROM files WHERE sha256=? AND state='kept' LIMIT 1", (file.stem,)):  # fmt: skip
                return False
            with suppress(OSError):
                file.unlink()
                return True
        return False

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

    # --- reading back, for the operator
    def path(self, sha256: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ConfigError("a SHA-256 fingerprint has 64 hexadecimal digits")
        return self.folder / (sha256 + SUFFIX)

    def pieces(self, file: Path):
        """The content of a sealed file, decoded."""
        with file.open("rb") as handle:
            if handle.read(len(MARK)) != MARK:
                raise ConfigError("not a quarantined file")
            key, counter, at = handle.read(KEY), handle.read(COUNTER), 0
            while data := handle.read(PIECE):
                yield stream(key, counter, at, data)
                at += len(data)

    def extract(self, sha256: str, target: Path) -> int:
        """Write the real bytes somewhere, for an analysis on another machine. Never over a file."""
        source, digest, size = self.path(sha256), hashlib.sha256(), 0
        if not source.is_file():
            raise ConfigError("no such file in the quarantine: erased, or kept by another decoy")
        handle = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)  # fmt: skip
        try:
            with os.fdopen(handle, "wb") as out:
                for piece in self.pieces(source):
                    digest.update(piece)
                    size += len(piece)
                    out.write(piece)
            if digest.hexdigest() != sha256:
                raise ConfigError("damaged: the content no longer matches its fingerprint")
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        return size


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
        part, q, s = self.part(number), self.quarantine, self.quarantine.settings
        gap = max(0, at - part.size) if data else 0  # never written: zeros, as on a real disk
        grows = max(0, at + len(data) - part.size) if data else 0
        cost = max(
            len(data), grows
        )  # what is sent counts, even twice at the same place, and so does a gap
        with q.lock:
            day = q.day(self.unit)
            part.sent += cost
            self.tally.bytes += cost
            day[1] += cost
            why = (
                "file size" if at + len(data) > s.capture_file_mb * MB
                else "size per session" if self.tally.bytes > s.capture_session_mb * MB
                else "size per address" if day[1] > s.capture_ip_mb * MB
                else "quarantine full" if q.kept + q.held + grows > s.capture_total_mb * MB
                else ""
            )  # fmt: skip
            if not why:
                q.held += grows
                part.size += grows
        if not why:
            try:
                part.handle.seek(HEAD + at - gap)
                for start in range(at - gap, at, PIECE):
                    zeros = bytes(min(PIECE, at - start))
                    part.handle.write(stream(part.key, part.counter, start, zeros))
                part.handle.write(stream(part.key, part.counter, at, data))
            except OSError:
                why = "storage"
        if why:
            self.end(part, "refused", why)
            raise Refused(why)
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
                q.held -= part.size
                q.note(self.unit, part.sent, 1)
        if state == "refused":
            self.refuse(part.path, part.via, part.size, why)
        elif state:
            q.store.add_file(self.sid, "in", part.via, part.path, part.size, None, state, why or None)  # fmt: skip

    def close(self) -> None:
        for number in list(self.parts):
            self.drop(number)
