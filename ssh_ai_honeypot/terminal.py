"""The SSH channel seen as a terminal: line editing, output, recording."""

from __future__ import annotations

import codecs
import hashlib
import time

from .shell import Interrupted
from .shell.parser import Control

MAX_LINE = 8192
WRITE_TIMEOUT = 10
MAX_UPLOAD = 64 * 1024 * 1024
MAX_PENDING = 256 * 1024
MAX_STDIN = 256 * 1024
TURN = 0.2  # seconds
WORK_SHARE = 0.1  # seconds of editing between two reports


class Disconnected(Control):
    pass


class IdleTimeout(Control):
    pass


class Recorder:
    """Timed copy of what the visitor saw, bounded and written in small groups."""

    MAX_FRAMES = 6000
    MAX_BYTES = 2 * 1024 * 1024

    def __init__(self, store, sid: str, start: float):
        self.store, self.sid, self.start = store, sid, start
        self.pending: list[tuple[float, str, str]] = []
        self.count = self.size = 0
        self.flushed = time.time()

    def add(self, text: str) -> None:
        if not text or self.count >= self.MAX_FRAMES or self.size >= self.MAX_BYTES:
            return
        now = time.time() - self.start
        self.size += len(text)
        if self.pending and now - self.pending[-1][0] < 0.04 and len(self.pending[-1][2]) < 4096:
            t, kind, old = self.pending[-1]
            self.pending[-1] = (t, kind, old + text)
        else:
            self.count += 1
            self.pending.append((now, "o", text))
        if len(self.pending) > 40 or time.time() - self.flushed > 1.0:
            self.flush()

    def flush(self) -> None:
        if self.pending:
            self.store.add_frames(self.sid, self.pending)
            self.pending = []
        self.flushed = time.time()


def encode(text: str) -> bytes:
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


class Terminal:
    def __init__(self, channel, recorder: Recorder, pty: bool, idle: float, deadline: float):
        self.channel, self.recorder, self.pty = channel, recorder, pty
        self.idle, self.deadline = idle, deadline
        self.pending = bytearray()
        self.quiet = 0.0  # since when a transfer sends nothing
        self.eof = self.raw = False  # raw: this channel carries a file transfer
        self.captured: list[str] = []
        self.captured_size = 0
        self.skip_lf = False
        self.work, self.clock = 0.0, time.thread_time()
        self.on_work = lambda seconds: None  # told the processor time that editing a line takes
        self.on_upload = lambda sha256, size: None  # bytes piped to a command, e.g. `cat > x`
        self.mask: tuple[str, str] | None = None  # (address, what to record instead)
        self.err = _ErrorStream(self)

    # --- output
    def write(self, text: str, error: bool = False) -> None:
        if not text:
            return
        if self.captured_size < 20000:
            self.captured.append(text[:20000])
            self.captured_size += len(text)
        if self.pty:
            text = text.replace("\r\n", "\n").replace("\n", "\r\n")
        shown = text if self.pty else text.replace("\n", "\r\n")
        self.recorder.add(shown.replace(*self.mask) if self.mask else shown)
        try:
            data = encode(text)
            # A client that never reads must not hold a thread, or a model slot, for an hour.
            self.channel.settimeout(WRITE_TIMEOUT)
            if error and not self.pty:
                self.channel.sendall_stderr(data)
            else:
                self.channel.sendall(data)
        except (OSError, EOFError) as exc:
            raise Disconnected from exc

    def take_captured(self) -> str:
        text = "".join(self.captured)
        self.captured, self.captured_size = [], 0
        return text.replace(*self.mask) if self.mask else text

    # --- input
    def _fill(self, timeout: float) -> bool:
        """Read what is available into the buffer. False on end of file."""
        if self.eof:
            return False
        self.channel.settimeout(max(0.01, timeout))
        try:
            data = self.channel.recv(4096)
        except TimeoutError:
            raise
        except (OSError, EOFError) as exc:
            raise Disconnected from exc
        if not data:
            self.eof = True
            return False
        if len(self.pending) < MAX_PENDING:
            self.pending += data
        return True

    def _wait(self) -> bool:
        left = self.deadline - time.time()
        if left <= 0:
            raise IdleTimeout
        try:
            return self._fill(min(self.idle, left))
        except TimeoutError as exc:
            raise IdleTimeout from exc

    def poll(self) -> None:
        """Called while a command runs: notice Ctrl-C, a hang-up or the end of the session."""
        if self.channel.closed or not self.channel.get_transport().is_active():
            raise Disconnected
        if time.time() > self.deadline:
            raise IdleTimeout
        while self.channel.recv_ready() and len(self.pending) < MAX_PENDING:
            if not self._fill(0.01):
                break
        if self.pty and b"\x03" in self.pending:
            del self.pending[: self.pending.index(b"\x03") + 1]
            self.write("^C\n")
            raise Interrupted

    def sleep(self, seconds: float) -> None:
        end = time.time() + max(0.0, seconds)
        while True:
            self.poll()
            left = end - time.time()
            if left <= 0:
                return
            time.sleep(min(left, 0.05))

    def read_all(self) -> str:
        """Standard input of a command: until end of file, or Ctrl-D on a terminal."""
        if self.pty:
            lines, size = [], 0
            while size < MAX_STDIN:
                line = self.read_line("")
                if line is None:
                    break
                lines.append(line + "\n")
                size += len(line) + 1
            return "".join(lines)
        # The whole stream is fingerprinted, only its beginning is kept.
        digest, size, kept = hashlib.sha256(), 0, bytearray()
        while size < MAX_UPLOAD:
            if self.pending:
                digest.update(self.pending)
                size += len(self.pending)
                kept += self.pending[: max(0, MAX_PENDING - len(kept))]
                self.pending.clear()
            if not self._wait():
                break
        data = bytes(kept)
        if size:
            self.on_upload(digest.hexdigest(), size)
        return data.decode("utf-8", "surrogateescape")

    def take(self) -> bytes | None:
        """The next bytes of a file transfer, as they came. b"" at the end, None when it is too early.

        Waits by short turns: the caller also has to notice that the process it works for is gone.
        """
        now, self.raw = time.time(), True
        if not self.pending and not self.eof:
            self.quiet = self.quiet or now
            if now > self.deadline or now - self.quiet > self.idle:
                raise IdleTimeout
            self.channel.settimeout(TURN)
            try:
                data = self.channel.recv(128 * 1024)
            except TimeoutError:
                return None
            except (OSError, EOFError) as exc:
                raise Disconnected from exc
            self.eof, self.quiet = not data, 0.0
            return data
        data = bytes(self.pending)
        self.pending.clear()
        return data

    def give(self, data: bytes) -> None:
        self.raw = True
        try:
            self.channel.settimeout(WRITE_TIMEOUT)
            self.channel.sendall(data)
        except (OSError, EOFError) as exc:
            raise Disconnected from exc

    def read_raw_line(self) -> str | None:
        """One line from a client without a terminal (piped commands)."""
        while b"\n" not in self.pending and len(self.pending) < MAX_PENDING:
            if not self._wait():
                break
        if not self.pending:
            return None
        end = self.pending.find(b"\n")
        end = len(self.pending) if end < 0 else end
        line = bytes(self.pending[:end])
        del self.pending[: end + 1]
        return line.rstrip(b"\r").decode("utf-8", "replace")

    def worked(self) -> None:
        """Report the time that keys take, across lines: Enter alone is work too."""
        now = time.thread_time()
        self.work, self.clock = self.work + now - self.clock, now
        if self.work > WORK_SHARE:
            seconds, self.work = self.work, 0.0
            self.on_work(seconds)
            self.clock = time.thread_time()

    def read_line(self, prompt: str, echo: bool = True, history=(), complete=None) -> str | None:
        """Edit one line. None on Ctrl-D; raises Interrupted on Ctrl-C."""
        if not self.pty:
            return self.read_raw_line()
        self.clock = time.thread_time()  # what ran since the last line has its own account
        try:
            return self.edit_line(prompt, echo, history, complete)
        finally:
            now = time.thread_time()
            self.work, self.clock = self.work + now - self.clock, now

    def edit_line(self, prompt: str, echo: bool, history, complete) -> str | None:
        self.worked()
        self.write(prompt)
        self.recorder.flush()
        chars: list[str] = []
        pos, index, saved, killed = 0, len(history), "", ""
        decoder = codecs.getincrementaldecoder("utf-8")("ignore")
        show = self.write if echo else (lambda text: None)

        def redraw(start: int, old: int) -> None:
            """Repaint from `start`; the cursor is there, `old` is the former line length."""
            tail = "".join(chars[start:])
            blank = " " * max(0, old - len(chars))
            back = len(tail) + len(blank) - (pos - start)
            show(tail + blank + "\b" * back)

        def replace(text: str) -> None:
            nonlocal chars, pos
            show("\b" * pos)
            old, chars = len(chars), list(text)
            pos = len(chars)
            redraw(0, old)

        def move(to: int) -> None:
            nonlocal pos
            to = min(max(to, 0), len(chars))
            show("\b" * (pos - to) if to < pos else "".join(chars[pos:to]))
            pos = to

        def cut(a: int, b: int) -> None:
            nonlocal killed
            move(a)
            old = len(chars)
            killed = "".join(chars[a:b])
            del chars[a:b]
            redraw(a, old)

        keys = 0
        while True:
            if not self.pending and not self._wait():
                return None
            keys += 1
            if not keys & 15:
                self.worked()
            byte = self.pending.pop(0)
            if byte == 0x09:
                keys |= 15  # looked at after this one: a Tab can cost much
            if byte == 0x1B:
                key = self._escape()
                if key in ("A", "B") and history:
                    if index == len(history):
                        saved = "".join(chars)
                    index = min(max(index + (-1 if key == "A" else 1), 0), len(history))
                    replace(saved if index == len(history) else history[index])
                elif key == "C":
                    move(pos + 1)
                elif key == "D":
                    move(pos - 1)
                elif key in ("H", "1~"):
                    move(0)
                elif key in ("F", "4~"):
                    move(len(chars))
                elif key == "3~" and pos < len(chars):
                    cut(pos, pos + 1)
                continue
            if byte in (0x0D, 0x0A):
                if byte == 0x0A and self.skip_lf:
                    self.skip_lf = False
                    continue
                self.skip_lf = byte == 0x0D
                self.write("\n")
                return "".join(chars)
            self.skip_lf = False
            if byte == 0x03:
                self.write("^C\n")
                raise Interrupted
            if byte == 0x04:
                if not chars:
                    return None
                if pos < len(chars):
                    cut(pos, pos + 1)
            elif byte in (0x7F, 0x08):
                if pos:
                    cut(pos - 1, pos)
            elif byte == 0x01:
                move(0)
            elif byte == 0x05:
                move(len(chars))
            elif byte == 0x02:
                move(pos - 1)
            elif byte == 0x06:
                move(pos + 1)
            elif byte == 0x15:
                cut(0, pos)
            elif byte == 0x0B:
                cut(pos, len(chars))
            elif byte == 0x17:
                start = pos
                while start and chars[start - 1] == " ":
                    start -= 1
                while start and chars[start - 1] != " ":
                    start -= 1
                cut(start, pos)
            elif byte == 0x0C:
                show("\x1b[H\x1b[2J" + prompt + "".join(chars) + "\b" * (len(chars) - pos))
            elif byte in (0x09, 0x19):
                extra = (
                    killed if byte == 0x19 else (complete("".join(chars[:pos])) if complete else "")
                )
                extra = extra[: max(0, MAX_LINE - len(chars))]
                chars[pos:pos] = list(extra)
                old, start, pos = len(chars), pos, pos + len(extra)
                redraw(start, old)
            elif byte >= 0x20:
                text = decoder.decode(bytes([byte]))
                if text and len(chars) < MAX_LINE:
                    chars[pos:pos] = list(text)
                    start, pos = pos, pos + len(text)
                    redraw(start, 0)

    def _escape(self) -> str:
        """Final part of an escape sequence, e.g. 'A' for the up arrow."""
        body = ""
        while len(body) < 16:
            if not self.pending:
                try:
                    if not self._fill(0.05):
                        return ""
                except TimeoutError:
                    return ""
            ch = chr(self.pending.pop(0))
            if not body and ch in "[O":
                body = ch
                continue
            if not body:
                return ""
            body += ch
            if "@" <= ch <= "~":
                return body[1:]
        return ""


class _ErrorStream:
    def __init__(self, terminal: Terminal):
        self.terminal = terminal

    def write(self, text: str) -> None:
        self.terminal.write(text, error=True)
