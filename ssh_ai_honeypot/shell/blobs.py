"""Bytes of programs that this machine does not have, made on demand.

A blob is a real ELF header followed by a stable filler, or zeros. It keeps the size it announces and takes
no memory until somebody reads it: `cat /usr/bin/* | wc -c` goes over 80 MB.
"""

from __future__ import annotations

import hashlib
import struct

PIECE = 16 * 1024
# Every byte above 0x7f is one that no UTF-8 text starts with: a character here is always one byte.
FILL = bytes(b if b < 0x80 else 0x80 | b & 0x3F for b in hashlib.shake_256(b"filler").digest(PIECE))
FILL_TEXT = FILL.decode("utf-8", "surrogateescape")
ZEROS, ZEROS_TEXT = bytes(PIECE), "\0" * PIECE


class Blob:
    __slots__ = ("at", "head", "prints", "size", "zeros")

    def __init__(self, seed: str, size: int, zeros: bool = False):
        self.size, self.zeros, self.at, self.head = size, zeros, 0, b""
        self.prints: dict[str, str] = {}  # real fingerprints, for a file that a visitor sent
        if not zeros:
            mark = hashlib.sha256(seed.encode("utf-8", "replace")).digest()
            self.at = int.from_bytes(mark[2:6], "big") % PIECE
            entry = 0x1000 + int.from_bytes(mark[:2], "big")
            self.head = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 3, 62, 1, entry, 64, max(0, size - 1984), 0, 64, 56, 13, 64, 31, 30)[:size]  # fmt: skip

    def _pieces(self, head, fill):
        if self.head:
            yield head
        left, at = self.size - len(self.head), self.at
        while left > 0:
            piece = fill if not at and left >= PIECE else fill[at : at + left]
            yield piece
            left, at = left - len(piece), 0

    def raw(self):
        """In pieces, as bytes."""
        return self._pieces(self.head, ZEROS if self.zeros else FILL)

    def texts(self):
        """In pieces, as text. Whole ones are always the same object: what is known of one is known of all."""
        return self._pieces(self.head.decode("utf-8", "surrogateescape"), ZEROS_TEXT if self.zeros else FILL_TEXT)  # fmt: skip

    def slice(self, at: int, size: int) -> bytes:
        """Bytes from any place, without going through what comes before."""
        size = max(0, min(size, self.size - at))
        out = self.head[at : at + size]
        fill = ZEROS if self.zeros else FILL
        place = (self.at + max(0, at - len(self.head))) % PIECE
        while len(out) < size:
            piece = fill[place : place + size - len(out)]
            out, place = out + piece, 0
        return out

    def text(self, limit: int) -> str:
        """The beginning, at once."""
        out, size = [], 0
        for piece in self.texts():
            out.append(piece[: limit - size])
            size += len(piece)
            if size >= limit:
                break
        return "".join(out)


def blob_of(path: str, node) -> Blob:
    """The content of a file that only has a size."""
    if node.sent:  # too large to be held: its beginning, then filler
        made = Blob(node.origin, node.length)
        made.head = node.content.encode("utf-8", "surrogateescape")[: made.size]
        made.prints = dict(zip(("sha256", "md5", "sha1", "sha224", "sha512"), node.origin.split(":")[1:], strict=False))  # fmt: skip
        return made
    if not node.origin and not node.mode & 0o111 and not node.target:
        return Blob("", node.length, zeros=True)  # wtmp, kernel images: no ELF header
    # A copy of a program, or its other name, has the same bytes.
    return Blob(node.origin or node.target or path.rsplit("/", 1)[-1], node.length)
