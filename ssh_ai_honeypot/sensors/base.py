"""Follows a file of JSON lines that another program writes and rotates."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

MAX_LINE = 512 * 1024


def iso_to_unix(text: str) -> float:
    return datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()


class JsonLines:
    """Reads complete lines from a position. The position survives a restart and a rotation."""

    def __init__(self, path: str, sensor: str):
        self.path, self.sensor = Path(path), sensor

    def quiet(self, state: dict) -> list[dict]:
        """Called when there is nothing left to read, for what ends by itself."""
        return []

    def convert(self, record: dict, state: dict) -> list[dict]:
        raise NotImplementedError

    def read(self, cursor: dict, limit: int = 400) -> tuple[list[dict], dict]:
        """(events, new cursor). Unreadable lines are counted and skipped, never fatal."""
        cursor = json.loads(json.dumps(cursor))  # a copy: the caller keeps the old one on failure
        try:
            info = self.path.stat()
        except OSError:
            return [], cursor
        offset = cursor.get("offset", 0)
        with self.path.open("rb") as handle:
            head = handle.read(200)
            # Another beginning, or a shorter file: the log was rotated.
            mark = head[: cursor.get("mark_length", 0)].hex()
            if info.st_size < offset or mark != cursor.get("mark", ""):
                offset = 0
                cursor["rotations"] = cursor.get("rotations", 0) + 1
            cursor["mark_length"], cursor["mark"] = len(head), head.hex()
            events: list[dict] = []
            handle.seek(offset)
            while len(events) < limit:
                line = handle.readline(MAX_LINE)
                if not line.endswith(b"\n"):
                    if len(line) < MAX_LINE:
                        break  # still being written
                    while line and not line.endswith(b"\n"):  # oversized: skip to its end
                        line = handle.readline(MAX_LINE)
                    offset = handle.tell()
                    cursor["skipped"] = cursor.get("skipped", 0) + 1
                    continue
                offset = handle.tell()
                try:
                    record = json.loads(line)
                    if isinstance(record, dict):
                        events += self.convert(record, cursor.setdefault("state", {}))
                except (ValueError, KeyError, TypeError, AttributeError):
                    if line.lstrip().startswith(b"{"):
                        cursor["skipped"] = cursor.get("skipped", 0) + 1
        if len(events) < limit:
            events += self.quiet(cursor.setdefault("state", {}))
        cursor["offset"] = offset
        return events, cursor
