"""The one format every sensor writes, version 1 (see events.schema.json).

A sensor is assumed to be lost one day: whatever it sends is hostile input. The schema bounds
every field, and the console decides under which name the events are filed.
"""

from __future__ import annotations

import hashlib
import json
from importlib.resources import files

from jsonschema import Draft202012Validator

VERSION = 1
SCHEMA = json.loads(files(__package__).joinpath("events.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


class InvalidEvent(ValueError):
    pass


def cut(value, limit: int = 500):
    """Bound a hostile string and drop what JSON or SQLite would refuse."""
    if value is None:
        return None
    text = str(value)[:limit].encode("utf-8", "backslashreplace").decode("utf-8")
    return text[:limit]


def make(sensor: str, engine: str, protocol: str, session: str, ip: str, port: int | None, ts: float, kind: str, data: dict, key: str = "") -> dict:  # fmt: skip
    """Build an event. `key` identifies the source record, so that a replay gives the same id."""
    src = {"ip": cut(ip, 45)}
    if port is not None:
        src["port"] = int(port)
    body = {"sensor": sensor, "session": cut(session, 80), "ts": round(ts, 6), "type": kind, "data": data, "key": key}  # fmt: skip
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=True).encode())
    return {
        "v": VERSION,
        "id": digest.hexdigest()[:32],
        "ts": round(ts, 6),
        "sensor": sensor,
        "engine": engine,
        "protocol": protocol,
        "session": body["session"],
        "src": src,
        "type": kind,
        "data": data,
    }


def validate(event) -> dict:
    error = next(VALIDATOR.iter_errors(event), None)
    if error is not None:
        where = "/".join(map(str, error.absolute_path)) or "event"
        raise InvalidEvent(f"{where}: does not match the schema ({error.validator})")
    return event
