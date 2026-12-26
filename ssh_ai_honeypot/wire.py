"""What the server and a worker say to each other: JSON with its length in front, nothing executable.

Both sides treat what they read as hostile. A message has a maximum size, and every field is checked
before use: a worker that went wrong can lie about its visitor's own session, and do nothing else.
"""

from __future__ import annotations

import json
import math

from .vfs import MAX_FILE_BYTES, MAX_PATH, Node, Vfs

MAX_MESSAGE = 4 * 1024 * 1024
CHUNK = 400_000  # characters of files in one message; one file never has more than 256 K
MAX_HELD = 512 * 1024  # characters of variables and arguments in a session, see Shell.hold


class WireError(ValueError):
    """Not a message, or not one that this side accepts."""


def pack(message: dict) -> bytes:
    data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass")  # fmt: skip
    if len(data) > MAX_MESSAGE:
        raise WireError("message too large")
    return len(data).to_bytes(4, "big") + data


def exactly(stream, size: int) -> bytes:
    data = b""
    while len(data) < size:
        piece = stream.read(size - len(data))
        if not piece:
            raise EOFError
        data = data + piece if data else piece
    return data


def read(stream) -> dict:
    """The next message. EOFError when the other side is gone."""
    size = int.from_bytes(exactly(stream, 4), "big")
    if size > MAX_MESSAGE:
        raise WireError("message too large")
    try:
        message = json.loads(exactly(stream, size))
    except (ValueError, RecursionError) as exc:
        raise WireError("not JSON") from exc
    if not isinstance(message, dict) or not isinstance(message.get("t"), str):
        raise WireError("not a message")
    return message


# --- fields


def text(value, limit: int = MAX_MESSAGE) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise WireError("text expected")
    return value


def whole(value, low: int = 0, high: int = 2**31) -> int:
    if type(value) is not int or not low <= value <= high:
        raise WireError("integer expected")
    return value


def number(value, high: float = 1e12) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= high:
        raise WireError("number expected")
    return float(value)


def texts(value, count: int = 20_000, limit: int = MAX_MESSAGE) -> list[str]:
    if not isinstance(value, list) or len(value) > count:
        raise WireError("list expected")
    return [text(v, limit) for v in value]


# --- files


def pack_node(path: str, node: Node | None) -> list:
    if node is None:
        return [path]
    return [path, node.kind, node.content, node.mode, node.owner, node.group, node.mtime, node.size, node.target, node.binary, node.origin, node.fixed]  # fmt: skip


def unpack_node(row) -> tuple[str, Node | None]:
    if not isinstance(row, list) or len(row) not in (1, 12):
        raise WireError("file expected")
    path = text(row[0], MAX_PATH)
    if not path.startswith("/"):
        raise WireError("path expected")
    if len(row) == 1:
        return path, None
    _, kind, content, mode, owner, group, mtime, size, target, binary, origin, fixed = row
    if kind not in ("file", "dir", "link") or type(binary) is not bool or fixed not in ("", "i", "a", "ai"):  # fmt: skip
        raise WireError("file expected")
    size = None if size is None else whole(size, 0, 2**40)
    return path, Node(kind, text(content, MAX_FILE_BYTES), whole(mode, 0, 0o7777), text(owner, 300), text(group, 300), number(mtime), size, text(target, MAX_PATH), binary, text(origin, 1000), fixed)  # fmt: skip


def batches(rows: dict[str, Node | None]):
    """Files in groups that fit in a message."""
    batch, size = [], 0
    for path, node in rows.items():
        weight = len(path) + 100 + (len(node.content) if node else 0)
        if batch and size + weight > CHUNK:
            yield batch
            batch, size = [], 0
        batch.append(pack_node(path, node))
        size += weight
    if batch:
        yield batch


def accept(vfs: Vfs, rows) -> None:
    """Files changed on the other side. The limits of the disk of a visitor apply here too."""
    if not isinstance(rows, list):
        raise WireError("files expected")
    for path, node in map(unpack_node, rows):
        vfs.accept(path, node)


# --- the session: what a shell remembers from one line to the next


def unpack_env(value) -> dict[str, str]:
    if not isinstance(value, dict) or len(value) > 5000:
        raise WireError("variables expected")
    return {text(k): text(v) for k, v in value.items()}


def pack_state(shell) -> dict:
    return {"user": shell.user, "cwd": shell.cwd, "env": shell.env, "stack": shell.stack, "args": shell.args, "status": shell.status, "functions": shell.functions, "limits": shell.limits}  # fmt: skip


def unpack_state(shell, value) -> None:
    """All or nothing: a wrong field leaves the shell as it was."""
    if not isinstance(value, dict) or not isinstance(value.get("stack"), list) or len(value["stack"]) > 50:  # fmt: skip
        raise WireError("session expected")
    stack = []
    for level in value["stack"]:
        if not isinstance(level, list) or len(level) != 3:
            raise WireError("session expected")
        stack.append((text(level[0], 300), text(level[1], MAX_PATH), unpack_env(level[2])))
    env, args = unpack_env(value.get("env")), texts(value.get("args"))
    held = sum(len(k) + len(v) for e in (env, *(s[2] for s in stack)) for k, v in e.items())
    functions, limits = unpack_env(value.get("functions")), unpack_env(value.get("limits"))
    held += sum(len(k) + len(v) for e in (functions, limits) for k, v in e.items())
    if held + sum(map(len, args)) > MAX_HELD or not args:
        raise WireError("session too large")
    user, cwd = text(value.get("user"), 300), text(value.get("cwd"), MAX_PATH)
    shell.status = whole(value.get("status"), -(2**31))
    shell.user, shell.cwd, shell.env, shell.stack, shell.args = user, cwd, env, stack, args
    shell.functions, shell.limits = functions, limits
