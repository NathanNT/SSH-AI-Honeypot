"""The Tab key: the end of the name of a program or of a file."""

from __future__ import annotations

import os
import re

from ..meter import LimitReached, Meter, active
from .interp import Shell

TAB_CPU = 0.1  # seconds to look for the end of a name


def complete(shell: Shell, text: str) -> str:
    """Tab: finish a command name or a path when there is a single candidate."""
    before, active.meter = getattr(active, "meter", None), Meter(TAB_CPU)
    try:
        return candidates(shell, text)
    except LimitReached:
        return ""
    finally:
        active.meter = before


def candidates(shell: Shell, text: str) -> str:
    word = re.split(r"[\s;|&<>]", text)[-1]
    first = len(re.split(r"[;|&]", text)[-1].split()) == (1 if word else 0)
    try:
        if first and "/" not in word:
            if not word:
                return ""
            names = {n for d in ("/usr/bin", "/usr/sbin") for n in shell.vfs.listdir(d)}
            found = [n + " " for n in names if n.startswith(word)]
            stem = word
        else:
            folder, _, stem = word.rpartition("/")
            home = shell.env.get("HOME", "/")
            base = shell.path((folder or ("/" if "/" in word else ".")).replace("~", home, 1))
            node = shell.vfs.get(base)
            if not node or not shell.vfs.allowed(node, shell.user, 4):
                return ""
            base = shell.vfs.resolve(base)
            names = [
                n
                for n in shell.vfs.listdir(base)
                if n.startswith(stem) and (stem.startswith(".") or not n.startswith("."))
            ]
            if len(names) > 1:
                return os.path.commonprefix(names)[len(stem) :]
            found = [n + ("/" if shell.vfs.is_dir(shell.vfs.norm(n, base)) else " ") for n in names]
    except OSError:
        return ""
    if not found:
        return ""
    common = os.path.commonprefix(found) if len(found) > 1 else found[0]
    return common[len(stem) :]
