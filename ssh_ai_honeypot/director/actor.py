"""The side of the exposed process: pick up what the director published, report what was shown.

Nothing here waits. A director that is slow, wrong or absent leaves the decor as it was.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shlex
import threading
from types import SimpleNamespace

from ..config import Settings
from ..limits import ip_unit
from ..store import Store
from ..vfs import Vfs
from .checks import review
from .ledger import Ledger
from .scene import Scene, Secrets, Stage


class Wings:
    def __init__(self, settings: Settings, store: Store, persona):
        self.settings, self.store, self.persona = settings, store, persona
        self.ledger = Ledger(store)
        # In memory only: the database cannot be used to find an address again, even a truncated one.
        self.key = os.urandom(32)

    def unit(self, ip: str) -> str:
        return hmac.new(self.key, ip_unit(ip).encode(), hashlib.sha256).hexdigest()[:24]

    def refresh(self, vfs: Vfs, ip: str) -> None:
        """Before each command: move to the last published version, if it still fits."""
        unit = self.unit(ip)
        for _ in range(3):
            wanted = self.ledger.published_id(unit)
            current = vfs.stage.version if vfs.stage else 0
            if wanted == current:
                return
            if not wanted:
                self.leave(vfs)
                vfs.stage, vfs.prepared = None, {}
                return
            row = self.ledger.published(unit)
            scene, secrets = Scene.load(row["scene"]), Secrets(self.persona.world, unit)
            stage = Stage.build(scene, secrets, self.persona, row["id"])
            if row["id"] > current:
                # Checked once by the director's service, and again here with fresh knowledge.
                problems = review(scene, stage, vfs.stage, self.persona.world, secrets, self.persona.base, vfs.seen)  # fmt: skip
                if problems:
                    self.ledger.set_state(row["id"], "rejected", problems)
                    continue
            self.install(vfs, stage)
            self.ledger.mark_shown(row["id"])
            return

    @staticmethod
    def leave(vfs: Vfs) -> None:
        """Take back the accounts that the current version added to the visitor's own file."""
        mine = vfs.overlay.get("/etc/passwd")
        if mine and vfs.stage and mine.origin != "attacker" and not mine.sent:
            gone = tuple(f"{login}:x:10" for login in vfs.stage.scene.users)
            kept = [x for x in mine.content.splitlines() if not (gone and x.startswith(gone))]
            mine.content = "\n".join(kept) + "\n"
            vfs.mark("/etc/passwd")

    @classmethod
    def install(cls, vfs: Vfs, stage: Stage) -> None:
        cls.leave(vfs)
        vfs.stage, vfs.prepared = stage, stage.nodes
        # The account used to log in was added to this visitor's own copy of the file.
        mine, ours = vfs.overlay.get("/etc/passwd"), stage.nodes.get("/etc/passwd")
        if mine and ours and mine.origin != "attacker" and not mine.sent:
            known = {line.split(":")[0] for line in mine.content.splitlines()}
            mine.content += "".join(line + "\n" for line in ours.content.splitlines() if line.split(":")[0] not in known)  # fmt: skip
            vfs.mark("/etc/passwd")

    def report(self, sid: str, vfs: Vfs, ip: str) -> None:
        """After each command: tell the director what can no longer change."""
        news, vfs.seen.news = vfs.seen.news, []
        if news:
            self.ledger.add_seen(sid, self.unit(ip), news)

    # --- the VM belongs to this process: the director can only ask
    def serve_proposals(self, sid: str, visitor, sandbox) -> None:
        row = self.ledger.waiting(sid)
        if row is None:
            return
        self.ledger.answer(row["id"], "running")
        threading.Thread(target=self._run, args=(row, visitor, sandbox), daemon=True).start()

    def _run(self, row: dict, visitor, sandbox) -> None:
        try:
            argv = json.loads(row["argv"])
            done = propose(sandbox, argv, visitor)
        except Exception as exc:  # whatever happens, the director gets an answer
            self.ledger.answer(row["id"], "refused", type(exc).__name__)
            return
        if done is None:
            self.ledger.answer(row["id"], "refused", "refused by the policy or its limits")
        else:
            self.ledger.answer(row["id"], "done", done[0], done[1])


def propose(sandbox, argv: list[str], visitor) -> tuple[str, int] | None:
    """Same path as a request from the model: the fixed policy, then the limits, then the log."""
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        return None
    verdict = sandbox.policy.judge(argv, True)
    line = "director: " + shlex.join(argv)[:500]
    request = SimpleNamespace(argv=argv, simple=True, line=line)
    return sandbox.run(verdict, request, visitor)
