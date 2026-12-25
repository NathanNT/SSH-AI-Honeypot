"""Demo data: three invented visitors, the scripted director, and what each of them gets to see."""

from __future__ import annotations

import hashlib
import time
from dataclasses import replace

from ..config import Settings
from ..persona import Persona
from ..shell import IO, Buffer, ExitShell, Shell
from ..store import Store
from ..world import World
from .actor import Wings
from .fake import FakeDirector
from .ledger import Ledger
from .toolbox import Toolbox
from .trigger import score

VISITS = [
    # address, pause between commands, before the director, after it
    ("203.0.113.77", 9, ["id", "ls -la /var/www/portail", "cat /var/www/portail/.env", "ping -c1 db01"],
     ["mysql -h db01 -u portail -p{db} portail -e 'show tables'", "mysql -h db01 -u portail -p{db} portail -e 'select * from utilisateurs'", "mysqldump -h db01 -u portail -p{db} portail | head -40", "exit"]),
    ("198.51.100.64", 14, ["whoami", "cat /srv/doc/LISEZMOI.txt", "cat /home/deploy/.bash_history", "ls /home", "cat /etc/hosts"],
     ["nc -zv 10.20.0.41 80", "curl -s http://intra01/", "exit"]),
    # Listed the whole disk first: nothing may appear in it any more, and the checks say so.
    ("192.0.2.144", 4, ["find / -name '*.conf'", "ls -laR /var/backups", "grep -r DB_HOST /var/www/portail", "cat /var/www/portail/.env"],
     ["mysql -h db01 -u portail -p{db} portail -e 'select * from clients limit 3'", "exit"]),
]  # fmt: skip


def rehearse(store: Store, settings: Settings, seed: str) -> int:
    settings = replace(settings, director="fake", world_seed=seed, world_host="web01")
    world = World(seed, settings.world_marker)
    persona = Persona(settings, world)
    wings, ledger, now = Wings(settings, store, persona), Ledger(store), time.time()
    for number, (ip, pause, first, then) in enumerate(VISITS):
        sid, start = (
            hashlib.sha256(f"{seed}{ip}".encode()).hexdigest()[:16],
            now - 5400 * (number + 1),
        )
        store.open_session(sid, ip, 40100 + number, started=start, demo=1, host="web01")
        store.add_auth(sid, "password", "deploy", world.lures["deploy-account"].password, None, True, start + 2)  # fmt: skip
        store.update_session(sid, username="deploy", client="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", mode="shell")  # fmt: skip
        vfs, clock = persona.new_vfs("root"), [start + 4.0]
        shell = Shell(persona, vfs, "root", sleep=lambda s: None, client=ip, started=start)

        def type_line(line: str, shell=shell, vfs=vfs, sid=sid, ip=ip, clock=clock, pause=pause, start=start) -> None:  # fmt: skip
            line = line.replace("{db}", world.secret("db"))
            wings.refresh(vfs, ip)
            screen = Buffer(20000)
            try:
                status = shell.run_line(line, IO("", screen, screen, tty_in=False))
            except ExitShell as exc:
                status = exc.status
            wings.report(sid, vfs, ip)
            text = screen.value()
            t = clock[0] - start
            store.add_frames(sid, [(t, "o", "root@web01:~# "), (t + 1, "o", line + "\r\n"), (t + 1.1, "o", text.replace("\n", "\r\n"))])  # fmt: skip
            store.add_command(sid, "shell", line, status, "local", 12.0, text, clock[0] + 1)
            world.on_text(store, sid, clock[0] + 1, line, text)
            if vfs.stage:
                vfs.stage.track(store, sid, line, text, clock[0] + 1)
            clock[0] += pause

        for line in first:
            type_line(line)
        began = time.time()
        run = sid[::-1]
        reason = ", ".join(score(store, sid)[1])
        ledger.open_run(run, sid, wings.unit(ip), "fake", "scripted", reason, len(first))
        result = FakeDirector().run(Toolbox(settings, ledger, persona, ledger.run(run)))
        ledger.close_run(run, "done", 0.0, None if result == "published" else result)
        clock[0] += 20
        for line in then:
            type_line(line)
        store.update_session(sid, ended=clock[0], end_reason="closed")
        # The run took place just now: move it to the time of the visit.
        shift = began - (start + 4 + pause * len(first))
        for table, columns in (("director_runs", ("started", "ended")), ("director_actions", ("ts",)), ("director_versions", ("created", "changed", "shown"))):  # fmt: skip
            sets = ", ".join(f"{c}={c}-?" for c in columns)
            store.write(f"UPDATE {table} SET {sets} WHERE session_id=?", (*[shift] * len(columns), sid))  # noqa: S608 - constant names  # fmt: skip
    return len(VISITS)
