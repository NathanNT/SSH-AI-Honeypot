"""SQLite storage shared by the SSH process (writer) and the dashboard (reader).

All values coming from a visitor are stored as they were received and only ever bound as
parameters; escaping is the job of whoever displays them (see sanitize.py).
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .config import Settings
from .limits import ip_unit
from .sanitize import clean_name, one_line

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, started REAL NOT NULL, ended REAL, ip TEXT NOT NULL, port INTEGER,
  client TEXT, hassh TEXT, username TEXT, mode TEXT, end_reason TEXT,
  country TEXT, city TEXT, lat REAL, lon REAL, demo INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS sessions_started ON sessions(started);
CREATE INDEX IF NOT EXISTS sessions_ip ON sessions(ip);
CREATE TABLE IF NOT EXISTS auth(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ts REAL NOT NULL, method TEXT NOT NULL, username TEXT, password TEXT, fingerprint TEXT,
  accepted INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS auth_session ON auth(session_id);
CREATE INDEX IF NOT EXISTS auth_ts ON auth(ts);
CREATE TABLE IF NOT EXISTS commands(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ts REAL NOT NULL, mode TEXT NOT NULL, line TEXT NOT NULL, status INTEGER,
  source TEXT NOT NULL, duration_ms REAL, output TEXT);
CREATE INDEX IF NOT EXISTS commands_session ON commands(session_id);
CREATE INDEX IF NOT EXISTS commands_ts ON commands(ts);
CREATE TABLE IF NOT EXISTS answers(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ts REAL NOT NULL, command TEXT NOT NULL, source TEXT NOT NULL, model TEXT, ttft_ms REAL,
  total_ms REAL, tokens_in INTEGER, tokens_cached INTEGER, tokens_out INTEGER, cost REAL,
  error TEXT);
CREATE INDEX IF NOT EXISTS answers_session ON answers(session_id);
CREATE INDEX IF NOT EXISTS answers_ts ON answers(ts);
CREATE TABLE IF NOT EXISTS frames(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  t REAL NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS frames_session ON frames(session_id);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ts REAL NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, detail TEXT);
CREATE INDEX IF NOT EXISTS events_session ON events(session_id);
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ts REAL NOT NULL, way TEXT NOT NULL, via TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL,
  size INTEGER, sha256 TEXT, state TEXT NOT NULL, reason TEXT);
CREATE INDEX IF NOT EXISTS files_session ON files(session_id);
CREATE INDEX IF NOT EXISTS files_ts ON files(ts);
CREATE INDEX IF NOT EXISTS files_sha256 ON files(sha256);
-- Contents whose session is gone. The quarantine erases what is named here, never what it does not know.
CREATE TABLE IF NOT EXISTS files_gone(sha256 TEXT PRIMARY KEY, ts REAL NOT NULL);
CREATE TRIGGER IF NOT EXISTS files_erased AFTER DELETE ON files WHEN OLD.state='kept' AND OLD.sha256 IS NOT NULL
BEGIN INSERT OR REPLACE INTO files_gone VALUES(OLD.sha256, CAST(strftime('%s','now') AS REAL)); END;
CREATE TABLE IF NOT EXISTS decisions(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ts REAL NOT NULL, stage TEXT NOT NULL, command TEXT NOT NULL, allowed INTEGER NOT NULL,
  rule TEXT, reason TEXT NOT NULL, exit INTEGER, duration_ms REAL, bytes INTEGER);
CREATE INDEX IF NOT EXISTS decisions_session ON decisions(session_id);
CREATE INDEX IF NOT EXISTS decisions_ts ON decisions(ts);
CREATE TABLE IF NOT EXISTS spend(
  day TEXT NOT NULL, scope TEXT NOT NULL, amount REAL NOT NULL, PRIMARY KEY(day, scope));
CREATE TABLE IF NOT EXISTS ai_cache(
  key TEXT PRIMARY KEY, output TEXT NOT NULL, status INTEGER NOT NULL, model TEXT,
  created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sensors(
  name TEXT PRIMARY KEY, secret TEXT NOT NULL, created REAL NOT NULL, last_seen REAL,
  received INTEGER NOT NULL DEFAULT 0, rejected INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1);
-- What deserves an alert, noted once by `key`, and when a message told it: `said` is empty while it waits.
CREATE TABLE IF NOT EXISTS alerts(
  key TEXT PRIMARY KEY, session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE, reason TEXT,
  ts REAL NOT NULL, said REAL);
CREATE INDEX IF NOT EXISTS alerts_session ON alerts(session_id);
CREATE INDEX IF NOT EXISTS alerts_said ON alerts(said);
CREATE TABLE IF NOT EXISTS seen_events(id TEXT PRIMARY KEY, ts REAL NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS lure_uses(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ts REAL NOT NULL, lure TEXT NOT NULL, action TEXT NOT NULL, detail TEXT);
CREATE INDEX IF NOT EXISTS lure_session ON lure_uses(session_id);
CREATE INDEX IF NOT EXISTS lure_name ON lure_uses(lure);
CREATE TABLE IF NOT EXISTS director_runs(
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  unit TEXT NOT NULL, started REAL NOT NULL, ended REAL, harness TEXT NOT NULL, model TEXT,
  state TEXT NOT NULL, reason TEXT, actions INTEGER NOT NULL DEFAULT 0, cost REAL NOT NULL DEFAULT 0,
  error TEXT, after INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS director_runs_session ON director_runs(session_id);
CREATE TABLE IF NOT EXISTS director_actions(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL, ts REAL NOT NULL, tool TEXT NOT NULL, summary TEXT, ok INTEGER NOT NULL, result TEXT);
CREATE INDEX IF NOT EXISTS director_actions_run ON director_actions(run_id);
CREATE INDEX IF NOT EXISTS director_actions_session ON director_actions(session_id);
CREATE TABLE IF NOT EXISTS director_versions(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  unit TEXT NOT NULL, run_id TEXT NOT NULL, created REAL NOT NULL, changed REAL NOT NULL,
  state TEXT NOT NULL, note TEXT, scene TEXT NOT NULL, items TEXT NOT NULL, problems TEXT NOT NULL,
  shown REAL);
CREATE INDEX IF NOT EXISTS director_versions_unit ON director_versions(unit, state);
CREATE INDEX IF NOT EXISTS director_versions_session ON director_versions(session_id);
CREATE TABLE IF NOT EXISTS director_seen(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  unit TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS director_seen_once ON director_seen(unit, kind, name);
CREATE INDEX IF NOT EXISTS director_seen_session ON director_seen(session_id);
CREATE TABLE IF NOT EXISTS director_proposals(
  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL, ts REAL NOT NULL, argv TEXT NOT NULL, state TEXT NOT NULL, output TEXT, exit INTEGER);
CREATE INDEX IF NOT EXISTS director_proposals_session ON director_proposals(session_id);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
# Columns added after version 2.0: existing databases are upgraded in place.
ADDED = {
    "sessions": {
        "sensor": "TEXT NOT NULL DEFAULT 'local'",
        "engine": "TEXT NOT NULL DEFAULT 'native'",
        "protocol": "TEXT NOT NULL DEFAULT 'ssh'",
        "host": "TEXT",
        "arm": "TEXT",
        "unit": "TEXT",  # the visitor, for the director: a key that dies with the exposed process
        "private": "INTEGER NOT NULL DEFAULT 0",  # showed the content of a file it sent: see mark_private
        "spoke": "INTEGER NOT NULL DEFAULT 0",  # spoke to the model, or lost it: see mark_spoke
        "label": "TEXT",  # true nature of a simulated session, for measuring errors
    }
}
MAX_FIELD = 4000
MAX_OUTPUT = 20000


def clip(value, limit: int = MAX_FIELD):
    """Bound a hostile string and make it storable (no lone surrogates)."""
    if value is None:
        return None
    text = str(value)[:limit]
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


# Tables that a forwarder reads by row number (sensors/native.py).
FOLLOWED = ("sessions", "auth", "commands", "answers", "frames", "lure_uses", "events", "files", "decisions", "director_actions")  # fmt: skip


class Store:
    def __init__(self, settings: Settings, path: str | None = None):
        self.settings = settings
        self.path = path or settings.db_path
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.grouped = 0
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=10)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA secure_delete=ON")  # deleted personal data is overwritten
            self.db.executescript(SCHEMA)
            for table, columns in ADDED.items():
                present = {r["name"] for r in self.db.execute(f"PRAGMA table_info({table})")}
                for name, kind in columns.items():
                    if name not in present:
                        self.db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
            self.db.commit()
        if self.path != ":memory:" and os.name == "posix":
            os.chmod(self.path, 0o600)
        salt = self.meta("salt")
        if not salt:
            salt = os.urandom(16).hex()
            self.set_meta("salt", salt)
        self.salt = salt

    def close(self) -> None:
        with self.lock:
            self.db.close()

    # --- low level
    def write(self, sql: str, args=()) -> int:
        with self.lock:
            try:
                cur = self.db.execute(sql, args)
            except sqlite3.IntegrityError:
                # The session was erased while the visitor is still connected: record nothing more.
                if not self.grouped:
                    self.db.rollback()
                return 0
            if not self.grouped:
                self.db.commit()
            return cur.lastrowid if cur.rowcount != 0 else 0

    @contextmanager
    def group(self):
        """Several writes in one transaction: all of them, or none."""
        with self.lock:
            self.grouped += 1
            try:
                yield
            except BaseException:
                self.db.rollback()
                raise
            else:
                self.db.commit()
            finally:
                self.grouped -= 1

    @contextmanager
    def exclusive(self):
        """Nobody else writes meanwhile, in any process."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
            finally:
                self.db.commit()

    def rows(self, sql: str, args=()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def one(self, sql: str, args=()) -> dict | None:
        found = self.rows(sql, args)
        return found[0] if found else None

    def meta(self, key: str) -> str | None:
        row = self.one("SELECT value FROM meta WHERE key=?", (key,))
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.write("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))

    # --- personal data
    def ip(self, ip: str) -> str:
        """Address as stored: whole, or truncated to /24 (IPv4) and /48 (IPv6)."""
        ip = ip.strip().removeprefix("::ffff:")
        if not self.settings.anonymize_ip:
            return ip
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return "invalid"
        prefix = 24 if address.version == 4 else 48
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False).network_address)

    def password(self, value: str | None) -> str | None:
        mode = self.settings.store_passwords
        if value is None or mode == "none":
            return None
        if mode == "hash":
            digest = hashlib.sha256((self.salt + value).encode("utf-8", "replace")).hexdigest()
            return "sha256:" + digest[:16]
        return clip(value, 256)

    # --- writers
    def open_session(self, sid: str, ip: str, port: int, geo: dict | None = None, **extra) -> None:
        geo = geo or {}
        self.write(
            "INSERT INTO sessions(id,started,ip,port,country,city,lat,lon,demo,sensor,engine,protocol,host,arm,label) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                sid,
                extra.get("started") or time.time(),
                self.ip(ip),
                port,
                geo.get("country"),
                geo.get("city"),
                geo.get("lat"),
                geo.get("lon"),
                int(extra.get("demo", 0)),
                extra.get("sensor", "local"),
                extra.get("engine", "native"),
                extra.get("protocol", "ssh"),
                clip(extra.get("host"), 100),
                clip(extra.get("arm"), 200),
                extra.get("label"),
            ),
        )

    def update_session(self, sid: str, **values) -> None:
        allowed = {
            "client",
            "hassh",
            "username",
            "mode",
            "end_reason",
            "ended",
            "host",
            "arm",
            "label",
            "unit",
        }
        items = {k: clip(v, 300) if isinstance(v, str) else v for k, v in values.items() if k in allowed}  # fmt: skip
        if items:
            sets = ",".join(f"{k}=?" for k in items)
            # Column names come from the fixed set above, values are bound.
            self.write(f"UPDATE sessions SET {sets} WHERE id=?", (*items.values(), sid))  # noqa: S608

    def add_auth(self, sid, method, username, password=None, fingerprint=None, accepted=False, ts=None):  # fmt: skip
        self.write(
            "INSERT INTO auth(session_id,ts,method,username,password,fingerprint,accepted) VALUES(?,?,?,?,?,?,?)",
            (sid, ts or time.time(), method, clip(username, 256), self.password(password), fingerprint, int(accepted)),
        )  # fmt: skip

    def add_command(self, sid, mode, line, status, source, duration_ms, output, ts=None) -> None:
        self.write(
            "INSERT INTO commands(session_id,ts,mode,line,status,source,duration_ms,output) VALUES(?,?,?,?,?,?,?,?)",
            (sid, ts or time.time(), mode, clip(line), status, source, duration_ms, clip(output, MAX_OUTPUT)),
        )  # fmt: skip

    def add_answer(self, sid, command, source, model=None, ttft_ms=None, total_ms=None, usage=None, cost=0.0, error=None, ts=None):  # fmt: skip
        tin, cached, out = usage or (None, None, None)
        self.write(
            "INSERT INTO answers(session_id,ts,command,source,model,ttft_ms,total_ms,tokens_in,tokens_cached,tokens_out,cost,error) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, ts or time.time(), clip(command), source, model, ttft_ms, total_ms, tin, cached, out, cost, clip(error, 300)),
        )  # fmt: skip

    def add_frames(self, sid, frames: list[tuple[float, str, str]]) -> None:
        with self.lock:
            try:
                self.db.executemany(
                    "INSERT INTO frames(session_id,t,kind,data) VALUES(?,?,?,?)",
                    [(sid, t, kind, clip(data, 65536)) for t, kind, data in frames],
                )
            except sqlite3.IntegrityError:
                if not self.grouped:
                    self.db.rollback()
                return
            if not self.grouped:
                self.db.commit()

    def add_event(self, sid, kind, value, detail=None, ts=None) -> None:
        self.write(
            "INSERT INTO events(session_id,ts,kind,value,detail) VALUES(?,?,?,?,?)",
            (sid, ts or time.time(), kind, clip(value, 1000), clip(detail)),
        )

    def close_left(self) -> int:
        """Sessions that a crash left open: nobody is connected when a server starts.

        They end with the last thing known of that time, and in an order that a forwarder can follow.
        """
        last = self.one("SELECT MAX(ended) AS t FROM sessions WHERE sensor='local'")["t"] or 0
        left = self.rows("SELECT id, started FROM sessions WHERE ended IS NULL AND sensor='local' ORDER BY started")  # fmt: skip
        for n, s in enumerate(left, 1):
            seen = [self.one(f"SELECT MAX(ts) AS t FROM {t} WHERE session_id=?", (s["id"],))["t"] or 0 for t in ("auth", "commands", "events", "files")]  # noqa: S608  # fmt: skip
            self.update_session(s["id"], ended=max(last, s["started"], *seen) + n / 1000, end_reason="interrupted")  # fmt: skip
        return len(left)

    def add_file(
        self, sid, way, via, path, size, sha256, state, reason=None, ts=None, name=None
    ) -> int:
        """A file that a visitor sent (`way` in) or took (out): what is known of it, never its content."""
        return self.write(
            "INSERT INTO files(session_id,ts,way,via,name,path,size,sha256,state,reason) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (sid, ts or time.time(), way, via, one_line(name) if name else clean_name(path), clip(path, 1000), None if size is None else min(size, 2**63 - 1), sha256, state, clip(reason, 100)),
        )  # fmt: skip

    def mark_private(self, sid) -> None:
        """From now on, no model, VM or agent reads this session: it may quote a file that was sent."""
        self.write("UPDATE sessions SET private=1 WHERE id=?", (sid,))

    def mark_spoke(self, sid) -> None:
        """This visit wrote to the model instead of to the shell. Counted, told, and no agent reads it."""
        self.write("UPDATE sessions SET spoke=1 WHERE id=?", (sid,))

    def add_decision(self, sid, stage, command, allowed, rule, reason, exit=None, duration_ms=None, bytes=None, ts=None):  # fmt: skip
        self.write(
            "INSERT INTO decisions(session_id,ts,stage,command,allowed,rule,reason,exit,duration_ms,bytes) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (sid, ts or time.time(), stage, clip(command), int(allowed), rule, clip(reason, 300), exit, duration_ms, bytes),
        )  # fmt: skip

    def add_lure_use(self, sid, lure, action, detail=None, ts=None) -> None:
        self.write(
            "INSERT INTO lure_uses(session_id,ts,lure,action,detail) VALUES(?,?,?,?,?)",
            (sid, ts or time.time(), lure, action, clip(detail, 500)),
        )

    # --- spending
    def add_spend(self, scopes: list[str], amount: float, day: str) -> None:
        with self.lock:
            self.db.executemany(
                "INSERT INTO spend VALUES(?,?,?) ON CONFLICT(day,scope) DO UPDATE SET amount=amount+excluded.amount",
                [(day, scope, amount) for scope in scopes],
            )
            if not self.grouped:
                self.db.commit()

    def spent(self, scope: str, prefix: str) -> float:
        """Total for a day ('2026-12-25') or a month ('2026-12')."""
        row = self.one(
            "SELECT COALESCE(SUM(amount),0) AS s FROM spend WHERE scope=? AND substr(day,1,?)=?",
            (scope, len(prefix), prefix),
        )
        return float(row["s"])

    # --- answer cache
    def cache_get(self, key: str) -> dict | None:
        return self.one(
            "SELECT output,status,model FROM ai_cache WHERE key=? AND created>?",
            (key, time.time() - self.settings.ai_cache_ttl),
        )

    def cache_put(self, key: str, output: str, status: int, model: str) -> None:
        self.write(
            "INSERT OR REPLACE INTO ai_cache VALUES(?,?,?,?,?)",
            (key, clip(output, 65536), status, model, time.time()),
        )

    # --- retention and erasure
    def purge(self, now: float | None = None) -> int:
        """Apply the retention period. Also closes sessions left open by a crash."""
        now = now or time.time()
        limit = now - self.settings.retention_days * 86400
        with self.lock:
            last = self._last_rows()
            count = self.db.execute("DELETE FROM sessions WHERE started<?", (limit,)).rowcount
            self._erased(last)
            day = time.strftime("%Y-%m-%d", time.gmtime(limit))
            # Per-IP counters are personal data; global totals are not and stay for the accounts.
            self.db.execute("DELETE FROM spend WHERE scope!='global' AND day<?", (day,))
            self.db.execute("DELETE FROM seen_events WHERE ts<?", (limit,))
            self.db.execute("DELETE FROM files_gone WHERE ts<?", (limit,))  # their age is enough
            self.db.execute(
                "DELETE FROM ai_cache WHERE created<?", (now - self.settings.ai_cache_ttl,)
            )
            self.db.execute(
                "UPDATE sessions SET ended=started,end_reason='interrupted' WHERE ended IS NULL AND started<?",
                (now - self.settings.session_timeout - 3600,),
            )
            self.db.commit()
        self._compact()
        return count

    def enforce_size(self) -> int:
        """Drop the oldest sessions while the data exceeds HONEY_DB_MAX_MB."""
        removed, limit = 0, self.settings.db_max_mb * 1024 * 1024
        with self.lock:
            last = self._last_rows()
        for _ in range(100):
            with self.lock:
                pages, free, size = (self.db.execute(f"PRAGMA {p}").fetchone()[0] for p in ("page_count", "freelist_count", "page_size"))  # fmt: skip
                if (pages - free) * size <= limit:
                    break
                batch = max(1, self.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] // 20)
                count = self.db.execute(
                    "DELETE FROM sessions WHERE id IN (SELECT id FROM sessions ORDER BY started LIMIT ?)",
                    (batch,),
                ).rowcount
                self.db.commit()
            removed += count
            if not count:
                break
        if removed:
            with self.lock:
                self._erased(last)
                self.db.commit()
            self._compact()
        return removed

    def delete_session(self, sid: str) -> int:
        with self.lock:
            count = self.db.execute("DELETE FROM sessions WHERE id=?", (sid,)).rowcount
            self._erased()
            self.db.commit()
        self._compact()
        return count

    def delete_ip(self, ip: str) -> int:
        """Erase everything tied to one address (GDPR article 17).

        With truncated addresses, the whole stored network goes: nothing finer is known.
        """
        ip = ip.strip().removeprefix("::ffff:")
        with self.lock:
            count = self.db.execute(
                "DELETE FROM sessions WHERE ip IN (?,?,?)", (ip, "::ffff:" + ip, self.ip(ip))
            ).rowcount
            scope = self.ip_scope(ip_unit(ip))
            self.db.execute("DELETE FROM spend WHERE scope IN (?,?,?)", (scope, scope + ":bytes", scope + ":files"))  # fmt: skip
            self.db.execute("DELETE FROM ai_cache")  # answers may quote what the visitor typed
            self._erased()
            self.db.commit()
        self._compact()
        return count

    def delete_demo(self) -> int:
        with self.lock:
            count = self.db.execute("DELETE FROM sessions WHERE demo=1").rowcount
            self._erased()
            self.db.commit()
        self._compact()
        return count

    def _last_rows(self) -> list[int]:
        return [self.db.execute(f"SELECT COALESCE(MAX(rowid),0) FROM {t}").fetchone()[0] for t in FOLLOWED]  # fmt: skip  # noqa: S608 - constant names

    def _erased(self, before: list[int] | None = None) -> None:
        """Rows are gone and their numbers will be used again: whoever follows them must know.

        With the last numbers from before, says nothing when all of them are still there.
        """
        if before and not any(a > b for a, b in zip(before, self._last_rows(), strict=True)):
            return
        self.db.execute("INSERT INTO meta VALUES('erasures','1') ON CONFLICT(key) DO UPDATE SET value=value+1")  # fmt: skip

    def _compact(self) -> None:
        """Empty the write-ahead log too, or deleted rows would survive in it."""
        with self.lock:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

    def ip_scope(self, ip: str) -> str:
        """Budget key: a salted hash, so that the ledger alone does not list addresses."""
        return "ip:" + hashlib.sha256((self.salt + ip).encode()).hexdigest()[:20]
