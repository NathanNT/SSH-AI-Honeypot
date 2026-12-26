"""The SSH side: transport, authentication, channels and sessions."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
import signal
import socket
import sys
import threading
import time
from dataclasses import dataclass, field, fields
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from paramiko.common import MSG_CHANNEL_DATA, MSG_CHANNEL_EXTENDED_DATA
from paramiko.packet import Packetizer

from .ai.engine import Engine, Visitor
from .ai.intent import ORDER, judge
from .config import ConfigError, Settings
from .confine import LOOPBACK, harden
from .director.actor import Wings
from .geo import GeoLookup
from .limits import AuthGate, BanList, ConnectionSlots, CpuShare, RateLimiter, Table, ip_unit
from .persona import Persona
from .quarantine import Gate, Intake, Quarantine, Tally, in_use
from .sandbox.manager import Sandbox
from .shell import IO, ExitShell, Incomplete, Interrupted, Shell
from .store import Store
from .terminal import Disconnected, IdleTimeout, Recorder, Terminal
from .vfs import Vfs
from .workers import Workers
from .world import from_settings as world_from_settings

# Scanners send garbage all day long: paramiko would print a traceback for each one.
logging.getLogger("paramiko").setLevel(logging.CRITICAL)
LOGIN_GRACE = 60
MAX_AUTH_TRIES = 6
MAX_CHANNELS = 10
MAX_COMMANDS = 2000
MAX_TUNNELS = 30
MAX_EVENTS = 500
MAX_PACKET = 256 * 1024  # as OpenSSH
WINDOW = 256 * 1024  # data that a client may send ahead on a channel
MAX_COMMAND = 128 * 1024  # as Linux: one argument cannot be longer
MAX_SUBSYSTEMS = 10
SCP = re.compile(
    r"\s*(?:/usr/bin/)?scp\s(?:-\S{1,20}\s+){0,8}?-[a-zA-Z]{0,10}[tf][a-zA-Z]{0,10}\s", re.A
)  # sent by a client that copies a file
SFTP = "/usr/lib/openssh/sftp-server"  # what sshd starts for this subsystem
MAX_HISTORY = 200_000  # characters, for one visitor
MESSAGE_WORK = 0.05  # seconds of processor for reading messages, between two accounts
MAX_STATES = 256 * 1024 * 1024  # bytes of files kept for the visitors who may come back
USERNAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
KEX = ("curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256")  # fmt: skip
CIPHERS = ("aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com")  # fmt: skip
MACS = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1")  # fmt: skip


def load_host_keys(folder: str) -> list[paramiko.PKey]:
    """The three keys a Debian server has; created on first start and then stable."""
    path = Path(folder)
    path.mkdir(parents=True, exist_ok=True)
    makers = {
        "ed25519": (ed25519.Ed25519PrivateKey.generate, paramiko.Ed25519Key),
        "ecdsa": (lambda: ec.generate_private_key(ec.SECP256R1()), paramiko.ECDSAKey),
        "rsa": (lambda: rsa.generate_private_key(65537, 3072), paramiko.RSAKey),
    }
    keys = []
    for name, (make, kind) in makers.items():
        file = path / f"ssh_host_{name}_key"
        if not file.exists():
            data = make().private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.OpenSSH,
                serialization.NoEncryption(),
            )
            handle = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "wb") as out:
                out.write(data)
        keys.append(kind(filename=str(file)))
    return keys


class HoneyPacketizer(Packetizer):
    """Refuses a packet larger than any honest one before reading it: the library trusts the length."""

    def read_all(self, n, check_rekey=False):
        if n > MAX_PACKET:
            raise paramiko.SSHException("packet too large")
        return super().read_all(n, check_rekey)

    used = 0.0
    on_work = staticmethod(lambda seconds: 0.0)  # told the processor time, returns how long to wait

    def read_message(self):
        """Every message costs time here, even before a login: key exchanges, requests, keepalives.

        A visitor over their share is read more slowly. What the messages cost is measured, not counted.
        """
        now = time.thread_time()
        if now - self.used > MESSAGE_WORK:
            wait = self.on_work(now - self.used) if self.used else 0.0
            self.used = now
            if wait > 0.5:
                time.sleep(min(wait, 2.0))
        return super().read_message()


def bounded(feed):
    """The library never checks that a client respects the window: unread data could fill the memory."""

    def check(channel, message):
        unread = len(channel.in_buffer) + len(channel.in_stderr_buffer)
        if unread > WINDOW + MAX_PACKET:
            raise paramiko.SSHException("window exceeded")
        feed(channel, message)

    return check


class HoneyTransport(paramiko.Transport):
    """Keeps the client's algorithm lists to compute its HASSH fingerprint."""

    hassh = ""
    _channel_handler_table = {  # noqa: RUF012 - as in the parent class
        **paramiko.Transport._channel_handler_table,
        MSG_CHANNEL_DATA: bounded(paramiko.Channel._feed),
        MSG_CHANNEL_EXTENDED_DATA: bounded(paramiko.Channel._feed_extended),
    }

    def _really_parse_kex_init(self, m, ignore_first_byte=False):
        parsed = super()._really_parse_kex_init(m, ignore_first_byte)
        if not self.hassh:
            names = ("kex_algo_list", "client_encrypt_algo_list", "client_mac_algo_list", "client_compress_algo_list")  # fmt: skip
            text = ";".join(",".join(parsed[n]) for n in names)
            self.hassh = hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()
        return parsed


@dataclass
class HostState:
    """What a visitor finds again when coming back: files and history."""

    vfs: Vfs
    history: list[str] = field(default_factory=list)
    transcript: list[tuple[str, str]] = field(default_factory=list)
    used: float = field(default_factory=time.time)


class Gatekeeper(paramiko.ServerInterface):
    """Paramiko callbacks for one connection."""

    def __init__(self, server: HoneypotServer, sid: str, ip: str):
        self.server, self.sid, self.ip = server, sid, ip
        self.username = ""
        self.tries = 0
        self.ptys: set[int] = set()
        self.channels = 0
        self.used: set[int] = set()
        self.tunnels = self.subsystems = 0
        self.jobs: list[tuple[paramiko.Channel, str | None, str]] = []
        self.tally = Tally()
        self.wake = threading.Event()
        self.close: threading.Event = threading.Event()

    def get_allowed_auths(self, username):
        return "publickey,password"

    def check_auth_none(self, username):
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self.tries += 1
        valid = USERNAME.fullmatch(username or "") is not None
        gate = self.server.gate
        accepted = valid and gate.attempt(ip_unit(self.ip), username, password)
        self.server.store.add_auth(self.sid, "password", username, password, None, accepted)
        if self.server.world:
            self.server.world.on_auth(
                self.server.store, self.sid, None, username, password, accepted
            )
        if accepted:
            self.username = username
            return paramiko.AUTH_SUCCESSFUL
        self._failed()
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.tries += 1
        self.server.store.add_auth(self.sid, "publickey", username, None, key.fingerprint, False)
        self._failed()
        return paramiko.AUTH_FAILED

    def _failed(self):
        time.sleep(self.server.auth_delay)
        if self.tries >= MAX_AUTH_TRIES:
            self.close.set()

    def check_channel_request(self, kind, chanid):
        if kind != "session":
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        self.channels += 1
        if self.channels > MAX_CHANNELS:
            return paramiko.OPEN_FAILED_RESOURCE_SHORTAGE
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, channel, term, width, height, pw, ph, modes):
        self.ptys.add(channel.get_id())
        return True

    def check_channel_window_change_request(self, channel, width, height, pw, ph):
        return True

    def check_channel_env_request(self, channel, name, value):
        return False

    def _job(self, channel, command, mode):
        # One program per channel, as in the protocol (RFC 4254, section 6.5).
        if channel.get_id() in self.used:
            return False
        self.used.add(channel.get_id())
        self.jobs.append((channel, command, mode))
        self.wake.set()
        return True

    def check_channel_shell_request(self, channel):
        return self._job(channel, None, "shell")

    def check_channel_exec_request(self, channel, command):
        text = command[:MAX_COMMAND].decode("utf-8", "surrogateescape")
        copying = self.server.settings.capture_files and SCP.match(text)
        if not copying:
            text = command[:MAX_COMMAND].decode("utf-8", "replace")
        return len(command) <= MAX_COMMAND and self._job(channel, text, "scp" if copying else "exec")  # fmt: skip

    def check_channel_subsystem_request(self, channel, name):
        if name == "sftp" and self.server.settings.capture_files:
            return self._job(channel, SFTP, "sftp")
        self.subsystems += 1
        if self.subsystems <= MAX_SUBSYSTEMS:
            self.server.store.add_event(self.sid, "subsystem", str(name)[:100])
        else:
            self.close.set()
        return False

    # A honeypot must never relay: destinations are recorded, connections refused.
    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        self._tunnel(f"{destination[0]}:{destination[1]}")
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_port_forward_request(self, address, port):
        self._tunnel(f"listen {address}:{port}")
        return False

    def _tunnel(self, destination: str) -> None:
        self.tunnels += 1
        if self.tunnels <= MAX_TUNNELS:
            self.server.store.add_event(self.sid, "tunnel", destination[:300])
        else:
            self.close.set()  # a flood: nothing more to learn, and each row costs disk space


class HoneypotServer:
    auth_delay = 0.6

    def __init__(self, settings: Settings, store: Store | None = None, engine: Engine | None = None, sandbox: Sandbox | None = None):  # fmt: skip
        self.settings = settings
        self.store = store or Store(settings)
        self.persona = (
            engine.persona if engine else Persona(settings, world_from_settings(settings))
        )
        self.sandbox = sandbox or (engine.sandbox if engine else None)
        self.engine = engine or Engine(settings, self.persona, self.store, sandbox=self.sandbox)
        self.host_keys = load_host_keys(settings.hostkey_dir)
        self.gate = AuthGate(settings.access_after_attempts, settings.attempt_reset_window)
        self.world = self.persona.world
        for lure in self.world.lures.values() if self.world else ():
            if self.persona.hostname in lure.works_on:
                self.gate.grant(lure.username, lure.password)
        # Kept when the captures are turned off, as long as it holds something: files still expire.
        there = settings.capture_files or in_use(settings.quarantine_dir)
        self.quarantine = Quarantine(settings, self.store) if there else None
        self.wings = Wings(settings, self.store, self.persona) if settings.director and self.world else None  # fmt: skip
        self.rate = RateLimiter(settings.rate_max_commands, settings.rate_window)
        self.bans = BanList()
        self.share = CpuShare()
        self.lines = ConnectionSlots(1 << 30, settings.shell_workers_per_ip)
        self.workers = Workers(settings, self.persona)
        self.slots = ConnectionSlots(settings.max_connections, settings.max_connections_per_ip)
        self.geo = GeoLookup(settings.geoip_db)
        self.states: Table = Table()
        self.states_lock = threading.Lock()
        self.stopping = threading.Event()
        self.socket: socket.socket | None = None
        self.port = settings.port

    # --- listening
    def bind(self) -> int:
        family = socket.AF_INET6 if ":" in self.settings.host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        if os.name == "posix":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.settings.host, self.settings.port))
        sock.listen(100)
        sock.settimeout(0.5)
        self.workers.start()  # nobody is served without confinement
        self.store.close_left()
        self.socket, self.port = sock, sock.getsockname()[1]
        return self.port

    def serve_forever(self) -> None:
        if self.socket is None:
            self.bind()
        threading.Thread(target=self._housekeeping, daemon=True).start()
        while not self.stopping.is_set():
            try:
                client, address = self.socket.accept()
            except TimeoutError:
                continue
            except OSError:
                if self.stopping.is_set():
                    break
                time.sleep(0.1)  # out of descriptors, or a connection reset before accept
                continue
            unit = ip_unit(address[0])
            if self.bans.banned(unit) or not self.slots.enter(unit):
                client.close()
                continue
            thread = threading.Thread(target=self._guarded, args=(client, address, unit), daemon=True)  # fmt: skip
            try:
                thread.start()
            except RuntimeError:  # no thread left: refuse this visitor, keep listening
                self.slots.leave(unit)
                client.close()
        self.socket.close()
        self.workers.close()

    def stop(self) -> None:
        self.stopping.set()

    def _housekeeping(self) -> None:
        while not self.stopping.is_set():
            try:
                self.store.purge()
            except Exception as exc:  # the listener must survive
                print(f"[purge] {type(exc).__name__}: {exc}")
            for _ in range(60):
                if self.stopping.wait(60):
                    return
                try:
                    self.store.enforce_size()
                    if self.quarantine:
                        self.quarantine.sweep()  # what was erased here or from the dashboard
                except Exception as exc:
                    print(f"[purge] {type(exc).__name__}: {exc}")

    def _guarded(self, client: socket.socket, address, unit: str) -> None:
        try:
            self.handle(client, address)
        except Exception as exc:  # one visitor cannot take the server down
            if self.settings.debug:
                print(f"[session] {type(exc).__name__}: {exc}")
        finally:
            client.close()
            self.slots.leave(unit)

    # --- one connection
    def handle(self, client: socket.socket, address) -> None:
        ip, port = address[0], address[1]
        sid, started = secrets.token_hex(8), time.time()
        self.store.open_session(sid, ip, port, self.geo.find(ip), started=started)
        client.settimeout(LOGIN_GRACE)
        transport = HoneyTransport(client, default_window_size=WINDOW, packetizer_class=HoneyPacketizer)  # fmt: skip
        transport.packetizer.on_work = lambda seconds: self.share.spend(ip_unit(ip), seconds)
        transport.local_version = self.settings.ssh_version
        options = transport.get_security_options()
        options.kex, options.ciphers, options.digests = KEX, CIPHERS, MACS
        for key in self.host_keys:
            transport.add_server_key(key)
        keeper, reason, lease = Gatekeeper(self, sid, ip), "closed", None
        threads: list[threading.Thread] = []
        try:
            try:
                transport.start_server(server=keeper)
            except (paramiko.SSHException, EOFError, OSError):
                reason = "handshake failed"
                return
            finally:
                version = transport.remote_version or ""
                self.store.update_session(sid, client=version, hassh=transport.hassh)
            state = arm = None
            asked = 0.0
            while transport.is_active() and not self.stopping.is_set():
                keeper.wake.wait(0.2)
                keeper.wake.clear()
                age = time.time() - started
                if keeper.close.is_set():
                    reason = "too many attempts"
                    break
                if not transport.is_authenticated():
                    if age > LOGIN_GRACE:
                        reason = "login timeout"
                        break
                    continue
                if state is None:
                    state = self.state_for(ip, keeper.username)
                    arm = self.engine.assign(ip)
                    self.store.update_session(sid, username=keeper.username, arm=arm)
                    if self.wings:
                        self.store.update_session(sid, unit=self.wings.unit(ip))
                    if state.vfs.private:
                        self.store.mark_private(sid)
                    lease = self.sandbox.acquire(sid) if self.sandbox else None
                while keeper.jobs:
                    channel, command, mode = keeper.jobs.pop(0)
                    pty = channel.get_id() in keeper.ptys
                    self.store.update_session(sid, mode=mode)
                    visitor = Visitor(sid, ip, sandbox=lease, arm=arm)
                    args = (
                        channel,
                        command,
                        pty,
                        state,
                        keeper.username,
                        visitor,
                        address,
                        started,
                        mode,
                        keeper.tally,
                    )
                    thread = threading.Thread(target=self.run_channel, args=args, daemon=True)
                    thread.start()
                    threads.append(thread)
                if self.wings and lease and lease.ready and time.time() - asked > 1:
                    asked = time.time()
                    self.backstage("serve_proposals", sid, Visitor(sid, ip, sandbox=lease), self.sandbox)  # fmt: skip
                if age > self.settings.session_timeout + 5:
                    reason = "session timeout"
                    break
                if self.bans.banned(ip_unit(ip)):
                    reason = "rate limit"
                    break
        finally:
            transport.close()
            for thread in threads:
                thread.join(2)
            if self.sandbox:
                self.sandbox.release(lease)
            self.store.update_session(sid, ended=time.time(), end_reason=reason)

    def state_for(self, ip: str, username: str) -> HostState:
        unit, now = ip_unit(ip), time.time()
        with self.states_lock:
            state = self.states.get(unit)
            if state is None or now - state.used > self.settings.state_ttl:
                self.states.pop(unit, None)
                state = HostState(self.persona.new_vfs(username))
            else:
                self.persona.ensure_user(state.vfs, username)
            state.used = now
            state.vfs.seen.on = self.wings is not None
            self.states.pop(unit, None)
            self.states[unit] = state
            kept = sum(s.vfs.used for s in self.states.values())
            while len(self.states) > 500 or kept > MAX_STATES and len(self.states) > 1:
                kept -= self.states.popitem(last=False)[1].vfs.used
        return state

    # --- one shell or command
    def run_channel(self, channel, command, pty, state: HostState, username, visitor, address, started, mode, tally):  # fmt: skip
        time.sleep(0.02)  # let the "request accepted" message leave first
        recorder = Recorder(self.store, visitor.sid, started)
        deadline = started + self.settings.session_timeout
        term = Terminal(channel, recorder, pty, self.settings.idle_timeout, deadline)
        visitor.cancelled = term.poll
        term.on_upload = lambda sha256, size: self.store.add_event(
            visitor.sid, "upload", sha256, f"{size} bytes"
        )
        if self.settings.anonymize_ip:
            term.mask = (address[0].removeprefix("::ffff:"), self.store.ip(address[0]))
        term.on_work = lambda seconds: self.pace(visitor, term, seconds)
        intake = Intake(self.quarantine, visitor.sid, ip_unit(address[0]), tally) if self.settings.capture_files else None  # fmt: skip
        count = [0]

        def emit(kind: str, data: dict) -> None:
            count[0] += 1
            if count[0] <= MAX_EVENTS:
                data = described(kind, data, state.vfs.private, shell.current)
                self.on_event(visitor.sid, kind, data)
                if kind == "taken":
                    self.on_taken(visitor.sid, state.vfs, data)

        shell = Shell(
            self.persona,
            state.vfs,
            username,
            login=command is None,
            interactive=command is None and pty,
            external=lambda sh, request: self.engine.answer(sh, request, visitor),
            emit=emit,
            defect=self.defect,
            sleep=term.sleep,
            check_cancel=term.poll,
            ask=lambda prompt: term.read_line(prompt, echo=False),
            readline=term.read_line,
            pace=lambda seconds, wait: self.pace(visitor, term, seconds, wait),
            client=address[0].removeprefix("::ffff:"),
            client_port=address[1],
            started=started,
            history=state.history,
            transcript=state.transcript,
            raw=Gate(term, intake) if intake else None,
            private=lambda: self.store.mark_private(visitor.sid),
        )
        status = 0
        try:
            if command is not None:
                status = self.run_command(shell, term, visitor, command, mode)
            else:
                status = self.interact(shell, term, visitor, pty)
        except ExitShell as exc:
            status = exc.status
        except IdleTimeout:
            try:
                if not term.raw:
                    term.write("\x07timed out waiting for input: auto-logout\n")
            except Disconnected:
                pass
        except (Disconnected, Interrupted):
            status = 130
        except Exception as exc:
            self.defect("channel", exc)
            status = 1
        finally:
            if intake:
                try:
                    intake.close()
                except Exception as exc:
                    self.defect("intake", exc)
            try:
                recorder.flush()
            except Exception as exc:
                self.defect("recorder", exc)
            try:
                channel.send_exit_status(status & 0xFF)
                channel.shutdown_write()
                channel.close()
            except (OSError, EOFError, paramiko.SSHException):
                pass

    def interact(self, shell: Shell, term: Terminal, visitor: Visitor, pty: bool) -> int:
        if pty:
            term.write(self.persona.motd())
        text, count = "", 0
        while count < MAX_COMMANDS:
            prompt = ("> " if text else shell.prompt()) if pty else ""
            try:
                line = term.read_line(prompt, history=shell.history, complete=lambda s: self.workers.complete(ip_unit(visitor.ip), shell, s))  # fmt: skip
            except Interrupted:
                text, shell.status = "", 130
                continue
            if line is None:
                if text:
                    self.syntax_error(shell, term, "unexpected end of file")
                    text = ""
                    continue
                if pty:
                    term.write("exit\n" if shell.stack else "logout\n")
                shell.pop(shell.status)  # raises ExitShell when it was the last one
                continue
            text = text + "\n" + line if text else line
            if not text.strip():
                text = ""
                continue
            count += 1
            try:
                self.run_command(shell, term, visitor, text, "shell")
                text = ""
            except Incomplete:
                if len(text) > 60000:
                    text = ""
            except Interrupted:
                text, shell.status = "", 130
        return shell.status

    def pace(self, visitor: Visitor, term: Terminal, seconds: float, wait: bool = True) -> None:
        """A visitor who asks for too much work waits: the others share the same processor."""
        unit = ip_unit(visitor.ip)
        left = self.share.spend(unit, seconds)
        while wait and left > 0.5:
            term.sleep(min(left, 5.0))
            left = self.share.spend(unit, 0)

    def backstage(self, action: str, *args) -> None:
        """The visitor is served whatever happens to the director."""
        try:
            getattr(self.wings, action)(*args)
        except Exception as exc:
            self.defect(f"director {action}", exc)

    def defect(self, where: str, exc: Exception) -> None:
        """A bug of ours. The visitor sees an ordinary error; the operator needs to know."""
        print(f"[defect] {where}: {type(exc).__name__}: {str(exc)[:200]!r}", flush=True)

    @staticmethod
    def syntax_error(shell: Shell, term: Terminal, message: str) -> None:
        term.err.write(f"{shell.prefix}: syntax error: {message}\n")

    def run_command(self, shell: Shell, term: Terminal, visitor: Visitor, text: str, mode: str) -> int:  # fmt: skip
        """Run one line, then log it whatever happened."""
        # A transfer is told by its files, not by the name of the program that sshd starts.
        visitor.source, start, logged = "local", time.time(), mode not in ("sftp", "scp")
        term.take_captured()
        shell.current = text
        if not self.rate.allow(ip_unit(visitor.ip)):
            self.bans.ban(ip_unit(visitor.ip), self.settings.ban_duration)
            raise Disconnected  # as a dropped connection: a message would give the game away
        if self.wings:
            self.backstage("refresh", shell.vfs, visitor.ip)
        status, unit = 130, ip_unit(visitor.ip)
        while True:
            self.pace(visitor, term, 0)  # a debt from before, on this connection or another
            if self.lines.enter(unit):
                if self.share.spend(unit, 0) <= 0.5:
                    break
                self.lines.leave(unit)  # spent by the lines that ran in the meantime
            term.sleep(0.1)
        io = IO(term.read_all, term, term.err, piped=not term.pty, tty_in=term.pty)
        try:
            status = self.workers.run(unit, shell, text, io)
            return status
        except Incomplete as exc:
            if mode == "shell":
                logged = False
                raise
            term.err.write(f"bash: -c: line 1: {exc.message}\n")
            status = 2
            return status
        except ExitShell as exc:
            status = exc.status
            raise
        finally:
            self.lines.leave(unit)
            if logged:
                took, output = (time.time() - start) * 1000, term.take_captured()
                if mode == "shell":
                    remember(shell.history, text)
                if visitor.source == "local":
                    shell.transcript.append((text[:500], ""))  # a model needs no file that was read
                    del shell.transcript[:-20]
                if not visitor.spoke and judge(text[:4000])[0] == ORDER:
                    visitor.spoke = True  # counted, even when nothing of it could reach a model
                    self.store.mark_spoke(visitor.sid)
                if self.world:
                    self.world.on_text(self.store, visitor.sid, None, text, output)
                if shell.vfs.stage:
                    shell.vfs.stage.track(self.store, visitor.sid, text, output)
                if self.wings and not shell.vfs.private:
                    self.backstage("report", visitor.sid, shell.vfs, visitor.ip)
                self.store.add_command(visitor.sid, mode, text, status, visitor.source, took, output)  # fmt: skip
                term.recorder.flush()

    def on_taken(self, sid: str, vfs: Vfs, data: dict) -> None:
        """A file that the visitor took away. What it held was shown, as with `cat`."""
        size = data["size"]
        self.store.add_file(sid, "out", data["via"], data["path"], int(size) if size.isascii() and size.isdigit() else None, None, "taken")  # fmt: skip
        node = vfs.peek(data["path"])
        if node is None or node.binary or node.sent:
            return
        if self.world:
            self.world.on_text(self.store, sid, None, f"{data['via']} {data['path']}", node.content)
        if vfs.stage:
            vfs.stage.track(self.store, sid, f"{data['via']} {data['path']}", node.content)

    def on_event(self, sid: str, kind: str, data: dict) -> None:
        if kind == "url":
            self.store.add_event(sid, "url", data["url"], data["tool"])
        elif kind == "credential":
            password = self.store.password(data["password"])
            self.store.add_event(sid, "credential", f"{data['username']}:{password or '(not stored)'}", data["via"])  # fmt: skip
        elif kind == "execute":
            self.store.add_event(sid, "execute", data["path"], data["origin"])
        elif kind == "persistence":
            self.store.add_event(sid, data["kind"], data["content"])


TOLD = ("url", "path", "username", "password", "content")  # what a visitor writes in an event


def described(kind: str, data: dict, private: bool, typed: str) -> dict:
    """An event without the content of a file that was sent: a fingerprint stands for it.

    `quoted`: said by the process of the visitor, of a line that read such a file. After that line, a
    schedule or a password may still come from it, through a variable or another file, and so may an
    address or an account, unless the line that was `typed` says it.
    """
    hide = set(TOLD) if data.get("quoted") else {"content", "password"} if private else set()
    if private and not data.get("quoted"):
        if kind == "persistence" and data.get("kind") == "account" and data["content"] in typed:
            hide = set()
        elif kind == "credential" and data["username"] not in typed:
            hide.add("username")
        elif kind == "url" and data["url"].partition("://")[2].rstrip("/") not in typed:
            hide.add("url")
    out = {}
    for key, value in data.items():
        if key in hide and value:
            digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
            value = f"SHA-256 {digest}, {len(value)} characters: not kept, may quote a file that was sent"  # fmt: skip
        out[key] = value
    return out


def remember(history: list[str], line: str) -> None:
    """What `history` shows. Kept for an hour for every address, hence bounded in size too."""
    history.append(line[:2000])
    del history[:-1000]
    size = sum(map(len, history))
    while size > MAX_HISTORY:
        size -= len(history.pop(0))


def needless(settings: Settings) -> list[str]:
    """Secrets of other processes. Told, not refused: one .env for everything is fine for a trial."""
    unused = ["alerts_discord", "alerts_telegram", "enroll", "sensor_secret", "director_secret", "director_box_token", "dash_password_hash"]  # fmt: skip
    if not settings.sandbox_enabled:
        unused.append("proxmox_token_secret")
    names = {f.name: f.metadata["env"] for f in fields(settings) if "env" in f.metadata}
    return [names[x] for x in unused if getattr(settings, x)]


def serve(settings: Settings) -> None:
    notes = harden(settings.allow_root)
    if settings.models_url:
        known = sorted(k for k in settings.secrets if k.endswith("_API_KEY"))
        if known:
            raise ConfigError(f"HONEY_MODELS_URL is set, so this process must not know {', '.join(known)}: remove it here, only `models` needs the keys of the providers")  # fmt: skip
        if len(settings.models_secret) < 24:
            raise ConfigError("HONEY_MODELS_SECRET: 24 characters or more, the same for the server and the broker")  # fmt: skip
    if settings.director and not settings.world_seed:
        raise ConfigError("HONEY_DIRECTOR needs HONEY_WORLD_SEED: the decor belongs to the fictional company")  # fmt: skip
    store = Store(settings)
    sandbox = Sandbox.start(settings, store)  # raises when isolation is not proven
    persona = Persona(settings, world_from_settings(settings))
    engine = Engine(settings, persona, store, sandbox=sandbox)
    server = HoneypotServer(settings, store, engine, sandbox)
    port = server.bind()
    sys.setswitchinterval(0.001)  # a busy visitor gives way to the others five times sooner
    print(f"SSH honeypot on {settings.host}:{port} as {persona.hostname}")
    if sys.platform != "linux" and settings.host not in LOOPBACK:
        print(
            "  WARNING: reachable from other machines, on a system where visitors are poorly confined"
        )
    for note in notes:
        print(f"  note: {note}")
    print(f"  confinement of visitors: {', '.join(server.workers.limits)}")
    for note in engine.notes:
        print(f"  model {note}")
    names = ", ".join(m.name for m in engine.models)
    if settings.models_url:
        print(f"  models behind {settings.models_url}: no key here")
        spare = needless(settings)
        if spare:
            print(f"  WARNING: this process has no use for {', '.join(spare)}: remove them here, or whoever takes it over has them")  # fmt: skip
        for why in engine.disagreements():  # it may start after us: say it, and go on
            print(f"  WARNING: model broker: {why}")
    print(f"  models: {names or 'none (local emulation and fallback errors only)'}")
    print(f"  shell: {settings.shell_workers} processes at most, {settings.shell_workers_per_ip} per address, {settings.shell_worker_mb} MB each")  # fmt: skip
    print(f"  files sent by visitors: {f'kept in {settings.quarantine_dir}' if settings.capture_files else 'refused'}")  # fmt: skip
    if server.quarantine and server.quarantine.unknown:
        print(f"  {server.quarantine.unknown} sealed files unknown to this database: left there, until they are {settings.retention_days} days old")  # fmt: skip
    print(f"  sandbox: {sandbox.backend.name if sandbox else 'off'}")
    print(f"  retention: {settings.retention_days} days, database {store.path}")
    for name in ("SIGINT", "SIGTERM"):
        signal.signal(getattr(signal, name), lambda *_: server.stop())
    server.serve_forever()
    engine.close()
    store.close()
    print("Stopped.")
