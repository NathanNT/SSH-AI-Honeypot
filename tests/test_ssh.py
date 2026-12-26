"""A real SSH client against a real server on 127.0.0.1."""

import hashlib
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path

import paramiko
import pytest

from ssh_ai_honeypot.server import HoneypotServer


@pytest.fixture
def start(settings):
    servers = []

    def run(**changes):
        server = HoneypotServer(replace(settings, **changes))
        server.auth_delay = 0
        server.bind()
        assert server.socket.getsockname()[0] == "127.0.0.1"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server

    yield run
    for server in servers:
        server.stop()
        limit = time.time() + 5
        while server.slots.count and time.time() < limit:
            time.sleep(0.05)
        server.engine.close()
        server.store.close()


def connect(server, password="hunter2", user="root"):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect("127.0.0.1", server.port, user, password, look_for_keys=False, allow_agent=False, timeout=10)  # fmt: skip
    except Exception:
        client.close()
        raise
    return client


def login(server, **kwargs):
    server.gate.required = 1
    return connect(server, **kwargs)


def run(client, command, stdin=b""):
    channel = client.get_transport().open_session()
    channel.exec_command(command)
    channel.sendall(stdin) if stdin else None
    channel.shutdown_write()
    out = b"".join(iter(lambda: channel.recv(4096), b""))
    err = b"".join(iter(lambda: channel.recv_stderr(4096), b""))
    return channel.recv_exit_status(), out, err


class Terminal:
    def __init__(self, client):
        self.channel = client.invoke_shell()
        self.channel.settimeout(5)
        self.text = ""
        self.until("$ ", "# ")

    def until(self, *ends):
        start = len(self.text)
        while not any(self.text[start:].endswith(e) for e in ends):
            data = self.channel.recv(4096)
            if not data:
                break
            self.text += data.decode()
        return self.text[start:]

    def __call__(self, keys, *ends):
        self.channel.sendall(keys)
        return self.until(*(ends or ("$ ", "# ")))


def wait_rows(server, sql, count=1):
    limit = time.time() + 5
    while time.time() < limit:
        rows = server.store.rows(sql)
        if len(rows) >= count:
            return rows
        time.sleep(0.05)
    raise AssertionError(f"{sql}: {rows}")


def test_banner_keys_and_attempts(start):
    server = start()
    with socket.create_connection(("127.0.0.1", server.port), 5) as raw:
        assert raw.recv(200).startswith(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7\r\n")
    for _ in range(2):
        with pytest.raises(paramiko.AuthenticationException):
            connect(server)
    client = connect(server)  # third try, as configured by default
    kinds = {k.get_name() for k in server.host_keys}
    assert kinds == {"ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"}
    client.close()
    connect(server).close()  # the accepted password keeps working
    rows = server.store.rows("SELECT username,password,accepted FROM auth ORDER BY id")
    assert [r["accepted"] for r in rows] == [0, 0, 1, 1] and rows[0]["password"] == "hunter2"
    session = wait_rows(server, "SELECT * FROM sessions WHERE hassh!='' AND ended IS NOT NULL", 3)[
        0
    ]
    assert len(session["hassh"]) == 32 and session["client"].startswith("SSH-2.0-paramiko")


def test_host_keys_are_stable(start, settings):
    first = {k.fingerprint for k in start().host_keys}
    assert {
        k.fingerprint
        for k in start(
            db_path=settings.db_path + "2", quarantine_dir=settings.quarantine_dir + "2"
        ).host_keys
    } == first


def test_odd_usernames_and_public_keys_are_refused(start):
    server = start()
    server.gate.required = 1
    for user in ("root;id", "../x", "A" * 200, "<script>"):
        with pytest.raises(paramiko.SSHException):
            connect(server, user=user)
    key = paramiko.ECDSAKey.generate()
    transport = paramiko.Transport(("127.0.0.1", server.port))
    transport.connect()
    with pytest.raises(paramiko.AuthenticationException):
        transport.auth_publickey("root", key)
    transport.close()
    assert wait_rows(server, "SELECT fingerprint FROM auth WHERE method='publickey'")[0]["fingerprint"] == key.fingerprint  # fmt: skip


def test_exec_mode(start):
    server = start()
    client = login(server)
    assert run(client, "echo out; echo err >&2; exit 3") == (3, b"out\n", b"err\n")
    assert run(client, "nope") == (127, b"", b"bash: line 1: nope: command not found\n")
    assert run(client, "echo 'open")[0] == 2
    assert run(client, "cat > /tmp/p; wc -c < /tmp/p", b"12345\n") == (0, b"6\n", b"")
    dropped = server.store.one("SELECT value,detail FROM events WHERE kind='upload'")
    assert dropped == {"value": hashlib.sha256(b"12345\n").hexdigest(), "detail": "6 bytes"}
    assert run(client, "bash -s", b"cd /etc\npwd\n") == (0, b"/etc\n", b"")
    assert run(client, "lsof -c x")[0] == 139  # no model configured: plausible error
    client.close()
    again = login(server)  # the same visitor finds the files back
    assert run(again, "cat /tmp/p") == (0, b"12345\n", b"")
    again.close()
    rows = server.store.rows("SELECT line,status,source,mode FROM commands ORDER BY id")
    assert rows[0] == {"line": "echo out; echo err >&2; exit 3", "status": 3, "source": "local", "mode": "exec"}  # fmt: skip


def test_interactive_session(start):
    server = start()
    client = login(server, user="guest")
    t = Terminal(client)
    assert "Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY" in t.text
    assert t.text.endswith("guest@web01:~$ ")
    assert t("whoami\r") == "whoami\r\nguest\r\nguest@web01:~$ "
    assert t("cd /etc/ngi\t\r").endswith("guest@web01:/etc/nginx$ ")
    assert "\r\nabc\r\n" in t("echo ac\x1b[D\x62\r")  # cursor left, then insert
    assert "\r\nabc\r\n" in t("\x1b[A\r")  # history
    assert "\r\nx y\r\n" in t("echo zz\x15echo x y\r")  # Ctrl-U
    assert "^C" in t("partial\x03")
    assert t("for i in 1 2\r", "> ").endswith("> ")
    assert "\r\n1\r\n2\r\n" in t("do echo $i; done\r")
    t("cat > /tmp/n\r", "\n")
    t.channel.sendall("typed\r\x04")
    t.until("$ ")
    assert "\r\ntyped\r\n" in t("cat /tmp/n\r")
    assert t("sudo -i\r").endswith("root@web01:~# ")
    assert "logout" not in t("exit\r")
    t.channel.sendall("exit\r")
    assert t.channel.recv_exit_status() == 0
    client.close()
    text = "".join(f["data"] for f in server.store.rows("SELECT data FROM frames ORDER BY id"))
    assert "guest@web01:~$ " in text and "typed" in text


def test_ctrl_c_interrupts_a_running_command(start):
    server = start(max_sleep=20)
    client = login(server)
    t = Terminal(client)
    t("sleep 15\r", "\n")
    began = time.time()
    assert "^C" in t("\x03")
    assert time.time() - began < 2
    client.close()


def test_password_prompts_are_not_echoed_but_recorded(start):
    server = start()
    t = Terminal(login(server))
    assert t("passwd\r", "New password: ")
    assert "S3cret" not in t("S3cret\r", "Retype new password: ")
    t("S3cret\r")
    assert "S3cret" not in t.text
    assert (
        server.store.one("SELECT value FROM events WHERE kind='credential'")["value"]
        == "root:S3cret"
    )
    t.channel.close()


def test_commands_piped_without_a_terminal(start):
    server = start()
    client = login(server)
    channel = client.get_transport().open_session()
    channel.invoke_shell()
    channel.sendall(b"echo one\ncd /etc\npwd\n")
    channel.shutdown_write()
    out = b"".join(iter(lambda: channel.recv(4096), b""))
    assert out == b"one\n/etc\n"
    client.close()


def test_no_relay_and_no_sftp_when_captures_are_off(start):
    server = start(capture_files=False)
    client = login(server)
    transport = client.get_transport()
    with pytest.raises(paramiko.ChannelException):
        transport.open_channel("direct-tcpip", ("192.0.2.1", 25), ("127.0.0.1", 1))
    with pytest.raises(paramiko.SSHException):
        transport.request_port_forward("", 8080)
    with pytest.raises(paramiko.SSHException):
        client.open_sftp()
    status, _, err = run(client, "scp -t /tmp")
    assert status == 1 and b"Permission denied" in err
    assert not Path(server.settings.quarantine_dir).exists()
    client.close()
    kinds = {(r["kind"], r["value"]) for r in server.store.rows("SELECT kind,value FROM events")}
    assert ("tunnel", "192.0.2.1:25") in kinds and ("subsystem", "sftp") in kinds


def test_limits(start):
    server = start(max_connections_per_ip=2, rate_max_commands=3, ban_duration=60)
    client = login(server)
    for _ in range(3):
        assert run(client, "true")[0] == 0
    try:
        status = run(client, "true")[0]
        assert status != 0
    except (paramiko.SSHException, OSError, EOFError):
        pass
    client.close()
    with pytest.raises((paramiko.SSHException, OSError, EOFError)):
        connect(server)  # banned: the connection is dropped without a word


def test_connection_cap(start):
    server = start(max_connections_per_ip=1)
    client = login(server)
    with pytest.raises((paramiko.SSHException, OSError, EOFError)):
        connect(server)
    client.close()


def test_garbage_does_not_stop_the_server(start):
    server = start()
    for data in (b"", b"GET / HTTP/1.1\r\n\r\n", b"SSH-2.0-x\r\n" + b"\xff" * 500, b"\x00" * 3000):
        with socket.create_connection(("127.0.0.1", server.port), 5) as raw:
            raw.sendall(data)
    client = login(server)
    assert run(client, "echo ok")[1] == b"ok\n"
    client.close()


def test_idle_timeout(start):
    server = start(idle_timeout=1)
    t = Terminal(login(server))
    assert "auto-logout" in t.until("auto-logout\r\n")
    t.channel.close()


@pytest.mark.skipif(not shutil.which("ssh"), reason="OpenSSH client not installed")
def test_openssh_client(start, tmp_path):
    """The reference client completes the handshake and is refused like on any server."""
    server = start()
    command = ["ssh", "-p", str(server.port), "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={tmp_path / 'known'}",
               "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none", "-F", "none", "root@127.0.0.1", "id"]  # fmt: skip
    done = subprocess.run(
        command, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL
    )
    assert done.returncode == 255 and "Permission denied (publickey,password)" in done.stderr
    assert (
        "OpenSSH" in wait_rows(server, "SELECT client FROM sessions WHERE client!=''")[0]["client"]
    )


def test_a_session_remembers_its_functions(start):
    """What a line defines is there for the next one, which runs in another process or not."""
    client = login(start(), user="guest")
    t = Terminal(client)
    for line in ("hi() { echo \"hello $1\"; }", "ulimit -n 4096", "echo x > q; for i in 1 2; do hi $i; done; ulimit -n"):  # fmt: skip
        shown = t(line + "\r")
    assert "hello 1" in shown and "hello 2" in shown and "4096" in shown
    client.close()
