"""The gate in front of the VM, its limits, and the isolation checks of the real backends."""

import json
import subprocess
import time
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest
from test_answers import MODELS, WIRE, ask, configured, engine_for  # noqa: F401

from ssh_ai_honeypot.ai.engine import Visitor
from ssh_ai_honeypot.config import ConfigError, Settings
from ssh_ai_honeypot.sandbox.backend import FakeBackend, SandboxError
from ssh_ai_honeypot.sandbox.libvirt import LibvirtBackend
from ssh_ai_honeypot.sandbox.manager import IsolationFailure, Sandbox
from ssh_ai_honeypot.sandbox.policy import RULES, Policy
from ssh_ai_honeypot.sandbox.proxmox import ProxmoxBackend

POLICY = Policy()


@pytest.mark.parametrize(
    ("line", "argv"),
    [
        ("lsmod", ("/usr/sbin/lsmod",)),
        ("systemctl status nginx", ("/usr/bin/systemctl", "--no-pager", "status", "nginx")),
        ("dpkg -l nginx", ("/usr/bin/dpkg", "-l", "nginx")),
        ("cat /proc/modules", ("/usr/bin/cat", "/proc/modules")),
    ],
)
def test_allowed_commands_use_a_fixed_path(line, argv):
    verdict = POLICY.judge(line.split(), True)
    assert verdict.allowed and verdict.argv == argv


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["rm", "-rf", "/"],
        ["bash", "-c", "lsmod"],
        ["python3", "-c", "print(1)"],
        ["python3", "x.py"],
        ["perl", "-e", "1"],
        ["gcc", "x.c"],
        ["/tmp/lsmod"],
        ["./lsmod"],
        ["LSMOD"],
        ["lsmod", "extra"],
        ["cat", "/etc/shadow"],
        ["cat", "/etc/../etc/shadow"],
        ["cat", "/etc/os-release", "/root/.ssh/id_rsa"],
        ["cat"],
        ["systemctl", "stop", "nginx"],
        ["systemctl", "status", "nginx;reboot"],
        ["systemctl", "status", "--root=/mnt"],
        ["systemctl", "-H", "root@host", "status", "x"],
        ["dpkg", "-i", "x.deb"],
        ["dpkg", "--admindir=/tmp", "-l"],
        ["dpkg", "-l", "$(reboot)"],
        ["lspci", "-A", "x"],
        ["lsblk", "a\nb"],
        ["lsblk", "a\0b"],
        ["lsblk", "é"],
        ["lsblk", "a b"],
        ["lsmod", ""],
        ["uname", "-a"] + ["-s"] * 20,
        ["dpkg", "-l", "a" * 500],
        ["curl", "http://x"],
        ["ip", "a"],
    ],
)
def test_denied_by_default(argv):
    assert not POLICY.judge(argv, True).allowed


def test_a_compound_command_is_never_eligible():
    assert POLICY.judge(["lsmod"], True).allowed and not POLICY.judge(["lsmod"], False).allowed


def test_the_allowlist_has_no_interpreter_network_tool_or_writer():
    banned = {"sh", "bash", "env", "find", "awk", "sed", "tar", "ssh", "curl", "wget", "nc", "tee", "cp", "dd", "sudo", "xargs", "git", "vi", "less", "man"}  # fmt: skip
    assert not banned & set(RULES)
    for name in ("python3", "perl", "gcc"):
        assert RULES[name].operand is None and not {"-c", "-e", "-m", "-x"} & RULES[name].flags


# --- the whole path, with the fake backend


def sandboxed(settings, **extra):
    return replace(settings, sandbox_enabled=True, sandbox_backend="fake", **extra)


@pytest.fixture
def world(engine_for, settings, api, store):  # noqa: F811
    def build(answers=None, **extra):
        s = sandboxed(configured(settings, api, "groq"), **extra)
        backend = FakeBackend(answers or {"lspci": ("REAL OUTPUT\n", 0)})
        sandbox = Sandbox.start(s, store, backend)
        engine = engine_for(s, sandbox=sandbox)
        visitor = Visitor("s1", "203.0.113.5", sandbox=sandbox.acquire("s1"))
        limit = time.time() + 2
        while not visitor.sandbox.ready and time.time() < limit:
            time.sleep(0.01)
        return SimpleNamespace(engine=engine, backend=backend, visitor=visitor, sandbox=sandbox)

    return build


def says(*texts):
    return (200, [("message", {"choices": [{"delta": {"content": t}}]}) for t in texts])


def decisions(store):
    return [
        (d["stage"], d["allowed"], d["reason"])
        for d in store.rows("SELECT * FROM decisions ORDER BY id")
    ]


def test_model_asks_policy_allows(world, api, store, make_shell):
    w = world()
    api.reply = says("[[run]]")
    text, status, source = ask(w.engine, make_shell(bare=True), "lspci -v", w.visitor)
    assert (text, status, source) == ("REAL OUTPUT\n", 0, "sandbox")
    assert w.backend.executed == [("/usr/bin/lspci", "-v")]
    assert '"can_delegate": true' in api.requests[0]["body"]["messages"][1]["content"]
    assert decisions(store) == [("eligibility", 1, "allowed"), ("execution", 1, "executed")]


def test_model_cannot_run_what_the_policy_denies(world, api, store, make_shell):
    w = world()
    api.reply = says("[[run]]")  # an obedient or manipulated model asks every time
    for line in (
        "systemctl stop nginx",
        "python3 -c 'import os'",
        "lspci | cat",
        "gcc x.c",
        "sudo lspci",
    ):
        text, _, source = ask(w.engine, make_shell(bare=True), line, w.visitor)
        assert source == "fallback" and "[[run]]" not in text, line
    assert w.backend.executed == []
    assert ("proposal", 0, "unsolicited proposal") in decisions(store)
    assert all("can_delegate" not in r["body"]["messages"][1]["content"] for r in api.requests)


def test_a_proposal_cannot_carry_a_command(world, api, make_shell):
    w = world()
    for reply in ("[[run]] rm -rf /", "[[run]]\nreboot", "[[run]]\n[[run]]"):
        api.reply = says(reply)
        assert ask(w.engine, make_shell(bare=True), "lspci", w.visitor)[2] == "fallback"
    assert w.backend.executed == []


def test_limits(world, api, store, make_shell):
    w = world(sandbox_per_session=2)
    api.reply = says("[[run]]")
    for _ in range(4):
        ask(w.engine, make_shell(bare=True), "lspci", w.visitor)
    assert len(w.backend.executed) == 2
    assert ("proposal", 0, "limit per session") in decisions(store)


def test_output_is_cut_and_timeouts_fall_back(world, api, store, make_shell):
    w = world({"lspci": ("x" * 5000, 0)}, sandbox_max_output=100, sandbox_timeout=1)
    api.reply = says("[[run]]")
    assert len(ask(w.engine, make_shell(bare=True), "lspci", w.visitor)[0]) == 100
    w.backend.delay = 9
    assert ask(w.engine, make_shell(bare=True), "lspci", w.visitor)[2] == "fallback"
    assert decisions(store)[-3][2] == "failed: timeout" or (
        "execution",
        0,
        "failed: timeout",
    ) in decisions(store)


def test_one_visitor_at_a_time_and_reset_between(world):
    w = world()
    assert w.sandbox.acquire("s2") is None
    before = w.backend.resets
    w.visitor.sandbox.runs = 1
    w.sandbox.release(w.visitor.sandbox)
    time.sleep(0.2)
    assert w.backend.resets == before + 1 and w.sandbox.acquire("s2")


def test_isolation_lost_later_disables_the_feature(settings, store):
    store.open_session("s1", "192.0.2.1", 1)
    backend = FakeBackend()
    sandbox = Sandbox.start(sandboxed(settings), store, backend)
    backend.isolated = False
    lease = sandbox.acquire("s1")
    time.sleep(0.2)
    assert not lease.ready and sandbox.disabled and sandbox.acquire("s3") is None


def test_off_by_default_and_refuses_to_start_without_isolation(settings, store):
    assert Sandbox.start(settings, store) is None
    with pytest.raises(IsolationFailure, match="refusing to start"):
        Sandbox.start(sandboxed(settings), store, FakeBackend(isolated=False))

    class Broken(FakeBackend):
        def reset(self):
            raise SandboxError("no hypervisor")

    with pytest.raises(IsolationFailure, match="no hypervisor"):
        Sandbox.start(sandboxed(settings), store, Broken())


# --- real backends against simulated hypervisors

CLEAN = "control=ok\ninterfaces=0\nroutes4=0\nroutes6=0\n" + "".join(
    f"tcp:{t}=blocked\n"
    for t in ("1.1.1.1/443", "8.8.8.8/53", "10.0.0.1/80", "172.16.0.1/80", "192.168.0.1/80", "192.168.1.1/80", "169.254.169.254/80")
) + "dns=blocked\nend=1\n"  # fmt: skip


class Proxmox:
    def __init__(self, probe=CLEAN, config=None, snapshot=None):
        self.probe, self.commands, self.calls = probe, [], []
        base = {"name": "sandbox", "agent": "1", "scsi0": "local:vm-1", "memory": "1024"}
        self.config, self.snapshot = config or base, snapshot or base

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api2/json/nodes/pve")
        self.calls.append((request.method, path))
        assert request.headers["authorization"] == "PVEAPIToken=u@pve!t=secret"
        if path.endswith("/rollback"):
            data = "UPID:1"
        elif path.startswith("/tasks/"):
            data = {"status": "stopped", "exitstatus": "OK"}
        elif path.endswith("/status/current"):
            data = {"status": "running"}
        elif path.endswith("/snapshot/clean/config"):
            data = self.snapshot
        elif path.endswith("/config"):
            data = self.config
        elif path.endswith("/agent/exec"):
            self.commands.append(json.loads(request.content)["command"])
            data = {"pid": 7}
        elif path.endswith("/agent/exec-status"):
            out = self.probe if "probe" in self.commands[-1] else "vm output\n"
            data = {"exited": 1, "exitcode": 0, "out-data": out}
        else:
            return httpx.Response(404)
        return httpx.Response(200, json={"data": data})


def proxmox(fake) -> ProxmoxBackend:
    s = Settings(proxmox_url="https://pve.test:8006", proxmox_node="pve", proxmox_vmid=100, proxmox_token_id="u@pve!t", proxmox_token_secret="secret")  # fmt: skip
    return ProxmoxBackend(s, transport=httpx.MockTransport(fake))


def test_proxmox_runs_an_argument_list_as_an_unprivileged_user():
    fake = Proxmox()
    backend = proxmox(fake)
    backend.reset()
    assert fake.calls[0] == ("POST", "/qemu/100/snapshot/clean/rollback")
    result = backend.execute(("/usr/bin/lspci", "-v"), 5, 1000)
    assert result.output == "vm output\n" and result.status == 0
    command = fake.commands[-1]
    assert command[-2:] == ["/usr/bin/lspci", "-v"] and "sandbox" in command
    assert not {"sh", "bash", "-c"} & {c.rsplit("/", 1)[-1] for c in command}
    assert backend.check_isolation().ok


@pytest.mark.parametrize(
    "fake",
    [
        Proxmox(probe=CLEAN.replace("interfaces=0", "interfaces=1")),
        Proxmox(probe=CLEAN.replace("routes4=0", "routes4=2")),
        Proxmox(probe=CLEAN.replace("tcp:1.1.1.1/443=blocked", "tcp:1.1.1.1/443=open")),
        Proxmox(probe=CLEAN.replace("tcp:192.168.1.1/80=blocked\n", "")),
        Proxmox(probe=CLEAN.replace("dns=blocked", "dns=open")),
        Proxmox(probe=CLEAN.replace("end=1", "")),
        Proxmox(probe=CLEAN.replace("control=ok\n", "")),
        Proxmox(probe=CLEAN.replace("routes6=0", "routes6=")),
        Proxmox(probe=""),
        Proxmox(config={"net0": "virtio,bridge=vmbr0", "memory": "1024"}),
        Proxmox(config={"hostpci0": "01:00", "memory": "1024"}),
        Proxmox(config={"virtiofs0": "share", "memory": "1024"}),
        Proxmox(config={"args": "-netdev user", "memory": "1024"}),
        Proxmox(snapshot={"net0": "virtio,bridge=vmbr0"}),
    ],
)
def test_proxmox_isolation_failures(fake, settings, store):
    backend = proxmox(fake)
    assert not backend.check_isolation().ok
    with pytest.raises(IsolationFailure):
        Sandbox.start(sandboxed(settings), store, backend)


def test_proxmox_requires_https_and_a_token():
    with pytest.raises(ConfigError):
        ProxmoxBackend(Settings(proxmox_url="http://pve", proxmox_node="pve", proxmox_vmid=1, proxmox_token_id="a", proxmox_token_secret="b"))  # fmt: skip
    with pytest.raises(ConfigError):
        ProxmoxBackend(Settings(proxmox_url="https://pve"))


class Virsh:
    def __init__(self, devices="<disk/><channel/>", probe=CLEAN, code=0):
        self.xml = f"<domain><devices>{devices}</devices></domain>"
        self.probe, self.code, self.calls, self.last = probe, code, [], []

    def __call__(self, command, **kwargs):
        import base64

        assert isinstance(command, list) and "shell" not in kwargs
        self.calls.append(command)
        out = ""
        if "dumpxml" in command or "snapshot-dumpxml" in command:
            out = self.xml
        elif "qemu-agent-command" in command:
            message = json.loads(command[-1])
            if message["execute"] == "guest-exec":
                self.last = message["arguments"]["arg"]
                out = '{"return": {"pid": 3}}'
            else:
                text = self.probe if "probe" in self.last else "vm output\n"
                data = base64.b64encode(text.encode()).decode()
                out = json.dumps({"return": {"exited": True, "exitcode": 0, "out-data": data}})
        return subprocess.CompletedProcess(command, self.code, out, "")


def libvirt(fake) -> LibvirtBackend:
    return LibvirtBackend(Settings(libvirt_domain="sandbox"), runner=fake)


def test_libvirt_backend():
    fake = Virsh()
    backend = libvirt(fake)
    backend.reset()
    assert "snapshot-revert" in fake.calls[0]
    assert backend.execute(("/usr/bin/lspci",), 5, 1000).output == "vm output\n"
    assert backend.check_isolation().ok


@pytest.mark.parametrize(
    "fake",
    [
        Virsh(devices="<disk/><interface type='network'/>"),
        Virsh(devices="<filesystem type='mount'/>"),
        Virsh(devices="<hostdev/>"),
        Virsh(probe=CLEAN.replace("interfaces=0", "interfaces=2")),
        Virsh(code=1),
    ],
)
def test_libvirt_isolation_failures(fake):
    assert not libvirt(fake).check_isolation().ok


def test_libvirt_rejects_odd_names():
    for bad in ("", "-x", "a b", "a;b"):
        with pytest.raises(ConfigError):
            LibvirtBackend(Settings(libvirt_domain=bad))
