"""`check-prod`: a sound place passes, and each defect, alone, makes it fail."""

import sys

import pytest

from ssh_ai_honeypot import prodcheck
from ssh_ai_honeypot.config import ConfigError, Settings

STATUS = "Name:\tx\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"  # fmt: skip
MOUNTS = """1 0 0:30 / / ro,relatime - overlay overlay rw
2 1 0:31 / /proc rw - proc proc rw
3 1 0:32 / /dev rw - tmpfs tmpfs rw
4 1 0:33 / /tmp rw - tmpfs tmpfs rw
5 1 8:1 /v/data /data rw - ext4 /dev/sda1 rw
6 1 8:1 /v/hosts /etc/hosts rw - ext4 /dev/sda1 rw
"""
HEAD = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
NEAR = "eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
FAR = "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
SIX = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 {} 00000400 00000001 00000000 00000003 {}\n"  # fmt: skip
TRIE = "     |-- 127.0.0.1\n        /32 host LOCAL\n     |-- 172.17.0.2\n        /32 host LOCAL\n     |-- 172.17.255.255\n        /32 link BROADCAST\n"  # fmt: skip
LIMITS = "Limit                     Soft Limit           Hard Limit           Units\nMax open files            {}              1048576              files\n"  # fmt: skip
ENV = {"HONEY_STORE_PASSWORDS": "hash", "HONEY_RETENTION_DAYS": "30", "HONEY_HOSTNAME": "mail3", "HONEY_DOMAIN": "corp.example", "HONEY_FAKE_PRIVATE_IP": "10.9.8.7", "HONEY_DB_PATH": "/data/x.db", "HONEY_HOSTKEY_DIR": "/data/keys", "HONEY_QUARANTINE_DIR": "/data/q", "GPG_KEY": "of the image", "HONEY_AI_MAX_OUTPUT_TOKENS": "700"}  # fmt: skip
GOOD = {"Seccomp": "2", "NoNewPrivs": "1", "Seccomp_filters": "2"}


@pytest.fixture
def place(tmp_path, monkeypatch):
    monkeypatch.setattr(prodcheck.os.path, "abspath", lambda p: str(p))

    def make(env=None, files=None, **changes):
        given = {k: v for k, v in {**ENV, **(env or {})}.items() if v is not None}
        everything = {
            "proc/self/status": STATUS, "proc/self/mountinfo": MOUNTS, "proc/self/cgroup": "0::/\n",
            "proc/net/route": HEAD + NEAR, "proc/net/if_inet6": "", "proc/net/ipv6_route": SIX.format("ffffffff", "lo"), "proc/net/fib_trie": TRIE,
            "proc/self/limits": LIMITS.format(1048576), "sys/fs/cgroup/memory.max": str(1 << 30), "sys/fs/cgroup/pids.max": "600", **(files or {}),
        }  # fmt: skip
        for name, text in everything.items():
            if text is not None:
                path = tmp_path / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, "utf-8")
        options = {"root": tmp_path, "env": given, "platform": "linux", "uid": 1000, "settings": Settings.from_env(given), "connect": lambda h, p: False, "resolve": lambda name: False, "answers": lambda h, p: "", "answers_udp": lambda h, p: "", "workers": lambda s: [GOOD, GOOD], "broker": lambda s: [], "addresses": lambda name: [], "writable": lambda p: p == "/data", "library": lambda: "5.1.0"}  # fmt: skip
        return prodcheck.Place(**{**options, **changes})

    return make


def wrong(place) -> dict[str, str]:
    return {name: why for name, why, _todo in prodcheck.inspect(place) if why}


def test_a_sound_place_passes(place, capsys):
    p = place(
        {
            "HONEY_AI_MODELS": "openai:gpt-6-luna",
            "HONEY_MODELS_URL": "http://models:8792",
            "HONEY_MODELS_SECRET": "x" * 30,
        }
    )
    assert wrong(p) == {}
    assert prodcheck.run(p.settings, p) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == len(prodcheck.CHECKS) + 1 and all(x.startswith("ok ") for x in lines[:-1])


def broken_library():
    raise RuntimeError


@pytest.mark.parametrize(
    ("point", "change"),
    [
        ("account", {"uid": 0}),
        ("account", {"env": {"HONEY_ALLOW_ROOT": "1"}}),
        ("account", {"files": {"proc/self/status": STATUS.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000400")}}),
        ("account", {"files": {"proc/self/status": STATUS.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")}}),
        ("workers", {"workers": lambda s: [GOOD, {"Seccomp": "0", "NoNewPrivs": "1"}]}),
        ("workers", {"workers": lambda s: [GOOD, GOOD | {"Seccomp_filters": "1"}]}),
        ("workers", {"workers": lambda s: [GOOD, GOOD | {"NoNewPrivs": "0"}]}),
        ("workers", {"workers": lambda s: [GOOD]}),
        ("disk", {"files": {"proc/self/mountinfo": MOUNTS.replace("/ / ro,", "/ / rw,")}}),
        ("disk", {"files": {"proc/self/mountinfo": MOUNTS + "7 1 8:1 /home /srv rw - ext4 /dev/sda1 rw\n"}, "writable": lambda p: p in ("/data", "/srv")}),
        ("disk", {"files": {"proc/self/mountinfo": MOUNTS.replace(" / / ", " / /else ")}}),
        ("disk", {"writable": lambda p: True}),
        ("disk", {"files": {"run/docker.sock": ""}}),
        ("keys", {"env": {"OPENAI_API_KEY": "sk-x"}}),
        ("keys", {"env": {"HONEY_DASH_PASSWORD_HASH": "x"}}),
        ("keys", {"env": {"HONEY_ALERTS_DISCORD_WEBHOOK": "https://discord.com/api/webhooks/123456/" + "x" * 30}}),
        ("keys", {"env": {"AWS_REGION": "x"}}),
        ("keys", {"files": {"root/.ssh/id": "x"}}),
        ("no way out", {"files": {"proc/net/route": HEAD + NEAR + FAR}}),
        ("no way out", {"files": {"proc/net/ipv6_route": SIX.format("00000400", "eth0")}}),
        ("no way out", {"env": {"HONEY_CHECK_TARGET": "192.0.2.9:80"}, "answers": lambda h, p: "open" if (h, p) == ("192.0.2.9", 80) else ""}),
        ("no way out", {"env": {"HONEY_CHECK_TARGET": "192.0.2.8:80, [2001:db8::1]:80"}, "answers": lambda h, p: "refused" if h == "2001:db8::1" else ""}),
        ("no way out", {"env": {"HONEY_CHECK_TARGET": "192.0.2.9:53"}, "answers_udp": lambda h, p: "refused" if h == "192.0.2.9" else ""}),
        ("no host", {"answers": lambda h, p: "refused" if (h, p) == ("172.17.0.1", 22) else ""}),
        ("no host", {"answers": lambda h, p: "open" if (h, p) == ("172.17.0.1", 2222) else ""}),
        ("no host", {"answers_udp": lambda h, p: "refused" if h == "172.17.0.1" else ""}),
        ("no names", {"resolve": lambda name: name == "example.com"}),
        ("choices", {"env": {"HONEY_STORE_PASSWORDS": None}}),
        ("choices", {"env": {"HONEY_RETENTION_DAYS": None}}),
        ("dashboard", {"env": {"HONEY_DASH_HOST": "0.0.0.0"}}),
        ("dashboard", {"connect": lambda h, p: (h, p) == ("172.17.0.2", 8787)}),
        ("dashboard", {"connect": lambda h, p: h == "dashboard"}),
        ("dashboard", {"env": {"HONEY_DASH_PORT": "9999"}, "connect": lambda h, p: (h, p) == ("dashboard", 8787)}),
        ("dashboard", {"env": {"HONEY_DASH_PORT": "9999"}, "connect": lambda h, p: (h, p) == ("172.17.0.2", 9999)}),
        ("identity", {"env": {"HONEY_HOSTNAME": None}}),
        ("identity", {"env": {"HONEY_WORLD_SEED": "x" * 40}}),
        ("limits", {"files": {"sys/fs/cgroup/memory.max": "max"}}),
        ("limits", {"files": {"sys/fs/cgroup/memory.max": str(512 << 20)}}),
        ("limits", {"files": {"sys/fs/cgroup/pids.max": "100"}}),
        ("limits", {"files": {"proc/self/limits": LIMITS.format(256)}}),
        ("paramiko", {"library": lambda: "4.0.0"}),
        ("broker", {"env": {"HONEY_AI_MODELS": "local:x"}}),
        ("broker", {"env": {"HONEY_MODELS_URL": "http://models:8792"}, "broker": lambda s: ["it describes another machine"]}),
        ("trials", {"env": {"HONEY_DEBUG": "1"}}),
        ("trials", {"env": {"HONEY_SANDBOX_ENABLED": "1", "HONEY_SANDBOX_BACKEND": "fake"}}),
    ],
)  # fmt: skip
def test_each_defect_is_seen(place, point, change, capsys):
    p = place(**change)
    assert set(wrong(p)) == {point}
    assert prodcheck.run(p.settings, p) == 1
    line = next(x for x in capsys.readouterr().out.splitlines() if x.startswith("NON"))
    assert point in line and "To do: " in line


@pytest.mark.parametrize(("point", "change"), [
    ("account", {"files": {"proc/self/status": None}}), ("disk", {"files": {"proc/self/mountinfo": None}}), ("no way out", {"files": {"proc/net/route": None}}),
    ("limits", {"files": {"sys/fs/cgroup/memory.max": None}}), ("workers", {"workers": lambda s: broken_library()}), ("paramiko", {"library": broken_library}), ("dashboard", {"files": {"proc/net/fib_trie": None}}),
])  # fmt: skip
def test_what_cannot_be_checked_fails(place, point, change):
    assert wrong(place(**change))[point].startswith("could not be checked")


def test_a_barrier_is_proven_by_a_witness(place):
    """With a route to the outside, silence from the witness is what counts."""
    asked = []
    p = place({"HONEY_CHECK_TARGET": "192.0.2.9:80"}, {"proc/net/route": HEAD + NEAR + FAR}, answers=lambda h, port: asked.append((h, port)) or "")  # fmt: skip
    assert wrong(p) == {} and ("192.0.2.9", 80) in asked
    assert {h for h, _port in asked} == {"192.0.2.9", "172.17.0.1"}  # nobody else is knocked at


def test_the_host_is_looked_for_on_each_network(place):
    """Its place on two networks and behind the default route; never this container itself."""
    second = "eth1\t0000140A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    p = place({}, {"proc/net/route": HEAD + NEAR + second + FAR.replace("010011AC", "FE0011AC")})
    assert set(prodcheck.hosts(p)) == {"172.17.0.1", "10.20.0.1", "172.17.0.254"}
    trie = TRIE.replace("172.17.0.2\n", "172.17.0.1\n")
    assert prodcheck.hosts(place({}, {"proc/net/fib_trie": trie})) == {}


def test_the_broker_is_not_taken_for_the_host(place):
    """A closed network may give its first address to the broker. A gateway stays the host, whoever answers there."""
    second = "eth1\t0000140A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    env = {"HONEY_AI_MODELS": "openai:gpt-6-luna", "HONEY_MODELS_URL": "http://models:8792", "HONEY_MODELS_SECRET": "x" * 30}  # fmt: skip
    files = {"proc/net/route": HEAD + NEAR + second + FAR}
    where = {"models": ["10.20.0.1", "172.17.0.1"]}
    said = {}
    p = place(env, files, addresses=lambda name: where.get(name, []), answers=lambda h, n: said.get((h, n), "refused" if h == "10.20.0.1" else ""))  # fmt: skip
    assert prodcheck.hosts(p) == {"172.17.0.1": False, "10.20.0.1": True}
    assert prodcheck.no_host(p) == ""  # its closed doors say no
    said["10.20.0.1", 2222] = "open"  # but it has no other service: this is the host
    assert prodcheck.no_host(p) == "reaches 10.20.0.1:2222"
    said["172.17.0.1", 22] = "refused"
    assert "172.17.0.1:22" in prodcheck.no_host(p)
    assert not any(prodcheck.hosts(place(None, files, addresses=where.get)).values())
    assert prodcheck.addresses_of("no-such-name.invalid") == []


def test_the_real_knocks():
    """Against this computer: a port that listens, one that does not. A lost question stays silent."""
    import socket

    with socket.create_server(("127.0.0.1", 0)) as door:
        assert prodcheck.answers("127.0.0.1", door.getsockname()[1]) == "open"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        shut = s.getsockname()[1]
    assert prodcheck.answers("127.0.0.1", shut) in (
        "refused",
        "",
    )  # Windows may take longer to say no
    if sys.platform == "linux":
        assert prodcheck.answers("127.0.0.1", shut) == "refused"
        assert prodcheck.answers_udp("127.0.0.1", shut) == "refused"


def test_passwords_kept_as_they_are_get_a_remark(place, capsys):
    for value, said in (("clear", True), ("hash", False)):
        p = place({"HONEY_STORE_PASSWORDS": value})
        assert prodcheck.run(p.settings, p) == 0
        assert ("note  the passwords" in capsys.readouterr().out) is said


def test_the_example_chooses_nothing(place):
    """Copying .env.example is not a choice: what is kept has to be written by hand."""
    from pathlib import Path

    from ssh_ai_honeypot.config import read_dotenv

    given = read_dotenv(Path(__file__).parent.parent / ".env.example")
    assert "HONEY_STORE_PASSWORDS" in given and "HONEY_RETENTION_DAYS" in given
    p = place()
    p.env = given
    assert prodcheck.choices(p) == "not chosen: HONEY_STORE_PASSWORDS, HONEY_RETENTION_DAYS"


def test_an_empty_key_is_no_key(place):
    """Compose files pass every variable, empty when it is not set."""
    empty = dict.fromkeys(("OPENAI_API_KEY", "GROQ_API_KEY", "HONEY_DIRECTOR_API_KEY", "HONEY_ALERTS_DISCORD_WEBHOOK", "HONEY_DASH_PASSWORD_HASH"), "")  # fmt: skip
    assert wrong(place(empty)) == {} and Settings.from_env(empty).secrets == {}


def test_nobody_is_contacted_by_default(place):
    asked = []
    wrong(place({}, {"proc/net/route": HEAD + NEAR + FAR}, answers=lambda *a: asked.append(a) or "", resolve=lambda n: asked.append(n)))  # fmt: skip
    asked = {x[0] if isinstance(x, tuple) else x for x in asked}
    assert asked == {
        "example.com",
        "172.17.0.1",
    }  # the host of this container, and  # a reserved name, asked of the name server of this place


@pytest.mark.parametrize("target", ["nowhere", "witness.example:443", "localhost:80", "192.0.2.1", "192.0.2.1:0", "192.0.2.1:70000", "2001:db8::1:443", "192.0.2.1:80,witness:80", "[192.0.2.1:80"])  # fmt: skip
def test_a_target_is_an_address(target):
    """A name that does not resolve would look like a closed door."""
    with pytest.raises(ConfigError, match="HONEY_CHECK_TARGET"):
        Settings.from_env({"HONEY_CHECK_TARGET": target})
    assert Settings.from_env({"HONEY_CHECK_TARGET": "192.0.2.1:80, [2001:db8::1]:443"}).check_target


def test_elsewhere_than_on_linux_nothing_is_tried(place):
    found = wrong(place(platform="win32", workers=broken_library))
    assert len(found) == len(prodcheck.CHECKS) and found["workers"] == "not tried"


@pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
def test_real_workers_are_looked_at():
    states = prodcheck.start_workers(Settings())
    assert len(states) >= 2 and all(s["Seccomp"] == "2" for s in states)


def test_the_command_fails_here(monkeypatch, tmp_path):
    """A computer for development is not fit for it, whatever the system."""
    from ssh_ai_honeypot.cli import main

    monkeypatch.chdir(tmp_path)
    assert main(["check-prod"]) == 1
