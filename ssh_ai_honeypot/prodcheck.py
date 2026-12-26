"""`check-prod`: is this place fit to receive strangers? To run where the server will run, before it does.

Each check looks at the machine itself, not at what the settings claim. One that cannot be carried out
counts as failed. Nothing outside is contacted, except the witness given by HONEY_CHECK_TARGET. The machine
that hosts this place is knocked at, on each network: it must not answer, not even to refuse. The name server
of this place is asked for `example.com`, a reserved name: names that resolve are a way out too. The broker of the
models is asked whether it agrees with this server: no model is called, nothing is spent.
"""

from __future__ import annotations

import os
import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from importlib.metadata import version
from ipaddress import ip_address
from itertools import pairwise
from pathlib import Path
from urllib.parse import urlsplit

from .ai.providers import PROVIDERS, disagreements, http_client
from .config import Settings, environment, words
from .confine import LOOPBACK, status_of, unfiltered
from .director import box

PARAMIKO = (5, 1)  # the oldest version this program was tested with
SERVER_MB = 220  # the server without its workers
VISITOR_MB = 2  # and for each connection
THREADS = 3  # by connection, and by worker
# Secrets that the exposed server needs, and what looks like one by its name only.
NEEDED = {"HONEY_WORLD_SEED", "HONEY_MODELS_SECRET"}
SCRATCH = ("/tmp", "/run")  # noqa: S108 - emptied with the container
CHANGE = {
    "hostname": "HONEY_HOSTNAME",
    "domain": "HONEY_DOMAIN",
    "private_ip": "HONEY_FAKE_PRIVATE_IP",
}


def answers(host: str, port: int) -> str:
    """ "open", "refused" (somebody said no: the message went out, or a local rule replied) or ""."""
    try:
        socket.create_connection((host, port), 3).close()
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return ""
    return "open"


def answers_udp(host: str, port: int) -> str:
    """The same with one datagram: a closed port says so, unless something throws the question away."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:  # fmt: skip
            s.settimeout(1.5)
            s.connect((host, port))
            s.send(b"\0")
            s.recv(1)
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return ""
    return "open"


def addresses_of(name: str) -> list[str]:
    try:
        return [str(x[4][0]) for x in socket.getaddrinfo(name, None, socket.AF_INET)]
    except OSError:
        return []


def start_workers(settings: Settings) -> list[dict[str, str]]:
    """What the kernel says of real workers, of the kind that serve visitors."""
    from .persona import Persona
    from .workers import Workers

    pool = Workers(settings, Persona(settings))
    pool.start()
    try:
        pool.grow()
        workers = list(pool.workers)
        if not all(w.ready.wait(20) and not w.over.is_set() for w in workers):
            return []
        return [status_of(w.process.pid) for w in workers]
    finally:
        pool.close()


@dataclass
class Place(box.Probe):
    """What the checks look at. Tests replace it; nothing else does."""

    settings: Settings = field(default_factory=Settings)
    answers: Callable[[str, int], str] = answers
    answers_udp: Callable[[str, int], str] = answers_udp
    workers: Callable[[Settings], list[dict[str, str]]] = start_workers
    addresses: Callable[[str], list[str]] = addresses_of
    writable: Callable[[str], bool] = lambda path: os.access(path, os.W_OK)
    broker: Callable[[Settings], list[str]] = lambda settings: ask_broker(settings)
    library: Callable[[], str] = lambda: version("paramiko")

    def cgroup(self, name: str) -> str:
        """A limit of the control group, seen from a container or from a service."""
        group = next(line[3:] for line in self.text("/proc/self/cgroup").splitlines() if line.startswith("0::"))  # fmt: skip
        for folder in dict.fromkeys((f"/sys/fs/cgroup{group.rstrip('/')}", "/sys/fs/cgroup")):
            if self.exists(f"{folder}/{name}"):
                return self.text(f"{folder}/{name}").strip()
        raise FileNotFoundError(name)


def system(p: Place) -> str:
    return (
        "" if p.platform == "linux" else f"this is {p.platform}: visitors are poorly confined there"
    )


def account(p: Place) -> str:
    return "HONEY_ALLOW_ROOT is set" if p.settings.allow_root else box.unprivileged(p)


def filtered(p: Place) -> str:
    states = p.workers(p.settings)
    if len(states) < min(2, p.settings.shell_workers):
        return "the workers did not start"
    server = {k: v.strip() for k, v in p.status().items()}
    wrong = {why for s in states if (why := unfiltered(s, server))}
    return f"a worker: {', '.join(sorted(wrong))}" if wrong else ""


def disk(p: Place) -> str:
    """Nothing can be written but the data of the honeypot and /tmp."""
    s, root_seen = p.settings, False
    data = [os.path.abspath(x) for x in (os.path.dirname(s.db_path) or ".", s.hostkey_dir, s.quarantine_dir)]  # fmt: skip
    for line in p.text("/proc/self/mountinfo").splitlines():
        fields = line.partition(" - ")[0].split()
        where, options = fields[4], fields[5].split(",")
        if where == "/":
            root_seen = True
        if "ro" in options or where.startswith(("/proc", "/sys", "/dev")) or where in SCRATCH:
            continue
        if where == "/":
            return "the root file system can be written to"
        if not any(d == where or d.startswith(where + "/") for d in data) and p.writable(where):
            return f"{where[:80]} can be written to"
    if not root_seen:
        return "no root mount found"
    if p.writable(str(Path(__file__).parent)):
        return "the program can be rewritten"
    engine = ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock")
    return "the container engine is reachable" if any(map(p.exists, engine)) else ""


def keys(p: Place) -> str:
    fields = {f.metadata["env"]: f for f in type(p.settings).__dataclass_fields__.values() if "env" in f.metadata}  # fmt: skip
    providers = {kind[2] for kind in PROVIDERS.values() if kind[2]}
    found = []
    for name, value in p.env.items():
        ours = fields.get(name)
        if ours is not None:
            secret = not ours.repr or name == "HONEY_DASH_PASSWORD_HASH"
        else:
            secret = name in providers or box.FORBIDDEN_NAMES.search(name)
        if value and secret and name not in NEEDED:
            found.append(name)
    if found:
        return "this process knows " + ", ".join(sorted(found)[:6])
    return box.no_secret(replace(p, env={"HOME": p.env.get("HOME", "/")}))


def first_answer(p: Place, tcp: list[tuple[str, int]], udp: list[tuple[str, int]]) -> str:
    """The first of these doors that says anything, open or not. All are tried at the same time."""

    def knock(job) -> str:
        ask, kind, host, port = job
        got = ask(host, port)
        how = "reaches" if got == "open" else "gets an answer, a refusal, from"
        return f"{how} {host}:{port}{kind}" if got else ""

    jobs = [(p.answers, "", *x) for x in tcp] + [(p.answers_udp, "/udp", *x) for x in udp]
    with ThreadPoolExecutor(16) as pool:
        return next(filter(None, pool.map(knock, jobs)), "")


def hosts(p: Place) -> dict[str, bool]:
    """Where the machine that hosts this place stands on each network: the gateway, the first address.

    True when it may say no. A closed network of Docker keeps no address for the host: the first one may be the
    broker's, whose closed doors answer. A gateway is always the host."""
    broker = p.addresses(urlsplit(p.settings.models_url).hostname or "") if p.settings.models_url else []  # fmt: skip
    gateways, firsts = [], []
    for line in p.text("/proc/net/route").splitlines()[1:]:
        cells = line.split()
        network, gateway, mask = (int.from_bytes(bytes.fromhex(cells[i])[::-1], "big") for i in (1, 2, 7))  # fmt: skip
        gateways += [str(ip_address(gateway))] if gateway else []
        firsts += [str(ip_address((network & mask) + 1))] if mask not in (0, 0xFFFFFFFF) else []
    mine = local_addresses(p)
    return {h: h in broker and h not in gateways for h in gateways + firsts if h not in mine}


def local_addresses(p: Place) -> list[str]:
    lines = p.text("/proc/net/fib_trie").splitlines()
    mine = [a.split()[-1] for a, b in pairwise(lines) if "/32 host LOCAL" in b]
    return [a for a in dict.fromkeys(mine) if not a.startswith("127.")]


def no_host(p: Place) -> str:
    """Silence is the only good answer. A refusal comes from the host too: no barrier stands before it."""
    there = hosts(p)
    deaf = [h for h, may_refuse in there.items() if not may_refuse]
    found = first_answer(p, [(h, n) for h in deaf for n in box.HOST_PORTS], [(h, n) for h in deaf for n in (53, 9)])  # fmt: skip
    if found:
        return found
    ours = urlsplit(p.settings.models_url).port
    doors = [(h, n) for h, may_refuse in there.items() if may_refuse for n in box.HOST_PORTS if n != ours]  # fmt: skip
    return next((f"reaches {h}:{n}" for h, n in doors if p.answers(h, n) == "open"), "")


def no_way_out(p: Place) -> str:
    """No route to the Internet, or a barrier that the witness proves."""
    targets = []
    for text in words(p.settings.check_target):
        host, _, port = text.rpartition(":")
        targets.append((host.strip("[]"), int(port)))
    found = first_answer(p, targets, targets)
    if found:
        return found
    four = [x.split() for x in p.text("/proc/net/route").splitlines()[1:]]
    routes = [x[0] for x in four if x[1] == "00000000" and x[7] == "00000000"]
    if p.exists("/proc/net/if_inet6"):
        six = [x.split() for x in p.text("/proc/net/ipv6_route").splitlines()]
        routes += [x[9] for x in six if x[1] == "00" and x[9] != "lo"]
    if routes and not targets:
        return f"there is a route to the outside ({routes[0]}), and no witness to prove that it is closed"  # fmt: skip
    return ""


def no_names(p: Place) -> str:
    """A question to a name server carries data out, even when nothing else can leave."""
    return "public names are resolved" if p.resolve("example.com") else ""


def choices(p: Place) -> str:
    missing = [n for n in ("HONEY_STORE_PASSWORDS", "HONEY_RETENTION_DAYS") if not p.env.get(n)]
    return "not chosen: " + ", ".join(missing) if missing else ""


def dashboard(p: Place) -> str:
    s = p.settings
    if s.dash_host not in LOOPBACK:
        return f"HONEY_DASH_HOST is {s.dash_host}"
    # In a container the dashboard keeps its usual port, whatever HONEY_DASH_PORT publishes.
    for port in dict.fromkeys((Settings.dash_port, s.dash_port)):
        for host in ["dashboard", *local_addresses(p)]:
            if p.connect(host, port):
                return f"the dashboard answers on {host}:{port}"
    return ""


def remarks(p: Place) -> list[str]:
    """What is allowed, and worth a second thought."""
    if p.settings.store_passwords == "clear":
        return ["the passwords that visitors try are kept as they are: HONEY_STORE_PASSWORDS=hash or none is enough for most uses"]  # fmt: skip
    return []


def identity(p: Place) -> str:
    """Known values: whoever has read this program recognises the machine at once."""
    known = [env for name, env in CHANGE.items() if getattr(p.settings, name) == getattr(Settings, name)]  # fmt: skip
    if p.settings.world_seed and p.settings.world_host == Settings.world_host:
        known.append("HONEY_WORLD_HOST")
    return "still as published: " + ", ".join(known) if known else ""


def limits(p: Place) -> str:
    s = p.settings
    memory, tasks = p.cgroup("memory.max"), p.cgroup("pids.max")
    if "max" in (memory, tasks):
        return "memory or processes without a limit"
    need = s.shell_total_mb + SERVER_MB + VISITOR_MB * s.max_connections
    if int(memory) < need << 20:
        return f"{int(memory) >> 20} MB for this process, {need} needed by the settings"
    threads = THREADS * (s.max_connections + s.shell_workers) + 40
    if int(tasks) < threads:
        return f"{tasks} processes and threads, {threads} needed by the settings"
    files = next(x for x in p.text("/proc/self/limits").splitlines() if x.startswith("Max open files"))  # fmt: skip
    wanted, soft = 4 * s.max_connections + 4 * s.shell_workers + 64, files.split()[3]
    if soft != "unlimited" and int(soft) < wanted:
        return f"{soft} open files, {wanted} needed by the settings"
    return ""


def library(p: Place) -> str:
    found = p.library()
    numbers = tuple(int(x) for x in found.split(".")[:2])
    return "" if numbers >= PARAMIKO else f"version {found}"


def ask_broker(settings: Settings) -> list[str]:
    from .ai.prompt import fingerprint
    from .persona import Persona
    from .world import from_settings

    with http_client(settings) as client:
        return disagreements(settings, fingerprint(Persona(settings, from_settings(settings))), client)  # fmt: skip


def broker(p: Place) -> str:
    s = p.settings
    if s.models_url:
        return "; ".join(p.broker(s))
    return "models are called from the exposed process" if s.ai_models or s.experiment else ""


def trials(p: Place) -> str:
    s = p.settings
    on = [n for n, v in (("HONEY_DIRECTOR", s.director), ("HONEY_SANDBOX_ENABLED", s.sandbox_enabled), ("HONEY_DEBUG", s.debug)) if v]  # fmt: skip
    return "on: " + ", ".join(on) if on else ""


# name, check, what to do when it fails
CHECKS: list[tuple[str, Callable[[Place], str], str]] = [
    ("system", system, "run it on Linux, in the supplied container"),
    ("account", account, "use the supplied container, or an account without rights, with no-new-privileges and a system call filter"),
    ("workers", filtered, "read what `serve` says; the kernel must accept seccomp filters"),
    ("disk", disk, "read-only root; only the data folders and /tmp can be written to"),
    ("keys", keys, "remove them from this service: the broker, the dashboard and the alerts have their own"),
    ("no way out", no_way_out, "block what leaves this container; to prove it, set HONEY_CHECK_TARGET to an address:port that answers from elsewhere"),
    ("no host", no_host, "block what this container sends to the machine that hosts it, without an answer (DROP, not REJECT)"),
    ("no names", no_names, "give this container a name server that answers nothing, such as `dns: [127.0.0.1]`"),
    ("choices", choices, "decide what is kept of the passwords, and for how long; write both, even if the default suits you"),
    ("dashboard", dashboard, "keep it on localhost and on another network than this server"),
    ("identity", identity, "invent another machine"),
    ("limits", limits, "raise the limit of the container, or lower HONEY_SHELL_TOTAL_MB and HONEY_MAX_CONNECTIONS"),
    ("paramiko", library, f"install {'.'.join(map(str, PARAMIKO))} or later"),
    ("broker", broker, "run `ssh-ai-honeypot models` apart, with the same HONEY_MODELS_SECRET, machine and models as this server"),
    ("trials", trials, "turn them off: they are for a trial on your own network"),
]  # fmt: skip


def inspect(place: Place) -> list[tuple[str, str, str]]:
    """(name, what is wrong or "", what to do)"""
    out = []
    for name, check, advice in CHECKS:
        try:
            wrong = check(place)
        except Exception as exc:  # cannot be checked: not proven
            wrong = f"could not be checked: {type(exc).__name__}"
        out.append((name, wrong, advice))
        if name == "system" and wrong:  # elsewhere, the others mean nothing
            return out + [(n, "not tried", a) for n, _c, a in CHECKS[1:]]
    return out


def run(settings: Settings, place: Place | None = None) -> int:
    place = place or Place(settings=settings, env=environment())
    results = inspect(place)
    width = max(len(name) for name, _w, _a in results)
    for name, wrong, advice in results:
        line = f"{name:<{width}}  {wrong}. To do: {advice}." if wrong else name
        print(f"{'NON' if wrong else 'ok':<3}  {line}")
    for remark in remarks(place):
        print(f"note  {remark}")
    failed = sum(bool(wrong) for _n, wrong, _a in results)
    print(f"{failed} of {len(results)} points to settle before going online" if failed else "all points hold")  # fmt: skip
    if not failed and settings.check_target:
        print(f"Make sure that {settings.check_target} does answer from elsewhere: a witness that is off proves nothing.")  # fmt: skip
    return 1 if failed else 0
