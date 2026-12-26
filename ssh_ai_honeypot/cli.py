"""Command line: `ssh-ai-honeypot <command>`."""

from __future__ import annotations

import argparse
import getpass
import secrets
import sys
import time
from dataclasses import replace
from pathlib import Path

from . import __version__
from .config import ConfigError, Settings


def declare_demo_decoys(store) -> None:
    """The decoys of the invented company: two in service, one switched off on purpose."""
    from .collector import add_sensor

    for name, on, ago in (("files01", 1, 40), ("web01-ssh", 1, 15), ("web01-http", 0, 38 * 3600)):
        add_sensor(store, name)  # its secret is shown to nobody: nothing can speak in its name
        sent = store.one("SELECT COUNT(*) AS n FROM commands c JOIN sessions s ON s.id=c.session_id WHERE s.sensor=?", (name,))["n"]  # fmt: skip
        store.write("UPDATE sensors SET enabled=?, last_seen=?, received=? WHERE name=?", (on, time.time() - ago, sent, name))  # fmt: skip


def on_demo_data(settings: Settings) -> Settings:
    """The same settings on demo.db, beside the real database, which is never opened.

    The visitors are invented again when they are older than an hour, or the home page would look empty.
    """
    from .demo import seed_all
    from .store import Store

    chosen = replace(settings, db_path=str(Path(settings.db_path).with_name("demo.db")))
    store = Store(chosen)
    try:
        last = store.one("SELECT MAX(started) AS t FROM sessions WHERE demo=1")["t"]
        if not last or time.time() - last > 3600:
            print("Inventing visitors, about half a minute...", flush=True)
            store.delete_demo()
            seed_all(store, chosen)
        declare_demo_decoys(store)
    finally:
        store.close()
    return chosen


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ssh-ai-honeypot", description="SSH honeypot")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="run the SSH honeypot")
    board = sub.add_parser("dashboard", help="run the private dashboard")
    board.add_argument("--demo", action="store_true", help="on invented visitors, in a database of their own")  # fmt: skip
    sub.add_parser("hash-password", help="create HONEY_DASH_PASSWORD_HASH")
    sub.add_parser("check-config", help="validate the settings and list the usable models")
    sub.add_parser("models", help="run the model broker: the only process with the provider keys")
    sub.add_parser("check-prod", help="check that this place is fit to go online, then stop")
    sub.add_parser("collect", help="receive the events of remote sensors")
    sub.add_parser("forward", help="send this sensor's events to the console")
    sensor = sub.add_parser("sensor", help="list the sensors, or add, disable one")
    sensor.add_argument("action", choices=("list", "add", "disable"))
    sensor.add_argument("name", nargs="?", default="")
    world = sub.add_parser(
        "world", help="show the planted accounts, or write the other engines' files"
    )
    world.add_argument("action", choices=("show", "render", "seed"))
    world.add_argument("folder", nargs="?", default="deploy/generated")
    sub.add_parser("check-isolation", help="run the sandbox isolation checks, then stop")
    director = sub.add_parser("director", help="prepare the decor behind the scenes")
    director.add_argument(
        "action", choices=("run", "relay", "box", "check-box", "list", "withdraw")
    )
    director.add_argument("version", nargs="?", type=int, default=0)
    demo = sub.add_parser("demo", help="add invented sessions to the database")
    demo.add_argument("--count", type=int, default=60)
    demo.add_argument("--remove", action="store_true", help="delete them instead")
    lab = sub.add_parser("simulate", help="measure the analyses on invented visitors, in memory")
    lab.add_argument("what", choices=("actors", "models"))
    lab.add_argument("--seed", type=int, default=101)
    export = sub.add_parser("campaign", help="list the campaigns, or export one")
    export.add_argument("id", nargs="?", default="")
    export.add_argument("--format", choices=("md", "stix", "sigma"), default="md")
    export.add_argument("--lang", choices=("fr", "en"), default="")
    export.add_argument(
        "--with-sources", action="store_true", help="STIX: include source addresses"
    )
    sub.add_parser("purge", help="apply the retention period now")
    forget = sub.add_parser("forget", help="erase every session of an address")
    forget.add_argument("ip")
    logs = sub.add_parser("clean-logs", help="erase an address or old lines from Cowrie's and Beelzebub's logs")  # fmt: skip
    logs.add_argument("folder")
    logs.add_argument("--ip", default="")
    logs.add_argument("--days", type=int, default=None, help="keep only the last DAYS days")
    alerts = sub.add_parser("alerts", help="send alerts to Discord or Telegram, or try them once")
    alerts.add_argument("action", choices=("run", "test"))
    files = sub.add_parser("files", help="list the files that visitors sent, or take one out of the quarantine")  # fmt: skip
    files.add_argument("action", choices=("list", "extract"))
    files.add_argument("sha256", nargs="?", default="", help="extract: the fingerprint, or the path of a sealed file")  # fmt: skip
    files.add_argument("--to", default="", help="extract: where to write the real content")
    files.add_argument("--yes", action="store_true", help="extract: skip the question")
    report = sub.add_parser("report", help="print the report of a session")
    report.add_argument("session")
    report.add_argument("--format", choices=("text", "json", "md"), default="text")
    report.add_argument("--lang", choices=("fr", "en"), default="")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        return run(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def run(args) -> int:
    if args.command == "hash-password":
        from .dashboard.auth import hash_password

        first = getpass.getpass("Password (12 characters or more): ")
        if len(first) < 12 or first != getpass.getpass("Again: "):
            raise ConfigError("too short, or the two entries differ")
        print("HONEY_DASH_PASSWORD_HASH=" + hash_password(first))
        return 0

    if args.command == "clean-logs":
        from .sensors.clean import clean

        done = clean(args.folder, args.ip, args.days)
        print(f"{done['lines']} lines and {done['files']} terminal recordings erased")
        return 0

    settings = Settings.from_env()
    if args.command == "serve":
        from .server import serve

        serve(settings)
        return 0
    if args.command == "dashboard":
        from .dashboard.app import run as run_dashboard

        run_dashboard(on_demo_data(settings) if args.demo else settings)
        return 0
    if args.command == "check-config":
        from .ai.engine import load_models
        from .ai.providers import http_client

        models, notes = load_models(settings, http_client(settings))
        for model in models:
            print(f"usable   {model.name} (effort: {model.provider.spec.effort or 'default'})")
        for note in notes:
            print(f"skipped  {note}")
        print(f"sandbox  {settings.sandbox_backend if settings.sandbox_enabled else 'off'}")
        return 0
    if args.command == "models":
        from .ai.broker import run as run_broker

        run_broker(settings)
        return 0
    if args.command == "check-prod":
        from .prodcheck import run as check_production

        return check_production(settings)
    if args.command == "simulate":
        return simulate(settings, args.what, args.seed)
    if args.command == "world":
        return manage_world(settings, args.action, args.folder)
    if args.command == "collect":
        from .collector import run as run_collector
        from .world import from_settings as world_from_settings

        run_collector(settings, world_from_settings(settings))
        return 0
    if args.command == "forward":
        from .forward import Forwarder

        Forwarder(settings).run()
        return 0
    if args.command == "alerts":
        from . import alerts

        if args.action == "test":
            return alerts.test(settings)
        alerts.run(settings)
        return 0
    if args.command == "check-isolation":
        return check_isolation(settings)
    if args.command == "director":
        return direct(settings, args.action, args.version)

    if args.command == "files" and args.action == "extract":
        return extract_file(settings, args)

    from .store import Store

    store = Store(settings)
    try:
        if args.command == "demo":
            from .demo import seed_all

            done = store.delete_demo() if args.remove else seed_all(store, settings, args.count)
            print(f"{done} demo sessions {'deleted' if args.remove else 'added'} ({store.path})")
        elif args.command == "sensor":
            manage_sensor(store, args.action, args.name)
        elif args.command == "purge":
            print(f"{store.purge()} sessions deleted (older than {settings.retention_days} days)")
            sweep(settings, store)
        elif args.command == "forget":
            print(f"{store.delete_ip(args.ip)} sessions deleted")
            sweep(settings, store)
        elif args.command == "files":
            list_files(store)
        elif args.command == "campaign":
            print_campaigns(store, settings, args)
        elif args.command == "report":
            from .analysis import analyse, as_json, as_markdown, as_terminal
            from .dashboard.i18n import translator

            lang = args.lang or settings.dash_lang
            report = analyse(store, args.session)
            if report is None:
                raise ConfigError("unknown session")
            if args.format == "json":
                print(as_json(report))
            elif args.format == "md":
                print(as_markdown(report, lang, translator(lang)))
            else:
                print(as_terminal(report, translator(lang)))
        return 0
    finally:
        store.close()


def sweep(settings: Settings, store) -> None:
    """The sealed files of the sessions that were just erased, when they are on this machine."""
    from .quarantine import Quarantine, in_use

    if in_use(settings.quarantine_dir):
        quarantine = Quarantine(settings, store)
        if quarantine.removed:
            print(f"{quarantine.removed} files erased from the quarantine")
        if quarantine.unknown:
            print(f"{quarantine.unknown} files left in the quarantine: this database does not know them, they go at {settings.retention_days} days")  # fmt: skip


WARNING = """This writes the real file, as an intruder sent it. It may be malware, or illegal to hold.
Do it on an isolated machine only, never open it here, and delete it afterwards."""


def list_files(store) -> None:
    from .sanitize import visible

    for f in store.rows("SELECT ts,size,sha256,state,path,session_id FROM files WHERE way='in' ORDER BY id DESC LIMIT 200"):  # fmt: skip
        when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(f["ts"]))
        size = "-" if f["size"] is None else f["size"]
        print(f"{when}  {f['state']:<11} {size:>10}  {visible(f['sha256'] or '-'):<64}  session {f['session_id']}  {visible(f['path'])}")  # fmt: skip


def extract_file(settings: Settings, args) -> int:
    """Needs no database: a sealed file can be carried alone to the machine where it is studied."""
    from .quarantine import SUFFIX, extract

    if not args.sha256 or not args.to:
        raise ConfigError("usage: ssh-ai-honeypot files extract SHA256 --to FILE")
    given = Path(args.sha256)
    source = given if given.suffix == SUFFIX else Path(settings.quarantine_dir) / (args.sha256.lower() + SUFFIX)  # fmt: skip
    print(WARNING, file=sys.stderr)
    if not args.yes:
        try:
            answer = input("Type yes to go on: ")
        except (EOFError, RuntimeError) as exc:  # nobody to answer
            raise ConfigError("no terminal to answer from: add --yes") from exc
        if answer.strip().lower() != "yes":
            return 1
    try:
        size = extract(source, Path(args.to))
    except FileExistsError as exc:
        raise ConfigError("this file already exists: nothing was written") from exc
    except OSError as exc:
        raise ConfigError(f"{args.to} cannot be written: {exc.strerror or type(exc).__name__}") from exc  # fmt: skip
    print(f"{size} bytes written")
    return 0


def direct(settings: Settings, action: str, version: int) -> int:
    if action == "run":
        from .director.service import run as run_director

        run_director(settings)
        return 0
    if action == "relay":
        from .director.relay import run as run_relay

        run_relay(settings)
        return 0
    if action == "box":
        from .director.runner import main as run_box

        return run_box(settings)
    if action == "check-box":
        from .director.runner import prepare

        _token, report = prepare(settings)
        for name, passed, detail in report.checks:
            print(f"{'ok  ' if passed else 'FAIL'}  {name}{f' ({detail})' if detail else ''}")
        return 0 if report.ok else 1

    from .director.ledger import Ledger
    from .sanitize import visible
    from .store import Store

    store = Store(settings)
    try:
        if action == "withdraw":
            if not Ledger(store).withdraw(version):
                raise ConfigError("no published version has this number")
            print(f"{version}: withdrawn, the visitor falls back on the version before")
            return 0
        for v in store.rows("SELECT id,session_id,state,created,note FROM director_versions ORDER BY id DESC LIMIT 50"):  # fmt: skip
            when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(v["created"]))
            print(f"{v['id']:>5}  {when}  {v['state']:<10} session {v['session_id']}  {visible(v['note'] or '')}")  # fmt: skip
        return 0
    finally:
        store.close()


def simulate(settings: Settings, what: str, seed: int) -> int:
    from .store import Store

    store = Store(settings, ":memory:")
    print(
        "SIMULATED DATA: invented visitors, to check the calculation. Not a measurement of reality."
    )
    if what == "models":
        from .experiment import compare
        from .experiment import simulate as run_models

        run_models(settings, store, 150, seed)
        result = compare(store)
        for a in result["arms"]:
            low, high = a["commands_range"]
            print(f"{a['arm']:<10} {a['sessions']:>4} sessions, {a['commands']:.1f} commands ({low:.1f} to {high:.1f}), doubt {a['noticed'] * 100:.0f} %, first word p50 {a['ttft50']:.0f} ms")  # fmt: skip
        print("best:", result["best"] or "no clear difference")
        return 0
    from .actors import KINDS, measure
    from .simulate import Simulator
    from .world import World

    Simulator(store, World("simulation-seed-0001"), seed).population(100, 100, 100, 8)
    m = measure(store)
    print(
        f"{m['sessions']} sessions, {m['answered']} answered, {m['accuracy'] * 100:.1f} % of them right"
    )
    print(f"{'true / found':<14}" + "".join(f"{k:>9}" for k in (*KINDS, "unknown")))
    for kind, row in m["table"].items():
        print(f"{kind:<14}" + "".join(f"{row[k]:>9}" for k in (*KINDS, "unknown")))
    for b in m["bands"]:
        right = "-" if b["right"] is None else f"{b['right'] * 100:.0f} % right"
        print(f"confidence {b['from']:.2f} to {b['to']:.2f}: {b['n']} sessions, {right}")
    return 0


def print_campaigns(store, settings: Settings, args) -> None:
    from . import exports
    from .campaigns import campaigns, find
    from .dashboard.i18n import translator

    lang = args.lang or settings.dash_lang
    if not args.id:
        for c in campaigns(store):
            print(
                f"{c['id']}  {c['count']:>4} sessions  {translator(lang)('intent.' + c['intent'])}"
            )
        return
    found = find(store, args.id)
    if found is None:
        raise ConfigError("unknown campaign")
    if args.format == "stix":
        print(exports.stix(found, args.with_sources))
    elif args.format == "sigma":
        print(exports.sigma(found) or "# nothing specific enough for a rule")
    else:
        print(exports.report(found, lang, translator(lang)))


def manage_world(settings: Settings, action: str, folder: str) -> int:
    from .world import from_settings
    from .world.render import render

    if action == "seed":
        print("HONEY_WORLD_SEED=" + secrets.token_hex(16))
        return 0
    world = from_settings(settings)
    if world is None:
        raise ConfigError("set HONEY_WORLD_SEED first (ssh-ai-honeypot world seed)")
    if action == "render":
        for path in render(world, Path(folder)):
            print(path)
        return 0
    for lure in world.lures.values():
        where = ", ".join(f"{host}:{path}" for host, path in lure.planted)
        print(
            f"{lure.id}: {lure.username} / {lure.password}\n  planted on {where}\n  valid on {', '.join(lure.works_on)}"
        )
    print(f"agent-marker: {world.marker_command if settings.world_marker else 'off'}")
    return 0


def manage_sensor(store, action: str, name: str) -> None:
    from .collector import add_sensor

    if action == "add":
        print(f"HONEY_SENSOR_NAME={name}\nHONEY_SENSOR_SECRET={add_sensor(store, name)}")
    elif action == "disable":
        store.write("UPDATE sensors SET enabled=0 WHERE name=?", (name,))
        print(f"{name}: disabled")
    else:
        for s in store.rows("SELECT * FROM sensors ORDER BY name"):
            seen = time.strftime("%Y-%m-%d %H:%M", time.gmtime(s["last_seen"])) if s["last_seen"] else "never"  # fmt: skip
            state = "active" if s["enabled"] else "disabled"
            print(f"{s['name']:<24} {state:<9} last seen {seen}, {s['received']} events, {s['rejected']} refused")  # fmt: skip


def check_isolation(settings: Settings) -> int:
    from .sandbox.backend import SandboxError
    from .sandbox.manager import make_backend

    if not settings.sandbox_enabled:
        raise ConfigError("set HONEY_SANDBOX_ENABLED=1 and a backend first")
    backend = make_backend(settings)
    try:
        backend.reset()
        report = backend.check_isolation(full=True)
    except SandboxError as exc:
        print(f"FAIL  {exc}")
        return 1
    for name, passed, detail in report.checks:
        print(f"{'ok  ' if passed else 'FAIL'}  {name}{f' ({detail})' if detail else ''}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
