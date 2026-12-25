"""Command line: `ssh-ai-honeypot <command>`."""

from __future__ import annotations

import argparse
import getpass
import sys

from . import __version__
from .config import ConfigError, Settings


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ssh-ai-honeypot", description="SSH honeypot")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="run the SSH honeypot")
    sub.add_parser("dashboard", help="run the private dashboard")
    sub.add_parser("hash-password", help="create HONEY_DASH_PASSWORD_HASH")
    sub.add_parser("check-config", help="validate the settings and list the usable models")
    sub.add_parser("check-isolation", help="run the sandbox isolation checks, then stop")
    demo = sub.add_parser("demo", help="add invented sessions to the database")
    demo.add_argument("--count", type=int, default=60)
    demo.add_argument("--remove", action="store_true", help="delete them instead")
    sub.add_parser("purge", help="apply the retention period now")
    forget = sub.add_parser("forget", help="erase every session of an address")
    forget.add_argument("ip")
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

    settings = Settings.from_env()
    if args.command == "serve":
        from .server import serve

        serve(settings)
        return 0
    if args.command == "dashboard":
        from .dashboard.app import run as run_dashboard

        run_dashboard(settings)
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
    if args.command == "check-isolation":
        return check_isolation(settings)

    from .store import Store

    store = Store(settings)
    try:
        if args.command == "demo":
            from .demo import seed

            done = store.delete_demo() if args.remove else seed(store, settings, args.count)
            print(f"{done} demo sessions {'deleted' if args.remove else 'added'} ({store.path})")
        elif args.command == "purge":
            print(f"{store.purge()} sessions deleted (older than {settings.retention_days} days)")
        elif args.command == "forget":
            print(f"{store.delete_ip(args.ip)} sessions deleted")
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
