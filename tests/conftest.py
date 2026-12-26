from __future__ import annotations

import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ssh_ai_honeypot.config import Settings
from ssh_ai_honeypot.persona import Persona
from ssh_ai_honeypot.shell import IO, Shell
from ssh_ai_honeypot.store import Store


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        port=0,
        db_path=str(tmp_path / "honeypot.db"),
        hostkey_dir=str(tmp_path / "keys"),
        quarantine_dir=str(tmp_path / "quarantine"),
        max_sleep=0.2,
    )


@pytest.fixture
def store(settings):
    store = Store(settings)
    yield store
    store.close()


class Runner:
    """Runs lines in the emulated shell and collects what it does."""

    def __init__(self, user="root", interactive=True, external=None, bare=False, **overrides):
        self.persona = Persona(replace(Settings(), **overrides))
        self.events: list[tuple[str, dict]] = []
        self.delegated: list = []
        self.shell = Shell(
            self.persona,
            self.persona.new_vfs(user),
            user,
            login=interactive,
            interactive=interactive,
            external=external or self._external,
            emit=lambda kind, data: self.events.append((kind, data)),
            sleep=lambda s: None,
            bare=bare,
        )

    def _external(self, shell, request):
        self.delegated.append(request)
        request.io.out.write("<model>\n")
        return 0

    def __call__(self, line: str, stdin=None) -> str:
        out: list[str] = []

        class Sink:
            write = staticmethod(out.append)

        tty = self.shell.interactive and stdin is None
        self.shell.run_line(line, IO(stdin, Sink, Sink, tty_in=tty))
        return "".join(out)


@pytest.fixture
def sh():
    return Runner()


@pytest.fixture
def make_shell():
    return Runner


class FakeApi:
    """A local HTTP server that answers like a provider."""

    def __init__(self):
        self.requests: list[dict] = []
        self.reply = (200, [])  # status, list of (event name, dict) or a JSON body
        self.delay = 0.0
        self.pause = 0.0
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                api.requests.append(
                    {"path": self.path, "headers": dict(self.headers), "body": body}
                )
                stop.wait(api.delay)
                status, events = api.reply
                self.send_response(status)
                kind = "text/event-stream" if isinstance(events, list) else "application/json"
                self.send_header("Content-Type", kind)
                self.end_headers()
                try:
                    if not isinstance(events, list):
                        self.wfile.write(json.dumps(events).encode())
                        return
                    for name, data in events:
                        text = data if isinstance(data, str) else json.dumps(data)
                        self.wfile.write(f"event: {name}\ndata: {text}\n\n".encode())
                        self.wfile.flush()
                        stop.wait(api.pause)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        stop = self.stop = threading.Event()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self):
        self.stop.set()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def api():
    fake = FakeApi()
    yield fake
    fake.close()
