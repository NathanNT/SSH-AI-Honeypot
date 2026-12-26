"""Backstage: chooses the sessions, lends the tools, and follows the runs.

This process reads the visitors' data and holds the seed of the company, but no key of a model provider.
It never runs an agent itself: the scripted one apart, it hands jobs to a box that proved its isolation.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import secrets as random_secrets
import threading
import time
from dataclasses import asdict

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route

from ..ai.providers import ModelSpec
from ..config import ConfigError, Settings
from ..store import Store
from . import tokens
from .box import CHECKS
from .fake import FakeDirector
from .harness import Job
from .ledger import Ledger
from .toolbox import Refused, Toolbox
from .trigger import candidate

STATES = {"done", "failed", "limit", "refused"}


class Backstage:
    def __init__(self, settings: Settings, store: Store, persona, fake=None):
        self.settings, self.store, self.persona = settings, store, persona
        self.ledger = Ledger(store)
        self.fake = fake or FakeDirector()
        self.lock = threading.RLock()
        self.toolbox: Toolbox | None = None  # one run at a time
        self.job: Job | None = None
        self.relay_pass = ""
        self.memo: dict[str, int] = {}
        if persona.world is None:
            raise ConfigError("HONEY_DIRECTOR needs HONEY_WORLD_SEED: the decor belongs to the fictional company")  # fmt: skip
        if settings.director != "fake":
            self.demand()
        # A run left open by a crash can never finish.
        for row in store.rows("SELECT id FROM director_runs WHERE state='running'"):
            self.ledger.close_run(row["id"], "failed", error="interrupted")

    def demand(self) -> None:
        s = self.settings
        if len(s.director_secret) < 24 or len(s.director_box_token) < 24:
            raise ConfigError("a real director needs HONEY_DIRECTOR_SECRET and HONEY_DIRECTOR_BOX_TOKEN, 24 characters or more")  # fmt: skip
        if s.director_secret == s.director_box_token:
            raise ConfigError("HONEY_DIRECTOR_SECRET and HONEY_DIRECTOR_BOX_TOKEN must differ")
        if any(k.endswith("_API_KEY") for k in s.secrets):
            raise ConfigError("this process must not hold a provider's key: keep it for the relay")
        from .relay import spec_of

        spec_of(s)

    # --- life of a run
    def tick(self) -> dict | None:
        """Close what is late, then start at most one run. Returns the run started."""
        current = self.toolbox
        if current:
            if time.time() > current.deadline + 5:
                self.finish("limit", "time is up")
            return None
        chosen = candidate(self.store, self.settings, self.memo)  # reads much: outside the lock
        with self.lock:
            return self.start(chosen) if chosen and self.toolbox is None else None

    def start(self, chosen: dict) -> dict:
        s = self.settings
        run_id = random_secrets.token_hex(8)
        model = "scripted" if s.director == "fake" else s.director_model
        self.ledger.open_run(run_id, chosen["sid"], chosen["unit"], s.director, model, chosen["reason"], chosen["after"])  # fmt: skip
        run = self.ledger.run(run_id)
        if run is None:
            return {}
        self.toolbox = Toolbox(s, self.ledger, self.persona, run)
        if s.director == "fake":
            threading.Thread(target=self.play, args=(self.toolbox,), daemon=True).start()
            return run
        spec = ModelSpec.parse(s.director_model)
        life = s.director_seconds
        # Ours lives a little longer, to read the final count.
        self.relay_pass = tokens.issue(s.director_secret, "relay", run_id, life + 60, 0.0)
        relay_token = tokens.issue(s.director_secret, "relay", run_id, life, s.director_usd_run)
        self.job = Job(
            run_id, s.director, spec.model, spec.effort,
            s.director_url.rstrip("/") + "/mcp", tokens.issue(s.director_secret, "tools", run_id, life),
            s.relay_url, relay_token, life, s.director_actions, s.director_usd_run, s.director_shell,
        )  # fmt: skip
        return run

    def play(self, toolbox: Toolbox) -> None:
        try:
            state, error = "done", self.fake.run(toolbox)
            error = "" if error == "published" else error
        except Refused as exc:
            state, error = "limit", str(exc)
        except Exception as exc:  # the scripted director must not stop the service
            state, error = "failed", type(exc).__name__
        if self.toolbox is toolbox:
            self.finish(state, error)

    def finish(self, state: str, error: str = "") -> None:
        with self.lock:
            if self.toolbox is None:
                return
            run, self.toolbox, self.job = self.toolbox.run, None, None
        cost = 0.0 if run["harness"] == "fake" else self.spent()
        self.ledger.close_run(run["id"], state, cost, error or None)

    def spent(self) -> float:
        """The relay's count, never the agent's. If the relay is silent, count the whole cap."""
        try:
            answer = httpx.get(self.settings.relay_url.rstrip("/") + "/spent", headers={"Authorization": "Bearer " + self.relay_pass}, timeout=5)  # fmt: skip
            return float(answer.json()["usd"]) if answer.status_code == 200 else self.settings.director_usd_run  # fmt: skip
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return self.settings.director_usd_run

    # --- the tools' door
    def toolbox_for(self, headers) -> Toolbox:
        """The toolbox of the run named in the pass. There is no other way to choose a session."""
        run = tokens.check(self.settings.director_secret, "tools", tokens.bearer(headers))
        with self.lock:
            if run is None or self.toolbox is None or self.toolbox.run["id"] != run["run"]:
                raise Refused("this pass opens nothing")
            return self.toolbox

    # --- the box's door
    def box_allowed(self, request: Request) -> bool:
        expected = self.settings.director_box_token
        given = tokens.bearer(request.headers)
        return self.settings.director != "fake" and len(expected) >= 24 and hmac.compare_digest(given.encode(), expected.encode())  # fmt: skip

    async def claim(self, request: Request) -> Response:
        """A fresh box shows its report and leaves with a job, once."""
        if not self.box_allowed(request):
            return JSONResponse({"error": "refused"}, 401)
        try:
            report = json.loads((await request.body())[:20000])["report"]
            passed = {str(name): ok is True for name, ok, _detail in report}
        except (ValueError, KeyError, TypeError):
            passed = {}
        if set(passed) != {n for n, _c in CHECKS} or not all(passed.values()):
            print("[director] a box was refused: isolation not proven", flush=True)
            return JSONResponse({"error": "isolation not proven"}, 403)
        with self.lock:
            job, self.job = self.job, None
        return JSONResponse(asdict(job)) if job else Response(status_code=204)

    async def done(self, request: Request) -> Response:
        if not self.box_allowed(request):
            return JSONResponse({"error": "refused"}, 401)
        try:
            body = json.loads((await request.body())[:20000])
            run, state, error = str(body["run"]), str(body["state"]), str(body.get("error") or "")
        except (ValueError, KeyError, TypeError):
            return JSONResponse({"error": "bad report"}, 400)
        current = self.toolbox
        if current is None or current.run["id"] != run or state not in STATES:
            return JSONResponse({"error": "not the current run"}, 409)
        await asyncio.to_thread(self.finish, state, error[:300])
        return Response(status_code=204)

    def app(self) -> Starlette:
        try:
            from .tools import build
        except ImportError as exc:
            raise ConfigError('the director needs an extra: pip install ".[director]"') from exc

        server = build(self)
        inner = server_app(server, self.settings)

        @contextlib.asynccontextmanager
        async def lifespan(_app):
            async with server.session_manager.run():
                yield

        routes = [
            Route("/box/claim", self.claim, methods=["POST"]),
            Route("/box/done", self.done, methods=["POST"]),
            Route("/health", lambda request: Response(status_code=204)),
            Mount("/", inner),
        ]
        return Starlette(routes=routes, lifespan=lifespan)

    def watch(self, stop: threading.Event) -> None:
        while not stop.wait(1.0):
            try:
                self.tick()
            except Exception as exc:  # the next second may be better
                print(f"[director] {type(exc).__name__}: {str(exc)[:200]}", flush=True)


def server_app(server, settings: Settings):
    from urllib.parse import urlsplit

    from mcp.server.transport_security import TransportSecuritySettings

    names = {"127.0.0.1", "localhost", urlsplit(settings.director_url).hostname or "localhost"}
    hosts = [f"{n}:{p}" for n in names for p in ("*",)] + sorted(names)
    return server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        max_request_body_size=1024 * 1024,
        transport_security=TransportSecuritySettings(allowed_hosts=hosts, allowed_origins=[]),
    )


def run(settings: Settings) -> None:
    import uvicorn

    from ..persona import Persona
    from ..world import from_settings

    if not settings.director:
        raise ConfigError("set HONEY_DIRECTOR to fake, claude or codex")
    if settings.director_host not in ("127.0.0.1", "::1", "localhost") and not settings.director_allow_remote:  # fmt: skip
        raise ConfigError("the director only listens on localhost unless HONEY_DIRECTOR_ALLOW_REMOTE=1")  # fmt: skip
    store = Store(settings)
    backstage = Backstage(settings, store, Persona(settings, from_settings(settings)))
    stop = threading.Event()
    threading.Thread(target=backstage.watch, args=(stop,), daemon=True).start()
    kind = "scripted, no model" if settings.director == "fake" else f"{settings.director}, in an isolated box"  # fmt: skip
    print(f"Director ({kind}) on {settings.director_host}:{settings.director_port}", flush=True)
    try:
        uvicorn.run(backstage.app(), host=settings.director_host, port=settings.director_port, log_level="warning", server_header=False)  # fmt: skip
    finally:
        stop.set()
        store.close()
