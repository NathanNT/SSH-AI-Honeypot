"""`models`: the only process that knows the provider keys and speaks to the Internet.

The exposed server sends the facts of one command, never a prompt. The instructions are written here, the
model is chosen in a list held here, and the caps are counted here, in a database of its own. So a server
taken over cannot read a key, change the instructions or lift the caps.

It can still write what it likes in the field of the command, and spend up to the caps: the filters reduce
what comes back, they do not make it impossible to misuse. And the visitor of each request is named by the
server: against one taken over, the caps per visitor are worth nothing, only those for everybody hold.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections import deque
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import httpx
from starlette.applications import Starlette
from starlette.requests import Request as HttpRequest
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ..config import ConfigError, Settings
from ..confine import LOOPBACK, harden
from ..director import tokens
from ..director.relay import Metered
from ..persona import Persona
from ..store import Store
from ..world import DOMAIN
from .budget import Budget, BudgetExceeded, Reservation
from .engine import REASONING_HEADROOM, Model, load_models, protected
from .guard import Blocked, Guard
from .intent import KEPT, judge_question
from .prompt import MAX_QUESTION, compose, fingerprint, given, system_prompt, valid
from .providers import ProviderError, Refused, Request, Result, http_client

MAX_BODY = MAX_QUESTION + 2048


class Rate:
    """Calls in the last hour, whoever asks. Free models have no other brake."""

    def __init__(self, most: int):
        self.most, self.times = most, deque()

    def take(self) -> bool:
        now = time.monotonic()
        while self.times and now - self.times[0] > 3600:
            self.times.popleft()
        if len(self.times) >= self.most:
            return False
        self.times.append(now)
        return True


class Seals:
    """Each request is good once, and only if it was sealed since we started: a restart forgets the others."""

    def __init__(self, secret: str):
        self.secret, self.seen, self.born = secret, {}, time.time()

    def refuse(self, header: str, data: bytes) -> str:
        """Why this request is not accepted, or ""."""
        now = time.time()
        found = tokens.opened(self.secret, header, data, now)
        if found is None or found[0] in self.seen:
            return "seal refused"
        nonce, when = found
        if when < self.born:
            return "sealed before the broker started"
        self.seen = {k: v for k, v in self.seen.items() if v > now} | {nonce: now + 2 * tokens.FRESH}  # fmt: skip
        return ""


def line(what: str, **values) -> bytes:
    return json.dumps({"t": what, **values}).encode() + b"\n"


def refusal(status: int, kind: str, why: str) -> Response:
    return JSONResponse({"kind": kind, "why": why}, status)


class Broker:
    def __init__(self, settings: Settings, store: Store, client: httpx.Client | None = None):
        check_secret(settings)
        self.settings, self.store = replace(settings, models_url=""), store
        self.client = client or http_client(self.settings)
        chains = [self.settings.ai_models]
        chains += [part.partition("=")[2] for part in self.settings.experiment.split(";")]
        self.models: dict[str, Model] = {}
        self.notes: list[str] = []
        for chain in chains:
            models, notes = load_models(self.settings, self.client, "" if chain.strip() == "none" else chain)  # fmt: skip
            self.models |= {m.name: m for m in models if m.name not in self.models}
            self.notes += [n for n in notes if n not in self.notes]
        self.budget = Budget(store, self.settings)
        self.rate = Rate(self.settings.models_calls_hour)
        self.seals = Seals(settings.models_secret)
        self.slots = threading.BoundedSemaphore(max(1, settings.ai_max_concurrency))
        self.canary = "ref-" + secrets.token_hex(6)
        # The machine of the settings, and the one a server plays when it belongs to the fictional company:
        # its name is public, and the seed of the company has no business here.
        company = replace(self.settings, hostname=self.settings.world_host, domain=DOMAIN)
        personas = [Persona(self.settings), Persona(company)]
        self.machine = fingerprint(personas[0])
        self.system = {(fingerprint(p), f): system_prompt(p, self.canary, f) for p in personas for f in (True, False)}  # fmt: skip
        self.protected = protected(self.settings, personas[0])
        self.app = Starlette(
            routes=[
                Route("/v1/ask", self.ask, methods=["POST"]),
                Route("/v1/check", self.check, methods=["POST"]),
                Route("/health", lambda request: Response(status_code=204)),
            ]
        )

    async def sealed(self, request: HttpRequest) -> bytes | Response:
        """The body of a request that the server signed, or the refusal."""
        data = b""
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_BODY:
                return refusal(413, "refused", "too large")
        why = self.seals.refuse(request.headers.get("x-seal", ""), data)
        if why:  # the second reason passes by itself: it is no fault of the settings
            return refusal(401 if why == "seal refused" else 425, "error", why)
        return data

    async def check(self, request: HttpRequest) -> Response:
        """Do we agree? Same secret, same machine, same models. No model is called, nothing is spent."""
        data = await self.sealed(request)
        if isinstance(data, Response):
            return data
        try:
            body = json.loads(data)
            machine, names = body["machine"], body["models"]
            if not isinstance(machine, str) or not isinstance(names, list) or len(names) > 50:
                raise ValueError("machine or models")
        except (ValueError, KeyError, TypeError, RecursionError):
            return refusal(400, "refused", "malformed question")
        missing = [str(n)[:100] for n in names if str(n) not in self.models]
        return JSONResponse({"machine": (machine, False) in self.system, "missing": missing})

    async def ask(self, request: HttpRequest) -> Response:
        data = await self.sealed(request)
        if isinstance(data, Response):
            return data
        try:
            body = json.loads(data)
            question, visitor, name = valid(body["question"]), body["visitor"], body["model"]
            if not isinstance(visitor, str) or not isinstance(name, str) or len(visitor) > 64:
                raise ValueError("visitor or model")
        except (ValueError, KeyError, TypeError, RecursionError):
            return refusal(400, "refused", "malformed question")
        offer, machine = question["can_delegate"], str(body.get("machine"))
        if (machine, offer) not in self.system:
            return refusal(
                409, "error", "the server and the broker describe two different machines"
            )
        model = self.models.get(name)
        if model is None:
            return refusal(403, "error", "model not on the list")
        if not self.rate.take():
            return refusal(429, "error", "calls per hour")
        level, why = judge_question(question)
        if level:
            return JSONResponse(
                {"kind": "refused", "why": f"{KEPT}: {why}", "blocked": "question"}, 403
            )
        system, user = self.system[machine, offer], compose(question)
        limit = self.settings.ai_max_output_tokens
        if model.provider.spec.effort not in ("", "none"):
            limit += REASONING_HEADROOM
        worst = model.price.worst_case(len(system), len(user.encode()), limit)
        if not self.slots.acquire(blocking=False):
            return refusal(429, "refused", "too many calls at once")
        try:
            held = self.budget.reserve(visitor, worst)
        except BudgetExceeded as exc:
            self.slots.release()
            personal = "per IP" in str(exc)
            return refusal(429, "refused" if personal else "error", f"budget: {exc}")
        except BaseException:
            self.slots.release()
            raise
        call = Call(self, model, held, Request(system, user, limit, visitor), question)
        return Metered(call.lines(), media_type="application/x-ndjson", finish=call.finish)


class Call:
    """One answer of one model, checked before it leaves."""

    def __init__(self, broker: Broker, model: Model, held: Reservation, ask: Request, question: dict):  # fmt: skip
        self.broker, self.model, self.held, self.ask, self.question = broker, model, held, ask, question  # fmt: skip
        self.result, self.cancelled, self.closed = Result(), threading.Event(), False

    def lines(self) -> Iterator[bytes]:
        b = self.broker
        guard = Guard(
            self.question["command"],
            b.canary,
            extra=b.protected,
            given=given(self.question),
            lang=self.question["env"].get("LANG", ""),
        )
        deadline = time.monotonic() + b.settings.ai_total_timeout
        try:
            for piece in self.model.provider.stream(self.ask, self.result, self.cancelled):
                if time.monotonic() > deadline:
                    raise ProviderError("timeout")
                text = guard.feed(piece)
                if text:
                    yield line("text", v=text)
            text = guard.finish()
            status = "" if guard.status is None else f"[[exit:{guard.status}]]"
            if text or status:
                yield line("text", v=text + status)
        except Blocked as exc:
            if exc.reason != "run":
                yield line(
                    "error", kind="refused", why=f"blocked: {exc.reason}", blocked=exc.reason
                )
                return
            yield line("text", v="[[run]]")
        except ProviderError as exc:
            kind = "refused" if isinstance(exc, Refused) else "error"
            yield line("error", kind=kind, why=str(exc)[:100])
            return
        usage = self.result.final_usage
        counts = [usage.tokens_in, usage.cached, usage.cache_write, usage.tokens_out] if usage else None  # fmt: skip
        yield line("end", usage=counts, truncated=self.result.truncated)

    async def finish(self) -> None:
        """Whatever happened. Without a token count, the worst case stays on the account."""
        if self.closed:
            return
        self.closed = True
        self.cancelled.set()
        usage = self.result.final_usage
        self.broker.slots.release()
        self.broker.budget.settle(self.held, self.model.price.cost(usage) if usage else None)


def check_secret(settings: Settings) -> None:
    if len(settings.models_secret) < 24:
        raise ConfigError("HONEY_MODELS_SECRET: 24 characters or more, the same for the server and the broker")  # fmt: skip


def own_database(settings: Settings) -> Settings:
    """models.db, beside HONEY_DB_PATH: never the database of the exposed server."""
    return replace(settings, db_path=str(Path(settings.db_path).with_name("models.db")))


def run(settings: Settings) -> None:
    import uvicorn

    if settings.models_host not in LOOPBACK and not settings.models_allow_remote:
        raise ConfigError("the broker only listens on localhost unless HONEY_MODELS_ALLOW_REMOTE=1")
    harden(settings.allow_root)
    check_secret(settings)
    settings = own_database(settings)
    store = Store(settings)
    store.purge()
    broker = Broker(settings, store)
    for note in broker.notes:
        print(f"  {note}")
    if not broker.models:
        raise ConfigError("no usable model: see HONEY_AI_MODELS and the keys")
    print(f"Models on {settings.models_host}:{settings.models_port}: {', '.join(broker.models)}")
    print(f"  caps: {settings.budget_global_day:g} USD a day, {settings.budget_global_month:g} a month, {settings.models_calls_hour} calls an hour", flush=True)  # fmt: skip
    uvicorn.run(broker.app, host=settings.models_host, port=settings.models_port, log_level="warning", server_header=False, limit_concurrency=64)  # fmt: skip
