"""Stands between the box and the model provider, and is the only one to know the key.

The box sends a pass for one run. The relay checks it, removes everything that could open another way
out (tools run by the provider, addresses to fetch), imposes the model and the caps, then adds the key.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from ..ai.pricing import Price, price_of
from ..ai.providers import ModelSpec, Usage
from ..config import ConfigError, Settings
from ..store import Store
from . import tokens

MAX_BODY = 2 * 1024 * 1024
MAX_OUTPUT_TOKENS = 6000
ROUTES = {
    # harness: (provider, path in the box's request, upstream, limit field, allowed fields)
    "claude": ("anthropic", "/anthropic/v1/messages", "https://api.anthropic.com/v1/messages", "max_tokens",
               {"model", "messages", "system", "max_tokens", "stream", "stop_sequences", "tools", "tool_choice", "thinking", "output_config"}),
    "codex": ("openai", "/openai/v1/responses", "https://api.openai.com/v1/responses", "max_output_tokens",
              {"model", "input", "instructions", "max_output_tokens", "stream", "tools", "tool_choice", "reasoning", "text", "parallel_tool_calls", "include", "prompt_cache_key"}),
}  # fmt: skip
MAX_OPEN = 2  # requests of one run at the same time


class RequestRefused(Exception):
    pass


def spec_of(settings: Settings) -> tuple[ModelSpec, Price]:
    if settings.director not in ROUTES:
        raise ConfigError("the relay serves HONEY_DIRECTOR=claude or codex")
    spec = ModelSpec.parse(settings.director_model)
    if spec.provider != ROUTES[settings.director][0]:
        raise ConfigError(f"HONEY_DIRECTOR_MODEL must be {ROUTES[settings.director][0]}:model for this director")  # fmt: skip
    price = price_of(spec, settings, False)
    if price is None:
        raise ConfigError(f"{spec.name}: unknown price, set HONEY_AI_PRICES")
    return spec, price


def plain(value) -> bool:
    """Text, or a list of blocks of text."""
    if isinstance(value, str):
        return True
    kinds = ("text", "input_text", "output_text", "refusal", "summary_text", "reasoning_text")
    return isinstance(value, list) and all(isinstance(b, dict) and b.get("type") in kinds and isinstance(b.get("text", b.get("refusal")), str) for b in value)  # fmt: skip


def known_message(m) -> bool:
    """Claude: only text, thinking and calls to our own tools. No image, file or address: the provider

    would fetch some of them, and their cost cannot be told from their size.
    """
    if not isinstance(m, dict) or m.get("role") not in ("user", "assistant", "system"):
        return False
    if isinstance(m.get("content"), str):
        return True
    for b in m["content"] if isinstance(m.get("content"), list) else [None]:
        kind = b.get("type") if isinstance(b, dict) else None
        if kind == "tool_result":
            if not plain(b.get("content") or ""):
                return False
        elif kind not in ("text", "tool_use", "thinking", "redacted_thinking"):
            return False
    return True


def known_item(item) -> bool:
    """Codex: the same rule for the items of the Responses API."""
    kind = item.get("type", "message") if isinstance(item, dict) else None
    if kind == "message":
        return plain(item.get("content") or "")
    if kind in ("function_call_output", "custom_tool_call_output"):
        return plain(item.get("output") or "")
    return kind in ("function_call", "custom_tool_call", "reasoning")


def same_price(value):
    """Longer cache times cost more than the price list says: keep the ordinary one."""
    if isinstance(value, list):
        return [same_price(v) for v in value]
    if isinstance(value, dict):
        return {k: {"type": "ephemeral"} if k == "cache_control" and v else same_price(v) for k, v in value.items()}  # fmt: skip
    return value


def local_tool(tool: dict, kinds: tuple) -> bool:
    """Run by the agent program in the box, not by the provider."""
    if tool.get("type") == "namespace":  # a group of functions, as Codex sends for MCP servers
        inside = tool.get("tools")
        return isinstance(inside, list) and all(isinstance(t, dict) and t.get("type") in ("function", "custom") for t in inside)  # fmt: skip
    return tool.get("type") in kinds


def clean(body, harness: str, model: str) -> dict:
    """What may leave. Unknown fields are dropped: a new feature of the provider is not a new door."""
    _, _, _, limit, allowed = ROUTES[harness]
    if not isinstance(body, dict):
        raise RequestRefused("not an object")
    out = {k: v for k, v in body.items() if k in allowed}
    if harness == "claude":
        messages, system = out.get("messages"), out.get("system") or ""
        good = isinstance(messages, list) and all(map(known_message, messages)) and plain(system)
    else:
        items = out.get("input") or ""
        good = plain(items) or isinstance(items, list) and all(map(known_item, items))
        good = good and isinstance(out.get("instructions") or "", str)
    if not good:
        raise RequestRefused("only text and tool calls go through")
    kinds = (None, "custom") if harness == "claude" else ("function", "custom")
    offered = out.get("tools") or []
    if not isinstance(offered, list):
        raise RequestRefused("tools")
    # Search, fetch, code execution and remote connectors run at the provider, which has the Internet.
    out["tools"] = [t for t in offered if isinstance(t, dict) and local_tool(t, kinds)]
    choice = out.get("tool_choice")
    names = {t.get("name") for t in out["tools"]}
    if isinstance(choice, dict) and choice.get("name") not in names and choice.get("type") not in ("auto", "any", "none"):  # fmt: skip
        out.pop("tool_choice")
    if not out["tools"]:
        out.pop("tools")
        out.pop("tool_choice", None)
    out = same_price(out)
    out["model"] = model
    wanted = body.get(limit)
    out[limit] = min(wanted, MAX_OUTPUT_TOKENS) if isinstance(wanted, int) and wanted > 0 else MAX_OUTPUT_TOKENS  # fmt: skip
    if harness == "codex":
        out["store"] = False
    return out


def token_bound(data: bytes) -> float:
    """No tokenizer in use makes more tokens than this out of a request."""
    plain = sum(1 for b in data if b < 128)
    return plain / 1.5 + (len(data) - plain)


class Meter:
    """Reads the token counts out of the provider's stream as it goes by."""

    def __init__(self, harness: str):
        self.harness, self.rest = harness, b""
        self.usage: Usage | None = None
        self.started: dict = {}

    def feed(self, chunk: bytes) -> None:
        *lines, self.rest = (self.rest + chunk).split(b"\n")
        self.rest = self.rest[-MAX_BODY:]
        for line in lines:
            if line.startswith(b"data:"):
                self.read(line[5:])

    def read(self, text: bytes) -> None:
        try:
            event = json.loads(text)
        except ValueError:
            return
        if not isinstance(event, dict):
            return
        try:
            if self.harness == "claude":
                kind = event.get("type")
                if kind == "message_start":
                    self.started = event["message"]["usage"]
                elif kind == "message_delta":
                    self.usage = self.anthropic({**self.started, **event.get("usage", {})})
                elif kind == "message":
                    self.usage = self.anthropic(event["usage"])
            else:
                answer = event.get("response", event)
                if answer.get("usage"):
                    u = answer["usage"]
                    details = u.get("input_tokens_details") or {}
                    self.usage = Usage(u["input_tokens"], details.get("cached_tokens") or 0, details.get("cache_write_tokens") or 0, u["output_tokens"])  # fmt: skip
        except (KeyError, TypeError, AttributeError):
            return

    @staticmethod
    def anthropic(u: dict) -> Usage:
        cached, written = u.get("cache_read_input_tokens") or 0, u.get("cache_creation_input_tokens") or 0  # fmt: skip
        return Usage(u["input_tokens"] + cached + written, cached, written, u["output_tokens"])


@dataclass
class Hold:
    """Money set aside for one request."""

    run: str
    scopes: tuple[str, str]
    amount: float
    day: str
    closed: bool = False


class Metered(StreamingResponse):
    """Settles the account even if the box hangs up before the first byte."""

    def __init__(self, *args, finish, **more):
        super().__init__(*args, **more)
        self.finish = finish

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self.finish()


class Relay:
    def __init__(self, settings: Settings, store: Store, client: httpx.AsyncClient | None = None):
        self.settings, self.store = settings, store
        self.spec, self.price = spec_of(settings)
        self.key = settings.secrets.get("HONEY_DIRECTOR_API_KEY", "")
        if not self.key:
            raise ConfigError("HONEY_DIRECTOR_API_KEY is missing")
        others = {v for k, v in settings.secrets.items() if k.endswith("_API_KEY") and k != "HONEY_DIRECTOR_API_KEY"}  # fmt: skip
        if self.key in others:
            raise ConfigError("HONEY_DIRECTOR_API_KEY must be a key of its own, with its own limit at the provider")  # fmt: skip
        if len(settings.director_secret) < 24:
            raise ConfigError("HONEY_DIRECTOR_SECRET: 24 characters or more")
        self.client = client or httpx.AsyncClient(timeout=httpx.Timeout(120, connect=10), follow_redirects=False)  # fmt: skip
        self.lock = threading.RLock()
        self.pending: dict[tuple[str, str], float] = {}
        self.open: dict[str, int] = {}
        path = ROUTES[settings.director][1]
        self.app = Starlette(
            routes=[
                Route(path, self.forward, methods=["POST"]),
                Route("/spent", self.spent),
                Route("/health", lambda request: Response(status_code=204)),
            ]
        )

    # --- money. Reservations are kept by day, so that a leak could not outlive it.
    def used(self, scope: str, day: str = "") -> float:
        waiting = sum(v for (name, d), v in self.pending.items() if name == scope and d.startswith(day))  # fmt: skip
        return self.store.spent(scope, day) + waiting

    def reserve(self, run: dict, amount: float) -> Hold | str:
        day = time.strftime("%Y-%m-%d", time.gmtime())
        scopes = ("run:" + run["run"], "director")
        with self.lock:
            if self.open.get(run["run"], 0) >= MAX_OPEN:
                return "too many requests at once"
            if self.used(scopes[0]) + amount > min(run["usd"], self.settings.director_usd_run):
                return "cap of the run reached"
            if self.used("director", day) + amount > self.settings.director_usd_day:
                return "cap of the day reached"
            self.open[run["run"]] = self.open.get(run["run"], 0) + 1
            for scope in scopes:
                self.pending[scope, day] = self.pending.get((scope, day), 0.0) + amount
        return Hold(run["run"], scopes, amount, day)

    def settle(self, hold: Hold, usage: Usage | None) -> None:
        """Once per request, whatever happened. Without a token count, the reservation stands."""
        with self.lock:
            if hold.closed:
                return
            hold.closed = True
            self.store.add_spend(list(hold.scopes), self.price.cost(usage) if usage else hold.amount, hold.day)  # fmt: skip
            for scope in hold.scopes:
                left = self.pending.get((scope, hold.day), 0.0) - hold.amount
                if left > 1e-12:
                    self.pending[scope, hold.day] = left
                else:
                    self.pending.pop((scope, hold.day), None)
            self.open[hold.run] -= 1
            if not self.open[hold.run]:
                del self.open[hold.run]

    # --- requests
    def run_of(self, request: Request) -> dict | None:
        return tokens.check(self.settings.director_secret, "relay", tokens.bearer(request.headers))

    async def spent(self, request: Request) -> Response:
        run = self.run_of(request)
        if run is None:
            return refusal(401, "pass refused")
        return JSONResponse({"usd": self.used("run:" + run["run"])})

    async def forward(self, request: Request) -> Response:
        run = self.run_of(request)
        if run is None:
            return refusal(401, "pass refused")
        data = b""
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_BODY:
                return refusal(413, "too large")
        harness = self.settings.director
        provider, _path, upstream, limit, _ = ROUTES[harness]
        try:
            body = clean(json.loads(data), harness, self.spec.model)
        except (ValueError, RecursionError):
            return refusal(400, "not JSON")
        except RequestRefused as exc:
            return refusal(403, str(exc))
        payload = json.dumps(body).encode()
        rate = max(self.price.tokens_in, self.price.write)
        amount = (token_bound(payload) * rate + body[limit] * self.price.out) / 1e6
        hold = self.reserve(run, amount)
        if isinstance(hold, str):
            return refusal(403, hold)
        # Headers are written here, never copied: the box cannot add one.
        headers = {"content-type": "application/json"}
        if provider == "anthropic":
            headers |= {"x-api-key": self.key, "anthropic-version": "2023-06-01"}
        else:
            headers["authorization"] = "Bearer " + self.key
        url = self.settings.secrets.get("HONEY_DIRECTOR_BASE_URL") or upstream
        answer = None
        try:
            sent = self.client.build_request("POST", url, content=payload, headers=headers)
            answer = await self.client.send(sent, stream=True)
            if answer.status_code != 200:
                self.settle(hold, Usage())
                await answer.aclose()
                # The provider's own text may name the account: only the number goes through.
                return refusal(answer.status_code, f"the provider answered {answer.status_code}")
        except httpx.HTTPError:
            self.settle(hold, None)
            return refusal(502, "the provider does not answer")
        except BaseException:  # the box hung up: count, then let go
            self.settle(hold, None)
            raise
        meter = Meter(harness)

        async def stream():
            whole = b""
            async for chunk in answer.aiter_bytes():
                meter.feed(chunk)
                whole = whole + chunk if not body.get("stream") else b""
                yield chunk
            meter.read(whole or meter.rest.removeprefix(b"data:"))

        async def finish() -> None:
            self.settle(hold, meter.usage)
            await answer.aclose()

        kind = answer.headers.get("content-type", "application/json").split(";")[0]
        return Metered(stream(), media_type=kind, finish=finish)


def refusal(status: int, message: str) -> Response:
    return JSONResponse({"type": "error", "error": {"type": "relay", "message": message}}, status)


def run(settings: Settings) -> None:
    import uvicorn

    if settings.relay_host not in ("127.0.0.1", "::1", "localhost") and not settings.director_allow_remote:  # fmt: skip
        raise ConfigError(
            "the relay only listens on localhost unless HONEY_DIRECTOR_ALLOW_REMOTE=1"
        )
    relay = Relay(settings, Store(settings))
    print(f"Relay for {relay.spec.name} on {settings.relay_host}:{settings.relay_port}")
    uvicorn.run(relay.app, host=settings.relay_host, port=settings.relay_port, log_level="warning", server_header=False)  # fmt: skip
