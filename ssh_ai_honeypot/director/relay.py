"""Stands between the box and the model provider, and is the only one to know the key.

The box sends a pass for one run. The relay checks it, removes everything that could open another way
out (tools run by the provider, addresses to fetch), imposes the model and the caps, then adds the key.
"""

from __future__ import annotations

import json
import threading
import time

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
FETCHED = {"image", "document", "input_image", "input_file", "video", "audio"}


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


def fetches(value, depth: int = 0) -> bool:
    """Does something here ask the provider to fetch an address or a stored file?"""
    if depth > 40:
        return True
    if isinstance(value, list):
        return any(fetches(v, depth + 1) for v in value)
    if not isinstance(value, dict):
        return False
    if value.get("type") in FETCHED:
        source = value.get("source")
        if isinstance(source, dict) and source.get("type") not in ("base64", "text", "content"):
            return True
        for name in ("image_url", "file_url", "url", "file_id"):
            if value.get(name) and not str(value[name]).startswith("data:"):
                return True
    return any(fetches(v, depth + 1) for v in value.values())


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
    if fetches([out.get("messages"), out.get("system"), out.get("input")]):
        raise RequestRefused("content to fetch from an address")
    kinds = (None, "custom") if harness == "claude" else ("function", "custom")
    offered = out.get("tools") or []
    if not isinstance(offered, list):
        raise RequestRefused("tools")
    # Search, fetch, code execution and remote connectors run at the provider, which has the Internet.
    out["tools"] = [t for t in offered if isinstance(t, dict) and local_tool(t, kinds)]
    if not out["tools"]:
        out.pop("tools")
        out.pop("tool_choice", None)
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
        self.lock, self.pending = threading.Lock(), {}
        path = ROUTES[settings.director][1]
        self.app = Starlette(
            routes=[
                Route(path, self.forward, methods=["POST"]),
                Route("/spent", self.spent),
                Route("/health", lambda request: Response(status_code=204)),
            ]
        )

    # --- money
    def used(self, scope: str, period: str = "") -> float:
        return self.store.spent(scope, period) + self.pending.get(scope, 0.0)

    def reserve(self, run: dict, amount: float) -> str:
        day = time.strftime("%Y-%m-%d", time.gmtime())
        with self.lock:
            cap = min(run["usd"], self.settings.director_usd_run)
            if self.used("run:" + run["run"]) + amount > cap:
                return "cap of the run reached"
            if self.used("director", day) + amount > self.settings.director_usd_day:
                return "cap of the day reached"
            for scope in ("run:" + run["run"], "director"):
                self.pending[scope] = self.pending.get(scope, 0.0) + amount
        return ""

    def settle(self, run: dict, amount: float, usage: Usage | None) -> None:
        """Without a token count, the reservation stands."""
        cost = self.price.cost(usage) if usage else amount
        scopes = ["run:" + run["run"], "director"]
        with self.lock:
            self.store.add_spend(scopes, cost, time.strftime("%Y-%m-%d", time.gmtime()))
            for scope in scopes:
                left = self.pending.get(scope, 0.0) - amount
                if left > 1e-12:
                    self.pending[scope] = left
                else:
                    self.pending.pop(scope, None)

    # --- requests
    def run_of(self, request: Request) -> dict | None:
        return tokens.check(self.settings.director_secret, "relay", tokens.bearer(request.headers))

    async def spent(self, request: Request) -> Response:
        run = self.run_of(request)
        if run is None:
            return refusal(401, "pass refused")
        return JSONResponse({"usd": self.store.spent("run:" + run["run"], "")})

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
        problem = self.reserve(run, amount)
        if problem:
            return refusal(403, problem)
        # Headers are written here, never copied: the box cannot add one.
        headers = {"content-type": "application/json"}
        if provider == "anthropic":
            headers |= {"x-api-key": self.key, "anthropic-version": "2023-06-01"}
        else:
            headers["authorization"] = "Bearer " + self.key
        url = self.settings.secrets.get("HONEY_DIRECTOR_BASE_URL") or upstream
        try:
            sent = self.client.build_request("POST", url, content=payload, headers=headers)
            answer = await self.client.send(sent, stream=True)
        except httpx.HTTPError:
            self.settle(run, amount, None)
            return refusal(502, "the provider does not answer")
        if answer.status_code != 200:
            await answer.aclose()
            self.settle(run, amount, Usage())
            # The provider's own text may name the account: only the number goes through.
            return refusal(answer.status_code, f"the provider answered {answer.status_code}")
        meter = Meter(harness)

        async def stream():
            whole = b""
            try:
                async for chunk in answer.aiter_bytes():
                    meter.feed(chunk)
                    whole = whole + chunk if not body.get("stream") else b""
                    yield chunk
                meter.read(whole or meter.rest.removeprefix(b"data:"))
            finally:
                self.settle(run, amount, meter.usage)
                await answer.aclose()

        kind = answer.headers.get("content-type", "application/json").split(";")[0]
        return StreamingResponse(stream(), media_type=kind)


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
