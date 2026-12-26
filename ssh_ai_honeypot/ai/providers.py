"""Streaming clients for the model providers, over plain HTTP.

One small client per wire protocol instead of three vendor SDKs: a single timeout discipline,
no hidden retries, and far less code on an exposed machine. Request shapes were taken from the
official documentation on 2026-12-25 (links in docs/*/model-study.md).
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from ..config import ConfigError, Settings
from ..director.tokens import seal


class ProviderError(Exception):
    """The provider failed; another one may be tried."""


class Refused(ProviderError):
    """The provider or its safety layer declined to answer, or our broker did."""

    blocked = ""  # what the filter of the broker found in the answer


class Misconfigured(ProviderError):
    """The broker will refuse everything until the operator changes a setting."""


@dataclass
class Usage:
    tokens_in: int = 0  # total prompt tokens, cached ones included
    cached: int = 0
    cache_write: int = 0
    tokens_out: int = 0  # reasoning tokens included

    def as_tuple(self) -> tuple[int, int, int]:
        return self.tokens_in, self.cached, self.tokens_out


@dataclass
class Request:
    system: str
    user: str
    max_tokens: int
    source: str = ""  # pseudonymous id of the visitor, for provider abuse handling
    question: dict = field(default_factory=dict)  # the facts, for the broker, which writes the rest
    machine: str = ""  # what the broker must believe to be describing


@dataclass
class Result:
    usage: Usage | None = None
    truncated: bool = False
    final: bool = False

    @property
    def final_usage(self) -> Usage | None:
        """None until the provider has sent its last count: a partial one would be too low."""
        return self.usage if self.final else None


@dataclass(frozen=True)
class ModelSpec:
    provider: str
    model: str
    effort: str = ""  # "", none, minimal, low, medium, high

    @property
    def name(self) -> str:
        return f"{self.provider}:{self.model}"

    @classmethod
    def parse(cls, text: str) -> ModelSpec:
        body, _, effort = text.strip().partition("@")
        provider, colon, model = body.partition(":")
        if not colon or not model or provider not in PROVIDERS:
            known = ", ".join(sorted(PROVIDERS))
            raise ConfigError(f"HONEY_AI_MODELS: {text!r} is not provider:model ({known})")
        return cls(provider, model, effort)


# provider -> (protocol, default base URL, key variable, base URL variable)
PROVIDERS = {
    "openai": ("responses", "https://api.openai.com/v1", "OPENAI_API_KEY", "OPENAI_BASE_URL"),
    "anthropic": ("anthropic", "https://api.anthropic.com", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"),
    "google": ("google", "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY", "GEMINI_BASE_URL"),
    "groq": ("chat", "https://api.groq.com/openai/v1", "GROQ_API_KEY", "GROQ_BASE_URL"),
    "cerebras": ("chat", "https://api.cerebras.ai/v1", "CEREBRAS_API_KEY", "CEREBRAS_BASE_URL"),
    "fireworks": ("chat", "https://api.fireworks.ai/inference/v1", "FIREWORKS_API_KEY", "FIREWORKS_BASE_URL"),
    "together": ("chat", "https://api.together.ai/v1", "TOGETHER_API_KEY", "TOGETHER_BASE_URL"),
    "local": ("chat", "http://127.0.0.1:11434/v1", "", "LOCAL_BASE_URL"),
    "fake": ("fake", "http://127.0.0.1", "", "FAKE_BASE_URL"),
    "compat": ("chat", "", "COMPAT_API_KEY", "COMPAT_BASE_URL"),
}  # fmt: skip


MAX_BROKER = 256 * 1024  # characters in one answer of the broker

# name: (seconds before the first word, lines, one answer in N looks wrong)
FAKE = {"fast": (0.01, 4, 0), "slow": (0.12, 4, 0), "odd": (0.02, 4, 3)}


@dataclass
class Provider:
    spec: ModelSpec
    base_url: str
    key: str
    client: httpx.Client = field(repr=False)
    protocol: str = "chat"

    def _fake(self, request: Request, result: Result, cancelled) -> Iterator[str]:
        """No network, no intelligence: scripted answers to test the machinery. See FAKE."""
        first, pieces, odd = FAKE.get(self.spec.model, FAKE["fast"])
        if cancelled.wait(first):
            return
        seed = sum(map(ord, str(request.question.get("command"))))
        if odd and seed % odd == 0:
            yield "Error: unexpected end of simulated stream\n"
        for i in range(pieces):
            yield f"{self.spec.model} line {i}\n"
        yield "[[exit:0]]"
        result.usage = Usage(len(request.system + request.user) // 4, 0, 0, pieces * 5)
        result.final = True

    def stream(self, request: Request, result: Result, cancelled: threading.Event) -> Iterator[str]:
        """Yield text pieces and fill `result`. Raises ProviderError on any failure."""
        if self.protocol == "fake":
            yield from self._fake(request, result, cancelled)
            return
        if self.protocol == "broker":
            yield from self._broker(request, result, cancelled)
            return
        url, headers, body = getattr(self, f"_{self.protocol}_request")(request)
        handle: Callable = getattr(self, f"_{self.protocol}_event")
        try:
            with self.client.stream("POST", url, headers=headers, json=body) as response:
                if response.status_code != 200:
                    response.read()
                    raise self._http_error(response)
                for event in sse(response, cancelled):
                    text = handle(event, result)
                    if text:
                        yield text
        except httpx.TimeoutException as exc:
            raise ProviderError("timeout") from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"{type(exc).__name__}") from exc

    def _broker(self, r: Request, result: Result, cancelled: threading.Event) -> Iterator[str]:
        """The facts go to our own process, which has the keys. See broker.py."""
        body = {"model": self.spec.name, "visitor": r.source, "machine": r.machine, "question": r.question}  # fmt: skip
        data = json.dumps(body).encode()
        headers = {"content-type": "application/json", "x-seal": seal(self.key, data)}
        size = 0
        try:
            with self.client.stream("POST", f"{self.base_url}/v1/ask", headers=headers, content=data) as response:  # fmt: skip
                if response.status_code != 200:
                    raise told(json.loads(response.read()[:2000]), response.status_code)
                for text in response.iter_lines():
                    size += len(text)
                    if cancelled.is_set():
                        return
                    if size > MAX_BROKER:
                        raise ProviderError("broker: too long")
                    event = json.loads(text)
                    if event["t"] == "text":
                        yield str(event["v"])
                    elif event["t"] == "end":
                        if event["usage"]:
                            result.usage, result.final = Usage(*map(int, event["usage"])), True
                        result.truncated = bool(event["truncated"])
                        return
                    else:
                        raise told(event)
            raise ProviderError("broker: cut short")
        except httpx.TimeoutException as exc:
            raise ProviderError("timeout") from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"broker: {type(exc).__name__}") from exc
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ProviderError("broker: malformed answer") from exc

    def _http_error(self, response: httpx.Response) -> ProviderError:
        """Keep the provider's error code only: messages may echo the prompt or the key."""
        code = ""
        try:
            error = response.json().get("error", {})
            code = str(error.get("code") or error.get("type") or "")[:60]
        except (ValueError, AttributeError):
            pass
        blocked = {"cyber_policy", "safety", "jailbreak", "prohibited_content", "blocklist"}
        kind = Refused if code in blocked else ProviderError
        return kind(f"HTTP {response.status_code} {code}".strip())

    # --- OpenAI Responses API
    def _responses_request(self, r: Request):
        effort = self.spec.effort or "none"
        body = {
            "model": self.spec.model,
            # `instructions` are no longer cached by recent models: the fixed part goes first here.
            "input": [
                {"role": "developer", "content": r.system},
                {"role": "user", "content": r.user},
            ],
            "reasoning": {"effort": effort},
            "max_output_tokens": max(16, r.max_tokens),
            "store": False,
            "stream": True,
            "stream_options": {"include_obfuscation": False},
        }
        if r.source:
            body["safety_identifier"] = r.source
        return f"{self.base_url}/responses", {"Authorization": f"Bearer {self.key}"}, body

    def _responses_event(self, event: dict, result: Result) -> str:
        kind = event.get("type", "")
        if kind == "response.output_text.delta":
            return event.get("delta", "")
        if kind.startswith("response.refusal"):
            raise Refused("refusal")
        if kind == "error":
            code = str(event.get("code") or "error")
            raise (Refused if "policy" in code else ProviderError)(code[:60])
        if kind in ("response.completed", "response.incomplete", "response.failed"):
            response = event.get("response") or {}
            u = response.get("usage") or {}
            if u:
                details = u.get("input_tokens_details") or {}
                result.usage = Usage(
                    u.get("input_tokens", 0),
                    details.get("cached_tokens", 0) or 0,
                    details.get("cache_write_tokens", 0) or 0,
                    u.get("output_tokens", 0),
                )
                result.final = True
            if kind == "response.failed":
                code = str((response.get("error") or {}).get("code") or "failed")
                raise (Refused if "policy" in code else ProviderError)(code[:60])
            result.truncated = kind == "response.incomplete"
        return ""

    # --- Anthropic Messages API
    def _anthropic_request(self, r: Request):
        effort = self.spec.effort or "none"
        body = {
            "model": self.spec.model,
            "max_tokens": r.max_tokens,
            "system": [{"type": "text", "text": r.system, "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": r.user}],
            "stream": True,
        }
        if effort == "none":
            body["thinking"] = {"type": "disabled"}  # rejected by models that always think
        else:
            body["output_config"] = {"effort": "low" if effort == "minimal" else effort}
        if r.source:
            body["metadata"] = {"user_id": r.source}
        headers = {"x-api-key": self.key, "anthropic-version": "2023-06-01"}
        return f"{self.base_url}/v1/messages", headers, body

    def _anthropic_event(self, event: dict, result: Result) -> str:
        kind = event.get("type")
        if kind == "content_block_delta":
            delta = event.get("delta") or {}
            return delta.get("text", "") if delta.get("type") == "text_delta" else ""
        if kind == "error":
            raise ProviderError(str((event.get("error") or {}).get("type"))[:60])
        if kind in ("message_start", "message_delta"):
            message = event.get("message") or event
            u = message.get("usage") or {}
            use = result.usage or Usage()
            if u.get("input_tokens") is not None:
                use.cached = u.get("cache_read_input_tokens") or 0
                use.cache_write = u.get("cache_creation_input_tokens") or 0
                use.tokens_in = u["input_tokens"] + use.cached + use.cache_write
            use.tokens_out = u.get("output_tokens") or use.tokens_out
            result.usage = use
            reason = (event.get("delta") or {}).get("stop_reason")
            result.final = result.final or reason is not None
            if reason == "refusal":
                raise Refused("refusal")
            result.truncated = reason == "max_tokens"
        return ""

    # --- Google Interactions API
    def _google_request(self, r: Request):
        body = {
            "model": self.spec.model,
            "input": r.user,
            "system_instruction": r.system,
            "generation_config": {
                "max_output_tokens": r.max_tokens,
                "thinking_level": self.spec.effort.replace("none", "minimal") or "minimal",
            },
            "store": False,
            "stream": True,
        }
        return f"{self.base_url}/interactions", {"x-goog-api-key": self.key}, body

    def _google_event(self, event: dict, result: Result) -> str:
        kind = event.get("event_type")
        if kind == "step.delta":
            delta = event.get("delta") or {}
            return delta.get("text", "") if delta.get("type") == "text" else ""
        if kind == "error" or "error" in event:
            code = str((event.get("error") or {}).get("code"))[:60]
            blocked = ("safety", "jailbreak", "prohibited_content", "blocklist", "recitation")
            raise (Refused if code in blocked else ProviderError)(code)
        if kind == "interaction.completed":
            done = event.get("interaction") or {}
            u = done.get("usage") or {}
            result.usage = Usage(
                u.get("total_input_tokens", 0) or 0,
                u.get("total_cached_tokens", 0) or 0,
                0,
                (u.get("total_output_tokens", 0) or 0) + (u.get("total_thought_tokens", 0) or 0),
            )
            result.final = bool(u)
            result.truncated = done.get("status") == "incomplete"
            if done.get("status") in ("failed", "cancelled"):
                raise ProviderError(done["status"])
        return ""

    # --- OpenAI-compatible chat completions (fast hosts, local servers)
    def _chat_request(self, r: Request):
        body = {
            "model": self.spec.model,
            "messages": [
                {"role": "system", "content": r.system},
                {"role": "user", "content": r.user},
            ],
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        limit = (
            "max_tokens" if self.spec.provider in ("local", "compat") else "max_completion_tokens"
        )
        body[limit] = r.max_tokens
        if self.spec.effort:
            body["reasoning_effort"] = self.spec.effort
        headers = {"Authorization": f"Bearer {self.key}"} if self.key else {}
        return f"{self.base_url}/chat/completions", headers, body

    def _chat_event(self, event: dict, result: Result) -> str:
        if event.get("error"):
            raise ProviderError(str((event["error"] or {}).get("code") or "error")[:60])
        u = event.get("usage") or (event.get("x_groq") or {}).get("usage")
        if u:
            details = u.get("prompt_tokens_details") or {}
            cached = details.get("cached_tokens") or 0
            result.usage = Usage(
                u.get("prompt_tokens", 0), cached, 0, u.get("completion_tokens", 0)
            )
            result.final = True
        choices = event.get("choices") or []
        if not choices:
            return ""
        reason = choices[0].get("finish_reason")
        if reason == "content_filter":
            raise Refused("content_filter")
        result.truncated = result.truncated or reason == "length"
        # `reasoning` / `reasoning_content` deltas are ignored on purpose.
        return (choices[0].get("delta") or {}).get("content") or ""


def told(event: dict, status: int = 200) -> ProviderError:
    """What went wrong, in the words of the broker."""
    kind = Refused if event.get("kind") == "refused" else ProviderError
    if kind is ProviderError and status in (401, 403, 409):
        kind = Misconfigured
    exc = kind(f"broker: {str(event.get('why'))[:100]}")
    if kind is Refused:
        exc.blocked = str(event.get("blocked") or "")[:40]
    return exc


def sse(response: httpx.Response, cancelled: threading.Event) -> Iterator[dict]:
    """Decode a server-sent event stream into JSON objects."""
    for line in response.iter_lines():
        if cancelled.is_set():
            return
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if not data or data == "[DONE]":
            continue
        try:
            event = json.loads(data)
        except ValueError as exc:
            raise ProviderError("invalid stream") from exc
        if isinstance(event, dict):
            yield event


def disagreements(settings: Settings, machine: str, client: httpx.Client) -> list[str]:
    """What keeps the broker from answering this server, asked of the broker itself. No model is called."""
    chains = [settings.ai_models, *(x.partition("=")[2] for x in settings.experiment.split(";"))]
    texts = [m.strip() for chain in chains for m in chain.split(",") if m.strip() not in ("", "none")]  # fmt: skip
    names = list(dict.fromkeys(ModelSpec.parse(m).name for m in texts))
    data = json.dumps({"machine": machine, "models": names}).encode()
    url = settings.models_url.rstrip("/")
    try:
        for wait in (1.1, 1.1, 0):  # 425: it knows our secret, and started this very second
            headers = {"content-type": "application/json", "x-seal": seal(settings.models_secret, data)}  # fmt: skip
            response = client.post(f"{url}/v1/check", headers=headers, content=data)
            if response.status_code != 425:
                break
            time.sleep(wait)
        if response.status_code == 401:
            return ["HONEY_MODELS_SECRET is not the same on both sides, or their clocks differ by more than a minute"]  # fmt: skip
        answer = response.json() if response.status_code == 200 else {}
        if response.status_code == 425:
            return ["it takes our requests for older than itself: look at the clocks of both sides"]
        same, missing = answer["machine"], [str(x)[:100] for x in answer["missing"]]
    except httpx.HTTPError as exc:
        return [f"nobody answers at {url} ({type(exc).__name__})"]
    except (ValueError, KeyError, TypeError, AttributeError):
        return [f"{url} is not a broker of this version (HTTP {response.status_code})"]
    out = []
    if same is not True:
        out.append("it describes another machine: give both the same HONEY_HOSTNAME, HONEY_DOMAIN, HONEY_SYSTEM_PROMPT and HONEY_WORLD_HOST")  # fmt: skip
    if missing:
        out.append(f"it does not offer {', '.join(missing)}: see its HONEY_AI_MODELS, keys and prices")  # fmt: skip
    return out


def is_local(url: str) -> bool:
    return (urlsplit(url).hostname or "") in {"127.0.0.1", "localhost", "::1"}


def build_provider(spec: ModelSpec, settings: Settings, client: httpx.Client) -> Provider | None:
    """None when the key is missing: the model is skipped, never guessed."""
    protocol, default_url, key_name, url_name = PROVIDERS[spec.provider]
    if settings.models_url:
        return Provider(spec, settings.models_url.rstrip("/"), settings.models_secret, client, "broker")  # fmt: skip
    base = settings.secrets.get(url_name, default_url).rstrip("/")
    key = settings.secrets.get(key_name, "") if key_name else ""
    if not base:
        raise ConfigError(f"{url_name} is required for {spec.name}")
    parts = urlsplit(base)
    if parts.scheme != "https" and not is_local(base) and key:
        raise ConfigError(f"{url_name}: refusing to send a key over plain HTTP")
    if not key and not is_local(base):
        return None
    return Provider(spec, base, key, client, protocol)


def http_client(settings: Settings) -> httpx.Client:
    first = settings.ai_first_token_timeout
    return httpx.Client(
        timeout=httpx.Timeout(first, connect=min(2.0, first)),
        limits=httpx.Limits(max_keepalive_connections=8, keepalive_expiry=300),
        headers={"User-Agent": "ssh-ai-honeypot"},
        follow_redirects=False,
        trust_env=False,
    )
