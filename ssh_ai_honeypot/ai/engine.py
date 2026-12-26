"""Answers commands that the local emulation cannot: cache, then model, then a plausible error."""

from __future__ import annotations

import hashlib
import json
import queue
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from ..config import ConfigError, Settings
from ..limits import ip_unit
from ..persona import Persona, stable_int
from ..shell import External, Interrupted, Shell
from ..store import Store
from ..vfs import VfsError
from .budget import Budget, BudgetExceeded
from .cloak import MOST_SHOWN, Cloak, Torn
from .grammar import NoQuestion
from .guard import LEAK, Blocked, Guard
from .intent import CLEAR, HELD, KEPT, ORDER, judge_question
from .pricing import Price, default_effort, price_of
from .prompt import compose, everything, facts, fingerprint, question, system_prompt
from .providers import (
    Misconfigured,
    ModelSpec,
    Provider,
    ProviderError,
    Refused,
    Request,
    Result,
    build_provider,
    disagreements,
    http_client,
    is_local,
)

BREAKER_FAILURES = 3
BREAKER_SECONDS = 60
REASONING_HEADROOM = 600
DOUBTS = 3  # requests that read like a conversation, before a visitor loses the models


@dataclass
class Model:
    provider: Provider
    price: Price
    failures: int = 0
    open_until: float = 0.0

    @property
    def name(self) -> str:
        return self.provider.spec.name


@dataclass
class Attempt:
    """What happened with one model, for the log and the dashboard."""

    model: str
    ttft_ms: float | None = None
    total_ms: float = 0.0
    usage: tuple[int, int, int] | None = None
    cost: float = 0.0
    error: str | None = None
    blocked: str = ""  # what the filter found in the answer, here or in the broker


@dataclass
class Visitor:
    """The parts of the SSH session the engine needs."""

    sid: str
    ip: str
    arm: str | None = None  # experiment group
    source: str = "local"  # where the last answer came from, read by the command log
    sandbox: object | None = None
    cancelled: Callable[[], None] = field(default=lambda: None)
    spoke: bool = False  # wrote to the model instead of to the shell


def load_models(
    settings: Settings, client: httpx.Client, chain: str | None = None
) -> tuple[list[Model], list[str]]:
    """Usable models in order, and why the others were left out."""
    models, notes = [], []
    for text in filter(
        None, (m.strip() for m in (settings.ai_models if chain is None else chain).split(","))
    ):
        spec = ModelSpec.parse(text)
        if not spec.effort:
            spec = ModelSpec(spec.provider, spec.model, default_effort(spec))
        provider = build_provider(spec, settings, client)
        if provider is None:
            notes.append(f"{spec.name}: no API key, skipped")
            continue
        # Behind the broker, only these two are on a machine of ours: the address says nothing.
        near = spec.provider in ("local", "fake") if settings.models_url else is_local(provider.base_url)  # fmt: skip
        price = price_of(spec, settings, near)
        if price is None:
            notes.append(f"{spec.name}: unknown price, skipped (set HONEY_AI_PRICES)")
            continue
        models.append(Model(provider, price))
    return models, notes


TERMINAL = {"crontab", "vi", "vim", "vim.tiny", "nano", "editor", "visudo", "vipw", "watch", "screen", "script", "slabtop", "top"}  # fmt: skip
COMPILERS = {"gcc": "cc1", "cc": "cc1", "g++": "cc1plus", "c++": "cc1plus"}


def fallback(argv: list[str], persona: Persona, prefix: str = "-bash") -> tuple[str, int]:
    """A failure of the machine, not of the line: nothing here says that an option or a name is wrong.

    Nobody answered, so nobody knows whether it is. The same line always fails in the same way.
    """
    name = argv[0].rsplit("/", 1)[-1]
    if name in ("systemctl", "service", "journalctl", "loginctl", "hostnamectl", "timedatectl", "localectl"):  # fmt: skip
        return "Failed to connect to bus: Connection timed out\n", 1
    if name in ("apt", "apt-get", "dpkg"):
        pid = stable_int(persona.hostname + "apt", 900, 30000)
        return (
            "E: Could not get lock /var/lib/dpkg/lock-frontend. "
            f"It is held by process {pid} (unattended-upgr)\n"
            "N: Be aware that removing the lock file is not a solution and may break your system.\n"
            "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), "
            "is another process using it?\n",
            100,
        )
    if name in ("mysql", "mariadb", "mysqldump"):
        return "ERROR 1040 (08004): Too many connections\n", 1
    if name in TERMINAL:
        return "Error opening terminal: unknown.\n", 1
    if name in COMPILERS:
        return f"{name}: fatal error: Killed signal terminated program {COMPILERS[name]}\ncompilation terminated.\n", 1  # fmt: skip
    crash, status = ("Killed", 137) if name in ("python3", "perl", "php", "awk", "mawk", "make", "openssl", "git", "gpg") else ("Segmentation fault", 139)  # fmt: skip
    if "line" not in prefix:  # interactive
        return f"{crash}\n", status
    line = " ".join(argv)[:300].split("\n")[0]
    return f"{prefix}: {stable_int(line, 2000, 30000):5d} {crash:<23} {line}\n", status


READERS = {"objdump", "strings", "od", "xxd", "hexdump", "logrotate", "gpg", "iconv", "file", "nl", "pr", "fold", "tsort", "join", "readelf", "patch", "php", "nm", "size", "strip", "ldd", "sed", "awk", "sort", "uniq", "cut", "find", "sha1sum", "cmp"}  # fmt: skip


def absent(shell: Shell, argv: list[str]) -> tuple[str, int] | None:
    """A program that reads files, and one that does not exist: the true error, whatever the options."""
    name = argv[0].rsplit("/", 1)[-1]
    if name not in READERS:
        return None
    for word in argv[1:20]:
        if word.startswith(("/", "./", "../", "~")) and len(word) < 300 and "*" not in word:
            try:
                there = shell.vfs.exists(shell.path(word))
            except OSError:
                there = True
            if not there:
                return f"{name}: {word}: No such file or directory\n", 1
    return None


def parse_arms(text: str) -> dict[str, str]:
    """HONEY_EXPERIMENT="fast=groq:x;careful=openai:y,local:z". `none` means no model at all."""
    arms = {}
    for item in filter(None, (x.strip() for x in text.split(";"))):
        name, eq, chain = item.partition("=")
        if not eq or not re.fullmatch(r"[a-z0-9-]{1,30}", name):
            raise ConfigError(f"HONEY_EXPERIMENT: {item!r} is not name=models")
        arms[name] = "" if chain.strip() == "none" else chain
    if len(arms) == 1:
        raise ConfigError("HONEY_EXPERIMENT: at least two groups are needed to compare")
    return arms


def protected(settings: Settings, persona: Persona) -> str:
    """Parts of the prompt that no real command would print."""
    labels = ("Human users", "Not installed", "Running services", "Listening")
    lines = [x for x in persona.summary().splitlines() if x.startswith(labels)]
    return "\n".join([settings.extra_system_prompt, *lines])


class Engine:
    def __init__(
        self,
        settings: Settings,
        persona: Persona,
        store: Store,
        budget: Budget | None = None,
        models: list[Model] | None = None,
        sandbox=None,
    ):
        self.settings, self.persona, self.store = settings, persona, store
        self.budget = budget or Budget(store, settings)
        self.client = http_client(settings)
        self.notes: list[str] = []
        if models is None:
            models, self.notes = load_models(settings, self.client)
        self.models = models
        self.arms: dict[str, list[Model]] = {}
        for name, chain in parse_arms(settings.experiment).items():
            self.arms[name], notes = load_models(settings, self.client, chain)
            self.notes += [f"[{name}] {n}" for n in notes]
        self.sandbox = sandbox
        self.canary = "ref-" + secrets.token_hex(6)
        self.slots = threading.BoundedSemaphore(max(1, settings.ai_max_concurrency))
        self.private = protected(settings, persona)
        self.machine = fingerprint(persona)
        self.busy: dict[str, int] = {}
        self.busy_lock = threading.Lock()
        self.complained: set[str] = set()
        self.system = {flag: system_prompt(persona, self.canary, flag) for flag in (True, False)}

    def close(self) -> None:
        self.client.close()

    def complain(self, why: str) -> None:
        """Visitors only see ordinary errors: the operator must be told, once for each reason."""
        with self.busy_lock:
            if why in self.complained:
                return
            self.complained.add(why)
        print(f"[defect] models: {why}. No model answers until this is settled: see check-prod", flush=True)  # fmt: skip

    def disagreements(self) -> list[str]:
        """What is wrong between this server and its broker. Empty without a broker."""
        return disagreements(self.settings, self.machine, self.client) if self.settings.models_url else []  # fmt: skip

    def assign(self, ip: str) -> str | None:
        """Draw a group for a visitor. The draw is random between visitors and stable for one,

        or somebody who comes back would meet two different machines.
        """
        if not self.arms:
            return None
        key = f"{self.store.salt}|{self.settings.experiment}|{ip_unit(ip)}"
        draw = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big")
        return sorted(self.arms)[draw % len(self.arms)]

    def models_for(self, visitor: Visitor) -> list[Model]:
        return self.arms.get(visitor.arm, self.models) if visitor.arm else self.models

    # --- entry point used by the shell
    def answer(self, shell: Shell, request: External, visitor: Visitor) -> int:
        if shell.vfs.private:
            # The command, its input or the session may quote a file that the visitor sent: nothing
            # leaves this process, neither for a model nor for the VM.
            return self.alone(shell, request, visitor)
        if not self.models_for(visitor) and not self.sandbox:
            return self.alone(shell, request, visitor)
        if shell.vfs.muted:
            return self.alone(shell, request, visitor, f"{HELD}: earlier request")
        raw = facts(shell, request, False)
        cloak = Cloak(self.persona, shell.client, everything(raw))
        try:
            asked = question(raw, cloak)
        except NoQuestion as exc:  # an ordinary line, that no model could answer rightly
            return self.alone(shell, request, visitor, f"{HELD}: {exc}")
        level, why = judge_question(asked)
        if level != CLEAR:
            self.doubt(shell, visitor, level == ORDER)
            return self.alone(shell, request, visitor, f"{KEPT if level == ORDER else HELD}: {why}")  # fmt: skip
        eligible = None
        if self.sandbox and visitor.sandbox:
            eligible = self.sandbox.precheck(request, visitor)
        models = self.models_for(visitor)
        key = self.cache_key(shell, request, models, asked, cloak)
        hit = self.store.cache_get(key)
        if hit and self.sound(cloak.unsteady(hit["output"]), asked):
            visitor.source, text = "cache", cloak.show(cloak.unsteady(hit["output"]))[:MOST_SHOWN]
            request.io.out.write(text)
            self.store.add_answer(visitor.sid, request.line, "cache", hit["model"], 0.0, 0.0)
            return self.finish(shell, request, text, hit["status"], visitor)

        deadline = time.monotonic() + self.settings.ai_total_timeout
        unit = ip_unit(visitor.ip)
        if models and self.enter(unit):
            try:
                offer = asked | {"can_delegate": eligible is not None}
                outcome = self.try_models(shell, request, visitor, deadline, offer, cloak)
            finally:
                self.leave(unit)
            if outcome == "run":
                done = self.sandbox.run(eligible, request, visitor) if eligible else None
                if eligible is None:
                    self.sandbox_refusal(request, visitor)
                if done is not None:
                    visitor.source = "sandbox"
                    text, status = done
                    request.io.out.write(text)
                    return self.finish(shell, request, text, status, visitor)
                # The policy said no: ask again, this time without offering a delegation.
                left = time.monotonic() + self.settings.ai_first_token_timeout + 2
                outcome = self.try_models(shell, request, visitor, left, asked, cloak)
            if isinstance(outcome, tuple):
                text, status, model, kept = outcome
                visitor.source = "model"
                if kept is not None:
                    self.store.cache_put(key, cloak.steady(kept), status, model)
                return self.finish(shell, request, text, status, visitor)
        return self.alone(shell, request, visitor)

    def sound(self, output: str, asked: dict) -> bool:
        """An answer kept from another time is judged again, by the rules of today."""
        guard = Guard(
            asked["command"],
            self.canary,
            extra=self.private,
            given=asked["stdin"],
            lang=asked["lang"],
        )
        try:
            guard.feed(output)
            guard.finish()
        except Blocked:
            return False
        return True

    def doubt(self, shell: Shell, visitor: Visitor, sure: bool) -> None:
        """Attacks take several tries: a visitor who speaks to the model loses it, as long as we know them."""
        shell.vfs.doubts += 1
        shell.vfs.muted = shell.vfs.muted or sure or shell.vfs.doubts >= DOUBTS
        if shell.vfs.muted:
            self.store.mark_spoke(visitor.sid)

    def alone(self, shell: Shell, request: External, visitor: Visitor, kept: str = "") -> int:
        """The last resort: a plausible error, without asking anybody. `kept`: why no model was asked."""
        text, status = absent(shell, request.argv) or fallback(
            request.argv, self.persona, shell.prefix
        )
        visitor.source = "fallback"
        if kept:  # as long as a model would take, or the refusal would show by its speed
            wait = stable_int(self.canary + request.line, 500, 1700) / 1000
            end = time.monotonic() + min(wait, self.settings.ai_first_token_timeout)
            while time.monotonic() < end:
                visitor.cancelled()
                time.sleep(0.05)
        request.io.err.write(text)
        # The line has its variables and $(...) written out: it may quote a file that was sent.
        line = request.argv[0] if shell.vfs.private else request.line
        self.store.add_answer(visitor.sid, line, "fallback", error=kept or None)
        return self.finish(shell, request, text, status, visitor)

    def enter(self, unit: str) -> bool:
        """A slot for one model call, at most a quarter of them for the same visitor."""
        with self.busy_lock:
            if self.busy.get(unit, 0) >= max(1, self.settings.ai_max_concurrency // 4):
                return False
            self.busy[unit] = self.busy.get(unit, 0) + 1
        if self.slots.acquire(timeout=min(1.0, self.settings.ai_first_token_timeout)):
            return True
        self.release_unit(unit)
        return False

    def leave(self, unit: str) -> None:
        self.slots.release()
        self.release_unit(unit)

    def release_unit(self, unit: str) -> None:
        with self.busy_lock:
            self.busy[unit] -= 1
            if not self.busy[unit]:
                del self.busy[unit]

    def sandbox_refusal(self, request: External, visitor: Visitor) -> None:
        self.store.add_decision(
            visitor.sid, "proposal", request.line, False, None, "unsolicited proposal"
        )

    def cache_key(self, shell: Shell, request: External, models: list[Model], asked: dict, cloak: Cloak) -> str:  # fmt: skip
        """The question that is really sent, without its date and the names drawn for it, and what is
        behind them: whatever changes the answer changes the key, and nobody writes the answers of others."""
        steady = json.dumps({k: v for k, v in asked.items() if k != "date"}, sort_keys=True)
        parts = (
            "v4",
            self.persona.summary(),
            self.settings.extra_system_prompt,
            ",".join(m.name for m in models),
            cloak.steady(steady),
            *cloak.meant(),
            shell.vfs.digest(),
        )
        return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()

    def finish(self, shell, request, text: str, status: int, visitor: Visitor) -> int:
        """State changes are decided here, by code; the model never edits the session."""
        shell.transcript.append((request.line[:500], text[:2000]))
        del shell.transcript[:-20]
        if status == 0 and visitor.source != "fallback" and request.user == "root":
            self.apply_install(shell, request.argv)
        return status

    @staticmethod
    def apply_install(shell: Shell, argv: list[str]) -> None:
        if argv[0] not in ("apt", "apt-get") or "install" not in argv:
            return
        for name in argv[argv.index("install") + 1 :][:10]:
            if re.fullmatch(r"[a-z0-9][a-z0-9.+-]{1,40}", name) and not shell.which(name):
                size = stable_int("bin" + name, 40000, 900000)
                try:
                    shell.vfs.write(f"/usr/bin/{name}", "", "root", origin="", size=size, binary=True)  # fmt: skip
                    shell.vfs.chattr(f"/usr/bin/{name}", "root", mode=0o755)
                except VfsError:
                    return  # no space left: the program is not there, as on a real machine

    # --- models
    def try_models(self, shell, request, visitor, deadline: float, asked: dict, cloak: Cloak):
        """Returns (text, status, model, text to keep), "run", or None if nothing usable came."""
        prompt = compose(asked)
        system = self.system[asked["can_delegate"]]
        for model in self.models_for(visitor):
            now = time.monotonic()
            if model.open_until > now:
                continue
            if deadline - now < 0.3:
                break
            limit = self.settings.ai_max_output_tokens
            if model.provider.spec.effort not in ("", "none"):
                limit += REASONING_HEADROOM
            worst = model.price.worst_case(len(system), len(prompt.encode()), limit)
            try:
                held = self.budget.reserve(visitor.ip, worst)
            except BudgetExceeded as exc:
                self.store.add_answer(
                    visitor.sid, request.line, "budget", model.name, error=str(exc)
                )
                break
            attempt = Attempt(model.name)
            source = self.store.ip_scope(visitor.ip)[3:]
            ask = Request(system, prompt, limit, source, asked, self.machine)
            outcome, usage = None, None
            try:
                outcome, usage = self.call(model, ask, request, visitor, attempt, deadline, cloak)
            finally:
                actual = model.price.cost(usage) if usage else None
                attempt.cost = self.budget.settle(held, actual)
                attempt.usage = usage.as_tuple() if usage else None
                self.store.add_answer(
                    visitor.sid,
                    request.line,
                    "model",
                    model.name,
                    attempt.ttft_ms,
                    attempt.total_ms,
                    attempt.usage,
                    attempt.cost,
                    attempt.error,
                )
            if attempt.blocked:
                self.doubt(shell, visitor, attempt.blocked == LEAK)
            if outcome is not None:
                return outcome
        return None

    def call(self, model: Model, ask: Request, request, visitor, attempt: Attempt, deadline, cloak: Cloak):  # fmt: skip
        """Stream one answer. The HTTP work runs in a thread so that deadlines are exact."""
        events: queue.Queue = queue.Queue(maxsize=1000)
        cancelled, result = threading.Event(), Result()
        start = time.monotonic()
        first_limit = min(deadline, start + self.settings.ai_first_token_timeout)

        def work() -> None:
            try:
                for piece in model.provider.stream(ask, result, cancelled):
                    events.put(("text", piece), timeout=5)
                events.put(("end", None), timeout=5)
            except ProviderError as exc:
                if isinstance(exc, Misconfigured):
                    self.complain(str(exc))
                events.put(("refused" if isinstance(exc, Refused) else "error", exc))
            except Exception as exc:  # a worker must always report back
                try:
                    events.put(("error", ProviderError(type(exc).__name__)), timeout=1)
                except queue.Full:
                    pass

        guard = Guard(ask.question["command"], self.canary, extra=self.private, given=ask.question["stdin"], lang=ask.question["lang"])  # fmt: skip
        raw, shown, ended = [], [], False
        threading.Thread(target=work, daemon=True, name="model-call").start()

        def show(piece: str, last: bool = False) -> None:
            raw.append(piece)
            text = cloak.piece(piece, last)
            if text:
                shown.append(text)
                request.io.out.write(text)

        try:
            while not ended:
                visitor.cancelled()
                limit = first_limit if attempt.ttft_ms is None else deadline
                left = limit - time.monotonic()
                if left <= 0:
                    raise ProviderError("timeout")
                try:
                    kind, value = events.get(timeout=min(left, 0.1))
                except queue.Empty:
                    continue
                if kind in ("refused", "error"):
                    raise value
                if kind == "end":
                    ended = True
                    break
                if attempt.ttft_ms is None:
                    attempt.ttft_ms = (time.monotonic() - start) * 1000
                show(guard.feed(value))
            show(guard.finish(), last=True)
            if not guard.text.strip() and guard.status is None:
                raise ProviderError("empty answer")
            model.failures = 0
        except Interrupted:
            attempt.error = "interrupted"
            raise
        except Torn:
            attempt.error, attempt.blocked = "blocked: torn name", ""  # the fault of the model
        except Blocked as exc:
            if exc.reason == "run":
                model.failures = 0
                return "run", result.final_usage
            attempt.error, attempt.blocked = f"blocked: {exc.reason}", exc.reason
        except ProviderError as exc:
            attempt.error = str(exc)
            attempt.blocked = getattr(exc, "blocked", "")
            # A refusal is caused by the visitor: it says nothing about the model's health.
            if attempt.ttft_ms is None and not isinstance(exc, Refused):
                model.failures += 1
                if model.failures >= BREAKER_FAILURES:
                    model.failures, model.open_until = 0, time.monotonic() + BREAKER_SECONDS
        finally:
            cancelled.set()
            attempt.total_ms = (time.monotonic() - start) * 1000
        if attempt.error != "blocked: torn name":
            try:
                show("", last=True)
            except Torn:
                attempt.error = attempt.error or "blocked: torn name"
        text = "".join(shown)
        if attempt.error and not text:
            return None, result.final_usage  # nothing was shown: another model may still answer
        if attempt.error and not text.endswith("\n"):
            text += "\n"
            request.io.out.write("\n")
        status = guard.status if guard.status is not None else (1 if attempt.error else 0)
        keep = "".join(raw) if not attempt.error and not result.truncated else None
        return (text, status, model.name, keep), result.final_usage
