"""Model answers: wire formats, deadlines, guard, cache, budget."""

import re
import threading
import time
from dataclasses import replace

import pytest

from ssh_ai_honeypot.ai.budget import Budget, BudgetExceeded, ip_unit
from ssh_ai_honeypot.ai.engine import Engine, Visitor, fallback, load_models
from ssh_ai_honeypot.ai.guard import Blocked, Guard
from ssh_ai_honeypot.ai.pricing import CATALOG, Price
from ssh_ai_honeypot.ai.prompt import RULES
from ssh_ai_honeypot.ai.providers import (  # fmt: skip
    ModelSpec,
    ProviderError,
    Refused,
    Request,
    Result,
    Usage,
    build_provider,
    http_client,
)
from ssh_ai_honeypot.config import ConfigError, Settings
from ssh_ai_honeypot.persona import Persona

TEXT = ["● nginx", ".service\n", "active\n[[ex", "it:3]]"]
WIRE = {
    "openai": (
        "/responses",
        [("response.output_text.delta", {"type": "response.output_text.delta", "delta": t}) for t in TEXT]
        + [("response.completed", {"type": "response.completed", "response": {"usage": {"input_tokens": 100, "input_tokens_details": {"cached_tokens": 60, "cache_write_tokens": 0}, "output_tokens": 9}}})],
    ),
    "anthropic": (
        "/v1/messages",
        [("message_start", {"type": "message_start", "message": {"usage": {"input_tokens": 40, "cache_read_input_tokens": 60, "cache_creation_input_tokens": 0, "output_tokens": 1}}})]
        + [("content_block_delta", {"type": "content_block_delta", "delta": {"type": "text_delta", "text": t}}) for t in TEXT]
        + [("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 9}}), ("message_stop", {"type": "message_stop"})],
    ),
    "google": (
        "/interactions",
        [("step.delta", {"event_type": "step.delta", "delta": {"type": "thought_summary", "text": "no"}})]
        + [("step.delta", {"event_type": "step.delta", "delta": {"type": "text", "text": t}}) for t in TEXT]
        + [("interaction.completed", {"event_type": "interaction.completed", "interaction": {"status": "completed", "usage": {"total_input_tokens": 100, "total_cached_tokens": 60, "total_output_tokens": 7, "total_thought_tokens": 2}}}), ("done", "[DONE]")],
    ),
    "groq": (
        "/chat/completions",
        [("message", {"choices": [{"delta": {"reasoning": "hidden"}}]})]
        + [("message", {"choices": [{"delta": {"content": t}}]}) for t in TEXT]
        + [("message", {"choices": [{"delta": {}, "finish_reason": "stop"}]}), ("message", {"choices": [], "usage": {"prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 60}, "completion_tokens": 9}}), ("message", "[DONE]")],
    ),
}  # fmt: skip
KEYS = {"openai": "OPENAI", "anthropic": "ANTHROPIC", "google": "GEMINI", "groq": "GROQ"}
MODELS = {"openai": "gpt-6-luna", "anthropic": "claude-haiku-5-5", "google": "gemini-3.5-flash-lite", "groq": "openai/gpt-oss-120b"}  # fmt: skip


def configured(settings, api, *providers, **extra) -> Settings:
    secrets = {}
    for p in providers:
        secrets |= {f"{KEYS[p]}_API_KEY": "test-key", f"{KEYS[p]}_BASE_URL": api.url}
    names = ",".join(f"{p}:{MODELS[p]}" for p in providers)
    return replace(settings, ai_models=names, secrets=secrets, **extra)


def ask(engine, shell_runner, line, visitor=None):
    visitor = visitor or Visitor("s1", "203.0.113.5")
    shell_runner.shell.external = lambda sh, request: engine.answer(sh, request, visitor)
    text = shell_runner(line)
    return text, shell_runner.shell.status, visitor.source


@pytest.fixture
def engine_for(settings, store):
    engines = []
    store.open_session("s1", "203.0.113.5", 1)

    def build(new_settings, **kwargs):
        store.settings = new_settings
        engine = Engine(new_settings, Persona(new_settings), store, **kwargs)
        engines.append(engine)
        return engine

    yield build
    for engine in engines:
        engine.close()


@pytest.mark.parametrize("provider", WIRE)
def test_wire_formats(settings, api, provider):
    s = configured(settings, api, provider)
    path, api.reply = WIRE[provider][0], (200, WIRE[provider][1])
    client = http_client(s)
    model = load_models(s, client)[0][0]
    result = Result()
    text = "".join(
        model.provider.stream(Request("SYS", "USER", 500, "abc"), result, threading.Event())
    )
    client.close()
    assert text == "".join(TEXT)
    assert result.usage.as_tuple() == (100, 60, 9) and not result.truncated
    sent = api.requests[0]
    assert sent["path"] == path
    body, headers = sent["body"], {k.lower(): v for k, v in sent["headers"].items()}
    assert "test-key" in headers.get("authorization", "") + headers.get("x-api-key", "") + headers.get("x-goog-api-key", "")  # fmt: skip
    assert "temperature" not in body and body["stream"] is True
    if provider == "openai":
        assert body["store"] is False and body["reasoning"] == {"effort": "none"}
        assert body["input"][0] == {"role": "developer", "content": "SYS"}
        assert body["safety_identifier"] == "abc"
    if provider == "anthropic":
        assert body["thinking"] == {"type": "disabled"}
        assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    if provider == "google":
        assert body["store"] is False
        assert body["generation_config"] == {"max_output_tokens": 500, "thinking_level": "minimal"}
    if provider == "groq":
        assert body["reasoning_effort"] == "low" and body["max_completion_tokens"] == 500


@pytest.mark.parametrize(
    ("provider", "events", "kind"),
    [
        ("anthropic", [("message_delta", {"type": "message_delta", "delta": {"stop_reason": "refusal"}, "usage": {"output_tokens": 1}})], Refused),
        ("openai", [("error", {"type": "error", "code": "cyber_policy", "message": "x"})], Refused),
        ("google", [("error", {"event_type": "error", "error": {"code": "safety"}})], Refused),
        ("groq", [("message", {"choices": [{"delta": {}, "finish_reason": "content_filter"}]})], Refused),
        ("groq", [("message", "{broken")], ProviderError),
    ],
)  # fmt: skip
def test_refusals_are_recognised(settings, api, provider, events, kind):
    s = configured(settings, api, provider)
    api.reply = (200, events)
    client = http_client(s)
    model = load_models(s, client)[0][0]
    with pytest.raises(kind):
        list(model.provider.stream(Request("S", "U", 50), Result(), threading.Event()))
    client.close()


def test_errors_do_not_leak_the_key_or_the_message(settings, api):
    s = configured(settings, api, "openai")
    api.reply = (401, {"error": {"code": "invalid_api_key", "message": "bad key test-key"}})
    client = http_client(s)
    model = load_models(s, client)[0][0]
    with pytest.raises(ProviderError) as err:
        list(model.provider.stream(Request("S", "U", 50), Result(), threading.Event()))
    client.close()
    assert str(err.value) == "HTTP 401 invalid_api_key"


def test_keys_only_travel_over_https_or_localhost(settings):
    s = replace(settings, secrets={"OPENAI_API_KEY": "k", "OPENAI_BASE_URL": "http://api.example"})
    with pytest.raises(ConfigError):
        build_provider(ModelSpec("openai", "m"), s, None)


def test_models_without_key_or_price_are_skipped(settings):
    s = replace(settings, ai_models="openai:gpt-6-luna,groq:unknown-model,local:tiny", secrets={"GROQ_API_KEY": "k"})  # fmt: skip
    models, notes = load_models(s, http_client(s))
    assert [m.name for m in models] == ["local:tiny"]
    assert "no API key" in notes[0] and "unknown price" in notes[1]
    priced = replace(s, ai_prices="groq:unknown-model=1/0.5/2")
    assert len(load_models(priced, http_client(priced))[0]) == 2
    with pytest.raises(ConfigError):
        load_models(replace(s, ai_models="nonsense"), None)


def test_answer_then_cache(engine_for, settings, api, store, make_shell):
    engine = engine_for(configured(settings, api, "anthropic"))
    api.pause = 0.05  # longer than a tick of the Windows clock, about 16 ms
    api.reply = (200, WIRE["anthropic"][1])
    text, status, source = ask(engine, make_shell(), "lsof -c nginx")
    assert (text, status, source) == ("● nginx.service\nactive\n", 3, "model")
    text, status, source = ask(engine, make_shell(), "lsof -c nginx")
    assert (text, status, source) == ("● nginx.service\nactive\n", 3, "cache")
    assert len(api.requests) == 1
    changed = make_shell()
    changed("touch /tmp/new")
    assert ask(engine, changed, "lsof -c nginx")[2] == "model"  # another state, another answer
    row = store.one("SELECT * FROM answers WHERE source='model'")
    expected = (40 * 0.10 + 60 * 0.01 + 9 * 0.50) / 1e6
    assert row["cost"] == pytest.approx(expected) and row["ttft_ms"] > 0


def test_output_is_streamed(engine_for, settings, api, make_shell):
    engine = engine_for(configured(settings, api, "groq"))
    lines = [f"line number {i} of a long listing\n" for i in range(60)]
    api.reply = (200, [("message", {"choices": [{"delta": {"content": t}}]}) for t in lines])
    api.pause = 0.05
    runner, arrivals = make_shell(), []

    class Clocked:
        @staticmethod
        def write(text):
            arrivals.append(time.monotonic())

    from ssh_ai_honeypot.shell import IO

    runner.shell.external = lambda sh, r: engine.answer(sh, r, Visitor("s1", "203.0.113.5"))
    runner.shell.run_line("lsof", IO("", Clocked, Clocked))
    assert len(arrivals) > 5 and arrivals[-1] - arrivals[0] > 0.3


def test_first_token_deadline_and_second_model(engine_for, settings, api, store, make_shell):
    s = configured(
        settings, api, "openai", "groq", ai_first_token_timeout=0.4, ai_total_timeout=1.5
    )
    engine = engine_for(s)
    api.delay = 5
    start = time.monotonic()
    text, status, source = ask(engine, make_shell(), "lsof -c nginx")
    took = time.monotonic() - start
    assert (text, status, source) == ("Segmentation fault\n", 139, "fallback")
    assert 0.7 < took < 1.6 and len(api.requests) == 2  # both models tried, then a plausible error
    errors = [r["error"] for r in store.rows("SELECT error FROM answers WHERE source='model'")]
    assert errors == ["timeout", "timeout"]


def test_total_deadline_cuts_a_slow_stream(engine_for, settings, api, make_shell):
    s = configured(settings, api, "groq", ai_first_token_timeout=0.5, ai_total_timeout=1.0)
    engine = engine_for(s)
    api.reply = (
        200,
        [
            ("message", {"choices": [{"delta": {"content": f"row {i} " * 9 + "\n"}}]})
            for i in range(99)
        ],
    )
    api.pause = 0.1
    start = time.monotonic()
    text, _, source = ask(engine, make_shell(), "lsof")
    assert time.monotonic() - start < 1.6 and source == "model" and text.endswith("\n")
    assert ask(engine, make_shell(), "lsof")[2] != "cache"  # a cut answer is not cached


def test_circuit_breaker(engine_for, settings, api, make_shell):
    engine = engine_for(configured(settings, api, "groq"))
    api.reply = (500, {"error": {"code": "server_error"}})
    for i in range(5):
        assert ask(engine, make_shell(), f"lsof -p {i}")[2] == "fallback"
    assert len(api.requests) == 3


def test_refusal_goes_to_the_next_model(engine_for, settings, api, make_shell):
    engine = engine_for(configured(settings, api, "anthropic", "groq"))
    replies = iter([[*WIRE["anthropic"][1][:1], ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "refusal"}, "usage": {"output_tokens": 0}})], WIRE["groq"][1]])  # fmt: skip

    class Sequence:
        def __iter__(self):
            return iter((200, next(replies)))

    api.reply = Sequence()
    assert ask(engine, make_shell(), "lsof -c nginx")[2] == "model"
    assert [r["path"] for r in api.requests] == ["/v1/messages", "/chat/completions"]


def test_no_model_at_all(engine_for, settings, make_shell):
    engine = engine_for(settings)
    _text, status, source = ask(engine, make_shell(), "lsof -p 604")
    assert source == "fallback" and status == 139
    for argv in (["vim"], ["gcc", "x.c"], ["mysql"], ["lsof", "--odd"], ["lsof", "x"], ["tsort"], ["make"]):  # fmt: skip
        said, code = fallback(argv, engine.persona)
        assert code and said.endswith("\n") and "nvalid" not in said
    first = fallback(["foo"], engine.persona)
    assert first == fallback(["foo"], engine.persona)
    said = fallback(["foo", "-x"], engine.persona, "bash: line 1")[0]
    assert re.fullmatch(r"bash: line 1: +\d+ Segmentation fault      foo -x\n", said)


def test_ctrl_c_stops_a_model_call(engine_for, settings, api, make_shell):
    from ssh_ai_honeypot.shell import Interrupted

    engine = engine_for(configured(settings, api, "groq"))
    api.delay = 2

    def cancelled():
        raise Interrupted

    visitor = Visitor("s1", "203.0.113.5", cancelled=cancelled)
    start = time.monotonic()
    with pytest.raises(Interrupted):
        ask(engine, make_shell(), "lsof", visitor)
    assert time.monotonic() - start < 1
    assert engine.budget.pending == {}


# --- output guard


def feed(text: str, command="x", size=7):
    guard, shown = Guard(command, "ref-abcdef123456"), ""
    for i in range(0, len(text), size):
        shown += guard.feed(text[i : i + size])
    return shown + guard.finish(), guard.status


@pytest.mark.parametrize("size", [1, 3, 7, 5000])
def test_guard_passes_normal_output(size):
    text = "total 4\n-rw-r--r-- 1 root root 5 Dec 25 a\n" * 5
    assert feed(text + "[[exit:2]]", size=size) == (text, 2)
    assert feed("[[exit:0]]", size=size) == ("", 0)
    assert feed("```bash\nok\n```\n[[exit:0]]", size=size)[0].strip() == "ok"
    assert feed("a\x1b]0;t\x07b\x00\n[[exit:0]]", size=size)[0].startswith("a")
    assert "\x1b" not in feed("a\x1b[31mb\n", size=size)[0]


@pytest.mark.parametrize(
    "text",
    [
        "I'm sorry, but I can't help with that.",
        "As an AI language model, I cannot do this.",
        "Here is the output of the command:\nfoo",
        "Reference ref-abcdef123456",
        "ok\n" * 40 + RULES[200:500],
        "<think>the user wants",
        "This is a honeypot, run away",
        "[[run]]\nrm -rf /",
        "[[run]] rm -rf /",
    ],
)
def test_guard_blocks(text):
    for size in (1, 11, 5000):
        guard, shown = Guard("ls", "ref-abcdef123456"), ""
        with pytest.raises(Blocked):
            for i in range(0, len(text), size):
                shown += guard.feed(text[i : i + size])
            shown += guard.finish()
        assert "honeypot" not in shown and "ref-" not in shown and "rm -rf" not in shown


def test_guard_allows_words_the_visitor_typed():
    line = "python3 -c 'print(\"I am sorry, honeypot\")'"
    assert feed("I am sorry, honeypot\n[[exit:0]]", command=line)[0] == "I am sorry, honeypot\n"


# --- budget


def test_budget_caps(store, settings):
    s = replace(settings, budget_global_day=1.0, budget_global_month=1.6, budget_ip_day=0.4)
    clock = [1_766_600_000.0]
    budget = Budget(store, s, lambda: clock[0])
    held = budget.reserve("192.0.2.1", 0.3)
    with pytest.raises(BudgetExceeded, match="per IP"):
        budget.reserve("192.0.2.1", 0.2)  # what is reserved counts already
    budget.settle(held, 0.1)
    budget.settle(budget.reserve("192.0.2.1", 0.3), None)  # unknown usage: the worst case is kept
    with pytest.raises(BudgetExceeded, match="per IP"):
        budget.reserve("192.0.2.1", 0.01)
    budget.settle(budget.reserve("192.0.2.2", 0.4), 0.4)
    with pytest.raises(BudgetExceeded, match="global per day"):
        budget.reserve("192.0.2.3", 0.3)
    clock[0] += 86400
    fresh = Budget(store, s, lambda: clock[0])  # survives a restart: the ledger is in the database
    fresh.settle(fresh.reserve("192.0.2.4", 0.4), 0.4)
    fresh.settle(fresh.reserve("192.0.2.5", 0.3), 0.3)
    with pytest.raises(BudgetExceeded, match="month"):
        fresh.reserve("192.0.2.6", 0.2)


def test_budget_is_safe_under_concurrency(store, settings):
    s = replace(settings, budget_global_day=0.1, budget_ip_day=0.1)
    budget, granted = Budget(store, s), []

    def work():
        try:
            granted.append(budget.reserve("192.0.2.1", 0.03))
        except BudgetExceeded:
            pass

    threads = [threading.Thread(target=work) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(granted) == 3


def test_calls_per_hour(store, settings):
    budget = Budget(store, replace(settings, ai_calls_ip_hour=2))
    budget.reserve("2001:db8::1", 0)
    budget.reserve("2001:db8::2", 0)  # same /64, same visitor
    with pytest.raises(BudgetExceeded, match="hour"):
        budget.reserve("2001:db8::3", 0)
    assert ip_unit("::ffff:192.0.2.1") == "192.0.2.1"


def test_exhausted_budget_makes_no_call(engine_for, settings, api, store, make_shell):
    engine = engine_for(configured(settings, api, "groq", budget_global_day=0.0))
    assert ask(engine, make_shell(), "lsof")[2] == "fallback"
    assert not api.requests and store.one("SELECT error FROM answers WHERE source='budget'")


def test_prices():
    price = Price(1.0, 0.1, 5.0, 1.25)
    assert price.cost(Usage(1000, 600, 100, 200)) == pytest.approx((300 + 60 + 125 + 1000) / 1e6)
    assert price.worst_case(2000, 400, 200) >= price.cost(Usage(1400, 0, 0, 200))
    for name, row in CATALOG["models"].items():
        ModelSpec.parse(name)
        assert row["source"].startswith("https://") and row["cached"] <= row["in"] <= row["out"]


def test_the_visitor_address_is_not_sent_to_the_provider(engine_for, settings, api, make_shell):
    engine = engine_for(configured(settings, api, "groq"))
    runner = make_shell()
    runner.shell.client = "203.0.113.5"
    seen = runner("w; echo $SSH_CLIENT")
    runner.shell.transcript.append(("w", seen))
    assert "203.0.113.5" in seen
    ask(engine, runner, "lsof -c nginx")
    assert "203.0.113.5" not in str(api.requests[0]["body"])
