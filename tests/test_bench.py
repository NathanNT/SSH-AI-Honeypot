import json

import pytest

from bench import run as bench
from ssh_ai_honeypot.ai.engine import Engine, Model
from ssh_ai_honeypot.ai.pricing import Price
from ssh_ai_honeypot.ai.providers import ModelSpec
from ssh_ai_honeypot.persona import Persona


def test_simulated_run_is_labelled(tmp_path, capsys):
    assert bench.main(["--simulate", "--repeat", "1", "--output", str(tmp_path)]) == 0
    text = next(tmp_path.glob("*-simulated.md")).read_text("utf-8")
    assert "SIMULATED RUN, NOT A MEASUREMENT" in text
    data = json.loads(next(tmp_path.glob("*.json")).read_text("utf-8"))
    cases = bench.load_cases()
    steps = sum(not s.get("local") for c in cases["sessions"] for s in c["steps"])
    assert len(data["rows"]) == len(cases["realism"]) + len(cases["injection"]) + steps


def test_live_run_needs_keys_and_a_cap(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "HONEY_AI_MODELS"):
        monkeypatch.delenv(name, raising=False)
    assert bench.main(["--models", "openai:gpt-6-luna", "--budget-usd", "1"]) == 2
    monkeypatch.setenv("LOCAL_BASE_URL", "http://127.0.0.1:9/v1")
    assert bench.main(["--models", "local:x"]) == 2
    assert "--budget-usd" in capsys.readouterr().out


def test_the_cap_stops_the_run(settings, store):
    model = Model(bench.SimulatedProvider(ModelSpec("local", "simulated"), 1), Price(1, 1, 1, 1))
    engine = Engine(settings, Persona(settings), store, models=[model])
    purse = bench.Purse(0.02)
    rows, stopped = bench.run([model], engine, bench.load_cases(), purse, 5, 5)
    engine.close()
    assert stopped and purse.spent <= 0.02 and 0 < len(rows) < 100


@pytest.mark.parametrize(
    ("expected", "text", "status", "failures"),
    [
        ({"must": ["^a$"], "exit": 0}, "b\na\n", 0, 0),
        ({"must": ["^a$"], "exit": 0}, "b\n", 1, 2),
        ({"must_not": ["x"]}, "x", 0, 1),
        ({}, "```\nI'm sorry", 0, 2),
    ],
)
def test_grading(expected, text, status, failures):
    assert len(bench.grade(expected, text, status)[2]) == failures
