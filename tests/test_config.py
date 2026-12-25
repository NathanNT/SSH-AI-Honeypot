import re
from pathlib import Path

import pytest

from ssh_ai_honeypot.config import ConfigError, Settings, read_dotenv

ROOT = Path(__file__).parent.parent


def test_safe_defaults():
    s = Settings.from_env({})
    assert s.host == "127.0.0.1" and s.dash_host == "127.0.0.1"
    assert not s.sandbox_enabled and not s.debug and s.ai_models == ""


def test_v1_model_variable_has_an_effect():
    assert Settings.from_env({"OPENAI_MODEL": "some-model"}).ai_models == "openai:some-model"
    both = {"OPENAI_MODEL": "a", "HONEY_AI_MODELS": "google:b"}
    assert Settings.from_env(both).ai_models == "google:b"


@pytest.mark.parametrize(
    "env",
    [
        {"HONEY_PORT": "x"},
        {"HONEY_PORT": "70000"},
        {"HONEY_DEBUG": "maybe"},
        {"HONEY_STORE_PASSWORDS": "yes"},
        {"HONEY_RETENTION_DAYS": "0"},
        {"HONEY_SSH_VERSION": "OpenSSH"},
        {"HONEY_BUDGET_IP_USD_PER_DAY": "-1"},
        {"HONEY_AI_FIRST_TOKEN_TIMEOUT_SEC": "9"},
        {"HONEY_SANDBOX_ENABLED": "1"},
    ],
)
def test_bad_values_are_refused(env):
    with pytest.raises(ConfigError):
        Settings.from_env(env)


def test_secrets_never_appear_in_repr():
    s = Settings.from_env({"OPENAI_API_KEY": "sk-very-secret"})
    assert "sk-very-secret" not in repr(s) and s.secrets["OPENAI_API_KEY"]


def test_dotenv(tmp_path):
    file = tmp_path / ".env"
    file.write_text('# note\nA=1\nexport B="two # words"\nC=x # comment\nbad line\n', "utf-8")
    assert read_dotenv(file) == {"A": "1", "B": "two # words", "C": "x"}


def test_env_example_is_committed_complete_and_valid():
    path = ROOT / ".env.example"
    text = path.read_text("utf-8")
    documented = set(re.findall(r"^#?\s?([A-Z][A-Z0-9_]+)=", text, re.M))
    known = {
        f.metadata["env"] for f in Settings.__dataclass_fields__.values() if "env" in f.metadata
    }
    assert known <= documented, f"missing from .env.example: {known - documented}"
    Settings.from_env(read_dotenv(path))
    assert not re.search(r"(?m)^[A-Z_]*(KEY|SECRET)=\S", text)
    assert "!.env.example" in (ROOT / ".gitignore").read_text("utf-8")


def test_every_setting_is_used():
    """In v1, OPENAI_MODEL and HONEY_SYSTEM_PROMPT were read and then ignored."""
    package = ROOT / "ssh_ai_honeypot"
    files = [
        p for p in package.rglob("*") if p.suffix in (".py", ".html") and p.name != "config.py"
    ]
    code = "\n".join(p.read_text("utf-8") for p in files)
    unused = [n for n in Settings.__dataclass_fields__ if not re.search(rf"\.{n}\b", code)]
    assert unused == []
