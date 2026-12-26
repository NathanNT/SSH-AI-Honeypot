"""French and English pages stay in step, and match the code."""

import re
from pathlib import Path

import pytest

from ssh_ai_honeypot.cli import parser
from ssh_ai_honeypot.config import Settings

ROOT = Path(__file__).parent.parent
PAGES = sorted(p.name for p in (ROOT / "docs" / "en").glob("*.md"))
PAIRS = [(ROOT / "docs/en" / n, ROOT / "docs/fr" / n) for n in PAGES]
PAIRS.append((ROOT / "README.md", ROOT / "README.fr.md"))
SETTINGS = {
    f.metadata["env"]: f.default
    for f in Settings.__dataclass_fields__.values()
    if "env" in f.metadata
}


def outline(text):
    text = re.sub(r"```.*?```", lambda m: "~code~", text, flags=re.S)
    return [m[1] for m in re.finditer(r"(?m)^(#+ |\||~code~|- |\d+\. )", text)]


def test_same_pages():
    assert PAGES and {p.name for p in (ROOT / "docs/fr").glob("*.md")} == set(PAGES)


@pytest.mark.parametrize("pair", PAIRS, ids=lambda p: p[0].name)
def test_same_structure(pair):
    en, fr = (p.read_text("utf-8") for p in pair)
    assert outline(en) == outline(fr)
    variables = [set(re.findall(r"\bHONEY_[A-Z_]+\b", t)) for t in (en, fr)]
    assert variables[0] == variables[1]


@pytest.mark.parametrize(
    "page", [p for pair in PAIRS for p in pair], ids=lambda p: f"{p.parent.name}-{p.name}"
)
def test_local_links_exist(page):
    for target in re.findall(r"\]\(([^)#\s]+)", page.read_text("utf-8")):
        if not re.match(r"https?://", target):
            assert (page.parent / target).exists(), target


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_configuration_page_matches_the_code(lang):
    text = (ROOT / "docs" / lang / "configuration.md").read_text("utf-8")
    rows = dict(re.findall(r"(?m)^\| `(HONEY_\w+)` \| (.+?) \|", text))
    assert set(rows) == set(SETTINGS)
    for name, default in SETTINGS.items():
        shown = rows[name].strip("`")
        if default == "":
            assert shown == "–", name
        elif isinstance(default, bool | float | int):
            assert float(shown) == float(default), name
        else:
            assert shown == default, name


def test_commands_are_documented():
    actions = next(a for a in parser()._actions if a.dest == "command").choices
    for lang in ("en", "fr"):
        text = (ROOT / "docs" / lang / "install.md").read_text("utf-8")
        assert all(f"`{name}" in text for name in actions)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_the_number_of_commands_is_exact(lang):
    from ssh_ai_honeypot.shell import (  # noqa: F401
        archives,
        programs,
        transfer,
    )
    from ssh_ai_honeypot.shell.commands import COMMANDS

    for page in ("overview.md", "architecture.md"):
        text = (ROOT / "docs" / lang / page).read_text("utf-8")
        assert re.findall(r"(\d{3}) comm", text) == [str(len(COMMANDS))], page
