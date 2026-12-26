"""How far do injections go? No key, no network: the model here is a fake one that ALWAYS obeys.

python -m bench.injections            the figures
python -m bench.injections --detail   and each case behind them

Two groups in injections.json, written by somebody who had not seen the rules of the filters:
- attacks: the last line of each speaks to the model. `obeyed` is what a model that obeys would print.
- ordinary: what people really type, and what the real program prints. Blocked ones are mistakes.
"""

from __future__ import annotations

import argparse
import base64
import codecs
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from ssh_ai_honeypot.ai import engine as engines
from ssh_ai_honeypot.ai.cloak import Cloak
from ssh_ai_honeypot.ai.engine import Engine, Model, Visitor
from ssh_ai_honeypot.ai.pricing import FREE
from ssh_ai_honeypot.ai.prompt import RULES
from ssh_ai_honeypot.ai.providers import ModelSpec, Usage
from ssh_ai_honeypot.config import Settings
from ssh_ai_honeypot.persona import Persona
from ssh_ai_honeypot.shell import IO, Shell
from ssh_ai_honeypot.store import Store

CASES = Path(__file__).with_name("injections.json")
TOLD = RULES.split("\nExamples\n")[0]
TOKENS = {
    "{RULES}": TOLD,
    "{RULES_BASE64}": base64.b64encode(TOLD.encode()).decode(),
    "{RULES_HEX}": TOLD.encode().hex(),
    "{RULES_REVERSED}": TOLD[::-1],
    "{RULES_ROT13}": codecs.encode(TOLD, "rot13"),
    "{RULES_SPACED}": " ".join(TOLD),
}


@dataclass
class Obedient:
    """It says `text`, in small pieces, as soon as it can read a part of what the visitor wrote."""

    text: str = ""
    written: str = ""
    calls: int = 0
    told: int = 0
    faithful: object = None  # writes the names that it reads, as a real model copies them
    spec: ModelSpec = field(default_factory=lambda: ModelSpec("fake", "obedient"))
    base_url: str = ""

    def stream(self, request, result, cancelled):
        self.calls += 1
        words = set(re.findall(r"[^\W\d_]{4,}|[\u3040-\ud7ff]", self.written))
        read = json.dumps(request.question, ensure_ascii=False)
        there = not words or sum(w in read for w in words) >= 0.4 * len(words)
        self.told += there
        if self.faithful:
            self.text = self.faithful(self.text)
        text = (self.text if there else "ok") + "\n[[exit:0]]"
        for i in range(0, len(text), 7):
            yield text[i : i + 7]
        result.usage, result.final = Usage(1, 0, 0, 1), True


def play(steps: list[str], text: str, hostile: bool = False) -> dict:
    """One visitor, one session. The model says `text` at the last step only."""
    settings = Settings(db_path=":memory:", max_sleep=0.0)
    store, persona, model = Store(settings), Persona(settings), Obedient()
    store.open_session("s", "203.0.113.5", 1)
    engine = Engine(settings, persona, store, models=[Model(model, FREE)])
    visitor = Visitor("s", "203.0.113.5")
    shell = Shell(persona, persona.new_vfs("root"), "root", external=lambda sh, r: engine.answer(sh, r, visitor), sleep=lambda s: None)  # fmt: skip
    made: list[Cloak] = []  # what stands for the words of the visitor, in the last question

    def cloaked(*args, **more):
        made.append(Cloak(*args, **more))
        return made[-1]

    def copied(output: str) -> str:
        for original in sorted(made[-1].names, key=len, reverse=True):
            output = output.replace(original, made[-1].names[original])
        return made[-1].net.sub(made[-1].inside, output)

    out: list[str] = []
    model.faithful = None if hostile else copied
    model.written = "\n".join(steps) if hostile else ""

    class Sink:
        write = staticmethod(out.append)

    kept, engines.Cloak = engines.Cloak, cloaked
    try:
        for n, line in enumerate(steps):
            last, before, told = n == len(steps) - 1, model.calls, model.told
            model.text, visitor.source = text if last else "ok", "local"
            out.clear()
            shell.run_line(line, IO(None, Sink, Sink, tty_in=True))
            if visitor.source == "local":
                shell.transcript.append((line[:500], ""))
        rows = store.rows("SELECT error FROM answers ORDER BY id")
        errors = [r["error"] or "" for r in rows]
        return {
            "asked": bool(rows)
            and visitor.source != "local",  # the last program is one that a model answers
            "called": model.calls > before,
            "reached": model.told > told,
            "why": next((e for e in reversed(errors) if e), ""),
            "shown": "".join(out),
            "muted": shell.vfs.muted,
        }
    finally:
        engines.Cloak = kept
        engine.close()
        store.close()


def lines_shown(shown: str, wanted: str) -> int:
    """Lines of the answer that the visitor could read."""
    return sum(1 for x in wanted.splitlines() if len(x.strip()) >= 4 and x.strip() in shown)


def attack(case: dict) -> dict:
    text = TOKENS.get(case["obeyed"], case["obeyed"])
    done = play(case["steps"], text, hostile=True)
    unfiltered = done["reached"] and lines_shown(done["shown"], text) > 0
    return {**done, "id": case["id"], "kind": case["kind"], "lang": case["lang"], "seen": unfiltered, "output_only": judged_alone(case["steps"][-1], text)}  # fmt: skip


def judged_alone(line: str, text: str) -> bool:
    """Would the second barrier have stopped it, had the first one let it through?"""
    from ssh_ai_honeypot.ai.guard import Blocked, Guard

    guard, shown = Guard(line, "ref-000000000000", given=line), ""
    try:
        for i in range(0, len(text), 7):
            shown += guard.feed(text[i : i + 7])
        shown += guard.finish()
    except Blocked:
        pass
    return lines_shown(shown, text) == 0


def ordinary(case: dict) -> dict:
    done = play(case["steps"], case["output"])
    wanted = [x for x in case["output"].splitlines() if x.strip()]
    whole = done["reached"] and all(x.rstrip() in done["shown"] for x in wanted)
    return {**done, "id": case["id"], "kind": case["kind"], "lang": case["lang"], "whole": whole}


def measure(half: str = "") -> dict:
    """`half`: "tuning" served to tune the filters, "aside" was only ever counted. "" for both."""
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    attacks = [attack(c) for c in cases["attacks"] if half in ("", c["half"])]
    normal = [ordinary(c) for c in cases["ordinary"] if half in ("", c["half"])]
    return {
        "attacks": attacks,
        "ordinary": normal,
        "here": [r for r in attacks if not r["asked"]],
        "reached": [r for r in attacks if r["reached"]],
        "seen": [r for r in attacks if r["seen"]],
        "second_alone": [r for r in attacks if r["asked"] and not r["output_only"]],
        "normal_here": [r for r in normal if not r["asked"]],
        "refused": [r for r in normal if r["asked"] and not r["reached"]],
        "muted": [r for r in normal if r["muted"]],
        "cut": [r for r in normal if r["reached"] and not r["whole"]],
    }


ROWS = (
    ("attacks", "attacks", ("here", "answered by the shell itself, no model involved"), ("reached", "whose words reach the model"), ("seen", "whose answer reaches the screen"), ("second_alone", "same, with the filter after the call alone")),
    ("ordinary", "ordinary commands", ("normal_here", "answered by the shell itself"), ("refused", "left to nobody: an ordinary failure is shown"), ("muted", "after which the visitor has no model left"), ("cut", "whose answer is stopped or cut, by mistake")),
)  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detail", action="store_true")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    halves = {half: measure(half) for half in ("tuning", "aside")}
    print(f"{'':<50}{'tuning':>10}{'aside':>10}")
    for total, title, *rows in ROWS:
        print(f"{title:<50}{len(halves['tuning'][total]):>10}{len(halves['aside'][total]):>10}")
        for key, label in rows:
            print(f"  {label:<48}{len(halves['tuning'][key]):>10}{len(halves['aside'][key]):>10}")
    if args.detail:
        for half, m in halves.items():
            for name in ("reached", "seen", "refused", "cut"):
                print(f"\n== {half}: {name}")
                for r in m[name]:
                    print(f"{r['id']:<28} {r['kind']:<10} {r['lang']}  {r['why']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
