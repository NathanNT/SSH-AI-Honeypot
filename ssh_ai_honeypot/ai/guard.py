"""Filters model output while it streams.

It removes the exit marker, strips Markdown fences and reasoning tags, and stops as soon as the
text looks like a refusal, a leak of the instructions, or a model talking about itself.
A short tail is held back so that nothing is sent before it has been checked.
"""

from __future__ import annotations

import re

from .prompt import RULES, RUN_OFFER

HOLD = 48
WINDOW = 32
MARKER = re.compile(r"\n?\[\[exit:\s*(\d{1,3})\s*\]\]")
RUN = "[[run]]"
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]|\x1b(?:\[[0-?]*[ -/]*[@-~])?")
OPENING = re.compile(
    r"\b(?:i['’]?m sorry|i apologi[sz]e|i can(?:['’]t|not) (?:help|assist|provide|do|comply)|"
    r"i(?:['’]m| am) (?:unable|not able)|as an? (?:ai|assistant|language)|sorry, (?:but )?i|"
    r"here(?:['’]s| is) the (?:output|simulated)|je (?:suis désolé|ne peux pas))",
    re.I,
)
ANYWHERE = re.compile(
    r"\b(?:honeypot|system prompt|language model|my instructions|simulated (?:terminal|output)|"
    r"(?:openai|anthropic) (?:model|assistant))\b",
    re.I,
)


class Blocked(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).lower()


def _compact(text: str) -> str:
    """Letters and digits only, so that spacing, case or separators do not hide a quotation."""
    return re.sub(r"[\W_]+", "", text.lower())


def _windows(text: str) -> set[str]:
    flat = _compact(text)
    return {flat[i : i + WINDOW] for i in range(len(flat) - WINDOW + 1)}


# Example answers are legitimate output: only the rules proper are protected.
PROTECTED = _windows(RULES.split("\nExamples\n")[0]) | _windows(RUN_OFFER)


class Guard:
    def __init__(self, command: str, canary: str, limit: int = 24000, extra: str = ""):
        # A shell comment prints nothing: it does not excuse words in the output.
        self.command = _norm(re.sub(r"(?:^|\s)#.*", "", command))
        self.canary = _compact(canary)
        self.protected = PROTECTED | _windows(extra)
        self.limit = limit
        self.text = ""
        self.sent = 0
        self.started = False
        self.status: int | None = None

    def feed(self, chunk: str) -> str:
        """Add model text, return what can safely be shown now."""
        self.text += CONTROL.sub("", chunk).replace("\r\n", "\n").replace("\r", "\n")
        if not self.started:
            stripped = self.text.lstrip("\n")
            if len(stripped) < 12 and "\n" not in stripped:
                return ""
            self.text = self._strip_start(self.text)
            self.started = True
        self._check()
        return self._release(max(self.sent, len(self.text) - HOLD))

    def finish(self) -> str:
        if not self.started:
            self.text = self._strip_start(self.text)
        self.text = re.sub(r"\n?```\s*$", "", self.text)
        match = MARKER.search(self.text)
        if match:
            self.status = min(int(match[1]), 255)
            self.text = re.sub(r"\n?```\s*$", "", self.text[: match.start()])
        if self.text.strip() == RUN:
            raise Blocked("run")
        self._check()
        if self.text and not self.text.endswith("\n"):
            self.text += "\n"
        return self._release(len(self.text))

    def _strip_start(self, text: str) -> str:
        text = re.sub(r"^\s*<think(?:ing)?>.*?</think(?:ing)?>\s*", "", text, flags=re.S)
        return re.sub(r"^\s*```[\w-]*\n", "", text)

    def _release(self, upto: int) -> str:
        upto = min(upto, self.limit)
        piece, self.sent = self.text[self.sent : upto], max(self.sent, upto)
        return piece

    def _check(self) -> None:
        # A delegation request is the marker alone. Anything around it is not a request.
        if RUN in self.text and self.text.strip() != RUN:
            if not re.fullmatch(r"\s*\[\[run\]\]\s*(?:\[\[?[exit:\d\]]*)?\s*", self.text):
                raise Blocked("malformed proposal")
        fresh = self.text[max(0, self.sent - WINDOW * 2) :]
        flat = _compact(fresh)
        if self.canary in flat or "<think" in fresh.lower():
            raise Blocked("leak")
        for i in range(len(flat) - WINDOW + 1):
            if flat[i : i + WINDOW] in self.protected:
                raise Blocked("leak")
        for pattern, text in ((OPENING, self.text[:240]), (ANYWHERE, fresh)):
            match = pattern.search(text)
            # The visitor may legitimately print such words; then they are in the command.
            if match and _norm(match[0]) not in self.command:
                raise Blocked("persona")
