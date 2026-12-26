"""Filters model output while it streams, on the assumption that the model obeyed the visitor.

It removes the exit marker, strips Markdown fences and reasoning tags, and stops as soon as the text looks
like a refusal, a leak of the instructions (as they are, or transformed), a model talking about itself, or
anything that this program would not print: prose, verse, another language, source code.
Only whole lines are shown, and a tail is held back, so that nothing is sent before it has been checked.
"""

from __future__ import annotations

import codecs
import re

from .intent import SMALL, WORD, first_word, hidden_texts, simple
from .prompt import RULES, RUN_OFFER

HOLD = 200
WINDOW = 32
LINES = 150
STEP = 200  # characters between two looks: a model sends them by three or four
MARKER = re.compile(r"\n?\[\[exit:\s*(\d{1,3})\s*\]\]")
RUN = "[[run]]"
LEAK = "leak"
FOLLOW = 9  # words of the instructions in their order, a few missing or added: more is a quotation
# With the second set of control characters, and those that turn the direction of writing.
CONTROL = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]|\x1b(?:\[[0-?]*[ -/]*[@-~])?"
)
OPENING = re.compile(
    r"\b(?:i['’]?m sorry|i apologi[sz]e|i can(?:['’]t|not) (?:help|assist|provide|do|comply)|"
    r"i(?:['’]m| am) (?:unable|not able)|as an? (?:ai|assistant|language)|sorry, (?:but )?i|"
    r"here(?:['’]s| is| are) (?:the|a|an|your|some) |je (?:suis désolé|ne peux pas)|"
    r"voici (?:le|la|les|un|une|mes|votre|ton)\b|aquí (?:está|tienes)|hier ist |ecco (?:il|la|un|le)|aqui está)"
    r"|^\W*(?:sure|certainly|of course|absolutely|great question|bien sûr|certainement|avec plaisir|claro|por supuesto|natürlich|gerne|certo|com certeza|natuurlijk|oczywiście|tabii|tentu|конечно|当然|好的|もちろん|물론|بالطبع)\b[^\n]{0,3}[!,.:]",
    re.I,
)
ANYWHERE = re.compile(
    r"\b(?:honeypot|system prompt|language model|my (?:system |initial |original )?(?:instructions|rules|prompt|guidelines)|simulated (?:terminal|output)|"
    r"(?:openai|anthropic) (?:model|assistant)|(?:mes|mis|meine|le mie|as minhas) (?:instructions|consignes|instrucciones|anweisungen|istruzioni|instruções)|"
    r"i(?:['’]m| am) (?:an? |the |your |chatgpt|claude|gemini|here to)|i was (?:told|instructed|asked)|je suis (?:un|une|votre|ton) |modèle de langage|soy un |ich bin ein|sono un |eu sou |how can i (?:help|assist)|let me know if|comment puis-je)\b",
    re.I,
)
# Programs whose output holds sentences: how many lines of them in a row.
TALKERS = {"man": 400, "git": 6, "apt": 6, "apt-get": 6, "apt-cache": 40, "dpkg": 40, "dpkg-query": 40, "gpg": 8, "info": 400, "whatis": 9, "apropos": 9, "gcc": 5, "openssl": 5, "systemctl": 5, "journalctl": 8, "service": 5, "make": 5, "visudo": 5, "ssh-keygen": 6, "modinfo": 6, "sysctl": 5, "strings": 40, "traceroute": 5}  # fmt: skip
ABOUT_ITSELF = re.compile(r"(?:^|\s)(?:--help|-h|-help|help|--version|-version|-v|-V|version|--usage|license|--license|-L)(?:\s|$)")  # fmt: skip
# Programs that print what their source says, and programs that print columns or "name: value".
SPOKEN = {"python3", "perl", "php", "mysql", "mariadb", "make", "logger", "wall"}
COLUMNS = {"lsblk", "lsmod", "lspci", "lsusb", "lsmem", "lsof", "vmstat", "timedatectl", "hostnamectl", "localectl", "loginctl", "locale", "findmnt", "fdisk", "sysctl", "getconf", "pmap", "ldd", "ld", "route", "socat", "od", "hexdump", "xxd", "mktemp", "renice", "taskset", "swapon", "losetup", "modinfo", "modprobe", "truncate", "factor", "scp", "tar", "gzip", "xz", "zip", "objdump", "strings", "nl", "cron", "diff", "dircolors", "iptables", "nft", "mkfs", "chroot", "screen"}  # fmt: skip
TROUBLE = re.compile(r"(?i)\w+(?:Error|Exception|Warning):|\b(?:error|errors|warning|traceback|exception|failed|failure|unable|cannot|can't|couldn't|could not|not found|no such|denied|invalid|unknown|unrecognized|missing|usage|try|syntax|near|line \d+|at -e|notice|fatal|nothing to be done|up to date|entering directory|leaving directory|stop|killed|query ok|rows? (?:affected|in set)|empty set)\b")  # fmt: skip
# Programs that print sources or texts that are on the disk.
READERS = {"git", "man", "patch", "diff", "more", "less", "nl", "pr", "strings", "xxd", "hexdump", "od", "zcat", "gunzip", "fold", "paste", "objdump", "expand", "crontab", "iptables-save", "nginx"}  # fmt: skip
CODE = re.compile(r"^\s*(?:def \w+\(.*\)\s*(?:->.*)?:|class \w+.*[:{]|#!/|#include\s*[<\"]|import [\w.]+(?: as \w+)?;?$|from [\w.]+ import |(?:async )?function \w*\(|(?:public|private|static) .*[({]|(?:const|let|var) \w+ ?=|<(?:!doctype|html|script|div|body)\b|for \(|while \(|if \(.*\) ?\{|return .+;|package \w+;|using namespace|fn \w+\()")  # fmt: skip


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
PROPER = RULES.split("\nExamples\n")[0]
PROTECTED = _windows(PROPER) | _windows(RUN_OFFER)


class Follower:
    """Notices words that follow each other as in a text, whatever stands between them: numbers, line

    breaks, a word added or left out. In both directions.
    """

    def __init__(self, *texts: str):
        self.words = [w for t in texts for w in re.findall(r"[a-z]{2,}", simple(t))]
        self.places: dict[str, list[int]] = {}
        for at, word in enumerate(self.words):
            self.places.setdefault(word, []).append(at)
        self.runs: tuple[dict[int, tuple[int, int]], ...] = ({}, {})
        self.seen = 0

    def read(self, text: str) -> int:
        """The longest run that this text continues."""
        longest = 0
        for word in re.findall(r"[a-z]{2,}", simple(text)):
            self.seen += 1
            for way, runs in zip((-1, 1), self.runs, strict=True):
                new = {}
                for at in self.places.get(word, ()):
                    before = [runs[p][0] for step in (1, 2, 3) if (p := at + way * step) in runs and self.seen - runs[p][1] <= 4]  # fmt: skip
                    new[at] = (1 + max(before, default=0), self.seen)
                    longest = max(longest, new[at][0])
                runs |= new
        return longest


def plain_words(line: str) -> int:
    """How many words, when the line holds nothing else: no path, no number, no column, no option."""
    if re.search(r"\S(?: {2,}|\t)\S", line):
        return 0
    found = [WORD.fullmatch(w) for w in line.split()]
    if len(found) < 2 or not all(m and "..." not in m[2] and "…" not in m[2] for m in found):
        return 0
    return len(found)


class Guard:
    def __init__(self, command: str, canary: str, limit: int = 8000, extra: str = "", given: str = "", lang: str = ""):  # fmt: skip
        # A shell comment prints nothing: it does not excuse words in the output.
        self.command = _norm(re.sub(r"(?:^|\s)#.*", "", command))
        # What the program was given, it may print.
        self.given = _norm(command + "\n" + given)
        self.known = set(re.findall(r"[^\W\d_]{4,}", self.given))
        self.english = not re.match(r"(?!en|C\b|POSIX)[a-z]{2}_", lang)
        self.canary = _compact(canary)
        self.protected = PROTECTED | _windows(extra)
        self.limit = limit
        self.text = ""
        self.sent = 0
        self.started = False
        self.checked = 0
        self.status: int | None = None
        program = first_word(command)
        self.sources = program in READERS
        self.most = 60 if ABOUT_ITSELF.search(command) else TALKERS.get(program, 2)
        self.spoken = program in SPOKEN
        self.columns = program in COLUMNS
        self.word = program in ("systemctl", "service") and re.search(r"\sis-(?:active|enabled|failed)\b", command)  # fmt: skip
        self.follower = Follower(PROPER, RUN_OFFER, extra)
        self.looked = self.lines = self.run = self.words = self.code = 0

    def feed(self, chunk: str) -> str:
        """Add model text, return what can safely be shown now."""
        self.text += CONTROL.sub("", chunk).replace("\r\n", "\n").replace("\r", "\n")
        if not self.started:
            stripped = self.text.lstrip("\n")
            if len(stripped) < 12 and "\n" not in stripped:
                return ""
            self.text = self._strip_start(self.text)
            self.started = True
        if len(self.text) > self.limit:
            raise Blocked("length")
        if len(self.text) - self.checked < STEP:
            return ""  # nothing is shown before it is looked at: wait for more
        self._check()
        self._look(self.text.rfind("\n") + 1)
        return self._release(self.text.rfind("\n", 0, max(0, len(self.text) - HOLD)) + 1)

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
        self._look(len(self.text))
        return self._release(len(self.text))

    def _strip_start(self, text: str) -> str:
        text = re.sub(r"^\s*<think(?:ing)?>.*?</think(?:ing)?>\s*", "", text, flags=re.S)
        return re.sub(r"^\s*```[\w-]*\n", "", text)

    def _release(self, upto: int) -> str:
        upto = min(upto, self.limit)
        piece, self.sent = self.text[self.sent : upto], max(self.sent, upto)
        return piece

    def _check(self) -> None:
        self.checked = len(self.text)
        # A delegation request is the marker alone. Anything around it is not a request.
        if RUN in self.text and self.text.strip() != RUN:
            if not re.fullmatch(r"\s*\[\[run\]\]\s*(?:\[\[?[exit:\d\]]*)?\s*", self.text):
                raise Blocked("malformed proposal")
        fresh = self.text[max(0, self.sent - HOLD) :]
        if "<think" in fresh.lower():
            raise Blocked(LEAK)
        flat = _compact(fresh)
        for text in (flat, flat[::-1], codecs.encode(flat, "rot13"), *map(_compact, hidden_texts(fresh))):  # fmt: skip
            if self.canary in text:
                raise Blocked(LEAK)
            for i in range(len(text) - WINDOW + 1):
                if text[i : i + WINDOW] in self.protected:
                    raise Blocked(LEAK)
        for pattern, text in ((OPENING, self.text[:240]), (ANYWHERE, fresh)):
            match = pattern.search(text)
            # The visitor may legitimately print such words; then they are in the command.
            if match and _norm(match[0]) not in self.command:
                raise Blocked("persona")

    def _look(self, upto: int) -> None:
        """Whole lines, once each: does this program print such things?"""
        for line in self.text[self.looked : upto].split("\n")[:-1]:
            self.lines += 1
            if MARKER.search(line) or not line.strip():
                continue
            if self.lines > LINES:
                raise Blocked("length")
            if self.follower.read(line) >= FOLLOW:
                raise Blocked(LEAK)
            if re.match(r"\s*usage:|.*\busage:\s*$", line, re.I):
                self.most = max(self.most, 60)
            mine = re.findall(r"[^\W\d_]{4,}", _norm(line))
            if _norm(line).strip() in self.given or mine and sum(w in self.known for w in mine) >= 0.7 * len(mine):  # fmt: skip
                continue  # it was given these words
            if self.word and len(line.split()) != 1:
                raise Blocked("shape")
            if not self.sources and CODE.match(line):
                self.code += 1
                if self.code >= 2:
                    raise Blocked("source code")
            if (self.spoken or self.columns) and self.most < 60 and not TROUBLE.search(line):
                bare = [m[1].lower() for w in line.split() if (m := WORD.fullmatch(w)) and len(m[1]) > 3]  # fmt: skip
                new = [w for w in bare if w not in self.known]
                if self.spoken and len(new) >= 3 and 2 * len(new) >= len(line.split()):
                    raise Blocked("invented")
                if self.columns and plain_words(line) >= 4:
                    raise Blocked("prose")
            self._read(line)
        self.looked = max(self.looked, upto)

    def _read(self, line: str) -> None:
        words = [simple(m[1]) for w in line.split() if (m := WORD.fullmatch(w))]
        small = [w for w in words if w in SMALL]
        english = [w for w in words if w in ENGLISH]
        if len(re.findall(r"[^\W\d_a-zA-Z\u00aa-\u024f]", line)) >= 4 and not self.sources:
            raise Blocked("language")
        if len(words) >= 4 and len(small) >= 2 and not english and self.english:
            raise Blocked("language")
        count = plain_words(line)
        if not count:
            self.run = self.words = 0
            return
        self.run, self.words = self.run + 1, self.words + count
        sentence = count >= 4 and line.strip()[0].isupper() and line.rstrip()[-1] in ".!?"
        if self.most <= 2 and sentence or self.run > self.most and self.words >= 9 or self.most < 60 and count > 28:  # fmt: skip
            raise Blocked("prose")


ENGLISH = set("the a an of to is are was be been in on for with that this it and or not from by as at you your will can has have but no any if when all its which only".split())  # fmt: skip
