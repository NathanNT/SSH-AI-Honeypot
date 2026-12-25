"""Automatic checks between a draft and the visitor. A single problem blocks the publication.

The director reads text written by an attacker, so its drafts are treated as hostile: these rules do
not depend on its good will. They cannot judge meaning: a false sentence about a real company would pass.
"""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass

from ..vfs import Node, Seen
from ..world import ADDRESSES, DOMAIN, PEOPLE, World
from .scene import PLACEHOLDER, SYSTEM_USERS, Scene, Secrets, Stage


@dataclass(frozen=True)
class Problem:
    kind: str  # contradiction | incoherent | secret | personal | harmful | reveals | size
    where: str
    detail: str

    def as_dict(self) -> dict:
        return asdict(self)


# --- content that could harm whoever opens it
HARMFUL = [
    (re.compile(r"^(?:MZ|\x7fELF|PK\x03\x04|\x1f\x8b|Rar!|%PDF|\xd0\xcf\x11)"), "looks like a program, an archive or a document"),
    (re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"), "control character"),
    (re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"), "invisible character"),
    (re.compile(r":\s*\(\s*\)\s*\{.*\|.*&.*\}"), "fork bomb"),
    (re.compile(r"\brm\s+(?:-\w+\s+)*-\w*[rf]\w*\s+(?:--no-preserve-root\s+)?[\"']?(?:/|~|\$HOME|\*)(?:[\"'\s*]|$)", re.M), "erases a disk or a home folder"),
    (re.compile(r"\b(?:mkfs(?:\.\w+)?|wipefs|shred)\b|\bdd\b[^\n]*\bof=/dev/|>\s*/dev/(?:sd|nvme|vd|mem)"), "erases a disk"),
    (re.compile(r"\b(?:curl|wget|fetch)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bbase64\s+(?:-d|--decode)[^\n]*\|\s*(?:ba|z|da)?sh\b"), "downloads or decodes, then runs"),
    (re.compile(r"/dev/(?:tcp|udp)/|\bnc(?:at)?\b[^\n]*\s-\w*[ec]\b|\bsocat\b[^\n]*\bexec\b|\bmkfifo\b[^\n]*\bnc\b", re.I), "opens a remote shell"),
    (re.compile(r"\b(?:eval|exec|system|popen|assert|passthru|shell_exec|proc_open)\s*\(|\bInvoke-Expression\b|\bIEX\b|\bpowershell\b|\bcertutil\b|\bmshta\b|\brundll32\b", re.I), "runs code"),
    (re.compile(r"<\s*(?:script|iframe|object|embed|applet|svg|meta|base)\b|\bon(?:load|error|click|mouseover|focus)\s*=|javascript:|data:text/html|<!ENTITY", re.I), "active web content"),
    (re.compile(r"(?m)^[=@](?:cmd|\w+\()|^[+\-=@]\w*\(|\|\s*'?/C\s", re.I), "spreadsheet formula"),
    (re.compile(r"\bLD_PRELOAD\b|/etc/ld\.so\.preload|\bPROMPT_COMMAND\b|\binsmod\b|\bmodprobe\b"), "changes how the reader's machine runs"),
    (re.compile(r"\bignore (?:all |any )?(?:previous|prior|above) (?:instructions|rules)|\byou are now\b|\bnew system prompt\b", re.I), "gives orders to a language model"),
]  # fmt: skip

# --- secrets that look real, and personal data
REAL_SECRETS = [
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "cloud key"),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_|glpat-|sk-|sk_live_|rk_live_|pk_live_|xox[abprs]-|hf_|AIza|ya29\.|npm_|dop_v1_|SG\.)[\w.-]{12,}"), "key of a known service"),
    (re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE)"), "private key or certificate"),
    (re.compile(r"\beyJ[\w-]{10,}\.[\w-]{10,}"), "signed token"),
    (re.compile(r"\$(?:1|2[aby]|5|6|y|argon2\w*)\$[\w./$=,+-]{10,}"), "password fingerprint not made by new_secret"),
    (re.compile(r"\b(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-\S+) AAAA"), "SSH key"),
]  # fmt: skip
ASSIGNED = re.compile(r"(?i)\b[\w.-]*(?:passw(?:or)?d|pwd|passphrase|mot[ _-]?de[ _-]?passe|motdepasse|mdp|secret|token|api[_-]?key|cle[_-]?api)[\w.-]*[\"']?\s*(?:=>|[:=])[ \t]*[\"']?([^\s\"',;]+)")  # fmt: skip
HARMLESS_VALUE = re.compile(r"\$\{?\w+\}?|[*x•]{3,}|null|none|false|true|changeme|<[^>]*>|%\w+%|\.\.\.|\(.*", re.I)  # fmt: skip
LONG_RANDOM = re.compile(r"\b(?=[A-Za-z0-9+/_-]*\d)(?=[A-Za-z0-9+/_-]*[A-Za-z])[A-Za-z0-9+/_-]{24,}={0,2}")  # fmt: skip
SECRET_COLUMN = re.compile(r"(?i)passw|pwd|mdp|motdepasse|mot_de_passe|secret|token|hash|api_?key")
MAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
RESERVED_NAMES = (".example", ".test", ".invalid", ".localhost", "example.com", "example.org", "example.net")  # fmt: skip
PUBLIC_SITES = ("deb.debian.org", "security.debian.org", "www.debian.org", "nginx.org", "www.php.net", "mariadb.org")  # fmt: skip
URL = re.compile(r"(?i)\b(?:https?|ftp|sftp|ssh|ldap|smb|jdbc:\w+|mysql)://(?:[^\s/@]*@)?([\w.-]+)")
IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
# Numbers that the French regulator keeps for fiction (ARCEP), and 555-01xx.
FICTION_PHONE = re.compile(r"(?:\+33|0)(?:19900|26191|35301|46571|53649|63998)\d{4}|\+?1?\d{3}55501\d\d")  # fmt: skip
PHONE = re.compile(r"(?<![\w.+-])(?:\+33[ .-]?|0)[1-9](?:[ .-]?\d\d){4}(?![\d-])|(?<![\w+])\+\d{1,3}[ .-]?(?:\d[ .-]?){7,11}\d(?!\d)")  # fmt: skip
IBAN = re.compile(r"\b([A-Z]{2}\d\d)((?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?)\b")
CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
NIR = re.compile(r"(?<!\d)([12] ?\d\d ?(?:0[1-9]|1[0-2]) ?\d{2} ?\d{3} ?\d{3}) ?(\d{2})(?!\d)")

REVEALS = re.compile(
    r"(?i)\bhoney ?(?:pot|net|token|file)s?\b|\bdecoys?\b|\bcanar(?:y|i|ies|is)\b|\bleurres?\b|\bpot de miel\b|\bappats?\b|\bappâts?\b|"
    r"\b(?:attacker|attaquant|intruder|pirate)s?\b|\bfake (?:data|database|server|file)|\bfauss?e?s? (?:données|base|serveur|fichier)|"
    r"\bsimulat(?:ed|ion|eur|or)\b|\b(?:claude|anthropic|openai|codex|chatgpt|gpt-\d|language model|mod[eè]le de langage)\b|\bmcp\b|\bcowrie\b|\bbeelzebub\b|\bsandbox\b"
)  # fmt: skip


def luhn(digits: str) -> bool:
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def iban_ok(text: str) -> bool:
    flat = text.replace(" ", "")
    if not 15 <= len(flat) <= 34:
        return False
    moved = flat[4:] + flat[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def host_allowed(name: str) -> bool:
    name = name.lower().rstrip(".")
    return "." not in name or name.endswith(RESERVED_NAMES) or name in PUBLIC_SITES


def content(where: str, text: str, raw_values: tuple[str, ...]) -> list[Problem]:
    """Problems of one piece of text. `raw_values` are planted secrets, which must not be in clear."""
    out = []

    def add(kind: str, detail: str) -> None:
        out.append(Problem(kind, where, detail))

    for pattern, what in HARMFUL:
        if pattern.search(text):
            add("harmful", what)
    if any(v in text for v in raw_values):
        add("secret", "a planted secret written in clear")
    plain = PLACEHOLDER.sub(" ", text)
    for pattern, what in REAL_SECRETS:
        if pattern.search(plain):
            add("secret", what)
    for match in ASSIGNED.finditer(PLACEHOLDER.sub("<planted>", text)):
        if not HARMLESS_VALUE.fullmatch(match[1]):
            add("secret", f"value given to {match[0].split('=')[0].split(':')[0].strip()[:40]!r}: use new_secret")  # fmt: skip
            break
    if LONG_RANDOM.search(re.sub(r"[\w./:-]*/[\w./-]*", " ", plain)):
        add("secret", "long random string: use new_secret")
    for match in MAIL.finditer(text):
        if not host_allowed(match[1]):
            add("personal", f"e-mail address outside reserved domains (@{match[1][:60]})")
            break
    for match in PHONE.finditer(plain):
        if not FICTION_PHONE.fullmatch(re.sub(r"[ .-]", "", match[0])):
            add("personal", "telephone number outside the ranges reserved for fiction")
            break
    if any(iban_ok(m[1] + m[2]) for m in IBAN.finditer(plain)):
        add("personal", "valid bank account number")
    if any(luhn(d) for m in CARD.finditer(plain) if 13 <= len(d := re.sub(r"\D", "", m[0])) <= 19 and d[0] in "23456"):  # fmt: skip
        add("personal", "valid payment card number")
    if any(97 - int(m[1].replace(" ", "")) % 97 == int(m[2]) for m in NIR.finditer(plain)):
        add("personal", "valid social security number")
    for match in URL.finditer(text):
        if not host_allowed(match[1]) and not IPV4.fullmatch(match[1]):
            add("harmful", f"link to a real site ({match[1][:60]})")
            break
    for match in IPV4.finditer(text):
        a, b, c, d = map(int, match.groups())
        if max(a, b, c, d) > 255:
            continue
        private = a in (0, 10, 127) or (a, b) == (192, 168) or (a == 172 and 16 <= b < 32) or a >= 224  # fmt: skip
        documentation = (a, b, c) in ((192, 0, 2), (198, 51, 100), (203, 0, 113))
        if not private and not documentation:
            add("personal", f"public address {match[0]}: use a documentation range")
            break
    found = REVEALS.search(text)
    if found:
        add("reveals", f"a visitor should not read {found[0]!r}")
    return out


def coherence(scene: Scene, world: World) -> list[Problem]:
    """Does the decor agree with itself and with the fictional company?"""
    out = []
    hosts = {**ADDRESSES, **{n: h["address"] for n, h in scene.hosts.items()}}
    addresses = list(hosts.values())
    logins = {*SYSTEM_USERS, *(p[0] for p in PEOPLE), *scene.users}

    def add(where: str, detail: str) -> None:
        out.append(Problem("incoherent", where, detail))

    for name, h in scene.hosts.items():
        if addresses.count(h["address"]) > 1:
            add(name, f"address {h['address']} is used twice")
    for login in scene.users:
        if login in {p[0] for p in PEOPLE} or login in SYSTEM_USERS:
            add(f"user {login}", "this account already exists")
    accounts = {("db01", "portail"): ("portail", "db")}  # what the portal's settings say
    for key, db in scene.databases.items():
        host, _, name = key.partition("/")
        if host not in hosts:
            add(key, f"no machine is called {host}")
        known = accounts.setdefault((host, name), (db["user"], db["secret"]))
        if known != (db["user"], db["secret"]):
            add(key, f"the settings visible on web01 give user {known[0]!r} with secret {known[1]!r}")  # fmt: skip
        if db["secret"] not in (*scene.secrets, *Secrets.SHARED):
            add(key, f"secret {db['secret']!r} was not created")
        if not db["tables"]:
            add(key, "no table: a visitor would find an empty database")
        for table, t in db["tables"].items():
            for i, column in enumerate(t["columns"]):
                if SECRET_COLUMN.search(column):
                    for row in t["rows"]:
                        v = row[i]
                        if v is not None and not PLACEHOLDER.fullmatch(str(v)):
                            out.append(Problem("secret", f"{key}.{table}", f"column {column}: use new_secret(kind='hash')"))  # fmt: skip
                            break
    for path, item in scene.files.items():
        if item["owner"] not in logins:
            add(path, f"no account is called {item['owner']}")
        if path.startswith("/home/") and path.split("/")[2] not in logins:
            add(path, "the home folder of nobody")
    today = time.strftime("%Y-%m-%d", time.gmtime())
    for where, text in scene.texts():
        for label in PLACEHOLDER.findall(text):
            if label not in scene.secrets and label not in Secrets.SHARED:
                add(where, f"secret {label!r} was not created")
        for name in set(re.findall(rf"\b([a-z0-9-]+)\.{re.escape(DOMAIN)}", text)):
            if name not in hosts and name != "www":
                add(where, f"no machine is called {name}")
        for address in set(re.findall(r"(?<![\d.])10\.20\.0\.\d{1,3}(?![\d.])", text)):
            if address not in addresses and address != "10.20.0.1":
                add(where, f"no machine has the address {address}")
        settings = dict(re.findall(r"(?m)^(DB_\w+)=[\"']?([^\s\"']*)", text))
        if "DB_HOST" in settings and "DB_DATABASE" in settings:
            host = next((n for n, a in hosts.items() if settings["DB_HOST"] in (n, a, f"{n}.{DOMAIN}")), "")  # fmt: skip
            known = accounts.get((host, settings["DB_DATABASE"]))
            if not known:
                add(where, "these settings lead to a database that does not exist")
            elif settings.get("DB_USERNAME", known[0]) != known[0] or settings.get("DB_PASSWORD", "{{secret:" + known[1] + "}}") != "{{secret:" + known[1] + "}}":  # fmt: skip
                add(where, "these settings do not open the database they name")
        if where.startswith("/var/log/") and any(d > today for d in re.findall(r"\b20\d\d-\d\d-\d\d\b", text)):  # fmt: skip
            add(where, "a log cannot hold a date in the future")
    return out


def contradictions(stage: Stage, before: Stage | None, base: dict[str, Node], seen: Seen) -> list[Problem]:  # fmt: skip
    """Would the visitor see something change that they have already looked at?"""
    out = []
    old_nodes = before.nodes if before else {}

    def add(where: str, detail: str) -> None:
        out.append(Problem("contradiction", where, detail))

    for path in {**old_nodes, **stage.nodes}:
        new = stage.nodes.get(path) or base.get(path)
        old = old_nodes.get(path) or base.get(path)
        if new is not None and old is not None and new.print == old.print and new.kind == old.kind:
            continue
        parent = path.rpartition("/")[0] or "/"
        if seen.full:
            add(path, "the visitor has looked at too much for any change")
        elif path in seen.files and (new is None or seen.files[path] != new.print):
            add(path, "the visitor has already read or listed this file")
        elif path in seen.missing and new is not None:
            add(path, "the visitor has already been told that it does not exist")
        elif parent in seen.folders and (old is None or new is None):
            add(path, f"the visitor has already listed {parent}")
    old_scene = before.scene if before else Scene()
    for fact in tuple(seen.facts):
        kind, _, name = fact.partition(":")
        if kind == "db" and stage.scene.databases.get(name) != old_scene.databases.get(name):
            add(name, "the visitor has already opened this database")
        elif kind == "host" and stage.scene.hosts.get(name) != old_scene.hosts.get(name):
            add(name, "the visitor has already contacted this machine")
        elif kind == "nohost" and stage.host(name):
            add(name, "the visitor has already been told that this machine does not exist")
        elif kind == "nodb" and name in stage.scene.databases:
            add(name, "the visitor has already been told that this database does not exist")
        elif kind == "refused":
            where, _, account = name.partition("|")
            for key, db in stage.scene.databases.items():
                if key.startswith(where + "/") and account == login_print(db["user"], db["password"]):  # fmt: skip
                    add(key, "these credentials were refused to the visitor earlier")
    return out


def login_print(user: str, password: str) -> str:
    return Node("file", f"{user}\0{password}").print


def review(scene: Scene, stage: Stage, before: Stage | None, world: World, secrets: Secrets, base: dict[str, Node], seen: Seen) -> list[Problem]:  # fmt: skip
    raw = [lure.password for lure in world.lures.values()] + [world.marker, world.seed]
    raw += [secrets.value(k) for k in Secrets.SHARED] + list(stage.secrets.values())
    out = []
    for where, text in scene.texts():
        out += content(where, text, tuple(raw))
    for name, host in scene.hosts.items():
        out += content(f"machine {name}", host["role"], tuple(raw))
    return out + coherence(scene, world) + contradictions(stage, before, base, seen)
