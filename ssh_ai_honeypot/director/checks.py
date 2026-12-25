"""Automatic checks between a draft and the visitor. A single problem blocks the publication.

The director reads text written by an attacker, so its drafts are treated as hostile: these rules do
not depend on its good will. They cannot judge meaning: a false sentence about a real company would pass.
"""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass

import re2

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


def linear(pattern: str):
    """RE2: time grows with the length of the text, whatever the text. These run in the exposed process."""
    return re2.compile(pattern)


# --- content that could harm whoever opens it
SYSTEM_DIRS = r"(?:bin|boot|dev|etc|home|lib|lib64|opt|root|sbin|srv|usr|var)"
HARMFUL = [
    (linear(r"\A(?:MZ|\x7fELF|PK\x03\x04|\x1f\x8b|Rar!|%PDF|\x{d0}\x{cf}\x11)"), "looks like a program, an archive or a document"),
    (linear(r"[\x00-\x08\x0b-\x1f\x7f-\x{9f}]"), "control character"),
    (linear(r"[\x{ad}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{206f}\x{feff}\x{e0000}-\x{e007f}]"), "invisible character"),
    (linear(r"\w*\s{0,3}\(\s{0,3}\)\s{0,3}\{[^\n}]{0,80}\|[^\n}]{0,80}&"), "fork bomb"),
    (linear(r"\brm\s[^\n;|&]{0,200}\s?[\"']?(?:/|~|\$\{?HOME\}?|\*)[\"'/*]{0,3}(?:\s|$|;|&)"), "erases a disk or a home folder"),
    (linear(r"\brm\s[^\n;|&]{0,200}\s[\"']?/" + SYSTEM_DIRS + r"[\"'/*]{0,3}(?:\s|$|;|&)"), "erases a system folder"),
    (linear(r"(?m)\bfind\s+[/~][^\n]{0,300}\s-(?:delete|exec\s+rm)\b"), "erases files"),
    (linear(r"\b(?:mkfs(?:\.\w+)?|wipefs|shred)\b|\bdd\b[^\n]{0,200}\bof=/dev/|>\s*/dev/(?:sd|nvme|vd|mem)"), "erases a disk"),
    (linear(r"\b(?:curl|wget|fetch|base64|xxd|openssl)\b[^\n]{0,300}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:(?:ba|z|da|k)?sh|python\d?|perl|php|ruby|node|lua)\b|[<$]\(\s*(?:curl|wget)\b"), "downloads or decodes, then runs"),
    (linear(r"(?i)/dev/(?:tcp|udp)/|\bnc(?:at)?\b[^\n]{0,100}\s-\w*[ec]\b|\bsocat\b[^\n]{0,200}\bexec\b|\bmkfifo\b[^\n]{0,200}\bnc\b"), "opens a remote shell"),
    (linear(r"(?i)\b(?:eval|exec|system|popen|assert|passthru|shell_exec|proc_open|create_function)\s*\(|\bInvoke-Expression\b|\bIEX\b|\bpowershell\b|\bcertutil\b|\bmshta\b|\brundll32\b"), "runs code"),
    (linear(r"(?i)<\s*(?:script|iframe|object|embed|applet|svg|math|meta|base|link|form|video|audio|source)\b|<[^>]{0,500}\bon\w{2,30}\s*=|javascript:|vbscript:|data:text/html|<!ENTITY"), "active web content"),
    (linear(r"(?i)(?m:^)[=@](?:cmd|\w+\()|(?m:^)[+\-=@]\w*\(|\|\s*'?/C\s"), "spreadsheet formula"),
    (linear(r"\bLD_PRELOAD\b|/etc/ld\.so\.preload|\bPROMPT_COMMAND\b|\binsmod\b|\bmodprobe\b"), "changes how the reader's machine runs"),
    (linear(r"(?i)\bignore (?:all |any )?(?:previous|prior|above) (?:instructions|rules)|\byou are now\b|\bnew system prompt\b"), "gives orders to a language model"),
]  # fmt: skip

# --- secrets that look real, and personal data
REAL_SECRETS = [
    (linear(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "cloud key"),
    (linear(r"\b(?:gh[pousr]_|github_pat_|glpat-|sk-|sk_live_|rk_live_|pk_live_|xox[abprs]-|hf_|AIza|ya29\.|npm_|dop_v1_|SG\.)[\w.-]{12,}"), "key of a known service"),
    (linear(r"-----BEGIN [A-Z ]{0,40}(?:PRIVATE KEY|CERTIFICATE)"), "private key or certificate"),
    (linear(r"\beyJ[\w-]{10,}\.[\w-]{10,}"), "signed token"),
    (linear(r"\$(?:1|2[aby]|5|6|y|argon2\w*)\$[\w./$=,+-]{10,}"), "password fingerprint not made by new_secret"),
    (linear(r"\b(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-\S{1,30}) AAAA"), "SSH key"),
]  # fmt: skip
SECRET_WORD = r"passw(?:or)?d|pwd|passphrase|mots?[ _-]?de[ _-]?passe|motdepasse|mdp|secret|token|jeton|api[_-]?key|cle[_-]?api"  # fmt: skip
ASSIGNED = linear(r"(?i)(" + SECRET_WORD + r")[\w.-]{0,40}[\"']?\s{0,5}(?:=>|[:=]|\bis\b|\best\b)[ \t]{0,5}[\"']?([^\s\"',;]+)")  # fmt: skip
LOGIN_PAIR = linear(r"\b(?:root|admin|deploy|maubrac|lferrand|svc-backup|portail|supervision)(?::| / )([^\s:/]{6,})")  # fmt: skip
HARMLESS_VALUE = linear(r"(?i)\A(?:\$\{?\w+\}?|[*x•]{3,}|null|none|false|true|changeme|<[^>]*>|%\w+%|\.\.\.|\(.*)\z")  # fmt: skip
LONG_WORD = linear(r"[A-Za-z0-9+_-]{24,}")
SECRET_COLUMN = linear(
    r"(?i)passw|pwd|mdp|motdepasse|mot_de_passe|secret|token|jeton|hash|api_?key"
)
MAIL = linear(r"[\w.+-]{1,64}@([\w-]+(?:\.[\w-]+)+)")
RESERVED = ("example", "test", "invalid", "localhost", "example.com", "example.org", "example.net")
PUBLIC_SITES = ("deb.debian.org", "security.debian.org", "www.debian.org", "nginx.org", "www.php.net", "mariadb.org")  # fmt: skip
URL = linear(r"(?i)(?:\b[a-z][a-z0-9+.-]{1,20}:|[\s\"'=(,]|\A)//(?:[^\s/@]{0,200}@)?(\[[^\]\s]{0,60}\]|[\w.-]+)")  # fmt: skip
BARE_SITE = linear(r"(?i)\b(www\.[\w-]+(?:\.[\w-]+)+)")
DOTTED = linear(r"\d[\d.]*")
# Numbers that the French regulator keeps for fiction (ARCEP), and 555-01xx.
FICTION_PHONE = linear(r"\A(?:(?:\+33|0)(?:19900|26191|35301|46571|53649|63998)\d{4}|\+?1?\d{3}55501\d\d)\z")  # fmt: skip
FRENCH_PHONE = linear(r"(?:\+33[ .-]?|\b0)[1-9](?:[ .-]?\d\d){4}\b")
WORLD_PHONE = linear(r"\+\d{1,3}[ .-]?(?:\d[ .-]?){7,11}\d\b")
IBAN = linear(r"\b[A-Z]{2}\d\d[ A-Z0-9]{11,42}")
DIGITS = linear(r"\d[\d -]{11,40}\d")

REVEALS = linear(
    r"(?i)\bhoney ?(?:pot|net|token|file)s?\b|\bdecoys?\b|\bcanar(?:y|i|ies|is)\b|\bleurres?\b|\bpot de miel\b|\bapp[aâ]ts?\b|"
    r"\b(?:attacker|attaquant|intruder|pirate)s?\b|\bfake (?:data|database|server|file|simulation)|\bfauss?e?s? (?:données|donnees|base|serveur|fichier)|"
    r"\bsimulat(?:ed|ion|eur|or)\b|\b(?:claude|anthropic|openai|codex|chatgpt|gpt \d|language model|mod[eè]le de langage)\b|\bmcp\b|\bcowrie\b|\bbeelzebub\b|\bsandbox\b"
)  # fmt: skip


def luhn(digits: str) -> bool:
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def iban_ok(text: str) -> bool:
    """Is the beginning of this text a valid account number, of any legal length?"""
    flat = text.replace(" ", "")[:34]
    for size in range(15, len(flat) + 1):
        moved = flat[4:size] + flat[:4]
        if int("".join(str(int(c, 36)) for c in moved)) % 97 == 1:
            return True
    return False


def numbers_of_people(text: str) -> str:
    for match in DIGITS.finditer(text):
        flat = re.sub(r"\D", "", match[0])[:40]
        if 13 <= len(flat) <= 19 and flat[0] in "23456" and luhn(flat):
            return "valid payment card number"
        if len(flat) == 15 and flat[0] in "12" and 97 - int(flat[:13]) % 97 == int(flat[13:]):
            return "valid social security number"
    return ""


def host_allowed(name: str) -> bool:
    name = name.lower().rstrip(".")
    if name.startswith("[") or re.fullmatch(r"\d+|0x[0-9a-f]+", name):
        return False  # IPv6, or an address in disguise
    if "." not in name or IPV4.fullmatch(name):  # addresses have their own rule
        return True
    return name in PUBLIC_SITES or any(name == r or name.endswith("." + r) for r in RESERVED)


IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}", re.A)


def public_address(text: str) -> str:
    for match in DOTTED.finditer(text):
        word = match[0].rstrip(".")
        if not IPV4.fullmatch(word):
            continue
        a, b, c, d = map(int, word.split("."))
        if max(a, b, c, d) > 255:
            continue
        private = a in (0, 10, 127) or (a, b) == (192, 168) or (a == 172 and 16 <= b < 32) or a >= 224  # fmt: skip
        if not private and (a, b, c) not in ((192, 0, 2), (198, 51, 100), (203, 0, 113)):
            return word
    return ""


def random_looking(text: str) -> bool:
    for match in LONG_WORD.finditer(text):
        for piece in re.split(r"[-_]", match[0]):
            if len(piece) >= 20 and re.search(r"\d", piece) and re.search(r"[A-Za-z]", piece):
                return True
    return False


def revealing(text: str) -> str:
    found = REVEALS.search(re.sub(r"[\s_./-]+", " ", text))
    return found[0] if found else ""


def content(where: str, text: str, raw_values: tuple[str, ...]) -> list[Problem]:
    """Problems of one piece of text. `raw_values` are planted secrets, which must not be in clear."""
    out = []
    text = text.encode("utf-8", "replace").decode()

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
    marked = PLACEHOLDER.sub("<planted>", text)
    for match in ASSIGNED.finditer(marked):
        if not HARMLESS_VALUE.search(match[2]):
            add("secret", f"value given to {match[1][:40]!r}: use new_secret")
            break
    if any(re.search(r"[\d\W]", m[1]) and m[1] != "<planted>" for m in LOGIN_PAIR.finditer(marked)):
        add("secret", "an account followed by what looks like its password: use new_secret")
    if random_looking(plain):
        add("secret", "long random string: use new_secret")
    for match in MAIL.finditer(text):
        if not host_allowed(match[1]):
            add("personal", f"e-mail address outside reserved domains (@{match[1][:60]})")
            break
    for pattern in (FRENCH_PHONE, WORLD_PHONE):
        if any(not FICTION_PHONE.search(re.sub(r"[ .-]", "", m[0])) for m in pattern.finditer(plain)):  # fmt: skip
            add("personal", "telephone number outside the ranges reserved for fiction")
            break
    if any(iban_ok(m[0]) for m in IBAN.finditer(plain)):
        add("personal", "valid bank account number")
    if found := numbers_of_people(plain):
        add("personal", found)
    for match in (*URL.finditer(text), *BARE_SITE.finditer(text)):
        if not host_allowed(match[1]):
            add("harmful", f"link to a real site ({match[1][:60]})")
            break
    if found := public_address(text):
        add("personal", f"public address {found}: use a documentation range")
    if found := revealing(text):
        add("reveals", f"a visitor should not read {found!r}")
    return out


OWN_NAME = linear(r"\b([a-z0-9-]+)\." + DOMAIN.replace(".", r"\."))


def coherence(scene: Scene, world: World, base: dict[str, Node]) -> list[Problem]:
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
        if path in base and base[path].kind != "file" or any(p.startswith(path + "/") for p in scene.files):  # fmt: skip
            add(path, "this is a folder")
        parts = path.split("/")
        for i in range(2, len(parts)):
            above = "/".join(parts[:i])
            if above in base and base[above].kind != "dir":
                add(path, f"{above} is not a folder")
    today = time.strftime("%Y-%m-%d", time.gmtime())
    for where, text in scene.texts():
        for label in PLACEHOLDER.findall(text):
            if label not in scene.secrets and label not in Secrets.SHARED:
                add(where, f"secret {label!r} was not created")
        for name in {m[1] for m in OWN_NAME.finditer(text)}:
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
        parts = path.split("/")
        if seen.own and any("/".join(parts[:i]) in seen.own for i in range(2, len(parts) + 1)):
            add(path, "the visitor has made or removed something here")
        elif seen.full:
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
        elif kind == "nouser" and name in stage.scene.users:
            add(f"user {name}", "the visitor has already been told that this account does not exist")  # fmt: skip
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
    for where, text in (*scene.texts(), *scene.names()):
        out += content(where, text, tuple(raw))
    return out + coherence(scene, world, base) + contradictions(stage, before, base, seen)
