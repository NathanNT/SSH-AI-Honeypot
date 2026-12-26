"""Which command lines a model may read, and in what form. Everything else gets no model.

A list of what is allowed, not of what is suspicious:
- a program with options: each argument must be an option, a column, a path, a unit... that THIS program or
  THIS machine knows. One unknown word, and there is no question to ask.
- a short program (Perl, PHP, awk, Python): it is rebuilt from the words of the language. Names that the
  visitor chose become v1, v2; their texts become names drawn for the question. When such a text would go
  through a function that measures or changes it, the answer would be wrong: no question either.
What comes out holds no word that the visitor chose. `readable` gives the same line back when it is given
one that it made: the broker checks a question that way.
"""

from __future__ import annotations

import ast
import builtins
import re
import shlex
import sys
from collections.abc import Callable
from functools import cache

from ..config import Settings
from ..persona import BASE_USERS, BIN_NAMES, PROCESSES, SBIN_NAMES, Persona
from ..shell.programs import ARCHIVE, DISK, INSTALLED, UNITS

NAME = re.compile(r"[bcdfghjkmnpqrstvwxz][2-9][bcdfghjkmnpqrstvwxz]{2}[2-9][bcdfghjkmnpqrstvwxz]{2}")  # fmt: skip
MOST_ARGUMENTS, LONGEST, WHOLE = 40, 1500, 3000  # arguments, characters of one, of all
MOST_NAMES = 40  # of its variables
MOST_TEXTS = 40  # texts of the visitor replaced in one program


class NoQuestion(Exception):
    """Nothing is asked of a model. The text says why, in our words."""


Mask = Callable[[str], str]

# --- programs with options. Words, and kinds between < >. `-{abc}`: any of these letters together.

GRAMMAR = {
    "lsof": "-{abnPRtUl} -i -p -u -c <num> <user> <process> <inet> <path>",
    "ps": "-{aefuxwAlHjLTFycm} {auxfewlhj} -o -eo -Ao -p -u -U -C --forest --no-headers --headers --sort <num> <user> <process> <columns>",
    "ss": "-{tulnpaeismorHO46xw} --tcp --udp --listening --numeric --processes --summary --all state established listening connected",
    "netstat": "-{tulnpaeirsWcg46} --tcp --udp --listening --numeric --programs --route --statistics",
    "ip": "-{sdc46} -br -brief -json -j -o addr address a link l route r neigh neighbor n rule maddr netns tunnel show list ls table main local all dev ens18 lo up",
    "df": "-{hHikaTPl} --total --inodes --print-type --human-readable --output -x -t ext4 tmpfs devtmpfs <path>",
    "free": "-{bkmghtwl} -s -c --si --total --wide <num>",
    "lsblk": "-{afmdnpblrJPtSzDOi} -o --json --output-all --tree --ascii --pairs --raw --topology --discard --perms --noheadings --nodeps --output <disk> <path>",
    "findmnt": "-{aAbcDfilnPrRsuUvJ} -t -o --real --pseudo --df --json --list ext4 tmpfs proc sysfs <path>",
    "blkid": "-o -s -p value full list export udev UUID TYPE PARTUUID LABEL <path>",
    "lscpu": "-{abcepsxyJBC} --json --extended --parse --caches --online --offline --all", "lsmem": "-{abhJnoPrSs} --json --all --summary", "lspci": "-{vnktmqbD} -nn -vv -vvv -mm", "lsusb": "-{vt}",
    "lsns": "-{Jlnpru} -t -p mnt net pid uts ipc user cgroup time <num>", "lslogins": "-{aefGLnrsuzZ} -u -l --user-accs --system-accs <user>", "lslocks": "-{binpru} --json", "ipcs": "-{imqsatpclub}",
    "journalctl": "-{xefrkaqm} -b -u -p -n -o -t -g --unit --since --until --no-pager --no-hostname --disk-usage --list-boots --header --utc --system --user --reverse --priority --boot --lines --output --grep emerg alert crit err warning notice info debug short short-iso short-precise json json-pretty cat verbose with-unit <num> <unit> <time>",
    "systemctl": "show cat status list-timers list-sockets list-dependencies list-jobs list-units list-unit-files show-environment -{laqnt} -p -P -o -n --property --value --all --no-pager --no-legend --full --type --state --reverse --lines --output short json cat verbose service timer socket target mount active inactive failed enabled disabled running <unit> <property> <num>",
    "timedatectl": "show status timesync-status show-timesync list-timezones --all --value -p --property --no-pager Timezone NTP NTPSynchronized TimeUSec LocalRTC", "hostnamectl": "status hostname icon-name chassis --static --pretty --transient --json --json=short --json=pretty",
    "loginctl": "list-sessions list-users session-status user-status show-session show-user list-seats --no-pager <user> <num>", "localectl": "status list-locales list-keymaps --no-pager", "networkctl": "list status lldp --all --no-pager ens18 lo",
    "locale": "-{amck} LC_CTYPE LC_NUMERIC LC_TIME LC_COLLATE LC_MONETARY LC_MESSAGES LC_ALL charmap decimal_point thousands_sep abday day abmon mon d_t_fmt d_fmt t_fmt am_pm yesexpr noexpr int_curr_symbol currency_symbol",
    "openssl": "version ciphers list engine errstr help -{avbdposftecm} -tls1_2 -tls1_3 -commands -digest-commands -cipher-commands -digest-algorithms -cipher-algorithms -providers -help",
    "tcpdump": "-D --list-interfaces -h --help", "gpg": "-{kK} --list-keys --list-secret-keys --list-config --list-public-keys --fingerprint --help", "iptables": "-{nvSxL} -t --list --list-rules --line-numbers --verbose --numeric INPUT OUTPUT FORWARD PREROUTING POSTROUTING filter nat mangle raw security", "ip6tables": "-{nvSxL} INPUT OUTPUT FORWARD",
    "nft": "list ruleset tables chains sets table ip ip6 inet filter nat -a -n -j --json", "ethtool": "-i -k -S -g -a -c -l -m -P ens18 lo", "route": "-{nev} -4 -6", "vmstat": "-{afmnsdDwt} -S -p M m k K sda1 <num>", "dmesg": "-{THwxkutrLPS} -l --level --human --ctime --decode --color --notime emerg alert crit err warn notice info debug",
    "prlimit": "-p --pid --nofile --nproc --core --as --cpu --json --noheadings <num>", "taskset": "-p -c -pc -cp <num>", "pmap": "-{xXdqp} <num>", "chage": "-l --list <user>", "getent": "passwd group hosts services protocols networks shadow ahosts localhost ssh http https mysql <user> <num>",
    "last": "-{aFixwRd} -n reboot root deploy pts/0 tty1 <num>", "lastlog": "-u -t -b <user> <num>", "w": "-{hsfiou} <user>", "who": "-{abdHlmpqrstTu}", "uptime": "-p -s --pretty --since", "du": "-{abchkmsSxLHDl} -d --max-depth --apparent-size --si <num> <path>", "stat": "-L -f -t --file-system --terse --dereference <path>",
    "modinfo": "-{adlpn} -F ext4 virtio_net virtio_scsi libata drm qxl tls", "update-alternatives": "--display --query --config --get-selections --list editor vi awk pager", "gcc": "-v -Q -dumpspecs -dumpfullversion -print-search-dirs -print-multiarch --print-search-dirs --help --target-help --help=common",
    "dpkg": "-{lsLSpWVCI} --list --status --listfiles --search --get-selections --verify --audit --configure -a --help <package> <path>", "dpkg-query": "-{lsLSpWc} --list --status --listfiles --search <package> <path>", "apt": "show policy depends rdepends list search -a --installed --upgradable --all-versions --help <package>",
    "nginx": "-T -h -? -q", "sshd": "-T -t -d", "php": "-m -i --ini --modules --info", "perl": "-V", "swapon": "--show -v -e --bytes --noheadings", "lsattr": "-{dRalpv} <path>", "getfacl": "-p <path>", "namei": "-{lmovx} <path>", "mountpoint": "-q -d -x <path>", "zdump": "-v UTC", "aa-status": "",
}  # fmt: skip
COLUMNS = set("pid ppid user uid gid group ruser euser cmd comm args command pcpu pmem %cpu %mem cpu mem rss vsz sz size start start_time lstart stime etime etimes time cputime tty tname stat state s pri ni nice nlwp psr wchan sess pgid tgid lwp majflt minflt f flags label unit cgroup cls rtprio name".split())  # fmt: skip
PROPERTIES = set("Id Names Description LoadState ActiveState SubState UnitFileState UnitFilePreset FragmentPath MainPID ControlPID ExecStart ExecStartPre ExecMainStartTimestamp ExecMainStatus ActiveEnterTimestamp Restart RestartUSec NRestarts Type User Group WorkingDirectory Environment MemoryCurrent MemoryMax CPUUsageNSec TasksCurrent TasksMax LimitNOFILE LimitNPROC Requires Wants WantedBy After Before Conflicts Result StatusText Slice ControlGroup InvocationID NextElapseUSecRealtime".split())  # fmt: skip
STANDARD_PORTS = r"(?:[46])?(?:tcp|udp|TCP|UDP)?(?:@\d{1,3}(?:\.\d{1,3}){3})?(?::(?:\d{1,5}|ssh|http|https|mysql|domain|smtp)(?:[,-]\d{1,5}){0,5})?"  # fmt: skip
TIME = r"(?:\d{1,4} (?:sec|second|min|minute|hour|day|week|month|year)s? ago|\d{4}-\d\d-\d\d(?: \d\d:\d\d(?::\d\d)?)?|yesterday|today|now|-\d{1,4}(?:s|m|min|h|d|w))"  # fmt: skip


@cache
def paths() -> frozenset[str]:
    """What every such machine has, whoever visits it."""
    return frozenset(Persona(Settings()).base)


KINDS: dict[str, Callable[[str], bool]] = {
    "num": lambda t: re.fullmatch(r"[+-]?\d{1,7}(?:,\d{1,7}){0,9}", t, re.A) is not None,
    "user": lambda t: t in {u[0] for u in BASE_USERS},
    "process": lambda t: (
        t in {p[8].split()[0].strip("[]:").rpartition("/")[2] for p in PROCESSES} | {"bash", "ps"}
    ),  # fmt: skip
    "inet": lambda t: bool(t) and re.fullmatch(STANDARD_PORTS, t, re.A) is not None,
    "path": lambda t: len(t) < 200 and (t.rstrip("/") or "/") in paths(),
    "columns": lambda t: all(c.lstrip("+-").rstrip("=").lower() in COLUMNS for c in t.split(",")),
    "disk": lambda t: all(c.lstrip("+").lower() in DISK for c in t.split(",")),
    "unit": lambda t: (
        t.removesuffix(".service") in UNITS
        or t
        in (
            "sshd",
            "mysql",
            "sshd.service",
            "multi-user.target",
            "network.target",
            "timers.target",
            "default.target",
        )
    ),  # fmt: skip
    "property": lambda t: all(p in PROPERTIES for p in t.split(",")),
    "package": lambda t: t in INSTALLED or t in ARCHIVE,
    "time": lambda t: re.fullmatch(TIME, t, re.A) is not None,
}


@cache
def rules(program: str) -> tuple[frozenset[str], str, str, tuple[str, ...]]:
    """The words of a program, the letters it takes with and without a dash, and its kinds."""
    tokens = GRAMMAR[program].split()
    dashed = "".join(t[2:-1] for t in tokens if t.startswith("-{"))
    bare = "".join(t[1:-1] for t in tokens if t.startswith("{"))
    kinds = tuple(t[1:-1] for t in tokens if t.startswith("<"))
    return frozenset(t for t in tokens if t[0] not in "<{" and t[:2] != "-{"), dashed, bare, kinds


def known(program: str, argument: str) -> bool:
    """Whether this program, on this machine, has a meaning for this argument."""
    words, dashed, bare, kinds = rules(program)
    if argument in words or any(KINDS[k](argument) for k in kinds):
        return True
    if argument.startswith("--") and "=" in argument:
        option, _, value = argument.partition("=")
        return option in words and all(v in words or any(KINDS[k](v) for k in kinds) for v in [value])  # fmt: skip
    letters = argument[1:] if argument[:1] == "-" else argument
    if letters and len(letters) <= 12 and set(letters) <= set(dashed if argument[0] == "-" else bare):  # fmt: skip
        return True
    if m := re.fullmatch(r"(-[a-zA-Z]{1,6}?)([^a-zA-Z-].*|[A-Z][A-Za-z]+)", argument, re.S):
        head, value = m[1], m[2]  # an option with its value attached: -n20, -pMainPID
        return (head in words or set(head[1:]) <= set(dashed)) and any(KINDS[k](value) for k in kinds)  # fmt: skip
    return False


# --- short programs

PASSIVE = {  # what may stand beside a text of the visitor: it goes through unchanged
    "perl": "print say my our local use strict warnings if elsif else unless for foreach while until last next return sub exit die warn and or not eq ne sleep time defined undef push shift scalar",
    "php": "echo print if else elseif for foreach while do as function return exit die true false null array isset empty unset sleep time and or global static PHP_EOL",
    "awk": "BEGIN END print if else for while do exit next NR NF",
}  # fmt: skip
KNOWN = {  # what a program may use when it holds no such text
    "perl": "abs atan2 cos exp hex int log oct rand sin sqrt srand pop unshift splice keys values each map grep sort reverse join wantarray exists delete localtime gmtime times getppid getpwuid getpwnam hostname cmp lt gt le ge x xor printf close",
    "php": "abs ceil floor round max min rand mt_rand random_int sqrt pow pi count range array_sum array_reverse array_keys array_values array_merge sort rsort shuffle date phpversion php_uname php_sapi_name getcwd get_current_user gethostname getmypid memory_get_usage memory_get_peak_usage sys_getloadavg disk_free_space disk_total_space microtime uniqid ini_get var_dump print_r PHP_VERSION PHP_OS PHP_INT_MAX PHP_INT_SIZE PHP_OS_FAMILY M_PI extension_loaded function_exists get_loaded_extensions php_ini_loaded_file int float bool switch case break continue default const new",
    "awk": "int sqrt sin cos exp log rand srand atan2 FNR printf getline systime delete in break continue OFS ORS RS FS SUBSEP ENVIRON ARGC",
}  # fmt: skip
SPECIAL = {"perl": r"\$(?:[_0$!@,;1-9]|\{?[A-Z]+\}?)|@ARGV|@_|%ENV", "php": r"\$(?:argc|argv|_SERVER|GLOBALS)", "awk": r"\$(?:\d{1,2}|NF|NR)"}  # fmt: skip
NEVER = {  # ways of writing a text that this reader does not follow
    "perl": r"=~|!~|\bq[qrwx]?\b|<<|^=\w|__\w+__|\b(?:m|s|y|tr)\s*[^\w\s;,)=.]|`|\bformat\b|\bv\d+\.\d|->|::|\{\s*\w+\s*\}",
    "php": r"<<<|`|\?>|__\w+__|->|::|\\",
    "awk": r"~|/[^/\n]*[A-Za-z\\][^/\n]*/|\|",
}  # fmt: skip
HOLES = {
    "perl": r"\\[nrt0e\\\"'$@%]|\$(?:\w+|\{\w+\})|@\w+",
    "php": r"\\[nrt0e\\\"'$]|\$\w+|\{\$\w+\}",
    "awk": r"\\[nrt\\\"]",
}
FORMAT = r"%[sdifu%]"
TOKEN = re.compile(r"\s+|\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|([$@%&]*[A-Za-z_]\w*|[$@%]\{?[\w^]+\}?|\$[!@,;$])|(\d[\d_]*(?:\.\d+)?)|([-+*/%=<>!&|^~?:;,.(){}\[\]]+)|(.)", re.S)  # fmt: skip


def spelled(numbers: list[float]) -> bool:
    """A row of numbers that are letters once turned into characters."""
    return sum(32 <= n <= 126 for n in numbers) >= 6


def text_of(piece: str, mask: Mask) -> str:
    """A text without its words: signs and spaces around it stay, short numbers too."""
    lead = len(piece) - len(piece.lstrip(" \t\n.,;:!?()[]{}<>=+-*/|#_'\"~&^%$@\\"))
    tail = len(piece.rstrip(" \t\n.,;:!?()[]{}<>=+-*/|#_'\"~&^%$@\\"))
    if tail <= lead:
        return piece
    core = piece[lead:tail]
    if NAME.fullmatch(core) or re.fullmatch(r"\d{1,6}", core, re.A):
        return piece
    return piece[:lead] + mask(core) + piece[tail:]


def script(text: str, language: str, mask: Mask, attached: bool = False) -> str:
    """A program in Perl, PHP or awk, rebuilt. NoQuestion when a word in it is not one of the language."""
    if re.search(NEVER[language], text, re.M):
        raise NoQuestion("a way of writing that is not followed")
    passive, words = set(PASSIVE[language].split()), set(KNOWN[language].split())
    out, names, numbers, texts, used = [], {}, [], 0, set()

    def variable(name: str) -> str:
        if re.fullmatch(r"v\d{1,2}", name):
            return names.setdefault(name, name)
        if name in names:
            return names[name]
        if len(names) >= MOST_NAMES:
            raise NoQuestion("too many names")
        n = len(names) + 1
        while f"v{n}" in names.values():
            n += 1
        return names.setdefault(name, f"v{n}")

    def chosen(token: str) -> str:
        """`$total` -> `$v1`."""
        if re.fullmatch(SPECIAL[language], token):
            return token
        m = re.fullmatch(r"([$@%&]*)(\{?)(\w+)(\}?)", token)
        if not m:
            raise NoQuestion("a name that is not followed")
        return m[1] + m[2] + variable(m[3]) + m[4]

    pattern = HOLES[language] + (f"|{FORMAT}" if re.search(r"\bprintf\b", text) else "")
    for m in TOKEN.finditer(text):
        if m[1] is not None or m[2] is not None:
            plain, quote = (m[1], '"') if m[1] is not None else (m[2], "'")
            if re.search(r"\\(?:x|u|\d{2}|N|c)", plain) or quote == "'" and "\\" in plain:
                raise NoQuestion("characters written as codes")
            if re.search(r"%[-+ 0-9.]+[a-z]|%c", plain):
                raise NoQuestion("a width")
            pieces = re.split(f"({pattern})", plain) if quote == '"' else [plain]
            for i, piece in enumerate(pieces):
                if i % 2:
                    pieces[i] = re.sub(r"[$@]\{?\w+\}?", lambda v: chosen(v[0]), piece)
                else:
                    pieces[i] = text_of(piece, mask)
                    texts += NAME.search(pieces[i]) is not None
            out.append(quote + "".join(pieces) + quote)
        elif m[3]:
            word = m[3]
            if word[0] in "$@%&":
                out.append(chosen(word))
            elif word in passive or word in words:
                used.add(word)
                out.append(word)
            elif word in names or re.match(r"\s*\(", text[m.end() :]) and re.search(rf"\b(?:sub|function)\s+{word}\b", text) or language == "awk" and re.search(rf"\b{word}\s*(?:[+\-*/]?=(?!=)|\+\+|--)", text):  # fmt: skip
                out.append(variable(word))
            elif out and re.search(r"\b(?:sub|function)\s*$", "".join(out[-2:])):
                out.append(variable(word))
            else:
                raise NoQuestion("a word that this language does not have")
        elif m[4]:
            numbers.append(float(m[4].replace("_", "")))
            if len(m[4]) > 15:
                raise NoQuestion("a long number")
            out.append(m[4])
        elif m[6]:
            raise NoQuestion("a character that is not followed")
        else:
            out.append(m[0] if m[5] else re.sub(r"[^\n]+", " ", m[0]))
        if texts > MOST_TEXTS or len(out) > 1200:
            raise NoQuestion("too long")
    if spelled(numbers):
        raise NoQuestion("characters written as codes")
    if texts and used - passive - {"printf"}:
        raise NoQuestion("a text that would be measured or changed")
    del attached
    return "".join(out)


ATTRIBUTES = frozenset(
    {a for t in (str, list, dict, set, tuple, int, float, bytes) for a in dir(t)}
    | set("path environ getcwd getpid getppid getuid geteuid listdir name sep stat uname cpu_count getloadavg argv version version_info platform executable exit maxsize modules stdout stderr stdin write flush sleep time localtime strftime gmtime ctime datetime now today timedelta date pi e sqrt sin cos tan floor ceil log exp pow gcd factorial random randint choice shuffle seed uniform Counter defaultdict deque namedtuple OrderedDict chain product permutations combinations count islice accumulate reduce lru_cache partial total_seconds year month day hour minute second major minor micro release node system machine processor python_version getrandbits perf_counter monotonic mean median stdev".split())
) - {"encode", "decode", "translate", "maketrans", "fromhex", "hex", "format_map", "removeprefix"}  # fmt: skip
UNCHANGED = {"print", "range", "int", "enumerate", "exit", "quit", "str", "list", "tuple", "dict", "isinstance", "bool"}  # fmt: skip
SPELLERS = {"chr", "ord", "bytes", "bytearray", "eval", "exec", "compile", "__import__", "open", "input", "getattr", "setattr", "globals", "locals", "vars", "memoryview"}  # fmt: skip


class Python(ast.NodeTransformer):
    """The same program with the names and the texts of the visitor replaced."""

    def __init__(self, mask: Mask):
        self.mask, self.names, self.texts, self.numbers = mask, {}, 0, []
        self.calls: set[str] = set()
        self.modules: set[str] = set()
        self.changes = False  # something is done to a text beside printing it

    def variable(self, name: str) -> str:
        if name in ("self", "_", "__name__") or re.fullmatch(r"v\d{1,2}", name):
            return self.names.setdefault(name, name)
        if name in self.names:
            return self.names[name]
        if len(self.names) >= MOST_NAMES:
            raise NoQuestion("too many names")
        n = len(self.names) + 1
        while f"v{n}" in self.names.values():
            n += 1
        return self.names.setdefault(name, f"v{n}")

    def generic_visit(self, node):
        allowed = (ast.Module, ast.Expr, ast.Assign, ast.AugAssign, ast.If, ast.For, ast.While, ast.Break, ast.Continue, ast.Pass, ast.Return, ast.FunctionDef, ast.arguments, ast.arg, ast.Import, ast.ImportFrom, ast.alias, ast.Try, ast.ExceptHandler, ast.Raise, ast.Call, ast.keyword, ast.Name, ast.Attribute, ast.Constant, ast.JoinedStr, ast.FormattedValue, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Subscript, ast.Slice, ast.IfExp, ast.ListComp, ast.GeneratorExp, ast.comprehension, ast.Starred, ast.expr_context, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)  # fmt: skip
        if not isinstance(node, allowed):
            raise NoQuestion("a form of Python that is not followed")
        return super().generic_visit(node)

    def visit_Name(self, node):
        if node.id in SPELLERS:
            raise NoQuestion("characters written as codes")
        if node.id not in self.modules and not hasattr(builtins, node.id):
            node.id = self.variable(node.id)
        return node

    def visit_arg(self, node):
        node.arg, node.annotation = self.variable(node.arg), None
        return node

    def visit_FunctionDef(self, node):
        if node.decorator_list or ast.get_docstring(node) and len(node.body) == 1:
            raise NoQuestion("a form of Python that is not followed")
        node.name, node.returns = self.variable(node.name), None
        return self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        node.name = self.variable(node.name) if node.name else None
        return self.generic_visit(node)

    def visit_Import(self, node):
        for a in node.names:
            if any(p not in sys.stdlib_module_names and p not in ATTRIBUTES for p in a.name.split(".")) or a.name.split(".")[0] in ("this", "antigravity", "base64", "binascii", "codecs", "zlib"):  # fmt: skip
                raise NoQuestion("a module that is not followed")
            if a.asname:
                a.asname = self.variable(a.asname)
            else:
                self.modules.add(a.name.split(".")[0])
        return node

    def visit_ImportFrom(self, node):
        for a in node.names:
            if node.level or (node.module or "").split(".")[0] not in sys.stdlib_module_names or a.name not in ATTRIBUTES:  # fmt: skip
                raise NoQuestion("a module that is not followed")
            if a.asname:
                a.asname = self.variable(a.asname)
            else:
                self.modules.add(a.name)
        return node

    def visit_Attribute(self, node):
        if node.attr not in ATTRIBUTES:
            raise NoQuestion("an attribute that is not followed")
        return self.generic_visit(node)

    def visit_keyword(self, node):
        if node.arg not in ("sep", "end", "file", "flush", "key", "reverse", "default", "start", None):  # fmt: skip
            raise NoQuestion("an argument that is not followed")
        return self.generic_visit(node)

    def visit_Call(self, node):
        node = self.generic_visit(node)
        self.calls.add(node.func.id if isinstance(node.func, ast.Name) else "." + node.func.attr if isinstance(node.func, ast.Attribute) else "?")  # fmt: skip
        return node

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            node.value = self.text(node.value)
        elif isinstance(node.value, bytes):
            raise NoQuestion("a text that would be measured or changed")
        elif isinstance(node.value, int | float) and not isinstance(node.value, bool):
            if abs(node.value) > 10**15:
                raise NoQuestion("a long number")
            self.numbers.append(node.value)
        return node

    def text(self, value: str) -> str:
        if value == "__main__":
            return value
        if re.search(r"%[-+ 0-9.]+[a-z]|%c", value) or "{" in value:
            raise NoQuestion("a width")
        out = "".join(p if i % 2 else text_of(p, self.mask) for i, p in enumerate(re.split(rf"({FORMAT})", value)))  # fmt: skip
        self.texts += NAME.search(out) is not None
        return out

    def visit_JoinedStr(self, node):
        for part in node.values:
            if isinstance(part, ast.FormattedValue) and (part.format_spec or part.conversion != -1):
                raise NoQuestion("a width")
        return self.generic_visit(node)

    def visit_BinOp(self, node):
        self.changes |= isinstance(node.op, ast.Mult)
        return self.generic_visit(node)

    def visit_Compare(self, node):
        self.changes |= not all(isinstance(o, ast.Eq | ast.NotEq | ast.Is | ast.IsNot) for o in node.ops)  # fmt: skip
        return self.generic_visit(node)

    def visit_Subscript(self, node):
        self.changes = True
        return self.generic_visit(node)


def python(text: str, mask: Mask) -> str:
    try:
        tree = ast.parse(text)
        body = [n for n in tree.body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))]  # fmt: skip
        reader = Python(mask)
        out = ast.unparse(reader.visit(ast.Module(body, [])))
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        raise NoQuestion("not a program") from exc
    if spelled(reader.numbers):
        raise NoQuestion("characters written as codes")
    mine = set(reader.names.values()) | UNCHANGED | {".sleep", ".exit", ".getcwd", ".getpid", ".flush", ".write", ".append", ".time"}  # fmt: skip
    if reader.texts and (reader.changes or reader.calls - mine):
        raise NoQuestion("a text that would be measured or changed")
    if reader.texts > MOST_TEXTS:
        raise NoQuestion("too long")
    return out


# --- the whole line

PROGRAMS = {*BIN_NAMES, *SBIN_NAMES}
CODE = {"perl": ("-e", "-E"), "php": ("-r",), "python3": ("-c",), "awk": (), "mawk": ()}


def readable(argv: list[str], stdin: str, mask: Mask) -> tuple[str, str]:
    """The command and its input as a model may read them, or NoQuestion."""
    if not argv or len(argv) > MOST_ARGUMENTS or max(map(len, argv)) > LONGEST or sum(map(len, argv)) > WHOLE or len(stdin) > WHOLE:  # fmt: skip
        raise NoQuestion("too long")
    program, words = argv[0].rpartition("/")[2], argv[1:]
    if program in CODE:
        flags = CODE[program]
        if flags and len(words) == 2 and words[0] in flags:
            return shlex.join([program, words[0], code(program, words[1], mask)]), ""
        if not flags and len(words) == 1 and words[0].lstrip().startswith("BEGIN") and "END" not in words[0]:  # fmt: skip
            return shlex.join([program, code("awk", words[0], mask)]), ""
        if words in ([], ["-"]) and stdin.strip() and flags:
            return shlex.join([program, *words]), code(program, stdin, mask)
    if words in (["--help"], ["--version"]) and program in PROGRAMS:
        return shlex.join([program, *words]), ""
    if program not in GRAMMAR:
        raise NoQuestion("a program that no model is asked about")
    unknown = [a for a in words if not known(program, a)]
    if unknown:
        raise NoQuestion("a word that this program does not know")
    return shlex.join([program, *words]), ""


def code(program: str, text: str, mask: Mask) -> str:
    if program == "python3":
        return python(text, mask)
    language = "awk" if program == "mawk" else program
    text = text.strip().removeprefix("<?php") if language == "php" else text
    return script(text, language, mask)
