"""`python3`, for the short programs that robots and people type: read, never executed by Python itself.

A program is parsed, then walked through by the small interpreter below, which knows constants, text, a few
functions and the facts of the invented machine. What it does not know is left to a model, or refused as a
real interpreter refuses: a wrong name or a missing module ends here, whatever its spelling says.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import re
import sys

from ..persona import KERNEL, KERNEL_BUILD
from ..vfs import VfsError
from .commands import COMMANDS, cmd, inputs, is_number
from .interp import DELEGATE, IO

MAX_SOURCE = 20_000
MAX_STEPS = 5_000
MAX_TEXT = 100_000
BUILTINS = set("ArithmeticError AssertionError AttributeError BaseException BlockingIOError BrokenPipeError BytesWarning ChildProcessError ConnectionError EOFError Ellipsis EnvironmentError Exception False FileExistsError FileNotFoundError FloatingPointError GeneratorExit IOError ImportError IndentationError IndexError InterruptedError IsADirectoryError KeyError KeyboardInterrupt LookupError MemoryError ModuleNotFoundError NameError None NotADirectoryError NotImplemented NotImplementedError OSError OverflowError PermissionError ProcessLookupError RecursionError ReferenceError RuntimeError StopIteration SyntaxError SystemError SystemExit TabError TimeoutError True TypeError UnboundLocalError UnicodeDecodeError UnicodeEncodeError UnicodeError ValueError Warning ZeroDivisionError __build_class__ __debug__ __doc__ __file__ __import__ __loader__ __name__ __package__ __spec__ abs aiter all anext any ascii bin bool breakpoint bytearray bytes callable chr classmethod compile complex copyright credits delattr dict dir divmod enumerate eval exec exit filter float format frozenset getattr globals hasattr hash help hex id input int isinstance issubclass iter len license list locals map max memoryview min next object oct open ord pow print property quit range repr reversed round set setattr slice sorted staticmethod str sum super tuple type vars zip".split())  # fmt: skip
HERE = ("apt_pkg", "debconf", "pip", "setuptools", "wheel", "pkg_resources", "_distutils_hack")  # beside the standard library  # fmt: skip


class Unknown(Exception):
    """The program does something that this interpreter does not."""


class Raised(Exception):
    """The program would end with this error."""

    def __init__(self, text: str, line: int = 0):
        super().__init__(text)
        self.text, self.line = text, line


class Exited(Exception):
    pass


class Returned(Exception):
    pass


def trace(source: str, name: str, error: Raised) -> str:
    where = f'  File "{name}", line {error.line or 1}, in <module>\n'
    lines = source.split("\n")
    shown = "" if name in ("<string>", "<stdin>") or not 0 < error.line <= len(lines) else f"    {lines[error.line - 1].strip()}\n"  # fmt: skip
    return f"Traceback (most recent call last):\n{where}{shown}{error.text}\n"


def syntax(source: str, name: str, exc: SyntaxError) -> str:
    lines, line = source.split("\n"), exc.lineno or 1
    text = lines[line - 1] if 0 < line <= len(lines) else ""
    lead = len(text) - len(text.lstrip())
    at = max(0, (exc.offset or 1) - 1 - lead)
    kind = type(exc).__name__
    # The words of this Python may be newer than those of the machine: keep those that never changed.
    old = ("invalid syntax", "unexpected EOF while parsing", "unexpected indent", "'(' was never closed", "'[' was never closed", "'{' was never closed", "unindent does not match any outer indentation level")  # fmt: skip
    said = exc.msg if exc.msg in old or str(exc.msg).startswith(("unterminated string", "expected an indented", "unmatched")) else "invalid syntax"  # fmt: skip
    return f'  File "{name}", line {line}\n    {text.strip()}\n    {" " * min(at, 200)}^\n{kind}: {said}\n'


def loaded_names(tree: ast.AST) -> set[str]:
    """Every name that the program gives a value to, anywhere."""
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            out.add(node.id)
        elif isinstance(node, ast.arg):
            out.add(node.arg)
        elif isinstance(node, ast.FunctionDef | ast.ClassDef | ast.AsyncFunctionDef):
            out.add(node.name)
        elif isinstance(node, ast.Import | ast.ImportFrom):
            out |= {(a.asname or a.name).split(".")[0] for a in node.names}
        elif isinstance(node, ast.ExceptHandler) and node.name:
            out.add(node.name)
        elif isinstance(node, ast.Global | ast.Nonlocal):
            out |= set(node.names)
    return out


def missing(tree: ast.AST, near) -> tuple[int, Raised] | None:
    """What a reader can tell without running anything: a module or a name that does not exist.

    With the number of statements that run before it."""
    known, body = loaded_names(tree), getattr(tree, "body", [])
    for at, node in enumerate(body):  # in order, at the top level only: the rest may never run
        if isinstance(node, ast.Import | ast.ImportFrom):
            names = [node.module or ""] if isinstance(node, ast.ImportFrom) else [a.name for a in node.names]  # fmt: skip
            for name in names:
                top = name.split(".")[0]
                if top and top not in sys.stdlib_module_names and top not in HERE and not near(top):
                    return at, Raised(f"ModuleNotFoundError: No module named '{top}'", node.lineno)
        elif isinstance(node, ast.Expr | ast.Assign | ast.AugAssign):
            if any(isinstance(n, ast.ImportFrom) and n.names[0].name == "*" for n in body):
                return None
            for inner in ast.walk(node):
                if isinstance(inner, ast.Name) and isinstance(inner.ctx, ast.Load) and inner.id not in known and inner.id not in BUILTINS:  # fmt: skip
                    return at, Raised(f"NameError: name '{inner.id}' is not defined", inner.lineno)
    return None


class Digest:
    def __init__(self, text: str):
        self.text = text


class Walker:
    def __init__(self, sh, io, argv: list[str], name: str):
        self.sh, self.io, self.argv, self.name = sh, io, argv, name
        self.names: dict[str, object] = {"__name__": "__main__"}
        self.modules: dict[str, str] = {}  # name in the program -> what it stands for
        self.steps = self.depth = 0
        self.functions: dict[str, tuple] = {}
        self.wrote = False

    def step(self, size: int = 1) -> None:
        self.steps += 1
        self.sh.meter.charge(size)
        if self.steps > MAX_STEPS:
            raise Unknown

    # --- statements
    def run(self, body) -> None:
        for node in body:
            self.step()
            handler = getattr(self, "do_" + type(node).__name__, None)
            if handler is None:
                raise Unknown
            handler(node)

    def do_Pass(self, node) -> None:
        pass

    def do_Expr(self, node) -> None:
        self.value(node.value)

    def do_Import(self, node) -> None:
        for a in node.names:
            self.modules[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]  # fmt: skip

    def do_ImportFrom(self, node) -> None:
        for a in node.names:
            if a.name == "*" or not node.module:
                raise Unknown
            self.modules[a.asname or a.name] = f"{node.module}.{a.name}"

    def do_Assign(self, node) -> None:
        value = self.value(node.value)
        for target in node.targets:
            names, values = [target], [value]
            if isinstance(target, ast.Tuple | ast.List):
                names, values = target.elts, self.items(value)
                if len(names) != len(values):
                    raise Unknown
            for name, item in zip(names, values, strict=True):
                if not isinstance(name, ast.Name):
                    raise Unknown
                self.names[name.id] = item
                self.modules.pop(name.id, None)

    def do_AugAssign(self, node) -> None:
        if not isinstance(node.target, ast.Name) or node.target.id not in self.names:
            raise Unknown
        self.names[node.target.id] = self.combine(node.op, self.names[node.target.id], self.value(node.value), node)  # fmt: skip

    def do_If(self, node) -> None:
        self.run(node.body if self.value(node.test) else node.orelse)

    def do_For(self, node) -> None:
        if not isinstance(node.target, ast.Name) or node.orelse:
            raise Unknown
        for item in self.items(self.value(node.iter)):
            self.names[node.target.id] = item
            self.run(node.body)

    def do_While(self, node) -> None:
        if node.orelse:
            raise Unknown
        while self.value(node.test):
            self.step()
            self.run(node.body)

    def do_FunctionDef(self, node) -> None:
        a = node.args
        if (
            node.decorator_list
            or a.vararg
            or a.kwarg
            or a.kwonlyargs
            or a.posonlyargs
            or a.defaults
        ):
            raise Unknown
        self.functions[node.name] = ([x.arg for x in a.args], node.body)

    def do_Return(self, node) -> None:
        raise Returned(None if node.value is None else self.value(node.value))

    def invoke(self, name: str, args: list, node):
        names, body = self.functions[name]
        if len(names) != len(args) or self.depth >= 20:
            raise Unknown
        kept, self.names = self.names, {**self.names, **dict(zip(names, args, strict=True))}
        self.depth += 1
        try:
            self.run(body)
        except Returned as exc:
            return exc.args[0]
        except Raised as exc:
            raise Unknown from exc  # its report has one more level: left to others
        finally:
            self.names, self.depth = kept, self.depth - 1
        return None

    # --- expressions
    def value(self, node):
        self.step()
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str | int | float | bool | bytes | None):
                return node.value
            raise Unknown
        if isinstance(node, ast.Name):
            if node.id in self.names:
                return self.names[node.id]
            if node.id in self.modules:
                return self.fact(self.modules[node.id])
            raise Unknown if node.id in BUILTINS else Raised(f"NameError: name '{node.id}' is not defined", node.lineno)  # fmt: skip
        if isinstance(node, ast.List | ast.Tuple):
            out = [self.scalar(self.value(x)) for x in node.elts]
            return out if isinstance(node, ast.List) else tuple(out)
        if isinstance(node, ast.JoinedStr):
            return self.fits("".join(self.part(x) for x in node.values))
        if isinstance(node, ast.BinOp):
            return self.combine(node.op, self.value(node.left), self.value(node.right), node)
        if isinstance(node, ast.UnaryOp):
            v = self.value(node.operand)
            if isinstance(node.op, ast.Not):
                return not v
            if isinstance(node.op, ast.USub) and isinstance(v, int | float):
                return -v
            raise Unknown
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            return self.compare(node.ops[0], self.value(node.left), self.value(node.comparators[0]))
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            v = self.value(node.value)
            low, high, step = (None if x is None else self.value(x) for x in (node.slice.lower, node.slice.upper, node.slice.step))  # fmt: skip
            if not isinstance(v, str | list | tuple) or any(x is not None and type(x) is not int for x in (low, high, step)) or step == 0:  # fmt: skip
                raise Unknown
            return v[low:high:step]
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant | ast.UnaryOp):
            v, at = self.value(node.value), self.value(node.slice)
            if not isinstance(v, str | list | tuple) or type(at) is not int:
                raise Unknown
            if not -len(v) <= at < len(v):
                kind = {str: "string", list: "list", tuple: "tuple"}[type(v)]
                raise Raised(f"IndexError: {kind} index out of range", node.lineno)
            return v[at]
        if isinstance(node, ast.Attribute):
            path = self.path(node)
            if path:
                return self.fact(path)
        if isinstance(node, ast.Call):
            return self.call(node)
        raise Unknown

    def scalar(self, v):
        """Lists hold no lists here: a few lines could otherwise make one that never ends to be read."""
        if isinstance(v, str | int | float | bool | bytes) or v is None:
            return v
        raise Unknown

    def part(self, node) -> str:
        if isinstance(node, ast.Constant):
            return str(node.value)
        value = self.value(node.value)
        if node.conversion not in (-1, 114, 115):
            raise Unknown
        if node.conversion == 114:
            value = self.fits(repr(value))
        if not node.format_spec:
            return self.show(value)
        spec = "".join(self.part(x) for x in node.format_spec.values)
        if not re.fullmatch(r"[^{}]?[<>^=]?[+ -]?#?0?\d{0,3},?(?:\.\d{1,2})?[sdfxobeg%]?", spec) or not isinstance(value, str | int | float):  # fmt: skip
            raise Unknown
        try:
            return format(value, spec)
        except (ValueError, OverflowError):
            raise Unknown from None

    def items(self, v) -> list:
        if isinstance(v, str | list | tuple | range) and self.size(v) <= MAX_STEPS:
            self.step(self.size(v))
            return list(v)
        raise Unknown  # never a part of it: the answer would be wrong

    @staticmethod
    def size(v) -> int:
        """`len`, also for a range that no memory could hold."""
        if isinstance(v, range):
            return max(0, (v.stop - v.start + v.step - (1 if v.step > 0 else -1)) // v.step)
        return len(v)

    def show(self, v) -> str:
        if isinstance(v, int) and abs(v) > 10**300 or isinstance(v, list | tuple) and sum(len(x) if isinstance(x, str) else 20 for x in v) > MAX_TEXT:  # fmt: skip
            raise Unknown
        if isinstance(v, str | int | float | bool | list | tuple | range | bytes) or v is None:
            return self.fits(str(v))
        raise Unknown

    def fits(self, text: str) -> str:
        self.step(len(text))
        if len(text) > MAX_TEXT:
            raise Unknown
        return text

    def combine(self, op, a, b, node):
        text = isinstance(a, str) and isinstance(b, str)
        if isinstance(op, ast.Add) and text:
            return self.fits(a + b)
        if isinstance(op, ast.Mult) and isinstance(a, str) and type(b) is int:
            return self.fits(a * b) if len(a) * max(0, b) <= MAX_TEXT else self.nope()
        if isinstance(op, ast.Mod) and isinstance(a, str):
            values = b if isinstance(b, tuple) else (b,)
            if all(isinstance(x, str | int) for x in values) and a.count("%") == len(values) and all(f"%{c}" in "%s%d" for c in "sd"):  # fmt: skip
                pieces = a.replace("%d", "%s").split("%s")
                if len(pieces) == len(values) + 1:
                    return self.fits("".join(x + str(y) for x, y in zip(pieces, (*values, ""), strict=True)))  # fmt: skip
            raise Unknown
        numbers = all(isinstance(x, int | float) for x in (a, b))
        if not numbers:
            if isinstance(op, ast.Add) and (isinstance(a, str) and isinstance(b, int | float)):
                raise Raised(f'TypeError: can only concatenate str (not "{type(b).__name__}") to str', node.lineno)  # fmt: skip
            if isinstance(op, ast.Add) and isinstance(b, str) and isinstance(a, int | float):
                raise Raised(f"TypeError: unsupported operand type(s) for +: '{type(a).__name__}' and 'str'", node.lineno)  # fmt: skip
            raise Unknown
        if max(abs(a), abs(b)) > 10**40:
            raise Unknown
        if isinstance(op, ast.Div | ast.FloorDiv | ast.Mod) and b == 0:
            what = "division by zero" if isinstance(op, ast.Div) else "integer division or modulo by zero"  # fmt: skip
            raise Raised(f"ZeroDivisionError: {what}", node.lineno)
        if isinstance(op, ast.Pow) and (abs(a) > 10**6 or not 0 <= b <= 40):
            raise Unknown
        table = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.Div: lambda: a / b, ast.FloorDiv: lambda: a // b, ast.Mod: lambda: a % b, ast.Pow: lambda: a**b}  # fmt: skip
        return table[type(op)]() if type(op) in table else self.nope()

    def nope(self):
        raise Unknown

    def compare(self, op, a, b):
        self.step(max(len(x) if isinstance(x, str | list | tuple) else 1 for x in (a, b)))
        try:
            table = {ast.Eq: lambda: a == b, ast.NotEq: lambda: a != b, ast.Lt: lambda: a < b, ast.Gt: lambda: a > b, ast.LtE: lambda: a <= b, ast.GtE: lambda: a >= b, ast.In: lambda: a in b, ast.NotIn: lambda: a not in b, ast.Is: lambda: a is b, ast.IsNot: lambda: a is not b}  # fmt: skip
            return table[type(op)]()
        except TypeError:
            raise Unknown from None

    def path(self, node) -> str:
        """`os.path.join`, when it starts with an imported module."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name) and node.id in self.modules and node.id not in self.names:
            return ".".join([self.modules[node.id], *reversed(parts)])
        return ""

    # --- the machine
    def fact(self, path: str):
        p = self.sh.persona
        table = {"sys.version": "3.11.2 (main, Apr 28 2025, 14:11:48) [GCC 12.2.0]", "sys.platform": "linux", "sys.executable": "/usr/bin/python3", "sys.argv": self.argv, "sys.maxsize": 2**63 - 1, "sys.byteorder": "little", "os.name": "posix", "os.sep": "/", "os.linesep": "\n", "math.pi": 3.141592653589793, "math.e": 2.718281828459045, "string.digits": "0123456789", "string.ascii_lowercase": "abcdefghijklmnopqrstuvwxyz"}  # fmt: skip
        if path in table:
            return table[path]
        del p
        raise Unknown

    def ask(self, path: str, args: list, node):
        sh, p = self.sh, self.sh.persona
        uid = 0 if sh.user == "root" else next((int(line.split(":")[2]) for line in sh.vfs.get("/etc/passwd").content.splitlines() if line.startswith(sh.user + ":")), 1000)  # fmt: skip
        if path in ("hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512") and len(args) == 1 and isinstance(args[0], bytes):  # fmt: skip
            return Digest(hashlib.new(path[8:], args[0], usedforsecurity=False).hexdigest())
        if path in ("base64.b64encode", "base64.b64decode") and len(args) == 1 and isinstance(args[0], bytes | str):  # fmt: skip
            try:
                data = args[0].encode() if isinstance(args[0], str) else args[0]
                return base64.b64encode(data) if path.endswith("encode") else base64.b64decode(data)
            except ValueError:
                raise Unknown from None
        simple = {"os.getcwd": sh.cwd, "os.getuid": uid, "os.geteuid": uid, "os.getgid": uid, "os.getlogin": sh.user, "getpass.getuser": sh.user, "socket.gethostname": p.hostname, "platform.node": p.hostname, "platform.system": "Linux", "platform.release": KERNEL, "platform.version": KERNEL_BUILD, "platform.machine": "x86_64", "platform.processor": "", "platform.python_version": "3.11.2", "platform.platform": f"Linux-{KERNEL}-x86_64-with-glibc2.36", "os.cpu_count": 2, "multiprocessing.cpu_count": 2, "os.sync": None, "sys.stdout.flush": None, "os.getpid": 1000 + int(sh.started) % 28000 + 11, "os.getppid": 1000 + int(sh.started) % 28000}  # fmt: skip
        if path in simple and not args:
            return simple[path]
        if path in ("sys.exit", "os._exit") and len(args) <= 1:
            raise Exited(args[0] if args else 0)
        if path == "os.path.exists" and len(args) == 1 and isinstance(args[0], str):
            return sh.vfs.exists(sh.path(args[0]))
        if path == "pty.spawn" and args and args[0] in ("/bin/bash", "/bin/sh", "bash", "sh", "/usr/bin/bash", "/usr/bin/sh"):  # fmt: skip
            return 0  # the same prompt comes back
        if path in ("os.system", "subprocess.call", "subprocess.run", "os.popen") and args and isinstance(args[0], str):  # fmt: skip
            status = COMMANDS["bash"](sh, ["bash", "-c", args[0]], self.io)
            return (status if isinstance(status, int) else 0) << 8 if path == "os.system" else None
        if path == "time.sleep" and len(args) == 1 and isinstance(args[0], int | float) and args[0] >= 0:  # fmt: skip
            sh.sleep(args[0])
            return None
        if path == "sys.stdout.write" and len(args) == 1 and isinstance(args[0], str):
            self.write(args[0])
            return len(args[0])
        del node
        raise Unknown

    def write(self, text: str) -> None:
        self.wrote = True
        self.io.out.write(text)

    def call(self, node):
        args = []
        for a in node.args:
            args += (
                self.items(self.value(a.value)) if isinstance(a, ast.Starred) else [self.value(a)]
            )
        extra = {k.arg: self.value(k.value) for k in node.keywords if k.arg or self.nope()}
        if isinstance(node.func, ast.Attribute):
            path = self.path(node.func)
            if path:
                if extra and path not in ("subprocess.run", "subprocess.call"):
                    raise Unknown
                return self.ask(path, args, node)
            return self.method(self.value(node.func.value), node.func.attr, args) if not extra else self.nope()  # fmt: skip
        if not isinstance(node.func, ast.Name) or node.func.id in self.names:
            raise Unknown
        name = node.func.id
        if name in self.functions:
            return self.invoke(name, args, node) if not extra else self.nope()
        if name in self.modules:
            return self.ask(self.modules[name], args, node) if not extra else self.nope()
        if name == "print":
            if not set(extra) <= {"sep", "end", "flush"}:
                raise Unknown
            sep, end = extra.get("sep", " "), extra.get("end", "\n")
            if not all(isinstance(x, str) for x in (sep, end)):
                raise Unknown
            self.write(self.fits(sep.join(self.show(a) for a in args)) + end)
            return None
        if extra or name in ("eval", "exec", "compile", "open", "input", "__import__"):
            raise Unknown
        if name in ("exit", "quit"):
            raise Exited(args[0] if args else 0)
        if name == "range" and 1 <= len(args) <= 3 and all(type(a) is int for a in args) and args[-1] != 0 | (len(args) < 3):  # fmt: skip
            return range(*args)
        one = args[0] if len(args) == 1 else None
        if name in ("len", "sum", "max", "min") and isinstance(one, range):
            size = self.size(one)
            if name == "len":
                if size >= 2**63:
                    raise Raised("OverflowError: Python int too large to convert to C ssize_t", node.lineno)  # fmt: skip
                return size
            if not size and name != "sum":
                raise Raised(f"ValueError: {name}() arg is an empty sequence", node.lineno)
            last = one.start + (size - 1) * one.step
            return size * (one.start + last) // 2 if name == "sum" else {"max": max, "min": min}[name](one.start, last)  # fmt: skip
        if name == "len" and isinstance(one, str | list | tuple | bytes):
            return len(one)
        if name in ("sum", "sorted", "list", "tuple", "reversed", "max", "min") and isinstance(one, str | list | tuple | range):  # fmt: skip
            items = self.items(one)
            try:
                return {"sum": lambda: sum(items), "sorted": lambda: sorted(items), "list": lambda: items, "tuple": lambda: tuple(items), "reversed": lambda: items[::-1], "max": lambda: max(items), "min": lambda: min(items)}[name]()  # fmt: skip
            except (TypeError, ValueError):
                raise Unknown from None
        if name == "round" and len(args) == 2 and isinstance(args[0], int | float) and type(args[1]) is int and abs(args[1]) < 20:  # fmt: skip
            return round(*args)
        if name in ("str", "repr") and len(args) == 1:
            return self.show(one) if name == "str" else self.fits(repr(one))
        if name in ("abs", "round", "int", "float", "hex", "bin", "oct", "chr", "ord", "bool") and len(args) == 1 and isinstance(one, str | int | float):  # fmt: skip
            try:
                return {"abs": abs, "round": round, "int": int, "float": float, "hex": hex, "bin": bin, "oct": oct, "chr": chr, "ord": ord, "bool": bool}[name](one)  # fmt: skip
            except ValueError:
                if name == "int" and isinstance(one, str) and len(one) < 200:
                    raise Raised(f"ValueError: invalid literal for int() with base 10: {one!r}", node.lineno) from None  # fmt: skip
                raise Unknown from None
            except (TypeError, OverflowError):
                raise Unknown from None
        raise Unknown

    def method(self, v, name: str, args: list):
        if isinstance(v, Digest) and name == "hexdigest" and not args:
            return v.text
        if isinstance(v, str) and name == "encode" and not args:
            return v.encode("utf-8", "surrogateescape")
        if isinstance(v, bytes) and name == "decode" and not args:
            try:
                return v.decode()
            except UnicodeDecodeError:
                raise Unknown from None
        if isinstance(v, str) and all(isinstance(a, str) for a in args):
            if name in ("upper", "lower", "title", "capitalize", "strip", "lstrip", "rstrip", "split", "splitlines", "isdigit", "isalpha", "swapcase") and len(args) <= 1:  # fmt: skip
                if args == [""]:
                    raise Unknown
                try:
                    return getattr(v, name)(*args)
                except TypeError:
                    raise Unknown from None
            if name == "replace" and len(args) == 2 and args[0] and v.count(args[0]) * len(args[1]) < MAX_TEXT:  # fmt: skip
                return self.fits(v.replace(*args))
            if name in ("startswith", "endswith", "count", "find") and len(args) == 1:
                return getattr(v, name)(args[0])
        if isinstance(v, str) and name == "join" and len(args) == 1 and isinstance(args[0], list | tuple) and all(isinstance(x, str) for x in args[0]):  # fmt: skip
            return self.fits(v.join(args[0]))
        raise Unknown


class Held:
    """What the program prints, shown at the end: nothing is seen of one that has to be left to others."""

    def __init__(self):
        self.parts: list[str] = []

    def write(self, text: str) -> None:
        self.parts.append(text)


@cmd("python3", "python")
def python(sh, argv, io):
    words = argv[1:]
    while words and words[0] in ("-u", "-B", "-E", "-s", "-I", "-O", "-q", "-W", "-S"):
        words = words[2 if words[0] == "-W" else 1 :]
    if not words:
        if io.tty_in or not (io.stdin or "").strip():
            return DELEGATE
        source, name, given = io.stdin, "<stdin>", [""]
    elif words[0] == "-c":
        if len(words) < 2:
            io.err.write("Argument expected for the -c option\nusage: python3 [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.\n")  # fmt: skip
            return 2
        source, name, given = words[1], "<string>", ["-c", *words[2:]]
    elif words[0] == "-m":
        return module(sh, words[1:], io)
    elif words[0] == "-":
        source, name, given = io.stdin or "", "<stdin>", words
    elif words[0].startswith("-"):
        if words[0] in ("-h", "--help", "-V", "--version", "-i", "-v", "-x", "-X", "-d", "-b", "-OO", "-VV"):  # fmt: skip
            return DELEGATE
        io.err.write(f"Unknown option: {words[0][:2]}\nusage: python3 [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.\n")  # fmt: skip
        return 2
    else:
        try:
            source = sh.read(words[0])
        except VfsError as exc:
            io.err.write(f"python3: can't open file '{sh.path(words[0])}': [Errno 2] {exc.message}\n")  # fmt: skip
            return 2
        name, given = sh.path(words[0]), words
    return interpret(sh, io, source, name, given)


def interpret(sh, io, source: str, name: str, given: list[str]):
    if len(source) > MAX_SOURCE:
        return DELEGATE
    sh.meter.charge(len(source) * 20)
    source = source.replace("\r\n", "\n")
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        io.err.write(syntax(source, name, exc))
        return 1
    except (ValueError, RecursionError, MemoryError):
        return DELEGATE

    def near(module_: str) -> bool:
        folder = sh.cwd if name.startswith("<") else name.rpartition("/")[0]
        return sh.vfs.exists(f"{folder}/{module_}.py") or sh.vfs.exists(f"{folder}/{module_}")

    held, found = Held(), missing(tree, near)
    count, wrong = found or (len(tree.body), None)
    walker = Walker(sh, IO(None, held, held, tty_in=False), given, name)
    status = 0
    try:
        body = tree.body[:count]
        walker.run(body)
        if wrong:
            raise wrong
    except Exited as exc:
        code = exc.args[0]
        io.out.write("".join(held.parts))
        if isinstance(code, str):
            io.err.write(code + "\n")
        return code & 255 if isinstance(code, int) else 1 if code else 0
    except Raised as exc:
        io.out.write("".join(held.parts))
        io.err.write(trace(source, name, exc))
        return 1
    except (Unknown, Returned, RecursionError):
        if wrong and not any(isinstance(n, ast.Call) for b in body for n in ast.walk(b)):
            io.err.write(trace(source, name, wrong))
            return 1
        return calls_out(sh, io, source, name, walker.modules)
    io.out.write("".join(held.parts))
    return status


def calls_out(sh, io, source: str, name: str, modules: dict[str, str]):
    """A program that opens a connection, whatever else it does: nobody answers, here as anywhere."""
    if "socket" in modules.values() and (m := re.search(r"\.connect\(\(\s*['\"]([^'\"]{1,100})['\"]\s*,\s*(\d{1,5})", source)):  # fmt: skip
        sh.sleep(12)
        error = Raised("TimeoutError: [Errno 110] Connection timed out", source[: m.start()].count("\n") + 1)  # fmt: skip
    elif m := re.search(r"urlopen\(\s*['\"](https?://[^'\"]{1,500})['\"]", source):
        sh.emit("url", {"url": m[1], "tool": "python"})
        sh.sleep(12)
        error = Raised("urllib.error.URLError: <urlopen error [Errno 110] Connection timed out>", source[: m.start()].count("\n") + 1)  # fmt: skip
    else:
        return DELEGATE
    io.err.write(trace(source, name, error))
    return 1


def module(sh, words: list[str], io):
    if not words:
        io.err.write("Argument expected for the -m option\nusage: python3 [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.\n")  # fmt: skip
        return 2
    name, rest = words[0], words[1:]
    top = name.split(".")[0]
    if top not in sys.stdlib_module_names and not sh.vfs.exists(sh.path(name.replace(".", "/") + ".py")):  # fmt: skip
        if name == "pip" and sh.which("pip3"):
            return DELEGATE
        io.err.write(f"/usr/bin/python3: No module named {name}\n")
        return 1
    if name in ("venv", "ensurepip") and not sh.vfs.exists("/var/lib/dpkg/info/python3-venv.list"):
        where = rest[-1] if rest else ""
        io.err.write(f"The virtual environment was not created successfully because ensurepip is not\navailable.  On Debian/Ubuntu systems, you need to install the python3-venv\npackage using the following command.\n\n    apt install python3.11-venv\n\nYou may need to use sudo with that command.  After installing the python3-venv\npackage, recreate your virtual environment.\n\nFailing command: {sh.path(where)}/bin/python3\n\n" if name == "venv" and where else f"/usr/bin/python3: No module named {name}\n")  # fmt: skip
        return 1
    if name == "http.server":
        port = rest[0] if rest and is_number(rest[0]) else "8000"
        io.out.write(f"Serving HTTP on 0.0.0.0 port {port} (http://0.0.0.0:{port}/) ...\n")
        sh.sleep(30)
        return 0
    if name == "json.tool" and len(rest) <= 1:
        import json

        for _label, text in inputs(sh, rest, io, "python3 -m json.tool"):
            if text is None:
                return 2
            try:
                data = json.loads(text[:MAX_TEXT])
            except (ValueError, RecursionError) as exc:
                io.err.write(f"{exc}\n" if isinstance(exc, ValueError) else "maximum recursion depth exceeded\n")  # fmt: skip
                return 1
            io.out.write(json.dumps(data, indent=4, ensure_ascii=True) + "\n")
        return 0
    return DELEGATE
