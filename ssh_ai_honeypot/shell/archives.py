"""`tar`, `gzip`, `zip` and the like, for real, in memory: what one line packs, the next one unpacks.

Only the invented files are read, and only invented files are written. What is unpacked is bounded: a small
archive can hold a very large nothing. These run in the confined process of the visitor.
"""

from __future__ import annotations

import bz2
import gzip
import io as streams_
import lzma
import re
import stat
import tarfile
import zipfile
import zlib
from datetime import UTC, datetime

from ..vfs import MAX_FILE_BYTES, VfsError
from .commands import COMMANDS, cmd, from_raw, is_number, to_bytes
from .interp import DELEGATE
from .programs import ALLOWED_ZIP, fail, hook, say

MOST = 3_000_000  # bytes read or written by one command
MEMBERS = 2000  # as many as a visitor can have files


class TooMuch(Exception):
    pass


def read(sh, path: str) -> bytes:
    data = to_bytes(sh.read(path))
    sh.meter.charge(len(data))
    if len(data) > MOST:
        raise TooMuch
    return data


def bounded(stream) -> bytes:
    data = stream.read(MOST + 1)
    if len(data) > MOST:
        raise TooMuch
    return data


def packed(kind: str, data: bytes) -> bytes:
    if kind == "gz":
        return gzip.compress(data, 6)
    if kind == "bz2":
        return bz2.compress(data, 1)
    return lzma.compress(data, preset=0) if kind == "xz" else data


def unpacked(data: bytes) -> bytes:
    """What is inside, whatever the kind. ValueError when it is none of them."""
    try:
        if data[:2] == b"\x1f\x8b":
            return bounded(gzip.GzipFile(fileobj=streams_.BytesIO(data)))
        if data[:3] == b"BZh":
            return bounded(bz2.BZ2File(streams_.BytesIO(data)))
        if data[:6] == b"\xfd7zXZ\0":
            reader = lzma.LZMADecompressor(memlimit=32 << 20)
            out = reader.decompress(data, MOST + 1)
            if len(out) > MOST:
                raise TooMuch
            return out
    except (OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
        raise ValueError(str(exc)) from exc
    raise ValueError("not packed")


def walk(sh, path: str, name: str) -> list[tuple[str, str]]:
    """(path, name in the archive) of a file, or of a folder and all it holds."""
    found = [(path, name)]
    if sh.vfs.is_dir(path):
        for child in sh.vfs.listdir(path):
            found += walk(sh, f"{path.rstrip('/')}/{child}", f"{name.rstrip('/')}/{child}")
            sh.meter.charge(100)
            if len(found) > MEMBERS:
                raise TooMuch
    return found


def put(sh, path: str, data: bytes) -> None:
    text = from_raw(data)
    if len(text) > MAX_FILE_BYTES:  # it would be cut, and no longer be what it says
        raise TooMuch
    sh.vfs.write(path, text, sh.user, size=len(data), binary=False)


def make_folder(sh, path: str) -> None:
    if not sh.vfs.exists(path):
        sh.vfs.mkdir(path, sh.user, parents=True)


@cmd("tar")
def tar(sh, argv, io):
    words = argv[1:]
    if not words:
        return fail(io, "tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\nTry 'tar --help' or 'tar --usage' for more information.", 2)  # fmt: skip
    words, strip = list(words), 0
    for i, w in reversed(list(enumerate(words))):
        if m := re.fullmatch(r"--strip(?:-components)?(?:=(\d))?", w):
            strip = int(
                m[1] or (words[i + 1] if i + 1 < len(words) and is_number(words[i + 1]) else 0)
            )
            del words[i : i + (1 if m[1] else 2)]
        elif re.match(r"--(?:exclude|wildcards|overwrite|no-same-owner|numeric-owner|totals|checkpoint)", w):  # fmt: skip
            del words[i : i + (2 if w == "--exclude" else 1)]
    if not words:
        return DELEGATE
    mode, rest = words[0].lstrip("-"), words[1:]
    if words[0].startswith("--") or not re.fullmatch(r"[cxtzjJavfpPkmhSC]+", mode) or sum(c in mode for c in "cxt") != 1 or not mode.endswith(("f", "C")) and "f" in mode:  # fmt: skip
        return DELEGATE
    archive, place = "-", sh.cwd
    if "f" in mode:
        if not rest:
            return fail(io, "tar: option requires an argument -- 'f'\nTry 'tar --help' or 'tar --usage' for more information.", 64)  # fmt: skip
        archive, rest = rest[0], rest[1:]
    if "-C" in rest[:-1]:
        at = rest.index("-C")
        place, rest = sh.path(rest[at + 1]), rest[:at] + rest[at + 2 :]
        if not sh.vfs.is_dir(place):
            return fail(io, f"tar: {place}: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now", 2)  # fmt: skip
    if any(w.startswith("-") for w in rest):
        return DELEGATE
    try:
        return pack(sh, io, mode, archive, place, rest) if "c" in mode else unpack(sh, io, mode, archive, place, rest, strip)  # fmt: skip
    except TooMuch:
        return fail(io, "tar: Write error: No space left on device\ntar: Error is not recoverable: exiting now", 2)  # fmt: skip


def kind_of(mode: str, name: str) -> str:
    for letter, kind in (("z", "gz"), ("j", "bz2"), ("J", "xz")):
        if letter in mode:
            return kind
    if "a" in mode:
        return {"gz": "gz", "tgz": "gz", "bz2": "bz2", "xz": "xz"}.get(name.rpartition(".")[2], "")
    return ""


def pack(sh, io, mode: str, archive: str, place: str, names: list[str]) -> int:
    if not names:
        return fail(io, "tar: Cowardly refusing to create an empty archive\nTry 'tar --help' or 'tar --usage' for more information.", 2)  # fmt: skip
    status, total, buffer = 0, 0, streams_.BytesIO()
    if any(n.startswith("/") for n in names) and "P" not in mode:
        io.err.write("tar: Removing leading `/' from member names\n")
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as out:
        for name in names[:MEMBERS]:
            root = name if name.startswith("/") else f"{place.rstrip('/')}/{name}"
            root = sh.vfs.norm(root)
            if not sh.vfs.exists(root):
                status = fail(io, f"tar: {name}: Cannot stat: No such file or directory", 2)
                continue
            for path, inside in walk(sh, root, name.rstrip("/") or "/"):
                node = sh.vfs.get(path)
                info = tarfile.TarInfo(inside if "P" in mode else inside.lstrip("/") or ".")
                info.mode, info.mtime, info.uname, info.gname = node.mode, int(node.mtime), node.owner, node.group  # fmt: skip
                if "v" in mode:
                    (io.err if archive == "-" else io.out).write(inside + ("/\n" if node.kind == "dir" else "\n"))  # fmt: skip
                if node.kind == "dir":
                    info.type = tarfile.DIRTYPE
                    out.addfile(info)
                    continue
                if path == sh.path(archive):
                    fail(io, f"tar: {inside}: file is the archive; not dumped")
                    continue
                try:
                    data = b"" if node.kind != "file" else read(sh, path)
                except VfsError as exc:
                    status = fail(io, f"tar: {inside}: Cannot open: {exc.message}", 2)
                    continue
                total += len(data)
                if total > MOST:
                    raise TooMuch
                info.size = len(data)
                out.addfile(info, streams_.BytesIO(data))
    data = packed(kind_of(mode, archive), buffer.getvalue())
    if archive == "-":
        io.out.write(from_raw(data))
    else:
        put(sh, sh.path(archive), data)
    return fail(io, "tar: Exiting with failure status due to previous errors", 2) if status else 0


def unpack(sh, io, mode: str, archive: str, place: str, names: list[str], strip: int = 0) -> int:
    squeezed = bool(set(mode) & set("zjJ"))
    if archive != "-" and not sh.vfs.exists(sh.path(archive)):
        who = "tar (child)" if squeezed else "tar"
        fail(io, f"{who}: {archive}: Cannot open: No such file or directory\n{who}: Error is not recoverable: exiting now")  # fmt: skip
        return fail(io, "tar: Child returned status 2\ntar: Error is not recoverable: exiting now", 2) if squeezed else 2  # fmt: skip
    data = to_bytes(io.stdin or "") if archive == "-" else read(sh, archive)
    try:
        if squeezed or data[:2] == b"\x1f\x8b" or data[:3] == b"BZh" or data[:4] == b"\xfd7zX":
            data = unpacked(data)
        elif len(data) < 512:
            raise ValueError
    except ValueError:
        if squeezed:
            tool = {"z": "gzip: stdin: not in gzip format", "j": "bzip2: (stdin) is not a bzip2 file.", "J": "xz: (stdin): File format not recognized"}[next(c for c in mode if c in "zjJ")]  # fmt: skip
            return fail(io, f"\n{tool}\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now", 2)  # fmt: skip
        return fail(io, "tar: This does not look like a tar archive\ntar: Exiting with failure status due to previous errors", 2)  # fmt: skip
    found = set()
    try:
        with tarfile.open(fileobj=streams_.BytesIO(data), mode="r:") as source:
            for n, info in enumerate(source):
                sh.meter.charge(1000)
                name = info.name.rstrip("/")
                hit = next((w for w in names if name == w.rstrip("/") or name.startswith(w.rstrip("/") + "/")), "")  # fmt: skip
                if n > MEMBERS:
                    raise TooMuch
                if names and not hit:
                    continue
                found.add(hit)
                shown = name + ("/" if info.isdir() else "")
                if "t" in mode and "v" in mode:
                    rights = stat.filemode(
                        info.mode | (stat.S_IFDIR if info.isdir() else stat.S_IFREG)
                    )
                    who = f"{info.uname}/{info.gname}"
                    io.out.write(f"{rights} {who:<12} {info.size:>8} {stamp(info.mtime)} {shown}\n")
                elif "t" in mode or "v" in mode:
                    io.out.write(shown + "\n")
                inside = "/".join(name.lstrip("/").split("/")[strip:])
                if "x" in mode and inside:
                    path = sh.vfs.norm(f"{place.rstrip('/')}/{inside}")
                    if info.isdir():
                        make_folder(sh, path)
                    elif info.isfile():
                        make_folder(sh, path.rpartition("/")[0] or "/")
                        put(sh, path, bounded(source.extractfile(info)))
                        sh.vfs.chattr(path, sh.user, mode=info.mode & 0o777)
    except (tarfile.TarError, EOFError, ValueError, UnicodeError):
        return fail(io, "tar: This does not look like a tar archive\ntar: Exiting with failure status due to previous errors", 2)  # fmt: skip
    missing = [w for w in names if w not in found]
    for w in missing[:20]:
        fail(io, f"tar: {w}: Not found in archive")
    return fail(io, "tar: Exiting with failure status due to previous errors", 2) if missing else 0


def stamp(when: float) -> str:
    return f"{datetime.fromtimestamp(max(0, min(when, 4e9)), UTC):%Y-%m-%d %H:%M}"


TOOLS = {
    "gzip": ("gz", ".gz"), "gunzip": ("gz", ".gz"), "zcat": ("gz", ".gz"),
    "bzip2": ("bz2", ".bz2"), "bunzip2": ("bz2", ".bz2"), "xz": ("xz", ".xz"), "unxz": ("xz", ".xz"),
}  # fmt: skip


@cmd(*TOOLS)
def squeeze(sh, argv, io):
    name, words = argv[0], argv[1:]
    (kind, end), files = TOOLS[name], [w for w in words if not w.startswith("-") or w == "-"]
    flags = {c for w in words if w.startswith("-") and w != "-" for c in w[1:]}
    if any(w.startswith("--") for w in words) or flags - set("dckfv123456789qnt"):
        return DELEGATE
    back = name in ("gunzip", "zcat", "bunzip2", "unxz") or "d" in flags
    out, tool = name == "zcat" or "c" in flags, "gzip" if kind == "gz" else name
    if not files:
        if io.tty_in and io.stdin is None:
            return fail(io, f"{tool}: compressed data not {'read from' if back else 'written to'} a terminal. Use -f to force {'de' if back else ''}compression.\nFor help, type: {tool} -h")  # fmt: skip
        files, out = ["-"], True
    status = 0
    for f in files[:50]:
        try:
            data = to_bytes(io.stdin or "") if f == "-" else read(sh, f)
        except TooMuch:
            status = fail(io, f"{tool}: {f}: No space left on device")
            continue
        except VfsError as exc:
            missing = f if not back or "." in f.rpartition("/")[2] else f + end
            status = fail(io, f"{tool}: {missing}: {exc.message}" if "directory" not in exc.message or "No such" in exc.message else f"{tool}: {f} is a directory -- ignored", 2 if "Is a" in exc.message else 1)  # fmt: skip
            continue
        try:
            made = unpacked(data) if back else packed(kind, data)
        except TooMuch:
            status = fail(io, f"{tool}: {f}: No space left on device")
            continue
        except ValueError:
            status = fail(io, f"\n{tool}: {'stdin' if f == '-' else f}: not in {'gzip' if kind == 'gz' else kind} format")  # fmt: skip
            continue
        if "t" in flags:
            continue
        if out:
            io.out.write(from_raw(made))
            continue
        if back and not f.endswith((end, ".tgz")):
            status = fail(io, f"{tool}: {f}: unknown suffix -- ignored", 2)
            continue
        target = (f[:-4] + ".tar" if f.endswith(".tgz") else f[: -len(end)]) if back else f + end
        if sh.vfs.exists(sh.path(target)) and "f" not in flags:
            status = fail(io, f"{tool}: {target} already exists;\tnot overwritten", 2)
            continue
        put(sh, sh.path(target), made)
        if "k" not in flags:
            sh.vfs.remove(sh.path(f), sh.user)
        if "v" in flags:
            io.err.write(f"{f}:\t{100 - 100 * len(made) / max(1, len(data)):5.1f}% -- replaced with {target}\n")  # fmt: skip
    return status


@cmd("zip", "unzip")
def zipped(sh, argv, io):
    name, words = argv[0], argv[1:]
    files, flags = [w for w in words if not w.startswith("-")], [w for w in words if w.startswith("-")]  # fmt: skip
    if name == "zip":
        if not files:
            return say(io, ALLOWED_ZIP)
        if any(not re.fullmatch(r"-[rq0-9jyv]+", f) for f in flags) or len(files) < 2:
            return DELEGATE
        target, buffer = files[0] if "." in files[0] else files[0] + ".zip", streams_.BytesIO()
        try:
            total, count = 0, 0
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as out:
                for f in files[1:]:
                    root = sh.path(f)
                    if not sh.vfs.exists(root):
                        io.err.write(f"\tzip warning: name not matched: {f}\n")
                        continue
                    for path, inside in walk(sh, root, f.strip("/")) if any("r" in x for x in flags) else [(root, f.strip("/"))]:  # fmt: skip
                        folder = sh.vfs.is_dir(path)
                        data = b"" if folder else read(sh, path)
                        total, count = total + len(data), count + 1
                        if total > MOST:
                            raise TooMuch
                        info = zipfile.ZipInfo(inside + ("/" if folder else ""), sh.persona.now().timetuple()[:6])  # fmt: skip
                        out.writestr(info, data, zipfile.ZIP_DEFLATED)
                        if not any("q" in x for x in flags):
                            io.out.write(f"  adding: {inside}{'/' if folder else ''} ({'stored 0%' if len(data) < 40 else 'deflated 58%'})\n")  # fmt: skip
        except TooMuch:
            return fail(io, "\nzip I/O error: No space left on device\nzip error: Output file write failure (write error on zip file)", 14)  # fmt: skip
        except VfsError as exc:
            return fail(io, f"\tzip warning: {exc.message}\nzip error: Nothing to do! ({target})", 12)  # fmt: skip
        if not count:
            return fail(io, f"\nzip error: Nothing to do! ({target})", 12)
        put(sh, sh.path(target), buffer.getvalue())
        return 0
    if not files or any(not re.fullmatch(r"-[lqonjtd]+", f) for f in flags):
        return DELEGATE
    path = files[0] if sh.vfs.exists(sh.path(files[0])) else files[0] + ".zip"
    if not sh.vfs.exists(sh.path(path)):
        return fail(io, f"unzip:  cannot find or open {files[0]}, {files[0]}.zip or {files[0]}.ZIP.", 9)  # fmt: skip
    place = sh.path(files[1]) if "-d" in flags and len(files) > 1 else sh.cwd
    try:
        with zipfile.ZipFile(streams_.BytesIO(read(sh, path))) as source:
            infos = source.infolist()
            if len(infos) > MEMBERS:
                raise TooMuch
            if any("l" in f for f in flags):
                rows = "".join(f"{i.file_size:9d}  {i.date_time[0]}-{i.date_time[1]:02d}-{i.date_time[2]:02d} {i.date_time[3]:02d}:{i.date_time[4]:02d}   {i.filename}\n" for i in infos)  # fmt: skip
                total = sum(i.file_size for i in infos)
                return say(io, f"Archive:  {path}\n  Length      Date    Time    Name\n---------  ---------- -----   ----\n{rows}---------                     -------\n{total:9d}                     {len(infos)} file{'s' if len(infos) != 1 else ''}\n")  # fmt: skip
            io.out.write("" if any("q" in f for f in flags) else f"Archive:  {path}\n")
            left = MOST
            for info in infos:
                where = sh.vfs.norm(f"{place.rstrip('/')}/{info.filename.lstrip('/')}")
                if info.is_dir():
                    make_folder(sh, where)
                    continue
                with source.open(info) as stream:
                    data = stream.read(left + 1)
                left -= len(data)
                if left < 0:
                    raise TooMuch
                make_folder(sh, where.rpartition("/")[0] or "/")
                put(sh, where, data)
                if not any("q" in f for f in flags):
                    io.out.write(f"  inflating: {info.filename}\n")
    except TooMuch:
        return fail(io, f"{path}:  write error (disk full?).", 50)
    except (zipfile.BadZipFile, ValueError, OSError, zlib.error, NotImplementedError, RuntimeError):
        return fail(io, f"Archive:  {path}\n  End-of-central-directory signature not found.  Either this file is not\n  a zipfile, or it constitutes one disk of a multi-part archive.\nunzip:  cannot find zipfile directory in one of {path} or\n        {path}.zip, and cannot find {path}.ZIP, period.", 9)  # fmt: skip
    return 0


@cmd("split", "truncate")
def cut_files(sh, argv, io):
    words = argv[1:]
    plain = [w for i, w in enumerate(words) if not w.startswith("-") and words[i - 1 : i] not in (["-l"], ["-b"], ["-s"])]  # fmt: skip
    values = {w[:2]: w[2:] or (words[i + 1] if i + 1 < len(words) else "") for i, w in enumerate(words) if re.match(r"-[lbs]", w)}  # fmt: skip
    if any(w.startswith("-") and not re.match(r"-[lbsd]", w) for w in words):
        return DELEGATE

    def size(text: str) -> int | None:
        m = re.fullmatch(r"(\d{1,9})([KMGkmg]?)B?", text)
        return int(m[1]) * {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[m[2].lower()] if m else None  # fmt: skip

    if argv[0] == "truncate":
        wanted = size(values.get("-s", ""))
        if wanted is None:
            return fail(io, "truncate: you must specify either ‘--size’ or ‘--reference’\nTry 'truncate --help' for more information.") if "-s" not in values else DELEGATE  # fmt: skip
        if not plain:
            return fail(io, "truncate: missing file operand\nTry 'truncate --help' for more information.")  # fmt: skip
        for p in plain[:20]:
            old = read(sh, p) if sh.vfs.exists(sh.path(p)) else b""
            if wanted > MOST:
                sh.vfs.write(sh.path(p), from_raw(old[:1000]), sh.user, size=wanted, binary=True)
            else:
                put(sh, sh.path(p), old[:wanted].ljust(wanted, b"\0"))
        return 0
    try:
        data = to_bytes(io.stdin or "") if not plain or plain[0] == "-" else read(sh, plain[0])
    except TooMuch:
        return DELEGATE
    except VfsError as exc:
        return fail(io, f"split: cannot open '{plain[0]}' for reading: {exc.message}")
    head = plain[1] if len(plain) > 1 else "x"
    step = size(values.get("-b", ""))
    if step is None:
        count = int(values["-l"]) if is_number(values.get("-l", "")) else 1000
        rows = data.splitlines(True)
        parts = [b"".join(rows[i : i + max(1, count)]) for i in range(0, len(rows), max(1, count))]
    else:
        parts = [data[i : i + max(1, step)] for i in range(0, min(len(data), 676 * max(1, step)), max(1, step))]  # fmt: skip
    if len(parts) > 676:
        return fail(io, "split: output file suffixes exhausted")
    for n, part in enumerate(parts):
        end = f"{n:02d}" if "-d" in words else chr(97 + n // 26) + chr(97 + n % 26)
        put(sh, sh.path(head + end), part)
    return 0


for name_ in ("tar", "gzip", "bzip2", "xz", "zip", "unzip", "split", "truncate"):
    hook(name_, COMMANDS[name_])  # `--version` first
