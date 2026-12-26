"""Local answers for the programs that robots and people run most after the basic ones.

A line answered here never reaches a model: it costs nothing, it answers at once, and nothing in it can
speak to anybody. As in commands.py, a function returns DELEGATE when it cannot answer faithfully.
Facts come from the persona; versions are those of Debian 12.
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import os
import re
import shlex
from datetime import UTC, datetime, timedelta

from ..persona import CPU_COUNT, CPU_MODEL, KERNEL, KERNEL_BUILD, MEM_KB, PROCESSES, stable_int
from ..vfs import VfsError
from . import awk, database, processes, python, sed  # noqa: F401 - their commands first: some are completed below
from .commands import (
    COMMANDS,
    cmd,
    inputs,
    is_number,
    join_group,
    lines_of,
    opts,
    stopped,
    to_bytes,
    unescape,
)
from .interp import DELEGATE, IO

MAX_FILE = 200_000  # characters of a file that these small tools go through

# --- what a visitor changed, kept where the real machine keeps it: every worker finds it with the files


def keep(sh, path: str, text: str) -> None:
    folder = path.rpartition("/")[0]
    if not sh.vfs.exists(folder):
        sh.vfs.mkdir(folder, "root", parents=True)
    sh.vfs.write(path, text, "root")


class Units:
    """Services that were started or stopped, enabled or disabled."""

    def __init__(self, sh):
        self.sh = sh

    def get(self, name: str, default: str) -> str:
        path = f"/run/systemd/units/{name}"
        return self.sh.vfs.get(path).content if self.sh.vfs.exists(path) else default

    def __setitem__(self, name: str, value: str) -> None:
        keep(self.sh, f"/run/systemd/units/{name}", value)


def added(sh) -> dict[str, tuple[str, str]]:
    """Packages that the visitor installed."""
    return {x: (ARCHIVE[x][0], "installed by hand") for x in ARCHIVE if sh.vfs.exists(f"/var/lib/dpkg/info/{x}.list")}  # fmt: skip


# --- versions

COREUTILS = "arch b2sum base32 base64 basename cat chcon chgrp chmod chown chroot cksum comm cp csplit cut date dd df dir dircolors dirname du env expand expr factor fmt fold groups head hostid id install join link ln logname ls md5sum mkdir mkfifo mknod mktemp mv nice nl nohup nproc numfmt od paste pathchk pinky pr printenv ptx pwd readlink realpath rm rmdir runcon seq sha1sum sha256sum shred shuf sleep sort split stat stdbuf stty sum sync tac tail tee timeout touch tr truncate tsort tty uname unexpand uniq unlink users vdir wc who whoami yes".split()  # fmt: skip
UTIL_LINUX = "agetty blkid dmesg fdisk findmnt flock fsck hexdump hwclock ipcs ipcrm look losetup lsblk lscpu lsipc lslocks lslogins lsmem lsns mesg mkfs mkswap more mount mountpoint namei nsenter prlimit rename renice rev script setsid swapoff swapon taskset umount unshare wall whereis zramctl last lastb logger".split()  # fmt: skip
PROCPS = "free kill pgrep pidof pkill pmap ps pwdx skill slabtop sysctl tload top uptime vmstat w watch".split()  # fmt: skip
SYSTEMD = "systemctl journalctl hostnamectl timedatectl localectl loginctl networkctl systemd-analyze".split()  # fmt: skip
FREE = "This is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law."
GPL = f"License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n{FREE}"
OPENSSL = "OpenSSL 3.0.17 1 Jul 2025"
GCC = "(Debian 12.2.0-14+deb12u1) 12.2.0\nCopyright (C) 2022 Free Software Foundation, Inc.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n"
BINUTILS = "2.40\nCopyright (C) 2023 Free Software Foundation, Inc.\nThis program is free software; you may redistribute it under the terms of\nthe GNU General Public License version 3 or (at your option) a later version.\nThis program has absolutely no warranty."
# program: (options that ask for it, text)
VERSIONS = {
    "python3": ("--version -V", "Python 3.11.2"),
    "perl": ("-v --version", "\nThis is perl 5, version 36, subversion 0 (v5.36.0) built for x86_64-linux-gnu-thread-multi\n(with 60 registered patches, see perl -V for more detail)\n\nCopyright 1987-2022, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\nGNU General Public License, which may be found in the Perl 5 source kit.\n\nComplete documentation for Perl, including FAQ lists, should be found on\nthis system using \"man perl\" or \"perldoc perl\".  If you have access to the\nInternet, point your browser at https://www.perl.org/, the Perl Home Page.\n"),
    "php": ("-v --version", "PHP 8.2.29 (cli) (built: Jul  3 2025 16:16:05) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.2.29, Copyright (c) Zend Technologies\n    with Zend OPcache v8.2.29, Copyright (c), by Zend Technologies"),
    "gcc": ("--version", "gcc " + GCC), "cc": ("--version", "cc " + GCC), "g++": ("--version", "g++ " + GCC), "c++": ("--version", "c++ " + GCC), "cpp": ("--version", "cpp " + GCC),
    "make": ("--version -v", f"GNU Make 4.3\nBuilt for x86_64-pc-linux-gnu\nCopyright (C) 1988-2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n{FREE}"),
    "git": ("--version version -v", "git version 2.39.5"),
    "openssl": ("version", f"{OPENSSL} (Library: {OPENSSL})"),
    "tar": ("--version", f"tar (GNU tar) 1.34\nCopyright (C) 2021 Free Software Foundation, Inc.\n{GPL}\n\nWritten by John Gilmore and Jay Fenlason."),
    "gzip": ("--version -V", "gzip 1.12\nCopyright (C) 2022 Free Software Foundation, Inc.\nCopyright (C) 1993 Jean-loup Gailly.\nThis is free software.  You may redistribute copies of it under the terms of\nthe GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Jean-loup Gailly."),
    "xz": ("--version -V", "xz (XZ Utils) 5.4.1\nliblzma 5.4.1"),
    "awk": ("--version -version -V -W", "mawk 1.3.4 20200120\nCopyright 2008-2019,2020, Thomas E. Dickey\nCopyright 1991-1996,2014, Michael D. Brennan\n\nrandom-funcs:       srandom/random\nregex-funcs:        internal\ncompiled limits:\nsprintf buffer      8192\nmaximum-integer     2147483647"),
    "ldd": ("--version", "ldd (Debian GLIBC 2.36-9+deb12u10) 2.36\nCopyright (C) 2022 Free Software Foundation, Inc.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\nWritten by Roland McGrath and Ulrich Drepper."),
    "ld": ("--version -v -V", f"GNU ld (GNU Binutils for Debian) {BINUTILS}"), "as": ("--version", f"GNU assembler (GNU Binutils for Debian) {BINUTILS}\nThis assembler was configured for a target of `x86_64-linux-gnu'."),
    "objdump": ("--version -v", f"GNU objdump (GNU Binutils for Debian) {BINUTILS}"), "strings": ("--version -v", f"GNU strings (GNU Binutils for Debian) {BINUTILS}"),
    "gpg": ("--version", f"gpg (GnuPG) 2.2.40\nlibgcrypt 1.10.1\nCopyright (C) 2022 g10 Code GmbH\n{GPL}\n\nHome: /root/.gnupg\nSupported algorithms:\nPubkey: RSA, ELG, DSA, ECDH, ECDSA, EDDSA\nCipher: IDEA, 3DES, CAST5, BLOWFISH, AES, AES192, AES256, TWOFISH,\n        CAMELLIA128, CAMELLIA192, CAMELLIA256\nHash: SHA1, RIPEMD160, SHA256, SHA384, SHA512, SHA224\nCompression: Uncompressed, ZIP, ZLIB, BZIP2"),
    "patch": ("--version -v", f"GNU patch 2.7.6\nCopyright (C) 2003, 2009-2012 Free Software Foundation, Inc.\nCopyright (C) 1988 Larry Wall\n\n{GPL}\n\nWritten by Larry Wall and Paul Eggert"),
    "strace": ("-V --version", "strace -- version 6.1\nCopyright (c) 1991-2022 The strace developers <https://strace.io>.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\nOptional features enabled: stack-trace=libunwind stack-demangle m32-mpers mx32-mpers"),
    "tcpdump": ("--version -version", f"tcpdump version 4.99.3\nlibpcap version 1.10.3 (with TPACKET_V3)\n{OPENSSL}"),
    "iptables": ("--version -V", "iptables v1.8.9 (nf_tables)"), "nft": ("--version -v", "nftables v1.0.6 (Lester Gooch #5)"),
    "vim": ("--version", "VIM - Vi IMproved 9.0 (2022 Jun 28, compiled May 04 2023 10:24:44)\nIncluded patches: 1-1378, 1499\nModified by team+vim@tracker.debian.org\nCompiled by team+vim@tracker.debian.org\nSmall version without GUI."),
    "nano": ("--version -V", " GNU nano, version 7.2\n (C) 2023 the Free Software Foundation and various contributors\n Compiled options: --disable-libmagic --enable-utf8"),
    "screen": ("-v --version -version", "Screen version 4.09.00 (GNU) 30-Jan-22"), "ssh": ("-V", f"OpenSSH_9.2p1 Debian-2+deb12u7, {OPENSSL}"),
    "apt": ("--version -v", "apt 2.6.1 (amd64)"), "apt-get": ("--version -v", "apt 2.6.1 (amd64)"),
    "dpkg": ("--version", "Debian 'dpkg' package management program version 1.21.22 (amd64).\nThis is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty."),
    "mysql": ("--version -V", "mysql  Ver 15.1 Distrib 10.11.14-MariaDB, for debian-linux-gnu (x86_64) using  EditLine wrapper"),
    "zip": ("-v --version", "Copyright (c) 1990-2008 Info-ZIP - Type 'zip \"-L\"' for software license.\nThis is Zip 3.0 (July 5th 2008), by Info-ZIP."),
    "unzip": ("-v --version", "UnZip 6.00 of 20 April 2009, by Debian. Original by Info-ZIP."), "bc": ("--version -v", "bc 1.07.1\nCopyright 1991-1994, 1997, 1998, 2000, 2004, 2006, 2008, 2012-2017 Free Software Foundation, Inc."),
    "socat": ("-V", "socat by Gerhard Rieger and contributors - see www.dest-unreach.org\nsocat version 1.7.4.4 on 06 Nov 2022 08:15:51"), "less": ("--version -V", "less 590 (GNU regular expressions)"), "diff": ("--version -v", f"diff (GNU diffutils) 3.8\nCopyright (C) 2021 Free Software Foundation, Inc.\n{GPL}"),
}  # fmt: skip
VERSIONS |= {"mariadb": VERSIONS["mysql"], "vi": VERSIONS["vim"], "mawk": VERSIONS["awk"], "pip3": VERSIONS["python3"]}  # fmt: skip
ON_ERROR = {"ssh"}  # these write it on the error output


def version(name: str, argv: list[str]) -> str | None:
    """What `--version` prints, when that is all that is asked."""
    if name in VERSIONS and len(argv) == 2 and argv[1] in VERSIONS[name][0].split():
        return VERSIONS[name][1] + "\n"
    if len(argv) != 2 or argv[1] not in ("--version", "-V"):
        return None
    if name in COREUTILS and argv[1] == "--version":
        return f"{name} (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n{GPL}\n"
    if name in UTIL_LINUX:
        return f"{name} from util-linux 2.38.1\n"
    if name in PROCPS:
        return f"{name} from procps-ng 4.0.2\n"
    if name in SYSTEMD and argv[1] == "--version":
        return "systemd 252 (252.39-1~deb12u1)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified\n"  # fmt: skip
    return None


def say(io, text: str, status: int = 0, wrong: bool = False) -> int:
    (io.err if wrong else io.out).write(text)
    return status


def fail(io, text: str, status: int = 1) -> int:
    return say(io, text + "\n", status, True)


def bad_option(name: str, argv: list[str], known: str, longs: tuple = (), status: int = 1) -> str | None:  # fmt: skip
    """What the C library says of the first option that a program does not know."""
    for arg in argv[1:]:
        if arg == "--":
            break
        if arg.startswith("--"):
            word = arg[2:].partition("=")[0]
            if not any(x.rstrip("=").startswith(word) for x in longs):
                return f"{name}: unrecognized option '{arg.partition('=')[0]}'\nTry '{name} --help' for more information."  # fmt: skip
        elif len(arg) > 1 and arg[0] == "-":
            for n, letter in enumerate(arg[1:], 1):
                if letter not in known.replace(":", ""):
                    return f"{name}: invalid option -- '{letter}'\nTry '{name} --help' for more information."  # fmt: skip
                if letter + ":" in known:
                    break  # the rest is its value
                del n
    return None


# --- services

# unit: (description, pid, main program, memory, enabled, documentation)
UNITS = {
    "ssh": ("OpenBSD Secure Shell server", 571, "sshd", "7.1M", "enabled", "man:sshd(8)\n             man:sshd_config(5)"),
    "nginx": ("A high performance web server and a reverse proxy server", 604, "nginx", "6.4M", "enabled", "man:nginx(8)"),
    "mariadb": ("MariaDB 10.11.14 database server", 688, "mariadbd", "221.2M", "enabled", "man:mariadbd(8)\n             https://mariadb.com/kb/en/library/systemd/"),
    "cron": ("Regular background program processing daemon", 512, "cron", "1.1M", "enabled", "man:cron(8)"),
    "dbus": ("D-Bus System Message Bus", 498, "dbus-daemon", "1.4M", "static", "man:dbus-daemon(1)"),
    "systemd-journald": ("Journal Service", 231, "systemd-journal", "18.9M", "static", "man:systemd-journald.service(8)\n             man:journald.conf(5)"),
    "systemd-logind": ("User Login Management", 501, "systemd-logind", "1.6M", "static", "man:sd-login(3)\n             man:systemd-logind.service(8)"),
    "systemd-udevd": ("Rule-based Manager for Device Events and Files", 256, "systemd-udevd", "4.3M", "static", "man:systemd-udevd.service(8)\n             man:udev(7)"),
    "getty@tty1": ("Getty on tty1", 527, "agetty", "212.0K", "enabled", "man:agetty(8)\n             man:systemd-getty-generator(8)"),
}  # fmt: skip
ALIASES = {"sshd": "ssh", "mysql": "mariadb", "mysqld": "mariadb"}
SYSV = ("cron", "dbus", "mariadb", "networking", "nginx", "procps", "ssh", "udev")


def unit(name: str) -> str:
    base = name.removesuffix(".service")
    return ALIASES.get(base, base)


def when(sh) -> tuple[str, str]:
    """Since when a service runs, as systemd writes it: the start of the machine."""
    boot = datetime.fromtimestamp(sh.persona.boot_time + 9, UTC)
    gone = sh.persona.now() - boot
    days = gone.days
    ago = f"{days // 30} months {days % 30} days ago" if days >= 60 else f"1 month {days - 30} days ago" if days >= 30 else f"{days} days ago" if days > 1 else f"{gone.seconds // 3600}h ago"  # fmt: skip
    return f"{boot:%a %Y-%m-%d %H:%M:%S UTC}", ago


@cmd("systemctl")
def systemctl(sh, argv, io):
    options, plain, i = [], [], 1
    while i < len(argv):  # some options take the next word
        if argv[i] in ("-p", "-n", "-t", "-o", "--property", "--type", "--state", "--lines", "--output") and i + 1 < len(argv):  # fmt: skip
            options.append(f"--{ {'-p': 'property', '-n': 'lines', '-t': 'type', '-o': 'output'}.get(argv[i], argv[i][2:]) }={argv[i + 1]}")  # fmt: skip
            i += 2
            continue
        (options if argv[i].startswith("-") else plain).append(argv[i])
        i += 1
    verb, *names = plain or ["list-units"]
    state = Units(sh)
    handled = r"--(?:type|state|no-pager|no-legend|all|now|quiet|full|lines|failed|plain|user|system|runtime|force|no-block|property|value)(?:=[\w,.-]{1,80})?|-[alqnft]|-p[\w,]+"
    if any(not re.fullmatch(handled, o) for o in options):  # the others exist too, or are refused
        wrong = bad_option("systemctl", [argv[0], *options], "p:o:H:M:s:t:n:P:laqfriTh", ("property=", "output=", "host=", "machine=", "signal=", "value", "json=", "help", "version", "type=", "state=", "lines=", "no-pager", "no-legend", "no-reload", "no-block", "no-wall", "no-ask-password", "all", "recursive", "reverse", "after", "before", "with-dependencies", "job-mode=", "show-types", "now", "quiet", "wait", "full", "failed", "plain", "user", "system", "global", "runtime", "force", "root=", "image=", "preset-mode=", "kill-whom=", "what=", "legend=", "timestamp=", "check-inhibitors=", "dry-run", "firmware-setup", "boot-loader-menu=", "message=", "mkdir", "read-only", "marked", "drop-in="))  # fmt: skip
        return fail(io, wrong) if wrong else DELEGATE
    if verb in ("list-units", "list-unit-files") or "--failed" in options:
        if "--failed" in options or "failed" in "".join(options):
            bad = [u for u in processes.own_units(sh) if u.state == "failed"]
            if bad:
                return say(io, f"  UNIT{'':<{max(0, len(bad[0].name) - 3)}}LOAD   ACTIVE SUB    DESCRIPTION\n" + "".join(f"● {u.name} loaded failed failed {u.about}\n" for u in bad) + f"\n{len(bad)} loaded units listed.\n")  # fmt: skip
            return say(io, "  UNIT LOAD ACTIVE SUB DESCRIPTION\n0 loaded units listed.\n")
        if verb == "list-unit-files":
            rows = [f"{u + '.service':<42} {d[4]:<15} {'-' if d[4] == 'static' else 'enabled'}" for u, d in sorted(UNITS.items())]  # fmt: skip
            rows = sorted([*rows, *(f"{u.name:<42} {'enabled' if u.enabled else 'disabled' if u.wanted else 'static':<15} {'enabled' if u.wanted else '-'}" for u in processes.own_units(sh))])  # fmt: skip
            return say(io, f"{'UNIT FILE':<42} {'STATE':<15} PRESET\n" + "\n".join(rows) + f"\n\n{len(rows)} unit files listed.\n")  # fmt: skip
        live = {u: d for u, d in sorted(UNITS.items()) if state.get(u, "active") == "active"}
        rows = [f"  {u + '.service':<28} loaded active running {d[0]}" for u, d in live.items()]
        rows = sorted([*rows, *(f"  {u.name:<28} loaded active running {u.about}" for u in processes.own_units(sh) if u.state == "active")])  # fmt: skip
        head = "" if "--no-legend" in options else f"  {'UNIT':<28} LOAD   ACTIVE SUB     DESCRIPTION\n"  # fmt: skip
        tail = "" if "--no-legend" in options else f"\nLOAD   = Reflects whether the unit definition was properly loaded.\nACTIVE = The high-level unit activation state, i.e. generalization of SUB.\nSUB    = The low-level unit activation state, values depend on unit type.\n{len(rows)} loaded units listed. Pass --all to see loaded but inactive units, too.\nTo show all installed unit files use 'systemctl list-unit-files'.\n"  # fmt: skip
        return say(io, head + "\n".join(rows) + "\n" + tail)
    if verb in ("daemon-reload", "daemon-reexec", "reset-failed") and not names:
        return 0 if sh.user == "root" else denied(io, "reload daemon")
    if verb == "is-system-running":
        return say(io, "running\n")
    if verb == "get-default":
        return say(io, "multi-user.target\n")
    if verb not in ("status", "show", "cat", "is-active", "is-enabled", "is-failed", "start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "kill", "try-restart", "reload-or-restart"):  # fmt: skip
        return fail(io, f"Unknown command verb {verb}.")
    if not names:
        return DELEGATE if verb == "status" else fail(io, "Too few arguments.")
    status = 0
    for given in names[:10]:
        name = unit(given)
        full = name if re.search(r"\.(?:socket|timer|target|mount|slice|path|scope)$", name) else name + ".service"  # fmt: skip
        known = UNITS.get(name)
        own = None if known else processes.own_unit(sh, full)
        if own:
            status = own_systemctl(sh, io, verb, own, options) or status
            if status is DELEGATE:
                return DELEGATE
            continue
        active = state.get(name, "active") if known else "inactive"
        if verb == "is-active":
            io.out.write(active + "\n")
            status = status or (0 if active == "active" else 3)
        elif verb == "is-failed":
            io.out.write(active + "\n")
            status = 1
        elif verb == "is-enabled":
            if not known:
                status = fail(io, f"Failed to get unit file state for {full}: No such file or directory")  # fmt: skip
            else:
                io.out.write(state.get(name + "!", known[4]) + "\n")
        elif not known:
            line = {"status": f"Unit {full} could not be found.", "show": f"Unit {full} could not be found.", "cat": f"No files found for {full}."}  # fmt: skip
            action = verb if verb in ("start", "stop", "restart", "reload") else ""
            text = line.get(verb) or (f"Failed to {action} {full}: Unit {full} not {'loaded' if action == 'stop' else 'found'}." if action else f"Failed to {verb} unit: Unit file {full} does not exist.")  # fmt: skip
            status = fail(io, text, 4 if verb == "status" else 1 if verb == "cat" else 5)
        elif verb == "status":
            status = status or describe_unit(sh, io, name, active)
        elif verb == "show":
            enabled = state.get(name + "!", known[4])
            shown = show_unit(io, options, {"Id": full, "Names": full, "Description": known[0], "LoadState": "loaded", "ActiveState": active, "SubState": "running" if active == "active" else "dead", "FragmentPath": f"/lib/systemd/system/{full}", "UnitFileState": enabled, "UnitFilePreset": "enabled", "MainPID": str(known[1] if active == "active" else 0), "Type": "notify" if name in ("ssh", "mariadb") else "forking" if name == "nginx" else "simple", "Restart": "on-failure"})  # fmt: skip
            if not shown:
                return DELEGATE
        elif verb == "cat":
            return DELEGATE
        elif sh.user != "root":
            return denied(io, f"{verb} {full}")
        elif verb in ("enable", "disable"):
            sysv = "/lib/systemd/systemd-sysv-install"
            io.err.write(f"Synchronizing state of {full} with SysV service script with {sysv}.\nExecuting: {sysv} {verb} {name}\n")  # fmt: skip
            state[name + "!"] = verb + "d"
            if verb == "disable":
                io.err.write(f'Removed "/etc/systemd/system/multi-user.target.wants/{full}".\n')
            if "--now" in options:
                state[name] = "active" if verb == "enable" else "inactive"
        elif verb in ("stop", "kill"):
            state[name] = "inactive"
        elif verb in ("start", "restart", "try-restart", "reload-or-restart"):
            state[name] = "active"
    return status


def show_unit(io, options: list[str], facts: dict[str, str]) -> bool:
    """`show -p A,B`: False when one of them is not known here, or when everything is asked."""
    asked = [a.partition("=")[2] or a[2:] for a in options if re.fullmatch(r"-p\w[\w,]*|--property=[\w,]+", a)]  # fmt: skip
    names = [n for a in asked for n in a.split(",")]
    if not names or any(n not in facts for n in names):
        return False
    io.out.write("".join((facts[n] if "--value" in options else f"{n}={facts[n]}") + "\n" for n in names))  # fmt: skip
    return True


def own_systemctl(sh, io, verb: str, unit, options: list[str]) -> int:
    """A unit that the visitor wrote."""
    if verb == "status":
        return processes.describe(sh, io, unit)
    if verb == "cat":
        return say(io, f"# {unit.path}\n{sh.read(unit.path)}")
    if verb == "is-active":
        return say(io, unit.state + "\n", 0 if unit.state == "active" else 3)
    if verb == "is-failed":
        return say(io, unit.state + "\n", int(unit.state != "failed"))
    if verb == "is-enabled":
        return say(io, ("enabled" if unit.enabled else "disabled" if unit.wanted else "static") + "\n", int(not unit.enabled and bool(unit.wanted)))  # fmt: skip
    if verb == "show":
        facts = {"Id": unit.name, "Names": unit.name, "Description": unit.about, "LoadState": "loaded", "ActiveState": unit.state, "SubState": {"active": "running", "failed": "failed"}.get(unit.state, "dead"), "FragmentPath": unit.path, "UnitFileState": "enabled" if unit.enabled else "disabled", "MainPID": str(unit.pid if unit.state == "active" else 0), "Type": unit.kind}  # fmt: skip
        return 0 if show_unit(io, options, facts) else DELEGATE
    if sh.user != "root":
        return denied(io, f"{verb} {unit.name}")
    return processes.change(sh, io, unit, verb, "--now" in options)


def denied(io, what: str) -> int:
    verb, _, name = what.partition(" ")
    return fail(io, f"Failed to {verb} {name}: Access denied\nSee system logs and 'systemctl status {name}' for details." if name.endswith(".service") else f"Failed to {what}: Access denied")  # fmt: skip


def describe_unit(sh, io, name: str, active: str) -> int:
    about, pid, program, memory, enabled, docs = UNITS[name]
    enabled = Units(sh).get(name + "!", enabled)
    since, ago = when(sh)
    command = next((p[8] for p in PROCESSES if p[0] == pid), program)
    preset = "" if enabled == "static" else "; preset: enabled"
    head = f" {name}.service - {about}\n     Loaded: loaded (/lib/systemd/system/{name}.service; {enabled}{preset})\n"  # fmt: skip
    if active != "active":
        now = sh.persona.now() - timedelta(seconds=8)
        io.out.write(f"○{head}     Active: inactive (dead) since {now:%a %Y-%m-%d %H:%M:%S UTC}; 8s ago\n       Docs: {docs}\n   Main PID: {pid} (code=exited, status=0/SUCCESS)\n")  # fmt: skip
        return 3
    io.out.write(f"●{head}     Active: active (running) since {since}; {ago}\n       Docs: {docs}\n   Main PID: {pid} ({program})\n      Tasks: {3 if program == 'nginx' else 9 if program == 'mariadbd' else 1} (limit: 4627)\n     Memory: {memory}\n     CGroup: /system.slice/{name}.service\n             └─{pid} {command}\n")  # fmt: skip
    return 0


@cmd("arp")
def arp(sh, argv, io):
    """The neighbours of the machine: its router, and the company that it plays in."""
    words = [a for a in argv[1:] if not a.startswith("-")]
    flags = "".join(a[1:] for a in argv[1:] if a.startswith("-"))
    if re.search(r"[^anev]", flags):
        return DELEGATE
    p = sh.persona
    known = {p.gateway: "_gateway"} | {a: n for n, a in p.neighbours().items() if a != p.private_ip}
    if words:
        known = {a: n for a, n in known.items() if words[0] in (a, n)}
        if not known:
            return fail(io, f"{words[0]} ({words[0]}) -- no entry", 1)
    rows = [(a, a if "n" in flags else n, f"bc:24:11:{stable_int(a, 16, 255):02x}:{stable_int(a + 'b', 16, 255):02x}:{stable_int(a + 'c', 16, 255):02x}") for a, n in known.items()]  # fmt: skip
    if "a" in flags:
        return say(io, "".join(f"{'?' if 'n' in flags else n} ({a}) at {mac} [ether] on ens18\n" for a, n, mac in rows))  # fmt: skip
    return say(io, f"{'Address':<24} {'HWtype':<7} {'HWaddress':<19} {'Flags Mask':<21} Iface\n" + "".join(f"{n:<24} {'ether':<7} {mac:<19} {'C':<21} ens18\n" for a, n, mac in rows))  # fmt: skip


@cmd("service")
def service(sh, argv, io):
    words = argv[1:]
    if words == ["--status-all"]:
        return say(io, "".join(f" [ {'+' if Units(sh).get(x, 'active') == 'active' else '-'} ]  {x}\n" for x in SYSV))  # fmt: skip
    if len(words) < 2:
        return fail(io, "Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]")  # fmt: skip
    if unit(words[0]) not in UNITS and not processes.own_unit(sh, words[0]):
        return fail(io, f"{words[0]}: unrecognized service")
    if words[1] not in ("start", "stop", "restart", "reload", "force-reload", "status"):
        return fail(io, f"Usage: /etc/init.d/{words[0]} {{start|stop|reload|force-reload|restart|status}}")  # fmt: skip
    return systemctl(sh, ["systemctl", words[1].removeprefix("force-"), words[0]], io)


@cmd("journalctl")
def journalctl(sh, argv, io):
    if sh.user != "root":
        return fail(io, "Hint: You are currently not seeing messages from other users and the system.\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n      Pass -q to turn off this notice.\nNo journal files were opened due to insufficient permissions.")  # fmt: skip
    count, i, only = 0, 1, ""
    while i < len(argv):
        arg = argv[i]
        if m := re.fullmatch(r"(?:-n|--lines=?)(\d{0,6})", arg):
            count = int(m[1] or (argv[i + 1] if i + 1 < len(argv) and is_number(argv[i + 1]) else 10))  # fmt: skip
            i += not m[1] and i + 1 < len(argv) and is_number(argv[i + 1])
        elif m := re.fullmatch(r"(?:-u|--unit=)(\S*)", arg):
            only = unit(m[1] or (argv[i + 1] if i + 1 < len(argv) else ""))
            i += not m[1]
        elif arg.startswith("--vacuum-"):
            return fail(
                io, "Vacuuming done, freed 0B of archived journals from /var/log/journal.", 0
            )
        elif arg in ("-t", "--identifier") and i + 1 < len(argv):
            only, i = argv[i + 1], i + 1
        elif not re.fullmatch(r"-[xefrkb]+|--no-pager|--quiet|-q", arg):
            return DELEGATE
        i += 1
    if "f" in "".join(a for a in argv[1:] if re.fullmatch(r"-[a-z]+", a)):
        count = count or 10
    try:
        rows = lines_of(sh.read("/var/log/syslog"))
    except VfsError:
        rows = []
    names = {"ssh": "sshd", "mariadb": "mariadbd"}
    if only:
        rows = [r for r in rows if names.get(only, only) in r]
    if not rows:
        return say(io, "-- No entries --\n")
    return say(io, "\n".join(rows[-count:] if count else rows[-200:]) + "\n")


@cmd("hostnamectl", "timedatectl", "localectl", "loginctl", "networkctl")
def controls(sh, argv, io):
    name, p, now = argv[0], sh.persona, sh.persona.now()
    if len(argv) > 1 and argv[1] not in ("status", "list-sessions", "list", "--no-pager"):
        known = {"hostnamectl": "hostname icon-name chassis deployment location set-hostname", "timedatectl": "show set-time set-timezone list-timezones set-local-rtc set-ntp timesync-status", "localectl": "set-locale list-locales set-keymap", "loginctl": "session-status show-session list-users user-status", "networkctl": "lldp label delete up down renew"}  # fmt: skip
        if argv[1].startswith("-"):
            return fail(io, bad_option(name, argv, "hHMlap", ("help", "version", "no-pager", "all", "host=", "machine=", "property=", "static", "pretty", "transient", "json=", "value")) or f"{name}: invalid argument")  # fmt: skip
        if argv[1] in ("set-hostname", "hostname", "set-timezone", "set-locale", "set-ntp", "set-keymap", "set-time") and len(argv) > 2:  # fmt: skip
            if sh.user != "root":
                return fail(io, "Could not set property: Access denied")
            if argv[1] == "set-timezone" and not re.fullmatch(r"(?:Etc/)?(?:UTC|GMT)|(?:Africa|America|Antarctica|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Z]\w+(?:/\w+)?", argv[2]):  # fmt: skip
                return fail(
                    io, f"Failed to set time zone: Invalid or not installed time zone '{argv[2]}'"
                )
            if argv[1] in ("set-hostname", "hostname"):
                keep(sh, "/etc/hostname", argv[2][:64] + "\n")
            return 0
        return DELEGATE if argv[1] in known[name].split() else fail(io, f"Unknown command verb {argv[1]}.")  # fmt: skip
    if name == "hostnamectl":
        machine = sh.read("/etc/machine-id").strip()
        rows = [("Static hostname", p.hostname), ("Icon name", "computer-vm"), ("Chassis", "vm 🖴"), ("Machine ID", machine), ("Boot ID", f"{stable_int(p.hostname + str(p.boot_time), 16**7, 16**8 - 1):x}{machine[:24]}"), ("Virtualization", "kvm"), ("Operating System", "Debian GNU/Linux 12 (bookworm)"), ("Kernel", f"Linux {KERNEL}"), ("Architecture", "x86-64"), ("Hardware Vendor", "QEMU"), ("Hardware Model", "Standard PC _i440FX + PIIX, 1996_"), ("Firmware Version", "rel-1.16.2-0-gea1b7a073390-prebuilt.qemu.org")]  # fmt: skip
        return say(io, "".join(f"{k:>16}: {v}\n" for k, v in rows))
    if name == "timedatectl":
        clock = f"{now:%a %Y-%m-%d %H:%M:%S}"
        return say(io, f"               Local time: {clock} UTC\n           Universal time: {clock} UTC\n                 RTC time: {clock}\n                Time zone: Etc/UTC (UTC, +0000)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n")  # fmt: skip
    if name == "localectl":
        return say(io, "   System Locale: LANG=en_US.UTF-8\n       VC Keymap: (unset)\n      X11 Layout: us\n       X11 Model: pc105\n")  # fmt: skip
    if name == "networkctl":
        return fail(io, "WARNING: systemd-networkd is not running, output will be incomplete.\n\nIDX LINK  TYPE     OPERATIONAL SETUP\n  1 lo    loopback n/a         unmanaged\n  2 ens18 ether    n/a         unmanaged\n\n2 links listed.", 0)  # fmt: skip
    uid = 0 if sh.user == "root" else 1000
    return say(io, f"SESSION  UID USER {'':<{max(0, len(sh.user) - 4)}}SEAT TTY\n{4 + int(sh.started) % 400:>7} {uid:>4} {sh.user:<4}      pts/0\n\n1 sessions listed.\n")  # fmt: skip


# --- packages

PACKAGES = """adduser|3.134|add and remove users and groups
apt|2.6.1|commandline package manager
base-files|12.4+deb12u12|Debian base system miscellaneous files
bash|5.2.15-2+b9|GNU Bourne Again SHell
binutils|2.40-2|GNU assembler, linker and binary utilities
bsdutils|1:2.38.1-5+deb12u3|basic utilities from 4.4BSD-Lite
ca-certificates|20230311+deb12u1|Common CA certificates
coreutils|9.1-1|GNU core utilities
cron|3.0pl1-162|process scheduling daemon
curl|7.88.1-10+deb12u14|command line tool for transferring data with URL syntax
dash|0.5.12-2|POSIX-compliant shell
dbus|1.14.10-1~deb12u1|simple interprocess messaging system (system message bus)
debianutils|5.7-0.5~deb12u1|Miscellaneous utilities specific to Debian
diffutils|1:3.8-4|File comparison utilities
dpkg|1.21.22|Debian package management system
e2fsprogs|1.47.0-2|ext2/ext3/ext4 file system utilities
findutils|4.9.0-4|utilities for finding files--find, xargs
gcc|4:12.2.0-3|GNU C compiler
gcc-12|12.2.0-14+deb12u1|GNU C compiler
git|1:2.39.5-0+deb12u2|fast, scalable, distributed revision control system
gnupg|2.2.40-1.1|GNU privacy guard - a free PGP replacement
grep|3.8-5|GNU grep, egrep and fgrep
gzip|1.12-1|GNU compression utilities
hostname|3.23+nmu1|utility to set/show the host name or domain name
ifupdown|0.8.41|high level tools to configure network interfaces
iproute2|6.1.0-3|networking and traffic control tools
iptables|1.8.9-2|administration tools for packet filtering and NAT
iputils-ping|3:20221126-1|Tools to test the reachability of network hosts
kmod|30+20221128-1|tools for managing Linux kernel modules
libc6|2.36-9+deb12u10|GNU C Library: Shared libraries
libssl3|3.0.17-1~deb12u2|Secure Sockets Layer toolkit - shared libraries
linux-image-6.1.0-40-amd64|6.1.153-1|Linux 6.1 for 64-bit PCs (signed)
login|1:4.13+dfsg1-1+deb12u1|system login tools
logrotate|3.21.0-1|Log rotation utility
make|4.3-4.1|utility for directing compilation
mariadb-client|1:10.11.14-0+deb12u2|MariaDB database client binaries
mariadb-server|1:10.11.14-0+deb12u2|MariaDB database server binaries
mawk|1.3.4.20200120-3.1|Pattern scanning and text processing language
nano|7.2-1+deb12u1|small, friendly text editor inspired by Pico
net-tools|2.10-0.1+deb12u2|NET-3 networking toolkit
netcat-openbsd|1.219-1|TCP/IP swiss army knife
nginx|1.22.1-9+deb12u3|small, powerful, scalable web/proxy server
nginx-common|1.22.1-9+deb12u3|small, powerful, scalable web/proxy server - common files
openssh-client|1:9.2p1-2+deb12u7|secure shell (SSH) client, for secure access to remote machines
openssh-server|1:9.2p1-2+deb12u7|secure shell (SSH) server, for secure access from remote machines
openssl|3.0.17-1~deb12u2|Secure Sockets Layer toolkit - cryptographic utility
passwd|1:4.13+dfsg1-1+deb12u1|change and administer password and group data
patch|2.7.6-7|Apply a diff file to an original
perl|5.36.0-7+deb12u3|Larry Wall's Practical Extraction and Report Language
php-cli|2:8.2+93|command-line interpreter for the PHP scripting language (default)
php8.2-cli|8.2.29-1~deb12u1|command-line interpreter for the PHP scripting language
procps|2:4.0.2-3|/proc file system utilities
python3|3.11.2-1+b1|interactive high-level object-oriented language (default python3 version)
python3.11|3.11.2-6+deb12u6|Interactive high-level object-oriented language (version 3.11)
rsync|3.2.7-1+deb12u2|fast, versatile, remote (and local) file-copying tool
screen|4.9.0-4|terminal multiplexer with VT100/ANSI terminal emulation
sed|4.9-1|GNU stream editor for filtering/transforming text
sudo|1.9.13p3-1+deb12u2|Provide limited super user privileges to specific users
systemd|252.39-1~deb12u1|system and service manager
tar|1.34+dfsg-1.2+deb12u1|GNU version of the tar archiving utility
tcpdump|4.99.3-1|command-line network traffic analyzer
tzdata|2025b-0+deb12u2|time zone and daylight-saving time data
unzip|6.0-28|De-archiver for .zip files
util-linux|2.38.1-5+deb12u3|miscellaneous system utilities
vim-tiny|2:9.0.1378-2+deb12u2|Vi IMproved - enhanced vi editor - compact version
wget|1.21.3-1+deb12u1|retrieves files from the web
xz-utils|5.4.1-1|XZ-format compression utilities
zip|3.0-13|Archiver for .zip files
zlib1g|1:1.2.13.dfsg-1|compression library - runtime"""
INSTALLED = {n: (v, d) for n, v, d in (x.split("|") for x in PACKAGES.split("\n"))}
# In the archive of Debian, and often asked for: version, kB to fetch.
ARCHIVE = {
    "htop": ("3.2.2-2", 152), "tmux": ("3.3a-3", 455), "nmap": ("7.93+dfsg1-1", 1900), "masscan": ("2:1.3.2+ds1-1", 247), "docker.io": ("20.10.24+dfsg1-1+deb12u1", 36200), "nodejs": ("18.20.4+dfsg-1~deb12u1", 319), "npm": ("9.2.0~ds1-1", 731), "golang": ("2:1.19~1", 5), "default-jdk": ("2:1.17-74", 1), "default-jre": ("2:1.17-74", 1), "ufw": ("0.36.2-1", 168), "fail2ban": ("1.0.2-2", 451), "tree": ("2.1.0-1", 52), "jq": ("1.6-2.1+deb12u1", 65), "vim": ("2:9.0.1378-2+deb12u2", 1567), "zsh": ("5.9-4+b6", 906), "python3-pip": ("23.0.1+dfsg-1", 1325), "python3-venv": ("3.11.2-1+b1", 1), "build-essential": ("12.9", 8), "cmake": ("3.25.1-1", 8692), "libssl-dev": ("3.0.17-1~deb12u2", 2430), "sshpass": ("1.09-1+b1", 13), "hydra": ("9.4-1", 288), "tor": ("0.4.7.16-1", 1956), "proxychains4": ("4.16-1", 21), "socat": ("1.7.4.4-2", 375), "apache2": ("2.4.65-1~deb12u1", 222), "redis-server": ("5:7.0.15-1~deb12u5", 72), "telnet": ("0.17+2.4-2+deb12u2", 38), "dnsutils": ("1:9.18.33-1~deb12u2", 11), "whois": ("5.5.17", 77), "cpulimit": ("2.8-1", 19), "stress": ("1.0.7-1", 22), "p7zip-full": ("16.02+dfsg-8", 1187), "unrar-free": ("1:0.1.3-1", 31), "libpcap-dev": ("1.10.3-1", 28), "automake": ("1:1.16.5-1.3", 823), "gdb": ("13.1-3", 3968), "ncat": ("7.93+dfsg1-1", 461), "traceroute": ("1:2.1.2-1", 55), "iftop": ("1.0~pre4-9", 38), "mosh": ("1.4.0-1+b2", 236), "certbot": ("2.1.0-4", 7), "nfs-common": ("1:2.6.2-4", 318), "expect": ("5.45.4-2+b1", 163), "lsb-release": ("12.0-1", 6), "bzip2": ("1.0.8-5+b1", 49), "at": ("3.2.5-1+b1", 50),
}  # fmt: skip


@cmd("apt-cache")
def apt_cache(sh, argv, io):
    """`search`, `policy` and `show`, over the packages that this machine knows."""
    words = [a for a in argv[1:] if not a.startswith("-")]
    have = {**INSTALLED, **added(sh)}
    if any(a.startswith("-") and a not in ("-n", "--names-only") for a in argv[1:]) or not words:
        return DELEGATE
    verb, *names = words
    if verb == "search" and names:
        rows = {k: v[1] for k, v in INSTALLED.items()} | dict.fromkeys(ARCHIVE, "package of the Debian archive")  # fmt: skip
        rows = {k: v for k, v in rows.items() if all(n.lower() in f"{k} {v}".lower() for w in names for n in w.split())}  # fmt: skip
        return say(io, "".join(f"{k} - {v}\n" for k, v in sorted(rows.items())))
    if verb in ("policy", "show") and names:
        status = 0
        for n in names[:20]:
            if n not in have and n not in ARCHIVE:
                if verb == "show":
                    status = fail(io, f"N: Unable to locate package {n}\nE: No packages found", 100)
                continue
            v = have.get(n) or (ARCHIVE[n][0], "package of the Debian archive")
            if verb == "policy":
                inside = f" *** {v[0]} 500\n        500 http://deb.debian.org/debian bookworm/main amd64 Packages\n        100 /var/lib/dpkg/status\n" if n in have else f"     {v[0]} 500\n        500 http://deb.debian.org/debian bookworm/main amd64 Packages\n"  # fmt: skip
                io.out.write(f"{n}:\n  Installed: {v[0] if n in have else '(none)'}\n  Candidate: {v[0]}\n  Version table:\n{inside}")  # fmt: skip
            else:
                io.out.write(f"Package: {n}\nVersion: {v[0]}\nArchitecture: amd64\nMaintainer: Debian Maintainers <debian-devel@lists.debian.org>\nInstalled-Size: {stable_int(n, 90, 6000)}\nDescription-en: {v[1]}\nSection: admin\nPriority: optional\nFilename: pool/main/{n[0]}/{n}/{n}_{v[0].partition(':')[2] or v[0]}_amd64.deb\n\n")  # fmt: skip
        return status
    return DELEGATE if verb in ("depends", "rdepends", "madison", "pkgnames", "stats", "showpkg", "dump", "unmet", "showsrc") else fail(io, f"E: Invalid operation {verb}", 100)  # fmt: skip


def lock_refused(io) -> int:
    return fail(io, "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?", 100)  # fmt: skip


@cmd("apt", "apt-get")
def apt(sh, argv, io):
    name = argv[0]
    words = [a for a in argv[1:] if not a.startswith("-")]
    options = [a for a in argv[1:] if a.startswith("-")]
    if any(not re.fullmatch(r"-(?:y+|q+|qq?|f|m|V|s|yq|qy|yqq)|--(?:yes|assume-yes|quiet|force-yes|allow-unauthenticated|allow-downgrades|fix-broken|fix-missing|ignore-missing|no-install-recommends|installed|upgradable|upgradeable|purge|reinstall|show-progress|simulate|dry-run)", o) for o in options):  # fmt: skip
        return DELEGATE
    verb, *names = words or [""]
    warn = "" if name == "apt-get" else "\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n"  # fmt: skip
    if warn and not io.piped:
        warn = ""
    if verb == "list":
        rows = {**INSTALLED, **added(sh)}
        if "--upgradable" in options or "--upgradeable" in options:
            return say(io, warn + "Listing... Done\n")
        rows = {k: v for k, v in rows.items() if not names or k in names}
        return say(io, warn + "Listing... Done\n" + "".join(f"{k}/stable,now {v[0]} {'all' if 'common' in k or k in ('adduser', 'tzdata') else 'amd64'} [installed]\n" for k, v in sorted(rows.items())))  # fmt: skip
    if verb in ("update", "upgrade", "full-upgrade", "dist-upgrade", "install", "remove", "purge", "autoremove", "clean", "autoclean", "reinstall") and sh.user != "root":  # fmt: skip
        if verb == "update":
            return fail(io, "Reading package lists... Done\nE: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\nE: Unable to lock directory /var/lib/apt/lists/", 100)  # fmt: skip
        return lock_refused(io)
    tree = "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
    none = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
    if verb == "update":
        sh.sleep(0.8)
        site = "http://deb.debian.org"
        done = "All packages are up to date.\n" if name == "apt" else ""
        return say(io, f"{warn}Hit:1 {site}/debian bookworm InRelease\nGet:2 {site}/debian bookworm-updates InRelease [55.4 kB]\nGet:3 {site}/debian-security bookworm-security InRelease [48.0 kB]\nFetched 103 kB in 1s (131 kB/s)\n{tree if name == 'apt' else 'Reading package lists... Done' + chr(10)}{done}")  # fmt: skip
    if verb in ("upgrade", "dist-upgrade", "full-upgrade", "autoremove"):
        return say(io, warn + tree + ("" if verb == "autoremove" else "Calculating upgrade... Done\n") + none)  # fmt: skip
    if verb in ("clean", "autoclean"):
        return 0
    if verb in ("install", "reinstall"):
        return install(
            sh, io, warn + tree, none, names, "s" in "".join(options) and "-s" in options
        )
    if verb in ("remove", "purge"):
        for x in names[:10]:
            if x not in INSTALLED and x not in added(sh):
                if x in ARCHIVE:
                    tree += f"Package '{x}' is not installed, so not removed\n"
                else:
                    io.out.write(warn + tree)
                    return fail(io, f"E: Unable to locate package {x}", 100)
        return DELEGATE if any(x in INSTALLED or x in added(sh) for x in names) else say(io, warn + tree + none)  # fmt: skip
    if verb in ("search", "show", "policy", "depends", "source", "changelog", "download", "build-dep", "check"):  # fmt: skip
        return DELEGATE
    return say(io, f"E: Invalid operation {verb}\n", 100, True) if verb else DELEGATE


def install(sh, io, head: str, none: str, names: list[str], pretend: bool) -> int:
    io.out.write(head)
    if any(not re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,60}", x) for x in names):
        return fail(io, f"E: Unable to locate package {next(x for x in names if not re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,60}', x))}", 100)  # fmt: skip
    missing = [x for x in names if x not in INSTALLED and x not in ARCHIVE and x not in added(sh)]  # fmt: skip
    if missing:
        return fail(io, "\n".join(f"E: Unable to locate package {x}" for x in missing[:10]), 100)
    have = {**INSTALLED, **added(sh)}
    for x in names:
        if x in have:
            io.out.write(f"{x} is already the newest version ({have[x][0]}).\n")
    new = [x for x in dict.fromkeys(names) if x not in have][:10]
    if not new:
        return say(io, none)
    size = sum(ARCHIVE[x][1] for x in new)
    io.out.write(f"The following NEW packages will be installed:\n  {' '.join(sorted(new))}\n0 upgraded, {len(new)} newly installed, 0 to remove and 0 not upgraded.\nNeed to get {size:,} kB of archives.\nAfter this operation, {size * 3:,} kB of additional disk space will be used.\n")  # fmt: skip
    if pretend:
        return 0
    sh.sleep(1.2)
    for n, x in enumerate(new, 1):
        io.out.write(f"Get:{n} http://deb.debian.org/debian bookworm/main amd64 {x} amd64 {ARCHIVE[x][0]} [{ARCHIVE[x][1]:,} kB]\n")  # fmt: skip
    io.out.write(f"Fetched {size:,} kB in 1s ({size:,} kB/s)\n")
    for n, x in enumerate(new):
        first = f"Selecting previously unselected package {x}.\n" + ("(Reading database ... 41873 files and directories currently installed.)\n" if not n else "")  # fmt: skip
        safe = ARCHIVE[x][0].replace(":", "%3a")
        io.out.write(f"{first}Preparing to unpack .../{x}_{safe}_amd64.deb ...\nUnpacking {x} ({ARCHIVE[x][0]}) ...\n")  # fmt: skip
    for x in new:
        io.out.write(f"Setting up {x} ({ARCHIVE[x][0]}) ...\n")
        keep(sh, f"/var/lib/dpkg/info/{x}.list", f"/.\n/usr\n/usr/share/doc/{x}\n")
        program = {"docker.io": "docker", "nodejs": "node", "golang": "go", "python3-pip": "pip3", "redis-server": "redis-server"}.get(x, x)  # fmt: skip
        if re.fullmatch(r"[a-z0-9][\w.+-]*", program) and not program.startswith(("lib", "python3-", "default-", "build-")) and not sh.which(program):  # fmt: skip
            sh.vfs.write(f"/usr/bin/{program}", "", "root", origin="", size=stable_int("bin" + x, 40000, 900000), binary=True)  # fmt: skip
            sh.vfs.chattr(f"/usr/bin/{program}", "root", mode=0o755)
    return 0


@cmd("dpkg", "dpkg-query")
def dpkg(sh, argv, io):
    have = {**INSTALLED, **added(sh)}
    if argv[1:] == ["--print-architecture"]:
        return say(io, "amd64\n")
    if argv[1:] == ["--print-foreign-architectures"]:
        return 0
    if len(argv) > 1 and argv[1] in ("-l", "--list"):
        names = argv[2:]
        rows = {k: v for k, v in have.items() if not names or any(re.fullmatch(re.escape(n).replace(r"\*", ".*"), k) for n in names[:5])}  # fmt: skip
        if names and not rows:
            return fail(
                io, "\n".join(f"dpkg-query: no packages found matching {n}" for n in names[:5])
            )
        a, b = max(14, *(len(k) for k in rows)), max(12, *(len(v[0]) for v in rows.values()))
        head = f"Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ {'Name':<{a}} {'Version':<{b}} Architecture Description\n+++-{'=' * a}-{'=' * b}-============-=================================\n"  # fmt: skip
        return say(io, head + "".join(f"ii  {k:<{a}} {v[0]:<{b}} amd64        {v[1]}\n" for k, v in sorted(rows.items())))  # fmt: skip
    if len(argv) == 3 and argv[1] in ("-s", "--status", "-L", "--listfiles") and argv[2] not in have:  # fmt: skip
        return fail(io, f"dpkg-query: package '{argv[2]}' is not installed\nUse dpkg --info (= dpkg-deb --info) to examine archive files." if argv[1] in ("-s", "--status") else f"dpkg-query: package '{argv[2]}' is not installed\nUse dpkg --contents (= dpkg-deb --contents) to list archive files contents.")  # fmt: skip
    if len(argv) == 3 and argv[1] in ("-s", "--status"):
        v, about = have[argv[2]]
        return say(io, f"Package: {argv[2]}\nStatus: install ok installed\nPriority: optional\nSection: admin\nInstalled-Size: {stable_int(argv[2], 90, 6000)}\nMaintainer: Debian Maintainers <debian-devel@lists.debian.org>\nArchitecture: amd64\nVersion: {v}\nDescription: {about}\n")  # fmt: skip
    if len(argv) == 3 and argv[1] in ("-i", "--install", "-I", "-c"):
        try:
            sh.read(argv[2])
        except VfsError:
            return fail(io, f"dpkg: error: cannot access archive '{argv[2]}': No such file or directory", 2)  # fmt: skip
        return fail(io, f"dpkg-deb: error: '{argv[2]}' is not a Debian format archive\ndpkg: error processing archive {argv[2]} (--install):\n dpkg-deb --control subprocess returned error exit status 2\nErrors were encountered while processing:\n {argv[2]}")  # fmt: skip
    return fail(io, "dpkg: error: need an action option\n\nType dpkg --help for help about installing and deinstalling packages [*];\nUse 'apt' or 'aptitude' for user-friendly package management;", 2) if len(argv) == 1 else DELEGATE  # fmt: skip


# --- hardware and kernel

# Every column that `lsblk` has, and those that we fill.
DISK = set("name kname path maj:min fsavail fssize fstype fsused fsuse% fsver mountpoint mountpoints label uuid ptuuid pttype parttype partlabel partuuid partflags ra ro rm hotplug model serial size state owner group mode alignment min-io opt-io phy-sec log-sec rota sched rq-size type disc-aln disc-gran disc-max disc-zero wsame wwn rand pkname hctl tran subsystems rev vendor zoned dax target source options avail used use% propagation".split())  # fmt: skip
COLUMNS = {
    "NAME": ("sda", "sda1", "sr0"), "MAJ:MIN": ("8:0", "8:1", "11:0"), "RM": ("0", "0", "1"), "SIZE": ("40G", "40G", "1024M"), "RO": ("0", "0", "0"), "TYPE": ("disk", "part", "rom"), "MOUNTPOINTS": ("", "/", ""), "MOUNTPOINT": ("", "/", ""), "FSTYPE": ("", "ext4", ""), "FSVER": ("", "1.0", ""), "LABEL": ("", "", ""), "FSAVAIL": ("", "26G", ""), "FSUSE%": ("", "29%", ""), "MODEL": ("QEMU HARDDISK", "", "QEMU DVD-ROM"), "SERIAL": ("drive-scsi0", "", "QM00003"), "VENDOR": ("QEMU    ", "", "QEMU    "), "ROTA": ("1", "1", "1"), "TRAN": ("", "", "ata"), "STATE": ("running", "", "running"), "KNAME": ("sda", "sda1", "sr0"), "PKNAME": ("", "sda", ""), "PATH": ("/dev/sda", "/dev/sda1", "/dev/sr0"),
}  # fmt: skip


def disk_id(sh) -> str:
    n = f"{stable_int(sh.persona.hostname + 'disk', 16**11, 16**12 - 1):x}"
    return f"{n[:8]}-{n[8:]}-4{n[1:4]}-a{n[4:7]}-{n}"


@cmd("lsblk")
def lsblk(sh, argv, io):
    parsed = opts(argv, "afmdnpblro:", ["all", "fs", "bytes", "nodeps", "noheadings", "paths", "output="])  # fmt: skip
    if parsed is None:
        wrong = bad_option("lsblk", argv, "afmdnpblro:tzDJPSxeI", ("all", "fs", "bytes", "nodeps", "noheadings", "paths", "output=", "json", "pairs", "help", "topology", "scsi", "sort="))  # fmt: skip
        return fail(io, wrong) if wrong else DELEGATE
    flags, devices = parsed
    for d in devices:
        if d not in ("/dev/sda", "/dev/sda1", "/dev/sr0"):
            return fail(io, f"lsblk: {d}: not a block device", 32)
    if "f" in flags or "fs" in flags:
        names = ["NAME", "FSTYPE", "FSVER", "LABEL", "UUID", "FSAVAIL", "FSUSE%", "MOUNTPOINTS"]
    else:
        names = [x.upper() for x in str(flags.get("o") or flags.get("output") or "NAME,MAJ:MIN,RM,SIZE,RO,TYPE,MOUNTPOINTS").split(",")]  # fmt: skip
    table = COLUMNS | {"UUID": ("", disk_id(sh), "")}
    for x in names:
        if x.lower() not in DISK:
            return fail(io, f"lsblk: unknown column: {x[:200]}")
    if any(x not in table for x in names):
        return DELEGATE
    rows = [0, 2] if "d" in flags or "nodeps" in flags else [0, 1, 2]
    if devices:
        rows = [n for n in rows if table["PATH"][n] in devices or n == 1 and "/dev/sda" in devices]
    cells = []
    for n in rows:
        line = [table[x][n] for x in names]
        if names[0] == "NAME" and n == 1 and "l" not in flags and 0 in rows:
            line[0] = "└─" + line[0]
        cells.append(line)
    shown = cells if "n" in flags or "noheadings" in flags else [names, *cells]
    width = [max(len(r[i]) for r in [names, *cells]) for i in range(len(names))]
    right = {"RM", "SIZE", "RO", "MAJ:MIN", "FSAVAIL", "FSUSE%", "ROTA"}
    return say(io, "".join(" ".join(f"{c:>{w}}" if h in right else f"{c:<{w}}" for c, w, h in zip(r, width, names, strict=True)).rstrip() + "\n" for r in shown))  # fmt: skip


FIXED = {
    "lsmod": "Module                  Size  Used by\ntls                   135168  0\nintel_rapl_msr         20480  0\nintel_rapl_common      32768  1 intel_rapl_msr\nghash_clmulni_intel    16384  0\nsha512_ssse3           49152  0\naesni_intel           393216  0\ncrypto_simd            16384  1 aesni_intel\ncryptd                 28672  2 crypto_simd,ghash_clmulni_intel\nqxl                    73728  0\ndrm_ttm_helper         16384  1 qxl\nttm                    94208  2 qxl,drm_ttm_helper\ndrm                   614400  5 qxl,drm_ttm_helper,ttm\nvirtio_balloon         24576  0\nvirtio_console         40960  1\nbutton                 24576  0\next4                  983040  1\ncrc16                  16384  1 ext4\nmbcache                16384  1 ext4\njbd2                  167936  1 ext4\nsd_mod                 65536  2\nvirtio_net             73728  0\nnet_failover           20480  1 virtio_net\nvirtio_scsi            24576  1\nscsi_mod              286720  4 virtio_scsi,sd_mod,libata,sr_mod\nata_piix               45056  0\nlibata                401408  2 ata_piix,ata_generic\n",
    "lspci": "00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n00:01.1 IDE interface: Intel Corporation 82371SB PIIX3 IDE [Natoma/Triton II]\n00:01.2 USB controller: Intel Corporation 82371SB PIIX3 USB [Natoma/Triton II] (rev 01)\n00:01.3 Bridge: Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 03)\n00:02.0 VGA compatible controller: Device 1234:1111 (rev 02)\n00:03.0 Unclassified device [00ff]: Red Hat, Inc. Virtio memory balloon\n00:05.0 PCI bridge: Red Hat, Inc. QEMU PCI-PCI bridge\n00:12.0 Ethernet controller: Red Hat, Inc. Virtio network device\n01:01.0 SCSI storage controller: Red Hat, Inc. Virtio SCSI\n",
    "lsusb": "Bus 001 Device 002: ID 0627:0001 Adomax Technology Co., Ltd QEMU USB Tablet\nBus 001 Device 001: ID 1d6b:0001 Linux Foundation 1.1 root hub\n",
    "locale": 'LANG=en_US.UTF-8\nLANGUAGE=\nLC_CTYPE="en_US.UTF-8"\nLC_NUMERIC="en_US.UTF-8"\nLC_TIME="en_US.UTF-8"\nLC_COLLATE="en_US.UTF-8"\nLC_MONETARY="en_US.UTF-8"\nLC_MESSAGES="en_US.UTF-8"\nLC_PAPER="en_US.UTF-8"\nLC_NAME="en_US.UTF-8"\nLC_ADDRESS="en_US.UTF-8"\nLC_TELEPHONE="en_US.UTF-8"\nLC_MEASUREMENT="en_US.UTF-8"\nLC_IDENTIFICATION="en_US.UTF-8"\nLC_ALL=\n',
    "lslocks": "COMMAND           PID  TYPE SIZE MODE  M START END PATH\ncron              512 FLOCK   4B WRITE 0     0   0 /run/crond.pid\n",
    "ipcs": "\n------ Message Queues --------\nkey        msqid      owner      perms      used-bytes   messages    \n\n------ Shared Memory Segments --------\nkey        shmid      owner      perms      bytes      nattch     status      \n\n------ Semaphore Arrays --------\nkey        semid      owner      perms      nsems     \n\n",
    "lsmem": "RANGE                                  SIZE  STATE REMOVABLE BLOCK\n0x0000000000000000-0x00000000f7ffffff  3.9G online       yes  0-30\n\nMemory block size:       128M\nTotal online memory:     3.9G\nTotal offline memory:      0B\n",
}  # fmt: skip


@cmd(*FIXED)
def fixed(sh, argv, io):
    known = {"lsmod": "", "lspci": "vnktmqQbDxPp:s:d:i:MA:O:G:H:F:g", "lsusb": "vts:d:D:Vh", "locale": "amckv", "lslocks": "bhinpruo:JV", "ipcs": "i:mqsatpclubhV", "lsmem": "abhJno:PrS:s:V"}  # fmt: skip
    if len(argv) == 1:
        return say(io, FIXED[argv[0]])
    if argv[0] == "locale" and argv[1:] == ["-a"]:
        return say(io, "C\nC.utf8\nen_US.utf8\nPOSIX\n")
    wrong = bad_option(argv[0], argv, known[argv[0]], ("help", "version", "tree", "json", "output=", "all", "verbose", "category-name", "keyword-name", "charmaps", "all-locales", "split=", "sysroot=", "summary=", "bytes", "noheadings", "pairs", "raw", "human", "pid=", "noinaccessible", "notruncate", "output-all", "queues", "shmems", "semaphores", "id=", "time", "creator", "limits"))  # fmt: skip
    if argv[0] == "lsmod":
        return fail(io, "Usage: lsmod")
    return fail(io, wrong) if wrong else DELEGATE


@cmd("dmesg")
def dmesg(sh, argv, io):
    if sh.user != "root":
        return fail(io, "dmesg: read kernel buffer failed: Operation not permitted")
    if any(not re.fullmatch(r"-[THwxkeLP]+", a) for a in argv[1:]):
        wrong = bad_option("dmesg", argv, "CcDdEeFfHhJKkLlnPprSstTuVWwx", ("clear", "ctime", "follow", "human", "level=", "facility=", "help", "version", "kernel", "color=", "time-format="))  # fmt: skip
        return fail(io, wrong) if wrong else DELEGATE
    p = sh.persona
    boot = datetime.fromtimestamp(p.boot_time, UTC)
    rows = [(0.0, f"Linux version {KERNEL} (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14+deb12u1) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) {KERNEL_BUILD}"), (0.0, f"Command line: BOOT_IMAGE=/boot/vmlinuz-{KERNEL} root=UUID={disk_id(sh)} ro quiet"), (0.0, "BIOS-provided physical RAM map:"), (0.0, "BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable"), (0.0, "DMI: QEMU Standard PC (i440FX + PIIX, 1996), BIOS rel-1.16.2-0-gea1b7a073390-prebuilt.qemu.org 04/01/2014"), (0.0, "Hypervisor detected: KVM"), (0.0, "kvm-clock: Using msrs 4b564d01 and 4b564d00"), (0.0, "tsc: Detected 2095.076 MHz processor"), (0.064, f"Memory: {MEM_KB - 40120}K/{MEM_KB + 176000}K available (14342K kernel code, 2332K rwdata, 9056K rodata, 2796K init, 17404K bss)"), (0.188, f"smpboot: CPU0: {CPU_MODEL} (family: 0x6, model: 0x55, stepping: 0x7)"), (0.231, f"smp: Brought up 1 node, {CPU_COUNT} CPUs"), (0.412, "PCI: Using configuration type 1 for base access"), (0.771, "NET: Registered PF_INET6 protocol family"), (1.204, "virtio_net virtio2 ens18: renamed from eth0"), (1.318, "scsi host2: Virtio SCSI HBA"), (1.402, "sd 2:0:0:0: [sda] 83886080 512-byte logical blocks: (42.9 GB/40.0 GiB)"), (1.411, " sda: sda1"), (1.412, "sd 2:0:0:0: [sda] Attached SCSI disk"), (1.877, f"EXT4-fs (sda1): mounted filesystem {disk_id(sh)} ro with ordered data mode. Quota mode: none."), (2.316, "systemd[1]: Detected virtualization kvm."), (2.317, "systemd[1]: Detected architecture x86-64."), (2.401, f"systemd[1]: Hostname set to <{p.hostname}>."), (3.112, "EXT4-fs (sda1): re-mounted. Quota mode: none."), (3.904, "input: Power Button as /devices/LNXSYSTM:00/LNXPWRBN:00/input/input4"), (5.733, "IPv6: ADDRCONF(NETDEV_CHANGE): ens18: link becomes ready")]  # fmt: skip
    dated = any("T" in a or "e" in a or "H" in a for a in argv[1:])
    return say(io, "".join(f"[{boot + timedelta(seconds=t):%a %b %e %H:%M:%S %Y}] {x}\n" if dated else f"[{t:12.6f}] {x}\n" for t, x in ((t and t + stable_int(x, 0, 999) / 1e6, x) for t, x in rows)))  # fmt: skip


@cmd("fdisk", "blkid", "findmnt", "swapon", "vmstat", "getconf", "hostid", "lsns", "lastb", "pmap")
def small(sh, argv, io):
    name, words = argv[0], argv[1:]
    if name == "swapon":
        return 0 if words in ([], ["-s"], ["--show"]) else DELEGATE
    if name == "hostid":
        return say(io, f"{stable_int(sh.persona.hostname + 'id', 16**6, 16**7 - 1):08x}\n")
    if name == "lastb":
        return say(io, f"\nbtmp begins {datetime.fromtimestamp(sh.persona.boot_time, UTC):%a %b %e %H:%M:%S %Y}\n") if sh.user == "root" else fail(io, "lastb: cannot open /var/log/btmp: Permission denied")  # fmt: skip
    if name == "getconf":
        table = {"LONG_BIT": "64", "PAGE_SIZE": "4096", "PAGESIZE": "4096", "_NPROCESSORS_ONLN": str(CPU_COUNT), "_NPROCESSORS_CONF": str(CPU_COUNT), "ARG_MAX": "2097152", "GNU_LIBC_VERSION": "glibc 2.36", "OPEN_MAX": "1024", "CLK_TCK": "100", "HOST_NAME_MAX": "64"}  # fmt: skip
        if words == ["-a"]:
            return DELEGATE
        if len(words) != 1:
            return fail(io, "Usage: getconf [-v specification] variable_name [pathname]\n       getconf -a [pathname]", 2)  # fmt: skip
        return say(io, table[words[0]] + "\n") if words[0] in table else fail(io, f"getconf: Unrecognized variable `{words[0]}'", 2)  # fmt: skip
    if name == "vmstat":
        if any(not is_number(w) for w in words) or len(words) > 2:
            wrong = bad_option("vmstat", argv, "afmnsdDp:S:twVhy", ("active", "forks", "slabs", "stats", "disk", "help", "version", "wide", "timestamp", "one-header"))  # fmt: skip
            return fail(io, wrong) if wrong else DELEGATE
        io.out.write("procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n")  # fmt: skip
        m = sh.persona.memory()
        for n in range(min(int(words[1]) if len(words) > 1 else 1, 10)):
            if n:
                sh.sleep(min(int(words[0]), 5))
            io.out.write(f" {'10'[n % 2]}  0      0 {m.get('free', 1523344):>6} {m.get('buffers', 84312):>6} {m.get('cached', 1398120):>6}    0    0     {3 if not n else 0}    {11 if not n else 4 * (n % 3):>2}   {41 + n * 3}   {77 + n * 5}  0  0 {100 if n else 99}  0  0\n")  # fmt: skip
        return 0
    if name in ("fdisk", "lsns") and sh.user != "root":
        return fail(io, "fdisk: cannot open /dev/sda: Permission denied") if name == "fdisk" else DELEGATE  # fmt: skip
    if name == "fdisk":
        if words not in (["-l"], ["-l", "/dev/sda"]):
            return fail(io, f"fdisk: cannot open {words[-1]}: No such file or directory") if words and words[0] == "-l" else fail(io, "fdisk: bad usage\nTry 'fdisk --help' for more information.") if not words else DELEGATE  # fmt: skip
        return say(io, f"Disk /dev/sda: 40 GiB, 42949672960 bytes, 83886080 sectors\nDisk model: QEMU HARDDISK   \nUnits: sectors of 1 * 512 = 512 bytes\nSector size (logical/physical): 512 bytes / 512 bytes\nI/O size (minimum/optimal): 512 bytes / 512 bytes\nDisklabel type: dos\nDisk identifier: 0x{stable_int(sh.persona.hostname + 'label', 16**7, 16**8 - 1):x}\n\nDevice     Boot Start      End  Sectors Size Id Type\n/dev/sda1  *     2048 83884031 83881984  40G 83 Linux\n")  # fmt: skip
    if name == "blkid":
        if words and words != ["/dev/sda1"]:
            return 2 if words[0].startswith("/dev/") else DELEGATE
        return say(io, f'/dev/sda1: UUID="{disk_id(sh)}" BLOCK_SIZE="4096" TYPE="ext4" PARTUUID="{stable_int(sh.persona.hostname + "label", 16**7, 16**8 - 1):x}-01"\n')  # fmt: skip
    if name == "findmnt" and words in ([], ["-l"], ["/"]):
        rows = [line.split() for line in sh.read("/proc/mounts").splitlines()]
        rows = [r for r in rows if words != ["/"] or r[1] == "/"]
        rows.sort(key=lambda r: r[1] != "/")
        tops = [("" if r[1] == "/" or "-l" in words else "└─" if r is rows[-1] else "├─") + r[1] for r in rows]  # fmt: skip
        a, b = max(map(len, tops)), max(len(r[0]) for r in rows)
        return say(io, f"{'TARGET':<{a}} {'SOURCE':<{b}} FSTYPE   OPTIONS\n" + "".join(f"{t:<{a}} {r[0]:<{b}} {r[2]:<8} {r[3]}\n" for t, r in zip(tops, rows, strict=True)))  # fmt: skip
    if name == "pmap" and words and not is_number(words[-1]):
        return fail(io, "\nUsage:\n pmap [options] PID [PID ...]\n\nFor more details see pmap(1).")
    return DELEGATE


@cmd("sysctl")
def sysctl(sh, argv, io):
    p, words = sh.persona, [a for a in argv[1:] if a not in ("-w", "-n", "-q", "-e", "-r")]
    table = p.sysctls()
    for key in table:
        path = "/proc/sys/" + key.replace(".", "/")
        if sh.vfs.exists(path):
            table[key] = sh.vfs.get(path).content.strip()
    if words in (["-a"], ["-A"], ["--all"]):
        return say(io, "".join(f"{k} = {v}\n" for k, v in sorted(table.items())))
    if words and words[0] in ("-p", "--load", "--system"):
        return 0
    if not words:
        return fail(io, "\nUsage:\n sysctl [options] [variable[=value] ...]\n\nFor more details see sysctl(8).")  # fmt: skip
    status = 0
    for word in words[:20]:
        key, eq, value = word.replace(" = ", "=").partition("=")
        key = key.strip().replace("/", ".")
        if key.startswith("-"):
            return fail(io, bad_option("sysctl", argv, "abdefhnNpqrwAX", ("all", "help", "version", "system", "load", "write", "values", "names", "pattern")) or "sysctl: invalid argument")  # fmt: skip
        if key not in table:
            status = fail(io, f"sysctl: cannot stat /proc/sys/{key.replace('.', '/')}: No such file or directory", 1 if not eq else 255)  # fmt: skip
        elif eq and sh.user != "root":
            status = fail(io, f"sysctl: permission denied on key '{key}'", 255)
        else:
            if eq:
                table[key] = value.strip()[:200]
                keep(sh, "/proc/sys/" + key.replace(".", "/"), table[key] + "\n")
            io.out.write(table[key] + "\n" if "-n" in argv else f"{key} = {table[key]}\n")
    return status


@cmd("modprobe", "insmod", "rmmod", "modinfo", "depmod")
def modules(sh, argv, io):
    name, words = argv[0], [a for a in argv[1:] if not a.startswith("-")]
    if sh.user != "root" and name != "modinfo":
        return fail(io, f"{name}: ERROR: ../libkmod/libkmod-module.c:838 kmod_module_insert_module() could not find module by name\n{name}: ERROR: could not insert: Operation not permitted")  # fmt: skip
    if name == "depmod" or not words:
        return 0 if name == "depmod" else fail(io, f"{name}: ERROR: missing module name" if name != "modprobe" else "modprobe: ERROR: missing parameters. See -h.")  # fmt: skip
    word = words[0]
    if name == "insmod":
        return fail(io, f"insmod: ERROR: could not load module {word}: No such file or directory" if not sh.vfs.exists(sh.path(word)) else f"insmod: ERROR: could not insert module {word}: Invalid module format")  # fmt: skip
    loaded = re.search(rf"(?m)^{re.escape(word)}\s", FIXED["lsmod"]) is not None
    if name == "rmmod":
        return fail(io, f"rmmod: ERROR: Module {word} is in use" if loaded else f"rmmod: ERROR: Module {word} is not currently loaded")  # fmt: skip
    if name == "modprobe" and (loaded or word in ("tun", "tap", "br_netfilter", "overlay", "bridge", "ip_tables", "nf_conntrack", "msr", "loop", "vfat", "nbd", "wireguard", "dummy", "tcp_bbr", "fuse", "bonding", "8021q")):  # fmt: skip
        return 0
    if name == "modinfo" and loaded:
        return DELEGATE
    return fail(io, f"modprobe: FATAL: Module {word} not found in directory /lib/modules/{KERNEL}" if name == "modprobe" else f"modinfo: ERROR: Module {word} not found.")  # fmt: skip


# --- network


@cmd("iptables", "ip6tables", "iptables-save", "nft", "route", "ethtool", "lsof", "tcpdump", "traceroute")  # fmt: skip
def network(sh, argv, io):
    name, words, table = argv[0], argv[1:], "/run/xtables.lock"
    rules = lines_of(sh.vfs.get(table).content) if sh.vfs.exists(table) else []
    if name in ("iptables", "ip6tables", "iptables-save", "nft", "tcpdump") and sh.user != "root":
        return fail(io, {"nft": "Operation not permitted (you must be root)", "tcpdump": "tcpdump: ens18: You don't have permission to capture on that device\n(socket: Operation not permitted)"}.get(name, f"{name} v1.8.9 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)"), 4 if "tables" in name else 1)  # fmt: skip
    if name == "iptables-save":
        return say(io, "".join(f"{r}\n" for r in rules) and "# Generated by iptables-save v1.8.9 (nf_tables)\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n" + "".join(f"{r}\n" for r in rules) + "COMMIT\n")  # fmt: skip
    if name in ("iptables", "ip6tables"):
        flat = [w for w in words if w not in ("-n", "-v", "-w", "--line-numbers", "-t", "filter", "nat", "mangle", "raw")]  # fmt: skip
        joined = " ".join(flat)
        if re.fullmatch(r"(?:-[LSnv]+|--list|--list-rules)(?: (?:INPUT|OUTPUT|FORWARD))?", joined) and not rules:  # fmt: skip
            chains = ("PREROUTING", "INPUT", "OUTPUT", "POSTROUTING") if "nat" in words else ("INPUT", "FORWARD", "OUTPUT")  # fmt: skip
            chains = [flat[1]] if len(flat) > 1 else chains
            if "-S" in flat:
                return say(io, "".join(f"-P {c} ACCEPT\n" for c in chains))
            return say(io, "\n".join(f"Chain {c} (policy ACCEPT)\ntarget     prot opt source               destination         \n" for c in chains))  # fmt: skip
        if re.fullmatch(r"-[FXZ](?: \w+)?|-P (?:INPUT|OUTPUT|FORWARD) (?:ACCEPT|DROP)", joined):
            if joined.startswith("-F"):
                keep(sh, table, "")
            return 0
        if re.fullmatch(r"-[AI] (?:INPUT|OUTPUT|FORWARD)(?: [\w./:,!=-]+)* -j [A-Z]+(?: [\w./:=-]+)*", joined):  # fmt: skip
            rules.append(joined.replace("-I ", "-A ")[:300])
            keep(sh, table, "".join(f"{x}\n" for x in rules[-50:]))
            return 0
        if re.fullmatch(r"(?:-[ADI] \w+(?: \d+)?|-[NXFZ](?: \w+)?)(?: !? ?-{1,2}[\w-]+(?: [\w./:,=!\"'-]+)*)*", joined) and re.search(r"-[ADI] (?:INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)\b", joined):  # fmt: skip
            keep(sh, table, "".join(f"{x}\n" for x in [*rules, joined.replace("-I ", "-A ")[:300]][-50:]))  # fmt: skip
            return 0
        return fail(io, f"{name} v1.8.9 (nf_tables): no command specified\nTry `{name} -h' or '{name} --help' for more information.", 2) if not flat else DELEGATE  # fmt: skip
    if name == "nft":
        return 0 if words in (["list", "ruleset"], ["list", "tables"], ["flush", "ruleset"]) else DELEGATE  # fmt: skip
    gateway, net = sh.persona.gateway, sh.persona.private_ip.rpartition(".")[0] + ".0"
    if name == "route" and all(re.fullmatch(r"-[nev]+", w) for w in words):
        plain = any("n" in w for w in words)
        return say(io, f"Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n{'0.0.0.0' if plain else 'default':<15} {gateway:<15} 0.0.0.0         UG    0      0        0 ens18\n{net:<15} 0.0.0.0         255.255.255.0   U     0      0        0 ens18\n")  # fmt: skip  # noqa: S104
    if name == "ethtool":
        if len(words) == 1 and words[0] in ("ens18", "lo"):
            return say(io, f"Settings for {words[0]}:\n\tSupported ports: [  ]\n\tSupported link modes:   Not reported\n\tSpeed: Unknown!\n\tDuplex: Unknown! (255)\n\tAuto-negotiation: off\n\tPort: Other\n\tPHYAD: 0\n\tTransceiver: internal\n\tLink detected: yes\n")  # fmt: skip
        return fail(io, "netlink error: No such device" if words and not words[0].startswith("-") else "ethtool: bad command line argument(s)\nFor more information run ethtool -h", 1)  # fmt: skip
    if name == "lsof" and words and all(w == "-i" or re.fullmatch(r"-[nP]+i?|-i[46]?(?:tcp|TCP)?(?::\d{1,5})?|:\d{1,5}|-sTCP:LISTEN", w) for w in words) and "i" in "".join(words):  # fmt: skip
        ports = [int(m[1]) for w in words if (m := re.search(r":(\d+)$", w))]
        plain = "P" in "".join(words)
        rows = [("sshd", 571, "root", 3, 22, "ssh", "*", "ssh"), ("nginx", 604, "root", 6, 80, "http", "*", "nginx"), ("nginx", 605, "www-data", 6, 80, "http", "*", "nginx"), ("nginx", 604, "root", 7, 443, "https", "*", "nginx"), ("nginx", 605, "www-data", 7, 443, "https", "*", "nginx"), ("mariadbd", 688, "mysql", 20, 3306, "mysql", "localhost", "mariadb")]  # fmt: skip
        rows = [r for r in rows if (not ports or r[4] in ports) and not stopped(sh, r[7]) and sh.user == "root"]  # fmt: skip
        if not rows:
            return 1
        return say(io, "COMMAND  PID     USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n" + "".join(f"{c:<8} {p:>3} {u:>8} {f:>4}u  IPv4  {14000 + p + f:>5}      0t0  TCP {h if h == '*' or 'n' not in ''.join(words) else '127.0.0.1'}:{n if plain else s_} (LISTEN)\n" for c, p, u, f, n, s_, h, _x in rows))  # fmt: skip
    if name == "tcpdump" and "-r" not in words and "-D" not in words:
        device = words[words.index("-i") + 1] if "-i" in words[:-1] else "ens18"
        if device not in ("any", "ens18", "lo"):
            return fail(
                io, f"tcpdump: {device}: No such device exists\n(SIOCGIFHWADDR: No such device)"
            )
        kind = "LINUX_SLL2 (Linux cooked v2)" if device == "any" else "EN10MB (Ethernet)"
        io.err.write(f"tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on {device}, link-type {kind}, snapshot length 262144 bytes\n")  # fmt: skip
        sh.sleep(20)
        return fail(io, "\n0 packets captured\n0 packets received by filter\n0 packets dropped by kernel", 0)  # fmt: skip
    if name == "traceroute" and words:
        host = words[-1]
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            return fail(io, f"{host}: Temporary failure in name resolution\nCannot handle \"host\" cmdline arg `{host}' on position {len(words)} (argc {len(words)})", 2)  # fmt: skip
        io.out.write(f"traceroute to {host} ({host}), 30 hops max, 60 byte packets\n 1  {gateway} ({gateway})  0.412 ms  0.377 ms  0.351 ms\n")  # fmt: skip
        for n in range(2, 31):
            sh.sleep(0.25)
            io.out.write(f"{n:>2}  * * *\n")
        return 0
    return DELEGATE


# --- users and messages


@cmd("usermod", "groupadd", "groupdel", "gpasswd", "chage", "chfn", "chsh", "vipw", "visudo", "userdel", "deluser", "addgroup")  # fmt: skip
def accounts(sh, argv, io):
    name, words = argv[0], [a for a in argv[1:] if not a.startswith("-")]
    if sh.user != "root" and name not in ("chsh", "chfn"):
        return fail(io, {"visudo": "visudo: /etc/sudoers: Permission denied"}.get(name, f"{name}: Permission denied.\n{name}: cannot lock /etc/passwd; try again later." if name != "deluser" else "/usr/sbin/deluser: Only root may remove a user or group from the system."))  # fmt: skip
    if name == "visudo":
        return say(io, "/etc/sudoers: parsed OK\n") if "-c" in argv else DELEGATE
    people = {line.split(":")[0] for line in sh.read("/etc/passwd").splitlines()}
    groups = {line.split(":")[0] for line in sh.read("/etc/group").splitlines()}
    target = words[-1] if words else ""
    if not target:
        return fail(io, f"Usage: {name} [options] {'GROUP' if 'group' in name else 'LOGIN'}\n", 2)
    if name in ("groupadd", "addgroup", "groupdel"):
        if (target in groups) is (name != "groupdel"):
            return fail(io, f"{name}: group '{target}' {'already exists' if name != 'groupdel' else 'does not exist'}", 9 if name != "groupdel" else 6)  # fmt: skip
        if name == "groupdel":
            return 0
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", target):
            return fail(io, f"groupadd: '{target}' is not a valid group name", 3)
        sh.vfs.write("/etc/group", f"{target}:x:{1001 + len(groups) % 50}:\n", "root", append=True)
        return 0
    if name == "usermod" and {"-G", "-aG", "-g"} & set(argv):
        for g in words[0].split(",") if len(words) > 1 else []:
            if g not in groups:
                return fail(io, f"usermod: group '{g}' does not exist", 6)
        if words[:-1]:
            join_group(sh, target, words[0].split(","))
    if name == "gpasswd":
        person = words[0] if len(words) > 1 else ""
        if person and person not in people:
            return fail(io, f"gpasswd: user '{person}' does not exist", 3)
        if target not in groups:
            return fail(io, f"gpasswd: group '{target}' does not exist in /etc/group")
        verb = "Adding" if "-a" in argv else "Removing"
        if person:
            join_group(sh, person, [target], leave="-a" not in argv)
        return say(io, f"{verb} user {person} {'to' if '-a' in argv else 'from'} group {target}\n") if person else DELEGATE  # fmt: skip
    if target not in people:
        return fail(io, f"{name}: user '{target}' does not exist", 6)
    return 0 if name in ("usermod", "chsh", "chfn") else DELEGATE


@cmd("logger", "wall", "renice", "screen", "man", "mktemp", "umount", "chroot", "nsenter", "tsort", "mkfifo", "update-alternatives", "run-parts", "ldconfig", "taskset", "watch", "script")  # fmt: skip
def odds(sh, argv, io):
    name, words = argv[0], argv[1:]
    plain = [w for w in words if not w.startswith("-")]
    if name == "logger":
        text = " ".join(plain) or (io.stdin or "")
        if "-s" in words:
            tag = f"{sh.persona.now():%b %e %H:%M:%S} {sh.user}"
            io.err.write("".join(f"<13>{tag}: {x}\n" for x in lines_of(text)[:200]))
        return 0
    if name == "wall":
        text = " ".join(plain) or (io.stdin or "")
        if io.tty_in:
            io.out.write(f"\nBroadcast message from {sh.user}@{sh.persona.hostname} (pts/0) ({sh.persona.now():%a %b %e %H:%M:%S %Y}):\n\n{text[:2000]}\n\n")  # fmt: skip
        return 0
    if name == "man":
        if not plain:
            return fail(io, "What manual page do you want?\nFor example, try 'man man'.")
        for page in [w for w in plain if not re.fullmatch(r"[1-9]", w)][:5]:
            fail(io, f"No manual entry for {page}")
        return 16
    if name == "mktemp":
        if any(w not in ("-d", "-u", "-q") for w in words if w.startswith("-")) or len(plain) > 1:
            return DELEGATE
        shape = plain[0] if plain else "/tmp/tmp.XXXXXXXXXX"  # noqa: S108 - on the invented machine
        if not re.search(r"X{3,}", shape):
            return fail(io, f"mktemp: too few X's in template ‘{shape}’")
        tail = f"{stable_int(str(sh.persona.now()) + shape + str(len(sh.vfs.overlay)), 10**12, 10**13)}"
        letters = "".join("QwErTyUiOp"[int(c)] for c in tail)
        path = re.sub(r"X{3,}", lambda m: (letters * 3)[: len(m[0])], shape)
        if "-u" not in words:
            sh.vfs.mkdir(sh.path(path), sh.user) if "-d" in words else sh.vfs.write(sh.path(path), "", sh.user)  # fmt: skip
        return say(io, path + "\n")
    if name == "screen" and any(re.fullmatch(r"-d?m\w*|-dmS", w) for w in words):
        at = next((i for i, w in enumerate(words) if i and not w.startswith("-") and words[i - 1] not in ("-S", "-dmS", "-L", "-c", "-t", "-s")), len(words))  # fmt: skip
        if at < len(words):
            quiet = type("Quiet", (), {"write": staticmethod(lambda text: None)})
            COMMANDS["bash"](sh, ["bash", "-c", shlex.join(words[at:])], IO(None, quiet, quiet))
        return 0
    if name == "screen":
        return say(io, f"No Sockets found in /run/screen/S-{sh.user}.\n\n", 1) if words in (["-ls"], ["-list"]) else fail(io, "Must be connected to a terminal.") if not io.tty_in else DELEGATE  # fmt: skip
    if name == "umount":
        rows = {line.split()[1] for line in sh.read("/proc/mounts").splitlines()}
        if not plain:
            return fail(io, "umount: bad usage\nTry 'umount --help' for more information.")
        if sh.user != "root":
            return fail(io, f"umount: {plain[-1]}: must be superuser to unmount.", 32)
        where = plain[-1]
        return fail(io, f"umount: {where}: target is busy." if where in rows else f"umount: {where}: {'not mounted' if sh.vfs.exists(sh.path(where)) else 'no mount point specified'}.", 32)  # fmt: skip
    if name == "chroot":
        place = plain[0] if plain else ""
        if not place:
            return fail(io, "chroot: missing operand\nTry 'chroot --help' for more information.", 125)  # fmt: skip
        if sh.user != "root":
            return fail(io, f"chroot: cannot change root directory to '{place}': Operation not permitted", 125)  # fmt: skip
        there = sh.vfs.exists(sh.path(place))
        return fail(io, f"chroot: failed to run command ‘{plain[1] if len(plain) > 1 else '/bin/bash'}’: No such file or directory" if there else f"chroot: cannot change root directory to '{place}': No such file or directory", 127 if there else 125)  # fmt: skip
    if name == "renice" and plain:
        return say(io, f"{plain[-1]} (process ID) old priority 0, new priority {plain[0] if plain[0].lstrip('-').isdigit() else 10}\n") if is_number(plain[-1]) else fail(io, f"renice: invalid priority '{plain[0]}'\nTry 'renice --help' for more information.")  # fmt: skip
    if name in ("ldconfig", "run-parts") and sh.user == "root" and all(w.startswith("/") for w in plain):  # fmt: skip
        return 0
    if name == "update-alternatives" and words[:1] == ["--list"] and len(words) == 2:
        table = {"editor": "/bin/nano\n/usr/bin/vim.tiny\n", "vi": "/usr/bin/vim.tiny\n", "awk": "/usr/bin/mawk\n", "pager": "/bin/less\n/bin/more\n"}  # fmt: skip
        return say(io, table[words[1]]) if words[1] in table else fail(io, f"update-alternatives: error: no alternatives for {words[1]}", 2)  # fmt: skip
    return DELEGATE


# --- small tools on text


def number(text: str) -> int | None:
    return int(text) if re.fullmatch(r"-?\d{1,18}", text) else None


@cmd("nl", "xxd", "hexdump", "od", "fold", "paste", "factor", "expr", "bc", "diff", "cmp", "comm", "join", "shuf", "expand", "strings")  # fmt: skip
def tools(sh, argv, io):
    name, words = argv[0], argv[1:]
    files = [w for w in words if not w.startswith("-") or w == "-"]
    flags = [w for w in words if w.startswith("-") and w != "-"]
    if name == "expr":
        return expr(io, words)
    if name == "factor":
        return factor(io, files or (io.stdin or "").split())
    if name == "bc":
        return bc(io, flags)
    if name in ("diff", "cmp", "comm", "join"):
        return compare(sh, name, flags, files, io)
    if name == "shuf":
        return DELEGATE
    allowed = {"nl": r"-(?:b?a|ba)", "xxd": r"$^", "hexdump": r"-C", "od": r"-c|-An|-v|-t[xduoc]?[1248]?z?|-A|-[NjA]\d+|-[NjA]|-[xbd]", "fold": r"-(?:w ?)?\d{1,4}|-s|-w", "paste": r"-s|-s?d.*", "expand": r"$^", "strings": r"-a"}[name]  # fmt: skip
    if any(not re.fullmatch(allowed, f) for f in flags):
        return DELEGATE
    if name == "od" and any(f not in ("-c",) for f in flags):
        return od(sh, words, io)
    if name == "paste":
        return paste(sh, words, io)
    if name == "fold":
        width = next((int(m[0]) for w in words if (m := re.search(r"\d+", w)) and (w in flags or is_number(w))), 80)  # fmt: skip
        files = [f for f in files if not is_number(f)]
    status, texts = 0, []
    for _label, text in inputs(sh, files, io, name):
        status = status if text is not None else 1
        if text is not None:
            if len(text) > MAX_FILE:
                return DELEGATE
            sh.meter.charge(len(text) * 4)
            texts.append(text)
    whole = "".join(texts)
    if name == "nl":
        n, out = 0, []
        for line in lines_of(whole):
            n += bool(line) or bool(flags)
            out.append(f"{n:6d}\t{line}\n" if line or flags else "       \n")
        return say(io, "".join(out), status)
    if name == "fold":
        width = max(1, width)
        return say(io, "".join("\n".join(line[i : i + width] for i in range(0, max(1, len(line)), width)) + "\n" for line in lines_of(whole)), status)  # fmt: skip
    if name == "expand":
        return say(io, whole.expandtabs(8), status)
    if name == "strings":
        return say(io, "".join(m + "\n" for m in re.findall(r"[ -~\t]{4,}", whole)), status) if whole or not files else DELEGATE  # fmt: skip
    data, out = to_bytes(whole)[:60_000], []
    step = 16
    for at in range(0, len(data), step):
        row = data[at : at + step]
        seen = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        if name == "xxd":
            pairs = " ".join(row[i : i + 2].hex() for i in range(0, len(row), 2))
            out.append(f"{at:08x}: {pairs:<39}  {seen}\n")
        elif name == "hexdump" and flags:
            left, right = row[:8].hex(" "), row[8:].hex(" ")
            out.append(f"{at:08x}  {left:<23}  {right:<23}  |{seen}|\n")
        elif name == "hexdump":
            pairs = [row[i : i + 2].ljust(2, b"\0") for i in range(0, len(row), 2)]
            out.append(f"{at:07x} {' '.join(f'{p[1]:02x}{p[0]:02x}' for p in pairs)}\n")
        elif flags:
            special = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}  # fmt: skip
            cells = [special.get(b) or (chr(b) if 32 <= b < 127 else format(b, "03o")) for b in row]
            out.append(f"{at:07o}{''.join(format(c, '>4') for c in cells)}\n")
        else:
            pairs = [row[i : i + 2].ljust(2, b"\0") for i in range(0, len(row), 2)]
            out.append(f"{at:07o}{''.join(f' {p[0] | p[1] << 8:06o}' for p in pairs)}\n")
    if name != "xxd" and data:
        out.append(f"{len(data):08x}\n" if name == "hexdump" and flags else f"{len(data):07x}\n" if name == "hexdump" else f"{len(data):07o}\n")  # fmt: skip
    return say(io, "".join(out), status)


SHOWN = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}


def od(sh, words: list[str], io) -> int:
    """`-A n -t x1 -N 4 -j 2`, and the old letters."""
    parsed = opts(["od", *words], "A:t:N:j:vxbdc")
    if parsed is None:
        return DELEGATE
    flags, files = parsed
    characters = "c" in flags or flags.get("t") == "c"
    if characters:
        flags["t"] = "x1"
    kind = next((v for k, v in (("x", "x2"), ("b", "o1"), ("d", "u2")) if k in flags), str(flags.get("t", "o2")))  # fmt: skip
    base, m = str(flags.get("A", "o")), re.fullmatch(r"([xduo])([1248]?)", kind.removesuffix("z"))
    if not m or base not in "ndox" or any(not is_number(str(flags.get(k, "0"))) for k in "Nj"):
        return DELEGATE
    status, data = 0, b""
    most = int(flags["N"]) if "N" in flags else 60_000
    for _label, text in inputs(sh, files, io, "od"):
        status = status if text is not None else 1
        data += to_bytes((text or "")[:60_000])
    skip = int(flags.get("j", 0))
    data = data[skip : skip + min(most, 60_000)]
    sh.meter.charge(len(data) * 8)
    size, letter = int(m[2] or 4), m[1]
    width = {"x": {1: 2, 2: 4, 4: 8, 8: 16}, "o": {1: 3, 2: 6, 4: 11, 8: 22}, "u": {1: 3, 2: 5, 4: 10, 8: 20}, "d": {1: 4, 2: 6, 4: 11, 8: 20}}[letter][size]  # fmt: skip
    mark = lambda n: "" if base == "n" else f"{n:07{base}}" if base != "x" else f"{n:06x}"  # noqa: E731
    out, last, starred = [], None, False
    for at in range(0, len(data), 16):
        row = data[at : at + 16]
        if row == last and len(row) == 16 and "v" not in flags:
            out += [] if starred else ["*\n"]
            starred = True
            continue
        last, starred = row, False
        cells = [int.from_bytes(row[i : i + size].ljust(size, b"\0"), "little", signed=letter == "d") for i in range(0, len(row), size)]  # fmt: skip
        fill = "0" if letter in "xo" else ""
        if characters:
            out.append(mark(skip + at) + "".join(f"{SHOWN.get(b) or (chr(b) if 32 <= b < 127 else format(b, '03o')):>4}" for b in row) + "\n")  # fmt: skip
            continue
        out.append(mark(skip + at) + "".join(" " + f"{c:{fill}{width}{letter if letter in 'xo' else 'd'}}" for c in cells) + (" " * ((16 - len(row)) // size * (width + 1)) + f"  >{''.join(chr(b) if 32 <= b < 127 else '.' for b in row)}<" if kind[-1] == "z" else "") + "\n")  # fmt: skip
    if base != "n":
        out.append(mark(skip + len(data)) + "\n")
    return say(io, "".join(out), status)


def paste(sh, words: list[str], io) -> int:
    if "" in words:  # `-d ''`: nothing between the columns
        words = ["\\0" if w == "" else w for w in words]
    parsed = opts(["paste", *words], "sd:")
    if parsed is None:
        return DELEGATE
    flags, files = parsed
    marks = re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "0": ""}.get(m[1], m[1]), flags["d"]) if "d" in flags else "\t"  # fmt: skip
    if len(flags.get("d", "x")) < 1:
        return DELEGATE
    columns = [lines_of(t or "") for _n, t in inputs(sh, files, io, "paste")]
    if len(files) > 1 and files.count("-") > 1:  # each `-` takes a line in turn
        rows = columns[files.index("-")]
        turn = iter(range(files.count("-")))
        columns = [rows[next(turn) :: files.count("-")] if f == "-" else c for f, c in zip(files, columns, strict=True)]  # fmt: skip
    if "s" not in flags:
        columns = [[c[i] if i < len(c) else "" for c in columns] for i in range(max(map(len, columns), default=0))]  # fmt: skip
    for row in columns:
        sh.meter.charge(sum(map(len, row)) + len(row))
        io.out.write("".join(cell + (marks[i % len(marks)] if marks and i < len(row) - 1 else "") for i, cell in enumerate(row)) + "\n")  # fmt: skip
    return 0


def expr(io, words: list[str]) -> int:
    if not words:
        return fail(io, "expr: missing operand\nTry 'expr --help' for more information.", 2)
    if len(words) == 2 and words[0] == "length":
        return say(io, f"{len(words[1])}\n")
    if len(words) != 3:
        return DELEGATE if len(words) > 3 else say(io, words[0] + "\n") if len(words) == 1 else fail(io, "expr: syntax error: unexpected argument ‘" + words[1] + "’", 2)  # fmt: skip
    a, op, b = number(words[0]), words[1], number(words[2])
    if op in ("+", "-", "*", "/", "%"):
        if a is None or b is None:
            return fail(io, "expr: non-integer argument", 2)
        if op in "/%" and not b:
            return fail(io, "expr: division by zero", 2)
        quotient = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1) if b else 0
        value = {"+": a + b, "-": a - b, "*": a * b, "/": quotient, "%": a - quotient * b}[op]
    elif op in ("=", "==", "!=", "<", ">", "<=", ">="):
        x, y = (a, b) if a is not None and b is not None else (words[0], words[2])
        value = int({"=": x == y, "==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op])  # fmt: skip
    else:
        return DELEGATE if op == ":" else fail(io, f"expr: syntax error: unexpected argument ‘{op}’", 2)  # fmt: skip
    return say(io, f"{value}\n", 0 if value else 1)


def factor(io, words: list[str]) -> int:
    status = 0
    for word in words[:50]:
        if not re.fullmatch(r"\d{1,12}", word):
            status = fail(io, f"factor: ‘{word[:200]}’ is not a valid positive integer")
            continue
        n, found, d = int(word), [], 2
        while d * d <= n and d < 1_000_000:
            while n % d == 0:
                found.append(d)
                n //= d
            d += 1 if d == 2 else 2
        io.out.write(f"{int(word)}:{''.join(f' {x}' for x in [*found, *([n] if n > 1 else [])])}\n")
    return status


def bc(io, flags: list[str]) -> int:
    """One operation or a chain of them, on integers. `scale` and functions are left to others."""
    if io.tty_in and io.stdin is None:
        return DELEGATE
    for line in lines_of(io.stdin or "")[:100]:
        line = line.strip()
        if not line or line in ("quit", "halt"):
            continue
        if m := re.fullmatch(
            r"(?:scale\s*=\s*(\d{1,2})\s*;\s*)([\d\s()+*-]{1,150})/\s*(\d{1,15})", line
        ):
            top, places = arithmetic(m[2]), int(m[1])
            if top is None or not int(m[3]):
                return DELEGATE
            whole = abs(top) * 10**places // int(m[3])
            digits = str(whole).rjust(places + 1, "0")
            left = digits[: len(digits) - places].lstrip("0") if places else digits
            io.out.write(("-" if top < 0 else "") + left + ("." + digits[len(digits) - places :] if places else "") + "\n")  # fmt: skip
            continue
        if not re.fullmatch(r"[\d\s()+*/%-]{1,200}", line):
            return DELEGATE if re.search(r"scale|[a-z]\(|\.|\^|=|if|for", line) else fail(io, "(standard_in) 1: syntax error", 0)  # fmt: skip
        value = arithmetic(line)
        if value is None:
            return DELEGATE
        io.out.write(f"{value}\n")
    return 0


def arithmetic(text: str) -> int | None:
    """Integers, + - * / % and parentheses. None for anything else, or anything large."""
    tokens = re.findall(r"\d+|[()+*/%-]", text)
    if len(tokens) > 120 or any(len(t) > 18 for t in tokens):
        return None
    at = 0

    def atom(depth: int) -> int:
        nonlocal at
        if at >= len(tokens) or depth > 20:
            raise ValueError
        token, at = tokens[at], at + 1
        if token == "-":
            return -atom(depth + 1)
        if token == "(":
            value = total(depth + 1)
            if at >= len(tokens) or tokens[at] != ")":
                raise ValueError
            at += 1
            return value
        return int(token)

    def product(depth: int) -> int:
        nonlocal at
        value = atom(depth)
        while at < len(tokens) and tokens[at] in "*/%":
            op, at = tokens[at], at + 1
            other = atom(depth)
            if op == "*":
                value *= other
            else:
                quotient = abs(value) // abs(other) * (1 if (value < 0) == (other < 0) else -1)
                value = quotient if op == "/" else value - quotient * other
            if abs(value) > 10**30:
                raise ValueError
        return value

    def total(depth: int) -> int:
        nonlocal at
        value = product(depth)
        while at < len(tokens) and tokens[at] in "+-":
            op, at = tokens[at], at + 1
            value = value + product(depth) if op == "+" else value - product(depth)
        return value

    try:
        value = total(0)
    except (ValueError, ZeroDivisionError):
        return None
    return value if at == len(tokens) else None


def compare(sh, name: str, flags: list[str], files: list[str], io) -> int:
    if len(files) != 2:
        operand = f" after '{files[0]}'" if files else ""
        return fail(io, f"{name}: missing operand{operand}\n{name}: Try '{name} --help' for more information.", 2)  # fmt: skip
    both = [text for _n, text in inputs(sh, files, io, name)]
    if None in both:
        return 2
    if max(map(len, both)) > 60_000 or any(f not in ("-u", "-q", "-s", "-b", "-w", "-i", "-N", "-r") for f in flags):  # fmt: skip
        return DELEGATE
    sh.meter.charge(sum(map(len, both)) * 20)
    a, b = map(lines_of, both)
    if name == "comm":
        left, right, out = set(a), set(b), []
        for line in sorted(left | right):
            out.append(("\t\t" if line in left and line in right else "\t" if line in right else "") + line + "\n")  # fmt: skip
        return say(io, "".join(out)) if not flags else DELEGATE
    if name == "join" or len(a) * len(b) > 4_000_000:
        return DELEGATE
    if both[0] == both[1]:
        return say(io, f"Files {files[0]} and {files[1]} are identical\n") if "-s" in flags and name == "diff" else 0  # fmt: skip
    if name == "cmp":
        at = next((i for i, (x, y) in enumerate(zip(*both, strict=False)) if x != y), None)
        if at is None:
            return fail(io, f"cmp: EOF on {files[0] if len(both[0]) < len(both[1]) else files[1]}")
        return say(io, f"{files[0]} {files[1]} differ: byte {at + 1}, line {both[0][:at].count(chr(10)) + 1}\n", 1)  # fmt: skip
    if "-q" in flags:
        return say(io, f"Files {files[0]} and {files[1]} differ\n", 1)
    if "-u" in flags:
        stamp = f"{sh.persona.now():%Y-%m-%d %H:%M:%S}.000000000 +0000"
        rows = difflib.unified_diff(a, b, files[0], files[1], stamp, stamp, lineterm="")
        return say(io, "\n".join(rows) + "\n", 1)
    out = []
    for tag, i, j, k, m in difflib.SequenceMatcher(None, a, b, False).get_opcodes():
        if tag == "equal":
            continue

        def span(x, y):
            return str(y) if y - x == 1 else f"{x + 1},{y}"

        letter = {"replace": "c", "delete": "d", "insert": "a"}[tag]
        out.append(f"{span(i, j) if j > i else i}{letter}{span(k, m) if m > k else k}")
        out += [f"< {x}" for x in a[i:j]] + (["---"] if tag == "replace" else []) + [f"> {x}" for x in b[k:m]]  # fmt: skip
    return say(io, "\n".join(out) + "\n", 1)


# --- compilers, repositories, servers

ALLOWED_ZIP = VERSIONS["zip"][1].split("\n")[0] + "\nZip 3.0 (July 5th 2008). Usage:\nzip [-options] [-b path] [-t mmddyyyy] [-n suffixes] [zipfile list] [-xi list]\n"  # fmt: skip
HEADERS = set("assert complex ctype errno fcntl fenv float grp inttypes iso646 limits locale math netdb poll pthread pwd regex sched semaphore setjmp signal stdarg stdatomic stdbool stddef stdint stdio stdlib stdnoreturn string strings syslog termios time uchar unistd utime wchar wctype dirent dlfcn endian getopt iconv ifaddrs libgen paths spawn syscall wait ucontext uchar alloca elf link malloc".split())  # fmt: skip


@cmd("mkfs", "mkfs.ext4", "mkswap", "fsck", "parted")
def disks(sh, argv, io):
    """There is one disk, and it is in use."""
    name, place = argv[0], next((a for a in reversed(argv[1:]) if a.startswith("/")), "")
    if sh.user != "root" or not place:
        return (
            DELEGATE if not place else fail(io, f"{name}: cannot open {place}: Permission denied")
        )
    if place in ("/dev/sda", "/dev/sda1"):
        return fail(io, f"{name}: error: {place} is mounted; will not make swapspace" if name == "mkswap" else f"mke2fs 1.47.0 (5-Feb-2023)\n{place} {'is mounted' if place == '/dev/sda1' else 'is apparently in use by the system'}; will not make a filesystem here!" if name.startswith("mkfs") else f"{name} from util-linux 2.38.1\n{place} is mounted." if name == "fsck" else f"Error: Partition(s) on {place} are being used.")  # fmt: skip
    if sh.vfs.exists(sh.path(place)):
        return DELEGATE
    return fail(io, f"mke2fs 1.47.0 (5-Feb-2023)\nThe file {place} does not exist and no size was specified." if name.startswith("mkfs") else f"{name}: cannot open {place}: No such file or directory" if name == "mkswap" else f"fsck.ext2: No such file or directory while trying to open {place}\nPossibly non-existent device?" if name == "fsck" else f"Error: Could not stat device {place} - No such file or directory.")  # fmt: skip


@cmd("gcc", "g++", "cc", "c++", "make")
def build(sh, argv, io):
    name, words = argv[0], argv[1:]
    if name == "make":
        files = [w for w in words if not w.startswith("-") and "=" not in w]
        place = next((words[i + 1] for i, w in enumerate(words[:-1]) if w == "-C"), "")
        if place:
            files = [f for f in files if f != place]
            if not sh.vfs.exists(sh.path(place)):
                return fail(io, f"make: *** {place}: No such file or directory.  Stop.", 2)
        found = ""
        for f in ("GNUmakefile", "makefile", "Makefile"):
            if sh.vfs.exists(sh.path(f"{place}/{f}" if place else f)):
                found = sh.read(f"{place}/{f}" if place else f)[:MAX_FILE]
                break
        else:
            return fail(io, f"make: *** No rule to make target '{files[0]}'.  Stop." if files else "make: *** No targets specified and no makefile found.  Stop.", 2)  # fmt: skip
        targets = {t for m in re.findall(r"(?m)^([^\s#:=][^:=\n]*):(?!=)", found) for t in m.split()}  # fmt: skip
        for f in files:
            if f not in targets:
                return fail(io, f"make: *** No rule to make target '{f}'.  Stop.", 2)
        return DELEGATE if targets else fail(io, "make: *** No targets.  Stop.", 2)
    sources = [w for i, w in enumerate(words) if not w.startswith("-") and words[i - 1 : i] != ["-o"]]  # fmt: skip
    if words in (["-dumpversion"], ["-dumpmachine"]):
        return say(io, "12\n" if words == ["-dumpversion"] else "x86_64-linux-gnu\n")
    if words == ["-v"]:
        return fail(io, "Using built-in specs.\nCOLLECT_GCC=" + name + "\nCOLLECT_LTO_WRAPPER=/usr/lib/gcc/x86_64-linux-gnu/12/lto-wrapper\nOFFLOAD_TARGET_NAMES=nvptx-none:amdgcn-amdhsa\nOFFLOAD_TARGET_DEFAULT=1\nTarget: x86_64-linux-gnu\nConfigured with: ../src/configure -v --with-pkgversion='Debian 12.2.0-14+deb12u1' --with-bugurl=file:///usr/share/doc/gcc-12/README.Bugs --enable-languages=c,ada,c++,go,d,fortran,objc,obj-c++,m2 --prefix=/usr --with-gcc-major-version-only --program-suffix=-12 --program-prefix=x86_64-linux-gnu- --enable-shared --enable-linker-build-id --build=x86_64-linux-gnu --host=x86_64-linux-gnu --target=x86_64-linux-gnu\nThread model: posix\nSupported LTO compression algorithms: zlib zstd\ngcc version 12.2.0 (Debian 12.2.0-14+deb12u1) ", 0)  # fmt: skip
    if not sources:
        return fail(io, f"{name}: fatal error: no input files\ncompilation terminated.")
    missing = [f for f in sources if f != "-" and not sh.vfs.exists(sh.path(f))]
    if missing:
        return fail(io, "\n".join(f"{name}: error: {f}: No such file or directory" if not f.endswith((".c", ".cc", ".cpp")) else f"cc1: fatal error: {f}: No such file or directory\ncompilation terminated." for f in missing[:5]) + ("" if missing[-1].endswith((".c", ".cc", ".cpp")) else f"\n{name}: fatal error: no input files\ncompilation terminated."))  # fmt: skip
    return compile_(sh, io, name, words, sources)


def compile_(sh, io, name: str, words: list[str], sources: list[str]):
    """Reads enough of a source to refuse what no compiler takes, and makes the file that it would make."""
    if any(re.match(r"-(?:E|S|M|fsyntax-only)", w) for w in words) or "-" in sources:
        return DELEGATE
    for f in sources:
        if not f.endswith((".c", ".cc", ".cpp", ".cxx")):
            continue
        text = sh.read(f)[:MAX_FILE]
        for n, line in enumerate(lines_of(text), 1):
            m = re.match(r"\s*#\s*include\s*(<([\w./+-]+)>|\"([\w./+-]+)\")", line)
            if not m:
                continue
            head = m[2] or m[3]
            there = m[3] and sh.vfs.exists(sh.path(m[3]))
            base = head.removesuffix(".h").rpartition("/")[2]
            known = head.endswith(".h") and (base in HEADERS or re.match(r"(?:sys|arpa|netinet|net|linux|asm|bits|openssl)/\w+\.h$", head) and not head.startswith("openssl")) or f.endswith((".cc", ".cpp", ".cxx")) and re.fullmatch(r"\w+", head)  # fmt: skip
            if not there and not known:
                at = line.index(m[1]) + 1
                return fail(io, f"{f}:{n}:{at + 1}: fatal error: {head}: No such file or directory\n{n:5d} | {line}\n      | {' ' * at}^{'~' * (len(m[1]) - 1)}\ncompilation terminated.")  # fmt: skip
        bare = re.sub(
            r"/\*.*?\*/|//[^\n]*|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'", " ", text, flags=re.S
        )
        if bare.count("{") != bare.count("}") or bare.count("(") != bare.count(")"):
            last = len(lines_of(text))
            return fail(
                io, f"{f}:{last}:1: error: expected declaration or statement at end of input"
            )
        if "-c" not in words and not any(re.search(r"\bmain\s*\(", sh.read(x)[:MAX_FILE]) for x in sources):  # fmt: skip
            return fail(io, "/usr/bin/ld: /usr/lib/gcc/x86_64-linux-gnu/12/../../../x86_64-linux-gnu/Scrt1.o: in function `_start':\n(.text+0x17): undefined reference to `main'\ncollect2: error: ld returned 1 exit status")  # fmt: skip
    where = next((words[i + 1] for i, w in enumerate(words[:-1]) if w == "-o"), None)
    made = [where] if where else [re.sub(r"\.\w+$", ".o", f.rpartition("/")[2]) for f in sources] if "-c" in words else ["a.out"]  # fmt: skip
    shown = "" if "-c" in words else printed("".join(sh.read(f)[:MAX_FILE] for f in sources))
    for path in made:
        size = stable_int("made" + "".join(sources), 15900, 16900)
        sh.vfs.write(sh.path(path), shown, sh.user, origin="built here", size=size, binary=True)
        sh.vfs.chattr(sh.path(path), sh.user, mode=0o644 if "-c" in words else 0o755)
    return 0


def printed(source: str) -> str:
    """The status and the output of a program that only prints constants. Nothing for any other."""
    body = re.sub(r"/\*.*?\*/|^\s*#[^\n]*|//[^\n\"]*$", " ", source, flags=re.S | re.M).strip()
    m = re.fullmatch(r"(?:int|void)?\s*main\s*\([\w\s,*\[\]]*\)\s*\{(.*)\}", body, re.S)
    if not m or len(m[1]) > 5000:
        return ""
    out, status, at, rest = [], 0, 0, m[1].strip()
    step = re.compile(r"\s*(?:(printf|puts)\s*\(((?:\s*\"(?:[^\"\\\n]|\\.)*\")+)\s*\)|return\s*\(?(\d{1,3})\)?|exit\s*\((\d{1,3})\)|fflush\s*\(\s*stdout\s*\))?\s*;")  # fmt: skip
    while at < len(rest):
        s = step.match(rest, at)
        if not s:
            return ""
        at = s.end()
        if s[1]:
            text = unescape(
                "".join(re.findall(r"\"((?:[^\"\\\n]|\\.)*)\"", s[2])).replace(r"\"", '"')
            )[0]
            if s[1] == "printf" and re.search(r"%(?!%)", text):
                return ""
            out.append(text.replace("%%", "%") if s[1] == "printf" else text + "\n")
        elif s[3] or s[4]:
            status = int(s[3] or s[4]) & 255
            break
    return f"{status}\n{''.join(out)}"


GIT = "add am annotate apply archive bisect blame branch bundle checkout cherry-pick clean clone commit config describe diff fetch format-patch gc grep help init log ls-files ls-remote ls-tree maintenance merge mv notes pull push range-diff rebase reflog remote repack reset restore revert rev-list rev-parse rm shortlog show sparse-checkout stash status submodule switch tag version worktree".split()  # fmt: skip


@cmd("git")
def git(sh, argv, io):
    words = argv[1:]
    place = sh.cwd
    if words[:1] == ["-C"] and len(words) > 2:
        place, words = sh.path(words[1]), words[2:]
    if not words or words[0].startswith("-"):
        return DELEGATE if not words or words[0] in ("--help", "-h", "-c", "--git-dir", "--no-pager") else fail(io, f"unknown option: {words[0]}\nusage: git [--version] [--help] [-C <path>] [-c <name>=<value>]\n           [--exec-path[=<path>]] [--html-path] [--man-path] [--info-path]\n           [-p | --paginate | -P | --no-pager] [--no-replace-objects] [--bare]\n           [--git-dir=<path>] [--work-tree=<path>] [--namespace=<name>]\n           [--super-prefix=<path>] [--config-env=<name>=<envvar>]\n           <command> [<args>]", 129)  # fmt: skip
    verb = words[0]
    if verb not in GIT:
        close = difflib.get_close_matches(verb[:40], GIT, 1, 0.75)
        return fail(io, f"git: '{verb}' is not a git command. See 'git --help'." + (f"\n\nThe most similar command is\n\t{close[0]}" if close else ""))  # fmt: skip
    if verb == "clone":
        plain = [w for w in words[1:] if not w.startswith("-") and not is_number(w)]
        if not plain:
            return fail(io, "fatal: You must specify a repository to clone.", 129)
        url = plain[0]
        folder = plain[1] if len(plain) > 1 else re.sub(r"\.git/?$", "", url.rstrip("/")).rpartition("/")[2]  # fmt: skip
        host = re.match(r"(?:https?|git|ssh)://(?:[^/@]*@)?([^/:]+)", url)
        if not host:
            return fail(io, f"fatal: repository '{url}' does not exist", 128)
        sh.emit("url", {"url": url[:1000], "tool": "git"})
        io.err.write(f"Cloning into '{folder}'...\n")
        sh.sleep(5)
        return fail(io, f"fatal: unable to access '{url}/': Failed to connect to {host[1]} port {'443' if url.startswith('https') else '80'} after 130412 ms: Couldn't connect to server", 128)  # fmt: skip
    if verb == "init":
        folder = next((w for w in words[1:] if not w.startswith("-")), "")
        root = sh.path(folder) if folder else place
        if folder and not sh.vfs.exists(root):
            sh.vfs.mkdir(root, sh.user)
        there = sh.vfs.exists(f"{root}/.git")
        if not there:
            sh.vfs.mkdir(f"{root}/.git", sh.user)
            sh.vfs.write(f"{root}/.git/HEAD", "ref: refs/heads/master\n", sh.user)
        return say(io, f"{'Reinitialized existing' if there else 'Initialized empty'} Git repository in {root.rstrip('/')}/.git/\n")  # fmt: skip
    if verb in ("help", "config", "version", "ls-remote"):
        return 0 if verb == "config" and len(words) > 2 and words[1] == "--global" else DELEGATE
    parent = place
    while not sh.vfs.exists(f"{parent.rstrip('/')}/.git"):
        if parent == "/":
            return fail(io, "fatal: not a git repository (or any of the parent directories): .git", 128)  # fmt: skip
        parent = parent.rpartition("/")[0] or "/"
    return repository(sh, verb, words[1:], io, parent.rstrip("/"))


def repository(sh, verb: str, words: list[str], io, root: str) -> int:
    """A repository that the visitor made: what was added and committed is kept in one small file."""
    notes = f"{root}/.git/COMMITS"
    log = sh.read(notes).split("\n")[:-1] if sh.vfs.exists(notes) else []
    kept = f"{root}/.git/INDEX"
    staged = sh.read(kept).split("\n")[:-1] if sh.vfs.exists(kept) else []
    if verb == "add":
        names = [n for n in sh.vfs.listdir(root) if n != ".git"] if words in (["."], ["-A"], ["--all"], ["*"]) else words  # fmt: skip
        for n in names[:100]:
            if n.startswith("-"):
                return DELEGATE
            if not sh.vfs.exists(sh.path(n) if words != names else f"{root}/{n}") and not sh.vfs.exists(f"{root}/{n}"):  # fmt: skip
                return fail(io, f"fatal: pathspec '{n}' did not match any files", 128)
        if not names:
            return fail(io, "Nothing specified, nothing added.\nhint: Maybe you wanted to say 'git add .'?\nhint: Turn this message off by running\nhint: \"git config advice.addEmptyPathspec false\"", 0)  # fmt: skip
        sh.vfs.write(
            kept, "".join(f"{n}\n" for n in dict.fromkeys([*staged, *names[:100]])), sh.user
        )
        return 0
    if verb == "commit":
        text = next((words[i + 1] for i, w in enumerate(words[:-1]) if re.fullmatch(r"-[a-z]*m|--message", w)), None)  # fmt: skip
        if text is None:
            return DELEGATE
        if not staged and "--allow-empty" not in words:
            io.out.write("On branch master\n" + ("" if log else "\nInitial commit\n\n") + ("nothing to commit, working tree clean\n" if log else 'nothing to commit (create/copy files and use "git add" to track)\n'))  # fmt: skip
            return 1
        mark = f"{stable_int(text + str(len(log)) + str(sh.persona.now()), 16**6, 16**7 - 1):07x}"
        sh.vfs.write(notes, "".join(f"{x}\n" for x in [*log, f"{mark} {int(sh.persona.now().timestamp())} {text.split(chr(10))[0][:300]}"][-50:]), sh.user)  # fmt: skip
        sh.vfs.write(kept, "", sh.user)
        first = "" if log else " (root-commit)"
        changed = f" {len(staged)} file{'s' if len(staged) > 1 else ''} changed, {len(staged)} insertion{'s' if len(staged) > 1 else ''}(+)\n" if staged else ""  # fmt: skip
        return say(io, f"[master{first} {mark}] {text.split(chr(10))[0]}\n{changed}" + "".join(f" create mode 100644 {n}\n" for n in staged[:30]))  # fmt: skip
    if verb == "status" and not words:
        new = [n for n in sh.vfs.listdir(root) if n != ".git" and n not in staged] if not log else []  # fmt: skip
        out = "On branch master\n" + ("" if log else "\nNo commits yet\n")
        if staged:
            out += '\nChanges to be committed:\n  (use "git rm --cached <file>..." to unstage)\n' + "".join(f"\tnew file:   {n}\n" for n in staged)  # fmt: skip
        if new:
            out += '\nUntracked files:\n  (use "git add <file>..." to include in what will be committed)\n' + "".join(f"\t{n}\n" for n in new)  # fmt: skip
        if not staged:
            out += ('\nnothing added to commit but untracked files present (use "git add" to track)\n' if new else '\nnothing to commit (create/copy files and use "git add" to track)\n' if not log else "nothing to commit, working tree clean\n")  # fmt: skip
        else:
            out += "\n"
        return say(io, out)
    if verb == "log":
        if not log:
            return fail(
                io, "fatal: your current branch 'master' does not have any commits yet", 128
            )
        rows = [x.split(" ", 2) for x in reversed(log)]
        if "--oneline" in words:
            return say(io, "".join(f"{m}{' (HEAD -> master)' if n == 0 else ''} {t}\n" for n, (m, _w, t) in enumerate(rows)))  # fmt: skip
        out = [f"commit {m}{stable_int(m, 16**8, 16**9):x}{stable_int(m + 'b', 16**11, 16**12):x}{stable_int(m + 'c', 16**10, 16**11):x}{' (HEAD -> master)' if n == 0 else ''}\nAuthor: {sh.user} <{sh.user}@{sh.persona.hostname}>\nDate:   {datetime.fromtimestamp(int(w), UTC):%a %b %e %H:%M:%S %Y} +0000\n\n    {t}\n" for n, (m, w, t) in enumerate(rows)]  # fmt: skip
        return say(io, "\n".join(out))
    if verb == "branch" and not words:
        return say(io, "* master\n") if log else 0
    if verb in ("diff", "stash", "remote", "tag", "submodule", "fetch") and not words or words == ["-v"]:  # fmt: skip
        return 0
    if verb in ("push", "pull"):
        return fail(io, "fatal: No configured push destination.\nEither specify the URL from the command-line or configure a remote repository using\n\n    git remote add <name> <url>\n\nand then push using the remote name\n\n    git push <name>\n" if verb == "push" else "fatal: No remote repository specified.  Please, specify either a URL or a\nremote name from which new revisions should be fetched.", 128 if verb == "push" else 1)  # fmt: skip
    return DELEGATE


@cmd("fuser", "apt-key")
def two_more(sh, argv, io):
    if argv[0] == "apt-key":
        if "adv" in argv:
            sh.sleep(6)
            io.err.write("Warning: apt-key is deprecated. Manage keyring files in trusted.gpg.d instead (see apt-key(8)).\n")  # fmt: skip
            return fail(io, "Executing: /tmp/apt-key-gpghome.q7wJ2m/gpg.1.sh " + " ".join(argv[2:]) + "\ngpg: keyserver receive failed: Connection timed out", 2)  # fmt: skip
        return DELEGATE
    ports = {"22": ("ssh", 571), "80": ("nginx", 604), "443": ("nginx", 604), "3306": ("mariadb", 688)}  # fmt: skip
    status = 1
    for a in argv[1:]:
        m = re.fullmatch(r"(\d{1,5})/tcp", a)
        if m and m[1] in ports and not stopped(sh, ports[m[1]][0]) and sh.user == "root":
            io.err.write(f"{a}:{'':<{max(1, 20 - len(a))}}")
            io.out.write(f"{ports[m[1]][1]:>6}")
            status = 0
        elif not m and not a.startswith("-"):
            return DELEGATE
    return status


CHARSETS = {"utf8": "utf-8", "latin1": "iso8859-1", "iso88591": "iso8859-1", "iso885915": "iso8859-15", "ascii": "ascii", "usascii": "ascii", "utf16": "utf-16", "utf16le": "utf-16-le", "utf16be": "utf-16-be", "utf32": "utf-32", "cp1252": "cp1252", "windows1252": "cp1252", "cp437": "cp437", "cp850": "cp850", "koi8r": "koi8-r", "cp1251": "cp1251", "windows1251": "cp1251", "shiftjis": "shift_jis", "eucjp": "euc-jp", "gb2312": "gb2312", "gbk": "gbk", "big5": "big5"}  # fmt: skip


@cmd("iconv", "base32")
def encodings(sh, argv, io):
    name, words = argv[0], argv[1:]
    if name == "base32":
        back = bool({"-d", "--decode"} & set(words))
        if any(w.startswith("-") and w not in ("-d", "--decode", "-i") for w in words):
            return DELEGATE
        for _label, text in inputs(sh, [w for w in words if not w.startswith("-")], io, name):
            if text is None:
                return 1
            if back:
                try:
                    io.out.write(base64.b32decode(re.sub(r"\s", "", text)).decode("utf-8", "surrogateescape"))  # fmt: skip
                except ValueError:
                    return fail(io, "base32: invalid input")
            else:
                data = base64.b32encode(to_bytes(text)).decode()
                io.out.write("".join(data[i : i + 76] + "\n" for i in range(0, len(data), 76)))
        return 0
    if words in (["-l"], ["--list"]):
        known = ["437//", "ANSI_X3.4-1968// ANSI_X3.4-1986// ASCII// CP367// CSASCII// ISO646-US// US-ASCII// US//", "BIG5// BIG-5// BIG-FIVE// CN-BIG5//", "CP437// IBM437//", "CP850// IBM850//", "CP1250// MS-EE// WINDOWS-1250//", "CP1251// MS-CYRL// WINDOWS-1251//", "CP1252// MS-ANSI// WINDOWS-1252//", "EUC-JP// EUCJP// UJIS//", "GB2312// EUC-CN//", "GBK// CP936// MS936//", "ISO-8859-1// ISO8859-1// ISO88591// L1// LATIN1//", "ISO-8859-2// ISO8859-2// L2// LATIN2//", "ISO-8859-15// ISO8859-15// LATIN-9//", "KOI8-R//", "SHIFT_JIS// SJIS// MS_KANJI//", "UTF-7//", "UTF-8// UTF8//", "UTF-16// UTF16//", "UTF-16BE//", "UTF-16LE//", "UTF-32// UTF32//"]  # fmt: skip
        head = "" if io.piped else "The following list contains all the coded character sets known.  This does\nnot necessarily mean that all combinations of these names can be used for\nthe FROM and TO command line parameters.  One coded character set can be\nlisted with several different names (aliases).\n\n  "  # fmt: skip
        return say(io, head + ("\n" if io.piped else "\n  ").join(known) + "\n")
    values, files, target = {"f": "utf-8", "t": "utf-8"}, [], ""
    rest = list(words)
    while rest:
        w = rest.pop(0)
        m = re.fullmatch(r"(?:-([ft])|--(from|to)-code=)(.*)", w)
        if m:
            values[m[1] or m[2][0]] = m[3] or (rest.pop(0) if rest else "")
        elif w == "-o" and rest:
            target = rest.pop(0)
        elif w.startswith("-") and w not in ("-c", "-"):
            return DELEGATE
        else:
            files.append(w)
    sets = {}
    for key, value in values.items():
        clean = re.sub(r"[^a-z0-9]", "", value.lower().partition("//")[0])
        if clean not in CHARSETS:
            return fail(io, f"iconv: conversion {'from' if key == 'f' else 'to'} `{value}' is not supported\nTry `iconv --help' or `iconv --usage' for more information.")  # fmt: skip
        sets[key] = CHARSETS[clean]
    for label, text in inputs(sh, files, io, "iconv") if not files or all(sh.vfs.exists(sh.path(f)) for f in files) else []:  # fmt: skip
        try:
            plain = to_bytes(text or "").decode(sets["f"], "ignore" if "-c" in words else "strict")
            made = plain.encode(sets["t"], "ignore" if "-c" in words or "//" in values["t"] else "strict").decode("utf-8", "surrogateescape")  # fmt: skip
            if target:
                sh.vfs.write(sh.path(target), made, sh.user)
            else:
                io.out.write(made)
        except UnicodeError as exc:
            return fail(io, f"iconv: illegal input sequence at position {getattr(exc, 'start', 0)}")
        del label
    gone = [f for f in files if not sh.vfs.exists(sh.path(f))]
    return fail(io, f"iconv: cannot open input file `{gone[0]}': No such file or directory") if gone else 0  # fmt: skip


@cmd("nginx", "sshd", "php", "perl", "openssl", "ssh-keygen", "strace", "ldd", "gpg", "socat", "logrotate")  # fmt: skip
def servers(sh, argv, io):
    name, words = argv[0], argv[1:]
    root = sh.user == "root"
    if name == "nginx":
        if words in (["-v"], ["-V"]):
            text = "nginx version: nginx/1.22.1"
            if words == ["-V"]:
                text += f"\nbuilt with {OPENSSL}\nTLS SNI support enabled\nconfigure arguments: --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf --http-log-path=/var/log/nginx/access.log --error-log-path=stderr --lock-path=/var/lock/nginx.lock --pid-path=/run/nginx.pid --with-pcre-jit --with-http_ssl_module --with-http_v2_module --with-threads"  # fmt: skip
            return fail(io, text, 0)
        if words == ["-t"]:
            if not root:
                return fail(io, f'nginx: [alert] could not open error log file: open() "/var/log/nginx/error.log" failed (13: Permission denied)\n{sh.persona.now():%Y/%m/%d %H:%M:%S} [warn] 2211#2211: the "user" directive makes sense only if the master process runs with super-user privileges, ignored in /etc/nginx/nginx.conf:1\n{sh.persona.now():%Y/%m/%d %H:%M:%S} [emerg] 2211#2211: open() "/run/nginx.pid" failed (13: Permission denied)\nnginx: configuration file /etc/nginx/nginx.conf test failed')  # fmt: skip
            return fail(io, "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful", 0)  # fmt: skip
        if words == ["-s", "reload"] and root:
            return 0
        if not words and root:
            return fail(io, "nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)\nnginx: [emerg] bind() to 0.0.0.0:443 failed (98: Address already in use)\nnginx: [emerg] still could not bind()")  # fmt: skip
        return fail(io, f'nginx: invalid option: "{words[0].lstrip("-")}"') if words and not re.fullmatch(r"-[?hvVtTqspegc]", words[0]) else DELEGATE  # fmt: skip
    if name == "sshd":
        return (0 if root else fail(io, "sshd: no hostkeys available -- exiting.")) if words == ["-t"] else DELEGATE if words else fail(io, "sshd re-exec requires execution with an absolute path", 255)  # fmt: skip
    if name == "ldd" and words and not words[0].startswith("-"):
        path = sh.path(words[-1])
        if not sh.vfs.exists(path):
            return fail(io, f"ldd: {words[-1]}: No such file or directory")
        node = sh.vfs.get(path)
        if node is None or not node.binary:
            return say(io, "\tnot a dynamic executable\n", 1, True)
        base = stable_int(path, 16**9, 16**10 - 1)
        return say(io, f"\tlinux-vdso.so.1 (0x00007ffd{base & 0xFFFFFFF:x}000)\n\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f{base & 0xFFFFFFF:x}000)\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f{(base + 0x1D5) & 0xFFFFFFF:x}000)\n")  # fmt: skip
    if name == "openssl":
        return openssl(sh, words, io)
    if name in ("perl", "php"):
        return script(sh, name, words, io)
    if name == "ssh-keygen":
        return keygen(sh, words, io)
    if name == "gpg" and "--import" in words:
        gone = [w for w in words if not w.startswith("-") and not sh.vfs.exists(sh.path(w))]
        if gone:
            return fail(io, "".join(f"gpg: can't open '{w}': No such file or directory\n" for w in gone) + "gpg: Total number processed: 0", 2)  # fmt: skip
        return fail(io, "gpg: no valid OpenPGP data found.\ngpg: Total number processed: 0", 2)
    if name == "gpg" and "--export" in words:
        return fail(io, "gpg: WARNING: nothing exported", 0)
    if name == "strace" and "-p" in words:
        return fail(io, f"strace: attach: ptrace(PTRACE_SEIZE, {words[words.index('-p') + 1] if words[-1] != '-p' else '0'}): Operation not permitted")  # fmt: skip
    if name == "strace" and not words:
        return fail(io, "strace: must have PROG [ARGS] or -p PID\nTry 'strace -h' for more information.")  # fmt: skip
    return DELEGATE


DIGESTS = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512, "sha224": hashlib.sha224}  # fmt: skip


def md5_crypt(password: bytes, salt: bytes) -> str:
    """The `$1$` format of old password files."""
    make = lambda data: hashlib.md5(data, usedforsecurity=False).digest()  # noqa: E731
    inner = make(password + salt + password)
    data = password + b"$1$" + salt + (inner * (len(password) // 16 + 1))[: len(password)]
    n = len(password)
    while n:
        data += b"\0" if n & 1 else password[:1]
        n >>= 1
    final = make(data)
    for i in range(1000):
        data = password if i & 1 else final
        data += (salt if i % 3 else b"") + (password if i % 7 else b"")
        final = make(data + (final if i & 1 else password))
    letters = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    out = ""
    for a, b, c in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)):
        value = final[a] << 16 | final[b] << 8 | final[c]
        out += "".join(letters[value >> 6 * i & 63] for i in range(4))
    out += letters[final[11] & 63] + letters[final[11] >> 6]
    return f"$1${salt.decode('latin-1')}${out}"


def pem(kind: str, size: int) -> str:
    data = base64.b64encode(b"0\x82" + os.urandom(size)).decode()
    return f"-----BEGIN {kind}-----\n" + "".join(data[i : i + 64] + "\n" for i in range(0, len(data), 64)) + f"-----END {kind}-----\n"  # fmt: skip


def openssl(sh, words: list[str], io) -> int:
    if words[:2] == ["passwd", "-1"]:
        salt, rest = "", words[2:]
        if rest[:1] == ["-salt"] and len(rest) > 1:
            salt, rest = rest[1][:8], rest[2:]
        if len(rest) != 1 or len(rest[0]) > 200:
            return DELEGATE
        return say(io, md5_crypt(to_bytes(rest[0]), to_bytes(salt or base64.b64encode(os.urandom(6)).decode().replace("+", "."))) + "\n")  # fmt: skip
    if words[:1] == ["s_client"]:
        sh.sleep(8)
        return fail(io, "40D7C2F1A47F0000:error:8000006E:system library:BIO_connect:Connection timed out:../crypto/bio/bio_sock2.c:127:calling connect()\n40D7C2F1A47F0000:error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:129:\nconnect:errno=110")  # fmt: skip
    if words[:1] == ["req"] and "-x509" in words and "-subj" in words or words[:1] == ["genrsa"]:
        values = {w: words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-keyout", "-out")}
        key = pem("PRIVATE KEY", 1216)
        if words[0] == "genrsa":
            if "-out" not in values:
                return say(io, key)
            sh.vfs.write(sh.path(values["-out"]), key, sh.user)
            return 0
        io.err.write("." * 23 + "+" * 19 + "*......+..+....+" + "." * 31 + "+\n-----\n")
        if "-keyout" in values:
            sh.vfs.write(sh.path(values["-keyout"]), key, sh.user)
            sh.vfs.chattr(sh.path(values["-keyout"]), sh.user, mode=0o600)
        if "-out" in values:
            sh.vfs.write(sh.path(values["-out"]), pem("CERTIFICATE", 960), sh.user)
            return 0
        return say(io, pem("CERTIFICATE", 960))
    kind = next((w.lstrip("-") for w in words if w.lstrip("-") in DIGESTS), "")
    if words and (words[0] in DIGESTS or words[0] == "dgst") and all(w in ("dgst", "-r") or w.lstrip("-") in DIGESTS or not w.startswith("-") for w in words):  # fmt: skip
        files, status = [w for w in words[1:] if w not in DIGESTS and not w.startswith("-")], 0
        for label, text in inputs(sh, files, io, "openssl"):
            if text is None:
                status = 1
                continue
            made = DIGESTS[kind or "sha256"](to_bytes(text)).hexdigest()
            shown = "stdin" if label == "-" else label
            io.out.write(f"{made} *{shown}\n" if "-r" in words else f"{'SHA2-' + (kind or 'sha256')[3:] if (kind or 'sha256').startswith('sha') and kind != 'sha1' else kind.upper()}({shown})= {made}\n")  # fmt: skip
        return status
    if words in (["base64", "-d"], ["enc", "-base64", "-d"], ["base64", "-d", "-A"], ["enc", "-d", "-base64"]):  # fmt: skip
        clean = re.sub(r"\s", "", io.stdin or "")
        try:
            io.out.write(base64.b64decode(clean, validate=True).decode("utf-8", "surrogateescape"))
        except ValueError:
            return fail(io, "error reading input file")
        return 0
    if "-in" in words[:-1] and not sh.vfs.exists(sh.path(words[words.index("-in") + 1])):
        path = words[words.index("-in") + 1]
        return fail(io, f"Can't open \"{path}\" for reading, No such file or directory\n40E7A2B1C57F0000:error:80000002:system library:BIO_new_file:No such file or directory:../crypto/bio/bss_file.c:67:calling fopen({path}, r)\n40E7A2B1C57F0000:error:10000080:BIO routines:BIO_new_file:no such file:../crypto/bio/bss_file.c:75:\nUnable to load {'certificate' if words[0] == 'x509' else 'input'}")  # fmt: skip
    if words in (["base64"], ["base64", "-A"], ["enc", "-base64"], ["enc", "-base64", "-A"]):
        data = base64.b64encode(to_bytes(io.stdin or "")).decode()  # fmt: skip
        return say(io, data if "-A" in words else "".join(data[i : i + 64] + "\n" for i in range(0, len(data), 64)))  # fmt: skip
    if words[:1] == ["rand"]:
        size = next((int(w) for w in reversed(words) if is_number(w)), 0)
        if not size or size > 4096 or not {"-hex", "-base64"} & set(words):
            return DELEGATE
        data = os.urandom(size)
        return say(io, data.hex() + "\n" if "-hex" in words else base64.encodebytes(data).decode())
    known = "asn1parse ca ciphers cms crl crl2pkcs7 dgst dhparam dsa dsaparam ec ecparam enc engine errstr fipsinstall gendsa genpkey genrsa help info kdf list mac nseq ocsp passwd pkcs12 pkcs7 pkcs8 pkey pkeyparam pkeyutl prime rand rehash req rsa rsautl s_client s_server s_time sess_id smime speed spkac srp storeutl ts verify version x509 md5 sha1 sha256 sha512 base64".split()  # fmt: skip
    if words and words[0] not in known and not words[0].startswith("aes"):
        return fail(io, f"Invalid command '{words[0]}'; type \"help\" for a list.")
    return DELEGATE


def keygen(sh, words: list[str], io) -> int:
    """`-t KIND -N '' -f FILE`: what scripts type. The key is made of invented bytes."""
    values = {w: words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-t", "-b", "-N", "-f", "-C", "-P", "-lf")}  # fmt: skip
    if words[:1] == ["-R"] and len(words) == 2:
        path = (
            "/root/.ssh/known_hosts" if sh.user == "root" else f"/home/{sh.user}/.ssh/known_hosts"
        )
        return fail(io, f"Cannot stat {path}: No such file or directory" if not sh.vfs.exists(path) else f"Host {words[1]} not found in {path}", 255)  # fmt: skip
    if "-lf" in values or "-l" in words and "-f" in values:
        path = values.get("-lf") or values["-f"]
        if not sh.vfs.exists(sh.path(path)):
            return fail(io, f"ssh-keygen: {path}: No such file or directory", 255)
        cells = sh.read(path).split()
        try:
            data = base64.b64decode(cells[1], validate=True)
        except (IndexError, ValueError):
            return fail(io, f"{path} is not a public key file.", 255)
        kind = {"ssh-rsa": "(RSA)", "ssh-ed25519": "(ED25519)"}.get(cells[0], "(ECDSA)")
        bits = {"(RSA)": 3072, "(ED25519)": 256}.get(kind, 256)
        mark = base64.b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        return say(io, f"{bits} SHA256:{mark} {' '.join(cells[2:]) or 'no comment'} {kind}\n")
    kind = values.get("-t", "rsa")
    if kind not in ("rsa", "ed25519", "ecdsa") or "-N" not in values or "-f" not in values:
        return DELEGATE
    path = values["-f"]
    blob = b"\0\0\0\x0bssh-ed25519\0\0\0 " + os.urandom(32) if kind == "ed25519" else b"\0\0\0\x07ssh-rsa\0\0\0\x03\x01\0\x01\0\0\x01\x81\0" + os.urandom(384)  # fmt: skip
    about = values.get("-C", f"{sh.user}@{sh.persona.hostname}")
    secret = base64.encodebytes(os.urandom(1400 if kind == "rsa" else 260)).decode()
    sh.vfs.write(sh.path(path), f"-----BEGIN OPENSSH PRIVATE KEY-----\n{secret}-----END OPENSSH PRIVATE KEY-----\n", sh.user)  # fmt: skip
    sh.vfs.chattr(sh.path(path), sh.user, mode=0o600)
    label = "ssh-ed25519" if kind == "ed25519" else "ssh-rsa"
    sh.vfs.write(sh.path(path + ".pub"), f"{label} {base64.b64encode(blob).decode()} {about}\n", sh.user)  # fmt: skip
    if "-q" in words:
        return 0
    mark = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    title = {"rsa": "[RSA 3072]", "ed25519": "[ED25519 256]", "ecdsa": "[ECDSA 256]"}[kind]
    seed = hashlib.sha256(blob).digest() * 5
    art = "".join("|" + "".join(" .o+=*BOX@%&#/^SE"[max(0, seed[y * 17 + x] % 40 - 26)] for x in range(17)) + "|\n" for y in range(9))  # fmt: skip
    return say(io, f"Generating public/private {kind} key pair.\nYour identification has been saved in {path}\nYour public key has been saved in {path}.pub\nThe key fingerprint is:\nSHA256:{mark} {about}\nThe key's randomart image is:\n+{title:-^17}+\n{art}+----[SHA256]-----+\n")  # fmt: skip


ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "e": "\x1b", "a": "\a", "f": "\f"}


def literal(text: str, name: str) -> str | None:
    """What a quoted string stands for. None when it holds something else than text."""
    quote, body = text[0], text[1:-1]
    if quote == "'":
        return re.sub(r"\\(['\\])", r"\1", body)
    if re.search(r"(?<!\\)(?:\\\\)*[$@]" if name == "perl" else r"(?<!\\)(?:\\\\)*\$", body):
        return None

    def one(m: re.Match) -> str:
        code = m[1]
        if code[0] == "x":
            return chr(int(code.strip("x{}") or "0", 16))
        if code[0] == "u" and len(code) > 1:
            return chr(int(code.strip("u{}"), 16))
        if code[0] in "01234567":
            return chr(int(code, 8))
        plain = ESCAPES.get(code)
        return plain if plain is not None else code if name == "perl" else "\\" + code if code.isalpha() else code  # fmt: skip

    if name == "perl" and re.search(r"\\[lLuUEQNc]", body):
        return None
    try:
        return re.sub(r"\\(x\{[0-9a-fA-F]{1,5}\}|x[0-9a-fA-F]{1,2}|u\{[0-9a-fA-F]{1,5}\}|[0-7]{1,3}|.)", one, body, flags=re.S)  # fmt: skip
    except ValueError:
        return None


def number_of(text: str) -> str:
    return str(int(text)) if text.isdigit() else text


ONE_LINERS = {  # name: (how many arguments, what it gives), in both languages when it is the same
    "length": (1, lambda a: str(len(a))), "strlen": (1, lambda a: str(len(to_bytes(a)))), "uc": (1, str.upper), "strtoupper": (1, str.upper), "lc": (1, str.lower), "strtolower": (1, str.lower),
    "ucfirst": (1, lambda a: a[:1].upper() + a[1:]), "lcfirst": (1, lambda a: a[:1].lower() + a[1:]), "strrev": (1, lambda a: a[::-1]), "md5": (1, lambda a: hashlib.md5(to_bytes(a), usedforsecurity=False).hexdigest()), "sha1": (1, lambda a: hashlib.sha1(to_bytes(a), usedforsecurity=False).hexdigest()),
    "base64_encode": (1, lambda a: base64.b64encode(to_bytes(a)).decode()), "bin2hex": (1, lambda a: to_bytes(a).hex()), "trim": (1, lambda a: a.strip(" \t\n\r\0\x0b")), "ord": (1, lambda a: str(to_bytes(a)[0]) if a else "0"), "chr": (1, lambda a: chr(int(a) % 256) if a.isdigit() and len(a) < 7 else None),
    "phpversion": (0, lambda: "8.2.29"), "php_uname": (0, lambda: None), "str_repeat": (2, lambda a, n: a * int(n) if n.isdigit() and len(n) < 6 and len(a) * int(n) < 50_000 else None),
}  # fmt: skip
PERL_ONLY, PHP_ONLY = {"length", "uc", "lc"}, {"strlen", "strtoupper", "strtolower", "strrev", "md5", "sha1", "base64_encode", "bin2hex", "trim", "phpversion", "php_uname", "str_repeat"}  # fmt: skip
PIECE = re.compile(r"\s*(?:(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')|(\d{1,15}(?:\.\d{1,9})?)|([A-Za-z_]\w*)|(\S))", re.S)  # fmt: skip


class Reader:
    """`print length("x") . "\\n"; exit 3`: constants, a few functions on them, and nothing else."""

    def __init__(self, sh, io, name: str, text: str):
        self.sh, self.io, self.name, self.out, self.steps = sh, io, name, [], 0
        self.tokens = list(PIECE.finditer(text))
        self.at = 0

    def peek(self) -> str:
        return self.tokens[self.at][0].strip() if self.at < len(self.tokens) else ""

    def take(self, wanted: str = "") -> re.Match:
        if self.at >= len(self.tokens) or wanted and self.peek() != wanted:
            raise ValueError
        self.at += 1
        return self.tokens[self.at - 1]

    def term(self, depth: int = 0) -> str:
        self.steps += 1
        if depth > 8 or self.steps > 400:
            raise ValueError
        m = self.take()
        if m[1]:
            value = literal(m[1], self.name)
        elif m[2]:
            value = number_of(m[2])
        elif m[4] == "(":
            value = self.joined(depth + 1)
            self.take(")")
        elif m[3]:
            value = self.call(m[3], depth)
        else:
            raise ValueError
        if value is None:
            raise ValueError
        return value

    def joined(self, depth: int = 0) -> str:
        value = self.term(depth)
        while self.peek() in ("+", "-", "*", "/", "%"):
            op, other = self.take()[0].strip(), self.term(depth)
            made = (
                arithmetic(f"{value} {op} {other}") if value.isdigit() and other.isdigit() else None
            )
            if made is None or self.peek() in ("*", "/", "%") and op in "+-" or op == "/" and int(value) % int(other):  # fmt: skip
                raise ValueError
            value = str(made)
        while self.peek() == ".":
            self.take()
            value += self.term(depth)
        if len(value) > 60_000:
            raise ValueError
        return value

    def call(self, word: str, depth: int) -> str | None:
        if self.name == "php" and word in ("PHP_EOL", "PHP_VERSION", "PHP_OS", "PHP_OS_FAMILY"):
            return {"PHP_EOL": "\n", "PHP_VERSION": "8.2.29"}.get(word, "Linux")
        if self.name == "perl" and word == "scalar" and self.peek() == "reverse":
            self.take()
            return self.term(depth + 1)[::-1]
        if word not in ONE_LINERS or word in (PHP_ONLY if self.name == "perl" else PERL_ONLY):
            raise ValueError
        count, work = ONE_LINERS[word]
        if self.name == "perl" and self.peek() != "(":
            return work(self.term(depth + 1))
        self.take("(")
        values = [self.joined(depth + 1) for _ in range(count) if not _ or self.take(",")]
        self.take(")")
        return work(*values)

    def run(self) -> int:
        """The exit status. ValueError when the program does something else."""
        while self.at < len(self.tokens):
            word = self.take()[0].strip()
            if word == ";":
                continue
            if word in ("print", "say", "echo") and (word == "echo") <= (self.name == "php"):
                self.out.append(self.joined())
                while self.peek() == "," and (word == "echo" or self.name == "perl"):
                    self.take()
                    self.out.append(self.joined())
                if word == "say":
                    self.out.append("\n")
            elif word in ("exit", "die") and self.name in ("perl", "php"):
                value = "" if self.peek() in (";", "") else self.joined()
                self.end()
                if word == "exit" and (not value or value.isdigit()):
                    return int(value or 0) & 255
                if self.name == "php":
                    self.out.append(value)
                    return 0
                self.show()
                self.io.err.write(
                    value if value.endswith("\n") else f"{value or 'Died'} at -e line 1.\n"
                )
                return 255
            elif word in ("system", "passthru", "shell_exec", "exec") and self.steps < 50:
                command = self.joined()
                self.end()
                self.show()
                status = COMMANDS["bash"](self.sh, ["bash", "-c", command], self.io)
                if word == "exec" and self.name == "perl":
                    return status if isinstance(status, int) else 0
            else:
                raise ValueError
            self.end()
        return 0

    def end(self) -> None:
        if self.peek() not in (";", ""):
            raise ValueError

    def show(self) -> None:
        self.io.out.write("".join(self.out))
        self.out.clear()


CORE = set("strict warnings utf8 POSIX Socket Data::Dumper File::Find File::Basename File::Spec File::Copy File::Path File::Temp IO::Socket IO::Socket::INET IO::File IO::Handle IO::Select List::Util Scalar::Util MIME::Base64 MIME::QuotedPrint Time::HiRes Time::Local Time::Piece Digest::MD5 Digest::SHA Getopt::Long Getopt::Std Storable Text::Wrap Text::ParseWords Term::ANSIColor Sys::Hostname Cwd Carp Encode Benchmark Config constant bigint Math::BigInt JSON::PP HTTP::Tiny Net::FTP Net::SMTP Tie::File threads Errno Fcntl".split())  # fmt: skip


def script(sh, name: str, words: list[str], io) -> int:
    """One-line programs on constants, which is how robots test for an interpreter."""
    if name == "php" and len(words) == 2 and words[0] == "-l":
        if not sh.vfs.exists(sh.path(words[1])):
            return fail(io, f"Could not open input file: {words[1]}")
        text = sh.read(words[1])[:MAX_FILE]
        if any(text.count(a) != text.count(b) for a, b in ("{}", "()", "[]")):
            return DELEGATE
        return say(io, f"No syntax errors detected in {words[1]}\n")
    if (
        name == "perl"
        and words
        and (m := re.fullmatch(r"-M([A-Za-z]\w*(?:::\w+)*)(?:=\S*)?", words[0]))
    ):
        if m[1] in CORE or not words[1:]:
            return DELEGATE
        path = m[1].replace("::", "/")
        return fail(io, f"Can't locate {path}.pm in @INC (you may need to install the {m[1]} module) (@INC contains: /etc/perl /usr/local/lib/x86_64-linux-gnu/perl/5.36.0 /usr/local/share/perl/5.36.0 /usr/lib/x86_64-linux-gnu/perl5/5.36 /usr/share/perl5 /usr/lib/x86_64-linux-gnu/perl-base /usr/lib/x86_64-linux-gnu/perl/5.36 /usr/share/perl/5.36 /usr/local/lib/site_perl).\nBEGIN failed--compilation aborted.", 2)  # fmt: skip
    flags = ("-e", "-E") if name == "perl" else ("-r",)
    if len(words) != 2 or words[0] not in flags or len(words[1]) > 5000:
        return DELEGATE
    text = words[1].strip().removeprefix("<?php").strip()
    reader = Reader(sh, io, name, text)
    if re.search(r"\b(?:system|exec|passthru|shell_exec)\b", text) and not re.fullmatch(r"\s*(?:system|exec|passthru|shell_exec)\s*\(?\s*(?:\"[^\"$@\\]*\"|'[^'\\]*')\s*\)?\s*;?\s*", text):  # fmt: skip
        return DELEGATE  # nothing is run of a program that is only half understood
    try:
        status = reader.run()
    except ValueError:
        return DELEGATE
    reader.show()
    return status


def mysql(sh, argv, io):
    """The local server as root: the few statements that tell what is there."""
    name, text, table, i = argv[0], None, io.tty_in and not io.piped, 1
    user, password = sh.user, False
    while i < len(argv):
        w = argv[i]
        if m := re.fullmatch(r"-u(.+)|--user=(.+)", w):
            user = m[1] or m[2]
        elif w in ("-u", "--user", "-e", "--execute", "-h", "--host", "-P", "-D") and i + 1 < len(argv):  # fmt: skip
            i += 1
            user = argv[i] if w in ("-u", "--user") else user
            text = argv[i] if w in ("-e", "--execute") else text
            if w in ("-h", "--host") and argv[i] not in ("localhost", "127.0.0.1"):
                return DELEGATE
        elif re.fullmatch(r"-p.*|--password.*", w):
            password = True
        elif m := re.fullmatch(r"(?:-e|--execute=)(.+)", w, re.S):
            text = m[1]
        elif w in ("-t", "--table"):
            table = True
        elif w.startswith("-") and w not in ("-N", "-s", "-B", "--batch", "--silent"):
            return DELEGATE
        i += 1
    refused = f"ERROR 1698 (28000): Access denied for user '{user}'@'localhost'"
    if password:
        refused = f"ERROR 1045 (28000): Access denied for user '{user}'@'localhost' (using password: YES)"  # fmt: skip
    if name == "mysqldump":
        refused = f"mysqldump: Got error: {refused[6:10]}: \"{refused.partition(': ')[2]}\" when trying to connect"  # fmt: skip
    if stopped(sh, "mariadb"):
        return fail(io, "ERROR 2002 (HY000): Can't connect to local server through socket '/run/mysqld/mysqld.sock' (2)")  # fmt: skip
    if sh.user != "root" or user != "root" or password:
        return fail(io, refused, 2 if name == "mysqldump" else 1)
    if name == "mysqldump":
        base = next((a for a in argv[1:] if not a.startswith("-") and a != user), "")
        if base and base not in ("mysql", "sys", "information_schema", "performance_schema"):
            return fail(io, f"mysqldump: Got error: 1049: \"Unknown database '{base}'\" when selecting the database", 2)  # fmt: skip
        return DELEGATE
    if text is None:
        if not io.tty_in and not (io.stdin or "").strip():
            return 0
        if io.tty_in:
            return DELEGATE
        text = io.stdin
    out = []
    for number_, statement in enumerate(sql_statements(text)[:50], 1):
        rows = databases(sh, statement) or answer(statement)
        if rows == ["done"]:
            continue
        if rows is None:
            return DELEGATE
        if isinstance(rows, str):
            io.out.write("".join(out))
            return fail(io, rows.replace("@", str(number_)))
        out.append(show_table(rows, table) if rows else "")
    return say(io, "".join(out))


def databases(sh, statement: str) -> list | str | None:
    """Those that the visitor made. Each is a folder, as for the real server."""
    folder = "/var/lib/mysql"
    if re.fullmatch(r"\s*show\s+(?:databases|schemas)\s*", statement, re.I):
        own = [n for n in sh.vfs.listdir(folder) if sh.vfs.is_dir(f"{folder}/{n}")] if sh.vfs.is_dir(folder) else []  # fmt: skip
        return [["Database"], *([n] for n in sorted({"information_schema", "mysql", "performance_schema", "sys", *own}))]  # fmt: skip
    m = re.fullmatch(r"\s*(create|drop|use)(?:\s+(?:database|schema))?(\s+if\s+(?:not\s+)?exists)?\s+`?(\w{1,64})`?(?:\s+(?:default\s+)?(?:character\s+set|charset|collate)\b[\w\s=]*)?\s*", statement, re.I)  # fmt: skip
    if not m or m[1].lower() != "use" and not re.match(r"\s*\w+\s+(?:database|schema)\b", statement, re.I):  # fmt: skip
        return None
    verb, name = m[1].lower(), m[3]
    there = name in ("information_schema", "mysql", "performance_schema", "sys") or sh.vfs.is_dir(f"{folder}/{name}")  # fmt: skip
    if verb == "use":
        return ["done"] if there else f"ERROR 1049 (42000) at line @: Unknown database '{name}'"
    if verb == "create":
        if there and not m[2]:
            return f"ERROR 1007 (HY000) at line @: Can't create database '{name}'; database exists"
        if not there:
            sh.vfs.mkdir(f"{folder}/{name}", "root", parents=True)
        return ["done"]
    if not there and not m[2]:
        return f"ERROR 1008 (HY000) at line @: Can't drop database '{name}'; database doesn't exist"
    if name in ("information_schema", "mysql", "performance_schema", "sys"):
        return f"ERROR 1044 (42000) at line @: Access denied for user 'root'@'localhost' to database '{name}'"  # fmt: skip
    if there:
        sh.vfs.remove(f"{folder}/{name}", "root")
    return ["done"]


def sql_statements(text: str) -> list[str]:
    text = re.sub(r"/\*.*?\*/|(?m:(?:^|\s)(?:--\s|#).*$)", " ", text, flags=re.S)
    return [s.strip() for s in re.findall(r"(?:[^;'\"]|'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\")+", text) if s.strip()]  # fmt: skip


def answer(statement: str) -> list[list[str]] | str | None:
    """Rows with their heading, an error, [] when nothing is printed, None when it is not known."""
    low = re.sub(r"\s+", " ", statement.lower())
    if low in ("show databases", "show schemas"):
        return [["Database"], ["information_schema"], ["mysql"], ["performance_schema"], ["sys"]]
    fixed_ = {"select version()": [["version()"], ["10.11.14-MariaDB-0+deb12u2"]], "select @@version": [["@@version"], ["10.11.14-MariaDB-0+deb12u2"]], "select user()": [["user()"], ["root@localhost"]], "select current_user()": [["current_user()"], ["root@localhost"]], "select database()": [["database()"], ["NULL"]], "select user,host from mysql.user": [["User", "Host"], ["mariadb.sys", "localhost"], ["mysql", "localhost"], ["root", "localhost"]]}  # fmt: skip
    fixed_ |= {"select user, host from mysql.user": fixed_["select user,host from mysql.user"]}
    if low in fixed_:
        return fixed_[low]
    if low == "show tables":
        return "ERROR 1046 (3D000) at line @: No database selected"
    if low == "flush privileges" or re.match(r"(?:grant|revoke|create user|alter user|drop user|set password|set) ", low):  # fmt: skip
        return []
    if (
        low.startswith(("create table", "alter table", "drop table"))
        and "." not in low.split("(")[0]
    ):
        return "ERROR 1046 (3D000) at line @: No database selected"
    first = low.split(" ")[0]
    if first not in "select show use create drop insert update delete alter grant revoke set flush describe desc explain lock unlock start begin commit rollback truncate rename call load optimize analyze check repair source help status with values replace kill do handler prepare execute deallocate".split():  # fmt: skip
        return f"ERROR 1064 (42000) at line @: You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '{statement[:80]}' at line 1"  # fmt: skip
    m = re.fullmatch(r"select ((?:'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"|\d{1,15}|\s|,|\bas\b|\b\w+\b)+)", statement, re.I | re.S)  # fmt: skip
    if m and not re.search(r"\bfrom\b", re.sub(r"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"", "", m[1]), re.I):  # fmt: skip
        head, row = [], []
        for item in re.findall(r"(?:[^,'\"]|'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\")+", m[1]):
            got = re.fullmatch(r"\s*('(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"|\d{1,15})\s*(?:(?:as\s+)?(\w+))?\s*", item, re.I | re.S)  # fmt: skip
            if not got:
                return None
            value = got[1] if got[1].isdigit() else re.sub(r"\\(.)|''", lambda x: x[1] or "'", got[1][1:-1])  # fmt: skip
            head.append(got[2] or value)
            row.append(value)
        return [head, row]
    m = re.match(r"(?:use|create database(?: if not exists)?|drop database(?: if exists)?|describe|desc|select .* from|insert into|update|delete from|drop table(?: if exists)?) `?([\w.]+)", low)  # fmt: skip
    if m and low.startswith(("use ", "drop database")) and m[1] not in ("mysql", "sys", "information_schema", "performance_schema"):  # fmt: skip
        return [] if "if exists" in low else f"ERROR 1049 (42000) at line @: Unknown database '{m[1]}'" if low.startswith("use ") else f"ERROR 1008 (HY000) at line @: Can't drop database '{m[1]}'; database doesn't exist"  # fmt: skip
    if m and low.startswith("use "):
        return []
    if m and "." not in m[1] and not low.startswith(("create", "use")):
        return "ERROR 1046 (3D000) at line @: No database selected"
    return None


def show_table(rows: list[list[str]], drawn: bool) -> str:
    clean = [[c.replace("\n", "\\n").replace("\t", "\\t") for c in r] for r in rows]
    if not drawn:
        return "".join("\t".join(r) + "\n" for r in clean)
    width = [max(len(r[i]) for r in clean) for i in range(len(rows[0]))]
    bar = "+" + "+".join("-" * (w + 2) for w in width) + "+\n"
    body = ["|" + "|".join(f" {c:<{w}} " for c, w in zip(r, width, strict=True)) + "|\n" for r in clean]  # fmt: skip
    return bar + body[0] + bar + "".join(body[1:]) + bar


def hook(name: str, before) -> None:
    """Ask `--version` first, for every program of the table and for the others."""

    def run(sh, argv, io):
        text = version(name, argv)
        if text is not None:
            return say(io, text, 0, name in ON_ERROR)
        return before(sh, argv, io) if before else DELEGATE

    if before:
        run.__module__ = before.__module__
    COMMANDS[name] = run


def after(first, second):
    """`second` answers what `first` leaves: here, a server on another machine, then the local one."""

    def run(sh, argv, io):
        done = first(sh, argv, io)
        return second(sh, argv, io) if done is DELEGATE else done

    return run


def register() -> None:
    for name in ("mysql", "mariadb", "mysqldump"):
        COMMANDS[name] = after(COMMANDS[name], mysql)
    names = {*VERSIONS, *COREUTILS, *UTIL_LINUX, *PROCPS, *SYSTEMD} - {"kill", "stat", "sleep", "env"}  # fmt: skip
    for name in names:
        hook(name, COMMANDS.get(name))


register()
