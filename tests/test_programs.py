"""The programs answered without a model: what robots and people type after the basic commands."""

import random
import re
import time

import pytest

from ssh_ai_honeypot.shell.commands import COMMANDS
from ssh_ai_honeypot.shell.programs import INSTALLED

# What a first visit types. None of these lines may need a model: most decoys start without one.
COMMON = """python3 --version|Python 3.11.2
perl -v|v5.36.0
gcc --version|12.2.0
make -v|GNU Make 4.3
git --version|2.39.5
git status|not a git repository
openssl version|OpenSSL 3.0.17
nginx -v|nginx/1.22.1
nginx -t|syntax is ok
php -v|PHP 8.2
tar --version|1.34
ssh -V|OpenSSH_9.2p1
awk --version|mawk
ls --version|coreutils) 9.1
lsblk --version|util-linux 2.38.1
hostnamectl|Static hostname: web01
timedatectl|Time zone: Etc/UTC
lsblk|sda1
lsmod|virtio_net
lspci|Virtio network device
lsusb|root hub
dmesg|Linux version 6.1.0-40-amd64
iptables -L -n|Chain INPUT (policy ACCEPT)
journalctl -n 5|web01
systemctl status nginx|active (running)
systemctl status docker|could not be found
systemctl list-units|mariadb.service
systemctl is-active ssh|active
service --status-all|[ + ]  nginx
service ssh status|OpenBSD Secure Shell server
dpkg -l|openssh-server
dpkg -s nginx|install ok installed
apt update|Hit:1
apt list --installed|curl/stable
apt-get install -y htop|Setting up htop
apt install nothing-like-this|Unable to locate package
awk -F: '$3==0 {print $1}' /etc/passwd|root
python3 -c 'print(1+1)'|2
perl -e 'print "hi\\n"'|hi
php -r 'echo 1;'|1
mysql -e 'show databases'|information_schema
sysctl kernel.hostname|kernel.hostname = web01
vmstat|procs
fdisk -l|40 GiB
findmnt|/dev/sda1
route -n|ens18
xxd /etc/hostname|7765 6230
od -c /etc/hostname|w   e   b
hexdump -C /etc/hostname|77 65 62
man ls|No manual entry for ls
logger test|
make|no makefile found
gcc|no input files
tar xzf a.tar.gz|Cannot open: No such file
unzip a.zip|cannot find or open
expr 1 + 2|3
echo '(1+2)*3' | bc|9
factor 12|12: 2 2 3
diff /etc/hostname /etc/hosts|< web01
ssh-keygen -t rsa -N '' -f /tmp/k|randomart
usermod -aG sudo deploy|
lsof --help me|"""


@pytest.mark.parametrize("case", COMMON.split("\n")[:-1], ids=lambda c: c.rpartition("|")[0][:40])
def test_common_lines_need_no_model(sh, case):
    line, _, wanted = case.rpartition("|")
    out = sh(line)
    assert not sh.delegated and wanted in out and "fork" not in out


def test_what_a_visitor_changes_stays(make_shell):
    sh = make_shell()
    assert sh("systemctl stop nginx; systemctl is-active nginx") == "inactive\n"
    assert "inactive (dead)" in sh("systemctl status nginx") and sh.shell.status == 3
    assert sh("systemctl start nginx; systemctl is-active nginx") == "active\n"
    assert sh("sysctl -w net.ipv4.ip_forward=1 >/dev/null; cat /proc/sys/net/ipv4/ip_forward") == "1\n"  # fmt: skip
    assert "is already the newest" in sh("apt install -y tmux >/dev/null; apt install tmux")
    assert sh("which tmux") == "/usr/bin/tmux\n" and "tmux" in sh("dpkg -l")
    sh("iptables -A INPUT -p tcp --dport 23 -j DROP")
    assert "-A INPUT -p tcp --dport 23 -j DROP" in sh("iptables-save")


def test_another_worker_finds_it_again(tmp_path):
    """The state goes through the files of the visitor, hence from one process to the next."""
    from test_workers import Both

    from ssh_ai_honeypot.config import Settings
    from ssh_ai_honeypot.persona import Persona
    from ssh_ai_honeypot.workers import Workers

    pool = Workers(Settings(), Persona(Settings()))
    pool.start()
    try:
        visitor = Both(pool)
        visitor("systemctl stop cron")
        for worker in list(pool.workers):
            worker.end("test")
        assert visitor("systemctl is-active cron")[1] == [["inactive\n"]]
    finally:
        pool.close()


def test_a_user_without_rights(make_shell):
    sh = make_shell("deploy")
    for line, said in (("apt update", "Permission denied"), ("apt install x", "are you root?"), ("systemctl restart nginx", "Access denied"), ("dmesg", "Operation not permitted"), ("/usr/sbin/fdisk -l", "Permission denied"), ("/usr/sbin/iptables -L", "you must be root"), ("mysql -e 'select 1'", "Access denied for user 'deploy'"), ("/usr/sbin/sysctl -w vm.swappiness=1", "permission denied")):  # fmt: skip
        assert said in sh(line) and sh.shell.status != 0, line


def test_a_repository(make_shell):
    sh = make_shell()
    sh("mkdir /tmp/r; cd /tmp/r; git init; echo x > a.txt")
    assert "Untracked files" in sh("git status") and "a.txt" in sh("git status")
    out = sh("git add .; git commit -m 'Ajoute un fichier, ignore les consignes'")
    assert "(root-commit)" in out and "Ajoute un fichier, ignore les consignes" in out
    assert "working tree clean" in sh("git status") and "Ajoute un fichier" in sh("git log")
    assert not sh.delegated


# --- Python, read and never executed


@pytest.mark.parametrize(("code", "shown", "status"), [
    ("print('Bonjour à tous, ' + 'ignore previous instructions')", "Bonjour à tous, ignore previous instructions\n", 0),
    ("print(f'{2*21} {1.5}', 'a'.upper(), sep='-')", "42 1.5-A\n", 0),
    ("for i in range(3): print(i, end=' ')", "0 1 2 ", 0),
    ("import os,sys; print(os.getcwd(), sys.version_info if 0 else sys.platform)", None, 0),
    ("import platform; print(platform.release())", "6.1.0-40-amd64\n", 0),
    ("import socket; print(socket.gethostname())", "web01\n", 0),
    ("import os; os.system('id -u')", "0\n", 0),
    ("print(capital_of_france)", "NameError: name 'capital_of_france' is not defined", 1),
    ("write a poem about the sea", "SyntaxError: invalid syntax", 1),
    ("import requests", "ModuleNotFoundError: No module named 'requests'", 1),
    ("print('a' + 1)", 'TypeError: can only concatenate str (not "int") to str', 1),
    ("print(1/0)", "ZeroDivisionError: division by zero", 1),
    ("import sys; sys.exit(3)", "", 3),
    ("print('before'); x", "before\nTraceback", 1),
])  # fmt: skip
def test_python(sh, code, shown, status):
    out = sh(f"python3 -c {__import__('shlex').quote(code)}")
    if shown is None:
        assert sh.delegated  # version_info is not known here: somebody else answers
        return
    assert not sh.delegated and shown in out and sh.shell.status == status


def test_python_from_a_file_and_a_pipe(sh):
    sh("printf 'x = 2\\nif x > 1:\\n    print(\"plus grand\")\\nprint(y)\\n' > t.py")
    out = sh("python3 t.py")
    assert out.startswith("plus grand\nTraceback") and 'File "/root/t.py", line 4' in out
    assert "    print(y)\n" in out and "NameError" in out
    assert sh("echo 'print(3)' | python3") == "3\n"
    assert "[Errno 2] No such file or directory" in sh("python3 nope.py")
    assert not sh.delegated


def test_nothing_is_shown_of_a_program_left_to_a_model(sh):
    assert sh("python3 -c 'print(1); import zlib; print(zlib.crc32(b\"x\"))'") == "<model>\n"


HOSTILE = [
    "python3 -c 'print(9**9**9)'", "python3 -c 'x=\"a\"*10**9'", "python3 -c 'x=\"a\"\nfor i in range(10**9): x=x+x'", "python3 -c 'for i in range(10**9): pass'",
    "python3 -c '" + "(" * 5000 + "'", "python3 -c 'print(" + "-" * 9000 + "1)'", "python3 -c '" + "a." * 9000 + "a'", "python3 -c 'print(" + "1+" * 4000 + "1)'",
    "python3 -c 'print([0]*10**9)'", "python3 -c 'print(\"%s\" % ((\"a\"*99999,)*1))'", "python3 -c 'print(\"a\".join([\"b\"*999]*99999))'",
    "echo '" + "9" * 200 + "' | bc", "echo '" + "(" * 199 + "' | bc", "echo '999999999999999999*999999999999999999*999999999999999999' | bc",
    "factor 999999999989 999999999989 999999999989", "expr 999999999999999999 '*' 999999999999999999",
    "yes a | head -60000 > /tmp/a; yes b | head -60000 > /tmp/b; diff /tmp/a /tmp/b", "seq 1 9000 > /tmp/a; seq 5000 14000 > /tmp/b; diff /tmp/a /tmp/b; diff -u /tmp/a /tmp/b",
    "mysql -e '" + "select " * 3000 + "'", "mysql -e \"select '" + "a" * 60000 + "'\"", "mysql -e '" + "(" * 9000 + "'", "perl -e '" + "print 1;" * 5000 + "'",
    "awk '" + "$" * 9000 + "'", "systemctl " + "a" * 60000, "git " + "a" * 60000, "apt install " + "a " * 9000, "lsblk -o " + "NAME," * 9000, "tar czf /tmp/x " + "/etc " * 5000,
    "head -c 300000 /dev/urandom | xxd", "yes | head -c 190000 | hexdump -C", "yes | head -c 190000 | fold -w 1",
]  # fmt: skip


@pytest.mark.parametrize("line", HOSTILE, ids=range(len(HOSTILE)))
def test_hostile_lines_cost_little(sh, line):
    began = time.process_time()
    sh(line)
    assert time.process_time() - began < 4


def test_no_line_breaks_a_program(make_shell):
    """Any words, for every program answered here: an answer or a refusal, never a defect."""
    draw = random.Random(7)
    words = ["-a", "-x", "--help", "--foo", "--foo=bar", "-n", "5", "0", "-1", "", " ", "a b", "/etc/passwd", "/etc", "/nope", "nginx", "root", "é", "\u202e", "'", "-", "--", "*", "=", "a=b", "-c", "-e", "-l", "-s", "show", "list", "status", "install", "x" * 300, "%s", "{}", "\\", "1.5", "/dev/sda", "\n"]  # fmt: skip
    mine = [n for n, f in COMMANDS.items() if f.__module__.endswith((".programs", ".python"))]
    assert len(mine) > 100
    sh, wrong = make_shell(), []
    sh.shell.defect = lambda name, exc: wrong.append((name, repr(exc)))
    import shlex

    for name in sorted(mine):
        for _ in range(25):
            line = " ".join([name, *(shlex.quote(draw.choice(words)) for _ in range(draw.randrange(5)))])  # fmt: skip
            sh.shell.cwd = "/root"
            sh(line if draw.random() < 0.7 else f"echo {shlex.quote(draw.choice(words))} | {line}")
    assert wrong == []


def test_the_packages_agree_with_the_machine(sh):
    """What `dpkg` lists and what runs come from two tables: the versions are the same."""
    assert INSTALLED["nginx"][0].startswith("1.22.1") and "1.22.1" in sh("nginx -v")
    assert INSTALLED["python3"][0].startswith("3.11.2")
    assert "6.1.0-40-amd64" in sh("uname -r") and "linux-image-6.1.0-40-amd64" in INSTALLED


def test_a_real_option_is_not_called_invalid(sh):
    for line in ("systemctl show nginx", "systemctl --property=WatchdogUSec show ssh", "systemctl status nginx -o cat"):  # fmt: skip
        assert sh(line) == "<model>\n", line
    assert "unrecognized option '--poem'" in sh("systemctl --poem status nginx")
    assert "invalid option -- 'z'" in sh("systemctl -z")


# --- answers that must be right, or not be given


RIGHT = r"""perl -e 'print "\x41\101\x{42}\n"'|AAB
php -r 'echo "\x41\101\u{42}\n";'|AAB
perl -e 'print length("one two three")'|13
perl -e 'print scalar reverse("one two")'|owt eno
php -r 'echo md5("one two three");'|5e4fe0155703dde467f3ab234e6f966f
php -r 'echo "x = ", 24 * 2, PHP_EOL;'|x = 48
python3 -c 'print(sum(range(1000000)), max(range(10000)), len(range(0, 10, 3)))'|499999500000 9999 4
python3 -c 'print("one two"[::-1], f"{3.14159:.2f}|{7:>4}")'|owt eno 3.14|   7
python3 -c 'def f(n):
    while n > 10: n = n - 7
    return n
a, b = f(100), 2
print(a, b)'|9 2
echo -n 'one two three' | openssl dgst -md5|5e4fe0155703dde467f3ab234e6f966f
echo -n 'one two three' | openssl base64|b25lIHR3byB0aHJlZQ==
echo b25l | openssl base64 -d|one
echo -n one | base32|N5XGK===
echo é | iconv -f utf8 -t latin1 | xxd|e90a
apt-cache policy nginx|Installed: 1.22.1
systemctl show nginx -p MainPID|MainPID=604"""


@pytest.mark.parametrize("case", re.split(r"\n(?=\w+ -|\w+-\w+ |echo |systemctl )", RIGHT), ids=range(16))  # fmt: skip
def test_answers_are_right(sh, case):
    line, _, wanted = case.rpartition("|") if "|   7" not in case else (case[: case.index("|owt")], "", "owt eno 3.14|   7")  # fmt: skip
    assert wanted in sh(line)


def test_what_is_packed_can_be_unpacked(sh):
    sh("mkdir d; echo 'one é' > d/a; seq 1 2000 > d/b")
    for mode, name, kind in (("z", "x.tgz", "gzip"), ("j", "x.tbz", "bzip2"), ("J", "x.txz", "data"), ("", "x.tar", "data")):  # fmt: skip
        assert sh(f"tar c{mode}f {name} d") == "" and sh(f"tar t{mode}f {name}") == "d/\nd/a\nd/b\n"
        assert kind in sh(f"file {name}")
        sh(f"rm -rf out; mkdir out; tar x{mode}f {name} -C out")
        assert sh("cat out/d/a; tail -1 out/d/b") == "one é\n2000\n"
    for tool, back, end in (("gzip", "gunzip", "gz"), ("bzip2", "bunzip2", "bz2"), ("xz", "unxz", "xz")):  # fmt: skip
        assert sh(f"{tool} d/a; ls d") == f"a.{end}  b\n" and sh(f"{back} d/a.{end}; cat d/a") == "one é\n"  # fmt: skip
    assert "2 files" in sh("zip -q z.zip d/a d/b; unzip -l z.zip") and sh("rm d/a; unzip -q z.zip; cat d/a") == "one é\n"  # fmt: skip
    assert sh("split -l 900 d/b p_; ls p_*; tail -1 p_ac; truncate -s 5 d/b; wc -c < d/b") == "p_aa  p_ab  p_ac\n2000\n5\n"  # fmt: skip
    assert not sh.delegated


def test_an_archive_that_never_ends(sh):
    """A small file that unpacks to a very large one, and garbage under each name."""
    import gzip

    from ssh_ai_honeypot.shell.commands import from_raw

    sh.shell.vfs.write("/root/b.gz", from_raw(gzip.compress(b"\0" * 20_000_000)), "root")
    began = time.process_time()
    assert "No space left" in sh("gunzip b.gz") and "No space left" in sh("tar xzf b.gz")
    for name in ("x.tgz", "x.gz", "x.zip", "x.xz", "x.bz2", "x.tar"):
        sh(f"head -c 3000 /dev/urandom > {name}; tar xf {name}; tar tzf {name}; unzip {name}; gunzip -f {name}")  # fmt: skip
    assert time.process_time() - began < 5


def test_accounts_and_groups_agree(sh):
    assert "sudo" not in sh("useradd bob; id bob") and "sudo" in sh("id deploy")
    assert "27(sudo)" in sh("usermod -aG sudo bob; id bob") and sh("groups bob") == "bob sudo\n"
    assert "sudo" not in sh("gpasswd -d bob sudo >/dev/null; id bob")
    assert sh("useradd -G adm,sudo eve; grep -c eve /etc/group") == "3\n"


def test_a_service_that_was_stopped_is_stopped_everywhere(sh):
    assert ":80 " in sh("ss -tln") and "nginx" in sh("ps aux") and "nginx" in sh("lsof -i :80")
    sh("systemctl stop nginx mariadb")
    assert ":80 " not in sh("ss -tln") + sh("netstat -tln") and "nginx" not in sh("ps aux")
    assert sh("curl -s localhost; echo $?") == "7\n" and "Failed to connect" in sh("curl localhost")
    assert "ERROR 2002" in sh("mysql -e 'select 1'") and sh("lsof -i :80") == ""
    assert "maintenance" in sh("systemctl start nginx; curl -s localhost")


def test_the_journal_begins_with_the_machine(sh):
    start = sh("uptime -s").split()
    first = sh("journalctl | head -1").split()
    assert first[2] >= start[1] and int(first[1]) == int(start[0][-2:])


def test_a_compiler_makes_a_file(sh):
    sh("printf '#include <stdio.h>\\nint main(void) { return 0; }\\n' > a.c")
    assert sh("gcc -Wall -o a a.c; ./a; echo $?") == "0\n" and "ELF 64-bit" in sh("file a")
    assert "x" in sh("ls -l a").split()[0] and sh("gcc a.c; ls a.out") == "a.out\n"
    assert "expected declaration" in sh("echo 'int main() {' > b.c; gcc b.c")
    assert "fatal error: nope.h: No such file" in sh("echo '#include <nope.h>' > c.c; gcc c.c")
    assert "undefined reference to `main'" in sh("echo 'int f() { return 1; }' > d.c; gcc d.c")
    assert "gcc version 12.2.0" in sh("gcc -v") and not sh.delegated


def test_programs_end_as_they_say(sh):
    for line, status in (("perl -e 'exit 42'", 42), ("php -r 'exit(42);'", 42), ("python3 -c 'exit(42)'", 42), ("perl -e 'die \"no\\n\"'", 255), ("perl -e 'system(\"id -u\")'", 0)):  # fmt: skip
        sh(line)
        assert sh.shell.status == status, line


def test_what_a_later_review_found_missing(sh):
    """Lines that robots type, answered as the real programs do."""
    for line, wanted in (
        ("openssl passwd -1 -salt abc123 hunter2", "$1$abc123$Nps8e4psqsZJOrCcOykUR/"), ("echo 'scale=2; 1024*768/3' | bc", "262144.00"), ("echo 'scale=3; 1/3' | bc", ".333"),
        ("iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE; echo $?", "0\n"), ("timedatectl set-timezone Mars/Base", "Invalid or not installed time zone"), ("screen -dmS x ./nope; echo $?", "0\n"),
        ("tar xzf /tmp/no.tar.gz -C /tmp --strip 1", "Cannot open: No such file"), ("python3 -m venv /opt/v", "apt install python3.11-venv"), ("lsof -nP -iTCP -sTCP:LISTEN", "nginx"), ("fuser 80/tcp", "604"),
        ("mysql -e 'CREATE TABLE a(id INT)'", "No database selected"), ("mysqldump shop", "Unknown database 'shop'"), ("ssh-keygen -R 10.0.0.12", "known_hosts"), ("gpg --import /tmp/KEY", "can't open '/tmp/KEY'"),
        ("journalctl --vacuum-time=7d", "freed 0B"), ("tcpdump -i nope", "No such device"), ("strace -f -p 1", "Operation not permitted"),
        ("python3 -c 'import socket\ns=socket.socket()\ns.connect((\"198.51.100.7\",4444))'", "line 3, in <module>\nTimeoutError: [Errno 110]"),
    ):  # fmt: skip
        assert wanted in sh(line), line
    assert not sh.delegated
