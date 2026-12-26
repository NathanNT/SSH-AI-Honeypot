"""awk, sed, ps, find and the other programs of a script, against what the real ones print."""

import itertools
import json
import re
import time
from pathlib import Path

import pytest

SETUP = r"""printf 'one 1 x\ntwo  2 y\nthree 3 z\ntwo 22 q\nfour 4 w\n' > /tmp/t
printf 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:d a:/usr/sbin:/usr/sbin/nologin\nbob:x:1000:1000::/home/bob:/bin/sh\n' > /tmp/p
printf '#Port 22\n#PermitRootLogin prohibit-password\n\nPermitRootLogin no\nUsePAM yes\n' > /tmp/s
printf 'a b\nc\n\n\nd e\n' > /tmp/blank; printf 'abc\naaab\n*b\n' > /tmp/abc"""
REAL = json.loads((Path(__file__).parent / "awk_sed.json").read_text("utf-8"))


@pytest.mark.parametrize("case", REAL, ids=range(len(REAL)))
def test_as_the_real_programs(sh, case):
    """awk_sed.json: lines and what mawk 1.3.4, GNU sed 4.9 and coreutils 9.4 printed for them."""
    line, wanted = case
    sh(SETUP)
    got = sh(line)
    # Errors come after the output there, and in the order of the line here.
    assert sorted(got.split("\n")) == sorted(wanted.split("\n")) and not sh.delegated


def test_what_robots_type(sh):
    assert re.fullmatch(r"[\d.]+G\n", sh("df -h | head -n 2 | awk 'FNR == 2 {print $2;}'"))
    assert sh("mkdir -p ~/.ssh/a; echo k > ~/.ssh/a/k; chmod -R go= ~/.ssh; ls -l ~/.ssh/a").endswith("k\n")  # fmt: skip
    assert "-rw-------" in sh("ls -l ~/.ssh/a/k") and "drwx------" in sh("ls -ld ~/.ssh/a")
    sh("chmod -R u=rwX,go=rX ~/.ssh")
    assert "-rw-r--r--" in sh("ls -l ~/.ssh/a/k") and "drwxr-xr-x" in sh("ls -ld ~/.ssh/a")
    sh("chown -R www-data:www-data ~/.ssh; chgrp -R deploy ~/.ssh")
    assert "www-data deploy" in sh("ls -l ~/.ssh/a/k") and "invalid user" in sh(
        "chown -R nobody2 /"
    )
    line = "sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config; grep Permit /etc/ssh/sshd_config"  # fmt: skip
    assert sh(line) == "PermitRootLogin yes\n" and not sh.delegated


def test_a_whole_disk_leaves_room_for_files(sh):
    """`chmod -R 777 /` changes what it can, without an error, and the visitor can still write."""
    assert sh("chmod -R 777 /") == "" and "drwxrwxrwx" in sh("ls -ld /etc")
    assert sh("echo a > /tmp/x; cat /tmp/x") == "a\n"


def test_processes(sh):
    rows = sh("ps aux --sort=-%cpu | head -5").splitlines()
    assert rows[0].split()[2] == "%CPU" and "mariadbd" in rows[1] and len(rows) == 5
    assert "mariadbd" in sh("ps aux --sort=-%mem | sed -n 2p")
    assert sh("ps -eo pid,comm,%cpu --sort=-%cpu | head -2").split()[:4] == ["PID", "COMMAND", "%CPU", "688"]  # fmt: skip
    pids = [int(x) for x in sh("ps -eo pid= --sort=-pid").split()]
    assert pids == sorted(pids, reverse=True) and len(pids) > 15
    assert sh("ps -p 1 -o comm=") == "init\n" and sh("ps -p 99999 -o pid=; echo $?") == "1\n"
    assert "\\_ nginx: worker" in sh("ps auxf") and "unknown sort" in sh("ps aux --sort=nope")
    assert "unknown user-defined format" in sh("ps -eo nope") and sh("pgrep -a nginx").count("\n") == 3  # fmt: skip
    assert sh("ps aux") == sh("ps -aux").replace("ps -aux", "ps aux") and not sh.delegated


UNIT = r"printf '[Unit]\nDescription=upd\n[Service]\nExecStart=/tmp/x -q\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/upd.service"  # fmt: skip


def test_a_service_of_the_visitor(sh):
    sh(UNIT)
    assert "Created symlink /etc/systemd/system/multi-user.target.wants/upd.service" in sh("systemctl daemon-reload; systemctl enable upd")  # fmt: skip
    assert "inactive (dead)" in sh("systemctl status upd") and sh("systemctl is-enabled upd") == "enabled\n"  # fmt: skip
    assert "status=203/EXEC" in sh("systemctl start upd; systemctl status upd")  # no such program
    sh("echo 'sleep 9' > /tmp/x; chmod +x /tmp/x; systemctl restart upd")
    assert "active (running)" in sh("systemctl status upd.service") and "/tmp/x -q" in sh("ps aux")
    assert "upd.service" in sh("systemctl list-units") and "upd.service" in sh("systemctl list-unit-files")  # fmt: skip
    assert "[Service]" in sh("systemctl cat upd") and "active" in sh("service upd status")
    pid = sh("systemctl show upd -p MainPID --value").strip()
    assert int(pid) > 1000 and sh(f"kill {pid}; systemctl is-active upd") == "inactive\n"
    assert "Removed" in sh("systemctl disable --now upd") and sh("systemctl is-enabled upd") == "disabled\n"  # fmt: skip
    assert "not found" in sh("rm /etc/systemd/system/upd.service; systemctl start upd")
    assert not sh.delegated


def test_a_file_that_cannot_change(sh):
    sh("echo a > /tmp/q; chattr +i /tmp/q")
    assert sh("lsattr /tmp/q") == "----i---------e------- /tmp/q\n"
    for line in ("rm -f /tmp/q", "echo b >> /tmp/q", "mv /tmp/q /tmp/r", "chmod 777 /tmp/q", "sed -i s/a/b/ /tmp/q", "rm -rf /tmp"):  # fmt: skip
        assert "Operation not permitted" in sh(line), line
    assert sh("cat /tmp/q") == "a\n" and sh("chattr -i /tmp/q; rm /tmp/q; ls /tmp") == ""
    sh("echo a > /tmp/log; chattr +a /tmp/log; echo b >> /tmp/log")
    assert sh("cat /tmp/log") == "a\nb\n" and "not permitted" in sh("echo c > /tmp/log")
    sh("mkdir /tmp/d; touch /tmp/d/a; chattr -R +i /tmp/d")
    assert "not permitted" in sh("touch /tmp/d/b") and "not permitted" in sh("rm -rf /tmp/d")


def test_find(sh):
    sh("mkdir -p /tmp/f/g; echo abc > /tmp/f/a.txt; echo > /tmp/f/g/b.pem; touch /tmp/f/e")
    assert sh("find /tmp/f -name '*.txt' -o -name '*.pem'") == "/tmp/f/a.txt\n/tmp/f/g/b.pem\n"
    assert sh("find /tmp/f -type f -exec wc -c {} \\;") == "4 /tmp/f/a.txt\n0 /tmp/f/e\n1 /tmp/f/g/b.pem\n"  # fmt: skip
    assert sh("find /tmp/f -name '*.txt' -exec grep -l abc {} +") == "/tmp/f/a.txt\n"
    assert sh("find /tmp/f -type f ! \\( -name '*.txt' -or -empty \\)") == "/tmp/f/g/b.pem\n"
    assert sh("find /tmp/f -mindepth 1 -maxdepth 1 -type d; find /tmp/f -size +2c -type f; find /tmp/f -perm 644 -mmin -5 -name e") == "/tmp/f/g\n/tmp/f/a.txt\n/tmp/f/e\n"  # fmt: skip
    assert sh("find /tmp/f -name '*.pem' -delete; find /tmp/f -type f -print0 | tr '\\0' ' '") == "/tmp/f/a.txt /tmp/f/e "  # fmt: skip
    assert "/usr/bin/sudo" in sh("find / -perm -4000 -type f 2>/dev/null") and not sh.delegated


def test_smaller_ones(sh):
    assert "uid=0(sysupd) gid=0(root)" in sh("useradd -ou 0 -g 0 -M sysupd; id sysupd")
    assert "UID 0 is not unique" in sh("useradd -u 0 other")
    assert sh("ulimit -n 65535; ulimit -n") == "65535\n"
    assert "2020" in sh("touch -d '2020-01-02' /tmp/x; ls -l /tmp/x") and sh("touch -r /tmp/x /tmp/y; stat /tmp/y | grep -c 'Modify: 2020-01-02'") == "1\n"  # fmt: skip
    assert "ether" in sh("arp -n") and "on ens18" in sh("arp -a")
    assert "Never logged in" in sh("lastlog") and "root" in sh("lastlog | grep -v Never")
    assert sh("cat /proc/sys/kernel/hostname") == "web01\n" and "Standard PC" in sh("cat /sys/class/dmi/id/product_name")  # fmt: skip
    assert "= 128" in sh("echo 128 > /proc/sys/vm/nr_hugepages; sysctl vm.nr_hugepages")
    assert "User deploy may run" in sh("sudo -l -U deploy") and "not allowed" in sh("sudo -l -U www-data")  # fmt: skip
    sh("printf '#include <stdio.h>\\nint main(void) { printf(\"ok %%d\\\\n\"); puts(\"b\"); return 3; }' > b.c; printf 'int main(){puts(\"b\");return 3;}' > a.c")  # fmt: skip
    assert sh("gcc a.c -o a; ./a; echo $?") == "b\n3\n" and sh("gcc b.c -o b; ./b; echo $?") == "0\n"  # fmt: skip
    days = list(re.findall(r"^\w+ .* (\w{3} [ \d]\d \d\d:\d\d) ", sh("last"), re.M))
    order = [time.strptime("2024 " + d, "%Y %b %d %H:%M") for d in days]
    wraps = sum(a < b for a, b in itertools.pairwise(order))
    assert len(days) >= 5 and wraps <= 1  # from the last to the first, over a new year at most
    assert sh("mkdir /tmp/m; for i in {1..900}; do echo > /tmp/m/$i; done; tar czf /tmp/m.tgz /tmp/m 2>/dev/null; tar tzf /tmp/m.tgz | wc -l") == "901\n"  # fmt: skip
    assert not sh.delegated


# --- hostile input


ENDLESS = """awk 'BEGIN{while(1)x=x "aaaaaaaa"}'
awk 'BEGIN{for(;;)i++}'
awk 'BEGIN{for(;;)a[i++]=i}'
awk 'BEGIN{x="a";for(i=0;i<99;i++)x=x x;print length(x)}'
awk 'BEGIN{printf "%999999999d", 1}'
awk 'BEGIN{x=sprintf("%5000s","");for(;;)gsub(/ /,"  ",x)}'
awk 'BEGIN{NF=99999999;$88888888=1}'
awk 'BEGIN{print 9^9^9^9, exp(9999), int(9^999), -log(0), sqrt(-1), 1/0, substr("a",9^999), sprintf("%d%c", 9^999, 9^9)}'
awk '{for(;;){$1=$1 $1}}' /etc/passwd
awk '/(a*)*(a|aa)+$/' /etc/passwd
awk '{print; print > "/tmp/o"; system("cat /tmp/o")}' /etc/passwd
seq 1 200000 | awk '{for(i=0;i<999;i++)s+=i} END{print s}'
sed ':a;ba' /etc/passwd
sed ':a;s/$/aaaa/;ta' /etc/passwd
sed ':a;G;h;ba' /etc/passwd
sed 's/.*/&&&&&&&&&&/;s/.*/&&&&&&&&&&/;s/.*/&&&&&&&&&&/;s/.*/&&&&&&&&&&/;s/.*/&&&&&&&&&&/' /etc/passwd
seq 1 200000 | sed ':a;N;$!ba;s/\\n/,/g' | wc -c
seq 1 100000 | sed -n '1!G;h;$p' | tail -1
find / -exec cat {} \\;
find / -exec find / \\;
find / -type f -exec cat {} + | wc -c
chmod -R 777 / /  / / / / / / /; chown -R deploy /; chattr -R +i /
od -v /dev/zero | tail -1
cat /dev/zero | paste - - - | wc -c
ps -eo pid$(printf ',pid%.0s' {1..9000}) | wc -c
f() { awk "BEGIN{system(\\"f\\")}"; }; f; awk 'BEGIN{system("awk \\"BEGIN{while(1);}\\"")}'"""


@pytest.mark.parametrize("line", ENDLESS.split("\n"), ids=range(ENDLESS.count("\n") + 1))
def test_a_program_that_never_ends_does(sh, line):
    began = time.process_time()
    text = sh(line)
    assert (
        time.process_time() - began < 4 and len(text) < 34_000_000
    )  # programs on a screen: see MAX_SHOWN


def test_garbage(sh):
    """Whatever is written, there is an answer and no defect."""
    import random

    dice, faults = random.Random(5), []
    sh.shell.defect = lambda where, exc: faults.append((where, exc))
    awk = ["{", "}", "(", ")", "$", "$1", "print", "printf", ",", ";", "/a/", '"x"', "1", "x", "[", "]", "++", "-", "~", "in", "for", "while", "if", "else", "=", "NR", "!", "?", ":", "getline", "length", "split", "gsub", "%", "^", "||", "BEGIN", "exit", ">", "\n", "delete", "substr", "\\"]  # fmt: skip
    sed = [*"sypdaicqnNDPhHgGxbtr{}!,/;:$0123456789~+\\&*[]().|^= \n", "/a/", "s/a/b/", "y/a/b/", "s//x/"]  # fmt: skip
    ps = ["aux", "-e", "-o", "--sort", "-f", "pid", "%cpu", "-", "=", ",", "f", "x", "1", "-p", "-C", "--forest", "k"]  # fmt: skip
    find = ["-name", "*", "-o", "!", "(", ")", "-exec", "{}", ";", "+", "-size", "-type", "f", "-perm", "-1", "/tmp", "-delete", "-print", "-mtime", "echo"]  # fmt: skip
    for tool, words in (("awk", awk), ("sed", sed), ("sed -n", sed), ("ps", ps), ("find", find), ("find /etc", find), ("od", ["-A", "x", "-t", "x1", "z", "-N", "3", "-c", "-j"]), ("systemctl", ["show", "-p", "enable", "ssh", "x", "--now", "--property", "start", "="])):  # fmt: skip
        for _ in range(250):
            made = [dice.choice(words) for _ in range(dice.randrange(1, 9))]
            quoted = [w.replace("'", "") for w in made]
            tail = " ".join(f"'{w}'" for w in quoted) if tool.split()[0] not in ("awk", "sed") else f"'{' '.join(quoted) if tool == 'awk' else ''.join(quoted)}' /etc/hosts"  # fmt: skip
            sh(f"{tool} {tail}")
    assert not faults, faults[:3]
