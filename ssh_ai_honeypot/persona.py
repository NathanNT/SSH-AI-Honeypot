"""The machine the visitor believes to be on: a small Debian 12 web server.

Every command (local emulation and model prompt alike) reads its facts from here,
so `uname`, `/proc/version`, `/etc/os-release` and the model cannot disagree.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .config import Settings
from .vfs import Node, Vfs

KERNEL = "6.1.0-40-amd64"
KERNEL_BUILD = "#1 SMP PREEMPT_DYNAMIC Debian 6.1.153-1 (2025-09-20)"
CPU_MODEL = "Intel(R) Xeon(R) Gold 6230 CPU @ 2.10GHz"
CPU_COUNT = 2
MEM_KB = 4018032
DAY = 86400

BASE_USERS = [
    ("root", 0, 0, "root", "/root", "/bin/bash"),
    ("daemon", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin"),
    ("bin", 2, 2, "bin", "/bin", "/usr/sbin/nologin"),
    ("sys", 3, 3, "sys", "/dev", "/usr/sbin/nologin"),
    ("sync", 4, 65534, "sync", "/bin", "/bin/sync"),
    ("games", 5, 60, "games", "/usr/games", "/usr/sbin/nologin"),
    ("man", 6, 12, "man", "/var/cache/man", "/usr/sbin/nologin"),
    ("lp", 7, 7, "lp", "/var/spool/lpd", "/usr/sbin/nologin"),
    ("mail", 8, 8, "mail", "/var/mail", "/usr/sbin/nologin"),
    ("news", 9, 9, "news", "/var/spool/news", "/usr/sbin/nologin"),
    ("www-data", 33, 33, "www-data", "/var/www", "/usr/sbin/nologin"),
    ("backup", 34, 34, "backup", "/var/backups", "/usr/sbin/nologin"),
    ("nobody", 65534, 65534, "nobody", "/nonexistent", "/usr/sbin/nologin"),
    ("_apt", 42, 65534, "", "/nonexistent", "/usr/sbin/nologin"),
    ("systemd-network", 998, 998, "systemd Network Management", "/", "/usr/sbin/nologin"),
    ("messagebus", 100, 107, "", "/nonexistent", "/usr/sbin/nologin"),
    ("sshd", 101, 65534, "", "/run/sshd", "/usr/sbin/nologin"),
    ("mysql", 102, 110, "MySQL Server,,,", "/nonexistent", "/bin/false"),
    ("deploy", 1000, 1000, "Deploy,,,", "/home/deploy", "/bin/bash"),
]

# (pid, user, tty, stat, cpu, mem, vsz, rss, command)
PROCESSES = [
    (1, "root", "?", "Ss", "0.0", "0.3", 168140, 13104, "/sbin/init"),
    (2, "root", "?", "S", "0.0", "0.0", 0, 0, "[kthreadd]"),
    (3, "root", "?", "I<", "0.0", "0.0", 0, 0, "[rcu_gp]"),
    (12, "root", "?", "S", "0.0", "0.0", 0, 0, "[ksoftirqd/0]"),
    (13, "root", "?", "I", "0.0", "0.0", 0, 0, "[rcu_preempt]"),
    (48, "root", "?", "S", "0.0", "0.0", 0, 0, "[kswapd0]"),
    (231, "root", "?", "Ss", "0.0", "0.4", 49172, 16212, "/lib/systemd/systemd-journald"),
    (256, "root", "?", "Ss", "0.0", "0.1", 26780, 6620, "/lib/systemd/systemd-udevd"),
    (498, "message+", "?", "Ss", "0.0", "0.1", 9128, 4940, "/usr/bin/dbus-daemon --system"),
    (501, "root", "?", "Ss", "0.0", "0.1", 25380, 7848, "/lib/systemd/systemd-logind"),
    (512, "root", "?", "Ss", "0.0", "0.0", 6608, 2672, "/usr/sbin/cron -f"),
    (571, "root", "?", "Ss", "0.0", "0.2", 15432, 9216, "sshd: /usr/sbin/sshd -D [listener]"),
    (604, "root", "?", "Ss", "0.0", "0.0", 10376, 1764, "nginx: master process /usr/sbin/nginx"),
    (605, "www-data", "?", "S", "0.0", "0.1", 11180, 4508, "nginx: worker process"),
    (606, "www-data", "?", "S", "0.0", "0.1", 11180, 4512, "nginx: worker process"),
    (688, "mysql", "?", "Ssl", "0.1", "5.6", 1352716, 226540, "/usr/sbin/mariadbd"),
]

BIN = """bash sh dash cat chgrp chmod chown cp date dd df dir dmesg dnsdomainname domainname echo
egrep false fgrep findmnt fuser grep gunzip gzip hostname ip journalctl kill less ln login loginctl
ls lsblk mkdir mknod mktemp more mount mountpoint mv nano netstat networkctl ping ps pwd rbash
readlink rm rmdir run-parts sed ss stty su sync systemctl tar tempfile touch true umount uname vdir
which zcat zgrep apt apt-cache apt-get apt-key ar arch as awk base32 base64 basename bc bunzip2
busybox bzip2 c++ cc chage chattr chfn chsh cksum clear cmp comm cpp crontab curl cut diff dircolors
dirname dpkg dpkg-deb dpkg-query du editor env expand expr factor file find flock fmt fold free g++
gawk gcc getconf getent git gpasswd gpg groups head hexdump hostid hostnamectl iconv id install
ionice ipcs join last lastb lastlog ld ldd link locale localectl logger logname look lsattr lscpu
lsipc lslocks lslogins lsmem lsns lsof lspci lsusb make man mariadb mawk md5sum mesg mkfifo mysql
mysqldump namei nc newgrp nice nl nohup nproc nsenter objdump od openssl passwd paste patch perl pgrep
php pidof pinky pkill pmap pr printenv printf prlimit python3 realpath renice reset rev rsync runcon
scp screen script seq setsid sftp sha1sum sha224sum sha256sum sha512sum shred shuf slabtop sleep
socat sort split ssh ssh-add ssh-agent ssh-keygen ssh-keyscan stat stdbuf strace strings sudo sum
tac tail taskset tee test time timedatectl timeout top toupper tr truncate tsort tty uniq unlink
unshare unxz unzip update-alternatives uptime users vi vim vim.tiny vmstat w wall watch wc wget whereis who
whoami xargs xxd xz yes zdump zip"""
SBIN = """adduser addgroup agetty arp blkid chpasswd chroot cron deluser depmod dhclient ethtool fdisk
fsck getty groupadd groupdel groupmod halt hwclock ifconfig ifdown ifup init insmod ip6tables iptables
iptables-save ldconfig logrotate losetup lsmod mkfs mkfs.ext4 mkswap modinfo modprobe nft nginx
nologin pam-auth-update parted poweroff reboot rmmod route runlevel service shutdown sshd swapoff
swapon sysctl tcpdump traceroute useradd userdel usermod visudo vipw visudo zramctl"""
BIN_NAMES = sorted(set(BIN.split()))
SBIN_NAMES = sorted(set(SBIN.split()))


def stable_int(text: str, low: int, high: int) -> int:
    """Deterministic pseudo-random integer: the same input always gives the same answer."""
    value = int.from_bytes(hashlib.sha256(text.encode("utf-8", "replace")).digest()[:8], "big")
    return low + value % (high - low + 1)


@dataclass
class Persona:
    settings: Settings
    world: object | None = None  # a World, when the decoys share a fictional company
    boot_time: float = 0.0
    base: dict[str, Node] = field(default_factory=dict)
    near: dict[str, str] | None = None  # the neighbours, for a persona rebuilt without its world

    def __post_init__(self) -> None:
        self.hostname = self.settings.hostname
        self.private_ip = self.settings.private_ip
        self.domain = self.settings.domain
        if self.world:
            from .world import ADDRESSES, DOMAIN

            self.hostname, self.domain = self.settings.world_host, DOMAIN
            self.private_ip = ADDRESSES[self.hostname]
        self.gateway = self.private_ip.rsplit(".", 1)[0] + ".1"
        self.mac = "bc:24:11:" + ":".join(
            f"{stable_int(self.hostname + str(i), 0, 255):02x}" for i in range(3)
        )
        if not self.boot_time:
            # Stable for a given quarter, so that uptime grows between two visits.
            quarter = int(time.time() // (90 * DAY)) * 90 * DAY
            self.boot_time = quarter - stable_int(self.hostname, 11, 60) * DAY - 5321
        self.base = self._build()
        if self.world:
            self._furnish()

    def _furnish(self) -> None:
        """Add the company's accounts and files to the plain Debian machine."""
        stamp = self.boot_time - 60 * DAY
        passwd = [x for x in self.base["/etc/passwd"].content.splitlines() if ":1000:" not in x]
        for login, uid, name in self.world.users(self.hostname):
            passwd.append(f"{login}:x:{uid}:{uid}:{name},,,:/home/{login}:/bin/bash")
            self.base[f"/home/{login}"] = Node("dir", "", 0o755, login, login, stamp)
        self.base["/etc/passwd"] = Node("file", "\n".join(passwd) + "\n", 0o644, mtime=stamp)
        for path, item in self.world.files(self.hostname).items():
            parts = path.strip("/").split("/")[:-1]
            for i in range(1, len(parts) + 1):
                folder = "/" + "/".join(parts[:i])
                self.base.setdefault(folder, Node("dir", "", 0o755, mtime=stamp))
            self.base[path] = Node("file", item.content, item.mode, item.owner, item.owner, stamp)

    def neighbours(self) -> dict[str, str]:
        """The other machines of the fictional company, by name."""
        if self.near is not None:
            return self.near
        if not self.world:
            return {}
        from .world import ADDRESSES

        return ADDRESSES

    # --- the same machine in a worker, which must not know the seed of the company nor any key
    def facts(self) -> dict:
        s = self.settings
        return {"hostname": self.hostname, "domain": self.domain, "private_ip": self.private_ip, "boot_time": self.boot_time, "near": self.neighbours(), "public_ip": s.public_ip, "prompt": s.prompt, "max_sleep": s.max_sleep}  # fmt: skip

    @classmethod
    def rebuilt(cls, facts: dict, base: dict[str, Node]) -> Persona:
        names = ("hostname", "domain", "private_ip", "public_ip", "prompt", "max_sleep")
        made = cls(Settings(**{n: facts[n] for n in names}), None, facts["boot_time"])
        made.base, made.near = base, facts["near"]
        return made

    # --- identity strings
    @property
    def uname(self) -> dict[str, str]:
        return {
            "s": "Linux",
            "n": self.hostname,
            "r": KERNEL,
            "v": KERNEL_BUILD,
            "m": "x86_64",
            "o": "GNU/Linux",
        }

    def motd(self) -> str:
        if self.settings.welcome:
            return self.settings.welcome.replace("\\n", "\n").replace("\\r", "")
        return self.base["/run/motd.dynamic"].content + self.base["/etc/motd"].content

    def summary(self) -> str:
        """Facts for the model prompt. Static per process: a good cacheable prefix."""
        return (
            f"Hostname: {self.hostname} (FQDN {self.hostname}.{self.domain})\n"
            "OS: Debian GNU/Linux 12 (bookworm), x86_64, KVM guest\n"
            f"Kernel: Linux {self.hostname} {KERNEL} {KERNEL_BUILD} x86_64 GNU/Linux\n"
            f"CPU: {CPU_COUNT} x {CPU_MODEL}; RAM {MEM_KB} kB; no swap; no GPU\n"
            "Disk: /dev/sda1 ext4 40G mounted on /, 12G used\n"
            "Network: see `network` in the request\n"
            "Listening: 22/tcp sshd, 80/tcp and 443/tcp nginx 1.22.1, 127.0.0.1:3306 mariadb 10.11\n"
            "Running services: ssh, nginx, mariadb, cron, dbus, systemd-journald, systemd-logind\n"
            "Installed: python 3.11.2, perl 5.36.0, gcc 12.2.0, php 8.2, git 2.39.5, openssl 3.0.17\n"
            "Not installed: docker, kubectl, node, java, go, nmap, masscan, ufw, fail2ban\n"
            "Human users: see `users` in the request. Timezone UTC."
        )

    def sysctls(self) -> dict[str, str]:
        """The settings of the kernel, as `sysctl` and /proc/sys show them."""
        p = self
        return {"kernel.hostname": p.hostname, "kernel.ostype": "Linux", "kernel.osrelease": KERNEL, "kernel.version": KERNEL_BUILD, "kernel.pid_max": "4194304", "kernel.threads-max": "30861", "kernel.panic": "0", "kernel.randomize_va_space": "2", "kernel.dmesg_restrict": "1", "kernel.kptr_restrict": "0", "kernel.yama.ptrace_scope": "0", "kernel.unprivileged_bpf_disabled": "2", "kernel.unprivileged_userns_clone": "1", "fs.file-max": "9223372036854775807", "fs.nr_open": "1048576", "fs.inotify.max_user_watches": "28698", "vm.swappiness": "60", "vm.nr_hugepages": "0", "vm.overcommit_memory": "0", "vm.max_map_count": "65530", "net.core.somaxconn": "4096", "net.core.rmem_max": "212992", "net.core.wmem_max": "212992", "net.ipv4.ip_forward": "0", "net.ipv4.tcp_syncookies": "1", "net.ipv4.icmp_echo_ignore_all": "0", "net.ipv4.ip_local_port_range": "32768\t60999", "net.ipv4.conf.all.rp_filter": "0", "net.ipv4.tcp_congestion_control": "cubic", "net.ipv6.conf.all.disable_ipv6": "0"}  # fmt: skip

    # --- filesystem
    def new_vfs(self, username: str) -> Vfs:
        vfs = Vfs(self.base)
        self.ensure_user(vfs, username)
        return vfs

    def ensure_user(self, vfs: Vfs, username: str) -> None:
        """The account used to log in must exist, with a home, in /etc/passwd."""
        node = vfs.peek("/etc/passwd")
        if node is None or node.kind != "file":
            return  # an earlier visit removed it: nothing to add to
        passwd = node.content
        if not any(line.startswith(username + ":") for line in passwd.splitlines()):
            home = f"/home/{username}"
            stamp = self.boot_time - 40 * DAY
            vfs.overlay[home] = Node("dir", "", 0o755, username, username, stamp)
            vfs.mark(home)
            for name in (".bashrc", ".profile", ".bash_logout"):
                src = self.base[f"/etc/skel/{name}"]
                vfs.overlay[f"{home}/{name}"] = Node(
                    "file", src.content, 0o644, username, username, stamp
                )
                vfs.mark(f"{home}/{name}")
            uid = 1001 + passwd.count("\n") - len(BASE_USERS)
            line = f"{username}:x:{uid}:{uid}:,,,:{home}:/bin/bash\n"
            origin = node.origin if node.sent else ""
            vfs.overlay["/etc/passwd"] = Node("file", passwd + line, 0o644, "root", "root", stamp, origin=origin)  # fmt: skip
            vfs.mark("/etc/passwd")

    def cpuinfo(self) -> str:
        flags = (
            "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx "
            "fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon rep_good "
            "nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 "
            "x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm avx2 avx512f"
        )
        out = []
        for n in range(CPU_COUNT):
            rows = [
                ("processor\t", n),
                ("vendor_id\t", "GenuineIntel"),
                ("cpu family\t", 6),
                ("model\t\t", 85),
                ("model name\t", CPU_MODEL),
                ("stepping\t", 7),
                ("microcode\t", "0x1"),
                ("cpu MHz\t\t", "2095.078"),
                ("cache size\t", "16384 KB"),
                ("physical id\t", 0),
                ("siblings\t", CPU_COUNT),
                ("core id\t\t", n),
                ("cpu cores\t", CPU_COUNT),
                ("apicid\t\t", n),
                ("fpu\t\t", "yes"),
                ("cpuid level\t", 13),
                ("wp\t\t", "yes"),
                ("flags\t\t", flags),
                ("bogomips\t", "4190.15"),
                ("clflush size\t", 64),
                ("cache_alignment\t", 64),
                ("address sizes\t", "40 bits physical, 48 bits virtual"),
            ]
            out.append("".join(f"{k}: {v}\n" for k, v in rows) + "power management:\n\n")
        return "".join(out)

    def _build(self) -> dict[str, Node]:
        host, fs = self.hostname, {}
        installed = self.boot_time - 210 * DAY

        def d(path, mode=0o755, owner="root", group=None, age=0.0):
            fs[path] = Node("dir", "", mode, owner, group or owner, installed + age)

        def f(path, content, mode=0o644, owner="root", group=None, age=0.0, **kw):
            fs[path] = Node("file", content, mode, owner, group or owner, installed + age, **kw)

        def link(path, target):
            fs[path] = Node("link", "", 0o777, "root", "root", installed, len(target), target)

        d("/")
        for name in """boot dev etc etc/apt etc/apt/sources.list.d etc/cron.d etc/cron.daily
        etc/cron.hourly etc/cron.weekly etc/default etc/init.d etc/network etc/nginx
        etc/nginx/sites-available etc/nginx/sites-enabled etc/mysql etc/profile.d etc/skel etc/ssh
        etc/ssl etc/sudoers.d etc/systemd etc/systemd/system home media mnt opt proc proc/net
        proc/sys run srv sys usr usr/bin usr/sbin usr/lib usr/lib64 usr/local usr/local/bin
        usr/local/sbin usr/share usr/src usr/include var var/backups var/cache var/lib var/local
        var/log var/log/nginx var/mail var/opt var/spool var/spool/cron var/www var/www/html
        dev/pts dev/shm run/lock""".split():
            d("/" + name)
        for name in ("tmp", "var/tmp", "dev/shm"):
            d("/" + name, 0o1777)
        d("/root", 0o700)
        d("/root/.ssh", 0o700)
        d("/lost+found", 0o700)
        d("/var/spool/cron/crontabs", 0o1730, "root", "crontab")
        d("/home/deploy", 0o755, "deploy")
        d("/home/deploy/.ssh", 0o700, "deploy")
        d("/usr/lib/openssh")
        f("/usr/lib/openssh/sftp-server", "", 0o755, size=80176, binary=True)
        link("/bin", "usr/bin")
        link("/sbin", "usr/sbin")
        link("/lib", "usr/lib")
        link("/lib64", "usr/lib64")
        link("/var/run", "/run")
        link("/vmlinuz", f"boot/vmlinuz-{KERNEL}")
        link("/initrd.img", f"boot/initrd.img-{KERNEL}")
        f(f"/boot/vmlinuz-{KERNEL}", "", size=8218560, binary=True)
        f(f"/boot/initrd.img-{KERNEL}", "", size=39452105, binary=True)
        f(f"/boot/config-{KERNEL}", "", size=259574, binary=True)
        for dev in ("null", "zero", "random", "urandom", "tty", "full"):
            f(f"/dev/{dev}", "", 0o666, size=0)
        for dev in ("sda", "sda1"):
            f(f"/dev/{dev}", "", 0o660, "root", "disk", size=0)

        for names, folder in ((BIN_NAMES, "/usr/bin"), (SBIN_NAMES, "/usr/sbin")):
            for name in names:
                size = stable_int("bin" + name, 14, 420) * 1024 + stable_int(name, 0, 1023)
                f(f"{folder}/{name}", "", 0o755, size=size, binary=True)

        passwd = "".join(f"{n}:x:{u}:{g}:{c}:{h}:{s}\n" for n, u, g, c, h, s in BASE_USERS)
        f("/etc/passwd", passwd)
        shadow = "".join(
            f"{u[0]}:{'$y$j9T$' + hashlib.sha256((host + u[0]).encode()).hexdigest()[:22] + '$' + hashlib.sha256((u[0] + host).encode()).hexdigest()[:43] if u[0] in ('root', 'deploy') else '*'}:20230:0:99999:7:::\n"
            for u in BASE_USERS
        )
        f("/etc/shadow", shadow, 0o640, "root", "shadow")
        f(
            "/etc/group",
            "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:\ntty:x:5:\ndisk:x:6:\n"
            "mail:x:8:\nsudo:x:27:deploy\nwww-data:x:33:\nshadow:x:42:\nusers:x:100:\n"
            "nogroup:x:65534:\ncrontab:x:105:\nssh:x:108:\nmysql:x:110:\ndeploy:x:1000:\n",
        )
        f("/etc/hostname", host + "\n")
        f(
            "/etc/hosts",
            f"127.0.0.1\tlocalhost\n127.0.1.1\t{host}.{self.domain}\t{host}\n\n"
            "# The following lines are desirable for IPv6 capable hosts\n"
            "::1     localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\n"
            "ff02::2 ip6-allrouters\n",
        )
        f("/etc/debian_version", "12.12\n")
        f(
            "/etc/os-release",
            'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\n'
            'VERSION_ID="12"\nVERSION="12 (bookworm)"\nVERSION_CODENAME=bookworm\nID=debian\n'
            'HOME_URL="https://www.debian.org/"\nSUPPORT_URL="https://www.debian.org/support"\n'
            'BUG_REPORT_URL="https://bugs.debian.org/"\n',
        )
        f("/etc/issue", "Debian GNU/Linux 12 \\n \\l\n\n")
        f("/etc/issue.net", "Debian GNU/Linux 12\n")
        f(
            "/etc/motd",
            "\nThe programs included with the Debian GNU/Linux system are free software;\n"
            "the exact distribution terms for each program are described in the\n"
            "individual files in /usr/share/doc/*/copyright.\n\n"
            "Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\n"
            "permitted by applicable law.\n",
        )
        f("/run/motd.dynamic", f"Linux {host} {KERNEL} {KERNEL_BUILD} x86_64\n")
        f("/etc/resolv.conf", f"nameserver {self.gateway}\nsearch {self.domain}\n")
        f("/etc/timezone", "Etc/UTC\n")
        f("/etc/machine-id", hashlib.sha256(("mid" + host).encode()).hexdigest()[:32] + "\n")
        f("/etc/shells", "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n")
        f(
            "/etc/fstab",
            "# <file system> <mount point> <type> <options> <dump> <pass>\n"
            "UUID=3f1d3a52-8f1c-4a53-9d55-0b1d1c1f7d8e / ext4 errors=remount-ro 0 1\n",
        )
        f(
            "/etc/crontab",
            "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n"
            "17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"
            "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n"
            "47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n",
        )
        f(
            "/etc/apt/sources.list",
            "deb http://deb.debian.org/debian bookworm main non-free-firmware\n"
            "deb http://security.debian.org/debian-security bookworm-security main non-free-firmware\n"
            "deb http://deb.debian.org/debian bookworm-updates main non-free-firmware\n",
        )
        f(
            "/etc/network/interfaces",
            "source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\n"
            f"allow-hotplug ens18\niface ens18 inet static\n\taddress {self.private_ip}/24\n"
            f"\tgateway {self.gateway}\n",
        )
        f(
            "/etc/ssh/sshd_config",
            "Include /etc/ssh/sshd_config.d/*.conf\n\n#Port 22\nPermitRootLogin yes\n"
            "PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\n"
            "X11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\n"
            "Subsystem\tsftp\t/usr/lib/openssh/sftp-server\n",
        )
        f(
            "/etc/sudoers",
            "Defaults\tenv_reset\nDefaults\tmail_badpass\n\nroot\tALL=(ALL:ALL) ALL\n"
            "%sudo\tALL=(ALL:ALL) NOPASSWD: ALL\n",
            0o440,
        )
        site = (
            "server {\n\tlisten 80 default_server;\n\troot /var/www/html;\n"
            "\tindex index.html;\n\tserver_name _;\n\n"
            "\tlocation / {\n\t\ttry_files $uri $uri/ =404;\n\t}\n}\n"
        )
        f("/etc/nginx/sites-available/default", site)
        link("/etc/nginx/sites-enabled/default", "/etc/nginx/sites-available/default")
        f(
            "/etc/nginx/nginx.conf",
            "user www-data;\nworker_processes auto;\npid /run/nginx.pid;\n\n"
            "events {\n\tworker_connections 768;\n}\n\nhttp {\n\tinclude /etc/nginx/mime.types;\n"
            "\taccess_log /var/log/nginx/access.log;\n\terror_log /var/log/nginx/error.log;\n"
            "\tinclude /etc/nginx/sites-enabled/*;\n}\n",
        )
        f(
            "/var/www/html/index.html",
            "<!DOCTYPE html>\n<html>\n<head><title>Maintenance</title></head>\n"
            "<body><h1>Site en maintenance</h1></body>\n</html>\n",
        )
        f("/var/log/nginx/access.log", "", 0o640, "www-data", "adm")
        f("/var/log/nginx/error.log", "", 0o640, "www-data", "adm")
        when = datetime.fromtimestamp(self.boot_time, UTC)
        lines = [
            f"{when + timedelta(minutes=m, seconds=s):%b %e %H:%M:%S} {host} {text}\n"
            for m, s, text in (
                (
                    0,
                    8,
                    "systemd[1]: Started cron.service - Regular background program processing daemon.",
                ),
                (0, 9, "systemd[1]: Started ssh.service - OpenBSD Secure Shell server."),
                (
                    0,
                    9,
                    "systemd[1]: Started nginx.service - A high performance web server and a reverse proxy server.",
                ),
                (0, 12, "systemd[1]: Started mariadb.service - MariaDB 10.11 database server."),
                (17, 1, "CRON[1204]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)"),
            )
        ]
        f("/var/log/syslog", "".join(lines), 0o640, "root", "adm", age=200 * DAY)
        f("/var/log/auth.log", f"{when + timedelta(seconds=9):%b %e %H:%M:%S} {host} sshd[571]: Server listening on 0.0.0.0 port 22.\n", 0o640, "root", "adm", age=200 * DAY)  # fmt: skip
        f("/var/log/dpkg.log", "", 0o644, age=200 * DAY)
        for log in ("lastlog", "wtmp", "btmp"):
            size = stable_int("log" + log, 20000, 900000)
            f(f"/var/log/{log}", "", 0o640, "root", "adm", size=size, binary=True, age=200 * DAY)
        bashrc = (
            "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
            "case $- in\n    *i*) ;;\n      *) return;;\nesac\n\nHISTCONTROL=ignoreboth\n"
            "HISTSIZE=1000\nHISTFILESIZE=2000\nalias ls='ls --color=auto'\n"
        )
        profile = '# ~/.profile\nif [ -n "$BASH_VERSION" ]; then\n    . "$HOME/.bashrc"\nfi\n'
        for folder, owner in (("/etc/skel", "root"), ("/root", "root"), ("/home/deploy", "deploy")):
            f(f"{folder}/.bashrc", bashrc, owner=owner)
            f(f"{folder}/.profile", profile, owner=owner)
        f("/etc/skel/.bash_logout", "# ~/.bash_logout\n")
        f(
            "/home/deploy/.bash_history",
            "sudo systemctl reload nginx\ncd /var/www/html\nls -la\nsudo apt update\nexit\n",
            0o600,
            "deploy",
        )
        f("/root/.bash_history", "apt update\napt upgrade -y\nreboot\n", 0o600)
        f("/home/deploy/.ssh/authorized_keys", "", 0o600, "deploy")

        # /proc: static parts here, the changing ones are computed by the commands.
        f(
            "/proc/version",
            f"Linux version {KERNEL} (debian-kernel@lists.debian.org) "
            "(gcc-12 (Debian 12.2.0-14+deb12u1) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) "
            f"{KERNEL_BUILD}\n",
            0o444,
        )
        f("/proc/cpuinfo", self.cpuinfo(), 0o444)
        f(
            "/proc/cmdline",
            f"BOOT_IMAGE=/boot/vmlinuz-{KERNEL} root=UUID=3f1d3a52-8f1c-4a53-9d55-0b1d1c1f7d8e ro quiet\n",
            0o444,
        )
        f(
            "/proc/filesystems",
            "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tdevtmpfs\n\text4\n",
            0o444,
        )
        f(
            "/proc/mounts",
            "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
            "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
            "udev /dev devtmpfs rw,nosuid,relatime,size=1980692k,nr_inodes=495173,mode=755,inode64 0 0\n"
            "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0\n"
            "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=401804k,mode=755,inode64 0 0\n"
            "/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 0\n"
            "tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0\n",
            0o444,
        )
        d("/proc/1", 0o555)
        d("/proc/self", 0o555)
        for pid, name in (("1", "systemd"), ("self", "bash")):
            line = "/sbin/init\0" if pid == "1" else "-bash\0"
            f(f"/proc/{pid}/cmdline", line, 0o444)
            f(f"/proc/{pid}/comm", name + "\n", 0o444)
            f(f"/proc/{pid}/cgroup", "0::/init.scope\n" if pid == "1" else "0::/user.slice/user-0.slice/session-4.scope\n", 0o444)  # fmt: skip
            f(f"/proc/{pid}/status", f"Name:\t{name}\nUmask:\t0022\nState:\tS (sleeping)\nThreads:\t1\n", 0o444)  # fmt: skip
        f("/proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
          "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 17342 1 0000000000000000 100 0 0 10 0\n"
          "   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18120 1 0000000000000000 100 0 0 10 0\n", 0o444)  # fmt: skip
        f(
            "/proc/net/route",
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
            0o444,
        )
        for key, value in self.sysctls().items():
            path = "/proc/sys/" + key.replace(".", "/")
            folder = path.rpartition("/")[0]
            for n in range(3, folder.count("/") + 1):
                fs.setdefault("/".join(folder.split("/")[: n + 1]), Node("dir", "", 0o555, "root", "root", installed))  # fmt: skip
            f(path, value + "\n", 0o644, size=0)
        for folder in ("/sys/class", "/sys/class/dmi", "/sys/class/dmi/id", "/sys/class/net", "/sys/class/net/ens18", "/sys/class/net/lo"):  # fmt: skip
            d(folder, 0o755)
        for name, value in (("sys_vendor", "QEMU"), ("product_name", "Standard PC (i440FX + PIIX, 1996)"), ("product_version", "pc-i440fx-8.1"), ("bios_vendor", "SeaBIOS"), ("bios_version", "rel-1.16.2-0-gea1b7a073390-prebuilt.qemu.org"), ("bios_date", "04/01/2014"), ("chassis_vendor", "QEMU"), ("chassis_type", "1")):  # fmt: skip
            f(f"/sys/class/dmi/id/{name}", value + "\n", 0o444, size=4096)
        for name in ("meminfo", "uptime", "loadavg", "stat"):
            f(f"/proc/{name}", "", 0o444, size=0)
        return fs

    def dynamic_file(self, path: str) -> str | None:
        """Content of files that change at every read."""
        up = max(1.0, time.time() - self.boot_time)
        if path == "/proc/uptime":
            return f"{up:.2f} {up * 1.96:.2f}\n"
        if path == "/proc/loadavg":
            return f"{self.load()} 1/142 {self.next_pid()}\n"
        if path == "/proc/meminfo":
            m = self.memory()
            return "".join(
                f"{k + ':':<16}{v:>8} kB\n"
                for k, v in (
                    ("MemTotal", MEM_KB),
                    ("MemFree", m["free"]),
                    ("MemAvailable", m["available"]),
                    ("Buffers", 71204),
                    ("Cached", m["cache"] - 71204),
                    ("SwapCached", 0),
                    ("SwapTotal", 0),
                    ("SwapFree", 0),
                )
            )
        if path == "/proc/stat":
            t = int(up * 100)
            return f"cpu  {t // 90} 0 {t // 140} {t * 2} 1200 0 340 0 0 0\nbtime {int(self.boot_time)}\n"
        return None

    # --- changing figures, smooth in time
    def memory(self) -> dict[str, int]:
        jitter = stable_int(f"mem{int(time.time() // 20)}", 0, 9000)
        used, cache = 612480 + jitter, 1483264
        return {
            "total": MEM_KB,
            "used": used,
            "cache": cache,
            "free": MEM_KB - used - cache,
            "available": MEM_KB - used - 96000,
        }

    def load(self) -> str:
        slot = int(time.time() // 30)
        return " ".join(
            f"0.{stable_int(f'{k}{slot // div}', 0, 14):02d}"
            for k, div in (("a", 1), ("b", 5), ("c", 15))
        )

    def next_pid(self) -> int:
        return 20000 + int(time.time() // 3) % 9000

    def now(self) -> datetime:
        return datetime.now(UTC)
