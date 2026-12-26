#!/bin/sh
# Closes what Docker leaves open around the containers of docker-compose.yml. As root, on the host:
#
#   sh deploy/firewall.sh on       now, and before Docker at each boot with deploy/honeypot-firewall.service
#   sh deploy/firewall.sh status   the rules, with what each one stopped; fails when they are not in force
#   sh deploy/firewall.sh off
#
# hp-front, hp-desk   may answer a connection, never open one: not to the Internet, not to a private
#                     network, not to another container, not to this machine.
# hp-out              may reach public addresses over HTTPS, and a name server. Nothing private.
# hp-inside           reaches nothing of this machine.
# Rules go by the names of the bridges, so they can be laid before the bridges exist. Nothing else of the
# machine is touched: no other container, no policy, no rule of yours. HONEY_BRIDGES changes the prefix `hp`.
set -eu
P=${HONEY_BRIDGES:-hp}
OUT="$P-OUT" IN="$P-IN"
PRIVATE4="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/3"
PRIVATE6="::/127 ::ffff:0:0/96 64:ff9b::/96 fc00::/7 fe80::/10 ff00::/8"

fail() { echo "honeypot firewall: $*" >&2; exit 1; }

# Every command below ends the script when it fails: none of them may stand in a condition or before `&&`.
rules() { # $1: private ranges. The whole of our two chains, which the kernel replaces in one go.
    echo "*filter"
    echo ":$OUT - [0:0]"
    echo ":$IN - [0:0]"
    for bridge in "$P-front" "$P-desk"; do # REPLY: what they say in a conversation that somebody else began
        echo "-A $OUT -i $bridge -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j RETURN"
        echo "-A $OUT -i $bridge -j DROP"
        echo "-A $IN -i $bridge -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j RETURN"
        echo "-A $IN -i $bridge -j DROP"
    done
    echo "-A $OUT -i $P-out -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
    echo "-A $OUT -i $P-out -p udp --dport 53 -j RETURN"
    echo "-A $OUT -i $P-out -p tcp --dport 53 -j RETURN"
    for range in $1; do
        echo "-A $OUT -i $P-out -d $range -j DROP"
    done
    echo "-A $OUT -i $P-out -p tcp --dport 443 -j RETURN"
    echo "-A $OUT -i $P-out -j DROP"
    for bridge in "$P-out" "$P-inside"; do
        echo "-A $IN -i $bridge -j DROP"
    done
    echo COMMIT
}

first() { # $1: iptables, $2: chain, $3: ours. Our chain is the first thing it goes through.
    [ "$("$1" -w -S "$2" | grep -m 1 '^-A')" = "-A $2 -j $3" ]
}

laid() { # $1: iptables
    first "$1" DOCKER-USER "$OUT" || fail "$1: DOCKER-USER does not go through our rules first"
    first "$1" INPUT "$IN" || fail "$1: INPUT does not go through our rules first"
    [ "$("$1" -w -S "$OUT" | grep -c -- '-j DROP$')" -ge 9 ] || fail "$1: rules are missing"
    [ "$("$1" -w -S "$IN" | grep -c -- '-j DROP$')" -eq 4 ] || fail "$1: rules are missing"
}

on() { # $1: iptables, $2: private ranges
    if ! "$1" -w -S DOCKER-USER >/dev/null 2>&1; then
        "$1" -w -N DOCKER-USER # Docker keeps it when it starts later
    fi
    rules "$2" | "$1-restore" -w --noflush
    for pair in "DOCKER-USER $OUT" "INPUT $IN"; do
        if ! first "$1" ${pair}; then
            "$1" -w -I ${pair% *} 1 -j "${pair#* }"
        fi
    done
    laid "$1"
}

off() { # $1: iptables
    for pair in "DOCKER-USER $OUT" "INPUT $IN"; do
        while "$1" -w -D ${pair% *} -j "${pair#* }" 2>/dev/null; do :; done
        "$1" -w -F "${pair#* }" 2>/dev/null || true
        "$1" -w -X "${pair#* }" 2>/dev/null || true
    done
}

status() { # $1: iptables
    laid "$1"
    # Docker sends what containers forward through DOCKER-USER, except with its nftables back end.
    "$1" -w -C FORWARD -j DOCKER-USER 2>/dev/null || fail "$1: Docker is stopped, or does not use DOCKER-USER"
    "$1" -w -L "$OUT" -v -n
    "$1" -w -L "$IN" -v -n
}

for tool in iptables iptables-restore; do
    command -v "$tool" >/dev/null || fail "$tool is missing: apt install iptables"
done
six=no # a machine without IPv6 has no rule to receive for it
if [ -e /proc/net/if_inet6 ]; then
    command -v ip6tables-restore >/dev/null || fail "ip6tables is missing"
    six=yes
fi

case "${1:-}" in
    on)
        on iptables "$PRIVATE4"
        if [ "$six" = yes ]; then on ip6tables "$PRIVATE6"; fi
        echo "honeypot firewall: on, checked"
        ;;
    off)
        off iptables
        if [ "$six" = yes ]; then off ip6tables; fi
        echo "honeypot firewall: off"
        ;;
    status)
        status iptables
        if [ "$six" = yes ] && ip6tables -w -S FORWARD | grep -q DOCKER; then status ip6tables; fi
        ;;
    *)
        echo "usage: firewall.sh on|off|status" >&2
        exit 2
        ;;
esac
