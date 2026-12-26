#!/bin/sh
# Closes what Docker leaves open around the containers of docker-compose.yml. As root, on the host:
#
#   sh deploy/firewall.sh on       now, and before Docker at each boot with deploy/honeypot-firewall.service
#   sh deploy/firewall.sh status   the rules, with what each one stopped
#   sh deploy/firewall.sh off
#
# hp-front, hp-desk   may answer a connection, never open one: not to the Internet, not to a private
#                     network, not to another container, not to this machine.
# hp-out              may reach public addresses over HTTPS, and a name server. Nothing private.
# Rules go by the names of the bridges, so they can be laid before the bridges exist. Nothing else of the
# machine is touched: no other container, no policy, no rule of yours.
set -eu
CHAIN=HONEYPOT
PRIVATE4="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/3"
PRIVATE6="::/127 ::ffff:0:0/96 64:ff9b::/96 fc00::/7 fe80::/10 ff00::/8"

off() {
    for from in DOCKER-USER INPUT; do
        while "$1" -w -D "$from" -j "$CHAIN-$from" 2>/dev/null; do :; done
        "$1" -w -F "$CHAIN-$from" 2>/dev/null || true
        "$1" -w -X "$CHAIN-$from" 2>/dev/null || true
    done
}

on() {
    f="$1 -w"
    off "$1"
    $f -N DOCKER-USER 2>/dev/null || true # Docker keeps it when it starts later
    for from in DOCKER-USER INPUT; do
        $f -N "$CHAIN-$from"
        for bridge in hp-front hp-desk hp-out; do
            $f -A "$CHAIN-$from" -i "$bridge" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        done
    done
    for bridge in hp-front hp-desk; do
        $f -A "$CHAIN-DOCKER-USER" -i "$bridge" -j DROP
    done
    $f -A "$CHAIN-DOCKER-USER" -i hp-out -p udp --dport 53 -j RETURN
    $f -A "$CHAIN-DOCKER-USER" -i hp-out -p tcp --dport 53 -j RETURN
    for range in $2; do
        $f -A "$CHAIN-DOCKER-USER" -i hp-out -d "$range" -j DROP
    done
    $f -A "$CHAIN-DOCKER-USER" -i hp-out -p tcp --dport 443 -j RETURN
    $f -A "$CHAIN-DOCKER-USER" -i hp-out -j DROP
    for bridge in hp-front hp-desk hp-out; do
        $f -A "$CHAIN-INPUT" -i "$bridge" -j DROP
    done
    for from in DOCKER-USER INPUT; do
        $f -I "$from" 1 -j "$CHAIN-$from"
    done
}

each() { # a machine without IPv6 has no rule to receive for it
    "$1" iptables "$PRIVATE4"
    if command -v ip6tables >/dev/null && ip6tables -w -L INPUT -n >/dev/null 2>&1; then
        "$1" ip6tables "$PRIVATE6"
    fi
}

show() {
    "$1" -w -L "$CHAIN-DOCKER-USER" -v -n
    "$1" -w -L "$CHAIN-INPUT" -v -n
    # Laid, and really used by the two chains that Docker and the kernel go through.
    "$1" -w -C DOCKER-USER -j "$CHAIN-DOCKER-USER"
    "$1" -w -C INPUT -j "$CHAIN-INPUT"
}

case "${1:-}" in
    on) each on && echo "honeypot firewall: on" ;;
    off) each off && echo "honeypot firewall: off" ;;
    status) each show ;;
    *) echo "usage: firewall.sh on|off|status" >&2; exit 2 ;;
esac
