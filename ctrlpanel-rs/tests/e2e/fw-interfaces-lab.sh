#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The rules of a server in the field, rebuilt in a sweep container (iptables-nft, ufw installed
# and off): WireGuard's port and forwarding made by wg-quick's PostUp lines, a bond, Docker's
# chains for docker0 and a compose bridge. Dummy links stand in for the interfaces; nothing is
# routed. `undo` takes it all away again.
#   sh fw-interfaces-lab.sh [undo]
set -u
B=br-ba3139196322
if [ "${1:-}" = undo ]; then
    for t in iptables ip6tables; do
        $t -D INPUT -p udp -m udp --dport 54036 -j ACCEPT 2>/dev/null
        $t -D FORWARD -i wg0 -j ACCEPT 2>/dev/null
        $t -D FORWARD -i bond0 -o wg0 -j ACCEPT 2>/dev/null
        $t -D FORWARD -j DOCKER-USER 2>/dev/null
        $t -D FORWARD -j DOCKER-FORWARD 2>/dev/null
        for c in DOCKER-FORWARD DOCKER-BRIDGE DOCKER-CT DOCKER-INTERNAL DOCKER-USER DOCKER; do $t -F $c 2>/dev/null; done
        for c in DOCKER-FORWARD DOCKER-BRIDGE DOCKER-CT DOCKER-INTERNAL DOCKER-USER DOCKER; do $t -X $c 2>/dev/null; done
    done
    for l in wg0 bond0 docker0 $B; do ip link del $l 2>/dev/null; done
    rm -f /etc/wireguard/wg0.conf
    exit 0
fi
# dummy links, or bridges where the container can't load the dummy module
ip link add wg0 type dummy 2>/dev/null || ip link add wg0 type bridge 2>/dev/null
ip link add bond0 type dummy 2>/dev/null || ip link add bond0 type bridge 2>/dev/null
ip link add docker0 type bridge 2>/dev/null
ip link add $B type bridge 2>/dev/null
for l in wg0 bond0 docker0 $B; do ip link set $l up; done
# wg-quick's configuration, with the PostUp lines that made the WireGuard rules (applied here
# by hand: there is no tunnel)
mkdir -p /etc/wireguard
cat >/etc/wireguard/wg0.conf <<'EOF'
[Interface]
Address = 10.66.0.1/24
ListenPort = 54036
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PostUp = iptables -A INPUT -p udp --dport 54036 -j ACCEPT; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -i bond0 -o %i -j ACCEPT; ip6tables -A FORWARD -i %i -j ACCEPT
PostDown = iptables -D INPUT -p udp --dport 54036 -j ACCEPT; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -i bond0 -o %i -j ACCEPT; ip6tables -D FORWARD -i %i -j ACCEPT
EOF
chmod 600 /etc/wireguard/wg0.conf
for t in iptables ip6tables; do
    for c in DOCKER DOCKER-BRIDGE DOCKER-CT DOCKER-FORWARD DOCKER-INTERNAL DOCKER-USER; do $t -N $c 2>/dev/null; done
    $t -A FORWARD -j DOCKER-USER
    $t -A FORWARD -j DOCKER-FORWARD
    $t -A DOCKER-FORWARD -j DOCKER-CT
    $t -A DOCKER-FORWARD -j DOCKER-INTERNAL
    $t -A DOCKER-FORWARD -j DOCKER-BRIDGE
done
iptables -A INPUT -p udp --dport 54036 -j ACCEPT
iptables -A FORWARD -i wg0 -j ACCEPT
iptables -A FORWARD -i bond0 -o wg0 -j ACCEPT
ip6tables -A FORWARD -i wg0 -j ACCEPT
iptables -A DOCKER ! -i $B -o $B -j DROP
iptables -A DOCKER ! -i docker0 -o docker0 -j DROP
iptables -A DOCKER-BRIDGE -o $B -j DOCKER
iptables -A DOCKER-BRIDGE -o docker0 -j DOCKER
iptables -A DOCKER-CT -o $B -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A DOCKER-CT -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A DOCKER-FORWARD -i $B -j ACCEPT
iptables -A DOCKER-FORWARD -i docker0 -j ACCEPT
echo lab-ready
