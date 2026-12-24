#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Port forwarding and masquerading through one firewall tool, as root in a booted container with
# its own network namespace, python3 and iproute2: `ctrlpanel fw forward|masquerade|ipforward`,
# checked by connecting. Two network namespaces stand in for other machines: a client (cli,
# 10.99.0.2) on one side and a web server (srv, 10.98.0.2:8000) on the other, this container
# routing between them; a web server of its own answers on 8000 here. Checked: a forward to a
# port here (from the client); a change not kept, rolled back; a forward to the server; with the
# server's way back cut, masquerading making it answer again; everything still there after the
# tool reloads (ufw: once, not piled up); taken away, nothing answers and the extra rules (ufw's
# route rule, iptables' FORWARD accept) go too; IP forwarding off and on.
#   sh e2e-nat.sh [path to ctrlpanel] firewalld|ufw|nftables|iptables
# The tool is set up first (started, with SSH allowed); what the test changed is put back at the
# end (ufw's after.init and sysctl.conf from copies; the tool stopped again).

set -u
CP=${1:-/work/ctrlpanel}
TOOL=${2:-}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# a shell expression, run by this shell (so that it can use the functions here)
t() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
section() { echo; echo "== $1"; }
keep() { printf 'keep\n' | "$CP" fw "$@" --yes; }
nokeep() { printf 'no\n' | "$CP" fw "$@" --yes; }
timers() { systemctl list-timers --all --no-legend 'ctrlpanel-keep-*' 2>/dev/null | grep -c ctrlpanel-keep; }
listed() { "$CP" fw nat | grep -qxF "  $1"; }
# what the client gets from ADDRESS:PORT (empty when nothing answers)
page() { ip netns exec cli python3 -c "import urllib.request; print(urllib.request.urlopen('http://$1/', timeout=4).read().decode().strip())" 2>/dev/null; }
# up to 8 s for the page to come (or, with "none", to stop coming)
gets() { i=0; while [ $i -lt 16 ]; do if [ "$2" = none ]; then [ -z "$(page "$1")" ] && return 0; else [ "$(page "$1")" = "$2" ] && return 0; fi; sleep 0.5; i=$((i + 1)); done; return 1; }

case "$TOOL" in firewalld | ufw | nftables | iptables) ;; *) echo "usage: sh e2e-nat.sh CTRLPANEL firewalld|ufw|nftables|iptables"; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }

section "setup: $TOOL, a client and a server namespace"
cleanup() {
    for p in $(pgrep -f 'http.server 8000'); do kill "$p" 2>/dev/null; done
    ip netns del cli 2>/dev/null; ip netns del srv 2>/dev/null
    ip link del tnc0 2>/dev/null; ip link del tns0 2>/dev/null
}
cleanup
ip netns add cli && ip netns add srv
ip link add tnc0 type veth peer name eth0 netns cli
ip link add tns0 type veth peer name eth0 netns srv
ip address add 10.99.0.1/24 dev tnc0 && ip link set tnc0 up
ip address add 10.98.0.1/24 dev tns0 && ip link set tns0 up
for n in cli srv; do ip -n $n link set lo up; ip -n $n link set eth0 up; done
ip -n cli address add 10.99.0.2/24 dev eth0 && ip -n cli route add default via 10.99.0.1
ip -n srv address add 10.98.0.2/24 dev eth0 && ip -n srv route add default via 10.98.0.1
mkdir -p /tmp/nat-local /tmp/nat-remote
echo LOCAL-PAGE > /tmp/nat-local/index.html
echo REMOTE-PAGE > /tmp/nat-remote/index.html
(cd /tmp/nat-local && exec python3 -m http.server 8000 --bind 0.0.0.0 >/dev/null 2>&1) &
(cd /tmp/nat-remote && exec ip netns exec srv python3 -m http.server 8000 --bind 10.98.0.2 >/dev/null 2>&1) &
# http.server looks its address up in DNS before it listens (socket.getfqdn), which in a
# namespace with no resolver can take a while: wait until both listen
i=0
while ! { ss -ltn | grep -q ':8000 ' && ip netns exec srv ss -ltn | grep -q ':8000 '; } && [ $i -lt 120 ]; do sleep 0.5; i=$((i + 1)); done
case "$TOOL" in
firewalld) systemctl start firewalld; sleep 2 ;;
ufw)
    cp -p /etc/ufw/after.init /tmp/nat-after.init.orig
    cp -p /etc/ufw/sysctl.conf /tmp/nat-ufw-sysctl.orig
    ufw allow 22/tcp >/dev/null
    # a forward to a port here is checked by the input rules against the port it goes to
    ufw allow 8000/tcp >/dev/null
    ufw --force enable >/dev/null
    ;;
nftables) systemctl restart nftables ;;
iptables)
    iptables -A INPUT -p tcp --dport 22 -m comment --comment e2e-nat -j ACCEPT
    iptables -P FORWARD DROP
    ;;
esac
t "ctrlpanel sees $TOOL in charge" '"$CP" fw nat | grep -q "^NAT through $TOOL"'
t "both web servers listen" 'ss -ltn | grep -q ":8000 " && ip netns exec srv ss -ltn | grep -q ":8000 "'
t "nothing answers on 8080 yet" 'gets 10.99.0.1:8080 none'

section "a forward to a port here"
keep forward add tcp 8080 :8000 >/tmp/n1 2>&1
check "added and kept" grep -q kept..the.automatic /tmp/n1
t "listed" 'listed "forward tcp 8080 to :8000"'
t "the client gets this machine's page on 8080" 'gets 10.99.0.1:8080 LOCAL-PAGE'
case "$TOOL" in
firewalld) t "firewalld: at runtime and permanent" 'firewall-cmd --list-forward-ports | grep -q "port=8080:proto=tcp:toport=8000" && firewall-cmd --permanent --list-forward-ports | grep -q "port=8080:proto=tcp:toport=8000"' ;;
ufw) t "ufw: after.init executable, with the entry" '[ -x /etc/ufw/after.init ] && grep -q "ctrlpanel-nat: forward tcp 8080 to :8000" /etc/ufw/after.init' ;;
nftables) t "nftables: the table, and the include line" 'nft list table ip ctrlpanel_nat | grep -q "redirect to :8000" && grep -q "include \"/etc/nftables.d/ctrlpanel-nat.nft\"" /etc/nftables.conf' ;;
iptables) t "iptables: the tagged REDIRECT" 'iptables -t nat -S PREROUTING | grep -q "ctrlpanel: forward tcp 8080 to :8000.*REDIRECT"' ;;
esac
nokeep forward remove tcp 8080 :8000 >/tmp/n2 2>&1; rc=$?
t "removed, not kept: rolled back, exit 1, still answering" '[ $rc = 1 ] && listed "forward tcp 8080 to :8000" && gets 10.99.0.1:8080 LOCAL-PAGE'

section "a forward to another machine, and masquerading"
keep forward add tcp 8081 10.98.0.2:8000 >/tmp/n3 2>&1
check "added and kept" grep -q kept..the.automatic /tmp/n3
t "IPv4 forwarding is on" '[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]'
t "the client gets the server's page on 8081" 'gets 10.99.0.1:8081 REMOTE-PAGE'
case "$TOOL" in
ufw) t "ufw: the route rule lets it through" 'ufw status | grep -q "10.98.0.2 8000/tcp.*ALLOW FWD"' ;;
iptables) t "iptables: the FORWARD accept (policy DROP)" 'iptables -S FORWARD | grep -q "ctrlpanel: forward tcp 8081 to 10.98.0.2:8000.*ACCEPT"' ;;
esac
ip -n srv route del default
t "the server's way back cut: nothing answers" 'gets 10.99.0.1:8081 none'
if [ "$TOOL" = firewalld ]; then keep masquerade add >/tmp/n4 2>&1; M=masquerade; else keep masquerade add tns0 >/tmp/n4 2>&1; M="masquerade out tns0"; fi
check "masquerading added and kept" grep -q kept..the.automatic /tmp/n4
t "listed" 'listed "$M"'
t "the server answers again (it sees this machine)" 'gets 10.99.0.1:8081 REMOTE-PAGE'

section "after $TOOL reloads"
case "$TOOL" in
firewalld) firewall-cmd --reload >/dev/null ;;
ufw) ufw reload >/dev/null; ufw reload >/dev/null ;;
nftables) systemctl restart nftables ;;
iptables) iptables -t nat -S >/dev/null ;;
esac
t "still listed" 'listed "forward tcp 8080 to :8000" && listed "forward tcp 8081 to 10.98.0.2:8000" && listed "$M"'
t "still answering on 8080 and 8081" 'gets 10.99.0.1:8080 LOCAL-PAGE && gets 10.99.0.1:8081 REMOTE-PAGE'
[ "$TOOL" = ufw ] && t "ufw: one jump to each chain of ours after two reloads" '[ "$(iptables -t nat -S PREROUTING | grep -c ctrlpanel-PREROUTING)" = 1 ] && [ "$(iptables -t nat -S POSTROUTING | grep -c ctrlpanel-POSTROUTING)" = 1 ]'

section "taken away"
keep forward remove tcp 8081 10.98.0.2:8000 >/tmp/n5 2>&1
keep forward remove tcp 8080 :8000 >/tmp/n6 2>&1
if [ "$TOOL" = firewalld ]; then keep masquerade remove >/tmp/n7 2>&1; else keep masquerade remove tns0 >/tmp/n7 2>&1; fi
t "all three kept" 'grep -q kept..the.automatic /tmp/n5 && grep -q kept..the.automatic /tmp/n6 && grep -q kept..the.automatic /tmp/n7'
t "none listed" '"$CP" fw nat | grep -q "no port forward or masquerading"'
t "nothing answers on 8080 or 8081" 'gets 10.99.0.1:8080 none && gets 10.99.0.1:8081 none'
case "$TOOL" in
firewalld) t "firewalld: none permanent either" '[ -z "$(firewall-cmd --permanent --list-forward-ports)" ] && [ "$(firewall-cmd --permanent --query-masquerade)" = no ]' ;;
ufw) t "ufw: the route rule gone" '! ufw status | grep -q 10.98.0.2' ;;
nftables) t "nftables: the table gone" '! nft list table ip ctrlpanel_nat' ;;
iptables) t "iptables: the FORWARD accept gone" '! iptables -S FORWARD | grep -q ctrlpanel' ;;
esac

section "IPv4 forwarding"
"$CP" fw ipforward off --yes >/tmp/n8 2>&1
t "off: 0 now, and at boot" '[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ] && if [ "$TOOL" = ufw ]; then grep -qx "net/ipv4/ip_forward=0" /etc/ufw/sysctl.conf; else ! [ -e /etc/sysctl.d/60-ctrlpanel-ip-forward.conf ]; fi'
"$CP" fw ipforward on --yes >/tmp/n9 2>&1
t "on: 1 now, and at boot" '[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] && if [ "$TOOL" = ufw ]; then grep -qx "net/ipv4/ip_forward=1" /etc/ufw/sysctl.conf; else grep -q "net.ipv4.ip_forward = 1" /etc/sysctl.d/60-ctrlpanel-ip-forward.conf; fi'
check "no keep timer is left" [ "$(timers)" = 0 ]

section "clean up"
cleanup
case "$TOOL" in
firewalld) systemctl stop firewalld ;;
ufw) ufw --force disable >/dev/null; ufw --force reset >/dev/null 2>&1; cp -p /tmp/nat-after.init.orig /etc/ufw/after.init; cp -p /tmp/nat-ufw-sysctl.orig /etc/ufw/sysctl.conf ;;
nftables) systemctl restart nftables ;;
iptables) iptables -D INPUT -p tcp --dport 22 -m comment --comment e2e-nat -j ACCEPT; iptables -P FORWARD ACCEPT ;;
esac
echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
