#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# `ctrlpanel fw rules` (rules by interface) and `fw add ... on IFACE` with each firewall in charge,
# as root in a sweep container:
#   iptables  the field server's rules (fw-interfaces-lab.sh): WireGuard's port as wg-quick's, the
#             forward rules on wg0 and bond0's tabs, Docker's on docker0's; a rule added on wg0.
#   ufw       turned on, a rule added on a dummy interface: ufw's full form, on that tab as ufw's;
#             its housekeeping rules left out of the text, listed in --json.
#   firewalld the default zone's rules; an interface in another zone refused with the reason.
#   nftables  a hand-written ruleset with iifname rules: each on its tab, the policy shown; a rule
#             added on the input chain with iifname.
#   bash e2e-fwrules.sh [path to ctrlpanel] [iptables|ufw|firewalld|nftables]
set -u
umask 022
CP=${1:-/work/ctrlpanel}
MODE=${2:-iptables}
HERE=$(dirname "$0")
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
has() { grep -q -- "$1" /tmp/r.txt && ok "$2" || { bad "$2"; sed 's/^/        /' /tmp/r.txt | head -30; }; }
. /etc/os-release
echo "$PRETTY_NAME, $MODE"
# a dummy link, or a bridge where the container can't load the dummy module
ip link add lab0 type dummy 2>/dev/null || ip link add lab0 type bridge; ip link set lab0 up

case $MODE in
iptables)
    sh "$HERE/fw-interfaces-lab.sh" >/dev/null
    "$CP" fw rules >/tmp/r.txt 2>&1
    has "accept.*udp.*port 54036.*wg-quick (wg0.conf)" "all interfaces: the WireGuard port, wg-quick's"
    has "policy accept INPUT (IPv4 and IPv6)" "  INPUT's policy, once for both families"
    has "4+6.*Docker" "  Docker's jumps, once for both families"
    "$CP" fw rules wg0 >/tmp/r.txt 2>&1
    has "in wg0.*wg-quick" "wg0: the forward rule wg-quick made"
    has "in bond0 out wg0" "  and the bond's rule out to it"
    "$CP" fw rules docker0 >/tmp/r.txt 2>&1
    has "drop.*in !docker0 out docker0.*Docker" "docker0: Docker's isolation rule"
    "$CP" fw rules --json >/tmp/r.txt 2>&1
    python3 -c "import json; d=json.load(open('/tmp/r.txt')); assert 'wg0' in d['interfaces'] and d['rules']" && ok "--json: interfaces and rules" || bad "--json"
    # every rule change waits for "keep" (typed, or the change rolls back)
    echo keep | "$CP" fw add allow 2222 tcp on wg0 --yes >/tmp/a.txt 2>&1
    iptables -S INPUT | grep -q -- "-i wg0 -p tcp .*--dport 2222" && ok "fw add on wg0: -i wg0" || bad "fw add on wg0: $(tail -3 /tmp/a.txt | tr '\n' ' ')"
    "$CP" fw rules wg0 >/tmp/r.txt 2>&1
    has "port 2222 in wg0.*ctrlpanel" "  on wg0's tab, ctrlpanel's"
    n=$("$CP" fw 2>/dev/null | grep "2222" | head -1 | awk '{print $1}')
    echo keep | "$CP" fw delete "$n" --yes >/dev/null 2>&1
    iptables -S INPUT | grep -q 2222 && bad "deleted" || ok "deleted again"
    sh "$HERE/fw-interfaces-lab.sh" undo
    ;;
ufw)
    ufw --force enable >/dev/null 2>&1 && ok "ufw on" || bad "ufw enable"
    echo keep | "$CP" fw add allow 2222 tcp on lab0 --yes >/tmp/a.txt 2>&1
    ufw show added | grep -q "allow in on lab0 to any port 2222 proto tcp" && ok "fw add on lab0: ufw's full form" || bad "ufw add: $(tail -3 /tmp/a.txt | tr '\n' ' ')"
    "$CP" fw rules lab0 >/tmp/r.txt 2>&1
    has "port 2222 in lab0.*ufw" "  on lab0's tab, ufw's"
    "$CP" fw rules >/tmp/r.txt 2>&1
    has "automatic rules of ufw or firewalld left out" "ufw's housekeeping rules left out of the text"
    "$CP" fw rules --json | python3 -c "import json,sys; d=json.load(sys.stdin); a=[r for r in d['rules'] if r['automatic']]; assert a, 'none'; print(len(a))" >/tmp/n.txt 2>&1 && ok "  and in --json ($(cat /tmp/n.txt) of them)" || bad "--json automatic: $(cat /tmp/n.txt)"
    ufw delete allow in on lab0 to any port 2222 proto tcp >/dev/null 2>&1
    ufw --force disable >/dev/null 2>&1
    ;;
firewalld)
    systemctl is-active --quiet firewalld || systemctl start firewalld
    systemctl is-active --quiet firewalld && ok "firewalld running" || bad "firewalld"
    firewall-cmd -q --zone=internal --change-interface=lab0 2>/dev/null
    "$CP" fw add allow 2222 tcp on lab0 --dry-run >/tmp/a.txt 2>&1
    grep -q "zone internal" /tmp/a.txt && ok "an interface in another zone: refused, with the zone" || bad "firewalld other zone: $(tail -3 /tmp/a.txt | tr '\n' ' ')"
    firewall-cmd -q --zone=internal --remove-interface=lab0 2>/dev/null
    echo keep | "$CP" fw add allow 2222 tcp on lab0 --yes >/tmp/a.txt 2>&1
    firewall-cmd --list-ports | grep -q 2222/tcp && ok "an interface in the default zone: the port in the zone" || bad "firewalld add: $(tail -3 /tmp/a.txt | tr '\n' ' ')"
    "$CP" fw rules >/tmp/r.txt 2>&1
    has "2222.*firewalld" "fw rules: the zone's port, firewalld's"
    firewall-cmd -q --remove-port=2222/tcp; firewall-cmd -q --permanent --remove-port=2222/tcp
    ;;
nftables)
    cat >/tmp/lab.nft <<'EOF'
table inet labfw {
    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        iifname "lo" accept
        iifname "lab0" tcp dport 22 accept comment "ssh on the lab link"
        iifname "eth*" udp dport 53 accept
    }
}
EOF
    nft -f /tmp/lab.nft && ok "a hand-written ruleset loaded" || bad "nft -f"
    "$CP" fw rules >/tmp/r.txt 2>&1
    has "policy drop input" "all interfaces: the drop policy"
    has "established,related" "  the state rule"
    "$CP" fw rules lab0 >/tmp/r.txt 2>&1
    has "port 22 in lab0" "lab0: its ssh rule"
    has "ssh on the lab link" "  with its comment"
    "$CP" fw rules eth0 >/tmp/r.txt 2>&1
    has "port 53 in eth\*" "eth0: the eth* rule applies to it"
    echo keep | "$CP" fw add allow 2222 tcp on lab0 --yes >/tmp/a.txt 2>&1
    nft list chain inet labfw input | grep -q 'iifname "lab0" tcp dport 2222 accept' && ok "fw add on lab0: iifname" || bad "nft add: $(tail -3 /tmp/a.txt | tr '\n' ' ')"
    nft delete table inet labfw
    ;;
esac
ip link del lab0 2>/dev/null
echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
