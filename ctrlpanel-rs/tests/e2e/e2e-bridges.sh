#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Bridges and bonds through the tool ctrlpanel picks for new configurations, as root on a booted
# test system: `ctrlpanel net bridge|bond ...` and `ctrlpanel net remove`, then what the kernel
# has (/sys/class/net: the device, its ports, STP, the bond's mode and link monitoring, the
# addresses) and what ctrlpanel shows. A member that has a configuration of its own (made with
# `ctrlpanel net add` first) loses its address to the bridge. Each change: kept, and not kept
# (rolled back: the device gone, or back with its ports). Bonds where the kernel has the bonding
# driver; elsewhere their configuration from a dry run.
#   sh e2e-bridges.sh [path to ctrlpanel] [expected tool]
# The expected tool (NetworkManager, netplan, systemd-networkd, ifupdown, ifupdown2) is checked
# against ctrlpanel's choice, so a run on a box with several tools tests the one it means to.
# veth pairs stand in for network cards.

set -u
CP=${1:-/work/ctrlpanel}
WANT=${2:-}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
t() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
keep() { printf 'keep\n' | "$CP" net "$@" --yes; }
nokeep() { printf 'no\n' | "$CP" net "$@" --yes; }
link() { ip link show "$1" >/dev/null 2>&1 || { ip link add "$1" type veth peer name "x$1"; ip link set "x$1" up; }; }
# wait up to 15 s for a shell condition
wait_for() { i=0; while ! eval "$1" >/dev/null 2>&1 && [ $i -lt 60 ]; do sleep 0.25; i=$((i + 1)); done; eval "$1" >/dev/null 2>&1; }
ports() { ls "/sys/class/net/$1/brif" 2>/dev/null | tr '\n' ' ' | sed 's/ $//'; }
slaves() { cat "/sys/class/net/$1/bonding/slaves" 2>/dev/null; }
has_addr() { ip -o -4 addr show dev "$1" 2>/dev/null | grep -q " $2 "; }
no_addr() { ! ip -o -4 addr show dev "$1" 2>/dev/null | grep -q " inet "; }
gone() { ! ip link show "$1" >/dev/null 2>&1; }
free() { [ ! -e "/sys/class/net/$1/master" ]; }
shows() { "$CP" net show "$1" | grep -qF "$2"; }
timers() { systemctl list-timers --all --no-legend 'ctrlpanel-keep-*' 2>/dev/null | grep -c ctrlpanel-keep; }

tool=$("$CP" net | sed -n 's/.*new configurations go to //p' | head -1)
echo "== new configurations go to: ${tool:-nothing}"
if [ -n "$WANT" ] && [ "$tool" != "$WANT" ]; then
    echo "  SKIP  expected $WANT"
    exit 2
fi
for n in tb1 tb2 tb3; do link $n; done
modprobe bonding 2>/dev/null
[ -d /sys/module/bonding ] && BOND=1 || BOND=0

echo "-- a member with an address of its own"
if [ "$tool" = NetworkManager ]; then
    # NetworkManager may race to give a new veth an automatic DHCP profile: a profile of its own
    nmcli connection add type ethernet ifname tb2 con-name tb2 ipv4.method manual ipv4.addresses 10.91.0.2/24 >/tmp/b0 2>&1
    nmcli --wait 20 connection up tb2 >>/tmp/b0 2>&1
else
    keep add tb2 static 10.91.0.2/24 >/tmp/b0 2>&1
fi
t "tb2 configured with 10.91.0.2/24" 'wait_for "has_addr tb2 10.91.0.2/24"'

echo "-- bridge br7 of tb1 and tb2, static, kept"
keep bridge br7 tb1 tb2 static 10.91.0.5/24 >/tmp/b1 2>&1
t "kept" 'grep -q kept..the.automatic /tmp/b1'
t "br7 has tb1 and tb2 as ports" 'wait_for "[ \"\$(ports br7)\" = \"tb1 tb2\" ]"'
t "br7 has 10.91.0.5/24" 'wait_for "has_addr br7 10.91.0.5/24"'
t "tb2 lost its own address" 'wait_for "no_addr tb2"'
t "STP is off" '[ "$(cat /sys/class/net/br7/bridge/stp_state)" = 0 ]'
t "the plan said tb2 loses its addressing" 'grep -qE "tb2 lose(s its| their) own addressing" /tmp/b1'
t "net show br7: bridge of tb1, tb2" 'shows br7 "bridge of tb1, tb2"'
t "net show tb1: in br7" 'shows tb1 "in       br7"'
t "net lists br7 as a static bridge, tb2 in br7" '"$CP" net | grep -E "^br7 .* bridge static" && "$CP" net | grep -E "^tb2 .* in br7"'
"$CP" net set tb1 dhcp --dry-run >/tmp/b2 2>&1; rc=$?
t "addresses on a port are refused" '[ $rc != 0 ] && grep -q "tb1 is in br7: addresses go on br7" /tmp/b2'
"$CP" net bridge br9 tb1 dhcp --dry-run >/tmp/b3 2>&1; rc=$?
t "a port can't join a second bridge" '[ $rc != 0 ] && grep -q "tb1 is in br7 already" /tmp/b3'

echo "-- bridge br8 of tb3, not kept"
nokeep bridge br8 tb3 static 10.93.0.5/24 >/tmp/b4 2>&1; rc=$?
t "rolled back, exit 1" '[ $rc = 1 ] && grep -q "rolling back" /tmp/b4'
t "br8 is gone, tb3 is free" 'wait_for "gone br8" && free tb3'
t "no keep timer left" '[ "$(timers)" = 0 ]'

echo "-- removing br7, not kept"
nokeep remove br7 >/tmp/b5 2>&1; rc=$?
t "rolled back, exit 1" '[ $rc = 1 ]'
t "br7 is back with both ports and its address" 'wait_for "[ \"\$(ports br7)\" = \"tb1 tb2\" ] && has_addr br7 10.91.0.5/24"'

echo "-- removing br7, kept"
keep remove br7 >/tmp/b6 2>&1
t "kept" 'grep -q kept..the.automatic /tmp/b6'
t "br7 is gone" 'wait_for "gone br7"'
t "tb1 and tb2 are free" 'wait_for "free tb1 && free tb2"'
t "the plan said the members are left unconfigured" 'grep -q "tb1, tb2 are left without a configuration" /tmp/b6'
case $tool in
    NetworkManager | systemd-networkd) t "tb2's own configuration applies again: 10.91.0.2/24" 'wait_for "has_addr tb2 10.91.0.2/24"' ;;
esac

echo "-- a bridge with no ports and no address (for VMs), kept and removed"
# ifupdown2 marks a bridge without ports by bridge-vlan-aware no, which needs a kernel with
# bridge VLAN filtering
if [ "$tool" = ifupdown2 ] && ! { ip link add e2evf type bridge vlan_filtering 0 2>/dev/null && ip link del e2evf; }; then
    keep bridge br9 none >/tmp/b7 2>&1; rc=$?
    t "this kernel has no bridge VLAN filtering: refused by ifreload, rolled back" '[ $rc != 0 ] && wait_for "gone br9"'
else
keep bridge br9 none >/tmp/b7 2>&1
t "br9 exists, with no ports and no IPv4 address" 'grep -q kept..the.automatic /tmp/b7 && wait_for "[ -d /sys/class/net/br9/bridge ]" && [ -z "$(ports br9)" ] && no_addr br9'
keep remove br9 >/tmp/b8 2>&1
t "removed" 'grep -q kept..the.automatic /tmp/b8 && wait_for "gone br9"'
fi

echo "-- refusals"
"$CP" net bridge br9 lo dhcp --dry-run >/tmp/b9 2>&1; rc=$?
t "the loopback interface" '[ $rc != 0 ] && grep -q loopback /tmp/b9'
"$CP" net bond bond9 dhcp --dry-run >/tmp/b9 2>&1; rc=$?
t "a bond with no member" '[ $rc != 0 ] && grep -q "at least one member" /tmp/b9'
"$CP" net bond bond9 tb1 mode fastest dhcp --dry-run >/tmp/b9 2>&1; rc=$?
t "an unknown bond mode" '[ $rc != 0 ] && grep -q "the bond mode is one of" /tmp/b9'
"$CP" net bridge tb3 tb1 dhcp --dry-run >/tmp/b9 2>&1; rc=$?
t "a name already in use" '[ $rc != 0 ] && grep -q "already an interface tb3" /tmp/b9'

if [ $BOND = 1 ]; then
    echo "-- bond bond7 of tb1 and tb3, active-backup, kept"
    keep bond bond7 tb1 tb3 mode active-backup static 10.92.0.5/24 >/tmp/c1 2>&1
    t "kept" 'grep -q kept..the.automatic /tmp/c1'
    t "bond7 has tb1 and tb3" 'wait_for "[ \"\$(slaves bond7)\" = \"tb1 tb3\" ] || [ \"\$(slaves bond7)\" = \"tb3 tb1\" ]"'
    t "mode active-backup, MII monitoring every 100 ms" 'grep -q "^active-backup" /sys/class/net/bond7/bonding/mode && [ "$(cat /sys/class/net/bond7/bonding/miimon)" = 100 ]'
    t "bond7 has 10.92.0.5/24" 'wait_for "has_addr bond7 10.92.0.5/24"'
    t "net show bond7: the mode and members" '"$CP" net show bond7 | grep -qE "bond of +active-backup: tb"'
    nokeep remove bond7 >/tmp/c2 2>&1; rc=$?
    t "removing it, not kept: rolled back, bond7 back with its members" '[ $rc = 1 ] && wait_for "[ -n \"\$(slaves bond7)\" ] && has_addr bond7 10.92.0.5/24"'
    keep remove bond7 >/tmp/c3 2>&1
    t "removing it, kept: gone, members free" 'grep -q kept..the.automatic /tmp/c3 && wait_for "gone bond7" && wait_for "free tb1 && free tb3"'
    nokeep bond bond8 tb3 mode 802.3ad static 10.93.0.9/24 >/tmp/c4 2>&1; rc=$?
    t "bond8 (802.3ad), not kept: rolled back, gone" '[ $rc = 1 ] && wait_for "gone bond8" && free tb3'
else
    echo "-- bond (no bonding driver here: from a dry run)"
    "$CP" net bond bond7 tb1 tb3 mode active-backup static 10.92.0.5/24 --dry-run >/tmp/c1 2>&1; rc=$?
    t "planned" '[ $rc = 0 ] && grep -q "Make bond bond7 (active-backup) of tb1, tb3" /tmp/c1'
    case $tool in
        NetworkManager) t "  bond.options mode=active-backup,miimon=100" 'grep -q "bond.options mode=active-backup,miimon=100" /tmp/c1' ;;
        netplan) t "  bonds: mode and mii-monitor-interval" 'grep -q "mode: \"active-backup\"" /tmp/c1 && grep -qE "mii-monitor-interval: \"?100\"?" /tmp/c1' ;;
        systemd-networkd) t "  [Bond] Mode= and MIIMonitorSec=" 'grep -q "Mode=active-backup" /tmp/c1 && grep -q "MIIMonitorSec=100ms" /tmp/c1' ;;
        ifupdown*) t "  bond-slaves, bond-mode, bond-miimon" 'grep -q "bond-slaves tb1 tb3" /tmp/c1 && grep -q "bond-mode active-backup" /tmp/c1 && grep -q "bond-miimon 100" /tmp/c1' ;;
    esac
fi

echo "-- clean-up"
keep remove tb2 >/dev/null 2>&1
t "no keep timer left" '[ "$(timers)" = 0 ]'
for n in tb1 tb2 tb3; do ip link del $n 2>/dev/null; done

echo
echo "passed $pass, failed $fail"
[ $fail = 0 ]
