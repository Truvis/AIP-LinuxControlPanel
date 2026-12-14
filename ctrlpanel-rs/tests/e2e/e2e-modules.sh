#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Kernel modules end to end on a real kernel with module support (a QEMU guest: Debian 12's
# 6.1, Ubuntu 24.04's 6.8, Fedora 44's 6.19; a container shares its host's kernel, which may
# have no modules at all): dependency trees, unloading with the modules that hold one, a
# holder that isn't a module refusing it, several modules at once, adding a module with
# parameters now and at every boot (checked across a real reboot), and blocking with the
# modules that need it.
#   sh e2e-modules.sh [path to ctrlpanel] [1|2]
# Phase 1 ends with a module added for the next boot; reboot, then run phase 2.
# Uses wireguard and vxlan (both hold udp_tunnel) and dummy (its numdummies parameter shows as
# that many dummy interfaces).
CP=${1:-/work/ctrlpanel}
PHASE=${2:-1}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-modules; mkdir -p $O
loaded() { grep -q "^$1 " /proc/modules; }
rb() { $CP rollback latest --yes > $O/rb.txt 2>&1 || { bad "rollback failed"; cat $O/rb.txt; }; }
echo "kernel $(uname -r), $(wc -l < /proc/modules) modules loaded"

if [ "$PHASE" = 1 ]; then
section "trees: what wireguard requires, what holds udp_tunnel"
modprobe wireguard; modprobe vxlan
$CP modules tree wireguard > $O/tree-wg.txt 2>&1
# what the kernel says each module needs, sorted as the panel lists them (the names change
# between kernels: 6.1's libchacha20poly1305 and libcurve25519_generic are gone by 6.19)
deps() { modinfo -F depends "$1" 2>/dev/null | tr ',' '\n' | tr '-' '_' | grep . | LC_ALL=C sort -u | paste -sd' ' -; }
WG=$(deps wireguard)
# the requires section only (used by follows it), each line indented two columns
sed -n '/^requires:/,/^used by:/p' $O/tree-wg.txt > $O/tree-wg-req.txt
check "wireguard requires what modinfo says ($WG)" sh -c "[ -n '$WG' ] && for d in $WG; do grep -Eq \"^  (├─|└─) \$d( |\$)\" $O/tree-wg-req.txt || exit 1; done"
# the first direct dependency that has its own (the ones before it have none, so it is
# expanded here): they show one level down
SUB=$(for d in $WG; do [ -n "$(deps $d)" ] && { echo "$d $(deps $d)"; break; }; done)
if [ -n "$SUB" ]; then
    set -- $SUB; parent=$1; shift
    check "  and $parent's own ($*), one level down" sh -c "for d in $*; do grep -Eq \"^  (│  |   )(├─|└─) \$d( |\$)\" $O/tree-wg-req.txt || exit 1; done"
else
    echo "  skip  none of wireguard's dependencies has its own in this kernel"
fi
# a module reached by two paths is listed again, not expanded
walk() { for d in $(deps "$1"); do case " $SEEN " in *" $d "*) echo "$d" ;; *) SEEN="$SEEN $d"; walk "$d" ;; esac; done; }
TWICE=$(SEEN=; walk wireguard | head -n1)
if [ -n "$TWICE" ]; then
    check "a dependency met twice ($TWICE) is listed again, not expanded" grep -Eq "[├└]─ $TWICE( .*)?  \(shown above\)\$" $O/tree-wg-req.txt
else
    echo "  skip  no module is reached twice in this kernel's wireguard tree"
fi
$CP modules tree udp_tunnel > $O/tree-udp.txt 2>&1
check "udp_tunnel is used by vxlan and wireguard" sh -c "grep -q '├─ vxlan' $O/tree-udp.txt && grep -q '└─ wireguard' $O/tree-udp.txt"
check "the JSON parses and names both holders" sh -c "$CP modules tree udp_tunnel --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert sorted(n[\"name\"] for n in d[\"used_by\"]) == [\"vxlan\", \"wireguard\"]'"

section "unloading udp_tunnel unloads its holders first; rollback loads all three again"
$CP modules unload udp_tunnel --yes > $O/unload.txt 2>&1 && ok "applied" || { bad "failed"; cat $O/unload.txt; }
check "the preview unloads vxlan and wireguard before udp_tunnel" sh -c "grep -n 'modprobe -r' $O/unload.txt | tr '\n' ' ' | grep -q 'vxlan.*wireguard.*udp_tunnel'"
check "the preview says why" grep -q "used by vxlan, wireguard" $O/unload.txt
check "none of the three is loaded" sh -c "! grep -qE '^(udp_tunnel|vxlan|wireguard) ' /proc/modules"
rb
check "rollback: all three loaded again" sh -c "grep -q '^udp_tunnel ' /proc/modules && grep -q '^vxlan ' /proc/modules && grep -q '^wireguard ' /proc/modules"

section "a wireguard interface: it holds no reference, but unloading wireguard would delete it"
ip link add cpwg0 type wireguard
check "wireguard's refcnt stays 0 with an interface" sh -c "[ \"\$(cat /sys/module/wireguard/refcnt)\" = 0 ]"
$CP modules unload udp_tunnel --yes > $O/busy.txt 2>&1 && bad "should be refused" || ok "refused: $(head -1 $O/busy.txt | cut -c1-100)"
check "it names wireguard's interface and says a rollback wouldn't restore it" sh -c "grep -q 'unloading wireguard deletes its network interface cpwg0' $O/busy.txt && grep -q 'rollback wouldn.t bring it back' $O/busy.txt"
check "nothing was unloaded, the interface is still there" sh -c "grep -q '^wireguard ' /proc/modules && ip link show cpwg0"
check "the tree shows the interface" sh -c "$CP modules tree wireguard | grep -q 'network interfaces.*cpwg0'"
ip link del cpwg0

section "a reference from a program (a process holding /dev/net/tun open) refuses the unload"
modprobe tun
if [ ! -e /sys/module/tun/refcnt ]; then
    # built into the kernel (Ubuntu's generic kernel): nothing to unload, and the panel says why
    $CP modules unload tun --yes > $O/tun.txt 2>&1 && bad "should be refused" || ok "refused: $(head -1 $O/tun.txt | cut -c1-100)"
    check "tun is built in here, and it says so" grep -q "built in" $O/tun.txt
else
sleep 300 3<>/dev/net/tun & HOLD=$!
sleep 1
$CP modules unload tun --yes > $O/tun.txt 2>&1 && bad "should be refused" || ok "refused: $(head -1 $O/tun.txt | cut -c1-100)"
check "it names tun and the references that aren't modules" grep -q "tun is in use by something besides modules (" $O/tun.txt
kill $HOLD; wait $HOLD 2>/dev/null; sleep 1
$CP modules unload tun --yes > $O/tun2.txt 2>&1 && ok "once the program is gone, it unloads" || { bad "failed"; cat $O/tun2.txt; }
rb
fi

section "several modules at once"
modprobe -r dummy 2>/dev/null; modprobe -r wireguard vxlan 2>/dev/null
$CP modules load dummy vxlan --yes > $O/load2.txt 2>&1 && ok "load dummy vxlan" || { bad "failed"; cat $O/load2.txt; }
check "both loaded (vxlan's dependencies too)" sh -c "loaded() { grep -q \"^\$1 \" /proc/modules; }; loaded dummy && loaded vxlan && loaded udp_tunnel"
rb
check "rollback: both unloaded" sh -c "! grep -qE '^(dummy|vxlan) ' /proc/modules"

section "blocking udp_tunnel: the preview names what needs it, loaded ones first; those can't load"
modprobe wireguard
$CP modules block udp_tunnel --yes > $O/block.txt 2>&1 && ok "blocked" || { bad "failed"; cat $O/block.txt; }
check "the preview names wireguard among the loaded modules that need it" grep -q 'need it and won.t load either; loaded now (they keep running until unloaded): wireguard' $O/block.txt
check "  and counts the rest (vxlan, geneve... on Debian 12)" sh -c "grep 'won.t load either' $O/block.txt | grep -qE '^ *! [0-9]+ modules need it'"
modprobe -r wireguard udp_tunnel
check "modprobe vxlan now fails (its dependency is blocked)" sh -c "! modprobe vxlan"
$CP modules unblock udp_tunnel --yes > $O/unblock.txt 2>&1 && ok "unblocked" || { bad "failed"; cat $O/unblock.txt; }
check "modprobe vxlan works again" modprobe vxlan
modprobe -r vxlan
$CP modules block dummy vxlan --yes > $O/block2.txt 2>&1 && ok "block dummy and vxlan at once" || { bad "failed"; cat $O/block2.txt; }
check "neither loads" sh -c "! modprobe dummy && ! modprobe vxlan"
$CP modules unblock dummy vxlan --yes > $O/unblock2.txt 2>&1 && ok "unblock both in one edit" || { bad "failed"; cat $O/unblock2.txt; }
check "both load again" sh -c "modprobe dummy && modprobe vxlan && modprobe -r dummy vxlan"

section "adding a module: refusals"
$CP modules add dummy nosuch=1 --now --yes > $O/add-bad.txt 2>&1 && bad "an unknown parameter should be refused" || ok "unknown parameter refused: $(head -1 $O/add-bad.txt)"
check "  and it lists what dummy takes" grep -q "it takes: numdummies" $O/add-bad.txt
$CP modules add nosuchmodule --now --yes > $O/add-none.txt 2>&1 && bad "a missing module should be refused" || ok "missing module refused: $(head -1 $O/add-none.txt)"
BI=$(sed -n '1s#.*/##; 1s#\.ko.*##p' /lib/modules/$(uname -r)/modules.builtin | tr - _)
$CP modules add "$BI" --now --yes > $O/add-bi.txt 2>&1 && bad "a built-in module should be refused" || ok "built-in $BI refused: $(head -1 $O/add-bi.txt | cut -c1-80)"
$CP modules add dummy 'numdummies=3;reboot' --now --yes > $O/add-inj.txt 2>&1 && bad "a value with ; should be refused" || ok "value with ; refused"

section "adding dummy with numdummies=3, now and at every boot"
modprobe -r dummy 2>/dev/null
$CP modules add dummy numdummies=3 --yes > $O/add.txt 2>&1 && ok "applied" || { bad "failed"; cat $O/add.txt; }
# dummy declares numdummies with mode 0, so it isn't in sysfs: the interfaces it made show it
check "loaded now with numdummies=3: three dummy interfaces" sh -c "[ \"\$(ip -o link show type dummy | wc -l)\" = 3 ]"
check "/etc/modules-load.d/ctrlpanel-dummy.conf names it" grep -qx dummy /etc/modules-load.d/ctrlpanel-dummy.conf
check "/etc/modprobe.d/zz-ctrlpanel-dummy.conf keeps the parameter" grep -qx "options dummy numdummies=3" /etc/modprobe.d/zz-ctrlpanel-dummy.conf
# systemd's /usr/lib/modprobe.d/systemd.conf sets numdummies=0: ctrlpanel's file must be read after it
check "the preview says systemd.conf's numdummies=0 is overridden" grep -q "systemd.conf:[0-9]* sets numdummies=0; this file is read after it, so numdummies=3 wins at boot" $O/add.txt
check "modprobe's own view puts numdummies=3 last" sh -c "modprobe -c | grep '^options dummy' | tail -1 | grep -qx 'options dummy numdummies=3'"
$CP modules unload dummy --yes > $O/dummy-unload.txt 2>&1 && bad "unloading dummy should be refused (its interfaces)" || ok "unloading dummy refused: its interfaces dummy0, dummy1, dummy2"
check "  named" grep -q "dummy0, dummy1, dummy2" $O/dummy-unload.txt
echo; echo "phase 1: $pass passed, $fail failed (reboot, then run phase 2)"
[ $fail -eq 0 ]
exit
fi

section "after the reboot: dummy loaded by systemd-modules-load with numdummies=3"
check "dummy is loaded" loaded dummy
check "with numdummies=3 from modprobe.d: three dummy interfaces" sh -c "[ \"\$(ip -o link show type dummy | wc -l)\" = 3 ]"
check "systemd-modules-load loaded it" sh -c "journalctl -b -t systemd-modules-load --no-pager -o cat | grep -q \"Inserted module 'dummy'\""
rb
check "rollback: both files gone" sh -c "[ ! -e /etc/modules-load.d/ctrlpanel-dummy.conf ] && [ ! -e /etc/modprobe.d/zz-ctrlpanel-dummy.conf ]"
check "rollback: dummy unloaded" sh -c "! grep -q '^dummy ' /proc/modules"
echo; echo "phase 2: $pass passed, $fail failed"
[ $fail -eq 0 ]
