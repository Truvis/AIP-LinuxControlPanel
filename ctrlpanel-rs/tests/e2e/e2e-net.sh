#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Interface configuration through each tool, as root in a booted test container with its own
# network namespace (systemd-nspawn --private-network): veth pairs stand in for network cards.
#   netplan in front of systemd-networkd (tnp0), systemd-networkd on its own (tnd0),
#   NetworkManager (tnm0), ifupdown (tif0), and an unconfigured interface to add (tnx0/tix0).
# Every change goes through `ctrlpanel net`: set, keep or not keep (rollback), the keep timer
# firing on its own, edit with a check that fails, add, remove, down and up.
#   sh e2e-net.sh [path to ctrlpanel]
# netplan apply needs udev, which containers don't run: a shim in /usr/local/sbin answers its
# `udevadm control --reload` and `udevadm trigger` (test harness only).

# -u: an unset variable is an error. Not -e: a failed check must not end the run.
set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
# check DESCRIPTION COMMAND...: the command decides. keep and nokeep answer the timer prompt;
# owner asks ctrlpanel which tool configures an interface; timers counts pending keep timers;
# wait_addr waits up to 2 minutes for an address (an emulated guest takes 40 s for netplan apply), wait_same
# up to 10 s for two files to match.
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
has_addr() { ip -4 -o address show dev "$1" | grep -q " $2/"; }
keep() { printf 'keep\n' | "$CP" net "$@" --yes; }
nokeep() { printf 'no\n' | "$CP" net "$@" --yes; }
owner() { "$CP" net show "$1" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["owner"])'; }
timers() { systemctl list-timers --all --no-legend 'ctrlpanel-keep-*' 2>/dev/null | grep -c ctrlpanel-keep; }
# the peer of tnp0 is xnp0: no interface name is part of another, so filters find just one
link() { ip link show "$1" >/dev/null 2>&1 || { ip link add "$1" type veth peer name "x${1#t}"; ip link set "x${1#t}" up; }; }
wait_addr() { i=0; while ! has_addr "$1" "$2" && [ $i -lt 480 ]; do sleep 0.25; i=$((i + 1)); done; has_addr "$1" "$2"; }
wait_same() { i=0; while ! cmp -s "$1" "$2" && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done; cmp -s "$1" "$2"; }

if command -v netplan >/dev/null; then
    section "setup: netplan, systemd-networkd, NetworkManager"
    mkdir -p /usr/local/sbin /etc/netplan /etc/NetworkManager/conf.d /etc/systemd/network
    printf '#!/bin/sh\n# e2e shim: no udev in this container\ncase "$1" in control|trigger|settle) exit 0;; esac\nexec /usr/bin/udevadm "$@"\n' > /usr/local/sbin/udevadm
    chmod 755 /usr/local/sbin/udevadm
    for l in tnp0 tnd0 tnm0 tnx0; do link $l; done
    # networkd leaves the veth peers alone; tnd0 gets a .network file of its own
    printf '[Match]\nName=x*\n[Link]\nUnmanaged=yes\n' > /etc/systemd/network/10-peers.network
    printf '[Match]\nName=tnd0\n\n[Network]\nAddress=10.10.2.2/24\nGateway=10.10.2.1\nDNS=10.10.2.1\n' > /etc/systemd/network/50-tnd0.network
    rm -f /etc/netplan/60-ctrlpanel-tnx0.yaml /etc/systemd/network/50-ctrlpanel-tnx0.network
    printf 'network:\n  version: 2\n  ethernets:\n    tnp0:\n      addresses: [10.10.1.2/24]\n      routes:\n        - to: default\n          via: 10.10.1.1\n      nameservers:\n        addresses: [10.10.1.1]\n' > /etc/netplan/50-test.yaml
    chmod 600 /etc/netplan/50-test.yaml
    # An empty file of this name in /etc hides the packaged one that keeps NetworkManager off
    # ethernet; 50-test.conf then gives it tnm0 only.
    : > /etc/NetworkManager/conf.d/10-globally-managed-devices.conf
    printf '[keyfile]\nunmanaged-devices=interface-name:tnp0;interface-name:tnd0;interface-name:tnx0;interface-name:x*\n' > /etc/NetworkManager/conf.d/50-test.conf
    systemctl enable --now systemd-networkd >/dev/null 2>&1
    systemctl restart NetworkManager; sleep 2
    netplan apply >/dev/null 2>&1
    networkctl reload; sleep 1
    nmcli -t -f NAME connection show | grep -qx tnm0 || nmcli connection add type ethernet ifname tnm0 con-name tnm0 ipv4.method manual ipv4.addresses 10.10.3.2/24 ipv4.gateway 10.10.3.1 ipv6.method disabled >/dev/null
    nmcli connection modify tnm0 ipv4.method manual ipv4.addresses 10.10.3.2/24 ipv4.gateway 10.10.3.1 ipv4.dns "" 802-3-ethernet.mtu auto
    nmcli --wait 20 connection up tnm0 >/dev/null
    wait_addr tnp0 10.10.1.2; wait_addr tnd0 10.10.2.2; wait_addr tnm0 10.10.3.2

    section "who configures what"
    check "tnp0: netplan in front of systemd-networkd" [ "$(owner tnp0)" = Netplan ]
    check "tnd0: systemd-networkd" [ "$(owner tnd0)" = Networkd ]
    check "tnm0: NetworkManager" [ "$(owner tnm0)" = NetworkManager ]
    check "tnx0: nothing" [ "$(owner tnx0)" = None ]
    check "new configurations go to netplan" sh -c "'$CP' net --json | grep -q '\"default\": \"Netplan\"'"
    check "the veth peers are left alone" [ "$(owner xnp0)" = None ]

    section "systemd-networkd"
    keep set tnd0 static 10.10.2.9/24 gw 10.10.2.1 dns 10.10.2.53 >/tmp/n1 2>&1
    check "set: applied and kept" grep -q 'kept; the automatic revert is cancelled' /tmp/n1
    check "the file has the new address" grep -qx 'Address=10.10.2.9/24' /etc/systemd/network/50-tnd0.network
    check "and the interface too" wait_addr tnd0 10.10.2.9
    check "the old address is gone" sh -c '! ip -4 -o a show dev tnd0 | grep -q 10.10.2.2/'
    check "no keep timer is left" [ "$(timers)" = 0 ]
    nokeep set tnd0 static 10.10.2.10/24 >/tmp/n2 2>&1; rc=$?
    check "not kept: rolled back, exit 1" [ $rc = 1 ]
    check "the file is back" grep -qx 'Address=10.10.2.9/24' /etc/systemd/network/50-tnd0.network
    check "the address is back" wait_addr tnd0 10.10.2.9
    check "no keep timer is left after the rollback" [ "$(timers)" = 0 ]
    SUDO_EDITOR="sed -i s#10.10.2.9/24#10.10.2.11/24#" keep edit tnd0 >/tmp/n3 2>&1
    check "edit: applied" grep -q kept..the.automatic /tmp/n3
    check "edit: the interface has the edited address" wait_addr tnd0 10.10.2.11
    keep down tnd0 >/tmp/n4 2>&1
    check "down: the link is down" sh -c 'ip -br link show tnd0 | grep -q DOWN'
    "$CP" net up tnd0 --yes >/tmp/n5 2>&1
    check "up: it comes back with its address" wait_addr tnd0 10.10.2.11

    section "netplan"
    keep set tnp0 static 10.10.1.5/24 gw 10.10.1.1 mtu 1400 >/tmp/n6 2>&1
    check "set: applied and kept" grep -q kept..the.automatic /tmp/n6
    check "set: the definition stays in its own file" grep -q '10.10.1.5/24' /etc/netplan/50-test.yaml
    check "set: the address is replaced, not added to" sh -c '! grep -q 10.10.1.2/24 /etc/netplan/50-test.yaml'
    check "set: one default route" [ "$(grep -c 'to: "default"' /etc/netplan/50-test.yaml)" = 1 ]
    check "set: the file stays private (0600)" [ "$(stat -c %a /etc/netplan/50-test.yaml)" = 600 ]
    check "set: the interface has it" wait_addr tnp0 10.10.1.5
    check "set: the MTU too" sh -c 'ip link show tnp0 | grep -q "mtu 1400"'
    cp /etc/netplan/50-test.yaml /tmp/np.before
    # the keep timer on its own: apply, never answer, fire the timer's service now
    # stdin is a FIFO a sleeping writer holds open: no answer ever comes
    mkfifo /tmp/never 2>/dev/null
    ( sleep 600 > /tmp/never & "$CP" net set tnp0 static 10.10.1.6/24 --yes < /tmp/never > /tmp/n7 2>&1 ) &
    i=0; while [ "$(timers)" = 0 ] && [ $i -lt 240 ]; do  # (an emulated guest plans for a minute)
        sleep 0.5; i=$((i + 1)); done
    check "applied without an answer: the keep timer waits" wait_addr tnp0 10.10.1.6
    unit=$(systemctl list-timers --all --no-legend 'ctrlpanel-keep-*' | grep -o 'ctrlpanel-keep-[^ ]*\.timer' | head -1)
    pkill -9 -f "net set tnp0 static 10.10.1.6" ; pkill -f 'sleep 600'
    # start the timer's service now instead of waiting the 180 s
    systemctl start "${unit%.timer}.service"
    check "the timer put the file back" wait_same /etc/netplan/50-test.yaml /tmp/np.before
    # put back by a rename: a new file, still private, and no copy left beside it
    check "still private (0600), nothing left beside it" sh -c '[ "$(stat -c %a /etc/netplan/50-test.yaml)" = 600 ] && ! ls -A /etc/netplan | grep -q ctrlpanel-undo'
    check "and the address" wait_addr tnp0 10.10.1.5
    systemctl stop "$unit" 2>/dev/null
    printf 'keep\n' | SUDO_EDITOR="sed -i s#addresses:#adresses:#" "$CP" net edit tnp0 --yes >/tmp/n8 2>&1; rc=$?
    check "edit with a typo: netplan generate fails, exit 1" [ $rc = 1 ]
    check "the file is unchanged" cmp -s /etc/netplan/50-test.yaml /tmp/np.before
    check "the address is unchanged" has_addr tnp0 10.10.1.5

    section "NetworkManager"
    keep set tnm0 static 10.10.3.8/24 gw 10.10.3.1 dns 10.10.3.53 >/tmp/n9 2>&1
    check "set: applied and kept" grep -q kept..the.automatic /tmp/n9
    check "nmcli has the new address" sh -c 'nmcli -g ipv4.addresses connection show tnm0 | grep -qx 10.10.3.8/24'
    check "and the DNS server" sh -c 'nmcli -g ipv4.dns connection show tnm0 | grep -qx 10.10.3.53'
    check "the interface has it" wait_addr tnm0 10.10.3.8
    nokeep set tnm0 static 10.10.3.9/24 gw 10.10.3.1 >/tmp/n10 2>&1; rc=$?
    check "not kept: rolled back, exit 1" [ $rc = 1 ]
    check "the profile is back" sh -c 'nmcli -g ipv4.addresses connection show tnm0 | grep -qx 10.10.3.8/24'
    check "the address is back" wait_addr tnm0 10.10.3.8

    section "add and remove (netplan)"
    keep add tnx0 static 10.10.6.2/24 >/tmp/n11 2>&1
    check "add: kept" grep -q kept..the.automatic /tmp/n11
    check "add: a file of its own, private" [ "$(stat -c %a /etc/netplan/60-ctrlpanel-tnx0.yaml 2>/dev/null)" = 600 ]
    check "add: the interface has the address" wait_addr tnx0 10.10.6.2
    check "add: now netplan configures it" [ "$(owner tnx0)" = Netplan ]
    keep remove tnx0 >/tmp/n12 2>&1
    check "remove: kept" grep -q kept..the.automatic /tmp/n12
    check "remove: the file is gone" [ ! -e /etc/netplan/60-ctrlpanel-tnx0.yaml ]
    check "remove: nothing configures it" [ "$(owner tnx0)" = None ]
    check "no keep timer is left" [ "$(timers)" = 0 ]
fi

if command -v ifquery >/dev/null && ! command -v ifreload >/dev/null; then
    section "setup: ifupdown"
    for l in tif0 tix0; do link $l; done
    rm -f /etc/network/interfaces.d/ctrlpanel-tix0 /etc/network/interfaces.new
    ifdown --force tif0 >/dev/null 2>&1
    printf 'auto tif0\niface tif0 inet static\n    address 10.10.4.2/24\n    gateway 10.10.4.1\n    # local\n    post-up true\n' > /etc/network/interfaces.d/tif0
    ifup tif0 >/dev/null 2>&1
    check "tif0: ifupdown" [ "$(owner tif0)" = Ifupdown ]
    keep set tif0 static 10.10.4.20/24 gw 10.10.4.1 dns 10.10.4.53 >/tmp/i1 2>&1
    check "set: kept" grep -q kept..the.automatic /tmp/i1
    check "set: the stanza has the new address, other options stay" sh -c 'grep -q "address 10.10.4.20/24" /etc/network/interfaces.d/tif0 && grep -q "post-up true" /etc/network/interfaces.d/tif0 && grep -q "# local" /etc/network/interfaces.d/tif0'
    check "set: the interface has it, and only it" sh -c 'ip -4 -o a show dev tif0 | grep -q 10.10.4.20/ && ! ip -4 -o a show dev tif0 | grep -q 10.10.4.2/'
    nokeep set tif0 static 10.10.4.21/24 >/tmp/i2 2>&1; rc=$?
    check "not kept: rolled back, exit 1" [ $rc = 1 ]
    check "the address is back" wait_addr tif0 10.10.4.20
    printf 'keep\n' | SUDO_EDITOR="sed -i s/static/staticc/" "$CP" net edit tif0 --yes >/tmp/i3 2>&1; rc=$?
    check "edit with a bad method: ifquery fails, exit 1" [ $rc = 1 ]
    check "the stanza is unchanged" grep -q 'iface tif0 inet static' /etc/network/interfaces.d/tif0
    keep add tix0 static 10.10.7.2/24 >/tmp/i4 2>&1
    check "add: a stanza in interfaces.d" sh -c 'grep -qx "auto tix0" /etc/network/interfaces.d/ctrlpanel-tix0 && grep -q "address 10.10.7.2/24" /etc/network/interfaces.d/ctrlpanel-tix0'
    check "add: the interface has the address" wait_addr tix0 10.10.7.2
    keep remove tix0 >/tmp/i5 2>&1
    check "remove: the file is gone" [ ! -e /etc/network/interfaces.d/ctrlpanel-tix0 ]
    check "remove: ifdown took the address away" sh -c '! ip -4 -o a show dev tix0 | grep -q 10.10.7.2'
    # Proxmox VE keeps unapplied network changes in interfaces.new: ctrlpanel must not write
    # under them
    touch /etc/network/interfaces.new
    "$CP" net set tif0 dhcp --yes >/tmp/i6 2>&1; rc=$?
    check "Proxmox VE changes pending: refused" sh -c "[ $rc = 1 ] && grep -q interfaces.new /tmp/i6"
    rm -f /etc/network/interfaces.new
    check "no keep timer is left" [ "$(timers)" = 0 ]
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
