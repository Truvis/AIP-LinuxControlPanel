#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Static routes through each tool, as root in a booted test container with its own network
# namespace: `ctrlpanel net set IFACE static routes '...'`, then what the tool itself has (nmcli's
# ipv4.routes, netplan's YAML and the .network file it renders, systemd-networkd's [Route]
# sections, the interfaces file) and what the kernel has (ip route). Each section: two routes
# set and kept, a change not kept rolled back (the routes still there), the routes replaced (the
# old ones gone from the kernel too), an IPv4 change that leaves them alone, and a route the
# panel doesn't model (a table) left alone, a change of routes refused. Where the kernel has IPv6,
# an IPv6 route too; elsewhere its configuration from a dry run.
#   sh e2e-routes.sh [path to ctrlpanel]
# Sections run for the tools installed: NetworkManager, netplan with systemd-networkd,
# systemd-networkd, ifupdown, ifupdown2. veth pairs stand in for network cards; no default
# route is set (the container's own would clash).

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# a shell expression, run by this shell (so that it can use the functions here)
t() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
section() { echo; echo "== $1"; }
keep() { printf 'keep\n' | "$CP" net "$@" --yes; }
nokeep() { printf 'no\n' | "$CP" net "$@" --yes; }
timers() { systemctl list-timers --all --no-legend 'ctrlpanel-keep-*' 2>/dev/null | grep -c ctrlpanel-keep; }
link() { ip link show "$1" >/dev/null 2>&1 || { ip link add "$1" type veth peer name "x${1#t}"; ip link set "x${1#t}" up; }; }
fresh() { ip link del "$1" >/dev/null 2>&1; link "$1"; }
[ -d /proc/sys/net/ipv6 ] && KV6=1 || KV6=0
# the kernel's route: rt DEV DEST VIA [METRIC], waiting up to 10 s; nort DEV DEST: none
rt() {
    i=0
    while [ $i -lt 40 ]; do
        # anything (proto static...) may come between the router and the metric
        if [ -n "${4:-}" ]; then
            ip route show dev "$1" | grep -qE "^$2 via $3( .*)? metric $4( |\$)" && return 0
        else
            ip route show dev "$1" | grep -qE "^$2 via $3( |\$)" && return 0
        fi
        sleep 0.25; i=$((i + 1))
    done
    return 1
}
nort() { i=0; while ip route show dev "$1" | grep -q "^$2 " && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done; ! ip route show dev "$1" | grep -q "^$2 "; }
# ctrlpanel's own view: the routes line of `net show`
shows() { "$CP" net show "$1" | grep -qF "  routes   $2"; }
echo "kernel IPv6: $([ $KV6 = 1 ] && echo yes || echo 'no (IPv6 routes from dry runs)')"

if command -v nmcli >/dev/null && systemctl is-active -q NetworkManager; then
    section "NetworkManager $(nmcli --version | grep -o '[0-9][0-9.]*' | head -1)"
    mkdir -p /etc/NetworkManager/conf.d
    : > /etc/NetworkManager/conf.d/10-globally-managed-devices.conf
    printf '[keyfile]\nunmanaged-devices=interface-name:tnp7;interface-name:tnd7;interface-name:tif7;interface-name:x*\n' > /etc/NetworkManager/conf.d/50-e2e-routes.conf
    systemctl reload NetworkManager 2>/dev/null || systemctl restart NetworkManager
    fresh tnm7
    nmcli connection delete tnm7 >/dev/null 2>&1
    nmcli connection add type ethernet ifname tnm7 con-name tnm7 ipv4.method manual ipv4.addresses 10.10.7.2/24 ipv6.method "$([ $KV6 = 1 ] && echo auto || echo ignore)" >/dev/null
    nmcli --wait 20 connection up tnm7 >/dev/null
    r4() { nmcli -g ipv4.routes connection show tnm7; }
    keep set tnm7 static routes '10.70.0.0/16 via 10.10.7.1 metric 50, 10.71.0.0/16 via 10.10.7.254' >/tmp/m1 2>&1
    check "two routes: kept" grep -q kept..the.automatic /tmp/m1
    t "ipv4.routes has both" '[ "$(r4)" = "10.70.0.0/16 10.10.7.1 50, 10.71.0.0/16 10.10.7.254" ]'
    t "the kernel has both, the first with metric 50" 'rt tnm7 10.70.0.0/16 10.10.7.1 50 && rt tnm7 10.71.0.0/16 10.10.7.254'
    t "net show lists them" 'shows tnm7 "10.70.0.0/16 via 10.10.7.1 metric 50, 10.71.0.0/16 via 10.10.7.254"'
    nokeep set tnm7 static routes none >/tmp/m2 2>&1; rc=$?
    t "none, not kept: rolled back, exit 1, both still there" '[ $rc = 1 ] && [ "$(r4)" = "10.70.0.0/16 10.10.7.1 50, 10.71.0.0/16 10.10.7.254" ] && rt tnm7 10.70.0.0/16 10.10.7.1 && rt tnm7 10.71.0.0/16 10.10.7.254'
    keep set tnm7 static routes '10.72.0.0/16 via 10.10.7.1' >/tmp/m3 2>&1
    t "replaced: ipv4.routes has the new one only" '[ "$(r4)" = "10.72.0.0/16 10.10.7.1" ]'
    t "  the kernel: the new route, the old ones gone" 'rt tnm7 10.72.0.0/16 10.10.7.1 && nort tnm7 10.70.0.0/16 && nort tnm7 10.71.0.0/16'
    keep set tnm7 static 10.10.7.3/24 >/tmp/m4 2>&1
    t "an IPv4 change leaves the routes" 'grep -q kept..the.automatic /tmp/m4 && [ "$(r4)" = "10.72.0.0/16 10.10.7.1" ]'
    if [ $KV6 = 1 ]; then
        keep set tnm7 static routes '10.72.0.0/16 via 10.10.7.1, 2001:db8:77::/48 via fe80::1' >/tmp/m5 2>&1
        t "an IPv6 route: ipv6.routes" 'nmcli -g ipv6.routes connection show tnm7 | grep -q "2001\\\\:db8\\\\:77\\\\:\\\\:/48"'
    else
        "$CP" net set tnm7 static routes '2001:db8:77::/48 via fe80::1' --dry-run >/tmp/m5 2>&1; rc=$?
        t "an IPv6 route with IPv6 off: refused" '[ $rc != 0 ] && grep -q "IPv6 routes need IPv6" /tmp/m5'
    fi
    nmcli connection modify tnm7 +ipv4.routes "10.73.0.0/16 10.10.7.1 table=200" && nmcli --wait 20 connection up tnm7 >/dev/null
    t "a route in another table: net show says it isn't modelled" '"$CP" net show tnm7 | grep -q "change them with nmcli"'
    "$CP" net set tnm7 static routes none --dry-run >/tmp/m6 2>&1; rc=$?
    t "  a change of routes is refused" '[ $rc != 0 ] && grep -q "doesn.t model" /tmp/m6'
    keep set tnm7 static 10.10.7.4/24 >/tmp/m7 2>&1
    t "  an IPv4 change still works and keeps it" 'grep -q kept..the.automatic /tmp/m7 && r4 | grep -q "table=200"'
    check "no keep timer is left" [ "$(timers)" = 0 ]
    nmcli connection delete tnm7 >/dev/null 2>&1
fi

if command -v netplan >/dev/null; then
    systemctl enable --now systemd-networkd >/dev/null 2>&1
    section "netplan $(dpkg-query -W -f '${Version}' netplan.io 2>/dev/null) in front of systemd-networkd"
    mkdir -p /usr/local/sbin /etc/netplan /etc/systemd/network
    # netplan apply runs udevadm, which containers don't run: answer the calls it makes
    printf '#!/bin/sh\n# e2e shim: no udev in this container\ncase "$1" in control|trigger|settle) exit 0;; esac\nexec /usr/bin/udevadm "$@"\n' > /usr/local/sbin/udevadm
    chmod 755 /usr/local/sbin/udevadm
    printf '[Match]\nName=x*\n[Link]\nUnmanaged=yes\n' > /etc/systemd/network/10-peers.network
    fresh tnp7
    Y=/etc/netplan/50-routes.yaml R=/run/systemd/network/10-netplan-tnp7.network
    printf 'network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    tnp7:\n      addresses: [10.10.8.2/24]\n' > $Y
    chmod 600 $Y
    netplan apply >/dev/null 2>&1; networkctl reload; sleep 1
    keep set tnp7 static routes '10.80.0.0/16 via 10.10.8.1 metric 30, 10.81.0.0/16 via 10.10.8.254' >/tmp/p1 2>&1
    check "two routes: kept" grep -q kept..the.automatic /tmp/p1
    t "the YAML has both, with the metric" 'grep -q "to: \"10.80.0.0/16\"" $Y && grep -q "metric: 30" $Y && grep -q "to: \"10.81.0.0/16\"" $Y'
    t "rendered: [Route] with Destination=, Gateway=, Metric=" 'grep -A2 -x "Destination=10.80.0.0/16" $R | grep -qx "Metric=30"'
    t "the kernel has both" 'rt tnp7 10.80.0.0/16 10.10.8.1 30 && rt tnp7 10.81.0.0/16 10.10.8.254'
    cp $Y /tmp/p.before
    nokeep set tnp7 static routes none >/tmp/p2 2>&1; rc=$?
    t "none, not kept: rolled back, exit 1, the YAML as it was" '[ $rc = 1 ] && cmp -s $Y /tmp/p.before && rt tnp7 10.80.0.0/16 10.10.8.1'
    keep set tnp7 static routes '10.82.0.0/16 via 10.10.8.1' >/tmp/p3 2>&1
    t "replaced: the YAML has the new one only" 'grep -q "10.82.0.0/16" $Y && ! grep -q -e 10.80.0.0 -e 10.81.0.0 $Y'
    t "  the kernel: the new route, the old ones gone" 'rt tnp7 10.82.0.0/16 10.10.8.1 && nort tnp7 10.80.0.0/16 && nort tnp7 10.81.0.0/16'
    keep set tnp7 static 10.10.8.3/24 >/tmp/p4 2>&1
    t "an IPv4 change leaves the routes" 'grep -q kept..the.automatic /tmp/p4 && grep -q "10.82.0.0/16" $Y && grep -q 10.10.8.3/24 $Y'
    "$CP" net set tnp7 static routes '10.82.0.0/16 via 10.10.8.1, 2001:db8:88::/48 via fe80::1' --dry-run >/tmp/p5 2>&1
    t "an IPv6 route (dry run): in the YAML" 'grep -q "2001:db8:88::/48" /tmp/p5'
    printf 'network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    tnp7:\n      addresses: [10.10.8.3/24]\n      routes:\n        - to: 10.83.0.0/16\n          via: 10.10.8.1\n          table: 100\n' > $Y
    netplan apply >/dev/null 2>&1
    t "a route in another table: not modelled, a change of routes refused" '"$CP" net show tnp7 | grep -q "set in the file" && ! "$CP" net set tnp7 static routes none --dry-run >/dev/null 2>&1'
    keep set tnp7 static 10.10.8.4/24 >/tmp/p6 2>&1
    t "  an IPv4 change keeps it" 'grep -q kept..the.automatic /tmp/p6 && grep -q "table: 100" $Y'
    check "the file stays private (0600)" [ "$(stat -c %a $Y)" = 600 ]
    check "no keep timer is left" [ "$(timers)" = 0 ]
    rm -f $Y; netplan apply >/dev/null 2>&1
fi

if systemctl is-active -q systemd-networkd 2>/dev/null; then
    section "systemd-networkd $(systemctl --version | head -1 | cut -d' ' -f2)"
    fresh tnd7
    F=/etc/systemd/network/50-tnd7.network
    printf '[Match]\nName=tnd7\n\n[Network]\nAddress=10.10.9.2/24\n' > $F
    chmod 644 $F
    networkctl reload; sleep 1
    since=$(date '+%Y-%m-%d %H:%M:%S')
    keep set tnd7 static routes '10.90.0.0/16 via 10.10.9.1 metric 40, 10.91.0.0/16 via 10.10.9.254' >/tmp/d1 2>&1
    check "two routes: kept" grep -q kept..the.automatic /tmp/d1
    t "two [Route] sections, the first with Metric=40" '[ "$(grep -cx "\[Route\]" $F)" = 2 ] && grep -A3 -x "Destination=10.90.0.0/16" $F | grep -qx "Metric=40"'
    t "the kernel has both" 'rt tnd7 10.90.0.0/16 10.10.9.1 40 && rt tnd7 10.91.0.0/16 10.10.9.254'
    t "net show lists them" 'shows tnd7 "10.90.0.0/16 via 10.10.9.1 metric 40, 10.91.0.0/16 via 10.10.9.254"'
    cp $F /tmp/d.before
    nokeep set tnd7 static routes none >/tmp/d2 2>&1; rc=$?
    t "none, not kept: rolled back, exit 1, the file as it was" '[ $rc = 1 ] && cmp -s $F /tmp/d.before && rt tnd7 10.90.0.0/16 10.10.9.1'
    keep set tnd7 static routes '10.92.0.0/16 via 10.10.9.1' >/tmp/d3 2>&1
    t "replaced: one [Route]" '[ "$(grep -cx "\[Route\]" $F)" = 1 ] && grep -qx "Destination=10.92.0.0/16" $F'
    t "  the kernel: the new route, the old ones gone" 'rt tnd7 10.92.0.0/16 10.10.9.1 && nort tnd7 10.90.0.0/16 && nort tnd7 10.91.0.0/16'
    keep set tnd7 static 10.10.9.3/24 >/tmp/d4 2>&1
    t "an IPv4 change leaves the [Route]" 'grep -q kept..the.automatic /tmp/d4 && grep -qx "Destination=10.92.0.0/16" $F && grep -qx "Address=10.10.9.3/24" $F'
    keep set tnd7 static routes none >/tmp/d5 2>&1
    t "none: no [Route] left, the kernel's route gone" 'grep -q kept..the.automatic /tmp/d5 && ! grep -q "\[Route\]" $F && nort tnd7 10.92.0.0/16'
    printf '\n[Route]\nDestination=10.93.0.0/16\nGateway=10.10.9.1\nTable=100\n' >> $F
    networkctl reload; sleep 1
    t "a route in another table: not modelled, a change of routes refused" '"$CP" net show tnd7 | grep -q "set in the file" && ! "$CP" net set tnd7 static routes none --dry-run >/dev/null 2>&1'
    keep set tnd7 static 10.10.9.4/24 >/tmp/d6 2>&1
    t "  an IPv4 change keeps it" 'grep -q kept..the.automatic /tmp/d6 && grep -qx "Table=100" $F'
    check "networkd took every key (no warnings in its journal)" sh -c "! journalctl -u systemd-networkd --since '$since' --no-pager | grep -E 'tnd7.network.*(Unknown|Failed to parse|Invalid)'"
    check "no keep timer is left" [ "$(timers)" = 0 ]
    rm -f $F; networkctl reload
fi

if command -v ifquery >/dev/null; then
    if command -v ifreload >/dev/null; then two=1; name=ifupdown2; else two=0; name=ifupdown; fi
    section "$name $(dpkg-query -W -f '${Version}' $name 2>/dev/null)"
    fresh tif7
    F=/etc/network/interfaces.d/tif7
    grep -q 'interfaces.d' /etc/network/interfaces 2>/dev/null || printf 'source /etc/network/interfaces.d/*\n' >> /etc/network/interfaces
    ifdown --force tif7 >/dev/null 2>&1
    printf 'auto tif7\niface tif7 inet static\n    address 10.10.10.2/24\n' > $F
    if [ $two = 1 ]; then ifreload -a >/dev/null 2>&1; else ifup tif7 >/dev/null 2>&1; fi
    keep set tif7 static routes '10.100.0.0/16 via 10.10.10.1 metric 60, 10.101.0.0/16 via 10.10.10.254' >/tmp/f1 2>&1
    check "two routes: kept" grep -q kept..the.automatic /tmp/f1
    t "up ip route replace lines in the stanza" 'grep -qx "    up ip route replace 10.100.0.0/16 via 10.10.10.1 metric 60" $F && grep -qx "    up ip route replace 10.101.0.0/16 via 10.10.10.254" $F'
    t "the kernel has both" 'rt tif7 10.100.0.0/16 10.10.10.1 60 && rt tif7 10.101.0.0/16 10.10.10.254'
    t "net show lists them" 'shows tif7 "10.100.0.0/16 via 10.10.10.1 metric 60, 10.101.0.0/16 via 10.10.10.254"'
    cp $F /tmp/f.before
    nokeep set tif7 static routes '10.104.0.0/16 via 10.10.10.1' >/tmp/f2 2>&1; rc=$?
    t "replaced, not kept: rolled back, exit 1, the file as it was" '[ $rc = 1 ] && cmp -s $F /tmp/f.before'
    t "  the kernel: the old routes back, the new one gone" 'rt tif7 10.100.0.0/16 10.10.10.1 60 && rt tif7 10.101.0.0/16 10.10.10.254 && nort tif7 10.104.0.0/16'
    keep set tif7 static routes '10.102.0.0/16 via 10.10.10.1' >/tmp/f3 2>&1
    t "replaced: one up line" '[ "$(grep -c "up ip route" $F)" = 1 ] && grep -q "10.102.0.0/16" $F'
    t "  the kernel: the new route, the old ones gone$([ $two = 1 ] && echo ' (ifreload alone leaves them)')" 'rt tif7 10.102.0.0/16 10.10.10.1 && nort tif7 10.100.0.0/16 && nort tif7 10.101.0.0/16'
    check "$name's own check passes" sh -c "if [ $two = 1 ]; then ifup -a -s; else ifquery --list; fi"
    keep set tif7 static 10.10.10.3/24 >/tmp/f4 2>&1
    t "an IPv4 change leaves the route" 'grep -q kept..the.automatic /tmp/f4 && grep -q "10.102.0.0/16" $F && rt tif7 10.102.0.0/16 10.10.10.1'
    "$CP" net set tif7 static routes '10.102.0.0/16 via 10.10.10.1, 2001:db8:aa::/48 via fe80::1' --dry-run >/tmp/f5 2>&1
    t "an IPv6 route (dry run): up ip -6 route replace" 'grep -q "up ip -6 route replace 2001:db8:aa::/48 via fe80::1" /tmp/f5'
    printf '    up ip route add 10.103.0.0/16 via 10.10.10.1 table 5\n' >> $F
    t "a route in another table: not modelled, a change of routes refused" '"$CP" net show tif7 | grep -q "set in the file" && ! "$CP" net set tif7 static routes none --dry-run >/dev/null 2>&1'
    keep set tif7 static 10.10.10.4/24 >/tmp/f6 2>&1
    t "  an IPv4 change keeps it" 'grep -q kept..the.automatic /tmp/f6 && grep -q "table 5" $F'
    check "no keep timer is left" [ "$(timers)" = 0 ]
    ifdown --force tif7 >/dev/null 2>&1; rm -f $F
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
