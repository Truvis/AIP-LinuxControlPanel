#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# IPv6 through each tool, as root in a booted test container with its own network namespace:
# `ctrlpanel net set IFACE ... ipv6 auto|static|off`, then what the tool itself reads back
# (nmcli's properties, netplan's YAML and the .network file it renders, systemd-networkd's
# file and journal, ifquery and ifup's own check). Each section also checks that an IPv4-only
# change leaves IPv6 alone, and that a change not kept is rolled back.
# Where the kernel has IPv6 (/proc/sys/net/ipv6), the addresses on the link are checked too; a
# kernel booted with ipv6.disable=1 (as some sandboxes are) gets the configuration checks only.
#   sh e2e-net6.sh [path to ctrlpanel]
# Sections run for the tools installed: NetworkManager, netplan with systemd-networkd,
# systemd-networkd, ifupdown, ifupdown2. veth pairs stand in for network cards.

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0 skip=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
keep() { printf 'keep\n' | "$CP" net "$@" --yes; }
nokeep() { printf 'no\n' | "$CP" net "$@" --yes; }
timers() { systemctl list-timers --all --no-legend 'ctrlpanel-keep-*' 2>/dev/null | grep -c ctrlpanel-keep; }
link() { ip link show "$1" >/dev/null 2>&1 || { ip link add "$1" type veth peer name "x${1#t}"; ip link set "x${1#t}" up; }; }
[ -d /proc/sys/net/ipv6 ] && KV6=1 || KV6=0
# live: the address is on the link (only where the kernel has IPv6)
live6() {
    if [ $KV6 = 0 ]; then skip=$((skip + 1)); echo "  skip  $1 (the kernel has no IPv6)"; return; fi
    d=$1; shift
    i=0; while ! "$@" >/dev/null 2>&1 && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done
    check "$d" "$@"
}
has6() { ip -6 -o address show dev "$1" | grep -q " $2/"; }
nm6() { nmcli -g "ipv6.$2" connection show "$1"; }
echo "kernel IPv6: $([ $KV6 = 1 ] && echo yes || echo 'no (configuration checks only)')"

if command -v nmcli >/dev/null && systemctl is-active -q NetworkManager; then
    section "NetworkManager $(nmcli --version | grep -o '[0-9][0-9.]*' | head -1)"
    # An empty file of this name in /etc hides the packaged one that keeps NetworkManager off
    # ethernet (Ubuntu); the other tools' test links stay theirs.
    mkdir -p /etc/NetworkManager/conf.d
    : > /etc/NetworkManager/conf.d/10-globally-managed-devices.conf
    printf '[keyfile]\nunmanaged-devices=interface-name:tnp6;interface-name:tnd6;interface-name:tif6;interface-name:x*\n' > /etc/NetworkManager/conf.d/50-e2e-net6.conf
    systemctl reload NetworkManager 2>/dev/null || systemctl restart NetworkManager
    link tnm6
    nmcli connection delete tnm6 >/dev/null 2>&1
    nmcli connection add type ethernet ifname tnm6 con-name tnm6 ipv4.method manual ipv4.addresses 10.10.3.2/24 ipv6.method auto >/dev/null
    nmcli --wait 20 connection up tnm6 >/dev/null
    keep set tnm6 static ipv6 static 2001:db8:3::2/64 gw6 fe80::1 >/tmp/m1 2>&1
    check "static: applied and kept" grep -q kept..the.automatic /tmp/m1
    check "ipv6.method manual" [ "$(nm6 tnm6 method)" = manual ]
    check "ipv6.addresses has the address" sh -c "nmcli -g ipv6.addresses connection show tnm6 | grep -q '2001\\\\:db8\\\\:3\\\\:\\\\:2/64'"
    check "ipv6.gateway is the link-local router" sh -c "nmcli -g ipv6.gateway connection show tnm6 | grep -q 'fe80\\\\:\\\\:1'"
    check "IPv4 is as it was" sh -c "nmcli -g ipv4.addresses connection show tnm6 | grep -qx 10.10.3.2/24"
    live6 "the link has the address" has6 tnm6 2001:db8:3::2
    keep set tnm6 static ipv6 off >/tmp/m2 2>&1
    check "off: kept" grep -q kept..the.automatic /tmp/m2
    check "ipv6.method disabled, no addresses or gateway" sh -c "[ \"\$(nmcli -g ipv6.method connection show tnm6)\" = disabled ] && [ -z \"\$(nmcli -g ipv6.addresses connection show tnm6)\" ] && [ -z \"\$(nmcli -g ipv6.gateway connection show tnm6)\" ]"
    live6 "the link has no IPv6 address" sh -c '! ip -6 -o address show dev tnm6 | grep -q inet6'
    nokeep set tnm6 static ipv6 auto >/tmp/m3 2>&1; rc=$?
    check "auto, not kept: rolled back, exit 1" [ $rc = 1 ]
    check "ipv6.method is disabled again" [ "$(nm6 tnm6 method)" = disabled ]
    keep set tnm6 static ipv6 auto >/tmp/m4 2>&1
    check "auto: ipv6.method auto" [ "$(nm6 tnm6 method)" = auto ]
    keep set tnm6 static 10.10.3.9/24 >/tmp/m5 2>&1
    check "IPv4 change: kept" grep -q kept..the.automatic /tmp/m5
    check "IPv4 change: ipv6.method stays auto" [ "$(nm6 tnm6 method)" = auto ]
    "$CP" net set tnm6 static ipv6 static fe80::5/64 --dry-run >/tmp/m6 2>&1
    check "dry run: nothing changes" [ "$(nm6 tnm6 method)" = auto ]
    check "no keep timer is left" [ "$(timers)" = 0 ]
    nmcli connection delete tnm6 >/dev/null 2>&1
fi

# netplan's networkd renderer needs systemd-networkd running
command -v netplan >/dev/null && systemctl enable --now systemd-networkd >/dev/null 2>&1
# fresh LINK: a new veth pair (systemd-networkd keeps failing a link it once couldn't give an
# IPv6 address to, on a kernel without IPv6)
fresh() { ip link del "$1" >/dev/null 2>&1; link "$1"; }
# apply6 OUT ARGS...: a change that adds IPv6 addresses, applied and kept where the kernel has
# IPv6; elsewhere a dry run, whose diff the checks read (systemd-networkd fails the link)
apply6() { o=$1; shift; if [ $KV6 = 1 ]; then keep "$@" >"$o" 2>&1; else "$CP" net "$@" --dry-run >"$o" 2>&1; fi; }
# in6 LINE FILE OUT: the line is in the file (applied), or in the dry run's diff, added or
# unchanged
in6() { if [ $KV6 = 1 ]; then grep -qxF -- "$1" "$2"; else grep -qxF -e "  + $1" -e "    $1" "$3"; fi; }
# all6 FILE OUT LINE...: every line, as in6
all6() { f=$1 o=$2; shift 2; for l in "$@"; do in6 "$l" "$f" "$o" || return 1; done; }
applied6() { if [ $KV6 = 1 ]; then grep -q kept..the.automatic "$1"; else grep -q 'dry run: nothing was changed' "$1"; fi; }

if command -v netplan >/dev/null && systemctl is-active -q systemd-networkd; then
    section "netplan $(dpkg-query -W -f '${Version}' netplan.io 2>/dev/null) in front of systemd-networkd"
    mkdir -p /usr/local/sbin /etc/netplan /etc/systemd/network
    # netplan apply runs udevadm, which containers don't run: answer the calls it makes
    printf '#!/bin/sh\n# e2e shim: no udev in this container\ncase "$1" in control|trigger|settle) exit 0;; esac\nexec /usr/bin/udevadm "$@"\n' > /usr/local/sbin/udevadm
    chmod 755 /usr/local/sbin/udevadm
    fresh tnp6
    printf '[Match]\nName=x*\n[Link]\nUnmanaged=yes\n' > /etc/systemd/network/10-peers.network
    Y=/etc/netplan/50-v6.yaml R=/run/systemd/network/10-netplan-tnp6.network
    printf 'network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    tnp6:\n      addresses: [10.10.1.2/24]\n      routes:\n        - to: default\n          via: 10.10.1.1\n' > $Y
    chmod 600 $Y
    netplan apply >/dev/null 2>&1; networkctl reload; sleep 1
    apply6 /tmp/p1 set tnp6 static ipv6 static 2001:db8:1::2/64 gw6 2001:db8:1::1
    check "static: $([ $KV6 = 1 ] && echo kept || echo 'dry run')" applied6 /tmp/p1
    check "the YAML gets the IPv6 address, dhcp6 and accept-ra off" sh -c "grep -q '2001:db8:1::2/64' $([ $KV6 = 1 ] && echo $Y || echo /tmp/p1) && grep -q 'dhcp6: false' $([ $KV6 = 1 ] && echo $Y || echo /tmp/p1) && grep -q 'accept-ra: false' $([ $KV6 = 1 ] && echo $Y || echo /tmp/p1)"
    check "a default route through the IPv6 gateway" sh -c "grep -A1 'to: \"default\"' $([ $KV6 = 1 ] && echo $Y || echo /tmp/p1) | grep -q '2001:db8:1::1'"
    if [ $KV6 = 1 ]; then
        check "rendered: Address=, IPv6AcceptRA=no, ::/0 via the gateway" sh -c "grep -qx 'Address=2001:db8:1::2/64' $R && grep -qx 'IPv6AcceptRA=no' $R && grep -A1 -x 'Destination=::/0' $R | grep -qx 'Gateway=2001:db8:1::1'"
        live6 "the link has the address" has6 tnp6 2001:db8:1::2
    fi
    keep set tnp6 static ipv6 off >/tmp/p2 2>&1
    check "off: kept" grep -q kept..the.automatic /tmp/p2
    check "off: link-local: [], dhcp6 and accept-ra off, no IPv6 address" sh -c "grep -q 'link-local: \[\]' $Y && grep -q 'accept-ra: false' $Y && ! grep -q 2001 $Y"
    check "rendered: LinkLocalAddressing=no, IPv6AcceptRA=no" sh -c "grep -qx 'LinkLocalAddressing=no' $R && grep -qx 'IPv6AcceptRA=no' $R"
    check "one IPv4 default route" [ "$(grep -c 'to: "default"' $Y)" = 1 ]
    live6 "the link has no IPv6 address" sh -c '! ip -6 -o address show dev tnp6 | grep -q inet6'
    cp $Y /tmp/p.before
    nokeep set tnp6 static ipv6 auto >/tmp/p3 2>&1; rc=$?
    check "auto, not kept: rolled back, exit 1" [ $rc = 1 ]
    check "the YAML is back" cmp -s $Y /tmp/p.before
    keep set tnp6 static ipv6 auto >/tmp/p4 2>&1
    check "auto: kept" grep -q kept..the.automatic /tmp/p4
    check "auto: dhcp6 and accept-ra on, link-local back to the default" sh -c "grep -q 'dhcp6: true' $Y && grep -q 'accept-ra: true' $Y && ! grep -q link-local $Y"
    check "rendered: DHCP=ipv6, IPv6AcceptRA=yes, LinkLocalAddressing=ipv6" sh -c "grep -qx 'DHCP=ipv6' $R && grep -qx 'IPv6AcceptRA=yes' $R && grep -qx 'LinkLocalAddressing=ipv6' $R"
    keep set tnp6 static 10.10.1.5/24 >/tmp/p5 2>&1
    check "IPv4 change: kept, dhcp6 stays on" sh -c "grep -q kept..the.automatic /tmp/p5 && grep -q 10.10.1.5/24 $Y && grep -q 'dhcp6: true' $Y"
    check "the file stays private (0600)" [ "$(stat -c %a $Y)" = 600 ]
    check "no keep timer is left" [ "$(timers)" = 0 ]
fi

if systemctl is-active -q systemd-networkd 2>/dev/null; then
    section "systemd-networkd $(systemctl --version | head -1 | cut -d' ' -f2)"
    fresh tnd6
    F=/etc/systemd/network/50-tnd6.network
    printf '[Match]\nName=tnd6\n\n[Network]\nAddress=10.10.2.2/24\nGateway=10.10.2.1\n' > $F
    [ $KV6 = 1 ] && printf 'Address=2001:db8:2::2/64\n' >> $F
    chmod 644 $F
    networkctl reload; sleep 1
    since=$(date '+%Y-%m-%d %H:%M:%S')
    keep set tnd6 static 10.10.2.9/24 gw 10.10.2.1 >/tmp/d1 2>&1
    check "IPv4 change: kept" grep -q kept..the.automatic /tmp/d1
    if [ $KV6 = 1 ]; then
        check "IPv4 change: the IPv6 address stays" sh -c "grep -qx 'Address=2001:db8:2::2/64' $F && grep -qx 'Address=10.10.2.9/24' $F"
    fi
    keep set tnd6 static ipv6 off >/tmp/d2 2>&1
    check "off: kept" grep -q kept..the.automatic /tmp/d2
    check "off: LinkLocalAddressing=no, IPv6AcceptRA=no, no IPv6 address" sh -c "grep -qx 'LinkLocalAddressing=no' $F && grep -qx 'IPv6AcceptRA=no' $F && ! grep -q 2001 $F"
    check "the file stays readable by all, writable by root (0644)" [ "$(stat -c %a $F)" = 644 ]
    live6 "the link has no IPv6 address" sh -c '! ip -6 -o address show dev tnd6 | grep -q inet6'
    apply6 /tmp/d3 set tnd6 static ipv6 static 2001:db8:2::7/64 gw6 fe80::1
    check "static: $([ $KV6 = 1 ] && echo kept || echo 'dry run')" applied6 /tmp/d3
    check "static: Address=, Gateway=, IPv6AcceptRA=no" all6 $F /tmp/d3 'Address=2001:db8:2::7/64' 'Gateway=fe80::1' 'IPv6AcceptRA=no'
    live6 "the link has the address" has6 tnd6 2001:db8:2::7
    cp $F /tmp/d.before
    nokeep set tnd6 static ipv6 auto >/tmp/d4 2>&1; rc=$?
    check "auto, not kept: rolled back, exit 1" [ $rc = 1 ]
    check "the file is back" cmp -s $F /tmp/d.before
    keep set tnd6 static ipv6 auto >/tmp/d5 2>&1
    check "auto: kept, IPv6AcceptRA=yes, link-local back" sh -c "grep -q kept..the.automatic /tmp/d5 && grep -qx 'IPv6AcceptRA=yes' $F && grep -qx 'LinkLocalAddressing=ipv6' $F"
    check "networkd took every key (no warnings in its journal)" sh -c "! journalctl -u systemd-networkd --since '$since' --no-pager | grep -E 'tnd6.network.*(Unknown|Failed to parse|Invalid)'"
    check "networkctl: the file in use, configured" sh -c "networkctl status tnd6 | grep -q 50-tnd6.network && networkctl list --no-legend | grep -q 'tnd6 .*configured'"
    check "no keep timer is left" [ "$(timers)" = 0 ]
fi

if command -v ifquery >/dev/null; then
    if command -v ifreload >/dev/null; then two=1; name=ifupdown2; else two=0; name=ifupdown; fi
    section "$name $(dpkg-query -W -f '${Version}' $name 2>/dev/null)"
    fresh tif6
    F=/etc/network/interfaces.d/tif6
    grep -q 'interfaces.d' /etc/network/interfaces 2>/dev/null || printf 'source /etc/network/interfaces.d/*\n' >> /etc/network/interfaces
    ifdown --force tif6 >/dev/null 2>&1
    # no gateway: a container's own default route would make ifup fail ("File exists")
    if [ $two = 1 ]; then
        # ifupdown2: both families in one stanza without a family
        printf 'auto tif6\niface tif6\n    address 10.10.4.2/24\n    address 2001:db8:4::2/64\n' > $F
    else
        printf 'auto tif6\niface tif6 inet static\n    address 10.10.4.2/24\n    # local\n    post-up true\n\niface tif6 inet6 auto\n' > $F
    fi
    if [ $KV6 = 1 ] || [ $two = 0 ]; then
        ifup tif6 >/dev/null 2>&1
        keep set tif6 static 10.10.4.20/24 >/tmp/f1 2>&1
        check "IPv4 change: kept" grep -q kept..the.automatic /tmp/f1
    else
        # ifupdown2 can't give the link an IPv6 address here: the IPv4 change is a dry run
        "$CP" net set tif6 static 10.10.4.20/24 --dry-run >/tmp/f1 2>&1
        check "IPv4 change: dry run" grep -q 'dry run: nothing was changed' /tmp/f1
        # and the rest starts from IPv4 alone
        printf 'auto tif6\niface tif6\n    address 10.10.4.20/24\n' > $F
        ifreload -a >/dev/null 2>&1
    fi
    if [ $two = 1 ]; then
        check "IPv4 change: the IPv6 address in the same stanza stays" sh -c "grep -q 'address 2001:db8:4::2/64' $([ $KV6 = 1 ] && echo $F || echo /tmp/f1) && ! grep -q '^  - .*2001:db8:4::2' /tmp/f1"
    else
        check "IPv4 change: the inet6 stanza stays" grep -qx 'iface tif6 inet6 auto' $F
    fi
    check "ctrlpanel reads the stanza" sh -c "'$CP' net show tif6 --json | grep -q 10.10.4.20/24"
    apply6 /tmp/f2 set tif6 static ipv6 static 2001:db8:4::7/64 gw6 fe80::1
    check "static: $([ $KV6 = 1 ] && echo kept || echo 'dry run')" applied6 /tmp/f2
    check "static: an inet6 static stanza with the address and gateway" all6 $F /tmp/f2 'iface tif6 inet6 static' '    address 2001:db8:4::7/64' '    gateway fe80::1'
    check "the old IPv6 address goes" sh -c "! grep -q '^[^-]*2001:db8:4::2' $([ $KV6 = 1 ] && echo $F || echo /tmp/f2) || grep -q '^  - .*2001:db8:4::2' /tmp/f2"
    [ $KV6 = 1 ] && check "ifquery reads it" sh -c "ifquery tif6 | grep -q 2001:db8:4::7"
    live6 "the link has the address" has6 tif6 2001:db8:4::7
    keep set tif6 static ipv6 off >/tmp/f3 2>&1
    check "off: kept" grep -q kept..the.automatic /tmp/f3
    check "off: the disable_ipv6 hook, no inet6 stanza" sh -c "grep -q 'pre-up test ! -e /proc/sys/net/ipv6/conf/\$IFACE/disable_ipv6 || echo 1 >' $F && ! grep -q inet6 $F"
    check "ifupdown's own check passes" sh -c "if [ $two = 1 ]; then ifup -a -s; else ifquery --list; fi"
    live6 "disable_ipv6 is 1" sh -c '[ "$(cat /proc/sys/net/ipv6/conf/tif6/disable_ipv6)" = 1 ]'
    check "the interface came up again with the hook (it has its IPv4 address)" sh -c 'ip -4 -o address show dev tif6 | grep -q 10.10.4.20/'
    cp $F /tmp/f.before
    nokeep set tif6 static ipv6 auto >/tmp/f4 2>&1; rc=$?
    check "auto, not kept: rolled back, exit 1" [ $rc = 1 ]
    check "the file is back" cmp -s $F /tmp/f.before
    keep set tif6 static ipv6 auto >/tmp/f5 2>&1
    check "auto: kept" grep -q kept..the.automatic /tmp/f5
    if [ $two = 1 ]; then
        check "auto: no IPv6 lines (ifupdown2 leaves SLAAC to the kernel), no hook" sh -c "! grep -q -e 2001 -e disable_ipv6 -e inet6 $F"
    else
        check "auto: an inet6 auto stanza, no hook" sh -c "grep -qx 'iface tif6 inet6 auto' $F && ! grep -q disable_ipv6 $F"
    fi
    check "the interface is up with its IPv4 address" sh -c 'ip -4 -o address show dev tif6 | grep -q 10.10.4.20/'
    live6 "disable_ipv6 is 0 again" sh -c '[ "$(cat /proc/sys/net/ipv6/conf/tif6/disable_ipv6)" = 0 ]'
    check "no keep timer is left" [ "$(timers)" = 0 ]
fi

echo
echo "$pass passed, $fail failed, $skip skipped"
[ "$fail" = 0 ]
