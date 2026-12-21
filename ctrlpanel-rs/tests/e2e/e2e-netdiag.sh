#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Network › Diagnose against a lab of network namespaces with faults put in on purpose: every
# fault the diagnosis claims to find must come out as the right layer, and a healthy network as
# no failure. Also the speed test's figures against a shaped link (a known rate, with and without
# a big queue), the path, Compare, the LAN test, TCP health, and the checks as nobody.
#
# Run as root in a privileged container (namespaces, tc, iptables) that has iproute2,
# iputils-ping, iputils-tracepath, mtr-tiny, iperf3, curl, python3, openssl, iptables and
# ca-certificates; the binary at /work/ctrlpanel, netlab_servers.py next to this script.
#
#   client (c0 10.9.0.2, 2001:db8:9::2) ── router ── inet (1.1.1.1, 8.8.8.8, their IPv6, DNS
#   10.8.0.53, web 10.8.0.80 with a lab CA's certificate for cloudflare.com)
#   client c1 10.7.0.2 ── router: a second interface with no default route (Compare)
#
# Kernels without IPv6, netem or dummy interfaces (some VM and container kernels) still run it:
# the anycast addresses sit on the inet namespace's loopback, loss comes from an iptables
# random drop, and the IPv6 scenarios are reported as not run.

set -u
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
section() { echo; echo "== $1"; }
CP=${CP:-/work/ctrlpanel}
HERE=$(cd "$(dirname "$0")" && pwd)
FLAG=/tmp/netlab
L=/tmp/netlab-run
mkdir -p "$FLAG" "$L"
rm -f "$FLAG"/*
V6=0
[ -d /proc/sys/net/ipv6 ] && V6=1
# add6 ARGS: an IPv6 address or route, only where the kernel has IPv6
add6() { [ "$V6" = 1 ] && "$@"; return 0; }

cleanup() {
    [ -n "${SRV-}" ] && kill "$SRV" 2>/dev/null
    for ns in client router inet; do ip netns del "$ns" 2>/dev/null; done
    pkill -f "iperf3 -s" 2>/dev/null
    rm -rf /etc/netns/client
}
trap cleanup EXIT
cleanup

# ------------------------------------------------------------------------------ the lab
for ns in client router inet; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
# IPv6 addresses survive a link going down, as IPv4's do: the link and carrier faults below would
# otherwise flush them, and IPv6 stayed broken for every check after
for ns in client router; do add6 ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.keep_addr_on_down=1; done
ip link add c0 netns client type veth peer name r0 netns router
ip link add c1 netns client type veth peer name r2 netns router
ip link add r1 netns router type veth peer name i0 netns inet
ip -n client addr add 10.9.0.2/24 dev c0
add6 ip -n client addr add 2001:db8:9::2/64 dev c0 nodad
ip -n client addr add 10.7.0.2/24 dev c1
ip -n router addr add 10.9.0.1/24 dev r0
add6 ip -n router addr add 2001:db8:9::1/64 dev r0 nodad
ip -n router addr add 10.7.0.1/24 dev r2
ip -n router addr add 10.8.0.1/24 dev r1
add6 ip -n router addr add 2001:db8:8::1/64 dev r1 nodad
ip -n inet addr add 10.8.0.2/24 dev i0
add6 ip -n inet addr add 2001:db8:8::2/64 dev i0 nodad
# the "internet's" addresses on the inet namespace's loopback (no dummy driver needed)
for a in 1.1.1.1/32 8.8.8.8/32 10.8.0.53/32 10.8.0.80/32; do ip -n inet addr add "$a" dev lo; done
for a in 2606:4700:4700::1111/128 2001:4860:4860::8888/128 2001:db8:8::80/128; do add6 ip -n inet addr add "$a" dev lo; done
for l in "client c0" "client c1" "router r0" "router r1" "router r2" "inet i0"; do set -- $l; ip -n "$1" link set "$2" up; done
ip -n client route add default via 10.9.0.1 dev c0
add6 ip -n client -6 route add default via 2001:db8:9::1 dev c0
ip -n router route add default via 10.8.0.2
add6 ip -n router -6 route add default via 2001:db8:8::2
ip -n inet route add default via 10.8.0.1
add6 ip -n inet -6 route add default via 2001:db8:8::1
ip netns exec router sysctl -qw net.ipv4.ip_forward=1
add6 ip netns exec router sysctl -qw net.ipv6.conf.all.forwarding=1
# ping as any user in the client namespace (its own sysctl)
ip netns exec client sysctl -qw net.ipv4.ping_group_range="0 2147483647"
mkdir -p /etc/netns/client
echo "nameserver 10.8.0.53" > /etc/netns/client/resolv.conf

# a CA the container trusts, and its certificate for cloudflare.com and *.cloudflare.com
cd "$L"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=netlab CA" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout web.key -out web.csr -subj "/CN=cloudflare.com" >/dev/null 2>&1
printf 'subjectAltName=DNS:cloudflare.com,DNS:*.cloudflare.com\n' > ext
openssl x509 -req -in web.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out web.crt -days 2 -extfile ext >/dev/null 2>&1
cp ca.crt /usr/local/share/ca-certificates/netlab.crt && update-ca-certificates >/dev/null 2>&1
ip netns exec inet python3 "$HERE/netlab_servers.py" 10.8.0.80 2001:db8:8::80 "$L/web.crt" "$L/web.key" 10.8.0.53 > "$L/servers.log" 2>&1 &
SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do grep -q "servers up" "$L/servers.log" 2>/dev/null && break; sleep 1; done
grep -q "servers up" "$L/servers.log" || { echo "the lab's servers didn't start:"; cat "$L/servers.log"; exit 1; }
# v6 LAYER: what to expect from IPv6 checks on this kernel
v6() { if [ "$V6" = 1 ]; then echo "$1"; else echo "Info"; fi; }

# run CMD... in the client namespace, with no proxy set
c() { ip netns exec client env -u https_proxy -u HTTPS_PROXY -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY "$@"; }
# diagnose IFACE: the checks as JSON, in $L/d.json
diagnose() { c "$CP" net diagnose "$@" --json > "$L/d.json" 2> "$L/d.err"; }
# st LAYER: that check's status in the last diagnose (Ok, Warn, Fail, Info, Skip)
st() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(next((c["st"] for c in d["checks"] if c["layer"]==sys.argv[2]), "none"))' "$L/d.json" "$1"; }
res() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(next((c["result"] for c in d["checks"] if c["layer"]==sys.argv[2]), ""))' "$L/d.json" "$1"; }
fails() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(c["layer"] for c in d["checks"] if c["st"]=="Fail"))' "$L/d.json"; }
# why LAYER...: the failing checks' results and evidence, for a failure message
why() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("; ".join(c["layer"]+": "+c["result"]+" ["+" | ".join(c["evidence"])+"]" for c in d["checks"] if c["st"]=="Fail"))' "$L/d.json"; }
expect() { # expect LAYER STATUS[|STATUS] WHAT
    got=$(st "$1")
    case "|$2|" in *"|$got|"*) ok "$3: $1 is $got ($(res "$1"))" ;; *) bad "$3: $1 is $got, wanted $2 ($(res "$1"))" ;; esac
}

section "healthy network"
diagnose c0
f=$(fails)
[ -z "$f" ] && ok "no layer fails" || bad "layers fail on a healthy network: $f"
expect Link Ok healthy
expect Address Ok healthy
expect Route Ok healthy
expect Gateway Ok healthy
expect DNS Ok healthy
expect "Internet (IPv4)" Ok healthy
expect "Internet (IPv6)" "$(v6 Ok)" healthy
expect Web Ok healthy
expect "Path MTU" Ok healthy
expect Clock Ok healthy
expect Proxy Ok healthy

section "faults, one at a time"
ip -n client link set c0 down
diagnose c0; expect Link Fail "interface down"
ip -n client link set c0 up
ip -n client route add default via 10.9.0.1 dev c0 2>/dev/null
add6 ip -n client -6 route add default via 2001:db8:9::1 dev c0 2>/dev/null

ip -n router link set r0 down; sleep 1
diagnose c0; expect Link Fail "no carrier (the other end down)"
ip -n router link set r0 up; sleep 2
ip -n client route add default via 10.9.0.1 dev c0 2>/dev/null
add6 ip -n client -6 route add default via 2001:db8:9::1 dev c0 2>/dev/null

ip -n client addr del 10.9.0.2/24 dev c0
add6 ip -n client addr del 2001:db8:9::2/64 dev c0
ip -n client addr add 169.254.10.10/16 dev c0
diagnose c0; expect Address Fail "self-assigned address (no DHCP answer)"
ip -n client addr del 169.254.10.10/16 dev c0
ip -n client addr add 10.9.0.2/24 dev c0
add6 ip -n client addr add 2001:db8:9::2/64 dev c0 nodad
ip -n client route add default via 10.9.0.1 dev c0 2>/dev/null
add6 ip -n client -6 route add default via 2001:db8:9::1 dev c0 2>/dev/null

ip -n client route del default
add6 ip -n client -6 route del default
diagnose c0; expect Route Warn "no default route"
ip -n client route add default via 10.9.0.99 dev c0
diagnose c0; expect Gateway Fail "a gateway that isn't there"
ip -n client route replace default via 10.9.0.1 dev c0
add6 ip -n client -6 route add default via 2001:db8:9::1 dev c0

touch "$FLAG/dns-dead"
diagnose c0; expect DNS Fail "the resolver doesn't answer"
rm -f "$FLAG/dns-dead"

ip netns exec router iptables -A FORWARD -p tcp -j DROP
diagnose c0; expect "Internet (IPv4)" Fail "TCP blocked on the way out"
ip netns exec router iptables -F FORWARD

if [ "$V6" = 1 ]; then
    ip netns exec router ip6tables -A FORWARD -j DROP
    diagnose c0; expect "Internet (IPv6)" Fail "IPv6 broken past the router"
    ip netns exec router ip6tables -F FORWARD
else
    echo "  -     IPv6 broken past the router: not run (this kernel has no IPv6)"
fi

touch "$FLAG/portal"
diagnose c0; expect Web Fail "a captive portal"
case "$(res Web)" in *portal.example/login*) ok "and names the sign-in page" ;; *) bad "the sign-in page isn't named: $(res Web)" ;; esac
rm -f "$FLAG/portal"

touch "$FLAG/skew"
diagnose c0; expect Clock Fail "the server's clock two hours off"
rm -f "$FLAG/skew"

# an MTU black hole: a 1400-byte hop, and its "fragmentation needed" dropped
ip -n router link set r1 mtu 1400
ip -n inet link set i0 mtu 1400
ip netns exec router iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP
ip -n client route flush cache 2>/dev/null
diagnose c0; expect "Path MTU" Warn "an MTU black hole"
ip netns exec router iptables -F OUTPUT
ip -n client route flush cache 2>/dev/null
diagnose c0; expect "Path MTU" Info "a smaller path MTU the network reports"
ip -n router link set r1 mtu 1500
ip -n inet link set i0 mtu 1500

# 80% of the router's ping answers dropped (iptables' random drop: no netem needed)
ip netns exec router iptables -A OUTPUT -p icmp --icmp-type echo-reply -m statistic --mode random --probability 0.8 -j DROP
diagnose c0; expect Gateway "Warn|Info" "80% loss to the gateway"
ip netns exec router iptables -F OUTPUT

ip netns exec client env https_proxy=http://10.9.0.1:3128 "$CP" net diagnose c0 --json > "$L/d.json" 2>/dev/null
expect Proxy Info "a proxy set"
expect Web "Warn|Fail" "a proxy that isn't there"

diagnose c1; expect Route Warn "an interface without a default route"
expect "Internet (IPv4)" Skip "and nothing beyond it is tried"

section "as nobody"
ip netns exec client setpriv --reuid=65534 --regid=65534 --clear-groups env -u https_proxy -u HTTPS_PROXY HOME=/tmp "$CP" net diagnose c0 --json > "$L/d.json" 2> "$L/d.err"
f=$(fails)
[ -z "$f" ] && ok "no layer fails as nobody" || bad "layers fail as nobody: $(why) $(cat "$L/d.err")"
expect "Internet (IPv4)" Ok "as nobody, bound to c0"

section "speed test against a shaped link"
# LAB_SKIP_SPEED=1 under emulation (QEMU without KVM): the CPU, not the shaped link, is the
# bottleneck there, so no queue builds and the rates are the emulator's
if [ -n "${LAB_SKIP_SPEED:-}" ]; then
    echo "  -     shaped-link speed checks: not run (LAB_SKIP_SPEED)"
else
    # 50 Mb/s down and 20 up, each with a big queue (400 ms): bufferbloat must show. The lab's web
    # server sends with CUBIC, as most servers do: under BBR (some kernels' default) the sender paces
    # at the bottleneck's rate and the queue never fills (27 to 46 ms here, against 182 with CUBIC)
    ip netns exec router tc qdisc add dev r0 root tbf rate 50mbit burst 64kb latency 400ms
    ip netns exec router tc qdisc add dev r1 root tbf rate 20mbit burst 64kb latency 400ms
    c "$CP" net speed c0 size small --json > "$L/s.json" 2> "$L/s.err"
    num() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); v=eval(sys.argv[2], {}, {"d": d}); print("" if v is None else round(v, 1))' "$L/s.json" "$1"; }
    down=$(num 'd["down_mbps"]'); up=$(num 'd["up_mbps"]'); idle=$(num 'd["idle"]["median"] if d["idle"] else None'); ld=$(num 'd["loaded_down"]["median"] if d["loaded_down"] else None')
    echo "    measured: down $down Mb/s, up $up Mb/s, idle $idle ms, loaded down $ld ms"
    python3 -c "import sys; sys.exit(0 if 40 <= float('${down:-0}') <= 55 else 1)" && ok "download $down Mb/s on a 50 Mb/s link" || bad "download $down Mb/s on a 50 Mb/s link"
    python3 -c "import sys; sys.exit(0 if 15 <= float('${up:-0}') <= 22 else 1)" && ok "upload $up Mb/s on a 20 Mb/s link" || bad "upload $up Mb/s on a 20 Mb/s link"
    BIG=$(python3 -c "print(float('${ld:-0}') - float('${idle:-0}'))")
    python3 -c "import sys; sys.exit(0 if $BIG > 30 else 1)" && ok "a 400 ms queue shows as bufferbloat ($idle → $ld ms)" || bad "the big queue doesn't show: $idle → $ld ms"
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["colo"]=="LAB" and "client_ip" in d else 1)' "$L/s.json" && ok "Cloudflare's headers read (location LAB)" || bad "the server's headers weren't read"
    # the same rate with a short queue: little bloat
    ip netns exec router tc qdisc replace dev r0 root tbf rate 50mbit burst 64kb latency 5ms
    ip netns exec router tc qdisc replace dev r1 root tbf rate 20mbit burst 64kb latency 5ms
    c "$CP" net speed c0 size small --json > "$L/s.json" 2> "$L/s.err"
    idle=$(num 'd["idle"]["median"] if d["idle"] else None'); ld=$(num 'd["loaded_down"]["median"] if d["loaded_down"] else None'); down=$(num 'd["down_mbps"]')
    python3 -c "import sys; s = float('${ld:-999}') - float('${idle:-0}'); sys.exit(0 if s < 30 and $BIG > 2 * s else 1)" && ok "a short queue shows little bloat ($idle → $ld ms, $down Mb/s), under half the big queue's" || bad "a short queue still shows bloat: $idle → $ld ms (big queue +$BIG ms)"
    ip netns exec router tc qdisc del dev r0 root
    ip netns exec router tc qdisc del dev r1 root
fi
# a server that isn't there: the test ends in seconds, saying why (each URL of curl's batch of
# twenty had its own connection timeout: two minutes before it gave up)
t0=$(date +%s)
c "$CP" net speed c0 server https://10.8.0.99 --json > "$L/sx.json" 2> "$L/sx.err"
t=$(( $(date +%s) - t0 ))
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["down_mbps"] is None and any("answer" in n for n in d["notes"]) else 1)' "$L/sx.json" && [ "$t" -lt 15 ] \
    && ok "a server that isn't there: no test, in $t s ($(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["notes"][-1])' "$L/sx.json"))" \
    || bad "a server that isn't there: ${t} s, $(head -c 300 "$L/sx.json")"

section "path, compare, LAN, TCP health, history"
c "$CP" net path 1.1.1.1 c0 --json > "$L/p.json" 2> "$L/p.err"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); h=d["hops"]; sys.exit(0 if len(h) >= 2 and h[0]["host"]=="10.9.0.1" and h[-1]["host"]=="1.1.1.1" else 1)' "$L/p.json" && ok "path: the router, then 1.1.1.1 ($(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tool"])' "$L/p.json"))" || bad "path: $(cat "$L/p.json" "$L/p.err" | head -5)"
c "$CP" net compare --json > "$L/c.json" 2> "$L/c.err"
python3 -c 'import json,sys; q={x["iface"]: x for x in json.load(open(sys.argv[1]))}; sys.exit(0 if q.get("c0",{}).get("verdict")=="works" and q.get("c1",{}).get("verdict")!="works" else 1)' "$L/c.json" && ok "compare: c0 works, c1 (no default route) doesn't" || bad "compare: $(cat "$L/c.json" | head -20)"
ip netns exec inet iperf3 -s -D -p 5201 >/dev/null 2>&1; sleep 1
ip netns exec router tc qdisc add dev r0 root tbf rate 30mbit burst 64kb latency 50ms
c "$CP" net lan 10.8.0.2 c0 seconds 3 reverse --json > "$L/l.json" 2> "$L/l.err"
r=$(python3 -c 'import json,sys; print(round(json.load(open(sys.argv[1]))["received_mbps"],1))' "$L/l.json" 2>/dev/null)
python3 -c "import sys; sys.exit(0 if 20 <= float('${r:-0}') <= 33 else 1)" && ok "LAN test: $r Mb/s received on a 30 Mb/s link" || bad "LAN test: '$r' ($(cat "$L/l.err"))"
ip netns exec router tc qdisc del dev r0 root
# a long run's report is more than a pipe holds (64 KiB): read only once iperf3 ended, iperf3
# waited on the write and the test hung until its time limit
c iperf3 -c 10.8.0.2 -p 5201 -t 20 -P 8 -J > "$L/big.json" 2>/dev/null
sz=$(wc -c < "$L/big.json")
t0=$(date +%s)
c "$CP" net lan 10.8.0.2 c0 seconds 20 streams 8 --json > "$L/l2.json" 2> "$L/l2.err"
t=$(( $(date +%s) - t0 ))
python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["received_mbps"] > 0 else 1)' "$L/l2.json" && [ "$t" -lt 40 ] && [ "$sz" -gt 65536 ] \
    && ok "LAN test: 20 s on 8 connections ($sz bytes of report, more than a pipe holds) ended in $t s" \
    || bad "LAN test, long run: ${t} s, report $sz bytes: $(head -c 300 "$L/l2.json") $(cat "$L/l2.err")"
( sleep 2; ip netns exec inet iperf3 -c 10.8.0.2 -p 5299 -t 2 >/dev/null 2>&1 ) &
ip netns exec inet "$CP" net lan serve port 5299 --json > "$L/ls.json" 2> "$L/ls.err"
python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["received_mbps"] > 0 else 1)' "$L/ls.json" && ok "LAN serve: one test from another machine received" || bad "LAN serve: $(cat "$L/ls.json" "$L/ls.err" | head -3)"
c curl -s -o /dev/null --limit-rate 2M "https://speed.cloudflare.com/__down?bytes=20000000" &
dl=$!
sleep 2
c "$CP" net tcp --json > "$L/t.json"
python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); sys.exit(0 if any(x["peer"].startswith("10.8.0.80") and x["rtt_ms"] is not None for x in v) else 1)' "$L/t.json" && ok "TCP health: the download's connection with its RTT" || bad "TCP health: $(head -c 300 "$L/t.json")"
# the download only: a bare wait also waits for the lab's servers, which never end
wait "$dl"
n=$(c "$CP" net history --json | python3 -c 'import json,sys; v=json.load(sys.stdin); print(len(v), len([x for x in v if "client_ip" in json.dumps(x)]))')
case "$n" in *" 0") ok "history: $n (runs, and none keeps this machine's address)" ;; *) bad "history: $n" ;; esac

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
