#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Network › Usage and Alerts (sys::netmon) in a lab of network namespaces: real traffic and real
# faults through repeated `ctrlpanel net sample` runs, each alert started once and ended once.
# A client namespace (c0) behind a router namespace (r0, shaped to 20 Mb/s, an iperf3 server);
# the client's resolver points at an address with no server, so a dns rule fails.
#
#   docker run --rm --privileged -v "$PWD/work:/work" IMAGE sh /work/e2e-netmon.sh [/work/ctrlpanel]
#
# The image needs iproute2, iputils-ping, iperf3, iptables, python3 and util-linux (setpriv); it
# runs as root, without systemd (e2e-netmon-systemd.sh covers the timer and the journal).
set -u
CP=${1:-/work/ctrlpanel}
DATA=/var/lib/ctrlpanel-net
RULES=/etc/ctrlpanel/net-alerts.conf
L=$(mktemp -d)
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
section() { echo; echo "== $1"; }
c() { ip netns exec client "$@"; }
# a sample in the client namespace, as JSON in $L/s.json
S() { c "$CP" net sample --json > "$L/s.json" 2> "$L/s.err"; }
# the last sample's events: kind:rule-word:iface ...
ev() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(e["kind"]+":"+e["rule"].split()[0]+":"+e["iface"] for e in d["events"]))' "$L/s.json" 2>/dev/null; }
has() { case " $(ev) " in *" $1 "*) return 0 ;; esac; return 1; }
row() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); r=[x for x in d["rows"] if x["iface"]==sys.argv[2]]; print(r[0]["d"][sys.argv[3]] if r else -1)' "$L/s.json" "$1" "$2"; }

cleanup() {
    for ns in client router; do ip netns del "$ns" 2>/dev/null; done
    rm -rf /etc/netns/client
}
cleanup
mkdir -p /etc/netns/client
echo "nameserver 10.9.0.53" > /etc/netns/client/resolv.conf

lab() {
    ip link add c0 netns client type veth peer name r0 netns router
    ip -n client addr add 10.9.0.2/24 dev c0
    ip -n router addr add 10.9.0.1/24 dev r0
    ip -n client link set c0 up
    ip -n router link set r0 up
    ip -n client route add default via 10.9.0.1 2>/dev/null
    ip netns exec router tc qdisc add dev r0 root tbf rate 20mbit burst 32kb latency 50ms
}
for ns in client router; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
lab
ip netns exec client sysctl -qw net.ipv4.ping_group_range="0 2147483647"
ip netns exec router iperf3 -s -D -p 5201 >/dev/null 2>&1
sleep 1

mkdir -p /etc/ctrlpanel
cat > "$RULES" <<'EOF'
keep 30
ignore lo
rate c0 rx above 2 for 1
down c0 for 1
flap c0 above 1 in 10
gateway loss above 50 for 1
dns nonexistent.invalid for 2
EOF
chmod 644 "$RULES"
rm -rf "$DATA"

section "samples, rates and alerts"
S
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if not d["rows"] and any("first sample" in n for n in d["notes"]) and [r[0] for r in d["read"]]==["c0"] else 1)' "$L/s.json" \
    && ok "the first sample sets the baseline (c0 read, lo ignored)" || bad "first sample: $(head -c 400 "$L/s.json") $(cat "$L/s.err")"
m=$(stat -c '%a %U' "$DATA")
[ "$m" = "755 root" ] && ok "the data directory is made 0755, root's" || bad "data directory: $m"
sleep 1
c iperf3 -c 10.9.0.1 -p 5201 -R -t 4 >/dev/null 2>&1
S
rx=$(row c0 rx)
[ "$rx" -gt 7000000 ] 2>/dev/null && ok "4 s at 20 Mb/s received: $rx bytes in the row" || bad "rx after the download: $rx ($(cat "$L/s.err"))"
has alert:rate:c0 && ok "rate above 2 Mb/s: alert" || bad "no rate alert: $(ev)"
has alert:dns: && ok "nonexistent.invalid doesn't resolve twice in a row: alert" || bad "no dns alert on the second failure: $(ev)"
S
has clear:rate:c0 && ok "the next quiet sample: the rate alert ends" || bad "rate alert didn't end: $(ev)"
case " $(ev) " in *alert:dns:*) bad "the dns alert came again while it held" ;; *) ok "the dns alert isn't repeated while it holds" ;; esac

section "link down, flapping, gateway loss"
ip -n router link set r0 down
sleep 1
S
has alert:down:c0 && ok "the other end down: no carrier on c0, alert" || bad "no down alert: $(ev)"
has alert:gateway: && ok "the gateway doesn't answer while the link is down: alert" || bad "no gateway alert: $(ev)"
ip -n router link set r0 up
sleep 2
S
has clear:down:c0 && ok "carrier back: the down alert ends" || bad "down alert didn't end: $(ev)"
has alert:flap:c0 && ok "two link changes in 10 minutes: flap alert" || bad "no flap alert: $(ev)"
has clear:gateway: && ok "the gateway answers again: its alert ends" || bad "gateway alert didn't end: $(ev)"
ip netns exec router iptables -A INPUT -p icmp -j DROP
S
has alert:gateway: && ok "ping to the gateway dropped (link up): alert" || bad "no gateway alert for loss: $(ev)"
ip netns exec router iptables -F INPUT
S
has clear:gateway: && ok "and it ends" || bad "gateway alert didn't end: $(ev)"

section "counters reset, usage, the log"
ip -n client link del c0
lab
sleep 1
S
rx=$(row c0 rx)
[ "$rx" -ge 0 ] && [ "$rx" -lt 1000000 ] && ok "c0 made again (counters from 0): $rx bytes, not a wrap" || bad "after the reset: $rx"
c "$CP" net usage c0 range 1h --json > "$L/u.json" 2> "$L/u.err"
python3 -c 'import json,sys; u=json.load(open(sys.argv[1]))[0]; sys.exit(0 if u["iface"]=="c0" and u["rx"]>7000000 and u["rx_peak"]>2 and u["flaps"]>=2 and len(u["rx_series"])==48 else 1)' "$L/u.json" \
    && ok "usage: c0's total, busiest minute and link changes over the hour" || bad "usage: $(head -c 400 "$L/u.json") $(cat "$L/u.err")"
c "$CP" net usage range 1h > "$L/u.txt" 2>&1 && grep -q "^  c0 " "$L/u.txt" && ok "usage as text" || bad "usage text: $(cat "$L/u.txt")"
c "$CP" net alerts --json > "$L/a.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if len(d["rules"])==5 and not d["errors"] and any(a["firing"] for a in d["alerts"]) else 1)' "$L/a.json" \
    && ok "alerts: the five rules, one still alerting (dns)" || bad "alerts: $(head -c 400 "$L/a.json")"
n=$(c "$CP" net alerts log | grep -c "ALERT\|CLEAR")
[ "$n" -ge 10 ] && ok "the alert log: $n starts and ends" || bad "alert log: $n lines"
f=$DATA/$(date -u +%F).csv
[ "$(stat -c %a "$f" 2>/dev/null)" = 644 ] && ok "today's file (UTC date), 0644: $(wc -l < "$f") rows" || bad "day file $f"

section "retention, the lock, a dry run"
: > "$DATA/2000-01-01.csv"
S
[ ! -e "$DATA/2000-01-01.csv" ] && ok "a day older than kept (30) is removed" || bad "old day kept"
before=$(stat -c %Y:%s "$DATA/state.json")
sleep 1
c "$CP" net sample --dry-run > "$L/d.txt" 2>&1
[ "$(stat -c %Y:%s "$DATA/state.json")" = "$before" ] && grep -q "nothing written" "$L/d.txt" && ok "--dry-run writes nothing" || bad "dry run: $(cat "$L/d.txt")"
# the dns probe takes 5 s: a second sample meanwhile finds the lock taken
(c "$CP" net sample > "$L/l1.txt" 2>&1) &
sleep 1
c "$CP" net sample > "$L/l2.txt" 2>&1
wait $!
grep -q "another sample is running" "$L/l2.txt" && ok "two samples at once: the second refused" || bad "lock: $(cat "$L/l2.txt")"

section "what isn't trusted"
chmod 666 "$RULES"
S
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["rules"]==0 and any("others can write" in n for n in d["notes"]) else 1)' "$L/s.json" \
    && ok "a rules file others can write to is ignored" || bad "writable rules: $(head -c 300 "$L/s.json")"
chmod 644 "$RULES"
mv "$DATA" "$DATA.real"
mkdir -p /tmp/elsewhere && ln -s /tmp/elsewhere "$DATA"
c "$CP" net sample > "$L/x.txt" 2>&1 && bad "a data directory that is a link was used" || { grep -q "isn't a directory" "$L/x.txt" && ok "a data directory that is a link is refused" || bad "link: $(cat "$L/x.txt")"; }
rm "$DATA" && mv "$DATA.real" "$DATA"
chown 65534 "$DATA"
c "$CP" net sample > "$L/x.txt" 2>&1 && bad "a data directory of another user was used" || { grep -q "someone else" "$L/x.txt" && ok "a data directory of another user is refused" || bad "owner: $(cat "$L/x.txt")"; }
chown 0 "$DATA"

section "as nobody"
nob() { c setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp "$CP" "$@"; }
nob net usage c0 range 1h > "$L/n.txt" 2>&1 && grep -q "^  c0 " "$L/n.txt" && ok "usage reads as nobody" || bad "usage as nobody: $(cat "$L/n.txt")"
nob net alerts > "$L/n.txt" 2>&1 && grep -q "rate c0 rx above 2" "$L/n.txt" && ok "the rules read as nobody" || bad "alerts as nobody: $(cat "$L/n.txt")"
nob net sample > "$L/n.txt" 2>&1 && bad "nobody took a sample" || { grep -q "needs root" "$L/n.txt" && ok "a sample as nobody: refused (needs root)" || bad "sample as nobody: $(cat "$L/n.txt")"; }
nob net monitor on > "$L/n.txt" 2>&1 && bad "nobody turned monitoring on" || { grep -q "needs root" "$L/n.txt" && ok "monitor on as nobody: refused" || bad "monitor on as nobody: $(cat "$L/n.txt")"; }
"$CP" net monitor on --yes > "$L/n.txt" 2>&1 && bad "monitor on without systemd or cron succeeded" || { grep -q "no cron" "$L/n.txt" && ok "no systemd and no cron: monitor on says so" || bad "monitor on here: $(cat "$L/n.txt")"; }

section "the cost of a sample"
printf 'ignore lo\nrate c0 rx above 2 for 1\ndown c0 for 1\n' > "$RULES"
python3 - "$CP" <<'EOF'
import os, resource, subprocess, sys, time
cp = sys.argv[1]
ts = []
for _ in range(5):
    t = time.time()
    subprocess.run(["ip", "netns", "exec", "client", cp, "net", "sample"], capture_output=True)
    ts.append(time.time() - t)
    time.sleep(1.1)
cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
print(f"    {min(ts)*1000:.0f} to {max(ts)*1000:.0f} ms a sample (ip netns exec included), {(cpu.ru_utime + cpu.ru_stime) / 5 * 1000:.0f} ms CPU")
sys.exit(0 if max(ts) < 1.0 else 1)
EOF
[ $? = 0 ] && ok "a sample without probes takes well under a second" || bad "samples are slow"

cleanup
pkill -f "iperf3 -s" 2>/dev/null
echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
