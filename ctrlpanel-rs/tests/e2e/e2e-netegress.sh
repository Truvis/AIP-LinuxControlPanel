#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Network › Egress (sys::netegress and the egress rules) in a lab of network namespaces: real
# connections held open through repeated `ctrlpanel net sample` runs. A client namespace (c0)
# behind a router namespace (r0, 10.9.0.1 and 10.9.0.7) that accepts on every port used here.
#
# The positives copy what was reported, inert: no malware runs, only python holding sockets open.
# - Redis turned miner: redis-server, known to talk to 6379, then a pool on 14433 (Migo, Cado
#   Security and Darktrace 2024: pools on 9999, 14433 and 443).
# - A mail gateway's Perl running `openssl s_client -connect IP:8080` (Barracuda ESG,
#   CVE-2023-2868, Mandiant 2023): a program never seen connecting out before.
# - A program that deleted its own file after starting.
# The negatives: inbound connections to a port served here, loopback, the same connections again,
# a rule still learning. The variations: argv[0] and comm changed, connected UDP, an
# IPv4-mapped IPv6 socket, interpreters named by their script, another user's process, a burst.
#
#   docker run --rm --privileged -v "$PWD/work:/work" IMAGE sh /work/e2e-netegress.sh [/work/ctrlpanel]
#
# The image needs iproute2, python3, openssl and util-linux (setpriv); it runs as root.
set -u
CP=${1:-/work/ctrlpanel}
HERE=$(dirname "$0")
DATA=/var/lib/ctrlpanel-net
RULES=/etc/ctrlpanel/net-alerts.conf
L=$(mktemp -d)
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
section() { echo; echo "== $1"; }
c() { ip netns exec client "$@"; }
# one sample a second at most (the sampler refuses a second one in the same second)
S() { sleep 1; c "$CP" net sample --json > "$L/s.json" 2> "$L/s.err"; }
# the last sample's events, one per line: kind|rule|msg
ev() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); [print(e["kind"]+"|"+e["rule"]+"|"+e["msg"]) for e in d["events"]]' "$L/s.json" 2>/dev/null; }
nev() { ev | grep -c "^alert|egress" ; }
# a program's entry in the profile: python expression on p (the program) printed
prof() { python3 -c 'import json,sys; e=json.load(open(sys.argv[1])); p=e["programs"].get(sys.argv[2]); print(eval(sys.argv[3]) if p else "absent")' "$DATA/egress.json" "$1" "$2" 2>/dev/null; }
PIDS=""
# hold NAME CMD...: run CMD in the client namespace in the background until it says connected
hold() {
    n=$1
    shift
    c "$@" > "$L/$n.out" 2> "$L/$n.err" &
    PIDS="$PIDS $!"
    i=0
    while [ $i -lt 50 ] && ! grep -q connected "$L/$n.out" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    grep -q connected "$L/$n.out" || echo "  (hold $n: $(cat "$L/$n.err"))"
}

cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    pkill -f egress-hold.py 2>/dev/null
    pkill -f 's_client' 2>/dev/null
    for ns in client router; do ip netns del "$ns" 2>/dev/null; done
}
cleanup
for ns in client router; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add c0 netns client type veth peer name r0 netns router
ip -n client addr add 10.9.0.2/24 dev c0
ip -n router addr add 10.9.0.1/24 dev r0
ip -n router addr add 10.9.0.7/24 dev r0
ip -n client link set c0 up
ip -n router link set r0 up
ip -n client route add default via 10.9.0.1

# the helper where any user can run it; copies of the interpreter under other names
mkdir -p /opt/lab
cp "$HERE/egress-hold.py" /opt/lab/hold.py
cp "$HERE/egress-hold.py" /opt/lab/agent.py
chmod 755 /opt/lab /opt/lab/hold.py /opt/lab/agent.py
PY=$(readlink -f "$(command -v python3)")
cp "$PY" /usr/bin/redis-server
cp "$PY" /usr/bin/minerd
for i in 1 2 3 4 5 6 7 8; do cp "$PY" "/usr/bin/burst$i"; done
ip netns exec router python3 /opt/lab/hold.py listen 6379 14433 8080 7001 443 > /dev/null 2>&1 &
PIDS="$PIDS $!"
sleep 1

mkdir -p /etc/ctrlpanel
cat > "$RULES" <<'EOF'
keep 30
ignore lo
egress new-program after 0
egress new-program after 7
egress new-port redis-server after 0
egress new-dest redis-server after 0
EOF
chmod 644 "$RULES"
rm -rf "$DATA"

section "baseline: what runs now is learned, not alerted"
hold redis /usr/bin/redis-server /opt/lab/hold.py connect 600 tcp/10.9.0.1:6379
hold app python3 /opt/lab/hold.py connect 600 tcp/10.9.0.1:7001
# inbound to a port served here, and loopback: not egress
hold srv python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0",8443)); s.listen(); l=socket.socket(); l.bind(("127.0.0.1",9000)); l.listen(); print("connected", flush=True); a=s.accept(); b=l.accept(); time.sleep(600)'
ip netns exec router python3 -c 'import socket,time; s=socket.create_connection(("10.9.0.2",8443)); time.sleep(600)' &
PIDS="$PIDS $!"
hold lo python3 -c 'import socket,time; s=socket.create_connection(("127.0.0.1",9000)); print("connected", flush=True); time.sleep(600)'
sleep 0.5
S
[ -s "$L/s.json" ] && [ "$(nev)" = 0 ] && ok "the first sample alerts on nothing" || bad "first sample: $(ev) $(cat "$L/s.err")"
P=$(readlink -f "$PY")
[ "$(prof /usr/bin/redis-server 'sorted(p["dests"])')" = "['tcp 10.9.0.1:6379']" ] && ok "redis-server learned: tcp 10.9.0.1:6379" || bad "redis-server: $(prof /usr/bin/redis-server 'sorted(p["dests"])')"
[ "$(prof "$P /opt/lab/hold.py" 'sorted(p["ports"])')" = "['tcp/7001']" ] && ok "python named by its script: $P /opt/lab/hold.py" || bad "python: $(python3 -c 'import json; print(list(json.load(open("/var/lib/ctrlpanel-net/egress.json"))["programs"]))')"
progs=$(python3 -c 'import json; print(" ".join(sorted(json.load(open("/var/lib/ctrlpanel-net/egress.json"))["programs"])))')
case "$progs" in *-c*) bad "inbound or loopback taken for egress: $progs" ;; *) ok "inbound to a served port (8443) and loopback (9000) are not egress" ;; esac
m=$(stat -c '%a %U' "$DATA/egress.json")
[ "$m" = "600 root" ] && ok "egress.json is root's alone (0600)" || bad "egress.json mode: $m"
sleep 1
S
[ "$(nev)" = 0 ] && ok "the same connections again: nothing new" || bad "repeat: $(ev)"
c "$CP" net alerts --json > "$L/a.json"
python3 -c 'import json,sys; a=json.load(open(sys.argv[1]))["alerts"]; v={x["rule"]:x["value"] for x in a}; sys.exit(0 if v.get("egress new-program after 7","").startswith("learning until") and v.get("egress new-program after 0")=="nothing new" else 1)' "$L/a.json" \
    && ok "after 7 says learning until ...; after 0 says nothing new" || bad "rule states: $(head -c 600 "$L/a.json")"

section "Redis turned miner: a known program on a new port (Migo, pool on 14433)"
hold redis2 /usr/bin/redis-server /opt/lab/hold.py connect 600 tcp/10.9.0.1:14433
S
ev | grep -q '^alert|egress new-port redis-server after 0|/usr/bin/redis-server connects out on a new port: tcp 10.9.0.1:14433$' && ok "new-port: redis-server on tcp/14433" || bad "no new-port alert: $(ev)"
ev | grep -q '^alert|egress new-dest redis-server after 0|.*tcp 10.9.0.1:14433$' && ok "new-dest: the same connection is a new address too" || bad "no new-dest alert: $(ev)"
ev | grep -q '^alert|egress new-program' && bad "redis-server is not a new program: $(ev)" || ok "not a new program (it was learned)"
sleep 1
S
[ "$(nev)" = 0 ] && ok "still connected a minute later: no second alert" || bad "repeat alert: $(ev)"

section "a known port at a new address"
hold redis3 /usr/bin/redis-server /opt/lab/hold.py connect 600 tcp/10.9.0.7:6379
S
ev | grep -q '^alert|egress new-dest redis-server after 0|.*tcp 10.9.0.7:6379$' && ok "new-dest: redis-server to 10.9.0.7:6379" || bad "no new-dest: $(ev)"
ev | grep -q '^alert|egress new-port' && bad "6379 is a known port: $(ev)" || ok "no new-port (6379 is known)"

section "Barracuda ESG: openssl s_client to 8080, a program never seen connecting out"
mkfifo "$L/in"
c sh -c "exec openssl s_client -quiet -connect 10.9.0.1:8080 < '$L/in' > /dev/null 2>&1" &
PIDS="$PIDS $!"
exec 9> "$L/in"
sleep 1
S
ev | grep -q '^alert|egress new-program after 0|/usr/bin/openssl connects out for the first time: tcp 10.9.0.1:8080$' && ok "new-program: /usr/bin/openssl to 10.9.0.1:8080" || bad "no new-program for openssl: $(ev)"
ev | grep -q '^alert|egress new-program after 7' && bad "after 7 alerted while learning: $(ev)" || ok "the rule with after 7 is still learning: quiet"
ev | grep -q 'openssl.*new-port\|new-port.*openssl' && bad "new-port fired for openssl (rule names redis-server)" || ok "new-port redis-server ignores other programs"

section "a program that deleted its own file"
cp "$PY" /usr/bin/dropper
hold drop /usr/bin/dropper /opt/lab/hold.py connect 600 tcp/10.9.0.1:443
rm -f /usr/bin/dropper
S
ev | grep -q '^alert|egress new-program after 0|/usr/bin/dropper (deleted) connects out for the first time: tcp 10.9.0.1:443$' && ok "new-program: /usr/bin/dropper (deleted)" || bad "deleted binary: $(ev)"

section "variations"
# argv[0] and comm changed: the program is still the file that runs
hold minerd python3 -c 'import os; os.execv("/usr/bin/minerd", ["[kworker/0:1]", "/opt/lab/hold.py", "comm", "kworker", "600", "tcp/10.9.0.1:443"])'
c ss -tnpH dst 10.9.0.1:443 > "$L/ss.txt"
S
grep -q '"kworker"' "$L/ss.txt" && ok "ss names it kworker (comm set; argv[0] [kworker/0:1])" || bad "comm not set: $(cat "$L/ss.txt") $(cat "$L/minerd.err")"
ev | grep -q '^alert|egress new-program after 0|/usr/bin/minerd connects out' && ok "the profile names /usr/bin/minerd, not [kworker/0:1] or kworker" || bad "argv0/comm: $(ev)"
# connected UDP
hold udp /usr/bin/redis-server /opt/lab/hold.py connect 600 udp/10.9.0.1:5353
S
ev | grep -q '^alert|egress new-port redis-server after 0|.*udp 10.9.0.1:5353$' && ok "connected UDP: new-port udp/5353" || bad "udp: $(ev)"
# an IPv4-mapped IPv6 socket
if c python3 -c 'import socket; socket.socket(socket.AF_INET6)' 2>/dev/null; then
    hold v6 /usr/bin/redis-server /opt/lab/hold.py connect 600 tcp6/::ffff:10.9.0.1:8080
    S
    ev | grep -q '^alert|egress new-port redis-server after 0|.*tcp 10.9.0.1:8080$' && ok "IPv4-mapped IPv6 to ::ffff:10.9.0.1 is recorded as tcp 10.9.0.1:8080" || bad "mapped: $(ev)"
else
    echo "  skip  IPv4-mapped IPv6 (no IPv6 in this kernel)"
fi
# another user's process, an interpreter named by its script; python -c
hold nobody setpriv --reuid=65534 --regid=65534 --clear-groups python3 /opt/lab/agent.py connect 600 tcp/10.9.0.1:7001
hold inline python3 -c 'import socket,time; s=socket.create_connection(("10.9.0.1",443)); print("connected", flush=True); time.sleep(600)'
S
ev | grep -q "|$P /opt/lab/agent.py connects out for the first time: tcp 10.9.0.1:7001\$" && ok "nobody's python /opt/lab/agent.py: a new program" || bad "nobody: $(ev)"
ev | grep -q "|$P -c connects out for the first time: tcp 10.9.0.1:443\$" && ok "python -c: named $P -c" || bad "inline: $(ev)"
# a connection that comes and goes between two samples isn't seen (a documented blind spot)
c curl -s -m 3 -o /dev/null http://10.9.0.1:7001/ 2>/dev/null
S
[ "$(prof /usr/bin/curl 'p')" = absent ] && ok "blind spot as documented: curl, gone before the sample, isn't in the profile" || bad "curl seen?"
# a burst: 8 new programs in one sample, 5 alerts and one that counts the rest
for i in 1 2 3 4 5 6 7 8; do hold "b$i" "/usr/bin/burst$i" /opt/lab/hold.py connect 600 tcp/10.9.0.1:443; done
S
n=$(ev | grep -c '^alert|egress new-program after 0|/usr/bin/burst')
ev | grep -q '^alert|egress new-program after 0|and 3 more new connection(s) out this minute' && [ "$n" = 5 ] && ok "a burst of 8: 5 alerts and 'and 3 more'" || bad "burst: $n $(ev)"
tail -n 30 "$DATA/alerts.log" | grep -c burst > "$L/n" ; [ "$(cat "$L/n")" -ge 5 ] && ok "alerts.log has them" || bad "alerts.log: $(tail -3 "$DATA/alerts.log")"

section "reading the profile"
"$CP" net egress > "$L/e.txt" 2>&1
grep -q '/usr/bin/redis-server' "$L/e.txt" && grep -q 'tcp/6379' "$L/e.txt" && ok "net egress lists the programs and their ports" || bad "net egress: $(head -5 "$L/e.txt")"
"$CP" net egress redis-server > "$L/e1.txt" 2>&1
for d in "tcp 10.9.0.1:6379" "tcp 10.9.0.1:14433" "tcp 10.9.0.7:6379" "udp 10.9.0.1:5353"; do
    grep -q "$d" "$L/e1.txt" || { bad "net egress redis-server misses $d"; break; }
done && ok "net egress redis-server: the 4 destinations it had"
"$CP" net egress redis-server --json | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if list(d)==["/usr/bin/redis-server"] and len(d["/usr/bin/redis-server"]["dests"])>=4 else 1)' && ok "--json: the program with its destinations" || bad "egress --json"
"$CP" net egress nosuch > /dev/null 2>&1; [ $? = 1 ] && ok "an unknown program: exit 1" || bad "unknown program exit"
setpriv --reuid=65534 --regid=65534 --clear-groups "$CP" net egress > "$L/n.txt" 2>&1
grep -q 'kept for root alone' "$L/n.txt" && ! grep -q '10.9.0' "$L/n.txt" && ok "as nobody: counts only ($(head -c 80 "$L/n.txt"))" || bad "nobody view: $(cat "$L/n.txt")"
setpriv --reuid=65534 --regid=65534 --clear-groups "$CP" net egress --json | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if len(d["programs"])>=10 and "dests" not in json.dumps(d) else 1)' && ok "as nobody --json: the summary, no destinations" || bad "nobody --json"

section "metrics"
"$CP" net metrics > /work/egress-metrics.prom 2> "$L/m.err"
nd=$(prof /usr/bin/redis-server 'len(p["dests"])')
grep -q "^ctrlpanel_net_egress_destinations{program=\"/usr/bin/redis-server\",unit=\"\"} $nd\$" /work/egress-metrics.prom && ok "ctrlpanel_net_egress_destinations for redis-server: $nd, as in the profile" || bad "metrics: $(grep redis /work/egress-metrics.prom) (profile $nd)"
grep -q '^ctrlpanel_net_egress_programs ' /work/egress-metrics.prom && grep -q '^ctrlpanel_net_alerts_started_total ' /work/egress-metrics.prom && ok "egress programs and alerts started counted" || bad "metrics families"
grep -q 'ctrlpanel_net_alert_active{rule="egress' /work/egress-metrics.prom && bad "egress rules in alert_active (they never end)" || ok "egress rules aren't in alert_active"
mkdir -p /var/lib/node_exporter/textfile
printf 'textfile /var/lib/node_exporter/textfile\n' >> "$RULES"
S
f=/var/lib/node_exporter/textfile/ctrlpanel_net.prom
[ -f "$f" ] && [ "$(stat -c %a "$f")" = 644 ] && grep -q '^ctrlpanel_net_receive_bytes_total{interface="c0"}' "$f" && ok "textfile: $f written (0644)" || bad "textfile: $(ls -la /var/lib/node_exporter/textfile) $(cat "$L/s.err")"
[ "$(ls -A /var/lib/node_exporter/textfile | wc -l)" = 1 ] && ok "no temporary file left behind" || bad "leftovers: $(ls -A /var/lib/node_exporter/textfile)"
rm -rf /var/lib/node_exporter/textfile
ln -s /etc /var/lib/node_exporter/textfile
S
python3 -c 'import json,sys; sys.exit(0 if any("textfile" in n and "not a directory" in n for n in json.load(open(sys.argv[1]))["notes"]) else 1)' "$L/s.json" && [ ! -e /etc/ctrlpanel_net.prom ] && ok "a textfile directory that is a link: refused, noted" || bad "link dir: $(cat "$L/s.json" | head -c 300) $(ls /etc/ctrlpanel_net.prom 2>&1)"
rm -f /var/lib/node_exporter/textfile
sed -i '/^textfile/d' "$RULES"

section "forgetting"
# a destination not seen for longer than kept goes; back again later it is new
python3 - <<'EOF'
import json
p="/var/lib/ctrlpanel-net/egress.json"
e=json.load(open(p))
d=e["programs"]["/usr/bin/redis-server"]["dests"]["tcp 10.9.0.7:6379"]
d["first"]-=40*86400; d["last"]-=40*86400
json.dump(e,open(p,"w"))
EOF
for p in $(pgrep -f 'connect 600 tcp/10.9.0.7:6379'); do kill "$p"; done
sleep 0.5
S
[ "$(prof /usr/bin/redis-server '"tcp 10.9.0.7:6379" in p["dests"]')" = False ] && ok "a destination last seen 40 days ago (keep 30) is forgotten" || bad "prune: $(prof /usr/bin/redis-server 'sorted(p["dests"])')"
hold redis4 /usr/bin/redis-server /opt/lab/hold.py connect 600 tcp/10.9.0.7:6379
S
ev | grep -q '^alert|egress new-dest redis-server after 0|.*tcp 10.9.0.7:6379$' && ok "back again: new" || bad "back again: $(ev)"
echo garbage > "$DATA/egress.json"
S
[ -s "$L/s.json" ] && [ "$(nev)" = 0 ] && python3 -c 'import json; json.load(open("/var/lib/ctrlpanel-net/egress.json"))' && ok "a corrupt profile: the sample starts a new baseline (no alert storm)" || bad "corrupt: $(cat "$L/s.err") $(ev)"

section "rules"
c "$CP" net alerts add egress new-dest '*' > "$L/r.txt" 2>&1; [ $? = 1 ] && grep -q 'new-dest' "$L/r.txt" && ok "egress new-dest * refused" || bad "new-dest *: $(cat "$L/r.txt")"
c "$CP" net alerts add egress new-port nginx after 999 > "$L/r.txt" 2>&1; [ $? = 1 ] && ok "after 999 refused" || bad "after 999: $(cat "$L/r.txt")"
c "$CP" net alerts add egress new-port nginx after 3 --yes > "$L/r.txt" 2>&1 && grep -q '^egress new-port nginx after 3$' "$RULES" && ok "net alerts add egress new-port nginx after 3" || bad "add: $(cat "$L/r.txt")"

cleanup
echo
echo "egress lab: $pass passed, $fail failed"
[ "$fail" = 0 ]
