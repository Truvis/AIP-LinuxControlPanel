#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# The network monitor as it runs for real: `ctrlpanel net monitor on` sets up the timer (or the
# cron line where systemd isn't PID 1), samples arrive every minute on their own, an alert reaches
# the journal, `off` takes it away again and a rollback brings it back. Run as root on a booted
# system (sweep.py's containers, a VM), or in a container with cron and no systemd:
#
#   sh e2e-netmon-systemd.sh /work/ctrlpanel
#
# With systemd it also checks the egress profile from inside the hardened service (another
# user's connection named), the textfile for node_exporter written through the sandbox, an
# older service file updated by `monitor on`, and the Prometheus endpoint: answers, refuses other
# addresses, runs each scrape as a dynamic user with no capabilities, refuses a busy port.
#
# It takes about four minutes: it waits for the timer.
set -u
CP=${1:-/work/ctrlpanel}
BIN=/usr/local/bin/ctrlpanel
DATA=/var/lib/ctrlpanel-net
RULES=/etc/ctrlpanel/net-alerts.conf
L=$(mktemp -d)
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
SYSTEMD=0
[ -d /run/systemd/system ] && SYSTEMD=1
# this machine's address (not loopback): a connection to it is egress as ss sees it
ME=$(python3 -c 'import socket; print(socket.gethostbyname(socket.gethostname()))' 2>/dev/null)
case "$ME" in 127.* | "") ME=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1) ;; esac
# HTTP/1.0 to HOST PORT: METHOD PATH; prints the response, or ERR and why
req() {
    python3 - "$@" <<'PYEOF'
import socket, sys
host, port, method, path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
try:
    s = socket.create_connection((host, port), timeout=4)
    s.sendall(f"{method} {path} HTTP/1.0\r\nHost: x\r\n\r\n".encode())
    data = b""
    while True:
        b = s.recv(65536)
        if not b:
            break
        data += b
    print(data.decode(errors="replace"))
except Exception as e:
    print("ERR", type(e).__name__, e)
PYEOF
}
HOLD=""

# the timer runs the panel as root: from where only root can change it
mkdir -p /usr/local/bin
install -m 755 "$CP" "$BIN"
"$BIN" net monitor off --yes >/dev/null 2>&1
rm -rf "$DATA" "$RULES"
"$BIN" net monitor on --yes > "$L/on.txt" 2>&1 && ok "monitor on" || bad "monitor on: $(cat "$L/on.txt")"
[ "$(stat -c '%a %U' "$RULES" 2>/dev/null)" = "644 root" ] && ok "the default rules written, 0644" || bad "rules file: $(ls -l "$RULES" 2>&1)"
n=$("$BIN" net alerts --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["rules"]), len(d["errors"]))')
[ "$n" = "5 0" ] && ok "five default rules, none wrong" || bad "default rules: $n"
if [ "$SYSTEMD" = 1 ]; then
    [ "$(systemctl is-enabled ctrlpanel-netmon.timer)" = enabled ] && [ "$(systemctl is-active ctrlpanel-netmon.timer)" = active ] && ok "the timer is enabled and running" || bad "timer: $(systemctl status ctrlpanel-netmon.timer 2>&1 | head -5)"
    grep -q "^ExecStart=$BIN net sample$" /etc/systemd/system/ctrlpanel-netmon.service && ok "the service runs $BIN net sample" || bad "service: $(cat /etc/systemd/system/ctrlpanel-netmon.service)"
    # Documentation=man:ctrlpanel(1) is looked up with man: a copied binary has no man page (the
    # packages install one), which isn't what this checks. Each systemd words it its own way (239:
    # "man ctrlpanel(1) command failed", 252: "Command 'man ctrlpanel(1)' failed", 262: "Can't
    # show ctrlpanel(1)"), so any line about ctrlpanel(1) is left out
    v=$(systemd-analyze verify /etc/systemd/system/ctrlpanel-netmon.service /etc/systemd/system/ctrlpanel-netmon.timer 2>&1 | grep -i "ctrlpanel-netmon" | grep -v "ctrlpanel(1)" | grep -v "^$")
    [ -z "$v" ] && ok "systemd-analyze verify: nothing to say about the units" || bad "verify: $v"
    s=$(systemd-analyze security ctrlpanel-netmon.service 2>/dev/null | tail -1)
    [ -n "$s" ] && echo "    exposure: $s"
else
    grep -q "^\* \* \* \* \* root $BIN net sample" /etc/cron.d/ctrlpanel-netmon && ok "the cron line runs $BIN net sample each minute" || bad "cron line: $(cat /etc/cron.d/ctrlpanel-netmon 2>&1)"
    (cron 2>/dev/null || crond 2>/dev/null) &
fi
"$BIN" net alerts add dns nonexistent.invalid --yes > "$L/add.txt" 2>&1 && ok "a rule added (dns nonexistent.invalid: never resolves, RFC 6761)" || bad "add: $(cat "$L/add.txt")"
# ping from inside the hardened service (CAP_NET_RAW only, a syscall filter): the gateway rule
"$BIN" net alerts add gateway loss above 50 --yes > "$L/add.txt" 2>&1 || bad "add gateway rule: $(cat "$L/add.txt")"

if [ "$SYSTEMD" = 1 ] && [ -n "$ME" ]; then
    # another user's connection out, for the sampler to name from inside its sandbox
    cat > /tmp/egr.py <<'PYEOF'
import socket, sys, time
s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
print("connected", flush=True)
time.sleep(400)
PYEOF
    chmod 644 /tmp/egr.py
    python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0",7999)); s.listen(); c=s.accept(); time.sleep(400)' &
    HOLD="$HOLD $!"
    sleep 1
    setpriv --reuid=65534 --regid=65534 --clear-groups python3 /tmp/egr.py "$ME" 7999 > "$L/egr.out" 2>&1 &
    HOLD="$HOLD $!"
    # the textfile for node_exporter, written through the service's sandbox
    mkdir -p /var/lib/node_exporter/textfile_collector
    "$BIN" net monitor textfile /var/lib/node_exporter/textfile_collector --yes > "$L/tf.txt" 2>&1 && grep -q '^ReadWritePaths=-/var/lib/node_exporter/textfile_collector$' /etc/systemd/system/ctrlpanel-netmon.service && ok "textfile on: the service may write there (ReadWritePaths)" || bad "textfile on: $(cat "$L/tf.txt")"
fi

# two samples come on their own within about two minutes
i=0
while [ $i -lt 200 ]; do
    rows=$(cat "$DATA"/*.csv 2>/dev/null | wc -l)
    [ "$rows" -gt 0 ] && break
    sleep 2
    i=$((i + 2))
done
[ "$rows" -gt 0 ] && ok "samples arrived on their own: $rows row(s) after $i s" || bad "no rows after $i s: $(ls -la "$DATA" 2>&1)"
if [ "$SYSTEMD" = 1 ]; then
    r=$(systemctl show -p Result --value ctrlpanel-netmon.service)
    [ "$r" = success ] && ok "the last run ended well (Result=success)" || bad "service result: $r; $(journalctl -u ctrlpanel-netmon.service --no-pager -n 10 2>&1)"
    i=0
    until journalctl -t ctrlpanel-netmon --no-pager 2>/dev/null | grep -q "ALERT nonexistent.invalid doesn't resolve"; do
        [ $i -ge 90 ] && break
        sleep 3
        i=$((i + 3))
    done
    journalctl -t ctrlpanel-netmon --no-pager 2>/dev/null | grep -q "ALERT nonexistent.invalid doesn't resolve" && ok "the alert is in the journal (ctrlpanel-netmon, warning)" || bad "journal: $(journalctl -t ctrlpanel-netmon --no-pager 2>&1 | tail -3)"
    # ALERT at warning (4), CLEAR at notice (5)
    p=$(journalctl -t ctrlpanel-netmon -o json --no-pager 2>/dev/null | python3 -c 'import json,sys; s={json.loads(l).get("PRIORITY") for l in sys.stdin if l.strip()}; print("yes" if "4" in s and s <= {"4", "5"} else sorted(s))')
    [ "$p" = yes ] && ok "at priority warning" || bad "priority: $p"
fi
grep -q "nonexistent.invalid" "$DATA/alerts.log" 2>/dev/null && ok "and in the panel's alert log" || bad "alerts.log: $(cat "$DATA/alerts.log" 2>&1 | tail -2)"
g=$("$BIN" net alerts --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((a["value"] for a in d["alerts"] if a["rule"].startswith("gateway")), "none"))')
case "$g" in
    *"% loss to "*) ok "the gateway rule pinged from the service: $g" ;;
    *"no default gateway"* | *"ping isn't installed"*) ok "the gateway rule ran and says why it couldn't ping: $g" ;;
    *) bad "gateway rule: $g" ;;
esac
"$BIN" net usage range 1h > "$L/u.txt" 2>&1 && grep -q "Network usage" "$L/u.txt" && ok "usage from the timer's samples" || bad "usage: $(cat "$L/u.txt")"
if [ "$SYSTEMD" = 1 ] && [ -n "$ME" ]; then
    if command -v ss > /dev/null; then
        e=$("$BIN" net egress --json | python3 -c 'import json,sys; d=json.load(sys.stdin); k=[p for p in d if p.endswith(" /tmp/egr.py")]; print(k[0] if k and any(x.endswith(":7999") for x in d[k[0]]["dests"]) else "missing: " + ", ".join(d))')
        case "$e" in missing*) bad "egress from the service: nobody's /tmp/egr.py $e" ;; *) ok "egress from the hardened service names another user's connection: $e" ;; esac
    else
        echo "  skip  egress (ss isn't installed here)"
    fi
    f=/var/lib/node_exporter/textfile_collector/ctrlpanel_net.prom
    i=0
    until [ -s "$f" ] || [ $i -ge 70 ]; do sleep 2; i=$((i + 2)); done
    [ -s "$f" ] && grep -q '^ctrlpanel_net_monitor_last_sample_timestamp_seconds ' "$f" && ok "the timer wrote $f" || bad "textfile: $(ls -la "${f%/*}") $(journalctl -u ctrlpanel-netmon.service --no-pager -n 5 2>&1)"
    cp "$f" /work/textfile-metrics.prom 2>/dev/null
    "$BIN" net monitor textfile off --yes > "$L/tf.txt" 2>&1 && [ ! -e "$f" ] && ! grep -q ReadWritePaths /etc/systemd/system/ctrlpanel-netmon.service && ok "textfile off: the file and the write access gone" || bad "textfile off: $(cat "$L/tf.txt")"
    # a service file from an older panel (0.6.0: CAP_NET_RAW alone): monitor on updates it
    sed -i 's/^CapabilityBoundingSet=.*/CapabilityBoundingSet=CAP_NET_RAW/' /etc/systemd/system/ctrlpanel-netmon.service
    "$BIN" net monitor on --yes > "$L/up.txt" 2>&1 && grep -q '^CapabilityBoundingSet=CAP_NET_RAW CAP_SYS_PTRACE CAP_DAC_READ_SEARCH$' /etc/systemd/system/ctrlpanel-netmon.service && ok "monitor on updates an older service file" || bad "update: $(cat "$L/up.txt")"
    "$BIN" net monitor on --yes > "$L/up.txt" 2>&1 && bad "monitor on again changed something" || ok "and then says it is on: $(head -1 "$L/up.txt")"

    # the Prometheus endpoint
    "$BIN" net monitor prometheus on --yes > "$L/p.txt" 2>&1 && [ "$(systemctl is-active ctrlpanel-metrics.socket)" = active ] && ok "prometheus on: ctrlpanel-metrics.socket listening" || bad "prometheus on: $(cat "$L/p.txt")"
    r=$(req 127.0.0.1 19100 GET /metrics)
    echo "$r" | head -1 | grep -q '^HTTP/1.[01] 200' && echo "$r" | grep -qi '^content-type: text/plain; version=0.0.4' && echo "$r" | grep -q '^ctrlpanel_net_receive_bytes_total{interface=' && ok "GET /metrics: 200, text/plain; version=0.0.4, the counters" || bad "GET /metrics: $(echo "$r" | head -5)"
    echo "$r" | grep -v '^HTTP/\|^[A-Za-z-]*: \|^.$\|^$' > /work/endpoint-metrics.prom 2>/dev/null
    r=$(req 127.0.0.1 19100 HEAD /metrics); echo "$r" | head -1 | grep -q ' 200' && ! echo "$r" | grep -q '^ctrlpanel_' && ok "HEAD: 200 without a body" || bad "HEAD: $(echo "$r" | head -3)"
    r=$(req 127.0.0.1 19100 GET /etc/passwd); echo "$r" | head -1 | grep -q ' 404' && ok "another path: 404" || bad "404: $(echo "$r" | head -3)"
    r=$(req 127.0.0.1 19100 POST /metrics); echo "$r" | head -1 | grep -q ' 405' && ok "POST: 405" || bad "405: $(echo "$r" | head -3)"
    # a scrape as it runs: hold the connection open before the request and look at the process
    w=$(python3 - <<'PYEOF'
import socket, subprocess, time
s = socket.create_connection(("127.0.0.1", 19100), timeout=5)
pid = []
for _ in range(30):
    time.sleep(0.1)
    pid = subprocess.run(["pgrep", "-f", "net metrics --http"], stdout=subprocess.PIPE, universal_newlines=True).stdout.split()
    if pid:
        break
out = "no process"
if pid:
    st = {l.split(":")[0]: l.split(":", 1)[1].split() for l in open(f"/proc/{pid[0]}/status")}
    out = f"uid={st['Uid'][0]} capeff={st['CapEff'][0]} capbnd={st['CapBnd'][0]} nnp={st.get('NoNewPrivs', ['?'])[0]}"
s.sendall(b"GET /metrics HTTP/1.0\r\n\r\n")
s.recv(100)
print(out)
PYEOF
)
    case "$w" in uid=0* | "no process"*) bad "the scrape's process: $w" ;; *"capeff=0000000000000000 capbnd=0000000000000000 nnp=1") ok "each scrape: a dynamic user, no capabilities, no new privileges ($w)" ;; *) bad "the scrape's process: $w" ;; esac
    # a request that never comes: the service gives up (5 s), the socket keeps answering
    python3 -c 'import socket,time; s=socket.create_connection(("127.0.0.1",19100)); time.sleep(7); s.settimeout(2); print(s.recv(10))' > "$L/slow.txt" 2>&1
    r=$(req 127.0.0.1 19100 GET /metrics); echo "$r" | head -1 | grep -q ' 200' && ok "a silent client is dropped, and the next scrape works" || bad "after a silent client: $(echo "$r" | head -2) / $(cat "$L/slow.txt")"
    # scrapers that hang up mid-answer, one with a reset: not the service's failure
    python3 -c '
import socket, struct, time
for i in range(6):
    s = socket.create_connection(("127.0.0.1", 19100))
    if i % 2:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.sendall(b"GET /metrics HTTP/1.0\r\n\r\n")
    s.close()
time.sleep(2)
' 2>&1
    f=$(systemctl list-units --failed --no-legend 'ctrlpanel-metrics@*' 2>/dev/null | wc -l)
    [ "$f" = 0 ] && ok "no failed scrape units (six scrapers hung up mid-answer, three with a reset)" || bad "failed scrape units: $(systemctl list-units --failed --no-legend 'ctrlpanel-metrics@*')"
    v=$(systemd-analyze verify /etc/systemd/system/ctrlpanel-metrics.socket /etc/systemd/system/ctrlpanel-metrics@.service 2>&1 | grep -i "ctrlpanel-metrics" | grep -v "ctrlpanel(1)" | grep -v "^$")
    [ -z "$v" ] && ok "systemd-analyze verify: nothing to say about the metrics units" || bad "verify: $v"
    s=$(systemd-analyze security ctrlpanel-metrics@x.service 2>/dev/null | tail -1)
    [ -n "$s" ] && echo "    exposure (scrape): $s"
    # other addresses: refused at the socket, unless allowed
    "$BIN" net monitor prometheus on listen 0.0.0.0:19100 --yes > "$L/p.txt" 2>&1 || bad "listen 0.0.0.0: $(cat "$L/p.txt")"
    r=$(req "$ME" 19100 GET /metrics)
    case "$r" in ERR*) ok "from $ME (not allowed): refused ($r)" ;; *) bad "from $ME without allow: $(echo "$r" | head -1)" ;; esac
    r=$(req 127.0.0.1 19100 GET /metrics); echo "$r" | head -1 | grep -q ' 200' && ok "loopback still allowed" || bad "loopback after the move: $(echo "$r" | head -2)"
    "$BIN" net monitor prometheus on listen 0.0.0.0:19100 allow "$ME/32" --yes > "$L/p.txt" 2>&1 || bad "allow: $(cat "$L/p.txt")"
    r=$(req "$ME" 19100 GET /metrics); echo "$r" | head -1 | grep -q ' 200' && ok "allow $ME/32: answered" || bad "allowed address: $(echo "$r" | head -2)"
    "$BIN" net monitor --json | python3 -c 'import json,sys; e=json.load(sys.stdin)["endpoint"]; sys.exit(0 if e["listen"]=="0.0.0.0:19100" and e["allow"]==[sys.argv[1]+"/32"] and e["active"] else 1)' "$ME" && ok "monitor --json shows the endpoint" || bad "endpoint status: $("$BIN" net monitor --json | head -c 300)"
    # a busy port is refused
    python3 -c 'import socket,time; s=socket.socket(); s.bind(("127.0.0.1",19101)); s.listen(); time.sleep(30)' &
    HOLD="$HOLD $!"
    sleep 1
    "$BIN" net monitor prometheus on listen 127.0.0.1:19101 --yes > "$L/p.txt" 2>&1 && bad "a busy port was taken" || { grep -q "already listens on port 19101" "$L/p.txt" && ok "a busy port is refused" || bad "busy port: $(cat "$L/p.txt")"; }
    "$BIN" net monitor prometheus on listen 127.0.0.1:99999 --yes > "$L/p.txt" 2>&1 && bad "port 99999 taken" || ok "a bad listen address is refused"
    "$BIN" net monitor prometheus on allow 'not-an-address' --yes > "$L/p.txt" 2>&1 && bad "allow junk taken" || ok "a bad allow is refused"
    "$BIN" net monitor prometheus off --yes > "$L/p.txt" 2>&1 && [ ! -e /etc/systemd/system/ctrlpanel-metrics.socket ] && ! systemctl is-active -q ctrlpanel-metrics.socket && case "$(req 127.0.0.1 19100 GET /metrics)" in ERR*) true ;; *) false ;; esac && ok "prometheus off: the units gone, nothing listens" || bad "off: $(cat "$L/p.txt")"
    for p in $HOLD; do kill "$p" 2>/dev/null; done
fi
"$BIN" net monitor > "$L/m.txt" 2>&1
grep -q "Monitoring is on" "$L/m.txt" && grep -q "last sample" "$L/m.txt" && ok "monitor: $(head -1 "$L/m.txt")" || bad "monitor status: $(cat "$L/m.txt")"
# as nobody: reads, never writes
setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp "$BIN" net usage range 1h > "$L/n.txt" 2>&1 && ok "usage reads as nobody" || bad "nobody: $(cat "$L/n.txt")"

"$BIN" net monitor off --yes > "$L/off.txt" 2>&1 && ok "monitor off" || bad "off: $(cat "$L/off.txt")"
if [ "$SYSTEMD" = 1 ]; then
    [ ! -e /etc/systemd/system/ctrlpanel-netmon.timer ] && [ ! -e /etc/systemd/system/ctrlpanel-netmon.service ] && ! systemctl is-active -q ctrlpanel-netmon.timer && ok "the timer and the service are gone" || bad "after off: $(systemctl status ctrlpanel-netmon.timer 2>&1 | head -3)"
else
    [ ! -e /etc/cron.d/ctrlpanel-netmon ] && ok "the cron line is gone" || bad "cron line still there"
fi
ls "$DATA"/*.csv >/dev/null 2>&1 && [ -f "$RULES" ] && ok "the samples and the rules stay" || bad "data or rules gone: $(ls -la "$DATA" "$RULES" 2>&1)"
id=$("$BIN" history --json | python3 -c 'import json,sys; v=[r for r in json.load(sys.stdin) if r["title"].startswith("Stop monitoring the network")]; print(v[-1]["id"] if v else "")')
if [ -n "$id" ] && "$BIN" rollback "$id" --yes > "$L/rb.txt" 2>&1; then
    if [ "$SYSTEMD" = 1 ]; then
        [ "$(systemctl is-active ctrlpanel-netmon.timer)" = active ] && ok "rolling back the off brings the timer back" || bad "after rollback: $(systemctl status ctrlpanel-netmon.timer 2>&1 | head -3)"
    else
        [ -e /etc/cron.d/ctrlpanel-netmon ] && ok "rolling back the off brings the cron line back" || bad "after rollback: no cron line"
    fi
else
    bad "rollback of the off: $id $(cat "$L/rb.txt" 2>&1)"
fi

"$BIN" net monitor off --yes >/dev/null 2>&1
rm -rf "$DATA" "$RULES" "$BIN"
echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
