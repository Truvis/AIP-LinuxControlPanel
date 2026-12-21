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
# It takes about three minutes: it waits for the timer.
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

# the timer runs the panel as root: from where only root can change it
mkdir -p /usr/local/bin
install -m 755 "$CP" "$BIN"
"$BIN" net monitor off --yes >/dev/null 2>&1
rm -rf "$DATA" "$RULES"
"$BIN" net monitor on --yes > "$L/on.txt" 2>&1 && ok "monitor on" || bad "monitor on: $(cat "$L/on.txt")"
[ "$(stat -c '%a %U' "$RULES" 2>/dev/null)" = "644 root" ] && ok "the default rules written, 0644" || bad "rules file: $(ls -l "$RULES" 2>&1)"
n=$("$BIN" net alerts --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["rules"]), len(d["errors"]))')
[ "$n" = "4 0" ] && ok "four default rules, none wrong" || bad "default rules: $n"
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
