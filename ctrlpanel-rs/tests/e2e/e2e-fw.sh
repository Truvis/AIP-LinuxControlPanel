#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The firewall fix with its revert timer, end to end in a container with ufw: unconfirmed, kept,
# and a session that dies after applying. ok and bad count results; timers counts the pending
# ctrlpanel-fw-revert timers.
CP=/work/ctrlpanel; PASS=0; FAIL=0
ok()  { echo "  ok    $*"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
timers() { systemctl list-timers --all --no-legend 2>/dev/null | grep -c ctrlpanel-fw-revert; }
echo "== firewall: ufw with the 180-second automatic revert"
ufw --force reset >/dev/null 2>&1
echo "  info  before: $(ufw status | head -1)"
$CP audit | grep svc-firewall

echo "-- 1. nobody confirms (stdin closed)"
# stdin at end of file: nobody can type keep, so the change must undo itself
$CP fix svc-firewall --yes </dev/null > /work/out/fw-noconfirm.txt 2>&1; rc=$?
cat /work/out/fw-noconfirm.txt | sed 's/^/     | /'
[ $rc -ne 0 ] && ok "exit $rc: not confirmed" || bad "should not succeed"
ufw status | grep -q "Status: inactive" && ok "ufw inactive again" || bad "ufw still active: $(ufw status | head -1)"
[ "$(timers)" = 0 ] && ok "revert timer cleaned up" || bad "revert timer left behind"

echo "-- 2. confirmed with 'keep'"
# keep arrives on stdin: the change stays and the timer is stopped
echo keep | $CP fix svc-firewall --yes > /work/out/fw-keep.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "kept (exit 0)" || { bad "exit $rc"; cat /work/out/fw-keep.txt; }
ufw status verbose > /work/out/ufw-status.txt
grep -q "Status: active" /work/out/ufw-status.txt && ok "ufw active" || bad "ufw not active"
grep -q "deny (incoming)" /work/out/ufw-status.txt && ok "incoming denied by default" || bad "default policy wrong"
grep -Eq "^22/tcp +ALLOW IN" /work/out/ufw-status.txt && ok "SSH rule present" || bad "no SSH rule"
[ "$(timers)" = 0 ] && ok "timer stopped after confirmation" || bad "timer still pending"
$CP history | head -1 | grep -q "applied, confirmed" && ok "the history says it was confirmed" || bad "history: $($CP history | head -1)"
journalctl -t ctrlpanel CTRLPANEL_EVENT=kept -n 1 -o cat --no-pager 2>/dev/null | grep -q "^kept: Fix: Host firewall active" && ok "the journal has the kept event" || bad "no kept event in the journal"
$CP audit | grep svc-firewall
$CP rollback latest --yes > /work/out/fw-rollback.txt 2>&1 && ok "rolled back" || { bad "rollback failed"; cat /work/out/fw-rollback.txt; }
ufw status | grep -q "Status: inactive" && ok "ufw inactive after rollback" || bad "still active"
ufw show added | grep -q "22/tcp" && bad "SSH rule left behind" || ok "SSH rule removed again"

echo "-- 3. the session dies right after applying (simulated lockout)"
# A FIFO held open by a sleeping writer: ctrlpanel's stdin never reaches end of file, so it
# waits for an answer like a live session would, until it is killed with -9 (no clean-up)
# and only the systemd timer is left to undo the change.
rm -f /tmp/fw.fifo; mkfifo /tmp/fw.fifo
sleep 600 > /tmp/fw.fifo &
HOLD=$!
T0=$(date +%s)
$CP fix svc-firewall --yes < /tmp/fw.fifo > /work/out/fw-killed.txt 2>&1 &
CPPID=$!
for i in $(seq 1 60); do grep -q "^applied:" /work/out/fw-killed.txt && break; sleep 0.5; done
kill -9 $CPPID 2>/dev/null; wait $CPPID 2>/dev/null
ufw status | grep -q "Status: active" && ok "ctrlpanel killed while the firewall is active" || bad "firewall not active before the kill"
[ "$(timers)" = 1 ] && ok "revert timer is pending: $(systemctl list-timers --all --no-legend | grep ctrlpanel-fw-revert | awk '{print $NF, $(NF-1)}')" || bad "no pending timer"
date +"  info  waiting for the timer from %T"
for i in $(seq 1 40); do ufw status | grep -q "Status: inactive" && break; sleep 5; done
date +"  info  stopped waiting at %T"
ufw status | grep -q "Status: inactive" && ok "the timer turned ufw off by itself" || bad "ufw still active after 200s"
kill $HOLD 2>/dev/null; rm -f /tmp/fw.fifo
# The history calls a change "not confirmed" only after the timer plus a grace period, so
# wait out the rest of those 4 minutes before checking it.
left=$((T0 + 245 - $(date +%s))); [ "$left" -gt 0 ] && sleep "$left"   # 180 s guard + 60 s grace
$CP history | head -1 | grep -q "not confirmed: its safety timer undid it" && ok "the history says the timer undid it, not that it is applied" || bad "history: $($CP history | head -1)"
$CP rollback latest --yes > /work/out/fw-rollback-after-timer.txt 2>&1 && ok "rollback still works after the timer reverted" || { bad "rollback after timer failed"; cat /work/out/fw-rollback-after-timer.txt; }
ufw show added | grep -q "22/tcp" && bad "SSH rule left after rollback" || ok "SSH rule removed by the rollback"
journalctl -u 'ctrlpanel-fw-revert-*' --no-pager -n 5 2>/dev/null | sed 's/^/     | /'
echo; echo "RESULT: $PASS passed, $FAIL failed"
