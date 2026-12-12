#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The firewall fix with its revert timer, end to end: ufw (Ubuntu 24.04 in nspawn, Debian 12,
# Ubuntu 22.04 and Arch booted in Docker) or firewalld (Fedora 41 and AlmaLinux 9.9): unconfirmed,
# kept, and a session that dies after applying; then what keeps SSH reachable: an SSH port that
# isn't 22, firewalld's default zone set to drop, and a ufw deny rule of the administrator's on
# the SSH port. ok and bad count results; timers counts the pending ctrlpanel-fw-revert timers.
CP=/work/ctrlpanel; PASS=0; FAIL=0
ok()  { echo "  ok    $*"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
timers() { systemctl list-timers --all --no-legend 2>/dev/null | grep -c ctrlpanel-fw-revert; }
O=/tmp/e2e-fw; mkdir -p $O   # per machine: several runs can share /work
. /etc/os-release; echo "$PRETTY_NAME"
case " $ID ${ID_LIKE:-} " in *" debian "* | *" ubuntu "*) FAM=debian ;; *" arch "*) FAM=arch ;; *) FAM=rhel ;; esac
# the tool the fix picks: firewalld first on the RHEL family, ufw first elsewhere
if command -v firewall-cmd >/dev/null && { [ $FAM = rhel ] || ! command -v ufw >/dev/null; }; then TOOL=firewalld; else TOOL=ufw; fi
[ $FAM = debian ] && SSHSVC=ssh.service || SSHSVC=sshd.service
fw_active() { if [ $TOOL = ufw ]; then ufw status | grep -q "Status: active"; else systemctl is-active --quiet firewalld; fi; }
# ufw names its reset backups by the second and aborts a second reset within the same second
fw_reset() { if [ $TOOL = ufw ]; then ufw --force reset >/dev/null 2>&1 || { sleep 1.1; ufw --force reset >/dev/null 2>&1; }; else systemctl disable --now firewalld >/dev/null 2>&1; firewall-offline-cmd --set-default-zone=public >/dev/null 2>&1; fi; }
# the SSH port rules the fix may have added, as the tool lists them
# (firewall-offline-cmd only while firewalld is stopped; firewall-cmd --permanent while it runs)
fwq() { if systemctl is-active --quiet firewalld; then firewall-cmd --permanent "$@"; else firewall-offline-cmd "$@"; fi; }
ssh_rules() { if [ $TOOL = ufw ]; then ufw show added | grep -E "ufw allow (22|2222)/tcp"; else fwq --zone=$(fwq --get-default-zone) --list-ports | grep -Eo '2222/tcp'; fi; }
echo "== firewall: $TOOL with the 180-second automatic revert"
systemctl start $SSHSVC
fw_reset
echo "  info  before: $(fw_active && echo active || echo inactive)"
$CP audit | grep svc-firewall | sed 's/^ */  info  audit: /'
# a firewall still loaded without its daemon (see section 1)
fw_leftover() { [ $TOOL = firewalld ] && ! systemctl is-active --quiet firewalld && nft list table inet firewalld >/dev/null 2>&1; }

echo "-- 1. nobody confirms (stdin closed)"
# stdin at end of file: nobody can type keep, so the change must undo itself
$CP fix svc-firewall --yes </dev/null > $O/fw-noconfirm.txt 2>&1; rc=$?
sed 's/^/     | /' $O/fw-noconfirm.txt
[ $rc -ne 0 ] && ok "exit $rc: not confirmed" || bad "should not succeed"
fw_active && bad "$TOOL still active" || ok "$TOOL inactive again"
[ $TOOL = firewalld ] && { [ "$(systemctl is-enabled firewalld)" = disabled ] && ok "firewalld disabled again" || bad "firewalld is $(systemctl is-enabled firewalld)"; }
# firewalld 1.3.4 (AlmaLinux 9) stopped during its start leaves its nftables table loaded
[ $TOOL = firewalld ] && { fw_leftover && bad "firewalld's rules still loaded without the daemon" || ok "no firewalld rules left behind"; }
[ "$(timers)" = 0 ] && ok "revert timer cleaned up" || bad "revert timer left behind"

echo "-- 2. confirmed with 'keep'"
# keep arrives on stdin: the change stays and the timer is stopped
echo keep | $CP fix svc-firewall --yes > $O/fw-keep.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "kept (exit 0)" || { bad "exit $rc"; cat $O/fw-keep.txt; }
fw_active && ok "$TOOL active" || bad "$TOOL not active"
if [ $TOOL = ufw ]; then
  ufw status verbose > $O/ufw-status.txt
  grep -q "deny (incoming)" $O/ufw-status.txt && ok "incoming denied by default" || bad "default policy wrong"
  grep -Eq "^22/tcp +ALLOW IN" $O/ufw-status.txt && ok "SSH rule present" || bad "no SSH rule"
else
  Z=$(firewall-cmd --get-default-zone)
  firewall-cmd --zone=$Z --list-services | grep -qw ssh && ok "the default zone $Z allows ssh" || bad "ssh not allowed in $Z"
  [ "$(firewall-cmd --zone=$Z --get-target)" != ACCEPT ] && ok "the rest is refused (target $(firewall-cmd --zone=$Z --get-target))" || bad "zone accepts everything"
fi
[ "$($CP audit --json | python3 -c "import json,sys; print([c['status'] for c in json.load(sys.stdin)['checks'] if c['id']=='svc-firewall'][0])")" = pass ] && ok "svc-firewall passes" || bad "svc-firewall doesn't pass"
[ "$(timers)" = 0 ] && ok "timer stopped after confirmation" || bad "timer still pending"
$CP history | head -1 | grep -q "applied, confirmed" && ok "the history says it was confirmed" || bad "history: $($CP history | head -1)"
journalctl -t ctrlpanel CTRLPANEL_EVENT=kept -n 1 -o cat --no-pager 2>/dev/null | grep -q "^kept: Fix: Host firewall active" && ok "the journal has the kept event" || bad "no kept event in the journal"
$CP rollback latest --yes > $O/fw-rollback.txt 2>&1 && ok "rolled back" || { bad "rollback failed"; cat $O/fw-rollback.txt; }
fw_active && bad "still active" || ok "$TOOL inactive after rollback"
[ $TOOL = ufw ] && { ufw show added | grep -q "22/tcp" && bad "SSH rule left behind" || ok "SSH rule removed again"; }

echo "-- 3. the session dies right after applying (simulated lockout)"
# A FIFO held open by a sleeping writer: ctrlpanel's stdin never reaches end of file, so it
# waits for an answer like a live session would, until it is killed with -9 (no clean-up)
# and only the systemd timer is left to undo the change.
rm -f /tmp/fw.fifo; mkfifo /tmp/fw.fifo
sleep 600 > /tmp/fw.fifo &
HOLD=$!
T0=$(date +%s)
$CP fix svc-firewall --yes < /tmp/fw.fifo > $O/fw-killed.txt 2>&1 &
CPPID=$!
for i in $(seq 1 60); do grep -q "^applied:" $O/fw-killed.txt && break; sleep 0.5; done
kill -9 $CPPID 2>/dev/null; wait $CPPID 2>/dev/null
fw_active && ok "ctrlpanel killed while the firewall is active" || bad "firewall not active before the kill"
[ "$(timers)" = 1 ] && ok "revert timer is pending: $(systemctl list-timers --all --no-legend | grep ctrlpanel-fw-revert | awk '{print $NF, $(NF-1)}')" || bad "no pending timer"
date +"  info  waiting for the timer from %T"
for i in $(seq 1 40); do fw_active || break; sleep 5; done
date +"  info  stopped waiting at %T"
fw_active && bad "$TOOL still active after 200s" || ok "the timer turned $TOOL off by itself"
kill $HOLD 2>/dev/null; rm -f /tmp/fw.fifo
# The history calls a change "not confirmed" only after the timer plus a grace period, so
# wait out the rest of those 4 minutes before checking it.
left=$((T0 + 265 - $(date +%s))); [ "$left" -gt 0 ] && sleep "$left"   # 180 s guard + 60 s grace, and a margin for a slow apply
$CP history | head -1 | grep -q "not confirmed: its safety timer undid it" && ok "the history says the timer undid it, not that it is applied" || bad "history: $($CP history | head -1)"
$CP rollback latest --yes > $O/fw-rollback-after-timer.txt 2>&1 && ok "rollback still works after the timer reverted" || { bad "rollback after timer failed"; cat $O/fw-rollback-after-timer.txt; }
[ $TOOL = ufw ] && { ufw show added | grep -q "22/tcp" && bad "SSH rule left after rollback" || ok "SSH rule removed by the rollback"; }
journalctl -u 'ctrlpanel-fw-revert-*' --no-pager -n 5 2>/dev/null | sed 's/^/     | /'

echo "-- 4. sshd also listens on 2222: that port is allowed too, and taken out again by rollback"
mkdir -p /etc/ssh/sshd_config.d
# RHEL 8's sshd_config includes no sshd_config.d: there the ports go at its top
cp -p /etc/ssh/sshd_config $O/sshd_config.before
if grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d' /etc/ssh/sshd_config; then
    printf 'Port 22\nPort 2222\n' > /etc/ssh/sshd_config.d/00-cptest-ports.conf
else
    { printf 'Port 22\nPort 2222\n'; cat $O/sshd_config.before; } > /etc/ssh/sshd_config
fi
systemctl restart $SSHSVC
echo keep | $CP fix svc-firewall --yes > $O/fw-2222.txt 2>&1 && ok "kept" || { bad "failed"; cat $O/fw-2222.txt; }
grep -q "SSH stays reachable on port 22, 2222" $O/fw-2222.txt && ok "the preview names both ports" || bad "ports not named"
ssh_rules | grep -q 2222 && ok "2222/tcp allowed" || bad "2222 not allowed"
$CP rollback latest --yes > $O/fw-2222-rb.txt 2>&1 && ok "rolled back" || { bad "rollback failed"; cat $O/fw-2222-rb.txt; }
ssh_rules | grep -q 2222 && bad "2222 left behind" || ok "rollback took 2222 out again"
rm -f /etc/ssh/sshd_config.d/00-cptest-ports.conf; cp -p $O/sshd_config.before /etc/ssh/sshd_config; systemctl restart $SSHSVC

if [ $TOOL = firewalld ]; then
echo "-- 5. firewalld's default zone is drop (no ssh): ssh is added to it, then taken out"
fw_reset; firewall-offline-cmd --set-default-zone=drop >/dev/null; firewall-offline-cmd --zone=drop --remove-service-from-zone=ssh >/dev/null 2>&1
echo keep | $CP fix svc-firewall --yes > $O/fw-drop.txt 2>&1 && ok "kept" || { bad "failed"; cat $O/fw-drop.txt; }
grep -q -- "--zone=drop --add-service=ssh" $O/fw-drop.txt && ok "the preview adds ssh to the drop zone" || bad "no ssh for the drop zone"
firewall-cmd --zone=drop --list-services | grep -qw ssh && ok "the running drop zone allows ssh" || bad "drop zone without ssh"
$CP rollback latest --yes > $O/fw-drop-rb.txt 2>&1 && ok "rolled back" || { bad "rollback failed"; cat $O/fw-drop-rb.txt; }
firewall-offline-cmd --zone=drop --list-services | grep -qw ssh && bad "ssh left in the drop zone" || ok "rollback took ssh out of the drop zone"
fw_active && bad "firewalld still active" || ok "firewalld off again"
fw_reset
else
echo "-- 5. a deny rule of the administrator's on the SSH port: refused, and the rule is untouched"
fw_reset; ufw deny 22/tcp >/dev/null
ufw show added > $O/ufw-added.before
$CP fix svc-firewall --yes </dev/null > $O/fw-deny.txt 2>&1 && bad "should be refused" || ok "refused: $(head -1 $O/fw-deny.txt | cut -c1-110)"
grep -q "won't override" $O/fw-deny.txt && ok "it names the rule and why" || bad "no reason"
[ "$(ufw show added | sha256sum)" = "$(sha256sum < $O/ufw-added.before)" ] && ok "ufw's rules unchanged" || bad "rules changed"
fw_active && bad "ufw turned on" || ok "ufw still off"
fw_reset
fi
echo; echo "RESULT: $PASS passed, $FAIL failed"
