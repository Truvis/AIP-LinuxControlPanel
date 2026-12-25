#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Troubleshoot › History (sysstat) on a machine running systemd, as root, with sysstat installed
# while systemd ran (so Debian's postinst matched the units to ENABLED, as on a real host):
# on (the boot record not written now), a sample every minute and the timer taking one by
# itself, a restart record, keep 45 days (saYYYYMMDD files from then), a day sa2 compressed read
# back, every 10 again (the drop-in gone), off (the days stay), refusals, then every change
# rolled back: the units, the configuration and ENABLED as they were.
#   sh e2e-perfhist.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
t() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
h() { "$CP" troubleshoot history "$@" --yes; }
# the change id an apply printed
cid() { sed -n 's/.*(change \([^;]*\);.*/\1/p' "$1" | head -1; }
js() { "$CP" troubleshoot history days --json | python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
day() { "$CP" troubleshoot history "$@" --json | python3 -c "import json,sys; d=json.load(sys.stdin)['day'] or {}; print(len(d.get('samples', [])), len(d.get('restarts', [])), d.get('date', ''))"; }
active() { [ "$(systemctl is-active "$1")" = active ]; }
# the same content (cksum: coreutils; cmp isn't on every minimal image)
same() { [ "$(cksum < "$1")" = "$(cksum < "$2")" ]; }
enabled() { [ "$(systemctl is-enabled "$1" 2>/dev/null)" = enabled ]; }
SA1=$(ls /usr/lib/sysstat/sa1 /usr/libexec/sysstat/sa1 /usr/lib64/sa/sa1 /usr/lib/sa/sa1 2>/dev/null | head -1)
CONF=$(ls /etc/sysstat/sysstat /etc/sysconfig/sysstat /etc/conf.d/sysstat 2>/dev/null | head -1)
DIR=$(js "d['dir']")
ROT=$(systemctl cat sysstat-rotate.timer >/dev/null 2>&1 && echo yes)
# what to put back at the end
cp "$CONF" /tmp/conf.before
[ -e /etc/default/sysstat ] && cp /etc/default/sysstat /tmp/default.before
before_units=$(for u in sysstat.service sysstat-collect.timer sysstat-summary.timer; do printf '%s=%s/%s ' $u "$(systemctl is-enabled $u 2>/dev/null)" "$(systemctl is-active $u)"; done)
echo "== $(sar -V 2>&1 | head -1); $CONF; data in $DIR; units: $before_units"

# start from not recording (the RHEL family and Ubuntu 26.04 record from install)
ids=""
if [ "$(js "d['collecting']")" = True ]; then
    h off >/tmp/p0 2>&1
    ids="$(cid /tmp/p0) $ids"
    t "off first (it recorded from install)" '! active sysstat-collect.timer'
fi
t "not recording: shown so" '[ "$(js "d[\"collecting\"]")" = False ]'

echo "== on"
"$CP" troubleshoot history on --dry-run >/tmp/p1 2>&1
# Debian's are disabled after install; the RHEL family's enabled, but not started before a boot
t "the preview starts the collecting timer (enables it where it isn't)" 'grep -qE "(enable --now|start) sysstat-collect.timer" /tmp/p1'
# sysstat.service ran at boot where sysstat was installed before the boot (active, exited): what
# counts is that `on` doesn't start it again
since() { systemctl show -p ActiveEnterTimestampMonotonic --value sysstat.service; }
s0=$(since)
h on >/tmp/p2 2>&1
ids="$(cid /tmp/p2) $ids"
t "on: the collecting timer running and enabled, sysstat.service enabled for boot" 'active sysstat-collect.timer && enabled sysstat-collect.timer && enabled sysstat.service'
t "  sysstat.service not started now (that would write a boot record)" '[ "$(since)" = "$s0" ]'
[ -e /etc/default/sysstat ] && t "  ENABLED=\"true\" in /etc/default/sysstat" 'grep -qx "ENABLED=\"true\"" /etc/default/sysstat'
t "  shown as recording, at boot too" '[ "$(js "(d[\"collecting\"], d[\"at_boot\"])")" = "(True, True)" ]'
h on >/tmp/p3 2>&1; rc=$?
t "on again is refused" '[ $rc != 0 ] && grep -q already /tmp/p3'

echo "== every minute"
h every 1 >/tmp/p4 2>&1
ids="$(cid /tmp/p4) $ids"
t "every 1: the drop-in, and systemd's calendar every minute" 'grep -q "OnCalendar=\*:00/1$" /etc/systemd/system/sysstat-collect.timer.d/ctrlpanel.conf && systemctl show -p TimersCalendar sysstat-collect.timer | grep -q "00/1:00"'
t "  shown as every 1 min" '[ "$(js "d[\"interval\"]")" = 1 ]'
# two samples now, so there is something to compare
$SA1 1 1; sleep 2; $SA1 1 1; sleep 1
n0=$(day | cut -d' ' -f1)
t "a day with samples" '[ "$n0" -ge 1 ]'
i=0; while [ $i -lt 30 ] && [ "$(day | cut -d' ' -f1)" -le "$n0" ]; do sleep 5; i=$((i + 1)); done
t "  the timer took one by itself within a minute and a half" '[ "$(day | cut -d" " -f1)" -gt "$n0" ]'
systemctl restart sysstat.service; sleep 1; $SA1 1 1; sleep 2; $SA1 1 1
t "a boot record (sysstat.service started): a restart that day" '[ "$(day | cut -d" " -f2)" -ge 1 ]'
"$CP" troubleshoot history >/tmp/p5 2>&1
t "the text view: peaks, the table, the restart" 'grep -q "peak CPU busy" /tmp/p5 && grep -q "BUSIEST DISK" /tmp/p5 && grep -q "started (" /tmp/p5'
"$CP" troubleshoot history today >/dev/null 2>&1; rt=$?
t "today names the same day" '[ $rt = 0 ]'

echo "== keep 45"
h keep 45 >/tmp/p6 2>&1
ids="$(cid /tmp/p6) $ids"
t "keep 45: HISTORY=45, the note about saYYYYMMDD" 'grep -qx "HISTORY=45" "$CONF" && grep -q saYYYYMMDD /tmp/p6'
$SA1 1 1; sleep 2; $SA1 1 1
t "  sa1 writes saYYYYMMDD now" 'ls "$DIR" | grep -qE "^sa[0-9]{8}$"'
t "  one day listed for today, not two" '[ "$(js "len([x for x in d[\"days\"] if x[\"date\"] == d[\"days\"][0][\"date\"]])")" = 1 ]'
t "  and it reads" '[ "$(day | cut -d" " -f1)" -ge 1 ]'

echo "== a compressed day"
src=$(ls -t "$DIR"/sa[0-9]* | head -1)
# a day that has no file yet: an image can hold those of the day it was made on
n=2; while old=$(date -d "-$n days" +%Y%m%d) && ls "$DIR" | grep -qE "^sa($old|${old#??????})(\\.|$)" && [ $n -lt 9 ]; do n=$((n + 1)); done
cp "$src" "$DIR/sa$old"; touch -d "-$n days" "$DIR/sa$old"; xz -f "$DIR/sa$old"
t "a day sa2 compressed (xz) is listed as such" '[ "$(js "[x[\"zip\"] for x in d[\"days\"] if x[\"path\"].endswith(\".xz\")]")" = "['"'"'xz'"'"']" ]'
oldd=$(echo $old | sed 's/\(....\)\(..\)\(..\)/\1-\2-\3/')
t "  and reads back (decompressed to a private temporary directory, removed after)" '[ "$(day $oldd | cut -d" " -f1)" -ge 1 ] && ! ls -d /tmp/ctrlpanel-sar-* 2>/dev/null'
rm -f "$DIR/sa$old.xz"

echo "== every 10, off"
h every 10 >/tmp/p7 2>&1
ids="$(cid /tmp/p7) $ids"
t "every 10: the drop-in gone, the package's calendar back" '[ ! -e /etc/systemd/system/sysstat-collect.timer.d/ctrlpanel.conf ] && systemctl show -p TimersCalendar sysstat-collect.timer | grep -q "00/10:00"'
h off >/tmp/p8 2>&1
ids="$(cid /tmp/p8) $ids"
t "off: no timer running or enabled, sysstat.service disabled" '! active sysstat-collect.timer && ! enabled sysstat-collect.timer && ! enabled sysstat.service'
[ -e /etc/default/sysstat ] && t "  ENABLED=\"false\"" 'grep -qx "ENABLED=\"false\"" /etc/default/sysstat'
t "  the days stay" 'ls "$DIR" | grep -qE "^sa[0-9]+$"'

echo "== refusals"
h every 7 >/tmp/p9 2>&1; rc=$?
t "every 7 is refused (it doesn't divide an hour)" '[ $rc != 0 ] && grep -q "one of 1, 2, 5" /tmp/p9'
h keep 0 >/tmp/p9 2>&1; rc=$?
t "keep 0 is refused" '[ $rc != 0 ]'
h off >/tmp/p9 2>&1; rc=$?
t "off again is refused" '[ $rc != 0 ] && grep -q "not recording" /tmp/p9'
"$CP" troubleshoot history 1999-01-01 >/tmp/p9 2>&1; rc=$?
t "a day not recorded: said so" '[ $rc != 0 ] && grep -q "no day 1999-01-01" /tmp/p9'

echo "== every change rolled back"
for id in $ids; do "$CP" rollback "$id" --yes >/tmp/rb 2>&1 || { cat /tmp/rb; bad "rollback $id"; }; done
after_units=$(for u in sysstat.service sysstat-collect.timer sysstat-summary.timer; do printf '%s=%s/%s ' $u "$(systemctl is-enabled $u 2>/dev/null)" "$(systemctl is-active $u)"; done)
# sysstat.service ran during the test (the restart record): only whether it is enabled is put back
norm() { echo "$1" | sed 's#sysstat.service=\([a-z]*\)/[a-z]*#sysstat.service=\1#'; }
t "the units as they were ($(norm "$after_units"))" '[ "$(norm "$after_units")" = "$(norm "$before_units")" ]'
t "the configuration as it was" 'same "$CONF" /tmp/conf.before'
[ -e /tmp/default.before ] && t "/etc/default/sysstat as it was" 'same /etc/default/sysstat /tmp/default.before'
t "no drop-in left" '[ ! -e /etc/systemd/system/sysstat-collect.timer.d/ctrlpanel.conf ]'
[ -n "$ROT" ] && echo "  (12.7 and later: sysstat-rotate.timer as well)"
echo "passed $pass, failed $fail"
[ $fail = 0 ]
