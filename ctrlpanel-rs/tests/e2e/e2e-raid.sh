#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Software RAID through ctrlpanel, as root in a VM with a real kernel and four blank disks whose
# serial numbers start with ctrlpanel- (qemu_vm.py with CTRLPANEL_VM_DISKS=4x256M): no other
# disk is touched, and the script refuses to start without them. A raid1 is made with mdadm on
# two of them; then through ctrlpanel: the list and the audit's stor-md-* checks; the arrays
# recorded in mdadm.conf (and the rollback); a check started, stopped and both rolled back; a
# member taken out (refused for the last copy) and put back by the rollback; a blank disk added
# into the degraded array and rebuilt, another as a spare, a disk holding a file system refused,
# a former member coming back; the monitor stopped and started by the fix; the scheduled check
# switched off and back on. Each step is read back from the kernel (/sys/block/md*/md).
#   sh e2e-raid.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
back() { "$CP" rollback latest --yes >/tmp/rb.out 2>&1; }
# the status of check $1 in the audit
status() { "$CP" audit --json 2>/dev/null | python3 -c "import json,sys; print(next(c['status'] for c in json.load(sys.stdin)['checks'] if c['id']=='$1'))"; }
is() { [ "$(status "$1")" = "$2" ]; }
isnt() { [ "$(status "$1")" != "$2" ]; }
settle() { mdadm --wait /dev/md0 >/dev/null 2>&1; sleep 1; }

section "setup"
# Debian's family rebuilds the initramfs after each change to mdadm.conf (and each rollback):
# with MODULES=most, the default, every rebuild takes minutes in a TCG guest. This machine's
# modules only (MODULES=dep) for the test; taken out at the end.
TESTCONF=/etc/initramfs-tools/conf.d/zz-ctrlpanel-test
[ -d /etc/initramfs-tools/conf.d ] && echo MODULES=dep > $TESTCONF
trap 'rm -f $TESTCONF' EXIT
D=""
for s in /sys/block/*/serial; do
    case "$(cat "$s" 2>/dev/null)" in ctrlpanel-*) D="$D $(basename "$(dirname "$s")")" ;; esac
done
set -- $D
if [ $# -lt 4 ]; then
    echo "needs four disks with serial numbers ctrlpanel-1...4 (qemu_vm.py, CTRLPANEL_VM_DISKS=4x256M); found:$D"
    exit 2
fi
D1=$1 D2=$2 D3=$3 D4=$4
command -v mdadm >/dev/null || { echo "mdadm isn't installed"; exit 2; }
# a clean start: arrays on the test disks stopped, their superblocks and signatures cleared
for md in /sys/block/md*; do
    [ -d "$md" ] || continue
    for d in $D; do [ -d "$md/md/dev-$d" ] && mdadm --stop /dev/$(basename "$md") >/dev/null 2>&1; done
done
for d in $D; do mdadm --zero-superblock /dev/$d >/dev/null 2>&1; wipefs -qa /dev/$d; done
# the file mdadm reads: /etc/mdadm.conf, else /etc/mdadm/mdadm.conf; where neither exists (the
# RHEL family ships none), the one the family's package uses
if [ -e /etc/mdadm.conf ]; then CONF=/etc/mdadm.conf; elif [ -e /etc/mdadm/mdadm.conf ] || [ -e /etc/debian_version ]; then CONF=/etc/mdadm/mdadm.conf; else CONF=/etc/mdadm.conf; fi
rm -f /tmp/mdadm.conf.orig
[ -e "$CONF" ] && cp "$CONF" /tmp/mdadm.conf.orig
# the configuration is as it was: the same bytes, or still absent
conf_same() { if [ -e /tmp/mdadm.conf.orig ]; then cmp -s "$CONF" /tmp/mdadm.conf.orig; else [ ! -e "$CONF" ]; fi; }
echo "  test disks: $D1 $D2 $D3 $D4; $CONF"
check "no array: ctrlpanel raid says so" sh -c "'$CP' raid | grep -q 'no software RAID'"
check "no array: stor-md-health doesn't apply" is stor-md-health na

section "a raid1 made with mdadm, read by ctrlpanel"
yes | mdadm --create /dev/md0 --level=1 --raid-devices=2 --run /dev/$D1 /dev/$D2 >/dev/null 2>&1
settle
check "level raid1, health ok" sh -c "'$CP' raid | grep -E '^md0 +raid1 +ok'"
check "both members active" sh -c "'$CP' raid | grep -E \"/dev/$D1 +active\" && '$CP' raid | grep -E \"/dev/$D2 +active\""
check "the JSON has its UUID as mdadm writes it" sh -c "'$CP' raid --json | grep -q \"\$(mdadm --detail --export /dev/md0 | sed -n 's/^MD_UUID=//p')\""
check "stor-md-health passes" is stor-md-health pass
check "stor-md-conf warns: mdadm.conf doesn't name md0" is stor-md-conf warn

section "mdadm.conf (raid conf)"
INITRD=/boot/initrd.img-$(uname -r)
t0=$(stat -c %Y "$INITRD" 2>/dev/null || echo 0)
sleep 1
"$CP" raid conf --yes >/tmp/c.out 2>&1
U=$(mdadm --detail --export /dev/md0 | sed -n 's/^MD_UUID=//p')
check "its ARRAY line is in $CONF" grep -q "UUID=$U" "$CONF"
check "stor-md-conf passes" is stor-md-conf pass
if [ -x /usr/sbin/update-initramfs ]; then
    check "the initramfs was rebuilt after it" sh -c "[ \"\$(stat -c %Y $INITRD)\" -gt $t0 ]"
    check "  and carries the new mdadm.conf" sh -c "lsinitramfs $INITRD 2>/dev/null | grep -q 'etc/mdadm/mdadm.conf' && unmkinitramfs $INITRD /tmp/ird >/dev/null 2>&1; grep -rqs 'UUID=$U' /tmp/ird/etc/mdadm/mdadm.conf /tmp/ird/main/etc/mdadm/mdadm.conf"
    rm -rf /tmp/ird
fi
check "a second run has nothing to add" sh -c "! '$CP' raid conf --yes >/tmp/c2.out 2>&1 && grep -q 'names every array' /tmp/c2.out"
back
check "rollback: $CONF as it was" conf_same
check "stor-md-conf warns again" is stor-md-conf warn

section "a check started, stopped, and both rolled back"
echo 2000 > /sys/block/md0/md/sync_speed_max
"$CP" raid check md0 --yes >/tmp/k.out 2>&1
check "sync_action is check" sh -c "[ \"\$(cat /sys/block/md0/md/sync_action)\" = check ]"
check "ctrlpanel shows it checking" sh -c "'$CP' raid | grep -q 'checking'"
check "a second check is refused while it runs" sh -c "! '$CP' raid check md0 --yes >/tmp/k2.out 2>&1 && grep -q 'busy (check)' /tmp/k2.out"
"$CP" raid idle md0 --yes >/tmp/k.out 2>&1
check "idle stops it" sh -c "[ \"\$(cat /sys/block/md0/md/sync_action)\" = idle ]"
back
check "rolling the stop back starts it again" sh -c "[ \"\$(cat /sys/block/md0/md/sync_action)\" = check ]"
back
check "rolling the check back stops it" sh -c "[ \"\$(cat /sys/block/md0/md/sync_action)\" = idle ]"
echo system > /sys/block/md0/md/sync_speed_max

section "a member out (refused for the last copy), back by the rollback"
"$CP" raid remove md0 $D2 --yes >/tmp/x.out 2>&1
check "$D2 is out: md0 degraded by 1" sh -c "! [ -d /sys/block/md0/md/dev-$D2 ] && [ \"\$(cat /sys/block/md0/md/degraded)\" = 1 ]"
check "ctrlpanel says degraded" sh -c "'$CP' raid | grep -q 'degraded (1 missing)'"
check "stor-md-health fails" is stor-md-health fail
check "taking the last copy out is refused" sh -c "! '$CP' raid remove md0 $D1 --yes >/tmp/x2.out 2>&1 && grep -q 'would stop it' /tmp/x2.out"
check "a check is refused on a degraded array" sh -c "! '$CP' raid check md0 --yes >/tmp/x3.out 2>&1 && grep -q 'degraded' /tmp/x3.out"
back
settle
check "the rollback puts $D2 back and it is rebuilt" sh -c "[ -d /sys/block/md0/md/dev-$D2 ] && [ \"\$(cat /sys/block/md0/md/degraded)\" = 0 ] && grep -q in_sync /sys/block/md0/md/dev-$D2/state"
check "stor-md-health passes again" is stor-md-health pass

section "disks in: rebuilt into a degraded array, a spare, a file system refused, a former member back"
mdadm --manage /dev/md0 --fail /dev/$D2 --remove /dev/$D2 >/dev/null 2>&1
mkfs.ext4 -q -F /dev/$D4 >/dev/null 2>&1
check "a disk holding ext4 is refused" sh -c "! '$CP' raid add md0 /dev/$D4 --yes >/tmp/a.out 2>&1 && grep -q 'holds ext4' /tmp/a.out"
check "a member is refused" sh -c "! '$CP' raid add md0 /dev/$D1 --yes >/tmp/a.out 2>&1 && grep -q 'in md0 already' /tmp/a.out"
"$CP" raid add md0 /dev/$D3 --yes >/tmp/a.out 2>&1
settle
check "blank $D3 is rebuilt into md0" sh -c "grep -q in_sync /sys/block/md0/md/dev-$D3/state && [ \"\$(cat /sys/block/md0/md/degraded)\" = 0 ]"
wipefs -qa /dev/$D4
"$CP" raid add md0 /dev/$D4 --yes >/tmp/a.out 2>&1
check "with nothing missing, $D4 waits as a spare" sh -c "grep -q spare /sys/block/md0/md/dev-$D4/state && [ \"\$(cat /sys/block/md0/md/dev-$D4/slot)\" = none ]"
check "ctrlpanel calls it a spare" sh -c "'$CP' raid | grep -E \"/dev/$D4 +spare\""
back
check "rolling that back takes $D4 out and clears its superblock" sh -c "! [ -d /sys/block/md0/md/dev-$D4 ] && ! mdadm --examine /dev/$D4 >/dev/null 2>&1"
"$CP" raid remove md0 $D3 --yes >/tmp/x.out 2>&1
"$CP" raid add md0 /dev/$D2 --yes >/tmp/a.out 2>&1
settle
check "a former member of md0 comes back ($D2)" sh -c "grep -q 'comes back' /tmp/a.out && grep -q in_sync /sys/block/md0/md/dev-$D2/state"

section "the monitor (stor-md-monitor)"
systemctl stop mdmonitor.service >/dev/null 2>&1
sleep 1
check "stopped: the check fails" is stor-md-monitor fail
"$CP" raid monitor --yes >/tmp/m.out 2>&1
check "raid monitor starts it" systemctl is-active --quiet mdmonitor.service
if [ ! -e /tmp/mdadm.conf.orig ]; then
    check "  writing $CONF first, which its unit waits for" grep -q "UUID=$U" "$CONF"
    if [ -e /sys/fs/selinux/enforce ] && command -v matchpathcon >/dev/null; then
        # a new file under SELinux: labelled as the policy says (mdadm_conf_t), not etc_t
        want=$(matchpathcon -n "$CONF" | cut -d: -f3)
        check "  labelled $want, as the policy wants ($(getenforce))" sh -c "ls -Z $CONF | grep -q ':$want:'"
    fi
fi
check "the check no longer fails" isnt stor-md-monitor fail
back
check "rolling it back stops it again" sh -c "! systemctl is-active --quiet mdmonitor.service"
check "  and $CONF is as it was" conf_same
if [ "$CONF" = /etc/mdadm/mdadm.conf ]; then
    # Debian's monitor runs without --syslog: without MAILADDR or PROGRAM mdadm won't monitor
    cp "$CONF" /tmp/conf.keep
    grep -v '^MAILADDR' /tmp/conf.keep >"$CONF"
    "$CP" fix stor-md-monitor --yes >/tmp/m.out 2>&1
    check "without MAILADDR, the fix writes MAILADDR root and starts it" sh -c "grep -q '^MAILADDR root' $CONF && systemctl is-active --quiet mdmonitor.service"
    back
    check "the rollback takes both back" sh -c "! grep -q '^MAILADDR' $CONF && ! systemctl is-active --quiet mdmonitor.service"
    cp /tmp/conf.keep "$CONF"
fi
systemctl start mdmonitor.service >/dev/null 2>&1

section "the scheduled check (stor-md-scrub)"
if [ -f /etc/cron.d/mdadm ] && [ -f /etc/default/mdadm ]; then
    cp /etc/default/mdadm /tmp/default.keep
    check "Debian's checkarray cron job: the check passes" is stor-md-scrub pass
    sed -i 's/^AUTOCHECK=.*/AUTOCHECK=false/' /etc/default/mdadm
    check "AUTOCHECK=false: it warns" is stor-md-scrub warn
    "$CP" raid schedule --yes >/tmp/s.out 2>&1
    check "raid schedule sets AUTOCHECK=true" grep -q '^AUTOCHECK=true' /etc/default/mdadm
    check "and the check passes" is stor-md-scrub pass
    back
    check "the rollback puts AUTOCHECK=false back" grep -q '^AUTOCHECK=false' /etc/default/mdadm
    cp /tmp/default.keep /etc/default/mdadm
elif systemctl cat raid-check.timer >/dev/null 2>&1; then
    systemctl disable --now raid-check.timer >/dev/null 2>&1
    check "raid-check.timer off: it warns" is stor-md-scrub warn
    "$CP" raid schedule --yes >/tmp/s.out 2>&1
    check "raid schedule enables raid-check.timer" systemctl is-enabled --quiet raid-check.timer
    check "and the check passes" is stor-md-scrub pass
    back
    check "the rollback disables it again" sh -c "! systemctl is-enabled --quiet raid-check.timer"
    systemctl enable --now raid-check.timer >/dev/null 2>&1
fi

section "clean up"
mdadm --stop /dev/md0 >/dev/null 2>&1
for d in $D; do mdadm --zero-superblock /dev/$d >/dev/null 2>&1; wipefs -qa /dev/$d; done
if [ -e /tmp/mdadm.conf.orig ]; then cp /tmp/mdadm.conf.orig "$CONF"; else rm -f "$CONF"; fi
rm -f $TESTCONF
check "no md array left on the test disks" sh -c "! grep -q '^md0 ' /proc/mdstat"

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
