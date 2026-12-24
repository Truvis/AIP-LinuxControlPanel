#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Btrfs through ctrlpanel, as root in a VM with btrfs-progs, a real kernel and four blank disks
# whose serial numbers start with ctrlpanel- (qemu_vm.py with CTRLPANEL_VM_DISKS=4x512M): only
# those disks are formatted, and the script refuses to start without them. The system's own
# root, when btrfs, is listed and gets a snapshot that is rolled back. On the test disks: a raid1
# scrubbed (refused while running, cancelled, both rolled back); one copy damaged, repaired by a
# scrub, the counters it leaves found by stor-btrfs-errors and Troubleshooting, then reset; a
# read-only snapshot made and rolled back, one deleted, a subvolume's deletion refused; a small
# file system filled until stor-btrfs-space fails, then balanced; world-writable files found in
# subvolumes that aren't mounted, not in a snapshot; a device gone (mounted degraded) failing
# stor-btrfs-errors. Each result is read back from the kernel or btrfs itself.
#   sh e2e-btrfs.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
back() { "$CP" rollback latest --yes >/tmp/rb.out 2>&1; }
status() { "$CP" audit --json 2>/dev/null | python3 -c "import json,sys; print(next(c['status'] for c in json.load(sys.stdin)['checks'] if c['id']=='$1'))"; }
is() { [ "$(status "$1")" = "$2" ]; }
scrub_is() { [ "$(btrfs scrub status "$1" 2>/dev/null | sed -n 's/^Status: *//p')" = "$2" ]; }
# the status file a running scrub rewrites every few seconds (/var/lib/btrfs): up to $3 s (30)
# for $2
scrub_becomes() { i=0; while ! scrub_is "$1" "$2" && [ $i -lt "${3:-30}" ]; do sleep 1; i=$((i + 1)); done; scrub_is "$1" "$2"; }
counters() { btrfs device stats "$1" | awk '{s += $2} END {print s + 0}'; }

section "setup"
D=""
for s in /sys/block/*/serial; do
    case "$(cat "$s" 2>/dev/null)" in ctrlpanel-*) D="$D $(basename "$(dirname "$s")")" ;; esac
done
set -- $D
if [ $# -lt 4 ]; then
    echo "needs four disks with serial numbers ctrlpanel-1...4 (qemu_vm.py, CTRLPANEL_VM_DISKS=4x512M); found:$D"
    exit 2
fi
D1=$1 D2=$2 D3=$3 D4=$4
command -v btrfs >/dev/null || { echo "btrfs-progs isn't installed"; exit 2; }
for m in /mnt/b /mnt/f; do umount "$m" 2>/dev/null; done
for d in $D; do wipefs -qa /dev/$d; done
mkdir -p /mnt/b /mnt/f
echo "  test disks: $D1 $D2 $D3 $D4; $(btrfs --version)"

if [ "$(findmnt -n -o FSTYPE /)" = btrfs ]; then
    section "the system's root"
    check "ctrlpanel lists the root file system with its subvolume" sh -c "'$CP' btrfs | grep -E '^ok +[^ ]+ +/ \\('"
    check "its UUID as findmnt gives it" sh -c "'$CP' btrfs --json | grep -q \"\$(findmnt -n -o UUID /)\""
    check "no device errors: stor-btrfs-errors passes" is stor-btrfs-errors pass
    "$CP" btrfs snapshot / ctrlpanel-test --yes >/tmp/s.out 2>&1
    check "a read-only snapshot of / as /.snapshots/ctrlpanel-test" sh -c "btrfs subvolume show /.snapshots/ctrlpanel-test | grep -q 'Flags:.*readonly'"
    check "  listed as a snapshot under /" sh -c "'$CP' btrfs | grep -q 'snapshot /.snapshots/ctrlpanel-test (read-only)'"
    back
    check "the rollback deletes it and the empty .snapshots folder" sh -c "! [ -e /.snapshots/ctrlpanel-test ] && ! [ -e /.snapshots ]"
fi

section "a raid1 scrubbed: started, refused while running, cancelled, rolled back"
mkfs.btrfs -q -f -L e2e -d raid1 -m raid1 /dev/$D1 /dev/$D2
mount /dev/$D1 /mnt/b
dd if=/dev/urandom of=/mnt/b/data bs=1M count=200 status=none
sync
U=$(findmnt -n -o UUID /mnt/b)
check "two devices, no errors" sh -c "'$CP' btrfs | grep -A4 '^ok *e2e' | grep -c 'device [12] /dev/' | grep -qx 2"
check "never scrubbed: stor-btrfs-scrub warns" is stor-btrfs-scrub warn
for f in /sys/fs/btrfs/$U/devinfo/*/scrub_speed_max; do echo 2097152 > "$f"; done
"$CP" btrfs scrub /mnt/b --yes >/tmp/s.out 2>&1
check "btrfs scrub status: running" scrub_becomes /mnt/b running
check "a second scrub is refused while it runs" sh -c "! '$CP' btrfs scrub /mnt/b --yes >/tmp/s2.out 2>&1 && grep -q 'being scrubbed already' /tmp/s2.out"
"$CP" btrfs scrub-cancel /mnt/b --yes >/tmp/s.out 2>&1
check "scrub-cancel: aborted" scrub_becomes /mnt/b aborted
back
check "rolling the cancel back resumes it" scrub_becomes /mnt/b running
back
check "rolling the scrub back cancels it" scrub_becomes /mnt/b aborted
for f in /sys/fs/btrfs/$U/devinfo/*/scrub_speed_max; do echo 0 > "$f"; done

section "a copy damaged and repaired; the counters it leaves found, then reset"
umount /mnt/b
dd if=/dev/zero of=/dev/$D2 bs=1M seek=100 count=150 conv=notrunc status=none
sync
mount /dev/$D1 /mnt/b
"$CP" btrfs scrub /mnt/b --yes >/tmp/s.out 2>&1
scrub_becomes /mnt/b finished 300
check "the scrub finished and repaired from the good copy" sh -c "btrfs scrub status /mnt/b | grep -Eq 'Corrected: +[1-9]' && btrfs scrub status /mnt/b | grep -Eq 'Uncorrectable: +0'"
check "corruption errors recorded on $D2" sh -c "btrfs device stats /mnt/b | grep -E '\\[/dev/$D2\\].corruption_errs +[1-9]'"
check "stor-btrfs-errors warns (repaired corruption, no failing disk)" is stor-btrfs-errors warn
check "Troubleshooting names it" sh -c "'$CP' troubleshoot 1 --json 2>/dev/null | grep -q 'btrfs e2e (/mnt/b): /dev/$D2: corruption_errs'"
check "scrubbed now: /mnt/b drops out of stor-btrfs-scrub" sh -c "'$CP' audit --json | python3 -c \"import json,sys; c=next(c for c in json.load(sys.stdin)['checks'] if c['id']=='stor-btrfs-scrub'); sys.exit(any('/mnt/b' in i for i in c.get('items', [])))\""
"$CP" btrfs reset /mnt/b --yes >/tmp/r.out 2>&1
check "the reset's preview listed the counts" grep -q 'corruption_errs' /tmp/r.out
check "btrfs reset zeroes the counters" test "$(counters /mnt/b)" = 0
check "stor-btrfs-errors passes" is stor-btrfs-errors pass
check "a second reset is refused (all zero)" sh -c "! '$CP' btrfs reset /mnt/b --yes >/tmp/r2.out 2>&1 && grep -q 'all zero' /tmp/r2.out"

section "snapshots: made and rolled back, deleted, a subvolume refused"
btrfs subvolume create /mnt/b/vol >/dev/null
echo hello >/mnt/b/vol/file
"$CP" btrfs snapshot /mnt/b one --yes >/tmp/n.out 2>&1
check "a read-only snapshot as /mnt/b/.snapshots/one" sh -c "btrfs subvolume show /mnt/b/.snapshots/one | grep -q 'Flags:.*readonly'"
check "it holds the file system's files" test -f /mnt/b/.snapshots/one/data
check "listed as a read-only snapshot" sh -c "'$CP' btrfs | grep -q 'snapshot /mnt/b/.snapshots/one (read-only)'"
check "the same name again is refused" sh -c "! '$CP' btrfs snapshot /mnt/b one --yes >/tmp/n2.out 2>&1 && grep -q 'exists already' /tmp/n2.out"
back
check "the rollback deletes it and .snapshots" sh -c "! [ -e /mnt/b/.snapshots ]"
"$CP" btrfs snapshot /mnt/b two --yes >/tmp/n.out 2>&1
"$CP" btrfs delete /mnt/b/.snapshots/two --yes >/tmp/x.out 2>&1
check "btrfs delete removes the snapshot" sh -c "! btrfs subvolume show /mnt/b/.snapshots/two >/dev/null 2>&1"
check "a subvolume that isn't a snapshot is refused" sh -c "! '$CP' btrfs delete /mnt/b/vol --yes >/tmp/x2.out 2>&1 && grep -q 'not a snapshot' /tmp/x2.out && [ -f /mnt/b/vol/file ]"

section "space: a file system filled until stor-btrfs-space fails, then balanced"
mkfs.btrfs -q -f -L e2efull /dev/$D3
mount /dev/$D3 /mnt/f
check "empty: the space check passes" is stor-btrfs-space pass
dd if=/dev/zero of=/mnt/f/big bs=1M status=none 2>/dev/null
sync
check "full: stor-btrfs-space fails" is stor-btrfs-space fail
check "ctrlpanel calls it full" sh -c "'$CP' btrfs | grep -E '^full +e2efull'"
check "Troubleshooting: critical" sh -c "'$CP' troubleshoot 1 --json 2>/dev/null | grep -q 'btrfs e2efull (/mnt/f): full'"
unalloc() { btrfs filesystem usage -b /mnt/f | awk '/Device unallocated/ {print $3}'; }
rm -f /mnt/f/big
sync
btrfs filesystem sync /mnt/f
# right away, before btrfs drops the emptied chunk itself: with nothing unallocated the
# balance fails (seen: ENOSPC even at 0), unless the chunk went first; either way, no silent
# success
"$CP" btrfs balance /mnt/f 0 --yes >/tmp/b.out 2>&1
if grep -q '^applied' /tmp/b.out; then
    check "balance 0 applied: and unallocated space is back" test "$(unalloc)" -gt 104857600
else
    check "balance 0 with nothing unallocated failed, and says why (not a silent success)" grep -q 'No space left on device' /tmp/b.out
fi
i=0
while [ "$(unalloc)" -lt 104857600 ] && [ $i -lt 24 ]; do sync; btrfs filesystem sync /mnt/f; sleep 5; i=$((i + 1)); done
check "the file gone, btrfs gives the empty data chunk back by itself ($((i * 5))s)" test "$(unalloc)" -gt 104857600
check "the space check passes again" is stor-btrfs-space pass
"$CP" btrfs balance /mnt/f 50 --yes >/tmp/b.out 2>&1
check "btrfs balance 50 runs and is waited for" sh -c "grep -q '^applied' /tmp/b.out && btrfs balance status /mnt/f | grep -q 'No balance found'"

section "the audit's file system walk: subvolumes that aren't mounted, snapshots left out"
btrfs -q subvolume create /mnt/b/in; btrfs -q subvolume create /mnt/b/in/deep
touch /mnt/b/in/ww /mnt/b/in/deep/ww; chmod 666 /mnt/b/in/ww /mnt/b/in/deep/ww
btrfs -q subvolume snapshot /mnt/b/in /mnt/b/old
"$CP" audit --json 2>/dev/null >/tmp/a.out
for f in /mnt/b/in/ww /mnt/b/in/deep/ww; do check "$f is found" grep -q "\"$f\"" /tmp/a.out; done
check "/mnt/b/old/ww, in a snapshot, isn't" sh -c "! grep -q '\"/mnt/b/old/ww\"' /tmp/a.out"
btrfs -q subvolume delete /mnt/b/old /mnt/b/in/deep /mnt/b/in

section "a device gone: the file system mounted degraded"
umount /mnt/b
wipefs -qa /dev/$D2
mount -o degraded /dev/$D1 /mnt/b 2>/dev/null
check "the kernel counts it missing" sh -c "grep -qx 1 /sys/fs/btrfs/$U/devinfo/2/missing"
check "stor-btrfs-errors fails" is stor-btrfs-errors fail
check "ctrlpanel shows the device MISSING" sh -c "'$CP' btrfs | grep -q 'MISSING'"

section "clean up"
umount /mnt/b /mnt/f 2>/dev/null
for d in $D; do wipefs -qa /dev/$d; done
check "the test disks hold nothing" sh -c "! blkid /dev/$D1 /dev/$D2 /dev/$D3 /dev/$D4"

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
