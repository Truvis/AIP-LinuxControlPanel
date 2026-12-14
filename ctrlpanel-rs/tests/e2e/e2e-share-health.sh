#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# A share whose server goes away, on a real kernel (run as root in a QEMU guest, qemu_vm.py): this
# machine exports a directory over NFS and mounts it from /etc/fstab, hard (NFS's default, where
# a request to a dead server is "retried indefinitely", nfs(5)). Then the server stops.
#
#   e2e-share-health.sh BIN
#
# Checked: ctrlpanel shares says the mount answers; with the server stopped it comes back within
# seconds rather than hanging, says NOT ANSWERING and that the server's port doesn't answer
# either, exits 2, and so does --json; the storage report doesn't hang; a reconnect while the
# server is down fails cleanly and leaves nothing hung; with the server back it reconnects and
# the mount answers. A local file system remounts with its fstab options, and one made
# read-only is pointed at dmesg and fsck first.
#
# Nothing here touches the share's mount point while its server is down (ls, stat and even
# mountpoint would hang): what is mounted comes from /proc/mounts, and every panel command runs
# under timeout.
set -u
BIN=$1
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $*"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $*"; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
has() { if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else bad "$3: no '$2' in: $(printf '%s' "$1" | tail -5)"; fi; }
section() { echo; echo "== $1"; }
. /etc/os-release
echo "== $PRETTY_NAME, kernel $(uname -r)"
M=/mnt/sh-health S=/srv/sh-health L=/mnt/sh-local IMG=/var/tmp/sh-local.img
mounted() { grep -q " $1 " /proc/mounts; }
cleanup() {
    systemctl start nfs-server >/dev/null 2>&1
    sleep 2
    umount -f $M 2>/dev/null; umount $L 2>/dev/null
    sed -i "\#$M #d; \#$L #d" /etc/fstab
    "$BIN" -y shares nfs remove $S >/dev/null 2>&1
    rm -f $IMG
}

section "setup: this machine's NFS export, mounted hard from /etc/fstab"
"$BIN" -y shares nfs add $S 127.0.0.1 rw no_root_squash >/tmp/shh.out 2>&1 || { echo "the export: $(tail -3 /tmp/shh.out)"; exit 2; }
mkdir -p $M && echo x > $S/file
# retry=0: a mount while the server is down fails at once (nfs(5): retry= minutes)
grep -q " $M " /etc/fstab || echo "127.0.0.1:$S $M nfs rw,hard,_netdev,retry=0 0 0" >> /etc/fstab
systemctl daemon-reload
mount $M
check "it is mounted" mounted $M
out=$(timeout 60 "$BIN" shares 2>&1)
has "$out" "mounted, answering" "ctrlpanel shares: mounted, answering"

section "the server stops: the mount doesn't answer, and nothing hangs"
systemctl stop nfs-server
sleep 2
t0=$(date +%s)
out=$(timeout 60 "$BIN" shares 2>&1); rc=$?
t=$(( $(date +%s) - t0 ))
if [ $rc -ne 124 ] && [ $t -lt 20 ]; then ok "ctrlpanel shares came back in $t s"; else bad "ctrlpanel shares took $t s (exit $rc)"; fi
has "$out" "NOT ANSWERING, server down" "  it says NOT ANSWERING, server down"
has "$out" "127.0.0.1 port 2049 doesn't either" "  the warning names the server's port"
has "$out" "M reconnects it" "  and the fix"
if [ $rc = 2 ]; then ok "  exit 2"; else bad "  exit $rc, wanted 2"; fi
j=$(timeout 60 "$BIN" shares --json 2>/dev/null)
check "  --json: answer no, server_up false" python3 -c "import json,sys; m=[m for m in json.loads(sys.argv[1])['mounts'] if m['target']=='$M'][0]; assert (m['answer'], m['server_up']) == ('no', False), m" "$j"
t0=$(date +%s)
timeout 60 "$BIN" report storage >/tmp/shh-rep.md 2>&1; rc=$?
t=$(( $(date +%s) - t0 ))
if [ $rc -ne 124 ] && [ $t -lt 20 ]; then ok "the storage report came back in $t s"; else bad "the storage report took $t s (exit $rc)"; fi

section "a reconnect while the server is down fails, and leaves nothing hung"
p=$(timeout 60 "$BIN" --dry-run shares remount $M 2>&1)
has "$p" "umount -f $M" "the preview unmounts it, forced"
has "$p" "mount $M" "  mounts it again"
has "$p" "stat -f -- $M" "  checks that it answers"
has "$p" "server didn't answer" "  and says the server didn't"
timeout 300 "$BIN" -y shares remount $M >/tmp/shh-rm.out 2>&1; rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 124 ]; then ok "it fails (exit $rc): $(grep -v '^ *!' /tmp/shh-rm.out | grep -m1 -i 'fail' | cut -c1-140)"; else bad "remount with the server down: exit $rc"; fi
# the health check's own statfs can still hold the mount when umount -f runs: it runs again
grep -q 'umount -f ran' /tmp/shh-rm.out && ok "  ($(grep -o 'the mount was busy: umount -f ran [0-9]* times' /tmp/shh-rm.out | head -1))"
if grep -q " $M " /proc/mounts; then
    bad "  umount -f took it off: it is still mounted"
    # why, without touching the mount point (that would hang): the plan's words, and what waits
    sed 's/^/        /' /tmp/shh-rm.out | tail -8
    ps -eo pid,stat,wchan:24,args | awk '$2 ~ /D/' | sed 's/^/        D: /' | head -8
    ls -l /proc/[0-9]*/cwd /proc/[0-9]*/fd/* 2>/dev/null | grep "$M" | sed 's/^/        uses it: /' | head -5
else
    ok "  umount -f took it off: nothing hung there"
fi

section "the server is back: it reconnects"
systemctl start nfs-server
sleep 3
timeout 300 "$BIN" -y shares remount $M >/tmp/shh-rm.out 2>&1; rc=$?
if [ $rc = 0 ]; then ok "ctrlpanel shares remount"; else bad "remount: exit $rc: $(tail -3 /tmp/shh-rm.out)"; fi
check "  mounted" mounted $M
check "  its files answer" timeout 10 cat $M/file
out=$(timeout 60 "$BIN" shares 2>&1)
has "$out" "mounted, answering" "  ctrlpanel shares: answering again"
p=$(timeout 60 "$BIN" --dry-run disk remount $M 2>&1)
has "$p" "Reconnect" "disk remount on a share is a reconnect"

section "a local file system: remounted with its fstab options"
truncate -s 64M $IMG && mkfs.ext4 -q -F $IMG && mkdir -p $L
grep -q " $L " /etc/fstab || echo "$IMG $L ext4 loop,rw,noatime 0 0" >> /etc/fstab
systemctl daemon-reload
mount $L && mount -o remount,ro $L
p=$(timeout 60 "$BIN" --dry-run disk remount $L 2>&1)
has "$p" "mount -o remount $L" "the preview remounts it in place"
has "$p" "loop,rw,noatime" "  with /etc/fstab's options"
has "$p" "read-only now" "  and, read-only, points at dmesg and fsck first"
timeout 60 "$BIN" -y disk remount $L >/tmp/shh-rl.out 2>&1; rc=$?
if [ $rc = 0 ]; then ok "ctrlpanel disk remount"; else bad "disk remount: exit $rc: $(tail -3 /tmp/shh-rl.out)"; fi
check "  read-write again, as fstab says" sh -c "findmnt -n -o OPTIONS $L | grep -q '^rw'"

cleanup
check "cleaned up: no test mount, no fstab line" sh -c "! grep -q 'sh-health\|sh-local' /proc/mounts /etc/fstab"
echo
echo "share-health: $pass passed, $fail failed"
[ $fail = 0 ]
