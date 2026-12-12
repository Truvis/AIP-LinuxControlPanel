#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# autofs through `ctrlpanel autofs`, as root in a booted container with autofs installed: a new
# automount directory, shares in it (a bind mount and an NFS export), a direct mount, removals
# and their rollbacks, the refusals, and the warnings (an executable map, a file others can
# write, a mount point listed twice). What autofs makes of the files is read back with
# `automount -m`, which needs neither the daemon nor the kernel module.
# Where the kernel has autofs (/proc/filesystems), autofs is started and a share is used, so
# the bind mount happens; elsewhere `autofs start` must fail and leave the service as it was.
#   sh e2e-autofs.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0 skip=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# byte for byte (minimal RHEL images have no cmp)
same() { [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }
section() { echo; echo "== $1"; }
dump() { automount -m 2>/dev/null; }
umask 022

section "setup (automount $(automount -V 2>&1 | grep -o '[0-9][0-9.]*[^ ]*' | head -1))"
rm -f /etc/auto.master.d/shares.autofs /etc/auto.shares /etc/auto.master.d/direct.autofs /etc/auto.direct /etc/auto.master.d/dup.autofs /etc/auto.dup
# nothing else may claim /shares (a second line for it would be ignored)
grep -l '^/shares[[:space:]]' /etc/auto.master.d/*.autofs 2>/dev/null | xargs -r rm -f
mkdir -p /srv/data && echo hello > /srv/data/hello
grep -q '^+dir:/etc/auto.master.d' /etc/auto.master || printf '+dir:/etc/auto.master.d\n' >> /etc/auto.master
check "the master map includes /etc/auto.master.d" grep -q '^+dir:/etc/auto.master.d' /etc/auto.master
grep -q autofs /proc/filesystems && KAUTOFS=1 || KAUTOFS=0
echo "kernel autofs: $([ $KAUTOFS = 1 ] && echo yes || echo no)"

section "a new automount directory"
"$CP" autofs add-dir /shares shares 120 --yes >/tmp/a1 2>&1
check "kept" grep -q 'applied' /tmp/a1
check "its line in /etc/auto.master.d/shares.autofs" grep -qx '/shares /etc/auto.shares --timeout=120' /etc/auto.master.d/shares.autofs
check "the map and the .autofs file are 0644 (an executable map would run)" sh -c '[ "$(stat -c %a /etc/auto.shares)" = 644 ] && [ "$(stat -c %a /etc/auto.master.d/shares.autofs)" = 644 ]'
check "automount -m has the mount point" sh -c "automount -m | grep -qx 'Mount point: /shares'"
"$CP" autofs add-dir /shares other --yes >/tmp/a2 2>&1; rc=$?
check "the same mount point again: refused" sh -c "[ $rc = 1 ] && grep -q already /tmp/a2"
"$CP" autofs add-dir /etc etc --yes >/tmp/a3 2>&1; rc=$?
check "a system directory: refused" sh -c "[ $rc = 1 ] && grep -q 'system directory' /tmp/a3"

section "shares"
"$CP" autofs add /shares data :/srv/data fstype=bind --yes >/tmp/a4 2>&1
check "a bind mount: verified through automount -m" sh -c "grep -q applied /tmp/a4 && automount -m | grep -q 'data | -fstype=bind :/srv/data'"
"$CP" autofs add /shares projects nfs.example:/export/projects rw,soft --yes >/tmp/a5 2>&1
check "an NFS export" sh -c "grep -qx 'projects -rw,soft nfs.example:/export/projects' /etc/auto.shares"
"$CP" autofs add /shares data :/srv/other fstype=bind --yes >/tmp/a6 2>&1; rc=$?
check "the same key again: refused" sh -c "[ $rc = 1 ] && grep -q already /tmp/a6"
"$CP" autofs add /shares 'a b' srv:/x --yes >/tmp/a7 2>&1; rc=$?
check "a key with a space: refused" [ $rc = 1 ]
"$CP" autofs add /shares x 'srv:/x;reboot' --yes >/tmp/a8 2>&1; rc=$?
check "a location with a ; : refused" sh -c "[ $rc = 1 ] && ! grep -q reboot /etc/auto.shares"
"$CP" autofs add /shares y srv:/y 'rw soft' --yes >/tmp/a9 2>&1; rc=$?
check "options with a space: refused" [ $rc = 1 ]
"$CP" autofs add-direct /data/proj srv:/export/proj ro --yes >/tmp/a10 2>&1
check "a direct mount: /etc/auto.direct and its /- line" sh -c "grep -qx '/data/proj -ro srv:/export/proj' /etc/auto.direct && grep -qx '/- /etc/auto.direct' /etc/auto.master.d/direct.autofs && automount -m | grep -q '/data/proj | -ro srv:/export/proj'"
check "listed" sh -c "'$CP' autofs | grep -q '/shares/data'"
check "JSON" sh -c "'$CP' autofs --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert any(e[\"key\"]==\"data\" for e in d[\"entries\"])'"

section "removal and rollback"
cp /etc/auto.shares /tmp/shares.before
"$CP" autofs remove /shares data --yes >/tmp/a11 2>&1
check "a share removed" sh -c "! grep -q '^data ' /etc/auto.shares && grep -q '^projects ' /etc/auto.shares"
"$CP" rollback latest --yes >/tmp/a12 2>&1
check "rollback: the map is back byte for byte" same /etc/auto.shares /tmp/shares.before
"$CP" autofs remove /shares --yes >/tmp/a13 2>&1
check "a mount point with shares: its line goes, the map stays" sh -c "[ ! -e /etc/auto.master.d/shares.autofs ] && [ -e /etc/auto.shares ] && ! automount -m | grep -qx 'Mount point: /shares'"
"$CP" rollback latest --yes >/tmp/a14 2>&1
check "rollback: the mount point is back" sh -c "automount -m | grep -qx 'Mount point: /shares'"

section "what needs attention"
chmod 755 /etc/auto.shares
check "an executable map is flagged (autofs would run it as a program)" sh -c "'$CP' autofs | grep -q 'auto.shares is executable'"
check "and automount -m treats it so" sh -c "automount -m | grep -A1 'instance type(s): program' | grep -q '/etc/auto.shares'"
chmod 644 /etc/auto.shares
chmod 666 /etc/auto.direct
check "a map others can write is flagged" sh -c "'$CP' autofs | grep -q 'auto.direct can be changed by someone other than root'"
chmod 644 /etc/auto.direct
printf '/shares /etc/auto.dup\n' > /etc/auto.master.d/dup.autofs
check "a mount point listed twice is flagged" sh -c "'$CP' autofs | grep -q '/shares is listed twice'"
rm -f /etc/auto.master.d/dup.autofs

section "the service"
systemctl disable --now autofs >/dev/null 2>&1
before=$(systemctl is-enabled autofs 2>/dev/null)
"$CP" autofs start --yes >/tmp/a15 2>&1; rc=$?
if [ $KAUTOFS = 1 ]; then
    check "start: running and enabled" sh -c "systemctl is-active -q autofs && systemctl is-enabled -q autofs"
    ls /shares/data/hello >/dev/null 2>&1
    check "using /shares/data mounts it (bind)" sh -c "grep -q ' /shares/data ' /proc/mounts && [ \"\$(cat /shares/data/hello)\" = hello ]"
    "$CP" autofs add /shares more :/srv/data fstype=bind --yes >/tmp/a16 2>&1
    check "a change while it runs: reloaded (the preview says so)" grep -q 'systemctl reload autofs' /tmp/a16
else
    after=$(systemctl is-enabled autofs 2>/dev/null)
    check "start fails here (no autofs in the kernel), exit 1, not running and not enabled again" sh -c "[ $rc = 1 ] && [ '$before' = '$after' ] && ! systemctl is-active -q autofs"
    skip=$((skip + 2)); echo "  skip  a share mounted on use, a reload while it runs (the kernel has no autofs)"
fi

section "an unprivileged user"
if command -v setpriv >/dev/null; then
    check "nobody can list" sh -c "cd / && setpriv --reuid=65534 --regid=65534 --clear-groups '$CP' autofs | grep -q /shares"
    setpriv --reuid=65534 --regid=65534 --clear-groups "$CP" autofs remove /shares --yes >/tmp/a17 2>&1; rc=$?
    check "nobody can't change anything" sh -c "[ $rc = 1 ] && grep -q 'needs root' /tmp/a17 && [ -e /etc/auto.master.d/shares.autofs ]"
fi

systemctl disable --now autofs >/dev/null 2>&1
rm -f /etc/auto.master.d/shares.autofs /etc/auto.shares /etc/auto.master.d/direct.autofs /etc/auto.direct
echo
echo "$pass passed, $fail failed, $skip skipped"
[ "$fail" = 0 ]
