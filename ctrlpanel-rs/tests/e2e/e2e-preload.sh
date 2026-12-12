#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Loader-hijack detection on a real system (run as root in a test container): plants inert
# artifacts (a copy of libz, an executable memfd mapping, settings that name missing files),
# checks what `ctrlpanel preload` and the audit report, turns ld.so.preload off and back on,
# and removes everything. Nothing here runs code that wasn't already on the system.
# The binary under test, the counters, and check NAME CONDITION (the condition is a shell
# string, evaluated and counted).
C=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
# zlib, present on every test image: a harmless library to plant (Debian, RHEL, Arch paths).
LIBZ=$(ls /usr/lib/x86_64-linux-gnu/libz.so.1 /usr/lib64/libz.so.1 /usr/lib/libz.so.1 2>/dev/null | head -1)
# Remove every artifact and stop the helper processes: at exit, and once before starting, in
# case an earlier run was cut short.
cleanup() {
    rm -f /etc/ld.so.preload /etc/ld.so.preload.ctrlpanel-off /etc/sudoers.d/zz-e2e /dev/shm/libz-e2e.so /var/tmp/libz-e2e.so /etc/profile.d/zz-e2e.sh
    rm -rf /etc/systemd/system/cron.service.d/zz-e2e.conf /etc/systemd/system/crond.service.d/zz-e2e.conf
    systemctl unset-environment LD_PRELOAD 2>/dev/null
    [ -n "${SLP:-}" ] && kill "$SLP" 2>/dev/null
    [ -n "${SLP2:-}" ] && kill "$SLP2" 2>/dev/null
    [ -n "${PY:-}" ] && kill "$PY" 2>/dev/null
}
trap cleanup EXIT
cleanup

out=$($C preload 2>&1); rc=$?
check "clean system: exit 0" '[ $rc -eq 0 ]'
check "clean system: no alert" '! echo "$out" | grep -q ALERT'
# the AlmaLinux images have no sudo: its check is N/A there and its part is skipped
sudo=0; [ -e /etc/sudoers ] && sudo=1
check "clean system: audit passes the loader checks" '[ "$($C audit 2>/dev/null | grep -cE "PASS +(preload-file|preload-env|preload-running|sudo-ld-env|ld-search-path|hidden-processes) ")" -eq $((5 + sudo)) ]'

# A process that preloads a library from /dev/shm (tmpfs, a typical drop spot), and one that
# maps executable anonymous memory (memfd_create plus PROT_EXEC), which detection should
# report for review. Both just sleep. Docker mounts /dev/shm noexec, where ld.so refuses the
# preload: there the library goes to /var/tmp instead, and a second process tries /dev/shm,
# which must be reported as tried but not loaded.
DROP=/dev/shm; findmnt -no OPTIONS /dev/shm 2>/dev/null | grep -qw noexec && DROP=/var/tmp
cp "$LIBZ" $DROP/libz-e2e.so
LD_PRELOAD=$DROP/libz-e2e.so sleep 600 & SLP=$!
if [ $DROP != /dev/shm ]; then
    cp "$LIBZ" /dev/shm/libz-e2e.so
    LD_PRELOAD=/dev/shm/libz-e2e.so sleep 600 2>/dev/null & SLP2=$!
fi
# os.memfd_create needs Python 3.8; AlmaLinux 8's 3.6 calls glibc's (2.27 and later) through ctypes
python3 -c "import os,mmap,time,ctypes; fd=os.memfd_create('e2e') if hasattr(os,'memfd_create') else ctypes.CDLL(None, use_errno=True).memfd_create(b'e2e', 0); os.write(fd, b'\x90'*4096); m=mmap.mmap(fd,4096,prot=mmap.PROT_READ|mmap.PROT_EXEC); time.sleep(600)" & PY=$!
# Debian calls the service cron, RHEL crond: give whichever exists a drop-in that sets
# LD_PRELOAD, plus a login script and a sudo rule that pass loader variables on.
unit=cron; systemctl cat crond.service >/dev/null 2>&1 && unit=crond
mkdir -p /etc/systemd/system/$unit.service.d
printf '[Service]\nEnvironment="LD_PRELOAD=/var/tmp/.e2e.so"\n' > /etc/systemd/system/$unit.service.d/zz-e2e.conf
printf 'export LD_AUDIT=/tmp/.e2e-audit.so\n' > /etc/profile.d/zz-e2e.sh
[ $sudo = 1 ] && { printf 'Defaults env_keep += "LD_PRELOAD"\n' > /etc/sudoers.d/zz-e2e; chmod 0440 /etc/sudoers.d/zz-e2e; }
sleep 1
# set only for this run: a service started meanwhile would inherit it (and be reported, rightly)
systemctl set-environment LD_PRELOAD=/tmp/.e2e-manager.so
out=$($C preload 2>&1); rc=$?
systemctl unset-environment LD_PRELOAD
# exit status 2: something to alert on
check "artifacts: exit 2" '[ $rc -eq 2 ]'
check "unit drop-in Environment= found" 'echo "$out" | grep -q "ALERT.*zz-e2e.conf:2.*LD_PRELOAD=/var/tmp/.e2e.so"'
check "profile.d LD_AUDIT found" 'echo "$out" | grep -q "ALERT.*zz-e2e.sh:1"'
check "systemd manager environment found" 'echo "$out" | grep -q "ALERT.*systemd manager environment.*e2e-manager"'
[ $sudo = 1 ] && check "sudo env_keep found" 'echo "$out" | grep -q "ALERT.*sudo.*zz-e2e:1"'
check "running process with LD_PRELOAD, loaded" 'echo "$out" | grep -A1 "LD_PRELOAD=$DROP/libz-e2e.so" | grep -q "loaded"'
check "mapping from $DROP" 'echo "$out" | grep -q "ALERT.*mapping.*$DROP/libz-e2e.so"'
if [ $DROP != /dev/shm ]; then
    # glibc before 2.43 leaves the file's read-only first segment mapped; 2.43 (Fedora 44) leaves
    # nothing, and the mount says why
    check "noexec /dev/shm: the attempt is an alert, reported as not loaded" 'echo "$out" | grep -A1 "ALERT.*LD_PRELOAD=/dev/shm/libz-e2e.so" | grep -qE "not loaded: (ld.so mapped the file but couldn.t map its code|/dev/shm/libz-e2e.so is on /dev/shm, mounted noexec)"'
    check "noexec /dev/shm: no code mapping reported for it" '! echo "$out" | grep -q "mapping.*/dev/shm/libz-e2e.so"'
fi
check "executable memfd mapping" 'echo "$out" | grep -q "review.*mapping.*/memfd:e2e"'
check "json parses" '$C preload --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"processes\"] > 0 and d[\"hits\"]"'
aud=$($C audit 2>/dev/null)
ids="preload-env preload-running"; [ $sudo = 1 ] && ids="$ids sudo-ld-env"
for id in $ids; do
    check "audit: $id fails" 'echo "$aud" | grep -qE "FAIL +$id "'
done

# A real preload file: every program started from now on (ctrlpanel too) loads zlib.
echo "$LIBZ" > /etc/ld.so.preload
out=$($C preload 2>&1)
check "ld.so.preload entry" 'echo "$out" | grep -q "ALERT.*preload file.*$LIBZ"'
check "this program has it loaded (symlink resolved)" 'echo "$out" | grep -q "ALERT.*self.*this program.*libz"'
aud=$($C audit 2>/dev/null)
check "audit: preload-file fails" 'echo "$aud" | grep -qE "FAIL +preload-file "'
check "audit: hidden-processes warns, nothing hidden" 'echo "$aud" | grep -qE "WARN +hidden-processes "'
$C preload off --yes >/dev/null 2>&1
check "preload off renames the file" '[ ! -e /etc/ld.so.preload ] && [ -e /etc/ld.so.preload.ctrlpanel-off ]'
check "nothing preloaded after" '! $C preload | grep -q "preload file"'
$C rollback latest --yes >/dev/null 2>&1
check "rollback restores it" '[ "$(cat /etc/ld.so.preload)" = "$LIBZ" ]'
# python3 drops privileges where setpriv and runuser are missing (AlmaLinux 10's image)
out=$(python3 -c 'import os, sys; os.setgroups([]); os.setgid(65534); os.setuid(65534); os.execv(sys.argv[1], sys.argv[1:])' $C preload 2>&1 >/dev/null)
check "as nobody: says what it couldn't read" 'echo "$out" | grep -q "run as root to see them all"'

cleanup; SLP= SLP2= PY=
sleep 1
# a service that started while the manager environment held the test value keeps it: that is a
# true finding, not a leftover, so only the test's own files and settings must be gone
check "after cleanup: nothing of the test is left" '! $C preload | grep ALERT | grep -v e2e-manager.so | grep -q .'
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
