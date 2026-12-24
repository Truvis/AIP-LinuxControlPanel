#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Troubleshoot end to end on a real kernel (Debian 12 or Fedora 44 in QEMU): each problem is
# made on purpose, small and contained, found, then cleaned up. A nearly full and an
# inode-exhausted ext4 file system (loop images), one remounted read-only that fstab mounts
# read-write, a failed unit and an OOM-killed one (MemoryMax=20M), listen-queue overflows, a
# process near its open-files limit, zombies, CPU saturation and a service throttled by
# CPUQuota=.
#   sh e2e-troubleshoot.sh [path to ctrlpanel]
CP=${1:-/work/ts/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-troubleshoot; mkdir -p $O
run() { $CP troubleshoot ${1:-3} --json > $O/t.json 2>$O/t.err; echo $? > $O/t.rc; }
# has SEV TEXT: a finding of that severity whose text contains TEXT
has() { python3 -c "import json,sys; d=json.load(open('$O/t.json')); sys.exit(0 if any(f['sev']=='$1' and '''$2''' in f['what'] for f in d['findings']) else 1)"; }
show() { python3 -c "import json; d=json.load(open('$O/t.json')); [print('   ', f['sev'], f['resource'], f['what']) for f in d['findings']]"; }
echo "kernel $(uname -r), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release), $(nproc) CPUs"

section "the machine as it is: nothing critical"
run
show
check "no critical finding, exit 0" sh -c "[ \"\$(cat $O/t.rc)\" = 0 ]"
check "the USE grid has CPU, Memory, Disks, Network and Pressure" python3 -c "import json; d=json.load(open('$O/t.json')); assert [g['resource'] for g in d['grid']] == ['CPU', 'Memory', 'Disks', 'Network', 'Pressure'], d['grid']"
check "it sampled about 3 s" python3 -c "import json; d=json.load(open('$O/t.json')); assert 2.9 <= d['sampled'] < 8, d['sampled']"

section "file systems: nearly full, out of inodes, remounted read-only"
truncate -s 40M $O/full.img && mkfs.ext4 -q -F -m 0 $O/full.img && mkdir -p /mnt/cpfull && mount -o loop $O/full.img /mnt/cpfull
dd if=/dev/zero of=/mnt/cpfull/fill bs=1M count=200 2>/dev/null; sync
truncate -s 40M $O/inodes.img && mkfs.ext4 -q -F -N 64 $O/inodes.img && mkdir -p /mnt/cpinodes && mount -o loop $O/inodes.img /mnt/cpinodes
i=0; while touch /mnt/cpinodes/f$i 2>/dev/null; do i=$((i + 1)); done
cp /etc/fstab $O/fstab.bak
echo "$O/full.img /mnt/cpfull ext4 loop,rw 0 0" >> /etc/fstab
run 1
check "critical: /mnt/cpfull full" has critical "/mnt/cpfull is"
check "critical: /mnt/cpinodes out of inodes" has critical "/mnt/cpinodes: 100% of inodes used"
check "exit 2 on a critical finding" sh -c "[ \"\$(cat $O/t.rc)\" = 2 ]"
mount -o remount,ro /mnt/cpfull
run 1
check "critical: /mnt/cpfull read-only while fstab mounts it read-write" has critical "/mnt/cpfull (/dev/loop"
check "  and its space is no longer a finding (nothing writes there)" sh -c "! python3 -c \"import json,sys; d=json.load(open('$O/t.json')); sys.exit(0 if any('/mnt/cpfull is' in f['what'] for f in d['findings']) else 1)\""
umount /mnt/cpfull /mnt/cpinodes; cp $O/fstab.bak /etc/fstab; rm -f $O/full.img $O/inodes.img

section "services: a failed unit, an OOM-killed one, a throttled one"
systemd-run --quiet --unit=cpts-fail -p Restart=no /bin/false; sleep 1
systemd-run --quiet --unit=cpts-oom -p MemoryMax=20M -p MemorySwapMax=0 python3 -c "a = bytearray(200 * 1024 * 1024)"; sleep 3
systemd-run --quiet --unit=cpts-burn -p CPUQuota=10% sh -c 'while :; do :; done'
sleep 1
run
check "warn: cpts-fail.service failed (exit-code)" has warn "cpts-fail.service failed (exit-code)"
check "warn: cpts-oom.service failed (oom-kill)" has warn "cpts-oom.service failed (oom-kill)"
check "warn: OOM kills since boot" has warn "killed by the OOM killer since boot"
check "warn: the kernel log's OOM run" has warn "OOM killer run(s) in the kernel log"
check "warn: cpts-burn.service throttled by CPUQuota=" has warn "cpts-burn.service: throttled in"
systemctl stop cpts-burn; systemctl reset-failed cpts-fail cpts-oom 2>/dev/null

section "network: listen-queue overflows"
python3 - <<'EOF' > /dev/null 2>&1 &
import socket, time
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 47777)); srv.listen(1)
end = time.time() + 8
cs = []
while time.time() < end:
    c = socket.socket(); c.setblocking(False)
    try:
        c.connect(("127.0.0.1", 47777))
    except BlockingIOError:
        pass
    cs.append(c)
    time.sleep(0.02)
EOF
LP=$!
sleep 1
run
check "warn: connections dropped at a full listen queue" has warn "connections dropped at a full listen queue"
wait $LP 2>/dev/null

section "processes: near the open-files limit, zombies"
python3 -c "
import resource, os, time, sys
resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
fs = [open('/dev/null') for _ in range(230)]
for _ in range(25):
    if os.fork() == 0:
        os._exit(0)
time.sleep(30)
" & PP=$!
sleep 2
run 1
check "warn: python3 near its 256 open files" has warn "of its 256 limit"
check "warn: 25 zombies under python3[$PP]" has warn "25 zombie processes under python3[$PP]"
kill $PP 2>/dev/null; wait $PP 2>/dev/null

section "CPU: saturation"
N=$(( $(nproc) * 3 ))
# the loops' PIDs, kept: dash's jobs -p prints nothing in a script
BUSY=""
i=0; while [ $i -lt $N ]; do (while :; do :; done) & BUSY="$BUSY $!"; i=$((i + 1)); done
sleep 2
run
check "warn: tasks waiting to run on $(nproc) CPUs" has warn "tasks waiting to run on $(nproc) CPUs"
check "  the grid shows the run queue over the CPUs" python3 -c "import json; d=json.load(open('$O/t.json')); g=d['grid'][0]; assert g['saturation'][1] == 'warn', g"
kill $BUSY 2>/dev/null; wait $BUSY 2>/dev/null

section "after cleaning up: nothing critical again"
# (the kernel's 10 second average of the waiting falls over the next half minute)
i=0; while sleep 2; run; [ "$(cat $O/t.rc)" != 0 ] && [ $i -lt 20 ]; do i=$((i + 1)); done
check "no critical finding" sh -c "[ \"\$(cat $O/t.rc)\" = 0 ]"
show

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
