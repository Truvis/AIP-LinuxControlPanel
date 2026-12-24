#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The rootkit scan's second set of views (sys::hiding, sys::suspect) on a real kernel, in a
# throwaway VM, with inert reproductions and no malware:
#   - the kernel log: a line a program forged in /dev/kmsg isn't taken for the kernel's;
#     dmesg -C is seen, and /dev/kmsg still gives what dmesg no longer shows;
#   - eBPF helpers: rk/bpfprogs.py loads three unattached programs calling
#     bpf_probe_write_user, bpf_send_signal and bpf_ktime_get_ns (the control);
#   - kprobes: a kprobe event on getdents64 (a tracer's probe);
#   - mounts: a file bind-mounted over ps in the host namespace, and in a private namespace a
#     file over ss and a tmpfs over /proc/1;
#   - login records: a blank record put between two real ones in a copy of wtmp;
#   - processes: perl renaming itself to BPFDoor's "/sbin/udevd -d", exec -a naming another
#     program, the loader started directly, a program in a directory named "...";
# each found, then removed and found gone. The clean system is checked for false alarms first.
#   sh e2e-rootkit-views.sh [path to ctrlpanel] [dir with bpfprogs.py]
CP=${1:-/work/rk/ctrlpanel}
FIX=${2:-/work/rk}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-rkviews; mkdir -p $O
scan() { $CP scan --json > $O/scan.json 2>$O/scan.err; echo $? > $O/scan.rc; }
# has LEVEL KIND TEXT: a hit of that level and kind whose place or what contains TEXT
has() { python3 -c "import json,sys; d=json.load(open('$O/scan.json')); sys.exit(0 if any(h['level']=='$1' and h['kind']=='$2' and ('$3' in h['place'] or '$3' in h['what']) for h in d['hits']) else 1)"; }
none() { python3 -c "import json,sys; d=json.load(open('$O/scan.json')); sys.exit(1 if any(h['kind']=='$1' and ('$2' in h['place'] or '$2' in h['what']) for h in d['hits']) else 0)"; }
alerts() { python3 -c "import json; d=json.load(open('$O/scan.json')); print('\n'.join(h['kind']+': '+h['place']+': '+h['what'] for h in d['hits'] if h['level']=='alert'))"; }
summary() { python3 -c "import json; d=json.load(open('$O/scan.json')); print(next((r['summary'] for r in d['ran'] if r['check']=='$1'), '(not run)'))"; }
echo "kernel $(uname -r), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"

section "a clean system"
scan
check "the quick scan ran its 27 checks" python3 -c "import json; d=json.load(open('$O/scan.json')); assert len(d['ran']) == 27, [r['check'] for r in d['ran']]"
if [ "$(alerts)" = "" ]; then ok "no alert"; else bad "alerts on a clean system:"; alerts; fi
for c in "Kernel log" "eBPF helpers" "Kprobes" "Hidden modules" "Mount namespaces" "Loader" "Login records" "Process signs"; do
    echo "        $c: $(summary "$c")"
done
check "the loader names /etc/ld.so.preload" none loader ld
check "no hidden module" none "hidden module" ""

section "the kernel log: a forged line, then dmesg -C"
echo "cpfake: loading out-of-tree module taints kernel." > /dev/kmsg
scan
check "a program's line in /dev/kmsg isn't the kernel's: no taint alert" sh -c "! python3 -c \"import json,sys; d=json.load(open('$O/scan.json')); sys.exit(0 if any(h['kind']=='taint' and 'cpfake' in h['what'] for h in d['hits']) else 1)\""
# records, not dmesg's lines: a record can span several lines (a call trace, a register dump)
before=$(python3 -c "
import errno, os
fd = os.open('/dev/kmsg', os.O_RDONLY | os.O_NONBLOCK)
n = 0
while True:
    try:
        os.read(fd, 8192)
        n += 1
    except BlockingIOError:
        break
    except OSError as e:
        if e.errno != errno.EPIPE:  # overwritten while read: the next one follows
            raise
print(n)")
dmesg -C
check "dmesg shows nothing after -C" test "$(dmesg | wc -l)" -le 2
scan
check "review: the log was cleared" has review "kernel log" "cleared"
held=$(python3 -c "import json; d=json.load(open('$O/scan.json')); h=[h for h in d['hits'] if h['kind']=='kernel log'][0]; print(int(h['what'].split('holds ')[1].split(' ')[0]))" 2>/dev/null)
check "  /dev/kmsg still held the $before records it had before (the scan read ${held:-none})" test "${held:-0}" -ge $((before - 5))

section "eBPF helpers: three unattached programs"
python3 $FIX/bpfprogs.py 120 > $O/bpf.out 2>&1 & BP=$!
for i in 1 2 3 4 5 6 7 8 9 10; do grep -q ready $O/bpf.out && break; sleep 1; done
if grep -q ready $O/bpf.out; then
    scan
    check "alert: cp_write calls bpf_probe_write_user" has alert ebpf "cp_write"
    check "review: cp_signal calls bpf_send_signal" has review ebpf "cp_signal"
    # cp_ktime is listed with every program that traces (a review), but no helper is named for it
    check "  no risky helper named for cp_ktime (bpf_ktime_get_ns)" sh -c "! python3 -c \"import json,sys; d=json.load(open('$O/scan.json')); sys.exit(0 if any('cp_ktime' in h['place'] and 'calling' in h['what'] for h in d['hits']) else 1)\""
    check "  the holder is named" has alert ebpf "python3[$BP]"
    echo "        $(summary 'eBPF helpers')"
else
    bad "the programs didn't load: $(cat $O/bpf.out)"
fi
kill $BP 2>/dev/null; wait $BP 2>/dev/null
scan
check "gone with their holder" none ebpf "cp_write"

section "kprobes: a tracer's probe on getdents64"
T=/sys/kernel/tracing; [ -e $T/kprobe_events ] || T=/sys/kernel/debug/tracing
if [ -e /sys/kernel/debug/kprobes/list ]; then
    F=$(grep -o '__[a-z0-9]*_sys_getdents64' /proc/kallsyms | head -1)
    echo "p:cpgd $F" >> $T/kprobe_events && echo 1 > $T/events/kprobes/cpgd/enable
    scan
    check "review: a kprobe on $F" has review kprobe "$F"
    echo 0 > $T/events/kprobes/cpgd/enable; echo "-:cpgd" >> $T/kprobe_events
    scan
    check "gone when removed" none kprobe "$F"
else
    bad "debugfs isn't mounted at /sys/kernel/debug"
fi

section "mounts: a file over ps in the host, a file over ss and a tmpfs over /proc/1 elsewhere"
cp /bin/true $O/fake
# ps where it's installed (Debian's nocloud image has no procps), else ls
TOOL=/usr/bin/ps; [ -e $TOOL ] || TOOL=/usr/bin/ls
if mount --bind $O/fake $TOOL 2>$O/m.err; then
    scan
    check "alert: a file mounted over $TOOL in the host's namespace" has alert mount "$TOOL"
    umount $TOOL
else
    bad "bind mount over ps: $(cat $O/m.err)"
fi
# exec: the namespace's last process is $NS itself, so killing it ends the namespace
# a tool the image has (AlmaLinux 9's cloud image has no ss)
OTHER=$(for t in /usr/bin/ss /usr/sbin/ss /usr/sbin/ip /usr/bin/id; do [ -e $t ] && echo $t && break; done)
unshare -m --propagation private sh -c "mount --bind $O/fake $OTHER; mount -t tmpfs cprk /proc/1 2>$O/p1.err; exec sleep 120" & NS=$!
sleep 2
scan
check "review: a file over $OTHER in another namespace" has review mount "$OTHER"
if [ -s $O/p1.err ]; then
    ok "the tmpfs over /proc/1 was refused here ($(cat $O/p1.err)): nothing to find"
else
    check "alert: a mount over /proc/1 in another namespace" has alert mount "/proc/1"
fi
kill $NS 2>/dev/null; wait $NS 2>/dev/null
sleep 1
scan
check "gone with the namespace" none mount "/usr/bin/"

section "login records: a blank record between two real ones"
[ -e /var/log/wtmp ] || touch /var/log/wtmp
cp -p /var/log/wtmp $O/wtmp.bak
python3 - $O/wtmp.bak /var/log/wtmp <<'EOF'
import struct, sys, time
src, dst = sys.argv[1], sys.argv[2]
def rec(user, t):
    r = bytearray(384)
    struct.pack_into("<hi", r, 0, 7, 4242)
    r[8:13] = b"pts/9"
    r[44:44 + len(user)] = user.encode()
    struct.pack_into("<I", r, 340, int(t))
    return bytes(r)
old = open(src, "rb").read()
open(dst, "wb").write(old + rec("cpone", time.time() - 60) + bytes(384) + rec("cptwo", time.time() - 30))
EOF
scan
check "alert: a blank record between real ones" has alert "login records" "between real ones"
cp -p $O/wtmp.bak /var/log/wtmp
scan
check "gone when restored" none "login records" "between real ones"

section "processes that say they are something else"
if command -v perl >/dev/null; then perl -e '$0 = "/sbin/udevd -d"; sleep 120' & P1=$!; else P1=; fi
bash -c 'exec -a /usr/sbin/cpnothere sleep 120' & P2=$!
LD=$(ldd /bin/sleep | sed -n 's/^\s*\(\/[^ ]*ld[^ ]*\).*/\1/p' | head -1)
$LD /bin/sleep 120 & P3=$!
mkdir -p "/usr/local/lib/..." && cp /bin/sleep "/usr/local/lib/.../cpsleep"
"/usr/local/lib/.../cpsleep" 120 & P4=$!
sleep 1
scan
if [ -n "$P1" ]; then check "alert: perl calling itself \"/sbin/udevd -d\" (BPFDoor)" has alert process "PID $P1 "; else ok "no perl here: BPFDoor's disguise not reproduced"; fi
check "review: argv[0] /usr/sbin/cpnothere, which doesn't exist" has review process "PID $P2 "
check "review: the loader started directly ($LD /bin/sleep)" has review process "PID $P3 "
check "alert: a program in /usr/local/lib/..." has alert process "PID $P4 "
kill $P1 $P2 $P3 $P4 2>/dev/null; wait 2>/dev/null
rm -rf "/usr/local/lib/..."
scan
check "gone when they end" none process "cpsleep"

section "the Security checks"
$CP audit --json > $O/audit.json 2>/dev/null
# kernels up to 6.13 logged a warning when cp_write loaded: rk-ebpf rightly fails on it for the
# rest of the boot; from 6.14 there is no warning (commit b28573ebfabe)
check "the 25 rk-* checks ran; none failing but rk-ebpf on the warning cp_write caused (kernels to 6.13)" python3 -c "
import json
rk = [r for r in json.load(open('$O/audit.json'))['checks'] if r['id'].startswith('rk-')]
assert len(rk) == 25, [r['id'] for r in rk]
bad = [(r['id'], r.get('detail', '')) for r in rk if r['status'] == 'fail' and not (r['id'] == 'rk-ebpf' and 'bpf_probe_write_user' in r.get('detail', ''))]
assert not bad, bad"

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
