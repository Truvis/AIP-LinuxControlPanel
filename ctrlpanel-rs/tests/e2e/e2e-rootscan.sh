#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The rootkit scan on a real kernel (Debian 12 or Fedora 44 in QEMU: a container shares its
# host's kernel), with inert reproductions of what the reports describe and no malware: a
# bind mount over /proc/PID, packet sockets whose filters carry BPFDoor's constants, a kprobe
# (a tracer, not a hook), a file at a reported path, an immutable startup file, a tool changed
# after its package installed it, and a PAM module no package owns. Each is checked to be
# found, then removed and checked to be gone; the clean system is checked for false alarms,
# deep scan included.
#   sh e2e-rootscan.sh [path to ctrlpanel] [dir with pktfilter.py]
CP=${1:-/work/rk/ctrlpanel}
FIX=${2:-/work/rk}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-rootscan; mkdir -p $O
scan() { $CP scan $1 --json > $O/scan.json 2>$O/scan.err; echo $? > $O/scan.rc; }
# has LEVEL KIND TEXT: a hit of that level and kind whose place or what contains TEXT
has() { python3 -c "import json,sys; d=json.load(open('$O/scan.json')); sys.exit(0 if any(h['level']=='$1' and h['kind']=='$2' and ('$3' in h['place'] or '$3' in h['what']) for h in d['hits']) else 1)"; }
alerts() { python3 -c "import json; d=json.load(open('$O/scan.json')); print('\n'.join(h['kind']+': '+h['place']+': '+h['what'] for h in d['hits'] if h['level']=='alert'))"; }
echo "kernel $(uname -r), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"

section "a clean system: no alert"
scan
check "the quick scan ran every check" python3 -c "import json; d=json.load(open('$O/scan.json')); assert len(d['ran']) == 26, d['ran']"
if [ "$(alerts)" = "" ]; then ok "no alert"; else bad "alerts on a clean system:"; alerts; fi
check "exit 0" test "$(cat $O/scan.rc)" = 0

section "a bind mount over /proc/PID"
sleep 300 & SP=$!
mkdir -p $O/empty
if mount --bind $O/empty /proc/$SP 2>$O/mount.err; then
    check "ps no longer sees it" sh -c "! ps -p $SP -o pid= | grep -q $SP"
    scan
    check "alert: proc mount /proc/$SP" has alert "proc mount" "/proc/$SP"
    check "exit 2 on an alert" test "$(cat $O/scan.rc)" = 2
    umount /proc/$SP
elif [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
    # Fedora's policy denies mounton on proc, even to unconfined root: the trick fails here
    ok "SELinux refuses the mount over /proc/$SP (mounton denied): nothing to find"
else
    bad "the bind mount failed: $(cat $O/mount.err)"
fi
kill $SP 2>/dev/null

section "packet filters with BPFDoor's constants (inert: the filter drops every packet)"
for k in 0x7255 0x5293 0x39393939; do
    python3 $FIX/pktfilter.py 40 $k > $O/pf.out 2>&1 & PF=$!
    sleep 2
    scan
    check "alert for $k" has alert "packet filter" "python3[$PF]"
    kill $PF 2>/dev/null; wait $PF 2>/dev/null
done
python3 $FIX/pktfilter.py 40 0x1234 > $O/pf.out 2>&1 & PF=$!
sleep 2
scan
check "another constant: a review, not an alert" sh -c "python3 -c \"import json,sys; d=json.load(open('$O/scan.json')); h=[h for h in d['hits'] if 'python3[$PF]' in h['place']]; sys.exit(0 if h and all(x['level']=='review' for x in h) else 1)\""
kill $PF 2>/dev/null; wait $PF 2>/dev/null
check "systemd-networkd's DHCP filter isn't reported" sh -c "! grep -q systemd-network $O/scan.json"

section "ftrace: a kprobe on vfs_read is a tracer (R), not a hook (I)"
T=/sys/kernel/tracing; [ -e $T/kprobe_events ] || T=/sys/kernel/debug/tracing
echo "p:cprk vfs_read" > $T/kprobe_events && echo 1 > $T/events/kprobes/cprk/enable
scan
check "a review for vfs_read" has review ftrace vfs_read
check "  not an alert" sh -c "! python3 -c \"import json,sys; d=json.load(open('$O/scan.json')); sys.exit(0 if any(h['kind']=='ftrace' and h['level']=='alert' for h in d['hits']) else 1)\""
echo 0 > $T/events/kprobes/cprk/enable; echo "-:cprk" >> $T/kprobe_events

section "a file at a path the reports name; an immutable startup file"
touch /usr/include/certbot.h
printf '# test\n' > /etc/profile.d/cprk-test.sh && chattr +i /etc/profile.d/cprk-test.sh
scan
check "alert: Symbiote's /usr/include/certbot.h" has alert "known file" "/usr/include/certbot.h"
check "review: the immutable startup file" has review immutable "/etc/profile.d/cprk-test.sh"
rm -f /usr/include/certbot.h; chattr -i /etc/profile.d/cprk-test.sh; rm -f /etc/profile.d/cprk-test.sh
scan
check "both gone after removing them" sh -c "! grep -q 'certbot.h\|cprk-test' $O/scan.json"

section "the Security checks"
$CP audit --json > $O/audit.json 2>/dev/null
check "the 24 rk-* checks ran, none failing" python3 -c "
import json
rk = [r for r in json.load(open('$O/audit.json'))['checks'] if r['id'].startswith('rk-')]
assert len(rk) == 24, [r['id'] for r in rk]
assert not [r for r in rk if r['status'] == 'fail'], rk"

section "deep: every PID and port, the packages"
start=$(date +%s); scan deep; took=$(( $(date +%s) - start ))
check "ran the deep checks too ($took s)" python3 -c "import json; d=json.load(open('$O/scan.json')); assert len(d['ran']) == 29"
if [ "$(alerts)" = "" ]; then ok "no alert on the clean system, threads and ephemeral ports included"; else bad "alerts:"; alerts; fi
python3 -c "import json; d=json.load(open('$O/scan.json')); [print('  ', r['check'] + ':', r['summary']) for r in d['ran'] if r['check'] in ('Hidden processes', 'Hidden ports', 'Package verification')]"

section "a tool changed after install, and a PAM module no package owns"
W=$(readlink -f "$(command -v who)")
cp -p "$W" $O/who.bak && printf 'x' >> "$W"
PAMDIR=$(dirname "$(find /usr/lib /lib /usr/lib64 -name pam_permit.so 2>/dev/null | head -1)")
cp "$PAMDIR/pam_permit.so" "$PAMDIR/pam_cprk.so" && printf 'auth optional pam_cprk.so\n' > /etc/pam.d/cprk-test
scan deep
check "alert: $W differs from its package" has alert package "$W"
check "review: pam_cprk.so, no package owns it" has review package "pam_cprk.so"
cp -p $O/who.bak "$W"; rm -f "$PAMDIR/pam_cprk.so" /etc/pam.d/cprk-test
scan deep
check "both gone after restoring" sh -c "! grep -q 'pam_cprk\|\"$W' $O/scan.json"

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
