#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The rootkit scan's third set of views (sys::footholds) in a throwaway VM, with inert
# reproductions of the footholds and no malware:
#   - a socket listening in a private network namespace: compared, nothing hidden;
#   - io_uring: rk/iouring.py holding an instance, as python3 (packaged: listed) and as an
#     unpackaged copy of it (a review);
#   - NSS: a copy of a packaged libnss module under another name (a review), then named in
#     nsswitch.conf's passwd line (an alert);
#   - polkit: a rule granting one made-up action to anyone (an alert; it grants nothing real);
#   - D-Bus: a system service starting a program in /dev/shm (an alert); a NetworkManager
#     dispatcher script (a review);
#   - the boot chain: init= in GRUB's defaults (an alert; update-grub isn't run), a grub.d script
#     and an initramfs-tools hook or dracut module no package installed (reviews);
#   - unpackaged programs: a copy of true in /usr/bin (a review), the same backdated with
#     touch -d (an alert), and one set-user-ID (an alert);
# each found, then removed and found gone; the clean system first, for false alarms.
#   sh e2e-rootkit-footholds.sh [path to ctrlpanel] [dir with iouring.py]
CP=${1:-/work/rk/ctrlpanel}
FIX=${2:-/work/rk}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-rkfoot; mkdir -p $O
scan() { $CP scan --json > $O/scan.json 2>$O/scan.err; echo $? > $O/scan.rc; }
has() { python3 -c "import json,sys; d=json.load(open('$O/scan.json')); sys.exit(0 if any(h['level']=='$1' and h['kind']=='$2' and ('$3' in h['place'] or '$3' in h['what']) for h in d['hits']) else 1)"; }
none() { python3 -c "import json,sys; d=json.load(open('$O/scan.json')); sys.exit(1 if any(h['kind']=='$1' and ('$2' in h['place'] or '$2' in h['what']) for h in d['hits']) else 0)"; }
alerts() { python3 -c "import json; d=json.load(open('$O/scan.json')); print('\n'.join(h['kind']+': '+h['place']+': '+h['what'] for h in d['hits'] if h['level']=='alert'))"; }
summary() { python3 -c "import json; d=json.load(open('$O/scan.json')); print(next((r['summary'] for r in d['ran'] if r['check']=='$1'), '(not run)'))"; }
echo "kernel $(uname -r), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"

section "a clean system"
scan
check "the quick scan ran its 26 checks" python3 -c "import json; d=json.load(open('$O/scan.json')); assert len(d['ran']) == 26, [r['check'] for r in d['ran']]"
if [ "$(alerts)" = "" ]; then ok "no alert"; else bad "alerts on a clean system:"; alerts; fi
for c in "Namespace sockets" "io_uring" "Netfilter hooks" "NSS modules" "polkit" "D-Bus services" "Boot chain" "Unpackaged programs"; do
    echo "        $c: $(summary "$c")"
done
python3 -c "import json; d=json.load(open('$O/scan.json')); [print('        review:', h['kind'], h['place'], h['what']) for h in d['hits'] if h['level']=='review' and h['kind'] in ('nss','polkit','dbus','dispatcher','boot','unpackaged','io_uring')]"

section "a socket in a private network namespace"
unshare -n sh -c "ip link set lo up 2>/dev/null; exec python3 -c 'import socket,time; s=socket.socket(); s.bind((\"127.0.0.1\", 47123)); s.listen(); time.sleep(120)'" & NS=$!
sleep 2
scan
check "the namespace was compared: $(summary 'Namespace sockets')" sh -c "summary() { :; }; python3 -c \"import json; d=json.load(open('$O/scan.json')); r=[r for r in d['ran'] if r['check']=='Namespace sockets'][0]; assert not r['summary'].startswith('0 ') and 'compared' in r['summary'], r\""
check "  nothing hidden there" none "hidden socket" "47123"
kill $NS 2>/dev/null; wait $NS 2>/dev/null

section "io_uring: python3, then an unpackaged copy of it"
python3 $FIX/iouring.py 120 > $O/iou.out 2>&1 & IU=$!
sleep 2
if grep -q ready $O/iou.out; then
    scan
    check "listed: python3[$IU]" sh -c "python3 -c \"import json,sys; d=json.load(open('$O/scan.json')); r=[r for r in d['ran'] if r['check']=='io_uring'][0]; sys.exit(0 if 'python3[$IU]' in r['summary'] else 1)\""
    check "  not a review (a package installed python3)" sh -c "! python3 -c \"import json,sys; d=json.load(open('$O/scan.json')); sys.exit(0 if any(h['level']=='review' and h['kind']=='io_uring' and 'PID $IU ' in h['place'] for h in d['hits']) else 1)\""
    kill $IU 2>/dev/null; wait $IU 2>/dev/null
    PY=$(readlink -f "$(command -v python3)")
    mkdir -p /usr/local/lib/cppy && ln -f "$PY" /usr/local/lib/cppy/python3 2>/dev/null || cp "$PY" /usr/local/lib/cppy/python3
    PYTHONHOME=/usr /usr/local/lib/cppy/python3 $FIX/iouring.py 120 > $O/iou2.out 2>&1 & IU=$!
    sleep 2
    scan
    check "review: an unpackaged program holding io_uring" has review io_uring "PID $IU "
    kill $IU 2>/dev/null; wait $IU 2>/dev/null
    rm -rf /usr/local/lib/cppy
else
    # RHEL 9 turns io_uring off (kernel.io_uring_disabled): nothing can hold one there
    off=$(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null)
    if [ -n "$off" ] && [ "$off" != 0 ]; then
        echo "  skip  io_uring is off in this kernel (kernel.io_uring_disabled=$off): nothing can hold one"
    else
        bad "io_uring_setup failed here: $(cat $O/iou.out) (kernel.io_uring_disabled=${off:-missing})"
    fi
fi

section "NSS: an unpackaged module, then named in nsswitch.conf"
LIBD=$(dirname "$(ls /usr/lib/*-linux-gnu/libnss_files.so.2 /usr/lib64/libnss_files.so.2 2>/dev/null | head -1)")
SRC=$(ls $LIBD/libnss_hesiod.so.2 $LIBD/libnss_compat.so.2 2>/dev/null | head -1)
cp "$SRC" $LIBD/libnss_cpevil.so.2
scan
check "review: $LIBD/libnss_cpevil.so.2, no package, not named" has review nss "libnss_cpevil"
cp -p /etc/nsswitch.conf $O/nsswitch.bak
sed -i 's/^passwd:\(.*\)$/passwd:\1 cpevil/' /etc/nsswitch.conf
scan
check "alert: named for passwd" has alert nss "for passwd"
cp -p $O/nsswitch.bak /etc/nsswitch.conf; rm -f $LIBD/libnss_cpevil.so.2
scan
check "gone when removed" none nss "cpevil"

section "polkit: a rule granting one made-up action to anyone"
mkdir -p /etc/polkit-1/rules.d
printf 'polkit.addRule(function(action) {\n  if (action.id == "org.ctrlpanel.test") return polkit.Result.YES;\n});\n' > /etc/polkit-1/rules.d/00-cptest.rules
scan
check "alert: grants without a password to any user" has alert polkit "00-cptest.rules"
rm -f /etc/polkit-1/rules.d/00-cptest.rules
scan
check "gone when removed" none polkit "00-cptest"

section "D-Bus and NetworkManager: a service from /dev/shm, a dispatcher script"
printf '[D-BUS Service]\nName=org.ctrlpanel.Test\nExec=/dev/shm/cptest\nUser=root\n' > /usr/share/dbus-1/system-services/org.ctrlpanel.Test.service
mkdir -p /etc/NetworkManager/dispatcher.d
printf '#!/bin/sh\nexit 0\n' > /etc/NetworkManager/dispatcher.d/99-cptest
scan
check "alert: a D-Bus service starting /dev/shm/cptest" has alert dbus "org.ctrlpanel.Test.service"
check "review: the dispatcher script" has review dispatcher "99-cptest"
rm -f /usr/share/dbus-1/system-services/org.ctrlpanel.Test.service /etc/NetworkManager/dispatcher.d/99-cptest
scan
check "gone when removed" sh -c "! grep -q 'cptest' $O/scan.json"

section "the boot chain: init= in GRUB's defaults, an unpackaged grub.d script and initramfs hook"
cp -p /etc/default/grub $O/grub.bak
echo 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT init=/usr/lib/.cp/init"' >> /etc/default/grub
printf '#!/bin/sh\n' > /etc/grub.d/09_cptest
if [ -d /etc/initramfs-tools ]; then
    HOOK=/etc/initramfs-tools/hooks/cptest; mkdir -p /etc/initramfs-tools/hooks
else
    HOOK=/usr/lib/dracut/modules.d/99cptest/module-setup.sh; mkdir -p /usr/lib/dracut/modules.d/99cptest
fi
printf '#!/bin/sh\n' > $HOOK
scan
check "alert: init=/usr/lib/.cp/init in /etc/default/grub" has alert boot "init=/usr/lib/.cp/init"
check "review: /etc/grub.d/09_cptest" has review boot "/etc/grub.d/09_cptest"
check "review: $HOOK" has review boot "$HOOK"
cp -p $O/grub.bak /etc/default/grub; rm -rf /etc/grub.d/09_cptest /etc/initramfs-tools/hooks/cptest /usr/lib/dracut/modules.d/99cptest
scan
check "gone when removed" sh -c "! grep -q 'cptest\|/usr/lib/.cp' $O/scan.json"

section "unpackaged programs: dropped, backdated, set-user-ID"
cp /bin/true /usr/bin/cpdrop
cp /bin/true /usr/bin/cpold && touch -d 2020-01-01 /usr/bin/cpold
cp /bin/true /usr/bin/cpsuid && chmod 4755 /usr/bin/cpsuid
scan
check "review: /usr/bin/cpdrop" has review unpackaged "/usr/bin/cpdrop"
if stat -c %W /usr/bin/cpold | grep -qv '^0$'; then
    check "alert: /usr/bin/cpold modified before it was created" has alert unpackaged "/usr/bin/cpold"
else
    ok "this file system keeps no birth time: no backdating to see"
fi
check "alert: /usr/bin/cpsuid set-user-ID" has alert unpackaged "set-user-ID"
rm -f /usr/bin/cpdrop /usr/bin/cpold /usr/bin/cpsuid
scan
check "gone when removed" none unpackaged "/usr/bin/cp"

section "the Security checks"
$CP audit --json > $O/audit.json 2>/dev/null
check "the 24 rk-* checks ran, none failing" python3 -c "
import json
rk = [r for r in json.load(open('$O/audit.json'))['checks'] if r['id'].startswith('rk-')]
assert len(rk) == 24, [r['id'] for r in rk]
bad = [(r['id'], r.get('detail', '')) for r in rk if r['status'] == 'fail']
assert not bad, bad"

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
