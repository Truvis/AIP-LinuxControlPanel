#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# End-to-end tests on Ubuntu 24.04 (systemd 255) in nspawn, and on Debian 12, Ubuntu 22.04,
# Fedora 41, AlmaLinux 9.9 and Arch booted in Docker, for the less common places things start
# from: hand-wired and instance units, SysV scripts (update-rc.d on Debian, chkconfig and
# /etc/rc.d/init.d on Fedora and RHEL, listed as not run where systemd has no SysV support),
# transient units, generators, login scripts, sshrc, motd scripts (Debian's pam_motd only),
# udev rules, /etc/ld.so.preload, network hooks (and whether anything installed runs them),
# cloud-init scripts, and byte-exact edits of CRLF files without a final newline. Needs the
# OpenSSH server running and its client (openssh-clients on Fedora and RHEL, where chkconfig is
# installed too).
# Each test changes something through the CLI, checks the effect by running the thing that
# reads the setting (daemon-reload, a login shell, an SSH login, ldd, run-parts), rolls back,
# and checks the original state.
# Helpers: t DESC CMD... passes when the command succeeds, tn when it fails; rb rolls back the
# newest change; apply NAME ARGS... runs a change (output in $O/NAME.txt) and refuse expects
# one to be refused; unit NAME FIELD reads a field of a unit from `startup --json --all`; en
# asks systemd whether a unit is enabled.
CP=/work/ctrlpanel
PASS=0; FAIL=0
ok()   { echo "  ok    $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
t()    { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
tn()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
section() { echo; echo "== $*"; }
O=/tmp/e2e-hooks; mkdir -p $O   # per machine: several runs can share /work
rb() { $CP rollback latest --yes > $O/last-rollback.txt 2>&1 || { bad "rollback failed"; cat $O/last-rollback.txt; }; }
apply() { local f=$1; shift; $CP "$@" --yes > $O/$f.txt 2>&1 && ok "applied: $*" || { bad "failed: $*"; cat $O/$f.txt; }; }
refuse() { local f=$1; shift; $CP "$@" --yes > $O/$f.txt 2>&1 && bad "should be refused: $*" || ok "refused: $(head -1 $O/$f.txt)"; }
unit() { $CP startup --json --all | python3 -c "import json,sys; d=json.load(sys.stdin); m=[u for u in d['units'] if u['name']=='$1']; print(m[0]['$2'] if m else 'MISSING')"; }
en() { systemctl is-enabled "$1" 2>/dev/null; }
systemctl --version | head -1; $CP --version
. /etc/os-release; echo "$PRETTY_NAME"
case " $ID ${ID_LIKE:-} " in *" debian "* | *" ubuntu "*) FAM=debian ;; *" arch "*) FAM=arch ;; *) FAM=rhel ;; esac
# byte for byte (minimal RHEL and Arch images have no cmp); `same - FILE` reads stdin
same() { [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }
SYSVGEN=0; for g in /usr/lib/systemd/system-generators/systemd-sysv-generator /lib/systemd/system-generators/systemd-sysv-generator; do [ -e $g ] && SYSVGEN=1; done

section "a unit wired into a target by hand (a .wants link systemctl didn't make)"
mkdir -p /usr/local/lib/systemd/system
printf '[Unit]\nDescription=hand-wired test unit\n[Service]\nType=oneshot\nExecStart=/bin/true\n' > /usr/local/lib/systemd/system/cphand.service
mkdir -p /etc/systemd/system/multi-user.target.wants
# a link into a target made by hand: the unit has no [Install] section that would explain it
ln -sf /usr/local/lib/systemd/system/cphand.service /etc/systemd/system/multi-user.target.wants/cphand.service
systemctl daemon-reload
t "listed as starting at boot, by hand" test "$(unit cphand.service by_hand)" = True
apply hand-off startup disable cphand.service
t "the link is gone" test ! -e /etc/systemd/system/multi-user.target.wants/cphand.service
t "systemd no longer pulls it in" sh -c "! systemctl show -p Wants --value multi-user.target | grep -qw cphand.service"
rb; t "rollback: the same link is back" test "$(readlink /etc/systemd/system/multi-user.target.wants/cphand.service)" = /usr/local/lib/systemd/system/cphand.service
t "  and systemd pulls it in again" sh -c "systemctl show -p Wants --value multi-user.target | grep -qw cphand.service"
rm -f /etc/systemd/system/multi-user.target.wants/cphand.service /usr/local/lib/systemd/system/cphand.service; systemctl daemon-reload

section "template instances (not in list-unit-files)"
printf '[Unit]\nDescription=instance test %%i\n[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' > /usr/local/lib/systemd/system/cpinst@.service
systemctl daemon-reload; systemctl enable cpinst@a.service >/dev/null 2>&1
t "the enabled instance is listed" test "$(unit cpinst@a.service state)" = enabled
apply inst-off startup disable cpinst@a.service
t "is-enabled cpinst@a: disabled" test "$(en cpinst@a.service)" = disabled
rb; t "rollback: enabled" test "$(en cpinst@a.service)" = enabled
systemctl disable cpinst@a.service >/dev/null 2>&1; rm -f /usr/local/lib/systemd/system/cpinst@.service; systemctl daemon-reload

SYSVHDR='#!/bin/sh
# chkconfig: 2345 90 10
# description: ctrlpanel SysV test
### BEGIN INIT INFO
# Provides:          cpsysv
# Required-Start:    $remote_fs
# Required-Stop:     $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: ctrlpanel SysV test
### END INIT INFO
exit 0'
if [ $SYSVGEN = 1 ] && { [ $FAM = debian ] || command -v chkconfig >/dev/null; }; then
section "SysV init script (systemd-sysv-generator; update-rc.d on Debian, chkconfig on Fedora and RHEL)"
# A do-nothing init script with LSB and chkconfig headers, so either tool can make its rc links.
if [ $FAM = debian ]; then INITD=/etc/init.d; RC3=/etc/rc3.d; else INITD=/etc/rc.d/init.d; RC3=/etc/rc.d/rc3.d; fi
printf '%s\n' "$SYSVHDR" > $INITD/cpsysv; chmod 755 $INITD/cpsysv
if [ $FAM = debian ]; then update-rc.d cpsysv defaults >/dev/null 2>&1; else chkconfig --add cpsysv; fi
systemctl daemon-reload
t "listed as starting at boot through SysV links" test "$(unit cpsysv.service sysv) $(unit cpsysv.service state)" = "True enabled"
apply sysv-off startup disable cpsysv.service
t "the preview names it a System V script" grep -q "System V init script" $O/sysv-off.txt
t "the S link in $RC3 became a K link" sh -c "ls $RC3 | grep -q '^K..cpsysv' && ! ls $RC3 | grep -q '^S..cpsysv'"
t "listed as off" test "$(unit cpsysv.service state)" = disabled
rb; t "rollback: S link back" sh -c "ls $RC3 | grep -q '^S..cpsysv'"
t "  and listed as on" test "$(unit cpsysv.service state)" = enabled
if [ $FAM = debian ]; then update-rc.d -f cpsysv remove >/dev/null 2>&1; else chkconfig --del cpsysv; fi
rm -f $INITD/cpsysv; systemctl daemon-reload
elif [ $SYSVGEN = 0 ]; then
section "SysV init script on a systemd without SysV support: listed as not run, can't be switched"
mkdir -p /etc/init.d /etc/rc3.d
printf '%s\n' "$SYSVHDR" > /etc/init.d/cpsysv; chmod 755 /etc/init.d/cpsysv; ln -sf ../init.d/cpsysv /etc/rc3.d/S90cpsysv
st=$($CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([i['state'] for i in d['autostart'] if i['id']=='sysv:cpsysv'][0])")
echo "$st" | grep -q "doesn't run SysV" && ok "listed as: $st" || bad "state: $st"
refuse sysv-on startup on sysv:cpsysv
rm -f /etc/init.d/cpsysv /etc/rc3.d/S90cpsysv; rmdir /etc/rc3.d /etc/init.d 2>/dev/null
else
echo; echo "== SysV init script: skipped (no chkconfig here to make rc links)"
fi

section "transient unit (systemd-run): stop is the only change, and it's one-way"
systemd-run --unit=cptransient --quiet sleep 1000
t "running" test "$(systemctl is-active cptransient.service)" = active
apply tr-stop startup disable cptransient.service --now
t "stopped" sh -c "! systemctl is-active --quiet cptransient.service"
t "the preview said it can't be undone" grep -qi "can't be rolled back" $O/tr-stop.txt

section "systemd generators: off, checked by daemon-reload not running them"
mkdir -p /etc/systemd/system-generators /usr/local/lib/systemd/system-generators
# Two generators that leave a timestamp in /run: whether the file appears after
# daemon-reload tells whether systemd ran them.
printf '#!/bin/sh\ndate +%%s%%N > /run/cpgen-etc\n' > /etc/systemd/system-generators/cpgen; chmod 755 /etc/systemd/system-generators/cpgen
printf '#!/bin/sh\ndate +%%s%%N > /run/cpgen-local\n' > /usr/local/lib/systemd/system-generators/cplocal; chmod 755 /usr/local/lib/systemd/system-generators/cplocal
rm -f /run/cpgen-etc /run/cpgen-local; systemctl daemon-reload
t "both run at daemon-reload" test -e /run/cpgen-etc -a -e /run/cpgen-local
apply gen-etc startup off generator:/etc/systemd/system-generators/cpgen
t "/etc generator: not executable" test ! -x /etc/systemd/system-generators/cpgen
rm -f /run/cpgen-etc; systemctl daemon-reload
t "  and not run" test ! -e /run/cpgen-etc
rb; rm -f /run/cpgen-etc; systemctl daemon-reload
t "rollback: runs again" test -e /run/cpgen-etc
apply gen-local startup off generator:/usr/local/lib/systemd/system-generators/cplocal
t "/usr/local generator: masked by a /dev/null link in /etc" test "$(readlink /etc/systemd/system-generators/cplocal)" = /dev/null
rm -f /run/cpgen-local; systemctl daemon-reload
t "  and not run" test ! -e /run/cpgen-local
rb; t "rollback: mask gone" test ! -e /etc/systemd/system-generators/cplocal
rm -f /run/cpgen-local; systemctl daemon-reload
t "  and it runs again" test -e /run/cpgen-local
rm -f /etc/systemd/system-generators/cpgen /usr/local/lib/systemd/system-generators/cplocal /run/cpgen-*; systemctl daemon-reload

section "login scripts in /etc/profile.d, checked with a login shell"
echo 'export CPPROF=yes' > /etc/profile.d/cpprof.sh
t "a login shell gets CPPROF" test "$(bash -lc 'echo $CPPROF')" = yes
apply prof-off startup off profile:/etc/profile.d/cpprof.sh
t "renamed out of the *.sh pattern" test -e /etc/profile.d/cpprof.sh.ctrlpanel-off -a ! -e /etc/profile.d/cpprof.sh
t "a login shell no longer gets it" test -z "$(bash -lc 'echo $CPPROF')"
rb; t "rollback: a login shell gets it again" test "$(bash -lc 'echo $CPPROF')" = yes
rm -f /etc/profile.d/cpprof.sh

section "/etc/ssh/sshrc, checked with a real SSH login"
mkdir -p /root/.ssh; chmod 700 /root/.ssh
# A key root can log in with over SSH to 127.0.0.1, so a real login runs sshrc.
[ -e /root/.ssh/cptest ] || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/cptest
grep -q "$(cut -d' ' -f2 /root/.ssh/cptest.pub)" /root/.ssh/authorized_keys 2>/dev/null || cat /root/.ssh/cptest.pub >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
echo 'touch /tmp/sshrc-ran' > /etc/ssh/sshrc
S="ssh -i /root/.ssh/cptest -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR root@127.0.0.1 true"
rm -f /tmp/sshrc-ran; $S
t "an SSH login runs it" test -e /tmp/sshrc-ran
apply sshrc-off startup off sshrc:/etc/ssh/sshrc
rm -f /tmp/sshrc-ran; $S
t "an SSH login no longer runs it" test ! -e /tmp/sshrc-ran
rb; rm -f /tmp/sshrc-ran; $S
t "rollback: runs again" test -e /tmp/sshrc-ran
rm -f /etc/ssh/sshrc /tmp/sshrc-ran

if [ $FAM = debian ]; then
section "login message scripts in /etc/update-motd.d (pam_motd), checked with a real SSH login"
printf '#!/bin/sh\necho cptest-motd-line\n' > /etc/update-motd.d/60-cptest; chmod 755 /etc/update-motd.d/60-cptest
# a name with a dot: run-parts --lsbsysinit skips it, and ctrlpanel must say so
printf '#!/bin/sh\necho never\n' > /etc/update-motd.d/61-cp.sh; chmod 755 /etc/update-motd.d/61-cp.sh
$S; t "an SSH login runs it (pam_motd writes /run/motd.dynamic)" grep -q cptest-motd-line /run/motd.dynamic
t "61-cp.sh is listed as never run (run-parts --lsbsysinit skips the name)" sh -c "$CP startup --json | python3 -c \"import json,sys; d=json.load(sys.stdin); i=[i for i in d['autostart'] if i['id']=='motd:/etc/update-motd.d/61-cp.sh'][0]; sys.exit(0 if not i['enabled'] and 'never runs' in i['note'] else 1)\""
t "  and run-parts agrees" sh -c "! run-parts --test --lsbsysinit /etc/update-motd.d | grep -q 61-cp.sh"
refuse motd-dot startup on motd:/etc/update-motd.d/61-cp.sh
apply motd-off startup off motd:/etc/update-motd.d/60-cptest
$S; t "the next login no longer runs it" sh -c "! grep -q cptest-motd-line /run/motd.dynamic"
rb; $S; t "rollback: it runs again" grep -q cptest-motd-line /run/motd.dynamic
rm -f /etc/update-motd.d/60-cptest /etc/update-motd.d/61-cp.sh
else
section "/etc/update-motd.d outside Debian: only Debian's pam_motd runs it, so nothing is listed"
mkdir -p /etc/update-motd.d; MOTDNEW=0; [ -e /etc/update-motd.d/60-cptest ] || MOTDNEW=1
printf '#!/bin/sh\necho cptest-motd-line\n' > /etc/update-motd.d/60-cptest; chmod 755 /etc/update-motd.d/60-cptest
tn "not listed as a login script" sh -c "$CP startup --json | grep -q 'motd:/etc/update-motd.d/60-cptest'"
$S; tn "an SSH login doesn't run it" sh -c "grep -qs cptest-motd-line /run/motd.dynamic /run/motd.d/* /etc/motd"
rm -f /etc/update-motd.d/60-cptest; rmdir /etc/update-motd.d 2>/dev/null
fi

section "udev rules that run programs"
mkdir -p /etc/udev/rules.d
printf 'ACTION=="add", SUBSYSTEM=="net", RUN+="/usr/local/bin/cpnet"\n' > /etc/udev/rules.d/99-cptest.rules
UD=udev:/etc/udev/rules.d/99-cptest.rules
t "listed" sh -c "$CP startup --json | grep -q '\"$UD\"'"
apply udev-off startup off $UD
t "renamed out of *.rules (udev reads nothing else)" test -e /etc/udev/rules.d/99-cptest.rules.ctrlpanel-off -a ! -e /etc/udev/rules.d/99-cptest.rules
rb; t "rollback: back as .rules" test -e /etc/udev/rules.d/99-cptest.rules
rm -f /etc/udev/rules.d/99-cptest.rules

section "/etc/ld.so.preload, checked with ldd"
# a library every program can load harmlessly; ldd shows what ld.so would preload (bash: the
# AlmaLinux image's /bin/true is a coreutils-single shebang script, which ldd can't read)
L=$(ldconfig -p | awk '/libm\.so\.6 .*x86-64/ {print $NF; exit}'); echo "  (preloading $L)"
echo "$L" > /etc/ld.so.preload
t "ldd shows the preloaded library" sh -c "ldd $(command -v bash) | grep -q libm.so.6"
apply pre-off startup off preload
t "ldd no longer shows it" sh -c "! ldd $(command -v bash) | grep -q libm.so.6"
rb; t "rollback: preloaded again" sh -c "ldd $(command -v bash) | grep -q libm.so.6"
rm -f /etc/ld.so.preload

section "network hooks and cloud-init scripts (switched by the execute bit)"
# Only the test's own files and the folders it had to create are removed afterwards: these
# folders hold real configuration (Debian's /etc/network/interfaces, NetworkManager's settings).
NEWDIRS=""
for d in /etc/network /etc/network/if-up.d /etc/NetworkManager /etc/NetworkManager/dispatcher.d /var/lib/cloud /var/lib/cloud/scripts /var/lib/cloud/scripts/per-boot; do
  [ -d $d ] || { mkdir $d; NEWDIRS="$d $NEWDIRS"; }
done
NETFILES="/etc/network/if-up.d/cphook /etc/network/if-up.d/cp.dotted /etc/NetworkManager/dispatcher.d/50-cp /var/lib/cloud/scripts/per-boot/cpboot"
for f in $NETFILES; do printf '#!/bin/sh\nexit 0\n' > $f; chmod 755 $f; done
# who runs ifupdown's folders here: ifup, or Debian's NetworkManager bridge script
IFUPDOWN=0; { command -v ifup >/dev/null || [ -x /etc/NetworkManager/dispatcher.d/01-ifupdown ]; } && IFUPDOWN=1
nstate() { $CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([i['state'] for i in d['autostart'] if i['id']=='nethook:$1'][0])"; }
if [ $IFUPDOWN = 1 ]; then
  t "ifupdown hooks run here: cphook listed as on" test "$(nstate /etc/network/if-up.d/cphook)" = on
else
  st=$(nstate /etc/network/if-up.d/cphook); [ "$st" = "on, but nothing here runs it" ] && ok "no ifupdown here: listed as: $st" || bad "state: $st"
fi
if command -v NetworkManager >/dev/null; then
  t "NetworkManager installed: its dispatcher script listed as on" test "$(nstate /etc/NetworkManager/dispatcher.d/50-cp)" = on
else
  t "no NetworkManager: its dispatcher script listed as run by nothing" test "$(nstate /etc/NetworkManager/dispatcher.d/50-cp)" = "on, but nothing here runs it"
fi
t "run-parts would run cphook" sh -c "run-parts --test /etc/network/if-up.d | grep -q cphook"
if [ $FAM = debian ]; then
  t "a dotted name is flagged as never run" sh -c "$CP startup --json | grep -q 'so this never runs'"
fi
apply net-off startup off nethook:/etc/network/if-up.d/cphook
t "run-parts no longer runs it" sh -c "! run-parts --test /etc/network/if-up.d | grep -q cphook"
rb; t "rollback: run-parts runs it" sh -c "run-parts --test /etc/network/if-up.d | grep -q cphook"
apply nm-off startup off nethook:/etc/NetworkManager/dispatcher.d/50-cp
t "dispatcher script: mode 0644" test "$(stat -c %a /etc/NetworkManager/dispatcher.d/50-cp)" = 644
rb; t "rollback: mode 0755" test "$(stat -c %a /etc/NetworkManager/dispatcher.d/50-cp)" = 755
apply cloud-off startup off cloud:/var/lib/cloud/scripts/per-boot/cpboot
t "cloud-init per-boot script: not executable" test ! -x /var/lib/cloud/scripts/per-boot/cpboot
rb; t "rollback: executable" test -x /var/lib/cloud/scripts/per-boot/cpboot
rm -f $NETFILES; for d in $NEWDIRS; do rmdir $d; done

section "byte-exact edits: a CRLF cron.d file without a final newline"
# CRLF line endings and no newline at the end: switching a line must change that line's text
# and nothing else.
printf 'SHELL=/bin/sh\r\n* * * * * root /bin/true cpcrlf-a\r\n# a comment\r\n*/5 * * * * root /bin/true cpcrlf-b' > /etc/cron.d/cpcrlf
cp /etc/cron.d/cpcrlf $O/crlf.orig
cron_id() { $CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([i['id'] for i in d['scheduled'] if '$1' in i['name']][0])"; }
A=$(cron_id cpcrlf-a); B=$(cron_id cpcrlf-b)
apply crlf-a startup off "$A"
printf 'SHELL=/bin/sh\r\n#ctrlpanel-off# * * * * * root /bin/true cpcrlf-a\r\n# a comment\r\n*/5 * * * * root /bin/true cpcrlf-b' > $O/crlf.want
t "only that line changed, CRLF kept" same $O/crlf.want /etc/cron.d/cpcrlf
rb; t "rollback: byte-identical" same /etc/cron.d/cpcrlf $O/crlf.orig
apply crlf-b startup off "$B"
t "the last line, without a newline, stays without one" sh -c "tail -c 12 /etc/cron.d/cpcrlf | grep -q 'cpcrlf-b$' && test \"\$(tail -c 1 /etc/cron.d/cpcrlf | od -An -c | tr -d ' ')\" = b"
rb; t "rollback: byte-identical" same /etc/cron.d/cpcrlf $O/crlf.orig
rm -f /etc/cron.d/cpcrlf

echo; echo "passed $PASS, failed $FAIL"
[ $FAIL -eq 0 ]
