#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# End-to-end tests on AlmaLinux 9 (RHEL family, systemd 252) in nspawn: the Startup section's
# RHEL paths and a set of hardening fixes, each checked with the system's own tools (a login
# through PAM, a login shell, systemd-analyze, /proc/sys, findmnt), rolled back, and checked again.
# Helpers: t DESC CMD... passes when the command succeeds, tn when it fails; rb rolls back the
# newest change; apply NAME ARGS... runs a change and keeps its output in $O/NAME.txt; status
# ID reads one check's status from the audit; en and ac ask systemd whether a unit is enabled
# or active; sc reads a sysctl from /proc/sys.
CP=/work/ctrlpanel
PASS=0; FAIL=0
ok()   { echo "  ok    $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
t()    { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
tn()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
section() { echo; echo "== $*"; }
O=/work/out/alma; mkdir -p $O
rb() { $CP rollback latest --yes > $O/last-rollback.txt 2>&1 || { bad "rollback failed"; cat $O/last-rollback.txt; }; }
apply() { local f=$1; shift; $CP "$@" --yes > $O/$f.txt 2>&1 && ok "applied: $*" || { bad "failed: $*"; cat $O/$f.txt; }; }
status() { $CP audit --json | python3 -c "import json,sys; d=json.load(sys.stdin); L=d if isinstance(d,list) else d['checks']; print([c['status'] for c in L if c['id']=='$1'][0])"; }
en() { systemctl is-enabled "$1" 2>/dev/null; }
# the minimal image has no diffutils (cmp) or procps (sysctl)
same() { [ -e "$1" ] && [ -e "$2" ] && [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }
sc() { cat "/proc/sys/$(echo "$1" | tr . /)"; }
ac() { systemctl is-active "$1" 2>/dev/null; }
. /etc/os-release; echo "$PRETTY_NAME"; systemctl --version | head -1; $CP --version
# a second, ordinary account, to see PAM settings apply to more than root
id alice >/dev/null 2>&1 || useradd -m alice 2>/dev/null || true

section "units: enable, mask, each rolled back"
printf '[Unit]\nDescription=ctrlpanel test unit\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/cpdemo.service
systemctl daemon-reload
apply u-en startup enable cpdemo.service --now
t "enabled and active" test "$(en cpdemo.service) $(ac cpdemo.service)" = "enabled active"
rb; t "rollback: disabled and inactive" test "$(en cpdemo.service) $(ac cpdemo.service)" = "disabled inactive"
# a vendor unit (in /usr/lib) to mask: masking puts a /dev/null link in /etc
cp /etc/systemd/system/cpdemo.service /usr/lib/systemd/system/cpvendor.service; systemctl daemon-reload
apply u-mask startup mask cpvendor.service
t "masked" test "$(en cpvendor.service)" = masked
rb; t "rollback: unmasked" test "$(en cpvendor.service)" = disabled
rm -f /etc/systemd/system/cpdemo.service /usr/lib/systemd/system/cpvendor.service; systemctl daemon-reload

section "rc.local on RHEL: /etc/rc.local links to /etc/rc.d/rc.local; the generator wants it executable"
cp -a /etc/rc.d/rc.local $O/rc.local.orig
apply rc-on startup on rc-local
t "the real file (/etc/rc.d/rc.local) is executable" test -x /etc/rc.d/rc.local
t "/etc/rc.local is still a link" test -L /etc/rc.local
systemctl daemon-reload
t "systemd-rc-local-generator pulls rc-local.service in" test -L /run/systemd/generator/multi-user.target.wants/rc-local.service
rb; t "rollback: mode restored" test "$(stat -c %a /etc/rc.d/rc.local)" = "$(stat -c %a $O/rc.local.orig)"
systemctl daemon-reload
t "  and the generator no longer pulls it in" test ! -e /run/systemd/generator/multi-user.target.wants/rc-local.service

section "default target"
apply tgt startup target graphical.target
t "get-default: graphical.target" test "$(systemctl get-default)" = graphical.target
rb; t "rollback: multi-user.target" test "$(systemctl get-default)" = multi-user.target

section "login scripts: RHEL also sources /etc/profile.d/sh.local"
cp -a /etc/profile.d/sh.local $O/sh.local.orig 2>/dev/null || touch $O/sh.local.orig
echo 'export CPLOCAL=yes' >> /etc/profile.d/sh.local
t "a login shell gets CPLOCAL" test "$(bash -lc 'echo $CPLOCAL')" = yes
t "listed" sh -c "$CP startup --json | grep -q '\"profile:/etc/profile.d/sh.local\"'"
apply shl-off startup off profile:/etc/profile.d/sh.local
t "a login shell no longer gets it" test -z "$(bash -lc 'echo $CPLOCAL')"
rb; t "rollback: it does again" test "$(bash -lc 'echo $CPLOCAL')" = yes
cp -a $O/sh.local.orig /etc/profile.d/sh.local

section "boot modules in /etc/modules-load.d"
mkdir -p /etc/modules-load.d; printf 'dummy\n' > /etc/modules-load.d/cptest.conf; cp /etc/modules-load.d/cptest.conf $O/mod.orig
# the item id of the module line, as the startup list names it
MOD=$($CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([i['id'] for i in d['autostart'] if i['kind']=='module' and i['name']=='dummy'][0])")
apply mod-off startup off "$MOD"
t "the module line is commented, systemd-modules-load skips it" sh -c "! grep -qx dummy /etc/modules-load.d/cptest.conf"
rb; t "rollback: byte-identical" same /etc/modules-load.d/cptest.conf $O/mod.orig
rm -f /etc/modules-load.d/cptest.conf

section "hardening: password ageing in /etc/login.defs"
cp /etc/login.defs $O/login.defs.orig
t "acct-pass-max-days fails first" test "$(status acct-pass-max-days)" = fail
apply pmax fix acct-pass-max-days
t "PASS_MAX_DAYS 365" grep -qE '^PASS_MAX_DAYS[[:space:]]+365$' /etc/login.defs
t "audit: pass" test "$(status acct-pass-max-days)" = pass
rb; t "rollback: login.defs byte-identical" same /etc/login.defs $O/login.defs.orig

if command -v su >/dev/null 2>&1; then
section "hardening: umask 027, checked through PAM (pam_umask in postlogin)"
# linux-pam 1.5.1's pam_umask sets UMASK from login.defs; this build doesn't apply USERGROUPS_ENAB
t "before: root and alice get 0022" test "$(su - root -c umask) $(su - alice -c umask)" = "0022 0022"
apply umask fix acct-umask
t "UMASK 027 in login.defs" grep -qE '^UMASK[[:space:]]+027$' /etc/login.defs
t "root and alice now get 0027" test "$(su - root -c umask) $(su - alice -c umask)" = "0027 0027"
rb; t "rollback: 0022 again" test "$(su - root -c umask)" = 0022

else
  echo; echo "== hardening: umask through PAM (skipped: this image has no su)"
fi

section "hardening: TMOUT for interactive shells"
apply tmout fix acct-tmout
t "a login shell has TMOUT=900" test "$(bash -lc 'echo $TMOUT')" = 900
# the fix makes TMOUT readonly, so assigning it is an error
t "  and can't change it" sh -c "! bash -lc 'TMOUT=0' 2>/dev/null"
rb; t "rollback: no TMOUT" test -z "$(bash -lc 'echo $TMOUT')"

section "hardening: /dev/shm options"
if [ "$(status mnt-dev-shm)" = fail ]; then
  findmnt -no OPTIONS /dev/shm > $O/shm.orig; FSTAB=no; [ -e /etc/fstab ] && { FSTAB=yes; cp /etc/fstab $O/fstab.orig; }
  apply shm fix mnt-dev-shm
  t "mounted noexec,nosuid,nodev now" sh -c "findmnt -no OPTIONS /dev/shm | grep -q noexec && findmnt -no OPTIONS /dev/shm | grep -q nosuid && findmnt -no OPTIONS /dev/shm | grep -q nodev"
  t "fstab carries the options for the next boot" grep -qE '^[^#]*[[:space:]]/dev/shm[[:space:]].*noexec' /etc/fstab
  rb; t "rollback: options as before" test "$(findmnt -no OPTIONS /dev/shm)" = "$(cat $O/shm.orig)"
  if [ $FSTAB = yes ]; then t "  and fstab byte-identical" same /etc/fstab $O/fstab.orig; else t "  and the fstab it created is gone" test ! -e /etc/fstab; fi
else
  echo "  (skipped: /dev/shm is $(status mnt-dev-shm) here)"
fi

section "hardening: persistent journal"
apply jrnl fix log-journald-persistent
t "systemd-analyze cat-config shows Storage=persistent" sh -c "systemd-analyze cat-config systemd/journald.conf | grep -qx 'Storage=persistent'"
t "audit: pass" test "$(status log-journald-persistent)" = pass
rb; t "rollback: no ctrlpanel Storage= line left" sh -c "! systemd-analyze cat-config systemd/journald.conf | grep -qx 'Storage=persistent'"

section "hardening: core dumps off"
apply core fix kernel-coredumps
if command -v su >/dev/null 2>&1; then
  t "a PAM login gets a hard core limit of 0" test "$(su - root -c 'ulimit -Hc')" = 0
  rb; t "rollback: unlimited again" test "$(su - root -c 'ulimit -Hc')" = unlimited
else
  t "limits file written" grep -q "hard[[:space:]]*core[[:space:]]*0" /etc/security/limits.d/*ctrlpanel* 2>/dev/null
  rb; t "rollback: limits file removed" sh -c "! ls /etc/security/limits.d/*ctrlpanel* >/dev/null 2>&1"
fi

section "hardening: network sysctls (per network namespace, so they apply in this container)"
# the values before, to compare after each rollback
RP0=$(sc net.ipv4.conf.all.rp_filter); LM0=$(sc net.ipv4.conf.all.log_martians)
apply rp fix net-rp-filter
t "rp_filter is 1 now" test "$(sc net.ipv4.conf.all.rp_filter)" = 1
rb; t "rollback: rp_filter back to $RP0" test "$(sc net.ipv4.conf.all.rp_filter)" = "$RP0"
apply lm fix net-log-martians
t "log_martians is 1 now" test "$(sc net.ipv4.conf.all.log_martians)" = 1
rb; t "rollback: log_martians back to $LM0" test "$(sc net.ipv4.conf.all.log_martians)" = "$LM0"

echo; echo "passed $PASS, failed $FAIL"
[ $FAIL -eq 0 ]
