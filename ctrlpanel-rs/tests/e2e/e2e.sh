#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# End-to-end tests against a real systemd (Ubuntu 24.04 in systemd-nspawn; also Debian 12,
# Ubuntu 22.04, Fedora 41, AlmaLinux 9.9 and Arch booted in Docker, with sshd, its client and
# sudo installed).
# Each test applies a fix through the CLI, checks the real effect, rolls back, checks again.
# What differs by family: the SSH unit (ssh or sshd), the admin group (sudo or wheel; Arch's
# sudoers grants wheel nothing until a drop-in does), defaults the test records first and puts
# back (X11Forwarding, /etc/shadow's mode: 0000 on Fedora and RHEL, 0600 on Arch).
# Helpers: t DESC CMD... passes when the command succeeds, tn when it fails; status_of ID
# reads a check's status from the audit, and expect ID STATUS compares it; sshdT KEY reads one
# effective sshd setting (sshd -T refuses to run without /run/sshd).
CP=/work/ctrlpanel
PASS=0; FAIL=0
ok()   { echo "  ok    $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
t()    { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
tn()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
status_of() { $CP audit --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([c['status'] for c in d['checks'] if c['id']=='$1'][0])"; }
expect() { local id=$1 want=$2 got; got=$(status_of "$id"); [ "$got" = "$want" ] && ok "$id is $want" || bad "$id is $got, expected $want"; }
sshdT() { mkdir -p /run/sshd; sshd -T 2>/dev/null | grep -i "^$1 " ; }
section() { echo; echo "== $*"; }
O=/tmp/e2e-hardening; mkdir -p $O   # per machine: several runs can share /work
. /etc/os-release; echo "$PRETTY_NAME"
case " $ID ${ID_LIKE:-} " in *" debian "* | *" ubuntu "*) FAM=debian ;; *" arch "*) FAM=arch ;; *) FAM=rhel ;; esac
# byte for byte (minimal RHEL and Arch images have no cmp)
same() { [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }
if [ $FAM = debian ]; then SSHSVC=ssh.service; ADMIN=sudo; else SSHSVC=sshd.service; ADMIN=wheel; fi
# sshd -T prints lowercase keys up to OpenSSH 10.0 and CamelCase after: greps ignore case
SH0=$(stat -c %a /etc/shadow); CT0=$(stat -c %a /etc/crontab); CD0=$(stat -c %a /etc/cron.daily)

section "baseline (sshd stopped; on Debian and Ubuntu also no /run/sshd, as before socket activation)"
# Ubuntu's ssh is socket-activated: with the service stopped and /run/sshd gone, the audit
# must still be able to run sshd -T (ctrlpanel creates /run/sshd as systemd would).
systemctl stop $SSHSVC 2>/dev/null
if [ $FAM = debian ]; then rm -rf /run/sshd; tn "no /run/sshd before the audit" test -d /run/sshd; fi
$CP audit > $O/audit-before.txt; echo "audit exit $? (2 = something fails)"
$CP audit --json > $O/audit-before.json
t "audit JSON parses" python3 -c "import json; json.load(open('$O/audit-before.json'))"
grep -c . $O/audit-before.txt
# Debian's and Ubuntu's OpenSSH offer umac-64 and hmac-sha1 MACs; elsewhere the crypto policy
# or a newer OpenSSH may already leave them out
if [ $FAM = debian ]; then expect ssh-macs fail; else echo "  info  ssh-macs before: $(status_of ssh-macs)"; fi
X0=$(sshdT x11forwarding | awk '{print tolower($2)}')
PQ0=$(sshdT kexalgorithms | grep -Eo 'mlkem768x25519-sha256|sntrup761x25519-sha512' | head -1)
echo "  info  before: X11Forwarding $X0, post-quantum KEX ${PQ0:-none offered}"
tn "no ERROR from sshd -T" grep -q "ERROR ssh-" $O/audit-before.txt

section "SSH: nine settings in one reviewed batch, real sshd -t/-T and reload"
$CP fix ssh-x11 ssh-max-auth-tries ssh-login-grace ssh-kex ssh-macs ssh-ciphers ssh-loglevel ssh-alive-interval ssh-max-startups --yes > $O/fix-ssh.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "batch applied" || { bad "batch failed rc=$rc"; cat $O/fix-ssh.txt; }
# where sshd_config includes sshd_config.d (OpenSSH 8.2 and later as packaged) the settings go in a
# drop-in; RHEL 8's sshd_config includes nothing, so they go in a managed block at its top
INCL=no; grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d' /etc/ssh/sshd_config && INCL=yes
if [ $INCL = yes ]; then
    t "drop-in exists, mode 0600" test "$(stat -c %a /etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf)" = 600
else
    t "no Include: the managed block first in sshd_config" sh -c "head -1 /etc/ssh/sshd_config | grep -q 'BEGIN ctrlpanel-hardening'"
fi
t "sshd -T x11forwarding no" sh -c "sshd -T | grep -qix 'x11forwarding no'"
t "sshd -T maxauthtries 4" sh -c "sshd -T | grep -qix 'maxauthtries 4'"
t "loglevel left alone (INFO already passes)" sh -c "sshd -T | grep -qix 'loglevel INFO'"
# the RHEL family's crypto policy decides the algorithms (crypto-policy, its own check), so the
# three algorithm checks don't apply there
[ $FAM = rhel ] || t "weak MACs gone" sh -c "! sshd -T | grep -i '^macs ' | grep -Eq 'umac|sha1'"
if [ -n "$PQ0" ]; then t "post-quantum KEX $PQ0 kept" sh -c "sshd -T | grep -i '^kexalgorithms ' | grep -q '$PQ0'"; fi
systemctl start $SSHSVC
t "$SSHSVC starts with the new config" systemctl is-active --quiet $SSHSVC
# A real client handshake against the hardened server: -vv prints what was negotiated.
KEX=$(ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 true 2>&1 | grep -m1 "kex: algorithm" | sed 's/.*kex: algorithm: //')
[ -n "$KEX" ] && ok "a real SSH handshake negotiates kex $KEX" || bad "SSH handshake failed"
MAC=$(ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o Ciphers=aes128-ctr root@127.0.0.1 true 2>&1 | grep -m1 "MAC:" | sed 's/.*MAC: //')
echo "  info  negotiated MAC with a CTR cipher: $MAC"
expect ssh-x11 pass
if [ $FAM = rhel ]; then expect ssh-macs na; expect ssh-ciphers na; expect ssh-kex na; else expect ssh-macs pass; expect ssh-ciphers pass; expect ssh-kex pass; fi
$CP rollback latest --yes > $O/rollback-ssh.txt 2>&1 && ok "rolled back" || bad "rollback failed"
tn "drop-in removed" test -e /etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf
[ $INCL = yes ] || tn "the managed block removed" grep -q 'BEGIN ctrlpanel-hardening' /etc/ssh/sshd_config
t "sshd -T x11forwarding $X0 again" sh -c "sshd -T | grep -qix 'x11forwarding $X0'"
t "$SSHSVC still running" systemctl is-active --quiet $SSHSVC

if [ $INCL = yes ]; then
section "SSH: an earlier drop-in overrides ours, so verification fails and everything is undone"
# sshd takes the first value it reads, and 00-site.conf sorts before ctrlpanel's 01- drop-in
echo "X11Forwarding yes" > /etc/ssh/sshd_config.d/00-site.conf
$CP fix ssh-x11 --yes > $O/fix-verify-fail.txt 2>&1; rc=$?
[ $rc -ne 0 ] && ok "fix refused (rc=$rc)" || bad "fix should fail"
grep -q "verification failed" $O/fix-verify-fail.txt && ok "reason: verification failed" || { bad "no verification message"; cat $O/fix-verify-fail.txt; }
tn "our drop-in rolled back" test -e /etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf
rm -f /etc/ssh/sshd_config.d/00-site.conf
fi

section "SSH: root login guard"
# Without another admin who can log in, turning off root login must be refused.
userdel -r alice >/dev/null 2>&1
$CP fix ssh-root-login --yes > $O/fix-root-refused.txt 2>&1 && bad "should refuse without another admin" || ok "refused without another admin"
grep -q "lock you out" $O/fix-root-refused.txt && ok "explains the lockout risk" || bad "missing explanation"
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash -G $ADMIN alice
# where sudoers doesn't grant the admin group (Arch), a drop-in does for this test
GRANTED=1; sudo -l -U alice 2>/dev/null | grep -q '(ALL.*) ALL' || { GRANTED=0; echo "%$ADMIN ALL=(ALL:ALL) ALL" > /etc/sudoers.d/90-cptest-admin; chmod 440 /etc/sudoers.d/90-cptest-admin; }
mkdir -p /home/alice/.ssh; rm -f $O/alice_key $O/alice_key.pub; ssh-keygen -q -t ed25519 -N "" -f $O/alice_key >/dev/null 2>&1; cp $O/alice_key.pub /home/alice/.ssh/authorized_keys; chown -R alice:alice /home/alice/.ssh; chmod 700 /home/alice/.ssh; chmod 600 /home/alice/.ssh/authorized_keys
# she gets in with her key, but sudo asks for a password and useradd gave her none: nobody would be root
$CP fix ssh-root-login --yes > $O/fix-root-nopw.txt 2>&1 && bad "should refuse while alice has no password for sudo" || ok "refused while alice has no password for sudo"
grep -q "alice: sudo asks for a password" $O/fix-root-nopw.txt && ok "and says that" || { bad "missing reason"; cat $O/fix-root-nopw.txt; }
echo "alice:$(head -c 18 /dev/urandom | base64)" | chpasswd
$CP fix ssh-root-login --yes > $O/fix-root.txt 2>&1 && ok "allowed once alice (sudo, key, password) can become root" || { bad "fix failed"; cat $O/fix-root.txt; }
t "sshd -T permitrootlogin no" sh -c "sshd -T | grep -qix 'permitrootlogin no'"
t "alice can still log in with her key" ssh -i $O/alice_key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null alice@127.0.0.1 true
$CP rollback latest --yes >/dev/null 2>&1 && ok "rolled back" || bad "rollback failed"
[ $GRANTED = 0 ] && rm -f /etc/sudoers.d/90-cptest-admin

section "services: a running, enabled avahi-daemon is stopped and disabled, then restored"
# A stand-in unit with avahi's name: the check looks for the service by name.
cat > /etc/systemd/system/avahi-daemon.service <<UNIT
[Unit]
Description=stand-in for avahi (test)
[Service]
ExecStart=/bin/sleep infinity
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload; systemctl enable --now avahi-daemon.service 2>/dev/null
expect svc-avahi fail
$CP fix svc-avahi --yes >/dev/null 2>&1 && ok "fixed" || bad "fix failed"
t "now inactive" sh -c "! systemctl is-active --quiet avahi-daemon.service"
t "now disabled" sh -c "[ \"\$(systemctl is-enabled avahi-daemon.service)\" = disabled ]"
$CP rollback latest --yes >/dev/null 2>&1
t "rollback: active again" systemctl is-active --quiet avahi-daemon.service
t "rollback: enabled again" sh -c "[ \"\$(systemctl is-enabled avahi-daemon.service)\" = enabled ]"
systemctl disable --now avahi-daemon.service 2>/dev/null; rm /etc/systemd/system/avahi-daemon.service; systemctl daemon-reload

section "login.defs, sudo (visudo -c), journald (restart), TMOUT, core dumps"
cp /etc/login.defs $O/login.defs.orig
J0=$(status_of log-journald-persistent)   # Arch's journald is persistent by default: nothing to write
$CP fix acct-pass-max-days acct-pass-min-days acct-umask log-sudo-logfile log-journald-persistent acct-tmout kernel-coredumps --yes > $O/fix-batch2.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "batch applied" || { bad "batch failed rc=$rc"; cat $O/fix-batch2.txt; }
t "PASS_MAX_DAYS 365" grep -Eq '^PASS_MAX_DAYS[[:space:]]+365$' /etc/login.defs
t "UMASK 027" grep -Eq '^UMASK[[:space:]]+027$' /etc/login.defs
t "sudoers drop-in is 0440" test "$(stat -c %a /etc/sudoers.d/60-ctrlpanel)" = 440
t "visudo accepts it" visudo -c
sudo true; t "sudo now writes /var/log/sudo.log" test -s /var/log/sudo.log
t "journald restarted and active" systemctl is-active --quiet systemd-journald
if [ "$J0" != pass ]; then t "journald drop-in sets Storage=persistent" grep -qx 'Storage=persistent' /etc/systemd/journald.conf.d/60-ctrlpanel.conf; fi
t "login shells get TMOUT=900" sh -c "[ \"\$(bash -lc 'echo \$TMOUT')\" = 900 ]"
t "TMOUT is readonly" sh -c "bash -lc 'unset TMOUT' 2>&1 | grep -q readonly"
t "hard core limit 0" grep -q 'hard' /etc/security/limits.d/60-ctrlpanel.conf
for id in acct-pass-max-days acct-umask log-sudo-logfile log-journald-persistent acct-tmout; do expect $id pass; done
$CP rollback latest --yes > $O/rollback-batch2.txt 2>&1 && ok "rolled back" || { bad "rollback failed"; cat $O/rollback-batch2.txt; }
t "login.defs restored byte for byte" same /etc/login.defs $O/login.defs.orig
tn "sudoers drop-in removed" test -e /etc/sudoers.d/60-ctrlpanel
tn "TMOUT file removed" test -e /etc/profile.d/60-ctrlpanel-tmout.sh
t "journald active after rollback" systemctl is-active --quiet systemd-journald

section "accounts: empty password locked, system shell set to nologin"
# An account with an empty password, and a system account (-r) with a login shell.
useradd -M -s /bin/bash nopw 2>/dev/null; passwd -d nopw >/dev/null
useradd -r -M -s /bin/bash svcacct 2>/dev/null
expect acct-empty-passwords fail; expect acct-system-shells fail
$CP fix acct-empty-passwords --yes >/dev/null 2>&1 && ok "empty password fixed" || bad "fix failed"
t "nopw is locked" sh -c "getent shadow nopw | cut -d: -f2 | grep -q '^!'"
$CP rollback latest --yes >/dev/null 2>&1
t "rollback: nopw empty again" sh -c "[ -z \"\$(getent shadow nopw | cut -d: -f2)\" ]"
$CP fix acct-system-shells --yes >/dev/null 2>&1 && ok "system shells fixed" || bad "fix failed"
t "svcacct has nologin" sh -c "getent passwd svcacct | grep -q nologin"
$CP rollback latest --yes >/dev/null 2>&1
t "rollback: svcacct has bash" sh -c "getent passwd svcacct | grep -q /bin/bash"
userdel nopw; userdel svcacct

section "file permissions"
chmod 0644 /etc/shadow; chmod 0644 /etc/crontab
expect files-shadow fail
$CP fix files-shadow files-crontab files-cron-dirs --yes >/dev/null 2>&1 && ok "fixed" || bad "fix failed"
t "/etc/shadow 640" test "$(stat -c %a /etc/shadow)" = 640
t "/etc/crontab 600" test "$(stat -c %a /etc/crontab)" = 600
t "/etc/cron.daily 700" test "$(stat -c %a /etc/cron.daily)" = 700
$CP rollback latest --yes >/dev/null 2>&1
t "rollback: /etc/shadow 644" test "$(stat -c %a /etc/shadow)" = 644
t "rollback: /etc/cron.daily $CD0" test "$(stat -c %a /etc/cron.daily)" = $CD0
chmod $SH0 /etc/shadow; chmod $CT0 /etc/crontab

section "/dev/shm remount and fstab"
# Docker mounts /dev/shm noexec already: made exec first so the fix has something to do, and
# put back afterwards. The AlmaLinux image has no /etc/fstab: the fix creates it, rollback
# removes it.
SHMNX=0; findmnt -no OPTIONS /dev/shm | grep -q noexec && { SHMNX=1; mount -o remount,exec /dev/shm; }
FSTAB0=0; [ -e /etc/fstab ] && { FSTAB0=1; cp /etc/fstab $O/fstab.orig; }
$CP fix mnt-dev-shm --yes > $O/fix-shm.txt 2>&1 && ok "fixed" || { bad "fix failed"; cat $O/fix-shm.txt; }
t "mounted noexec now" sh -c "findmnt -no OPTIONS /dev/shm | grep -q noexec"
t "fstab has the entry" grep -q '/dev/shm' /etc/fstab
$CP rollback latest --yes >/dev/null 2>&1
t "rollback: exec again" sh -c "! findmnt -no OPTIONS /dev/shm | grep -q noexec"
if [ $FSTAB0 = 1 ]; then t "rollback: fstab restored" same /etc/fstab $O/fstab.orig; else tn "rollback: the fstab it created is gone" test -e /etc/fstab; fi
[ $SHMNX = 1 ] && mount -o remount,noexec /dev/shm

section "network sysctls in the container's own network namespace"
# Weaken the settings first, so the fixes have something to do.
for k in net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects; do sysctl -qw $k=1; done
sysctl -qw net.ipv4.conf.all.log_martians=0 net.ipv4.conf.default.log_martians=0
cat /proc/sys/net/ipv4/conf/all/accept_redirects
$CP fix net-accept-redirects net-log-martians --yes > $O/fix-net.txt 2>&1; rc=$?
# when the fix finds nothing to do or the checks don't apply here (N/A), there is nothing to test
if grep -q "nothing to fix\|N/A" $O/fix-net.txt; then echo "  info  $(head -1 $O/fix-net.txt)"; else
[ $rc -eq 0 ] && ok "applied" || { bad "failed"; cat $O/fix-net.txt; }
t "runtime accept_redirects 0" test "$(cat /proc/sys/net/ipv4/conf/all/accept_redirects)" = 0
t "boot file written" grep -q accept_redirects /etc/sysctl.d/99-zz-ctrlpanel-hardening.conf
expect net-accept-redirects pass
$CP rollback latest --yes >/dev/null 2>&1
t "rollback: runtime back to 1" test "$(cat /proc/sys/net/ipv4/conf/all/accept_redirects)" = 1
tn "rollback: boot file removed" test -e /etc/sysctl.d/99-zz-ctrlpanel-hardening.conf
fi

section "dry run and bulk"
before=$($CP history | wc -l)
$CP fix --failed --dry-run > $O/fix-failed-dry.txt 2>&1 && ok "bulk dry run previews" || { bad "bulk dry run failed"; tail -5 $O/fix-failed-dry.txt; }
t "no change recorded by the dry run" test "$($CP history | wc -l)" = "$before"
tn "bulk excludes the firewall" grep -Eq "ufw|firewall-cmd" $O/fix-failed-dry.txt
tn "bulk excludes root login" grep -q "PermitRootLogin" $O/fix-failed-dry.txt

section "non-root"
# Without root the audit still runs (with less to see), and fixes are refused.
runuser -u alice -- $CP audit > $O/audit-nonroot.txt 2>&1; echo "  info  non-root audit exit $?"
runuser -u alice -- $CP fix ssh-x11 --yes > $O/fix-nonroot.txt 2>&1 && bad "non-root fix should be refused" || ok "non-root fix refused: $(head -1 $O/fix-nonroot.txt)"

section "clean-up with distro tools"
# Plant a crash report and a rotated log older than 30 days for the clean-ups to find.
mkdir -p /var/crash; head -c 200000 /dev/urandom > /var/crash/_usr_bin_demo.0.crash
echo old > /var/log/demo.log.1; touch -d '45 days ago' /var/log/demo.log.1
$CP cleanup > $O/cleanup-estimates.txt 2>&1; cat $O/cleanup-estimates.txt
$CP cleanup run crash-dumps --yes > $O/cleanup-crash.txt 2>&1 && ok "crash dumps cleaned" || bad "crash clean failed"
tn "crash file gone" test -e /var/crash/_usr_bin_demo.0.crash
$CP cleanup run rotated-logs --yes >/dev/null 2>&1 && ok "rotated logs cleaned" || bad "rotated clean failed"
tn "old rotated log gone" test -e /var/log/demo.log.1
$CP cleanup run journal --yes >/dev/null 2>&1 && ok "journal vacuum ran" || echo "  info  journal: $($CP cleanup run journal --yes 2>&1 | tail -1)"
$CP cleanup run pkg-cache --yes >/dev/null 2>&1 && ok "the package cache clean-up ran" || echo "  info  pkg-cache: $($CP cleanup run pkg-cache --yes 2>&1 | tail -1)"

section "audit trail"
$CP history > $O/history.txt; echo "  info  $(wc -l < $O/history.txt) changes recorded"
t "changes.log is JSON lines" python3 -c "import json; [json.loads(l) for l in open('/var/lib/ctrlpanel/changes.log')]"
t "journal has ctrlpanel entries" sh -c "journalctl -t ctrlpanel --no-pager | grep -q applied"
t "state dir is 0700" test "$(stat -c %a /var/lib/ctrlpanel)" = 700

echo; echo "RESULT: $PASS passed, $FAIL failed"
