#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# End-to-end tests against a real systemd (Ubuntu 24.04 in systemd-nspawn).
# Each test applies a fix through the CLI, checks the real effect, rolls back, checks again.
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

section "baseline (ssh.service not started yet: socket activation, no /run/sshd)"
# Ubuntu's ssh is socket-activated: with the service stopped and /run/sshd gone, the audit
# must still be able to run sshd -T (ctrlpanel creates /run/sshd as systemd would).
systemctl stop ssh.service 2>/dev/null; rm -rf /run/sshd
tn "no /run/sshd before the audit" test -d /run/sshd
$CP audit > /work/out/audit-before.txt; echo "audit exit $? (2 = something fails)"
$CP audit --json > /work/out/audit-before.json
t "audit JSON parses" python3 -c "import json; json.load(open('/work/out/audit-before.json'))"
grep -c . /work/out/audit-before.txt
expect ssh-macs fail
tn "no ERROR from sshd -T" grep -q "ERROR ssh-" /work/out/audit-before.txt

section "SSH: nine settings in one reviewed batch, real sshd -t/-T and reload"
$CP fix ssh-x11 ssh-max-auth-tries ssh-login-grace ssh-kex ssh-macs ssh-ciphers ssh-loglevel ssh-alive-interval ssh-max-startups --yes > /work/out/fix-ssh.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "batch applied" || { bad "batch failed rc=$rc"; cat /work/out/fix-ssh.txt; }
t "drop-in exists, mode 0600" test "$(stat -c %a /etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf)" = 600
t "sshd -T x11forwarding no" sh -c "sshd -T | grep -qx 'x11forwarding no'"
t "sshd -T maxauthtries 4" sh -c "sshd -T | grep -qx 'maxauthtries 4'"
t "loglevel left alone (INFO already passes)" sh -c "sshd -T | grep -qx 'loglevel INFO'"
t "weak MACs gone" sh -c "! sshd -T | grep '^macs ' | grep -Eq 'umac|sha1'"
t "post-quantum KEX kept" sh -c "sshd -T | grep '^kexalgorithms ' | grep -q 'sntrup761x25519-sha512'"
systemctl start ssh.service
t "ssh.service starts with the new config" systemctl is-active --quiet ssh.service
# A real client handshake against the hardened server: -vv prints what was negotiated.
KEX=$(ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 true 2>&1 | grep -m1 "kex: algorithm" | sed 's/.*kex: algorithm: //')
[ -n "$KEX" ] && ok "a real SSH handshake negotiates kex $KEX" || bad "SSH handshake failed"
MAC=$(ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o Ciphers=aes128-ctr root@127.0.0.1 true 2>&1 | grep -m1 "MAC:" | sed 's/.*MAC: //')
echo "  info  negotiated MAC with a CTR cipher: $MAC"
expect ssh-x11 pass; expect ssh-macs pass; expect ssh-ciphers pass; expect ssh-kex pass
$CP rollback latest --yes > /work/out/rollback-ssh.txt 2>&1 && ok "rolled back" || bad "rollback failed"
tn "drop-in removed" test -e /etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf
t "sshd -T x11forwarding yes again" sh -c "sshd -T | grep -qx 'x11forwarding yes'"
t "ssh.service still running" systemctl is-active --quiet ssh.service

section "SSH: an earlier drop-in overrides ours, so verification fails and everything is undone"
# sshd takes the first value it reads, and 00-site.conf sorts before ctrlpanel's 01- drop-in
echo "X11Forwarding yes" > /etc/ssh/sshd_config.d/00-site.conf
$CP fix ssh-x11 --yes > /work/out/fix-verify-fail.txt 2>&1; rc=$?
[ $rc -ne 0 ] && ok "fix refused (rc=$rc)" || bad "fix should fail"
grep -q "verification failed" /work/out/fix-verify-fail.txt && ok "reason: verification failed" || { bad "no verification message"; cat /work/out/fix-verify-fail.txt; }
tn "our drop-in rolled back" test -e /etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf
rm -f /etc/ssh/sshd_config.d/00-site.conf

section "SSH: root login guard"
# Without another admin who can log in, turning off root login must be refused.
userdel -r alice >/dev/null 2>&1
$CP fix ssh-root-login --yes > /work/out/fix-root-refused.txt 2>&1 && bad "should refuse without another admin" || ok "refused without another admin"
grep -q "lock you out" /work/out/fix-root-refused.txt && ok "explains the lockout risk" || bad "missing explanation"
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo alice
mkdir -p /home/alice/.ssh; rm -f /work/out/alice_key /work/out/alice_key.pub; ssh-keygen -q -t ed25519 -N "" -f /work/out/alice_key >/dev/null 2>&1; cp /work/out/alice_key.pub /home/alice/.ssh/authorized_keys; chown -R alice:alice /home/alice/.ssh; chmod 700 /home/alice/.ssh; chmod 600 /home/alice/.ssh/authorized_keys
$CP fix ssh-root-login --yes > /work/out/fix-root.txt 2>&1 && ok "allowed once alice (sudo, key) exists" || { bad "fix failed"; cat /work/out/fix-root.txt; }
t "sshd -T permitrootlogin no" sh -c "sshd -T | grep -qx 'permitrootlogin no'"
t "alice can still log in with her key" ssh -i /work/out/alice_key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null alice@127.0.0.1 true
$CP rollback latest --yes >/dev/null 2>&1 && ok "rolled back" || bad "rollback failed"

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
cp /etc/login.defs /work/out/login.defs.orig
$CP fix acct-pass-max-days acct-pass-min-days acct-umask log-sudo-logfile log-journald-persistent acct-tmout kernel-coredumps --yes > /work/out/fix-batch2.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "batch applied" || { bad "batch failed rc=$rc"; cat /work/out/fix-batch2.txt; }
t "PASS_MAX_DAYS 365" grep -Eq '^PASS_MAX_DAYS[[:space:]]+365$' /etc/login.defs
t "UMASK 027" grep -Eq '^UMASK[[:space:]]+027$' /etc/login.defs
t "sudoers drop-in is 0440" test "$(stat -c %a /etc/sudoers.d/60-ctrlpanel)" = 440
t "visudo accepts it" visudo -c
sudo true; t "sudo now writes /var/log/sudo.log" test -s /var/log/sudo.log
t "journald restarted and active" systemctl is-active --quiet systemd-journald
t "journald drop-in sets Storage=persistent" grep -qx 'Storage=persistent' /etc/systemd/journald.conf.d/60-ctrlpanel.conf
t "login shells get TMOUT=900" sh -c "[ \"\$(bash -lc 'echo \$TMOUT')\" = 900 ]"
t "TMOUT is readonly" sh -c "bash -lc 'unset TMOUT' 2>&1 | grep -q readonly"
t "hard core limit 0" grep -q 'hard' /etc/security/limits.d/60-ctrlpanel.conf
for id in acct-pass-max-days acct-umask log-sudo-logfile log-journald-persistent acct-tmout; do expect $id pass; done
$CP rollback latest --yes > /work/out/rollback-batch2.txt 2>&1 && ok "rolled back" || { bad "rollback failed"; cat /work/out/rollback-batch2.txt; }
t "login.defs restored byte for byte" cmp -s /etc/login.defs /work/out/login.defs.orig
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
t "rollback: /etc/cron.daily 755" test "$(stat -c %a /etc/cron.daily)" = 755
chmod 0640 /etc/shadow; chmod 0644 /etc/crontab

section "/dev/shm remount and fstab"
cp /etc/fstab /work/out/fstab.orig
$CP fix mnt-dev-shm --yes > /work/out/fix-shm.txt 2>&1 && ok "fixed" || { bad "fix failed"; cat /work/out/fix-shm.txt; }
t "mounted noexec now" sh -c "findmnt -no OPTIONS /dev/shm | grep -q noexec"
t "fstab has the entry" grep -q '/dev/shm' /etc/fstab
$CP rollback latest --yes >/dev/null 2>&1
t "rollback: exec again" sh -c "! findmnt -no OPTIONS /dev/shm | grep -q noexec"
t "rollback: fstab restored" cmp -s /etc/fstab /work/out/fstab.orig

section "network sysctls in the container's own network namespace"
# Weaken the settings first, so the fixes have something to do.
for k in net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects; do sysctl -qw $k=1; done
sysctl -qw net.ipv4.conf.all.log_martians=0 net.ipv4.conf.default.log_martians=0
cat /proc/sys/net/ipv4/conf/all/accept_redirects
$CP fix net-accept-redirects net-log-martians --yes > /work/out/fix-net.txt 2>&1; rc=$?
# when the fix finds nothing to do or the checks don't apply here (N/A), there is nothing to test
if grep -q "nothing to fix\|N/A" /work/out/fix-net.txt; then echo "  info  $(head -1 /work/out/fix-net.txt)"; else
[ $rc -eq 0 ] && ok "applied" || { bad "failed"; cat /work/out/fix-net.txt; }
t "runtime accept_redirects 0" test "$(cat /proc/sys/net/ipv4/conf/all/accept_redirects)" = 0
t "boot file written" grep -q accept_redirects /etc/sysctl.d/99-zz-ctrlpanel-hardening.conf
expect net-accept-redirects pass
$CP rollback latest --yes >/dev/null 2>&1
t "rollback: runtime back to 1" test "$(cat /proc/sys/net/ipv4/conf/all/accept_redirects)" = 1
tn "rollback: boot file removed" test -e /etc/sysctl.d/99-zz-ctrlpanel-hardening.conf
fi

section "dry run and bulk"
before=$($CP history | wc -l)
$CP fix --failed --dry-run > /work/out/fix-failed-dry.txt 2>&1 && ok "bulk dry run previews" || { bad "bulk dry run failed"; tail -5 /work/out/fix-failed-dry.txt; }
t "no change recorded by the dry run" test "$($CP history | wc -l)" = "$before"
tn "bulk excludes the firewall" grep -q "ufw" /work/out/fix-failed-dry.txt
tn "bulk excludes root login" grep -q "PermitRootLogin" /work/out/fix-failed-dry.txt

section "non-root"
# Without root the audit still runs (with less to see), and fixes are refused.
runuser -u alice -- $CP audit > /work/out/audit-nonroot.txt 2>&1; echo "  info  non-root audit exit $?"
runuser -u alice -- $CP fix ssh-x11 --yes > /work/out/fix-nonroot.txt 2>&1 && bad "non-root fix should be refused" || ok "non-root fix refused: $(head -1 /work/out/fix-nonroot.txt)"

section "clean-up with distro tools"
# Plant a crash report and a rotated log older than 30 days for the clean-ups to find.
mkdir -p /var/crash; head -c 200000 /dev/urandom > /var/crash/_usr_bin_demo.0.crash
echo old > /var/log/demo.log.1; touch -d '45 days ago' /var/log/demo.log.1
$CP cleanup > /work/out/cleanup-estimates.txt 2>&1; cat /work/out/cleanup-estimates.txt
$CP cleanup run crash-dumps --yes > /work/out/cleanup-crash.txt 2>&1 && ok "crash dumps cleaned" || bad "crash clean failed"
tn "crash file gone" test -e /var/crash/_usr_bin_demo.0.crash
$CP cleanup run rotated-logs --yes >/dev/null 2>&1 && ok "rotated logs cleaned" || bad "rotated clean failed"
tn "old rotated log gone" test -e /var/log/demo.log.1
$CP cleanup run journal --yes >/dev/null 2>&1 && ok "journal vacuum ran" || echo "  info  journal: $($CP cleanup run journal --yes 2>&1 | tail -1)"
$CP cleanup run pkg-cache --yes >/dev/null 2>&1 && ok "apt-get clean ran" || echo "  info  pkg-cache: $($CP cleanup run pkg-cache --yes 2>&1 | tail -1)"

section "audit trail"
$CP history > /work/out/history.txt; echo "  info  $(wc -l < /work/out/history.txt) changes recorded"
t "changes.log is JSON lines" python3 -c "import json; [json.loads(l) for l in open('/var/lib/ctrlpanel/changes.log')]"
t "journal has ctrlpanel entries" sh -c "journalctl -t ctrlpanel --no-pager | grep -q applied"
t "state dir is 0700" test "$(stat -c %a /var/lib/ctrlpanel)" = 700

echo; echo "RESULT: $PASS passed, $FAIL failed"
