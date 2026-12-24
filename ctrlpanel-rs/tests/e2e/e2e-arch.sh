#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# End-to-end tests on Arch Linux booted with systemd as PID 1 (systemd 262 needs a cgroup2
# hierarchy: on a cgroup v1 host the container mounts its own, see tests/e2e/README.md). The
# Startup section's Arch paths (no rc.local support since systemd 260), a set of hardening fixes
# checked with the system's own tools (a login through PAM, a login shell, systemd-analyze,
# /proc/sys, findmnt), the SSH checks before sshd has ever started (Arch makes the host keys then),
# and pacman: search, install and remove with their rollbacks, IgnorePkg holds, pending and
# security updates (an older curl from the Arch Linux Archive, which the security tracker lists
# as fixed), and a full upgrade. Needs the mirrors, archive.archlinux.org and
# security.archlinux.org.
#   bash e2e-arch.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
PASS=0; FAIL=0
ok()   { echo "  ok    $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
t()    { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $*"; }
O=/tmp/e2e-arch; rm -rf $O; mkdir -p $O
rb() { $CP rollback latest --yes > $O/last-rollback.txt 2>&1 || { bad "rollback failed"; cat $O/last-rollback.txt; }; }
apply() { local f=$1; shift; $CP "$@" --yes > $O/$f.txt 2>&1 && ok "applied: $*" || { bad "failed: $*"; cat $O/$f.txt; }; }
status() { $CP audit --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([c['status'] for c in d['checks'] if c['id']=='$1'][0])"; }
en() { systemctl is-enabled "$1" 2>/dev/null; }
ac() { systemctl is-active "$1" 2>/dev/null; }
same() { [ -e "$1" ] && [ -e "$2" ] && [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }
sc() { cat "/proc/sys/$(echo "$1" | tr . /)"; }
. /etc/os-release; echo "$PRETTY_NAME"; systemctl --version | head -1; $CP --version
id alice >/dev/null 2>&1 || useradd -m alice

section "units: enable, mask, each rolled back"
printf '[Unit]\nDescription=ctrlpanel test unit\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/cpdemo.service
systemctl daemon-reload
apply u-en startup enable cpdemo.service --now
t "enabled and active" test "$(en cpdemo.service) $(ac cpdemo.service)" = "enabled active"
rb; t "rollback: disabled and inactive" test "$(en cpdemo.service) $(ac cpdemo.service)" = "disabled inactive"
cp /etc/systemd/system/cpdemo.service /usr/lib/systemd/system/cpvendor.service; systemctl daemon-reload
apply u-mask startup mask cpvendor.service
t "masked" test "$(en cpvendor.service)" = masked
rb; t "rollback: unmasked" test "$(en cpvendor.service)" = disabled
rm -f /etc/systemd/system/cpdemo.service /usr/lib/systemd/system/cpvendor.service; systemctl daemon-reload

section "rc.local where systemd no longer runs it (removed in systemd 260)"
printf '#!/bin/sh\ntouch /var/tmp/cp-rclocal-ran\nexit 0\n' > /etc/rc.local; chmod 644 /etc/rc.local; rm -f /var/tmp/cp-rclocal-ran
t "no rc-local generator in this systemd" test ! -e /usr/lib/systemd/system-generators/systemd-rc-local-generator
t "listed as off" sh -c "$CP startup --json | python3 -c \"import json,sys; d=json.load(sys.stdin); i=[i for i in d['autostart'] if i['id']=='rc-local'][0]; assert not i['enabled'], i\""
apply rc-on startup on rc-local
t "/etc/rc.local is executable" test -x /etc/rc.local
t "rc-local.service written and enabled" test "$(en rc-local.service)" = enabled
systemctl start rc-local.service
t "the unit runs the script" test -e /var/tmp/cp-rclocal-ran
systemctl stop rc-local.service; rm -f /var/tmp/cp-rclocal-ran
rb; t "rollback: the unit gone, the mode as before" sh -c "[ ! -e /etc/systemd/system/rc-local.service ] && [ \"\$(stat -c %a /etc/rc.local)\" = 644 ]"
rm -f /etc/rc.local; systemctl daemon-reload

section "default target (Arch boots into graphical.target unless told otherwise)"
T0=$(systemctl get-default); T1=multi-user.target; [ "$T0" = multi-user.target ] && T1=graphical.target
apply tgt startup target $T1
t "get-default: $T1" test "$(systemctl get-default)" = $T1
rb; t "rollback: $T0" test "$(systemctl get-default)" = "$T0"

section "login scripts in /etc/profile.d"
echo 'export CPLOCAL=yes' > /etc/profile.d/cptest.sh
t "a login shell gets CPLOCAL" test "$(bash -lc 'echo $CPLOCAL')" = yes
apply prof-off startup off profile:/etc/profile.d/cptest.sh
t "a login shell no longer gets it" test -z "$(bash -lc 'echo $CPLOCAL')"
rb; t "rollback: it does again" test "$(bash -lc 'echo $CPLOCAL')" = yes
rm -f /etc/profile.d/cptest.sh

section "boot modules in /etc/modules-load.d"
mkdir -p /etc/modules-load.d; printf 'dummy\n' > /etc/modules-load.d/cptest.conf; cp /etc/modules-load.d/cptest.conf $O/mod.orig
MOD=$($CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([i['id'] for i in d['autostart'] if i['kind']=='module' and i['name']=='dummy'][0])")
apply mod-off startup off "$MOD"
t "the module line is commented" sh -c "! grep -qx dummy /etc/modules-load.d/cptest.conf"
rb; t "rollback: byte-identical" same /etc/modules-load.d/cptest.conf $O/mod.orig
rm -f /etc/modules-load.d/cptest.conf

section "hardening: password ageing in /etc/login.defs"
cp /etc/login.defs $O/login.defs.orig
t "acct-pass-max-days fails first" test "$(status acct-pass-max-days)" = fail
apply pmax fix acct-pass-max-days
t "PASS_MAX_DAYS 365" grep -qE '^PASS_MAX_DAYS[[:space:]]+365$' /etc/login.defs
t "audit: pass" test "$(status acct-pass-max-days)" = pass
rb; t "rollback: login.defs byte-identical" same /etc/login.defs $O/login.defs.orig

section "hardening: TMOUT for interactive shells"
apply tmout fix acct-tmout
t "a login shell has TMOUT=900" test "$(bash -lc 'echo $TMOUT')" = 900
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
if [ "$(status log-journald-persistent)" = pass ]; then
  # Storage=auto keeps the journal on disk where /var/log/journal exists, which Arch ships
  t "already persistent (Storage=auto and /var/log/journal): nothing to fix" sh -c "[ -d /var/log/journal ] && ! $CP fix log-journald-persistent --yes 2>&1 | grep -q applied"
else
  apply jrnl fix log-journald-persistent
  t "systemd-analyze cat-config shows Storage=persistent" sh -c "systemd-analyze cat-config systemd/journald.conf | grep -qx 'Storage=persistent'"
  rb; t "rollback: no ctrlpanel Storage= line left" sh -c "! systemd-analyze cat-config systemd/journald.conf | grep -qx 'Storage=persistent'"
fi

section "hardening: core dumps off"
apply core fix kernel-coredumps
t "a PAM login gets a hard core limit of 0" test "$(su - root -c 'ulimit -Hc')" = 0
rb; t "rollback: unlimited again" test "$(su - root -c 'ulimit -Hc')" = unlimited

section "hardening: network sysctls (per network namespace, so they apply in this container)"
RP0=$(sc net.ipv4.conf.all.rp_filter); LM0=$(sc net.ipv4.conf.all.log_martians)
apply rp fix net-rp-filter
t "rp_filter is 1 now" test "$(sc net.ipv4.conf.all.rp_filter)" = 1
rb; t "rollback: rp_filter back to $RP0" test "$(sc net.ipv4.conf.all.rp_filter)" = "$RP0"
apply lm fix net-log-martians
t "log_martians is 1 now" test "$(sc net.ipv4.conf.all.log_martians)" = 1
rb; t "rollback: log_martians back to $LM0" test "$(sc net.ipv4.conf.all.log_martians)" = "$LM0"

section "SSH before sshd has ever started (no host keys: sshd -T stops, sshd -G doesn't)"
rm -f /etc/ssh/ssh_host_*
t "sshd -T fails without host keys" sh -c "! sshd -T >/dev/null 2>&1"
t "no SSH check is an error" sh -c "! $CP audit --json | python3 -c \"import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(c['status']=='error' for c in d['checks'] if c['id'].startswith('ssh-')) else 1)\""
s=$(status ssh-root-login)
t "ssh-root-login judged from the effective configuration ($s)" sh -c "[ '$s' = pass ] || [ '$s' = fail ]"
t "still no host keys made by ctrlpanel" sh -c "! ls /etc/ssh/ssh_host_* >/dev/null 2>&1"

section "logins over SSH: pam_umask (system-remote-login, system-login) and root logins"
# Arch's su-l has no pam_umask (it includes neither system-login nor login.defs' UMASK), so the
# login umask is checked where it applies on a server: an SSH login
ssh-keygen -A >/dev/null; systemctl start sshd
rm -rf /root/.ssh /home/alice/.ssh; mkdir -p /root/.ssh /home/alice/.ssh; ssh-keygen -q -t ed25519 -N '' -f $O/key
cp $O/key.pub /root/.ssh/authorized_keys; cp $O/key.pub /home/alice/.ssh/authorized_keys; chown -R alice: /home/alice/.ssh; chmod 700 /root/.ssh /home/alice/.ssh
gpasswd -d alice wheel >/dev/null 2>&1
SSH="ssh -q -i $O/key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
U0R=$($SSH root@127.0.0.1 umask); U0A=$($SSH alice@127.0.0.1 umask)
t "both log in over SSH (root $U0R, alice $U0A)" sh -c "[ -n '$U0R' ] && [ -n '$U0A' ]"
apply umask fix acct-umask
U1R=$($SSH root@127.0.0.1 umask); U1A=$($SSH alice@127.0.0.1 umask)
t "after the fix a login's umask keeps group write and all other access out (root $U1R, alice $U1A)" sh -c "[ \$(( 0$U1R & 027 )) = 23 ] && [ \$(( 0$U1A & 007 )) = 7 ]"
rb
t "rollback: the umasks as before" test "$($SSH root@127.0.0.1 umask) $($SSH alice@127.0.0.1 umask)" = "$U0R $U0A"
$CP fix ssh-root-login --yes > $O/root-refused.txt 2>&1
t "root logins aren't turned off while no other admin can log in over SSH" sh -c "grep -q 'lock you out' $O/root-refused.txt && $SSH root@127.0.0.1 true"
usermod -aG wheel alice
# Arch's sudoers ships `# %wheel ALL=(ALL:ALL) ALL` commented out: wheel alone lets alice become
# root by no means, so turning off root logins is still refused
command -v sudo >/dev/null || pacman -S --noconfirm --needed sudo >/dev/null 2>&1
$CP fix ssh-root-login --yes > $O/root-wheel.txt 2>&1
t "wheel alone isn't enough while sudoers doesn't grant it" sh -c "grep -q 'lock you out' $O/root-wheel.txt && grep -q 'commented out' $O/root-wheel.txt && $SSH root@127.0.0.1 true"
echo '%wheel ALL=(ALL:ALL) ALL' > /etc/sudoers.d/90-cptest-wheel; chmod 440 /etc/sudoers.d/90-cptest-wheel
t "  sudo now lets alice run commands as root" sh -c "sudo -l -U alice | grep -q '(ALL : ALL) ALL'"
# sudo asks her for a password
echo "alice:$(head -c 18 /dev/urandom | base64)" | chpasswd
apply ssh-root fix ssh-root-login
t "with alice an admin with a key, root can't log in over SSH any more" sh -c "! $SSH root@127.0.0.1 true"
t "  and alice still can" $SSH alice@127.0.0.1 true
rb
t "rollback: root can log in again" $SSH root@127.0.0.1 true
gpasswd -d alice wheel >/dev/null 2>&1; rm -f /etc/sudoers.d/90-cptest-wheel; systemctl stop sshd

section "pacman: search, install, hold, remove, each rolled back"
pacman -Rns --noconfirm tree >/dev/null 2>&1
# a hold left by an interrupted run would make "hold" a no-op: released first
pacman-conf IgnorePkg | grep -qx tree && $CP pkg unhold tree --yes >/dev/null 2>&1
cp /etc/pacman.conf $O/pacman.conf.orig
t "search finds tree by name" sh -c "$CP pkg search tree | grep -q '^tree '"
$CP pkg install tree --dry-run > $O/pi.txt 2>&1
t "the install preview lists what pacman --print would install" sh -c "grep -q 'tree' $O/pi.txt && ! grep -qi 'error' $O/pi.txt"
apply pin pkg install tree
t "installed" pacman -Q tree
rb; t "rollback: removed again" sh -c "! pacman -Q tree"
pacman -S --noconfirm tree >/dev/null 2>&1
apply hold pkg hold tree
t "hold: pacman-conf lists it in IgnorePkg" sh -c "pacman-conf IgnorePkg | grep -qx tree"
t "  and the report names it" sh -c "$CP report packages | grep 'Held at their version' | grep -qw tree"
apply unhold pkg unhold tree
t "released: pacman.conf byte-identical" same /etc/pacman.conf $O/pacman.conf.orig
apply prm pkg remove tree
t "removed" sh -c "! pacman -Q tree"
rb; t "rollback: installed again" pacman -Q tree
pacman -Rns --noconfirm tree >/dev/null 2>&1
$CP pkg refresh --yes > $O/refresh.txt 2>&1
t "refresh refuses a bare pacman -Sy (partial upgrades aren't supported)" grep -q 'checkupdates syncs its own copy' $O/refresh.txt

section "updates: an older curl from the Arch Linux Archive (AVG-2895: fixed in 8.14.1-1)"
pacman -Rns --noconfirm fakeroot >/dev/null 2>&1
pacman -U --noconfirm https://archive.archlinux.org/packages/c/curl/curl-8.14.0-2-x86_64.pkg.tar.zst >/dev/null 2>&1
t "curl 8.14.0-2 installed" sh -c "pacman -Q curl | grep -q ' 8.14.0-2$'"
t "without fakeroot, the report says checkupdates needs it" sh -c "$CP report packages 2>&1 | grep -q 'checkupdates needs fakeroot'"
t "  and Recommended lists fakeroot as missing" sh -c "$CP pkg recommended | grep -E '^missing' | grep -qw fakeroot"
pacman -S --noconfirm fakeroot >/dev/null 2>&1
t "with fakeroot, the report lists curl's update" sh -c "$CP report packages | grep -E '^\| *curl ' | grep -q '8.14.0-2'"
s=$(status upd-pending-security)
t "upd-pending-security fails and names curl ($s)" sh -c "[ '$s' = fail ] && $CP audit --json | python3 -c \"import json,sys; c=[c for c in json.load(sys.stdin)['checks'] if c['id']=='upd-pending-security'][0]; sys.exit(0 if any('curl' in i for i in c['items']) else 1)\""
$CP fix upd-pending-security --yes > $O/psec.txt 2>&1
t "its fix declines: Arch supports only full upgrades" grep -q 'only full upgrades' $O/psec.txt
$CP pkg upgrade --dry-run > $O/up.txt 2>&1
# the keyring first, then the rest (a stale keyring refuses newer packages' signatures)
t "the upgrade preview is the keyring (pacman -Sy archlinux-keyring), then pacman -Su" sh -c "grep -q 'pacman -Sy --needed --noconfirm archlinux-keyring' $O/up.txt && grep -q 'pacman -Su --noconfirm' $O/up.txt"
apply up pkg upgrade
t "after the full upgrade curl is newer" sh -c "! pacman -Q curl | grep -q ' 8.14.0-2$'"
s=$(status upd-pending-security)
t "and upd-pending-security passes ($s)" test "$s" = pass

echo; echo "passed $PASS, failed $FAIL"
[ $FAIL -eq 0 ]
