#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# End-to-end tests for the Startup section against a real systemd (Ubuntu 24.04 with systemd 255,
# and Ubuntu 26.10 with systemd 261, in nspawn).
# Each test changes something through the CLI, checks the effect with the system's own tools,
# rolls back, and checks the original state. About 8 minutes: the cron test waits for cron's
# minute ticks, and the last test waits for a 180-second revert timer.
# Helpers: t DESC CMD... passes when the command succeeds, tn when it fails; state_of ID reads
# an item's state; en and ac ask systemd whether a unit is enabled or active; rb rolls back
# the newest change.
CP=/work/ctrlpanel
PASS=0; FAIL=0
ok()   { echo "  ok    $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
t()    { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
tn()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
section() { echo; echo "== $*"; }
O=/work/out/startup; mkdir -p $O
# id of the first listed item matching a Python condition on `i`
item() { $CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); m=[i for i in d['autostart']+d['scheduled'] if $1]; print(m[0]['id'] if m else '')"; }
state_of() { $CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([i['state'] for i in d['autostart']+d['scheduled'] if i['id']=='$1'][0])"; }
en() { systemctl is-enabled "$1" 2>/dev/null; }
ac() { systemctl is-active "$1" 2>/dev/null; }
rb() { $CP rollback latest --yes > $O/last-rollback.txt 2>&1 || { bad "rollback failed"; cat $O/last-rollback.txt; }; }

id alice >/dev/null 2>&1 || useradd -m -s /bin/bash alice
systemctl --version | head -1

section "units: start at boot, start now and at boot, mask; each rolled back"
mkdir -p /usr/local/lib/systemd/system
cat > /usr/local/lib/systemd/system/cpdemo.service <<'UNIT'
[Unit]
Description=ctrlpanel startup test unit
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload; systemctl disable --now cpdemo.service >/dev/null 2>&1; systemctl unmask cpdemo.service >/dev/null 2>&1
$CP startup enable cpdemo.service --yes > $O/enable.txt 2>&1 && ok "enable applied" || { bad "enable failed"; cat $O/enable.txt; }
t "is-enabled: enabled" test "$(en cpdemo.service)" = enabled
t "not started (boot only)" test "$(ac cpdemo.service)" = inactive
rb; t "rollback: disabled" test "$(en cpdemo.service)" = disabled
$CP startup enable cpdemo.service --now --yes > $O/enable-now.txt 2>&1 && ok "enable --now applied" || { bad "enable --now failed"; cat $O/enable-now.txt; }
t "enabled and active" test "$(en cpdemo.service) $(ac cpdemo.service)" = "enabled active"
$CP startup enable cpdemo.service --now --yes > $O/enable-again.txt 2>&1 && bad "a second enable should be refused" || ok "refused: $(head -1 $O/enable-again.txt)"
rb; t "rollback: disabled and inactive" test "$(en cpdemo.service) $(ac cpdemo.service)" = "disabled inactive"
systemctl start cpdemo.service
$CP startup disable cpdemo.service --now --yes > $O/disable-running.txt 2>&1 && ok "disable --now on a running, disabled unit only stops it" || { bad "failed"; cat $O/disable-running.txt; }
t "preview had a stop and no disable" sh -c "grep -q 'systemctl stop cpdemo.service' $O/disable-running.txt && ! grep -q 'systemctl disable cpdemo.service' $O/disable-running.txt"
rb; t "rollback: running again, still disabled" test "$(en cpdemo.service) $(ac cpdemo.service)" = "disabled active"
systemctl stop cpdemo.service
$CP startup mask cpdemo.service --yes > $O/mask.txt 2>&1 && ok "mask applied" || bad "mask failed"
t "is-enabled: masked" test "$(en cpdemo.service)" = masked
tn "a masked unit can't start" systemctl start cpdemo.service
rb; t "rollback: unmasked" test "$(en cpdemo.service)" = disabled
# a unit whose file is in /etc, where the mask link would have to go
cp /usr/local/lib/systemd/system/cpdemo.service /etc/systemd/system/cpdemo-etc.service; systemctl daemon-reload
$CP startup mask cpdemo-etc.service --yes > $O/mask-etc.txt 2>&1 && bad "masking a unit whose file is in /etc should be refused" || ok "refused: $(head -1 $O/mask-etc.txt)"
rm -f /etc/systemd/system/cpdemo-etc.service; systemctl daemon-reload

section "refusals"
$CP startup disable systemd-journald.service --yes > $O/core.txt 2>&1 && bad "a core unit should be refused" || ok "core unit refused"
grep -q "core system unit" $O/core.txt && ok "explains why" || bad "no explanation"
$CP startup disable getty@.service --yes > $O/tmpl.txt 2>&1 && bad "a template should be refused" || ok "template refused: $(head -1 $O/tmpl.txt)"
$CP startup disable systemd-journal-flush.service --yes > $O/static.txt 2>&1 && bad "a static unit should be refused" || ok "static refused: $(head -1 $O/static.txt)"
$CP startup enable no-such-unit-xyz.service --yes > $O/missing.txt 2>&1 && bad "a missing unit should fail" || ok "missing unit: $(head -1 $O/missing.txt)"
runuser -u alice -- $CP startup disable cpdemo.service > $O/nonroot.txt 2>&1 && bad "non-root should be refused" || ok "non-root refused: $(head -1 $O/nonroot.txt)"
before=$($CP history | wc -l)
$CP startup enable cpdemo.service --dry-run > $O/dry.txt 2>&1 && ok "dry run previews" || bad "dry run failed"
t "dry run changed nothing" test "$(en cpdemo.service) $($CP history | wc -l)" = "disabled $before"

section "SSH: from a standalone sshd to socket activation and back (systemd refuses the socket while sshd runs)"
# Whether something accepts connections on port 22 (bash's /dev/tcp opens a TCP connection).
port22() { timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/22' 2>/dev/null; }
# start from a clean slate: an earlier run's rapid restarts can leave ssh.service rate-limited
systemctl reset-failed ssh.service ssh.socket >/dev/null 2>&1
systemctl disable --now ssh.socket >/dev/null 2>&1; systemctl start ssh.service
t "before: socket off, sshd running on its own, port 22 open" sh -c "[ \"$(en ssh.socket) $(ac ssh.socket) $(ac ssh.service)\" = 'disabled inactive active' ] && timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/22'"
echo keep | $CP startup enable ssh.socket --now --yes > $O/ssh-handoff.txt 2>&1 && ok "applied and kept" || { bad "handoff failed"; cat $O/ssh-handoff.txt; }
grep -q "started again through it" $O/ssh-handoff.txt && ok "preview explains the handoff" || bad "no handoff note"
t "socket enabled and active, sshd running" test "$(en ssh.socket) $(ac ssh.socket) $(ac ssh.service)" = "enabled active active"
t "port 22 open" port22
rb; t "rollback: socket off, sshd on its own again" test "$(en ssh.socket) $(ac ssh.socket) $(ac ssh.service)" = "disabled inactive active"
t "rollback: port 22 open" port22

section "SSH: stopping the socket now while sshd runs through it: both stop; revert timer; keep"
systemctl stop ssh.service; systemctl enable --now ssh.socket >/dev/null 2>&1; systemctl start ssh.service
t "before: socket and sshd active" test "$(en ssh.socket) $(ac ssh.socket) $(ac ssh.service)" = "enabled active active"
echo keep | $CP startup disable ssh.socket --now --yes > $O/ssh-keep.txt 2>&1 && ok "applied and kept" || { bad "keep path failed"; cat $O/ssh-keep.txt; }
grep -q "180s to confirm" $O/ssh-keep.txt && ok "preview explains the timer" || bad "no timer note"
grep -q "remote logins fail" $O/ssh-keep.txt && ok "preview names the SSH risk" || bad "no SSH risk note"
grep -q "systemctl stop ssh.service" $O/ssh-keep.txt && ok "preview stops ssh.service too (it holds the socket's descriptor)" || bad "ssh.service not stopped"
t "socket disabled and stopped, sshd stopped" test "$(en ssh.socket) $(ac ssh.socket) $(ac ssh.service)" = "disabled inactive inactive"
tn "port 22 closed" port22
tn "revert timer gone after keep" sh -c "systemctl list-timers --all --no-legend | grep -q ctrlpanel-startup-revert"
rb; t "rollback: socket enabled and active, sshd running" test "$(en ssh.socket) $(ac ssh.socket) $(ac ssh.service)" = "enabled active active"
t "rollback: port 22 open" port22
$CP startup disable ssh.socket --now --yes < /dev/null > $O/ssh-nokeep.txt 2>&1 && bad "an unconfirmed change should exit 1" || ok "not confirmed: rolled back at once (exit 1)"
t "socket enabled and active, sshd running again" test "$(en ssh.socket) $(ac ssh.socket) $(ac ssh.service)" = "enabled active active"
tn "no revert timer left behind" sh -c "systemctl list-timers --all --no-legend | grep -q ctrlpanel-startup-revert"

section "default target"
cur=$(systemctl get-default); want=multi-user; [ "$cur" = multi-user.target ] && want=graphical
$CP startup target $want --yes > $O/target.txt 2>&1 && ok "set $want" || { bad "target failed"; cat $O/target.txt; }
t "get-default: $want.target" test "$(systemctl get-default)" = "$want.target"
rb; t "rollback: $cur" test "$(systemctl get-default)" = "$cur"

G=/usr/lib/systemd/system-generators/systemd-rc-local-generator
if [ -e $G ]; then
section "rc.local with systemd 255's generator: the executable bit decides"
printf '#!/bin/sh\ntouch /run/cpdemo-rc-local-ran\nexit 0\n' > /etc/rc.local; chmod 644 /etc/rc.local; rm -f /run/cpdemo-rc-local-ran; systemctl daemon-reload
$CP startup on rc-local --yes > $O/rc-on.txt 2>&1 && ok "turned on" || { bad "rc.local on failed"; cat $O/rc-on.txt; }
t "now executable" test -x /etc/rc.local
t "generator pulls rc-local.service into multi-user.target" sh -c "systemctl show -p Wants --value multi-user.target | grep -qw rc-local.service"
systemctl start rc-local.service; t "rc-local.service runs it" test -e /run/cpdemo-rc-local-ran; systemctl stop rc-local.service
rb; tn "rollback: not executable" test -x /etc/rc.local
t "rollback: no longer pulled in" sh -c "! systemctl show -p Wants --value multi-user.target | grep -qw rc-local.service"
fi

section "rc.local without the generator (systemd 260+, or moved away to act like it): a replacement rc-local.service"
MOVED=0; if [ -e $G ]; then mv $G /root/rc-local-generator.bak; MOVED=1; fi
printf '#!/bin/sh\ntouch /run/cpdemo-rc-local-ran\nexit 0\n' > /etc/rc.local; chmod 755 /etc/rc.local; rm -f /run/cpdemo-rc-local-ran; systemctl daemon-reload
st=$(state_of rc-local); echo "$st" | grep -q "systemd 260+" && ok "reported as not running although executable: $st" || bad "state: $st"
$CP startup on rc-local --yes > $O/rc260-on.txt 2>&1 && ok "turned on" || { bad "failed"; cat $O/rc260-on.txt; }
t "unit written" grep -q "created by ctrlpanel" /etc/systemd/system/rc-local.service
t "unit enabled" test "$(en rc-local.service)" = enabled
t "listed as on" sh -c "$CP startup --json | grep -q '\"state\": \"on (rc-local.service)\"'"
systemctl start rc-local.service; t "it runs /etc/rc.local" test -e /run/cpdemo-rc-local-ran; systemctl stop rc-local.service
rb; tn "rollback removed the unit" test -e /etc/systemd/system/rc-local.service
tn "rollback removed the enablement link" test -L /etc/systemd/system/multi-user.target.wants/rc-local.service
[ $MOVED = 1 ] && mv /root/rc-local-generator.bak $G; rm -f /etc/rc.local; systemctl daemon-reload

section "desktop autostart: Hidden=true; a user's copy keeps its owner; no writing through planted links"
mkdir -p /etc/xdg/autostart
printf '[Desktop Entry]\nType=Application\nName=CP Demo\nExec=/bin/true\n' > /etc/xdg/autostart/cpdemo.desktop; cp /etc/xdg/autostart/cpdemo.desktop $O/desktop.orig
$CP startup off desktop:/etc/xdg/autostart/cpdemo.desktop --yes > $O/desk-off.txt 2>&1 && ok "turned off" || { bad "failed"; cat $O/desk-off.txt; }
t "Hidden=true added" grep -qx "Hidden=true" /etc/xdg/autostart/cpdemo.desktop
rb; t "rollback restores the exact file" cmp -s /etc/xdg/autostart/cpdemo.desktop $O/desktop.orig
mkdir -p /home/alice/.config/autostart; cp $O/desktop.orig /home/alice/.config/autostart/cpdemo.desktop; chown -R alice:alice /home/alice/.config; chmod 600 /home/alice/.config/autostart/cpdemo.desktop
$CP startup off desktop:/home/alice/.config/autostart/cpdemo.desktop --yes >/dev/null 2>&1 && ok "alice's copy turned off" || bad "user copy failed"
t "still owned by alice, mode 600" test "$(stat -c '%U %a' /home/alice/.config/autostart/cpdemo.desktop)" = "alice 600"
rb
# alice swaps her autostart folder for a link to the system folder: root writing "her" file
# would change the system one
mv /home/alice/.config/autostart /home/alice/.config/autostart.real; ln -s /etc/xdg/autostart /home/alice/.config/autostart; chown -h alice:alice /home/alice/.config/autostart
$CP startup off desktop:/home/alice/.config/autostart/cpdemo.desktop --yes > $O/desk-link.txt 2>&1 && bad "should refuse through alice's link" || ok "refused: $(head -1 $O/desk-link.txt)"
t "system file untouched" cmp -s /etc/xdg/autostart/cpdemo.desktop $O/desktop.orig
rm /home/alice/.config/autostart; mv /home/alice/.config/autostart.real /home/alice/.config/autostart

section "cron: alice's jobs; owner, group and mode kept; cron honours the rewritten file (about 4 minutes)"
waitfile() { for i in $(seq 1 "$2"); do [ -e "$1" ] && return 0; sleep 1; done; return 1; }
rm -f /tmp/cpdemo-cron-a /tmp/cpdemo-cron-b
# alice's crontab: an @reboot line to list, and two every-minute jobs that leave marker files
printf '@reboot /bin/true # cpdemo\n* * * * * touch /tmp/cpdemo-cron-a\n* * * * * touch /tmp/cpdemo-cron-b\n' | crontab -u alice -
crontab -u alice -l > $O/cron.orig
CID=$(item "i['kind']=='cron' and 'cpdemo' in i['name'] and i['when']=='at boot'")
[ -n "$CID" ] && ok "@reboot line listed as $CID" || bad "@reboot line not listed"
waitfile /tmp/cpdemo-cron-a 75 && ok "baseline: cron runs alice's every-minute jobs" || bad "cron never ran alice's job"
AID=$(item "i['kind']=='cron' and 'cpdemo-cron-a' in i['name']")
mark=$(date '+%Y-%m-%d %H:%M:%S')
$CP startup off "$AID" --yes > $O/cron-off.txt 2>&1 && ok "job a turned off" || { bad "failed"; cat $O/cron-off.txt; }
t "line prefixed" sh -c "crontab -u alice -l | grep -qx '#ctrlpanel-off# \* \* \* \* \* touch /tmp/cpdemo-cron-a'"
t "owner alice, group crontab, mode 600" test "$(stat -c '%U %G %a' /var/spool/cron/crontabs/alice)" = "alice crontab 600"
# Wait for the next minute (10# reads "08" as decimal, not octal), clear the markers, and wait
# one more: then only the job still on can have left its marker.
s=$(date +%S); sleep $((63 - 10#$s)); rm -f /tmp/cpdemo-cron-a /tmp/cpdemo-cron-b; sleep 62
tn "job a no longer runs" test -e /tmp/cpdemo-cron-a
t "job b in the same file still runs (cron loaded the rewritten file)" test -e /tmp/cpdemo-cron-b
tn "no WRONG FILE OWNER from cron" sh -c "journalctl -u cron --since '$mark' --no-pager | grep -q WRONG"
rb; t "rollback restores the crontab exactly" sh -c "crontab -u alice -l | cmp -s - $O/cron.orig"
rm -f /tmp/cpdemo-cron-a; waitfile /tmp/cpdemo-cron-a 75 && ok "job a runs again after the rollback" || bad "job a didn't come back"
crontab -u alice -r; rm -f /tmp/cpdemo-cron-a /tmp/cpdemo-cron-b

section "cron.daily script: the executable bit decides"
$CP startup off periodic:/etc/cron.daily/dpkg --yes >/dev/null 2>&1 && ok "turned off" || bad "failed"
tn "run-parts no longer runs it" sh -c "run-parts --test /etc/cron.daily | grep -q /dpkg$"
rb; t "run-parts runs it again" sh -c "run-parts --test /etc/cron.daily | grep -q /dpkg$"

section "kernel modules at boot: a line in /etc, and a vendor file masked with /dev/null"
printf 'loop\ndummy\n' > /etc/modules-load.d/cpdemo.conf; cp /etc/modules-load.d/cpdemo.conf $O/mod.orig
$CP startup off module:/etc/modules-load.d/cpdemo.conf:dummy --yes >/dev/null 2>&1 && ok "dummy turned off" || bad "failed"
t "line prefixed (a comment for modules-load.d)" grep -qx "#ctrlpanel-off# dummy" /etc/modules-load.d/cpdemo.conf
rb; t "rollback restores the file" cmp -s /etc/modules-load.d/cpdemo.conf $O/mod.orig
rm -f /etc/modules-load.d/cpdemo.conf
mkdir -p /usr/lib/modules-load.d; echo vhost_net > /usr/lib/modules-load.d/cpdemo-vendor.conf
$CP startup off modfile:cpdemo-vendor.conf --yes >/dev/null 2>&1 && ok "vendor file turned off" || bad "failed"
t "/etc link to /dev/null" test "$(readlink /etc/modules-load.d/cpdemo-vendor.conf)" = /dev/null
$CP startup on modfile:cpdemo-vendor.conf --yes >/dev/null 2>&1 && ok "turned back on" || bad "on failed"
tn "link removed" test -L /etc/modules-load.d/cpdemo-vendor.conf
rb; t "rolling back 'on' recreates the link" test "$(readlink /etc/modules-load.d/cpdemo-vendor.conf)" = /dev/null
rb; tn "rolling back 'off' removes it" test -L /etc/modules-load.d/cpdemo-vendor.conf
rm -f /usr/lib/modules-load.d/cpdemo-vendor.conf

section "lingering and user units enabled for every user"
loginctl disable-linger alice >/dev/null 2>&1
$CP startup on linger:alice --yes >/dev/null 2>&1 && ok "lingering on" || bad "failed"
t "linger file exists" test -e /var/lib/systemd/linger/alice
rb; tn "rollback: off" test -e /var/lib/systemd/linger/alice
printf '[Unit]\nDescription=cpdemo user unit\n[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=default.target\n' > /etc/systemd/user/cpdemo-user.service
systemctl --global enable cpdemo-user.service >/dev/null 2>&1
t "listed" test -n "$(item "i['id']=='global-unit:cpdemo-user.service'")"
$CP startup off global-unit:cpdemo-user.service --yes >/dev/null 2>&1 && ok "off for every user" || bad "failed"
tn "link gone" test -e /etc/systemd/user/default.target.wants/cpdemo-user.service
rb; t "rollback: link back" test -L /etc/systemd/user/default.target.wants/cpdemo-user.service
systemctl --global disable cpdemo-user.service >/dev/null 2>&1; rm -f /etc/systemd/user/cpdemo-user.service

section "boot settings in a container (no boot loader): refused with the reason"
$CP startup param add intel_iommu=on --yes > $O/param.txt 2>&1 && bad "should refuse" || ok "parameter refused: $(head -1 $O/param.txt)"
$CP startup timeout 3 --yes > $O/timeout.txt 2>&1 && bad "should refuse" || ok "timeout refused: $(head -1 $O/timeout.txt)"

section "GRUB files with a stand-in update-grub (real GRUB isn't installed here; the files and flow are real)"
mkdir -p /etc/default/grub.d /boot/grub
printf 'GRUB_DEFAULT=0\nGRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\nGRUB_CMDLINE_LINUX=""\n' > /etc/default/grub
printf 'GRUB_CMDLINE_LINUX_DEFAULT="console=tty1 console=ttyS0"\n' > /etc/default/grub.d/50-cloudimg-settings.cfg
# A stand-in update-grub that sources the settings as Debian's grub-mkconfig does and writes
# the line it would boot with, so the test can see which file won.
cat > /usr/local/sbin/update-grub <<'STUB'
#!/bin/sh
# test stand-in: reads the settings the way grub-mkconfig does on Debian
set -e
. /etc/default/grub
for f in /etc/default/grub.d/*.cfg; do [ -e "$f" ] && . "$f"; done
printf 'linux /vmlinuz ro %s %s\nset timeout=%s\n' "$GRUB_CMDLINE_LINUX" "$GRUB_CMDLINE_LINUX_DEFAULT" "$GRUB_TIMEOUT" > /boot/grub/grub.cfg
STUB
chmod 755 /usr/local/sbin/update-grub; update-grub
cp /etc/default/grub.d/50-cloudimg-settings.cfg $O/cloud.orig; cp /etc/default/grub $O/grub.orig
$CP startup param add intel_iommu=on --yes > $O/grub-param.txt 2>&1 && ok "parameter added" || { bad "failed"; cat $O/grub-param.txt; }
t "written to the grub.d file that wins" grep -qx 'GRUB_CMDLINE_LINUX_DEFAULT="console=tty1 console=ttyS0 intel_iommu=on"' /etc/default/grub.d/50-cloudimg-settings.cfg
t "/etc/default/grub untouched" cmp -s /etc/default/grub $O/grub.orig
t "update-grub ran after the edit" grep -q "console=ttyS0 intel_iommu=on" /boot/grub/grub.cfg
rb; t "rollback restores the file" cmp -s /etc/default/grub.d/50-cloudimg-settings.cfg $O/cloud.orig
t "and runs update-grub again" sh -c "! grep -q intel_iommu /boot/grub/grub.cfg"
$CP startup param remove root --yes > $O/grub-root.txt 2>&1 && bad "root= must be refused" || ok "root= refused"
$CP startup timeout 2 --yes >/dev/null 2>&1 && ok "menu timeout set" || bad "timeout failed"
t "menu timeout 2" grep -qx "set timeout=2" /boot/grub/grub.cfg
rb; t "rollback: timeout 5" grep -qx "set timeout=5" /boot/grub/grub.cfg
# an unterminated quote: sh -n must reject the file, and the change must be undone
echo 'GRUB_BROKEN="unterminated' >> /etc/default/grub; cp /etc/default/grub $O/grub.broken
$CP startup timeout 3 --yes > $O/grub-broken.txt 2>&1 && bad "sh -n should fail on a broken file" || ok "sh -n check failed, change undone"
t "file left as it was" cmp -s /etc/default/grub $O/grub.broken
rm -rf /etc/default/grub /etc/default/grub.d /boot/grub /usr/local/sbin/update-grub

section "JSON and audit trail"
t "startup --json parses" sh -c "$CP startup --json | python3 -c 'import json,sys; json.load(sys.stdin)'"
t "startup boot --json parses" sh -c "$CP startup boot --json | python3 -c 'import json,sys; json.load(sys.stdin)'"
t "startup changes are in the journal" sh -c "journalctl -t ctrlpanel --no-pager | grep -q 'cpdemo.service'"

section "SSH socket: ctrlpanel killed before confirming; the timer restores SSH by itself (waits 3 minutes)"
# A FIFO opened read-write on fd 3 never reaches end of file: ctrlpanel waits for an answer
# until timeout kills it with SIGKILL, and only the revert timer is left to restore SSH.
rm -f /tmp/cpfifo; mkfifo /tmp/cpfifo; exec 3<>/tmp/cpfifo
timeout -s KILL 8 $CP startup disable ssh.socket --now --yes <&3 > $O/ssh-killed.txt 2>&1
exec 3>&-; rm -f /tmp/cpfifo
t "ssh.socket stopped while unconfirmed" test "$(ac ssh.socket)" = inactive
T=$(systemctl list-timers --all --no-legend | grep -o 'ctrlpanel-startup-revert-[0-9]*.timer' | head -1)
[ -n "$T" ] && ok "revert timer $T is waiting" || bad "no revert timer"
tn "port 22 closed while unconfirmed" port22
sleep 185
t "the timer re-enabled and restarted ssh.socket" test "$(en ssh.socket) $(ac ssh.socket)" = "enabled active"
t "port 22 answers again (socket activation)" port22

systemctl disable --now cpdemo.service >/dev/null 2>&1; rm -f /usr/local/lib/systemd/system/cpdemo.service /etc/xdg/autostart/cpdemo.desktop /home/alice/.config/autostart/cpdemo.desktop; systemctl daemon-reload
echo; echo "RESULT: $PASS passed, $FAIL failed"
