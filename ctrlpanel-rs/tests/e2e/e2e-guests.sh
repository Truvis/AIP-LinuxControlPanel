#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# End-to-end tests on Ubuntu 26.10 (systemd 261) in nspawn: VMs and containers that start at
# boot (Docker, Podman, Podman quadlets, libvirt's LXC driver, LXC), at jobs, anacron, GRUB's
# default entry, and the systemd 261 cases (no SysV or rc-local generators).
# Each test changes something through the CLI, checks the effect with the manager's own tools
# (and, where it can, by restarting the thing that starts guests at boot), rolls back, and
# checks the original state. Run setup-guests.sh first: it builds the local image and the LXC,
# libvirt and quadlet fixtures these tests use.
# Helpers: t DESC CMD... passes when the command succeeds, tn when it fails; rb rolls back the
# newest change; apply and refuse run a change that should go through or be refused; item and
# state_of look items up in `startup --json`; running and policy ask docker or podman about a
# container.
CP=/work/ctrlpanel
PASS=0; FAIL=0
ok()   { echo "  ok    $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
t()    { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
tn()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
section() { echo; echo "== $*"; }
O=/work/out/guests; mkdir -p $O
rb() { $CP rollback latest --yes > $O/last-rollback.txt 2>&1 || { bad "rollback failed"; cat $O/last-rollback.txt; }; }
# field of a guest from `ctrlpanel startup guests --json`
gf() { $CP startup guests --json | python3 -c "import json,sys; d=json.load(sys.stdin); m=[g for g in d['guests'] if g['id']=='$1']; print(m[0]['$2'] if m else 'MISSING')"; }
notes() { $CP startup guests --json | python3 -c "import json,sys; print(' | '.join(json.load(sys.stdin)['notes']))"; }
item() { $CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); m=[i for i in d['autostart']+d['scheduled'] if $1]; print(m[0]['id'] if m else '')"; }
state_of() { $CP startup --json | python3 -c "import json,sys; d=json.load(sys.stdin); print([i['state'] for i in d['autostart']+d['scheduled'] if i['id']=='$1'][0])"; }
apply() { local f=$1; shift; $CP "$@" --yes > $O/$f.txt 2>&1 && ok "applied: $*" || { bad "failed: $*"; cat $O/$f.txt; }; }
refuse() { local f=$1; shift; $CP "$@" --yes > $O/$f.txt 2>&1 && bad "should be refused: $*" || ok "refused: $(head -1 $O/$f.txt)"; }
running() { "$1" inspect -f '{{.State.Running}}' "$2" 2>/dev/null; }
policy() { "$1" inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$2" 2>/dev/null; }
systemctl --version | head -1; $CP --version

section "Docker: restart policy, checked by restarting docker.service (what happens at boot)"
docker rm -f cp-run cp-held cp-fresh >/dev/null 2>&1
# Three containers: one running with no policy, one unless-stopped then stopped by hand, and
# one created but never started (Docker won't start that one at boot).
docker run -d --name cp-run --network none --restart=no local/sleep:2 /usr/bin/sleep infinity >/dev/null
docker run -d --name cp-held --network none --restart=unless-stopped local/sleep:2 /usr/bin/sleep infinity >/dev/null
docker stop -t 1 cp-held >/dev/null
docker create --name cp-fresh --network none --restart=always local/sleep:2 /usr/bin/sleep infinity >/dev/null
t "listed: cp-run off" test "$(gf docker:cp-run autostart)" = False
t "cp-held: unless-stopped but stopped by hand, so off" test "$(gf docker:cp-held autostart)" = False
t "cp-fresh: never ran, so off and not changeable" test "$(gf docker:cp-fresh autostart) $(gf docker:cp-fresh changeable)" = "False False"
refuse dk-fresh startup guest on docker:cp-fresh
apply dk-on startup guest on docker:cp-run
t "policy now always" test "$(policy docker cp-run)" = always
t "listed: cp-run on" test "$(gf docker:cp-run autostart)" = True
# restarting the daemon is what a boot does to containers: it starts the ones its policies say
systemctl restart docker.service; sleep 3
t "after a docker.service restart, cp-run is running again" test "$(running docker cp-run)" = true
t "cp-held stayed stopped (unless-stopped, stopped by hand)" test "$(running docker cp-held)" = false
rb; t "rollback: policy no" test "$(policy docker cp-run)" = no
systemctl restart docker.service; sleep 3
t "after a restart, cp-run stays stopped" test "$(running docker cp-run)" = false
apply dk-held startup guest on docker:cp-held
t "cp-held: policy always" test "$(policy docker cp-held)" = always
systemctl restart docker.service; sleep 3
t "after a restart, cp-held is running" test "$(running docker cp-held)" = true
rb; t "rollback: unless-stopped again" test "$(policy docker cp-held)" = unless-stopped
docker stop -t 1 cp-held >/dev/null
# the container's own policy is on but the daemon doesn't start at boot: only enabling it helps
docker update --restart=always cp-run >/dev/null; systemctl disable docker.service >/dev/null 2>&1
t "docker.service off: listed as off because docker.service is disabled" sh -c "$CP startup guests --json | grep -q 'off: docker.service is disabled'"
t "  and not counted as starting at boot" test "$(gf docker:cp-run autostart)" = False
apply dk-svc startup guest on docker:cp-run
t "the plan only enabled docker.service" sh -c "grep -q 'systemctl enable docker.service' $O/dk-svc.txt && ! grep -q 'docker update' $O/dk-svc.txt"
t "docker.service enabled" systemctl is-enabled --quiet docker.service
rb; tn "rollback: docker.service disabled again" systemctl is-enabled --quiet docker.service
systemctl enable docker.service >/dev/null 2>&1; docker update --restart=no cp-run >/dev/null
docker rm -f cp-run cp-held cp-fresh >/dev/null 2>&1

section "Podman: restart policy and podman-restart.service (what starts them at boot)"
# crun, without cgroups, so the container runs inside this nspawn container
PR="podman --runtime crun"
podman rm -f pm-run pm-fresh >/dev/null 2>&1
$PR run -d --name pm-run --network none --cgroups=disabled --restart=no localhost/sleep:2 /usr/bin/sleep infinity >/dev/null
podman create --name pm-fresh --network none --restart=always localhost/sleep:2 /usr/bin/sleep infinity >/dev/null
systemctl disable podman-restart.service >/dev/null 2>&1
t "listed: pm-run off" test "$(gf podman:pm-run autostart)" = False
t "pm-fresh: never ran, so off" test "$(gf podman:pm-fresh autostart) $(gf podman:pm-fresh changeable)" = "False False"
apply pm-on startup guest on podman:pm-run
t "policy always" test "$(policy podman pm-run)" = always
t "podman-restart.service enabled by the same plan" systemctl is-enabled --quiet podman-restart.service
t "Podman's own boot filter selects it" sh -c "podman ps -a --filter should-start-on-boot=true --format '{{.Names}}' | grep -qx pm-run"
podman stop -t 1 pm-run >/dev/null 2>&1
systemctl restart podman-restart.service; sleep 2
t "podman-restart.service started it (as at boot)" test "$(running podman pm-run)" = true
rb; t "rollback: policy no" test "$(policy podman pm-run)" = no
tn "rollback: podman-restart.service disabled" systemctl is-enabled --quiet podman-restart.service
podman stop -t 1 pm-run >/dev/null 2>&1; systemctl restart podman-restart.service; sleep 2
t "podman-restart.service leaves it stopped" test "$(running podman pm-run)" = false
podman rm -f pm-run pm-fresh >/dev/null 2>&1; systemctl stop podman-restart.service

section "Podman quadlets: [Install] lines, checked in the generator's output"
Q=/etc/containers/systemd
printf '[Container]\nImage=localhost/sleep:2\nExec=/usr/bin/sleep infinity\n' > $Q/qweb.container
cp $Q/qweb.container $O/qweb.orig; cp $Q/sub/deep.container $O/deep.orig; systemctl daemon-reload
# where the quadlet generator puts the boot links it makes
W=/run/systemd/generator/multi-user.target.wants
t "listed: deep.container in a subdirectory, on" test "$(gf quadlet:$Q/sub/deep.container autostart)" = True
t "ServiceName= followed: named.container is renamed.service" sh -c "$CP startup guests --json | grep -q 'renamed.service'"
t "[Install] in a drop-in: on, and not changeable" test "$(gf quadlet:$Q/dropped.container autostart) $(gf quadlet:$Q/dropped.container changeable)" = "True False"
t "template with DefaultInstance=: on" test "$(gf quadlet:$Q/tpl@.container autostart)" = True
refuse q-drop startup guest off quadlet:$Q/dropped.container
t "qweb off, no boot link" sh -c "test \"$(gf quadlet:$Q/qweb.container autostart)\" = False && test ! -e $W/qweb.service"
apply q-on startup guest on quadlet:$Q/qweb.container
t "[Install] WantedBy=multi-user.target added" grep -qx "WantedBy=multi-user.target" $Q/qweb.container
t "daemon-reload ran: the generator made the boot link" test -L $W/qweb.service
rb; t "rollback: the file is byte-identical" cmp -s $Q/qweb.container $O/qweb.orig
t "  and the boot link is gone" test ! -e $W/qweb.service
apply q-off startup guest off quadlet:$Q/sub/deep.container
t "deep: WantedBy commented with the ctrlpanel prefix" grep -q "^#ctrlpanel-off# WantedBy=multi-user.target" $Q/sub/deep.container
t "deep: boot link gone" test ! -e $W/deep.service
rb; t "rollback: deep byte-identical and linked" sh -c "cmp -s $Q/sub/deep.container $O/deep.orig && test -L $W/deep.service"
rm -f $Q/qweb.container; systemctl daemon-reload

section "libvirt (LXC driver): virsh autostart"
virsh -c lxc:///system dominfo cpbox >/dev/null 2>&1 || bad "the cpbox domain is missing (setup)"
t "listed: cpbox off" test "$(gf libvirt-lxc:cpbox autostart)" = False
apply lv-on startup guest on libvirt-lxc:cpbox
t "virsh dominfo: Autostart enable" sh -c "virsh -c lxc:///system dominfo cpbox | grep -q 'Autostart:.*enable'"
t "autostart link exists" test -L /etc/libvirt/lxc/autostart/cpbox.xml
rb; t "rollback: Autostart disable" sh -c "virsh -c lxc:///system dominfo cpbox | grep -q 'Autostart:.*disable'"
cp /etc/default/libvirt-guests $O/lg.orig; echo 'ON_BOOT=start' >> /etc/default/libvirt-guests
t "libvirt-guests ON_BOOT=start is noted" sh -c "$CP startup guests --json | grep -q 'ON_BOOT=start'"
cp $O/lg.orig /etc/default/libvirt-guests
tn "  and not with the default (ignore)" sh -c "$CP startup guests --json | grep -q 'ON_BOOT=start'"

section "LXC: lxc.start.auto, boot groups and order, checked with lxc-autostart -L"
# lxc-autostart -L lists what would start at boot, in order, for the default BOOTGROUPS
L="lxc-autostart -L -g onboot,"
cp /var/lib/lxc/alpha/config $O/alpha.orig
t "alpha, bravo, delta on; charlie (group web) off" test "$(gf lxc:alpha autostart)$(gf lxc:bravo autostart)$(gf lxc:delta autostart)$(gf lxc:charlie autostart)" = TrueTrueTrueFalse
t "lxc-autostart agrees: charlie isn't started" sh -c "! $L | grep -q '^charlie '"
refuse lx-charlie startup guest on lxc:charlie
grep -q "BOOTGROUPS" $O/lx-charlie.txt && ok "  and says why (BOOTGROUPS)" || bad "no reason given"
apply lx-off startup guest off lxc:alpha
t "lxc-autostart no longer starts alpha" sh -c "! $L | grep -q '^alpha '"
rb; t "rollback: config byte-identical, alpha started again" sh -c "cmp -s /var/lib/lxc/alpha/config $O/alpha.orig && $L | grep -q '^alpha '"
apply lx-order startup order lxc:alpha 0
t "order 0: alpha now starts before bravo" sh -c "$L | grep -v '^delta' | head -1 | grep -q '^alpha '"
rb; t "rollback: bravo first again" sh -c "$L | grep -v '^delta' | head -1 | grep -q '^bravo '"
cp /etc/default/lxc $O/lxcdef.orig; sed -i 's/^BOOTGROUPS=.*/BOOTGROUPS="onboot,web,"/' /etc/default/lxc
t "BOOTGROUPS with web: charlie now on" test "$(gf lxc:charlie autostart)" = True
cp $O/lxcdef.orig /etc/default/lxc

section "at jobs: held and restored, checked with atq and by the job running"
rm -f /tmp/at-ran
# a job due in a minute: held, it must not run; released, atd runs it at once (it is late)
echo "touch /tmp/at-ran" | at now + 1 minute 2> $O/at-submit.txt
JOB=$(atq | awk '{print $1}' | tail -1)
AT=$(item "i['kind']=='at-job' and 'at-ran' in i['name']")
t "listed (id $AT)" test -n "$AT"
apply at-off startup off "$AT"
tn "atq no longer lists job $JOB" sh -c "atq | awk '{print \$1}' | grep -qx $JOB"
echo "  (waiting 75 s, past the job's time)"; sleep 75
t "a held job doesn't run" test ! -e /tmp/at-ran
rb; t "rollback: the job is back in the spool, nothing left held" sh -c "test -z \"\$(ls -A /var/spool/cron/atjobs/.ctrlpanel-held 2>/dev/null)\""
for i in $(seq 1 30); do [ -e /tmp/at-ran ] && break; sleep 1; done
t "and atd, woken by the HUP, runs the overdue job" test -e /tmp/at-ran

section "anacron: a job line turned off and on, checked by running anacron"
cp /etc/anacrontab $O/anacrontab.orig
# a daily job with no delay; anacron -f -n -d runs it now, in the foreground, if it is there
printf '1\t0\tcptest\ttouch /tmp/anacron-ran\n' >> /etc/anacrontab
rm -f /tmp/anacron-ran /var/spool/anacron/cptest
AN=$(item "i['kind']=='anacron' and 'anacron-ran' in i['name']")
t "listed (id $AN)" test -n "$AN"
apply an-off startup off "$AN"
t "anacron -T accepts the file" anacron -T
anacron -f -n -d cptest > $O/anacron-off.txt 2>&1
t "anacron doesn't know the job while it's off" test ! -e /tmp/anacron-ran
rb; anacron -f -n -d cptest > $O/anacron-on.txt 2>&1
t "rollback: anacron runs it" test -e /tmp/anacron-ran
cp $O/anacrontab.orig /etc/anacrontab; rm -f /var/spool/anacron/cptest /tmp/anacron-ran

section "GRUB default entry: saved_entry with GRUB_DEFAULT=saved (real grub-common, stub menu)"
mkdir -p /boot/grub /etc/default/grub.d
# grub-editenv probes the device under /boot/grub/grubenv (for its btrfs environment block),
# and this container can't see /dev/vda: a stand-in lets the probe find "unknown filesystem"
# and write the file normally, as on a real ext4 host.
truncate -s 4M /tmp/fakevda; ln -sf /tmp/fakevda /dev/vda
cp /etc/default/grub $O/grub.orig 2>/dev/null
cat > /boot/grub/grub.cfg <<'CFG'
set default="${saved_entry}"
menuentry 'Ubuntu' --class ubuntu $menuentry_id_option 'gnulinux-simple-1234' {
	linux /boot/vmlinuz root=UUID=1234 ro quiet splash
}
submenu 'Advanced options for Ubuntu' $menuentry_id_option 'gnulinux-advanced-1234' {
	menuentry 'Ubuntu, with Linux 6.17.0-5-generic' --class ubuntu $menuentry_id_option 'gnulinux-6.17.0-5-generic-advanced-1234' {
		linux /boot/vmlinuz-6.17.0-5-generic root=UUID=1234 ro quiet splash
	}
	menuentry 'Ubuntu, with Linux 6.17.0-5-generic (recovery mode)' --class ubuntu $menuentry_id_option 'gnulinux-6.17.0-5-generic-recovery-1234' {
		linux /boot/vmlinuz-6.17.0-5-generic root=UUID=1234 ro recovery nomodeset
	}
}
menuentry 'UEFI Firmware Settings' $menuentry_id_option 'uefi-firmware' {
	fwsetup
}
CFG
printf 'GRUB_DEFAULT=saved\nGRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\nGRUB_CMDLINE_LINUX=""\n' > /etc/default/grub
grub-editenv /boot/grub/grubenv create
$CP startup entries > $O/entries.txt 2>&1
t "entries listed, the submenu's included" grep -q "Advanced options for Ubuntu > Ubuntu, with Linux 6.17.0-5-generic (recovery mode)" $O/entries.txt
t "  entry 1 is the default while saved_entry is unset" sh -c "grep -A0 '^   1 ' $O/entries.txt | grep -q default"
# A pending grub-reboot (next_entry) must survive a change of the default. Without /dev/vda the
# next grub-editenv fails, and ctrlpanel must report that rather than claim success.
grub-editenv /boot/grub/grubenv set next_entry=uefi-firmware
rm -f /dev/vda; cp /boot/grub/grubenv $O/grubenv.orig
refuse gr-fail startup default 3
t "  grub-editenv's error is reported (grub-set-default would have exited 0)" grep -q "canonical path" $O/gr-fail.txt
t "  grubenv unchanged" cmp -s /boot/grub/grubenv $O/grubenv.orig
ln -sf /tmp/fakevda /dev/vda
apply gr-def startup default 3
t "grubenv: saved_entry is the recovery entry's id path" sh -c "grub-editenv /boot/grub/grubenv list | grep -qx 'saved_entry=gnulinux-advanced-1234>gnulinux-6.17.0-5-generic-recovery-1234'"
t "listed as the default now" sh -c "$CP startup entries | grep '^   3 ' | grep -q default"
t "a pending grub-reboot (next_entry) is left alone" sh -c "grub-editenv /boot/grub/grubenv list | grep -qx next_entry=uefi-firmware"
rb; t "rollback: saved_entry unset again" sh -c "! grub-editenv /boot/grub/grubenv list | grep -q saved_entry"
grub-set-default 1
apply gr-def2 startup default gnulinux-simple-1234
rb; t "rollback restores the earlier saved_entry=1" sh -c "grub-editenv /boot/grub/grubenv list | grep -qx 'saved_entry=1'"
refuse gr-bad startup default 9
cat > /usr/local/sbin/update-grub <<'STUB'
#!/bin/sh
# test stand-in for update-grub: records the default it was run with
. /etc/default/grub
echo "default=$GRUB_DEFAULT" > /boot/grub/stub-ran
STUB
chmod 755 /usr/local/sbin/update-grub
printf 'GRUB_DEFAULT=0\nGRUB_TIMEOUT=5\n' > /etc/default/grub; cp /etc/default/grub $O/grub0.orig; rm -f /boot/grub/stub-ran
apply gr-def0 startup default 2
t "GRUB_DEFAULT=0 mode: the menu path is written to /etc/default/grub" grep -qx 'GRUB_DEFAULT="gnulinux-advanced-1234>gnulinux-6.17.0-5-generic-advanced-1234"' /etc/default/grub
t "  and update-grub ran" grep -q "gnulinux-advanced-1234>" /boot/grub/stub-ran
rb; t "rollback: /etc/default/grub byte-identical" cmp -s /etc/default/grub $O/grub0.orig
rm -f /usr/local/sbin/update-grub /boot/grub/stub-ran /boot/grub/grub.cfg /boot/grub/grubenv /dev/vda /tmp/fakevda
[ -e $O/grub.orig ] && cp $O/grub.orig /etc/default/grub

section "systemd 261: SysV scripts aren't run (no sysv generator)"
cat > /etc/init.d/cplegacy <<'SH'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          cplegacy
# Required-Start:    $remote_fs
# Required-Stop:     $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: ctrlpanel test init script
### END INIT INFO
exit 0
SH
# an S link in rc2.d is what would have started it at boot under SysV
chmod 755 /etc/init.d/cplegacy; ln -sf ../init.d/cplegacy /etc/rc2.d/S01cplegacy
SV=$(item "i['kind']=='sysv-script' and 'cplegacy' in i['name']")
t "listed (id $SV)" test -n "$SV"
t "  as not run by this systemd" sh -c "$CP startup --json | python3 -c \"import json,sys; d=json.load(sys.stdin); i=[i for i in d['autostart'] if i['id']=='$SV'][0]; sys.exit(0 if not i['enabled'] else 1)\""
refuse sv-on startup on "$SV"
rm -f /etc/rc2.d/S01cplegacy /etc/init.d/cplegacy

section "systemd 261: /etc/rc.local through a ctrlpanel rc-local.service"
printf '#!/bin/sh\ntouch /tmp/rclocal-ran\nexit 0\n' > /etc/rc.local; chmod 755 /etc/rc.local; rm -f /tmp/rclocal-ran
t "listed as off: systemd 260+ doesn't run it" sh -c "test \"$(state_of rc-local)\" = \"off (systemd 260+)\""
apply rc-on startup on rc-local
t "rc-local.service written and enabled" systemctl is-enabled --quiet rc-local.service
systemctl start rc-local.service
t "the unit runs /etc/rc.local" test -e /tmp/rclocal-ran
systemctl stop rc-local.service
rb; t "rollback: unit gone" sh -c "test ! -e /etc/systemd/system/rc-local.service && ! systemctl is-enabled --quiet rc-local.service 2>/dev/null"
rm -f /etc/rc.local /tmp/rclocal-ran

echo; echo "passed $PASS, failed $FAIL"
[ $FAIL -eq 0 ]
