#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# --dry-run changes nothing: every command that changes something, or writes a file on the side (the
# history of the network tests, a capture, the opt-out of autostart), run with --dry-run as root in a
# booted container; the files, accounts, packages, units, firewall rules, addresses, mounts and the
# journal are the same after each group as before it. src/doc_tests.rs checks that each command that
# docs/OPTIONS.md gives a --dry-run is in the list below, except `power` and `system timezone`: a
# mistake in one of those would reach the machine under the container, whose clock it shares.
#   sh e2e-dryrun.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
# In a mount namespace where /proc/sys and /sys are read-only: the kernel's settings are the host's
# too, and a dry run that did write one must fail here instead.
if [ -z "${CP_DRY_NS:-}" ]; then
    exec env CP_DRY_NS=1 unshare -m sh -c 'mount --make-rprivate / && mount --bind /proc/sys /proc/sys && mount -o remount,bind,ro /proc/sys && mount -o remount,bind,ro /sys && exec sh "$0" "$@"' "$0" "$CP"
fi
if touch /proc/sys/kernel/hostname 2>/dev/null; then echo "  FAIL  /proc/sys is writable here: not run"; echo "passed 0, failed 1"; exit 1; fi
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
T=$(mktemp -d /run/cpdry.XXXXXX)
# a home of its own, in the snapshot: what is kept in ~/.config shows as a new file
export HOME=/root/cpdry-home XDG_CONFIG_HOME= XDG_CACHE_HOME=
rm -rf "$HOME"; mkdir -p "$HOME" /srv/cpdry
printf 'a certificate? no\n' > "$T/ca.pem"
printf '{"ctrlpanel_profile":1,"name":"cpdry","host":"h","created":"2026-01-01","tuning":{"net.core.somaxconn":"8192"}}\n' > "$T/p.json"
sleep 3600 & victim=$!
# flatpak makes its directory in a home the first time it lists anything
command -v flatpak >/dev/null && flatpak remotes >/dev/null 2>&1
unit=cron.service; [ -e /usr/lib/systemd/system/crond.service ] && unit=crond.service
systemctl cat $unit >/dev/null 2>&1 || unit=systemd-journald.service
iface=$(ip -o route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1); iface=${iface:-lo}

# What a command could have changed. Sizes and times of the logs and of systemd's own state change by
# themselves, so there only the names count; a file made and removed again leaves its mark on /tmp only.
# Left out: what the system's own tools leave behind when they are only asked something (nginx -T an
# empty /run/nginx.pid, ufw and semanage their lock, dnf its cache, log and opened history, rpm its
# database's shared memory), and /run/sshd, which the audit makes as systemd does, since sshd -T won't
# answer without it.
state() {
    find /etc /usr/local /root /home /boot /srv /opt /mnt /media /tmp /var -xdev \( -path /var/log -o -path /var/lib/systemd -o -path '/tmp/systemd-private-*' -o -path '/var/tmp/systemd-private-*' -o -path /var/cache/dnf -o -path /var/cache/libdnf5 -o -path /var/lib/dnf/repos -o -name 'semanage.*.LOCK' -o -name 'rpmdb.sqlite-*' -o -path '/var/lib/rpm/__db.*' -o -path '/var/lib/dnf/history.sqlite*' -o -path /var/lib/docker -o -path /var/lib/containerd \) -prune -o -printf '%p\t%y\t%m\t%u:%g\t%s\t%T@\t%l\n' 2>/dev/null | grep -vE '^(/etc|/tmp|/var/tmp)	d	' | sort
    find /var/log /var/lib/systemd -xdev -printf '%p\t%y\t%m\t%u:%g\n' 2>/dev/null | grep -vE '/journal/|/dnf' | sort
    find /run -xdev -maxdepth 2 \( -path "$T" -o -path /run/systemd -o -path /run/udev -o -path /run/user -o -path /run/nginx.pid -o -path /run/ufw.lock -o -path /run/sshd \) -prune -o -printf '%p\t%y\t%m\n' 2>/dev/null | sort
    systemctl list-unit-files --no-legend --no-pager 2>/dev/null | awk '$2 != "transient" { print "unit file", $1, $2 }' | sort
    systemctl list-units --all --no-legend --no-pager --plain --type=service,socket,timer,mount,swap 2>/dev/null | awk '{ print "unit", $1, $3, $4 }' | grep -vE 'session-|user@|user-runtime|run-|systemd-(hostnamed|localed|timedated|tmpfiles-clean|pcrlogin@)|dpkg-db-backup|apt-daily|dnf-makecache|sysstat' | sort
    ip -o addr 2>/dev/null | sed 's/valid_lft.*//'; ip route; ip -o link | sed 's/ qlen.*//'
    nft list ruleset 2>/dev/null | sed 's/counter packets [0-9]* bytes [0-9]*//'; iptables-save 2>/dev/null | grep -v '^[#:]'
    dpkg-query -W 2>/dev/null; rpm -qa 2>/dev/null | sort; pacman -Q 2>/dev/null
    grep -v ' /run/' /proc/self/mounts; cat /proc/swaps; uname -n
    echo "messages from ctrlpanel: $(journalctl -q --no-pager -t ctrlpanel -o cat 2>/dev/null | wc -l)"
    ps -o pid=,ni=,cls=,stat= -p $victim 2>/dev/null | sed 's/[+sl]*$//'
}

# One command per line. The first word is the group: the state is compared after each group. Words are
# split at spaces, as nothing here needs quoting. A name that isn't here is refused, which is fine: it
# mustn't change anything either.
cat > "$T/list" <<LIST
fix ssh-root-login
fix acct-umask net-rp-filter
fix --failed
rollback latest
rollback 20200101T000000Z-none
profile export cpdry
profile load $T/p.json
profile load $T/p.json firewall
tune apply
tune set net.core.somaxconn 8192
tune profile throughput
tune buffers 1000 40
sshkey add root ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEmhJIweP+oCIdLjx5WLQ0Ye+9HbSP/gRjIDk3UWUQH9 cpdry
sshkey remove root SHA256:0CplZWvh7mY5pho5XIPHnxfjxJ2vmwxQAdz5yP/YfjM
sshkey fix root
sshkey new root ed25519 id_cpdry
sshkey import root id_cpdry
sshkey export root id_cpdry /root/id_cpdry_copy
sshkey passphrase root id_cpdry
sshkey delete root id_cpdry
ca trust $T/ca.pem
ca untrust $T/ca.pem
mac bool httpd_can_network_connect on
mac mode enforcing
mac mode permissive
mac profile cpdry complain
mac new-profile cpdry /usr/bin/true
mac port add http_port_t tcp 8099
mac port remove http_port_t tcp 8099
mac fcontext add /srv/cpdry httpd_sys_content_t
mac fcontext set /srv/cpdry httpd_sys_content_t
mac fcontext remove /srv/cpdry
mac permissive add httpd_t
mac permissive remove httpd_t
mac module enable cpdry
mac module disable cpdry
mac module remove cpdry
mac module install $T/ca.pem
mac lsm set landlock,lockdown,yama
mac lsm reset
swap add /srv/cpdry/swapfile 64M
disk table /dev/cpnone gpt
disk part /dev/cpnone all linux
disk format /dev/cpnone1 ext4
disk delete /dev/cpnone1
disk mount /dev/cpnone1 /srv/cpdry --boot
disk umount /srv/cpdry
disk remount /
pv add /dev/cpnone1
pv remove /dev/cpnone1
vg add cpdry /dev/cpnone1
vg extend cpdry /dev/cpnone1
vg remove cpdry
lv add cpdry data 1G
lv remove cpdry/data
lv grow cpdry/data 1G
container start cpdry
container stop cpdry
container restart cpdry
container policy cpdry always
container rm cpdry
system hostname cpdry
system ntp on
system ntp off
system locale C.UTF-8
system keymap us
system restart-services
proc signal $victim TERM
proc signal $victim STOP
proc set $victim nice 5 oom 100
cleanup run pkg-cache
cleanup run orphans
cleanup run old-kernels
cleanup run journal
cleanup run tmp
cleanup run crash-dumps
cleanup run rotated-logs
cleanup run containers
cleanup run journal-size
cleanup run dpkg-configs
cleanup run flatpak-unused
cleanup run thumbnails
cleanup run dev-caches
cleanup run trash
startup enable $unit --now
startup disable $unit --now
startup mask $unit
startup unmask $unit
startup on $unit
startup off $unit
startup target multi-user
startup target graphical
startup timeout 3
startup param add quiet
startup param remove quiet
startup default 1
startup guest on docker:cpdry
startup guest off docker:cpdry
startup order lxc:cpdry 5
apps check ssh
apps check sshd
apps edit ssh /etc/ssh/sshd_config
apps reload ssh
apps reload sshd
apps act nginx reload
apps setup nginx status-page
net set $iface static 192.0.2.9/24 gw 192.0.2.1
net add cpdry0 dhcp
net edit $iface
net remove $iface
net bridge cpdry0 none
net bond cpdry1 $iface none
net up $iface
net down $iface
net diagnose $iface
net speed size small
net path 127.0.0.1
net compare
net lan serve port 5299
net lan 127.0.0.1 port 5299
net monitor on
net monitor off
net monitor keep 9
net monitor prometheus on
net monitor prometheus off
net monitor textfile /srv/cpdry
net alerts add rate $iface rx above 100 for 5
net alerts remove 1
net sample
net capture any seconds 1 write /srv/cpdry/x.pcap
net connections
net connections watch seconds 1
net geoip update
net geoip remove
net whois 192.0.2.1
user add cpdry shell /bin/sh admin
user del nobody
user groups nobody none
user shell nobody /bin/sh
user lock nobody
user unlock nobody
user reset nobody
group add cpdry
group del nogroup
fstab add tmpfs /srv/cpdry tmpfs --now
fstab remove /srv/cpdry
fstab edit
fstab mount /srv/cpdry
fstab umount /srv/cpdry
pkg install bc
pkg install /srv/cpdry/none.deb
pkg remove tzdata
pkg recommended install
pkg hold tzdata
pkg unhold tzdata
pkg repo off main
pkg repo on universe
pkg repo refresh docker
pkg refresh
pkg upgrade
pkg upgrade security
pkg repair
flatpak remote-add flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak remote-delete flathub
flatpak install flathub org.example.Cpdry
flatpak remove org.example.Cpdry
flatpak update
flatpak unused
autofs add-dir /cpdry cpdry
autofs add /cpdry data nfs:srv:/data
autofs add-direct /srv/cpdry srv:/data
autofs remove /cpdry
autofs start
raid check md0
raid repair md0
raid idle md0
raid remove md0 /dev/cpnone1
raid add md0 /dev/cpnone1
raid conf
raid monitor
raid schedule
btrfs scrub /srv
btrfs scrub-cancel /srv
btrfs balance /srv
btrfs snapshot /srv cpdry
btrfs delete /srv/cpdry
btrfs reset /srv
backups run cpdry
backups enable cpdry
backups disable cpdry
logs forward add 192.0.2.1:514 udp
logs forward remove journal
logs forward upload https://192.0.2.1:19532
logs forward test
shares nfs add /srv/cpdry 192.0.2.0/24 ro
shares nfs remove /srv/cpdry
shares smb add cpdry /srv/cpdry ro guest
shares smb remove cpdry
shares smb password root
shares mount nfs 192.0.2.1:/data /srv/cpdry
shares mount smb //192.0.2.1/data /srv/cpdry guest
shares unmount /srv/cpdry
shares remount /srv/cpdry
netdisk nbd connect 192.0.2.1 data
netdisk nbd disconnect nbd0
netdisk iscsi login 192.0.2.1 iqn.2026-01.example:cpdry
netdisk iscsi logout iqn.2026-01.example:cpdry
netdisk boot nbd0 off
netdisk up nbd0
netdisk down nbd0
ldap join ldap.example dc=example,dc=com
ldap leave cpdry
ldap flush
fw setup
fw add allow 8443 tcp
fw edit 1 deny 8443 tcp
fw edit 1 as allow 8443/tcp
fw delete 1
fw preset web
fw preset listening only
fw forward add tcp 8443 192.0.2.9:443
fw forward remove tcp 8443 192.0.2.9:443
fw masquerade add $iface
fw masquerade remove $iface
fw ipforward on
fw ipforward off
fw unban sshd 192.0.2.9
service limits $unit memory 512M
service start $unit
service stop $unit
service restart $unit
preload off
controls install fail2ban
controls auditd pick 30-stig.rules
controls auditd watch /etc/cpdry
controls auditd rule add -- -w /etc/cpdry -p wa
controls auditd rule remove cpdry
controls auditd add 30-stig.rules
controls auditd get-samples
controls auditd stig
controls auditd privileged
controls auditd syscalls-on
controls auditd remove cpdry.rules
controls fail2ban on sshd
controls fail2ban off sshd
controls fail2ban unban sshd 192.0.2.9
controls aide check
controls aide update
autostart on root
autostart on all
autostart off
autostart me off
autostart me on
smart test cpnone short
smart abort cpnone
smart on cpnone
troubleshoot history on
troubleshoot history off
troubleshoot history every 5
troubleshoot history keep 9
investigate collect /var/tmp case cpdry
settings set logind.HandleLidSwitch ignore
settings default login.UMASK
modules block dummy
modules unblock dummy
modules load dummy
modules unload dummy
modules add dummy --now --boot
LIST

n=0 previewed=0
# a group's commands, then the state against the one before it
compare() {
    [ -n "$group" ] || return 0
    state > "$T/after"
    if diff "$T/before" "$T/after" > "$T/diff"; then ok "$group: nothing changed"; else
        bad "$group changed something"; grep '^[<>]' "$T/diff" | head -8 | cut -c1-200 | sed 's/^/          | /'
    fi
    mv "$T/after" "$T/before"
}
state > "$T/before"
# the state itself must hold still, or the comparisons mean nothing
sleep 2; state > "$T/after"
if diff "$T/before" "$T/after" > "$T/diff"; then ok "the state holds still by itself"; else bad "the state changes by itself"; head -8 "$T/diff" | cut -c1-200; fi
group=
exec 3< "$T/list"
while read -r line <&3; do
    if [ "${line%% *}" != "$group" ]; then compare; group=${line%% *}; fi
    n=$((n + 1))
    # the options go first: a rule after -- must stay an argument. EDITOR=true leaves a file as it is.
    # shellcheck disable=SC2086
    EDITOR=true VISUAL=true timeout -k 5 90 "$CP" --dry-run $line < /dev/null > "$T/out" 2>&1; rc=$?
    if [ $rc -gt 2 ] || grep -q "panicked" "$T/out" || ! [ -s "$T/out" ]; then
        bad "$line --dry-run: exit $rc$(head -2 "$T/out" | sed 's/^/: /')"
    fi
    if [ $rc -eq 0 ]; then previewed=$((previewed + 1)); else echo "        refused: $line: $(tail -1 "$T/out" | cut -c1-140)"; fi
done
compare
if [ $previewed -gt 60 ]; then ok "$n commands, $previewed previewed, the rest refused"; else bad "only $previewed of $n commands got as far as a preview"; fi
# what would send traffic, wait or write says so, at once
for c in "net speed size small" "net lan serve port 5299" "net lan 192.0.2.1" "net capture any write /srv/cpdry/x.pcap" "logs forward test" "autostart me off"; do
    # shellcheck disable=SC2086
    if timeout 5 "$CP" --dry-run $c < /dev/null 2>&1 | grep -q "dry run: nothing was changed"; then ok "$c: says what it would do"; else bad "$c: doesn't say that it is a dry run"; fi
done
kill $victim 2>/dev/null
rm -rf "$T" /root/cpdry-home; rmdir /srv/cpdry 2>/dev/null
echo "passed $pass, failed $fail"
[ $fail -eq 0 ]
