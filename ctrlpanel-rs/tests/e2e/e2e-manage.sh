#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Accounts, /etc/fstab, packages and firewall rules through `ctrlpanel user|group|fstab|pkg|fw`,
# as root on a booted system of any supported family (Debian and Ubuntu, the RHEL family, Arch):
# each change checked on the system, rolled back, and checked again. The package test installs
# bc from the repositories (or, offline on Debian, from apt's cache: put bc's .deb in
# /var/cache/apt/archives first). The firewall rules run where ufw is active; firewall_matrix.py
# covers the other firewalls.
#   sh e2e-manage.sh [path to ctrlpanel]

# -u: an unset variable is an error. Not -e: a failed check must not end the run.
set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
# check DESCRIPTION COMMAND...: the command (not a string to eval) decides, its output hidden.
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# the family: its admin group, and how to ask whether a package is installed
. /etc/os-release
case " $ID ${ID_LIKE:-} " in
*" debian "* | *" ubuntu "*) FAM=debian ADMIN=sudo ;;
*" arch "*) FAM=arch ADMIN=wheel ;;
*) FAM=rhel ADMIN=wheel ;;
esac
installed() {
    case $FAM in
    debian) dpkg -s "$1" 2>/dev/null | grep -q "Status: install ok installed" ;;
    rhel) rpm -q "$1" >/dev/null 2>&1 ;;
    arch) pacman -Q "$1" >/dev/null 2>&1 ;;
    esac
}
uninstall() {
    case $FAM in
    debian) apt-get remove -y "$1" ;;
    rhel) dnf -y -q remove "$1" ;;
    arch) pacman -Rns --noconfirm "$1" ;;
    esac >/dev/null 2>&1
}
not_installed() { ! installed "$1"; }
# byte for byte (minimal RHEL images have no cmp)
same() { [ "$(sha256sum <"$1")" = "$(sha256sum <"$2")" ]; }
echo "$PRETTY_NAME ($FAM family, admins in $ADMIN)"
section() { echo; echo "== $1"; }
# back: undo the newest change; keep CMD...: run a change and answer keep to its timer prompt.
back() { "$CP" rollback latest --yes >/dev/null 2>&1; }
keep() { printf 'keep\n' | "$CP" "$@" --yes; }

# leftovers of an earlier run
for u in cptest cpann cpbob; do userdel -r $u >/dev/null 2>&1; done; groupdel cptgroup >/dev/null 2>&1
umount /mnt/cptmp 2>/dev/null; sed -i '\#/mnt/cptmp#d; \#/mnt/cpbad#d' /etc/fstab; rmdir /mnt/cptmp /mnt/cpbad 2>/dev/null
for r in "allow 8443/tcp" "deny from 192.0.2.0/24 to any port 2222 proto tcp"; do ufw delete $r >/dev/null 2>&1; done
installed bc && uninstall bc

section "accounts"
cp /etc/shadow /tmp/shadow.before
"$CP" user add cptest shell /bin/sh groups adm name "CP Test" admin --yes >/tmp/m1 2>&1
check "user add: the account exists, with its home" sh -c 'id cptest && [ -d /home/cptest ]'
check "with its groups and $ADMIN" sh -c "id -nG cptest | grep -qw adm && id -nG cptest | grep -qw $ADMIN"
check "its shell and full name" sh -c 'getent passwd cptest | grep -q ":CP Test:/home/cptest:/bin/sh$"'
check "no password: locked until passwd sets one" sh -c 'getent shadow cptest | cut -d: -f2 | grep -q "^!"'
uid=$(id -u cptest)
"$CP" user groups cptest none --yes >/dev/null 2>&1
check "user groups none: only its own group" [ "$(id -nG cptest)" = cptest ]
"$CP" user shell cptest /bin/bash --yes >/dev/null 2>&1
check "user shell" sh -c 'getent passwd cptest | grep -q ":/bin/bash$"'
back
check "rollback: the shell is back" sh -c 'getent passwd cptest | grep -q ":/bin/sh$"'
back
check "rollback: the groups are back" sh -c "id -nG cptest | grep -qw adm && id -nG cptest | grep -qw $ADMIN"
cp /etc/passwd /tmp/passwd.mid; cp /etc/shadow /tmp/shadow.mid; cp /etc/group /tmp/group.mid
"$CP" user del cptest --yes >/tmp/m2 2>&1
check "user del: the account is gone" sh -c '! id cptest'
check "its home stays" [ -d /home/cptest ]
back
check "rollback: the account is back with the same UID" [ "$(id -u cptest 2>/dev/null)" = "$uid" ]
check "the account files are as they were" sh -c "[ \"\$(cat /etc/passwd /etc/shadow /etc/group | sha256sum)\" = \"\$(cat /tmp/passwd.mid /tmp/shadow.mid /tmp/group.mid | sha256sum)\" ]"
check "root can't be deleted" sh -c "! '$CP' user del root --yes"
check "nor a system account" sh -c "! '$CP' user del daemon --yes"
check "a bad name is refused" sh -c "! '$CP' user add 'Bad Name' --yes"
"$CP" group add cptgroup --yes >/dev/null 2>&1
check "group add" getent group cptgroup
"$CP" group del cptgroup --yes >/dev/null 2>&1
check "group del" sh -c '! getent group cptgroup'
back
check "rollback brings the group back" getent group cptgroup
back
check "and the rollback of group add removes it" sh -c '! getent group cptgroup'
back
check "rolling back user add removes the account and its home" sh -c '! id cptest && [ ! -d /home/cptest ]'
check "/etc/shadow is as it was before the test" same /etc/shadow /tmp/shadow.before
# an older change rolled back after newer ones: the accounts added and the passwords set since stay
id_of() { sed -n 's/.*undo with `ctrlpanel rollback \([^`]*\)`.*/\1/p' "$1"; }
hash_of() { getent shadow "$1" | cut -d: -f2; }
"$CP" user add cpann --yes >/tmp/m7 2>&1
"$CP" user add cpbob --yes >/tmp/m8 2>&1
echo 'cpbob:e2e-Pass-1' | chpasswd
bob=$(hash_of cpbob)
check "rolling back the older of two added accounts" "$CP" rollback "$(id_of /tmp/m7)" --yes
check "  it is gone, and its unused home" sh -c '! id cpann && [ ! -d /home/cpann ]'
check "  the newer one stays, with its password" sh -c "id cpbob && [ \"\$(getent shadow cpbob | cut -d: -f2)\" = '$bob' ]"
"$CP" user lock cpbob --yes >/dev/null 2>&1
check "locking a locked account is refused: rolling that back would unlock it" sh -c "! '$CP' user lock cpbob --yes && getent shadow cpbob | cut -d: -f2 | grep -q '^!'"
back
check "  the lock itself rolls back" [ "$(hash_of cpbob)" = "$bob" ]
"$CP" user del cpbob --yes >/tmp/m9 2>&1
"$CP" user add cpann --yes >/dev/null 2>&1
if [ "$(id -u cpann)" = "$(stat -c %u /home/cpbob)" ]; then
    check "a deleted account whose UID was given away since doesn't come back over it" sh -c "! '$CP' rollback '$(id_of /tmp/m9)' --yes >/tmp/m10 2>&1 && grep -q 'belongs to cpann now' /tmp/m10 && id cpann && ! id cpbob"
    userdel -r cpann
fi
check "a deleted account comes back beside what was added since" sh -c "'$CP' rollback '$(id_of /tmp/m9)' --yes && [ \"\$(getent shadow cpbob | cut -d: -f2)\" = '$bob' ]"
echo kept > /home/cpbob/letter.txt
check "rolling back an added account leaves a home with files in it, and says so" sh -c "! '$CP' rollback '$(id_of /tmp/m8)' --yes >/tmp/m11 2>&1; grep -q 'stays: files were made in it since' /tmp/m11 && ! id cpbob && [ -s /home/cpbob/letter.txt ]"
rm -rf /home/cpbob; userdel -r cpann >/dev/null 2>&1

section "fstab"
cp /etc/fstab /tmp/fstab.before
"$CP" fstab add tmpfs /mnt/cptmp tmpfs size=1m,nofail --now --yes >/tmp/m3 2>&1
check "fstab add --now: the entry" grep -q '^tmpfs /mnt/cptmp tmpfs size=1m,nofail 0 0$' /etc/fstab
grep -q '^tmpfs /mnt/cptmp ' /etc/fstab || tail -4 /tmp/m3 | sed 's/^/        /'
check "and it is mounted" findmnt /mnt/cptmp
check "fstab lists it as mounted" sh -c "'$CP' fstab | grep /mnt/cptmp | grep -q 'mounted'"
"$CP" fstab umount /mnt/cptmp --yes >/dev/null 2>&1
check "fstab umount" sh -c '! findmnt /mnt/cptmp'
"$CP" fstab mount /mnt/cptmp --yes >/dev/null 2>&1
check "fstab mount" findmnt /mnt/cptmp
"$CP" fstab remove /mnt/cptmp --yes >/dev/null 2>&1
check "fstab remove: unmounted and gone" sh -c '! findmnt /mnt/cptmp && ! grep -q /mnt/cptmp /etc/fstab'
back
check "rollback: back and mounted again" sh -c 'grep -q /mnt/cptmp /etc/fstab && findmnt /mnt/cptmp'
# a UUID no disk has: findmnt --verify calls it unreachable, and the plan stops before the write
"$CP" fstab add UUID=00000000-0000-0000-0000-00000000dead /mnt/cpbad ext4 defaults --yes >/tmp/m4 2>&1; rc=$?
check "an entry findmnt can't resolve is refused, exit 1" [ $rc = 1 ]
check "the file is unchanged and the mount point gone" sh -c '! grep -q cpbad /etc/fstab && [ ! -d /mnt/cpbad ]'
check "the reason is shown" grep -q 'unreachable' /tmp/m4
# undo the remaining fstab changes, newest first
back; back; back; back
check "rollbacks bring /etc/fstab back as it was" same /etc/fstab /tmp/fstab.before
check "and the mount is gone" sh -c '! findmnt /mnt/cptmp'

section "packages"
check "pkg search finds bc" sh -c "'$CP' pkg search bc | grep -q '^bc '"
"$CP" pkg install bc --dry-run >/tmp/m5 2>&1
check "the preview lists what the dry run installs" grep -q 'installs 1 package(s): bc' /tmp/m5
"$CP" pkg install bc --yes >/tmp/m6 2>&1
check "pkg install" installed bc
back
check "rollback removes it" not_installed bc
# (bash: every image has it; only previewed, as there may be an update for it)
"$CP" pkg install bash --dry-run >/tmp/m12 2>&1
check "installing what is installed upgrades it or is refused, with no undo that removes it" sh -c "grep -q 'installed already' /tmp/m12 && ! grep -q 'undo:' /tmp/m12"
check "  and no preview offers to remove it" sh -c "! '$CP' pkg install bash --dry-run 2>&1 | grep -q 'remove.* bash'"
check "a name that is an option is refused" sh -c "! '$CP' pkg install -- -y --yes"

if ! { command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; }; then
    echo
    echo "== firewall rules: skipped, ufw isn't active here (firewall_matrix.py covers the other firewalls)"
    echo
    echo "$pass passed, $fail failed"
    [ "$fail" = 0 ]
    exit
fi
section "firewall rules (ufw)"
keep fw add allow 8443 tcp >/tmp/m7 2>&1
check "fw add: kept, and ufw has it" sh -c 'grep -q kept..the.automatic /tmp/m7 && ufw show added | grep -qx "ufw allow 8443/tcp"'
n=$("$CP" fw | awk '/allow 8443\/tcp/ { print $1 }')
check "fw lists it" [ -n "$n" ]
# answering anything but keep rolls the change back at once
printf 'no\n' | "$CP" fw delete "$n" --yes >/tmp/m8 2>&1; rc=$?
check "fw delete, not kept: rolled back, the rule stays" sh -c "[ $rc = 1 ] && ufw show added | grep -qx 'ufw allow 8443/tcp'"
keep fw delete "$n" >/tmp/m9 2>&1
check "fw delete, kept: gone" sh -c '! ufw show added | grep -q 8443'
keep fw add deny 2222 tcp from 192.0.2.0/24 >/dev/null 2>&1
check "a rule from a network" sh -c 'ufw show added | grep -qx "ufw deny from 192.0.2.0/24 to any port 2222 proto tcp"'
check "the same rule twice is refused" sh -c "! printf 'keep\n' | '$CP' fw add deny 2222 tcp from 192.0.2.0/24 --yes"
n=$("$CP" fw | awk '/192.0.2.0/ { print $1 }')
keep fw delete "$n" >/dev/null 2>&1
check "and deleted" sh -c '! ufw show added | grep -q 192.0.2.0'
check "a bad port is refused" sh -c "! '$CP' fw add allow '22;reboot' --yes"
check "no keep timer is left" [ "$(systemctl list-timers --all --no-legend 'ctrlpanel-keep-*' | grep -c ctrlpanel-keep)" = 0 ]

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
