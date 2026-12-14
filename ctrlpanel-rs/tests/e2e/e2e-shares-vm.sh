#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Shares on a real kernel (NFS and CIFS need one; a container shares its host's): run as root in a
# QEMU guest (qemu_vm.py), the panel as the NFS server and its own client over loopback, and the
# same for Samba and an SMB mount.
#
#   e2e-shares-vm.sh BIN TTY_ANSWER
#
# BIN: the ctrlpanel binary; TTY_ANSWER: tests/e2e/tty_answer.py (smbpasswd reads the terminal).
# Checked: an export read-write and one read-only, root squashed; the space-before-"(" pitfall seen
# both by the panel and by exportfs; a broken line elsewhere makes the panel's change roll back;
# removal; an NFS mount through fstab with automount. A Samba share for a user with a Samba
# password set through the panel (smbclient: the right password writes, a wrong one is refused);
# a guest share read-only; an SMB mount with a root-only credentials file, the files owned by the
# local user; guest-writable flagged; smb.conf that doesn't load blocks new shares; removals and
# a rollback.
set -u
BIN=$1 ANS=$2
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $*"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $*"; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# a failed ctrlpanel command's last lines go to the log (fd 3: check silences stdout and stderr)
exec 3>&1
cp_() { "$BIN" -y "$@" > /tmp/sh-out 2>&1; local rc=$?; [ $rc -ne 0 ] && sed 's/^/        /' /tmp/sh-out | tail -12 >&3; return $rc; }
. /etc/os-release
echo "== $PRETTY_NAME, kernel $(uname -r), SELinux $(getenforce 2>/dev/null || echo none)"
id alice >/dev/null 2>&1 || useradd -m alice
PW='Secret-pw-1'

# ------------------------------------------------------------------------------------------- NFS
echo "-- NFS"
"$BIN" shares > /tmp/before 2>&1
check "shares lists before anything is set up" grep -q "^NFS:" /tmp/before
check "export /srv/nfs read-write to 127.0.0.1 (installs and starts the server)" cp_ shares nfs add /srv/nfs 127.0.0.1 rw
check "  its line is in the panel's file, with no_subtree_check" grep -qx "/srv/nfs 127.0.0.1(rw,no_subtree_check)" /etc/exports.d/ctrlpanel.exports
check "  nfs-server runs" systemctl is-active --quiet nfs-server
check "  the kernel exports it (exportfs -v)" sh -c "exportfs -v | grep -q '^/srv/nfs'"
check "  shares --json says it is exported now" sh -c "$BIN shares --json | tr -d ' \n' | grep -q '\"path\":\"/srv/nfs\",\"client\":\"127.0.0.1\",\"options\":\"rw,no_subtree_check\",\"place\":\"/etc/exports.d/ctrlpanel.exports:2\",\"ours\":true,\"live\":true'"
check "mount it at /mnt/n through fstab (nfs, automount)" cp_ shares mount nfs 127.0.0.1:/srv/nfs /mnt/n
check "  the fstab line has _netdev, nofail and x-systemd.automount" grep -q "^127.0.0.1:/srv/nfs /mnt/n nfs _netdev,nofail,x-systemd.automount" /etc/fstab
check "  it is mounted" sh -c "findmnt -n -t nfs,nfs4 /mnt/n"
check "  root on the client can't write into root's directory (root squashed to nobody)" sh -c "! touch /mnt/n/root-file"
chmod 1777 /srv/nfs
check "  with the directory open to all, root's file arrives as nobody's" sh -c "touch /mnt/n/root-file && [ \"\$(stat -c %U /srv/nfs/root-file)\" = nobody ]"
check "export /srv/ro to 127.0.0.1 read-only (the default)" cp_ shares nfs add /srv/ro 127.0.0.1
mkdir -p /mnt/ro && mount -t nfs 127.0.0.1:/srv/ro /mnt/ro
check "  a write is refused: read-only file system" sh -c "touch /mnt/ro/x 2>&1 | grep -qi 'read-only'"
umount /mnt/ro
# the classic mistake, made by hand in /etc/exports: the client gets the defaults, everyone gets rw
mkdir -p /srv/pit && cp /etc/exports /tmp/exports.bak && echo "/srv/pit 127.0.0.1 (rw)" >> /etc/exports && exportfs -ra
"$BIN" shares > /tmp/pit 2>&1; rc=$?
check "a space before \"(\" in /etc/exports is flagged as a risk" grep -q "option list stands apart from its client" /tmp/pit
check "  and so is rw to everyone" grep -q "read-write to every host" /tmp/pit
check "  shares exits 2 when something is risky" test $rc -eq 2
check "  exportfs agrees: /srv/pit is read-write to the world" sh -c "exportfs -v | grep -A1 '^/srv/pit' | grep -q '<world>(.*rw'"
cp /tmp/exports.bak /etc/exports && exportfs -ra
# a broken line in someone else's file: the panel's next change can't be applied cleanly
echo "/srv/bad 127.0.0.1(rw,bogus_option)" > /etc/exports.d/other.exports
check "with a broken line elsewhere (an unknown option), adding an export is rolled back" sh -c "! $BIN -y shares nfs add /srv/three 127.0.0.1 > /tmp/sh-out 2>&1"
check "  the panel's file is as it was" sh -c "! grep -q /srv/three /etc/exports.d/ctrlpanel.exports"
check "  the reason shown is exportfs's own" grep -q 'unknown keyword "bogus_option"' /tmp/sh-out
rm -f /etc/exports.d/other.exports; exportfs -ra
check "refused: removing an export the panel didn't write" sh -c "echo '/srv/theirs 127.0.0.1(ro)' >> /etc/exports; ! $BIN -y shares nfs remove /srv/theirs"
cp /tmp/exports.bak /etc/exports && exportfs -ra
check "unmount /mnt/n and forget it" cp_ shares unmount /mnt/n
check "  not mounted, not in fstab" sh -c "! findmnt -n /mnt/n && ! grep -q /mnt/n /etc/fstab"
check "stop exporting /srv/nfs" cp_ shares nfs remove /srv/nfs
check "stop exporting /srv/ro: the panel's file is gone" sh -c "$BIN -y shares nfs remove /srv/ro >/dev/null && test ! -e /etc/exports.d/ctrlpanel.exports"
check "  and nothing of the panel's is exported" sh -c "! exportfs -v | grep -q '^/srv/\(nfs\|ro\)'"

# ----------------------------------------------------------------------------------------- Samba
echo "-- Samba"
check "share /srv/team as [team] read-write for alice (installs and starts Samba)" cp_ shares smb add team /srv/team rw alice
check "  its block is in smb.conf between the markers" sh -c "sed -n '/# >>> ctrlpanel share team/,/# <<< ctrlpanel share team/p' /etc/samba/smb.conf | grep -q 'valid users = alice'"
check "  testparm loads it" sh -c "testparm -s 2>/dev/null | grep -q '^\[team\]'"
check "  the preview said alice has no Samba password yet" grep -q "no Samba password yet for alice" /tmp/sh-out
"$BIN" shares > /tmp/s1 2>&1
check "  shares says so too" grep -q "alice has no Samba password" /tmp/s1
check "set alice's Samba password (smbpasswd in the terminal)" python3 "$ANS" "$PW" -- "$BIN" -y shares smb password alice
check "  pdbedit lists alice" sh -c "pdbedit -L | grep -q '^alice:'"
chown alice /srv/team
check "smbclient as alice with her password writes a file" sh -c "echo hi > /tmp/h.txt; smbclient //127.0.0.1/team -U 'alice%$PW' -c 'put /tmp/h.txt h.txt'"
check "  it is alice's on disk" sh -c "[ \"\$(stat -c %U /srv/team/h.txt)\" = alice ]"
check "  a wrong password is refused" sh -c "smbclient //127.0.0.1/team -U 'alice%wrong' -c ls 2>&1 | grep -q NT_STATUS_LOGON_FAILURE"
check "share /srv/pub as [pub] for guests, read-only" cp_ shares smb add pub /srv/pub ro guest
echo readme > /srv/pub/readme.txt
check "  a guest lists it without a password" sh -c "smbclient -N //127.0.0.1/pub -c ls | grep -q readme.txt"
check "  and can't write to it" sh -c "smbclient -N //127.0.0.1/pub -c 'put /tmp/h.txt g.txt' 2>&1 | grep -q NT_STATUS_ACCESS_DENIED"
check "mount //127.0.0.1/team at /mnt/team as alice, files owned by alice (password typed in the terminal)" sh -c "printf '%s\n' '$PW' | $BIN -y shares mount smb //127.0.0.1/team /mnt/team alice alice > /tmp/sh-out 2>&1"
check "  the password is in a root-only credentials file, not in fstab" sh -c "[ \"\$(stat -c %a /etc/ctrlpanel/cifs/127.0.0.1-team)\" = 600 ] && grep -qx 'password=$PW' /etc/ctrlpanel/cifs/127.0.0.1-team && ! grep -q '$PW' /etc/fstab"
check "  it is mounted" sh -c "findmnt -n -t cifs /mnt/team"
check "  alice writes through it" sh -c "su alice -s /bin/sh -c 'echo x > /mnt/team/from-mount.txt' && test -f /srv/team/from-mount.txt"
check "unmount /mnt/team and forget it: fstab line and credentials file gone" sh -c "$BIN -y shares unmount /mnt/team >/dev/null && ! grep -q /mnt/team /etc/fstab && test ! -e /etc/ctrlpanel/cifs/127.0.0.1-team"
check "share [drop] read-write for guests" cp_ shares smb add drop /srv/drop rw guest
"$BIN" shares > /tmp/s2 2>&1; rc=$?
check "  guests who can write are flagged as a risk (exit 2)" sh -c "grep -q 'guests can write here without a password' /tmp/s2 && [ $rc -eq 2 ]"
check "  ctrlpanel rollback latest takes [drop] out again" sh -c "$BIN -y rollback latest >/dev/null && ! testparm -s 2>/dev/null | grep -q '^\[drop\]'"
check "refused: removing a share the panel didn't write" sh -c "printf '\n[theirs]\n\tpath = /tmp\n' >> /etc/samba/smb.conf; ! $BIN -y shares smb remove theirs"
cp /etc/samba/smb.conf /tmp/smb.bak; printf '\n[broken]\n\tread only = perhaps\n\tnot a parameter = 1\n' >> /etc/samba/smb.conf
check "refused: a new share while smb.conf doesn't load" sh -c "$BIN -y shares smb add more /srv/more 2>&1 | grep -q 'fix it first'"
cp /tmp/smb.bak /etc/samba/smb.conf
check "stop sharing [team] and [pub]" sh -c "$BIN -y shares smb remove team >/dev/null && $BIN -y shares smb remove pub >/dev/null"
check "  smbclient: [team] is gone" sh -c "smbclient //127.0.0.1/team -U 'alice%$PW' -c ls 2>&1 | grep -q NT_STATUS_BAD_NETWORK_NAME"
check "  smb.conf has no ctrlpanel block left and still loads" sh -c "! grep -q 'ctrlpanel share' /etc/samba/smb.conf && testparm -s >/dev/null 2>&1"

echo "e2e-shares-vm $ID: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
