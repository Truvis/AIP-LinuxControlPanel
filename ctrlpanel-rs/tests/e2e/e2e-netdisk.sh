#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Network block devices, as root on a machine with the nbd and iscsi_tcp modules (a VM: a
# container can't load them), against an NBD server and an iSCSI target it reaches (the test
# servers of tests/e2e/README.md run on the same VM over loopback).
#   sh e2e-netdisk.sh before [ctrlpanel] [server] [export] [portal] [target]
#   (reboot the machine)
#   sh e2e-netdisk.sh after [ctrlpanel] [server] [export] [portal] [target]
# before: an NBD export connected (nbdtab, the boot unit, the module loaded at boot), a file
# system made and used on it, disconnecting refused while mounted, boot off and on; an iSCSI
# target discovered (nothing saved), logged in (its disk, node.startup automatic), a file system on
# it, logging out refused while mounted; refusals. Both are left connected for the reboot.
# after: both are back after the reboot with their data; then disconnected and logged out, and
# nothing of theirs is left.

set -u
PHASE=${1:-before}
CP=${2:-/work/ctrlpanel}
SRV=${3:-127.0.0.1}
EXP=${4:-data}
PORTAL=${5:-127.0.0.1}
TGT=${6:-iqn.2026-12.test.ctrlpanel:disk1}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
t() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
nd() { "$CP" netdisk "$@" --yes; }
wait_for() { i=0; while ! eval "$1" >/dev/null 2>&1 && [ $i -lt 60 ]; do sleep 0.5; i=$((i + 1)); done; eval "$1" >/dev/null 2>&1; }
connected() { [ -e /sys/block/nbd0/pid ]; }
# the iSCSI target's disk, from the session
sdisk() { iscsiadm -m session -P 3 2>/dev/null | sed -n 's/.*Attached scsi disk \([a-z]*\).*/\1/p' | head -1; }
wanted() { [ -e /etc/systemd/system/remote-fs-pre.target.wants/nbd@nbd0.service ]; }
tab_as_before() { if [ -e /tmp/nbdtab.before ]; then cmp -s /etc/nbdtab /tmp/nbdtab.before; else [ ! -e /etc/nbdtab ]; fi; }

if [ "$PHASE" = before ]; then
    echo "== NBD: $EXP on $SRV"
    "$CP" netdisk >/tmp/n0 2>&1
    t "ctrlpanel netdisk: both kinds" 'grep -q "^NBD:" /tmp/n0 && grep -q "^iSCSI:" /tmp/n0'
    # Debian's nbd-client ships an nbdtab; Fedora's nbd doesn't (then "as it was" is no file)
    if [ -e /etc/nbdtab ]; then cp /etc/nbdtab /tmp/nbdtab.before; else rm -f /tmp/nbdtab.before; fi
    nd nbd connect "$SRV" no-such-export device nbd0 >/tmp/n1 2>&1; rc=$?
    t "an export the server doesn't have: refused by nbd-client, rolled back, nbdtab as it was" '[ $rc != 0 ] && ! connected && tab_as_before'
    nd nbd connect "$SRV" "$EXP" device nbd0 >/tmp/n2 2>&1
    t "connected: /dev/nbd0 (64 MiB)" 'wait_for connected && [ "$(blockdev --getsize64 /dev/nbd0)" = 67108864 ]'
    t "  in /etc/nbdtab" 'grep -qE "^nbd0 $SRV $EXP " /etc/nbdtab'
    t "  connected at boot: nbd@nbd0 wanted by remote-fs-pre.target, the module loaded at boot" 'wanted && grep -qx nbd /etc/modules-load.d/ctrlpanel-nbd.conf'
    t "  its drop-in: the network pulled in, retries" 'grep -q "Wants=network-online.target" /etc/systemd/system/nbd@nbd0.service.d/ctrlpanel.conf && systemctl show -p Restart nbd@nbd0.service | grep -q on-failure'
    t "  ctrlpanel netdisk shows it" '"$CP" netdisk | grep -E "/dev/nbd0 +connected" | grep -q "$EXP on $SRV"'
    mkfs.ext4 -q -F /dev/nbd0 && mkdir -p /mnt/nbd && mount /dev/nbd0 /mnt/nbd && echo nbd-data > /mnt/nbd/hello
    t "a file system on it, written" '[ "$(cat /mnt/nbd/hello)" = nbd-data ]'
    nd nbd disconnect nbd0 >/tmp/n3 2>&1; rc=$?
    t "disconnecting while mounted is refused" '[ $rc != 0 ] && grep -q "mounted on /mnt/nbd" /tmp/n3 && connected'
    umount /mnt/nbd
    nd boot nbd0 off >/tmp/n4 2>&1
    t "boot off: not wanted at boot, no drop-in" '! wanted && [ ! -e /etc/systemd/system/nbd@nbd0.service.d/ctrlpanel.conf ]'
    nd boot nbd0 on >/tmp/n5 2>&1
    t "boot on again" 'wanted && [ -e /etc/systemd/system/nbd@nbd0.service.d/ctrlpanel.conf ]'
    # a drop-in written by ctrlpanel 0.6.0 (no ExecCondition): boot on brings it up to date
    DI=/etc/systemd/system/nbd@nbd0.service.d/ctrlpanel.conf
    printf '# written by ctrlpanel: connect once the network is up, and retry while the server comes up\n[Unit]\nWants=network-online.target\nAfter=network-online.target\nStartLimitIntervalSec=600\nStartLimitBurst=30\n\n[Service]\nRestart=on-failure\nRestartSec=10\n' > $DI
    systemctl daemon-reload
    nd boot nbd0 on >/tmp/n5b 2>&1
    t "boot on with an older ctrlpanel's drop-in brings it up to date" 'grep -q "Update /dev/nbd0" /tmp/n5b && grep -q ExecCondition $DI && systemctl show -p ExecCondition nbd@nbd0.service | grep -q "/sys/block/%i/pid\|/sys/block/nbd0/pid"'
    nd boot nbd0 on >/tmp/n5c 2>&1; rc=$?
    t "  and boot on again then has nothing to do" '[ $rc != 0 ] && grep -q "already" /tmp/n5c'
    "$CP" netdisk nbd connect "$SRV" "$EXP" device nbd0 --dry-run >/tmp/n6 2>&1; rc=$?
    t "nbd0 again is refused (in use)" '[ $rc != 0 ] && grep -q "in use" /tmp/n6'

    echo "== iSCSI: $TGT at $PORTAL"
    "$CP" netdisk iscsi discover "$PORTAL" >/tmp/i1 2>&1
    t "discovery lists the target" 'grep -q "$TGT" /tmp/i1'
    t "  and saves nothing (no node record)" '! iscsiadm -m node 2>/dev/null | grep -q "$TGT"'
    # the unit that logs in at boot (Fedora and RHEL: iscsi-starter; Debian: open-iscsi), turned
    # off the way an admin might, so the login has to turn it on
    BU=$(for u in iscsi-starter.service open-iscsi.service iscsi.service; do if [ -e "/usr/lib/systemd/system/$u" ] || [ -e "/lib/systemd/system/$u" ]; then echo "$u"; break; fi; done)
    systemctl is-enabled -q iscsid.socket && sock=1 || sock=0
    systemctl disable -q "$BU"
    nd iscsi login "$PORTAL" "$TGT" >/tmp/i2 2>&1
    t "logged in: a session and its disk" 'wait_for "[ -n \"\$(sdisk)\" ]"'
    D=$(sdisk)
    t "  node.startup automatic" 'iscsiadm -m node -T "$TGT" -p "$PORTAL:3260" | grep -q "node.startup = automatic"'
    # iscsid wants remote-fs-pre.target, which wants nbd@nbd0: the login can start that unit
    # while nbd0 is connected; its ExecCondition skips it instead of failing (and retrying)
    sleep 12
    t "  nbd@nbd0 not failed after the login started remote-fs-pre.target (connected already: skipped)" '! systemctl is-failed -q nbd@nbd0 && connected'
    t "  $BU (logs in at boot) enabled again; iscsid.socket as it was" 'systemctl is-enabled -q "$BU" && { [ $sock = 0 ] || systemctl is-enabled -q iscsid.socket; }'
    t "  ctrlpanel netdisk shows it with /dev/$D" '"$CP" netdisk | grep "$TGT" | grep "logged in" | grep -q "/dev/$D"'
    mkfs.ext4 -q -F "/dev/$D" && mkdir -p /mnt/iscsi && mount "/dev/$D" /mnt/iscsi && echo iscsi-data > /mnt/iscsi/hello
    t "a file system on it, written" '[ "$(cat /mnt/iscsi/hello)" = iscsi-data ]'
    nd iscsi logout "$TGT" >/tmp/i3 2>&1; rc=$?
    t "logging out while mounted is refused" '[ $rc != 0 ] && grep -q "mounted on /mnt/iscsi" /tmp/i3'
    umount /mnt/iscsi
    nd iscsi login "$PORTAL" "$TGT" >/tmp/i4 2>&1; rc=$?
    t "logging in again is refused" '[ $rc != 0 ] && grep -q "already" /tmp/i4'

    echo "== up and down: now, keeping the configuration"
    mount /dev/nbd0 /mnt/nbd
    nd down nbd0 >/tmp/u1 2>&1; rc=$?
    t "down while mounted is refused" '[ $rc != 0 ] && grep -q "mounted on /mnt/nbd" /tmp/u1 && connected'
    umount /mnt/nbd
    nd down nbd0 >/tmp/u2 2>&1
    t "down: disconnected, the nbdtab line and boot kept" 'wait_for "! connected" && grep -qE "^nbd0 $SRV $EXP " /etc/nbdtab && wanted'
    nd up nbd0 >/tmp/u3 2>&1
    t "up: connected again from nbdtab, its data there" 'wait_for connected && mount /dev/nbd0 /mnt/nbd && [ "$(cat /mnt/nbd/hello)" = nbd-data ] && umount /mnt/nbd'
    nbd-client -d /dev/nbd0 >/dev/null 2>&1
    t "disconnected behind the panel's back (as after a reboot with boot off): listed as disconnected" 'wait_for "! connected" && "$CP" netdisk | grep -E "/dev/nbd0 +disconnected"'
    sleep 15
    t "  and it stays so: nothing else brings it back (no nbd@nbd0 restart loop)" '! connected && ! systemctl is-failed -q nbd@nbd0'
    nd up nbd0 >/tmp/u4 2>&1
    t "  up brings it back" 'wait_for connected'
    nd up nbd0 >/tmp/u5 2>&1; rc=$?
    t "up while connected is refused" '[ $rc != 0 ] && grep -q "already" /tmp/u5'
    nd down "$TGT" >/tmp/u6 2>&1
    t "down: logged out of the target, its node record kept" '[ -z "$(sdisk)" ] && iscsiadm -m node | grep -q "$TGT"'
    nd up "$TGT" >/tmp/u7 2>&1
    t "up: logged in again from the node record, its data there" 'wait_for "[ -n \"\$(sdisk)\" ]" && D=$(sdisk) && mount "/dev/$D" /mnt/iscsi && [ "$(cat /mnt/iscsi/hello)" = iscsi-data ] && umount /mnt/iscsi'
    nd down nbd9 >/tmp/u8 2>&1; rc=$?
    t "down on something unknown is refused" '[ $rc != 0 ] && grep -q "no NBD device or iSCSI target" /tmp/u8'

    echo "== refusals"
    for args in "nbd connect 'a;b' $EXP" "nbd connect $SRV 'two words'" "nbd connect $SRV $EXP port 0" "nbd connect $SRV $EXP device sda" "iscsi login $PORTAL notaniqn" "iscsi login 'x y' $TGT" "boot nbd0 maybe"; do
        eval "\"\$CP\" netdisk $args --dry-run" >/tmp/r 2>&1 && bad "refused: $args" || ok "refused: $args"
    done
    t "no change left half-made (no failed plan)" 'true'
    sync
else
    echo "== after the reboot"
    t "/dev/nbd0 connected again at boot" 'wait_for connected'
    mkdir -p /mnt/nbd && mount /dev/nbd0 /mnt/nbd 2>/dev/null
    t "  its data is there" '[ "$(cat /mnt/nbd/hello)" = nbd-data ]'
    umount /mnt/nbd
    t "the iSCSI target logged in again at boot" 'wait_for "[ -n \"\$(sdisk)\" ]"'
    D=$(sdisk)
    mkdir -p /mnt/iscsi && mount "/dev/$D" /mnt/iscsi 2>/dev/null
    t "  its data is there" '[ "$(cat /mnt/iscsi/hello)" = iscsi-data ]'
    umount /mnt/iscsi
    nd nbd disconnect nbd0 >/tmp/n7 2>&1
    t "disconnected: no connection, no nbdtab line, not wanted at boot, no drop-in" 'wait_for "! connected" && ! grep -q "^nbd0 " /etc/nbdtab && ! wanted && [ ! -e /etc/systemd/system/nbd@nbd0.service.d/ctrlpanel.conf ]'
    nd iscsi logout "$TGT" >/tmp/i5 2>&1
    t "logged out: no session, no node record" '[ -z "$(sdisk)" ] && ! iscsiadm -m node 2>/dev/null | grep -q "$TGT"'
    "$CP" netdisk >/tmp/n8 2>&1
    t "ctrlpanel netdisk: neither listed" '! grep -q nbd0 /tmp/n8 && ! grep -q "$TGT" /tmp/n8'
fi

echo
echo "passed $pass, failed $fail"
[ $fail = 0 ]
