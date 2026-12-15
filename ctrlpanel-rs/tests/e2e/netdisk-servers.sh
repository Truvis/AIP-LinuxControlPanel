#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The test servers for e2e-netdisk.sh and netdisk_ui.py, on the machine under test, over
# loopback: nbd-server exporting a 64 MiB file as "data", and tgt (a userspace iSCSI target)
# exporting another as iqn.2026-12.test.ctrlpanel:disk1 (the kernel's LIO target through targetcli
# where there is no tgt). Install them first: Debian and Ubuntu nbd-server and tgt; Fedora nbd and
# scsi-target-utils; the RHEL 9 family nbd (EPEL) and targetcli.
#   sh netdisk-servers.sh
set -eu
mkdir -p /srv/nbd /srv/iscsi /etc/nbd-server
truncate -s 64M /srv/nbd/data.img /srv/iscsi/disk1.img
# Debian's package runs the server as its nbd user; Fedora's has none (the server stays root)
owner=""
if getent passwd nbd >/dev/null; then
    chown nbd:nbd /srv/nbd/data.img
    owner="    user = nbd
    group = nbd
"
fi
printf '[generic]\n%s    allowlist = true\n[data]\n    exportname = /srv/nbd/data.img\n    readonly = false\n' "$owner" >/etc/nbd-server/config
IQN=iqn.2026-12.test.ctrlpanel:disk1
# a guest prepared before targetcli was on the list
if ! command -v tgt-admin >/dev/null && ! command -v targetcli >/dev/null && command -v dnf >/dev/null; then
    dnf -y -q install targetcli >/dev/null 2>&1
fi
if command -v tgt-admin >/dev/null; then
    mkdir -p /etc/tgt/conf.d
    cat >/etc/tgt/conf.d/ctrlpanel-test.conf <<CONF
<target $IQN>
    backing-store /srv/iscsi/disk1.img
</target>
CONF
    # SELinux confines tgtd to its own files
    if command -v selinuxenabled >/dev/null && selinuxenabled; then chcon -t tgtd_var_lib_t /srv/iscsi/disk1.img; fi
    # (Fedora leaves both off after install; Debian starts them, and at boot)
    tgt=tgt
    systemctl cat tgtd.service >/dev/null 2>&1 && tgt=tgtd
else
    # no tgt (scsi-target-utils isn't packaged for EL 9, EPEL included): the kernel's own LIO
    # target through targetcli, open to any initiator (no ACLs, no CHAP), as tgt's default is;
    # target.service restores /etc/target/saveconfig.json at boot
    tgt=target
    # left from an earlier run, if any (nothing to delete is no failure under set -e)
    targetcli /iscsi delete $IQN >/dev/null 2>&1 || true
    targetcli /backstores/fileio delete disk1 >/dev/null 2>&1 || true
    targetcli /backstores/fileio create disk1 /srv/iscsi/disk1.img >/dev/null
    targetcli /iscsi create $IQN >/dev/null
    targetcli /iscsi/$IQN/tpg1/luns create /backstores/fileio/disk1 >/dev/null
    targetcli /iscsi/$IQN/tpg1 set attribute authentication=0 demo_mode_write_protect=0 generate_node_acls=1 cache_dynamic_acls=1 >/dev/null
    targetcli saveconfig >/dev/null
fi
systemctl enable -q nbd-server "$tgt"
systemctl restart nbd-server "$tgt"
sleep 2
systemctl is-active nbd-server "$tgt" | tr '\n' ' '
echo
nbd-client -l 127.0.0.1 2>&1 | tail -1
if [ "$tgt" = target ]; then targetcli ls /iscsi 2>&1 | grep -E "iqn|fileio"; else tgt-admin -s | grep -E "^Target|Backing store path: /"; fi
