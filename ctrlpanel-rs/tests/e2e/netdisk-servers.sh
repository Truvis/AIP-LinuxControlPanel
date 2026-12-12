#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The test servers for e2e-netdisk.sh and netdisk_ui.py, on the machine under test, over
# loopback: nbd-server exporting a 64 MiB file as "data", and tgt (a userspace iSCSI target)
# exporting another as iqn.2026-12.test.ctrlpanel:disk1. Install them first: Debian and Ubuntu
# nbd-server and tgt; Fedora nbd and scsi-target-utils.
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
cat >/etc/tgt/conf.d/ctrlpanel-test.conf <<CONF
<target iqn.2026-12.test.ctrlpanel:disk1>
    backing-store /srv/iscsi/disk1.img
</target>
CONF
# SELinux confines tgtd to its own files
if command -v selinuxenabled >/dev/null && selinuxenabled; then chcon -t tgtd_var_lib_t /srv/iscsi/disk1.img; fi
# (Fedora leaves both off after install; Debian starts them, and at boot)
tgt=tgt
systemctl cat tgtd.service >/dev/null 2>&1 && tgt=tgtd
systemctl enable -q nbd-server "$tgt"
systemctl restart nbd-server "$tgt"
sleep 2
systemctl is-active nbd-server "$tgt" | tr '\n' ' '
echo
nbd-client -l 127.0.0.1 2>&1 | tail -1
tgt-admin -s | grep -E "^Target|Backing store path: /"
