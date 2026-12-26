#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The demo state `capture.py --only storage-vm` and `--only security-vm` shoot Storage's
# kernel-backed tabs and Security's controls in: a Fedora 44 VM with five blank 1 GiB disks,
# ctrlpanel-1 to -5 by their serial numbers (qemu_vm.py, CTRLPANEL_VM_DISKS=5x1G and
# CTRLPANEL_VM_DISK_BUS=sata,sata,virtio,virtio,nvme), as root, made through the panel's own
# command line where it has one:
# - Disks: a gpt disk with ext4 mounted at /srv/data (at boot), xfs, swap that is on, and an EFI
#   system partition; a dos disk with btrfs and an LVM physical volume holding vgdemo/home;
# - Disk health: those two (SATA) and the fifth (NVMe, left blank) answer SMART; QEMU's virtio
#   disks don't; each SATA disk has run a short self-test;
# - RAID: a RAID 1 array of the third and fourth disk, ext4, mounted at /srv/raid;
# - Btrfs: a read-only snapshot of the root subvolume;
# - Network disks: netdisk-servers.sh's NBD export and iSCSI target, connected;
# - auditd: the STIG sample rules, under Fedora's own rule that turns system-call auditing off;
# - SELinux: two denials, rpcbind on a port it picks and sshd on one that isn't labelled for it.
# Needs: mdadm nbd scsi-target-utils iscsi-initiator-utils lvm2 xfsprogs dosfstools btrfs-progs
# smartmontools policycoreutils-python-utils rpcbind.
# Run it once on a fresh VM.
#   sh capture-vm-setup.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
HERE=$(dirname "$0")
set -e
disk() { lsblk -dno NAME,SERIAL | awk -v s="ctrlpanel-$1" '$2 == s { print $1; exit }'; }
D1=$(disk 1) D2=$(disk 2) D3=$(disk 3) D4=$(disk 4)
[ -n "$D1" ] && [ -n "$D2" ] && [ -n "$D3" ] && [ -n "$D4" ] || { echo "needs disks with serial numbers ctrlpanel-1 to -4; found: $D1 $D2 $D3 $D4"; exit 2; }
y() { "$CP" "$@" --yes >/dev/null; udevadm settle; }

echo "== Disks"
y disk table /dev/$D1 gpt
y disk part /dev/$D1 400M linux
y disk part /dev/$D1 300M linux
y disk part /dev/$D1 128M swap
y disk part /dev/$D1 64M efi
y disk format /dev/${D1}1 ext4 data
y disk format /dev/${D1}2 xfs archive
y disk format /dev/${D1}3 swap
y disk format /dev/${D1}4 vfat EFI
y disk mount /dev/${D1}1 /srv/data --boot
y fstab add /dev/${D1}3 none swap defaults --now
y disk table /dev/$D2 dos
y disk part /dev/$D2 500M linux
y disk part /dev/$D2 all linux
y disk format /dev/${D2}1 btrfs media
y pv add /dev/${D2}2
y vg add vgdemo /dev/${D2}2
y lv add vgdemo home 200M
y disk format /dev/vgdemo/home ext4 home

echo "== Disk health"
# QEMU's SATA disks finish a self-test at once
smartctl -t short /dev/$D1 >/dev/null
smartctl -t short /dev/$D2 >/dev/null

echo "== RAID"
# two blank disks are the same already: nothing to copy from one to the other
yes | mdadm --create /dev/md0 --level=1 --raid-devices=2 --assume-clean --run /dev/$D3 /dev/$D4 >/dev/null 2>&1
mkfs.ext4 -q -L raid /dev/md0
mkdir -p /srv/raid
mount /dev/md0 /srv/raid

echo "== Btrfs"
[ "$(findmnt -no FSTYPE /)" = btrfs ] && btrfs subvolume snapshot -r / /snapshot-demo >/dev/null

echo "== Network disks"
sh "$HERE/netdisk-servers.sh" >/dev/null
y netdisk nbd connect 127.0.0.1 data device nbd0
y netdisk iscsi login 127.0.0.1 iqn.2026-12.test.ctrlpanel:disk1

echo "== auditd and SELinux"
y controls auditd stig
# rpcbind picks a UDP port by chance, and the policy refuses it some of them: started until it did
n=0
until ausearch -m avc -c rpcbind 2>/dev/null | grep -q denied || [ $n -ge 20 ]; do
    systemctl restart rpcbind.service
    sleep 3
    n=$((n + 1))
done
# sshd listens on 22 as before, and is refused 2223 (the newer denial, so the first in the list)
printf 'Port 22\nPort 2223\n' > /etc/ssh/sshd_config.d/10-demo-port.conf
systemctl restart sshd
echo "ready"
