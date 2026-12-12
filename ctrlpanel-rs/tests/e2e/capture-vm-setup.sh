#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The demo state `capture.py --only storage-vm` shoots Storage's kernel-backed tabs in: a Fedora 44
# VM with four blank 1 GiB disks whose serial numbers start with ctrlpanel- (qemu_vm.py,
# CTRLPANEL_VM_DISKS=4x1G), as root, made through the panel's own command line where it has one:
# - Disks: a gpt disk with ext4 mounted at /srv/data (at boot), xfs, swap that is on, and an EFI
#   system partition; a dos disk with btrfs and an LVM physical volume holding vgdemo/home;
# - RAID: a RAID 1 array of the other two disks, ext4, mounted at /srv/raid;
# - Btrfs: a read-only snapshot of the root subvolume;
# - Network disks: netdisk-servers.sh's NBD export and iSCSI target, connected.
# Needs: mdadm nbd scsi-target-utils iscsi-initiator-utils lvm2 xfsprogs dosfstools btrfs-progs.
# Run it once on a fresh VM.
#   sh capture-vm-setup.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
HERE=$(dirname "$0")
set -e
D=""
for s in /sys/block/*/serial; do
    case "$(cat "$s" 2>/dev/null)" in ctrlpanel-*) D="$D $(basename "$(dirname "$s")")" ;; esac
done
set -- $D
[ $# -ge 4 ] || { echo "needs four disks with serial numbers ctrlpanel-1...4; found:$D"; exit 2; }
D1=$1 D2=$2 D3=$3 D4=$4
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

echo "== RAID"
yes | mdadm --create /dev/md0 --level=1 --raid-devices=2 --run /dev/$D3 /dev/$D4 >/dev/null 2>&1
mdadm --wait /dev/md0 || true
mkfs.ext4 -q -L raid /dev/md0
mkdir -p /srv/raid
mount /dev/md0 /srv/raid

echo "== Btrfs"
[ "$(findmnt -no FSTYPE /)" = btrfs ] && btrfs subvolume snapshot -r / /snapshot-demo >/dev/null

echo "== Network disks"
sh "$HERE/netdisk-servers.sh" >/dev/null
y netdisk nbd connect 127.0.0.1 data device nbd0
y netdisk iscsi login 127.0.0.1 iqn.2026-12.test.ctrlpanel:disk1
echo "ready"
