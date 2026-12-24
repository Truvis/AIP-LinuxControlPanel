#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Every disk operation in every combination, on a real kernel: a QEMU guest with four blank 1 GiB
# disks whose serial numbers start with ctrlpanel- (qemu_vm.py, CTRLPANEL_VM_DISKS=4x1G). The same
# plans as Storage › Disks and Volumes, through `ctrlpanel disk`, `pv`, `vg`, `lv`, `swap` and
# `fstab`; each change read back with sfdisk, blkid, findmnt, swapon and the LVM tools, rolled back
# where it can be, and each refusal checked:
# - tables: gpt and dos on a blank disk and over each other, rollbacks (wipe, or the old table back),
#   the typed confirmation, the system's own disk refused;
# - partitions: linux, swap and efi on gpt and dos, a size and the rest, the type codes, no room,
#   a fifth on dos refused;
# - file systems: ext4, xfs, btrfs, vfat and swap on a gpt and a dos partition, with labels;
# - mounts: each file system for this boot and at every boot (fstab by UUID), unmount, rollbacks,
#   format, delete and a new table refused while mounted, / refused; a swap partition on and off;
# - delete: the middle partition, the others untouched, its file system and data back on rollback;
# - LVM: physical volumes on a disk and a partition, groups, extend, volumes of a size and all,
#   every refusal, each file system grown while mounted, swap files on ext4, xfs and btrfs, removal
#   in order with the rollbacks that exist.
#   sh e2e-disks.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
has() { if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else bad "$3: no '$2' in: $(printf '%s' "$1" | tail -3 | tr '\n' ' ')"; fi; }
chk() { if eval "$2"; then ok "$1"; else bad "$1 ($2)"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-disks; mkdir -p $O
settle() { udevadm settle 2>/dev/null; sleep 1; }
# a change with --yes; its output kept, a failure reported
do_() {
    d=$1; shift
    if "$CP" "$@" --yes > $O/out.txt 2>&1; then settle; return 0; fi
    bad "$d: $(tail -4 $O/out.txt | tr '\n' ' ')"; settle; return 1
}
# a change that must be refused, with words of the reason
refused() {
    d=$1 want=$2; shift 2
    if "$CP" "$@" --yes > $O/out.txt 2>&1; then bad "$d: not refused"; settle; else has "$(cat $O/out.txt)" "$want" "$d"; fi
}
rb() { "$CP" rollback latest --yes > $O/rb.txt 2>&1 || bad "rollback: $(tail -4 $O/rb.txt | tr '\n' ' ')"; settle; }
label() { sfdisk --json /dev/$1 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["partitiontable"]["label"])' 2>/dev/null || echo none; }
ptypes() { sfdisk --json /dev/$1 2>/dev/null | python3 -c 'import json,sys; print(" ".join(p["type"].upper() for p in json.load(sys.stdin)["partitiontable"].get("partitions", [])))'; }
nparts() { sfdisk --json /dev/$1 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["partitiontable"].get("partitions", [])))' 2>/dev/null || echo 0; }
free_on() { "$CP" disk --json | python3 -c "import json,sys; print(sum(f['size'] for d in json.load(sys.stdin) if d['path']=='/dev/$1' for f in d['free']))"; }
blk() { blkid -p -o value -s "$2" /dev/$1 2>/dev/null; }
pn() { case $1 in nvme* | loop* | mmcblk*) echo "${1}p$2" ;; *) echo "$1$2" ;; esac; }
size_of() { df -B1 --output=size "$1" | tail -1 | tr -d ' '; }

section "setup"
D=""
for s in /sys/block/*/serial; do
    case "$(cat "$s" 2>/dev/null)" in ctrlpanel-*) D="$D $(basename "$(dirname "$s")")" ;; esac
done
set -- $D
if [ $# -lt 4 ]; then
    echo "needs four disks with serial numbers ctrlpanel-1...4 (qemu_vm.py, CTRLPANEL_VM_DISKS=4x1G); found:$D"
    exit 2
fi
D1=$1 D2=$2 D3=$3 D4=$4
# btrfs where this kernel mounts it: RHEL 9 and its rebuilds leave it out (EPEL still has mkfs.btrfs)
BT=btrfs
grep -qw btrfs /proc/filesystems || modprobe -n -q btrfs 2>/dev/null || BT=
for t in sfdisk mkfs.ext4 mkfs.xfs ${BT:+mkfs.btrfs} mkfs.vfat mkswap pvcreate python3; do
    command -v $t >/dev/null || { echo "$t isn't installed"; exit 2; }
done
# a clean start: nothing of an earlier run mounted, on, in fstab or in LVM, the disks blank
cleanup() {
    for m in $(findmnt -rno TARGET | grep '^/mnt/cp' | sort -r); do umount -l "$m"; done
    for f in /mnt/cp*/swapfile; do swapoff "$f" 2>/dev/null; done
    for d in $D1 $D2 $D3 $D4; do
        for p in /dev/$d*; do swapoff "$p" 2>/dev/null; done
        sed -i "\\#^/dev/$d#d" /etc/fstab
    done
    sed -i '\#/mnt/cp#d' /etc/fstab
    vgremove -f -y cpvg >/dev/null 2>&1
    for d in $D1 $D2 $D3 $D4; do
        for p in /dev/$d?* /dev/$d; do pvremove -ff -y "$p" >/dev/null 2>&1; done
        for p in /dev/$d?*; do [ -b "$p" ] && wipefs -q -a "$p"; done
        wipefs -q -a /dev/$d
    done
    systemctl daemon-reload 2>/dev/null
    settle
}
cleanup
echo "     test disks: $D1 $D2 $D3 $D4"
ROOTSRC=$(findmnt -no SOURCE / | sed 's/\[.*//')
ROOT=$(lsblk -no PKNAME "$ROOTSRC" | head -1)
echo "     the system's disk: $ROOT (/ on $ROOTSRC)"

section "partition tables"
do_ "gpt on a blank disk" disk table /dev/$D1 gpt
chk "gpt on a blank disk: sfdisk reads gpt" '[ "$(label $D1)" = gpt ]'
rb
chk "rolled back: blank again, no signature (wipefs)" '[ "$(label $D1)" = none ] && [ -z "$(blkid -p -o value -s PTTYPE /dev/$D1)" ]'
do_ "dos on a blank disk" disk table /dev/$D1 dos
chk "dos on a blank disk: sfdisk reads dos" '[ "$(label $D1)" = dos ]'
do_ "gpt over the dos table" disk table /dev/$D1 gpt
chk "gpt over dos" '[ "$(label $D1)" = gpt ]'
rb
chk "rolled back: the dos table written back" '[ "$(label $D1)" = dos ]'
rb
chk "rolled back again: blank" '[ "$(label $D1)" = none ]'
echo wrong | "$CP" disk table /dev/$D1 gpt > $O/out.txt 2>&1
chk "a wrong name typed cancels, nothing changed" 'grep -q "cancelled" $O/out.txt && [ "$(label $D1)" = none ]'
echo $D1 | "$CP" disk table /dev/$D1 gpt > $O/out.txt 2>&1; settle
chk "the disk's name typed goes ahead" '[ "$(label $D1)" = gpt ]'
refused "an unknown table kind" "a gpt or dos" disk table /dev/$D2 mbr
# a file system, swap or LVM straight on the disk has no table: it isn't blank, and stays as it is
for on in ext4 swap LVM2_member; do
    case $on in ext4) mkfs.ext4 -q -F /dev/$D3 ;; swap) mkswap /dev/$D3 >/dev/null ;; *) pvcreate -q -y /dev/$D3 >/dev/null 2>&1 ;; esac
    settle; dd if=/dev/$D3 bs=1M count=2 2>/dev/null | sha256sum > $O/head
    refused "$on straight on the disk: no new table" "holds $on" disk table /dev/$D3 gpt
    chk "  $on is untouched" 'dd if=/dev/$D3 bs=1M count=2 2>/dev/null | sha256sum | cmp -s - $O/head'
    [ $on = LVM2_member ] && pvremove -q -y /dev/$D3 >/dev/null 2>&1
    wipefs -q -a /dev/$D3; settle
done
refused "the system's disk: no new table" "in use" disk table /dev/$ROOT gpt
refused "the system's disk: no new partition" "the system runs from this disk" disk part /dev/$ROOT 10M
refused "a partition on a disk with no table" "has no partition table" disk part /dev/$D2 10M

section "partitions: linux, swap, efi on gpt and dos"
GL=0FC63DAF-8483-4772-8E79-3D69D8477DE4 GS=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F GE=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
do_ "dos on the second disk" disk table /dev/$D2 dos
for t in gpt dos; do
    if [ $t = gpt ]; then X=$D1 L=$GL S=$GS E=$GE LAST=all; else X=$D2 L=83 S=82 E=EF LAST=200M; fi
    do_ "$t: 350M linux" disk part /dev/$X 350M linux
    do_ "$t: 100M swap" disk part /dev/$X 100M swap
    do_ "$t: 64M efi" disk part /dev/$X 64M efi
    do_ "$t: $LAST linux" disk part /dev/$X $LAST linux
    chk "$t: four partitions, of the kinds asked (linux swap efi linux)" '[ "$(ptypes $X)" = "$L $S $E $L" ]'
    chk "$t: the first is 350 MiB" '[ "$(blockdev --getsize64 /dev/$(pn $X 1))" -eq $((350 * 1048576)) ]'
    rb
    chk "$t: rolling the last back leaves three" '[ "$(nparts $X)" -eq 3 ]'
    do_ "$t: the last again" disk part /dev/$X $LAST linux
done
chk "gpt: all takes the rest of the disk" '[ "$(free_on $D1)" -eq 0 ]'
refused "gpt: no room left" "no free stretch" disk part /dev/$D1 10M
refused "dos: a fifth partition" "four partitions" disk part /dev/$D2 10M
refused "a kind that isn't one" "linux, swap or efi" disk part /dev/$D2 10M ntfs

section "file systems on a gpt and a dos partition"
for X in $D1 $D2; do
    P=$(pn $X 1)
    for fs in ext4 xfs $BT vfat swap; do
        lab=cp$fs; [ $fs = vfat ] && lab=CPVFAT
        do_ "$P: $fs" disk format /dev/$P $fs $lab
        chk "$P ($(label $X)): $fs, labelled $lab" '[ "$(blk $P TYPE)" = $fs ] && [ "$(blk $P LABEL)" = $lab ]'
    done
done
P=$(pn $D1 1)
echo wrong | "$CP" disk format /dev/$P ext4 > $O/out.txt 2>&1
chk "format: a wrong name typed cancels" 'grep -q cancelled $O/out.txt && [ "$(blk $P TYPE)" = swap ]'
refused "format: a label with a space" "Label" disk format /dev/$P ext4 "a b"
refused "format: a file system it doesn't make" "one of" disk format /dev/$P ntfs
refused "format: not a partition or volume" "no partition or volume" disk format /dev/nothing ext4
if [ -z "$BT" ] && command -v mkfs.btrfs >/dev/null; then
    refused "format: btrfs, which this kernel can't mount" "can't mount btrfs" disk format /dev/$P btrfs
fi

section "mounts: each file system, for this boot and at every boot"
for fs in ext4 xfs $BT vfat; do
    do_ "$fs on $P" disk format /dev/$P $fs
    M=/mnt/cp-$fs
    do_ "$fs: mount for this boot" disk mount /dev/$P $M
    chk "$fs: mounted at $M, not in fstab" 'findmnt -no FSTYPE $M | grep -qx $fs && ! grep -q " $M " /etc/fstab'
    chk "$fs: writable" 'echo hi > $M/t && [ "$(cat $M/t)" = hi ]'
    refused "$fs: formatting it while mounted" "in use" disk format /dev/$P ext4
    refused "$fs: deleting it while mounted" "in use" disk delete /dev/$P
    refused "$fs: a new table under it" "in use" disk table /dev/$D1 gpt
    do_ "$fs: unmount by mount point" disk umount $M
    chk "$fs: unmounted" '! findmnt $M >/dev/null'
    rb
    chk "$fs: rolling the unmount back mounts it again" 'findmnt $M >/dev/null'
    rb
    chk "$fs: rolling the mount back unmounts it" '! findmnt $M >/dev/null'
    do_ "$fs: mount at every boot" disk mount /dev/$P $M --boot
    U=$(blk $P UUID)
    chk "$fs: an fstab line by UUID, nofail, mounted" 'grep -q "^UUID=$U $M $fs defaults,nofail" /etc/fstab && findmnt $M >/dev/null'
    do_ "$fs: unmount by partition" disk umount /dev/$P
    chk "$fs: unmounted, the fstab line stays" '! findmnt $M >/dev/null && grep -q "^UUID=$U $M" /etc/fstab'
    rb
    rb
    chk "$fs: both rolled back: the line gone, not mounted" '! grep -q " $M " /etc/fstab && ! findmnt $M >/dev/null'
done
# mounted by hand with options of its own: a rollback mounts it with them (mount DEVICE DIR alone
# doesn't read fstab either)
for fs in ext4 xfs $BT; do
    do_ "$fs for its options" disk format /dev/$P $fs
    M=/mnt/cp-opt; mkdir -p $M; sub=
    if [ "$fs" = btrfs ]; then
        mount /dev/$P $M && btrfs -q subvolume create $M/@up >/dev/null 2>&1 || btrfs subvolume create $M/@up >/dev/null; umount $M; sub=,subvol=@up
    fi
    mount -o nosuid,nodev,noexec$sub /dev/$P $M; was=$(findmnt -no OPTIONS,FSROOT $M)
    do_ "$fs: unmount one with options" disk umount $M
    rb
    now=$(findmnt -no OPTIONS,FSROOT $M)
    chk "$fs: rolled back with its options: $now" '[ -n "$now" ] && [ "$now" = "$was" ] && case $now in *noexec*) true ;; *) false ;; esac'
    umount $M; rmdir $M
done
refused "unmounting / is refused" "part of the running system" disk umount /
refused "a partition with no file system can't be mounted" "holds no file system" disk mount /dev/$(pn $D1 2) /mnt/cpx
P2=$(pn $D1 2)
do_ "swap on the swap partition" disk format /dev/$P2 swap cpswap
refused "swap: not mountable" "holds no file system" disk mount /dev/$P2 /mnt/cpx
do_ "swap on now and at boot (fstab)" fstab add /dev/$P2 none swap defaults --now
chk "swapon shows it" 'swapon --show=NAME --noheadings | grep -qx "/dev/$P2"'
refused "deleting the swap in use" "in use as swap" disk delete /dev/$P2
refused "formatting the swap in use" "in use" disk format /dev/$P2 ext4
rb
chk "rolled back: swap off, its fstab line gone" '! swapon --show=NAME --noheadings | grep -qx "/dev/$P2" && ! grep -q "^/dev/$P2 " /etc/fstab'

section "delete"
P=$(pn $D2 2)
do_ "a file system on the middle partition" disk format /dev/$P ext4 cpmid
mkdir -p /mnt/cpchk && mount /dev/$P /mnt/cpchk && echo kept > /mnt/cpchk/f && umount /mnt/cpchk
U1=$(blk $(pn $D2 1) UUID) U3=$(blk $(pn $D2 3) UUID)
echo wrong | "$CP" disk delete /dev/$P > $O/out.txt 2>&1
chk "delete: a wrong name typed cancels" 'grep -q cancelled $O/out.txt && [ -b /dev/$P ]'
do_ "delete the middle partition (dos)" disk delete /dev/$P
chk "it is gone, the others keep their place and file systems" '[ "$(nparts $D2)" -eq 3 ] && [ ! -b /dev/$P ] && [ "$(blk $(pn $D2 1) UUID)" = "$U1" ] && [ "$(blk $(pn $D2 3) UUID)" = "$U3" ]'
rb
chk "rolled back: it is back, its file system and data with it" '[ -b /dev/$P ] && [ "$(blk $P LABEL)" = cpmid ] && mount -o ro /dev/$P /mnt/cpchk && grep -qx kept /mnt/cpchk/f && umount /mnt/cpchk'
do_ "delete the efi partition (gpt)" disk delete /dev/$(pn $D1 3)
chk "gpt: three left, free space where it was" '[ "$(nparts $D1)" -eq 3 ] && [ "$(free_on $D1)" -gt 60000000 ]'
do_ "a new partition in that gap" disk part /dev/$D1 32M linux
chk "gpt: it took the gap" '[ "$(nparts $D1)" -eq 4 ]'
refused "delete: a logical volume or other non-partition" "no partition" disk delete /dev/nothing

section "LVM"
do_ "gpt on the fourth disk" disk table /dev/$D4 gpt
do_ "a 600M partition for a physical volume" disk part /dev/$D4 600M linux
P4=$(pn $D4 1)
refused "pv: a device that isn't there" "isn't a block device" pv add /dev/nothing
refused "pv: a partition holding a file system" "holds" pv add /dev/$(pn $D2 1)
refused "pv: a disk with a partition table" "holds" pv add /dev/$D2
do_ "pv on a whole disk" pv add /dev/$D3
do_ "pv on a partition" pv add /dev/$P4
chk "both are physical volumes" 'pvs --noheadings -o pv_name | grep -qw /dev/$D3 && pvs --noheadings -o pv_name | grep -qw /dev/$P4'
rb
chk "rolled back: the partition is plain again" '! pvs --noheadings -o pv_name | grep -qw /dev/$P4'
do_ "pv on the partition again" pv add /dev/$P4
refused "pv: twice" "already" pv add /dev/$D3
refused "vg: a device that isn't a physical volume" "isn't a physical volume" vg add cpvg2 /dev/$D2
do_ "vg on the disk" vg add cpvg /dev/$D3
chk "cpvg on one physical volume" '[ "$(vgs --noheadings -o pv_count cpvg | tr -d " ")" = 1 ]'
refused "vg: the name taken" "already" vg add cpvg /dev/$P4
do_ "vg extended by the partition" vg extend cpvg /dev/$P4
chk "cpvg on two" '[ "$(vgs --noheadings -o pv_count cpvg | tr -d " ")" = 2 ]'
rb
chk "rolled back: on one again" '[ "$(vgs --noheadings -o pv_count cpvg | tr -d " ")" = 1 ]'
do_ "vg extended again" vg extend cpvg /dev/$P4
refused "pv remove: in a group" "belongs to cpvg" pv remove /dev/$D3
for n in 1 2 3; do do_ "lv data$n, 350M" lv add cpvg data$n 350M; done
# lvcreate rounds a size up to whole extents (4 MiB by default): 350M is 352 MiB
lv_sizes_ok() {
    ext=$(vgs --noheadings --units b --nosuffix -o vg_extent_size cpvg | tr -d " ")
    n=0
    for sz in $(lvs --noheadings --units b --nosuffix -o lv_size cpvg | tr -d " "); do
        n=$((n + 1))
        [ $((sz % ext)) -eq 0 ] && [ "$sz" -ge $((350 * 1048576)) ] && [ "$sz" -lt $((350 * 1048576 + ext)) ] || return 1
    done
    [ $n -eq 3 ]
}
chk "three volumes of 350 MiB, rounded up to whole extents" 'lv_sizes_ok'
refused "lv: bigger than the free space" "free" lv add cpvg big 10G
refused "lv: the name taken" "exists already" lv add cpvg data1 100M
do_ "lv with all the free space" lv add cpvg rest all
chk "nothing free in cpvg" '[ "$(vgs --noheadings --units b --nosuffix -o vg_free cpvg | tr -d " ")" = 0 ]'
rb
chk "rolled back: rest gone, space free again" '! lvs cpvg/rest >/dev/null 2>&1 && [ "$(vgs --noheadings --units b --nosuffix -o vg_free cpvg | tr -d " ")" -gt 0 ]'
n=0
for fs in ext4 xfs $BT; do
    n=$((n + 1)); M=/mnt/cpl-$fs
    do_ "$fs on cpvg/data$n, named /dev/cpvg/data$n" disk format /dev/cpvg/data$n $fs lv$fs
    chk "$fs on the volume (blkid)" '[ "$(blkid -p -o value -s TYPE /dev/cpvg/data$n)" = $fs ]'
    do_ "$fs: mounted" disk mount /dev/cpvg/data$n $M
    before=$(size_of $M)
    do_ "$fs: grown by 100M while mounted" lv grow cpvg/data$n 100M
    after=$(size_of $M)
    chk "$fs: the file system grew with it ($before to $after bytes)" '[ "$after" -gt $((before + 90 * 1048576)) ]'
    do_ "$fs: a 64M swap file on it" swap add $M/swapfile 64M
    chk "$fs: the swap file on, in fstab" 'swapon --show=NAME --noheadings | grep -qx "$M/swapfile" && grep -q "^$M/swapfile none swap" /etc/fstab'
    rb
    chk "$fs: rolled back: off, file and line gone" '! swapon --show=NAME --noheadings | grep -qx "$M/swapfile" && [ ! -e $M/swapfile ] && ! grep -q "$M/swapfile" /etc/fstab'
done
refused "lv remove: mounted" "in use" lv remove cpvg/data1
refused "vg remove: volumes in it" "still holds" vg remove cpvg
for fs in ext4 xfs $BT; do do_ "unmount /mnt/cpl-$fs" disk umount /mnt/cpl-$fs; done
echo wrong | "$CP" lv remove cpvg/data1 > $O/out.txt 2>&1
chk "lv remove: a wrong name typed cancels" 'grep -q cancelled $O/out.txt && lvs cpvg/data1 >/dev/null 2>&1'
for n in 1 2 3; do do_ "lv data$n removed" lv remove cpvg/data$n; done
chk "no volumes left" '[ -z "$(lvs --noheadings cpvg 2>/dev/null)" ]'
do_ "vg removed" vg remove cpvg
chk "cpvg gone" '! vgs cpvg >/dev/null 2>&1'
rb
chk "rolled back: cpvg again, on both physical volumes" '[ "$(vgs --noheadings -o pv_count cpvg 2>/dev/null | tr -d " ")" = 2 ]'
do_ "vg removed again" vg remove cpvg
do_ "pv on the disk removed" pv remove /dev/$D3
chk "the disk is plain" '! pvs --noheadings -o pv_name | grep -qw /dev/$D3'
rb
chk "rolled back: a physical volume again" 'pvs --noheadings -o pv_name | grep -qw /dev/$D3'
do_ "pv on the disk removed again" pv remove /dev/$D3
do_ "pv on the partition removed" pv remove /dev/$P4

cleanup
echo
echo "passed $pass, failed $fail"
[ $fail -eq 0 ]
