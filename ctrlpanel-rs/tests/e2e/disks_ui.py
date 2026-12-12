#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Storage › Disks in the panel, as root in a VM with four blank disks whose serial numbers start
# with ctrlpanel- (qemu_vm.py, CTRLPANEL_VM_DISKS=4x1G) and pyte: on the first, t makes a gpt
# table (a wrong name refused, the right one typed), n a 300M partition in the free space, f ext4
# on it (typed name), m mounts it at boot (fstab by UUID), u unmounts it, d is refused while fstab
# names it; the system's disk refuses t. The disk is cleared at the end.
#   python3 disks_ui.py [path to ctrlpanel]
import glob, os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 220
disks = sorted(os.path.basename(os.path.dirname(s)) for s in glob.glob("/sys/block/*/serial") if open(s).read().strip().startswith("ctrlpanel-"))
if len(disks) < 1:
    print(f"needs a disk with a serial number ctrlpanel-1; found {disks}")
    sys.exit(2)
D1 = disks[0]
P1 = D1 + "1"
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)


def clear():
    sh(f"umount -l /mnt/{P1} 2>/dev/null; sed -i '\\#/mnt/{P1}#d' /etc/fstab; wipefs -qa /dev/{P1} 2>/dev/null; wipefs -qa /dev/{D1}; udevadm settle")


clear()
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0


def pump(t):
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                stream.feed(os.read(fd, 65536))
            except OSError:
                return


def text():
    return "\n".join(l.rstrip() for l in screen.display)


def key(k, t=1.0):
    os.write(fd, k.encode())
    pump(t)


def typed(s):
    for c in s:
        key(c, 0.05)


def check(desc, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}")
        print(text())


def wait_for(*words, t=60):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def filt(word):
    key("\x1b", 0.3)
    key("/", 0.4)
    key("\x15", 0.2)
    typed(word)
    key("\r", 1.0)


def label():
    return sh(f"blkid -p -o value -s PTTYPE /dev/{D1}").stdout.strip()


try:
    pump(5)
    key("7", 3)          # Storage
    for _ in range(5):   # v steps through its tabs: Mounts ... Disks
        key("v", 1.2)
    check(f"Storage › Disks lists {D1} with no table, free to change", wait_for(D1, "no table", "free to change", t=60))
    root = sh("lsblk -no PKNAME \"$(findmnt -no SOURCE / | sed 's/\\[.*//')\" | head -1").stdout.strip()
    if root:
        filt(root)
        key("t", 2)
        check(f"t on the system's disk ({root}) is refused", wait_for("is in use", "a new table on", t=10))
    filt(D1)
    key("t", 2)
    check("t opens the new-table form, gpt first", wait_for(f"New partition table on /dev/{D1}", "gpt", t=10))
    key("\t", 0.5)
    typed("wrong")
    key("\r", 2)
    check("  a wrong name is refused", wait_for(f"type {D1} exactly to confirm", t=10))
    key("\x15", 0.3)
    typed(D1)
    key("\r", 3)
    check("  its name typed: the preview", wait_for(f"New gpt partition table on /dev/{D1}", "sfdisk", t=30))
    key("y", 4)
    check("y makes it: sfdisk reads gpt", wait_for("done: New gpt", t=60) and label() == "gpt")
    key("r", 4)
    filt("free space")
    key("n", 2)
    check("n on the free space opens the new-partition form", wait_for(f"New partition on /dev/{D1}", "Kind", t=20))
    typed("300M")
    key("\r", 3)
    check("  300M: the preview", wait_for(f"New linux partition on /dev/{D1} (300.0 MiB)", t=30))
    key("y", 4)
    check("y makes it", wait_for("done: New linux partition", t=60) and os.path.exists(f"/dev/{P1}"))
    key("r", 4)
    filt(P1)
    key("f", 2)
    check(f"f on {P1} opens the format form, ext4 first", wait_for(f"Make a file system on /dev/{P1}", "ext4", t=20))
    key("\t", 0.4)
    typed("uidata")
    key("\t", 0.4)
    typed(P1)
    key("\r", 3)
    check("  the preview: mkfs.ext4 with the label, one-way", wait_for(f"Make ext4 on /dev/{P1}", "mkfs.ext4", "one-way", t=30))
    key("y", 6)
    check("y makes ext4 labelled uidata", wait_for("done: Make ext4", t=60) and sh(f"blkid -p -o value -s LABEL /dev/{P1}").stdout.strip() == "uidata")
    key("r", 4)
    filt(P1)
    key("m", 2)
    check("m opens the mount form: /mnt/uidata, at boot too", wait_for(f"Mount /dev/{P1}", "/mnt/uidata", "At boot too", t=20))
    key("\x15", 0.3)
    typed(f"/mnt/{P1}")
    key("\r", 3)
    check("  the preview adds it to /etc/fstab and mounts it", wait_for(f"Add /mnt/{P1} to /etc/fstab", t=30))
    key("y", 4)
    uuid = sh(f"blkid -p -o value -s UUID /dev/{P1}").stdout.strip()
    check("y mounts it, with an fstab line by UUID", wait_for("done: Add", t=60) and sh(f"findmnt -no SOURCE /mnt/{P1}").returncode == 0 and f"UUID={uuid} /mnt/{P1} ext4" in open("/etc/fstab").read())
    key("r", 4)
    filt(P1)
    key("u", 2)
    check("u previews the unmount", wait_for(f"Unmount /mnt/{P1}", t=20))
    key("y", 4)
    check("y unmounts it", wait_for("done: Unmount", t=60) and sh(f"findmnt /mnt/{P1}").returncode != 0)
    key("r", 4)
    filt(P1)
    key("d", 2)
    key("\x15", 0.3)
    typed(P1)
    key("\r", 3)
    check("d is refused while /etc/fstab names it", wait_for("is in use", "named in /etc/fstab", t=20) and os.path.exists(f"/dev/{P1}"))
    key("\x1b", 0.8)
finally:
    key("q", 1)
    clear()
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
