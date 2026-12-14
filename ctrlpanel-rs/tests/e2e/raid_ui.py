#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Storage › RAID in the panel, as root in a VM with four blank disks whose serial numbers start
# with ctrlpanel- (qemu_vm.py, CTRLPANEL_VM_DISKS=4x256M), mdadm and pyte: a raid1 is made with
# mdadm on the first two; the tab shows it and its members; c starts a check and s stops it; a
# member is taken out with x (filtered to its row); a starts the add form, which offers the blank
# disks, takes the typed name and rebuilds the array; i shows the details. The disks are cleared
# at the end.
#   python3 raid_ui.py [path to ctrlpanel]
import glob, os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
import ptykeys

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 220
disks = sorted(os.path.basename(os.path.dirname(s)) for s in glob.glob("/sys/block/*/serial") if open(s).read().strip().startswith("ctrlpanel-"))
if len(disks) < 4:
    print(f"needs four disks with serial numbers ctrlpanel-1...4; found {disks}")
    sys.exit(2)
D1, D2, D3, D4 = disks[:4]
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
for d in disks:
    sh(f"mdadm --stop /dev/md0; mdadm --zero-superblock /dev/{d}; wipefs -qa /dev/{d}")
sh(f"yes | mdadm --create /dev/md0 --level=1 --raid-devices=2 --run /dev/{D1} /dev/{D2}")
sh("mdadm --wait /dev/md0")
# slow, so that a check is still running when the panel reads it
sh("echo 1000 > /sys/block/md0/md/sync_speed_max")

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


_keys = None


def key(k, t=1.0):
    # one key at a time, each read by the panel before the next is sent (ptykeys.py)
    global _keys
    if _keys is None:
        _keys = ptykeys.Keys(pid, fd, pump)
    _keys.send(k, t)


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
    key("/", 0.4)
    for c in word:
        key(c, 0.05)
    key("\r", 1.0)


def action():
    return open("/sys/block/md0/md/sync_action").read().strip()


try:
    pump(5)
    key("7", 3)          # Storage
    for _ in range(8):   # v steps through its tabs: Mounts ... RAID
        key("v", 1.2)
    check("Storage › RAID lists md0, raid1, ok, with both members", wait_for("RAID:", "/dev/md0", "raid1", "2/2 members", f"/dev/{D1}", f"/dev/{D2}", t=30))
    check("  the title says whether it is monitored and checked on a schedule", "monitored" in text() and "schedule" in text())
    filt("md0")
    key("c", 2)
    check("c previews a check of md0", wait_for("Check /dev/md0", "mdadm --action=check /dev/md0", t=30))
    key("y", 4)
    check("y starts it: the kernel checks, the row says checking", wait_for("done: Check", t=30) and action() == "check" and wait_for("checking", t=20))
    key("s", 2)
    check("s previews stopping it", wait_for("Stop the check of /dev/md0", t=30))
    key("y", 4)
    check("y stops it", wait_for("done: Stop", t=30) and action() == "idle")
    key("\x1b", 0.8)
    filt(D2)
    key("x", 2)
    check(f"x on {D2}'s row previews failing and removing it", wait_for(f"Take /dev/{D2} out of /dev/md0", "--fail", t=30))
    key("y", 4)
    check("y takes it out: md0 is degraded", wait_for("done: Take", t=30) and open("/sys/block/md0/md/degraded").read().strip() == "1")
    key("\x1b", 0.8)
    check("  and the row says so", wait_for("degraded (1 missing)", t=20))
    filt("md0")
    key("a", 3)
    check(f"a opens the add form offering blank {D3} (not {D2}, which holds md0's old superblock)", wait_for("Add a disk to /dev/md0", f"/dev/{D3}", t=30) and f"/dev/{D2} (" not in text())
    key("\t", 0.5)
    for c in "wrong":
        key(c, 0.05)
    key("\r", 2)
    check("  a wrong name is refused", wait_for(f"type {D3} exactly to confirm", t=10))
    key("\x15", 0.3)     # Ctrl-U clears the field
    for c in D3:
        key(c, 0.05)
    key("\r", 3)
    check(f"  its name typed: the preview adds /dev/{D3}, rebuilt into the missing slot", wait_for(f"Add /dev/{D3} to /dev/md0", "rebuilt into it at once", t=60))
    key("y", 4)
    sh("echo system > /sys/block/md0/md/sync_speed_max")
    sh("mdadm --wait /dev/md0")
    check(f"y adds it and md0 is whole again", wait_for("done: Add", t=60) and open("/sys/block/md0/md/degraded").read().strip() == "0" and "in_sync" in open(f"/sys/block/md0/md/dev-{D3}/state").read())
    key("i", 2)
    check("i shows its UUID, members, mdadm.conf, the monitor and the scheduled check", wait_for("UUID", "Monitor:", "Scheduled check:", t=20))
    key("\x1b", 0.8)
finally:
    key("q", 1)
    for d in disks:
        sh(f"mdadm --stop /dev/md0; mdadm --zero-superblock /dev/{d}; wipefs -qa /dev/{d}")
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
