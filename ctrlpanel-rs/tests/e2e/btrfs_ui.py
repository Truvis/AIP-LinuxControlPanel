#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Storage › Btrfs in the panel, as root in a VM with btrfs-progs, pyte and four blank disks whose
# serial numbers start with ctrlpanel- (qemu_vm.py, CTRLPANEL_VM_DISKS=4x512M): a raid1 is made on
# the first two; the tab lists it with its devices; c starts a scrub and s cancels it; n makes a
# read-only snapshot (the form's default name); x deletes it (a wrong name refused first); b
# balances; i shows the details. The disks are cleared at the end.
#   python3 btrfs_ui.py [path to ctrlpanel]
import glob, os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
import ptykeys

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 220
disks = sorted(os.path.basename(os.path.dirname(s)) for s in glob.glob("/sys/block/*/serial") if open(s).read().strip().startswith("ctrlpanel-"))
if len(disks) < 4:
    print(f"needs four disks with serial numbers ctrlpanel-1...4; found {disks}")
    sys.exit(2)
D1, D2 = disks[:2]
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
sh("umount /mnt/b /mnt/f")
for d in disks:
    sh(f"wipefs -qa /dev/{d}")
sh(f"mkdir -p /mnt/b && mkfs.btrfs -q -f -L uitest -d raid1 -m raid1 /dev/{D1} /dev/{D2} && mount /dev/{D1} /mnt/b")
sh("dd if=/dev/urandom of=/mnt/b/data bs=1M count=300 status=none; sync")
U = sh("findmnt -n -o UUID /mnt/b").stdout.strip()
# slow, so that the scrub still runs when the panel looks (the limit is loose: about a minute)
sh(f"for f in /sys/fs/btrfs/{U}/devinfo/*/scrub_speed_max; do echo 1048576 > $f; done")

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
    # "/" edits the filter that is there: Backspace clears it first. (Clearing it with Esc
    # first is fragile: in a busy guest the panel can read Esc and the "/" after it in one go,
    # which is Alt-/, and the name typed next then runs as keys.)
    key("/", 0.4)
    for _ in range(40):
        key("\x7f", 0.01)
    for c in word:
        key(c, 0.05)
    key("\r", 1.0)


def scrub():
    return sh("btrfs scrub status /mnt/b | sed -n 's/^Status: *//p'").stdout.strip()


def scrub_becomes(want, t=30):
    # the status file a running scrub rewrites every few seconds
    end = time.time() + t
    while time.time() < end and scrub() != want:
        time.sleep(1)
    return scrub() == want


snap = ""
try:
    pump(5)
    key("7", 3)          # Storage
    for _ in range(9):   # v steps through its tabs: Mounts ... Btrfs
        key("v", 1.2)
    check("Storage › Btrfs lists uitest at /mnt/b with both devices", wait_for("Btrfs:", "uitest", "/mnt/b", f"/dev/{D1}", f"/dev/{D2}", "never scrubbed", t=30))
    filt("uitest")
    key("c", 2)
    check("c previews a scrub of uitest", wait_for("Scrub uitest (/mnt/b)", "btrfs scrub start /mnt/b", t=30))
    key("y", 4)
    # the row follows by itself: the tab reads btrfs again every few seconds after a change
    check("y starts it: the row says scrubbing, btrfs says running", wait_for("done: Scrub", t=30) and wait_for("scrubbing", t=20) and scrub_becomes("running", 5))
    key("s", 2)
    check("s previews cancelling it", wait_for("Cancel the scrub of uitest", t=30))
    key("y", 4)
    check("y cancels it", wait_for("done: Cancel", t=30) and scrub_becomes("aborted"))
    sh(f"for f in /sys/fs/btrfs/{U}/devinfo/*/scrub_speed_max; do echo 0 > $f; done")
    key("n", 2)
    check("n opens the snapshot form for /mnt/b with a dated name", wait_for("New snapshot of uitest", "/mnt/b", "snap-", t=20))
    snap = next((w for w in text().split() if w.startswith("snap-")), "")
    key("\r", 3)
    check(f"  Enter previews the read-only snapshot {snap}", wait_for(f"Snapshot /mnt/b as /mnt/b/.snapshots/{snap}", "subvolume snapshot -r", t=30))
    key("y", 4)
    check("  y makes it (read-only)", wait_for("done: Snapshot", t=30) and "readonly" in sh(f"btrfs subvolume show /mnt/b/.snapshots/{snap}").stdout)
    filt(snap)
    check("  its row says snapshot, read-only", wait_for("snapshot, read-only", t=20))
    key("x", 2)
    check("x opens the delete form", wait_for("Delete the snapshot", t=20))
    for c in "wrong":
        key(c, 0.05)
    key("\r", 2)
    check("  a wrong name is refused", wait_for(f"type {snap} exactly to confirm", t=10))
    key("\x15", 0.3)     # Ctrl-U
    for c in snap:
        key(c, 0.05)
    key("\r", 3)
    check("  its name typed: the preview deletes it, one-way", wait_for(f"Delete the snapshot /mnt/b/.snapshots/{snap}", "one-way", t=30))
    key("y", 4)
    check("  y deletes it", wait_for("done: Delete", t=30) and sh(f"btrfs subvolume show /mnt/b/.snapshots/{snap}").returncode != 0)
    filt("uitest")
    key("b", 2)
    check("b opens the balance form (50% by default)", wait_for("Balance uitest", "50", t=20))
    key("\r", 3)
    check("  Enter previews it, one-way", wait_for("Balance uitest (/mnt/b): data chunks up to 50% used", "-dusage=50", t=30))
    key("y", 5)
    check("  y starts it", wait_for("done: Balance", t=60))
    key("i", 2)
    check("i shows its UUID, space by type, devices and the scrub", wait_for(U, "Metadata", "Device 1", "Scrub:", t=20))
    key("\x1b", 0.8)
finally:
    key("q", 1)
    sh("btrfs balance cancel /mnt/b; umount /mnt/b")
    for d in disks:
        sh(f"wipefs -qa /dev/{d}")
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
