#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Storage › Network disks, as root on a machine with the nbd and iscsi_tcp modules and the test
# servers of e2e-netdisk.sh, with pyte: n connects the NBD export (a bad port refused in the
# form; the preview; the row connected), b turns connecting at boot off, x disconnects it; s
# discovers the portal's targets and logs in to the one chosen (its row and disk), x logs out.
#   python3 netdisk_ui.py [path to ctrlpanel] [server] [export] [portal] [target]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
SRV = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
EXP = sys.argv[3] if len(sys.argv) > 3 else "data"
PORTAL = sys.argv[4] if len(sys.argv) > 4 else "127.0.0.1"
TGT = sys.argv[5] if len(sys.argv) > 5 else "iqn.2026-12.test.ctrlpanel:disk1"
ROWS, COLS = 50, 200
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
tab = open("/etc/nbdtab").read() if os.path.exists("/etc/nbdtab") else ""
if os.path.exists("/sys/block/nbd0/pid") or any(l.split()[:1] == ["nbd0"] for l in tab.splitlines()):
    print("needs nbd0 free")
    sys.exit(2)

os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0
DOWN, ENTER, ESC = "\x1b[B", "\r", "\x1b"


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
    # The panel drops keys while a change is still being applied ("working… please wait"): a
    # change's side effect can show (a file gone) before its last steps (a systemd reload) end.
    # Look at the screen as it is now first: until() doesn't read it.
    pump(0.3)
    end = time.time() + 120
    while "working… please wait" in text() and time.time() < end:
        pump(0.3)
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


def wait_for(*words, t=30):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def find(word):
    key("/", 0.4)
    key("\x7f" * 40, 0.3)
    typed(word)
    key(ENTER, 1.0)


def until(cond, t=30):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.5)
    return False


try:
    pump(8)
    key("7", 5)                # Storage
    for _ in range(10):        # v steps through its tabs to Network disks
        key("v", 1.5)
    check("Storage › Network disks", wait_for("Network disks: NBD", "n NBD export", t=30))
    key("n", 2)
    typed(SRV)                 # Server
    key(DOWN, 0.3)
    typed(EXP)                 # Export
    key(DOWN, 0.3)
    key("\x15", 0.3)
    typed("0")                 # Port: 0
    key(ENTER, 3)
    check("a port of 0 is refused in the form", wait_for("Port: a number from 1 to 65535", t=10))
    key("\x15", 0.3)
    typed("10809")
    key(ENTER, 5)
    check("the preview: the export, the device, nbdtab, the boot drop-in", wait_for(f"Connect the NBD export {EXP} on {SRV} as /dev/nbd0", "/etc/nbdtab", "ctrlpanel.conf", t=20))
    key("y", 30)
    check("  applied: /dev/nbd0 connected", until(lambda: os.path.exists("/sys/block/nbd0/pid")))
    find("nbd0")
    check("  its row: connected, from the export, at boot", wait_for("/dev/nbd0", "connected", f"{EXP} on {SRV}", t=20))
    key("b", 3)
    check("b: the preview turns boot off", wait_for("Don't connect /dev/nbd0 at boot", t=10))
    key("y", 15)
    check("  applied: not wanted at boot", until(lambda: not os.path.exists("/etc/systemd/system/remote-fs-pre.target.wants/nbd@nbd0.service")))
    find("nbd0")
    key("d", 3)
    check("d: the preview disconnects it for now", wait_for("Disconnect /dev/nbd0 for now", "its configuration stays", t=10))
    key("y", 15)
    check("  applied: disconnected, still in nbdtab", until(lambda: not os.path.exists("/sys/block/nbd0/pid") and "nbd0 " in open("/etc/nbdtab").read()))
    find("nbd0")
    check("  its row: disconnected", wait_for("/dev/nbd0", "disconnected", t=20))
    key("c", 3)
    check("c: the preview connects it from nbdtab", wait_for("Connect /dev/nbd0", "nbd-client nbd0", t=10))
    key("y", 20)
    check("  applied: connected again", until(lambda: os.path.exists("/sys/block/nbd0/pid")))
    find("nbd0")
    key("x", 3)
    check("x: the preview disconnects it", wait_for("Disconnect /dev/nbd0", t=10))
    key("y", 15)
    check("  applied: disconnected, out of nbdtab", until(lambda: not os.path.exists("/sys/block/nbd0/pid") and "nbd0 " not in open("/etc/nbdtab").read()))
    key("s", 2)
    typed(PORTAL)
    key(ENTER, 8)
    check("s: the portal's targets", wait_for(f"iSCSI targets at {PORTAL}:3260", TGT, t=30))
    key(ENTER, 4)
    check("  the preview logs in", wait_for(f"Log in to the iSCSI target {TGT}", "node.startup", t=10))
    key("y", 30)
    disk = lambda: sh("iscsiadm -m session -P 3 2>/dev/null | sed -n 's/.*Attached scsi disk \\([a-z]*\\).*/\\1/p'").stdout.strip()
    check("  applied: logged in, a disk", until(lambda: disk() != "", t=40))
    find("iqn.2026")
    check("  its row: logged in, its disk", wait_for("logged in", f"/dev/{disk()}", t=20))
    key("x", 3)
    check("x: the preview logs out", wait_for(f"Log out of the iSCSI target {TGT}", t=10))
    key("y", 20)
    check("  applied: no session, no node record", until(lambda: disk() == "" and TGT not in sh("iscsiadm -m node").stdout, t=30))
finally:
    key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
