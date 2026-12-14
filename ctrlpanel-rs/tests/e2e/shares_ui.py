#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Storage › Shares in the panel (run as root with pyte): the title and keys, the three forms and the
# fields that show only for some choices, and a preview (answered n: nothing changes).
#   python3 shares_ui.py [CTRLPANEL]
import os, pty, select, sys, time, fcntl, termios, struct, pyte

BIN = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/ctrlpanel"
ROWS, COLS = 50, 220
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off")
pid, fd = pty.fork()
if pid == 0:
    os.execv(BIN, [BIN])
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


TAB, RIGHT = "\t", "\x1b[C"
pump(5)
key("7", 2)          # Storage
for _ in range(12):  # ... Network disks, Shares
    key("v", 1.0)
check("Storage > Shares shows the NFS server's and Samba's state", wait_for("Shares: NFS server", "Samba"))
# the frame arrives top first: under load the title can be new while the key bar is still the
# Network disks tab's, so this waits for the key bar too
check("  with its keys in the key bar", wait_for("export over NFS", "share with Samba", "mount a share", "Samba password", t=20))

key("n", 1.5)
check("n: the NFS export form", wait_for("Export a directory over NFS", "Directory", "Clients", "Access", "Options", t=10))
for c in "/srv/ui-test":
    key(c, 0.03)
key(TAB, 0.4)
for c in "127.0.0.1":
    key(c, 0.03)
key("\r", 3)
check("  Enter: the preview names the directory, the client and read-only", wait_for("Export /srv/ui-test over NFS to 127.0.0.1 (read-only)", t=30))
check("  and says what exports(5) does by default", "root_squash" in text() and "2049" in text())
key("n", 1.5)
check("  n: nothing changed", wait_for("nothing was changed", t=10) and not os.path.exists("/etc/exports.d/ctrlpanel.exports"))
check("  and the form comes back, as filled in", "Export a directory over NFS" in text() and "127.0.0.1" in text())
key("\x1b", 1.5)

key("s", 1.5)
check("s: the Samba share form, Users shown for these users", wait_for("Share a directory with Samba", "Name", "Who", "Users", t=45))
for _ in range(3):   # Name, Directory, Access, then Who
    key(TAB, 0.4)
key(RIGHT, 0.6)      # these users -> any Samba user
key(RIGHT, 0.6)      # -> guests
check("  guests: the Users field goes away", "guests need no password" in text() and "user names and @groups" not in text())
key("\x1b", 1.2)

key("m", 1.5)
check("m: the mount form, User and Owner for SMB", wait_for("Mount another machine's share", "Share", "Mount point", "User", "Owner here", t=10))
key(RIGHT, 0.6)      # smb -> nfs
check("  NFS: no User or Owner", "Owner here" not in text())
key("\x1b", 1.2)
key("q", 1)
print(f"\nshares_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
