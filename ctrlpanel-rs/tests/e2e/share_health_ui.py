#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# A share whose server goes away, in the panel (run as root in a QEMU guest with pyte, after
# e2e-share-health.sh, whose export it sets up again): Storage › Shares says the mount answers;
# with the NFS server stopped it says NOT ANSWERING and the title counts it, the Dashboard and the
# Mounts tab keep drawing (a hard NFS mount blocks whatever touches it), M previews the
# reconnect; with the server back, R checks again and the mount answers.
#   python3 share_health_ui.py [CTRLPANEL]
import os, pty, re, select, subprocess, sys, time, fcntl, termios, struct, pyte
import ptykeys

BIN = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/ctrlpanel"
M, S = "/mnt/sh-health", "/srv/sh-health"
ROWS, COLS = 50, 220


def sh(cmd, t=120):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=t)


# the export and its hard mount (as e2e-share-health.sh makes them)
sh(f"{BIN} -y shares nfs add {S} 127.0.0.1 rw no_root_squash")
sh(f"mkdir -p {M}; grep -q ' {M} ' /etc/fstab || echo '127.0.0.1:{S} {M} nfs rw,hard,_netdev,retry=0 0 0' >> /etc/fstab; systemctl daemon-reload; mount {M}")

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


keys = None


def key(k, t=1.0):
    # one key at a time, each read by the panel before the next is sent (ptykeys.py)
    global keys
    if keys is None:
        keys = ptykeys.Keys(pid, fd, pump)
    keys.send(k, t)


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


def wait_for_gone(word, t=60):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if word not in text():
            return True
    return False


def clock():
    # the header's clock (HH:MM:SS in the top rows): the screen is drawn again when it changes
    m = re.search(r"\b\d\d:\d\d:\d\d\b", "\n".join(screen.display[:3]))
    return m.group(0) if m else ""


def clock_moves(t=30):
    c0 = clock()
    end = time.time() + t
    while time.time() < end:
        pump(1)
        if clock() and clock() != c0:
            return True
    return False


try:
    pump(5)
    key("7", 3)
    for _ in range(12):  # v steps through Storage's tabs: ... Network disks, Shares
        key("v", 1.0)
    check("Storage › Shares: the mount answers", wait_for("Shares:", M, "answering", t=60) and "NOT ANSWERING" not in text())
    check("  its keys: M reconnects, R checks again", "reconnect a mount" in text() and "check again" in text())

    sh("systemctl stop nfs-server")
    key("R", 1)
    check("the server stops, R checks again: NOT ANSWERING, server down", wait_for("NOT ANSWERING, server down", t=60))
    check("  the title counts it", "1 not answering" in text())
    check("  a warning row says what to do", "server down: M reconnects it" in text())

    # M on the mount's row: the reconnect's preview (answered Esc: nothing changes)
    key("/", 0.4)
    for c in "sh-health":
        key(c, 0)
    key("\r", 1)
    for _ in range(4):
        if "▌NFS mount" in text():
            break
        key("\x1b[B", 0.5)
    key("M", 2)
    check("M previews the reconnect: umount -f, mount, check", wait_for(f"Reconnect 127.0.0.1:{S} at {M}", "umount -f", t=30))
    key("\x1b", 1)

    # the screen keeps drawing with a hung mount: the Dashboard, then the Mounts tab
    key("1", 3)
    check("the Dashboard keeps drawing (its clock moves)", wait_for("CPU", t=30) and clock_moves())
    key("7", 3)
    key("v", 1)  # Storage opens on Shares again; v wraps to its first tab, Mounts
    check("Storage › Mounts lists it, NOT ANSWERING, without hanging", wait_for(M, "NOT ANSWERING", t=60))

    sh("systemctl start nfs-server")
    time.sleep(3)
    for _ in range(12):
        key("v", 0.5)
    key("R", 1)
    check("the server is back, R: the mount answers again", wait_for("answering", t=120) and wait_for_gone("NOT ANSWERING", t=120))
finally:
    sh("systemctl start nfs-server")
    os.kill(pid, 9)
    sh(f"umount -f {M}; sed -i '\\#{M} #d' /etc/fstab; {BIN} -y shares nfs remove {S}")

print(f"\nshare_health_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
