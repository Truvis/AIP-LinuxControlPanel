#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Kernel > Rootkit scan in the panel, on a real kernel (run as root in the e2e-rootscan.sh
# guest, with pyte): the tab, a planted finding and its details, what was checked (c), and the
# deep scan (S) running and finishing.
import os, pty, select, sys, time, fcntl, termios, struct, pyte

ROWS, COLS = 50, 220
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1] if len(sys.argv) > 1 else "/work/rk/ctrlpanel", [sys.argv[1] if len(sys.argv) > 1 else "/work/rk/ctrlpanel"])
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


def wait_for(*words, t=90):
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


open("/usr/include/certbot.h", "w").close()   # a path the Symbiote report names (inert)
try:
    pump(4)
    key("-", 2)          # Kernel
    for _ in range(3):   # Modules, Could load, Rootkit scan
        key("v", 1.5)
    check("the Rootkit scan tab opens", wait_for("Rootkit scan", "S: deep scan", t=120))
    check("  the planted file is an ALERT row", wait_for("ALERT", "/usr/include/certbot.h", t=60))
    filt("certbot")
    key("\r", 1.5)
    check("  Enter shows why (Symbiote, Intezer)", wait_for("Intezer", "T1014", t=30))
    key("\x1b", 0.8)
    key("\x1b", 0.5)
    key("c", 1.5)
    check("c lists what was checked", "What the rootkit scan checked" in text() and "Packet filters" in text() and "Known files" in text())
    key("\x1b", 0.8)
    key("S", 1)
    check("S starts the deep scan", wait_for("deep scan running", t=10))
    check("  and it finishes", wait_for("deep scan done", t=600))
    key("c", 1.5)
    key("\x1b[F", 1)  # End, where the deep ones are: the list can be longer than the box
    check("  c now lists the deep checks too", "Hidden processes" in text() and "Package verification" in text())
    key("\x1b", 0.8)
finally:
    os.remove("/usr/include/certbot.h")
key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
