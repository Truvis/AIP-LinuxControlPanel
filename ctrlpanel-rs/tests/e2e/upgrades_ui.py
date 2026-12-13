#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Packages › Updates in the panel, as root with pyte, on Debian or Ubuntu with updates pending:
# the title says how old the package lists are; a held package shows as held in the list; U
# refreshes the lists, works out the upgrade and shows what it will do (held packages named),
# Esc cancels it (with only the held package pending, it says there is nothing to install and
# why); D does the same for a full upgrade; F says there is nothing to repair.
# Nothing is installed.
#   python3 upgrades_ui.py [path to ctrlpanel]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
pending = [l.split("/")[0] for l in sh("apt list --upgradable 2>/dev/null").stdout.splitlines() if "upgradable from" in l]
if not pending:
    print("no updates pending: nothing to show")
    sys.exit(0)
HELD = pending[0]
sh(f"apt-mark hold {HELD}")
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


try:
    pump(8)
    key("9", 3)
    check("Packages › Updates: how old the lists are", wait_for("Pending updates (package lists from", "NOT IN AN UPGRADE", t=60))
    check(f"  the held package ({HELD}) shows as held", wait_for(HELD, t=20) and any(HELD in l and "held" in l for l in screen.display))
    key("U", 1)
    check("U: works out the upgrade, refreshing the lists first", wait_for("Working out the upgrade", t=10) or wait_for("Upgrade all packages (", t=5))
    if len(pending) > 1:
        check("  then shows what it will do", wait_for("Upgrade all packages (", "upgrades ", t=240))
    else:
        check("  then says there's nothing to install, the held package being all there is", wait_for("nothing to install now", t=240))
    check(f"  and names the held package", "held" in text() and HELD in text())
    key("\x1b", 1.5)
    check("Esc cancels it", "Upgrade all packages (" not in text())
    key("D", 1)
    check("D: the full upgrade's preview", wait_for("Full upgrade", "dist-upgrade", t=240) or wait_for("nothing to do", t=5))
    key("\x1b", 1.5)
    key("F", 2)
    check("F: nothing to repair", wait_for("no interrupted install to repair", t=10))
    key("q", 1)
finally:
    try:
        os.kill(pid, 9)
    except OSError:
        pass
    sh(f"apt-mark unhold {HELD}")
print(f"passed {passed}, failed {failed}")
sys.exit(1 if failed else 0)
