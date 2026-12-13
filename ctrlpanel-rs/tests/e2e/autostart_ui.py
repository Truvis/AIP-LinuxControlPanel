#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Settings › Open on SSH login, in the panel (run as root with pyte, opening on SSH logins off):
# the choice and the users field that shows only for "these users and groups", a preview for
# everyone, a refusal of a bad name, and nothing previewed when nothing changes. Every preview
# is answered n.
#   python3 autostart_ui.py [CTRLPANEL]
import os, pty, select, sys, time, fcntl, termios, struct, pyte

BIN = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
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


def key(k, t=0.6):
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


def wait_for(*words, t=30):
    end = time.time() + t
    while time.time() < end:
        pump(0.4)
        if all(w in text() for w in words):
            return True
    return False


def tabs(n):
    """Move the form's focus N fields on (the Auto theme's hidden fields are skipped)."""
    for _ in range(n):
        key("\t", 0.3)


pump(5)
# , opens the Settings section on its Settings tab; Enter on its first row opens the form
key(",", 1.5)
key("\r", 1.5)
check("Settings has Open on SSH login", wait_for("Settings", "Open on SSH login"))
check("  the users field hidden while it is off", "Users and groups" not in text())
tabs(3)  # Colour theme, Animations, Open at, then Open on SSH login
key("\x1b[C", 0.6)  # → the next choice: everyone
check("  → everyone", "everyone" in text())
key("\r", 2)
check("Enter previews opening it for everyone", wait_for("Open ctrlpanel on SSH logins for everyone"))
check("  with the hook and its conditions", "zz-ctrlpanel-autostart.sh" in text())
key("n", 1)
key(",", 1.5)
key("\r", 1.5)
tabs(3)
key("\x1b[C", 0.4)
key("\x1b[C", 0.6)  # these users and groups
check("these users and groups shows the users field", wait_for("Users and groups"))
tabs(1)
for c in "root,x;y":
    key(c, 0.05)
key("\r", 2)
check("a bad name is refused", wait_for("isn't a user or group name"))
key("\x1b", 0.5)
key(",", 1.5)
key("\r", 1.5)
key("\r", 2)
check("saving with it unchanged previews nothing", "Preview" not in text() and "settings saved" in text())
key("q", 1)
print(f"\nautostart_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
