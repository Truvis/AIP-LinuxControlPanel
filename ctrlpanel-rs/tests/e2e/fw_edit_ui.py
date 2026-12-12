#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Network › Firewall and Rules in the panel, with ufw in charge (run as root with pyte): r on the
# Firewall tab opens Rules; e on a rule the form can describe opens the form, and on one it can't
# (an interface rule) opens "Edit as ufw writes it" filled with the rule. Nothing is applied.
#   python3 fw_edit_ui.py [CTRLPANEL]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte

BIN = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/ctrlpanel"
ROWS, COLS = 50, 220
subprocess.run(["ufw", "allow", "in", "on", "lo", "to", "any", "port", "8097", "proto", "tcp"], capture_output=True)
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


pump(5)
key("6", 2)          # Network
for _ in range(4):   # Interfaces, Listening, Connections, Routes & DNS, Firewall
    key("v", 1.2)
check("the Firewall tab offers r for the rules", wait_for("rules: add, edit, delete", t=30))
key("r", 2)
check("r opens Rules, with ufw's rules", wait_for("allow in on lo to any port 8097 proto tcp", t=30))
# select the interface rule: filter to it
key("/", 0.5)
for c in "8097":
    key(c, 0.05)
key("\r", 1)
key("e", 1.5)
check("e on an interface rule: Edit as ufw writes it, filled with the rule", wait_for("Edit as ufw writes it", "allow in on lo to any port 8097 proto tcp", t=10))
key("\x1b", 1)
key("q", 1)
subprocess.run(["ufw", "delete", "allow", "in", "on", "lo", "to", "any", "port", "8097", "proto", "tcp"], capture_output=True)
print(f"\nfw_edit_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
