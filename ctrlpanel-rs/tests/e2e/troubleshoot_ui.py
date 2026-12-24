#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Troubleshoot in the panel (run as root in the e2e-troubleshoot.sh guest, with pyte): the
# section's key, a planted failed unit as a finding, Enter going to Services, i explaining, and
# the USE grid.
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte

ROWS, COLS = 50, 220
# the failed unit exists before the panel's first run
subprocess.run(['systemd-run', '--quiet', '--unit=cpts-ui-fail', '-p', 'Restart=no', '/bin/false'])
for _ in range(60):  # (a busy guest needs a while)
    if subprocess.run(['systemctl', 'is-failed', '--quiet', 'cpts-ui-fail']).returncode == 0:
        break
    time.sleep(0.5)
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1] if len(sys.argv) > 1 else "/work/ts/ctrlpanel", [sys.argv[1] if len(sys.argv) > 1 else "/work/ts/ctrlpanel"])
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


try:
    pump(4)
    key("!", 2)
    check("! opens Troubleshoot, which checks in the background", wait_for("Troubleshoot", t=10))
    check("  the failed unit is a finding", wait_for("cpts-ui-fail.service failed", t=60))
    check("  pointing at Services", "Services" in text())
    filt("cpts-ui-fail")
    key("i", 1.5)
    check("i explains it", wait_for("Look next", t=30))
    key("\x1b", 0.8)
    key("\r", 2)
    check("Enter goes to Services", wait_for("cpts-ui-fail", "Services", t=60))
    key("!", 2)
    key("v", 1.5)
    check("the second tab is the USE grid", wait_for("UTILIZATION", "SATURATION", "ERRORS", t=10) and "Pressure" in text())
finally:
    subprocess.run(["systemctl", "reset-failed", "cpts-ui-fail"])
key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
