#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Network › Forwarding, as root in a booted container with firewalld and pyte: n adds a port
# forward through the form (the preview names firewall-cmd's forward port, at runtime and
# permanent), kept; the row shows it and firewalld has it; a forward to this machine's own port
# refused in the form; x takes it away, kept; f previews IP forwarding; i says what is left
# alone. firewalld is started for the test and stopped again.
#   python3 nat_ui.py [path to ctrlpanel]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
if sh("command -v firewall-cmd").returncode != 0:
    print("needs firewalld")
    sys.exit(2)
sh("systemctl start firewalld; sleep 2")
# a forward left from an earlier run
sh("firewall-cmd --remove-forward-port=port=8090:proto=tcp:toport=8000; firewall-cmd --permanent --remove-forward-port=port=8090:proto=tcp:toport=8000")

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
    key("\x7f" * 30, 0.3)
    typed(word)
    key(ENTER, 1.0)



def row():
    return next((l for l in text().splitlines() if "forward tcp 8090" in l and "port forward" in l), "")


try:
    pump(6)
    key("6", 4)          # Network
    for _ in range(9):   # v steps through its tabs: Interfaces ... Forwarding
        key("v", 1.2)
    check("Network › Forwarding names firewalld", wait_for("Forwarding through firewalld", "IPv4 forwarding", t=30))
    key("n", 2)
    check("n opens the port forward form", wait_for("New port forward (firewalld)", "Arriving on", t=10))
    key(DOWN, 0.3)
    typed("8090")
    key(DOWN, 0.3)
    typed(":8090")
    key(ENTER, 2)
    check("  a forward to the same port here is refused", wait_for("needs another port", t=10))
    key("\x15", 0.3)
    typed(":8000")
    key(ENTER, 4)
    check("  the preview: firewall-cmd's forward port, at runtime and permanent", wait_for("--add-forward-port=port=8090:proto=tcp:toport=8000", "--permanent", t=15))
    key("y", 8)
    key("k", 4)
    check("  kept: the row shows it", wait_for("forward tcp 8090 to :8000", t=20) and bool(row()))
    check("  firewalld has it, at runtime and permanent", "port=8090:proto=tcp:toport=8000" in sh("firewall-cmd --list-forward-ports").stdout and "port=8090:proto=tcp:toport=8000" in sh("firewall-cmd --permanent --list-forward-ports").stdout)
    for _ in range(30):  # to its row
        if row() and "▌" in row():
            break
        key(DOWN, 0.2)
    key("x", 3)
    check("x previews taking it away", wait_for("Take away forward tcp 8090 to :8000", "--remove-forward-port", t=15))
    key("y", 8)
    key("k", 4)
    check("  kept: gone from the list and from firewalld", wait_for("Forwarding through firewalld", t=10) and not row() and "8090" not in sh("firewall-cmd --permanent --list-forward-ports").stdout)
    key("f", 3)
    check("f previews IP forwarding", wait_for("IPv4 forwarding", "sysctl -w net.ipv4.ip_forward", t=10))
    key(ESC, 1)
    key("i", 2)
    check("i shows the tool, the zone and IP forwarding", wait_for("tool: firewalld (zone", "IPv4 forwarding:", t=10))
    key(ESC, 0.8)
finally:
    key("q", 1)
    sh("systemctl stop firewalld")
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
