#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Bridges in Network › Interfaces, as root in a booted container where systemd-networkd takes
# new configurations, with pyte: two veths, tbu2 with an address of its own (a .network file).
# b on tbu2 opens the bridge or bond form with tbu2 as the member and its address as the
# bridge's; a name in use is refused in the form; a bridge of tbu1 and tbu2 is previewed (the
# .netdev, the member files), applied and kept; the table shows it as a bridge and its ports as
# in it; Enter on a port says its addresses are the bridge's; i lists the ports; a bond
# previews its mode and link monitoring (not applied); x removes the bridge.
#   python3 bridges_ui.py [path to ctrlpanel]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, glob, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
F = "/etc/systemd/network/50-tbu2.network"
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
if "go to systemd-networkd" not in sh(f"{CP} net | head -1").stdout:
    print("needs systemd-networkd to take new configurations")
    sys.exit(2)


def cleanup():
    sh("ip link del tbu1; ip link del tbu2; ip link del bru7")
    for f in [F] + glob.glob("/etc/systemd/network/*ctrlpanel-bru7*"):
        if os.path.exists(f):
            os.remove(f)
    sh("networkctl reload")


cleanup()
sh("ip link add tbu1 type veth peer name xbu1 && ip link set xbu1 up")
sh("ip link add tbu2 type veth peer name xbu2 && ip link set xbu2 up")
with open(F, "w") as f:
    f.write("[Match]\nName=tbu2\n\n[Network]\nAddress=10.94.0.2/24\n")
sh("networkctl reload; sleep 2")

os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0
DOWN, UP, RIGHT, ENTER, ESC = "\x1b[B", "\x1b[A", "\x1b[C", "\r", "\x1b"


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


def field(n, value):
    """Move down n fields from the first, clear it and type a value."""
    for _ in range(n):
        key(DOWN, 0.3)
    key("\x15", 0.3)
    typed(value)


def ports(dev):
    return sorted(os.listdir(f"/sys/class/net/{dev}/brif")) if os.path.isdir(f"/sys/class/net/{dev}/brif") else []


try:
    pump(6)
    key("6", 4)          # Network, on Interfaces
    wait_for("tbu2", t=20)
    find("tbu2")
    key("b", 2)
    check("b: the form, with tbu2 as the member and its address", wait_for("New bridge or bond", "tbu2", "10.94.0.2/24", t=10))
    field(1, "tbu1")     # Name: in use
    key(ENTER, 3)
    check("a name in use is refused in the form", wait_for("there is already an interface tbu1", t=10))
    key("\x15", 0.3)
    typed("bru7")
    key(DOWN, 0.3)       # Members
    key("\x15", 0.3)
    typed("tbu1, tbu2")
    key(ENTER, 4)
    check("the preview: the bridge, its .netdev and the member files", wait_for("Make bridge bru7 of tbu1, tbu2, 10.94.0.2/24", "50-ctrlpanel-bru7.netdev", "05-ctrlpanel-bru7-tbu1.network", t=10))
    for _ in range(4):   # the notes come last
        key("\x1b[6~", 0.4)
    check("  and that tbu2 loses its own addressing", wait_for("tbu2 loses its own addressing", t=5))
    key("y", 8)
    key("k", 3)
    for _ in range(40):
        if ports("bru7") == ["tbu1", "tbu2"] and "10.94.0.2/24" in sh("ip -br addr show bru7").stdout:
            break
        time.sleep(0.25)
    check("  kept: bru7 has tbu1 and tbu2, and the address", ports("bru7") == ["tbu1", "tbu2"] and "10.94.0.2/24" in sh("ip -br addr show bru7").stdout)
    pump(4)
    # the ports' CONFIG says "in bru7" too: the bridge's own row is the one that says bridge
    find("bridge")
    check("the table: bru7 is a static bridge", wait_for("bridge static", t=20))
    find("tbu1")
    check("  tbu1 is in bru7", wait_for("in bru7", t=10))
    key(ENTER, 2)
    check("Enter on a port: its addresses are the bridge's", wait_for("tbu1 is in bru7: its addresses are bru7's", t=10))
    open("/tmp/bridges_ui_after_enter.txt", "w").write(text())
    key(ESC, 0.8)
    find("bridge")
    key("i", 2)
    check("i on bru7: its ports", wait_for("bridge of", "tbu1, tbu2", t=10))
    key(ESC, 0.8)
    key("b", 2)
    key(RIGHT, 0.5)      # Kind: bond
    field(2, "tbu9x")    # Members: a name that isn't there
    key(ENTER, 3)
    check("a member that isn't there is refused", wait_for("no interface tbu9x", t=10))
    key(ESC, 0.8)
    find("bridge")
    key("x", 3)
    check("x on bru7: the removal preview", wait_for("Remove bridge bru7 (tbu1, tbu2)", "ip link delete bru7", t=10))
    key("y", 8)
    key("k", 3)
    for _ in range(40):
        if sh("ip link show bru7").returncode != 0:
            break
        time.sleep(0.25)
    check("  kept: bru7 is gone and its files with it", sh("ip link show bru7").returncode != 0 and not glob.glob("/etc/systemd/network/*ctrlpanel-bru7*"))
finally:
    key("q", 1)
    cleanup()
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
