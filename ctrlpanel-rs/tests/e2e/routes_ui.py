#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Static routes in Network › Interfaces' form, as root in a booted container running
# systemd-networkd with its own network namespace, with pyte: a veth (tnd8) with a .network file
# that has one [Route]. The form shows the route; a change of the MTU alone leaves the [Route]
# as it is; routes typed in replace it (file and kernel); a route with host bits set is refused
# in the form; the details show the route. The interface and its file are removed at the end.
#   python3 routes_ui.py [path to ctrlpanel]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
F = "/etc/systemd/network/50-tnd8.network"
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
if sh("systemctl is-active systemd-networkd").stdout.strip() != "active":
    print("needs systemd-networkd running")
    sys.exit(2)


def cleanup():
    sh("ip link del tnd8")
    if os.path.exists(F):
        os.remove(F)
    sh("networkctl reload")


cleanup()
sh("ip link add tnd8 type veth peer name xnd8 && ip link set xnd8 up")
with open(F, "w") as f:
    f.write("[Match]\nName=tnd8\n\n[Network]\nAddress=10.10.11.2/24\n\n[Route]\nDestination=10.110.0.0/16\nGateway=10.10.11.1\n")
sh("networkctl reload; sleep 2")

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


def routes_field():
    # Method, Addresses, Gateway, DNS servers, MTU, IPv6, then Static routes (the IPv6 address
    # fields show only for static IPv6)
    for _ in range(6):
        key(DOWN, 0.3)


try:
    pump(6)
    key("6", 4)          # Network, on Interfaces
    find("tnd8")
    key("s", 2)
    check("the form shows the interface's route", wait_for("Static routes", "10.110.0.0/16 via 10.10.11.1"))
    for _ in range(4):   # to MTU
        key(DOWN, 0.3)
    key("\x15", 0.3)
    typed("1400")
    key(ENTER, 4)
    preview = text()
    check("an MTU change: the preview adds MTUBytes= and leaves the [Route]", "MTUBytes=1400" in preview and "- Destination" not in preview and "-   Destination" not in preview)
    key("y", 8)
    key("k", 3)
    body = open(F).read()
    check("  kept: the file has the MTU and still the route", "MTUBytes=1400" in body and "Destination=10.110.0.0/16" in body)
    key(ESC, 0.5)
    key("s", 2)
    routes_field()
    key("\x15", 0.3)
    typed("10.111.0.0/16 via 10.10.11.1 metric 7")
    key(ENTER, 4)
    check("new routes: the preview replaces the [Route]", wait_for("Destination=10.111.0.0/16", "Metric=7", t=10) and "10.110.0.0/16" in text())
    key("y", 8)
    key("k", 3)
    body = open(F).read()
    check("  kept: the file has the new [Route] only", "Destination=10.111.0.0/16" in body and "Metric=7" in body and "10.110.0.0" not in body)
    for _ in range(40):
        if "10.111.0.0/16 via 10.10.11.1" in sh("ip route show dev tnd8").stdout:
            break
        time.sleep(0.25)
    out = sh("ip route show dev tnd8").stdout
    check("  the kernel has the new route, not the old", "10.111.0.0/16 via 10.10.11.1" in out and "metric 7" in out and "10.110.0.0/16" not in out)
    key(ESC, 0.5)
    key("s", 2)
    routes_field()
    key("\x15", 0.3)
    typed("10.0.0.5/8 via 10.10.11.1")
    key(ENTER, 3)
    check("a route with host bits set is refused in the form", wait_for("bits set past the prefix length", t=10))
    key(ESC, 0.8)
    key(ESC, 0.8)
    key(ENTER, 2)
    check("the details show the route", wait_for("routes", "10.111.0.0/16 via 10.10.11.1 metric 7", t=10))
    key(ESC, 0.8)
finally:
    key("q", 1)
    cleanup()
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
