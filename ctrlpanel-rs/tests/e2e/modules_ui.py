#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Kernel > Modules in the panel, on a real kernel with modules (run as root in the e2e-modules.sh
# guest, with pyte): the popup tree, Space marks, an
# action on several marked modules, and the add form. Answers every preview with Esc.
import os, pty, re, select, sys, time, fcntl, termios, struct, subprocess, pyte
import ptykeys

ROWS, COLS = 50, 200
subprocess.run("modprobe wireguard; modprobe vxlan", shell=True)
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv("/work/ctrlpanel", ["/work/ctrlpanel"])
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


_keys = None


def key(k, t=1.0):
    # one key at a time, each read by the panel before the next is sent (ptykeys.py)
    global _keys
    if _keys is None:
        _keys = ptykeys.Keys(pid, fd, pump)
    _keys.send(k, t)


def check(desc, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}")
        print(text())


def wait_for(s, t=60):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if s in text():
            return True
    return False


def filt(word):
    key("/", 0.4)
    for c in word:
        key(c, 0.05)
    key("\r", 1.0)


def pick(name, tries=6):
    """Step down to module NAME's row: the filter also matches the modules it uses (their Used
    by column names it), and those can sort first (ip6_udp_tunnel and udp_tunnel for vxlan)."""
    for _ in range(tries):
        if re.search(r"▌(✓ )?" + re.escape(name) + " ", text()):
            return True
        key("\x1b[B", 0.6)
    return bool(re.search(r"▌(✓ )?" + re.escape(name) + " ", text()))


pump(4)
key("-", 2)          # Kernel
key("v", 2)          # Modules (loaded)
check("the Modules tab opens (its groups as chips)", wait_for("Third-party", 90))
# the chips come before the rows: reading every module's details takes a while in a slow VM
wait_for("wireguard", 180)
filt("udp_tunnel")
# the filter matches at word starts, so ip6_udp_tunnel (loaded on newer kernels, where
# wireguard needs it too) can be the first row: step down to udp_tunnel itself
pick("udp_tunnel")
key("\r", 1)         # its popup; the trees are read after it opens
wait_for("└─ wireguard", 60)
check("the popup has a Used by tree with vxlan and wireguard", re.search(r"module\s+udp_tunnel\b", text(), re.I) and "Used by" in text() and "├─ vxlan" in text() and "└─ wireguard" in text())
check("  and a Requires section", "Requires" in text())
key("\x1b", 0.6)
key("\x1b", 0.6)
# mark vxlan and wireguard, then unload both at once
filt("vxlan")
pick("vxlan")
key(" ", 0.8)
key("\x1b", 0.6)
filt("wireguard")
pick("wireguard")
key(" ", 0.8)
check("two rows marked (the title counts them)", "2 marked" in text())
key("\x1b", 0.6)
key("x", 4)
t = text()
check("x previews unloading both marked modules, udp_tunnel's holders handled", "Unload kernel modules" in t and "vxlan" in t and "wireguard" in t and "modprobe -r -- vxlan" in t and "modprobe -r -- wireguard" in t)
key("\x1b", 1.0)
check("the marks were used up by the action", "marked" not in text())
# the add form, on dummy, from Could load (dummy isn't loaded)
key("\x1b", 0.6)
key("v", 3)
check("the Could load tab lists dummy", wait_for("Could load", 30))
filt("dummy")
key("m", 2)
t = text()
check("m opens the add form", "Add a kernel module" in t)
check("  with the module's parameters in its help", "numdummies" in t)
key("\x1b", 0.6)
key("\x1b", 0.6)
key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
