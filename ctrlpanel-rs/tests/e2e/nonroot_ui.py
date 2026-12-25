#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The panel as a normal user: every section and every tab is opened and given time to load, and
no screen may show an OS error number, a raw permission error or a panic, nor may the panel exit.
Then a change is attempted (a hardening fix): the Root needed box must offer the restart as root,
and n must leave the panel read-only and running. Run as a user without root, with pyte:
  python3 nonroot_ui.py [CTRLPANEL]"""
import os, pty, re, select, sys, time, fcntl, termios, struct, pyte

BIN = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/ctrlpanel"
ROWS, COLS = 50, 200
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off")
pid, fd = pty.fork()
if pid == 0:
    os.execv(BIN, [BIN])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0
alive = True
RAW = re.compile(r"os error \d+|panicked|Permission denied \(|EACCES|EPERM|No such file or directory \(")


def pump(t):
    global alive
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                d = os.read(fd, 65536)
            except OSError:
                alive = False
                return
            if not d:
                alive = False
                return
            stream.feed(d)


def text():
    return "\n".join(l.rstrip() for l in screen.display)


def key(k, t=0.8):
    if alive:
        os.write(fd, k.encode())
    pump(t)


def check(desc, cond, show=False):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}")
        if show:
            print(text())


pump(6)
check("the panel starts for a normal user", alive and "Sections" in text())
check("  and says it is read-only", "read-only" in text())
# the read-only label in the header offers the restart as root; n keeps it read-only
x = next((l.find("read-only") for l in screen.display[:3] if "read-only" in l), -1)
y = next((i for i, l in enumerate(screen.display[:3]) if "read-only" in l), 0)
os.write(fd, f"\x1b[<0;{x + 2};{y + 1}M\x1b[<0;{x + 2};{y + 1}m".encode())
pump(1.5)
check("  a click on it offers the restart as root", "Root needed" in text(), True)
key("n", 1)
bad = []
for sec in "1234567890-=+*!@,":
    key(sec, 3)
    seen = set()
    for tab in range(8):
        t = text()
        m = RAW.search(t)
        title = next((l.strip()[:60] for l in screen.display[3:6] if l.strip()), "")
        if m:
            line = next(l for l in t.splitlines() if m.group(0) in l)
            bad.append(f"section {sec} tab {tab}: {line.strip()[:160]}")
        sig = t[:2000]
        if sig in seen:
            break
        seen.add(sig)
        key("v", 2.5)
    if not alive:
        break
check("every section and tab opened without the panel exiting", alive)
check("no raw OS error, permission error or panic on any screen", not bad)
for b in bad[:20]:
    print("        " + b)

# a change: Security, the checks (slower to audit without root), f fixes the selected one. The
# sweep above left Security on its last tab: a click on Checks in the sidebar brings it back.
key("0", 2)
at = next(((l.find("Checks"), i) for i, l in enumerate(screen.display) if "├ Checks" in l or "├ ▸ Checks" in l), None)
if at:
    os.write(fd, f"\x1b[<0;{at[0] + 2};{at[1] + 1}M\x1b[<0;{at[0] + 2};{at[1] + 1}m".encode())
    pump(2)
end = time.time() + 120
while time.time() < end and "audited" not in text():
    pump(0.5)
key("f", 1)
end = time.time() + 15
while time.time() < end and "Root needed" not in text():
    pump(0.5)
check("a change asks for root: the Root needed box", "Root needed" in text(), True)
check("  offering the restart as root", "Restart as root" in text() or "neither sudo nor doas" in text().lower())
key("n", 1)
check("n leaves the panel read-only and running", alive and "Root needed" not in text() and "Sections" in text())
key("q", 1)
print(f"\nnonroot_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
