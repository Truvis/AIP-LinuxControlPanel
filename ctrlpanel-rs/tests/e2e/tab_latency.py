#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""How long the panel takes to show what a key asks for: each section, opened the first time and
again, and each sub-tab (v), timed from the key to the sidebar selecting it. A command the panel
runs on its UI thread when a view opens shows here as a slow switch, and in use as keys that land
late (Packages > Installed ran apt-mark on it: a second where apt keeps no cache). Fails when
one takes over LIMIT seconds (env TAB_LIMIT, 0.5). The panel runs --dry-run; with --as-nobody
as uid 65534 (tab_latency_user.py), the walker staying root.

  python3 tab_latency.py [path to ctrlpanel] [--as-nobody]
"""
import fcntl, os, pty, re, select, struct, sys, termios, time

import pyte

AS_NOBODY = "--as-nobody" in sys.argv
ARGS = [a for a in sys.argv[1:] if a != "--as-nobody"]
CP = ARGS[0] if ARGS else "/work/ctrlpanel"
LIMIT = float(os.environ.get("TAB_LIMIT", "0.5"))
# Dashboard last: the panel opens on it, and a key that changes nothing would be timed out
SECTIONS = "234567890-=+*!@,1"
ROWS, COLS = 46, 180
# the theme whose sidebar background where() knows
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
HOME = "/tmp/tab-latency-home"
if AS_NOBODY:
    os.makedirs(HOME, exist_ok=True)
    os.chmod(HOME, 0o1777)
pid, fd = pty.fork()
if pid == 0:
    if AS_NOBODY:
        os.environ["HOME"] = HOME
        os.execvp("setpriv", ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", CP, "--dry-run"])
    os.execv(CP, [CP, "--dry-run"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)


def pump(t):
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.01)[0]:
            try:
                stream.feed(os.read(fd, 65536))
            except OSError:
                return


def where():
    """The selected section's name and its current sub-tab, as popup_audit.py reads them: the
    section by the sidebar's selection background, the sub-tab by its ▸."""
    side = []
    for y in range(4, ROWS - 8):
        t = screen.display[y][:25]
        if t.startswith("│") and t.strip("│ "):
            side.append((t.strip("│ ").rstrip(), screen.buffer[y][3].bg not in ("default", "1a1b26")))
    for i, (t, sel) in enumerate(side):
        if sel and not t.startswith(("├", "└")):
            sec = re.split(r"\s{2,}", t[2:].strip() if len(t) > 2 and t[1] == " " else t)[0]
            cur, n = "", 0
            for s, _ in side[i + 1:]:
                if not s.startswith(("├", "└")):
                    break
                n += 1
                if s[1:].strip().startswith("▸"):
                    cur = s[1:].strip()[1:].strip()
            return sec, cur, n
    return "", "", 0


def timed(keys, changed):
    """Send keys; seconds until changed(before, now) holds (15 at most), and where() then."""
    before, t0 = where(), time.time()
    os.write(fd, keys)
    while time.time() - t0 < 15:
        pump(0.01)
        now = where()
        if now[0] and changed(before, now):
            break
    return round(time.time() - t0, 2), where()


pump(8)
rows = []
for visit in ("first", "again"):
    for k in SECTIONS:
        t, (sec, cur, n) = timed(k.encode(), lambda b, a: a[0] != b[0] or a[1] != b[1])
        if not sec:
            continue
        rows.append((t, f"{sec} ({visit} visit)"))
        # the view's own loading, in the background, before the next key
        pump(1.5)
        if visit == "again":
            continue
        # its sub-tabs once the sidebar has drawn them (the frame that selects the section
        # may not list them yet)
        n = where()[2]
        for _ in range(n):
            t, (_, tab, _) = timed(b"v", lambda b, a: a[1] != b[1])
            rows.append((t, f"{sec} › {tab or '?'}"))
            pump(1.0)
os.write(fd, b"q")
pump(1)
rows.sort(reverse=True)
slow = [r for r in rows if r[0] > LIMIT]
for t, what in slow:
    print(f"  FAIL  {what}: {t} s")
who = " as nobody" if AS_NOBODY else ""
print("slowest: " + "; ".join(f"{w} {t} s" for t, w in rows[:5]))
# in the form sweep.py counts
print(f"tab_latency{who}: {len(rows) - len(slow)} passed, {len(slow)} failed (switches over {LIMIT} s)")
sys.exit(1 if slow or not rows else 0)
