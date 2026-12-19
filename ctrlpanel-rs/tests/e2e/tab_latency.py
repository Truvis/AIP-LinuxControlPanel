#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""How long each sub-tab takes to show: in every section, v from one sub-tab to the next, timed
from the key to the sidebar marking the new one. A command run on the UI thread when a tab
opens shows here as a slow switch, and in use as keys that land late (Packages > Installed ran
apt-mark on it: a second where apt keeps no cache). Fails when a switch takes over LIMIT
seconds (env TAB_LIMIT, 0.5). The panel runs --dry-run as the calling user.

  python3 tab_latency.py [path to ctrlpanel] [rounds]
"""
import fcntl, os, pty, re, select, struct, sys, termios, time

import pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 1
LIMIT = float(os.environ.get("TAB_LIMIT", "0.5"))
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP, "--dry-run"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
screen = pyte.Screen(200, 50)
stream = pyte.ByteStream(screen)
NAME = r"([A-Za-z0-9 &'/.()-]+?)\s*│"


def pump(t):
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.01)[0]:
            try:
                stream.feed(os.read(fd, 65536))
            except OSError:
                return


def marked():
    """The sub-tab the sidebar marks (▸)."""
    for l in screen.display:
        m = re.search(r"[├└] ▸ " + NAME, l)
        if m:
            return m.group(1).strip()
    return None


def tabs():
    return [m.group(1).strip() for l in screen.display for m in [re.search(r"[├└] (?:▸ )?" + NAME, l)] if m]


pump(8)
rows = []
for sec in "1234567890-=+*!,":
    os.write(fd, sec.encode())
    pump(3)
    n = len(tabs())
    if n < 2:
        continue
    for _ in range(ROUNDS * n):
        before, t0 = marked(), time.time()
        os.write(fd, b"v")
        while time.time() - t0 < 15:
            pump(0.01)
            if marked() not in (None, before):
                break
        rows.append((round(time.time() - t0, 2), sec, marked() or f"(after {before})"))
        # the tab's own loading, in the background, before the next switch
        pump(1.0)
os.write(fd, b"q")
pump(1)
rows.sort(reverse=True)
slow = [r for r in rows if r[0] > LIMIT]
for t, sec, name in slow:
    print(f"  FAIL  section {sec}, {name}: {t} s")
print(f"tab_latency: {len(rows)} switches, slowest {rows[0][0] if rows else 0} s ({rows[0][2] if rows else '-'}), {len(slow)} over {LIMIT} s")
sys.exit(1 if slow or not rows else 0)
