#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Popups, the key bar and the inline editor, driven by mouse and keyboard in a
pseudo-terminal with --dry-run (nothing is changed). Checks:

- every popup has the same frame: a title band (◆ and the title) and its buttons;
- the key bar at the bottom names the selected row before its actions (no second bar);
- a double click on a row opens a popup in every section that has rows, and Esc closes it;
- a popup's action button does the action (the popup closes, something happens);
- the inline editor: it opens with the file, typing marks it changed, Esc warns once and closes
  on the second, Ctrl-S on an unchanged file says so, F3 and Ctrl-S open the preview, n cancels;
- clicking in the editor's text moves the cursor there.

usage: python3 tests/e2e/popup_test.py [BINARY]   (needs pyte: pip install pyte; root)
"""
import fcntl
import os
import pty
import re
import select
import struct
import sys
import termios
import time

import pyte

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/release/ctrlpanel"
COLS, ROWS = 160, 46

pid, fd = pty.fork()
if pid == 0:
    os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_STATUS_SEQ="1", CTRLPANEL_MOTION="off")
    os.environ.pop("EDITOR", None)
    os.environ.pop("VISUAL", None)
    os.environ.pop("SUDO_EDITOR", None)
    os.execv(BIN, [BIN, "--dry-run"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
scr = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(scr)
results = []


def pump(secs):
    end = time.time() + secs
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                data = os.read(fd, 65536)
            except OSError:
                return
            if not data:
                return
            stream.feed(data)


def key(s, wait=0.6):
    os.write(fd, s.encode())
    pump(wait)


def click(x, y, wait=0.6, double=False):
    seq = f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m"
    os.write(fd, (seq + seq if double else seq).encode())
    pump(wait)


def screen():
    return "\n".join(scr.display)


def find(needle):
    """(x, y) of the first place `needle` is on screen."""
    for y, line in enumerate(scr.display):
        x = line.find(needle)
        if x >= 0:
            return x, y
    return None


def status():
    m = re.search(r"#(\d+) ", screen())
    return m.group(1) if m else ""


def check(name, ok, detail=""):
    results.append((name, ok))
    print(f"{'ok  ' if ok else 'FAIL'}  {name}{'' if ok or not detail else '  (' + detail + ')'}", flush=True)


def popup_open():
    """The title band of a popup: '◆  Title' inside a box."""
    return re.search(r"│ +◆  \S", screen()) is not None


def close_all():
    for _ in range(3):
        key("\x1b", 0.3)


def open_row(y):
    """Double click the table row at y. A process can end between the list being read and the click
    ("process N has exited"): the rows below are tried then."""
    for dy in range(6):
        click(40, y + dy, 1.5, double=True)
        if "has exited" not in screen():
            return
        close_all()


pump(4)

# 1. The frame of the global popups: a setting's (, opens the Settings section, Enter the form of
# the first setting, the colour theme), Help
for k, title in ((",\r", "Colour theme"), ("?", "Help")):
    key(k, 0.8)
    check(f"{title}: popup with a title band", popup_open() and f"◆  {title}" in screen())
    close_all()
    check(f"{title}: Esc closes it", not popup_open())

# 2. Each section with a table: the key bar names the selected row; a double click on the first row
for sec in "123456789-=+":
    key(sec, 2.5)
    name = (find("▸ ") and scr.display[find("▸ ")[1]][find("▸ ")[0]:].split("   ")[0].strip("▸ ")) or sec
    if find("Filter ") is None:
        check(f"{sec} {name}: no table on this tab (nothing to select)", True)
        continue
    hdr = None
    # the first data row: the line under the table header (a line starting with a column name)
    for y, line in enumerate(scr.display):
        if re.search(r"│ ?[A-Z][A-Z /%]{2,} {2,}[A-Z]", line[26:]) and y + 1 < ROWS:
            hdr = y
            break
    if hdr is None or not scr.display[hdr + 1][26:].strip("│ "):
        check(f"{sec} {name}: no rows to try here (empty list)", True)
        continue
    # the key bar at the bottom names the selected row (▸ NAME) before its actions
    check(f"{sec} {name}: the key bar names the selected row", any("▸ " in scr.display[y] for y in range(ROWS - 4, ROWS)), "no ▸ in the key bar")
    # inside the table (the sidebar and gutter take the first 23 columns)
    browse = "Enter opens" in screen()  # Storage > Disk usage: a double click opens the folder
    before = screen()
    open_row(hdr + 1)
    opened = popup_open()
    if browse:
        check(f"{sec} {name}: double click opens the folder", screen() != before)
        key("\x7f", 0.8)
        continue
    # Storage > Mounts: Enter opens the mount's disk usage (another tab) instead
    tab_after = find("▸ ") and scr.display[find("▸ ")[1]][find("▸ ")[0]:].split("   ")[0].strip("▸ ")
    if not opened and tab_after != name:
        check(f"{sec} {name}: double click opens {tab_after}", True)
        continue
    check(f"{sec} {name}: double click opens a popup", opened)
    if opened:
        has_close = "Esc  Close" in screen() or "Esc  Cancel" in screen() or "n  Cancel" in screen()
        check(f"{sec} {name}: popup has its buttons", has_close)
    close_all()
    check(f"{sec} {name}: Esc closes it", not popup_open())

# 3. A popup's action button: Processes, double click a row, click TERM; the preview opens
key("2", 2.5)
for y, line in enumerate(scr.display):
    if "PID" in line and "USER" in line:
        open_row(y + 1)
        break
btn = find("x  TERM")
check("Processes popup: has the row's actions (TERM, KILL, HUP)", btn is not None and find("K  KILL") is not None)
if btn:
    seq = status()
    click(btn[0] + 2, btn[1], 1.5)
    # the signal's preview, or why not (a kernel thread can't be signalled), and the popup gone
    acted = "Preview: nothing has changed yet" in screen() or status() != seq
    check("Processes popup: the TERM button acts (preview, or why not)", acted, scr.display[-5][:120])
close_all()

# 4. The inline editor: Users > sudo rules > e
key("8", 2.0)
t = find("sudo rules")
if t:
    click(t[0] + 2, t[1], 1.2)
key("e", 1.5)
check("editor: opens the file in a popup", "◆  Edit /etc/sudoers" in screen())
check("editor: shows line numbers and the text", re.search(r"│ +1  ", screen()) is not None)
key("\x13", 0.8)  # Ctrl-S, nothing changed
check("editor: Ctrl-S on an unchanged file says so", "no changes to save" in screen() and popup_open())
key("\x1b[B\x1b[B", 0.4)
key("# test", 0.8)
check("editor: typing marks it changed", "(changed)" in screen() and "# test" in screen())
key("\x1b", 0.8)
check("editor: the first Esc warns about unsaved changes", "Esc again closes without saving" in screen() and popup_open())
key("\x1b", 0.8)
check("editor: the second Esc closes it", not popup_open() and "nothing changed" in screen())
# again: type, then F3 (the Save button's key) opens the preview with visudo's check
key("e", 1.5)
key("\x1b[B# f3", 0.6)
key("\x1bOR", 2.0)  # F3
check("editor: F3 saves to the preview (with visudo's check)", "Preview: nothing has changed yet" in screen() and "visudo" in screen())
key("n", 0.8)
check("editor: n cancels the preview", not popup_open())
# Ctrl-S too, and a click on the Save button
key("e", 1.5)
key("\x1b[B# s", 0.6)
key("\x13", 2.0)
check("editor: Ctrl-S saves to the preview", "Preview: nothing has changed yet" in screen())
key("n", 0.8)
key("e", 1.5)
# a click in the text moves the cursor: click line 5, type, the change lands on line 5
p = find("   5  ")
if p:
    click(p[0] + 8, p[1], 0.6)
    key("Z", 0.6)
    check("editor: a click places the cursor", "Z" in scr.display[p[1]])
save = find("Save and preview")
if save:
    click(save[0] + 2, save[1], 2.0)
    check("editor: the Save button opens the preview", "Preview: nothing has changed yet" in screen())
close_all()
key("\x1b", 0.5)

key("q", 1.0)
bad = [n for n, ok in results if not ok]
print(f"\n{len(results)} checks, {len(bad)} failed")
sys.exit(1 if bad else 0)
