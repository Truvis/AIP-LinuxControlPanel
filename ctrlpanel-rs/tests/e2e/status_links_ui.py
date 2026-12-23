#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The status line's file links (no container needed; pyte): Settings › Report writes a
# report and names it in the status line; a click on the path opens it, formatted (headings
# without their #, tables drawn with │, the raw Markdown not shown); a click elsewhere copies the
# message (OSC 52 goes to the terminal) and leaves it there, its path still a link.
#   python3 status_links_ui.py [path to ctrlpanel]
import os, pty, re, select, sys, tempfile, time, fcntl, termios, struct, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "target/release/ctrlpanel"
ROWS, COLS = 45, 180
out_dir = tempfile.mkdtemp(prefix="ctrlpanel-reports-")
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
raw = bytearray()
passed = failed = 0


def pump(t):
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                b = os.read(fd, 65536)
            except OSError:
                return
            raw.extend(b)
            stream.feed(b)


def text():
    return "\n".join(l.rstrip() for l in screen.display)


def key(k, t=1.0):
    os.write(fd, k.encode())
    pump(t)


def click(x, y, t=1.5):
    os.write(fd, f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m".encode())
    pump(t)


def find(word):
    for y, line in enumerate(screen.display):
        x = line.find(word)
        if x >= 0:
            return x, y
    return None


def check(desc, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}")
        print(text())


def wait_for(pred, t=60):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if pred():
            return True
    return False


try:
    pump(8)
    key(",", 2)
    key("v", 2)
    check("Settings › Report offers the full report", "Full report" in text())
    # into the section, onto its first row, and open it
    key("\x1b[C", 0.5)
    key("\r", 2)
    check("its form", wait_for(lambda: "Save in" in text(), 10))
    # the folder field: a fresh directory, so the path is this run's
    key("\t", 0.3)
    key("\x15", 0.3)
    for c in out_dir:
        key(c, 0.02)
    key("\r", 2)
    check("written, the path in the status line", wait_for(lambda: "report saved:" in text(), 180))
    m = re.search(r"report saved: (\S+\.md)", text())
    path = m.group(1) if m else ""
    check(f"the file is there ({path})", os.path.isfile(path))
    at = find(path)
    click(at[0] + 3, at[1], 3)
    check("a click on the path opens it", wait_for(lambda: "Markdown, formatted" in text(), 10))
    body = text()
    check("  headings without their #", "# System report" not in body and "System report" in body)
    check("  tables drawn with │, no pipe rows", "│" in body and not re.search(r"^\s*\|.*\|\s*$", body, re.M))
    key("\x1b", 1)
    at = find("report saved:")
    raw.clear()
    click(at[0] + 2, at[1], 2)
    check("a click on the message copies it (OSC 52 to the terminal)", b"\x1b]52;c;" in raw)
    check("  and it stays, marked copied", "copied: report saved:" in text())
    at = find(path)
    click(at[0] + 3, at[1], 3)
    check("  its path still opens the report", wait_for(lambda: "Markdown, formatted" in text(), 10))
    key("\x1b", 1)
finally:
    key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
