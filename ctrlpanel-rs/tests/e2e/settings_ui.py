#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The header's live meters and the Settings section, as root with pyte: the meters on the
# header's bottom row (and the old Report, Settings and About labels gone), live values after a
# second, each meter's click opening where it is broken down; , opening Settings, Enter on a row
# opening the form at that setting (Animations toggled and saved, then put back), the profile
# forms and the settings file; the Report tab writing the Kernel tuning report and listing it,
# Enter opening it formatted; A and a click on the mark opening About.
#   python3 settings_ui.py [path to ctrlpanel]
import os, pty, re, select, struct, subprocess, sys, time, fcntl, termios, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 46, 180
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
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
                b = os.read(fd, 65536)
            except OSError:
                return
            stream.feed(b)


def text():
    return "\n".join(l.rstrip() for l in screen.display)


def key(k, t=1.0):
    os.write(fd, k.encode())
    pump(t)


def click(x, y, t=1.5):
    os.write(fd, f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m".encode())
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


def wait_for(*words, t=30):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def row(*words):
    return any(all(w in l for w in words) for l in screen.display)


def sub():
    """The sidebar's selected sub-section: the name after its ▸."""
    m = re.search(r"[├└] ▸ ([^│]+?) *│", text())
    return m.group(1) if m else ""


def goto(n):
    """Select row n (from 0) of the table shown."""
    key("\x1b[H", 0.4)
    for _ in range(n):
        key("\x1b[B", 0.15)
    pump(0.5)


pump(5)
head = screen.display[:3]
check("the meters on the header's bottom row", all(w in head[2] for w in ("CPU", "MEM", "LOAD", "DISK", "NET")))
check("  the host on the middle row, root and the time at its right", "ctrlpanel" in head[1] and "root" in head[1])
check("  no Report, Settings or About label in the header", not any(w in "".join(head) for w in ("Report", "Settings", "About")))
pump(2.5)
head = screen.display[2]
check("  CPU shows a percentage after a second", re.search(r"CPU \S* *\d+%", head) is not None)
check("  disk and network rates after a second", re.search(r"DISK r\S+ w\S+", head.replace("r ", "r").replace("w ", "w")) is not None and re.search(r"NET ↓\S+ ↑\S+", head) is not None)

# each meter opens where it is broken down
for label, want in (("NET", "Traffic"), ("DISK", "Disk I/O"), ("LOAD", "Right now (USE)"), ("MEM", "List"), ("CPU", "List")):
    key("1", 1.5)
    x = screen.display[2].find(label + " ")
    click(x + 1, 2)
    # the sidebar cuts a long name at its edge: "Right now (USE" fits
    check(f"a click on {label} opens {want}", sub() and want.startswith(sub()))
x = screen.display[2].find("TEMP ")
if x >= 0:
    key("2", 1.5)
    click(x + 1, 2)
    check("a click on TEMP opens the Dashboard", row("System") and row("CPU"))

# , opens the Settings section; its rows open the form at their setting
key(",", 1.5)
check(", opens Settings › Settings", sub() == "Settings" and row(", Settings"))
check("  with every setting and its value", all(row(w) for w in ("Colour theme", "Animations", "Open at", "Open on SSH login", "Export a system profile", "Recommended tools", "Settings file")))
motion = "on" if row("Animations", " on ") else "off"
goto(1)
key("\r", 1.5)
check("Enter on Animations opens the Settings form", row("◆  Settings"))
key(" ", 0.5)
key("\r", 2)
flipped = "off" if motion == "on" else "on"
check(f"  space flipped Animations (the field in focus) and saved it: {flipped}", wait_for(f"animations {flipped}", t=5))
pump(2.5)
check("  the row shows the new value", row("Animations", f" {flipped} "))
key("\r", 1.5)
key(" ", 0.5)
key("\r", 2)
check(f"  and back: {motion}", wait_for(f"animations {motion}", t=5))
goto(5)
key("\r", 1.5)
check("Export a system profile opens its form", row("◆  Export a system profile"))
key("\x1b", 0.8)
goto(6)
key("\r", 1.5)
check("Load a system profile opens its form", row("◆  Load a system profile"))
key("\x1b", 0.8)
goto(8)
key("\r", 1.5)
check("the settings file opens", wait_for("motion=", "theme=", t=5))
key("\x1b", 0.8)

# the Report tab: write the Kernel tuning report, then open it from the list
key("v", 1.5)
check("v: Settings › Report", sub() == "Report" and row("write", "Full report") and row("write", "Kernel tuning"))
goto(12)  # Full report, then the 12 sections: Kernel tuning is the last
key("\r", 1.5)
check("Enter on Kernel tuning opens the Report form with it chosen", row("◆  Report") and row("tuning: Kernel tuning"))
key("\r", 1)
check("  Enter writes it", wait_for("report saved:", t=90))
path = re.search(r"report saved: (\S+\.md)", text())
path = path.group(1) if path else ""
check("  as a mode 0600 file", path and oct(os.stat(path).st_mode & 0o777) == "0o600")
pump(2.5)
check("  listed under the reports to write, newest first", row("saved", "tuning-"))
goto(13)
key("\r", 2)
check("Enter on it opens it formatted", wait_for("Kernel tuning", "Changed from the default", t=5))
key("\x1b", 0.8)
if path:
    os.remove(path)

# About: A, and a click on the mark
key("A", 1.5)
check("A: Settings › About", sub() == "About" and row("AIP Linux Control Panel") and row("version"))
check("  with where the panel keeps what it writes", row("Changes", "/var/lib/ctrlpanel/changes"))
key("1", 1.5)
click(3, 1)
check("a click on the mark opens About", sub() == "About")
key("q", 1)
print(f"\nsettings_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
