#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The header's live meters and the Settings section, as root with pyte: the meters on the
# header's bottom row (and the old Report, Settings and About labels gone), live values after a
# second, each meter's click opening where it is broken down; , opening Settings with its groups,
# Enter changing the one setting selected (a form with Colour theme alone; Animations flipped at
# once and saved, then put back; Symbols set to ascii, every glyph on the screen then ASCII, and
# back to auto), the profile forms and the settings file; y copying the selected row; the Report tab writing the Kernel tuning report and listing it,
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
# beside the mark: the host line and the meters on two rows, or on one where the width allows
meters = next((l for l in head if "CPU" in l and "MEM" in l), "")
host = next((l for l in head if "ctrlpanel" in l), "")
check("the meters in the header, on one row", all(w in meters for w in ("CPU", "MEM", "LOAD", "DISK", "NET")))
check("  the host line with root and the time at its right", "ctrlpanel" in host and re.search(r"root +\d\d:\d\d", host) is not None)
check("  no Report, Settings or About label in the header", not any(w in "".join(head) for w in ("Report", "Settings", "About")))
pump(2.5)
meters = next((l for l in screen.display[:3] if "CPU" in l), "")
check("  CPU shows a percentage after a second", re.search(r"CPU \S* *\d+%", meters) is not None)
check("  disk and network rates after a second", re.search(r"DISK r +\S+ w +\S+", meters) is not None and re.search(r"NET ↓ *\S+ ↑ *\S+", meters) is not None)
at = [meters.find(w + " ") for w in ("CPU", "MEM", "LOAD", "DISK", "NET")]
check("  in order: CPU, MEM, LOAD, DISK, NET", all(a >= 0 for a in at) and at == sorted(at))

# each meter opens where it is broken down
def meter_at(label):
    """The meter's column and row: on the header's first rows, wherever the width put it."""
    for y in range(3):
        x = screen.display[y].find(label + " ")
        if x >= 0:
            return x, y
    return -1, 1


for label, want in (("NET", "Traffic"), ("DISK", "Disk I/O"), ("LOAD", "Right now (USE)"), ("MEM", "List"), ("CPU", "List")):
    key("1", 1.5)
    x, y = meter_at(label)
    click(x + 1, y)
    # the sidebar cuts a long name at its edge: "Right now (USE" fits
    check(f"a click on {label} opens {want}", sub() and want.startswith(sub()))
x, y = meter_at("TEMP")
if x >= 0:
    key("2", 1.5)
    click(x + 1, y)
    check("a click on TEMP opens the Dashboard", row("System") and row("CPU"))

# , opens the Settings section: its settings grouped; Enter changes the one selected
key(",", 1.5)
check(", opens Settings › Settings", sub() == "Settings" and row(", Settings"))
check("  with every setting and its value", all(row(w) for w in ("Colour theme", "Animations", "Wide columns", "Symbols", "Open at", "Open on SSH login", "Export a system profile", "Recommended tools", "Settings file")))
check("  under their groups", all(row(g) for g in ("Look", "Start-up", "This machine", "Files")))
# a choice: a form with that setting alone
goto(0)
key("\r", 1.5)
check("Enter on Colour theme opens a form with it alone", row("◆  Colour theme") and not row("◆  Settings") and not any("[x]" in l or "[ ]" in l for l in screen.display))
key("\x1b", 0.8)
# a toggle: flipped at once and saved, no form
motion = "on" if row("Animations", " on ") else "off"
flipped = "off" if motion == "on" else "on"
goto(1)
key("\r", 2)
check(f"Enter on Animations flips it at once and saves it: {flipped}", wait_for(f"animations {flipped} (saved)", t=5) and not row("◆  "))
pump(2.5)
check("  the row shows the new value", row("Animations", f" {flipped} "))
key("\r", 2)
check(f"  and back: {motion}", wait_for(f"animations {motion} (saved)", t=5))
# Symbols: ascii leaves nothing but ASCII on the screen, then back to auto
goto(3)
key("\r", 1.5)
check("Enter on Symbols opens its form", row("◆  Symbols"))
for _ in range(3):
    key("\x1b[C", 0.3)
key("\r", 2)
pump(1.5)
check("  ascii: the screen is plain ASCII", wait_for("symbols ascii", t=5) and all(ord(c) < 128 for l in screen.display for c in l))
goto(3)
key("\r", 1.5)
key("\x1b[C", 0.3)
key("\r", 2)
check("  and back to auto: Unicode again", wait_for("symbols auto", t=5) and any(ord(c) > 127 for l in screen.display for c in l))
goto(7)
key("\r", 1.5)
check("Export a system profile opens its form", row("◆  Export a system profile"))
key("\x1b", 0.8)
goto(8)
key("\r", 1.5)
check("Load a system profile opens its form", row("◆  Load a system profile"))
key("\x1b", 0.8)
goto(9)
key("\r", 1.5)
check("the settings file opens", wait_for("motion=", "theme=", t=5))
key("\x1b", 0.8)
# y: Copy, the selected row to the clipboard
key("y", 1.5)
check("y opens Copy", row("◆  Copy from Settings"))
key("\r", 1.5)
check("  Enter copies the selected row", wait_for("copied", "to the clipboard", t=5))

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
# the settings themselves on a real kernel; in a container, that they are the host's
check("Enter on it opens it formatted", wait_for("Kernel tuning: ", "Markdown, formatted", t=5)
      and ("Changed from the default" in text() or "shares its host's kernel" in text()))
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
