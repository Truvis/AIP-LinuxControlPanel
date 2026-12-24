#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The Dashboard's temperatures in the panel (run as root in the e2e-temps.sh guest, with pyte):
# the three ACPI zones with their readings and next limits, c for the detail with every limit
# and where it comes from, and a click on the panel opening the same.
import os, pty, re, select, sys, time, fcntl, termios, struct, pyte

ROWS, COLS = 50, 220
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


def key(k, t=1.0):
    os.write(fd, k.encode())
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


def wait_for(*words, t=90):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def wait_gone(word, t=30):
    end = time.time() + t
    while word in text() and time.time() < end:
        pump(0.5)
    return word not in text()


def line(word):
    return next((l for l in screen.display if word in l), "")


# the Dashboard reads temperatures every 5 seconds
check("the panel lists the three zones", wait_for("acpitz temp1", "acpitz temp2", "acpitz temp3", t=120))
pump(6)
check("45 °C, next: warm", "45.0°C" in line("acpitz temp1") and " warm ~" in line("acpitz temp1"))
check("78 °C, next: hot 85", "78.0°C" in line("acpitz temp2") and " hot 85" in line("acpitz temp2"))
check("90 °C, next: crit 100, inside the box", "90.0°C" in line("acpitz temp3") and re.search(r" crit 100 *│", line("acpitz temp3")) is not None)
check("the title still says Temperatures", "Temperatures" in text())
check("c is in the hints", "temperatures, limits" in text())
key("c", 2)
check("c opens the detail", wait_for("Temperatures and their limits", t=30))
check("its levels explained", "Hot: the hardware throttles here" in text() and "Critical: it shuts down here," in text())
# (an emulated guest at full load draws a frame in pieces)
check("the hot zone and its state", wait_for("acpitz temp3", "90.0 °C  hot", t=30))
check("each limit's source", "the firmware's hot trip point" in text() and "the kernel shuts the machine down here (critical trip point" in text())
check("ctrlpanel's margin marked ~", "~  75 °C" in text() or "~ 75 °C" in text())
key("\x1b", 1.5)
check("Esc closes it", wait_gone("Temperatures and their limits"))
wait_for("acpitz temp3", t=30)
# a click on the panel (SGR mouse: button 0 press and release at the zone's row)
r = next((i for i, l in enumerate(screen.display) if "acpitz temp3" in l), None)
c = line("acpitz temp3").find("acpitz temp3")
if r is not None:
    key(f"\x1b[<0;{c + 3};{r + 1}M\x1b[<0;{c + 3};{r + 1}m", 2)
check("a click on the panel opens the detail", wait_for("Temperatures and their limits", t=30))
key("\x1b", 1)
key("q", 1)
print(f"\npassed {passed}, failed {failed}")
sys.exit(1 if failed else 0)
