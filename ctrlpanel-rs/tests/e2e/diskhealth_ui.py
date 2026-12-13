#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Storage › Disk health in the panel, as root in a VM with QEMU's SATA, NVMe and SCSI disks
# (serial numbers ctrlpanel-1, -2, -3; qemu_vm.py with CTRLPANEL_VM_DISK_BUS=sata,nvme,scsi),
# smartmontools and pyte: the table lists each drive for what it is, Enter shows every attribute,
# s previews and runs a short self-test on the SATA disk (logged at once by QEMU), s on the NVMe
# drive is refused (no self-tests), e is refused where SMART is on, and the Dashboard's drive line
# opens the tab.
#   python3 diskhealth_ui.py [path to ctrlpanel]
import json, os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 220
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
serial = lambda s: sh(f"lsblk -dno NAME,SERIAL | awk '$2 == \"{s}\" {{ print $1; exit }}'").stdout.strip()
SATA, NVB, SCSI = serial("ctrlpanel-1"), serial("ctrlpanel-2"), serial("ctrlpanel-3")
NV = NVB.rsplit("n", 1)[0] if NVB else ""
if not (SATA and NV and SCSI):
    print(f"needs disks with serials ctrlpanel-1 (SATA), -2 (NVMe), -3 (SCSI); found {SATA!r} {NVB!r} {SCSI!r}")
    sys.exit(2)
sh(f"smartctl -s on /dev/{SATA}")
tests = lambda: next(len(d["tests"]) for d in json.loads(sh(f"{CP} smart --json").stdout) if d["name"] == SATA)
n0 = tests()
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


def wait_for(*words, t=60):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def filt(word):
    key("\x1b", 0.3)
    key("/", 0.4)
    key("\x15", 0.2)
    typed(word)
    key("\r", 1.0)


def row(name):
    return next((l for l in screen.display if f" {name} " in l and ("passed" in l or "SMART" in l)), "")


try:
    pump(5)
    # the Dashboard lists the drives once SMART is read; a click on one opens Disk health
    check("the Dashboard shows the SATA disk's SMART verdict", wait_for(SATA, "SMART ok", t=90))
    y = next(i for i, l in enumerate(screen.display) if SATA in l and "SMART ok" in l)
    x = screen.display[y].index(SATA)
    os.write(fd, f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m".encode())
    check("a click on it opens Storage › Disk health", wait_for("Disk health (SMART)", "LAST SELF-TEST", t=60))
    check(f"  {SATA}: passed, with a temperature", wait_for(SATA, "passed", "°C", t=60) and "passed" in row(SATA))
    check(f"  {NV}: listed by its controller", NV in text() and f" {NVB} " not in text())
    check(f"  {SCSI}: no SMART", "no SMART" in text())
    filt(SATA)
    key("\r", 2)
    check("Enter: every attribute and the self-test log", wait_for("Reallocated_Sector_Ct", "Self-tests, newest first", t=20))
    key("\x1b", 1)
    key("s", 2)
    check("s: the preview of a short self-test", wait_for(f"Run a short self-test on /dev/{SATA}", "smartctl -t short", t=20))
    key("y", 4)
    check("y runs it: done", wait_for("done: Run a short self-test", t=60))
    time.sleep(2)
    check("  the drive logged it", tests() > n0)
    key("e", 2)
    check("e where SMART is on: refused", wait_for("SMART is on already", t=10))
    filt(NV)
    key("s", 2)
    check("s on the NVMe drive: refused, no self-tests", wait_for("doesn't run self-tests", t=10))
    key("q", 1)
finally:
    try:
        os.kill(pid, 9)
    except OSError:
        pass
print(f"passed {passed}, failed {failed}")
sys.exit(1 if failed else 0)
