#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Security > Access control in the panel, under a real SELinux or AppArmor (run as root in the
# e2e-selinux.sh or e2e-apparmor.sh guest, with pyte): the page chips, each page read in the
# background, and the forms and previews of their keys. Answers every preview and form with Esc.
import os, pty, select, sys, time, fcntl, termios, struct, pyte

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


def filt(word):
    key("/", 0.4)
    for c in word:
        key(c, 0.05)
    key("\r", 1.0)


selinux = os.path.exists("/sys/fs/selinux/enforce")
pump(4)
key("0", 2)          # Security
for _ in range(3):   # Checks, Change history, Certificates, Access control
    key("v", 1.5)

if selinux:
    check("Access control opens on the SELinux booleans", wait_for("SELinux:", "booleans"))
    check("  with a chip for each page", all(c in text() for c in ["Booleans (B)", "Ports (P)", "File contexts (F)", "Permissive domains (D)", "Policy modules (M)", "LSMs (L)"]))
    key("F", 1)
    check("F: the local file-context rules, read in the background", wait_for("SELinux file contexts") and wait_for("no local rules", t=120))
    key("n", 1.5)
    check("  n: the add form, with the file types to pick from", "Label files for SELinux" in text() and "all files" in text())
    key("\x1b", 0.8)
    key("D", 1)
    check("D: the permissive domains, the policy's listed as such", wait_for("SELinux permissive domains", "the policy's", t=120))
    key("x", 1.5)
    check("  x on one of the policy's is refused", "ctrlpanel takes back only its own" in text())
    key("M", 1)
    # sorted by priority, then name: the local (400) ones first, games further down
    check("M: the policy modules (semodule takes a while)", wait_for("SELinux policy modules", "PRIORITY", "enabled", t=180))
    filt("games")
    key("\r", 2)
    check("  Enter on games previews disabling it", "SELinux: disable module games" in text() and "semodule -d games" in text())
    key("\x1b", 1)
    key("x", 1.5)
    check("  x on a policy module is refused", "the policy's own modules can be disabled, not removed" in text())
    key("\x1b", 0.5)
    key("L", 1)
    check("L: the LSMs, selinux active", wait_for("Linux security modules", "selinux", "active"))
    key("\r", 1.5)
    check("  Enter: the lsm= form, prefilled with the active order", "LSM order (lsm=)" in text() and "selinux" in text())
    key("\x1b", 0.8)
    key("P", 1)
    check("P: the port labels", wait_for("SELinux port labels", "PROTO", "tcp", t=120))
    key("P", 1)
    check("P again: back to the booleans", wait_for("booleans", "Enter or space"))
else:
    check("Access control opens on the AppArmor profiles", wait_for("AppArmor profiles", "tcpdump"))
    # page chips in the toolbar; the buttons whose keys the key bar lists show there only
    check("  with the Profiles and LSMs chips, and the keys in the key bar", all(c in text() for c in ["Profiles (P)", "LSMs (L)", "E  edit", "n  new", "d  disable/enable"]))
    filt("tcpdump")
    key("E", 2)
    check("E opens tcpdump's profile in the editor", "profile tcpdump" in text())
    key("\x1b", 1)
    key("\x1b", 0.5)
    key("o", 2)
    check("o opens its local overrides (local/usr.bin.tcpdump)", "usr.bin.tcpdump" in text())
    key("\x1b", 1)
    key("\x1b", 0.5)
    key("d", 2)
    check("d previews disabling it (aa-disable, undone by aa-enforce)", "AppArmor tcpdump: disable" in text() and "aa-disable /etc/apparmor.d/usr.bin.tcpdump" in text())
    key("\x1b", 1)
    key("x", 1.5)
    check("x on a packaged profile is refused", "disable it (d) instead" in text())
    key("\x1b", 0.5)
    key("n", 1.5)
    check("n: the new-profile form", "New AppArmor profile" in text() and "Program" in text())
    key("\x1b", 0.8)
    key("L", 1)
    check("L: the LSMs, apparmor active and the built-in order", wait_for("Linux security modules", "apparmor", "active", "BUILT-IN"))
    key("x", 3)
    t = text()
    check("  x with no lsm= set says so", "lsm isn't set" in t or "isn't set" in t)
    key("\x1b", 0.5)
    key("P", 1)
    check("P: back to the profiles", wait_for("AppArmor profiles"))
key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
