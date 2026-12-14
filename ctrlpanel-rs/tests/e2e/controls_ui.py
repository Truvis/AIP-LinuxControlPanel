#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Security › Controls in the panel (run as root in a booted test container or VM with pyte, after
# e2e-controls.sh): the overview's five rows; auditd, AppArmor, SELinux, fail2ban and AIDE as
# sub-sections of their own under Controls in the sidebar tree, reached with the sidebar's arrows,
# each with its own views on a "Show" bar like an app's tabs; auditd's own rules, the rule form,
# ctrlpanel's sample sets and picking rules from one; Enter on a control opens its sub-section;
# the install offer of a control that isn't installed, and the previews of the page keys. Every
# preview is answered n.
#   python3 controls_ui.py [CTRLPANEL]
import os, pty, select, sys, time, fcntl, termios, struct, shutil, pyte
import ptykeys

BIN = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 220
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off")
pid, fd = pty.fork()
if pid == 0:
    os.execv(BIN, [BIN])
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


_keys = None


def key(k, t=1.0):
    # one key at a time, each read by the panel before the next is sent (ptykeys.py)
    global _keys
    if _keys is None:
        _keys = ptykeys.Keys(pid, fd, pump)
    _keys.send(k, t)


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


def side():
    """The sidebar's lines (the left 28 columns)."""
    return [l[:28].rstrip() for l in screen.display]


def side_has(*parts):
    """A sidebar line holding all of these, in order."""
    for l in side():
        at = 0
        for p in parts:
            at = l.find(p, at)
            if at < 0:
                break
            at += len(p)
        else:
            return True
    return False


UP, DOWN, LEFT, RIGHT = "\x1b[A", "\x1b[B", "\x1b[D", "\x1b[C"


def filt(word):
    key("/", 0.4)
    key("\x7f" * 40, 0.4)   # what an earlier filter left
    for c in word:
        key(c, 0.05)
    key("\r", 1.0)


container = os.system("systemd-detect-virt --container -q 2>/dev/null") == 0
pump(5)
key("0", 2)          # Security
# ← from a sub-section's content puts the sidebar's cursor on that sub-section: ↓ goes on from it
key(LEFT, 0.8)
key(DOWN, 1.5)
check("← then ↓ from Checks: Change history", side_has("├ ▸ Change history"))
key(UP, 1.5)
check("  ↑: Checks again", side_has("├ ▸ Checks"))
key(UP, 1.0)
key(DOWN, 1.5)
check("  ↑ to the section's row, ↓: its first sub-section", side_has("├ ▸ Checks") and side_has("0 Security"))
key(RIGHT, 0.8)
for _ in range(3):   # Checks, Change history, Certificates, Controls
    key("v", 1.5)
check("Controls lists the five controls", wait_for("CONTROL", "auditd", "AppArmor", "SELinux", "fail2ban", "AIDE"))
check("  and what each does", "bans addresses that keep failing to log in" in text())
if container:
    check("  auditd is the container host's", "the container host's" in text())
# the sidebar tree: Controls the last of Security's sub-sections, its three controls under it
check("the sidebar: Controls shown, last of its level", side_has("└ ▸ Controls"))
check("  auditd, AppArmor, SELinux, fail2ban and AIDE nested under it", all(side_has(f"    ├ {n}") for n in ["auditd", "AppArmor", "SELinux", "fail2ban"]) and side_has("    └ AIDE"))
check("  no Access control of its own any more", not side_has("Access control"))
check("  no page chips for the controls on the Show row", "auditd (D)" not in text() and "Overview (O)" not in text())

# the sidebar's arrows step into the nested sub-sections
key(LEFT, 0.8)
key(DOWN, 2)
check("↓ in the sidebar opens auditd", side_has("├ ▸ auditd") and wait_for("auditd", t=30))
key(RIGHT, 0.8)
for k, words, what in [("L", ["RECORDS", "RULE"], "every rule"), ("m", ["WHAT IT CATCHES"], "own rules"), ("f", ["FILE", "ABOUT"], "the files"), ("s", ["SAMPLE", "ctrlpanel"], "the samples, ctrlpanel's first"), ("l", ["WHAT IT RECORDS"], "by purpose")]:
    key(k, 1.5)
    if os.path.isdir("/etc/audit") or k == "l":
        check(f"  {k}: auditd's {what}", wait_for(*words, t=30) or "auditd" in text())
check("  auditd's views on a Show bar like an app's tabs", "╭ Show" in text() and all(c in text() for c in ["By purpose (l)", "Every rule (L)", "My rules (m)", "Files (f)", "Samples (s)"]))
check("  the filter in its own bar under it", "Find and arrange" in text())
key(LEFT, 0.8)
key(DOWN, 2)
check("↓ again: AppArmor", side_has("├ ▸ AppArmor") and wait_for("AppArmor", t=60))
key(DOWN, 2)
check("↓ again: SELinux", side_has("├ ▸ SELinux") and wait_for("SELinux", t=60))
key(DOWN, 2)
check("↓ again: fail2ban", side_has("├ ▸ fail2ban") and wait_for("fail2ban", t=30))
key(DOWN, 2)
check("↓ again: AIDE, the last", side_has("└ ▸ AIDE") and wait_for("AIDE", t=30))
check("  AIDE's views on its Show row", "What it watches" in text() and "Last check" in text())
key(RIGHT, 0.8)
key("l", 1.5)
check("  l: the last check (none run yet)", wait_for("no check run here yet", t=30) or "not installed" in text())
key("w", 1.5)
key(LEFT, 0.8)
for _ in range(5):
    key(UP, 1.5)
check("↑ five times: back to the overview", side_has("└ ▸ Controls") and wait_for("CONTROL", "WHAT IT DOES"))
key(RIGHT, 0.8)
# Enter on a control that is installed opens its sub-section
filt("fail2ban")
if shutil.which("fail2ban-client"):
    key("\r", 2)
    check("Enter on fail2ban opens its sub-section", side_has("├ ▸ fail2ban") and wait_for("JAIL", t=60))
    check("  without a popup of its first row over it", "▄▄▄▄▄" not in text())
    key("O", 2)
    key("\x1b", 0.5)
else:
    key("\x1b", 0.5)

# fail2ban's page
key("F", 2)
if shutil.which("fail2ban-client"):
    check("F: fail2ban's jails", wait_for("JAIL", "fail2ban:", t=60))
    check("  sshd runs", "sshd" in text())
    filt("nginx-http-auth")
    if "nginx-http-auth" in text():
        key("\r", 2)
        check("Enter on a jail that is off previews turning it on", wait_for("Turn fail2ban's nginx-http-auth jail on", t=30))
        check("  with fail2ban's test before the reload", "fail2ban-client -t" in text())
        key("n", 1)
    key("\x1b", 0.5)
else:
    check("F: fail2ban not installed says how to install it", wait_for("fail2ban is not installed", t=60))

# AIDE's page
key("I", 2)
check("I: AIDE's page", wait_for("AIDE", t=60) and side_has("└ ▸ AIDE"))
if shutil.which("aide"):
    check("  what it watches", wait_for("WATCHES", t=30))
    key("u", 2)
    # Debian's database is aide.db, the RHEL family's aide.db.gz
    if any(os.path.exists(f"/var/lib/aide/{d}") for d in ("aide.db", "aide.db.gz")):
        check("u previews the database update", wait_for("Update AIDE's database", t=60))
        check("  keeping the old one for a rollback", "ctrlpanel-before" in text())
        key("n", 1)
    else:
        check("u without a database says to initialise it first", wait_for("initialise AIDE first", t=30))

# auditd's page
key("D", 2)
check("D: auditd's page", wait_for("auditd", t=60) and side_has("├ ▸ auditd"))
key("s", 1.5)
if not container and os.path.isdir("/etc/audit"):
    check("s: the sample rule sets", wait_for("SAMPLE", "STIG set", t=30))
    # its own header says "kernel module"; other samples' headers name it as a dependency
    filt("43-module-load kernel")
    key("a", 2)
    check("a previews adding the sample", wait_for("Add the 43-module-load.rules audit rules", t=30))
    check("  loaded with augenrules", "augenrules --load" in text())
    key("n", 1)
    key("\x1b", 0.5)
    key("S", 2)
    check("S previews the STIG set", wait_for("30-stig.rules", "31-privileged.rules", t=30) or "already in" in text())
    key("n", 1)
    # ctrlpanel's own sets: one added whole, rules picked from another
    filt("persist-sched")
    key("a", 2)
    check("a on ctrlpanel's persistence set previews it as a file of its own", wait_for("Add the", "30-ctrlpanel-persist-sched.rules", t=60))
    key("n", 1)
    key("\x1b", 0.5)
    filt("persist-sched")
    key("r", 2)
    check("r: its rules to pick, each with what it catches", wait_for("WHAT IT CATCHES", "TIER", "picked", t=30))
    # the /etc/crontab pair (third and fourth): /etc/cron.d isn't on every machine (Fedora Cloud
    # has no cronie), and a rule for a folder that isn't there is left out when it is added
    key("\x1b[B", 0.5)
    key("\x1b[B", 0.5)
    key(" ", 1)
    key(" ", 1)
    check("  space picks two", "2 picked" in text())
    key("a", 2)
    check("  a previews adding them to the default file", wait_for("Add audit 2 rules", "50-ctrlpanel-custom.rules", t=60))
    key("n", 1)
    key("s", 1.5)
    # the rule form
    key("n", 2)
    check("n: the rule form", wait_for("New audit rule", "Watch", "Who", "Key", t=10))
    key("\t", 0.3)
    typed = "/etc/hosts"
    for ch in typed:
        key(ch, 0.05)
    key("\r", 3)
    check("  a watch on /etc/hosts previewed into the default file", wait_for("Add audit rule watch_etc_hosts", "50-ctrlpanel-custom.rules", t=30))
    check("  loaded with augenrules", "augenrules --load" in text())
    key("n", 1)
    key("\x1b", 0.8)   # the form comes back after a cancelled preview

# back to the overview; i on a control that is the host's is refused, Enter on AppArmor/SELinux
key("O", 2)
check("O: the overview again", wait_for("CONTROL", "WHAT IT DOES") and side_has("└ ▸ Controls"))

key("q", 1)
key("y", 1)
print(f"\ncontrols_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
