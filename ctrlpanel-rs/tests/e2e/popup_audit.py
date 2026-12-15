#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""What every screen and popup says, read and checked, as root with pyte in --dry-run.

Each section and each of its sub-tabs; on each, the first rows' Enter and i popups (a form or a
plan is closed with Esc, never confirmed; Settings' rows are left alone, Enter there saves a
preference at once). Every screen is checked for text no one should see: Rust debug output
(Some(, Ok(, Err(), a panic, a raw I/O error "(os error N)", an escape or replacement character,
NaN. The lines that name another package family's tools and not this one's (apt on Fedora, dnf
on Debian) are listed for review, not failed: generic advice names both, and a file shown may be
anything.

  python3 popup_audit.py [path to ctrlpanel] [rows per table, default 2] [report.json]
"""
import fcntl, json, os, pty, re, select, struct, sys, termios, time
import pyte

# each line as it comes: a suite runner that stops this at its time limit keeps what was printed
sys.stdout.reconfigure(line_buffering=True)
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
NROWS = int(sys.argv[2]) if len(sys.argv) > 2 else 2
REPORT = sys.argv[3] if len(sys.argv) > 3 else os.path.join(os.path.dirname(os.path.abspath(CP)), "popup_audit.json")
ROWS, COLS = 46, 180
SECTIONS = "1234567890-=+*!,"
# Enter on these sub-tabs acts at once (a preference flipped and saved): only i is pressed there
NO_ENTER = {"Settings › Settings"}

HARD = [
    (re.compile(r"\b(Some|Ok|Err)\("), "Rust debug text"),
    (re.compile(r"\{:\??\}"), "an unfilled format placeholder"),
    (re.compile(r"panicked at"), "a panic"),
    (re.compile(r"\(os error \d+\)"), "a raw I/O error"),
    (re.compile("[\x1b�]"), "an escape or replacement character"),
    (re.compile(r"\bNaN\b"), "NaN"),
]


def family():
    osr = {}
    try:
        for l in open("/etc/os-release"):
            if "=" in l:
                k, v = l.rstrip("\n").split("=", 1)
                osr[k] = v.strip('"')
    except OSError:
        pass
    ids = (osr.get("ID", "") + " " + osr.get("ID_LIKE", "")).split()
    if "arch" in ids:
        return "arch"
    if {"debian", "ubuntu"} & set(ids):
        return "deb"
    return "rpm"


FAM = family()
# another family's tools, and this family's (a line naming both is generic advice)
OTHER = {
    "deb": re.compile(r"\b(dnf|yum|rpm|zypper|pacman)\b|/etc/yum\.repos\.d|/etc/sysconfig/"),
    "rpm": re.compile(r"\b(apt-get|apt|dpkg|pacman)\b|/etc/apt/"),
    "arch": re.compile(r"\b(apt-get|apt|dpkg|dnf|yum|rpm)\b|/etc/apt/|/etc/yum\.repos\.d"),
}[FAM]
OWN = {"deb": re.compile(r"\b(apt|apt-get|dpkg)\b"), "rpm": re.compile(r"\b(dnf|yum|rpm)\b"),
       "arch": re.compile(r"\bpacman\b")}[FAM]

os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP, "--dry-run"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)


def pump(t):
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try:
                stream.feed(os.read(fd, 65536))
            except OSError:
                return


def key(k, t=1.0):
    os.write(fd, k.encode())
    pump(t)


def until(cond, t):
    """Pump until cond() holds, at most t seconds: whether it held."""
    end = time.time() + t
    while time.time() < end:
        pump(0.1)
        if cond():
            return True
    return cond()


def lines():
    return [l.rstrip() for l in screen.display]


def keybar():
    """The Keys box at the bottom: it changes when a popup or a form takes the keys."""
    return "\n".join(lines()[-5:])


def sidebar():
    """The sidebar's rows: (row, text, selected) for the sections and their sub-tabs."""
    out = []
    for y in range(4, ROWS - 8):
        t = screen.display[y][:22]
        if not t.startswith("│") or not t.strip("│ "):
            continue
        sel = screen.buffer[y][3].bg not in ("default", "1a1b26")
        out.append((y, t.strip("│ ").rstrip(), sel))
    return out


def where():
    """The selected section's name and its sub-tabs (the current one first marked by ▸)."""
    side = sidebar()
    sec, tabs, cur = "", [], ""
    for i, (y, t, sel) in enumerate(side):
        if sel and not t.startswith(("├", "└")):
            sec = t[2:].strip() if len(t) > 2 and t[1] == " " else t
            # a badge after the name (Security's score, Packages' count): two spaces or more
            sec = re.split(r"\s{2,}", sec)[0]
            for _, s, _ in side[i + 1:]:
                if not s.startswith(("├", "└")):
                    break
                name = s[1:].strip()
                if name.startswith("▸"):
                    name = name[1:].strip()
                    cur = name
                tabs.append(name)
            break
    return sec, tabs, cur


def settle(t=20):
    """Until nothing on the screen changes for a second (a loading view filled), at most t."""
    end, last = time.time() + t, None
    while time.time() < end:
        pump(0.5)
        now = [l for l in lines()[3:-8]]
        if now == last:
            return
        last = now


findings, review, screens = [], {}, []


def check(place):
    text = lines()
    screens.append({"where": place, "text": text})
    bad = []
    for l in text:
        for rx, what in HARD:
            if rx.search(l):
                bad.append(f"{what}: {l.strip()[:200]}")
        if OTHER.search(l) and not OWN.search(l):
            review.setdefault(l.strip()[:200], place)
    return bad


passed = failed = 0


def save():
    with open(REPORT, "w") as f:
        json.dump({"family": FAM, "findings": findings, "review": review, "screens": screens}, f, indent=1)


def judge(place):
    global passed, failed
    bad = check(place)
    if len(screens) % 20 == 0:
        save()
    if bad:
        failed += 1
        print(f"  FAIL  {place}")
        for b in sorted(set(bad)):
            print(f"          {b}")
        findings.append({"where": place, "found": sorted(set(bad))})
    else:
        passed += 1
        print(f"  ok    {place}")


def close(base):
    """Esc until the key bar is the view's own again (a popup, a form, a nested one)."""
    for _ in range(4):
        if keybar() == base:
            return
        os.write(fd, b"\x1b")
        until(lambda: keybar() == base, 1.0)


def visit(k, tab=None):
    """Section k, and its sub-tab named tab: the section keeps the sub-tab it was left on, so v
    steps until the name comes round."""
    key(k, 0.8)
    if tab is None:
        return
    for _ in range(12):
        if where()[2] == tab:
            return
        os.write(fd, b"v")
        until(lambda: where()[2] == tab, 1.0)


pump(10)
for k in SECTIONS:
    visit(k)
    sec, tabs, _ = where()
    if not sec:
        continue
    for tab in tabs or [None]:
        visit(k, tab)
        settle(4)
        sec, _, cur = where()
        name = f"{sec} › {cur}" if cur else sec
        judge(name)
        base = keybar()
        for r in range(NROWS):
            for kk, label in (("\r", "Enter"), ("i", "i")):
                if kk == "\r" and name in NO_ENTER:
                    continue
                key("\x1b[H", 0.1)
                for _ in range(r):
                    key("\x1b[B", 0.05)
                os.write(fd, kk.encode())
                if until(lambda: keybar() != base, 0.8):
                    settle(3)
                    judge(f"{name}, row {r + 1}, {label}")
                    close(base)
                # a popup that went to another section, or to another sub-tab: back here
                if where()[0] != sec or (tab and where()[2] != tab):
                    visit(k, tab)

os.write(fd, b"q")
pump(1)
try:
    os.kill(pid, 15)
except OSError:
    pass
save()
if review:
    print(f"\nanother family's tools named ({FAM} here), for review:")
    for l, place in sorted(review.items(), key=lambda x: x[1]):
        print(f"  {place}: {l}")
print(f"\npopup_audit: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
