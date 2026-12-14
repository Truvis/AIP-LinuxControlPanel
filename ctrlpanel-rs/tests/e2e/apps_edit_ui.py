#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Editing an app's configuration, as root with pyte, in a booted container with nginx installed
# the Debian way (sites-enabled/default a link to ../sites-available/default): e on the app's
# Overview opens its main file (nginx.conf, not /etc/default/nginx), the Keys bar offering it; e
# on the sites-enabled link opens the file it points to; a link leading outside the app's
# configuration, and one to nothing, say so instead; y copies the Config table. Nothing is
# saved: each editor is closed with Esc.
#   python3 apps_edit_ui.py [path to ctrlpanel]
import os, pty, re, select, struct, subprocess, sys, time, fcntl, termios, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 46, 180
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
# the links: Debian's own, one out of /etc/nginx, one to nothing
if not os.path.islink("/etc/nginx/sites-enabled/default"):
    sh("cp /etc/nginx/sites-enabled/default /etc/nginx/sites-available/default 2>/dev/null; rm -f /etc/nginx/sites-enabled/default; ln -s ../sites-available/default /etc/nginx/sites-enabled/default")
sh("mkdir -p /srv/apps-edit && echo 'server { }' > /srv/apps-edit/outside.conf")
sh("ln -sfn /srv/apps-edit/outside.conf /etc/nginx/sites-enabled/zz-outside; ln -sfn ../sites-available/zz-gone /etc/nginx/sites-enabled/zz-gone")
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


def wait_for(*words, t=20):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def row(*words):
    return any(all(w in l for w in words) for l in screen.display)


def status():
    lines = screen.display
    i = next((n for n, l in enumerate(lines) if "status" in l and "╭" in l), -1)
    return lines[i + 1] if i >= 0 else ""


def find(s):
    key("/", 0.3)
    key("\x7f" * 40, 0.3)
    for c in s:
        key(c, 0.08)
    key("\r", 1.2)


pump(5)
# nginx in the sidebar's Apps
at = next(((l.find(" nginx "), y) for y, l in enumerate(screen.display) if " nginx " in l and l.find(" nginx ") < 22), None)
check("nginx is listed under Apps", at is not None)
if at:
    click(at[0] + 2, at[1], 4)
check("its Overview opens, the Keys bar offering e", wait_for("Overview", "edit config", t=20))
key("e", 2.5)
check("e on the Overview edits nginx.conf (not /etc/default/nginx)", wait_for("Edit /etc/nginx/nginx.conf", t=10))
key("\x1b", 1.2)
check("  Esc closes it, nothing changed", "nothing changed" in status() or not row("Edit /etc/nginx/nginx.conf"))
# Config, the sites-enabled link
check("  and Config is the tab shown, nginx.conf selected", row("▸ Config") and row("▌", "/etc/nginx/nginx.conf"))
find("sites-enabled/default")
key("e", 2.5)
check("e on sites-enabled/default (a link) edits sites-available/default", wait_for("Edit /etc/nginx/sites-available/default", t=10))
key("\x1b", 1.2)
find("zz-outside")
key("e", 1.5)
check("a link out of /etc/nginx: refused, saying where it leads", "outside nginx's configuration" in status() and not row("◆  Edit"))
find("zz-gone")
key("e", 1.5)
check("a link to nothing: says so", "doesn't exist" in status() and not row("◆  Edit"))
# y: the Config table to the clipboard
key("\x1b", 0.8)
key("y", 1.5)
check("y opens Copy from nginx, the selected row first", row("◆  Copy from nginx") and row("the selected row"))
key("\x1b[C", 0.3)
key("\r", 1.5)
check("  the whole table copied", re.search(r"copied \d+ lines to the clipboard", status()) is not None)
key("q", 0.5)
key("y", 0.5)
sh("rm -f /etc/nginx/sites-enabled/zz-outside /etc/nginx/sites-enabled/zz-gone; rm -rf /srv/apps-edit")
print(f"\napps_edit_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
