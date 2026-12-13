#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Apps › Activity in the panel, in the apps lab (apps-lab.sh) as root with pyte: MariaDB's
# Activity tab opened from the sidebar shows its figures and what they mean; a running
# statement appears in its sessions and x stops it after the preview; the login form (p)
# shows the password as dots; nginx's offer (s) previews and adds its status page, and the
# tab then reads it.
#   python3 appstats_ui.py [path to ctrlpanel]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
sh("rm -f /etc/nginx/conf.d/ctrlpanel-status.conf && systemctl reload nginx")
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


def open_app(name):
    """Click the app in the sidebar, then step to its Activity tab."""
    key("1", 2)
    for y, l in enumerate(screen.display):
        x = l.find(name)
        if 0 <= x < 22:
            os.write(fd, f"\x1b[<0;{x + 2};{y + 1}M\x1b[<0;{x + 2};{y + 1}m".encode())
            pump(3)
            break
    key("v", 2)


try:
    pump(8)
    open_app("MariaDB")
    check("MariaDB's Activity: its figures", wait_for("▸ Activity", "Queries", "Sessions", "What it means", t=60))
    check("  what they mean, with the rule's source", "max_connections" in text())
    sh("(mysql -e 'SELECT SLEEP(120)' > /tmp/ui-sleep.txt 2>&1 &)")
    check("a running statement shows in the sessions", wait_for("SLEEP(120)", t=30))
    key("/", 0.5)
    typed("SLEEP")
    key("\r", 1.5)
    key("x", 2)
    check("x: the preview of KILL QUERY", wait_for("KILL QUERY", "Stop session", t=15))
    key("y", 4)
    check("y stops it: done", wait_for("done: Stop session", t=30))
    time.sleep(1)
    check("  the client was interrupted", "interrupted" in open("/tmp/ui-sleep.txt").read())
    key("\x1b", 0.5)
    key("p", 2)
    check("p: the login form", wait_for("Log in to MariaDB", "Password", t=10))
    key("\t", 0.3)
    typed("s3cr3t-ui")
    pump(1)
    check("  the password shows as dots, not as typed", "•••••••••" in text() and "s3cr3t-ui" not in text())
    key("\x1b", 1)
    open_app("nginx")
    check("nginx's Activity offers its status page", wait_for("nginx has no status page", t=60))
    key("s", 3)
    check("s: the preview adds it on the loopback address", wait_for("Add nginx's status page on 127.0.0.1:", "nginx -t", t=20))
    key("y", 6)
    check("y adds it: done", wait_for("done: Add nginx's status page", t=60))
    check("  the tab reads it", wait_for("stub_status at http://127.0.0.1:", t=30))
    key("q", 1)
finally:
    try:
        os.kill(pid, 9)
    except OSError:
        pass
    sh("rm -f /etc/nginx/conf.d/ctrlpanel-status.conf && systemctl reload nginx")
print(f"passed {passed}, failed {failed}")
sys.exit(1 if failed else 0)
