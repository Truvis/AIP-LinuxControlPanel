#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Users › Directory, as root on a booted Debian or Ubuntu client of the test LDAP server (see
# e2e-ldap.sh), with pyte: the tab shows where accounts come from; j joins the directory (a
# search base that isn't a DN refused in the form; the preview's sssd.conf; kept), the tab then
# shows the domain; l looks alice up; c previews clearing the cache; x leaves (kept).
#   python3 ldap_ui.py [path to ctrlpanel] [server] [base] [CA file] [user]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
SRV = sys.argv[2] if len(sys.argv) > 2 else "172.30.0.10"
BASE = sys.argv[3] if len(sys.argv) > 3 else "dc=example,dc=test"
CA = sys.argv[4] if len(sys.argv) > 4 else "/ldap/ca.crt"
USR = sys.argv[5] if len(sys.argv) > 5 else "alice"
DOM = BASE.replace("dc=", "").replace(",", ".")
ROWS, COLS = 50, 200
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
if os.path.exists("/etc/sssd/sssd.conf"):
    print("needs a client that hasn't joined a directory (no /etc/sssd/sssd.conf)")
    sys.exit(2)

os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0
DOWN, ENTER, ESC = "\x1b[B", "\r", "\x1b"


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


def wait_for(*words, t=30):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def known():
    return sh(f"getent passwd {USR}").returncode == 0


def join_form(base):
    key("j", 2)
    typed(SRV)                 # Server
    key(DOWN, 0.3)
    typed(base)                # Search base
    key(DOWN, 0.3)             # TLS: starttls
    key(DOWN, 0.3)
    typed(CA)                  # CA certificate
    key(ENTER, 4)


try:
    pump(6)
    key("8", 4)                # Users
    for _ in range(7):         # v steps through its tabs to Directory
        key("v", 1.2)
    check("Users › Directory: where accounts come from", wait_for("Where accounts come from", "passwd:", "j joins an LDAP directory", t=30))
    join_form("example")
    check("a search base that isn't a DN is refused in the form", wait_for("Search base: a DN", t=10))
    key(ESC, 0.8)
    join_form(BASE)
    check("the preview: the directory, sssd.conf with StartTLS and the CA file", wait_for(f"Join the LDAP directory ldap://{SRV}", "ldap_id_use_start_tls = true", f"ldap_tls_cacert = {CA}", t=60))
    key("y", 60)
    check("applied: asked to keep it", wait_for("keep", t=120))
    key("k", 4)
    ok = False
    for _ in range(60):
        if known():
            ok = True
            break
        time.sleep(0.5)
    check(f"  kept: {USR} is known (getent passwd)", ok)
    check("  the tab shows the domain, StartTLS, the certificate checked", wait_for(f"domain {DOM}", "StartTLS", "certificate checked", t=30))
    key("l", 2)
    typed(USR)
    key(ENTER, 3)
    check(f"l: {USR} comes from the directory", wait_for(f"{USR}: from the directory", "ldapstaff", t=15))
    key(ESC, 0.8)
    key("c", 2)
    check("c: the preview clears SSSD's cache", wait_for("Clear SSSD's cache", "sss_cache -E", t=10))
    key("n", 1)
    key("x", 2)
    check("x: the domain to leave", wait_for("Leave a directory", DOM, t=10))
    key(ENTER, 4)
    check("  the preview", wait_for(f"Leave the directory domain {DOM}", t=10))
    key("y", 30)
    key("k", 4)
    gone = False
    for _ in range(60):
        if not known() and not os.path.exists("/etc/sssd/sssd.conf"):
            gone = True
            break
        time.sleep(0.5)
    check(f"  kept: sssd.conf gone, {USR} unknown", gone)
finally:
    key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
