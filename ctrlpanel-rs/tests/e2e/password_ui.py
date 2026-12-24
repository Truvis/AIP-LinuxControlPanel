#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Users > p, as root with pyte: a password typed at passwd's own prompt in the panel's terminal. While it
# is typed somebody else adds an account and changes another's password, and afterwards locks the account
# and gives it an expiry. A rollback brings the old password back behind that lock, says what stays, and
# touches nobody else.
#   python3 password_ui.py [path to ctrlpanel]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
USERS = ("pwbob", "pwann", "pwnew")
clean = lambda: [sh(f"userdel -r {u}") for u in USERS]
clean()
sh("useradd -m pwbob; useradd -m pwann; echo pwbob:e2e-Old-1 | chpasswd; echo pwann:e2e-Ann-1 | chpasswd")
shadow = lambda u: sh(f"getent shadow {u}").stdout.strip().split(":")
OLD = shadow("pwbob")[1]
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
raw = bytearray()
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
            raw.extend(b)
            stream.feed(b)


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


time.sleep(1)
wait_for("Dashboard")
key("8", 2)
wait_for("pwbob")
key("/", 0.4)
typed("pwbob")
key("\r", 1)
key("p", 1.5)
if "Set the password of pwbob" not in text():
    wait_for("Set the password of pwbob", t=20)
check("p: the preview names the account and what is saved", "Set the password of pwbob" in text() and "/etc/shadow" in text())
key("y", 1)
for again in (False, True):
    check("passwd asks in the panel's terminal" + (", twice" if again else ""), wait_for("etype" if again else "assword:", t=30))
    if again:
        sh("useradd pwnew; echo pwann:e2e-Ann-2 | chpasswd")
    typed("e2e-Nx7-long-One")
    key("\r", 1.5)
for _ in range(60):
    if shadow("pwbob")[1] != OLD:
        break
    pump(0.5)
key("\r", 1.5)
check("the new password is set", shadow("pwbob")[1] not in ("", OLD))
check("  never drawn", b"e2e-Nx7-long-One" not in raw)
key("q", 1)
if "y" in text().lower():
    key("y", 1)
os.close(fd)
ann = shadow("pwann")[1]
sh("usermod -L pwbob; chage -E 2031-01-01 pwbob")
r = sh(f"{CP} rollback latest --yes")
text = lambda: r.stdout + r.stderr
check("rolled back: the old password, behind the lock set since", shadow("pwbob")[1] == "!" + OLD)
check("  with the expiry set since", shadow("pwbob")[7] == "22280")
check("  and it says what stays", "changed since, and that stays" in text())
check("  the account added while the password was typed is there, and the other's new password", shadow("pwnew")[0] == "pwnew" and shadow("pwann")[1] == ann != "")
clean()
print(f"{passed} passed, {failed} failed")
sys.exit(failed > 0)
