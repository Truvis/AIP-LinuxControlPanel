#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Restarting the panel as root from a normal user's panel, over a terminal: alice (in
the sudo group, with a password) tries a change, answers y in Root needed, types her password
at sudo's prompt and gets the panel as root; quitting it ends the session. bob, whom sudo refuses,
and alice with a wrong password come back to the read-only panel, which says why. Under
`su -c` (no terminal of its own) the box and the notice say sudo can't ask for a password.
  python3 sudo_restart.py CTRLPANEL ALICE_PASSWORD"""
import os, pty, pwd, select, sys, time, fcntl, termios, struct, pyte

BIN, PASSWORD = sys.argv[1], sys.argv[2]
passed = failed = 0


def check(desc, cond, show=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}")
        if show:
            print(show)


def session(user, via_su=False):
    """The panel as USER in a pseudo-terminal: (pid, pump, key, text, state). The child becomes
    USER itself, so the pseudo-terminal stays its controlling terminal, as over SSH; VIA_SU starts
    it with `su - USER -c` instead, which runs it in a new session with no terminal of its own."""
    pid, fd = pty.fork()
    if pid == 0:
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
        if via_su:
            os.execvp("su", ["su", "-", user, "-c", f"env TERM=xterm-256color CTRLPANEL_MOTION=off {BIN}"])
        pw = pwd.getpwnam(user)
        os.initgroups(user, pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        os.chdir(pw.pw_dir)
        env = {"HOME": pw.pw_dir, "USER": user, "LOGNAME": user, "SHELL": pw.pw_shell, "TERM": "xterm-256color",
               "CTRLPANEL_MOTION": "off", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        os.execve(BIN, [BIN], env)
    sc = pyte.Screen(200, 50)
    st = pyte.ByteStream(sc)
    state = {"alive": True, "raw": bytearray()}

    def pump(t):
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    d = os.read(fd, 65536)
                except OSError:
                    state["alive"] = False
                    return
                if not d:
                    state["alive"] = False
                    return
                state["raw"].extend(d)
                st.feed(d)

    def key(k, t=1.0):
        if state["alive"]:
            os.write(fd, k.encode())
        pump(t)

    def text():
        return "\n".join(l.rstrip() for l in sc.display)

    def wait(cond, t=60):
        end = time.time() + t
        while time.time() < end and state["alive"]:
            if cond():
                return True
            pump(0.5)
        return cond()
    state["wait"] = wait
    return pid, pump, key, text, state


def prompted(st, mark):
    """sudo's own prompt since MARK (the panel's screens say "password" too, so match sudo's words)."""
    return b"[sudo] password for" in bytes(st["raw"][mark:])


def try_change(pump, key, text, st):
    """Open Security, wait for the audit (slower without root), and press f on the first check:
    a change, which needs root. Then wait for the Root needed box."""
    st["wait"](lambda: "Sections" in text())
    key("0", 2)
    st["wait"](lambda: "audited" in text(), 120)
    key("f", 1)
    st["wait"](lambda: "Root needed" in text(), 15)


# alice: allowed, right password
pid, pump, key, text, st = session("alice")
try_change(pump, key, text, st)
check("alice: a change opens Root needed with the restart offer", "Root needed" in text() and "Restart as root" in text(), text())
mark = len(st["raw"])
key("y", 1)
check("  y: sudo asks for her password", st["wait"](lambda: prompted(st, mark), 15), bytes(st["raw"][mark:])[-400:].decode("utf-8", "replace"))
key(PASSWORD + "\r", 1)
check("  with it, the panel comes back as root", st["wait"](lambda: any(" root " in l for l in text().split("\n")[:3]), 30), text()[:600])
key("q", 2)
pump(2)
check("  and quitting it ends the session", not st["alive"])
os.waitpid(pid, 0)

# alice: a wrong password
pid, pump, key, text, st = session("alice")
try_change(pump, key, text, st)
mark = len(st["raw"])
key("y", 1)
for _ in range(3):
    st["wait"](lambda: prompted(st, mark), 15)
    mark = len(st["raw"])
    key("wrong-password\r", 1)
st["wait"](lambda: "didn't start the panel as root" in text(), 40)
check("alice, wrong password: back in the read-only panel", st["alive"] and "read-only" in text(), text()[:600])
check("  which says sudo didn't start it", "didn't start the panel as root" in text(), text()[-800:])
key("q", 2)
os.waitpid(pid, 0)

# bob: sudo refuses him
pid, pump, key, text, st = session("bob")
try_change(pump, key, text, st)
mark = len(st["raw"])
key("y", 1)
for _ in range(3):
    st["wait"](lambda: prompted(st, mark), 15)
    mark = len(st["raw"])
    key("anything\r", 1)
st["wait"](lambda: "didn't start the panel as root" in text(), 40)
check("bob, whom sudo refuses: back in the read-only panel with the reason", st["alive"] and "didn't start the panel as root" in text(), text()[-800:])
key("q", 2)
os.waitpid(pid, 0)
# alice under `su - alice -c`: no terminal of her own, so sudo can't ask; the box says so and
# the restart fails at once (sudo -n) instead of sudo's "a terminal is required"
pid, pump, key, text, st = session("alice", via_su=True)
try_change(pump, key, text, st)
check("alice under su -c: Root needed says sudo can't ask for a password here", "no terminal of its own" in text(), text())
mark = len(st["raw"])
key("y", 1)
st["wait"](lambda: "can't ask for a password" in text() and "Sections" in text(), 30)
check("  y brings the read-only panel back with how to get root", st["alive"] and "log in over SSH" in text() and not prompted(st, mark), text()[-800:])
key("q", 2)
os.waitpid(pid, 0)
print(f"\nsudo_restart: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
