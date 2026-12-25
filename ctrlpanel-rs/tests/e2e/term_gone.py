#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The terminal goes away under the panel (a dropped connection, a closed window).

Started with SIGHUP ignored, as nohup does, nothing tells the panel but its terminal: it must end
by itself, not read the end of the file for ever; and so must a loop left running in the shell of
its terminal panel (F12). With the signal, as over SSH, half an archive of evidence goes with it (as
root only). Nothing else is changed; needs no pyte.

  python3 term_gone.py [path to ctrlpanel]
"""
import fcntl, glob, os, pty, select, signal, struct, sys, termios, time

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
passed = failed = 0


def check(what, ok, more=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(f"  {'ok   ' if ok else 'FAIL '} {what}{'' if ok else '  ' + more}", flush=True)


def stat(pid):
    """(state, parent, processor time in ticks), or None when it is gone"""
    try:
        f = open(f"/proc/{pid}/stat", errors="replace").read().rsplit(")", 1)[1].split()
        return f[0], int(f[1]), int(f[11]) + int(f[12])
    except (OSError, IndexError):
        return None


def ended(pid, secs):
    until = time.time() + secs
    while time.time() < until:
        s = stat(pid)
        if s is None or s[0] in "ZX":
            return True
        time.sleep(0.1)
    return False


def start():
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color", SHELL="/bin/sh")
        os.execv(CP, [CP])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))
    return pid, fd


def pump(fd, secs):
    until = time.time() + secs
    while time.time() < until:
        if select.select([fd], [], [], 0.05)[0]:
            os.read(fd, 65536)


signal.signal(signal.SIGHUP, signal.SIG_IGN)

pid, fd = start()
pump(fd, 4)
check("the panel runs", stat(pid) and stat(pid)[0] not in "ZX")
os.close(fd)
ok = ended(pid, 5)
check("its terminal gone, the panel ends", ok, f"still there, {stat(pid)}")
if not ok:
    os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)

pid, fd = start()
pump(fd, 4)
os.write(fd, b"\x1b[24~")  # F12
pump(fd, 1.5)
# of the panel's children, the shell leads a session of its own; the programs it asks things don't
shells = []
for p in filter(str.isdigit, os.listdir("/proc")):
    try:
        if (stat(p) or (0, 0))[1] == pid and os.getsid(int(p)) == int(p):
            shells.append(p)
    except ProcessLookupError:
        pass
check("F12 opens a shell", len(shells) == 1, str(shells))
os.write(fd, b"while :; do echo y; done\r")
pump(fd, 1)
os.kill(pid, signal.SIGKILL)
os.close(fd)
os.waitpid(pid, 0)
for p in shells:
    ok = ended(p, 5)
    check("the panel gone, a loop in that shell ends", ok, f"still there, {stat(p)}")
    if not ok:
        os.kill(int(p), signal.SIGKILL)

if os.geteuid() == 0:
    # something that takes a while to collect, in a folder of which everything is taken
    slow = "/tmp/.term_gone"
    os.makedirs(slow, exist_ok=True)
    for i in range(40):
        open(f"{slow}/{i}", "wb").write(os.urandom(8 << 20))
    parts = lambda: set(glob.glob("/var/lib/ctrlpanel/evidence/*.part"))
    before = parts()
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    pid, fd = start()
    pump(fd, 4)
    # Investigate, its first step (Evidence), the form, and collect
    for k in (b"@", b"\r", b"n", b"\r"):
        os.write(fd, k)
        pump(fd, 1.5)
    until = time.time() + 60
    while parts() == before and time.time() < until:
        pump(fd, 0.2)
    check("an archive is being written", parts() != before)
    os.close(fd)
    ok = ended(pid, 40)
    check("the terminal closed, the panel ends", ok, f"still there, {stat(pid)}")
    if not ok:
        os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    check("and leaves no half archive", parts() == before, str(parts() - before))
    for i in range(40):
        os.remove(f"{slow}/{i}")
    os.rmdir(slow)

print(f"term_gone: {passed} passed, {failed} failed")
sys.exit(failed > 0)
