#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Storage › Backups in the panel, as root on a machine or booted container running systemd,
# with restic and pyte: a restic unit and timer of the test's own (a local repository under
# /srv/e2e-ui) is listed off; t turns its timer on; r runs it and the row follows it (running,
# then ok) by itself; l shows its log; i its details; a wrong password makes the next run fail;
# t turns the timer off. Everything the test made is removed at the end.
#   python3 backups_ui.py [path to ctrlpanel]
import os, pty, select, shutil, subprocess, sys, time, fcntl, termios, struct, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 220
B = "/srv/e2e-ui"
# a name of its own each run: the journal remembers a unit's runs, an earlier test's too
UNIT = f"e2e-uirestic-{int(time.time())}"
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
restic = shutil.which("restic")
if not restic or not os.path.isdir("/run/systemd/system"):
    print("needs restic and systemd running")
    sys.exit(2)


def cleanup():
    sh("for t in /etc/systemd/system/e2e-uirestic-*.timer; do [ -e \"$t\" ] && systemctl disable --now \"$(basename \"$t\")\"; done")
    sh(f"rm -f /etc/systemd/system/e2e-uirestic-* /var/lib/systemd/timers/stamp-e2e-uirestic-* /etc/e2e-uirestic-*.env; rm -rf {B} /var/cache/e2e-uirestic-*; systemctl daemon-reload; systemctl reset-failed 'e2e-uirestic-*'")


cleanup()
os.makedirs(f"{B}/data")
open(f"{B}/data/file", "w").write("the data\n")
open(f"/etc/{UNIT}.env", "w").write(f"RESTIC_REPOSITORY={B}/restic\nRESTIC_PASSWORD=right\n")
os.chmod(f"/etc/{UNIT}.env", 0o600)
sh(f"RESTIC_PASSWORD=right {restic} -q init -r {B}/restic")
# a few seconds before restic starts: long enough to see it running
open(f"/etc/systemd/system/{UNIT}.service", "w").write(f"[Service]\nType=oneshot\nEnvironmentFile=/etc/{UNIT}.env\nCacheDirectory={UNIT}\nEnvironment=RESTIC_CACHE_DIR=/var/cache/{UNIT}\nExecStartPre=/bin/sleep 8\nExecStart={restic} backup {B}/data\n")
open(f"/etc/systemd/system/{UNIT}.timer", "w").write("[Timer]\nOnCalendar=*-*-* 04:00:00\n[Install]\nWantedBy=timers.target\n")
sh("systemctl daemon-reload")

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


def row():
    """The job's row on the screen."""
    # by the name without .service (the JOB column cuts a long one short) and the TOOL column,
    # which the filter bar above the table doesn't have
    return next((l for l in text().splitlines() if UNIT in l and " restic " in l), "")


def row_says(word, t=60):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if word in row():
            return True
    return False


def filt(word):
    key("/", 0.4)
    for c in word:
        key(c, 0.05)
    key("\r", 1.0)


try:
    pump(5)
    key("7", 3)          # Storage
    for _ in range(9):   # v steps through its tabs: Mounts ... Backups
        key("v", 1.2)
    check("Storage › Backups lists the restic job, its timer off", wait_for("Backups:", UNIT, "restic", t=30) and row_says("off", 5))
    filt(UNIT)
    key("t", 2)
    check("t previews turning its timer on", wait_for(f"Turn on {UNIT}.timer", f"systemctl enable --now {UNIT}.timer", t=30))
    key("y", 4)
    check("  y turns it on: no result yet, the next run shown", wait_for(f"done: Turn on {UNIT}.timer", t=30) and row_says("no result", 15) and sh(f"systemctl is-active {UNIT}.timer").stdout.strip() == "active")
    key("r", 2)
    check("r previews running it now", wait_for(f"Run {UNIT}.service now", f"systemctl start --no-block {UNIT}.service", t=30))
    key("y", 3)
    check("  y starts it: the row says running by itself", wait_for(f"done: Run {UNIT}.service", t=30) and row_says("running", 15))
    check("  and ok when it ends", row_says("ok", 60) and "1" == sh(f"RESTIC_PASSWORD=right {restic} -r {B}/restic snapshots --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'").stdout.strip())
    key("l", 3)
    check("l shows its log", wait_for("snapshot", "saved", t=20))
    key("\x1b", 1)
    key("i", 2)
    check("i shows where it writes and the last success", wait_for("Last success:", f"{B}/restic (this machine, the same file system as /)", "Results: systemd's journal", t=20))
    key("\x1b", 1)
    sh(f"sed -i 's/^RESTIC_PASSWORD=.*/RESTIC_PASSWORD=wrong/' /etc/{UNIT}.env")
    key("r", 2)
    key("y", 3)
    check("a wrong password: the row says failed", wait_for(f"done: Run {UNIT}.service", t=30) and row_says("failed", 60))
    key("t", 2)
    check("t previews turning the timer off", wait_for(f"Turn off {UNIT}.timer", "systemctl disable --now", t=30))
    key("y", 4)
    check("  y turns it off: the row says off", wait_for(f"done: Turn off {UNIT}.timer", t=30) and row_says("off", 15) and sh(f"systemctl is-active {UNIT}.timer").stdout.strip() != "active")
finally:
    key("q", 1)
    cleanup()
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
