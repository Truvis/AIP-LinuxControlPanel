#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Troubleshoot › History in the panel, as root on a machine running systemd with sysstat and
# pyte: the day's chart and samples, the restart row, a sample's details, [ and ] between two
# days, n (every 5 minutes, then 10 again), d (keep 14 days, then as before), e (off, then on).
# It turns recording on first (rolled back at the end) and adds yesterday's file (removed).
#   python3 perfhist_ui.py [path to ctrlpanel]
import datetime, glob, os, pty, re, select, shutil, subprocess, sys, time, fcntl, termios, struct, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
# stdin closed: a command that asks (a rollback without --yes) must not wait for an answer
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True, stdin=subprocess.DEVNULL)
SA1 = next(p for p in ["/usr/lib/sysstat/sa1", "/usr/libexec/sysstat/sa1", "/usr/lib64/sa/sa1", "/usr/lib/sa/sa1"] if os.path.exists(p))
CONF = next(p for p in ["/etc/sysstat/sysstat", "/etc/sysconfig/sysstat", "/etc/conf.d/sysstat"] if os.path.exists(p))
conf_before = open(CONF).read()
undo = []
st = sh(f"{CP} troubleshoot history days --json").stdout
if '"collecting": false' in st:
    out = sh(f"{CP} troubleshoot history on --yes").stdout
    m = re.search(r"\(change ([^;]+);", out)
    if m:
        undo.append(m.group(1))
# samples, a boot record between them, more samples
for c in [f"{SA1} 1 1", f"{SA1} 1 1", "systemctl restart sysstat.service", f"{SA1} 1 1", f"{SA1} 1 1"]:
    sh(c)
    time.sleep(2)
DIR = re.search(r'"dir": "([^"]+)"', sh(f"{CP} troubleshoot history days --json").stdout).group(1)
today = sorted(glob.glob(f"{DIR}/sa[0-9]*"), key=os.path.getmtime)[-1]
yday = datetime.date.today() - datetime.timedelta(days=1)
name = os.path.basename(today)
yfile = f"{DIR}/sa{yday.strftime('%Y%m%d') if len(name) == 10 else yday.strftime('%d')}"
shutil.copy(today, yfile)
t = time.mktime(datetime.datetime.combine(yday, datetime.time(12)).timetuple())
os.utime(yfile, (t, t))

os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0
ENTER, ESC, LEFT, RIGHT = "\r", "\x1b", "\x1b[D", "\x1b[C"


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
    # keys pressed while a change is applied are dropped ("working… please wait"): look at the
    # screen as it is now (until() doesn't read it), then wait for the change to end
    pump(0.3)
    end = time.time() + 120
    while "working… please wait" in text() and time.time() < end:
        pump(0.3)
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


def wait_for(*words, t=30):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def until(cond, t=30):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.5)
    return False


timer = lambda: sh("systemctl is-active sysstat-collect.timer").stdout.strip()
DROPIN = "/etc/systemd/system/sysstat-collect.timer.d/ctrlpanel.conf"
try:
    pump(8)
    key("!", 3)
    key("v", 1.5)
    key("v", 2)
    check("! then v v: History, with the day's chart", wait_for("History: " + datetime.date.today().isoformat(), "CPU busy", "Memory", "Disk busy", "peak", "recording every", t=30))
    check("  the samples and the restart row", wait_for("BUSIEST DISK", "started", "samples, oldest first", t=10))
    check("  ↻ where the machine started", "↻ started" in text())
    key("G", 0.5)
    key(ENTER, 2)
    check("Enter on a sample: its details", wait_for("CPU busy", "Busiest disk", "Run queue", "the load against", t=10))
    key(ESC, 1)
    key("[", 4)
    check("[: the day before", wait_for("History: " + yday.isoformat(), "(day 2 of", t=20))
    key("]", 4)
    check("]: today again", wait_for("History: " + datetime.date.today().isoformat(), "(day 1 of", t=20))
    key("]", 2)
    check("  ] on the newest: no newer day", wait_for("no newer day recorded", t=10))
    key("n", 2)
    check("n: how often", wait_for("Record a sample every", "Minutes", t=10))
    key(LEFT, 0.5)
    key(ENTER, 3)
    check("  5: the preview", wait_for("every 5 minutes (now every", t=10))
    key("y", 15)
    check("  applied: the drop-in, the timer every 5 minutes", until(lambda: os.path.exists(DROPIN) and "00/5:00" in sh("systemctl show -p TimersCalendar sysstat-collect.timer").stdout))
    check("  shown so", wait_for("recording every 5 min", t=20))
    key("n", 2)
    key(RIGHT, 0.5)
    key(ENTER, 3)
    check("n, 10: the preview", wait_for("every 10 minutes (now every 5", t=10))
    key("y", 15)
    check("  applied: the drop-in gone", until(lambda: not os.path.exists(DROPIN)))
    key("d", 2)
    check("d: how long", wait_for("Keep performance history", "Days", t=10))
    key("\x15", 0.3)
    for c in "14":
        key(c, 0.1)
    key(ENTER, 3)
    check("  14: the preview", wait_for("Keep 14 days of performance history", t=10))
    key("y", 15)
    check("  applied: HISTORY=14", until(lambda: "\nHISTORY=14\n" in "\n" + open(CONF).read()))
    key("e", 3)
    check("e while recording: the preview stops it", wait_for("Stop recording performance history", t=10))
    key("y", 20)
    check("  applied: the timer stopped", until(lambda: timer() != "active"))
    check("  shown so", wait_for("not recording", t=20))
    key("e", 3)
    check("e again: the preview starts it", wait_for("Record performance history (sysstat", t=10))
    key("y", 20)
    check("  applied: the timer running", until(lambda: timer() == "active"))
finally:
    key(ESC, 1)
    key("q", 1)
    os.remove(yfile)
    with open(CONF, "w") as f:
        f.write(conf_before)
    for c in undo:
        r = sh(f"{CP} rollback {c} --yes")
        check(f"turned recording off again (rollback {c})", r.returncode == 0)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
