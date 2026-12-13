#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Apps › Activity's second round in the panel, in the second apps lab (apps-lab2.sh) as root with
# pyte: RabbitMQ's tab shows its queue with no consumer, and X on lab.jobs previews and purges
# it; Exim's tab lists its queue and h on a message previews freezing it, n cancels; CUPS's tab
# lists the jobs and h previews holding one (applied, then checked with lpstat); PHP-FPM's tab
# offers a status page, s previews and adds it, the tab then reads the pool's workers.
#   python3 appstats2_ui.py [path to ctrlpanel]
import os, pty, select, struct, subprocess, sys, time, fcntl, termios, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 200
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True).stdout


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


def select_row(word):
    """Filter the list down to the row with this word, and select it."""
    key("/", 0.5)
    typed(word)
    key("\r", 1.5)


try:
    pump(8)
    sh("rabbitmqctl -q eval 'ok.' >/dev/null; for i in 1 2 3; do rabbitmqadmin publish routing_key=lab.jobs payload=ui$i >/dev/null 2>&1; done")
    open_app("RabbitMQ")
    check("RabbitMQ's Activity: messages and the queue", wait_for("▸ Activity", "Messages", "lab.jobs", t=60))
    check("  the queue with no consumer is flagged", "no consumer" in text())
    select_row("lab.jobs")
    key("X", 2)
    check("X: the preview of purging lab.jobs", wait_for("Purge queue", "lab.jobs", t=15))
    key("y", 4)
    check("y purges it: done", wait_for("done: Purge queue", t=30))
    ready = sh("rabbitmqctl list_queues -q name messages_ready | awk '$1==\"lab.jobs\"{print $2}'").strip()
    check(f"  rabbitmqctl: {ready or '?'} ready (the traffic adds one now and then)", ready.isdigit() and int(ready) <= 2)
    key("\x1b", 0.5)

    sh("for i in 1 2; do printf 'To: someone@example.net\\nSubject: ui\\n\\nx\\n' | /usr/sbin/sendmail -t; done; sleep 2")
    open_app("Exim")
    check("Exim's Activity: the queue", wait_for("▸ Activity", "Queue", "messages", t=60))
    mid = sh("exim4 -bp | awk 'NF>=4 && $3 ~ /-/ {print $3; exit}'").strip()
    check(f"  a queued message to act on ({mid or 'none'})", bool(mid))
    key("l", 1.5)
    select_row(mid[:12])
    key("h", 2)
    check("h: the preview of freezing it", wait_for("Freeze message", t=15))
    key("n", 2)
    check("n cancels: nothing changed", "done: Freeze" not in text())
    key("\x1b", 0.5)

    open_app("CUPS")
    check("CUPS's Activity: the jobs waiting", wait_for("▸ Activity", "Jobs waiting", "Print jobs", t=60))
    job = sh("lpstat -o | head -1 | cut -d' ' -f1").strip()
    select_row(job)
    key("h", 2)
    check(f"h: the preview of holding {job}", wait_for("Hold print job", job, t=15))
    key("y", 4)
    check("y holds it: done", wait_for("done: Hold print job", t=30))
    held = sh(f"lpstat -l -o lab | grep -A3 '^{job} ' | grep -c job-hold-until-specified").strip()
    check("  lpstat: held", held == "1")
    sh(f"lp -i {job} -H resume")
    key("\x1b", 0.5)

    open_app("PHP-FPM")
    check("PHP-FPM's Activity offers a status page", wait_for("have no status page", t=60))
    key("s", 3)
    check("s: the preview adds pm.status_path", wait_for("pm.status_path", t=20))
    key("y", 6)
    check("y adds it: done", wait_for("done:", t=60))
    check("  the tab reads the pool's workers", wait_for("dynamic", t=30) and "no status page" not in text())
    key("q", 1)
finally:
    try:
        os.kill(pid, 9)
    except OSError:
        pass
    # leave the lab as it was: the status page rolled back
    subprocess.run([CP, "rollback", "latest", "--yes"], capture_output=True)
print(f"\nappstats2_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
