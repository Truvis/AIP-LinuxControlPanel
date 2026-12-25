#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Investigate, System settings, the guide and the references in the panel, as root with pyte: every
way to each action (key, click, button), and what came of it on the system.

  python3 investigate_ui.py [path to ctrlpanel]

SLOW=5 waits five times as long (an emulated machine)."""
import fcntl, glob, os, pty, re, select, struct, subprocess, sys, termios, time, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 46, 180
SLOW = float(os.environ.get("SLOW", "1"))
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
EV = "/var/lib/ctrlpanel/evidence"
OUT = "/var/tmp/inv-ui"
subprocess.run(["rm", "-rf", OUT]); os.makedirs(OUT)
# inert traces to find: a script that prints, and the job that names it
open("/tmp/.uitest", "w").write("#!/bin/sh\necho http://203.0.113.9:8080/x\n"); os.chmod("/tmp/.uitest", 0o755)
os.makedirs("/etc/cron.d", exist_ok=True); open("/etc/cron.d/uitest", "w").write("7 3 * * * root /tmp/.uitest\n")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
raw = b""
passed = failed = 0


def pump(t):
    global raw
    end = time.time() + t * SLOW
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                b = os.read(fd, 65536)
            except OSError:
                return
            raw = (raw + b)[-400000:]
            # pyte doesn't know the hyperlink sequence and would print it
            stream.feed(re.sub(rb"\x1b\]8;;[^\x1b]*\x1b\\", b"", b))


def text():
    return "\n".join(l.rstrip() for l in screen.display)


def key(k, t=0.7):
    os.write(fd, k.encode())
    pump(t)


def esc(n=3):
    for _ in range(n):
        key("\x1b", 0.3)


def click(x, y, t=1.0):
    os.write(fd, f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m".encode())
    pump(t)


def click_on(word, t=1.0, last=False):
    hits = [(l.find(word), y) for y, l in enumerate(screen.display) if word in l]
    if not hits:
        return False
    x, y = hits[-1 if last else 0]
    click(x + 1, y, t)
    return True


def check(desc, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}")
        print(text())


def wait_for(*words, t=40, gone=()):
    end = time.time() + t * SLOW
    while time.time() < end:
        pump(0.3 / SLOW)
        s = text()
        if all(w in s for w in words) and not any(w in s for w in gone):
            return True
    return False


def page(name):
    """The sidebar's page of that name, with a click."""
    esc()
    for y, l in enumerate(screen.display):
        if re.search(r"[├└] (▸ )?" + re.escape(name) + r"\s", l[:25] + " "):
            click(l.find(name) + 1, y, 1.0)
            return True
    return False


def names():
    return set(os.path.basename(p) for p in glob.glob(EV + "/*"))


check("the panel starts", wait_for("Dashboard", "Sections"))
key("@", 1.0)
check("@ opens Investigate at its steps", wait_for("Collect the evidence", "Contain and rebuild"))
key("\r", 1.0)
check("Enter on the first step goes to Evidence", wait_for("Evidence archives in"))
check("a click in the sidebar goes to each page", all(page(n) for n in ("Timeline", "Commands", "Files", "Indicators", "Evidence", "Start here")))

print("== timeline")
page("Timeline")
check("events, newest first", wait_for("What happened, newest first", "KIND", gone=("Reading login",)))
check("the file made a moment ago", wait_for("/tmp/.uitest created or replaced"))
key("/", 0.3); key("uitest created", 0.5); key("\r", 0.8)
key("\r", 1.0)
check("Enter: the event in full, with why and a technique", wait_for("Worth a look", "attack.mitre.org/techniques/"))
esc()
key("t", 1.0)
check("t: the ten minutes around it", wait_for("the ten minutes before and after"))
key("t", 1.0)
check("t again: the whole window", wait_for("back to the whole window"))
key("w", 0.8)
check("w: the window's form, with a button that says show", wait_for("The time line's window", "Enter  Show"))
esc(1)
key("E", 0.8); key("\t", 0.3); key("\x15", 0.2); key(OUT, 0.3); key("\r", 1.0)
check("E writes the file", wait_for("written to " + OUT) and len(glob.glob(OUT + "/*.csv")) == 1)
esc(); key("/", 0.3); key("\x15", 0.3); key("\x1b", 0.3)

print("== files")
page("Files")
check("the program in /tmp is listed", wait_for("/tmp/.uitest"))
key("f", 0.8); key("/tmp/.uitest", 0.3); key("\r", 1.5)
check("f: examined, the job that starts it first", wait_for("Examined: /tmp/.uitest", "/etc/cron.d/uitest", "starts it from a temporary directory"))
esc()
key("f", 0.8); key("/nowhere/at/all", 0.3); key("\r", 1.5)
check("a file that isn't there: said so, nothing opens", wait_for("/nowhere/at/all") and "Examined" not in text())
esc()

print("== indicators")
page("Indicators"); key("n", 0.8)
os.write(fd, "\x1b[200~see hxxp://203.0.113[.]9:8080/x\nand 198.51.100.99\x1b[201~".encode()); pump(0.6)
check("a pasted report, lines and all, and a button that says search", "hxxp" in text() and "Enter  Search" in text())
click_on("Enter  Search")
check("the one that is here is found, inside the script", wait_for("203.0.113.9", "/tmp/.uitest", t=90))
key("\r", 1.0)
check("Enter: what it means", wait_for("Collect the evidence before you touch anything"))
esc()

print("== evidence")
page("Evidence"); before = names()
key("n", 0.8); key("UI-1", 0.3)
check("n: the form, and a button that says collect", wait_for("Collected by", "Enter  Collect"))
key("\r", 0.4); key("\x1b", 1.0)
said = wait_for("cancelled")
# it stops after the file or the command it is at
end = time.time() + 30 * SLOW
while names() != before and time.time() < end:
    pump(0.5)
check("Esc while it collects: nothing is left behind", said and names() == before)
esc(); page("Evidence")
key("n", 0.8); key("UI-2", 0.3); key("\r", 1.0)
check("collected, with its checksum", wait_for("Evidence collected", "SHA-256", t=90))
sha = re.search(r"\b[0-9a-f]{64}\b", text())
new = [n for n in names() - before if n.endswith((".gz", ".tar"))]
check("the checksum shown is the archive's", bool(sha) and len(new) == 1 and subprocess.run(["sha256sum", f"{EV}/{new[0]}"], capture_output=True, text=True).stdout.startswith(sha.group(0)))
esc(); wait_for(new[0] if new else "?")
check("the new archive is listed and selected by itself", any("▌" + new[0] in l for l in screen.display) if new else False)
key("\r", 1.5)
check("Enter checks it", wait_for("Everything in it is as it was collected", "UI-2", t=60))
esc()
page("Start here")
check("the first step says it is done", wait_for("done 20"))

print("== references")
key("?", 1.0)
check("? opens the guide of this page", wait_for("Help: Investigate › Start here", "Why.", "References ("))
check("its addresses are the terminal's own links, too", b"\x1b]8;;https://" in raw)
check("a click on an address asks how to open it", click_on("https://www.rfc-editor.org/rfc/rfc3227") and wait_for("rfc3227", "Copy"))
esc()
key("0", 1.5); wait_for("Hardening score", t=60, gone=("auditing",)); key("/", 0.3); key("ssh-banner", 0.4); key("\r", 0.8)
check("a security check offers something to read, the setting's own place in the manual", wait_for("Read more", "man.openbsd.org/sshd_config#Banner"))
esc()

print("== system settings")
drop = "/etc/systemd/logind.conf.d/60-ctrlpanel.conf"
subprocess.run([CP, "settings", "default", "logind.IdleActionSec", "--yes"], capture_output=True)
key("+", 1.0)
check("the page is in Tuning", page("System settings") and wait_for("Settings of the system's services", "Log in", "Nobody active for") or wait_for("Nobody active for"))
key("/", 0.3); key("IdleActionSec", 0.4); key("\r", 0.6)
key("i", 0.8)
check("i explains it: the default, the file, the manual", wait_for("Default", "Set by", "logind.conf.html"))
check("nothing to take back yet, and none offered", "Remove the panel's value" not in text())
esc(1)
key("\r", 0.8); key("\x15", 0.2); key("soon", 0.3); key("\r", 0.8)
check("a value it doesn't take is refused in the form", wait_for("a time such as"))
key("\x15", 0.2); key("20min", 0.3); key("\r", 1.0)
check("a preview: the file and what is done", wait_for("nothing has changed yet", "IdleActionSec=20min", "60-ctrlpanel.conf"))
check("nothing written yet", not os.path.exists(drop))
key("y", 2.0); wait_for("applied"); esc()
check("applied: the file is there and the list says so", os.path.exists(drop) and "IdleActionSec=20min" in open(drop).read() and wait_for("20min"))
check("x is offered now", wait_for("remove the panel's value"))
key("x", 1.0); wait_for("nothing has changed yet"); key("y", 2.0); esc()
check("x takes it back, the file with it", not os.path.exists(drop) and wait_for("30min"))
key("c", 0.6); key("c", 0.6); key("a", 0.6)
esc(); key("q", 0.5); key("y", 0.8)
os.system("rm -rf /tmp/.uitest /etc/cron.d/uitest " + OUT + "; rm -f " + " ".join(f"{EV}/{n}" for n in names() - before))
print(f"{passed} passed, {failed} failed")
sys.exit(bool(failed))
