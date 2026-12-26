#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Screens for accounts, fstab, packages and firewall rules: drive the panel in a
pseudo-terminal inside the Ubuntu 24.04 test container (apt's package lists there, bc not
installed, ufw installed), save the raw output of each screen for render.py on the host, and run
the matching commands. Each step waits for the text its picture needs, and the script stops with
an error when that text doesn't come.

Every change in the panel is previewed and cancelled. What the screens show is made outside it
and put back afterwards: ufw on with five rules, and two demo /etc/fstab lines (a mounted tmpfs,
a swap file that doesn't exist)."""
import atexit, fcntl, os, pty, re, select, signal, struct, subprocess, sys, termios, time

import pyte  # Ubuntu's python3-pyte

# the terminal size render.py replays the captures at
COLS, ROWS = 150, 44
# /work is bound from the host, so the captures land where render.py can read them
OUT = "/work/shots-manage"
BIN = "/work/ctrlpanel"
DOWN, ENTER, ESC = "\x1b[B", "\r", "\x1b"
# the environment of a 256-colour, truecolor terminal with a UTF-8 locale; the Night theme
# whatever an earlier capture left saved (capture.py ends on Day), and no animations, so no
# picture catches a frame mid-way
ENV = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off")

# The demo state, made outside the panel: ufw on with these five rules only, for the Rules page,
# and two lines added to /etc/fstab (a tmpfs, mounted here, and a swap file that doesn't exist;
# nofail on both). ufw's settings and fstab are copied aside first. A raw string: each \n reaches
# printf as it is, and printf makes it a newline.
SETUP = r"""
rm -rf /tmp/ufw.capture; cp -a /etc/ufw /tmp/ufw.capture; cp /etc/fstab /tmp/fstab.capture
ufw --force reset >/dev/null; rm -f /etc/ufw/*.rules.[0-9]*
for r in 22/tcp 80/tcp 443/tcp 8443/tcp 'from 192.0.2.0/24 to any port 22 proto tcp'; do ufw allow $r >/dev/null; done
ufw --force enable >/dev/null
printf 'tmpfs /srv/cache tmpfs size=64m,nofail 0 0\n/swap.img none swap sw,nofail 0 0\n' >> /etc/fstab
mkdir -p /srv/cache; mount /srv/cache
"""
# UNDO unmounts the tmpfs and puts the two copies back; ufw.conf in ufw's says whether it was on,
# and disable then start loads its old rules only if it was.
UNDO = r"""
umount /srv/cache; rmdir /srv/cache; cp /tmp/fstab.capture /etc/fstab
ufw --force disable >/dev/null; cp -a /tmp/ufw.capture/. /etc/ufw/; /usr/lib/ufw/ufw-init start >/dev/null
"""

# docker exec starts with umask 0: what this leaves must not count as world-writable in the audit
os.umask(0o022)
os.makedirs(OUT, exist_ok=True)
subprocess.run(["bash", "-c", SETUP])
# ctrlpanel on a new pseudo-terminal (the parent gets the master end, fd), sized on the master:
# struct winsize is rows, columns and two pixel sizes left at 0 (tty_ioctl(4)).
pid, fd = pty.fork()
if pid == 0:
    os.execve(BIN, ["ctrlpanel"], ENV)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
# Everything ctrlpanel writes. Each shot saves the whole stream: replaying it from the start is
# what rebuilds a screen exactly.
buf = bytearray()
# the screen as a terminal shows it, which wait() looks at
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)


# SIGKILL in case ctrlpanel is still there, and waitpid reaps it.
def stop():
    try:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except (ProcessLookupError, ChildProcessError):
        pass


# Whenever this script ends: ctrlpanel is stopped if a step failed before it quit, and UNDO runs.
def put_back():
    stop()
    subprocess.run(["bash", "-c", UNDO])


atexit.register(put_back)


# Read ctrlpanel's output into buf for SECS seconds. An OSError (EIO once ctrlpanel has exited)
# or an empty read ends it early.
def pump(secs):
    end = time.time() + secs
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                data = os.read(fd, 65536)
            except OSError:
                return
            if not data:
                return
            buf.extend(data)
            stream.feed(data)


# Type S (a key or an escape sequence) and give ctrlpanel SECS seconds to act and redraw.
def key(s, secs=0.4):
    os.write(fd, s.encode())
    pump(secs)


# Read until each of WORDS (regular expressions, each within a row) is on the screen and GONE
# isn't, then half a second more for the rest of the redraw. Without it after SECS seconds the
# script stops: the picture would be wrong.
def wait(*words, gone=None, secs=60):
    end = time.time() + secs
    while True:
        pump(0.25)
        s = "\n".join(screen.display)
        if all(re.search(w, s) for w in words) and not (gone and re.search(gone, s)):
            pump(0.5)
            return
        if time.time() > end:
            sys.exit(f"{secs} s without {words}" + (f", or still with {gone!r}" if gone else "") + f" on the screen:\n{s}")


# Filter the current list to TEXT: / starts filtering, 30 DELs (crossterm reads DEL as
# Backspace) clear what an earlier filter left, the text is typed a key at a time, and Enter
# ends filtering with the filter kept.
def find(text):
    key("/")
    key("\x7f" * 30, 0.3)
    for c in text:
        key(c, 0.12)
    key(ENTER)
    wait(rf"Filter +{re.escape(text)} ")


# Save the stream so far as OUT/NAME.raw, after another 0.5 s for the last redraw to arrive.
def shot(name):
    pump(0.5)
    with open(f"{OUT}/{name}.raw", "wb") as f:
        f.write(buf)
    print("shot", name, len(buf), flush=True)


# type S into a form field, a key at a time
def typed(s):
    for c in s:
        key(c, 0.06)


# Out of a preview: Esc cancels it and goes back to the form FORM it came from, Esc again closes
# that.
def back(form):
    key(ESC)
    wait(form, "Enter  Preview", gone="y  Apply")
    key(ESC)
    wait(gone="Enter  Preview")


# The security checks run at start and apps discovery adds the apps to the sidebar: wait for both.
wait(r"0 Security +\d+%", "OpenSSH server")
# Users, n: the new-account form (Name, Full name, Shell, Groups, Admin). Down moves to the next
# field, so Shell keeps /bin/bash; Admin is a check box, which Space ticks.
key("8")
wait(r"Accounts · \d", r"root +0 ")
key("n")
wait("New user", "Enter  Preview")
typed("dana")
key(DOWN)
typed("Dana Ops")
key(DOWN)
key(DOWN)
typed("adm")
key(DOWN)
key(" ")
wait(r" dana ", " Dana Ops ", r"\[x\] yes")
shot("01-users-new-form")
# Enter shows the preview of the change. Esc cancels it and goes back to the form, so no account
# is made; Esc again closes the form.
key(ENTER)
wait("Preview: nothing has changed yet", "Add the user dana", "y  Apply")
shot("02-users-new-preview")
back("New user")
# Storage's pages: Mounts, Block devices, Disk usage, fstab; three v's reach fstab.
key("7")
wait("Mounted filesystems")
for _ in range(3):
    key("v", 1)
wait("/etc/fstab · 2", r"/srv/cache .* yes", r"/swap\.img .* no")
shot("03-storage-fstab")
# n: a new fstab line (Device, Mount point, Type, Options, Mount now), Options emptied of its
# "defaults,nofail" first (Ctrl-U, \x15); previewed, then cancelled.
key("n")
wait("Add to /etc/fstab", "Enter  Preview")
typed("tmpfs")
key(DOWN)
typed("/srv/scratch")
key(DOWN)
typed("tmpfs")
key(DOWN)
key("\x15")
typed("size=256m,nofail")
key(ENTER)
wait("Preview: nothing has changed yet", r"\+ tmpfs /srv/scratch tmpfs size=256m,nofail 0 0", "y  Apply")
shot("04-storage-fstab-add-preview")
back("Add to /etc/fstab")
# Packages: f asks for search words, Enter runs the search (apt-cache search here) and shows the
# results; the filter narrows them to bc, and i previews installing it, cancelled with Esc (no
# form behind this one).
key("9")
wait("Pending updates")
key("f")
wait("Search packages")
typed("bc")
key(ENTER)
wait(r"Search: bc .* · \d+", "GNU bc arbitrary precision calculator")
find("bc")
shot("05-packages-search")
key("i")
wait("Preview: nothing has changed yet", "apt-get install -y -- bc", "y  Apply")
shot("06-packages-install-preview")
key(ESC)
wait("cancelled: nothing was changed", gone="y  Apply")
# Network, then on to Rules, the sixth page after Interfaces. It opens on the rules the kernel has,
# by interface; m shows the list ufw manages.
key("6")
wait("Interfaces")
for _ in range(5):
    key("v", 1)
wait("Rules on all interfaces")
key("m")
wait("Rules ufw manages .* · 5", "allow from 192.0.2.0/24")
shot("07-network-rules")
# n: a new firewall rule (Action, Port, Protocol, From, Interface): port 9100, from 10.0.0.0/8
# instead of any; previewed, then cancelled.
key("n")
wait("New ufw rule", "Enter  Preview")
key(DOWN)
typed("9100")
key(DOWN)
key(DOWN)
key("\x15")
typed("10.0.0.0/8")
key(ENTER)
wait("Preview: nothing has changed yet", "Add the firewall rule allow from 10.0.0.0/8", "y  Apply")
shot("08-network-rule-preview")
back("New ufw rule")
key("q", 1.5)
stop()


# Run CMD in its own pseudo-terminal, COLS x ROWS (tall, so nothing scrolls off), the way a
# person runs it, so programs that colour their output on a terminal do. First comes a bold
# green "# CMD" line as the prompt: CMD reaches sh as $0, so printf prints it as it is. BIN's folder
# comes first in PATH, so CMD says plain "ctrlpanel". It reads until EOF, EIO or 30 s with no
# output, then writes NAME.raw and NAME.size; the .size file tells render.py to replay at that size
# and trim the empty rows below the output.
def cli(name, cmd, cols=150, rows=200):
    cpid, cfd = pty.fork()
    if cpid == 0:
        env = dict(ENV, PATH=os.path.dirname(BIN) + ":" + ENV["PATH"])
        os.execve("/bin/sh", ["sh", "-c", f"printf '\\033[1;32m#\\033[0m %s\\n' \"$0\"; {cmd}", cmd], env)
    fcntl.ioctl(cfd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    out = bytearray()
    while True:
        r, _, _ = select.select([cfd], [], [], 30)
        if not r:
            break
        try:
            data = os.read(cfd, 65536)
        except OSError:
            break
        if not data:
            break
        out.extend(data)
    os.waitpid(cpid, 0)
    with open(f"{OUT}/{name}.raw", "wb") as f:
        f.write(out)
    with open(f"{OUT}/{name}.size", "w") as f:
        f.write(f"{cols} {rows}\n")
    print("cli", name, len(out), flush=True)


# The command-line side; the account change only with --dry-run (shown, not made).
cli("20-user-add-dry-run", "ctrlpanel user add dana groups adm admin name 'Dana Ops' --dry-run")
cli("21-fstab", "ctrlpanel fstab")
cli("22-pkg-search", "ctrlpanel pkg search bc | head -8")
cli("23-fw", "ctrlpanel fw")
print("done")
