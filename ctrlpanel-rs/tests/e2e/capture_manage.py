#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Screens for accounts, fstab, packages and firewall rules: drive the panel in a
pseudo-terminal inside the Ubuntu 24.04 test container (bc's .deb in apt's cache, ufw
installed), save the raw output of each screen for render.py on the host, and run the matching
commands. Every change made here is previewed and cancelled, except the firewall rule, which is
added for the Rules screen and deleted again at the end, and two demo /etc/fstab lines (a
mounted tmpfs, a swap file that doesn't exist), removed afterwards."""
import fcntl, os, pty, select, struct, subprocess, termios, time

# the terminal size render.py replays the captures at
COLS, ROWS = 150, 44
# /work is bound from the host, so the captures land where render.py can read them
OUT = "/work/shots-manage"
BIN = "/work/ctrlpanel"
DOWN, ENTER, ESC, BACKTAB = "\x1b[B", "\r", "\x1b", "\x1b[Z"
# the environment of a 256-colour, truecolor terminal with a UTF-8 locale
# the Night theme whatever an earlier capture left saved (capture.py ends on Day)
ENV = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night")

os.makedirs(OUT, exist_ok=True)
# The demo state, made outside the panel: two ufw rules for the Rules page, and two lines added
# to /etc/fstab after copying it aside (a tmpfs, mounted here, and a swap file that doesn't
# exist; nofail on both). All of it is undone at the end.
subprocess.run(["bash", "-c", "ufw allow 8443/tcp >/dev/null; ufw allow from 192.0.2.0/24 to any port 22 proto tcp >/dev/null; cp /etc/fstab /tmp/fstab.capture; printf 'tmpfs /srv/cache tmpfs size=64m,nofail 0 0\\n/swap.img none swap sw,nofail 0 0\\n' >> /etc/fstab; mkdir -p /srv/cache; mount /srv/cache"])
# ctrlpanel on a new pseudo-terminal (the parent gets the master end, fd), sized on the master:
# struct winsize is rows, columns and two pixel sizes left at 0 (tty_ioctl(4)).
pid, fd = pty.fork()
if pid == 0:
    os.execve(BIN, ["ctrlpanel"], ENV)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
# Everything ctrlpanel writes. Each shot saves the whole stream: replaying it from the start is
# what rebuilds a screen exactly.
buf = bytearray()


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


# Type S (a key or an escape sequence) and give ctrlpanel WAIT seconds to act and redraw.
def key(s, wait=0.6):
    os.write(fd, s.encode())
    pump(wait)


# Filter the current list to TEXT: / starts filtering, 30 DELs (crossterm reads DEL as
# Backspace) clear what an earlier filter left, the text is typed a key at a time, and Enter
# ends filtering with the filter kept.
def find(text):
    key("/")
    key("\x7f" * 30, 0.3)
    for c in text:
        key(c, 0.12)
    key(ENTER, 1.0)


# Save the stream so far as OUT/NAME.raw, after another 0.5 s for the last redraw to arrive.
def shot(name):
    pump(0.5)
    with open(f"{OUT}/{name}.raw", "wb") as f:
        f.write(buf)
    print("shot", name, len(buf), flush=True)


# Not used here: it is the helper capture_apps.py uses to tell its editor script what to change.
def edit(expr):
    with open("/tmp/cap-edit", "w") as f:
        f.write(expr)


# type S into a form field, a key at a time
def typed(s):
    for c in s:
        key(c, 0.06)


pump(6)
# Users, n: the new-account form (Name, Full name, Shell, Groups, Admin). Down moves to the next
# field, so Shell keeps /bin/bash; Ctrl-U (\x15) empties Admin's "no" before "yes".
key("8", 3)
key("n", 1.5)
typed("dana")
key(DOWN, 0.3); typed("Dana Ops")
key(DOWN, 0.3); key(DOWN, 0.3); typed("adm")
key(DOWN, 0.3); key("\x15", 0.2); typed("yes")
shot("01-users-new-form")
# Enter shows the preview of the change; Esc cancels it, so no account is made.
key(ENTER, 3); shot("02-users-new-preview")
key(ESC, 1)
# Storage's pages: Mounts, Block devices, Disk usage, fstab; three v's reach fstab.
key("7", 3)
for _ in range(3):
    key("v", 1.5)
shot("03-storage-fstab")
# n: a new fstab line (Device, Mount point, Type, Options, Mount now), Options emptied of its
# "defaults,nofail" first; previewed, then cancelled.
key("n", 1.5)
typed("tmpfs"); key(DOWN, 0.3); typed("/srv/scratch"); key(DOWN, 0.3); typed("tmpfs"); key(DOWN, 0.3); key("\x15", 0.2); typed("size=256m,nofail")
key(ENTER, 3); shot("04-storage-fstab-add-preview")
key(ESC, 1)
# Packages: f asks for search words, Enter runs the search (apt-cache search here) and shows the
# results; the filter narrows them to bc, and i previews installing it, cancelled with Esc.
key("9", 3)
key("f", 1); typed("bc"); key(ENTER, 6)
find("bc")
shot("05-packages-search")
key("i", 4); shot("06-packages-install-preview")
key(ESC, 1)
# Network, then on to Rules.
key("6", 3)
for _ in range(5):  # Interfaces is the first view, Rules the sixth
    key("v", 1.2)
pump(3)
shot("07-network-rules")
# n: a new firewall rule (Action, Port, Protocol, From): port 9100, from 10.0.0.0/8 instead of
# any; previewed, then cancelled.
key("n", 1.5)
key(DOWN, 0.3); typed("9100"); key(DOWN, 0.3); key(DOWN, 0.3); key("\x15", 0.2); typed("10.0.0.0/8")
key(ENTER, 3); shot("08-network-rule-preview")
key(ESC, 1)
# q quits; SIGKILL in case it didn't, and waitpid reaps the child.
key("q", 1.5)
try:
    os.kill(pid, 9)
except ProcessLookupError:
    pass
os.waitpid(pid, 0)


# Run CMD in its own pseudo-terminal, COLS x ROWS (tall, so nothing scrolls off), the way a
# person runs it, so programs that colour their output on a terminal do. First comes a bold
# green "# CMD" line as the prompt: CMD reaches sh as $0, so printf prints it as it is. It reads
# until EOF, EIO or 30 s with no output, then writes NAME.raw and NAME.size; the .size file
# tells render.py to replay at that size and trim the empty rows below the output.
def cli(name, cmd, cols=150, rows=200):
    cpid, cfd = pty.fork()
    if cpid == 0:
        os.execve("/bin/sh", ["sh", "-c", f"printf '\\033[1;32m#\\033[0m %s\\n' \"$0\"; {cmd}", cmd], ENV)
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
cli("20-user-add-dry-run", f"{BIN} user add dana groups adm admin name Dana-Ops --dry-run")
cli("21-fstab", f"{BIN} fstab")
cli("22-pkg-search", f"{BIN} pkg search bc | head -8")
cli("23-fw", f"{BIN} fw")
# Undo the demo state: delete the two rules, unmount the tmpfs, and put the copy of fstab back.
subprocess.run(["bash", "-c", "ufw delete allow 8443/tcp >/dev/null; ufw delete allow from 192.0.2.0/24 to any port 22 proto tcp >/dev/null; umount /srv/cache; rmdir /srv/cache; cp /tmp/fstab.capture /etc/fstab"])
print("done")
