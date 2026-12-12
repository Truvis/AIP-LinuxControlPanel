#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Screens for Network > Interfaces: drive the panel in a pseudo-terminal inside the Ubuntu
24.04 network test container (e2e-net.sh sets it up: tnp0 is configured by netplan in front of
systemd-networkd, tnd0 by systemd-networkd, tnm0 by NetworkManager, tnx0 by nothing; their
veth peers are xnp0, xnd0, xnm0, xnx0), save the
raw output of each screen for render.py on the host, and run the matching commands.

The form change to tnp0 is kept, then rolled back from the history at the end."""
import fcntl, os, pty, select, struct, subprocess, termios, time

# the terminal size render.py replays the captures at
COLS, ROWS = 150, 44
# /work is bound from the host (work-netnoble/), so the captures land where render.py can read
# them
OUT = "/work/shots-net"
BIN = "/work/ctrlpanel"
DOWN, ENTER, ESC, BACKTAB = "\x1b[B", "\r", "\x1b", "\x1b[Z"
# the environment of a 256-colour, truecolor terminal with a UTF-8 locale
# the Night theme whatever an earlier capture left saved (capture.py ends on Day)
ENV = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night")

os.makedirs(OUT, exist_ok=True)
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


pump(6)
# Network opens on Interfaces.
key("6", 4)
shot("01-net-interfaces")
find("tnp0")
# Enter shows the interface's details, including what configures it; Esc closes them.
key(ENTER, 2); shot("02-net-details-netplan")
key(ESC, 0.8)
# s opens the form for the interface's configuration: Method, Addresses, Gateway, DNS servers and
# MTU. Down moves to the next field and Ctrl-U (\x15) empties the field, as in a shell.
key("s", 2); shot("03-net-form")
key(DOWN, 0.4)
key("\x15", 0.3)
for c in "10.10.1.7/24":
    key(c, 0.08)
# past Gateway (left as it is) to DNS servers
key(DOWN, 0.3); key(DOWN, 0.3)
key("\x15", 0.3)
for c in "10.10.1.1, 1.1.1.1":
    key(c, 0.08)
# Enter sends the form and the preview shows the change. y applies it; a network change can cut
# off remote access, so a timer would undo it unless it is kept, and k keeps it.
key(ENTER, 4); shot("04-net-form-preview")
key("y", 10); shot("05-net-keep-or-roll-back")
key("k", 3); shot("06-net-kept")
# the NetworkManager-configured interface's details
find("tnm0")
key(ENTER, 2); shot("07-net-details-networkmanager")
key(ESC, 0.8)
# tnx0, which nothing configures: a adds a configuration (static, one address). The preview is
# as far as it goes: Esc declines it.
find("tnx0")
key("a", 2)
for c in "\x15static":
    key(c, 0.08)
key(DOWN, 0.3)
for c in "10.10.6.9/24":
    key(c, 0.08)
key(ENTER, 4); shot("08-net-add-preview")
key(ESC, 0.8)
# tnd0's form with a typo in Method ("dhcpp"): the form refuses it and says what it accepts.
# Esc closes it.
find("tnd0")
key("s", 2)
key("\x15", 0.3)
for c in "dhcpp":
    key(c, 0.08)
key(ENTER, 1); shot("09-net-form-error")
key(ESC, 0.8)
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


# The command-line side: the list, one interface, and a change shown with --dry-run (planned and
# printed, not made).
cli("20-net", f"{BIN} net")
cli("21-net-show", f"{BIN} net show tnd0")
cli("22-net-set-dry-run", f"{BIN} net set tnd0 static 10.10.2.20/24 gw 10.10.2.1 dns 10.10.2.53 --dry-run")

# put the form change back from the history, the way a person would
# history --json lists changes newest first, so the first "Set tnp0" change not rolled back is
# this run's.
subprocess.run(["bash", "-c", f"id=$({BIN} history --json | python3 -c 'import json,sys; print(next(r[\"id\"] for r in json.load(sys.stdin) if r[\"title\"].startswith(\"Set tnp0\") and not r.get(\"rolled_back\")))'); {BIN} rollback $id --yes >/dev/null"])
print("done")
