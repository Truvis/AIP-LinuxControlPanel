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

Each step waits for the text its picture needs, and the script stops with an error when that text
doesn't come. The form change to tnp0 is kept, then rolled back from the history at the end; the
new configuration of tnx0 and the change to tnd0 are never applied."""
import atexit, fcntl, json, os, pty, re, select, shutil, signal, struct, subprocess, sys, termios, time

import pyte  # Ubuntu's python3-pyte

# The terminal's size: a preview fits it from its title to its last step, and the list has all its
# columns. (Not render.py's own 150 by 44, though the same shape, so each capture gets a .size file.)
COLS, ROWS = 184, 54
# /work is bound from the host (work-net/), so the captures land where render.py can read
# them
OUT = "/work/shots-net"
BIN = "/work/ctrlpanel"
DOWN, RIGHT, ENTER, ESC = "\x1b[B", "\x1b[C", "\r", "\x1b"
# the environment of a 256-colour, truecolor terminal with a UTF-8 locale; the Night theme
# whatever an earlier capture left saved, and no animations, so no picture catches a frame mid-way
# (PATH has ctrlpanel's folder, so the pictures of commands say "ctrlpanel" without a path)
ENV = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off",
           PATH=os.path.dirname(BIN) + ":" + os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"))
# The change history e2e-net.sh left is moved aside for the pictures: it ends with a change the
# test cut off on purpose, which the panel reports at start.
HISTORY, ASIDE = "/var/lib/ctrlpanel", "/var/lib/ctrlpanel.e2e-net"

os.makedirs(OUT, exist_ok=True)
if os.path.isdir(HISTORY) and not os.path.exists(ASIDE):
    os.rename(HISTORY, ASIDE)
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


# Whenever this script ends: ctrlpanel is stopped if a step failed before it quit, the change to
# tnp0 is rolled back the way a person would, and e2e-net.sh's history is moved back over the
# pictures' own.
def put_back():
    try:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except (ProcessLookupError, ChildProcessError):
        pass
    changes = subprocess.run([BIN, "history", "--json"], env=ENV, capture_output=True, text=True).stdout
    for c in json.loads(changes or "[]"):
        if c["title"].startswith("Set tnp0") and not c.get("rolled_back"):
            subprocess.run([BIN, "rollback", c["id"], "--yes"], env=ENV, stdout=subprocess.DEVNULL)
    if os.path.isdir(ASIDE):
        shutil.rmtree(HISTORY, ignore_errors=True)
        os.rename(ASIDE, HISTORY)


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


# Type S (a key or an escape sequence) and give ctrlpanel SECS seconds to act and redraw.
def key(s, secs=0.4):
    os.write(fd, s.encode())
    pump(secs)


# Put TEXT in the form's current field: Ctrl-U (\x15) empties it first, as in a shell.
def fill(text):
    key("\x15", 0.3)
    for c in text:
        key(c, 0.08)


# Filter the current list to TEXT: / starts filtering, 30 DELs (crossterm reads DEL as
# Backspace) clear what an earlier filter left, the text is typed a key at a time, and Enter
# ends filtering with the filter kept. An interface's name is in its own row only.
def find(text):
    key("/")
    key("\x7f" * 30, 0.3)
    for c in text:
        key(c, 0.12)
    key(ENTER)
    wait(rf"Filter +{text} +1 of \d+", rf"▸ {text}")


# Save the stream so far as OUT/NAME.raw, and the size to replay it at as NAME.size.
def shot(name):
    with open(f"{OUT}/{name}.raw", "wb") as f:
        f.write(buf)
    with open(f"{OUT}/{name}.size", "w") as f:
        f.write(f"{COLS} {ROWS}\n")
    print("shot", name, len(buf), flush=True)


# The security checks run at start: the sidebar has their result once they have.
wait(r"0 Security +\d+%")
# Network opens on Interfaces.
key("6")
wait("Interfaces · configured by netplan", r"tnp0 .*netplan → networkd", r"tnm0 .*NetworkManager")
shot("01-net-interfaces")
# i shows the interface's details, including what configures it and the file; Esc closes them.
find("tnp0")
key("i")
wait("Interface tnp0", "netplan get", r'via: "10\.10\.1\.1"')
shot("02-net-details-netplan")
key(ESC)
wait(gone="Interface tnp0")
# Enter opens the form for the interface's configuration: Method, Addresses, Gateway, DNS servers,
# MTU, IPv6 and Static routes. Down moves to the next field.
key(ENTER)
wait(r"tnp0 \(netplan → networkd\)", "Addresses", "Enter  Preview")
shot("03-net-form")
key(DOWN)
fill("10.10.1.7/24")
# past Gateway (left as it is) to DNS servers
key(DOWN)
key(DOWN)
fill("10.10.1.1, 1.1.1.1")
# Enter sends the form and the preview shows the change. y applies it; a network change can cut
# off remote access, so a timer would undo it unless it is kept, and k keeps it.
key(ENTER)
wait("Preview: nothing has changed yet", "Set tnp0 to 10.10.1.7/24", r"\$ netplan generate", r"\$ netplan apply", "y  Apply")
shot("04-net-form-preview")
# (the list behind the box is read again every five seconds: until it has the new address)
key("y")
wait(r"Confirm within \d+s", "k  Keep it", r"tnp0 .* 10\.10\.1\.7/24")
shot("05-net-keep-or-roll-back")
key("k")
wait("kept: Set tnp0 to 10.10.1.7/24", r"tnp0 .* 10\.10\.1\.7/24", gone="Confirm within")
shot("06-net-kept")
# the details of the interface NetworkManager configures
find("tnm0")
key("i")
wait("Interface tnm0", "nmcli", "10.10.3.8/24")
shot("07-net-details-networkmanager")
key(ESC)
wait(gone="Interface tnm0")
# tnx0, which nothing configures: a adds a configuration. Method is a choice: Right takes static,
# which gives the form its Addresses. The preview is as far as it goes: Esc goes back to the form,
# and Esc again closes it.
find("tnx0")
key("a")
wait(r"tnx0 · new configuration \(netplan\)", "Enter  Preview")
key(RIGHT)
wait("Addresses", "Gateway")
key(DOWN)
fill("10.10.6.9/24")
key(ENTER)
wait("Preview: nothing has changed yet", "Configure tnx0 with 10.10.6.9/24", r"\$ netplan apply", "y  Apply")
shot("08-net-add-preview")
key(ESC)
wait(r"tnx0 · new configuration", "Enter  Preview")
key(ESC)
wait(gone="Enter  Preview")
# tnd0's form with a wrong address: it is refused, the form stays open and says why.
find("tnd0")
key(ENTER)
wait(r"tnd0 \(systemd-networkd\)", "Enter  Preview")
key(DOWN)
fill("10.10.2.300/24")
key(ENTER)
wait(r"10\.10\.2\.300/24 isn't an IPv4 address")
shot("09-net-form-error")
key(ESC)
wait(gone="Enter  Preview")
key("q", 1.5)


# Run CMD in its own pseudo-terminal of COLS by ROWS (tall, so nothing scrolls off), the way a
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
cli("20-net", "ctrlpanel net", cols=165)  # the path of NetworkManager's file is long
cli("21-net-show", "ctrlpanel net show tnd0")
cli("22-net-set-dry-run", "ctrlpanel net set tnd0 static 10.10.2.20/24 gw 10.10.2.1 dns 10.10.2.53 --dry-run")

print("done")
