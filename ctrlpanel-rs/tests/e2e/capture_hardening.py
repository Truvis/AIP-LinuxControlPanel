#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Screens for the network, firewall, hardening and audit pages: drive the panel in a
pseudo-terminal inside the Ubuntu 24.04 container, then run the audit commands the same way, and
save the raw output of each for render.py on the host.

The container should be booted with --network-veth, and the host side of the link given
10.42.0.1/24 (see tests/e2e/README.md, Screenshots). This sets up the container's
side, resolv.conf, sshd and three demo listeners, turns ufw off so the firewall fix has
something to do, and puts everything back at the end. The firewall fix is applied for real,
kept, and then rolled back from the history. --setup-only does the setup and stops, so the host
can open a connection to the demo listener on 8443 first (the Connections tab shows it)."""
import fcntl, os, pty, select, struct, subprocess, sys, termios, time

# the terminal size render.py replays the captures at
COLS, ROWS = 150, 44
# /work is bound from the host (work-noble/), so the captures land where render.py can read them
OUT = "/work/shots-hardening"
BIN = "/work/ctrlpanel"
DOWN, ENTER, ESC = "\x1b[B", "\r", "\x1b"
# the environment of a 256-colour, truecolor terminal with a UTF-8 locale
# the Night theme whatever an earlier capture left saved (capture.py ends on Day)
ENV = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night")

# DEMO, safe to run again (setup-only first, then the capture). host0 is the container's end of
# the link systemd-nspawn --network-veth makes; "replace" sets the address and route whether or
# not they are there already. resolv.conf is copied aside once (cp -P keeps Ubuntu's symlink a
# symlink; -L catches a backup that is a dangling link, which -e misses) and removed before the
# new one is written, so the write doesn't go through the symlink into systemd-resolved's file.
# ufw off gives the firewall fix something to do. ssh is socket-activated on Ubuntu 24.04, hence
# ssh.socket first. Three listeners for the Network pages: 9100 on loopback only, 8443 on every
# address (the host can reach it), and a client holding a connection to 9100 open; each is
# started only if it isn't running (systemd-run won't reuse a loaded unit name), and the client
# after a second, once 9100 listens.
DEMO = r"""
ip link set host0 up
ip addr replace 10.42.0.2/24 dev host0
ip route replace default via 10.42.0.1
[ -e /tmp/resolv.conf.capture.bak ] || [ -L /tmp/resolv.conf.capture.bak ] || cp -P /etc/resolv.conf /tmp/resolv.conf.capture.bak 2>/dev/null
rm -f /etc/resolv.conf
printf 'nameserver 10.42.0.1\nsearch lab.internal\n' > /etc/resolv.conf
ufw --force disable >/dev/null 2>&1
systemctl start ssh.socket >/dev/null 2>&1 || systemctl start ssh >/dev/null 2>&1
systemctl is-active -q demo-metrics || systemd-run --quiet --unit=demo-metrics python3 -m http.server --bind 127.0.0.1 9100
systemctl is-active -q demo-web || systemd-run --quiet --unit=demo-web python3 -m http.server --bind 0.0.0.0 8443
sleep 1
systemctl is-active -q demo-client || systemd-run --quiet --unit=demo-client python3 -c 'import socket, time; s = socket.create_connection(("127.0.0.1", 9100)); time.sleep(3600)'
"""
# UNDO stops the demo units and puts resolv.conf back, deleting the copy only if that worked. The
# link's address and route and ssh stay as they are; ufw is off again by then, as rolling back the
# firewall fix at the end turns it off.
UNDO = r"""
systemctl stop demo-metrics demo-web demo-client >/dev/null 2>&1
rm -f /etc/resolv.conf
cp -P /tmp/resolv.conf.capture.bak /etc/resolv.conf 2>/dev/null && rm -f /tmp/resolv.conf.capture.bak
"""

os.makedirs(OUT, exist_ok=True)
# --setup-only stops after the setup, so the host can hold a connection open to 8443 before the
# capture (see the README)
subprocess.run(["bash", "-c", DEMO])
if "--setup-only" in sys.argv:
    sys.exit(0)
time.sleep(1)

# ---- the panel ----------------------------------------------------------------------------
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


# Filter the current list to TEXT: / starts filtering, the text is typed a key at a time, and
# Enter ends filtering with the filter kept.
def find(text):
    key("/")
    for c in text:
        key(c, 0.12)
    key(ENTER, 1.0)


# Save the stream so far as OUT/NAME.raw, after another 0.5 s for the last redraw to arrive.
def shot(name):
    pump(0.5)
    with open(f"{OUT}/{name}.raw", "wb") as f:
        f.write(buf)
    print("shot", name, len(buf), flush=True)


pump(4)
# Network's pages, stepped through with v: Interfaces, Listening, Connections, Routes & DNS and
# Firewall (ufw still off).
key("6", 4); shot("01-network-interfaces")
key("v", 2); shot("02-network-listening")
key("v", 2); shot("03-network-connections")
key("v", 1.5); shot("04-network-routes-dns")
key("v", 1.5); shot("05-network-firewall-off")
# Security runs every check when it opens; o shows only the problems.
key("0", 12); shot("06-security-checks")
key("o", 1.5); shot("07-security-problems")
# One check and its details; f previews its fix (a sysctl change), n declines, Esc clears the
# filter.
find("net-rp-filter"); shot("08-check-detail-network")
key("f", 2.5); shot("09-fix-preview-sysctl")
key("n", 0.8); key(ESC, 0.8)
# Another check's details; then Esc clears the filter and o shows every check again.
find("ssh-root-login"); shot("10-check-detail-ssh")
key(ESC, 0.8); key("o", 1)
# a selects every low-risk check that can be fixed in bulk and F previews fixing them all; n
# declines and c clears the selection.
key("a", 1.5); key("F", 4); shot("11-bulk-fix-preview")
key("n", 0.8); key("c", 0.6)
# The firewall fix, applied for real (y). A firewall change can cut off remote access, so it
# starts a timer that undoes it unless it is kept; the screen counts down and k keeps it, which
# stops the timer. Esc clears the filter.
find("svc-firewall"); key("f", 3); shot("12-firewall-fix-preview")
key("y", 6); shot("13-firewall-keep-or-roll-back")
key("k", 3); shot("14-firewall-kept")
key(ESC, 0.6)
# Network comes back on the page it was left on, Firewall, now on.
key("6", 5); shot("15-network-firewall-on")
# z: the history opens on the newest change, the firewall fix; Enter previews its rollback and y
# rolls it back.
key("0", 10); key("z", 2); shot("16-history")
key(ENTER, 3); shot("17-rollback-preview")
key("y", 6); shot("18-rolled-back")
# q quits; SIGKILL in case it didn't, and waitpid reaps the child.
key("q", 1.5)
try:
    os.kill(pid, 9)
except ProcessLookupError:
    pass
os.waitpid(pid, 0)


# ---- the command line ---------------------------------------------------------------------
def cli(name, cmd, cols=150, rows=200):
    """Run a shell command in a pseudo-terminal (so ctrlpanel colors its output as it would for
    you), with a prompt line in front, and save the output and the terminal size."""
    # The command reaches sh as $0, so printf prints it as it is; the bold green "#" is the prompt.
    cpid, cfd = pty.fork()
    if cpid == 0:
        os.execve("/bin/sh", ["sh", "-c", f"printf '\\033[1;32m#\\033[0m %s\\n' \"$0\"; {cmd}", cmd], ENV)
    fcntl.ioctl(cfd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    # Read until EOF, EIO (the shell has exited) or 30 s with no output.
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
    # NAME.size tells render.py to replay at this size and trim the empty rows below the output.
    with open(f"{OUT}/{name}.size", "w") as f:
        f.write(f"{cols} {rows}\n")
    print("cli", name, len(out), flush=True)


# The command-line side: the audit report, its failures only, the start of its JSON, and the
# history.
cli("20-audit", f"{BIN} audit")
cli("21-audit-fail-only", f"{BIN} audit --fail-only")
cli("22-audit-json", f"{BIN} audit --json | head -n 48")
cli("23-history-cli", f"{BIN} history")
# The last three records ctrlpanel wrote to the journal (-t matches SYSLOG_IDENTIFIER), every
# field of each (-o verbose) cut down to these (--output-fields), folded to fit the width.
cli("24-journal-record",
    "journalctl -t ctrlpanel --no-pager -n 3 -o verbose --output-fields="
    "MESSAGE,PRIORITY,SYSLOG_FACILITY,SYSLOG_IDENTIFIER,CTRLPANEL_EVENT,CTRLPANEL_CHANGE_ID,CTRLPANEL_ACTOR,CTRLPANEL_JSON"
    " | fold -w 148")
# the start of the check catalogue as Markdown, cut to the width
cli("25-checks-markdown", f"{BIN} checks --markdown | sed -n '1,40p' | cut -c1-148")

subprocess.run(["bash", "-c", UNDO])
print("done")
