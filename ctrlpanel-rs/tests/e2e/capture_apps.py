#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Screens for the app sections and the Kernel loader and module views: drive the panel in a
pseudo-terminal inside the Ubuntu 24.04 container (nginx and haproxy installed, ssh
socket-activated), save the raw output of each screen for render.py on the host, and run the
matching commands the same way.

The editor is a script that changes one line, so the edit screens show a real preview, a real
apply and a real keep-or-roll-back countdown. The nginx edit is rolled back from the history at
the end; the sshd change is rolled back from its countdown. For the Preload view, a copy of libz
is preloaded into one sleeping process from /dev/shm and a systemd drop-in names a library in
/var/tmp (it doesn't exist): inert artifacts, removed afterwards."""
import fcntl, os, pty, select, struct, subprocess, termios, time

# the terminal size render.py replays the captures at
COLS, ROWS = 150, 44
# /work is bound from the host (work-noble/), so the captures land where render.py can read them
OUT = "/work/shots-apps"
# the binary under test, copied into the bound folder
BIN = "/work/ctrlpanel"
# Key bytes. BACKTAB is Shift+Tab (CSI Z), which goes to the previous section.
DOWN, ENTER, ESC, BACKTAB, F2 = "\x1b[B", "\r", "\x1b", "\x1b[Z", "\x1bOQ"
# ctrlpanel's editor is the first of $SUDO_EDITOR, $VISUAL and $EDITOR that is set, as for
# sudoedit, so the two that would win over EDITOR are taken out.
# the Night theme whatever an earlier capture left saved (capture.py ends on Day)
ENV = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night", EDITOR="/tmp/cap-editor")
ENV.pop("SUDO_EDITOR", None)
ENV.pop("VISUAL", None)

# SETUP writes the editor: a script that runs sed on the file it is given, with the expression
# in /tmp/cap-edit (edit() below writes it; the single quotes keep $(...) for when it runs). Then
# a copy of libz in /dev/shm, preloaded into a sleeping transient service (systemd-run -E sets its
# environment), and a cron.service drop-in naming a library in /var/tmp that doesn't exist. A raw
# string: each \n reaches printf as it is, and printf makes it a newline.
SETUP = r"""
printf '#!/bin/sh\nsed -i "$(cat /tmp/cap-edit)" "$1"\n' > /tmp/cap-editor; chmod +x /tmp/cap-editor
cp /usr/lib/x86_64-linux-gnu/libz.so.1 /dev/shm/libz-demo.so
systemd-run --quiet --unit=demo-preloaded -E LD_PRELOAD=/dev/shm/libz-demo.so sleep 3600
mkdir -p /etc/systemd/system/cron.service.d
printf '[Service]\nEnvironment="LD_PRELOAD=/var/tmp/.hook.so"\n' > /etc/systemd/system/cron.service.d/zz-demo.conf
systemctl daemon-reload
"""
# UNDO stops the service and removes the rest; rmdir only takes the drop-in folder away if
# nothing else is in it.
UNDO = r"""
systemctl stop demo-preloaded >/dev/null 2>&1
rm -f /dev/shm/libz-demo.so /etc/systemd/system/cron.service.d/zz-demo.conf /tmp/cap-editor /tmp/cap-edit
rmdir /etc/systemd/system/cron.service.d 2>/dev/null
systemctl daemon-reload
"""

os.makedirs(OUT, exist_ok=True)
# not checked; the pause gives the transient service time to start
subprocess.run(["bash", "-c", SETUP])
time.sleep(1)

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


# the sed expression the next run of the editor applies
def edit(expr):
    with open("/tmp/cap-edit", "w") as f:
        f.write(expr)


# Time for the first screen and for apps discovery, whose apps join the sidebar when it is done.
pump(6)
# apps sort by title: cron, HAProxy, Linux audit daemon, nginx, OpenSSH server
key("1", 1)
# From Dashboard (1), Shift+Tab wraps round to the last section, OpenSSH server; the second goes
# back one more, to nginx.
key(BACKTAB, 0.8)
key(BACKTAB, 4)
shot("01-app-nginx-overview")
# v steps through an app's pages: Overview, Config, Effective and Logs.
key("v", 2); shot("02-app-nginx-config")
# Enter on a configuration file shows it; Esc closes it.
find("nginx.conf"); key(ENTER, 1.5); shot("03-app-nginx-file")
key(ESC, 0.8)
# e opens the file in the inline editor; F2 there runs the external editor on a copy of it
# (sudoedit-style: here the scripted one) and shows the change as a preview; y applies it, with
# the configuration test and the reload.
edit("s/worker_connections 768/worker_connections 512/")
key("e", 2); key(F2, 3); shot("04-app-nginx-edit-preview")
key("y", 6); shot("05-app-nginx-edit-applied")
# Effective: the configuration as nginx reads it (nginx -T); then the logs, then Overview again.
key("v", 3); shot("06-app-nginx-effective")
key("v", 3); shot("07-app-nginx-logs")
key("v", 1)
# Tab goes to the next section, OpenSSH server.
key("\t", 4); shot("08-app-sshd-overview")
key("v", 2)
find("sshd_config")
# A bad sshd change can cut off remote access, so applying one also starts a 180-second timer
# that puts the old file back unless the change is kept. The screen counts down; r rolls back now.
edit("s/^#MaxAuthTries 6/MaxAuthTries 4/")
key("e", 2); key(F2, 3); shot("09-app-sshd-edit-preview")
key("y", 6); shot("10-app-sshd-keep-or-roll-back")
key("r", 6); shot("11-app-sshd-rolled-back")
# Kernel: the first v goes from Overview to Modules, the second to Could load, the third to
# Rootkit scan.
key("-", 3)
key("v", 1); key("v", 3); shot("12-kernel-could-load")
key("v", 6); shot("13-kernel-preload")
# The ALERT rows (both demo libraries are in temporary directories); Enter opens the first.
find("ALERT"); key(ENTER, 1.5); shot("14-kernel-preload-detail")
key(ESC, 0.8)
# Security runs every check when it opens; "preload" filters to the loader checks. Esc clears
# the filter.
key("0", 12)
find("preload"); shot("15-security-loader-checks")
key(ESC, 0.5)
# z: the history of changes, the nginx and sshd edits on top
key("z", 2); shot("16-history")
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


# the command-line views of the same things
cli("20-apps", f"{BIN} apps")
cli("21-apps-show-nginx", f"{BIN} apps show nginx")
cli("22-apps-check", f"{BIN} apps check nginx; {BIN} apps check haproxy")
cli("23-preload", f"{BIN} preload")
cli("24-modules", f"{BIN} modules")

# put the nginx edit back from the history, the way a person would
# history --json lists changes newest first, so the first nginx.conf edit not rolled back is
# this run's.
subprocess.run(["bash", "-c", f"id=$({BIN} history --json | python3 -c 'import json,sys; print(next(r[\"id\"] for r in json.load(sys.stdin) if r[\"title\"]==\"Edit /etc/nginx/nginx.conf\" and not r.get(\"rolled_back\")))'); {BIN} rollback $id --yes >/dev/null"])
subprocess.run(["bash", "-c", UNDO])
print("done")
