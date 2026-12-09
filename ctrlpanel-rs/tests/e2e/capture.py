#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Drive the TUI in a pseudo-terminal inside the container and save the raw output stream
at each checkpoint (the host replays it through a terminal emulator to render images).
Run in the Ubuntu 26.10 container after setup-guests.sh, so the VMs & containers view has
guests to show."""
import fcntl, os, pty, select, struct, subprocess, sys, termios, time

# The terminal size; render.py replays the captures at the same size.
COLS, ROWS = 150, 44
# /work is the folder the host binds into the container (systemd-nspawn --bind), so the captures
# land on the host, where render.py turns them into images.
OUT = "/work/shots"
# What a terminal sends for these keys: the arrows as CSI sequences, Enter as a carriage return.
# crossterm reads a lone ESC as the Esc key only when nothing follows it in the same read (ESC
# and then a character is Alt+character), one reason every key below is followed by a pause.
DOWN, UP, ENTER, ESC, TAB = "\x1b[B", "\x1b[A", "\r", "\x1b", "\t"
# Right steps to the next tab of a section (Left to the previous one).
RIGHT = "\x1b[C"

# pty.fork(): the child gets a new pseudo-terminal as its controlling terminal, stdin, stdout and
# stderr; the parent gets fd, the master end, to type into and to read the screen from.
pid, fd = pty.fork()
if pid == 0:
    # the environment of a 256-colour, truecolor terminal with a UTF-8 locale, as on a desktop
    os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8")
    os.execv("/work/ctrlpanel", ["ctrlpanel"])
# Set the window size on the master: struct winsize is rows, columns and two pixel sizes left at
# 0 (tty_ioctl(4)). If ctrlpanel has started already, the change sends it SIGWINCH and its next
# draw uses the new size.
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
# Everything ctrlpanel has written since it started. Each shot saves all of it: replaying from
# the very start rebuilds the screen exactly, which a slice from the middle couldn't (it would
# lack the state the earlier output set up).
buf = bytearray()

# Read what ctrlpanel writes for SECS seconds into buf; select() wakes as soon as there is
# output, or after 50 ms. An OSError or an empty read means ctrlpanel has gone (on Linux, reading
# the master gives EIO once the other side is closed).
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

# Type S (one key or an escape sequence) and give ctrlpanel WAIT seconds to act and redraw.
def key(s, wait=0.6):
    os.write(fd, s.encode())
    pump(wait)

# Save the stream so far as OUT/NAME.raw, after another 0.4 s for the last redraw to arrive.
def shot(name):
    pump(0.4)
    with open(f"{OUT}/{name}.raw", "wb") as f:
        f.write(buf)
    print("shot", name, len(buf), flush=True)

# A few startup entries so the Startup screens have something to show (removed at the end).
# DEMO makes an XDG autostart entry, /etc/rc.local, a modules-load.d file in /etc (an admin's)
# and one in /usr/lib (a package's), two crontab lines for alice (@reboot and nightly), a GRUB
# settings file (the real one copied aside first) and a grub.cfg with a submenu for the Boot
# page, and two Docker containers from the image setup-guests.sh imports: one Docker starts again
# when it starts (unless-stopped), one it leaves alone (no). The backslashes are doubled because
# Python turns \\n into \n, which printf then turns into a newline.
DEMO = """
mkdir -p /etc/xdg/autostart /usr/lib/modules-load.d
printf '[Desktop Entry]\\nType=Application\\nName=Backup notifier\\nExec=/usr/bin/true --tray\\nOnlyShowIn=GNOME;KDE;\\n' > /etc/xdg/autostart/zz-demo-notifier.desktop
printf '#!/bin/sh\\n/usr/local/bin/fan-curve --quiet\\nexit 0\\n' > /etc/rc.local; chmod 755 /etc/rc.local
printf 'br_netfilter\\noverlay\\n' > /etc/modules-load.d/zz-demo-containers.conf
echo vhost_net > /usr/lib/modules-load.d/zz-demo-vendor.conf
printf '@reboot /usr/local/bin/warm-cache\\n30 2 * * * /usr/local/bin/backup --nightly\\n' | crontab -u alice -
cp -a /etc/default/grub /tmp/grub.capture.bak 2>/dev/null; printf 'GRUB_DEFAULT=0\\nGRUB_TIMEOUT=5\\nGRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\\nGRUB_CMDLINE_LINUX=""\\n' > /etc/default/grub
mkdir -p /boot/grub; printf "menuentry 'Ubuntu' \\$menuentry_id_option 'gnulinux-simple-1234' {\\n}\\nsubmenu 'Advanced options for Ubuntu' \\$menuentry_id_option 'gnulinux-advanced-1234' {\\n\\tmenuentry 'Ubuntu, with Linux 6.17.0-5-generic' \\$menuentry_id_option 'gnulinux-6.17.0-5-generic-advanced-1234' {\\n\\t}\\n}\\n" > /boot/grub/grub.cfg
docker run -d --name web --network none --restart=unless-stopped local/sleep:2 /usr/bin/sleep infinity >/dev/null 2>&1
docker run -d --name builder --network none --restart=no local/sleep:2 /usr/bin/sleep infinity >/dev/null 2>&1
"""
# UNDO deletes what DEMO made and puts /etc/default/grub back from the copy. It takes it that the
# container had no rc.local, grub.cfg or crontab for alice of its own: those are deleted, not
# restored.
UNDO = """
rm -f /etc/xdg/autostart/zz-demo-notifier.desktop /etc/rc.local /etc/modules-load.d/zz-demo-containers.conf /usr/lib/modules-load.d/zz-demo-vendor.conf
crontab -u alice -r
rm -f /boot/grub/grub.cfg; docker rm -f web builder >/dev/null 2>&1
[ -e /tmp/grub.capture.bak ] && cp -a /tmp/grub.capture.bak /etc/default/grub
"""
# Not checked: a line that fails (say Docker isn't running) only leaves a screen emptier.
subprocess.run(["bash", "-c", DEMO])

# sha256sum reads the endless /dev/zero, keeping one CPU busy until timeout ends it after 14 s;
# nothing waits for it.
subprocess.Popen(["timeout", "14", "sha256sum", "/dev/zero"])  # some CPU activity for the graphs
pump(10)                     # dashboard: let CPU history build up
shot("01-dashboard")
# The number keys switch sections: 1-9, then 0 (Security), - (Kernel) and = (Clean-up). Each
# wait leaves time for the section's first load.
key("2", 3.5); shot("02-processes")
# / starts the filter and each key typed narrows the list (one key at a time, as a person types).
# The first Enter ends filtering and keeps the filter; the second opens the selected row, here
# the process's internals.
key("/"); [key(c, 0.15) for c in "journald"]; key(ENTER, 0.8); key(ENTER, 1.5); shot("03-process-internals")
# Esc closes the dialog; the second Esc clears the filter.
key(ESC); key(ESC, 0.5)
key("3", 6); shot("04-services")
key("/"); [key(c, 0.15) for c in "ssh.service"]; key(ENTER, 0.8); key(ENTER, 3); shot("05-service-details")
key(ESC); key(ESC, 0.5)
key("4", 6); shot("06-startup-at-boot")
# Filter to ssh.socket, then D: turn it off at boot and stop it now. Nothing changes yet: D
# shows the preview of the change, and n declines it.
key("/"); [key(c, 0.15) for c in "ssh.socket"]; key(ENTER, 0.8); key("D", 1.5); shot("07-startup-stop-ssh-preview")
# n declines; Esc clears the filter
key("n", 0.8); key(ESC, 0.5)
# v steps through the Startup pages: At boot, Apps & scripts, Scheduled, VMs & containers and
# Boot; the last v below goes round to At boot.
key("v", 1); shot("08-startup-apps")
key("v", 1); shot("09-startup-scheduled")
key("v", 3); shot("10-startup-guests")
key("v", 2); shot("11-startup-boot")
key("v", 0.5)
key("5", 3); shot("12-logs")
# Logs: where logs go (Overview), then each log file, the routing and audit rules, and which
# programs log (Sources counts the journal, hence the wait).
key(RIGHT, 1.5); shot("12b-logs-files")
key(RIGHT, 1.5); shot("12c-logs-rules")
key(RIGHT, 4); shot("12d-logs-sources")
# Network opens on Interfaces; v goes on to Listening.
key("6", 3); key("v", 1.5); shot("13-network-listening")
key("7", 3); shot("14-storage")
key("8", 3); shot("15-users")
key("9", 4); shot("16-packages")
key("-", 4); shot("17-kernel")
# Modules: each loaded module with its verdict and whether it ships with Linux; then sysctl and
# the form that changes a value (Esc cancels it).
key(RIGHT, 3); shot("17b-kernel-modules")
key(RIGHT, 1); key(RIGHT, 1); key(RIGHT, 1.5); key(ENTER, 1); shot("17c-sysctl-form")
key(ESC, 0.5)
# Security runs every check in the background when it first opens, hence the long wait.
key("0", 10); shot("18-security")
# Filter down to one check; Enter ends filtering with that check selected.
key("/"); [key(c, 0.15) for c in "ssh-x11"]; key(ENTER, 0.8); shot("19-security-check")
# f: fix the selected check. The preview comes first; n declines it, and Esc clears the filter.
key("f", 2); shot("20-fix-preview")
key("n", 0.8); key(ESC, 0.6)
# a selects every low-risk check that can be fixed in bulk; F previews fixing them all; n
# declines; c clears the selection.
key("a", 1); key("F", 3); shot("21-bulk-preview")
key("n", 0.8)
key("c", 0.5)
key("/"); [key(c, 0.15) for c in "svc-firewall"]; key(ENTER, 0.8); key("f", 2); shot("22-firewall-preview")
key("n", 0.8); key(ESC, 0.5)
# z opens the history of applied changes; the second z closes it.
key("z", 1.5); shot("23-history")
key("z", 0.6)
# Clean-up measures what each task would free when it opens, hence the wait.
key("=", 9); shot("24-cleanup")
# ? shows the help, Esc closes it, q quits.
key("?", 1); shot("25-help")
key(ESC, 0.5)
# T switches the colour theme: Day, shown on the dashboard; four more go round to Night again.
key("1", 2); key("T", 1); shot("26-theme-day")
for _ in range(4):
    key("T", 0.3)
key("q", 1)
# SIGKILL in case q didn't end it.
try:
    os.kill(pid, 9)
except ProcessLookupError:
    pass
# take the demo entries away again
subprocess.run(["bash", "-c", UNDO])
print("done")
