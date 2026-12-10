#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""End-to-end tests of the full-screen panel: drives ctrlpanel in a pseudo-terminal, reads the
screen through the pyte terminal emulator, presses keys the way a person would, and checks both
what the screen says and what changed on the system (systemctl, docker inspect, grubenv).
Runs inside the Ubuntu 26.10 test container; every change is rolled back from the panel itself."""
import fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time

# pyte (and wcwidth, which it needs), copied into the work folder's pylib (see the README)
sys.path.insert(0, "/work/pylib")
import pyte

# the terminal size; resize() changes it for the small-terminal checks at the end
COLS, ROWS = 150, 44
# key bytes: Down (CSI B), Enter (CR), Esc, Backspace (DEL)
DOWN, ENTER, ESC, BS = "\x1b[B", "\r", "\x1b", "\x7f"
PASS = FAIL = 0


def ok(msg):
    global PASS
    PASS += 1
    print(f"  ok    {msg}", flush=True)


def bad(msg):
    global FAIL
    FAIL += 1
    print(f"  FAIL  {msg}", flush=True)


# Pass if COND. A failure also saves the screen to /work/out/tui-fail-N.txt; the NameError guard
# covers a check made before text() is defined (none is, at present).
def check(desc, cond):
    if cond:
        ok(desc)
    else:
        bad(desc)
        try:
            with open(f"/work/out/tui-fail-{FAIL}.txt", "w") as f:
                f.write(desc + "\n" + text() + "\n")
        except NameError:
            pass


# a bash command's output, stripped; its exit status is ignored
def sh(cmd):
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True).stdout.strip()


def section(s):
    print(f"\n== {s}", flush=True)


# ---------------------------------------------------------------------------- setup
# SETUP, a raw string, so each \n reaches printf as it is: a disabled oneshot test unit
# (cptui); SSH socket-activated, as Ubuntu ships it; a Docker container with restart=no; a GRUB
# menu with a submenu and three entries, GRUB_DEFAULT=saved (the real file copied aside first)
# and an empty grubenv; a local app (zzapp) whose unit starts only while its file says good; the
# scripted editor; and an interface ifupdown configures. /dev/vda is a stand-in disk:
# grub-editenv probes the device under /boot/grub/grubenv (for btrfs), and the container can't
# see the real one (see e2e-guests.sh).
SETUP = r"""
printf '[Unit]\nDescription=TUI test unit\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/cptui.service
systemctl daemon-reload; systemctl disable --now cptui.service >/dev/null 2>&1
# SSH as Ubuntu ships it: socket-activated (an earlier run's restarts may have rate-limited it)
systemctl reset-failed ssh.service ssh.socket >/dev/null 2>&1
systemctl is-active --quiet ssh.socket || { systemctl stop ssh.service; systemctl enable --now ssh.socket; } >/dev/null 2>&1
docker rm -f tuidock >/dev/null 2>&1
docker run -d --name tuidock --network none --restart=no local/sleep:2 /usr/bin/sleep infinity >/dev/null
mkdir -p /boot/grub; truncate -s 4M /tmp/fakevda; ln -sf /tmp/fakevda /dev/vda
cat > /boot/grub/grub.cfg <<'CFG'
menuentry 'Ubuntu' --class ubuntu $menuentry_id_option 'gnulinux-simple-1234' {
	linux /boot/vmlinuz root=UUID=1234 ro quiet splash
}
submenu 'Advanced options for Ubuntu' $menuentry_id_option 'gnulinux-advanced-1234' {
	menuentry 'Ubuntu, with Linux 6.17.0-5-generic' --class ubuntu $menuentry_id_option 'gnulinux-6.17.0-5-generic-advanced-1234' {
		linux /boot/vmlinuz-6.17.0-5-generic root=UUID=1234 ro quiet splash
	}
}
menuentry 'UEFI Firmware Settings' $menuentry_id_option 'uefi-firmware' {
	fwsetup
}
CFG
cp /etc/default/grub /tmp/grub.default.bak 2>/dev/null
printf 'GRUB_DEFAULT=saved\nGRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\nGRUB_CMDLINE_LINUX=""\n' > /etc/default/grub
rm -f /boot/grub/grubenv; grub-editenv /boot/grub/grubenv create 2>/dev/null
# a local app (no package, no check command) that starts only while its config says good
mkdir -p /etc/zzapp; printf 'mode=good\n' > /etc/zzapp/zzapp.conf
printf '[Unit]\nDescription=TUI test app\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh -c "grep -q good /etc/zzapp/zzapp.conf"\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/zzapp.service
systemctl daemon-reload; systemctl enable --now zzapp.service >/dev/null 2>&1
# a scripted editor: /tmp/tui-edit says what to do with the file it is given
printf '#!/bin/sh\ncase "$(cat /tmp/tui-edit)" in\n  sed:*) sed -i "$(cut -c5- /tmp/tui-edit)" "$1" ;;\n  add:*) cut -c5- /tmp/tui-edit >> "$1" ;;\nesac\n' > /tmp/tui-editor; chmod +x /tmp/tui-editor
# an interface ifupdown configures (a veth pair in the container's own network namespace)
ip link del tui0 2>/dev/null; ip link add tui0 type veth peer name tpeer0; ip link set tpeer0 up
printf 'auto tui0\niface tui0 inet static\n    address 10.10.9.2/24\n' > /etc/network/interfaces.d/tui0
ifup tui0 >/dev/null 2>&1
"""
# TEARDOWN takes all of it away again and puts /etc/default/grub back.
TEARDOWN = r"""
ifdown --force tui0 >/dev/null 2>&1; rm -f /etc/network/interfaces.d/tui0; ip link del tui0 2>/dev/null
systemctl disable --now zzapp.service >/dev/null 2>&1; rm -rf /etc/zzapp /etc/systemd/system/zzapp.service /tmp/tui-editor /tmp/tui-edit
systemctl disable --now cptui.service >/dev/null 2>&1; rm -f /etc/systemd/system/cptui.service; systemctl daemon-reload
docker rm -f tuidock >/dev/null 2>&1
rm -f /boot/grub/grub.cfg /boot/grub/grubenv /dev/vda /tmp/fakevda
[ -e /tmp/grub.default.bak ] && cp /tmp/grub.default.bak /etc/default/grub
"""
subprocess.run(["bash", "-c", SETUP])
# The unit that serves SSH here, and whether it starts at boot now: the rollback must restore
# exactly that.
SSH = "ssh.socket" if sh("systemctl is-active ssh.socket") == "active" else "ssh.service"
SSH_ENABLED = sh(f"systemctl is-enabled {SSH}")

# ---------------------------------------------------------------------------- the panel
# ctrlpanel on a new pseudo-terminal, read through pyte. Its editor is the scripted one:
# ctrlpanel takes the first of $SUDO_EDITOR, $VISUAL and $EDITOR that is set, so the other two
# are taken out.
pid, fd = pty.fork()
if pid == 0:
    os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", EDITOR="/tmp/tui-editor")
    os.environ.pop("SUDO_EDITOR", None)
    os.environ.pop("VISUAL", None)
    os.execv("/work/ctrlpanel", ["ctrlpanel"])
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)


# Resize the emulated screen and the terminal together. SIGWINCH is sent by hand as well: the
# kernel signals only when the size really changes.
def resize(cols, rows):
    screen.resize(rows, cols)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    os.kill(pid, signal.SIGWINCH)


# the starting size, set on the master: rows, columns, two pixel sizes (tty_ioctl(4))
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))


# read output for SECS seconds, feeding it to the emulated screen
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
            stream.feed(data)


# the screen as text, a line per row
def text():
    return "\n".join(screen.display)


# True once S is on the screen, within SECS seconds
def wait_for(s, secs=8.0):
    end = time.time() + secs
    while time.time() < end:
        pump(0.1)
        if s in text():
            return True
    return False


# True once S has left the screen, within SECS seconds
def wait_gone(s, secs=8.0):
    end = time.time() + secs
    while time.time() < end:
        pump(0.1)
        if s not in text():
            return True
    return False


# type S, then read for WAIT seconds
def key(s, wait=0.4):
    os.write(fd, s.encode())
    pump(wait)


# type S a key at a time
def typed(s):
    for c in s:
        key(c, 0.05)


# Filter the current list to S: 40 Backspaces clear what an earlier filter left, and Enter ends
# filtering with the filter kept. find("") clears the filter.
def find(s):
    # "/" edits the current filter; clear it first
    key("/", 0.3)
    key(BS * 40, 0.3)
    typed(s)
    key(ENTER, 0.6)


# save the screen as /work/out/tui-NAME.txt, to look at afterwards
def dump(name):
    with open(f"/work/out/tui-{name}.txt", "w") as f:
        f.write(text() + "\n")


# poll COND for up to SECS seconds, reading the screen in between
def until(cond, secs=10.0):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        pump(0.3)
    return False


print(sh("systemctl --version | head -1"), "/", sh("/work/ctrlpanel --version"), "/ SSH unit:", SSH, flush=True)
check("the panel starts and draws the dashboard", wait_for("Dashboard", 12))

section("Startup > At boot: enable a unit, confirm, then roll back from Security")
key("4", 1)
check("Startup opens on the At boot view", wait_for("At boot", 10))
key("a", 2)
check("a lists every unit file, not only those starting at boot", wait_for("all unit files (a: only boot)", 10))
find("cptui")
check("the filter shows cptui.service, with its description from the unit file", wait_for("TUI test unit", 10))
key("e", 1)
check("e opens a preview with the exact command", wait_for("systemctl enable cptui.service"))
dump("startup-enable-preview")
key("y")
check("y applies it: the status bar says done", wait_for("done: ", 10))
check("systemctl agrees: enabled", until(lambda: sh("systemctl is-enabled cptui.service") == "enabled"))
# Security's u rolls back the newest change, after a confirmation.
key("0", 1.5)
key("u", 1)
check("u in Security opens the rollback confirmation", wait_for("Roll back a change"))
key("y")
check("rolled back, says the status bar", wait_for("rolled back: ", 10))
check("systemctl agrees: disabled", until(lambda: sh("systemctl is-enabled cptui.service") == "disabled"))

section("Services: cancel leaves the system alone; history (z) rolls back")
sh("systemctl start cptui.service")  # Services lists loaded units; a started oneshot stays loaded
key("3", 2)
find("cptui")
check("cptui.service listed in Services", wait_for("TUI test unit", 12))
key("e", 1)
check("preview shown", wait_for("systemctl enable cptui.service"))
key("n")
check("n cancels: nothing was changed", wait_for("nothing was changed"))
check("  and it's still disabled", sh("systemctl is-enabled cptui.service") == "disabled")
key("e", 1)
key("y")
check("e then y enables it", until(lambda: sh("systemctl is-enabled cptui.service") == "enabled"))
key("0", 1.5)
key("z", 1)
# The current title is "Start at boot: ..."; "Enable at boot: ..." is accepted too.
check("z opens the change history", wait_for("Enable at boot: cptui.service", 6) or wait_for("Start at boot: cptui.service", 1))
dump("history")
key(ENTER, 1)
check("Enter on the newest change asks to roll it back", wait_for("Roll back a change"))
key("y")
check("rolled back from the history list", until(lambda: sh("systemctl is-enabled cptui.service") == "disabled"))
# z again closes the history
key("z", 0.6)

section(f"the keep-or-roll-back dialog: stopping {SSH} (it serves SSH)")
key("4", 1.5)
find(SSH)
# D: off at boot and stop now. SSH's unit gets a 180-second timer that undoes the change unless
# it is kept; r rolls back at once, and that also removes the timer (a transient
# ctrlpanel-startup-revert-* unit).
key("D", 1.5)
check("D previews stopping SSH, with the 180 s safety timer", wait_for("180", 6))
dump("ssh-stop-preview")
key("y")
check("the keep dialog appears after applying", wait_for("roll back now", 15))
dump("keep-dialog")
check(f"  and {SSH} is stopped while it asks", sh(f"systemctl is-active {SSH}") != "active")
key("r")
check("r rolls back at once", wait_for("rolled back: ", 15))
check(f"{SSH} is running and {SSH_ENABLED} again", until(lambda: sh(f"systemctl is-active {SSH}") == "active" and sh(f"systemctl is-enabled {SSH}") == SSH_ENABLED, 15))
check("no revert timer left behind", sh("systemctl list-units --all --no-legend 'ctrlpanel-startup-revert*' | wc -l") == "0")

section("Startup > VMs & containers: start a Docker container at boot")
# Three v's: Apps & scripts, Scheduled, then VMs & containers. setup-guests.sh made the guests,
# alpha (LXC) and cpbox (libvirt) among them.
key("v", 0.8)
key("v", 0.8)
key("v", 1)
check("the view lists Docker, LXC, libvirt and quadlet guests", wait_for("tuidock", 15) and "alpha" in text() and "cpbox" in text())
check("  with the column headers", "AT BOOT" in text() and "ORDER" in text())
dump("guests")
find("tuidock")
key("e", 1.5)
check("e previews docker update --restart=always", wait_for("docker update --restart=always tuidock"))
key("y")
check("applied: the restart policy is always", until(lambda: sh("docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' tuidock") == "always"))
key("0", 1.5)
key("u", 1)
key("y")
check("rolled back from Security: policy no", until(lambda: sh("docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' tuidock") == "no"))
key("4", 1.5)
# Filter to alpha, then o: its LXC startup order (lxc.start.order, lower starts first). The
# Backspaces empty the 10 it shows, 3 goes in, the preview shows the line, and n cancels.
find("alpha")
key("o", 1)
check("o asks for the LXC startup order, lower first", wait_for("lower starts first"))
key(BS * 4, 0.3)
typed("3")
key(ENTER, 1)
check("the preview shows the edited config line", wait_for("lxc.start.order = 3"))
key("n")
check("cancelled; the config is unchanged", "lxc.start.order = 10" in open("/var/lib/lxc/alpha/config").read())

section("Startup > Boot: boot entries and the default")
# v: on to Boot
key("v", 1.5)
check("the Boot view lists the GRUB entries", wait_for("UEFI Firmware Settings", 10))
dump("boot")
# b: choose the default entry by number. Entry 2 is in the submenu, so saved_entry is the
# submenu's id, then ">", then the entry's id.
key("b", 1)
check("b asks for an entry number", wait_for("Boot entry number (1-3)"))
typed("2")
key(ENTER, 1)
check("the preview writes saved_entry with grub-editenv", wait_for("saved_entry=gnulinux-advanced-1234>gnulinux-6.17.0-5-generic-advanced-1234"))
key("n")
check("cancelled; grubenv has no saved_entry", "saved_entry" not in sh("grub-editenv /boot/grub/grubenv list 2>/dev/null"))

section("a change shows in the other sections: the firewall fix, then Network > Firewall")
# Start with ufw off. Network hasn't been shown yet, so it opens on Interfaces; four v's reach
# Firewall.
sh("ufw --force disable")
key("6", 2)
for _ in range(4):
    key("v", 0.8)
check("Network > Firewall says ufw is inactive", wait_for("Status: inactive", 10))
key("0", 2)
find("svc-firewall")
# The preview names the command, the rule that keeps SSH reachable and the revert timer
# (systemd-run --on-active=180); y applies it and k keeps it.
key("f", 2)
check("f previews enabling ufw, with SSH allowed and the 180 s safety timer", wait_for("ufw --force enable", 8) and "keep SSH reachable" in text() and "--on-active=180" in text())
key("y")
check("the keep dialog appears", wait_for("roll back now", 15))
key("k")
check("k keeps it", wait_for("kept: ", 10))
check("ufw agrees: active", until(lambda: sh("ufw status | head -1") == "Status: active"))
# a change marks every other section stale, so Network reloads when it is shown again
key("6", 3)
check("Network > Firewall shows it without a refresh (it was loaded before the change)", wait_for("Status: active", 8))
dump("network-firewall-after-fix")
key("0", 1.5)
key("u", 1)
key("y")
check("rolled back from Security", wait_for("rolled back: ", 15))
check("ufw agrees: inactive", until(lambda: sh("ufw status | head -1") == "Status: inactive"))
key("6", 3)
check("and Network > Firewall follows", wait_for("Status: inactive", 8))
key("0", 1.5)

section("Network > Interfaces: who configures what, a form, keep, roll back")
key("6", 2)
for _ in range(5):  # the Firewall section above left Network on its last view
    if "Interfaces · configured by" in text():
        break
    key("v", 1)
check("Interfaces names the tool for each interface", wait_for("Interfaces · configured by", 10) and "ifupdown" in text())
dump("net-interfaces")
find("tui0")
# "1 of" is the filter's count in the table's title: 1 of N rows
check("tui0 is configured by ifupdown, static", wait_for("tui0", 4) and "static" in text() and "1 of" in text())
key("s", 1)
check("s opens the form with the current settings", wait_for("Addresses", 4) and "10.10.9.2/24" in text() and "Method" in text())
if "Addresses" not in text():
    key(ESC, 0.3)  # don't type the address into the panel itself
key("\x1b[B", 0.3)  # down: the Addresses field
key("\x15", 0.3)  # Ctrl-U clears it
typed("10.10.9.5/24")
key(ENTER, 1)
check("Enter previews the stanza change with the keep timer", wait_for("edit /etc/network/interfaces.d/tui0", 8) and "address 10.10.9.5/24" in text() and "--on-active=180" in text())
dump("net-form-preview")
key("y")
check("the keep dialog appears", wait_for("roll back now", 20))
key("k")
check("k keeps it", wait_for("kept: ", 10))
check("the interface has the new address", until(lambda: "10.10.9.5/24" in sh("ip -4 -o address show dev tui0")))
# a bad address (Method is a choice now, so it can't be mistyped): the form stays open and
# says why; Esc closes it
key("s", 1)
key("\x1b[B", 0.3)  # down: the Addresses field
key("\x15", 0.2)
typed("bogus")
key(ENTER, 0.8)
check("a bad value keeps the form open with the reason", wait_for("isn't an IPv4 address with a prefix length", 4) and "Addresses" in text())
key(ESC, 0.6)
# i: the interface's details, with what ifquery makes of its configuration (Enter opens the
# settings window)
key("i", 1)
check("i shows the details, with ifquery's view", wait_for("Interface tui0", 4) and "ifquery" in text() and "/etc/network/interfaces.d/tui0" in text())
key(ESC, 0.6)
key("0", 1.5)
key("u", 1)
key("y")
check("rolled back from Security", wait_for("rolled back: ", 20))
check("the old address is back", until(lambda: "10.10.9.2/24" in sh("ip -4 -o address show dev tui0")))
# clear the filter
find("")
key(ESC, 0.3)

section("Users: a new account from the form, rolled back; Storage > fstab")
# in case an earlier run left the account behind
sh("userdel -r tuiuser 2>/dev/null")
key("8", 2)
key("n", 1)
check("n opens the new-user form", wait_for("New user", 4) and "Admin" in text())
typed("tuiuser")
key(DOWN, 0.2)
typed("TUI User")
# The preview: useradd, with the account files saved first (save /etc/passwd ...), so the
# rollback can put them back as they were.
key(ENTER, 1.5)
check("Enter previews useradd with the account files saved first", wait_for("useradd --create-home", 6) and "save /etc/passwd" in text())
key("y", 3)
check("applied: the account exists", wait_for("done: Add the user tuiuser", 15) and sh("getent passwd tuiuser | cut -d: -f5") == "TUI User")
key("0", 1.5)
key("u", 1)
key("y")
check("rolled back from Security: the account and its home are gone", wait_for("rolled back: ", 20) and sh("getent passwd tuiuser") == "" and sh("test -d /home/tuiuser && echo yes") == "")
# Storage: up to four v's to the fstab page, then back to Dashboard
key("7", 1.5)
for _ in range(4):
    if "/etc/fstab" in text():
        break
    key("v", 0.8)
check("Storage > fstab lists /etc/fstab", "/etc/fstab" in text() and "MOUNT POINT" in text())
key("1", 1)

section("Kernel > Could load and Rootkit scan")
# Kernel: v twice reaches Could load, once more Rootkit scan
key("-", 1.5)
key("v", 0.5)
key("v", 0.8)
check("Could load lists modprobe.d lines and the module directory finding", wait_for("modprobe.d", 10) and "module directory" in text())
key("v", 0.8)
check("Rootkit scan lists the library search path", wait_for("search path", 15) and "Rootkit scan" in text())
key(ENTER, 0.8)
check("Enter shows a row's details", wait_for("Where", 4))
key(ESC, 0.6)
key("c", 0.8)
check("c lists what the rootkit scan checked", wait_for("What the rootkit scan checked", 4) and "Known files" in text())
key(ESC, 0.6)
# o turns /etc/ld.so.preload off (it renames the file); with no such file, it says so
key("o", 0.8)
check("o with no /etc/ld.so.preload says so", wait_for("doesn't exist", 4))
# four v's go round from Rootkit scan to Overview
for _ in range(4):
    key("v", 0.3)

section("Apps: discovered sections, editing a file, a failing restart undoes it, a new file")
check("the sidebar has the Apps part", wait_for(" Apps ", 15))
# Dashboard, then Shift+Tab wraps round to the last section: the last app by title
key("1", 0.8)
key("\x1b[Z", 1.5)  # BackTab from the first section: the last app
# a local app with no known profile: a change restarts its unit
check("the last app is the test app, with its overview", wait_for("zzapp", 6) and "After a change" in text() and "systemctl restart zzapp.service" in text())
key("v", 1)
check("Config lists its file as local", wait_for("/etc/zzapp/zzapp.conf", 6) and "local" in text())
find("zzapp.conf")
# Tell the scripted editor what to do. CPython closes the unreferenced file at once, so the text
# is on disk before the editor reads it.
open("/tmp/tui-edit", "w").write("sed:s/mode=good/mode=good,fast/\n")
key("e", 2)
check("e opens the editor, then previews the change", wait_for("+ mode=good,fast", 10) and "- mode=good" in text())
key("y")
check("applied", wait_for("done: Edit /etc/zzapp/zzapp.conf", 15))
check("the file changed and the app still runs", sh("cat /etc/zzapp/zzapp.conf") == "mode=good,fast" and sh("systemctl is-active zzapp") == "active")
# a change that makes the unit fail to start: applying it must undo it
open("/tmp/tui-edit", "w").write("sed:s/mode=good,fast/mode=wrong/\n")
key("e", 2)
wait_for("+ mode=wrong", 10)
key("y")
check("a change that stops the app is undone", wait_for("Applying failed: systemctl restart zzapp.service failed", 20))
check("the file is back and the app runs", sh("cat /etc/zzapp/zzapp.conf") == "mode=good,fast" and sh("systemctl is-active zzapp") == "active")
# n: a new file in the app's folder; the editor fills it (add: appends a line)
key("n", 1)
check("n asks for a new file name", wait_for("New file in /etc/zzapp/", 4))
typed("extra.conf")
open("/tmp/tui-edit", "w").write("add:extra=1\n")
key(ENTER, 2)
check("the new file is previewed", wait_for("create /etc/zzapp/extra.conf", 10))
key("y")
check("and created", wait_for("done: Create /etc/zzapp/extra.conf", 15) and sh("cat /etc/zzapp/extra.conf") == "extra=1")
# Security: u undoes the newest change, the new file
key("0", 1.5)
key("u", 1)
key("y")
check("undone from Security", wait_for("rolled back: ", 15) and sh("test -e /etc/zzapp/extra.conf && echo yes") == "")
# u again: the newest change still in place is the first edit (the failed one left nothing)
key("u", 1)
key("y")
check("and the first edit too", wait_for("rolled back: ", 15) and sh("cat /etc/zzapp/zzapp.conf") == "mode=good")
key("1", 1)

section("help, small terminals, quitting")
key("?", 1)
check("? shows the key help", wait_for("Esc", 4))
key(ESC, 0.6)
# 60x17 is the smallest size the panel draws at; below it, it asks for a bigger terminal
resize(60, 17)
pump(1.2)
check("60x17 still draws the panel", "needs at least" not in text() and "Startup" in text())
resize(50, 15)
check("below 60x17 it asks for a bigger terminal", wait_for("needs at least 60x17", 4))
resize(COLS, ROWS)
check("back to full size", wait_gone("needs at least", 4))
# q must end it with exit status 0 within 10 s (it is killed otherwise)
t0 = time.time()
key("q", 0.1)
status = None
while time.time() - t0 < 10:
    done, st = os.waitpid(pid, os.WNOHANG)
    if done:
        status = st
        break
    pump(0.1)
took = time.time() - t0
check(f"q quits with exit status 0 (after {took:.1f} s)", status is not None and os.waitstatus_to_exitcode(status) == 0)
if status is None:
    os.kill(pid, 9)

subprocess.run(["bash", "-c", TEARDOWN])
print(f"\npassed {PASS}, failed {FAIL}")
sys.exit(0 if FAIL == 0 else 1)
