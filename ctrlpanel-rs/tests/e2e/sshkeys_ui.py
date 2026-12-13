#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Users › Key pairs, as root with pyte, against ssh-keygen: a key imported by a bracketed paste
# (counted in the form, never drawn, not in the preview), its row and details (the fingerprint
# ssh-keygen -l gives), c copying its public key through OSC 52, a new key made by ssh-keygen in
# the panel's own terminal (the passphrase typed there, at its prompt), E refused until the copy
# is ticked, then a 0600 copy, x deleting after the name is typed.
#   python3 sshkeys_ui.py [path to ctrlpanel]
import base64, os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 50, 240
U = "keylab"
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
sh(f"userdel -r {U} 2>/dev/null; rm -rf /root/uilab /root/{U}-ui_new; useradd -m -s /bin/sh {U}; mkdir -p /root/uilab")
H = sh(f"getent passwd {U} | cut -d: -f6").stdout.strip()
sh("ssh-keygen -q -t ed25519 -N '' -C pre@lab -f /root/uilab/pre && ssh-keygen -q -t ed25519 -N '' -C ui@lab -f /root/uilab/ui")
# a key already there, so the account has a row to start from
sh(f"{CP} sshkey import {U} pre --yes < /root/uilab/pre")
KEY = open("/root/uilab/ui").read()
PUB = open("/root/uilab/ui.pub").read().split()
FP = sh("ssh-keygen -l -E sha256 -f /root/uilab/ui.pub").stdout.split()[1]
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
raw = bytearray()
passed = failed = 0


def pump(t):
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                b = os.read(fd, 65536)
            except OSError:
                return
            raw.extend(b)
            stream.feed(b)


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


def row(*words):
    return any(all(w in l for w in words) for l in screen.display)


def select_row(word):
    """The / filter keeps the rows that match: the first is selected."""
    key("/", 0.5)
    key("\x7f" * 30, 0.5)
    typed(word)
    key("\r", 1)


key_lines = [l for l in KEY.splitlines() if l and not l.startswith("-----")]
try:
    pump(8)
    key("8", 2)
    for _ in range(4):
        key("v", 0.8)
    check("Users › Key pairs", wait_for("Key pairs (what each account logs in", t=60))
    check("  the account's key, passphrase none", wait_for("pre", t=20) and row(U, "pre", "ed25519", "none"))
    check("  this server's host keys", row("this server", "ssh_host_ed25519_key"))
    select_row("pre")
    key("i", 2)
    check("i: the import form", wait_for("Import an SSH private key", "Private key", t=10))
    key("\t", 0.3)
    typed("ui_key")
    key("\t", 0.3)
    os.write(fd, ("\x1b[200~" + KEY + "\x1b[201~").encode())
    pump(1.5)
    n = len(KEY.strip().splitlines())
    check(f"  the paste counted ({n} lines), not drawn", row(f"{n} lines pasted") and not any(l[:24] in text() for l in key_lines))
    key("\r", 4)
    check("  the preview says a private key is written, without it", wait_for("a private key,", "not shown", t=20) and not any(l[:24] in text() for l in key_lines))
    key("y", 5)
    check("  imported, byte for byte, 0600 and the account's", sh(f"cmp -s /root/uilab/ui {H}/.ssh/ui_key && stat -c %a:%U {H}/.ssh/ui_key").stdout.strip() == f"600:{U}")
    key("R", 4)
    select_row("ui_key")
    check("  its row: the fingerprint ssh-keygen -l gives", wait_for("ui_key", t=20) and row("ui_key", FP))
    raw.clear()
    key("c", 1.5)
    want = base64.b64encode(" ".join(PUB).encode())
    check("c: the public key goes out through OSC 52", b"\x1b]52;c;" + want in bytes(raw))
    key("\r", 2)
    check("Enter: the details, with how to use it", wait_for("ssh-copy-id -i", FP, t=10))
    key("\x1b", 1)
    # a new key: ssh-keygen in this terminal, its passphrase typed at its own prompt
    key("n", 2)
    check("n: the new key pair form", wait_for("New SSH key pair", "Type", t=10))
    key("\t", 0.3)
    key("\t", 0.3)
    typed("ui_new")
    key("\r", 4)
    check("  the preview: ssh-keygen runs next, as the account", wait_for("ssh-keygen runs in this terminal next", t=20))
    key("y", 4)
    check("  ssh-keygen asks for the passphrase itself", wait_for("passphrase", t=30))
    typed("ui-pass-1\r")
    pump(1)
    typed("ui-pass-1\r")
    pump(4)
    check("  made, protected by that passphrase, the account's", sh(f"ssh-keygen -y -P ui-pass-1 -f {H}/.ssh/ui_new >/dev/null && stat -c %a:%U {H}/.ssh/ui_new").stdout.strip() == f"600:{U}")
    check("  back in the panel", wait_for("Key pairs", t=30))
    key("R", 4)
    select_row("ui_new")
    check("  its row: passphrase yes", wait_for("ui_new", t=20) and row("ui_new", "yes"))
    key("E", 2)
    check("E: the export form, with the warning", wait_for("Export a copy of the private key", "Copy the private key", t=10))
    key("\r", 2)
    check("  refused until the copy is ticked", wait_for("tick", t=5))
    key("\t", 0.3)
    key("\t", 0.3)
    key(" ", 0.3)
    key("\r", 4)
    check("  then previewed, the key not shown", wait_for("a private key,", "not shown", t=20))
    key("y", 4)
    check("  a 0600 copy", sh(f"cmp -s {H}/.ssh/ui_new /root/{U}-ui_new && stat -c %a /root/{U}-ui_new").stdout.strip() == "600")
    key("R", 4)
    select_row("ui_key")
    key("x", 2)
    check("x: asks for the key's name", wait_for("Delete ui_key for good", t=10))
    key("\r", 2)
    check("  refused without it", wait_for("type ui_key exactly", t=5))
    typed("ui_key")
    key("\r", 4)
    check("  the preview says one-way", wait_for("one-way", t=20))
    key("y", 4)
    check("  deleted, with its .pub", sh(f"ls {H}/.ssh/ui_key {H}/.ssh/ui_key.pub 2>&1").stdout.count("No such file") == 2)
    check("the history holds no key", sh(f"grep -rlF -- '{key_lines[1][:40]}' /var/lib/ctrlpanel").stdout.strip() == "")
finally:
    os.write(fd, b"q")
    pump(1)
    sh(f"userdel -r {U} 2>/dev/null; rm -rf /root/uilab /root/{U}-ui_new")
print(f"passed {passed}, failed {failed}")
sys.exit(1 if failed else 0)
