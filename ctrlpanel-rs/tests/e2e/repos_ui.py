#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Packages > Catalog in the panel (run as root in a Debian or Ubuntu container with network
# access, with pyte): Kubernetes' repository is added from the command line with its stored key
# replaced by one that expired in 2020; the Catalog row shows that, i shows the key and how its
# pin was made, K previews fetching the vendor's key again and y applies it, V moves it to another
# release series (the form's choice, then the preview), and t removes the entry.
#   python3 repos_ui.py [path to ctrlpanel]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte

CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
KEY = "/etc/apt/keyrings/kubernetes.asc"
ROWS, COLS = 50, 220
subprocess.run([CP, "pkg", "repo", "on", "kubernetes", "--yes"], check=True, capture_output=True)
# a stale copy: a key that expired in 2020 in place of the vendor's (tests/fixtures/keys/expired-2020.asc)
open(KEY, "w").write("""-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEXgvhABYJKwYBBAHaRw8BAQdA6rWpq+sUqBu/AWdrFiV1IHuy+ZVxUlwyoh4a
R3aNLlq0JkV4cGlyZWQgVGVzdCA8ZXhwaXJlZEBleGFtcGxlLmludmFsaWQ+iJkE
ExYKAEEWIQSCkUuUqKghjr2C9ULZJxRiaTs2UQUCXgvhAAIbAwUJACjegAULCQgH
AgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRDZJxRiaTs2UZ5wAQCiH7TJSTwBacFr
IHxPH7BZZLZrLSXIA417Jbjvnvf4NAD/XePcWT6PpIRKIhK16ixVQBh4LiZINr3x
ApIiAQJjTQ8=
=NYZi
-----END PGP PUBLIC KEY BLOCK-----
""")
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0


def pump(t):
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                stream.feed(os.read(fd, 65536))
            except OSError:
                return


def text():
    return "\n".join(l.rstrip() for l in screen.display)


def key(k, t=1.0):
    os.write(fd, k.encode())
    pump(t)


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


def filt(word):
    key("/", 0.4)
    for c in word:
        key(c, 0.05)
    key("\r", 1.0)


try:
    pump(4)
    key("9", 2)
    for _ in range(4):   # v steps through the section's tabs: Updates ... Catalog
        key("v", 0.8)
    check("Packages > Catalog lists the third-party repositories", wait_for("Catalog", "3rd party", t=20))
    filt("kubernetes")
    check("  Kubernetes is on, with its stored key expired and K to refresh it", wait_for("key expired 2020-02-01 (K: refresh)", t=10) and "on" in text())
    key("i", 1.5)
    check("i shows the key file and its expiry", wait_for("Key here: /etc/apt/keyrings/kubernetes.asc, expires 2020-02-01", t=10))
    check("  and that the pin was recorded (Kubernetes publishes no fingerprint)", "recorded from the key its site serves" in text())
    key("\x1b", 0.8)
    key("K", 1)
    check("K previews fetching the vendor's key again (the diff first, the dates in the notes below)", wait_for("Refresh Kubernetes", "edit /etc/apt/keyrings/kubernetes.asc", t=60))
    check("  writing only the key file", f"write {KEY}" in text() or KEY in text())
    key("y", 4)
    check("y applies it: the vendor's key replaces the expired one", wait_for("done: Refresh", t=30) and "mDMEXgvhABYJKwYBBAHaRw8BAQdA6rWpq" not in open(KEY).read())
    check("the row names the series set up and those offered", wait_for("Kubernetes 1.37", "series 1.37, 1.36, 1.35 (V)", t=10))
    key("V", 1)
    check("V opens the release series form at the series here", wait_for("Kubernetes release series", "Series", "1.37", t=10))
    key("\x1b[C", 0.5)   # Right: the next series
    check("  Right chooses 1.36", "1.36" in text())
    key("\r", 1)
    check("Enter previews the move, rewriting the repository file", wait_for("Switch Kubernetes from 1.37 to 1.36", "edit /etc/apt/sources.list.d/kubernetes.sources", t=60))
    key("y", 4)
    check("y moves it: the file names v1.36, the row says 1.36", wait_for("done: Switch", "Kubernetes 1.36", t=30) and "/v1.36/deb/" in open("/etc/apt/sources.list.d/kubernetes.sources").read())
    key("t", 1)
    check("t previews removing it", wait_for("Remove Kubernetes 1.36", t=30))
    key("y", 4)
    check("y removes it", wait_for("done: Remove", t=30) and not os.path.exists("/etc/apt/sources.list.d/kubernetes.sources") and not os.path.exists(KEY))
finally:
    if os.path.exists("/etc/apt/sources.list.d/kubernetes.sources"):
        subprocess.run([CP, "pkg", "repo", "off", "kubernetes", "--yes"], capture_output=True)
key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
