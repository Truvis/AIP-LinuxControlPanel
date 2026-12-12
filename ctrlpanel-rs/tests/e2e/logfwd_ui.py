#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Logs › Forwarding in the panel (run as root in a test container with pyte): the empty state and
# its keys, the add form (the CA field shown only for TLS), the preview, the new row marked as the
# panel's, its removal with x, and the test message with t.
#   python3 logfwd_ui.py [CTRLPANEL] [COLLECTOR]
import os, pty, select, sys, time, fcntl, termios, struct, pyte

BIN = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/ctrlpanel"
HOST = sys.argv[2] if len(sys.argv) > 2 else "collector.test"
ROWS, COLS = 50, 220
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off")
pid, fd = pty.fork()
if pid == 0:
    os.execv(BIN, [BIN])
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


def wait_for(*words, t=90):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


TAB, RIGHT, LEFT = "\t", "\x1b[C", "\x1b[D"
pump(5)
key("5", 2)          # Logs
for _ in range(6):   # Overview, Files, Rules, Sources, Journal, Crashes, Forwarding
    key("v", 1.2)
check("Forwarding says logs stay on this machine", wait_for("Forwarding ·", "logs stay on this machine"))
check("  with rsyslog's and journal-upload's state in the title", "journal-upload" in text() and "rsyslog" in text())
check("  and the keys to add, upload and test in the key bar", all(c in text() for c in ["send to a collector", "upload the journal", "test message"]))

key("a", 1.5)
check("a opens the form for a collector", wait_for("Send logs to a collector", "Collector", "Protocol", "Port", t=10))
check("  the CA file is hidden for TCP", "CA file" not in text())
for c in HOST:
    key(c, 0.03)
key(TAB, 0.5)
key(RIGHT, 0.8)      # tcp -> tls
check("  and shown for TLS", "CA file" in text())
key(LEFT, 0.8)       # back to tcp
key("\r", 3)
check("Enter: the preview names the collector, the port and TCP", wait_for(f"{HOST}:514 over TCP", t=60))
check("  and says what TCP doesn't protect against", "TCP in the clear" in text())
key("y", 2)
check("y: the forward is listed as the panel's", wait_for(f"{HOST}:514", "yes", t=240))
key("\r", 1.5)
check("  Enter: its details say the panel set it up and x removes it", wait_for("Set up by", "ctrlpanel (x removes it)", t=10))
key("\x1b", 1)

key("x", 2)
check("x: the preview stops sending to it", wait_for(f"Stop sending log messages to {HOST}:514", t=30))
key("y", 2)
check("y: logs stay on this machine again", wait_for("logs stay on this machine", t=60))

key("t", 2)
check("t logs a test message, or says why it can't", wait_for("ctrlpanel test", t=10) or "logger failed" in text())
key("q", 1)
print(f"\nlogfwd_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
