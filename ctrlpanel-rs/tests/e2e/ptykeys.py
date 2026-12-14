# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Keys into a pty one at a time, each read by the program before the next is sent.

A terminal program reads Esc and the byte after it in one read as Alt and that key (that is
how terminals send Alt). A test that sends Esc, then "/" a moment later, gets that from a
program too busy to read in between (a TCG guest on a loaded host): the Esc and the "/" are
both lost, and the name typed next runs as keys. send() waits until the program has read what
it was sent (the pty's input queue, FIONREAD on its other end, is empty) before going on,
reading the program's output all the while so it never blocks writing to a full pty.

    keys = Keys(pid, fd, pump)   # after pty.fork(); pump(t) reads the program's output for t s
    keys.send("\\x1b", 0.6)
"""
import fcntl
import os
import struct
import termios
import time


class Keys:
    def __init__(self, pid, fd, pump):
        self.fd, self.pump, self.slave = fd, pump, None
        # the program's end of the pty: its stdin, once the child has moved onto it
        for _ in range(500):
            try:
                path = os.readlink(f"/proc/{pid}/fd/0")
            except OSError:
                path = ""
            if path.startswith("/dev/pts/"):
                self.slave = os.open(path, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
                break
            time.sleep(0.01)

    def unread(self):
        return struct.unpack("i", fcntl.ioctl(self.slave, termios.FIONREAD, b"\0\0\0\0"))[0]

    def send(self, k, t=1.0):
        os.write(self.fd, k.encode())
        if self.slave is not None:
            # the kernel moves the bytes into the queue a moment after the write: wait for them
            # to show (or not, when the program read them at once), then to be read
            start, seen = time.time(), False
            while time.time() - start < 60:
                self.pump(0.02)
                if self.unread():
                    seen = True
                elif seen or time.time() - start > 0.15:
                    break
            # and for the program to finish with them before anything else is sent
            self.pump(0.1)
        self.pump(t)
