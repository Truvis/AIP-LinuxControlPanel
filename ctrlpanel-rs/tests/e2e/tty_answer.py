#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Run a command in a pseudo-terminal and type an answer each time it asks for a password, as a
person would (smbpasswd reads the password from the terminal, not from a pipe).
  tty_answer.py ANSWER -- CMD [ARGS...]     prints what the command printed, exits with its status"""
import os, pty, select, sys, time

answer = sys.argv[1].encode() + b"\n"
cmd = sys.argv[sys.argv.index("--") + 1:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
out, seen = b"", 0
end = time.time() + 600
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.2)
    if r:
        try:
            d = os.read(fd, 4096)
        except OSError:
            break
        if not d:
            break
        out += d
        # each new prompt: "New SMB password:", "Retype new SMB password:", "Password for ..."
        if out.lower().count(b"password") > seen and out.rstrip().endswith(b":"):
            seen = out.lower().count(b"password")
            time.sleep(0.2)
            os.write(fd, answer)
sys.stdout.write(out.decode("utf-8", "replace"))
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
