#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""What the full-screen panel costs while it sits on a section: its CPU time per second there.

The panel starts in --dry-run, is left 30 seconds for its startup audit and package scan, then
each section is opened, left WARM seconds for its first load (excluded), and measured over SECS
seconds: utime + stime of the panel and the programs it waited for (proc_pid_stat(5)). No tracer
is attached (strace stops the panel at each system call it traces and inflates the figures), and
CPU time is the process's own, so a busy host doesn't change it much.

  python3 idle_cpu.py [BINARY] [SECS] [WARM]     (default /work/ctrlpanel, 25, 15)
"""
import fcntl, os, pty, select, struct, sys, termios, time

BIN = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
SECS = float(sys.argv[2]) if len(sys.argv) > 2 else 25
WARM = float(sys.argv[3]) if len(sys.argv) > 3 else 15
TICK = os.sysconf("SC_CLK_TCK")
SECTIONS = [("1", "Dashboard"), ("2", "Processes"), ("3", "Services"), ("4", "Startup"), ("5", "Logs"),
            ("6", "Network"), ("7", "Storage"), ("8", "Users"), ("9", "Packages"), ("0", "Security"),
            ("-", "Kernel"), ("=", "Clean-up"), ("+", "Tuning"), ("*", "Containers"), ("!", "Troubleshoot")]


def cpu(pid):
    """utime + stime of a process and its waited-for children, in seconds."""
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    # after the name, state is [0]: utime, stime, cutime, cstime are [11] to [14]
    return sum(int(x) for x in f[11:15]) / TICK


pid, fd = pty.fork()
if pid == 0:
    os.environ.update(TERM="xterm-256color", LANG="C.UTF-8")
    os.execv(BIN, [BIN, "--dry-run"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 46, 160, 0, 0))


def pump(t):
    """Read (and drop) what the panel draws for t seconds."""
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                os.read(fd, 1 << 16)
            except OSError:
                return


pump(30)
print(f"{'section':<14} {'cpu s/s':>8}   ({WARM:.0f}s to load first, then {SECS:.0f}s measured)")
for k, name in SECTIONS:
    os.write(fd, k.encode())
    pump(WARM)
    c0, t0 = cpu(pid), time.time()
    pump(SECS)
    print(f"{name:<14} {(cpu(pid) - c0) / (time.time() - t0):8.4f}", flush=True)
os.write(fd, b"q")
pump(1)
