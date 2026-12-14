#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The header's live meters under known load, as root with pyte, in a VM (a container shares the
# host's counters): every CPU spun, direct writes looping with dd, UDP sent to the QEMU user-network
# gateway (10.0.2.2) at 2 MiB/s. The header must show CPU at 90% or more, writes in MiB a second
# and the network out rate within 1.2 to 3.2 MiB/s (the median of four samples).
#   python3 meters_load.py [path to ctrlpanel]
import os, pty, re, select, socket, struct, subprocess, sys, time, fcntl, termios, multiprocessing, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
ROWS, COLS = 40, 180
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS); stream = pyte.ByteStream(screen)
def pump(t):
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try: b = os.read(fd, 65536)
            except OSError: return
            stream.feed(b)
def spin():
    while True: pass
def udp(rate):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); chunk = b"x" * 1400; sent = 0; t0 = time.time()
    while True:
        if sent < rate * (time.time() - t0):
            s.sendto(chunk, ("10.0.2.2", 9)); sent += 1400
        else:
            time.sleep(0.001)
def unit(s):
    m = re.fullmatch(r"([\d.]+)([BKMG]?)", s)
    return float(m.group(1)) * {"": 1, "B": 1, "K": 1024, "M": 1 << 20, "G": 1 << 30}[m.group(2)] if m else -1
# the meters' row of the header (the second, or the middle one where the header is one line)
meters = lambda: next((l for l in screen.display[:3] if "CPU " in l and "MEM " in l), "")
pump(4)
idle = meters()
print("idle:  ", idle.strip())
procs = [multiprocessing.Process(target=spin, daemon=True) for _ in range(os.cpu_count())]
procs.append(multiprocessing.Process(target=udp, args=(2 << 20,), daemon=True))
for p in procs: p.start()
dd = subprocess.Popen("while :; do dd if=/dev/zero of=/root/meters.bin bs=1M count=64 oflag=direct status=none; done", shell=True)
pump(4)
samples = []
for _ in range(4):
    pump(1.1)
    samples.append(meters())
dd.kill(); subprocess.run("rm -f /root/meters.bin", shell=True)
for p in procs: p.kill()
ok = fail = 0
def check(d, c):
    global ok, fail
    print(("  ok    " if c else "  FAIL  ") + d)
    if c: ok += 1
    else: fail += 1
for s in samples: print("loaded:", s.strip())
cpu = [int(m.group(1)) for s in samples if (m := re.search(r"CPU \S*\s+(\d+)%", s))]
# the rates are right-aligned in five columns
wr = [unit(m.group(1)) for s in samples if (m := re.search(r"DISK r\s*\S+ w\s*(\S+)", s))]
tx = [unit(m.group(1)) for s in samples if (m := re.search(r"NET ↓\s*\S+ ↑\s*(\S+)", s))]
check(f"CPU near 100% with every CPU busy: {cpu}", cpu and max(cpu) >= 90)
check(f"disk writes in megabytes a second under dd: {[int(w) >> 20 for w in wr]} MiB/s", wr and max(wr) >= 1 << 20)
check(f"network out near the 2 MiB/s sent: {[round(t / (1 << 20), 2) for t in tx]} MiB/s", tx and 1.2 * (1 << 20) <= sorted(tx)[len(tx) // 2] <= 3.2 * (1 << 20))
os.write(fd, b"q"); pump(0.5)
print(f"\nmeters_load: {ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
