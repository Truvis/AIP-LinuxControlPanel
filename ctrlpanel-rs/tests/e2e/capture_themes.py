#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The README's theme pictures: screenshots/themes.png (the first eight themes, each with a
process's details open) and screenshots/themes-new.png (the newest ten, on the Dashboard). Each
theme is captured with --dry-run in a pseudo-terminal of 150x44 (CTRLPANEL_THEME picks it), drawn
by render.py, and the pictures are tiled two to a row at half size with Pillow. The details are
nginx's (filtered to it), so run the capture where nginx runs: the screenshots' Ubuntu 24.04
container (tests/e2e/README.md, Screenshots), then draw and tile on the host:
  python3 capture_themes.py BINARY RAW_DIR OUT_DIR capture     (in the container)
  python3 capture_themes.py BINARY RAW_DIR OUT_DIR tile        (needs pyte, rsvg-convert, Pillow)
With no last word it does both."""
import fcntl, os, pty, select, struct, subprocess, sys, termios, time

BIN, RAW, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
STEP = sys.argv[4] if len(sys.argv) > 4 else "both"
FIRST = ["Night", "Day", "High contrast", "Amber", "Forest", "Ocean", "Rose", "Slate"]
NEWEST = ["Colour-safe", "Colour-safe light", "Midnight", "High contrast light", "Desert", "Arctic", "Copper", "Royal", "Aurora", "Terminal"]
os.makedirs(RAW, exist_ok=True)
os.makedirs(OUT, exist_ok=True)


def capture(theme, keys, name):
    """The panel in THEME after KEYS (each followed by a pause), its raw output saved as NAME."""
    env = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME=theme, CTRLPANEL_MOTION="off")
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(BIN, [BIN, "--dry-run"], env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 44, 150, 0, 0))
    buf = bytearray()

    def pump(t):
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    buf.extend(os.read(fd, 65536))
                except OSError:
                    return

    pump(6)
    for k, wait in keys:
        os.write(fd, k.encode())
        pump(wait)
    with open(f"{RAW}/{name}.raw", "wb") as f:
        f.write(bytes(buf))
    os.write(fd, b"q")
    pump(0.5)
    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except (ProcessLookupError, ChildProcessError):
        pass
    print("shot", name, flush=True)


slug = lambda t: t.lower().replace(" ", "-")
if STEP in ("capture", "both"):
    for t in FIRST:
        # Processes filtered to nginx, then Enter on its master process: its details
        capture(t, [("2", 4), ("/", 0.5)] + [(c, 0.1) for c in "nginx: master"] + [("\r", 1.5), ("\r", 3)], f"first-{slug(t)}")
    for t in NEWEST:
        capture(t, [], f"newest-{slug(t)}")
if STEP == "capture":
    sys.exit(0)
subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "render.py"), RAW, RAW], check=True, stdout=subprocess.DEVNULL)

from PIL import Image  # noqa: E402


def tile(names, out):
    """Two to a row at half size, 10 px apart, on the Night background."""
    imgs = [Image.open(f"{RAW}/{n}.png").convert("RGB") for n in names]
    w, h = imgs[0].size
    tw, th = (1320 - 10) // 2, round(h * ((1320 - 10) // 2) / w)
    rows = (len(imgs) + 1) // 2
    sheet = Image.new("RGB", (1320, rows * th + (rows - 1) * 10), (26, 27, 38))
    for i, im in enumerate(imgs):
        sheet.paste(im.resize((tw, th), Image.LANCZOS), ((i % 2) * (tw + 10), (i // 2) * (th + 10)))
    sheet.save(out, optimize=True)
    print("wrote", out, sheet.size)


tile([f"first-{slug(t)}" for t in FIRST], f"{OUT}/themes.png")
tile([f"newest-{slug(t)}" for t in NEWEST], f"{OUT}/themes-new.png")
