#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The README's theme pictures: screenshots/themes.png (the first eight themes, each with a
process's details open) and screenshots/themes-new.png (the newest ten, on the Dashboard). Each
theme is captured with --dry-run in a pseudo-terminal of 150x44 (CTRLPANEL_THEME picks it), drawn
by render.py, and the pictures are tiled two to a row with Pillow. The details are nginx's
(filtered to it), so run the capture where nginx runs: the Ubuntu 24.04 container of the flows
(tests/e2e/README.md, Screenshots), then draw and tile on the host:
  python3 capture_themes.py BINARY RAW_DIR OUT_DIR capture     (in the container; needs pyte)
  python3 capture_themes.py BINARY RAW_DIR OUT_DIR tile        (needs pyte, rsvg-convert, Pillow)
With no last word it does both. Each step waits for the text its picture needs, and the capture
stops with an error when that text doesn't come."""
import fcntl, os, pty, re, select, struct, subprocess, sys, termios, time

import pyte  # Ubuntu's python3-pyte

BIN, RAW, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
STEP = sys.argv[4] if len(sys.argv) > 4 else "both"
FIRST = ["Night", "Day", "High contrast", "Amber", "Forest", "Ocean", "Rose", "Slate"]
NEWEST = ["Colour-safe", "Colour-safe light", "Midnight", "High contrast light", "Desert", "Arctic", "Copper", "Royal", "Aurora", "Terminal"]
# docker exec starts with umask 0, which would leave the captures writable for everybody
os.umask(0o022)
os.makedirs(RAW, exist_ok=True)
os.makedirs(OUT, exist_ok=True)


def capture(theme, steps, name):
    """The panel in THEME after STEPS, its raw output saved as NAME. A step is what to type and the
    regular expressions that are on the screen, each within a row, once that has worked."""
    env = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME=theme, CTRLPANEL_MOTION="off")
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(BIN, [BIN, "--dry-run"], env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 44, 150, 0, 0))
    buf = bytearray()
    screen = pyte.Screen(150, 44)
    stream = pyte.ByteStream(screen)

    def pump(t):
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    return
                buf.extend(data)
                stream.feed(data)

    # Read until each of WORDS is on the screen, then half a second more for the rest of the redraw.
    def wait(*words, secs=60):
        end = time.time() + secs
        while not all(re.search(w, "\n".join(screen.display)) for w in words):
            if time.time() > end:
                os.kill(pid, 9)
                sys.exit(f"{theme}: {secs} s without {words} on the screen:\n" + "\n".join(screen.display))
            pump(0.25)
        pump(0.5)

    # The Dashboard with the checks, the updates and the apps read, then ten seconds for its graphs
    # (without them where it isn't the picture).
    wait(r"Hardening +\d+%", r"Updates +\w", "OpenSSH server")
    if not steps:
        pump(10)
    for typed, words in steps:
        for k in typed:
            os.write(fd, k.encode())
            pump(0.1)
        wait(*words)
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
        # Processes filtered to nginx's master process, then Enter on it: its details
        capture(t, [("2", [r"Processes · \d"]), ("/nginx: master\r", ["Filter +nginx: master +1 of"]),
                    ("\r", [r"nginx \(process", "Listens on +tcp/80", "Esc +Close"])], f"first-{slug(t)}")
    for t in NEWEST:
        capture(t, [], f"newest-{slug(t)}")
if STEP == "capture":
    sys.exit(0)
subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "render.py"), RAW, RAW], check=True, stdout=subprocess.DEVNULL)

from PIL import Image  # noqa: E402


def tile(names, out):
    """Two to a row, 655 px wide each and 10 px apart, on the Night background. They are drawn once
    more from render.py's SVGs, at twice the size: at render.py's 1.25 a row of 17 px ends within a
    pixel, which leaves hairlines between the rows of the light themes."""
    imgs = []
    for n in names:
        subprocess.run(["rsvg-convert", "-z", "2", "-o", f"{RAW}/{n}.png", f"{RAW}/{n}.svg"], check=True)
        imgs.append(Image.open(f"{RAW}/{n}.png").convert("RGB"))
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
