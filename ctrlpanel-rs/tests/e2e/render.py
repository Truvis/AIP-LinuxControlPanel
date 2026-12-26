#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Replay raw terminal captures (from capture.py) through the pyte terminal emulator and write an
SVG, a PNG (with rsvg-convert, if installed) and a plain-text copy of each screen.

A capture with a NAME.size file next to it ("COLS ROWS", written for command-line output) is
replayed at that size, and its blank rows at the bottom are left out.

With Pillow installed the PNG is stored with a palette of 256 colours, a third of the size: no
pixel of a terminal's screen changes by more than a few of its 255 steps, which can't be seen.

usage: render.py SHOTS_DIR OUT_DIR"""
import html
import shutil
import subprocess
import sys
from pathlib import Path

# pyte (pip install pyte): a VT100/xterm emulator in pure Python. It keeps the screen as a grid
# of cells, each with its character, colours and attributes; the SVG is drawn from that grid.
import pyte

try:
    from PIL import Image
except ImportError:
    Image = None

# The size the TUI is captured at (capture.py gives its pseudo-terminal the same size).
# Replaying at another size would wrap and place things differently from what the program drew.
COLS, ROWS = 150, 44
# The colours of a cell with no colour set ("default", SGR 39 and 49): Tokyo Night's foreground
# and background.
DEFAULT_FG, DEFAULT_BG = "#c0caf5", "#1a1b26"
# Cell geometry. Each run of text is placed at its column and stretched or squeezed to its exact
# width (textLength below), so a renderer whose font measures a little differently doesn't drift.
CW, RH, FS = 8.43, 17, 14  # DejaVu Sans Mono 14px: advance width, row height, font size
# pyte names the 16 basic colours (SGR 30-37 and 90-97, backgrounds 40-47 and 100-107); these
# are the Tango palette's values for them. pyte calls colour 3 "brown" and colour 11
# "brightbrown"; the "yellow" spellings map to the same values.
TANGO = {
    "black": "#2e3436", "red": "#cc0000", "green": "#4e9a06", "brown": "#c4a000", "yellow": "#c4a000",
    "blue": "#3465a4", "magenta": "#75507b", "cyan": "#06989a", "white": "#d3d7cf",
    "brightblack": "#555753", "brightred": "#ef2929", "brightgreen": "#8ae234",
    "brightbrown": "#fce94f", "brightyellow": "#fce94f", "brightblue": "#729fcf",
    "brightmagenta": "#ad7fa8", "brightcyan": "#34e2e2", "brightwhite": "#eeeeec",
}


# A pyte colour as an SVG colour: "default" gives DEFAULT, a name its Tango value, and six hex
# digits that colour. Anything else falls back to DEFAULT.
def color(value, default):
    if value == "default":
        return default
    if value in TANGO:
        return TANGO[value]
    # Six hex digits, no "#": how pyte stores a 256-colour (SGR 38;5;N) or a 24-bit
    # (SGR 38;2;R;G;B) colour.
    if len(value) == 6:
        try:
            int(value, 16)
            return "#" + value
        except ValueError:
            pass
    return default


# One screen as an SVG: the default background, then, row by row, a rectangle and a <text> for
# each run of cells that share colours and attributes. rows: how many rows to draw from the top
# (all of them by default).
def render_svg(screen, title, rows=None):
    rows = rows or screen.lines
    width, height = round(screen.columns * CW), rows * RH
    # xml:space="preserve" keeps runs of spaces inside a <text>, so words after a gap stay in their
    # columns.
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">'
           f'<title>{html.escape(title)}</title>',
           f'<rect width="100%" height="100%" fill="{DEFAULT_BG}"/>',
           f'<g font-family="DejaVu Sans Mono, monospace" font-size="{FS}" xml:space="preserve">']
    for y in range(rows):
        row = screen.buffer[y]
        x = 0
        # Split the row into runs: a run ends at the first cell whose colours or attributes differ from
        # the run's first cell.
        while x < screen.columns:
            ch = row[x]
            fg, bg = color(ch.fg, DEFAULT_FG), color(ch.bg, DEFAULT_BG)
            # reverse video (SGR 7) swaps foreground and background
            if ch.reverse:
                fg, bg = bg, fg
            # pyte also tracks strikethrough and blink, which aren't drawn. It has no field for dim (SGR 2),
            # so dim text is drawn at full strength.
            style = (fg, bg, ch.bold, ch.italics, ch.underscore)
            start, chars = x, []
            while x < screen.columns:
                c = row[x]
                cfg, cbg = color(c.fg, DEFAULT_FG), color(c.bg, DEFAULT_BG)
                if c.reverse:
                    cfg, cbg = cbg, cfg
                if (cfg, cbg, c.bold, c.italics, c.underscore) != style:
                    break
                chars.append(c.data)
                x += 1
            px, py, span = start * CW, y * RH, x - start
            # Only a background other than the default needs a rectangle (the image is already filled with
            # the default). The extra 0.6 px each way makes neighbouring rectangles overlap, so no hairline
            # seam shows between them, or between the rows of a light theme, when the image is scaled.
            if bg != DEFAULT_BG:
                out.append(f'<rect x="{px:.2f}" y="{py}" width="{span * CW + 0.6:.2f}" height="{RH + 0.6:.2f}" fill="{bg}"/>')
            text = "".join(chars)
            # A run of spaces needs no <text>: its background, if any, is drawn already.
            if text.strip():
                # y is the baseline, 4.5 px above the bottom of the row (room for descenders). textLength with
                # lengthAdjust="spacingAndGlyphs" makes the run exactly span cells wide.
                attrs = [f'x="{px:.2f}"', f'y="{py + RH - 4.5:.2f}"', f'fill="{fg}"', f'textLength="{span * CW:.2f}"', 'lengthAdjust="spacingAndGlyphs"']
                if ch.bold:
                    attrs.append('font-weight="bold"')
                if ch.italics:
                    attrs.append('font-style="italic"')
                if ch.underscore:
                    attrs.append('text-decoration="underline"')
                out.append(f'<text {" ".join(attrs)}>{html.escape(text)}</text>')
    out.append("</g></svg>")
    return "\n".join(out)


# Main: every NAME.raw in SHOTS_DIR becomes NAME.svg, NAME.png (if rsvg-convert is installed)
# and NAME.txt in OUT_DIR.
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
dst.mkdir(parents=True, exist_ok=True)
for raw in sorted(src.glob("*.raw")):
    size = raw.with_suffix(".size")
    # NAME.size ("COLS ROWS") marks command-line output captured at its own size; a TUI capture has
    # none and is replayed at the default size.
    cols, rows = map(int, size.read_text().split()) if size.exists() else (COLS, ROWS)
    screen = pyte.Screen(cols, rows)
    # Feed the whole stream, escape sequences and all (ByteStream decodes UTF-8 and replaces bad
    # bytes): the screen ends up as the terminal showed it at the end of the capture.
    pyte.ByteStream(screen).feed(raw.read_bytes())
    used = rows
    if size.exists():  # command-line output: leave out the empty rows below it
        # the number of rows down to the last one with text on it, at least 1
        used = max((y + 1 for y, line in enumerate(screen.display) if line.strip()), default=1)
    svg = dst / f"{raw.stem}.svg"
    svg.write_text(render_svg(screen, raw.stem, used), encoding="utf-8")
    # rsvg-convert (librsvg) turns the SVG into a PNG at 1.25x zoom (-z); check=True stops the run
    # if it fails.
    if shutil.which("rsvg-convert"):
        png = svg.with_suffix(".png")
        subprocess.run(["rsvg-convert", "-z", "1.25", "-o", str(png), str(svg)], check=True)
        if Image:
            with Image.open(png) as im:
                small = im.convert("RGB").quantize(256, method=Image.Quantize.MAXCOVERAGE, kmeans=4, dither=Image.Dither.NONE)
            small.save(png, optimize=True)
    # The text copy: the rows the SVG shows, each without its trailing spaces, for grepping and
    # diffing screens.
    (dst / f"{raw.stem}.txt").write_text("\n".join(line.rstrip() for line in screen.display[:used]) + "\n", encoding="utf-8")
    print(raw.stem)
