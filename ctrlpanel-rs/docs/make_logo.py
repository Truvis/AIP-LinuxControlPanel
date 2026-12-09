# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# python3 docs/make_logo.py writes the ctrlpanel mark: assets/logo.svg (the tile alone) and
# assets/wordmark.svg (the tile, the name and what it is; one SVG for light and dark pages,
# through prefers-color-scheme). With --png it also renders assets/logo-{64,128,256,512}.png
# through Playwright's Chromium.
#
# The mark: three slider tracks, each with a diamond knob (the ◆ the panel puts before every
# title) at its level, on a rounded tile: a control panel, read at a glance. It is drawn on a
# 21 by 21 grid; src/logo.rs draws the same grid in the terminal with half-block characters,
# from the same numbers (SIZE, TRACK, SLIDERS below), so the two can't drift apart unnoticed:
# tests in logo.rs check its numbers against this file.
import html, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(HERE, "..", "assets")
# the grid: SIZE cells square; the tracks run from column TRACK[0] to TRACK[1]
SIZE = 21
TRACK = (3, 17)
# each slider: its track's row, its knob's column, its colour (the Night theme's cyan, green and
# purple, as in src/ui.rs)
SLIDERS = [(5, 12, "#7dcfff"), (10, 8, "#9ece6a"), (15, 14, "#bb9af7")]
# the rest of the Night palette the mark uses: the tile, its rim, the empty track, the knobs
BG, BG2, BORDER, KNOB = "#1a1b26", "#16161e", "#3b4261", "#c0caf5"
# pixels per grid cell in the SVG
U = 24


def mark(x0=0.0, y0=0.0, scale=1.0):
    """The tile and its sliders as SVG elements, its top-left corner at (x0, y0)."""
    u = U * scale
    s = SIZE * u
    out = [
        f'<g transform="translate({x0:.2f} {y0:.2f})">',
        f'<rect x="{u * 0.25:.2f}" y="{u * 0.25:.2f}" width="{s - u * 0.5:.2f}" height="{s - u * 0.5:.2f}" rx="{2.6 * u:.2f}" fill="url(#tile)" stroke="{BORDER}" stroke-width="{u * 0.5:.2f}"/>',
    ]
    for row, knob, colour in SLIDERS:
        y = (row + 0.5) * u
        a, b, k = (TRACK[0] + 0.5) * u, (TRACK[1] + 0.5) * u, (knob + 0.5) * u
        w = u * 0.9
        out.append(f'<line x1="{a:.2f}" y1="{y:.2f}" x2="{b:.2f}" y2="{y:.2f}" stroke="{BORDER}" stroke-width="{w:.2f}" stroke-linecap="round"/>')
        out.append(f'<line x1="{a:.2f}" y1="{y:.2f}" x2="{k:.2f}" y2="{y:.2f}" stroke="{colour}" stroke-width="{w:.2f}" stroke-linecap="round"/>')
        # the knob: a diamond 5 cells across, cut out of the track by a rim of the tile's colour
        r = 2.5 * u
        pts = f"{k:.2f},{y - r:.2f} {k + r:.2f},{y:.2f} {k:.2f},{y + r:.2f} {k - r:.2f},{y:.2f}"
        out.append(f'<polygon points="{pts}" fill="{KNOB}" stroke="{BG}" stroke-width="{u * 0.55:.2f}" stroke-linejoin="round"/>')
    out.append("</g>")
    return out


DEFS = f'<defs><linearGradient id="tile" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{BG}"/><stop offset="1" stop-color="{BG2}"/></linearGradient></defs>'


def logo_svg():
    s = SIZE * U
    body = "\n".join(mark())
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {s} {s}" width="{s}" height="{s}" role="img" aria-label="ctrlpanel">\n<title>ctrlpanel</title>\n{DEFS}\n{body}\n</svg>\n'


def wordmark_svg():
    h = 160
    scale = h / (SIZE * U)
    w = 760
    css = (
        "<style>"
        ".name{font:700 76px ui-monospace,'SF Mono','Cascadia Code','JetBrains Mono','DejaVu Sans Mono',Menlo,Consolas,monospace;fill:#24283b}"
        ".sub{font:500 25px system-ui,-apple-system,'Segoe UI',Ubuntu,'DejaVu Sans',sans-serif;fill:#565f89;letter-spacing:.5px}"
        "@media (prefers-color-scheme: dark){.name{fill:#c0caf5}.sub{fill:#737aa2}}"
        "</style>"
    )
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="ctrlpanel: AIP Linux Control Panel">',
        "<title>ctrlpanel: AIP Linux Control Panel</title>",
        DEFS,
        css,
        *mark(0, 0, scale),
        f'<text x="{h + 30}" y="88" class="name">ctrlpanel</text>',
        f'<text x="{h + 34}" y="130" class="sub">{html.escape("AIP Linux Control Panel")}</text>',
        "</svg>",
    ]
    return "\n".join(parts) + "\n"


def write(name, text):
    os.makedirs(ASSETS, exist_ok=True)
    with open(os.path.join(ASSETS, name), "w") as f:
        f.write(text)


def pngs():
    """Render the logo at 64, 128, 256 and 512 pixels, transparent around the tile."""
    svg = os.path.abspath(os.path.join(ASSETS, "logo.svg"))
    js = """
const { chromium } = require('playwright');
const fs = require('fs');
(async () => {
  const [svg, dir] = process.argv.slice(1);
  // the SVG inline, sized to the page, so nothing is fetched
  const text = fs.readFileSync(svg, 'utf8').replace(/ width="\\d+" height="\\d+"/, ' width="100%" height="100%"');
  const b = await chromium.launch();
  for (const n of [64, 128, 256, 512]) {
    const p = await b.newPage({ viewport: { width: n, height: n }, deviceScaleFactor: 1 });
    await p.setContent(`<html><body style="margin:0;background:transparent;width:${n}px;height:${n}px">${text}</body></html>`);
    await p.screenshot({ path: `${dir}/logo-${n}.png`, omitBackground: true });
    await p.close();
  }
  await b.close();
})();
"""
    subprocess.run(["node", "-e", js, svg, os.path.abspath(ASSETS)], check=True)


if __name__ == "__main__":
    write("logo.svg", logo_svg())
    write("wordmark.svg", wordmark_svg())
    if "--png" in sys.argv:
        pngs()
    print("wrote", ", ".join(sorted(os.listdir(ASSETS))))
