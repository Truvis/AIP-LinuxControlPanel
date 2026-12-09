# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# python3 docs/make_deployment_svg.py writes docs/deployment.svg, the diagram in DEPLOY.md: one
# SVG for light and dark pages (prefers-color-scheme), with a width check that fails when a line
# of text would run past its box (estimated from the font sizes, on the safe side).
import html, os, sys
# the drawing's width in pixels; its height follows from the content (H, at the end)
W = 1280
# out: the SVG elements in drawing order; problems: text that wouldn't fit, reported at the end
out, problems = [], []
# The width of an average character per text class, in pixels: a fraction of the font size
# (monospace 11 px, body 12 px, headings 13, 15 and 22 px in bold, the subtitle 13 px). Generous,
# so the check errs toward too wide.
EM = {"m": 0.61 * 11, "t": 0.56 * 12, "h3": 0.6 * 13, "h2": 0.6 * 15, "h1": 0.6 * 22, "sub": 0.56 * 13}
# the estimated width of S in class CLS (its first class name decides)
def width(s, cls):
    return len(s) * EM[cls.split()[0]]
# text for an SVG text node: &, < and > escaped
def esc(s): return html.escape(s, quote=False)
# A <text> at (X, Y), Y being the baseline. LIMIT is the room it has: wider text goes into
# problems.
def text(x, y, s, cls, anchor="start", limit=None):
    if limit is not None and width(s, cls) > limit:
        problems.append(f"{s!r} is {width(s, cls):.0f}px wide, room for {limit:.0f}")
    out.append(f'<text x="{x:.0f}" y="{y:.0f}" class="{cls}" text-anchor="{anchor}">{esc(s)}</text>')
# a rounded box with a coloured bar down its left edge; ACCENT names the step's colour class
def card(x, y, w, h, accent):
    out.append(f'<rect x="{x:.0f}" y="{y:.0f}" width="{w:.0f}" height="{h:.0f}" rx="10" class="card"/>')
    out.append(f'<rect x="{x:.0f}" y="{y:.0f}" width="5" height="{h:.0f}" rx="2.5" class="bar {accent}"/>')
# a line ending in the arrowhead marker defined in <defs> below
def arrow(x1, y1, x2, y2):
    out.append(f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" class="arrow" marker-end="url(#head)"/>')
# a step's heading: its number in a coloured circle, then the title
def step(x, y, n, title, accent):
    out.append(f'<circle cx="{x+11}" cy="{y-5}" r="11" class="dot {accent}"/>')
    text(x + 11, y - 1, str(n), "num", "middle")
    text(x + 30, y, title, "h2")

# Layout: the padding inside a card, the left edge and width of each of the four columns, and
# the top of the step headings.
PAD = 18
C1, C1W = 24, 262
C2, C2W = 314, 238
C3, C3W = 578, 362
C4, C4W = 968, 288
TOP = 92

# the title and the subtitle
text(24, 40, "Deploying ctrlpanel", "h1")
text(262, 40, "from a release to every host, and back off again", "sub")

# 1 Get it
step(C1, TOP, 1, "Get it", "get")
y = TOP + 16
# The release's files, each with a line on what it is for. The version in these names must be
# the current one: doc_tests checks every versioned name in this file.
rel = [("dist/ctrlpanel-x86_64-linux-gnu", "the binary: x86_64, glibc 2.17+"),
       ("ctrlpanel_0.6.0-1_amd64.deb", "Debian, Ubuntu, Proxmox VE"),
       ("ctrlpanel-0.6.0-1.x86_64.rpm", "RHEL, AlmaLinux, Rocky, Fedora"),
       ("ctrlpanel-rs-0.6.0.tar.gz", "the source, for the PKGBUILD"),
       ("ctrlpanel.cdx.json", "SBOM: 82 crates in the build"),
       ("SHA256SUMS", "checksums of every file")]
# the card's height: its heading, then 34 px per file (the name and its note)
h = 40 + len(rel) * 34
card(C1, y, C1W, h, "get")
text(C1 + PAD, y + 25, "A release", "h3", limit=C1W - 2 * PAD)
yy = y + 47
for f, d in rel:
    text(C1 + PAD, yy, f, "m", limit=C1W - 2 * PAD)
    text(C1 + PAD, yy + 15, d, "t mu", limit=C1W - 2 * PAD)
    yy += 34
get_bottom = y + h
y2 = get_bottom + 12
card(C1, y2, C1W, 104, "get")
text(C1 + PAD, y2 + 25, "Or build it", "h3")
text(C1 + PAD, y2 + 47, "cargo build --release --locked", "m", limit=C1W - 2 * PAD)
text(C1 + PAD, y2 + 62, "Rust 1.88+, any architecture", "t mu", limit=C1W - 2 * PAD)
text(C1 + PAD, y2 + 82, "sh packaging/release.sh", "m", limit=C1W - 2 * PAD)
text(C1 + PAD, y2 + 97, "builds and sums all of dist/", "t mu", limit=C1W - 2 * PAD)
# where column 1 ends, so the rows below clear it
col1_bottom = y2 + 104

# 2 Verify
step(C2, TOP, 2, "Verify", "verify")
y = TOP + 16
# commands, each with a note; a None note takes a shorter row
ver = [("cd dist", None),
       ("sha256sum -c SHA256SUMS", "every line must say OK"),
       ("cosign verify-blob ...", "if the release is signed,"),
       ("minisign -Vm SHA256SUMS", "or signed with minisign"),
       ("grype sbom:ctrlpanel.cdx.json", "known flaws in the crates")]
h = 40 + sum(34 if d else 20 for _, d in ver)
card(C2, y, C2W, h, "verify")
text(C2 + PAD, y + 25, "Before installing", "h3")
yy = y + 47
for c, d in ver:
    text(C2 + PAD, yy, c, "m", limit=C2W - 2 * PAD)
    if d:
        text(C2 + PAD, yy + 15, d, "t mu", limit=C2W - 2 * PAD)
        yy += 34
    else:
        yy += 20
y3 = y + h + 12
card(C2, y3, C2W, 84, "verify")
text(C2 + PAD, y3 + 25, "A mismatch stops it", "h3", limit=C2W - 2 * PAD)
text(C2 + PAD, y3 + 46, "install.sh, the playbook", "t mu", limit=C2W - 2 * PAD)
text(C2 + PAD, y3 + 62, "and the cloud-init example", "t mu", limit=C2W - 2 * PAD)
text(C2 + PAD, y3 + 78, "check SHA256SUMS too", "t mu", limit=C2W - 2 * PAD)

# 3 Install
step(C3, TOP, 3, "Install: pick one", "install")
# one card per way to install: the title, who it is for, the command, a note
rows = [
    ("install.sh", "any distribution", "sudo sh packaging/install.sh", "/usr/local, or --user; --uninstall, --purge"),
    (".deb", "Debian, Ubuntu, Proxmox VE", "sudo apt install ./ctrlpanel_0.6.0-1_amd64.deb", "/usr; apt purge also deletes the history"),
    (".rpm", "RHEL, AlmaLinux, Rocky, Fedora", "sudo dnf install ./ctrlpanel-0.6.0-1.x86_64.rpm", "/usr; dnf remove keeps the history"),
    ("PKGBUILD", "Arch, CachyOS", "cd packaging/arch && makepkg -si", "builds from source with your toolchain"),
    ("The binary alone", "containers, rescue systems", "scp, or pct push into an LXC", "it prints its own completions and man page"),
    ("A fleet", "many hosts", "ansible-playbook packaging/ansible/ctrlpanel.yml", "or cloud-init, a pct push loop, an SSH loop"),
]
y = TOP + 16
rh, gap = 66, 8
for title, who, cmd, note in rows:
    card(C3, y, C3W, rh, "install")
    # the title and the who part share a line (two tspans, 8 px apart), so they are checked together
    if width(title, "h3") + 8 + width(who, "t") > C3W - 2 * PAD:
        problems.append(f"{title}: title line too long")
    out.append(f'<text x="{C3 + PAD}" y="{y + 22}"><tspan class="h3">{esc(title)}</tspan><tspan class="t mu" dx="8">{esc(who)}</tspan></text>')
    text(C3 + PAD, y + 41, cmd, "m", limit=C3W - 2 * PAD)
    text(C3 + PAD, y + 58, note, "t mu", limit=C3W - 2 * PAD)
    y += rh + gap
# the bottom of the last install card; column 4's card is made as tall
install_bottom = y - gap

# 4 On each host
step(C4, TOP, 4, "On each host", "host")
y = TOP + 16
card(C4, y, C4W, install_bottom - y, "host")
# the host card's sections: a heading, then lines in monospace (m) or muted body text (t mu)
blocks = [
    ("Program", [("/usr/local/bin/ctrlpanel", "m"), ("or /usr/bin (packages); root, 0755", "t mu"), ("man page; bash, zsh, fish completions", "t mu")]),
    ("State: root only, 0700", [("/var/lib/ctrlpanel/changes/ID/", "m"), ("undo manifest, original files", "t mu"), ("changes.log, lock", "m")]),
    ("Audit trail", [("SYSLOG_IDENTIFIER=ctrlpanel", "m"), ("CTRLPANEL_EVENT, _ACTOR, _CHANGE_ID", "m"), ("journal shipper (Vector) to a SIEM", "t mu"), ("auditd rules: binary, state", "t mu")]),
    ("Access", [("sudo for changes, read-only without", "t mu"), ("sudoers example: audit for a group", "t mu")]),
    ("Nothing left running", [("no service, no listener; a revert", "t mu"), ("timer only in the 180 s after a", "t mu"), ("firewall or SSH-server change", "t mu")]),
]
yy = y + 27
for title, items in blocks:
    text(C4 + PAD, yy, title, "h3", limit=C4W - 2 * PAD)
    yy += 19
    for s, c in items:
        text(C4 + PAD, yy, s, c, limit=C4W - 2 * PAD)
        yy += 16
    yy += 11
# the text must end at least 8 px above the card's bottom edge
if yy - 11 > install_bottom - 8:
    problems.append(f"host card overflows: text to {yy}, card to {install_bottom}")

# arrows from each column to the next, all at one height, stopping short of the cards
ay = TOP + 130
arrow(C1 + C1W + 5, ay, C2 - 7, ay)
arrow(C2 + C2W + 5, ay, C3 - 7, ay)
arrow(C3 + C3W + 5, ay, C4 - 7, ay)

# 5 Run it, 6 Keep it current: full-width rows
# the rows start 44 px below the taller of columns 1 and 3
by = max(install_bottom, col1_bottom) + 44
step(C1, by, 5, "Run it", "run")
y = by + 16
runs = [("sudo ctrlpanel", "the full-screen panel"), ("ctrlpanel audit --json", "commands for scripts and CI"),
        ("sudo ctrlpanel --dry-run", "every change stops at its preview"), ("ssh -t host sudo ctrlpanel", "over SSH; tmux for long changes")]
gap = 16
# four cards across the width (24 px margins), with gaps between them
bw, bh = (W - 48 - 3 * gap) / 4, 56
for i, (c, d) in enumerate(runs):
    x = C1 + i * (bw + gap)
    card(x, y, bw, bh, "run")
    text(x + PAD, y + 23, c, "m", limit=bw - 2 * PAD)
    text(x + PAD, y + 41, d, "t mu", limit=bw - 2 * PAD)
text(C1, y + bh + 22, "Every change: preview (commands and diffs), apply with backups, record, roll back any time", "t mu", limit=W - 48)

by2 = y + bh + 66
step(C1, by2, 6, "Keep it current, or take it off", "run")
y = by2 + 16
# a heading, up to two lines, and the class for them (None: muted body text)
life = [("Upgrade", ["the same way you installed it;", "the change history stays"], None),
        ("Roll back changes", ["ctrlpanel rollback ID | latest"], "m"),
        ("Remove", ["--uninstall, apt remove, dnf remove:", "the history stays"], None),
        ("Purge", ["--purge or apt purge:", "the history is deleted too"], None)]
gap = 30
lw, lh = (W - 48 - 3 * gap) / 4, 64
for i, (t, d, c) in enumerate(life):
    x = C1 + i * (lw + gap)
    card(x, y, lw, lh, "run")
    text(x + PAD, y + 25, t, "h3", limit=lw - 2 * PAD)
    lines = d
    for j, l in enumerate(lines[:2]):
        text(x + PAD, y + 45 + j * 15, l, c or "t mu", limit=lw - 2 * PAD)
    if len(lines) > 2:
        problems.append(f"{t}: text needs {len(lines)} lines")
    # arrows between the cards, none after the last
    if i < 3:
        arrow(x + lw + 4, y + lh / 2, x + lw + gap - 5, y + lh / 2)
ny = y + lh + 22
text(C1, ny, "Removing ctrlpanel undoes nothing it changed: roll back first what should be undone", "t mu", limit=W - 48)
# the drawing's height: just below the last line
H = ny + 22

# The document: viewBox and size; a title and description for screen readers
# (aria-labelledby); the colours as CSS variables, with a dark set under prefers-color-scheme;
# the arrowhead marker; a background; then the elements.
svg = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H:.0f}" width="{W}" height="{H:.0f}" role="img" aria-labelledby="title desc">',
 '<title id="title">Deploying ctrlpanel</title>',
 '<desc id="desc">Get a release or build it; verify SHA256SUMS and any signature; install with install.sh, a .deb, an .rpm, the Arch PKGBUILD, the binary alone, or across a fleet with Ansible, cloud-init or Proxmox; what each host ends up with; how to run it; how to upgrade, roll back, remove and purge it.</desc>',
 '''<style>
  svg { --bg:#ffffff; --fg:#1f2328; --muted:#59636e; --card:#f6f8fa; --line:#d1d9e0; --arrow:#818b98;
        --get:#0969da; --verify:#8250df; --install:#1a7f37; --host:#bc4c00; --run:#9a6700; }
  @media (prefers-color-scheme: dark) {
    svg { --bg:#0d1117; --fg:#e6edf3; --muted:#9198a1; --card:#151b23; --line:#3d444d; --arrow:#656c76;
          --get:#4493f8; --verify:#ab7df8; --install:#3fb950; --host:#f0883e; --run:#d29922; }
  }
  .bg { fill: var(--bg); }
  .card { fill: var(--card); stroke: var(--line); stroke-width: 1; }
  .bar.get, .dot.get { fill: var(--get); } .bar.verify, .dot.verify { fill: var(--verify); }
  .bar.install, .dot.install { fill: var(--install); } .bar.host, .dot.host { fill: var(--host); }
  .bar.run, .dot.run { fill: var(--run); }
  text { font-family: Inter, "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; fill: var(--fg); }
  .h1 { font-size: 22px; font-weight: 700; }
  .sub { font-size: 13px; fill: var(--muted); }
  .h2 { font-size: 15px; font-weight: 700; }
  .h3 { font-size: 13px; font-weight: 650; }
  .t { font-size: 12px; }
  .m { font-family: ui-monospace, "SFMono-Regular", "JetBrains Mono", "DejaVu Sans Mono", Menlo, Consolas, monospace; font-size: 11px; }
  .mu { fill: var(--muted); }
  .num { font-size: 12px; font-weight: 700; fill: var(--bg); }
  .arrow { stroke: var(--arrow); stroke-width: 1.6; fill: none; }
  .head { fill: var(--arrow); }
</style>''',
 '<defs><marker id="head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="head"/></marker></defs>',
 f'<rect width="{W}" height="{H:.0f}" class="bg"/>'] + out + ['</svg>']
# written next to this script, whatever the current directory is
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "deployment.svg"), "w").write("\n".join(svg) + "\n")
# the size, then any text that didn't fit, with exit status 1 (the SVG is written anyway)
print(f"{W}x{H:.0f}")
if problems:
    print("\n".join(problems))
    sys.exit(1)
