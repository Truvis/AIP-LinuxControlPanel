#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Click and key test of the whole panel: every section, every tab, every toolbar button and
every key in the hint bar, by mouse and by keyboard. Each action must show a reaction (a
dialog, a status message, or any other change on screen); the ones that show nothing are
reported. Read-only: the panel runs with --dry-run, $EDITOR is a no-op, and every dialog is
answered with Esc (never y), so nothing on the machine changes.

usage: python3 tests/e2e/ui_click_test.py [BINARY [SECTIONS]]   (needs pyte: pip install pyte)
SECTIONS is the section keys to test (default all: 1234567890-=+*!); run several at once to
go faster, each in its own pseudo-terminal.
exit status: 0 when every action reacted, 1 otherwise."""
import fcntl, os, pty, select, struct, sys, termios, time, tempfile
import pyte

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/release/ctrlpanel"
SECTIONS = sys.argv[2] if len(sys.argv) > 2 else "1234567890-=+*!"
COLS, ROWS = 160, 46
# the palette's colours as pyte reports them (Night theme)
MUTED, CYAN, ACCENT, SEL = "737aa2", "7dcfff", "7aa2f7", "2e3c64"

noop = tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False)
noop.write("#!/bin/sh\nexit 0\n")
noop.close()
os.chmod(noop.name, 0o755)

pid, fd = pty.fork()
if pid == 0:
    # CTRLPANEL_STATUS_SEQ numbers the status messages, so a message set again counts as a reaction
    os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", EDITOR=noop.name, VISUAL=noop.name, CTRLPANEL_THEME="Night", CTRLPANEL_STATUS_SEQ="1")
    os.execv(BIN, [BIN, "--dry-run"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
scr = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(scr)


def pump(secs):
    end = time.time() + secs
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                data = os.read(fd, 65536)
            except OSError:
                return
            if not data:
                return
            stream.feed(data)


def key(s, wait=0.7):
    os.write(fd, s.encode())
    pump(wait)


def click(x, y, wait=0.9):
    os.write(fd, f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m".encode())
    pump(wait)


def text(y):
    return "".join(scr.buffer[y][x].data for x in range(COLS)).rstrip()


SPIN = set("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")


def snap():
    """The screen below the header, without spinners: what an action can change."""
    return ["".join(c for c in text(y) if c not in SPIN) for y in range(3, ROWS)]


def runs(y, bg):
    """(x, text) of each run of cells on row y with this background."""
    out, x = [], 0
    while x < COLS:
        if scr.buffer[y][x].bg == bg:
            s = x
            while x < COLS and scr.buffer[y][x].bg == bg:
                x += 1
            out.append((s, "".join(scr.buffer[y][i].data for i in range(s, x)).strip()))
        else:
            x += 1
    return out


def find_row(needle, right_of=0):
    """The first row with `needle` in it, from column `right_of` on."""
    for y in range(ROWS):
        if needle in text(y)[right_of:]:
            return y
    return None


def reset():
    """Close whatever opened: Esc twice (a dialog, a form, the filter)."""
    key("\x1b", 0.25)
    key("\x1b", 0.35)


results = []  # (where, control, how, reacted, what)


def reaction(before):
    after = snap()
    if after == before:
        return False, ""
    status = text(ROWS - 2).strip()
    # what changed, briefly: the status line, or the first changed row
    for a, b in zip(before, after):
        if a != b:
            return True, status or b.strip()[:70]
    return True, status


def report(r):
    results.append(r)
    where, label, how, ok, what = r
    print(f"{'ok ' if ok else 'NO '} {where:<22} {label[:38]:<38} {how:<10} {what[:60]}", flush=True)


def try_control(where, label, keyname, x, y, restore):
    """The control by click, then (when it has a key) by keyboard; restore() puts the section
    and tab back when the action moved away from them."""
    home = snap()
    click(x + max(1, len(label) // 2), y, 1.0)
    ok, what = reaction(home)
    report((where, label, "click", ok, what))
    reset()
    if snap() != home:
        restore()
    # a key the bar no longer shows (the click moved the focus, say) isn't one to press here
    if keyname and not any(label.replace("hint ", "").split("/")[0] in text(y) for y in range(ROWS - 4, ROWS)):
        keyname = ""
    if keyname:
        before = snap()
        k = {"Enter": "\r", "Esc": "\x1b", "space": " ", "Space": " ", "Tab": "\t", "Backspace": "\x7f", "F2": "\x1bOQ", "→": "\x1b[C", "←": "\x1b[D"}.get(keyname, keyname)
        key(k, 1.0)
        ok, what = reaction(before)
        report((where, label, f"key {keyname}", ok, what))
        reset()
        if snap() != home:
            restore()


SKIP_HINTS = {"q", "?", "R", "/", "↑↓", "Ctrl-U"}
pump(5)
for sec in SECTIONS:
    key(sec, 3)
    name = text(5).strip()[:20]
    # Sub-sections: the built-in sections list them in the sidebar tree (├ and └ under the
    # section); an app's section has a tab row on top.
    subs = []
    for y in range(ROWS):
        side = text(y)[:22]
        for mark in ("├ ", "└ "):
            i = side.find(mark)
            if i >= 0:
                subs.append((i + 2, y, side[i + 2 :].strip("│ ").strip()))
    tab_row = find_row("← → or click a tab")
    if subs:
        tabs = [((x, y), t) for x, y, t in subs]
    else:
        tabs = [(x, t) for x, t in runs(tab_row - 0, ACCENT) + runs(tab_row, SEL)] if tab_row is not None else [(None, "")]
        # the selected tab is filled with its section's colour: find it by its ▸ marker instead
        if tab_row is not None:
            line = "".join(scr.buffer[tab_row][i].data for i in range(COLS))
            at = line.find("▸")
            if at >= 0 and not any(t.startswith("▸") for _, t in tabs):
                name = line[at:].split("   ")[0].strip()
                tabs.append((at - 1, name))
        tabs.sort()
    for tx, tname in tabs:
        def restore(tx=tx, tab_row=tab_row):
            key(sec, 1.2)
            if isinstance(tx, tuple):
                click(tx[0] + 1, tx[1], 1.5)
            elif tx is not None:
                click(tx + 2, tab_row, 1.5)
        restore()
        where = f"{sec} {tname.strip('▸ ').strip()}" if tname else f"{sec}"
        # toolbar buttons (cyan) and toggles (accent when on, panel otherwise, marked ○/●)
        # (right of the sidebar, whose app rows carry a ○/● status mark of their own)
        bar_y = find_row("Filter ", 23) or find_row("✎", 23) or find_row("○", 23)
        controls = []
        if bar_y is not None:
            for x, t in [(x, t) for x, t in runs(bar_y, CYAN) if x >= 23]:  # right of the sidebar
                k = t[t.rfind("(") + 1 : -1] if t.endswith(")") else ""
                controls.append((t, k, x, bar_y))
            line = text(bar_y)
            for mark in ("○", "●"):
                i = line.find(mark, 23)
                while i >= 0:
                    controls.append((line[i : i + 24].split("  ")[0], "", i, bar_y))
                    i = line.find(mark, i + 1)
        # a section's pages: tabs on the "Show" row of the bar, the ones not shown on the
        # selection shade (the one shown, filled in the section's colour, is where we are)
        show_y = find_row("Show   ", 23)
        if show_y is not None:
            for x, t in runs(show_y, SEL):
                if x >= 23 and t:
                    k = t.split()[0]
                    controls.append((f"tab {t}", k if len(k) == 1 else "", x, show_y))
        # hint bar keys: the key caps of the padded key bar (accent; ? and q muted), on the row
        # that ends with "q quit"
        # (the bar's rows: below the status box, one or two of them)
        box_end = max((y for y in range(ROWS - 8, ROWS) if "╰" in text(y)), default=ROWS - 5)
        for hint_y in range(box_end + 1, ROWS):
            for x, t in sorted(runs(hint_y, ACCENT) + runs(hint_y, MUTED)):
                if t and t not in SKIP_HINTS:
                    if t.startswith("←"):
                        continue  # ← moves the focus to the sidebar: its own check below
                    controls.append((f"hint {t}", t.split("/")[0] if len(t.split("/")[0]) == 1 or t in ("Enter", "space", "Space", "F2", "Backspace", "Esc") else "", x, hint_y))
        for label, k, x, y in controls:
            try_control(where, label, k, x, y, restore)

key("q", 1)
bad = [r for r in results if not r[3]]
print(f"\n{len(results)} actions, {len(bad)} with no visible reaction")
os.unlink(noop.name)
sys.exit(1 if bad else 0)
