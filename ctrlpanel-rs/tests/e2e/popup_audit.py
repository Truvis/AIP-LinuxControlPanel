#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""What every screen and popup says, read and checked, as root with pyte in --dry-run.

Each section and each of its sub-tabs; on each, the Enter and i popups of the first rows, of a
row a page down and of the last row, each row read once (a form or a plan is closed with Esc,
never confirmed; Settings' rows are left alone, Enter there saves a preference at once); then the
view's own keys on its first row and on its last. Every screen is checked for text no one should see: Rust debug output
(Some(, Ok(, Err(), a panic, a raw I/O error "(os error N)", an escape or replacement character,
NaN. The lines that name another package family's tools and not this one's (apt on Fedora, dnf
on Debian) are listed for review, not failed: generic advice names both, and a file shown may be
anything.

  python3 popup_audit.py [path to ctrlpanel] [rows per table, default 2] [report.json]
"""
import fcntl, json, os, pty, re, select, struct, sys, termios, time
import pyte

# each line as it comes: a suite runner that stops this at its time limit keeps what was printed
sys.stdout.reconfigure(line_buffering=True)
# --as-nobody: the panel runs as uid 65534 (read-only, as a person without sudo uses it); the
# walker stays root, and never accepts the offer to restart as root
AS_NOBODY = "--as-nobody" in sys.argv
ARGS = [a for a in sys.argv[1:] if a != "--as-nobody"]
CP = ARGS[0] if len(ARGS) > 0 and ARGS[0] else "/work/ctrlpanel"
NROWS = int(ARGS[1]) if len(ARGS) > 1 and ARGS[1] else 2
REPORT = ARGS[2] if len(ARGS) > 2 and ARGS[2] else os.path.join(os.path.dirname(os.path.abspath(CP)), "popup_audit_user.json" if AS_NOBODY else "popup_audit.json")
ROWS, COLS = 46, 180
# AUDIT_SECTIONS="24" walks only those sections (a quick look at one part)
SECTIONS = os.environ.get("AUDIT_SECTIONS") or "1234567890-=+*!@,"
# Enter on these sub-tabs acts at once (a preference flipped and saved): only i is pressed there
NO_ENTER = {"Settings › Settings"}

HARD = [
    (re.compile(r"\b(Some|Ok|Err)\("), "Rust debug text"),
    (re.compile(r"\{:\??\}"), "an unfilled format placeholder"),
    (re.compile(r"panicked at"), "a panic"),
    (re.compile(r"\(os error \d+\)"), "a raw I/O error"),
    (re.compile("[\x1b�]"), "an escape or replacement character"),
    (re.compile(r"\bNaN\b"), "NaN"),
]


def family():
    osr = {}
    try:
        for l in open("/etc/os-release"):
            if "=" in l:
                k, v = l.rstrip("\n").split("=", 1)
                osr[k] = v.strip('"')
    except OSError:
        pass
    ids = (osr.get("ID", "") + " " + osr.get("ID_LIKE", "")).split()
    if "arch" in ids:
        return "arch"
    if {"debian", "ubuntu"} & set(ids):
        return "deb"
    return "rpm"


FAM = family()
# another family's tools, and this family's (a line naming both is generic advice)
OTHER = {
    "deb": re.compile(r"\b(dnf|yum|rpm|zypper|pacman)\b|/etc/yum\.repos\.d|/etc/sysconfig/"),
    "rpm": re.compile(r"\b(apt-get|apt|dpkg|pacman)\b|/etc/apt/"),
    "arch": re.compile(r"\b(apt-get|apt|dpkg|dnf|yum|rpm)\b|/etc/apt/|/etc/yum\.repos\.d"),
}[FAM]
OWN = {"deb": re.compile(r"\b(apt|apt-get|dpkg)\b"), "rpm": re.compile(r"\b(dnf|yum|rpm)\b"),
       "arch": re.compile(r"\bpacman\b")}[FAM]

os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
HOME = "/tmp/popup-audit-home"
if AS_NOBODY:
    os.makedirs(HOME, exist_ok=True)
    os.chmod(HOME, 0o1777)
pid, fd = pty.fork()
if pid == 0:
    if AS_NOBODY:
        os.environ["HOME"] = HOME
        os.execvp("setpriv", ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", CP, "--dry-run"])
    os.execv(CP, [CP, "--dry-run"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)


def pump(t):
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try:
                stream.feed(os.read(fd, 65536))
            except OSError:
                return


def key(k, t=1.0):
    os.write(fd, k.encode())
    pump(t)


def until(cond, t):
    """Pump until cond() holds, at most t seconds: whether it held."""
    end = time.time() + t
    while time.time() < end:
        pump(0.1)
        if cond():
            return True
    return cond()


def lines():
    return [l.rstrip() for l in screen.display]


def keybar():
    """The Keys box at the bottom: it changes when a popup or a form takes the keys. The selected
    row's name (▸ name, at its right) is left out: it changes as the row does, and a move to
    another row would read as a popup."""
    return "\n".join(re.sub(r"\s+│$", " │", re.sub(r"▸[^│]*", "", l)) for l in lines()[-5:])


def sidebar():
    """The sidebar's rows: (row, text, selected) for the sections and their sub-tabs."""
    out = []
    for y in range(4, ROWS - 8):
        t = screen.display[y][:25]
        if not t.startswith("│") or not t.strip("│ "):
            continue
        sel = screen.buffer[y][3].bg not in ("default", "1a1b26")
        out.append((y, t.strip("│ ").rstrip(), sel))
    return out


def where():
    """The selected section's name and its sub-tabs (the current one first marked by ▸)."""
    side = sidebar()
    sec, tabs, cur = "", [], ""
    for i, (y, t, sel) in enumerate(side):
        if sel and not t.startswith(("├", "└")):
            sec = t[2:].strip() if len(t) > 2 and t[1] == " " else t
            # a badge after the name (Security's score, Packages' count): two spaces or more
            sec = re.split(r"\s{2,}", sec)[0]
            for _, s, _ in side[i + 1:]:
                if not s.startswith(("├", "└")):
                    break
                name = s[1:].strip()
                if name.startswith("▸"):
                    name = name[1:].strip()
                    cur = name
                tabs.append(name)
            break
    return sec, tabs, cur


def settle(t=20):
    """Until nothing on the screen changes for a second (a loading view filled), at most t."""
    end, last = time.time() + t, None
    while time.time() < end:
        pump(0.5)
        now = [l for l in lines()[3:-8]]
        if now == last:
            return
        last = now


findings, review, screens = [], {}, []


def check(place):
    text = lines()
    screens.append({"where": place, "text": text})
    bad = []
    for l in text:
        for rx, what in HARD:
            if rx.search(l):
                bad.append(f"{what}: {l.strip()[:200]}")
        if OTHER.search(l) and not OWN.search(l):
            review.setdefault(l.strip()[:200], place)
    return bad + standard(text)


# titles that say a state, a kind or nothing, in place of what the box is about (docs/UI-STANDARD.md)
NO_TITLES = {"", "on", "off", "yes", "no", "tcp", "udp", "tcp6", "udp6", "active", "inactive", "running", "installed", "missing",
             "enabled", "disabled", "input", "details", "ok", "file", "disk", "part", "deb", "-", "·", "●", "○", "ssh", "ipv4", "ipv6"}
KEYCAP = r"(?:Enter|Esc|Space|Tab|Backspace|F\d+|Ctrl-\S+(?: / F\d+)?|\S)"


def standard(text):
    """What the box on top (the last title band on the screen) has against the standard: its title, and its
    buttons, which read "key  What it does"."""
    bands = [i for i, l in enumerate(text) if "▄" * 12 in l and i + 2 < len(text) and "▀" * 12 in text[i + 2]]
    if not bands:
        return []
    i = max(bands, key=lambda i: text[i].index("▄" * 12))
    x = text[i].index("▄" * 12)
    title = re.split(r"\s{3,}|\s+‹", text[i + 1][x:].strip("│ ").lstrip("◆").strip())[0].strip()
    bad = []
    if title.lower() in NO_TITLES or re.fullmatch(r"[\d.,\s%:-]*", title):
        bad.append(f"a box titled {title!r}: the title says what it is about")
    # the box's bottom edge, and the buttons in the rows above it
    end = next((j for j in range(i + 3, len(text)) if text[j][x - 1:x] == "╰"), None)
    if end is None:
        return bad
    right = text[end].find("╯", x)
    rows = [text[j][x:right if right > 0 else None].strip() for j in range(i + 3, end)]
    while rows and not rows[-1]:
        rows.pop()
    for t in re.split(r"\s{5,}", rows[-1]) if rows else []:
        t = t.strip()
        if re.fullmatch(r"\S.*  \S", t) and not re.match(KEYCAP + "  ", t) or re.match(KEYCAP + r"  [a-z]", t):
            bad.append(f"a button reads {t!r}: the standard is \"key  What it does\"")
    return bad


passed = failed = 0


def save():
    with open(REPORT, "w") as f:
        json.dump({"family": FAM, "findings": findings, "review": review, "refused": refused, "screens": screens}, f)


def judge(place):
    global passed, failed
    bad = check(place)
    # every screen's text is kept: written now and then, so a run stopped at its time limit
    # still leaves most of it
    if len(screens) % 60 == 0:
        save()
    if bad:
        failed += 1
        print(f"  FAIL  {place}")
        for b in sorted(set(bad)):
            print(f"          {b}")
        findings.append({"where": place, "found": sorted(set(bad))})
    else:
        passed += 1
        print(f"  ok    {place}")


def close(base):
    """Esc until the key bar is the view's own again (a popup, a form, a nested one)."""
    for _ in range(4):
        if keybar() == base:
            return
        os.write(fd, b"\x1b")
        until(lambda: keybar() == base, 1.0)


def visit(k, tab=None):
    """Section k, and its sub-tab named tab: the section keeps the sub-tab it was left on, so v
    steps until the name comes round."""
    key(k, 0.8)
    if tab is None:
        return
    for _ in range(12):
        if where()[2] == tab:
            return
        os.write(fd, b"v")
        until(lambda: where()[2] == tab, 1.0)
    if where()[2] != tab and os.environ.get("AUDIT_DEBUG"):
        print(f"  (couldn't reach {tab!r}; on {where()!r})\n" + "\n".join(lines()), flush=True)


def marked():
    """The table's highlighted row (▌ just inside its border; the top bar's meters draw ▌ too)."""
    return "\n".join(l[25:] for l in lines()[4:-6] if "│▌" in l)


def steady(t=1.5):
    """Pump until the highlight stops moving (two reads 0.15 s apart agree): a Home then a
    Page Down passes through the first row on its way."""
    last, end = None, time.time() + t
    while time.time() < end:
        pump(0.15)
        cur = marked()
        if cur == last:
            return
        last = cur


def selected():
    """Which row a key acts on: the highlighted row, or where there is no table (the Dashboard's
    tiles, a page of text), all the view shows."""
    return marked() or "\n".join(l[25:] for l in lines()[4:-6])


# where the popups are read: the first NROWS rows, a row a page down, the last row, then one
# row of each kind (row_kinds)
HOME, END, DOWN = "\x1b[H", "\x1b[F", "\x1b[B"
ROW_MOVES = [([HOME] + [DOWN] * r, f"row {r + 1}") for r in range(NROWS)] + \
    [([HOME, "\x1b[6~"], "a page down"), ([END], "last row")]
# AUDIT_KINDS=0 reads only those; the rows stepped through to find the kinds, at most
KINDS = int(os.environ.get("AUDIT_KINDS", "12"))
SCAN = int(os.environ.get("AUDIT_SCAN", "400"))
SPREAD = 8


def table_box():
    """The highlighted table's box: (title line, header line, x of its left border), or None."""
    ls = lines()
    for y, l in enumerate(ls):
        x = l.find("│▌")
        if x < 0 or y < 4:
            continue
        for up in range(y - 1, 0, -1):
            c = ls[up][x:x + 1]
            if c == "╭":
                return ls[up], ls[up + 1] if up + 1 < y else "", x
            if c != "│":
                return None
    return None


def row_count():
    """The highlighted table's row count, from its title ("Services · 212", "· 3 of 212" while
    filtered, the column range " · 2-6/8 ▸" after it): None where there is none."""
    box = table_box()
    m = box and re.search(r"· (\d+)(?: of \d+)?(?=\s*(?:·|─|$))", box[0])
    return int(m.group(1)) if m else None


def row_cells():
    """The highlighted row's first four columns, cut where the header's columns start (an empty
    cell stays empty instead of shifting the rest)."""
    box = table_box()
    row = next((l for l in lines()[4:-6] if "│▌" in l), "")
    if not box or not row:
        return ()
    # after the border and the marker column, as the row's cells are
    head, x = box[1][box[2] + 2:], box[2]
    starts = [m.start() for m in re.finditer(r"(?:(?<=\s\s)|^)\S", head)][:5] or [0]
    body = row[x + 2:]
    edges = starts + [len(body)] if len(starts) < 5 else starts
    return tuple(body[a:b].strip() for a, b in zip(edges, edges[1:]))[:4]


def row_kinds():
    """Rows to read beyond ROW_MOVES: the first row of each value of the table's state-like
    column (the one of its first four with the fewest values, two at least: enabled or masked,
    a source on or off, a package installed or not open other popups and forms than the rows
    above them), at most KINDS; where no column has so few, SPREAD rows spread through the
    table. Found by stepping down from the first row, at most SCAN rows."""
    n = row_count()
    if not n or n <= NROWS or KINDS <= 0:
        return []
    key(HOME, 0.1)
    steady()
    rows = []
    for i in range(min(n, SCAN)):
        if i:
            prev = marked()
            os.write(fd, DOWN.encode())
            until(lambda: marked() != prev, 0.3)
        rows.append(row_cells())
    best = None
    for c in range(4):
        vals = [r[c] if c < len(r) else "" for r in rows]
        k = len(set(vals))
        if 2 <= k <= KINDS and (best is None or k < best[0]):
            best = (k, c, vals)
    if best:
        first = {}
        for i, v in enumerate(best[2]):
            first.setdefault(v, i)
        picks = sorted(first.values())
        label = lambda i: f"row {i + 1} ({best[2][i][:24] or 'empty'!r})"
    else:
        picks = sorted({round(j * (len(rows) - 1) / (SPREAD - 1)) for j in range(SPREAD)})
        label = lambda i: f"row {i + 1} of {n}"
    return [([HOME, DOWN * i], label(i)) for i in picks if i >= NROWS]


def status():
    """The status line's text."""
    ls = lines()
    for i, l in enumerate(ls):
        if l.startswith("╭ status"):
            return ls[i + 1].strip("│ ") if i + 1 < len(ls) else ""
    return ""


# keys the shell owns (sections, sub-tabs, copy, theme, quit...) and keys that change the
# panel's own settings or move the table: the action phase leaves them alone
SHELL_KEYS = set("qyWTAv<>/?,0123456789-=+*!@")
SKIP_LABELS = ("sidebar", "quit", "help", "copy", "terminal", "filter", "sort", "column", "wide", "theme", "only", "scroll")
# sections whose keys act at once on the panel's own preferences
NO_ACTIONS = {"Settings"}


def view_keys(bar):
    """The single-key actions the key bar offers: (key, what it does)."""
    out = []
    for line in bar.splitlines():
        body = line.strip().strip("│").strip()
        if not body or body.startswith("╭") or body.startswith("╰"):
            continue
        for part in re.split(r"\s{4,}", body):
            k, _, label = part.partition("  ")
            k, label = k.strip(), label.strip()
            if len(k) == 1 and k not in SHELL_KEYS and label and not any(w in label.lower() for w in SKIP_LABELS):
                out.append((k, label))
    return out


def alive():
    try:
        return os.waitpid(pid, os.WNOHANG) == (0, 0)
    except ChildProcessError:
        return False


refused = {}


def form_reason():
    """The reason a form gives for refusing what it was sent: its lines just above its buttons."""
    ls = lines()
    for y, l in enumerate(ls):
        i = l.find("Enter  Preview")
        if i < 0:
            continue
        left, right = l.rfind("│", 0, i), l.find("│", i)
        if left < 0 or right < 0:
            return ""
        out = []
        for up in range(y - 1, 0, -1):
            t = ls[up][left + 1:right].strip()
            if not t:
                if out:
                    break
                continue
            out.insert(0, t)
        return " ".join(out)
    return ""


def preparing():
    """A plan being worked out in the background: Esc cancels, nothing else is offered."""
    b = keybar()
    return "Esc  cancel" in b and not any(w in b for w in ("Tab ↑↓", "y  apply", "Enter"))


def actions(k, tab, name, sec, base, move=HOME):
    """Each of the view's own keys on the row move goes to (the first, or the last): what it
    opens, and a form sent as it starts (its preview, or why it is refused). A preview is
    closed, never applied."""
    for kc, label in view_keys(base):
        key(move, 0.2)
        st = status()
        os.write(fd, kc.encode())
        opened = until(lambda: keybar() != base or status() != st, 1.0)
        if not alive():
            return f"the panel exited after {kc} ({label}) on {name}"
        if opened:
            settle(2)
            place = f"{name}, {kc} ({label})"
            judge(place)
            if "Tab ↑↓" in keybar() and "preview" in keybar():
                st = status()
                os.write(fd, b"\r")
                # the form closes for a preview (prepared in the background first, at most a
                # minute) or stays with a reason on the status line
                until(lambda: "Tab ↑↓" not in keybar() or status() != st, 3)
                until(lambda: not preparing(), 60)
                settle(2)
                if not alive():
                    return f"the panel exited after sending {kc} ({label})'s form on {name}"
                judge(place + ", sent as it starts")
                if "Tab ↑↓" in keybar():
                    why = form_reason() or status()
                    # a box drawn in the "reason": the form opened another dialog over itself
                    refused[place] = "(led to another dialog)" if any(c in why for c in "╭╰▄▀") else why
            close(base)
        if where()[0] != sec or (tab and where()[2] != tab):
            visit(k, tab)
    return None


pump(10)
for k in SECTIONS:
    visit(k)
    sec, tabs, _ = where()
    if not sec:
        continue
    for tab in tabs or [None]:
        visit(k, tab)
        settle(4)
        sec, _, cur = where()
        # a sub-tab v can't reach (the panel refusing it) hides every tab after it: walking
        # the one it stays on instead would read it again under its own name and pass
        if tab and cur != tab:
            failed += 1
            print(f"  FAIL  {sec} › {tab}\n          not reached with v: still on {cur!r} ({status()[:160]})", flush=True)
            findings.append({"where": f"{sec} › {tab}", "found": [f"not reached with v: still on {cur!r}"]})
            continue
        name = f"{sec} › {cur}" if cur else sec
        judge(name)
        base = keybar()
        seen = set()
        for moves, row in ROW_MOVES + row_kinds():
            for m in moves:
                key(m, 0.05)
            steady()
            here = selected()
            # a row already read (a short table: a page down and the last are rows before)
            if here in seen:
                continue
            seen.add(here)
            for kk, label in (("\r", "Enter"), ("i", "i")):
                if kk == "\r" and name in NO_ENTER:
                    continue
                # back on the row where a popup closed left the view elsewhere
                if selected() != here:
                    for m in moves:
                        key(m, 0.05)
                    steady()
                os.write(fd, kk.encode())
                if until(lambda: keybar() != base, 0.8):
                    settle(3)
                    judge(f"{name}, {row}, {label}")
                    close(base)
                # a popup that went to another section, or to another sub-tab: back here
                if where()[0] != sec or (tab and where()[2] != tab):
                    visit(k, tab)
        if sec not in NO_ACTIONS:
            key(HOME, 0.2)
            first = marked()
            died = actions(k, tab, name, sec, base)
            key(END, 0.2)
            # the last row's own keys too, where a table has another row there (a stopped
            # service, a disabled source, a package not installed: forms start from the row)
            if not died and first and marked() != first:
                died = actions(k, tab, name + ", last row", sec, base, END)
            if died:
                failed += 1
                print(f"  FAIL  {died}")
                findings.append({"where": name, "found": [died]})
                break
    else:
        continue
    break

os.write(fd, b"q")
pump(1)
try:
    os.kill(pid, 15)
except OSError:
    pass
save()
if review:
    print(f"\nanother family's tools named ({FAM} here), for review:")
    for l, place in sorted(review.items(), key=lambda x: x[1]):
        print(f"  {place}: {l}")
if refused:
    print("\nforms refused as they start (a required field, or a reason worth reading), for review:")
    for place, why in refused.items():
        print(f"  {place}: {why}")
print(f"\npopup_audit{' as nobody' if AS_NOBODY else ''}: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
