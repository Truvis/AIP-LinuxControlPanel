#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Every Tuning setting's form, on a real kernel (a VM: a container shows its host's): for
each setting `ctrlpanel tune --json` lists with a value and choices, the form opened from
Tuning > Settings shows the value now ("now X"), offers it as a choice even where the kernel's
documentation doesn't list it (a distribution's own level), marks it in the list of what each
value means (where the panel knows them), and Enter previews setting that same value; Esc
closes it with nothing changed. Read-only: the previews are never applied.
    python3 tuning_ui.py BINARY"""
import json, os, pty, re, select, struct, subprocess, sys, time, fcntl, termios
import pyte
import ptykeys

BIN = sys.argv[1] if len(sys.argv) > 1 else "./ctrlpanel"
ROWS, COLS = 50, 170
rows = [r for r in json.loads(subprocess.run([BIN, "tune", "--json"], capture_output=True, text=True).stdout) if r["value"] is not None and r["choices"] and ":" not in r["id"]]
# ONLY=ID,ID: just those (to look at one); DUMP=1 prints each form
if os.environ.get("ONLY"):
    rows = [r for r in rows if r["id"] in os.environ["ONLY"].split(",")]
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(BIN, [BIN])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)
passed = failed = 0


def pump(t):
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                stream.feed(os.read(fd, 65536))
            except OSError:
                return


keys = ptykeys.Keys(pid, fd, pump)


def key(k, t=0.6):
    keys.send(k, t)


def text():
    return "\n".join(screen.display)


def wait_for(*words, t=20):
    end = time.time() + t
    while time.time() < end:
        pump(0.3)
        if all(w in text() for w in words):
            return True
    return False


def check(desc, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}{': ' + detail if detail else ''}")


pump(4)
key("+", 3)
# the section's name shows before its rows: wait for the table (a slow guest reads every setting first)
check("Tuning opens, its settings read", wait_for("Tuning", "Common kernel settings", " of ", t=90))
problems = []
for i, r in enumerate(rows):
    print(f"     {i + 1}/{len(rows)} {r['id']} = {r['value']}", flush=True)
    key("/", 0.4)
    # a sysctl by its key; a /sys setting by its name (the whole word in one write: only Esc
    # needs its keys apart)
    key(r["id"] if "." in r["id"] else r["name"], 0.3)
    key("\r", 1.0)
    key("\r", 1.5)                   # the form
    got = wait_for("now " + r["value"], t=10)
    if not got:
        # once more, after closing whatever opened (a filter typed before the rows were there)
        for _ in range(3):
            key("\x1b", 0.6)
        key("/", 0.4)
        key(r["id"] if "." in r["id"] else r["name"], 0.5)
        key("\r", 1.5)
        key("\r", 2)
        got = wait_for("now " + r["value"], t=15)
    t = text()
    # the value is a choice (a pill, or the drop-down's box shows it)
    offered = any(f"  {r['value']}  " in l or f" {r['value']} " in l for l in t.splitlines() if "now " not in l)
    # where the form lists what each value means (its lines between the title and Keep after
    # reboot), the value now is the one marked
    lines = t.splitlines()
    # (the form's title row: "│   ◆  NAME"; the logo in the header has a ◆ too)
    top = next((i for i, l in enumerate(lines) if re.search(r"│\s+◆  ", l)), 0)
    end = next((i for i, l in enumerate(lines) if i > top and "Keep after reboot" in l), len(lines))
    # and its columns: the sidebar's own ▸ shares the screen rows
    col = max(0, lines[top].find("◆") - 5) if top < len(lines) else 0
    form = "\n".join(l[col:] for l in lines[top:end])
    if os.environ.get("DUMP"):
        print(form)
    marked = "▸" not in form or re.search(r"▸\s+" + re.escape(r["value"]) + r"\s", form) is not None
    key("\r", 2)                     # preview
    preview = text()
    previewed = (r["id"] in preview or r["name"].split(" (")[0] in preview) and ("= " + r["value"] in preview or "nothing" in preview.lower())
    if not (got and offered and marked and previewed):
        problems.append(f"{r['id']} = {r['value']}: now shown {got}, offered {offered}, marked {marked}, previewed {previewed}")
    key("\x1b", 0.6)                 # back to the form
    key("\x1b", 0.6)                 # closed
    key("\x1b", 0.6)                 # filter cleared
check(f"every setting's form ({len(rows)}) shows its value now, offers and marks it, and previews it", not problems and (len(rows) > 10 or bool(os.environ.get("ONLY"))), "; ".join(problems[:6]))
for p in problems[6:]:
    print("        " + p)
os.kill(pid, 9)
print(f"tuning_ui: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
