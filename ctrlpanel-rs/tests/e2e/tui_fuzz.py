#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Random-input test of the full-screen panel: every view gets random keys, mouse events,
broken escape sequences, invalid UTF-8, pastes and resize storms (down to 1x1), under several
TERM and LANG values. The panel must never panic, exit or spin, and must still quit on q.

Safe by construction: as root it runs with --dry-run (every change stops at the preview), and
the non-root run (--user) can't change anything. q and Ctrl-C are left out of the random
stream so a session lasts; quitting is tested at the end of each one.

  tui_fuzz.py [--sessions N] [--keys K] [--seed S] [--user nobody] [--wrap "systemd-nspawn ... --console=interactive"]

--wrap runs the panel through a command (a container without Python, from the host); the idle
CPU check is skipped there, since the process it sees is the wrapper."""
import argparse, fcntl, os, pty, pwd, random, select, shlex, signal, struct, sys, termios, time

ap = argparse.ArgumentParser()
# --sessions and --keys: how many sessions, and inputs in each. --seed makes a run repeatable.
# --user runs the panel as that user instead of root (then without --dry-run). --bin is the
# binary, --wrap a command to run it through.
ap.add_argument("--sessions", type=int, default=12)
ap.add_argument("--keys", type=int, default=600)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--user", default="")
ap.add_argument("--bin", default="/work/ctrlpanel")
ap.add_argument("--wrap", default="")
ap.add_argument("--only", type=int, default=-1, help="run just this session (to replay a failure)")
ap.add_argument("--gdb", action="store_true", help="on a failure, print every thread's stack (gdb)")
a = ap.parse_args()

# Terminal types, locales and sizes to draw under. crossterm sends the same escape sequences
# whatever TERM says (it reads no terminfo), so a TERM that changed anything would be a bug.
# C and POSIX aren't UTF-8 locales. The sizes go down to 1x1, very wide and short, narrow and
# tall.
TERMS = ["xterm-256color", "linux", "screen", "tmux-256color", "vt100", "xterm"]
LANGS = ["C.UTF-8", "C", "POSIX", "en_US.UTF-8"]
SIZES = [(80, 24), (40, 12), (20, 6), (10, 3), (1, 1), (300, 100), (132, 43), (2, 50), (200, 2)]
# Navigation keys as terminals send them: the arrows, PageUp and PageDown, Home and End in both
# CSI forms (ESC [ H, ESC [ 1~), the SS3 forms of application cursor mode (ESC O A), Tab,
# Shift+Tab, Enter, DEL (Backspace), Ctrl-H (which crossterm reads as Ctrl+H) and Space.
NAV = ["\x1b[A", "\x1b[B", "\x1b[C", "\x1b[D", "\x1b[5~", "\x1b[6~", "\x1b[H", "\x1b[F", "\x1b[1~", "\x1b[4~",
       "\x1bOA", "\x1bOB", "\x1bOH", "\x1bOF", "\t", "\x1b[Z", "\r", "\x7f", "\x08", " "]
# the section keys
VIEWS = list("1234567890-=")
LETTERS = list("abcdefghijklmnoprstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")  # no q
# / starts a filter and ? opens the help; the rest only must not upset anything
PUNCT = list("/?!@#$%^&*()_+[]{};:'\",.<>\\|`~")
# F1-F4 (SS3 P-S), F5, F6, F12, Insert, Delete, then Ctrl+Up and Shift+Down (CSI with a
# modifier parameter)
FKEYS = ["\x1bOP", "\x1bOQ", "\x1bOR", "\x1bOS", "\x1b[15~", "\x1b[17~", "\x1b[24~", "\x1b[2~", "\x1b[3~", "\x1b[1;5A", "\x1b[1;2B"]
# Control characters 1-31 (Ctrl+letter and the like) but Ctrl-C (3), CR (13) and ESC (27). The
# panel ignores Ctrl and Alt with a character, except Ctrl-U in a form.
CTRL = [chr(c) for c in range(1, 32) if c not in (3, 13, 27)]  # no Ctrl-C; Enter and Esc are elsewhere
# é, two CJK characters (two columns wide each), an emoji, a zero-width space (U+200B), a
# right-to-left override (U+202E), a byte order mark (U+FEFF), Ω, and a lone combining acute
# accent (U+0301)
UTF8 = ["é", "日本", "🙂", "​", "‮", "﻿", "Ω", "́"]
# Broken and unexpected input: a CSI cut short, one with huge parameters, a lone SS3, a cut-off
# SGR mouse report, a bracketed paste, an OSC title and a DCS string (output sequences, not
# keys), NUL, a byte that never starts UTF-8 (0xFF) and sequences cut short (0xC3, 0xE6 0x97),
# ESC ESC, a DA1 reply (what a terminal answers to "who are you?"), an X10 mouse prefix without
# its three bytes, an SGR mouse report with an empty field, a 40-digit parameter, and focus in
# and focus out.
GARBAGE = [b"\x1b[", b"\x1b[999;999;999X", b"\x1bO", b"\x1b[<", b"\x1b[200~pasted text\x1b[201~", b"\x1b]0;title\x07",
           b"\x1bP+x\x1b\\", b"\x00", b"\xff", b"\xc3", b"\xe6\x97", b"\x1b\x1b", b"\x1b[?1;2c", b"\x1b[M", b"\x1b[<0;;M",
           b"\x1b[" + b"9" * 40 + b"~", b"\x1b[I", b"\x1b[O"]


# A random mouse report. Mostly SGR (ESC [ < BUTTON;X;Y, then M for a press or m for a
# release) with buttons 0-3, motion (32, 35) and the wheel (64-67), at positions often off the
# screen; otherwise the legacy X10 form, ESC [ M and three bytes of 32 + value.
def mouse(r):
    if r.random() < 0.8:
        return f"\x1b[<{r.choice([0, 1, 2, 3, 32, 35, 64, 65, 66, 67])};{r.randint(0, 400)};{r.randint(0, 150)}{r.choice('Mm')}".encode()
    return b"\x1b[M" + bytes(r.randint(32, 255) for _ in range(3))  # legacy X10 encoding


# One random input, by weight: section keys 10%, navigation 25%, letters 25%, punctuation 6%,
# a lone Esc 6%, mouse 8%, function keys 4%, Alt+letter 3%, control characters 4%, Unicode 4%,
# garbage 5%.
def token(r):
    x = r.random()
    if x < 0.10:
        return r.choice(VIEWS).encode()
    if x < 0.35:
        return r.choice(NAV).encode()
    if x < 0.60:
        return r.choice(LETTERS).encode()
    if x < 0.66:
        return r.choice(PUNCT).encode()
    if x < 0.72:
        return b"\x1b"  # a lone Esc (followed by a pause)
    if x < 0.80:
        return mouse(r)
    if x < 0.84:
        return r.choice(FKEYS).encode()
    if x < 0.87:
        return ("\x1b" + r.choice(LETTERS)).encode()  # Alt+key
    if x < 0.91:
        return r.choice(CTRL).encode()
    if x < 0.95:
        return r.choice(UTF8).encode()
    return r.choice(GARBAGE)


# CPU time the process has used, user plus system, in clock ticks: fields 14 and 15 of
# /proc/PID/stat (proc(5)), which count all its threads. The fields are split after the last
# ")", as the command name in parentheses can hold spaces and ")". 0 if the process is gone.
def ticks(pid):
    try:
        f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        return int(f[11]) + int(f[12])
    except (OSError, IndexError, ValueError):
        return 0


# One session: start the panel with a random TERM, LANG and size, send a.keys random inputs,
# then check that it still runs, sits idle and quits. True if it passed.
def session(n):
    # a generator per session, so --only N replays session N's inputs
    r = random.Random(a.seed * 1000 + n)
    term, lang, (cols, rows) = r.choice(TERMS), r.choice(LANGS), r.choice(SIZES)
    pid, fd = pty.fork()
    if pid == 0:
        # a clean environment: nothing of the caller's (EDITOR, SUDO_USER, ...) reaches the panel
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM": term, "LANG": lang, "HOME": "/root"}
        # The editor the panel opens on e (or j, s, a, r, F2...) is `true`: the edit path runs and
        # returns at once with the file unchanged. Without it the panel falls back to nano or vi
        # where installed, which random keys and Esc Esc Esc q don't close.
        env["SUDO_EDITOR"] = "true"
        if a.user:
            pw = pwd.getpwnam(a.user)
            # Become the user: supplementary groups and the group first, as once the uid has changed there
            # is no permission left to change them. As a user the panel gets no --dry-run (it can't change
            # anything), and --wrap doesn't apply.
            os.setgroups([])
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
            env["HOME"] = pw.pw_dir
            os.execve(a.bin, ["ctrlpanel"], env)
        # execve doesn't search the PATH: a bare program name is taken to be in /usr/bin
        if a.wrap:
            argv = shlex.split(a.wrap) + [a.bin, "--dry-run"]
            os.execve(argv[0] if "/" in argv[0] else f"/usr/bin/{argv[0]}", argv, env)
        os.execve(a.bin, ["ctrlpanel", "--dry-run"], env)
    # the panel's output, the last 200,000 bytes of it (pump trims it)
    raw = bytearray()

    # Resize. TIOCSWINSZ on the master signals the panel only when the size really changes (the
    # kernel compares), so SIGWINCH is also sent by hand: every resize in a storm counts. With
    # --wrap, pid is the wrapper.
    def setsize(c, rw):
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rw, c, 0, 0))
        try:
            os.kill(pid, signal.SIGWINCH)
        except ProcessLookupError:
            pass

    # Read output into raw for SECS seconds, keeping only the last 200,000 bytes so a long session's
    # memory stays bounded.
    def pump(secs):
        end = time.time() + secs
        while time.time() < end:
            rd, _, _ = select.select([fd], [], [], 0.02)
            if rd:
                try:
                    d = os.read(fd, 65536)
                except OSError:
                    return
                if not d:
                    return
                raw.extend(d)
                del raw[:-200000]

    # The exit status once the panel has been reaped: a second waitpid would fail (ECHILD), so
    # alive() remembers it.
    gone = []

    def alive():
        if gone:
            return False, gone[0]
        p, status = os.waitpid(pid, os.WNOHANG)
        if p:
            gone.append(status)
            return False, status
        return True, None

    # Start at the session's size and give it 1.5 s to draw. Its first 4 KB must hold the switch to
    # the alternate screen (checked at the end).
    setsize(cols, rows)
    pump(1.5)
    raw_start = bytes(raw[:4096])
    sent = []
    problem = None
    for i in range(a.keys):
        # 3% of the time, a storm of 1-8 resizes 10 ms apart, to a listed size or anything up to
        # 320x110
        if r.random() < 0.03:  # resize storm
            for _ in range(r.randint(1, 8)):
                setsize(*r.choice(SIZES + [(r.randint(1, 320), r.randint(1, 110))]))
                pump(0.01)
        t = token(r)
        sent.append(t)
        # a write fails once the panel is gone; alive() notices
        try:
            os.write(fd, t)
        except OSError:
            pass
        # After a lone Esc, a pause long enough for crossterm to take it as the Esc key rather than the
        # start of a sequence; otherwise 0-30 ms, so inputs often arrive together.
        pump(0.12 if t == b"\x1b" else r.choice([0.0, 0.01, 0.03]))
        # every 25 inputs, check the panel still runs
        if i % 25 == 0:
            ok, status = alive()
            if not ok:
                problem = f"exited during input (status {status})"
                break
    # where the output stood before the last resize, for the screen in a failure report
    final_at = len(raw)
    if problem is None:
        # back to a normal size: the panel must still be running a second later
        setsize(100, 30)
        pump(1.0)
        ok, status = alive()
        if not ok:
            problem = f"exited during input (status {status})"
    # Idle: over 2 s with no input it must use under half a CPU. Not with --wrap, whose pid is the
    # wrapper's.
    if problem is None and not a.wrap:
        t0 = ticks(pid)
        pump(2.0)
        busy = (ticks(pid) - t0) / os.sysconf("SC_CLK_TCK") / 2.0
        if busy > 0.5:
            problem = f"spins while idle ({busy:.0%} of a CPU)"
    # --gdb: on a failure, every thread's stack (25 frames each), only the thread and frame lines
    if problem and a.gdb and alive()[0]:
        import subprocess
        bt = subprocess.run(["gdb", "-p", str(pid), "-batch", "-ex", "thread apply all bt 25"], capture_output=True, text=True, timeout=120).stdout
        print("\n".join(l for l in bt.splitlines() if l.startswith(("Thread", "#"))), flush=True)
    # Quitting: up to three rounds of Esc Esc Esc q (the Escs close any dialog and clear a filter),
    # each with 5 s to exit, and only exit status 0 counts. The while's else runs when the 5 s ran
    # out, and goes on to the next round.
    # Ctrl-] first: a random F12 opened the terminal panel (without --dry-run), whose shell gets every
    # other key.
    quit_ok = False
    if alive()[0]:
        for _ in range(3):
            for k in (b"\x1d", b"\x1b", b"\x1b", b"\x1b", b"q"):
                try:
                    os.write(fd, k)
                except OSError:
                    break
                pump(0.3)
            end = time.time() + 5
            while time.time() < end:
                ok, status = alive()
                if not ok:
                    quit_ok = os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
                    break
                pump(0.1)
            else:
                continue
            break
        if not quit_ok and problem is None:
            problem = "doesn't quit on Ctrl-] Esc Esc Esc q"
            if alive()[0]:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
    if problem and problem.startswith("exited"):
        # what the panel printed as it left (after the alternate screen was closed)
        # ESC [?1049l (8 bytes) leaves the alternate screen. The conditional takes in the whole
        # ": " + ..., so nothing is added when the sequence isn't there.
        i = raw.rfind(b"\x1b[?1049l")
        problem += ": " + raw[i + 8:i + 400].decode(errors="replace").strip() if i >= 0 else ""
    # ESC [?1049h switches to the alternate screen: without it in the first 4 KB, the panel never
    # started (it refused, or failed early).
    if problem is None and b"\x1b[?1049h" not in raw_start:
        problem = "the panel never started (no alternate screen): " + bytes(raw_start[:300]).decode(errors="replace")
    # Rust's panic message wins over any other finding. raw holds only the last 200,000 bytes, so an
    # early panic's message may be gone.
    if b"panicked at" in raw:
        i = raw.find(b"panicked at")
        problem = "panic: " + raw[i:i + 300].decode(errors="replace")
    try:
        os.close(fd)
    except OSError:
        pass
    label = f"session {n:2} {term:15} {lang:12} {cols}x{rows}"
    if problem:
        # the last 40 inputs, to show what led up to it (--seed and --only replay the whole session)
        tail = b"".join(sent[-40:])
        print(f"  FAIL  {label}: {problem}\n        last keys: {tail!r}", flush=True)
        try:  # the screen after the last resize, if pyte is around
            # pyte from /work/pylib (inside a container) or work/pylib in the source tree
            sys.path.insert(0, "/work/pylib")
            sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../work/pylib"))
            import pyte
            scr = pyte.Screen(100, 30)
            # Only the output from final_at on: the redraw after the resize to 100x30. Caveat: if raw was
            # already full (200,000 bytes) when final_at was taken, the later output has shifted down and
            # this slice is empty; the first branch never applies, as len(raw) can't fall below final_at.
            pyte.ByteStream(scr).feed(bytes(raw[max(0, final_at - len(raw)) if final_at > len(raw) else final_at:]))
            print("        screen at the end:\n" + "\n".join("        | " + l.rstrip() for l in scr.display if l.strip()), flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"        (no screen: {e})")
        return False
    print(f"  ok    {label}: {len(sent)} inputs, quit cleanly", flush=True)
    return True


who = a.user or "root (--dry-run)"
print(f"tui fuzz as {who}: {a.sessions} sessions x {a.keys} inputs, seed {a.seed}", flush=True)
# every session, or only --only N
results = [session(n) for n in range(a.sessions) if a.only < 0 or n == a.only]
print(f"\n{sum(results)} passed, {len(results) - sum(results)} failed")
sys.exit(0 if all(results) else 1)
