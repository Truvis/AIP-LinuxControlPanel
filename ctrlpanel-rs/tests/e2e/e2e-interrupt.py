#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Interruption tests: a change cut off part-way by kill -9, stopped with Ctrl-C, or still being
applied when the terminal hangs up; two changes at once; output into a pipe that closes early.
Runs as root inside a systemd test container. It only touches two throwaway units of its own
(cpslow.service, whose start and stop take seconds, and cpother.service)."""
import fcntl, glob, json, os, pty, select, signal, struct, subprocess, sys, termios, time

# pyte (and wcwidth, which it needs), copied into the work folder's pylib (see the README)
sys.path.insert(0, "/work/pylib")
import pyte

BIN = "/work/ctrlpanel"
# the two throwaway units
U, U2 = "cpslow.service", "cpother.service"
PASS = FAIL = 0


def ok(msg):
    global PASS
    PASS += 1
    print(f"  ok    {msg}", flush=True)


def bad(msg):
    global FAIL
    FAIL += 1
    print(f"  FAIL  {msg}", flush=True)


# pass if COND, else fail, adding EXTRA (what was seen) to the description
def check(desc, cond, extra=""):
    ok(desc) if cond else bad(f"{desc}  {extra}".rstrip())


def section(s):
    print(f"\n== {s}", flush=True)


# a bash command's output, stripped; its exit status is ignored
def sh(cmd):
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True).stdout.strip()


# run ctrlpanel ARGS with the output captured
def cp(*args, timeout=120):
    return subprocess.run([BIN, *args], capture_output=True, text=True, timeout=timeout)


# the slow unit's (is-enabled, is-active)
def state():
    return sh(f"systemctl is-enabled {U}"), sh(f"systemctl is-active {U}")


# poll COND every 0.2 s for up to SECS seconds; True as soon as it holds
def until(cond, secs=30.0):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.2)
    return False


# the change history, newest first
def history():
    r = cp("history", "--json")
    return json.loads(r.stdout or "[]")


# every change's manifest; a new one appears when a change starts
def manifests():
    return set(glob.glob("/var/lib/ctrlpanel/changes/*/manifest.json"))


# Before each step, ctrlpanel writes the step it is about to run into the manifest
# ("interrupted"), so a manifest that still names a step once its process is gone was cut off
# there. PROC's manifest is the newest one that wasn't there before PROC started.
def in_progress(proc, step, secs=15.0):
    """Wait until the manifest of the change `proc` makes names `step` as the one in progress."""
    end = time.time() + secs
    while time.time() < end and proc.poll() is None:
        files = manifests() - proc.before
        if files:
            try:
                rec = json.load(open(max(files, key=os.path.getmtime)))
                if rec.get("interrupted") == step:
                    return True
            except (OSError, ValueError):
                pass
        time.sleep(0.05)
    return False


# Write the two units. cpslow is a oneshot that stays active after its 2-second start
# (RemainAfterExit=yes) and takes STOP_SECS to stop: a slow step to cut into. cpother does
# nothing, quickly.
def unit(stop_secs):
    with open(f"/etc/systemd/system/{U}", "w") as f:
        f.write(f"[Unit]\nDescription=ctrlpanel interruption test\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                f"ExecStart=/bin/sleep 2\nExecStop=/bin/sleep {stop_secs}\n[Install]\nWantedBy=multi-user.target\n")
    with open(f"/etc/systemd/system/{U2}", "w") as f:
        f.write("[Unit]\nDescription=ctrlpanel second test unit\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                "ExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n")
    sh("systemctl daemon-reload")


# Start "startup disable cpslow --now --yes", whose slow step is systemctl stop. p.before holds
# the manifests from before, for in_progress().
def apply_in_background():
    # its own session, as a shell job would be: Ctrl-C goes to the whole process group
    before = manifests()
    p = subprocess.Popen([BIN, "startup", "disable", U, "--now", "--yes"], start_new_session=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    p.before = before
    return p


class Panel:
    """The full-screen panel in a pseudo-terminal, read through pyte."""

    def __init__(self, cols=150, rows=44):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ.update(TERM="xterm-256color", LANG="C.UTF-8")
            os.execv(BIN, ["ctrlpanel"])
        # the window size, set on the master: rows, columns, two pixel sizes (tty_ioctl(4))
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.screen = pyte.Screen(cols, rows)
        self.stream = pyte.ByteStream(self.screen)

    # read output for SECS seconds, feeding it to the emulated screen
    def pump(self, secs):
        end = time.time() + secs
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if r:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    return
                if not data:
                    return
                self.stream.feed(data)

    def text(self):
        return "\n".join(self.screen.display)

    # True once S appears anywhere on the screen, within SECS seconds
    def wait_for(self, s, secs=10.0):
        end = time.time() + secs
        while time.time() < end:
            self.pump(0.1)
            if s in self.text():
                return True
        return False

    # type S, then read for WAIT seconds
    def key(self, s, wait=0.4):
        os.write(self.fd, s.encode())
        self.pump(wait)

    # True if the panel exits (and is reaped) within SECS seconds
    def exited(self, secs):
        end = time.time() + secs
        while time.time() < end:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                return True
            time.sleep(0.1)
        return False


# Setup: the versions in the log, the units written, cpslow on at boot and running.
print(sh("systemctl --version | head -1"), "/", sh(f"{BIN} --version"), flush=True)
unit(4)
sh(f"systemctl reset-failed {U} >/dev/null 2>&1; systemctl enable --now {U}")
if state() != ("enabled", "active"):
    print("setup failed:", state())
    sys.exit(1)

# ------------------------------------------------------------------------------------ A
section("kill -9 part-way: history shows the change as interrupted, and it can be rolled back")
# Kill ctrlpanel alone (SIGKILL) during the stop step. The manifest still names the step; the
# history calls the change interrupted, not running (its process is gone); the panel warns about
# it at start; and rolling back undoes the steps before it and asks for that one to be checked
# by hand, which makes it exit 1.
p = apply_in_background()
check("the manifest names the step in progress before it runs", in_progress(p, f"systemctl stop {U}"))
os.kill(p.pid, signal.SIGKILL)
p.wait()
h = history()[0]
check("history: interrupted during that step, not running", h.get("interrupted") == f"systemctl stop {U}" and not h.get("running"), str(h))
check("history text says so", f"interrupted during: systemctl stop {U}" in cp("history").stdout)
panel = Panel()
check("the panel warns at start", panel.wait_for("cut off part-way", 12), panel.text()[-400:])
panel.key("q", 0.5)
check("and quits on q", panel.exited(5))
until(lambda: state()[1] == "inactive", 20)  # the orphaned stop job finishes on its own
# the disable came before the stop and was recorded: undoing it turns start at boot back on
r = cp("rollback", "latest", "--yes")
out = r.stdout + r.stderr
check("rollback: exit 1, names the cut-off step", r.returncode == 1 and f'cut off during "systemctl stop {U}"' in out, out)
check("the recorded step is undone: it starts at boot again", state()[0] == "enabled", str(state()))
check("history marks it rolled back", bool(history()[0].get("rolled_back")))

# ------------------------------------------------------------------------------------ B
section("Ctrl-C part-way: the step is stopped and everything is rolled back")
sh(f"systemctl start {U}")
n = len(history())
p = apply_in_background()
check("the stop step is running", in_progress(p, f"systemctl stop {U}"))
# Ctrl-C the way a terminal sends it, to the whole process group (ctrlpanel and the systemctl it
# runs): the step in progress is stopped, the next doesn't start, what was done is undone, and
# nothing is recorded.
os.killpg(p.pid, signal.SIGINT)
out, _ = p.communicate(timeout=90)
check("exit 1, rolled back", p.returncode == 1 and "rolled back" in out, f"rc={p.returncode} {out}")
check("starts at boot and runs again, as before", until(lambda: state() == ("enabled", "active"), 30), str(state()))
check("nothing half-done is recorded", len(history()) == n)

# ------------------------------------------------------------------------------------ C
section("The terminal hangs up while a change is applied: it finishes, then the panel exits")
n = len(history())
panel = Panel()
# Startup (4), all units (a), filter to cpslow, then D (off at boot and stop now): the preview,
# then y.
panel.wait_for("Dashboard", 12)
panel.key("4", 1.5)
panel.key("a", 2)
panel.key("/", 0.3)
for c in "cpslow":
    panel.key(c, 0.05)
panel.key("\r", 1)
check("the unit is listed", panel.wait_for("interruption test", 10))
panel.key("D", 1)
check("D previews stopping it", panel.wait_for(f"systemctl stop {U}", 8), panel.text()[-600:])
panel.key("y", 0.3)
check("applying", until(lambda: sh(f"systemctl is-active {U}") in ("deactivating", "inactive"), 10))
# Closing the master hangs up the terminal: ctrlpanel, the session leader on it, gets SIGHUP. It
# must finish the change, record it, then exit.
os.close(panel.fd)  # hang up
check("the panel exits on its own", panel.exited(30))
recs = history()
# Either outcome is whole: applied and recorded (not interrupted), or undone with nothing
# recorded.
applied = len(recs) == n + 1 and U in recs[0].get("title", "") and not recs[0].get("interrupted")
restored = len(recs) == n and until(lambda: state() == ("enabled", "active"), 20)
check("no half-done change: applied and recorded, or rolled back", applied or restored, f"{len(recs)} vs {n}: {recs[:1]} {state()}")
# put cpslow back on and running for the next test
if applied:
    check("recorded as applied, and the unit is stopped and off at boot", until(lambda: state() == ("disabled", "inactive"), 15), str(state()))
    cp("rollback", "latest", "--yes")
    until(lambda: state() == ("enabled", "active"), 20)

# ------------------------------------------------------------------------------------ D
section("Two changes at once: the second waits for the first, then refuses")
# A 20-second stop. While the first change is in it, a second change waits up to 15 s for the
# one-change-at-a-time lock, then refuses and changes nothing; once the first is done, it goes
# through.
unit(20)
sh(f"systemctl reset-failed {U} >/dev/null 2>&1; systemctl is-active --quiet {U} || systemctl start {U}")
p = apply_in_background()
check("the first change is in its slow step", in_progress(p, f"systemctl stop {U}"))
t0 = time.time()
r = cp("startup", "enable", U2, "--yes")
took = time.time() - t0
check("the second refuses: another ctrlpanel is applying", r.returncode == 1 and "another ctrlpanel" in r.stderr, r.stdout + r.stderr)
check(f"after waiting about 15 s ({took:.1f} s)", 13 < took < 19)
check("and changed nothing", sh(f"systemctl is-enabled {U2}") == "disabled")
out, _ = p.communicate(timeout=60)
check("the first one finishes", p.returncode == 0, out)
r = cp("startup", "enable", U2, "--yes")
check("once it has, the second goes through", r.returncode == 0 and sh(f"systemctl is-enabled {U2}") == "enabled", r.stdout + r.stderr)

# ------------------------------------------------------------------------------------ E
section("Output into a pipe that closes early")
# head exits after 100 bytes and ctrlpanel's next write gets SIGPIPE. Rust's runtime ignores
# SIGPIPE, which would turn that write into an error and println! into a panic; ctrlpanel puts
# the default back, so it dies quietly with 141 (128 + SIGPIPE, 13). 0 is fine too: the output
# may all have fitted in the pipe before head exited. ${PIPESTATUS[0]} is the first command's
# status (the braces are doubled in the f-string).
r = subprocess.run(["bash", "-c", f"{BIN} checks --markdown | head -c 100 >/dev/null; echo ${{PIPESTATUS[0]}}"], capture_output=True, text=True)
check("ends quietly (SIGPIPE, exit 141), no panic", r.stdout.strip() in ("141", "0") and "panicked" not in r.stderr, r.stdout + r.stderr)

# ------------------------------------------------------------------------------------ F
section("SIGTERM: the panel restores the terminal and exits")
panel = Panel()
check("the panel is up", panel.wait_for("Dashboard", 12))
raw = b""
# SIGTERM to the idle panel: before exiting it must leave the alternate screen (ESC [?1049l)
# and turn mouse reporting off (ESC [?1000l, the last of the sequences crossterm sends for it),
# or the terminal is left unusable.
os.kill(panel.pid, signal.SIGTERM)
end = time.time() + 5
while time.time() < end:
    r, _, _ = select.select([panel.fd], [], [], 0.1)
    if r:
        try:
            chunk = os.read(panel.fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        raw += chunk
check("it exits", panel.exited(5))
check("after leaving the alternate screen and turning mouse capture off", b"\x1b[?1049l" in raw and b"\x1b[?1000l" in raw, repr(raw[-200:]))
os.close(panel.fd)

# ------------------------------------------------------------------------------------ teardown
# Teardown: both units off, deleted, and forgotten by systemd.
sh(f"systemctl disable --now {U} {U2} >/dev/null 2>&1; rm -f /etc/systemd/system/{U} /etc/systemd/system/{U2}; "
   f"systemctl daemon-reload; systemctl reset-failed {U} {U2} >/dev/null 2>&1")
print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
