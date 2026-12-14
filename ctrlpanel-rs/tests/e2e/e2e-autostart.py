#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Opening the panel on SSH logins, over real SSH: a bash, a zsh and a fish user log in with a
terminal and get the panel; quitting it leaves their shell working. `ssh host command`, `ssh -t
host command` and sftp are left alone. A user the list doesn't name doesn't get it, a group
member does, a person's own opt-out works, `off` takes every hook away (Debian's zprofile back as
it was), and a rollback undoes `on`.

Run as root in a booted test container or VM with the OpenSSH server running, ctrlpanel at
/usr/local/bin/ctrlpanel, and zsh and fish installed where the distribution has them:
  python3 e2e-autostart.py"""
import fcntl, os, pty, re, select, shutil, struct, subprocess, sys, termios, time

passed = failed = 0
USERS = {"as_bash": "/bin/bash", "as_zsh": shutil.which("zsh"), "as_fish": shutil.which("fish"), "as_other": "/bin/bash"}
KEY = "/root/.ssh/as_test"
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]


def ok(desc, cond, extra=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}{(': ' + extra[-600:]) if extra else ''}")


def sh(*argv, **kw):
    # stdout and stderr as pipes, not capture_output and text: the RHEL 8 family has Python 3.6
    return subprocess.run(list(argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, **kw)


def cp(*args):
    return sh("/usr/local/bin/ctrlpanel", *args)


def login(user, then=None, wait=12, rows=44, cols=150):
    """ssh -tt USER@127.0.0.1 in a pseudo-terminal; returns (saw the panel, what the shell printed
    after it). With the panel up, q quits it; then an echo proves the shell is there."""
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm-256color"
        # a real client's window: ssh sends this size to the server's terminal
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        os.execvp("ssh", SSH + ["-tt", f"{user}@127.0.0.1"])
    out = bytearray()

    def pump(t):
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    d = os.read(fd, 65536)
                except OSError:
                    return
                if not d:
                    return
                out.extend(d)
                # answer the device-attributes query as a terminal would: fish 4 asks it (with
                # others) at startup and waits for the reply before its first prompt
                if b"\x1b[0c" in d or b"\x1b[c" in d:
                    os.write(fd, b"\x1b[?62;22c")

    # the panel's sidebar title, drawn on its first frame
    end = time.time() + wait
    while time.time() < end and b"Sections" not in out:
        pump(0.3)
    panel = b"Sections" in out
    if panel:
        # q quits at once; the shell prompt follows
        os.write(fd, b"q")
        pump(3)
    mark = len(out)
    os.write(fd, b"echo AFTER-$((40+2))\r" if "fish" not in (USERS.get(user) or "") else b"echo AFTER-(math 40+2)\r")
    pump(4)
    if then:
        os.write(fd, then.encode())
        pump(2)
    os.write(fd, b"exit\r")
    pump(2)
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass
    os.waitpid(pid, 0)
    return panel, out[mark:].decode("utf-8", "replace")


def tty_run(argv, t=10):
    """Run ARGV with a terminal (as `ssh -t` wants one) and return what it printed."""
    pid, fd = pty.fork()
    if pid == 0:
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 44, 150, 0, 0))
        os.execvp(argv[0], argv)
    out = bytearray()
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                d = os.read(fd, 65536)
            except OSError:
                break
            if not d:
                break
            out.extend(d)
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass
    os.waitpid(pid, 0)
    return out.decode("utf-8", "replace")


# ---------------------------------------------------------------- accounts and keys
if not os.path.exists(KEY):
    os.makedirs("/root/.ssh", exist_ok=True)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", KEY)
pub = open(KEY + ".pub").read()
sh("groupadd", "-f", "as_grp")
for u, shell in USERS.items():
    if not shell:
        continue
    if sh("id", u).returncode != 0:
        sh("useradd", "-m", "-s", shell, u)
    sh("usermod", "-s", shell, u)
    home = f"/home/{u}"
    os.makedirs(f"{home}/.ssh", exist_ok=True)
    open(f"{home}/.ssh/authorized_keys", "w").write(pub)
    sh("chown", "-R", f"{u}:{u}", f"{home}/.ssh")
    os.chmod(f"{home}/.ssh", 0o700)
    os.chmod(f"{home}/.ssh/authorized_keys", 0o600)
    # fish asks about nothing on a first login; zsh's new-user wizard would, so it gets a .zshrc
    if u == "as_zsh":
        open(f"{home}/.zshrc", "a").close()
        sh("chown", f"{u}:{u}", f"{home}/.zshrc")
    try:
        os.remove(f"{home}/.config/ctrlpanel/no-autostart")
    except FileNotFoundError:
        pass
zprofile_before = open("/etc/zsh/zprofile").read() if os.path.exists("/etc/zsh/zprofile") else None

# ---------------------------------------------------------------- off: nothing happens
cp("autostart", "off", "--yes")
p, after = login("as_bash")
ok("off: no panel at login", not p)
ok("  and the shell works", "AFTER-42" in after, after)

# ---------------------------------------------------------------- on for everyone
r = cp("autostart", "on", "all", "--yes")
ok("on all applied", r.returncode == 0, r.stdout + r.stderr)
cid = (re.search(r"ctrlpanel rollback (\S+?)`", r.stdout) or re.search(r"rollback (\S+)\)", r.stdout))
st = cp("autostart").stdout
ok("status says on for everyone", "everyone" in st, st)
for u, shell in USERS.items():
    if not shell or u == "as_other":
        continue
    p, after = login(u)
    ok(f"{u} ({os.path.basename(shell)}) gets the panel at login", p, after)
    ok(f"  quitting it leaves {os.path.basename(shell)} working", "AFTER-42" in after, after)

# a terminal too small for the panel, or with no size at all: the plain shell
p, after = login("as_bash", rows=10, cols=40)
ok("a 40x10 terminal gets the shell, not the panel", not p and "AFTER-42" in after, after)
p, after = login("as_bash", rows=0, cols=0)
ok("a terminal with no size (ssh -tt from a script) gets the shell", not p and "AFTER-42" in after, after)

# commands, a terminal with a command, sftp: never the panel
r = sh(*SSH, "as_bash@127.0.0.1", "echo plain-$((1+1))")
ok("ssh host command: just its output", r.stdout.strip() == "plain-2" and "\x1b" not in r.stdout, repr(r.stdout[:300]))
out = tty_run(SSH + ["-t", "as_bash@127.0.0.1", "echo", "tty-cmd-ok"])
ok("ssh -t host command: no panel", "tty-cmd-ok" in out and "Sections" not in out, out[-300:])
if shutil.which("sftp"):
    r = sh("sftp", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-b", "-", "as_bash@127.0.0.1", input="pwd\n")
    ok("sftp works", r.returncode == 0 and "/home/as_bash" in r.stdout, r.stdout + r.stderr)

# a person's own opt-out, without root
r = sh(*SSH, "as_bash@127.0.0.1", "ctrlpanel autostart me off")
ok("me off, run by the user", r.returncode == 0 and os.path.exists("/home/as_bash/.config/ctrlpanel/no-autostart"), r.stdout + r.stderr)
p, _ = login("as_bash")
ok("  then no panel for them", not p)
sh(*SSH, "as_bash@127.0.0.1", "ctrlpanel autostart me on")
p, _ = login("as_bash")
ok("me on: the panel again", p)

# ---------------------------------------------------------------- on for a user and a group
sh("usermod", "-aG", "as_grp", "as_other")
r = cp("autostart", "on", "as_bash", "@as_grp", "--yes")
ok("on for as_bash and @as_grp", r.returncode == 0, r.stdout + r.stderr)
ok("allowed: as_bash yes, as_other (in as_grp) yes", cp("autostart", "allowed", "as_bash").returncode == 0 and cp("autostart", "allowed", "as_other").returncode == 0)
if USERS["as_zsh"]:
    ok("  as_zsh (not named) no", cp("autostart", "allowed", "as_zsh").returncode == 1)
    p, after = login("as_zsh")
    ok("as_zsh, not named, gets no panel", not p, after)
    ok("  and a working shell", "AFTER-42" in after, after)
p, after = login("as_other")
ok("as_other, a member of @as_grp, gets the panel", p, after)
r = cp("autostart", "on", "all", "nope;rm", "--dry-run")
ok("a bad name is refused", r.returncode != 0 and "isn't a user or group name" in (r.stdout + r.stderr) or "can't be combined" in (r.stdout + r.stderr), r.stdout + r.stderr)

# ---------------------------------------------------------------- off, and rollback
r = cp("autostart", "off", "--yes")
ok("off applied", r.returncode == 0, r.stdout + r.stderr)
gone = not any(os.path.exists(p) for p in ["/etc/profile.d/zz-ctrlpanel-autostart.sh", "/etc/fish/conf.d/zz-ctrlpanel-autostart.fish", "/etc/ctrlpanel/autostart.conf"])
ok("  every hook and the configuration gone", gone)
if zprofile_before is not None:
    ok("  /etc/zsh/zprofile as it was", open("/etc/zsh/zprofile").read() == zprofile_before)
p, _ = login("as_bash")
ok("  and no panel", not p)
r = cp("autostart", "on", "all", "--yes")
m = re.search(r"undo with `ctrlpanel rollback ([^`]+)`", r.stdout)
if m:
    cp("rollback", m.group(1), "--yes")
    ok("rolling back on removes the hook", not os.path.exists("/etc/profile.d/zz-ctrlpanel-autostart.sh"))
    if zprofile_before is not None:
        ok("  and restores zprofile", open("/etc/zsh/zprofile").read() == zprofile_before)
else:
    ok("on printed a change id", False, r.stdout)

print(f"\nautostart: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
