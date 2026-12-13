#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Network › Rules by interface, as root with pyte, in the field server's rules rebuilt by
# fw-interfaces-lab.sh (iptables-nft, ufw off, WireGuard's PostUp rules, a bond, Docker):
# All interfaces lists the WireGuard port as wg-quick's, with INPUT's accept policy; the wg0 tab
# its forward rules; bond0 the bond-to-tunnel one; docker0 Docker's; n on wg0 adds a rule for
# wg0 (-i wg0) that shows on wg0's tab as ctrlpanel's; x on it deletes it.
#   python3 fwrules_ui.py [path to ctrlpanel] [path to fw-interfaces-lab.sh]
import os, pty, select, subprocess, sys, time, fcntl, termios, struct, pyte
CP = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
LAB = sys.argv[2] if len(sys.argv) > 2 else "/work/fw-interfaces-lab.sh"
ROWS, COLS = 50, 220
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
print(sh(f"sh {LAB}").stdout.strip())
os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", CTRLPANEL_THEME="Night")
pid, fd = pty.fork()
if pid == 0:
    os.execv(CP, [CP])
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


def text():
    return "\n".join(l.rstrip() for l in screen.display)


def key(k, t=1.0):
    os.write(fd, k.encode())
    pump(t)


def typed(s):
    for c in s:
        key(c, 0.05)


def check(desc, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok    {desc}")
    else:
        failed += 1
        print(f"  FAIL  {desc}")
        print(text())


def wait_for(*words, t=60):
    end = time.time() + t
    while time.time() < end:
        pump(0.5)
        if all(w in text() for w in words):
            return True
    return False


def row(*words):
    return any(all(w in l for w in words) for l in screen.display)


def to_tab(name):
    """i until the title names the interface."""
    for _ in range(12):
        if f"Rules on interface {name}," in text():
            return True
        key("i", 1.2)
    return f"Rules on interface {name}," in text()


try:
    pump(8)
    key("6", 2)
    for _ in range(5):
        key("v", 0.8)
    check("Network › Rules: all interfaces, in the order the kernel checks them", wait_for("Rules on all interfaces", "to this server", t=60))
    check("  the WireGuard port, from wg-quick's PostUp", row("accept", "udp", "54036", "wg-quick (wg0.conf)"))
    check("  INPUT's policy: accept, for IPv4 and IPv6", row("policy: accept", "INPUT (IPv4 and IPv6)"))
    check("  rules in both families are one row (4+6)", row("→ DOCKER-USER", "4+6", "Docker"))
    check("  the forward jumps into Docker's chains", row("→ DOCKER-USER") and row("→ DOCKER-FORWARD"))
    check("  the interface chips", all(c in text() for c in ["All interfaces", "wg0", "bond0", "docker0"]))
    check("wg0's tab", to_tab("wg0"))
    check("  forward in wg0, wg-quick's", row("accept", "in wg0", "wg-quick (wg0.conf)"))
    check("  and the bond's rule out to it", row("in bond0 → out wg0"))
    check("bond0's tab", to_tab("bond0") and row("in bond0 → out wg0"))
    check("docker0's tab: Docker's rules", to_tab("docker0") and row("drop", "out docker0", "Docker"))
    to_tab("wg0")
    key("n", 2)
    check("n on wg0: a rule for wg0", wait_for("on wg0", "Interface", t=10))
    key("\t", 0.3)
    typed("2222")
    key("\r", 3)
    check("  the preview: a rule for wg0", wait_for("allow in on wg0 to any port 2222 proto tcp", t=20))
    key("y", 6)
    check("  applied, waiting to be kept", wait_for("Confirm within", "Keep it", t=40))
    key("k", 3)
    key("R", 4)
    to_tab("wg0")
    check("  it shows on wg0's tab as ctrlpanel's", wait_for("2222", t=30) and row("2222", "ctrlpanel"))
    check("  iptables has it", "-i wg0" in sh("iptables -S INPUT").stdout and "2222" in sh("iptables -S INPUT").stdout)
    # select it: the filter keeps the rows that match
    key("/", 0.5)
    typed("2222")
    key("\r", 1)
    key("x", 3)
    check("x on it: the delete's preview", wait_for("Delete the firewall rule", "2222", t=20))
    key("y", 6)
    if wait_for("Confirm within", t=20):
        key("k", 3)
    check("  deleted", "2222" not in sh("iptables -S INPUT").stdout)
    key("m", 2)
    key("\x1b", 0.5)
    key("/", 0.5)
    typed("bond0")
    key("\r", 1)
    key("x", 2)
    check("x on wg-quick's rule: where to change it instead", wait_for("comes from wg-quick (wg0.conf)", "PostUp", t=10))
    key("\x1b", 0.5)
    key("m", 2)
    check("m: the managed list", wait_for("Rules iptables manages", t=10) or wait_for("managed list", t=5))
    key("q", 1)
finally:
    try:
        os.kill(pid, 9)
    except OSError:
        pass
    sh(f"sh {LAB} undo")
    for t in ("iptables", "ip6tables"):
        for r in sh(f"{t} -S INPUT").stdout.splitlines():
            if "2222" in r:
                sh(f"{t} " + r.replace("-A ", "-D ", 1))
print(f"passed {passed}, failed {failed}")
sys.exit(1 if failed else 0)
