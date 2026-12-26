#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Network › Egress with real samples: the table, the destinations popup, the alert form, the
Prometheus form, ↓ in Alerts and in TCP health; as root, then as nobody (the counts only).

    docker run --rm -v "$PWD/work:/work" IMAGE python3 /work/egress_ui.py /work/ctrlpanel

/work holds the binary, egress-hold.py and pyte (in /work/pylib, or installed); the image needs
python3 and util-linux (setpriv). It writes /etc/ctrlpanel and /var/lib/ctrlpanel-net: run it in
a throwaway container."""
import fcntl, os, pty, select, shutil, socket, struct, subprocess, sys, termios, time
sys.path.insert(0, "/work/pylib")
import pyte
CP = sys.argv[1]
ROWS, COLS = 50, 200
passed = failed = 0
def ok(m):
    global passed; passed += 1; print("  ok   ", m)
def bad(m):
    global failed; failed += 1; print("  FAIL ", m)
DUMP = None
def check(cond, m):
    (ok if cond else bad)(m)
    if not cond and DUMP:
        print("\n".join(l.rstrip() for l in DUMP() if l.strip())[:3500])

# this container's address: a connection to it is egress as ss sees it
me = socket.gethostbyname(socket.gethostname())
os.makedirs("/etc/ctrlpanel", exist_ok=True)
open("/etc/ctrlpanel/net-alerts.conf", "w").write("ignore lo\negress new-program after 0\negress new-port redis-server after 30\n")
os.chmod("/etc/ctrlpanel/net-alerts.conf", 0o644)
subprocess.run(["rm", "-rf", "/var/lib/ctrlpanel-net"])
py = os.path.realpath(shutil.which("python3"))
shutil.copy(py, "/usr/bin/redis-server")
shutil.copy(py, "/usr/bin/dropper")
procs = [subprocess.Popen(["python3", "/work/egress-hold.py", "listen", "6379", "14433", "443"])]
time.sleep(1)
def hold(argv):
    p = subprocess.Popen(argv, stdout=subprocess.PIPE)
    p.stdout.readline()
    procs.append(p)
hold(["/usr/bin/redis-server", "/work/egress-hold.py", "connect", "600", f"tcp/{me}:6379"])
subprocess.run([CP, "net", "sample"], capture_output=True)
time.sleep(1.1)
hold(["/usr/bin/redis-server", "/work/egress-hold.py", "connect", "600", f"tcp/{me}:14433"])
hold(["/usr/bin/dropper", "/work/egress-hold.py", "connect", "600", f"tcp/{me}:443"])
os.remove("/usr/bin/dropper")
r = subprocess.run([CP, "net", "sample", "--json"], capture_output=True, text=True)
check("dropper (deleted) connects out for the first time" in r.stdout, "the second sample: the deleted program alerts")

def session(user):
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", HOME="/tmp")
        if user == "nobody":
            os.execv("/usr/bin/setpriv", ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", CP, "--dry-run"])
        os.execv(CP, [CP, "--dry-run"])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    scr = pyte.Screen(COLS, ROWS); st = pyte.ByteStream(scr)
    def pump(t):
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try: st.feed(os.read(fd, 1 << 16))
                except OSError: return
    def text(): return "\n".join(scr.display)
    def key(k, t=0.8):
        os.write(fd, k.encode() if isinstance(k, str) else k); pump(t)
    def wait_for(s, t=10):
        end = time.time() + t
        while time.time() < end:
            pump(0.3)
            if s in text(): return True
        return False
    return pump, text, key, wait_for, scr

print("== as root")
pump, text, key, wait_for, scr = session("root")
DUMP = lambda: scr.display
pump(6)
key("6", 2)
for _ in range(20):
    key("v", 0.3)
check(wait_for("Egress"), "the Egress tab")
check(wait_for("/usr/bin/redis-server"), "redis-server in the table")
line = next((l for l in scr.display if "/usr/bin/redis-server" in l), "")
check("tcp/6379" in line and "tcp/14433" in line, "its ports: " + line.strip()[:170])
check(any("dropper (deleted)" in l for l in scr.display), "the deleted program listed")
# select redis-server's row, then Enter
for _ in range(6):
    if any("▌/usr/bin/redis-server" in l for l in scr.display):
        break
    key("\x1b[B", 0.3)
key("\r", 1.5)
check("DESTINATION" in text() and f"tcp {me}:14433" in text(), "Enter: the destinations with first and last seen")
key("\x1b", 0.8)
key("a", 1.5)
check("Alert on something new" in text() and "egress" in text() and "/usr/bin/redis-server" in text(), "a: the alert form, for the program selected")
check("Learn days" in text() and "Program" in text(), "with Program and Learn days: " + next((l.strip()[:150] for l in scr.display if "Program" in l), ""))
key("\x1b", 0.8)
key("P", 1.5)
check("Prometheus" in text() and "endpoint" in text() and "textfile" in text(), "P: the Prometheus form")
check("Metrics" in text() and " off " in text(), "Metrics: off (neither is set up)")
key("\x1b[C", 1.0)
check("127.0.0.1:19100" in text() and "Allow" in text(), "endpoint chosen: Listen 127.0.0.1:19100 and Allow appear")
key("\x1b", 0.8)
# ← to the sidebar, ↑ to Alerts, → back into it
key("\x1b[D", 0.6)
key("\x1b[A", 1.5)
key("\x1b[C", 1.5)
check(wait_for("Alerts ·"), "← ↑ →: back to Alerts through the sidebar")
sel = lambda: next((l for l in scr.display if "│▌" in l), "")
before = sel()
key("\x1b[B", 0.6)
check(sel() != before and "egress new-port" in sel(), "↓ moves to the next rule: " + sel().strip()[:120])
check("new so far" in text() or "nothing new" in text(), "egress rule states: " + next((l.strip()[:160] for l in scr.display if "egress new-program" in l), "none"))
check("learning" in text(), "the after 30 rule: learning")
for bad_text in ("Some(", "Err(", "panicked", "NaN", "\ufffd"):
    if bad_text in text():
        bad(f"{bad_text!r} on the screen")
# Diagnose › TCP health (sub-tab 16): ↓ moves through its table too
key("\x1b[D", 0.6)
for _ in range(3):
    key("\x1b[A", 0.4)
key("\x1b[C", 3)
check(wait_for("TCP health", 8), "TCP health through the sidebar")
pump(3)
before = sel()
key("\x1b[B", 0.6)
check(before and sel() != before, "↓ moves in TCP health: " + sel().strip()[:120])
key("\x1b", 0.5)
key("q", 1)

print("== as nobody")
pump, text, key, wait_for, scr = session("nobody")
DUMP = lambda: scr.display
pump(6)
key("6", 2)
for _ in range(20):
    key("v", 0.3)
check(wait_for("kept for root alone"), "Egress as nobody: kept for root alone")
check(not any(":14433" in l or "tcp/" in l for l in scr.display), "no destinations or ports shown (program names are, as ps shows them)")
check(any("destination(s)" in l for l in scr.display), "the counts: " + next((l.strip()[:160] for l in scr.display if "program" in l), "none"))
key("P", 1.5)
check("Prometheus" in text(), "P opens the form as nobody (a change asks for root later)")
key("\x1b", 0.5)
key("q", 1)

for p in procs:
    p.kill()
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
