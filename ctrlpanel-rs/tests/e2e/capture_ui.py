#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Network › Capture in the panel, driven through a terminal: start a capture with a filter from
the form, watch the packets come, open one (its layers and bytes), page through conversations,
names, hosts and protocols, save to a file (root's, 0600), stop one with s, open a capture
file; then as nobody: capturing refused, a file opened.

    docker run --rm -v "$PWD/work:/work" IMAGE python3 /work/capture_ui.py /work/ctrlpanel

/work holds the binary and pyte (in /work/pylib, or installed); the image needs python3, curl and
util-linux (setpriv). It writes /var/lib/ctrlpanel-net: run it in a throwaway container."""
import fcntl, os, pty, select, struct, subprocess, sys, termios, threading, time
sys.path.insert(0, "/work/pylib")
import pyte
CP = sys.argv[1]
ROWS, COLS = 50, 200
passed = failed = 0
SCR = None
def ok(m):
    global passed; passed += 1; print("  ok   ", m)
def bad(m):
    global failed; failed += 1; print("  FAIL ", m)
    if SCR:
        print("\n".join(l.rstrip() for l in SCR.display if l.strip())[:3000])
def check(cond, m):
    (ok if cond else bad)(m)

# traffic on lo: an HTTP server asked every 300 ms
subprocess.Popen(["python3", "-m", "http.server", "8080", "--bind", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
stop = threading.Event()
def traffic():
    while not stop.is_set():
        subprocess.run(["curl", "-s", "-o", "/dev/null", "http://127.0.0.1:8080/login?token=CANARY"])
        time.sleep(0.3)
threading.Thread(target=traffic, daemon=True).start()
time.sleep(1)
subprocess.run([CP, "net", "capture", "lo", "seconds", "2", "write", "/tmp/cli.pcap", "quiet"], capture_output=True)
os.chmod("/tmp/cli.pcap", 0o644)

def session(user):
    global SCR
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", HOME="/tmp")
        if user == "nobody":
            os.execv("/usr/bin/setpriv", ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", CP])
        os.execv(CP, [CP])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    scr = pyte.Screen(COLS, ROWS); st = pyte.ByteStream(scr)
    SCR = scr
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
    def to_capture():
        pump(6)
        key("6", 2)
        for _ in range(21):
            key("v", 0.25)
    return pump, text, key, wait_for, to_capture, scr

print("== as root")
pump, text, key, wait_for, to_capture, scr = session("root")
to_capture()
check(wait_for("Capture packets on an interface (s: start)"), "Network › Capture: what it does, before anything runs")
key("s", 1.5)
check("Capture packets" in text() and "Interface" in text() and "Filter" in text(), "s: the capture form")
key("\t", 0.3)
key("tcp port 8080", 0.3)
key("\t", 0.3)
key("\x7f" * 6, 0.3)
key("4", 0.3)
key("\r", 2)
check(wait_for("capturing", 5), "started: the title says capturing")
check(wait_for("GET /login?... HTTP/1.1", 8) and "CANARY" not in text(), "the HTTP requests arrive in the list, without what follows their ?")
check(wait_for("done (4 s)", 10), "after 4 s: done (4 s)")
rows = [l for l in scr.display if " lo " in l]
check(rows and all(("TCP" in l or "HTTP" in l) for l in rows), f"only port 8080 (tcp port 8080): {len(rows)} rows shown")
key("\x1b[A", 0.4)
key("\r", 1.5)
check("Packet " in text() and "Bytes (from the network layer)" in text() and "0000  45" in text(), "Enter: the packet's layers and its bytes")
check("source port" in text() and "IPv4" in text(), "with the IPv4 and TCP fields")
key("\x1b", 0.8)
# a request's box: what can be a secret isn't in it, until somebody asks
def end():
    for _ in range(12): key("\x1b[6~", 0.1)
key("/", 0.4)
key("GET /login", 0.4)
key("\r", 0.8)
key("\r", 1.5)
check("GET /login?... HTTP/1.1" in text() and "Show all bytes" in text(), "a request's box: the line ends at its ?, and a key shows the rest")
end()
check("HTTP can hold passwords and tokens" in text() and "a shows all" in text() and "CANARY" not in text(), "its bytes are held back, and it says why")
check("This packet was decoded without rights (uid 65534" in text(), "it says who decoded the packet")
key("a", 1.5)
check("GET /login?token=CANARY HTTP/1.1" in text(), "a: the whole request")
end()
check("token=CANARY" in text().replace("\n", "") and "All of it is shown, as asked for" in text() and "aren't shown" not in text(), "and all of its bytes")
key("\x1b", 0.8)
key("\x1b", 0.8)
key("/", 0.4)
key("\x7f" * 12, 0.4)
key("\r", 0.8)
key("]", 1.2)
check(wait_for("Conversations ·") and any("TCP HTTP" in l and "127.0.0.1" in l for l in scr.display), "]: conversations, TCP HTTP")
key("]", 1.2)
check(wait_for("Names ·") and any("http" in l and "127.0.0.1:8080" in l for l in scr.display), "]: names, the HTTP host")
key("]", 1.2)
check(wait_for("Hosts ·") and "127.0.0.1" in text(), "]: hosts")
key("]", 1.2)
check(wait_for("Protocols ·") and any("HTTP" in l and "%" in l for l in scr.display), "]: protocols with their share")
key("[", 1.0)
key("[", 1.0)
key("[", 1.0)
key("[", 1.0)
check(wait_for("Packets ·"), "[: back to packets")
# saved to a file, root's; then one stopped by hand
key("s", 1.5)
key("\t", 0.3)
key("\x7f" * 20, 0.3)
key("\t", 0.3)
key("\x7f" * 6, 0.3)
key("0", 0.3)
key("\t", 0.3)
key("\t", 0.3)
key(" ", 0.3)
key("\r", 2)
check(wait_for("/var/lib/ctrlpanel-net/captures/capture-any-", 5), "Save to a file: the status says where")
pump(3)
key("s", 2)
check(wait_for("done (stopped)", 6), "s again: stopped")
files = [f for f in os.listdir("/var/lib/ctrlpanel-net/captures") if f.endswith(".pcap")] if os.path.isdir("/var/lib/ctrlpanel-net/captures") else []
d = os.stat("/var/lib/ctrlpanel-net/captures") if files else None
f = os.stat("/var/lib/ctrlpanel-net/captures/" + files[0]) if files else None
check(files and oct(d.st_mode & 0o777) == "0o700" and oct(f.st_mode & 0o777) == "0o600" and f.st_uid == 0, f"the file root's 0600 in a 0700 directory: {files}")
check(any("saved to /var/lib/ctrlpanel-net/captures" in l for l in scr.display), "the title says how many were saved")
# the process that kept the packets is killed: the list stays, and a box says what is missing
subprocess.run(["pkill", "-9", "-f", "capture-worker"])
pump(1.5)
key("\x1b[A", 0.4)
key("\r", 1.5)
check("What is in it can't be shown: the process that reads packets was killed" in text() and "Summary" in text(), "killed: a packet's box says so, with what the list knows")
key("\x1b", 0.8)
key("c", 1)
check(wait_for("Capture packets on an interface (s: start)"), "c: cleared")
key("s", 1.5)
key("\r", 2)
check(wait_for("capturing", 5), "another capture starts")
pump(1.5)
subprocess.run(["pkill", "-9", "-f", "capture-worker"])
check(wait_for("stopped: the process that reads packets was killed", 5), "killed while it captures: the title says so")
key("c", 1)
key("o", 1.5)
check("Open a capture file" in text(), "o: the open form")
key("/tmp/cli.pcap", 0.3)
key("\r", 3)
check(wait_for("done (the end of the file)", 8) and "GET /login?... HTTP/1.1" in text(), "the CLI's capture file read into the list")
check(subprocess.run(["pgrep", "-fc", "capture-worker"], capture_output=True, text=True).stdout.strip() == "1", "one process for the one capture on the page, none left of the others")
for bad_text in ("Some(", "Err(", "panicked", "NaN", "\ufffd"):
    if bad_text in text():
        bad(f"{bad_text!r} on the screen")
key("q", 1)
check(subprocess.run(["pgrep", "-f", "capture-worker"], capture_output=True).returncode == 1, "the panel quit: its process went with it")

print("== as nobody")
pump, text, key, wait_for, to_capture, scr = session("nobody")
to_capture()
check(wait_for("Capture packets on an interface"), "the tab as nobody")
key("s", 1.5)
check("needs root" in text(), "s as nobody: capturing needs root (the panel offers its restart as root)")
key("\x1b", 1)
key("o", 1.5)
key("/tmp/cli.pcap", 0.3)
key("\r", 3)
check(wait_for("done (the end of the file)", 8), "o as nobody: a readable file opens")
key("\r", 1.5)
check("Bytes (from the network layer)" in text() and "0000  45" in text(), "and a packet's box, without root")
key("\x1b", 0.8)
key("q", 1)
stop.set()
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
