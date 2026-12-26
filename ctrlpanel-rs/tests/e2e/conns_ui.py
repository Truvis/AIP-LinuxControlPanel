#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Network › Connections and Network › Traffic, driven through a terminal (pyte) beside connections that
conns-lab.py opens, moves and closes, one end here and one in a network namespace of its own (cl-other):
rows that appear, move, close and dim, and fail; c, a, s (in a dry run and without root), / with a right and a wrong word, and while it is
typed; Enter's box, p, w; box, Copy and double click while the list moves; the sort by key and by a click;
the columns further right; Traffic, o and Esc. In 80x24 and in 150x45, as root and as nobody. Then once, as
root, more connections than the page has rows for.

    python3 tests/e2e/conns_ui.py BINARY

Root, with pyte (or /work/pylib), iproute2 and util-linux (setpriv). It takes about five minutes, and what it
makes is gone at the end: the namespace cl-other, the link cl0, a folder under /tmp."""
import base64, fcntl, ipaddress, os, pty, re, select, shutil, signal, socket, struct, subprocess, sys, tempfile, termios, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, "/work/pylib"]
import pyte
from ptykeys import Keys
CP = os.path.abspath(sys.argv[1])
NOBODY = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]
OTHER = "10.91.0."
# the panel's colours: a closed connection's row, and the word of one that failed
DIM, RED = "565f89", "f7768e"
passed = failed = 0
SCREEN = None


def check(good, text):
    global passed, failed
    if good:
        passed += 1
    else:
        failed += 1
    print("  ok    " + text if good else "  FAIL  " + text, flush=True)
    if not good and SCREEN:
        print("\n".join("        " + l.rstrip() for l in SCREEN.display if l.strip()), flush=True)
    return good


# ------------------------------------------------------------------------------- the lab

LAB = tempfile.mkdtemp(prefix="conns-lab.", dir="/tmp")
os.chmod(LAB, 0o755)
shutil.copy(os.path.join(HERE, "conns-lab.py"), LAB)
SCRIPT = LAB + "/conns-lab.py"
running = []


def ip(*args):
    return subprocess.run(["ip", *args], capture_output=True, text=True)


def client(*args, there=False, nobody=False, code=None):
    """One of the lab's programs, or this code, once it says that it is ready."""
    cmd = (["ip", "netns", "exec", "cl-other"] if there else []) + (NOBODY if nobody else []) + ["python3"] + (["-c", code] if code else [SCRIPT]) + [*map(str, args)]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    running.append(p)
    if p.stdout.readline().strip() != "ready":
        clean()
        sys.exit("the lab's %s didn't start" % (args[0] if args else "program"))
    return p


# one connection; told to end it, the program goes on under another name
RENAMED = """import ctypes, signal, socket, time
s = socket.create_connection(("10.91.0.10", 7000))
def other(*_):
    s.close()
    ctypes.CDLL(None).prctl(15, b"later-name", 0, 0, 0)
signal.signal(signal.SIGUSR1, other)
print("ready", flush=True)
while True:
    time.sleep(60)
"""
# many connections, each end with one process and no thread
CROWD = """import resource, socket, sys, time
hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
kept = []
if sys.argv[1] == "take":
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.91.0.12", 7010))
    s.listen(4096)
    print("ready", flush=True)
    while True:
        kept.append(s.accept()[0])
for _ in range(int(sys.argv[2])):
    kept.append(socket.create_connection(("10.91.0.12", 7010)))
print("ready", flush=True)
time.sleep(3600)
"""


def stop(p):
    p.terminate()
    p.wait()
    running.remove(p)


def clean():
    for p in running[:]:
        p.kill()
        p.wait()
    ip("netns", "del", "cl-other")
    ip("link", "del", "cl0")
    shutil.rmtree(LAB, ignore_errors=True)


# ------------------------------------------------------------------------------- the panel

class Panel:
    def __init__(self, user, cols, rows):
        global SCREEN
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", HOME=LAB, CTRLPANEL_MOTION="off")
            os.environ.pop("NO_COLOR", None)
            cmd = (NOBODY if user == "nobody" else []) + [CP, "--dry-run"]
            os.execvp(cmd[0], cmd)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.screen = SCREEN = pyte.Screen(cols, rows)
        self.stream = pyte.ByteStream(self.screen)
        self.keys = Keys(self.pid, self.fd, self.pump)
        self.raw = b""

    def pump(self, t):
        end = time.time() + t
        while time.time() < end:
            if select.select([self.fd], [], [], 0.05)[0]:
                try:
                    data = os.read(self.fd, 1 << 16)
                except OSError:
                    return
                self.raw = (self.raw + data)[-(1 << 20):]
                self.stream.feed(data)

    def key(self, *keys):
        for k in keys:
            self.keys.send(k, 0.3)

    def text(self):
        return "\n".join(self.screen.display)

    def row(self, regex):
        """The first line on the screen that has this: its number and text."""
        for y, line in enumerate(self.screen.display):
            if re.search(regex, line):
                return y, line
        return None

    def rows(self):
        """The remote ends on the page, from the top."""
        return re.findall(r"^.*│[ ▌]\S+ +(\S+:(?:\d+|-)) +(?:open|new|ending|closed|failed)\b", self.text(), re.M)

    def pane(self):
        """What the page says in words, without the sidebar and the borders, in one line."""
        return " ".join(l.rstrip().rstrip("│").rpartition("│")[2].strip() for l in self.screen.display)

    def flat(self):
        """The same with single blanks: a sentence that goes over several lines."""
        return re.sub(r"[\s█║▲▼]+", " ", self.pane())

    def box(self):
        """The title of the box on top."""
        return ([""] + re.findall(r"◆  (.+?)(?:  | *│)", self.text()))[-1]

    def copied(self):
        """What the panel last gave to the terminal's clipboard (OSC 52)."""
        found = re.findall(rb"\x1b\]52;c;([A-Za-z0-9+/=]*)", self.raw)
        return base64.b64decode(found[-1]).decode() if found else ""

    def double(self, y):
        """A double click on a line: two clicks a tenth of a second apart."""
        click = b"\x1b[<0;%d;%dM\x1b[<0;%d;%dm" % (self.screen.columns // 2, y + 1, self.screen.columns // 2, y + 1)
        os.write(self.fd, click)
        self.pump(0.1)
        os.write(self.fd, click)

    def quit(self):
        self.key("q")
        end, done, status = time.time() + 20, 0, 1
        while not done and time.time() < end:
            self.pump(0.2)
            done, status = os.waitpid(self.pid, os.WNOHANG)
        if not done:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        os.close(self.fd)
        return done and status == 0

    def until(self, what, t=60):
        """Until the screen has it (a regex, or a question); the time is only for a panel that is stuck."""
        end = time.time() + t
        while True:
            found = what() if callable(what) else self.row(what)
            if found or time.time() > end:
                return found
            self.pump(0.3)

    def colour(self, y, word):
        """The colours of a word's letters in a line."""
        x = self.screen.display[y].index(word)
        return {self.screen.buffer[y][i].fg for i in range(x, x + len(word))}

    def step(self, k, what, t=15):
        """One key, and what it changes (a question): only then the next, or a slow panel gets too many."""
        before = what()
        self.key(k)
        return self.until(lambda: what() != before, t)

    def head(self):
        """The line with the columns."""
        found = self.row("PROGRAM")
        return found[1] if found else ""

    def page(self, name):
        """A page of Network, through v."""
        marked = lambda: "".join(re.findall(r"▸ (.+?) *│", self.text())[:1])
        for _ in range(40):
            if marked() == name:
                return True
            self.step("v", marked, 60)
        return False

    def only(self, words):
        """The filter, anew."""
        self.key("\x1b", "/", words, "\r")

    def click(self, y, word):
        x = self.screen.display[y].index(word) + 1
        self.key("\x1b[<0;%d;%dM" % (x, y + 1) + "\x1b[<0;%d;%dm" % (x, y + 1))


def walk(user, cols, rows):
    print("== as %s, %sx%s" % (user, cols, rows), flush=True)
    p, root, wide = Panel(user, cols, rows), user == "root", cols >= 150
    p.until("Dashboard")
    p.key("6")
    p.until("├ ▸ Interfaces")
    check(p.page("Connections") and p.until(r"│ PROGRAM +REMOTE +STATE +↓/S"), "Connections, with its columns")
    p.until("10\\.91\\.0\\.")
    p.only("host:10.91.0.0/24")
    check(p.until(r"python3 +10\.91\.0\.2:7002 +open +[1-9][\d.]*[KM]"), "the download: its program, its other end, open, and it moves")
    missing = r"other users' programs need root" if wide else r"not root"
    if root:
        check(not p.row(missing), "nothing is missing, so the title doesn't say so")
    else:
        check(p.until(missing), "the title says that other users' programs need root")

    # a row's life
    held = client("hold", OTHER + "10", 1, 3600)
    found = p.until(r" 10\.91\.0\.10:7000 +open ")
    check(found and DIM not in p.colour(found[0], "10.91.0.10:7000"), "a new connection appears by itself")
    stop(held)
    found = p.until(r" 10\.91\.0\.10:7000 +closed ")
    check(found and p.colour(found[0], "10.91.0.10:7000") == {DIM}, "closed: it stays, and is dim")
    subprocess.run(["python3", SCRIPT, "refused", OTHER + "11", "3"], stdout=subprocess.DEVNULL)
    found = p.until(r" 10\.91\.0\.11:(-|7999) +failed ")
    check(found and p.colour(found[0], "failed") == {RED}, "a refused one: failed, in red")
    check(not p.row(r"10\.91\.0\.11:0 "), "a port the kernel forgot is no port 0")
    p.key("c")
    check(p.until(lambda: not p.row(r"10\.91\.0\.1[01]:\S+ +(closed|failed)")) and p.until(r"10\.91\.0\.2:7002 +open"), "c hides those that are over, and no other")
    p.key("c")
    check(p.until(r"10\.91\.0\.10:7000 +closed"), "c again brings them back")

    # those of this machine, and the filter
    # (a container can hear of the host's own closed connections too: not on this port)
    p.only("is:local port:7000")
    check(p.until(lambda: len(p.rows()) == 4 and all(r.startswith("127.0.0.1:") for r in p.rows())), "filter is:local port:7000: the four ends of two connections to itself")
    p.key("a")
    check(p.until(lambda: re.search(r"a shows the \d+ between programs of this machine", p.pane())) and not p.rows(), "a hides them, and the page says which key shows them")
    p.key("a")
    check(p.until(lambda: len(p.rows()) == 4), "a again brings them back")
    p.only("port:x")
    check(p.until(r"port:x: a port \(443\)"), "a wrong word: the title says what it takes")
    p.only("dst:10.91.0.2 not proto:udp")
    check(p.until(lambda: p.rows() == [OTHER + "2:7002"]) and p.until(r"1 of \d+"), "a right one after it: one row, 1 of many")

    # its box, its program, its owner
    check(p.until("its program") and p.until("look closer") and (not wide or p.until("WHOIS")), "p, s and, where there is room, w are offered")
    p.key("\r")
    check(p.until(r"python3 to 10\.91\.0\.2:7002"), "Enter: its box")
    seen = p.text()
    for _ in range(40):
        if "sock_diag(7)" in seen and "User " in seen and "Program by" in seen:
            break
        p.step("\x1b[B", lambda: p.screen.display[4:-4])
        seen += "\n" + p.text()
    flat = re.sub(r"[ │█║▲▼]+", " ", seen)
    want = ["Program " + os.path.realpath(shutil.which("python3")), "Process %d (python3)" % DOWNLOAD.pid, "State open (ESTAB)", "Started by this machine", "nobody (65534)", "Program by the process that holds the socket", "Sent 22 bytes"]
    check(not [w for w in want if w not in flat] and re.search(r"Received [\d.]+ [KMG]iB \(\d+ bytes\), [\d.]+ [KM]iB a second now", flat.replace("\n", " ")), "it says whose, how much and how that is known" + "".join("; not there: " + w for w in want if w not in flat))
    p.key("\x1b")
    p.key("p")
    check(p.until(r"python3 \(process %d\)" % DOWNLOAD.pid), "p: its process")
    p.key("\x1b")
    p.key("w")
    check(p.until("WHOIS 10.91.0.2") and p.until("not sent"), "w: the owner of the other end; a private address isn't asked for")
    p.key("\x1b")

    # s: a closer look begins only as root, and not in a dry run
    p.key("s")
    if root:
        check(p.until("◆  Look closer") and p.until("Read packets"), "s: the form of a closer look")
        p.key("\r")
        check(p.until("dry run: the list would look closer") and not p.row("looking closer"), "in a dry run nothing begins, and it says so")
    else:
        check(p.until("looking closer needs root") and p.until("read-only for this account"), "s: refused without root, with the reason")
        p.key("\x1b")

    # the program of another user
    p.only("dst:10.91.0.12")
    if root:
        check(p.until(r"python3 +10\.91\.0\.12:7000 +open"), "root sees every program")
        p.only("container:cl-other")
        check(p.until(lambda: len(p.rows()) >= 2 and all(r.startswith(OTHER + "1:") for r in p.rows())) and (not wide or p.until(r" cl-other ")), "container:cl-other: the ends in the other namespace")
    else:
        check(p.until(r"[ ▌]- +10\.91\.0\.12:7000 +open"), "root's program is a -")
        check("its program" not in p.text().lower(), "p isn't offered for it")
        p.key("\r")
        check(p.until("belongs to another user"), "its box says why")
        p.key("\x1b")

    typing(p)
    # (it takes a while: once with each, and once on each screen)
    if root != wide:
        moving(p)

    # the sort, by key and by a click
    held = client("hold", OTHER + "10", 1, 3600)
    p.only("dst:10.91.0.0/24 is:out state:open")
    order = lambda r: (ipaddress.ip_address(r.rpartition(":")[0]), int(r.rpartition(":")[2]))
    p.until(lambda: len(p.rows()) >= 3)
    for _ in range(4):
        if p.row(r"REMOTE [▲▼]"):
            break
        p.step(">", p.head)
    found = p.row(r"REMOTE [▲▼]")
    up = bool(p.row("REMOTE ▲"))
    check(found and p.until(lambda: len(p.rows()) >= 3 and p.rows() == sorted(p.rows(), key=order, reverse=not up)), "> sorts by the other end, in the order of numbers")
    if found:
        p.click(found[0], "REMOTE")
    check(p.until("REMOTE " + "▲▼"[up]) and p.until(lambda: p.rows() == sorted(p.rows(), key=order, reverse=up)), "a click on the head turns it round")
    stop(held)

    # the columns further right
    p.only("dst:10.91.0.2")
    p.until(lambda: p.rows() == [OTHER + "2:7002"])
    heads = p.head()
    for _ in range(16):
        if re.search(r" LOCAL .* SENT", heads):
            break
        p.step("\x1b[C", p.head)
        heads += p.head()
    found = p.until(r"python3 .* (\d+(\.\d)? [KMG]iB +22 B)")
    check(found and all(h in heads for h in ("DIR", "PROTO", "RTT MS", "RESENT", "AGE", "WHERE", "PID", "LOCAL", "RECEIVED", "SENT")), "→ brings the rest, up to the totals; the program stays")

    # the same by program
    check(p.page("Traffic") and p.until(r"│ PROGRAM +PID +↓/S +↑/S +RECEIVED"), "Traffic, with its columns")
    p.key("/", str(DOWNLOAD.pid), "\r")
    check(p.until(r"python3 +%d +[1-9][\d.]*[KM] " % DOWNLOAD.pid), "the download's program, and it moves")
    p.key("\r")
    check(p.until(r"python3 \(process %d\)" % DOWNLOAD.pid), "Enter: its process")
    p.key("\x1b")
    p.key("o")
    check(p.until("▸ Connections") and p.until("pid:%d" % DOWNLOAD.pid) and p.until(lambda: p.rows() == [OTHER + "2:7002"]), "o: its connections, one")
    p.key("\x1b")
    check(p.until(lambda: "pid:%d" % DOWNLOAD.pid not in p.text() and len(p.rows()) > 3), "Esc: all of them again")
    odd = [b for b in ("Some(", "None", "Err(", "panicked", "NaN", "\ufffd") if b in seen + p.text()]
    check(not odd, "nothing on the screen that isn't for people" + str(odd or ""))
    check(p.quit(), "q ends it")


def typing(p):
    """The filter while it is typed, and one that can't be read."""
    row = [OTHER + "2:7002"]
    p.key("\x1b", "/", "dst:10.91.0.2")
    p.until(lambda: p.rows() == row)
    lost = []
    for letter in " not port:":
        p.key(letter)
        lost += [letter] if p.rows() != row else []
    check(not lost, "while \" not port:\" is typed the row stays" + str(lost or ""))
    p.key("7000", "\r")
    check(p.until(lambda: re.search(r"1 of \d+", p.text()) and p.rows() == row), "and when it is whole it holds")
    p.only("dst:10.91.0.2 por")
    check(p.until(lambda: not p.rows() and "No connection passes the filter" in p.flat()), "half a word that is kept is a text to look for")
    # (to its last bracket; which of the kernel's words there are isn't the page's affair)
    why = r"state:opne: new, open, ending, closed, failed, idle, or the kernel's word \([A-Z0-9, -]+\)"
    p.only("dst:10.91.0.2 state:opne")
    check(p.until(lambda: re.search(why, p.flat())) and p.rows() == row, "a wrong word: the whole reason is on the page, and the rows stay")
    p.only("dst:10.9.9.9 port:x")
    why = "port:x: a port (443), a list (80,443) or a range (8000-8100), from 1 to 65535; service names aren't looked up. The rows are those of the last text that could be read, and none passes that."
    check(p.until(lambda: why in p.flat()) and "No connection passes" not in p.flat(), "the same where no row is left")


def moving(p):
    """What is about one connection stays with it while newer ones come above it."""
    top = lambda *ends: lambda: p.rows()[:len(ends)] == [OTHER + e for e in ends]
    instead = lambda title: "" if p.box() == title else "; it is " + repr(p.box())
    held = client("hold", OTHER + "10", 1, 3600, nobody=True)
    p.only("dst:10.91.0.0/24 is:out state:open")
    p.until(top("10:7000"))
    p.key("g", "\r")
    check(p.until(lambda: p.box() == "python3 to 10.91.0.10:7000"), "the first row's box")
    more = client("hold", OTHER + "11", 1, 3600, nobody=True)
    # (the box hides the list: some looks)
    p.pump(4)
    p.key("w")
    check(p.until(lambda: "10.91.0." in p.box() and p.box() != "python3 to 10.91.0.10:7000") and p.box() == "WHOIS 10.91.0.10", "a newer one came: w in the box asks for the owner of its own other end" + instead("WHOIS 10.91.0.10"))
    p.key("\x1b")
    p.until(lambda: p.box() == "python3 to 10.91.0.10:7000")
    p.key("p")
    check(p.until(lambda: "(process " in p.box()) and p.box() == "python3 (process %d)" % held.pid, "p opens its own program" + instead("python3 (process %d)" % held.pid))
    # (Ctrl-W: every box)
    p.key("\x17")
    check(p.until(top("11:7000", "10:7000")), "the newer one stands above it")

    # Copy, opened on the first row
    p.key("g", "y")
    p.until("Copy from")
    last = client("hold", OTHER + "10", 2, 3600, nobody=True)
    p.pump(4)
    p.key("\r")
    check(p.until(p.copied) and "REMOTE: 10.91.0.11:7000" in p.copied() and "10.91.0.10" not in p.copied(), "y copies the row it was pressed on")
    p.until(top("10:7000", "10:7000", "11:7000"))
    stop(last)

    # it closes, and leaves the page while its box is open
    p.until(top("11:7000", "10:7000"))
    p.key("g", "\x1b[B", "\r")
    p.until(lambda: p.box() == "python3 to 10.91.0.10:7000")
    stop(held)
    p.pump(4)
    p.key("p")
    check(p.until(lambda: "(process " in p.box() or p.row(r"process %d \(python3\) has ended" % held.pid)) and not p.box(), "it closed and left the page: p says that its program has ended, and opens no other")
    p.key("\x17")
    stop(more)

    # a program that goes on under another name
    renamed = client(code=RENAMED, nobody=True)
    p.only("dst:10.91.0.10 process:python3")
    p.until(lambda: re.search(r"10\.91\.0\.10:7000 +open", p.text()))
    renamed.send_signal(signal.SIGUSR1)
    p.until(lambda: not re.search(r"10\.91\.0\.10:7000 +open", p.text()))
    p.key("g", "p")
    check(p.until(lambda: "(process %d)" % renamed.pid in p.box(), 10), "a closed one's program has another name now: p opens it")
    p.key("\x17")
    stop(renamed)

    # double clicks while five new ones a second come above
    p.only("dst:10.91.0.0/24 is:out")
    over = threading.Event()

    def churn():
        while not over.wait(0.2):
            socket.create_connection((OTHER + "10", 7000)).close()
    t = threading.Thread(target=churn, daemon=True)
    t.start()
    p.until(lambda: len(p.rows()) >= 8)
    y, opened = p.row("PROGRAM")[0] + 7, 0
    for n in range(10):
        p.double(y)
        opened += bool(p.until(lambda: re.search(r"to 10\.91\.0\.\d+:", p.box()), 3))
        if p.box():
            p.key("\x1b")
        p.pump(0.6 + 0.07 * n)
    over.set()
    t.join()
    check(opened == 10, "a double click opens a box while the list moves: %d of 10" % opened)


def many():
    """More connections than the page has rows for: the busiest is the oldest."""
    print("== as root, 120x40, 5,200 newer ends than the download's", flush=True)
    p = Panel("root", 120, 40)
    p.until("Dashboard")
    p.key("6")
    p.until("├ ▸ Interfaces")
    p.page("Connections")
    p.until("10\\.91\\.0\\.")
    client("take", code=CROWD, there=True)
    client("make", 2600, code=CROWD)
    check(p.until("newest 5000 shown"), "the title says that only the newest are there")
    for _ in range(6):
        if p.row(r"↓/S ▼"):
            break
        p.step(">", p.head)
    check(p.until(lambda: p.rows()[:1] == [OTHER + "2:7002"], 20), "sorted by ↓/S the download comes first")
    check(p.until(lambda: not p.row("newest 5000"), 10), "and nothing is said to be left out")
    p.quit()


ip("netns", "del", "cl-other")
ip("link", "del", "cl0")
try:
    ip("netns", "add", "cl-other")
    ip("-n", "cl-other", "link", "set", "lo", "up")
    ip("link", "add", "cl0", "type", "veth", "peer", "name", "cl1", "netns", "cl-other")
    ip("addr", "add", "10.91.0.1/24", "dev", "cl0")
    for n in (2, 10, 11, 12):
        ip("-n", "cl-other", "addr", "add", "10.91.0.%d/24" % n, "dev", "cl1")
    ip("link", "set", "cl0", "up")
    ip("-n", "cl-other", "link", "set", "cl1", "up")
    client("serve", "0.0.0.0", there=True)
    client("serve", "127.0.0.1")
    DOWNLOAD = client("get", OTHER + "2", 3600, 2000000, nobody=True)
    client("hold", OTHER + "12", 1, 3600)
    client("hold", "127.0.0.1", 2, 3600)
    for who in ("root", "nobody"):
        for size in ((150, 45), (80, 24)):
            walk(who, *size)
    many()
finally:
    SCREEN = None
    clean()
print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
