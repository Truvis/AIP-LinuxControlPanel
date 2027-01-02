#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The closer look in the panel, driven through a terminal (pyte) beside connections that closer-lab.py opens,
one end here and one in a network namespace of its own (cz-other): Network › Connections with s and its form,
the NAME column, rows, boxes, t (who tried ports), Traffic with the bytes of UDP, s again; a closer look that
ends because nobody looked for two minutes; and Network › Capture's box with the bytes it holds back, and a.
In 150x45, and the form, the column and the box in 80x24 too; Capture in 200x50.

    python3 tests/e2e/closer_ui.py BINARY

Root, with pyte (or /work/pylib), iproute2 and util-linux. It takes about five minutes, two of them waiting. For
the program by which the kernel says who makes each socket it needs the machine's own process numbers, as
e2e-closer.sh says at its top; elsewhere what depends on that is left out, and the last line says so. What it
makes is gone at the end: the namespace cz-other, the link cz0, a folder under /tmp."""
import fcntl, json, os, pty, re, select, shutil, signal, struct, subprocess, sys, tempfile, termios, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, "/work/pylib"]
import pyte
from ptykeys import Keys
CP = os.path.abspath(sys.argv[1])
OTHER = "10.93.0."
YELLOW = "e0af68"
passed = failed = 0
left_out = []
SCREEN = None


def check(good, text, why=""):
    global passed, failed
    if good:
        passed += 1
    else:
        failed += 1
    print("  ok    " + text if good else "  FAIL  " + text + (": " + " ".join(str(why).split())[:600] if why else ""), flush=True)
    if not good and SCREEN:
        print("\n".join("        " + l.rstrip() for l in SCREEN.display if l.strip()), flush=True)
    return good


# ------------------------------------------------------------------------------- the lab

LAB = tempfile.mkdtemp(prefix="closer-lab.", dir="/tmp")
os.chmod(LAB, 0o755)
shutil.copy(os.path.join(HERE, "closer-lab.py"), LAB)
SCRIPT = LAB + "/closer-lab.py"
running = []


def ip(*args):
    return subprocess.run(["ip", *args], capture_output=True, text=True)


def client(*args):
    """One of the lab's programs that stays, once it says that it is ready."""
    p = subprocess.Popen(["python3", SCRIPT, *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return kept(p, args[0])


def kept(p, what):
    running.append(p)
    if p.stdout.readline().strip() != "ready":
        clean()
        sys.exit("the lab's %s didn't start" % what)
    return p


def once(*args, there=False, **env):
    """One that is over at once: what it counted."""
    cmd = (["ip", "netns", "exec", "cz-other"] if there else []) + ["python3", SCRIPT, *map(str, args)]
    r = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, **env))
    if r.returncode:
        clean()
        sys.exit("the lab's %s: %s" % (args[0], r.stderr[-300:]))
    return json.loads(r.stdout.strip().splitlines()[-1])


def stop(p):
    """End one of them: what it counted."""
    p.terminate()
    out = p.communicate()[0]
    running.remove(p)
    return json.loads(out.strip().splitlines()[-1]) if out.strip() else {}


def clean():
    for p in running[:]:
        p.kill()
        p.wait()
    ip("netns", "del", "cz-other")
    ip("link", "del", "cz0")
    shutil.rmtree(LAB, ignore_errors=True)


def workers(pid):
    """The processes that this panel has read packets."""
    found = []
    for p in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open("/proc/%s/stat" % p) as f:
                name, rest = f.read().rsplit(")", 1)
            with open("/proc/%s/cmdline" % p, "rb") as f:
                if rest.split()[1] == str(pid) and rest.split()[0] != "Z" and b"capture-worker" in f.read():
                    found.append(int(p))
        except OSError:
            pass
    return found


# ------------------------------------------------------------------------------- the panel

class Panel:
    def __init__(self, cols, rows):
        global SCREEN
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", HOME=LAB, CTRLPANEL_MOTION="off")
            os.environ.pop("NO_COLOR", None)
            os.execv(CP, [CP])
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.screen = SCREEN = pyte.Screen(cols, rows)
        self.stream = pyte.ByteStream(self.screen)
        self.keys = Keys(self.pid, self.fd, self.pump)

    def pump(self, t):
        end = time.time() + t
        while time.time() < end:
            if select.select([self.fd], [], [], 0.05)[0]:
                try:
                    self.stream.feed(os.read(self.fd, 1 << 16))
                except OSError:
                    return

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

    def words(self):
        """What the box on top says, in one line: a sentence there goes over several."""
        found = self.row("│ +◆  ")
        if not found:
            return ""
        top, line = found
        left = line.rindex("│", 0, line.index("◆  "))
        right = line.index("│", left + 1)
        return re.sub(r"[\s█║▲▼▀▄]+", " ", " ".join(l[left + 1:right] for l in self.screen.display[top:]))

    def until(self, what, t=60):
        """Until the screen has it (a regex, or a question); the time is only for a panel that is stuck."""
        end = time.time() + t
        while True:
            found = what() if callable(what) else self.row(what)
            if found or time.time() > end:
                return found
            self.pump(0.3)

    def colour(self, y, word):
        x = self.screen.display[y].index(word)
        return {self.screen.buffer[y][i].fg for i in range(x, x + len(word))}

    def step(self, k, what, t=15):
        """One key, and what it changes (a question): only then the next, or a slow panel gets too many."""
        before = what()
        self.key(k)
        return self.until(lambda: what() != before, t)

    def page(self, name):
        """A page of Network, through v."""
        marked = lambda: "".join(re.findall(r"▸ (.+?) *│", self.text())[:1])
        for _ in range(40):
            if marked() == name:
                return True
            self.step("v", marked, 60)
        return False

    def network(self, name):
        self.until("Dashboard")
        self.key("6")
        self.until("├ ▸ ")
        return self.page(name)

    def only(self, words):
        """The filter, anew."""
        self.key("\x1b", "/", words, "\r")

    def boxed(self):
        """All of a box, however long it is."""
        seen, middle = self.words(), lambda: self.screen.display[4:-4]
        for _ in range(40):
            if not self.step("\x1b[B", middle, 1.5):
                break
            seen += " " + self.words()
        return seen

    def head(self):
        found = self.row("PROGRAM")
        return found[1] if found else ""

    def title(self):
        found = self.row(r"┌? ?Connections · ")
        return found[1] if found else ""

    def quit(self):
        """q: "" once it has ended as it should, else what became of it."""
        self.key("q")
        end, done, status = time.time() + 60, 0, 1
        while not done and time.time() < end:
            self.pump(0.2)
            done, status = os.waitpid(self.pid, os.WNOHANG)
        if not done:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        os.close(self.fd)
        return "" if done and status == 0 else "still there after a minute" if not done else "wait status %d" % status


def programs(pid):
    """The eBPF programs that a process holds (proc_pid_fdinfo(5))."""
    found = set()
    for n in os.listdir("/proc/%s/fdinfo" % pid):
        try:
            with open("/proc/%s/fdinfo/%s" % (pid, n)) as f:
                found.update(map(int, re.findall(r"^prog_id:\s*(\d+)", f.read(), re.M)))
        except OSError:
            pass
    return found


def closer(p):
    """s, its form as it stands, Enter: until the list looks closer. The eBPF programs that the panel has then."""
    p.key("s")
    p.until("◆  Look closer")
    p.key("\r")
    p.until(lambda: "looking closer since" in p.title())
    p.until(lambda: workers(p.pid))
    return programs(p.pid)


def wide(hooked):
    print("== the form, and what it begins", flush=True)
    p = Panel(150, 45)
    check(p.network("Connections") and p.until(r"│ PROGRAM +REMOTE +STATE +↓/S"), "Connections, with its columns")
    check("NAME" not in p.head() and not workers(p.pid), "as long as nobody asks for more: no names, and nothing that reads packets")
    p.key("s")
    check(p.until("◆  Look closer") and p.until("Read packets"), "s: a form")
    flat = p.words()
    # (each field says what it does while it is the one to be filled in)
    for _ in range(2):
        p.step("\t", p.words)
        flat += p.words()
    want = ["Read packets", "Interface", "any: every interface", "Ask the kernel who", "packet socket", "eBPF program (24 instructions)", "cp_c2_sockfilter", "cp_rootkit_bpf", "cpb_rootkit_bpf", "system log has start and end", "A detection agent may report both", "s stops it; so does leaving the page for two minutes"]
    check(not [w for w in want if w not in flat], "it says what it does, costs and leaves behind", [w for w in want if w not in flat])
    # both off
    p.key(" ", "\x1b[Z", "\x1b[Z", " ", "\r")
    check(p.until("Nothing to do: read packets, ask the kernel, or both") and not workers(p.pid), "with neither ticked: nothing to do, and it says so")
    p.key("\x1b")
    p.until(lambda: not p.row("◆  Look closer"))
    loaded = closer(p)
    check(len(workers(p.pid)) == 1, "Enter begins it: the title says since when, and one process reads packets", workers(p.pid))
    # (where it reads them, and the program's number, only where nothing that is missing needs the room)
    m = re.search(r"looking closer since \d\d:\d\d(?: on every interface(?:, eBPF program (\d+))?)?(?= [·─])", p.title())
    if hooked:
        check(m and 1 <= len(loaded) <= 3 and (not m.group(1) or int(m.group(1)) in loaded), "the panel holds the programs by which the kernel says who makes each socket: %s" % sorted(loaded), p.title())
    else:
        check(m and not loaded and re.search("short-lived programs aren't named|short ones unnamed", p.title()), "and that short-lived programs aren't named", p.title())

    print("== names and rows", flush=True)
    held = {
        "tls": client("tls", OTHER + "20", 7443, "www.closer.test", 3600),
        "quic": client("quic", OTHER + "22", 443, "one.closer.test", 1, 3600),
        "http": client("http", OTHER + "23", 8081, "shop.closer.test", 3600),
        "junk": client("junk", "udp", OTHER + "27", 443, 3600),
        "udp": client("steady", OTHER + "28", 7003, 500, 3600),
    }
    once("dns", OTHER + "24", "a1.closer.test")
    p.only("host:10.93.0.0/24 is:out")
    line = r"[│▌ ]python3 +10\.93\.0\.%s +(open|idle|closed) "
    # (a "!" where a login goes in the clear)
    rows = {"TLS": (line % "20:7443", " TLS +www.closer.test "), "QUIC": (line % "22:443", " QUIC +one.closer.test "), "HTTP": (line % "23:8081", " HTTP! +shop.closer.test "), "DNS": (r" 10\.93\.0\.24:53 ", " DNS +a1.closer.test "), "QUIC?": (line % "27:443", r" QUIC\? ")}
    for what, (end, name) in rows.items():
        check(p.until(lambda: (lambda r: r and re.search(name, r[1]))(p.row(end))), "%s: its row with protocol and name" % what, p.row(end))
    check(re.search(r"PROTO +NAME ", p.head()), "NAME stands after PROTO", p.head())
    found = p.row(line % "23:8081")
    check(found and p.until(lambda: p.colour(p.row(line % "23:8081")[0], "HTTP") == {YELLOW}), "a login in the clear: its protocol is yellow", found)
    if hooked:
        gone = once("crowd", "tcp", OTHER + "12", 7000, 5, 5)
        p.only("dst:10.93.0.12 state:closed")
        names = lambda: [r for t in gone for r in [p.row(r'[│▌ ]("%s"|%s|python3) +10\.93\.0\.12:7000 +closed ' % (t["name"], t["name"]))] if r]
        check(p.until(lambda: len(names()) == 5 and re.search(r"5 of \d+", p.title())), "five clients that were gone at once: each has its program, in quotes where it is only what it called itself")

    print("== boxes", flush=True)
    p.only("dst:10.93.0.20")
    p.until(line % "20:7443")
    p.key("\r")
    p.until("◆  ")
    box = p.boxed()
    want = ["Name www.closer.test, as the client asked for it (TLS)", "Protocol TLS over TCP", "Process %d (python3)" % held["tls"].pid, "Program by the ", "Seen in the kernel's tables and its packets on cz0 (large ones aren't read)", "RFC 8446"]
    check(not [w for w in want if w not in box], "Enter on the TLS one: name, protocol, program and how each is known", ([w for w in want if w not in box], box))
    p.key("\x1b")
    p.only("dst:10.93.0.23")
    p.until(line % "23:8081")
    p.key("\r")
    p.until("◆  ")
    box = p.boxed()
    check("Name shop.closer.test, as the request named it (HTTP)" in box and re.search(r"Protocol HTTP over TCP: .*login in the clear", box) and "anari" not in box, "HTTP: the site, that a login goes in the clear, and no word of the request", box)
    p.key("\x1b")
    p.only("dst:10.93.0.27")
    p.until(line % "27:443")
    p.key("\r")
    p.until("◆  ")
    box = p.boxed()
    check("port 443 is used for QUIC, but nothing in its packets says that this is QUIC" in box and "Received 0 bytes, counted from its packets" in box and "Sent 40 bytes, counted from its packets" in box, "QUIC?: a guess says that it is one; and UDP's 40 bytes are counted", box)
    p.key("\x1b")

    print("== who tried ports", flush=True)
    with open("/sys/class/net/cz0/address") as f:
        mac = f.read().strip()
    door = client("serve", 7000)
    p.only("host:10.93.0.77")
    p.key("t")
    check(p.until("nobody has tried a port here in vain since"), "t before anybody did: nobody has")
    once("knock", "10.93.0.77", OTHER + "1", "cz1", 300, 7000, there=True, LAB_MAC=mac)
    # (as much of it as the title has room for)
    check(p.until(lambda: re.search("10.93.0.77 tried 301 ports here|301 ports tried", p.title())), "300 closed ports asked for, and 40 half connections to an open one: the title says so")
    check(not p.row(r"10\.93\.0\.77:\d+ +(open|new|failed|closed)"), "none of it is a row")
    p.key("t")
    check(p.until("◆  Who tried ports here") and p.row(r"10\.93\.0\.77 +301 ports in 340 packets, ") and "a sender's address can be forged" in p.words(), "t: their box, with 301 ports in 340 packets", p.text())
    p.key("\x1b")
    stop(door)

    print("== Traffic", flush=True)
    udp = held.pop("udp")
    check(p.page("Traffic") and p.until(r"│ PROGRAM +PID +↓/S +↑/S +RECEIVED") and re.search(r"UDP counted since \d\d:\d\d", p.text()) and "UDP's bytes are counted from its packets" in p.text(), "Traffic says since when UDP is counted")
    p.key("/", str(udp.pid), "\r")
    of = lambda: (lambda r: re.search(r"python3 +%d +(\S+) +(\S+) +([\d.]+ \S+) +([\d.]+ \S+) " % udp.pid, r[1]) if r else None)(p.row(r"python3 +%d " % udp.pid))
    check(p.until(lambda: of() and re.match(r"[\d.]+K$", of().group(1)) and re.match(r"[\d.]+K$", of().group(2))), "a program that sends UDP and receives it: both move", p.row(str(udp.pid)))
    first = of() and of().groups()[2:]
    check(first and p.until(lambda: of() and all(a != b for a, b in zip(of().groups()[2:], first))), "and its sums grow", first)
    p.key("o")
    check(p.until("▸ Connections") and p.until(r" 10\.93\.0\.28:7003 +open "), "o: its connection, whose socket has no other end for the kernel")
    count = stop(udp)
    p.until(r" 10\.93\.0\.28:7003 +closed ")
    size = lambda n: re.search(r"\(%d bytes\), counted from its packets" % n, box)
    # (a box is of the moment it was opened, and the last packets are told of up to a second after the close)
    for _ in range(20):
        p.key("g", "\r")
        p.until("◆  ")
        box = p.boxed()
        p.key("\x1b")
        if size(count["sent"]):
            break
        p.pump(1)
    check(size(count["sent"]) and size(count["received"]) and "none: UDP doesn't measure it" in box, "closed: its box has the %s bytes it sent and the %s it received" % (count["sent"], count["received"]), box)
    p.key("\x1b")

    print("== s again, and two minutes without anybody", flush=True)
    p.only("host:10.93.0.0/24 is:out")
    old = workers(p.pid)
    p.key("s")
    check(p.until("not looking closer any more") and p.until(lambda: not workers(p.pid)) and p.until(lambda: "looking closer" not in p.title()), "s: it ends, and so does the process that read packets")
    check(p.until(line % "20:7443") and p.until(lambda: not any(map(is_loaded, loaded))), "the list goes on, and the kernel has no program of it any more")
    again = closer(p)
    new = workers(p.pid)
    check(new and new != old, "s and Enter: it begins anew")
    p.key("1")
    p.until("Dashboard")
    # (the kernel lets go of a program a moment after it was taken down)
    check(p.until(lambda: not workers(p.pid), 400) and p.until(lambda: not any(map(is_loaded, again))), "nobody looks at the list for two minutes: it ends by itself")
    p.network("Connections")
    check(p.until(lambda: re.search(r"(the closer look ended at|closer till) \d\d:\d\d", p.title())) and not workers(p.pid), "back on the page: it says when that was, and doesn't begin again by itself", p.title())
    left = p.quit()
    check(not left, "q ends the panel", left)
    for h in held.values():
        stop(h)


def is_loaded(program):
    """bpf(2), BPF_PROG_GET_FD_BY_ID."""
    import ctypes, platform
    attr = ctypes.create_string_buffer(struct.pack("=I", program).ljust(128, b"\0"))
    fd = ctypes.CDLL(None).syscall({"x86_64": 321, "aarch64": 280}[platform.machine()], 13, attr, 128)
    if fd >= 0:
        os.close(fd)
    return fd >= 0


def narrow(hooked):
    print("== 80x24", flush=True)
    p = Panel(80, 24)
    check(p.network("Connections") and p.until("PROGRAM"), "Connections")
    p.key("s")
    check(p.until("◆  Look closer") and p.until("Read packets") and p.until("Ask the kernel who"), "the form fits")
    p.key("\r")
    check(p.until(lambda: "looking closer" in p.text() or "UDP" in p.title()) and p.until(lambda: workers(p.pid)), "it begins")
    held = client("quic", OTHER + "22", 443, "one.closer.test", 1, 3600)
    p.only("dst:10.93.0.22")
    p.until(r"10\.93\.0\.22:443")
    for _ in range(12):
        if "NAME" in p.head():
            break
        p.step("\x1b[C", p.head)
    check(p.until("one.closer.test"), "the arrow key brings NAME, and one.closer.test in it")
    p.key("\r")
    p.until("◆  ")
    box = p.boxed()
    check("one.closer.test, as the client asked for it (QUIC)" in box and "Protocol QUIC over UDP" in box, "and its box says it all", box)
    p.key("\x1b")
    # a capture beside it, with a process of its own
    p.page("Capture")
    p.key("s")
    p.until("◆  Capture packets")
    p.key("\r")
    check(p.until(r"╭ .*\d packets · \S capturing") and p.until(lambda: len(workers(p.pid)) == 2), "Capture's title says that it captures", p.text())
    p.key("s")
    check(p.until(r"╭ .*\d packets · done \(stopped\)") and p.row("s  capture packets"), "s: and that it is done", p.text())
    left = p.quit()
    check(not left and not workers(p.pid), "q ends it, and the processes that read packets", left)
    stop(held)


def capture():
    print("== Capture: what a packet's box holds back", flush=True)
    # (wide enough for the column that says what is in a packet)
    p = Panel(200, 50)
    check(p.network("Capture") and p.until(r"Capture packets on an interface \(s: start\)"), "Capture")
    p.key("s")
    p.until("Interface")
    # a filter, and no end but s
    p.key("\t", "tcp port 8081", "\t", *["\x7f"] * 6, "0", "\r")
    check(p.until("capturing"), "s and a filter: it captures")
    once("http", OTHER + "23", 8081, "shop.closer.test")
    line = r"POST /KanariPath/x\?\.\.\. HTTP/1\.1"
    check(p.until(line) and "KanariToken" not in p.text() and "KanariPw" not in p.text(), "the request is in the list, and ends at its ?")
    p.key("s")
    p.until("done")
    p.key("/", "POST", "\r")
    p.until(lambda: len(re.findall(line, p.text())) >= 1)
    p.key("g", "\r")
    check(p.until("◆  ") and p.until("Show all bytes"), "Enter: its box offers to show all bytes")
    box = p.boxed()
    m = re.search(r"(\d+) byte\(s\) more aren't shown: HTTP can hold passwords and tokens, [^.]*\. a shows all", box)
    check(m and int(m.group(1)) > 300 and re.search(line, box) and not re.search(r"KanariToken|KanariPw|KanariCookie|S2FuYXJpVXNlcjpLYW5hcmlQdw", box), "%s bytes are held back, and it says why" % (m and m.group(1)), box)
    p.key("a")
    check(p.until(r"POST /KanariPath/x\?token=KanariToken&q=KanariQuery HTTP/1\.1") or p.until("All of it is shown, as asked for", 1), "a: the whole request line")
    box = p.boxed()
    dump = "".join(re.findall(r"[0-9a-f]{4} (?:[0-9a-f]{2} )+(\S+)", box)) + box
    check("All of it is shown, as asked for" in box and "aren't shown" not in box and "KanariToken" in dump, "and all of its bytes", box)
    # back to the first box, and out of it
    p.key("\x1b", "\x1b")
    left = p.quit()
    check(not left, "q ends it", left)


ip("netns", "del", "cz-other")
ip("link", "del", "cz0")
try:
    ip("netns", "add", "cz-other")
    ip("-n", "cz-other", "link", "set", "lo", "up")
    ip("link", "add", "cz0", "type", "veth", "peer", "name", "cz1", "netns", "cz-other")
    ip("addr", "add", "10.93.0.1/24", "dev", "cz0")
    for n in (2, 12, 20, 22, 23, 24, 27, 28):
        ip("-n", "cz-other", "addr", "add", "10.93.0.%d/24" % n, "dev", "cz1")
    ip("link", "set", "cz0", "up")
    ip("-n", "cz-other", "link", "set", "cz1", "up")
    ip("neigh", "add", "10.93.0.77", "lladdr", "02:00:00:00:00:77", "dev", "cz0", "nud", "permanent")
    kept(subprocess.Popen(["ip", "netns", "exec", "cz-other", "python3", SCRIPT, "serve"], stdout=subprocess.PIPE, text=True), "serve")
    # can the kernel say here who makes a socket?
    r = subprocess.run([CP, "net", "connections", "watch", "hook", "seconds", "2"], capture_output=True, text=True)
    hooked = "eBPF program" in r.stderr
    if not hooked:
        why = "".join(re.findall(r"doesn't note who makes each socket: (.*)", r.stderr)[:1])
        inside = os.readlink("/proc/self/ns/pid") != "pid:[4026531836]"
        check(inside and why.startswith("not from inside a container (a PID namespace)"), "who makes each socket can't be asked here: " + why)
        left_out.append("who makes a socket: this runs in a PID namespace")
    wide(hooked)
    narrow(hooked)
    capture()
finally:
    SCREEN = None
    clean()
print("%d passed, %d failed%s" % (passed, failed, " (left out: %s)" % "; ".join(left_out) if left_out else ""))
sys.exit(1 if failed else 0)
