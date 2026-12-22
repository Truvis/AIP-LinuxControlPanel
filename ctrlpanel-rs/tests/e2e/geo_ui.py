#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""GeoIP and WHOIS in the panel, driven through a terminal: a capture file with public,
private and documentation addresses opened in Network › Capture; the WHERE columns of the
conversations and hosts, a packet's places; w on a public host (the registry's record, with its
GeoIP place and the DB-IP credit), on a private one (answered here: strace shows no curl), on a
name (the domain's record); G, the databases form, and its download; Network › Connections with
its WHERE column and w; then with no database, and as nobody.

    python3 tests/e2e/geo_ui.py BINARY

Root, with pyte (or /work/pylib), strace and setpriv, and HTTPS to the registries and to
download.db-ip.com. It moves /var/lib/ctrlpanel-net/geoip aside for a while and puts it back."""
import fcntl, os, pty, re, select, shutil, socket, struct, subprocess, sys, termios, threading, time
sys.path.insert(0, "/work/pylib")
import pyte
CP = os.path.abspath(sys.argv[1])
ROWS, COLS = 50, 220
GEO = "/var/lib/ctrlpanel-net/geoip"
passed = failed = 0
SCR = None
def ok(m):
    global passed; passed += 1; print("  ok   ", m)
def bad(m):
    global failed; failed += 1; print("  FAIL ", m)
    if SCR:
        t = "\n".join(l.rstrip() for l in SCR.display if l.strip())
        print(t[:1500] + "\n  [...]\n" + t[-2500:] if len(t) > 4000 else t)
def check(cond, m):
    (ok if cond else bad)(m)

# a capture file: Ethernet frames between this machine (192.168.1.10) and public, private and
# documentation addresses, and a DNS query for example.com
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return (~s) & 0xffff
def ip4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return b"\x08\x00", h + payload
def ip6(src, dst, nh, payload):
    return b"\x86\xdd", struct.pack("!IHBB16s16s", 6 << 28, len(payload), nh, 64, socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)) + payload
def tcp(sp, dp, flags, data=b""):
    return struct.pack("!HHIIBBHHH", sp, dp, 1, 0, 0x50, flags, 65535, 0, 0) + data
def udp(sp, dp, data):
    return struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data
dnsq = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
frames = [
    ip4("192.168.1.10", "1.1.1.1", 17, udp(40001, 53, dnsq)),
    ip4("192.168.1.10", "8.8.8.8", 6, tcp(40002, 443, 0x02)),
    ip4("8.8.8.8", "192.168.1.10", 6, tcp(443, 40002, 0x12)),
    ip4("192.168.1.10", "8.8.8.8", 6, tcp(40002, 443, 0x18, b"\x17\x03\x03\x00\x05hello")),
    ip4("192.168.1.10", "193.0.6.139", 6, tcp(40003, 443, 0x02)),
    ip4("10.0.0.5", "192.168.1.10", 6, tcp(22, 50000, 0x18, b"SSH-2.0-OpenSSH_9.2\r\n")),
    ip6("2001:db8::1", "2001:4860:4860::8888", 6, tcp(40004, 443, 0x02)),
]
with open("/tmp/geo-ui.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, (et, pkt) in enumerate(frames):
        fr = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + et + pkt
        f.write(struct.pack("<IIII", 1766400000 + i, 0, len(fr), len(fr)) + fr)
os.chmod("/tmp/geo-ui.pcap", 0o644)

def session(user, trace=None):
    global SCR
    pid, fd = pty.fork()
    if pid == 0:
        home = "/tmp/geo-ui-home-" + user
        os.environ.update(TERM="xterm-256color", LANG="C.UTF-8", HOME=home)
        os.makedirs(home, exist_ok=True)
        if user == "nobody":
            os.chown(home, 65534, 65534)
            # a CA bundle for a TLS-intercepting proxy that only root may read: a copy nobody can
            for v in ("CURL_CA_BUNDLE", "SSL_CERT_FILE"):
                if os.environ.get(v, "").startswith("/root/"):
                    shutil.copy(os.environ[v], "/tmp/geo-ui-ca.crt")
                    os.chmod("/tmp/geo-ui-ca.crt", 0o644)
                    os.environ[v] = "/tmp/geo-ui-ca.crt"
        argv = [CP]
        if trace:
            argv = ["/usr/bin/strace", "-f", "-qq", "-e", "trace=execve", "-o", trace] + argv
        if user == "nobody":
            argv = ["/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"] + argv
        os.execv(argv[0], argv)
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
            if (s.search(text()) if hasattr(s, "search") else s in text()): return True
        return False
    def to_sub(n):
        pump(6)
        key("6", 2)
        for _ in range(n):
            key("v", 0.25)
    def pick(word):
        key("/", 0.4); key(word, 0.4); key("\r", 0.8)
    return pump, text, key, wait_for, to_sub, pick, scr

def curls(path):
    try:
        return sum(1 for l in open(path) if re.search(r'execve\("[^"]*/curl".* = 0$', l))
    except FileNotFoundError:
        return -1

print("== as root, with DB-IP's databases")
check(os.path.exists(GEO + "/dbip-country-lite.mmdb"), "the databases are in " + GEO)
pump, text, key, wait_for, to_sub, pick, scr = session("root", "/tmp/geo-ui-strace.txt")
to_sub(21)
check(wait_for("Capture packets on an interface"), "Network › Capture")
key("o", 1.5)
key("/tmp/geo-ui.pcap", 0.3)
key("\r", 3)
check(wait_for("done (the end of the file)", 8), "the capture file opened")
key("\x1b[B", 0.3)
key("\r", 1.5)
check(wait_for("Where") and "8.8.8.8: US AS15169 Google LLC" in text() and "192.168.1.10: private" in text(), "a packet's places: 8.8.8.8 US AS15169 Google LLC, 192.168.1.10 private")
key("\x1b", 0.8)
key("]", 1.2)
check(wait_for("Conversations ·") and "WHERE" in text(), "conversations: a WHERE column")
lines = scr.display
check(any("8.8.8.8:443" in l and "US AS15169 Google LLC" in l for l in lines), "the 8.8.8.8 conversation: US AS15169 Google LLC")
check(any("1.1.1.1:53" in l and "AU AS13335" in l for l in lines), "the DNS one: AU AS13335 (Cloudflare)")
check(any("193.0.6.139:443" in l and "NL AS3333" in l for l in lines), "193.0.6.139: NL AS3333 (RIPE NCC)")
check(any("10.0.0.5:22" in l and "private" in l for l in lines), "the SSH one, both ends private: private")
check(any("2001:4860:4860::8888" in l and "AS15169" in l for l in lines), "IPv6: 2001:4860:4860::8888 AS15169 (the far end, not the documentation address)")
key("]", 1.2)
key("]", 1.2)
check(wait_for("Hosts ·") and "WHERE" in text(), "hosts: a WHERE column")
check(any(re.search(r"│▌? ?8\.8\.8\.8 ", l) and "US AS15169 Google LLC" in l for l in scr.display) and any("2001:db8::1" in l and "documentation" in l for l in scr.display), "8.8.8.8 placed; 2001:db8::1 named documentation")
# w on a public host: the registry's record, with the GeoIP place and the credit
pick("8.8.8.8")
key("w", 0.5)
check(wait_for("WHOIS 8.8.8.8", 30), "w on 8.8.8.8: the WHOIS popup")
t = text()
check("GOGL" in t and "network-abuse@google.com" in t, "ARIN's record: GOGL, network-abuse@google.com")
check("US AS15169 Google LLC" in t and "DB-IP" in t, "its GeoIP place first, with the DB-IP credit")
check("rdap.arin.net" in t, "the server that answered: rdap.arin.net")
key("\x1b", 0.8)
key("\x1b", 0.8)
n1 = curls("/tmp/geo-ui-strace.txt")
pick("10.0.0.5")
key("w", 0.5)
check(wait_for("WHOIS 10.0.0.5", 8) and "a private address" in text() and "not sent" in text(), "w on 10.0.0.5: a private address, not sent")
n2 = curls("/tmp/geo-ui-strace.txt")
check(n1 >= 1 and n2 == n1, f"no curl for the private one (curl ran {n1} time(s) before, {n2} after)")
key("\x1b", 0.8)
key("\x1b", 0.8)
key("[", 1.0)
check(wait_for("Names ·"), "names")
pick("example.com")
key("w", 0.5)
check(wait_for("WHOIS example.com", 30) and "EXAMPLE.COM" in text().upper() and "verisign" in text().lower(), "w on a name: the domain's record from Verisign")
key("\x1b", 0.8)
key("\x1b", 0.8)
# G: the databases form, then the download
key("G", 1.2)
check(wait_for("GeoIP databases") and "In use: country:" in text() and "download or update DB-IP Lite" in text() and "remove the panel's DB-IP copies" in text(), "G: the databases form says which are in use, offers a download and a removal")
key("\r", 1)
check(wait_for("IP geolocation by DB-IP, CC BY 4.0", 120), "the download: both databases replaced, credited")
check(os.stat(GEO + "/dbip-asn-lite.mmdb").st_mode & 0o777 == 0o644 and not [f for f in os.listdir(GEO) if f.startswith(".")], "0644, no temporary files left")
for b in ("Some(", "Err(", "panicked", "\ufffd", "\x1b["):
    if b in text():
        bad(f"{b!r} on the screen")
key("q", 1)

print("== Network › Connections")
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", 47123)); srv.listen()
cli = socket.create_connection(("127.0.0.1", 47123)); acc, _ = srv.accept()
pump, text, key, wait_for, to_sub, pick, scr = session("root")
to_sub(2)
check(wait_for("WHERE"), "Connections: a WHERE column")
check(any("127.0.0.1:47123" in l and "loopback" in l for l in scr.display), "the loopback connection: loopback")
pick("47123")
key("w", 0.5)
check(wait_for("WHOIS 127.0.0.1", 8) and "not sent" in text(), "w: the remote end, a loopback address, not sent")
key("\x1b", 0.8)
key("q", 1)
cli.close(); acc.close(); srv.close()

print("== with no database")
shutil.move(GEO, GEO + ".aside")
try:
    out = subprocess.run([CP, "net", "geoip", "8.8.8.8", "10.0.0.1"], capture_output=True, text=True)
    check("not in the databases" in out.stdout and "private" in out.stdout and "net geoip update" in out.stderr, "net geoip: 8.8.8.8 not placed, 10.0.0.1 private, and how to get a database")
    pump, text, key, wait_for, to_sub, pick, scr = session("root")
    to_sub(21)
    key("o", 1.5); key("/tmp/geo-ui.pcap", 0.3); key("\r", 3)
    key("]", 1.2); key("]", 1.2); key("]", 1.2)
    check(wait_for("Hosts ·") and not any("Google" in l for l in scr.display) and any("10.0.0.5" in l and "private" in l for l in scr.display), "hosts: no place for 8.8.8.8, private still named")
    key("G", 1.2)
    check(wait_for("No database is in use"), "G: no database is in use")
    key("\x1b", 0.8)
    key("q", 1)
finally:
    shutil.rmtree(GEO, ignore_errors=True)
    shutil.move(GEO + ".aside", GEO)

print("== as nobody")
pump, text, key, wait_for, to_sub, pick, scr = session("nobody")
to_sub(21)
key("o", 1.5); key("/tmp/geo-ui.pcap", 0.3); key("\r", 3)
key("]", 1.2); key("]", 1.2); key("]", 1.2)
check(wait_for("Hosts ·") and any(re.search(r"│▌? ?8\.8\.8\.8 ", l) and "Google" in l for l in scr.display), "as nobody: the databases are read (0644)")
pick("1.1.1.1")
key("w", 0.5)
check(wait_for("WHOIS 1.1.1.1", 30) and "APNIC" in text(), "w as nobody: APNIC's record (its cache in the user's home)")
key("\x1b", 0.8); key("\x1b", 0.8)
key("G", 1.5)
check("needs root" in text(), "G as nobody: downloading needs root")
key("\x1b", 1)
key("q", 1)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
