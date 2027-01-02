#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Servers and clients for e2e-closer.sh and closer_ui.py: what the kernel alone doesn't tell of. Clients that
are gone at once, each a process of its own; and connections whose bytes say what they are.

    closer-lab.py serve [PORT...]            the servers (below), or those of these ports, until SIGTERM
    closer-lab.py crowd KIND ADDR PORT N AT  N clients, each a process that names itself, does one thing and is gone,
                                             AT at a time, every second one as uid 65534. KIND: udp (connected),
                                             sendto, tcp, or refused (TCP to a closed port)
    closer-lab.py many ADDR PORT N           N TCP connections of one process, one after the other
    closer-lab.py tls ADDR PORT NAME [KEEP]  a TLS connection for the site NAME; where OpenSSL allows it without a
                                             certificate, up to an answer inside
    closer-lab.py pieces ADDR PORT NAME [KEEP]  a ClientHello of 1,800 bytes in three pieces
    closer-lab.py quic ADDR PORT NAME [1|2|long] [KEEP]  a QUIC client's first packets, version 1 or 2; "long": the
                                             ClientHello in two of them, the end first. Nobody answers
    closer-lab.py http ADDR PORT NAME [KEEP] a request full of secrets, and its answer
    closer-lab.py dns ADDR NAME [tcp]        a question, and its answer
    closer-lab.py talk WHAT ADDR [KEEP]      a conversation in one of the protocols of TALKS, by ADDR's server
    closer-lab.py junk tcp|udp ADDR PORT [KEEP]  40 bytes that are no protocol's
    closer-lab.py steady ADDR PORT EACH KEEP one UDP socket that isn't connected: a datagram of EACH bytes, and as many
                                             back, every fifth of a second
    closer-lab.py reused ADDR PORT           a program that has a UDP port for a moment and says nothing, and right after
                                             it another one that sends from that port
    closer-lab.py twice ADDR PORT NAME NAME  two TLS connections from one port, the second right after the first was reset
    closer-lab.py knock FROM TO DEV N OPEN   N closed ports asked for by an address that nobody has, and 40 half
                                             connections to the port OPEN: written straight to the link DEV
    closer-lab.py forge FROM PORT TO PORT N [NAME]  N datagrams with a sender of our choice, as root in a container can
                                             send them; with NAME DNS questions for it
    closer-lab.py proof                      its own AES, GCM and QUIC keys against the examples of RFC 9001

KEEP: seconds that the connection stays, less at SIGTERM; it prints "ready" once everything has been said. What was
sent and received stands in the last line, as JSON. Python 3.6 or later, nothing else.

The servers: 7000 (TCP) and 7003 (UDP) answer with as many bytes as asked for; 53 (both) DNS; 8081 HTTP; 7443 TLS;
443, 9443 and 4433 (TCP and UDP) take everything and never answer; every conversation of TALKS on its own port; 7999
stays closed. Every secret in what they say holds the word Kanari."""
import base64, binascii, ctypes, hashlib, hmac, json, os, random, signal, socket, ssl, struct, sys, threading, time

told = threading.Event()
SECRET = "Kanari"
# what the lab's DNS says of every name
FAR = "10.93.0.78"


def stay(seconds):
    print("ready", flush=True)
    told.wait(seconds)


# --------------------------------------------------------------------------------- recorded conversations

def hexed(s):
    return binascii.unhexlify(s.replace(" ", ""))


def named(size, *parts):
    """A MySQL or MQTT message whose length depends on its secrets."""
    body = b"".join(parts)
    return size(len(body)) + body


def ntp(first, rest):
    return struct.pack("!BBbb", first, 2 if rest else 0, 6, -23) + rest.ljust(44, b"\0")


# what an address says, "c" the client and "s" the server, with the port of the server: from real programs
# (MySQL 8.4, PostgreSQL 18, Redis 8, Mosquitto 2, vsftpd 3, net-snmp, coturn 4.6, WireGuard, OpenVPN 2.6, Transmission),
# their names and passwords replaced
MQTT = b"\0\x04MQTT\x04\xc2\0\x3c" + b"\0\x0cKanariClient" + b"\0\x0aKanariUser" + b"\0\x08KanariPw"
MYSQL = (hexed("8da2bf19 00000001 08") + b"\0" * 23 + b"KanariUser\0\x20" + hexed("900e97a7998ddd6acd4e7f81aa77252e39f9ba4b108a07ea85f6c9566110b268") + b"KanariBase\0caching_sha2_password\0")
POSTGRES = b"\0\x03\0\0user\0KanariUser\0database\0KanariBase\0application_name\0psql\0\0"
COMMUNITY = b"\x04\x0fKanariCommunity"
TALKS = {
    "ssh": ("tcp", 7022, [("s", b"SSH-2.0-OpenSSH_9.9\r\n"), ("c", b"SSH-2.0-OpenSSH_9.6p1 Debian\r\n")]),
    "mysql": ("tcp", 7306, [
        ("s", hexed("4a0000000a382e342e3133000b0000000a5b737161342f4200ffffff0200ffdf15000000000000000000003401045c7c6204155a25345700") + b"caching_sha2_password\0"),
        ("c", named(lambda n: struct.pack("<I", n | 1 << 24), MYSQL)), ("s", hexed("0200000201 03")), ("s", hexed("07000003000000024000 0000")),
        ("c", named(lambda n: struct.pack("<I", n), b"\x03select 'KanariQuery'"))]),
    "postgresql": ("tcp", 7432, [
        ("c", struct.pack("!I", len(POSTGRES) + 4) + POSTGRES), ("s", hexed("520000000c 00000005 766166b7")), ("c", b"p\0\0\0\x28md5" + b"KanariHash".ljust(32, b"0") + b"\0"),
        ("s", hexed("5200000008 00000000 5a00000005 49")), ("c", b"Q\0\0\0\x19select KanariQuery;\0")]),
    "redis": ("tcp", 7379, [("c", b"*2\r\n$4\r\nAUTH\r\n$8\r\nKanariPw\r\n"), ("s", b"+OK\r\n"), ("c", b"*3\r\n$3\r\nset\r\n$9\r\nKanariKey\r\n$11\r\nKanariValue\r\n"), ("s", b"+OK\r\n")]),
    "mqtt": ("tcp", 7883, [("c", named(lambda n: bytes([0x10, n]), MQTT)), ("s", hexed("20020000")), ("c", b"\x82\x12\0\x01\0\x0dKanariTopic/#\0"), ("s", hexed("9003000100"))]),
    "ftp": ("tcp", 21, [("s", b"220 (vsFTPd 3.0.5)\r\n"), ("c", b"USER KanariUser\r\n"), ("s", b"331 Please specify the password.\r\n"), ("c", b"PASS KanariPw\r\n"), ("s", b"230 Login successful.\r\n")]),
    "bittorrent": ("tcp", 7881, [("c", b"\x13BitTorrent protocol" + b"\0" * 5 + b"\x10\0\x05" + b"KanariHash" * 2 + b"-TR4060-Kanari000000"), ("s", b"\x13BitTorrent protocol" + b"\0" * 5 + b"\x10\0\x05" + b"KanariHash" * 2 + b"-TR4060-Kanari111111")]),
    "snmp": ("udp", 161, [("c", hexed("3032020100") + COMMUNITY + hexed("a01c02047ea6f8ba020100020100300e300c06082b060102010101000500")), ("s", hexed("3044020100") + COMMUNITY + hexed("a22e02047ea6f8ba0201000201003020301e06082b06010201010100 0412") + b"KanariNamed a host")]),
    "stun": ("udp", 7478, [("c", hexed("000100002112a44206d4eef1c9e762c3ec5ea369")), ("s", hexed("0101000c2112a44206d4eef1c9e762c3ec5ea369002000080001f5be5e12a443"))]),
    "wireguard": ("udp", 7820, [
        ("c", hexed("010000003a5d1383df674b0bbb4551757d64e141e57a9d83369bb69097a25b1a2faacafda063b41641675e1c637042a675b0976fac9784a10cabd4a9481569160d8449ccaa89e8b176718b3f0c81f03c291899d16ae3dc796b8dc92bebe833254240ee5f06a048a1d98a77730490646807d6e51f907e42bce1112e1d1ddc99ccac0842c6") + b"\0" * 16),
        ("s", hexed("02000000dcf957b13a5d1383cb7292a935bf5be37a1b4caf3f05497b6710a71cae1355c26e9152266a354450b77a2d4b19a939710d104fc92903a8c4e3a3fa57c56b224c5d7f7ab19cff7bf2") + b"\0" * 16)]),
    "openvpn": ("udp", 7194, [("c", hexed("3898ccc30251db69900000000000")), ("s", hexed("40184654cfc75d6d4a010000000098ccc30251db699000000000"))]),
    "ntp": ("udp", 123, [("c", ntp(0x23, b"")), ("s", ntp(0x24, b"\0\0\0\x10\0\0\0\x10GPS\0" + hexed("ebf0c2d0 11111111") * 4))]),
    "ssdp": ("udp", 1900, [("c", b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:all\r\nMAN: \"ssdp:discover\"\r\nMX: 3\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: http://10.93.0.2/KanariPath\r\nUSN: uuid:Kanari\r\nEXT:\r\n\r\n")]),
    "netbios": ("udp", 137, [("c", hexed("4d0500100001000000000000 20") + b"ENEMEPEDELFDEFFCCACACACACACACACA" + hexed("0000200001")), ("s", hexed("4d0585000000000100000000 20") + b"ENEMEPEDELFDEFFCCACACACACACACACA" + hexed("0000200001 0003f480 0006 0000 0a5d0002"))]),
}


# --------------------------------------------------------------------------------- AES, GCM, QUIC

def doubled(x):
    return (x << 1 ^ (0x11b if x & 0x80 else 0)) & 0xff


def multiplied(a, b):
    r = 0
    while b:
        r, a, b = r ^ (a if b & 1 else 0), doubled(a), b >> 1
    return r


def sbox():
    """FIPS 197, 5.1.1: the inverse, then five of its rotations and 0x63."""
    out = []
    for x in range(256):
        i = next((y for y in range(256) if multiplied(x, y) == 1), 0)
        s = 0x63
        for n in range(5):
            s ^= (i << n | i >> (8 - n)) & 0xff
        out.append(s)
    return out


class Aes:
    S = None

    def __init__(self, key):
        Aes.S = Aes.S or sbox()
        w, r = [key[i:i + 4] for i in range(0, 16, 4)], 1
        for i in range(4, 44):
            t = w[-1]
            if i % 4 == 0:
                t, r = bytes(self.S[b] for b in t[1:] + t[:1]), doubled(r) if i > 4 else 1
                t = bytes([t[0] ^ r]) + t[1:]
            w.append(bytes(a ^ b for a, b in zip(w[i - 4], t)))
        self.keys = [b"".join(w[i:i + 4]) for i in range(0, 44, 4)]

    def block(self, b):
        s = [x ^ k for x, k in zip(b, self.keys[0])]
        for n in range(1, 11):
            s = [self.S[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if n < 10:
                m = []
                for c in range(0, 16, 4):
                    a = s[c:c + 4]
                    m += [doubled(a[i]) ^ doubled(a[(i + 1) % 4]) ^ a[(i + 1) % 4] ^ a[(i + 2) % 4] ^ a[(i + 3) % 4] for i in range(4)]
                s = m
            s = [x ^ k for x, k in zip(s, self.keys[n])]
        return bytes(s)


def gcm(key, nonce, plain, extra):
    """SP 800-38D 7.1, with a nonce of 12 bytes: the text encrypted, then its tag."""
    aes = Aes(key)
    stream = b"".join(aes.block(nonce + struct.pack("!I", i + 2)) for i in range((len(plain) + 15) // 16))
    out = bytes(a ^ b for a, b in zip(plain, stream))
    h, y = int.from_bytes(aes.block(b"\0" * 16), "big"), 0
    pad = lambda b: b + b"\0" * (-len(b) % 16)
    data = pad(extra) + pad(out) + struct.pack("!QQ", len(extra) * 8, len(out) * 8)
    for i in range(0, len(data), 16):
        x, v = y ^ int.from_bytes(data[i:i + 16], "big"), h
        y = 0
        for bit in range(127, -1, -1):
            if x >> bit & 1:
                y ^= v
            v = v >> 1 ^ (0xe1 << 120 if v & 1 else 0)
    return out + bytes(a ^ b for a, b in zip(y.to_bytes(16, "big"), aes.block(nonce + b"\0\0\0\x01")))


def expand(secret, label, size):
    """HKDF-Expand-Label (RFC 8446 7.1), of one block."""
    label = b"tls13 " + label
    return hmac.new(secret, struct.pack("!HB", size, len(label)) + label + b"\0\x01", hashlib.sha256).digest()[:size]


# version: its number, the salt, the first byte of an Initial, the label's prefix (RFC 9001 5.2, RFC 9369 3)
QUIC = {
    1: (1, hexed("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), 0xc3, b"quic "),
    2: (0x6b3343cf, hexed("0dede3def700a6db819381be6e269dcbf9bd2ed9"), 0xd3, b"quicv2 "),
}


def keys(version, dcid):
    _, salt, _, label = QUIC[version]
    secret = expand(hmac.new(salt, dcid, hashlib.sha256).digest(), b"client in", 32)
    return expand(secret, label + b"key", 16), expand(secret, label + b"iv", 12), expand(secret, label + b"hp", 16)


def initial(version, dcid, scid, number, frames, size=1200):
    """A client's Initial packet, filled up to the size of a datagram."""
    key, iv, hp = keys(version, dcid)
    head = struct.pack("!BI", QUIC[version][2], QUIC[version][0]) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\0"
    frames = frames.ljust(size - len(head) - 2 - 4 - 16, b"\0")
    head += struct.pack("!H", 0x4000 | 4 + len(frames) + 16) + struct.pack("!I", number)
    body = gcm(key, (int.from_bytes(iv, "big") ^ number).to_bytes(12, "big"), frames, head)
    mask = Aes(hp).block(body[:16])
    end = bytes(a ^ b for a, b in zip(head[-4:], mask[1:5]))
    return bytes([head[0] ^ mask[0] & 0x0f]) + head[1:-4] + end + body


def crypto(at, data):
    return b"\x06" + struct.pack("!H", 0x4000 | at) + struct.pack("!H", 0x4000 | len(data)) + data


def hello(name, quic=False, more=0):
    """A ClientHello (RFC 8446 4.1.2) that offers TLS 1.3 and h2 (h3 for QUIC). `more`: a key of so many bytes besides, as
    a post-quantum one."""
    ext = lambda n, b: struct.pack("!HH", n, len(b)) + b
    vec = lambda b: struct.pack("!H", len(b)) + b
    name, alpn = name.encode(), b"\x02h3" if quic else b"\x02h2\x08http/1.1"
    shares = b"".join([struct.pack("!H", 0x11ec) + vec(os.urandom(more)) if more else b"", b"\0\x1d" + vec(os.urandom(32))])
    exts = ext(10, vec(b"\x11\xec\0\x1d" if more else b"\0\x1d")) + ext(51, vec(shares)) + ext(13, vec(b"\x04\x03\x08\x04")) + ext(0, vec(b"\0" + vec(name))) + ext(16, vec(alpn)) + ext(43, b"\x02\x03\x04")
    exts += ext(57, b"\x01\x04\x80\0\x75\x30") if quic else b""
    body = b"\x03\x03" + os.urandom(32) + (b"\0" if quic else b"\x20" + os.urandom(32)) + vec(b"\x13\x01\x13\x02\x13\x03") + b"\x01\0" + vec(exts)
    return b"\x01" + struct.pack("!I", len(body))[1:] + body


def proof():
    """RFC 9001, Appendix A.1, A.2 and A.4."""
    dcid = hexed("8394c8f03e515708")
    good = [keys(1, dcid) == (hexed("1f369613dd76d5467730efcbe3b1a22d"), hexed("fa044b2f42a3fd3b46fb255c"), hexed("9f50449e04a0e810283a1e9933adedd2")),
            Aes(hexed("9f50449e04a0e810283a1e9933adedd2")).block(hexed("d1b1c98dd7689fb8ec11d242b123dc9b"))[:5] == hexed("437b9aec36"),
            gcm(hexed("be0c690b9f66575a1d766b54e368c84e"), hexed("461599d35d632bf2239825bb"), b"", b"\x08" + dcid + hexed("ff000000010008f067a5502a4262b5746f6b656e")) == hexed("04a265ba2eff4d829058fb3f0f2496ba"),
            # RFC 9369, Appendix A.1
            keys(2, dcid) == (hexed("8b1a0bc121284290a29e0971b5cd045d"), hexed("91f73e2351d8fa91660e909f"), hexed("45b95e15235d6f45a6b19cbcb0294ba9"))]
    print("proven" if all(good) else "wrong: %s" % good, flush=True)
    return 0 if all(good) else 1


# --------------------------------------------------------------------------------- the servers

def listen(addr, port, kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    if kind == socket.SOCK_STREAM:
        s.listen(1024)
    else:
        # the address a datagram came to is the one the answer comes from (ip(7), IP_PKTINFO)
        s.setsockopt(socket.IPPROTO_IP, 8, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    return s


def take(s, answer):
    """Every datagram that comes, answered with what `answer` gives, from where it was sent to."""
    while True:
        data, more, _, who = s.recvmsg(65536, 256)
        to = next((d[4:8] for level, kind, d in more if level == socket.IPPROTO_IP and kind == 8), b"\0" * 4)
        for part in answer(data):
            s.sendmsg([part], [(socket.IPPROTO_IP, 8, struct.pack("=I4s4s", 0, to, b"\0" * 4))], 0, who)


def exactly(c, n):
    data = b""
    while len(data) < n:
        d = c.recv(n - len(data))
        if not d:
            raise OSError("cut")
        data += d
    return data


def drain(c):
    while c.recv(1 << 16):
        pass


def wanted(data):
    """How many bytes are asked for: the first eight digits."""
    return int(data[:8])


def sized(c):
    n, want = struct.unpack("!II", exactly(c, 8))
    exactly(c, n - 8)
    c.sendall(b"a" * want)
    drain(c)


def web(c):
    data = b""
    while b"\r\n\r\n" not in data:
        d = c.recv(65536)
        if not d:
            return
        data += d
    body = b"<a href=KanariBody>x</a>"
    c.sendall(b"HTTP/1.1 302 Found\r\nServer: lab\r\nSet-Cookie: sid=KanariCookie\r\nLocation: /KanariPath?t=KanariToken\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    drain(c)


def secured(c):
    """TLS 1.2 without a certificate, where OpenSSL still does that; else it reads and says nothing."""
    try:
        s = bare(ssl.PROTOCOL_TLS_SERVER if hasattr(ssl, "PROTOCOL_TLS_SERVER") else ssl.PROTOCOL_TLS).wrap_socket(c, server_side=True)
        s.sendall(b"b" * len(s.recv(65536)))
        drain(s)
    except (OSError, ssl.SSLError):
        pass


def bare(what):
    """Neither side shows who it is (AECDH, RFC 4492): enough for a whole handshake."""
    x = ssl.SSLContext(what)
    x.check_hostname, x.verify_mode = False, ssl.CERT_NONE
    x.set_ciphers("AECDH-AES128-SHA:@SECLEVEL=0")
    if hasattr(ssl, "TLSVersion"):
        x.maximum_version = ssl.TLSVersion.TLSv1_2
    else:
        x.options |= ssl.OP_NO_TLSv1_3
    return x


def answered(data, tcp=False):
    """A DNS answer: names that begin with "nope" don't exist, the others are at an address that nobody here has."""
    try:
        at = 12
        while data[at]:
            at += 1 + data[at]
        question = data[12:at + 5]
    except IndexError:
        return []
    if question[1:5] == b"nope":
        out = data[:2] + b"\x81\x83\0\x01\0\0\0\0\0\0" + question
    else:
        out = data[:2] + b"\x81\x80\0\x01\0\x01\0\0\0\0" + question + b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton(FAR)
    return [struct.pack("!H", len(out)) + out if tcp else out]


def ask(c):
    for part in answered(exactly(c, struct.unpack("!H", exactly(c, 2))[0]), True):
        c.sendall(part)
    drain(c)


def speak(turns):
    def go(c):
        for who, data in turns:
            if who == "s":
                c.sendall(data)
            else:
                exactly(c, len(data))
        drain(c)
    return go


def serve(only=()):
    threading.stack_size(256 * 1024)

    def tcp(port, what):
        if only and port not in only:
            return
        door = listen("0.0.0.0", port)

        def one(c):
            try:
                what(c)
            except (OSError, ValueError, struct.error):
                pass
            c.close()

        def accept():
            while True:
                threading.Thread(target=one, args=(door.accept()[0],), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()

    def udp(port, answer):
        if not only or port in only:
            threading.Thread(target=take, args=(listen("0.0.0.0", port, socket.SOCK_DGRAM), answer), daemon=True).start()

    tcp(7000, sized)
    tcp(8081, web)
    tcp(7443, secured)
    tcp(53, ask)
    udp(53, answered)
    # (in pieces of a thousand: a datagram that must be cut into packets has only one with its ports)
    udp(7003, lambda d: [b"a" * min(1000, wanted(d) - i) for i in range(0, wanted(d), 1000)] if d[:8].isdigit() else [d])
    for port in (443, 9443, 4433):
        tcp(port, drain)
        udp(port, lambda d: [])
    for what, port, turns in TALKS.values():
        if what == "tcp":
            tcp(port, speak(turns))
        else:
            replies = {turns[i][1]: turns[i + 1][1] for i in range(0, len(turns), 2)}
            udp(port, lambda d, r=replies: [r[d]] if d in r else [])
    stay(86400)


# --------------------------------------------------------------------------------- the clients

class Count(dict):
    """A socket's bytes, as this end counted them."""

    def __init__(self, s):
        super().__init__(port=0, sent=0, received=0, datagrams=[0, 0])
        self.s = s

    def send(self, data, to=None):
        if to:
            self.s.sendto(data, to)
        else:
            self.s.sendall(data)
        self["sent"] += len(data)
        self["datagrams"][0] += 1

    def read(self, n):
        """So many bytes, or as many as come."""
        got = 0
        while got < n:
            d = self.s.recv(65536)
            if not d:
                break
            got += len(d)
            self["datagrams"][1] += 1
        self["received"] += got
        return got

    def done(self, keep, more=None):
        self["port"] = self.s.getsockname()[1]
        self["pid"] = os.getpid()
        self.update(more or {})
        if keep:
            stay(float(keep))
        self.s.close()
        print(json.dumps(self), flush=True)


def connect(addr, port, kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.settimeout(60)
    s.connect((addr, int(port)))
    return s


def free(stream, n):
    """Ports that nobody has. They are only looked up: whoever tried them out would have had them just before."""
    taken = set()
    for f in ("tcp", "tcp6") if stream else ("udp", "udp6"):
        try:
            with open("/proc/net/" + f) as h:
                taken.update(int(l.split()[1].rsplit(":", 1)[1], 16) for l in h.read().splitlines()[1:])
        except OSError:
            pass
    first = random.randrange(33000, 58000)
    return [p for p in range(first, 60999) if p not in taken][:n]


def from_here(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((addr, 9))
    own = s.getsockname()[0]
    s.close()
    return own


def crowd(kind, addr, port, n, at_a_time):
    """Each has a port of its own, or two of them could get the same one after the other."""
    stream, own = kind in ("tcp", "refused"), from_here(addr)
    ports = free(stream, n)
    libc = ctypes.CDLL(None)
    running, out = {}, []

    def client(i, tell):
        me = {"name": "%s-%03d" % (kind, i), "uid": 65534 if i % 2 else 0, "pid": os.getpid(), "sent": 0, "received": 0, "datagrams": [0, 0], "port": ports[i]}
        if me["uid"]:
            os.setgroups([])
            os.setresgid(65534, 65534, 65534)
            os.setresuid(65534, 65534, 65534)
        libc.prctl(15, me["name"].encode(), 0, 0, 0)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM)
        s.settimeout(60)
        s.bind((own, ports[i]))
        give, want = 100 + 6 * i, 50 + 11 * i
        try:
            if kind == "refused":
                try:
                    s.connect((addr, port))
                    me["trouble"] = "it was taken"
                except ConnectionRefusedError:
                    pass
            else:
                c = Count(s)
                if kind == "tcp":
                    s.connect((addr, port))
                    c.send(struct.pack("!II", give, want) + b"q" * (give - 8))
                elif kind == "udp":
                    s.connect((addr, port))
                    c.send(b"%08d" % want + b"q" * (give - 8))
                else:
                    c.send(b"%08d" % want + b"q" * (give - 8), (addr, port))
                c.read(want)
                me.update({k: c[k] for k in ("sent", "received", "datagrams")})
                if me["received"] != want:
                    me["trouble"] = "%d of %d bytes came" % (me["received"], want)
        except OSError as e:
            me["trouble"] = str(e)
        os.write(tell, json.dumps(me).encode())
        os._exit(0)

    for i in range(n):
        while len(running) >= at_a_time:
            pid = os.wait()[0]
            out.append(json.loads(whole(running.pop(pid))))
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            client(i, w)
        os.close(w)
        running[pid] = r
    for pid, r in running.items():
        out.append(json.loads(whole(r)))
        os.waitpid(pid, 0)
    print(json.dumps(out), flush=True)


def reused(addr, port):
    """A program that has a port and says nothing, and then another one that sends from it."""
    own, p, out = "0.0.0.0", free(False, 1)[0], {"port": 0, "sent": 0, "received": 0}
    out["port"] = p
    for name in ("first", "second"):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            ctypes.CDLL(None).prctl(15, name.encode(), 0, 0, 0)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(60)
            s.bind((own, p))
            if name == "second":
                s.sendto(b"%08d" % 300 + b"q" * 92, (addr, int(port)))
                os.write(w, b"%d" % len(s.recv(65536)))
            os._exit(0)
        os.close(w)
        out[name] = pid
        got = whole(r)
        os.waitpid(pid, 0)
    out.update(sent=100, received=int(got))
    print(json.dumps(out), flush=True)


def twice(addr, port, first, second):
    """Two TLS connections with the same two ends, the second right after the first was reset."""
    p, out = free(True, 1)[0], []
    for name in (first, second):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(60)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", p))
        s.connect((addr, int(port)))
        c, h = Count(s), hello(name)
        c.send(b"\x16\x03\x01" + struct.pack("!H", len(h)) + h)
        time.sleep(0.1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        out.append(c["sent"])
        time.sleep(0.1)
    print(json.dumps({"port": p, "sent": out}), flush=True)


def whole(fd):
    data = b""
    while True:
        d = os.read(fd, 65536)
        if not d:
            os.close(fd)
            return data.decode()
        data += d


def tls(addr, port, name, keep=0):
    s = connect(addr, port)
    c = Count(s)
    out = ssl.MemoryBIO()
    more = {"whole": False}
    try:
        x = bare(ssl.PROTOCOL_TLS_CLIENT if hasattr(ssl, "PROTOCOL_TLS_CLIENT") else ssl.PROTOCOL_TLS)
        inside = ssl.MemoryBIO()
        t = x.wrap_bio(inside, out, server_hostname=name)

        def turn(step):
            """One step of TLS, with what it wants to read."""
            while True:
                try:
                    r = step()
                    if out.pending:
                        c.send(out.read())
                    return r
                except ssl.SSLWantReadError:
                    if out.pending:
                        c.send(out.read())
                    d = s.recv(65536)
                    if not d:
                        raise OSError("closed")
                    c["received"] += len(d)
                    inside.write(d)
        turn(t.do_handshake)
        turn(lambda: t.write(b"KanariInside"))
        more = {"whole": turn(lambda: t.read(100)) == b"b" * 12, "cipher": t.cipher()[0]}
    except (OSError, ssl.SSLError, ValueError) as e:
        more["why"] = str(e)
        if not c["sent"]:
            # not even the first message without a certificate: ours, then
            h = hello(name)
            c.send(b"\x16\x03\x01" + struct.pack("!H", len(h)) + h)
    c.done(keep, more)


def pieces(addr, port, name, keep=0):
    s = connect(addr, port)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c, h = Count(s), hello(name, more=1216 + 400)
    h = b"\x16\x03\x01" + struct.pack("!H", len(h)) + h
    for i in range(0, len(h), 700):
        c.send(h[i:i + 700])
        # each in a packet of its own
        time.sleep(0.02)
    c.done(keep, {"hello": len(h)})


def quic(addr, port, name, kind="1", keep=0):
    s = connect(addr, port, socket.SOCK_DGRAM)
    c, version = Count(s), 2 if kind == "2" else 1
    dcid, scid = os.urandom(8), os.urandom(8)
    if kind == "long":
        h = hello(name, True, 1216)
        cut = 900
        # the end first, as Chrome does since it has a post-quantum key
        c.send(initial(version, dcid, scid, 1, crypto(cut, h[cut:])))
        c.send(initial(version, dcid, scid, 0, crypto(0, h[:cut])))
    else:
        c.send(initial(version, dcid, scid, 0, crypto(0, hello(name, True))))
    c.done(keep)


def http(addr, port, name, keep=0):
    c = Count(connect(addr, port))
    login = base64.b64encode(b"KanariUser:KanariPw").decode()
    body = "user=KanariUser&password=KanariPw"
    c.send(("POST /KanariPath/x?token=KanariToken&q=KanariQuery HTTP/1.1\r\nHost: %s:%s\r\nAuthorization: Basic %s\r\nCookie: sid=KanariCookie\r\nReferer: http://KanariUser:KanariPw@%s/KanariPath\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s" % (name, port, login, name, len(body), body)).encode())
    while c.read(1) and not told.is_set():
        c.s.settimeout(0.3)
        try:
            c.read(1 << 20)
        except socket.timeout:
            break
    c.done(keep)


def question(name):
    return os.urandom(2) + b"\x01\0\0\x01\0\0\0\0\0\0" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\x01\0\x01"


def dns(addr, name, how="udp"):
    c = Count(connect(addr, 53, socket.SOCK_STREAM if how == "tcp" else socket.SOCK_DGRAM))
    q = question(name)
    if how == "tcp":
        c.send(struct.pack("!H", len(q)) + q)
        c.read(struct.unpack("!H", exactly(c.s, 2))[0])
        c["received"] += 2
    else:
        c.send(q)
        c.read(1)
    c.done(0)


def many(addr, port, n):
    """One after the other, a thousand a second at most."""
    out = {"n": 0, "sent": 0, "received": 0}
    for i in range(int(n)):
        s = connect(addr, port)
        s.sendall(struct.pack("!II", 100, 50) + b"m" * 92)
        out["received"] += len(exactly(s, 50))
        s.close()
        out["n"], out["sent"] = out["n"] + 1, out["sent"] + 100
        if i % 100 == 99:
            time.sleep(0.1)
    print(json.dumps(out), flush=True)


def talk(what, addr, keep=0):
    kind, port, turns = TALKS[what]
    c = Count(connect(addr, port, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM))
    for who, data in turns:
        if who == "c":
            c.send(data)
        else:
            c.read(len(data))
    c.done(keep)


def junk(kind, addr, port, keep=0):
    c = Count(connect(addr, port, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM))
    # (the first bits of a short QUIC header, or it wouldn't pass even for that)
    c.send(b"\x7f\x7e" + b"\x9d" * 38)
    c.done(keep)


def steady(addr, port, each, keep):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(60)
    c, end, said = Count(s), time.monotonic() + float(keep), False
    while time.monotonic() < end and not told.is_set():
        c.send(b"%08d" % int(each) + b"q" * (int(each) - 8), (addr, int(port)))
        c.read(int(each))
        if not said:
            print("ready", flush=True)
            said = True
        told.wait(0.2)
    c.done(0)


def knock(come_from, to, dev, n, is_open):
    """SYNs in Ethernet frames of our own: the machine can't tell them from those of somebody outside."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((dev, 0))
    with open("/sys/class/net/%s/address" % dev) as f:
        own = binascii.unhexlify(f.read().strip().replace(":", ""))
    there = binascii.unhexlify(os.environ["LAB_MAC"].replace(":", ""))

    def add(b):
        t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
        t = (t >> 16) + (t & 0xffff)
        return ~(t + (t >> 16)) & 0xffff

    def syn(port, own_port):
        ends = socket.inet_aton(come_from) + socket.inet_aton(to)
        t = struct.pack("!HHIIBBHHH", own_port, port, random.getrandbits(32), 0, 0x50, 2, 1024, 0, 0)
        t = t[:16] + struct.pack("!H", add(ends + struct.pack("!HH", 6, 20) + t)) + t[18:]
        i = struct.pack("!BBHHHBBH", 0x45, 0, 40, port, 0, 64, 6, 0) + ends
        s.send(there + own + b"\x08\0" + i[:10] + struct.pack("!H", add(i)) + i[12:] + t)
    for i in range(int(n)):
        syn(20000 + i, 40000)
        # it isn't meant as a flood
        if i % 50 == 49:
            time.sleep(0.05)
    for i in range(40):
        syn(int(is_open), 41000 + i)
    print(json.dumps({"ports": int(n), "half": 40}), flush=True)


def forge(come_from, own_port, to, port, n, name=""):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    what = question(name) if name else b"z" * 100
    u = struct.pack("!HHHH", int(own_port), int(port), 8 + len(what), 0) + what
    for _ in range(int(n)):
        # (the kernel fills in the length and the checksum: raw(7))
        s.sendto(struct.pack("!BBHHHBBH", 0x45, 0, 0, 0, 0, 64, 17, 0) + socket.inet_aton(come_from) + socket.inet_aton(to) + u, (to, 0))
        time.sleep(0.05)
    print(json.dumps({"sent": int(n)}), flush=True)


def main():
    signal.signal(signal.SIGTERM, lambda *_: told.set())
    a = sys.argv[1:]
    if a[:1] == ["serve"]:
        return serve([int(p) for p in a[1:]])
    if a == ["proof"]:
        return proof()
    if a[:1] == ["crowd"] and len(a) == 6:
        return crowd(a[1], a[2], int(a[3]), int(a[4]), int(a[5]))
    what = {"tls": tls, "pieces": pieces, "quic": quic, "http": http, "dns": dns, "many": many, "talk": talk, "junk": junk, "steady": steady, "reused": reused, "twice": twice, "knock": knock, "forge": forge}
    if len(a) < 3 or a[0] not in what:
        sys.exit(__doc__)
    what[a[0]](*a[1:])


if __name__ == "__main__":
    sys.exit(main())
