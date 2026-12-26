#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The other end, and the clients, for e2e-conns.sh and conns_ui.py: TCP and UDP servers and clients
whose bytes are known exactly, each doing one thing.

    conns-lab.py serve ADDR                  answers on 7000 (300 bytes for the first data), 7001 (never
                                             closes first, keeps its end 10 s after the other is done),
                                             7002 (sends until the other end is done), 7004 (sends 50 bytes
                                             and closes first) and UDP 7003 (echo); port 7999 stays closed
    conns-lab.py short ADDR N [BYTES]        N connections one after the other: sends, reads 300, closes
    conns-lab.py refused ADDR N              N connections to the closed port
    conns-lab.py abort ADDR N                N connections that send 1,000 bytes and are reset (SO_LINGER 0),
                                             unanswered: with an answer unread the kernel resets another way
    conns-lab.py reset ADDR SECONDS          one that sends 1,000 bytes, reads 300, waits, then is reset
    conns-lab.py leave ADDR N                N connections closed here first, the server keeps its end
    conns-lab.py late ADDR N SECONDS         N connections the server closes, and this end only at last
    conns-lab.py silent ADDR N SECONDS       N connections asked for where nobody answers
    conns-lab.py hold ADDR N SECONDS         N connections open at once, idle
    conns-lab.py get ADDR SECONDS RATE       one download of RATE bytes a second
    conns-lab.py udp ADDR SECONDS            one connected UDP socket, a datagram a second
    conns-lab.py lookup ADDR N               N UDP sockets connected and closed, nothing sent (what
                                             getaddrinfo does to sort addresses)
    conns-lab.py from PORT ADDR SECONDS      one idle connection from this port of ours
    conns-lab.py rename NAME ADDR SECONDS    one idle connection of a process that calls itself NAME
    conns-lab.py shut ADDR SECONDS           one of a process that only root may look into (PR_SET_DUMPABLE)
    conns-lab.py moved SECONDS               one within 127.0.0.1, on port 7010: its server listens here and
                                             accepts it from a network namespace of its own
    conns-lab.py both KIND PORT ADDR SECONDS one idle connection (tcp or udp) from a port that this
                                             program listens on as well
    conns-lab.py once PORT SECONDS           accepts one on PORT, and listens no more
    conns-lab.py away SECONDS                one within 127.0.0.1, both sockets in LAB_NETNS and the
                                             process not
    conns-lab.py waiting SECONDS             one within 127.0.0.1, on port 7011, that its server never accepts

SECONDS end early at SIGTERM. Those that stay print "ready" once they are connected. What was sent and
received is printed as JSON at the end, to compare with what ctrlpanel says. LAB_PORT moves the ports from 7000
(LAB_PORT=7100: 7100 to 7104 and 7999). LAB_NETNS=/run/netns/NAME: the clients' sockets are in that network
namespace, their process is not. Python 3.6 or later, nothing else."""
import ctypes, json, os, resource, select, signal, socket, struct, sys, threading, time

PORT = int(os.environ.get("LAB_PORT", "7000"))
CLOSED = 7999
told = threading.Event()


def stay(seconds):
    """Wait, or less when told to stop."""
    print("ready", flush=True)
    told.wait(seconds)


def limit():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))


def family(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def listen(addr, port, kind=socket.SOCK_STREAM):
    s = socket.socket(family(addr), kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if addr == "::":
        # takes IPv4 too, whatever net.ipv6.bindv6only says
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind((addr, port))
    if kind == socket.SOCK_STREAM:
        s.listen(4096)
    return s


def new(addr, kind=socket.SOCK_STREAM):
    """A socket, in the namespace asked for: it stays there, whoever holds it."""
    there = os.environ.get("LAB_NETNS")
    if not there:
        return socket.socket(family(addr), kind)
    libc = ctypes.CDLL(None, use_errno=True)

    def go(path):
        with open(path) as f:
            if libc.setns(f.fileno(), 0x40000000):
                raise OSError(ctypes.get_errno(), "setns " + path)

    with open("/proc/self/ns/net") as own:
        go(there)
        s = socket.socket(family(addr), kind)
        if libc.setns(own.fileno(), 0x40000000):
            raise OSError(ctypes.get_errno(), "setns back")
    return s


def connect(addr, port, own=0):
    s = new(addr)
    if own:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", own))
    s.connect((addr, port))
    return s


def answer(c):
    """300 bytes for the first data, then wait for the other end to close."""
    try:
        if c.recv(65536):
            c.sendall(b"a" * 300)
        while c.recv(65536):
            pass
    except OSError:
        pass
    c.close()


def keep(c):
    try:
        while c.recv(65536):
            pass
        time.sleep(10)
    except OSError:
        pass
    c.close()


def stream(c):
    """At the rate asked for until the other end is done, then the rest and the end: it reads all of it."""
    try:
        rate = int(c.recv(64).split()[0])
        block, start, sent = b"d" * 16384, time.monotonic(), 0
        while not select.select([c], [], [], max(0, sent / rate - (time.monotonic() - start)))[0]:
            c.sendall(block)
            sent += len(block)
    except (OSError, ValueError, IndexError):
        pass
    c.close()


def bye(c):
    try:
        c.sendall(b"b" * 50)
    except OSError:
        pass
    c.close()


def serve(addr):
    limit()
    threading.stack_size(256 * 1024)
    u = listen(addr, PORT + 3, socket.SOCK_DGRAM)

    def echo():
        while True:
            d, a = u.recvfrom(65536)
            u.sendto(d, a)

    def accept(s, what):
        while True:
            c, _ = s.accept()
            threading.Thread(target=what, args=(c,), daemon=True).start()

    threading.Thread(target=echo, daemon=True).start()
    for port, what in ((0, answer), (1, keep), (2, stream), (4, bye)):
        threading.Thread(target=accept, args=(listen(addr, PORT + port), what), daemon=True).start()
    # a day, or until it is stopped
    stay(86400)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    signal.signal(signal.SIGTERM, lambda *_: told.set())
    what, a = sys.argv[1], sys.argv[2:]
    if what == "serve":
        return serve(a[0])
    if what == "rename":
        ctypes.CDLL(None).prctl(15, a[0].encode(), 0, 0, 0)
        s = connect(a[1], PORT)
        return stay(float(a[2]))
    if what == "shut":
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)
        s = connect(a[0], PORT)
        return stay(float(a[1]))
    if what == "waiting":
        door = listen("127.0.0.1", 7011)
        s = connect("127.0.0.1", 7011)
        return stay(float(a[0]))
    if what == "both":
        kind = socket.SOCK_STREAM if a[0] == "tcp" else socket.SOCK_DGRAM
        door, s = socket.socket(socket.AF_INET, kind), socket.socket(socket.AF_INET, kind)
        for x in (door, s):
            x.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            x.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            x.bind(("0.0.0.0", int(a[1])))
        if a[0] == "tcp":
            door.listen(5)
        s.connect((a[2], PORT + (3 if a[0] == "udp" else 0)))
        return stay(float(a[3]))
    if what == "once":
        door = listen("0.0.0.0", int(a[0]))
        print("listening", flush=True)
        s = door.accept()[0]
        door.close()
        return stay(float(a[1]))
    if what == "away":
        door = new("127.0.0.1")
        door.bind(("127.0.0.1", 7012))
        door.listen(5)
        s = connect("127.0.0.1", 7012)
        c = door.accept()[0]
        door.close()
        return stay(float(a[0]))
    if what == "moved":
        door = listen("127.0.0.1", 7010)
        inside, here = os.pipe()
        if os.fork() == 0:
            # CLONE_NEWNET; the read ends when the parent has
            os.close(here)
            c = ctypes.CDLL(None).unshare(0x40000000) == 0 and door.accept()
            os.read(inside, 1)
            os._exit(0)
        door.close()
        s = connect("127.0.0.1", 7010)
        return stay(float(a[0]))
    if what == "from":
        s = connect(a[1], PORT, int(a[0]))
        return stay(float(a[2]))
    limit()
    addr, seconds, out, kept = a[0], float(a[-1]), {"n": 0, "sent": 0, "received": 0}, []
    many = what in ("short", "refused", "abort", "leave", "late", "silent", "hold", "lookup")

    def read(s, n):
        """That many bytes; all there are for None."""
        got = 0
        while n is None or got < n:
            d = len(s.recv(1 << 20))
            if not d:
                break
            got += d
        out["received"] += got

    def send(s, data):
        s.sendall(data)
        out["sent"] += len(data)

    for _ in range(int(a[1]) if many else 1):
        if what in ("udp", "lookup"):
            s = new(addr, socket.SOCK_DGRAM)
            s.connect((addr, PORT + 3))
            if what == "udp":
                s.settimeout(5)
                print("ready", flush=True)
                end = time.monotonic() + seconds
                while time.monotonic() < end and not told.is_set():
                    send(s, b"u" * 100)
                    out["received"] += len(s.recv(65536))
                    told.wait(1)
            s.close()
        elif what in ("refused", "silent"):
            s = new(addr)
            s.setblocking(what == "refused")
            if what == "silent":
                # the kernel asks again for longer than its two minutes: a slow machine needs more
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_SYNCNT, 20)
            try:
                s.connect((addr, CLOSED if what == "refused" else PORT))
                continue
            except ConnectionRefusedError:
                s.close()
            except BlockingIOError:
                kept.append(s)
        else:
            s = connect(addr, PORT + {"abort": 1, "leave": 1, "get": 2, "late": 4}.get(what, 0))
            if what == "short":
                send(s, b"s" * int(a[2] if len(a) > 2 else 100))
                read(s, 300)
            elif what in ("abort", "reset"):
                send(s, b"q" * 1000)
                if what == "reset":
                    read(s, 300)
                    stay(seconds)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif what == "leave":
                send(s, b"x" * 100)
            elif what == "get":
                send(s, a[2].encode() + b" bytes a second")
                print("ready", flush=True)
                end = time.monotonic() + seconds
                while time.monotonic() < end and not told.is_set():
                    out["received"] += len(s.recv(1 << 20))
                s.shutdown(socket.SHUT_WR)
                read(s, None)
            elif what == "late":
                read(s, None)
            if what in ("late", "hold"):
                kept.append(s)
            else:
                s.close()
        out["n"] += 1
    if what in ("late", "silent", "hold"):
        stay(seconds)
    print(json.dumps(out), flush=True)


main()
