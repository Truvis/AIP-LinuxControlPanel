# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Helpers for e2e-netcap.sh: small servers and senders for the protocols the capture decodes
# that the lab image has no ready tool for. Nothing here does more than answer or send one
# well-formed (or deliberately odd) packet.
#
#   python3 capture-lab.py dns-server            UDP and TCP 53: A for *.lab.test is 10.9.0.1,
#                                                anything else NXDOMAIN
#   python3 capture-lab.py ssh-banner            TCP 22: sends an SSH identification line
#   python3 capture-lab.py dhcp-discover NAME    a DHCPDISCOVER broadcast from port 68, host name NAME
#   python3 capture-lab.py quic HOST             a QUIC v1 long-header (Initial) datagram to HOST:443
#   python3 capture-lab.py ntp HOST              an NTPv4 client request to HOST:123
#   python3 capture-lab.py odd-dns HOST          a query whose name carries ESC [ 3 1 m (escaped on show)
import socket
import struct
import sys
import threading


def answer(q: bytes) -> bytes:
    qid, _flags, qd = struct.unpack("!HHH", q[:6])
    pos, labels = 12, []
    while q[pos]:
        n = q[pos]
        labels.append(q[pos + 1:pos + 1 + n])
        pos += 1 + n
    qtype = struct.unpack("!H", q[pos + 1:pos + 3])[0]
    question = q[12:pos + 5]
    name = b".".join(labels).lower()
    if name.endswith(b"lab.test") and qtype == 1:
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([10, 9, 0, 1])
        return struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + question + rr
    if name.endswith(b"lab.test"):
        return struct.pack("!HHHHHH", qid, 0x8180, 1, 0, 0, 0) + question
    return struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question


def dns_server():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("0.0.0.0", 53))
    t = socket.socket()
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind(("0.0.0.0", 53))
    t.listen(8)

    def tcp():
        while True:
            c, _ = t.accept()
            try:
                n = struct.unpack("!H", c.recv(2))[0]
                q = c.recv(n)
                a = answer(q)
                c.sendall(struct.pack("!H", len(a)) + a)
            except Exception:
                pass
            c.close()

    threading.Thread(target=tcp, daemon=True).start()
    while True:
        q, peer = u.recvfrom(4096)
        try:
            u.sendto(answer(q), peer)
        except Exception:
            pass


def ssh_banner():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 22))
    s.listen(8)
    while True:
        c, _ = s.accept()
        c.sendall(b"SSH-2.0-OpenSSH_9.6 lab\r\n")
        try:
            c.recv(256)
        except Exception:
            pass
        c.close()


def dhcp_discover(name: str):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 68))
    mac = bytes([2, 0, 0, 0x0c, 0xa9, 0x01])
    pkt = struct.pack("!BBBBIHH", 1, 1, 6, 0, 0x1234ABCD, 0, 0x8000) + bytes(16) + mac + bytes(10) + bytes(192)
    pkt += bytes([0x63, 0x82, 0x53, 0x63, 53, 1, 1, 12, len(name)]) + name.encode() + bytes([55, 2, 1, 3, 255])
    s.sendto(pkt, ("255.255.255.255", 67))


def quic(host: str):
    dcid = bytes(range(8))
    pkt = bytes([0xC3]) + struct.pack("!I", 1) + bytes([8]) + dcid + bytes([0]) + bytes([0]) + b"\x44\xd0" + bytes(1200)
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(pkt, (host, 443))


def ntp(host: str):
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(bytes([0x23]) + bytes(47), (host, 123))


def odd_dns(host: str):
    q = struct.pack("!HHHHHH", 0x0bad, 0x0100, 1, 0, 0, 0) + bytes([5]) + b"\x1b[31m" + bytes([3]) + b"lab" + bytes([4]) + b"test" + b"\x00\x00\x01\x00\x01"
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(q, (host, 53))


if __name__ == "__main__":
    a = sys.argv[1:]
    {"dns-server": lambda: dns_server(), "ssh-banner": lambda: ssh_banner(), "dhcp-discover": lambda: dhcp_discover(a[1]), "quic": lambda: quic(a[1]), "ntp": lambda: ntp(a[1]), "odd-dns": lambda: odd_dns(a[1])}[a[0]]()
