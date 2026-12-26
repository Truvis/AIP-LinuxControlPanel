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
#   python3 capture-lab.py quic-hello HOST       the client's first QUIC packet of RFC 9001 A.2 to
#                                                HOST:443, with a ClientHello for example.com inside
#   python3 capture-lab.py vlan IFACE MAC        a UDP packet on VLAN 100 out of IFACE, as a frame
#   python3 capture-lab.py ntp HOST              an NTPv4 client request to HOST:123
#   python3 capture-lab.py odd-dns HOST          a query whose name carries ESC [ 3 1 m (escaped on show)
import base64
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


# RFC 9001, Appendix A.2: the protected packet, 1,200 octets
INITIAL = (
    "wAAAAAEIg5TI8D5RVwgAAESee5rsNNGxyY3XaJ+47BHSQrEj3JvYurk2tH2S7DVsC6t99ZdtJ81En2MwAJnzmRwmDsTGDRezH4QpFXuzWhKCpkOo0iYs"
    "rWdQDK245zeMjrdTnsTUkF/tG+4fyKr7oXx1Dix6zgHmAF+A/LffYhIwyDcRs5ND+gKM6n9/tf+J6sIwgkmgIlIVXiNHtj1YxUV6/YTQXf/9sgOShEro"
    "EhVGgunPAS+QIabwvhfd0MIITc4l/5sGzeU10Pkgotsb82LCPlltEaT1ps85SIOKOuxOFdr4UApu9p7E4/62sdmOYQrIt+w/r2rXYLe60dtLo0heipTc"
    "JQrj/bQe0V+2qOXroPw91gvI4wxcQoflOAXbBZrgZI2y9kJk7V45vi4g2C31ZtqN1ZmMyr2uBTBgrmx7Q3joRtKfN+17TqnsXYLnlht/JakyOFH2gdWC"
    "Njql+Jk39aZyWL9jrW8aCx2W29T63fzvxSZrpmEXIjlckGVWvlKv4/VlY2rRsX1Qi3PYdD7rUkviKz3LwsdGjVQRnHRoRJoT2OO5WBGhmPNJHePn/pQr"
    "MwQHq/gqTtfBsxFmOsaYkPQVcBWFPZHpIwN8InozzdXsKByj95xEVGudkMoA8GTJnj3ZeRHTn+nF0LI6IpojTLNhhsSBnoucWSdyZjIpHWpBghHMKWLi"
    "D+R/6z7fMw8sYDqdSMD8tWmdv+WJZCXFusSu6C5XqFqvTiUT5PBXlrB7ou5H2AUG+NLCXlD9FN5x5sQYVZMC+Tmw4avVdvJ5xLLg/rhcHyj/GPWIkf/v"
    "Ey7vL6CTRq7jPCjrEw/yj1t2aVMzQRMhGZbSABGhmOP8Qz+fJUEBCuF8G/ICWA9gR0cvs2hX/oQ7GfWYQAndwyQEToR6T0oKs09xlZXeNyUtYjU2XpuE"
    "OSsGEIU0nXMgOkoT6W9UMuwP1KHuZazN1eOQTfVMHaUQsP8g3MDHf8ssDg62BcsFBNuHYyzz2LTa5ucFdp0d41QnASPLEUUO/GCsR2g9e40PgRNlVl/Z"
    "jEyOuTa8q40Gn8M72AGwOt6i4fvFqkY9CMoZiW0r9ZoHG4UebCOQUhcvKWv7XnJAR5CiGBAU87lKTpfRF7Q4EwNozDnbstGYBlrjmGVHkmzSFi9Aop8M"
    "PIdFwPUPujhS5WbURXXCnTmgPwzachmEtvRAWR81XhLUOf8VCqt2E0mdvUmtq8hnbu8COxW2W/xcoGlIEJ8j81DbghI1NeuKdDO9q8uQknGm7Ly1i5Nq"
    "iM1Ojy5v9YABdfETJT2PqcqIhcL1UuZX3GA/JS4ajjCPdvC+eeL7j11fu+LjDsrdIgcjyMCuqAeM38s4aCY/+PCUAFTaSHgYk6fkmtWv9K8wDNgEprYn"
    "mrP/OvtkSRyFGUqrdg1YpgZlT59EAOizhZE1b79kJayibchSRCWf8rGcQbn5bzyp7B3eQ02n0tOSuQXd89H5r5PRr1lQvUk/WqcxtAVt8xvSZ7a5CgeY"
    "Mar1eb4KOQExN6rG1AT1GM/UaEBkfni/5wbKTPXpxUU+n3z9K4tMjRaaROVciNSpp/lHQkHiIa9EhgAYqwhWly4ZTNk0"
)


def quic_hello(host: str):
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(base64.b64decode(INITIAL), (host, 443))


def vlan(iface: str, mac: str):
    udp = struct.pack("!HHHH", 7000, 7001, 13, 0) + b"vlan!"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes([10, 9, 0, 1]), bytes([10, 9, 0, 2]))
    s = 0
    for i in range(0, 20, 2):
        s += ip[i] << 8 | ip[i + 1]
    s = (s & 0xFFFF) + (s >> 16)
    ip = ip[:10] + struct.pack("!H", ~s & 0xFFFF) + ip[12:]
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    s.send(bytes.fromhex(mac.replace(":", "")) + bytes([2, 0, 0, 0, 0, 9]) + struct.pack("!HHH", 0x8100, 100, 0x0800) + ip + udp)


def ntp(host: str):
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(bytes([0x23]) + bytes(47), (host, 123))


def odd_dns(host: str):
    q = struct.pack("!HHHHHH", 0x0bad, 0x0100, 1, 0, 0, 0) + bytes([5]) + b"\x1b[31m" + bytes([3]) + b"lab" + bytes([4]) + b"test" + b"\x00\x00\x01\x00\x01"
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(q, (host, 53))


if __name__ == "__main__":
    a = sys.argv[1:]
    {"dns-server": lambda: dns_server(), "ssh-banner": lambda: ssh_banner(), "dhcp-discover": lambda: dhcp_discover(a[1]), "quic": lambda: quic(a[1]), "quic-hello": lambda: quic_hello(a[1]), "vlan": lambda: vlan(a[1], a[2]), "ntp": lambda: ntp(a[1]), "odd-dns": lambda: odd_dns(a[1])}[a[0]]()
