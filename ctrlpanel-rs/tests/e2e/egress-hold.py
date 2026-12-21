# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# A helper for e2e-netegress.sh: hold network connections open so a sample sees them.
#
#   python3 egress-hold.py listen PORT...            accept on each TCP port, keep every connection
#   python3 egress-hold.py connect SECS SPEC...      open each SPEC and hold them SECS seconds
#       SPEC: tcp/HOST:PORT, udp/HOST:PORT (connected UDP), tcp6/HOST:PORT (an IPv6 socket,
#       ::ffff:a.b.c.d for an IPv4-mapped address)
#   python3 egress-hold.py comm NAME SECS SPEC...    the same with the thread name (comm) set to NAME
import ctypes
import select
import socket
import sys
import time


def listen(ports):
    ls = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", int(p)))
        s.listen(64)
        ls.append(s)
    held = []
    while True:
        r, _, _ = select.select(ls, [], [], 1.0)
        for s in r:
            c, _ = s.accept()
            held.append(c)


def connect(secs, specs):
    held = []
    for spec in specs:
        proto, rest = spec.split("/", 1)
        host, port = rest.rsplit(":", 1)
        fam = socket.AF_INET6 if proto == "tcp6" else socket.AF_INET
        kind = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
        s = socket.socket(fam, kind)
        s.settimeout(5)
        s.connect((host, int(port)))
        if kind == socket.SOCK_DGRAM:
            s.send(b"x")
        held.append(s)
    print("connected", flush=True)
    time.sleep(float(secs))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "listen":
        listen(a[1:])
    elif a[0] == "connect":
        connect(a[1], a[2:])
    elif a[0] == "comm":
        # PR_SET_NAME (15): what ps and ss show as the name
        ctypes.CDLL(None).prctl(15, a[1].encode(), 0, 0, 0)
        connect(a[2], a[3:])
