#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The "internet" of the Diagnose lab (e2e-netdiag.sh), run in its inet namespace:

- DNS on UDP 53: every A query gets WEB4, every AAAA query WEB6 (stops answering while
  /tmp/netlab/dns-dead exists);
- HTTP on port 80: /generate_204 answers 204, or a 302 to a login page while
  /tmp/netlab/portal exists;
- HTTPS on port 443, every address (so the anycast addresses take TCP too), with the lab CA's
  certificate for cloudflare.com and its subdomains: /cdn-cgi/trace, and Cloudflare's speed
  endpoints /__down?bytes=N and /__up, with a Server-Timing header. The Date header is two
  hours ahead while /tmp/netlab/skew exists.

usage: netlab_servers.py WEB4 WEB6 CERT KEY [DNS4]

DNS listens on DNS4 alone (default 0.0.0.0): a server bound to every address answers from the
address the route picks, and resolvers, the panel's and glibc's, ignore an answer from another
address than the one asked.
"""
import email.utils, os, socket, socketserver, ssl, struct, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEB4, WEB6, CERT, KEY = sys.argv[1:5]
DNS4 = sys.argv[5] if len(sys.argv) > 5 else "0.0.0.0"
FLAG = "/tmp/netlab"


def flag(name):
    return os.path.exists(os.path.join(FLAG, name))


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if flag("dns-dead") or len(data) < 12:
            return
        qid = data[:2]
        i = 12
        while data[i] != 0:
            i += 1 + data[i]
        qtype = struct.unpack(">H", data[i + 1:i + 3])[0]
        question = data[12:i + 5]
        if qtype == 1:
            rdata = socket.inet_pton(socket.AF_INET, WEB4)
        elif qtype == 28:
            rdata = socket.inet_pton(socket.AF_INET6, WEB6)
        else:
            rdata = None
        head = qid + b"\x81\x80" + struct.pack(">HHHH", 1, 1 if rdata else 0, 0, 0)
        answer = b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(rdata)) + rdata if rdata else b""
        sock.sendto(head + question + answer, self.client_address)


class UDP4(socketserver.ThreadingUDPServer):
    allow_reuse_address = True


class UDP6(socketserver.ThreadingUDPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True


class Web(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def date_time_string(self, timestamp=None):
        t = time.time() + (7200 if flag("skew") else 0)
        return email.utils.formatdate(t, usegmt=True)

    def send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p.startswith("/generate_204"):
            if flag("portal"):
                return self.send(302, b"", [("Location", "http://portal.example/login")])
            return self.send(204)
        if p.startswith("/cdn-cgi/trace"):
            return self.send(200, b"fl=lab\nh=cloudflare.com\nip=%s\ncolo=LAB\nhttp=http/1.1\ntls=TLSv1.3\n" % self.client_address[0].encode())
        if p.startswith("/__down"):
            n = 0
            for part in p.split("?", 1)[-1].split("&"):
                if part.startswith("bytes="):
                    n = int(part[6:] or 0)
            n = min(n, 200_000_000)
            self.send_response(200)
            self.send_header("Content-Length", str(n))
            self.send_header("Server-Timing", "cfSpeedEdge;dur=1")
            self.send_header("cf-meta-colo", "LAB")
            self.send_header("cf-meta-asn", "64500")
            self.send_header("cf-meta-ip", self.client_address[0])
            self.end_headers()
            chunk = b"\0" * 65536
            while n > 0:
                k = min(n, len(chunk))
                self.wfile.write(chunk[:k])
                n -= k
            return
        self.send(404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            while True:
                size = int(self.rfile.readline().strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    break
                self.rfile.read(size + 2)
        else:
            while n > 0:
                got = self.rfile.read(min(n, 1 << 20))
                if not got:
                    break
                n -= len(got)
        self.send(200, b"", [("Server-Timing", "cfSpeedEdge;dur=1")])


class Cubic:
    """Send with CUBIC, as most web servers do: a loss-based sender fills a big queue until it
    drops, which is the bufferbloat the speed test must show. A kernel defaulting to BBR (it
    paces at the bottleneck's rate and keeps the queue short) would hide it."""

    def get_request(self):
        conn, addr = super().get_request()
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"cubic")
        except OSError:
            pass
        return conn, addr


class Web6(Cubic, ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True

    def server_bind(self):
        # one socket for IPv4 and IPv6
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class Web4(Cubic, ThreadingHTTPServer):
    daemon_threads = True


def main():
    os.makedirs(FLAG, exist_ok=True)
    # a kernel without IPv6 (some VM and container kernels): IPv4 only
    v6 = os.path.exists("/proc/sys/net/ipv6")
    servers = [UDP4((DNS4, 53), DNS)]
    if v6:
        servers += [UDP6(("::", 53), DNS), Web6(("::", 80), Web)]
        https = Web6(("::", 443), Web)
    else:
        servers.append(Web4(("0.0.0.0", 80), Web))
        https = Web4(("0.0.0.0", 443), Web)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    https.socket = ctx.wrap_socket(https.socket, server_side=True)
    servers.append(https)
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("netlab servers up", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
