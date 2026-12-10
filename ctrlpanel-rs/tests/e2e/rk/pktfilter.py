#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Inert test fixture for e2e-rootscan.sh: a packet socket with a classic BPF filter that
# compares a field with a constant (default 0x7255, one of the values Trend Micro documents in
# BPFDoor's filters). The filter returns 0 for every packet, so nothing is ever read; the
# program sleeps, then exits.
#   python3 pktfilter.py SECONDS [CONSTANT]
import ctypes, socket, struct, sys, time
SO_ATTACH_FILTER = 26
k = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x7255
# ldh [12]; jeq #k, 0, 1; ret #0; ret #0
insns = [(0x28, 0, 0, 12), (0x15, 0, 1, k), (0x06, 0, 0, 0), (0x06, 0, 0, 0)]
buf = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *i) for i in insns))
prog = struct.pack("HL", len(insns), ctypes.addressof(buf))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, prog)
print("attached", hex(k), flush=True)
time.sleep(float(sys.argv[1]) if len(sys.argv) > 1 else 60)
