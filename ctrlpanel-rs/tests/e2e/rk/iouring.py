#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Sets up one io_uring instance (io_uring_setup, 4 entries, no SQPOLL) and holds it for SECONDS:
# the process then has a descriptor to anon_inode:[io_uring]. Nothing is submitted. Prints
# "ready fd N".
#   python3 iouring.py SECONDS
import ctypes, sys, time

SYS_IO_URING_SETUP = 425  # the same number on x86_64 and arm64 (the shared table)
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
params = ctypes.create_string_buffer(120)  # struct io_uring_params, zeroed
fd = libc.syscall(SYS_IO_URING_SETUP, 4, params)
if fd < 0:
    sys.exit(f"io_uring_setup failed: errno {ctypes.get_errno()}")
print(f"ready fd {fd}", flush=True)
time.sleep(int(sys.argv[1]) if len(sys.argv) > 1 else 60)
