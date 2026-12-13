#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Loads three tiny eBPF programs (kprobe type), each calling one helper, and holds them for
# SECONDS: cp_write calls bpf_probe_write_user (36), cp_signal bpf_send_signal (109), cp_ktime
# bpf_ktime_get_ns (5, the control). Inert: nothing attaches them, so none of them ever runs;
# they go away when this exits. Prints "loaded NAME fd N" for each, then "ready". Root only.
#   python3 bpfprogs.py SECONDS
import ctypes, platform, struct, sys, time

SYS_BPF = {"x86_64": 321, "aarch64": 280}[platform.machine()]
BPF_PROG_LOAD = 5
KPROBE = 2
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def insn(code, dst=0, src=0, off=0, imm=0):
    """struct bpf_insn: code, dst_reg:4 | src_reg:4, off, imm."""
    return struct.pack("<BBhi", code, (src << 4) | dst, off, imm)


def prog(helper, args):
    b = insn(0x7A, 10, 0, -8, 0)  # *(u64 *)(r10 - 8) = 0: eight initialised bytes on the stack
    if args == "write":  # bpf_probe_write_user(r1 = 0, r2 = r10 - 8, r3 = 8)
        b += insn(0xB7, 1, imm=0) + insn(0xBF, 2, 10) + insn(0x07, 2, imm=-8) + insn(0xB7, 3, imm=8)
    elif args == "signal":  # bpf_send_signal(r1 = 0)
        b += insn(0xB7, 1, imm=0)
    return b + insn(0x85, imm=helper) + insn(0xB7, 0, imm=0) + insn(0x95)


def load(name, code):
    """BPF_PROG_LOAD: prog_type, insn_cnt, insns, license, log_level, log_size, log_buf,
    kern_version, prog_flags, then prog_name[16] at 48."""
    keep = []
    for level in (0, 1):
        insns = ctypes.create_string_buffer(code, len(code))
        lic = ctypes.create_string_buffer(b"GPL")
        log = ctypes.create_string_buffer(1 << 16)
        keep += [insns, lic, log]
        attr = bytearray(128)
        struct.pack_into("<IIQQIIQII", attr, 0, KPROBE, len(code) // 8, ctypes.addressof(insns), ctypes.addressof(lic), level, len(log) if level else 0, ctypes.addressof(log) if level else 0, 0, 0)
        attr[48:48 + len(name)] = name.encode()
        a = (ctypes.c_char * 128).from_buffer(attr)
        fd = libc.syscall(SYS_BPF, BPF_PROG_LOAD, a, 128)
        if fd >= 0:
            return fd
        if level:
            err = ctypes.get_errno()
            sys.exit(f"{name}: BPF_PROG_LOAD failed, errno {err}: {log.value.decode(errors='replace')[-600:]}")
    return -1


fds = []
for name, helper, args in (("cp_write", 36, "write"), ("cp_signal", 109, "signal"), ("cp_ktime", 5, "")):
    fd = load(name, prog(helper, args))
    fds.append(fd)
    print(f"loaded {name} fd {fd}", flush=True)
print("ready", flush=True)
time.sleep(int(sys.argv[1]) if len(sys.argv) > 1 else 60)
