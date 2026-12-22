#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# SPDX-License-Identifier: MIT
"""ctrlpanel's MaxMind DB reader (src/sys/mmdb.rs) against MaxMind's own (python3-maxminddb).

  mmdb-diff.py ips FILE           write the addresses to look up, one a line
  mmdb-diff.py compare DIR OURS   look each up in every DIR/*.mmdb with MaxMind's reader and
                                  compare with OURS, the JSON lines the ignored Rust test
                                  sys::mmdb::tests::conformance_files wrote

The files are MaxMind's conformance set (github.com/maxmind/MaxMind-DB, test-data): 24, 28 and
32-bit records, IPv4, IPv6 and mixed trees, a decoder file with every type, nested and pointer
files, broken pointers and a broken search tree, and GeoIP2 and GeoLite2 test databases.
"""
import ipaddress
import json
import math
import random
import sys


def ips():
    v = []
    v += [f"1.1.1.{i}" for i in range(0, 81)]
    v += [str(ipaddress.IPv6Address(f"::1.1.1.{i}")) for i in range(0, 41)]
    v += [str(ipaddress.IPv6Address(f"::ffff:1.1.1.{i}")) for i in range(0, 41)]
    v += [str(ipaddress.IPv6Address("::2:0:0") + i) for i in range(0, 0x81)]
    v += ["::1:ffff:ffff", "::1:ffff:fffe", "::1:0:0", "2002:101:101::", "2002:101:100::1", "::", "0.0.0.0", "255.255.255.255", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]
    # addresses the GeoIP2 and GeoLite2 test databases hold (their source JSON in the same repository)
    v += ["81.2.69.142", "81.2.69.160", "2.125.160.216", "89.160.20.112", "89.160.20.128", "216.160.83.56", "67.43.156.0", "202.196.224.0", "175.16.199.0", "1.128.0.0", "12.81.92.0", "149.101.100.0", "2001:218::", "2001:480::", "2600:6000::", "2a02:cf40::", "2001:220::1"]
    r = random.Random(17)
    v += [str(ipaddress.IPv4Address(r.getrandbits(32))) for _ in range(1500)]
    v += [str(ipaddress.IPv6Address(r.getrandbits(128))) for _ in range(500)]
    v += [str(ipaddress.IPv4Address(0x01010100 + r.getrandbits(8))) for _ in range(200)]
    seen, out = set(), []
    for x in v:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def norm(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        # JSON has no infinity: as text, as the Rust side writes it
        return v if math.isfinite(v) else str(v)
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return [norm(x) for x in v]
    if isinstance(v, dict):
        return {k: norm(x) for k, x in v.items()}
    return repr(v)


def same(a, b):
    if isinstance(a, float) or isinstance(b, float):
        try:
            return math.isclose(float(a), float(b), rel_tol=1e-6)
        except (TypeError, ValueError):
            return False
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return a == b


def compare(d, ours_path):
    import os
    import maxminddb
    ours = {}
    opened = {}
    for line in open(ours_path):
        line = line.strip()
        if not line:
            continue
        j = json.loads(line)
        if "open_error" in j:
            opened[j["file"]] = j["open_error"]
        else:
            ours[(j["file"], j["ip"])] = j
    files = sorted(f for f in os.listdir(d) if f.endswith(".mmdb"))
    agree = differ = 0
    found = errors = 0
    for f in files:
        try:
            r = maxminddb.open_database(os.path.join(d, f))
        except Exception as e:
            theirs_open = str(e)
        else:
            theirs_open = None
        if theirs_open or f in opened:
            ok = bool(theirs_open) == (f in opened)
            print(f"{f}: open {'refused by both' if ok else 'DIFFERS'} (ours: {opened.get(f)}, MaxMind's: {theirs_open})")
            agree += ok
            differ += not ok
            continue
        fa = fd = 0
        for (ff, ip), j in ours.items():
            if ff != f:
                continue
            try:
                v, plen = r.get_with_prefix_len(ip)
                theirs = ("value", norm(v), plen if v is not None else None)
            except ValueError as e:
                # an IPv6 address in an IPv4-only database: nothing there, for ctrlpanel too
                theirs = ("value", None, None) if "IPv6 address in an IPv4-only database" in str(e) else ("error", str(e), None)
            except Exception as e:
                theirs = ("error", str(e), None)
            if "error" in j:
                mine = ("error", j["error"], None)
            else:
                mine = ("value", j["value"], j.get("len") if j["value"] is not None else None)
            ok = mine[0] == theirs[0] and (mine[0] == "error" or (same(mine[1], theirs[1]) and mine[2] == theirs[2]))
            if ok:
                fa += 1
                found += mine[0] == "value" and mine[1] is not None
                errors += mine[0] == "error"
            else:
                fd += 1
                if fd <= 5:
                    print(f"  {f} {ip}: ours {mine} MaxMind's {theirs}")
        print(f"{f}: {fa} agree, {fd} differ")
        agree += fa
        differ += fd
    print(f"in all: {agree} agree, {differ} differ ({found} lookups with data, {errors} refused by both as damaged)")
    return 1 if differ else 0


if __name__ == "__main__":
    if sys.argv[1] == "ips":
        open(sys.argv[2], "w").write("\n".join(ips()) + "\n")
    else:
        sys.exit(compare(sys.argv[2], sys.argv[3]))
