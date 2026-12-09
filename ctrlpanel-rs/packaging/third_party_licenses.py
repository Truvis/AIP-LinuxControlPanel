#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Write THIRD-PARTY-LICENSES.txt: every crate the release build of ctrlpanel compiles (normal
dependencies for x86_64 Linux, as `cargo tree` reports them), with its license and the license
and notice files it ships. Offline: reads `cargo metadata` and the local registry sources.

  python3 packaging/third_party_licenses.py [OUTPUT]   (default dist/THIRD-PARTY-LICENSES.txt)"""
import json, os, re, subprocess, sys

# The repository root: this file is packaging/third_party_licenses.py.
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, "dist", "THIRD-PARTY-LICENSES.txt")
# Every package Cargo.lock can resolve for this target, with its license, repository and
# where its sources are (the local registry, or vendor/).
meta = json.loads(subprocess.run(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--offline",
     "--filter-platform", "x86_64-unknown-linux-gnu", "--manifest-path", os.path.join(root, "Cargo.toml")],
    check=True, capture_output=True, text=True).stdout)

pkgs = {p["id"]: p for p in meta["packages"]}
# cargo tree prints names and versions; this maps them back to package ids.
by_name = {(p["name"], p["version"]): pid for pid, p in pkgs.items()}

# The crates compiled into the binary: normal dependencies (not dev- or build-dependencies) for
# this target, with the features the build really enables. cargo tree applies the feature
# resolver the build uses; cargo metadata's graph unifies features and lists more.
tree = subprocess.run(
    ["cargo", "tree", "--locked", "--offline", "-e", "normal", "--target", "x86_64-unknown-linux-gnu",
     "--prefix", "none", "--format", "{p}", "--manifest-path", os.path.join(root, "Cargo.toml")],
    check=True, capture_output=True, text=True).stdout
seen = set()
for line in tree.splitlines():
    m = re.match(r"(\S+) v(\S+)", line)
    if m and m.group(1) != "ctrlpanel":
        seen.add(by_name[(m.group(1), m.group(2))])

# The files that carry a license or notice: LICENSE*, LICENCE*, COPYING*, NOTICE*, ...
NAMES = re.compile(r"^(licen[cs]e|copying|notice|unlicense|copyright)", re.I)
lines = [
    "Third-party software in ctrlpanel",
    "",
    "Building ctrlpanel compiles the following Rust crates; all but the procedural macros end up in",
    "the binary. Each is listed with its license and the license and notice files it ships.",
    "ctrlpanel itself is under the MIT license (LICENSE).",
    "",
]
for pid in sorted(seen, key=lambda i: (pkgs[i]["name"], pkgs[i]["version"])):
    p = pkgs[pid]
    lines += ["=" * 78, f"{p['name']} {p['version']}  ({p.get('license') or 'license file: ' + str(p.get('license_file'))})"]
    if p.get("repository"):
        lines.append(p["repository"])
    lines.append("=" * 78)
    d = os.path.dirname(p["manifest_path"])
    files = sorted(f for f in os.listdir(d) if NAMES.match(f) and os.path.isfile(os.path.join(d, f)))
    # A license-file named in Cargo.toml that the pattern didn't catch.
    if p.get("license_file") and os.path.basename(p["license_file"]) not in files:
        files.append(p["license_file"])
    if not files:
        lines += ["(no license file in the published crate; the license above applies)", ""]
    for f in files:
        with open(os.path.join(d, f), encoding="utf-8", errors="replace") as fh:
            lines += [f"--- {f}", fh.read().rstrip(), ""]

os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
with open(out, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
print(f"{out}: {len(seen)} crates")
