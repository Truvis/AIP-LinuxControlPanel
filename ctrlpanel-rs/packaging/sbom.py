#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Write a CycloneDX SBOM of the ctrlpanel binary (dist/ctrlpanel.cdx.json by default).

cargo-cyclonedx makes the SBOM; it describes the dependency graph Cargo.lock allows, which
includes optional crates the build never compiles (ratatui's termwiz backend, for one). This
keeps only the crates `cargo tree` says the release build compiles for x86_64 Linux, so a
vulnerability scan of the SBOM matches what was built.

  cargo install --locked cargo-cyclonedx
  python3 packaging/sbom.py [OUTPUT]"""
import json, os, re, shutil, subprocess, sys, tempfile

# The repository root: this file is packaging/sbom.py.
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, "dist", "ctrlpanel.cdx.json")
target = "x86_64-unknown-linux-gnu"
manifest = os.path.join(root, "Cargo.toml")

if subprocess.run(["cargo", "cyclonedx", "--version"], capture_output=True).returncode != 0:
    sys.exit("sbom: cargo-cyclonedx isn't installed (cargo install --locked cargo-cyclonedx)")

# What the release build compiles: no network and Cargo.lock as it is (--offline --locked),
# normal dependencies only (-e normal: no dev- or build-dependencies), for the release target,
# one "name vVERSION" per line (--prefix none --format {p}; a crate can repeat, the set keeps
# one of each).
tree = subprocess.run(["cargo", "tree", "--locked", "--offline", "-e", "normal", "--target", target,
                       "--prefix", "none", "--format", "{p}", "--manifest-path", manifest],
                      check=True, capture_output=True, text=True).stdout
built = {m.groups() for m in (re.match(r"(\S+) v(\S+)", l) for l in tree.splitlines()) if m}

with tempfile.TemporaryDirectory() as tmp:
    # cargo-cyclonedx writes the file next to Cargo.toml; move it out of the tree at once
    # JSON, CycloneDX 1.6, the release target, build-dependencies left out
    subprocess.run(["cargo", "cyclonedx", "--manifest-path", manifest, "-f", "json", "--target", target,
                    "--no-build-deps", "--spec-version", "1.6", "--override-filename", "ctrlpanel-sbom-tmp", "-q"],
                   check=True)
    src = os.path.join(root, "ctrlpanel-sbom-tmp.json")
    shutil.move(src, os.path.join(tmp, "bom.json"))
    with open(os.path.join(tmp, "bom.json")) as fh:
        bom = json.load(fh)

before = len(bom.get("components", []))
# Keep the components the build compiles; the references that stay valid are theirs, the
# binary's own and its subcomponents'.
keep = [c for c in bom.get("components", []) if (c.get("name"), c.get("version")) in built]
refs = {c["bom-ref"] for c in keep} | {bom["metadata"]["component"]["bom-ref"]}
for c in bom["metadata"]["component"].get("components", []):
    refs.add(c["bom-ref"])
bom["components"] = keep
# The dependency graph without the dropped components, on either side of an edge.
bom["dependencies"] = [
    {**d, "dependsOn": [x for x in d.get("dependsOn", []) if x in refs]}
    for d in bom.get("dependencies", []) if d["ref"] in refs
]
os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
with open(out, "w") as fh:
    json.dump(bom, fh, indent=2)
    fh.write("\n")
print(f"{out}: {len(keep)} components (of {before} that Cargo.lock allows)")
