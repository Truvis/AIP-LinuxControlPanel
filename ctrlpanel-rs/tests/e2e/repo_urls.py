#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Checks the repository catalog's third-party definitions against the vendors' servers.

For every keyed third-party entry on every release and CPU the catalog offers it for, the
`vendor_urls` test prints each key URL with its pinned fingerprints and each repository's
metadata URL. This fetches each one once (curl) and checks that:

  key   every primary key in the file is pinned (gpg --show-keys), as ctrlpanel requires;
  apt   the Release file exists, lists the entry's components and CPU, and a package index it
        names lists at least one package (a suite can be signed and empty);
  dnf   repodata/repomd.xml exists;
  list  a metalink names repomd.xml, a mirror list names at least one mirror.

So a release the catalog offers that the vendor doesn't serve fails here, before a user's apt or
dnf does. Needs network access to the vendors, curl and gpg:

  cargo test vendor_urls -- --ignored --nocapture | python3 tests/e2e/repo_urls.py
"""

import concurrent.futures
import gzip
import lzma
import os
import re
import subprocess
import sys
import tempfile


def fetch(url):
    """The body and HTTP status of `url` (redirects followed)."""
    with tempfile.NamedTemporaryFile() as f:
        r = subprocess.run(["curl", "-sL", "--max-time", "40", "--retry", "2", "-o", f.name, "-w", "%{http_code}", url], capture_output=True, text=True)
        return open(f.name, "rb").read(), r.stdout.strip()


def fingerprints(data):
    """The primary keys' fingerprints in a key file, by gpg in a keyring of its own."""
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home, 0o700)
        r = subprocess.run(["gpg", "--homedir", home, "--show-keys", "--with-colons"], input=data, capture_output=True)
        out, want = [], False
        for line in r.stdout.decode(errors="replace").splitlines():
            f = line.split(":")
            if f[0] == "pub":
                want = True
            elif f[0] == "fpr" and want:
                out.append(f[9])
                want = False
            elif f[0] == "sub":
                want = False
        return out


def check(kind, url, extra, got):
    body, code = got
    if code != "200":
        return f"HTTP {code}"
    if kind == "key":
        pins = set(extra.split(","))
        fps = fingerprints(body)
        if not fps:
            return "no OpenPGP key in it"
        bad = [f for f in fps if f not in pins]
        return f"unpinned keys {bad}" if bad else None
    text = body.decode(errors="replace")
    if kind == "apt":
        comps, arch = extra.split("|")
        # some vendors separate the values with commas (Falco's "amd64,arm64")
        field = lambda name: next((l.split(":", 1)[1].replace(",", " ").split() for l in text.splitlines() if l.startswith(name + ":")), None)
        have = field("Components")
        if comps and have is not None:
            # a component may be listed with its path (updates/main)
            missing = [c for c in comps.split() if c not in have and not any(h.endswith("/" + c) for h in have)]
            if missing:
                return f"components {missing} not in {have}"
        arches = field("Architectures")
        if arch and arches is not None and arch not in arches and "all" not in arches:
            return f"{arch} not in {arches}"
        if not re.search(r"^(Origin|Label|Suite|Codename|Date):", text, re.M):
            return "not a Release file"
        # a signed suite can still hold nothing for this CPU: its package index must list a package
        names = sorted({l.split()[-1] for l in text.splitlines() if re.search(r"(^|/)Packages(\.gz|\.xz)?$", l.strip()) and (not arch or f"binary-{arch}/" in l or "binary-all/" in l or "/" not in l.split()[-1])})
        if not names:
            return None if not arch else f"no package index for {arch} listed"
        base = url.rsplit("/", 1)[0]
        for name in sorted(names, key=lambda n: (not n.endswith(".gz"), n)):
            body, code = fetch(f"{base}/{name}")
            if code != "200":
                continue
            try:
                data = gzip.decompress(body) if name.endswith(".gz") else lzma.decompress(body) if name.endswith(".xz") else body
            except Exception:
                continue
            if re.search(rb"^Package:", data, re.M):
                return None
        return f"its package index ({', '.join(names[:2])}) lists no package"
    if kind == "dnf":
        return None if "<repomd" in text else "not repomd.xml"
    if kind == "list":
        if "metalink" in url:
            return None if "repomd.xml" in text else "the metalink names no repomd.xml (no such repository)"
        return None if re.search(r"^https?://", text, re.M) else "no mirror listed"
    return f"unknown kind {kind}"


def main():
    rows = [l.rstrip("\n").split("\t") for l in sys.stdin if re.match(r"^(key|apt|dnf|list)\t", l)]
    if not rows:
        sys.exit("nothing on standard input: run cargo test vendor_urls -- --ignored --nocapture | python3 repo_urls.py")
    urls = sorted({r[2] for r in rows})
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        got = dict(zip(urls, ex.map(fetch, urls)))
    fails = 0
    for kind, what, url, extra in (r + [""] * (4 - len(r)) for r in rows):
        why = check(kind, url, extra, got[url])
        if why:
            fails += 1
            print(f"  FAIL  {what}: {kind} {url}: {why}")
    print(f"\n{len(rows) - fails} passed, {fails} failed ({len(urls)} URLs fetched)")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
