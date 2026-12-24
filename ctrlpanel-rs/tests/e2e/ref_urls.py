#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Ask every reference the panel offers whether it still opens: the guide's, each check's and each
kernel setting's. A documentation site that moves a page leaves a link that leads nowhere, and no unit
test can see that. Needs the network and nothing else; sends one ordinary request per address.

  cargo test print_references -- --ignored --nocapture | python3 tests/e2e/ref_urls.py

Exits 1 when an address is gone (404, 410, no such host). One that only refuses scripts (401, 403,
429) or doesn't answer in time is listed, and doesn't count."""
import collections, concurrent.futures, re, subprocess, sys, urllib.parse

urls = sorted({l[4:].strip().split("#")[0] for l in sys.stdin if l.startswith("REF ")})
if not urls:
    sys.exit("no 'REF address' line on standard input: see the top of this file")


def ask(u, tries=3):
    code, end = "000", u
    for _ in range(tries):
        r = subprocess.run(["curl", "-sSL", "-o", "/dev/null", "--proto", "=https", "--proto-redir", "=https", "--max-time", "25", "-A", "Mozilla/5.0 (X11; Linux x86_64)", "-w", "%{http_code} %{url_effective}", u], capture_output=True, text=True)
        code, _, end = r.stdout.partition(" ")
        if code not in ("000", "429", "500", "502", "503", "504"):
            break
    return u, code, end, r.stderr.strip()


by_host = collections.defaultdict(list)
for u in urls:
    by_host[urllib.parse.urlsplit(u).netloc].append(u)
# one address at a time from each site, several sites at once: a crawl that gets blocked says nothing
with concurrent.futures.ThreadPoolExecutor(16) as ex:
    results = [r for part in ex.map(lambda v: [ask(u) for u in v], by_host.values()) for r in part]
gone = [r for r in results if r[1] in ("404", "410") or "Could not resolve" in r[3]]
unsure = [r for r in results if r not in gone and not r[1].startswith("2")]
for u, code, end, err in gone:
    print(f"GONE  {code}  {u}  {err}")
for u, code, end, err in unsure:
    print(f"?     {code}  {u}  {re.sub(r'^curl: ', '', err)}")
print(f"{len(urls)} references on {len(by_host)} sites: {len(results) - len(gone) - len(unsure)} open, {len(unsure)} can't tell, {len(gone)} gone")
sys.exit(bool(gone))
