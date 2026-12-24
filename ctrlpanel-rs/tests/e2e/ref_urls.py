#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Ask every reference the panel offers whether it still opens: the guide's, each check's and each
kernel setting's. A documentation site that moves a page leaves a link that leads nowhere, and no unit
test can see that. Needs the network and nothing else; sends one ordinary request per address.

  cargo test print_references -- --ignored --nocapture | python3 tests/e2e/ref_urls.py

Exits 1 when an address is gone (404, 410, no such host), or the place it names in the page (#...) is.
One that only refuses scripts (401, 403,
429) or doesn't answer in time is listed, and doesn't count."""
import collections, concurrent.futures, re, subprocess, sys, urllib.parse

full = sorted({l[4:].strip() for l in sys.stdin if l.startswith("REF ")})
urls = sorted({u.split("#")[0] for u in full})
# the places in each page that somebody is sent to
places = collections.defaultdict(set)
for u in full:
    if "#" in u:
        places[u.split("#")[0]].add(u.split("#", 1)[1])
if not urls:
    sys.exit("no 'REF address' line on standard input: see the top of this file")


def ask(u, tries=3):
    code, end, page = "000", u, ""
    for _ in range(tries):
        r = subprocess.run(["curl", "-sSL", "-o", "-" if places[u] else "/dev/null", "--proto", "=https", "--proto-redir", "=https", "--max-time", "25", "-A", "Mozilla/5.0 (X11; Linux x86_64)", "-w", "\n%{http_code} %{url_effective}", u], capture_output=True, text=True, errors="replace")
        page, _, last = r.stdout.rpartition("\n")
        code, _, end = last.partition(" ")
        if code not in ("000", "429", "500", "502", "503", "504"):
            break
    lost = [p for p in sorted(places[u]) if code.startswith("2") and not re.search(r"""\b(?:id|name)=["']?%s["'\s>]""" % re.escape(p), page)]
    return u, code, end, r.stderr.strip(), lost


by_host = collections.defaultdict(list)
for u in urls:
    by_host[urllib.parse.urlsplit(u).netloc].append(u)
# one address at a time from each site, several sites at once: a crawl that gets blocked says nothing
with concurrent.futures.ThreadPoolExecutor(16) as ex:
    results = [r for part in ex.map(lambda v: [ask(u) for u in v], by_host.values()) for r in part]
gone = [r for r in results if r[1] in ("404", "410") or "Could not resolve" in r[3]]
unsure = [r for r in results if r not in gone and not r[1].startswith("2")]
lost = [f"{r[0]}#{p}" for r in results for p in r[4]]
for u, code, end, err, _ in gone:
    print(f"GONE  {code}  {u}  {err}")
for u, code, end, err, _ in unsure:
    print(f"?     {code}  {u}  {re.sub(r'^curl: ', '', err)}")
for u in lost:
    print(f"PLACE {u} opens, but the page has no such place")
print(f"{len(urls)} references on {len(by_host)} sites: {len(results) - len(gone) - len(unsure)} open, {len(unsure)} can't tell, {len(gone)} gone; {len(full) - len([u for u in full if '#' not in u])} places in them, {len(lost)} gone")
sys.exit(bool(gone or lost))
