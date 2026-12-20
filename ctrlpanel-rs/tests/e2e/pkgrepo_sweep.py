#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The package repositories on every distribution: e2e-pkgrepo.sh in a plain container of each.

usage: python3 tests/e2e/pkgrepo_sweep.py SITES OUTDIR [NAME...]     (root, docker)

SITES holds three sites from packaging/repo/build-repos.sh, built for BASE_URL
http://HOST:PORT: site1 (release 1), site2 (releases 1 and 2) and site-evil (release 3, signed
with another key). A web server on HOST:PORT (HOST the docker bridge, 172.17.0.1, PORT 8765;
HOST= and PORT= change them) serves OUTDIR/serve/NAME to the container for NAME, which
"publishes" a site by copying it there. NAME is any of sweep.py's distributions (default all).
EXTRA_CA=FILE: a CA the containers trust. JOBS=N at a time (default 5). Logs in
OUTDIR/NAME.log, counts in OUTDIR/results.json.
"""
import http.server, json, os, re, socketserver, subprocess, sys, threading
from functools import partial

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from sweep import DISTROS  # noqa: E402


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def one(name, sites, out, host, port):
    image = DISTROS[name][0]
    serve = os.path.join(out, "serve", name)
    os.makedirs(serve, exist_ok=True)
    cmd = ["docker", "run", "--rm", "--name", f"pkgrepo-{name}",
           "-v", f"{sites}:/sites:ro", "-v", f"{serve}:/serve",
           "-v", f"{os.path.join(HERE, 'e2e-pkgrepo.sh')}:/t.sh:ro",
           "-e", f"REPO_URL=http://{host}:{port}/serve/{name}"]
    if os.environ.get("EXTRA_CA"):
        cmd += ["-v", f"{os.environ['EXTRA_CA']}:/ca.crt:ro"]
    cmd += [image, "sh", "/t.sh"]
    with open(os.path.join(out, f"{name}.log"), "w") as log:
        try:
            p = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, timeout=1800)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", f"pkgrepo-{name}"], capture_output=True)
            rc = "timeout"
    text = open(os.path.join(out, f"{name}.log")).read()
    m = re.search(r"^(\d+) passed, (\d+) failed$", text, re.M)
    return {"rc": rc, "passed": int(m.group(1)) if m else 0, "failed": int(m.group(2)) if m else None}


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sites, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    names = sys.argv[3:] or list(DISTROS)
    host, port = os.environ.get("HOST", "172.17.0.1"), int(os.environ.get("PORT", "8765"))
    os.makedirs(os.path.join(out, "serve"), exist_ok=True)
    # the server's root is OUTDIR, so each container's folder is /serve/NAME
    srv = Server((host, port), partial(Quiet, directory=out))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    results, lock = {}, threading.Lock()
    todo = list(names)

    def worker():
        while True:
            with lock:
                if not todo:
                    return
                n = todo.pop(0)
            r = one(n, sites, out, host, port)
            with lock:
                results[n] = r
                print(f"{n:8} {r['passed']} passed, {r['failed']} failed (exit {r['rc']})", flush=True)

    ts = [threading.Thread(target=worker) for _ in range(int(os.environ.get("JOBS", "5")))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    srv.shutdown()
    json.dump(results, open(os.path.join(out, "results.json"), "w"), indent=1)
    bad = [n for n, r in results.items() if r["failed"] != 0]
    print("all passed" if not bad else f"failed: {' '.join(bad)}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
