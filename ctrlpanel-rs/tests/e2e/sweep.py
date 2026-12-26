#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Every management suite on every distribution, in Docker containers booted with systemd.

usage: python3 tests/e2e/sweep.py BINARY OUTDIR [NAME...]     (from ctrlpanel-rs/; root, docker)

For each distribution: a privileged container whose PID 1 is sweep-boot.sh (packages, a cgroup
of its own, then systemd), the services the suites expect started, then each suite in turn with
its output in OUTDIR/NAME/SUITE.log, and the command-line matrix as root and as nobody from the
host. EXTRA_CA=FILE: a CA the containers trust (a TLS-intercepting proxy in front of the
mirrors). OUTDIR/results.json and OUTDIR/results.md collect the counts. JOBS=N distributions at a
time (default 3); the container is removed once its suites end (KEEP=1 keeps it). Run again
with the same OUTDIR to resume: distributions that finished are kept (FORCE=1 reruns them);
SUITES="e2e-apps.sh cli_matrix" reruns only those on the distributions named, keeping the rest.
"""
import json, os, re, shutil, signal, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
DISTROS = {
    "deb12": ("public.ecr.aws/docker/library/debian:12", "deb"),
    "deb13": ("public.ecr.aws/docker/library/debian:13", "deb"),
    "u2204": ("public.ecr.aws/ubuntu/ubuntu:22.04", "deb"),
    "u2404": ("public.ecr.aws/ubuntu/ubuntu:24.04", "deb"),
    "u2604": ("mirror.gcr.io/library/ubuntu:26.04", "deb"),
    "fed41": ("quay.io/fedora/fedora:41", "rpm"),
    "fed44": ("quay.io/fedora/fedora:44", "rpm"),
    "alma8": ("quay.io/almalinuxorg/almalinux:8", "rpm"),
    "alma9": ("quay.io/almalinuxorg/almalinux:9", "rpm"),
    "alma10": ("quay.io/almalinuxorg/almalinux:10", "rpm"),
    "rocky8": ("quay.io/rockylinux/rockylinux:8", "rpm"),
    "cs9": ("quay.io/centos/centos:stream9", "rpm"),
    "cs10": ("quay.io/centos/centos:stream10", "rpm"),
    "al2023": ("public.ecr.aws/amazonlinux/amazonlinux:2023", "rpm"),
    "arch": ("ghcr.io/archlinux/archlinux:latest", "arch"),
}
# in this order: the firewall last, after the suites that read it as shipped
COMMON = ["e2e.sh", "e2e-hooks.sh", "e2e-preload.sh", "e2e-checks.sh", "e2e-persist.sh",
          "e2e-report.sh", "e2e-apps.sh", "e2e-manage.sh", "e2e-perfhist.sh", "e2e-autofs.sh",
          "e2e-interrupt.py", "term_gone.py", "e2e-startup.sh", "e2e-sshkeys.sh", "sshkeys_ui.py", "password_ui.py", "settings_ui.py",
          "e2e-settings.sh", "e2e-investigate.sh", "investigate_ui.py", "e2e-backups.sh", "e2e-dryrun.sh", "e2e-flatpak.sh", "e2e-autostart.py", "e2e-netmon-systemd.sh",
          "e2e-conns.sh", "conns_ui.py", "e2e-closer.sh", "closer_ui.py", "e2e-keep.sh", "e2e-fw.sh", "e2e-fwrules.sh", "e2e-fw-edit.sh", "popup_audit.py",
          "tab_latency.py", "tab_latency_user.py"]
EXTRA = {"rpm": ["e2e-rpm.sh", "e2e-rhel-checks.sh", "e2e-apps-rpm.sh"], "arch": ["e2e-arch.sh"],
         "deb": ["upgrades_ui.py"]}
# after everything else: it installs every pending update, which the suites before it read
# (upgrades_ui.py's pending updates, e2e-rpm.sh's pending security update)
LAST = ["e2e-upgrades.sh"]
# run only when SUITES names them (they add most of an hour each)
OPTIONAL = ["popup_audit_user.py"]
SKIP = {("arch", "e2e-autofs.sh"): "autofs is only in the AUR"}
# a suite whose tool isn't packaged for the distribution (sweep-boot.sh's extras) is skipped,
# saying so, rather than failed
NEEDS = {"e2e-backups.sh": "restic", "e2e-flatpak.sh": "flatpak", "upgrades_ui.py": "apt-get"}
# what a suite takes after the binary, by family
ARGS = {("deb", "e2e-fwrules.sh"): ["ufw"], ("arch", "e2e-fwrules.sh"): ["ufw"],
        ("rpm", "e2e-fwrules.sh"): ["firewalld"]}
# run in the container before the suite: e2e-autostart.py runs the panel from where an
# administrator installs it; e2e-fw-edit.sh edits the rules of the firewall in charge
PRE = {"e2e-autostart.py": "install -m 755 /work/ctrlpanel /usr/local/bin/ctrlpanel",
       "e2e-fw-edit.sh": "if command -v ufw >/dev/null; then ufw allow 22/tcp >/dev/null && ufw --force enable >/dev/null; "
                         "else systemctl start firewalld; fi"}
POST = {"e2e-autostart.py": "rm -f /usr/local/bin/ctrlpanel",
        "e2e-fw-edit.sh": "if command -v ufw >/dev/null; then ufw --force disable >/dev/null; else systemctl stop firewalld; fi"}
# suites that need the machine's own process numbers, or the kernel loads no program for them that says who makes a
# socket (outside()). One at a time on a machine: they would see each other's network namespaces
OUTSIDE = {"e2e-closer.sh", "closer_ui.py"}
ALONE = threading.Lock()
TIMEOUT = 1800
# suites that need longer: popup_audit.py walks every section, sub-tab and popup
# a row of each kind (popup_audit.py) makes a walk about 1.2 to 1.5 times as long; as nobody, with
# three distributions at once on four cores, past 90 minutes
TIMEOUTS = {"popup_audit.py": 10800, "popup_audit_user.py": 10800}
COUNTS = [re.compile(r"(\d+) passed, (\d+) failed"), re.compile(r"passed (\d+), failed (\d+)")]


def sh(cmd, timeout=None, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def counts(text):
    """(passed, failed) from the suite's last summary line, or None."""
    for line in reversed(text.splitlines()):
        for rx in COUNTS:
            m = rx.search(line)
            if m:
                return int(m.group(1)), int(m.group(2))
    return None


def inside(c):
    """A command run in the container as a transient service of its systemd (systemd-run --wait
    --pipe passes the output and the exit status through), as an administrator's shell would be:
    docker exec alone leaves the process outside the container's cgroups, where every path has
    /sw-NAME in front and systemd 257's logind can't place the caller ("Could not enable linger:
    Protocol driver not attached")."""
    # the walkers' own settings (AUDIT_SECTIONS="5" walks Network alone) reach the suite
    own = [f"--setenv={k}={os.environ[k]}" for k in ("AUDIT_SECTIONS", "AUDIT_KINDS", "AUDIT_SCAN", "TAB_LIMIT")
           if os.environ.get(k)]
    return ["docker", "exec", c, "systemd-run", "--wait", "--pipe", "--quiet", "--collect",
            "-p", "WorkingDirectory=/work", "--setenv=HOME=/root", "--setenv=LANG=C.UTF-8", *own, "--"]


def outside(c, cmd, env, timeout):
    """A command in the container's files, network and host name, but with the process numbers of this machine, and in
    its topmost control group, where every process of the machine can be told of: (output, exit status)."""
    pid = sh(["docker", "inspect", "-f", "{{.State.Pid}}", c]).stdout.strip()
    # (writing 0 moves the writer: cgroups(7). /proc has to be mounted anew, as the container's has other numbers)
    go = """for d in /sys/fs/cgroup/unified /sys/fs/cgroup; do
    [ -w $d/cgroup.procs ] && echo 0 > $d/cgroup.procs && break
done
exec nsenter -t "$0" -m -u -i -n -- unshare -m sh -c 'mount -t proc proc /proc && cd /work && exec "$@"' sh "$@"
"""
    path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    p = subprocess.Popen(["sh", "-c", go, pid, "env", "-i", "PATH=" + path, "HOME=/root", "LANG=C.UTF-8", *env, *cmd],
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True)
    try:
        return p.communicate(timeout=timeout)[0], p.returncode
    except subprocess.TimeoutExpired:
        # its own end first, as it takes away what it has made
        for sig, wait in ((signal.SIGTERM, 60), (signal.SIGKILL, None)):
            os.killpg(p.pid, sig)
            try:
                return p.communicate(timeout=wait)[0] + "\nTIMEOUT", -1
            except subprocess.TimeoutExpired:
                pass


def setup_services(c, fam):
    """Start what the suites expect running; nginx without IPv6 needs its [::] listen gone."""
    units = {"deb": "ssh cron nginx haproxy", "rpm": "sshd crond nginx haproxy",
             "arch": "sshd cronie nginx haproxy"}[fam]
    script = f"""
# each distribution's own default for SSH: Ubuntu 22.10 and later listen through ssh.socket
# (enabled at install), which the suites expect to find idle
for u in {units}; do
    case $u in ssh) systemctl -q is-enabled ssh.socket 2>/dev/null && systemctl start ssh.socket && continue ;; esac
    systemctl enable --now $u >/dev/null 2>&1 || echo "start $u failed"
done
if ! systemctl -q is-active nginx && [ ! -e /proc/net/if_inet6 ]; then
    sed -i -E '/listen[[:space:]]+\\[::\\]/d' /etc/nginx/sites-enabled/default /etc/nginx/nginx.conf 2>/dev/null
    systemctl restart nginx
fi
systemctl is-active {units} | tr '\\n' ' '
"""
    return sh(["docker", "exec", c, "sh", "-c", script], timeout=300).stdout.strip()


def run_distro(name, binary, out, results, lock):
    image, fam = DISTROS[name]
    c = f"sw-{name}"
    work = os.path.join(out, name, "work")
    logs = os.path.join(out, name)
    os.makedirs(work, exist_ok=True)
    for f in os.listdir(HERE):
        p = os.path.join(HERE, f)
        if os.path.isfile(p):
            shutil.copy(p, work)
    shutil.copy(binary, os.path.join(work, "ctrlpanel"))
    if os.environ.get("EXTRA_CA"):
        shutil.copy(os.environ["EXTRA_CA"], os.path.join(work, "extra-ca.crt"))
    import pyte, wcwidth  # the host's, for the Python suites where the distribution has none
    for mod in (pyte, wcwidth):
        src = os.path.dirname(mod.__file__)
        shutil.copytree(src, os.path.join(work, "pylib", os.path.basename(src)), dirs_exist_ok=True)
    only = os.environ.get("SUITES", "").split()
    # SUITES="a b": only those, the other results of an earlier run kept
    res = dict(results.get(name, {})) if only else {}
    res.update({"image": image, "family": fam})
    res["suites"] = dict(res.get("suites", {})) if only else {}
    res.pop("error", None)

    def note(key, val):
        with lock:
            res[key] = val
            results[name] = res

    subprocess.run(["docker", "rm", "-f", c], capture_output=True)
    r = sh(["docker", "run", "-d", "--name", c, "--hostname", c, "--privileged", "--cgroupns=host",
            "--tmpfs", "/run", "--tmpfs", "/run/lock", "-v", f"{work}:/work", image,
            "sh", "/work/sweep-boot.sh", fam, c])
    if r.returncode:
        note("error", "can't start: " + r.stderr.strip()[-300:])
        return
    t0 = time.time()
    state = ""
    while time.time() - t0 < 1500:
        time.sleep(10)
        if os.path.exists(os.path.join(work, "installed")):
            state = sh(["docker", "exec", c, "systemctl", "is-system-running"], timeout=60).stdout.strip()
            if state in ("running", "degraded"):
                break
        if sh(["docker", "inspect", "-f", "{{.State.Running}}", c]).stdout.strip() != "true":
            state = "exited"
            break
    blog = os.path.join(work, "boot.log")
    missing = re.findall(r"^MISSING (\S+)", open(blog).read(), re.M) if os.path.exists(blog) else []
    note("boot", {"state": state, "seconds": int(time.time() - t0), "missing": missing})
    if state not in ("running", "degraded"):
        note("error", f"didn't boot ({state})")
        return
    note("services", setup_services(c, fam))
    note("systemd", sh(["docker", "exec", c, "sh", "-c", "systemctl --version | head -1"]).stdout.strip())
    note("os", sh(["docker", "exec", c, "sh", "-c", ". /etc/os-release; echo $PRETTY_NAME"]).stdout.strip())
    # pyte needs Python 3.8: AlmaLinux and Rocky 8 have 3.6 as python3, and sweep-boot.sh adds
    # AppStream's python3.12 beside it
    py = None
    for cand in ("python3", "python3.12"):
        if sh([*inside(c), cand, "-c", "import sys; sys.exit(sys.version_info < (3, 8))"], timeout=120).returncode == 0:
            py = cand
            break
    py38 = py is not None
    note("python", py or "older than 3.8")
    for suite in COMMON + EXTRA[fam] + LAST + [s for s in OPTIONAL if s in only]:
        if only and suite not in only:
            continue
        if (fam, suite) in SKIP:
            res["suites"][suite] = {"skipped": SKIP[(fam, suite)]}
            continue
        with open(os.path.join(work, suite)) as f:
            body = f.read()
        if suite.endswith(".py") and "pyte" in body and not py38:
            res["suites"][suite] = {"skipped": "pyte needs Python 3.8"}
            continue
        need = NEEDS.get(suite)
        if need and sh(["docker", "exec", c, "sh", "-c", f"command -v {need}"], timeout=60).returncode:
            res["suites"][suite] = {"skipped": f"{need} isn't packaged here"}
            continue
        runner = (py or "python3") if suite.endswith(".py") else ("bash" if "bash" in body.split("\n", 1)[0] else "sh")
        if suite in PRE:
            sh(["docker", "exec", c, "sh", "-c", PRE[suite]], timeout=300)
        t1 = time.time()
        # the Python suites find pyte in /work/pylib where the distribution has none
        env = ["--setenv=PYTHONPATH=/work/pylib"] if suite.endswith(".py") else []
        cmd = inside(c)
        cmd = cmd[:-1] + env + ["--"]
        try:
            if suite in OUTSIDE:
                with ALONE:
                    t1 = time.time()
                    text, rc = outside(c, [runner, f"/work/{suite}", "/work/ctrlpanel"], [e.replace("--setenv=", "") for e in env], TIMEOUTS.get(suite, TIMEOUT))
            else:
                r = sh([*cmd, runner, f"/work/{suite}", "/work/ctrlpanel", *ARGS.get((fam, suite), [])], timeout=TIMEOUTS.get(suite, TIMEOUT))
                text, rc = r.stdout + r.stderr, r.returncode
        except subprocess.TimeoutExpired as e:
            text, rc = (e.stdout or b"").decode(errors="replace") + "\nTIMEOUT", -1
            # the time limit stops docker exec, not the transient unit in the container: the suite
            # would run on, and the next run couldn't replace /work/ctrlpanel ("Text file busy")
            sh(["docker", "exec", c, "pkill", "-f", f"/work/{suite}"], timeout=60)
        if suite in POST:
            sh(["docker", "exec", c, "sh", "-c", POST[suite]], timeout=300)
        with open(os.path.join(logs, suite + ".log"), "w") as f:
            f.write(text)
        n = counts(text)
        # a suite with nothing to test here says why and exits 0 without counts (upgrades_ui.py
        # with no update pending)
        if n is None and rc == 0 and text.strip() and len(text.strip().splitlines()) <= 3:
            with lock:
                res["suites"][suite] = {"skipped": text.strip().splitlines()[-1][:120]}
                results[name] = res
            continue
        fails = [l.strip() for l in text.splitlines() if re.match(r"\s*(FAIL|not ok|BAD)\b", l)]
        with lock:
            res["suites"][suite] = {"passed": n[0] if n else None, "failed": n[1] if n else None,
                                    "rc": rc, "seconds": int(time.time() - t1), "fails": fails[:40]}
            results[name] = res
        save(out, results, lock)
    for who, uid in ((("root", []), ("nobody", ["65534"])) if not only or "cli_matrix" in only else ()):
        # the matrix switches to the user itself (setpriv), and judges the answers as that user's
        r = sh(["python3", os.path.join(HERE, "cli_matrix.py"), f"{name}-{who}", "/work/ctrlpanel", *uid, "--",
                *inside(c)], timeout=TIMEOUT)
        with open(os.path.join(logs, f"cli_matrix-{who}.log"), "w") as f:
            f.write(r.stdout + r.stderr)
        last = (r.stdout.strip().splitlines() or [""])[-1]
        with lock:
            res["suites"][f"cli_matrix ({who})"] = {"summary": last, "rc": r.returncode}
    save(out, results, lock)
    if not os.environ.get("KEEP"):
        subprocess.run(["docker", "rm", "-f", c], capture_output=True)
        # the cgroup directories the container's systemd left behind
        subprocess.run(f"find /sys/fs/cgroup/unified/{c} -depth -type d -exec rmdir {{}} + 2>/dev/null", shell=True)


def save(out, results, lock):
    with lock:
        data = json.dumps(results, indent=1, sort_keys=True)
    with open(os.path.join(out, "results.json"), "w") as f:
        f.write(data)
    rows = []
    for name in sorted(results):
        r = results[name]
        if "error" in r:
            rows.append(f"| {name} | {r.get('os', r['image'])} | {r['error']} |")
            continue
        cells = []
        for s, v in r.get("suites", {}).items():
            if "skipped" in v:
                cells.append(f"{s} skipped")
            elif "summary" in v:
                cells.append(f"{s}: {v['summary']}")
            else:
                cells.append(f"{s} {v['passed']}/{(v['passed'] or 0) + (v['failed'] or 0)}" if v["passed"] is not None
                             else f"{s} no result (rc {v['rc']})")
        rows.append(f"| {name} | {r.get('os', r['image'])}, {r.get('systemd', '')} | {'; '.join(cells)} |")
    with open(os.path.join(out, "results.md"), "w") as f:
        f.write("| | system | suites |\n|---|---|---|\n" + "\n".join(rows) + "\n")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    binary, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    names = sys.argv[3:] or list(DISTROS)
    os.makedirs(out, exist_ok=True)
    results, lock = {}, threading.Lock()
    if os.path.exists(os.path.join(out, "results.json")):
        with open(os.path.join(out, "results.json")) as f:
            results.update(json.load(f))
    gate = threading.Semaphore(int(os.environ.get("JOBS", "3")))

    def one(n):
        # a distribution whose run ended (its matrix as nobody recorded) is kept; FORCE=1 reruns it
        if not os.environ.get("FORCE") and not os.environ.get("SUITES") and "cli_matrix (nobody)" in results.get(n, {}).get("suites", {}):
            print(f"{n} kept from the last run", flush=True)
            return
        with gate:
            try:
                run_distro(n, binary, out, results, lock)
            except Exception as e:  # one distribution's trouble mustn't stop the others
                with lock:
                    results.setdefault(n, {"image": DISTROS[n][0]})["error"] = f"runner: {e!r}"
            save(out, results, lock)
            print(f"{n} done", flush=True)

    threads = [threading.Thread(target=one, args=(n,)) for n in names]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(open(os.path.join(out, "results.md")).read())


if __name__ == "__main__":
    main()
