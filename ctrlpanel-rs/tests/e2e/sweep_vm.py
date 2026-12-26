#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""The suites that need a kernel of their own, in QEMU guests (qemu_vm.py), one guest at a time.

usage: python3 tests/e2e/sweep_vm.py GUEST IMAGE BINARY OUTDIR [GROUP...]   (from ctrlpanel-rs/)

GUEST names the guest and its family: deb (Debian, Ubuntu: AppArmor) or rpm (Fedora, the RHEL
family: SELinux), as NAME:FAMILY (u2404:deb, alma9:rpm). IMAGE is a cloud image; first a guest
is prepared from it once (the packages every group needs, through PROXY with EXTRA_CA trusted,
pyte in /work/pylib), saved as OUTDIR/NAME-prep.qcow2, then each group boots a fresh overlay of
that with the blank disks or ACPI tables it needs, runs its suites (with the reboots some take)
and powers off. OUTDIR/NAME.json and OUTDIR/NAME/GROUP-N.log hold the results.

The environment qemu_vm.py reads still applies: CTRLPANEL_VM_SEED and CTRLPANEL_VM_PASSWORD for
cloud images that need a root password. PROXY=http://10.0.2.2:PORT is a proxy the guest reaches
the mirrors through; ACPI_THERMAL=thermal-zones.aml (iasl thermal-zones.asl) for the temps group.
"""
import json, os, re, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
PKGS = {
    "deb": "python3 lvm2 xfsprogs btrfs-progs dosfstools e2fsprogs fdisk mdadm nbd-client nbd-server "
           "open-iscsi tgt smbclient cron gnupg openssh-server smartmontools",
    "rpm": "python3 lvm2 xfsprogs btrfs-progs dosfstools e2fsprogs util-linux mdadm iscsi-initiator-utils "
           "nbd scsi-target-utils targetcli samba-client policycoreutils-python-utils cronie gnupg2 openssh-server audit smartmontools",
}
B = "/work/ctrlpanel"


def groups(fam):
    """GROUP: (blank disks, ACPI tables, steps); a step is a command (with its timeout) or 'reboot'.
    Blank disks are "NxSIZE", or "NxSIZE:BUS,BUS..." for disks on other buses (qemu_vm.py)."""
    mac = ([(f"sh /work/e2e-selinux.sh {B}", 3000), ("python3 /work/mac_ui.py", 900)] if fam == "rpm" else
           [(f"sh /work/e2e-apparmor.sh {B} 1", 1500), "reboot", (f"sh /work/e2e-apparmor.sh {B} 2", 600), "reboot",
            (f"sh /work/e2e-apparmor.sh {B} 3", 600), ("python3 /work/mac_ui.py", 900)])
    return {
        "disks": ("4x1G", "", [(f"sh /work/e2e-disks.sh {B}", 3600), (f"python3 /work/disks_ui.py {B}", 1200)]),
        "raid": ("4x256M", "", [(f"sh /work/e2e-raid.sh {B}", 5400), (f"python3 /work/raid_ui.py {B}", 900)]),
        "mac": ("", "", mac + [(f"sh /work/e2e-mac-overview.sh {B}", 1500)]),
        "kernel": ("", "", [(f"sh /work/e2e-modules.sh {B} 1", 1500), "reboot", (f"sh /work/e2e-modules.sh {B} 2", 600),
                            ("python3 /work/modules_ui.py", 900), (f"sh /work/e2e-troubleshoot.sh {B}", 1500),
                            (f"python3 /work/troubleshoot_ui.py {B}", 900),
                            # Tuning on this distribution's kernel: its own values, every form, set and rolled back
                            (f"bash /work/e2e-tuning.sh {B}", 900), (f"python3 /work/tuning_ui.py {B}", 1200),
                            (f"sh /work/e2e-rootscan.sh {B} /work/rk", 1500),
                            (f"python3 /work/rootscan_ui.py {B}", 900), (f"sh /work/e2e-checks.sh {B}", 3600),
                            # these two plant inert stand-ins (and take them away): after the checks
                            # that expect a clean system, with a reboot between them, since the
                            # kernel keeps logging the eBPF stand-in's bpf_probe_write_user warning
                            # (which the footholds' clean-system scan rightly flags)
                            (f"sh /work/e2e-rootkit-views.sh {B} /work/rk", 1800), "reboot",
                            (f"sh /work/e2e-rootkit-footholds.sh {B} /work/rk", 1800)]),
        # not the RHEL family's kernels: they have no btrfs
        "btrfs": ("4x1G", "", [(f"sh /work/e2e-btrfs.sh {B}", 2400), (f"python3 /work/btrfs_ui.py {B}", 900)]),
        # QEMU's SATA and NVMe drives answer SMART; its SCSI disk doesn't
        "smart": ("3x1G:sata,nvme,scsi", "", [(f"sh /work/e2e-smart.sh {B}", 900), (f"python3 /work/diskhealth_ui.py {B}", 900)]),
        "temps": ("", os.environ.get("ACPI_THERMAL", ""), [(f"sh /work/e2e-temps.sh {B}", 900), ("python3 /work/temps_ui.py", 600)]),
        "netdisk": ("", "", [("sh /work/netdisk-servers.sh", 600), (f"sh /work/e2e-netdisk.sh before {B}", 2400),
                             # the servers start at boot (enabled): run again they would restart under the
                             # clients that reconnected at boot
                             "reboot", (f"sh /work/e2e-netdisk.sh after {B}", 1200),
                             (f"python3 /work/netdisk_ui.py {B}", 1200)]),
        "shares": ("", "", [(f"bash /work/e2e-shares-vm.sh {B} /work/tty_answer.py", 2400), (f"python3 /work/shares_ui.py {B}", 1200),
                            (f"bash /work/e2e-share-health.sh {B}", 1500), (f"python3 /work/share_health_ui.py {B}", 900)]),
        # containers have the host's kernel, often without IPv6 or the bonding driver: this one has both
        "net": ("", "", [(f"sh /work/e2e-conns.sh {B}", 1800), (f"python3 /work/conns_ui.py {B}", 1800),
                         ("sh /work/net-vm-tools.sh", 900), (f"sh /work/e2e-net.sh {B}", 2400), (f"sh /work/e2e-net6.sh {B}", 1800),
                         (f"sh /work/e2e-bridges.sh {B}", 2400), (f"sh /work/e2e-routes.sh {B}", 1800), (f"sh /work/e2e-nat.sh {B} {'firewalld' if fam == 'rpm' else 'ufw'}", 1800)]),
        # a console, and (unlike the containers) a package mirror
        "system": ("", "", [(f"sh /work/e2e-keyboard.sh {B}", 1200), (f"sh /work/e2e-manage.sh {B}", 2400)]),
        # AIDE builds and checks its database: well over an hour under emulation (TCG)
        "controls": ("", "", [(f"bash /work/e2e-controls.sh {B}" + (" --stig" if fam == "rpm" else ""), 10800),
                              (f"python3 /work/controls_ui.py {B}", 900),
                              # installs auditd itself where the controls left it out
                              (f"bash /work/e2e-auditd-rules.sh {B} /work/audit-triggers.sh", 2400)]),
    }


COUNTS = [re.compile(r"(\d+) passed, (\d+) failed"), re.compile(r"passed (\d+), failed (\d+)")]


def vm(*args, timeout=None, env=None):
    r = subprocess.run(["python3", os.path.join(HERE, "qemu_vm.py"), *args], capture_output=True, text=True,
                       timeout=timeout, env=env)
    return r.returncode, r.stdout + r.stderr


def counts(text):
    for line in reversed(text.splitlines()):
        for rx in COUNTS:
            m = rx.search(line)
            if m:
                return int(m.group(1)), int(m.group(2))
    return None


# dnf's mirrors over https: a proxy that inspects TLS refuses plain http (405), and AlmaLinux's
# mirror list hands out http mirrors unless asked for https (?protocol=https); EPEL's metalink
# and Rocky's mirror list take &protocol=https
HTTPS_MIRRORS = (r"sed -i -E -e 's#^(mirrorlist=https://mirrors\.almalinux\.org/mirrorlist/[^?[:space:]]*)$#\1?protocol=https#' "
                 r"-e '/^(mirrorlist|metalink)=https:[^[:space:]]*\?/{/protocol=/!s#$#\&protocol=https#}' /etc/yum.repos.d/*.repo 2>/dev/null; ")


def proxy_script(fam, proxy):
    """The package manager pointed at this run's proxy: a guest prepared by an earlier run has
    that run's (its port changes between sessions)."""
    p = proxy
    if not p:
        return "true"
    if fam == "deb":
        return f"printf 'Acquire::http::Proxy \"{p}\";\\nAcquire::https::Proxy \"{p}\";\\n' > /etc/apt/apt.conf.d/90proxy"
    return HTTPS_MIRRORS + f"sed -i '/^proxy=/d' /etc/dnf/dnf.conf; echo proxy={p} >> /etc/dnf/dnf.conf"


def setup_script(fam, proxy):
    """Guest setup: the proxy and its CA, then the packages (each on its own if the set fails)."""
    p = proxy
    if fam == "deb":
        # the mirrors over https: a proxy that inspects TLS may refuse plain http (405)
        # (# delimits: with |, sed reads \\| as a literal bar instead of "or"); cloud-init writes the
        # sources while it runs, so it is waited for first
        net = ("cloud-init status --wait >/dev/null 2>&1; "
               "sed -i 's#http://\\(archive\\|security\\|deb\\)\\.#https://\\1.#' /etc/apt/sources.list.d/*.sources /etc/apt/sources.list 2>/dev/null; "
               + (f"printf 'Acquire::http::Proxy \"{p}\";\\nAcquire::https::Proxy \"{p}\";\\n' > /etc/apt/apt.conf.d/90proxy; " if p else ""))
        ca = "[ -s /work/extra-ca.crt ] && cp /work/extra-ca.crt /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates >/dev/null 2>&1; "
        # apt's output goes to /work/prep.log (the shared folder), to see why a package is missing
        inst = (f"export DEBIAN_FRONTEND=noninteractive; apt-get update -q >>/work/prep.log 2>&1; apt-get install -y -q {PKGS['deb']} >>/work/prep.log 2>&1 || "
                f"for x in {PKGS['deb']}; do apt-get install -y -q $x >>/work/prep.log 2>&1 || echo MISSING $x; done")
    else:
        net = HTTPS_MIRRORS + (f"sed -i '/^proxy=/d' /etc/dnf/dnf.conf; echo proxy={p} >> /etc/dnf/dnf.conf; " if p else "")
        ca = "[ -s /work/extra-ca.crt ] && cp /work/extra-ca.crt /etc/pki/ca-trust/source/anchors/extra-ca.crt && update-ca-trust; "
        # EPEL for nbd and the iSCSI target on the RHEL family (Fedora has them)
        epel = "grep -q '^ID=\"\\?fedora' /etc/os-release || { dnf -y -q install epel-release >/dev/null 2>&1; " + HTTPS_MIRRORS + "}; "
        inst = (epel + f"dnf -y -q install {PKGS['rpm']} >>/work/prep.log 2>&1 || "
                f"for x in {PKGS['rpm']}; do dnf -y -q install $x >>/work/prep.log 2>&1 || echo MISSING $x; done")
    return ca + net + inst + "; echo setup-done"


def main():
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    guest, image, binary, out = sys.argv[1], os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3]), os.path.abspath(sys.argv[4])
    name, _, fam = guest.partition(":")
    fam = fam or "deb"
    all_groups = groups(fam)
    want = sys.argv[5:] or list(all_groups)
    logs = os.path.join(out, name)
    work = os.path.join(out, name + "-work")
    vmdir = os.path.join(out, "vm")
    for d in (logs, work, vmdir):
        os.makedirs(d, exist_ok=True)
    for f in os.listdir(HERE):
        p = os.path.join(HERE, f)
        if os.path.isfile(p):
            shutil.copy(p, work)
    shutil.copytree(os.path.join(HERE, "rk"), os.path.join(work, "rk"), dirs_exist_ok=True)
    shutil.copy(binary, os.path.join(work, "ctrlpanel"))
    if os.environ.get("EXTRA_CA"):
        shutil.copy(os.environ["EXTRA_CA"], os.path.join(work, "extra-ca.crt"))
    import pyte, wcwidth  # the host's: guests without a pyte package get it from /work/pylib
    for mod in (pyte, wcwidth):
        src = os.path.dirname(mod.__file__)
        shutil.copytree(src, os.path.join(work, "pylib", os.path.basename(src)), dirs_exist_ok=True)
    env = dict(os.environ, CTRLPANEL_VM_DIR=vmdir, CTRLPANEL_WORK=work)
    env.pop("CTRLPANEL_VM_DISKS", None)
    env.pop("CTRLPANEL_VM_DISK_BUS", None)
    env.pop("CTRLPANEL_VM_ACPI", None)
    resf = os.path.join(out, name + ".json")
    res = json.load(open(resf)) if os.path.exists(resf) else {}

    def save():
        with open(resf, "w") as f:
            json.dump(res, f, indent=1)

    prep = os.path.join(vmdir, f"{name}-prep.qcow2")
    if not os.path.exists(prep):
        code, o = vm("boot", f"{name}-prep", image, "3072", timeout=1800, env=env)
        if code:
            res["error"] = "prep didn't boot: " + o[-400:]
            save()
            vm("stop", f"{name}-prep", timeout=600, env=env)
            sys.exit(1)
        code, o = vm("run", f"{name}-prep", setup_script(fam, os.environ.get("PROXY", "")), "2400", timeout=2500, env=env)
        res["prep"] = {"missing": re.findall(r"MISSING (\S+)", o), "done": "setup-done" in o}
        _, o2 = vm("run", f"{name}-prep", ". /etc/os-release; echo $PRETTY_NAME; uname -r; systemctl --version | head -1; "
                   "(getenforce || aa-status --enabled && echo apparmor) 2>/dev/null", "120", timeout=200, env=env)
        res["system"] = " / ".join(l.strip() for l in o2.splitlines() if l.strip())[:300]
        vm("stop", f"{name}-prep", timeout=600, env=env)
        save()
    for g in want:
        disks, acpi, steps = all_groups[g]
        genv = dict(env)
        if disks:
            genv["CTRLPANEL_VM_DISKS"], _, bus = disks.partition(":")
            genv["CTRLPANEL_VM_DISK_BUS"] = bus
        if acpi:
            genv["CTRLPANEL_VM_ACPI"] = acpi
        vname = f"{name}-{g}"
        t0 = time.time()
        code, o = vm("boot", vname, prep, "3072", timeout=1800, env=genv)
        entry = {"steps": []}
        if code:
            entry["error"] = "didn't boot: " + o[-300:]
            res[g] = entry
            save()
            # a guest that never answered still runs: left, it took the CPU from every group after
            vm("stop", vname, timeout=600, env=genv)
            continue
        # the proxy set, and seen set: without it a group that installs a package (the controls'
        # fail2ban) skips that part, which reads as fewer checks rather than a failure. Right after
        # boot under TCG the guest can take minutes to answer
        if os.environ.get("PROXY"):
            check = "grep -q '^proxy=' /etc/dnf/dnf.conf" if fam == "rpm" else "grep -q Proxy /etc/apt/apt.conf.d/90proxy"
            for _ in range(3):
                try:
                    code, o = vm("run", vname, proxy_script(fam, os.environ["PROXY"]) + "; " + check, "300", timeout=420, env=genv)
                except subprocess.TimeoutExpired:
                    code, o = 1, "timed out"
                if code == 0:
                    break
            else:
                entry["proxy"] = "not set: " + o.strip()[-200:]
        for i, step in enumerate(steps):
            if step == "reboot":
                code, o = vm("reboot", vname, timeout=1200, env=genv)
                entry["steps"].append({"step": "reboot", "rc": code})
                continue
            cmd, tmo = step
            code, o = vm("run", vname, f"cd /work && PYTHONPATH=/work/pylib {cmd}", str(tmo), timeout=tmo + 120, env=genv)
            with open(os.path.join(logs, f"{g}-{i}.log"), "w") as f:
                f.write(f"$ {cmd}\n{o}")
            n = counts(o)
            fails = [l.strip() for l in o.splitlines() if re.match(r"\s*(FAIL|not ok)\b", l)]
            entry["steps"].append({"step": cmd.split()[1].rsplit("/", 1)[-1] + (" " + cmd.split()[-1] if cmd.split()[-1] in ("1", "2", "3", "before", "after", "--stig") else ""),
                                   "rc": code, "passed": n[0] if n else None, "failed": n[1] if n else None, "fails": fails[:30]})
            # a step that ran out of time is still running in the guest: the next one would be
            # typed into its shell and fail for that, so the group stops here
            if "TimeoutError: no match for 'CPEND" in o:
                entry["steps"][-1]["timeout"] = tmo
                entry["steps"] += [{"step": s if s == "reboot" else s[0].split()[1].rsplit("/", 1)[-1], "skipped": "the step before ran out of time"} for s in steps[i + 1:]]
                res[g] = entry
                save()
                break
            res[g] = entry
            save()
        vm("stop", vname, timeout=600, env=genv)
        for f in os.listdir(vmdir):
            if f.startswith(vname + "-disk") or f == vname + ".qcow2":
                os.remove(os.path.join(vmdir, f))
        entry["minutes"] = round((time.time() - t0) / 60, 1)
        res[g] = entry
        save()
        print(g, json.dumps(entry)[:600], flush=True)


if __name__ == "__main__":
    main()
