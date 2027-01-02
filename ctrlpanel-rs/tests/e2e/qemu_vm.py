#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Drive a QEMU guest over its serial console (a unix socket), for the tests that need a real
kernel (e2e-modules.sh, modules_ui.py: module support; e2e-selinux.sh, e2e-apparmor.sh,
mac_ui.py: an LSM policy): a container shares its host's kernel, which may have neither. Works
without KVM (TCG); Debian 12's nocloud image boots in about 40 seconds that way and logs root
in without a password on the console. Fedora Cloud needs a cloud-init seed that sets a root
password: give the seed image in $CTRLPANEL_VM_SEED and the password in
$CTRLPANEL_VM_PASSWORD. $CTRLPANEL_VM_DISKS ("4x256M") adds that many blank disks after the
others, with serial numbers ctrlpanel-1, ctrlpanel-2... (for e2e-raid.sh: md arrays need a kernel
and block devices of their own). $CTRLPANEL_VM_DISK_BUS ("sata,nvme,scsi") puts those disks on
other buses in order (virtio for the rest): QEMU's SATA and NVMe drives answer SMART (e2e-smart.sh).
$CTRLPANEL_VM_ACPI (comma-separated .aml files) adds ACPI tables,
such as thermal-zones.aml for e2e-temps.sh (compile thermal-zones.asl with iasl, acpica-tools).
$CTRLPANEL_VM_NIC is another network than QEMU's own, which reaches what the host reaches: what its -nic
takes, a tap device of a network namespace for instance (capture-closer.sh).

  vm.py boot NAME IMAGE [MEM]   start NAME from a fresh overlay of IMAGE, wait for the login prompt, log in as root
  vm.py run NAME 'CMD' [TIMEOUT] run CMD as root in the guest, print its output, exit with its status
  vm.py stop NAME                power the guest off

  vm.py reboot NAME             reboot the guest and log in again (the overlay keeps its state)

The work folder ($CTRLPANEL_WORK, the folder with ctrlpanel and the test scripts) is shared into
the guest over 9p; `run` mounts it at /work. Kernels without 9p (the RHEL family's) get it as a
read-only CD made at boot (genisoimage, volume CPWORK) when $CTRLPANEL_WORK_ISO is set: `run`
copies it to /work the first time; what a test writes there stays in the guest. The overlay disk, the serial socket and QEMU's log
go next to this script's state folder ($CTRLPANEL_VM_DIR, default ./vm).
"""
import json, os, re, signal, socket, subprocess, sys, time

HERE = os.path.abspath(os.environ.get("CTRLPANEL_VM_DIR", "vm"))
WORK = os.path.abspath(os.environ.get("CTRLPANEL_WORK", "work"))
os.makedirs(HERE, exist_ok=True)


def sock_path(name):
    return os.path.join(HERE, f"{name}.serial")


def connect(name):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path(name))
    s.settimeout(0.5)
    return s


class Timeout(TimeoutError):
    """read_until ran out of time: `out` is everything read until then."""

    def __init__(self, msg, out):
        super().__init__(msg)
        self.out = out


def wait_login(s, total=900):
    """The login prompt. Output printed after it leaves it no longer last on the console (under
    load, cloud-init's closing lines can come after getty's prompt), and a match only at the end
    then waited out the whole limit: after a quiet minute a newline has getty print it again."""
    end = time.time() + total
    while True:
        try:
            return read_until(s, r"login: ?$", max(1, min(60, end - time.time())))
        except Timeout:
            if time.time() >= end:
                raise
            s.sendall(b"\n")


def read_until(s, pattern, timeout):
    buf = b""
    end = time.time() + timeout
    rx = re.compile(pattern)
    while time.time() < end:
        try:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if rx.search(buf.decode("utf-8", "replace")):
                return buf.decode("utf-8", "replace")
        except socket.timeout:
            pass
    raise Timeout(f"no match for {pattern!r} in {timeout}s; last output: {buf[-600:].decode('utf-8', 'replace')!r}", buf.decode("utf-8", "replace"))


def login(s):
    """Log in as root: no password (Debian's nocloud image) or $CTRLPANEL_VM_PASSWORD (set by
    a cloud-init seed, for images that need one)."""
    s.sendall(b"root\n")
    out = read_until(s, r"(# ?$|Password: ?$)", 120)
    if out.rstrip().endswith("Password:"):
        s.sendall((os.environ.get("CTRLPANEL_VM_PASSWORD", "") + "\n").encode())
        read_until(s, r"# ?$", 120)


def boot(name, image, mem="2048"):
    overlay = os.path.join(HERE, f"{name}.qcow2")
    if os.path.exists(overlay):
        os.remove(overlay)
    # 8 GiB, or the image's own size where that is bigger: an overlay smaller than its image
    # cuts the disk short, and the kernel drops a partition table whose partitions end past the
    # end (AlmaLinux 9's 10 GiB cloud image then found no root file system)
    info = json.loads(subprocess.run(["qemu-img", "info", "--output=json", os.path.abspath(image)], capture_output=True, text=True, check=True).stdout)
    size = max(8 << 30, int(info.get("virtual-size", 0)))
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", os.path.abspath(image), overlay, str(size)], check=True)
    sp = sock_path(name)
    if os.path.exists(sp):
        os.remove(sp)
    log = open(os.path.join(HERE, f"{name}.qemu.log"), "w")
    # the work folder as a CD too, for kernels without 9p (Rock Ridge keeps modes and long names)
    iso = None
    if os.environ.get("CTRLPANEL_WORK_ISO"):
        iso = os.path.join(HERE, f"{name}-work.iso")
        # a stamp for this CD: the guest copies it to /work when its /work has another (a guest
        # booted from a prepared image has the prep's copy), and keeps /work across reboots
        with open(os.path.join(WORK, ".cd-stamp"), "w") as f:
            f.write(f"{name} {time.time_ns()}\n")
        subprocess.run(["genisoimage", "-quiet", "-R", "-J", "-V", "CPWORK", "-o", iso, WORK], check=True)
    # blank disks: "N" or "NxSIZE"; CTRLPANEL_VM_DISK_BUS gives each one's bus in order
    # (virtio, sata, nvme or scsi; virtio for the rest): QEMU's SATA and NVMe drives answer
    # SMART, and its NVMe controller reports a temperature
    extra = []
    spec = os.environ.get("CTRLPANEL_VM_DISKS", "")
    buses = [b for b in os.environ.get("CTRLPANEL_VM_DISK_BUS", "").split(",") if b]
    if spec:
        n, _, size = spec.partition("x")
        if "sata" in buses:
            extra += ["-device", "ahci,id=ahci0"]
        if "scsi" in buses:
            extra += ["-device", "virtio-scsi-pci,id=scsi0"]
        for i in range(1, int(n) + 1):
            d = os.path.join(HERE, f"{name}-disk{i}.qcow2")
            subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", d, size or "256M"], check=True)
            bus = buses[i - 1] if i <= len(buses) else "virtio"
            dev = {
                "sata": f"ide-hd,drive=extra{i},bus=ahci0.{i - 1},serial=ctrlpanel-{i},model=CTRLPANEL-SATA-{i}",
                "nvme": f"nvme,drive=extra{i},serial=ctrlpanel-{i}",
                "scsi": f"scsi-hd,drive=extra{i},bus=scsi0.0,serial=ctrlpanel-{i}",
            }.get(bus, f"virtio-blk-pci,drive=extra{i},serial=ctrlpanel-{i}")
            extra += ["-drive", f"file={d},if=none,id=extra{i},format=qcow2", "-device", dev]
    subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg,thread=multi", "-cpu", "max", "-smp", "4", "-m", mem,
         # with blank disks, the system disk is named first in the boot order (the firmware
         # would otherwise try a blank one)
         *(["-drive", f"file={overlay},if=none,id=system,format=qcow2", "-device", "virtio-blk-pci,drive=system,bootindex=0"] if extra else ["-drive", f"file={overlay},if=virtio"]),
         *(["-drive", f"file={os.environ['CTRLPANEL_VM_SEED']},format=raw,if=virtio,readonly=on"] if os.environ.get("CTRLPANEL_VM_SEED") else []),
         *extra,
         # extra ACPI tables, such as thermal zones for the temperature test (comma-separated)
         *[a for f in os.environ.get("CTRLPANEL_VM_ACPI", "").split(",") if f for a in ("-acpitable", f"file={os.path.abspath(f)}")],
         "-nic", os.environ.get("CTRLPANEL_VM_NIC") or "user,model=virtio-net-pci",
         "-virtfs", f"local,path={WORK},mount_tag=work,security_model=none",
         *(["-drive", f"file={iso},media=cdrom,readonly=on"] if iso else []),
         "-display", "none", "-monitor", "none",
         "-serial", f"unix:{sp},server=on,wait=off",
         "-pidfile", os.path.join(HERE, f"{name}.pid")],
        stdout=log, stderr=log, start_new_session=True)
    for _ in range(100):
        if os.path.exists(sp):
            break
        time.sleep(0.2)
    s = connect(name)
    out = wait_login(s)
    login(s)
    # no line wrapping or colour noise in what `run` reads
    s.sendall(b"stty cols 400 rows 50 -echo; export TERM=dumb PAGER=cat SYSTEMD_PAGER=cat; dmesg -n 1\n")
    time.sleep(1)
    print(out.splitlines()[-3:] if out else "")
    print("logged in")


def run(name, cmd, timeout=600):
    s = connect(name)
    tag = f"CPEND{int(time.time() * 1000)}"
    # 9p where the kernel has it; otherwise the CD, copied to /work when its stamp isn't the one
    # /work has (a guest booted from a prepared image starts with the prep's copy)
    mount = ("mountpoint -q /work || [ \"$(cat /work/.cd-stamp 2>/dev/null)\" = \"$(cat /run/cpwork-stamp 2>/dev/null)\" -a -s /run/cpwork-stamp ] || "
             "{ mkdir -p /work; mount -t 9p -o trans=virtio,version=9p2000.L work /work 2>/dev/null"
             " || { mkdir -p /mnt/cpwork && mount -o ro LABEL=CPWORK /mnt/cpwork && cp /mnt/cpwork/.cd-stamp /run/cpwork-stamp"
             " && { [ \"$(cat /work/.cd-stamp 2>/dev/null)\" = \"$(cat /run/cpwork-stamp)\" ] || { rm -rf /work && mkdir -p /work && cp -a /mnt/cpwork/. /work/; }; }"
             "; umount /mnt/cpwork; }; }")
    s.sendall(f"{mount}; ( {cmd} ) 2>&1; echo {tag} $?\n".encode())
    try:
        out = read_until(s, rf"{tag} (\d+)", timeout)
    except Timeout as e:
        # everything the step printed, and a kernel message on the console (a soft lockup's
        # register dump): the last 600 bytes alone lost what it was
        print(e.out.replace("\r", ""))
        print(f"TIMEOUT: no end after {timeout}s")
        return 124
    # the last sentinel with a status is the real one (an echoed command line has "$?")
    m = list(re.finditer(rf"{tag} (\d+)", out))[-1]
    body, code = out[:m.start()], int(m.group(1))
    # drop the echoed command line if the terminal echoed it before -echo took effect
    # terminal escapes (colours, and the OSC 3008 shell-integration marks Fedora's shell sends)
    body = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b\[[0-9;?]*[A-Za-z]", "", body)
    lines = [l for l in body.replace("\r", "").splitlines() if tag not in l and not l.startswith(mount[:20]) and not re.match(r"^\[root@\S+ [^]]*\]# ", l)]
    print("\n".join(lines).strip("\n"))
    return code


def reboot(name):
    """Reboot the guest and log in again (the overlay disk keeps its state)."""
    s = connect(name)
    s.sendall(b"systemctl reboot\n")
    # the shell's prompt can still be on the console: the old system's "login:" isn't wanted
    time.sleep(15)
    wait_login(s)
    login(s)
    s.sendall(b"stty cols 400 rows 50 -echo; export TERM=dumb PAGER=cat SYSTEMD_PAGER=cat; dmesg -n 1\n")
    time.sleep(1)
    print("rebooted, logged in")


def stop(name):
    try:
        s = connect(name)
        s.sendall(b"systemctl poweroff\n")
    except OSError:
        pass
    # A guest without KVM can take minutes to power off; QEMU keeps its pid file locked until it
    # exits, and a boot of the same name before then fails ("Cannot lock pid file"): wait, then
    # make it quit.
    pid = os.path.join(HERE, f"{name}.pid")
    for waited in range(240):
        if not os.path.exists(pid):
            break
        try:
            p = int(open(pid).read())
            os.kill(p, 0)
        except (OSError, ValueError):
            break
        if waited in (180, 210):
            try:
                os.kill(p, signal.SIGTERM if waited == 180 else signal.SIGKILL)
            except OSError:
                pass
        time.sleep(1)


if __name__ == "__main__":
    what = sys.argv[1]
    if what == "boot":
        boot(sys.argv[2], sys.argv[3], *(sys.argv[4:5]))
    elif what == "run":
        sys.exit(run(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 600))
    elif what == "reboot":
        reboot(sys.argv[2])
    elif what == "stop":
        stop(sys.argv[2])
