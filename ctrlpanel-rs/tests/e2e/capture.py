#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""A tour of the TUI for the README's screenshots: every section and every tab, plus the dialogs
and previews worth showing. It drives ctrlpanel in a pseudo-terminal and saves the raw output
stream at each checkpoint; render.py replays the streams through a terminal emulator into SVG,
PNG and text on the host.

Run as root in a booted test container or VM (systemd as PID 1) after `--setup` has added the
demo data:

  python3 capture.py --setup            # demo users, keys, cron and backup jobs, maps, rules
  python3 capture.py [CTRLPANEL] [OUT]  # the tour (defaults /work/ctrlpanel, /work/shots)
  python3 capture.py --only storage-vm  # the kernel-backed Storage tabs only, for a VM
  python3 capture.py --only investigate # Investigate on incident-demo.sh's traces, and System settings
  python3 capture.py --only history     # Troubleshoot › History on perfhist-demo.sh's day

Nothing the tour previews is applied: every preview is declined with n."""
import fcntl, os, pty, select, struct, subprocess, sys, termios, time

# The terminal size; render.py replays the captures at the same size.
COLS, ROWS = 150, 44
# (the word after --only is that option's, not the binary's path)
args = [a for i, a in enumerate(sys.argv) if i and not a.startswith("--") and sys.argv[i - 1] != "--only"]
BIN = args[0] if args else "/work/ctrlpanel"
OUT = args[1] if len(args) > 1 else "/work/shots"
ONLY = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""
# What a terminal sends for these keys: the arrows as CSI sequences, Enter as a carriage return,
# Shift+Tab as CSI Z. crossterm reads a lone ESC as the Esc key only when nothing follows it in
# the same read (ESC and then a character is Alt+character), one reason every key below is
# followed by a pause.
DOWN, UP, ENTER, ESC, BACKTAB = "\x1b[B", "\x1b[A", "\r", "\x1b", "\x1b[Z"

# The demo data: what a small web server might have. Two accounts (alice an admin with an SSH
# key, bob with one sudo rule), crontab lines, a restic backup job on a timer that has run once,
# an autofs map, an NFS line in fstab (noauto), ufw on with three rules, and failed SSH logins
# made for real against this machine's sshd (invalid users over loopback, refused). Addresses and
# names are documentation ones (RFC 2606, RFC 5737).
SETUP = r"""
set -u
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash -c 'Alice (ops)' -G sudo alice
id bob >/dev/null 2>&1 || useradd -m -s /bin/bash -c 'Bob (web)' bob
echo 'alice:capture-only-1' | chpasswd
[ -e /root/.ssh/id_ed25519 ] || { mkdir -p /root/.ssh; ssh-keygen -q -t ed25519 -N '' -C root@web01 -f /root/.ssh/id_ed25519; }
install -d -m 700 -o alice -g alice /home/alice/.ssh
cp /root/.ssh/id_ed25519.pub /home/alice/.ssh/authorized_keys
ssh-keygen -q -t ed25519 -N '' -C alice@laptop -f /tmp/alice-laptop && cat /tmp/alice-laptop.pub >> /home/alice/.ssh/authorized_keys
chown alice:alice /home/alice/.ssh/authorized_keys; chmod 600 /home/alice/.ssh/authorized_keys
echo 'bob ALL=(root) /usr/bin/systemctl reload nginx' > /etc/sudoers.d/bob-nginx; chmod 440 /etc/sudoers.d/bob-nginx
printf '@reboot /usr/local/bin/warm-cache\n30 2 * * * /usr/local/bin/report --nightly\n' | crontab -u alice -
mkdir -p /etc/xdg/autostart /usr/lib/modules-load.d /srv/backup
printf '[Desktop Entry]\nType=Application\nName=Backup notifier\nExec=/usr/bin/true --tray\nOnlyShowIn=GNOME;KDE;\n' > /etc/xdg/autostart/zz-demo-notifier.desktop
printf 'br_netfilter\noverlay\n' > /etc/modules-load.d/zz-demo-containers.conf
# restic: a repository, a password file, a service and a daily timer; one run so it has a result
[ -e /root/.restic-pass ] || { head -c 24 /dev/urandom | base64 > /root/.restic-pass; chmod 600 /root/.restic-pass; }
[ -e /srv/backup/repo/config ] || restic -q -r /srv/backup/repo --password-file /root/.restic-pass init
printf '[Unit]\nDescription=Back up /etc and /home with restic\n[Service]\nType=oneshot\nExecStart=/usr/bin/restic -r /srv/backup/repo --password-file /root/.restic-pass backup /etc /home\n' > /etc/systemd/system/restic-backup.service
printf '[Unit]\nDescription=Daily restic backup\n[Timer]\nOnCalendar=*-*-* 01:30\nPersistent=true\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/restic-backup.timer
systemctl daemon-reload; systemctl enable -q --now restic-backup.timer; systemctl start restic-backup.service
# autofs: an indirect map (the daemon needs the kernel's autofs, which a container may lack)
mkdir -p /etc/auto.master.d
echo '/data /etc/auto.data --timeout=300' > /etc/auto.master.d/data.autofs
echo 'projects -fstype=nfs4,rw files.example.net:/export/projects' > /etc/auto.data
grep -q files.example.net /etc/fstab || echo 'files.example.net:/export/media /mnt/media nfs4 _netdev,noauto 0 0' >> /etc/fstab
ufw allow 22/tcp >/dev/null; ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; ufw --force enable >/dev/null
# failed SSH logins, for real: invalid users, refused
for u in admin oracle test ubuntu admin; do ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 "$u@127.0.0.1" true 2>/dev/null; done
# a real login, with a terminal, so last has it
ssh -tt -o BatchMode=yes -o StrictHostKeyChecking=no alice@127.0.0.1 exit >/dev/null 2>&1
echo setup done
"""

if "--setup" in sys.argv:
    sys.exit(subprocess.run(["bash", "-c", SETUP]).returncode)

os.makedirs(OUT, exist_ok=True)
# pty.fork(): the child gets a new pseudo-terminal as its controlling terminal; the parent gets
# fd, the master end, to type into and to read the screen from.
pid, fd = pty.fork()
if pid == 0:
    # a 256-colour, truecolor terminal with a UTF-8 locale, as on a desktop; the Night theme and no
    # animations, so the screens don't depend on the time of day or catch a frame mid-way
    os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off")
    os.execv(BIN, [BIN])
# struct winsize: rows, columns and two pixel sizes left at 0 (tty_ioctl(4)).
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
# Everything ctrlpanel has written since it started. Each shot saves all of it: replaying from the
# very start rebuilds the screen exactly, which a slice from the middle couldn't.
buf = bytearray()


def pump(secs):
    """Read what ctrlpanel writes for SECS seconds. An OSError or an empty read means it has gone
    (reading the master gives EIO once the other side is closed)."""
    end = time.time() + secs
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                data = os.read(fd, 65536)
            except OSError:
                return
            if not data:
                return
            buf.extend(data)


def key(s, wait=0.6):
    """Type S (one key or an escape sequence) and give ctrlpanel WAIT seconds to act and redraw."""
    os.write(fd, s.encode())
    pump(wait)


def find(text):
    """Filter the current table to TEXT and keep the filter (Enter ends typing)."""
    key("/")
    for c in text:
        key(c, 0.12)
    key(ENTER, 0.8)


def shot(name):
    """Save the stream so far as OUT/NAME.raw, after 0.4 s more for the last redraw."""
    pump(0.4)
    with open(f"{OUT}/{name}.raw", "wb") as f:
        f.write(buf)
    print("shot", name, len(buf), flush=True)


def tabs(section, first_wait, names, waits=None):
    """Open SECTION (its key), then shoot each tab in turn: v steps to the next one. NAMES are the
    shot names, one per tab; WAITS how long each tab gets to load (1.5 s by default)."""
    key(section, first_wait)
    for i, n in enumerate(names):
        if i:
            key("v", (waits or {}).get(n, 1.5))
        if n:
            shot(n)
    # round to the first tab again
    key("v", 0.8)


pump(8)  # the first screen, the startup security scan, and apps discovery
if ONLY == "storage-vm":
    # Storage's kernel-backed tabs (Disks with real partitions, RAID, Btrfs, Network disks), in a
    # VM with them set up (capture-vm-setup.sh)
    key("7", 3)
    for _ in range(5):
        key("v", 1.2)
    pump(30)  # Disks reads every disk in the background (slow in an emulated VM)
    shot("14f-storage-disks")
    key("v", 2)
    pump(20)  # Disk health reads each drive with smartctl
    shot("14l-storage-disk-health")
    key("v", 1.2)
    key("v", 1.2)
    shot("14h-storage-raid")
    key("v", 2); shot("14i-storage-btrfs")
    key("v", 2)
    key("v", 2); shot("14k-storage-network-disks")
    key("q", 1)
    sys.exit(0)
if ONLY == "security-vm":
    # Security's Controls, its auditd and its SELinux, in a VM with SELinux enforcing, a denial
    # (sshd on an unlabelled port) and the STIG audit rules loaded (README: Screenshots)
    key("0", 12)  # the checks run when Security opens
    for _ in range(3):  # Checks, Change history, Certificates, Controls
        key("v", 2)
    pump(4); shot("32-security-controls")
    key("D", 4); shot("32b-security-controls-auditd")
    key("X", 4)
    pump(20)  # the overview reads the denials (ausearch, audit2why)
    shot("32c-security-access-control")
    key("q", 1)
    sys.exit(0)
if ONLY == "investigate":
    # Investigate after incident-demo.sh, and Tuning › System settings
    key("@", 3)
    shot("33-investigate")
    key("v", 6)
    key("o", 1.5)
    shot("33b-investigate-timeline")
    key("v", 3)
    key("v", 6)
    key("f", 1)
    key("/tmp/.kworker.sh", 0.5)
    key("\r", 4)
    shot("33c-investigate-file")
    key("\x1b", 1)
    key("+", 3)
    for _ in range(3):
        key("v", 1.5)
    key("\x1b[B", 0.3)
    key("i", 2)
    shot("27d-tuning-system-settings")
    key("\x1b", 1)
    key("q", 1)
    sys.exit(0)

if ONLY == "history":
    # Troubleshoot › History: yesterday, the day perfhist-demo.sh recorded, and a sample's details
    key("!", 4)
    key("v", 1.5)
    key("v", 4)
    key("[", 5)
    shot("29c-troubleshoot-history")
    key("q", 1)
    sys.exit(0)

# CPU activity for the graphs: sha256sum reads /dev/zero until timeout ends it
subprocess.Popen(["timeout", "14", "sha256sum", "/dev/zero"])
pump(9)
shot("01-dashboard")

# Processes: the list, a process's internals (Enter on journald), its tree, disk I/O
key("2", 3); shot("02-processes")
find("journald"); key(ENTER, 1.5); shot("03-process-internals")
key(ESC); key(ESC, 0.5)
key("v", 1.5); shot("02b-processes-tree")
key("v", 2.5); shot("02c-processes-disk-io")
key("v", 0.8)

# Services (the sandboxing scores take a while), a service's details, timers, sockets
key("3", 7); shot("04-services")
find("nginx.service"); key(ENTER, 3); shot("05-service-details")
key(ESC); key(ESC, 0.5)
key("v", 1.5); shot("04b-services-timers")
key("v", 1.5); shot("04c-services-sockets")
key("v", 0.8)

# Startup: at boot, turning ssh off previewed (and declined), apps and scripts, scheduled, guests,
# the boot loader
key("4", 6); shot("06-startup-at-boot")
find("ssh.socket"); key("D", 1.5); shot("07-startup-stop-ssh-preview")
key("n", 0.8); key(ESC, 0.5)
key("v", 1.2); shot("08-startup-apps")
key("v", 1.2); shot("09-startup-scheduled")
key("n", 1); shot("09b-startup-new-job-form")
key(ESC, 0.6)
key("v", 3); shot("10-startup-guests")
key("v", 2); shot("11-startup-boot")
key("v", 0.8)

tabs("5", 3, ["12-logs", "12b-logs-files", "12c-logs-rules", "12d-logs-sources", "12e-logs-journal", "12f-logs-crashes"],
     {"12d-logs-sources": 4, "12e-logs-journal": 3})

tabs("6", 3, ["13-network-interfaces", "13b-network-listening", "13c-network-connections", "13d-network-routes-dns",
              "13e-network-firewall", "13f-network-rules", "13g-network-traffic", "13h-network-tools",
              "13i-network-processes", "13j-network-forwarding"],
     {"13g-network-traffic": 3, "13e-network-firewall": 2})
# Forwarding's form for a new port forward (n), closed again
key("6", 1)
for _ in range(9):
    key("v", 0.8)
key("n", 1.5); shot("13k-network-port-forward-form")
key(ESC, 0.6); key("v", 0.8)

tabs("7", 3, ["14-storage", "14b-storage-block-devices", "14c-storage-disk-usage", "14d-storage-fstab",
              "14e-storage-volumes", "14f-storage-disks", None, "14g-storage-automount", None, None,
              "14j-storage-backups", None],
     {"14c-storage-disk-usage": 3, "14j-storage-backups": 2.5})

tabs("8", 3, ["15-users", "15b-users-groups", "15c-users-sudo", "15d-users-ssh-keys", "15e-users-recent-logins",
              "15f-users-failed-logins", "15g-users-login-environment", "15h-users-directory"])
# Directory's form for joining an LDAP directory through SSSD (j), closed again
key("8", 1)
for _ in range(7):
    key("v", 0.8)
key("j", 1.5); shot("15i-users-ldap-join-form")
key(ESC, 0.6); key("v", 0.8)

tabs("9", 5, ["16-packages", "16b-packages-installed", "16c-packages-search", "16d-packages-sources",
              "16e-packages-catalog", "16f-packages-recommended", "16g-packages-flatpak"],
     {"16b-packages-installed": 2.5})

# Kernel: overview, modules, what could load, the rootkit scan, sysctl, cgroups, boot, hardware
tabs("-", 4, ["17-kernel", "17b-kernel-modules", "17c-kernel-could-load", "17d-kernel-rootkit-scan", "17e-kernel-sysctl",
              "17f-kernel-cgroups", "17g-kernel-boot", "17h-kernel-hardware"],
     {"17b-kernel-modules": 3, "17d-kernel-rootkit-scan": 4, "17c-kernel-could-load": 2.5})

# Security: the checks (they run when it first opens), one check, a fix previewed, a bulk fix
# previewed, the firewall fix previewed; every preview declined. Then the other tabs.
key("0", 12); shot("18-security")
find("ssh-x11"); shot("19-security-check")
key("f", 2); shot("20-fix-preview")
key("n", 0.8); key(ESC, 0.6)
key("a", 1); key("F", 3); shot("21-bulk-preview")
key("n", 0.8); key("c", 0.5)
find("svc-firewall"); key("f", 2); shot("22-firewall-preview")
key("n", 0.8); key(ESC, 0.5)
key("v", 1.5); shot("23-history")
key("v", 2); shot("18b-security-certificates")
key("v", 2); shot("18c-security-access-control")
key("v", 0.8)

key("=", 9); shot("24-cleanup")
tabs("+", 4, ["27-tuning", "27b-tuning-suggestions", "27c-tuning-profiles"])
key("*", 4); shot("28-containers")
tabs("!", 6, ["29-troubleshoot", "29b-troubleshoot-use", "29c-troubleshoot-history"], {"29b-troubleshoot-use": 5, "29c-troubleshoot-history": 4})

# an app's own section: from the Dashboard, Shift+Tab wraps round to the last section and steps
# back through the apps (sorted by title) until nginx's is open
key("1", 2)
for _ in range(8):
    key(BACKTAB, 1.5)
    if b"nginx" in bytes(buf[-6000:]) and b"Overview" in bytes(buf[-6000:]):
        break
shot("30-app")

# Settings (,), the help (?), and the Day theme on the dashboard
key("1", 2); key(",", 1.5); key("\r", 1.5); shot("31-settings")
key(ESC, 0.6)
key("?", 1); shot("25-help")
key(ESC, 0.5)
key("T", 1.5); shot("26-theme-day")
key("q", 1)
# T saved Day as the theme: put Night back for the captures that come after this one
subprocess.run(["sed", "-i", "s/^theme=.*/theme=Night/", os.path.expanduser("~/.config/ctrlpanel/config")])
try:
    os.kill(pid, 9)
except ProcessLookupError:
    pass
print("done")
