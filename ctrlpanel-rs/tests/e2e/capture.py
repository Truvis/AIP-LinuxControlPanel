#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""A tour of the TUI for the README's screenshots: every section and its tabs, plus the dialogs
and previews worth showing. It drives ctrlpanel in a pseudo-terminal and saves the raw output
stream at each checkpoint; render.py replays the streams through a terminal emulator into SVG,
PNG and text on the host.

Run as root in web01, the booted container capture-web01.sh makes (it runs `--setup` there):

  python3 capture.py --setup            # the demo data: accounts, keys, jobs, shares, history...
  python3 capture.py [CTRLPANEL] [OUT]  # the tour (defaults: the installed ctrlpanel, /work/shots)
  python3 capture.py --only NAME[,NAME] # some parts of it: dashboard processes services startup
                                        # logs network storage users packages kernel security
                                        # cleanup tuning containers troubleshoot apps settings
  python3 capture.py --only investigate # Investigate on the traces incident-demo.sh leaves
  python3 capture.py --only history     # Troubleshoot › History on perfhist-demo.sh's day
  python3 capture.py --only storage-vm  # the kernel-backed Storage tabs only, for a VM
  python3 capture.py --only security-vm # Security's Controls, for a VM with SELinux
  python3 capture.py --only closer-vm   # Connections as it looks closer, in capture-closer.sh's VM

investigate and history come after the tour: their scripts leave traces in the machine. Each
part starts the panel afresh and waits for what must be on the screen before it saves a picture;
what didn't come is listed at the end, and the exit status is then 1. That needs pyte
(python3-pyte); without it every wait is a fixed time.

Nothing the tour previews is applied: every preview is declined with n. The security part turns
ufw off for the preview of the fix that turns it on, and puts it back."""
import fcntl, os, pty, re, select, struct, subprocess, sys, termios, time

try:
    import pyte
except ImportError:
    pyte = None

# The terminal size; render.py replays the captures at the same size (a capture of another size
# has it in NAME.size).
COLS, ROWS = 150, 44
# Wider terminals for tables that would leave columns out at 150.
WIDE, WIDER = 180, 210
# (the word after --only is that option's, not the binary's path)
args = [a for i, a in enumerate(sys.argv) if i and not a.startswith("--") and sys.argv[i - 1] != "--only"]
BIN = args[0] if args else next((p for p in ("/usr/local/bin/ctrlpanel", "/work/ctrlpanel") if os.path.exists(p)), "/work/ctrlpanel")
OUT = args[1] if len(args) > 1 else "/work/shots"
ONLY = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""
# What a terminal sends for these keys: the arrows as CSI sequences, Enter as a carriage return,
# Shift+Tab as CSI Z. crossterm reads a lone ESC as the Esc key only when nothing follows it in
# the same read (ESC and then a character is Alt+character), one reason every key below is
# followed by a pause.
DOWN, UP, RIGHT, HOME, ENTER, ESC, TAB, BACKTAB = "\x1b[B", "\x1b[A", "\x1b[C", "\x1b[H", "\r", "\x1b", "\t", "\x1b[Z"

# `docker exec` starts a program outside the control groups systemd keeps in the container (and with
# umask 0), and the pictures would show the host's side of it: start again as a scope of systemd's.
os.umask(0o022)
if os.path.exists("/run/systemd/system") and os.readlink("/proc/self/ns/cgroup") != os.readlink("/proc/1/ns/cgroup"):
    os.execvp("nsenter", ["nsenter", "-t", "1", "-C", "systemd-run", "-q", "--scope", f"--unit=capture-{os.getpid()}", sys.executable, os.path.abspath(sys.argv[0]), *sys.argv[1:]])

# The demo data: what a small web server might have. Addresses and names are documentation ones
# (RFC 2606, RFC 5737); 192.0.2.50, a laptop, and 203.0.113.45, a stranger, are the network
# container's (capture-web01.sh). Run it once, on a fresh machine.
SETUP = r"""
set -u
umask 022
CP=$(command -v ctrlpanel || echo /work/ctrlpanel)
# a change through the panel, by root or by alice with sudo
panel() { "$CP" "$@" --yes >/dev/null 2>&1 || echo "  not done: ctrlpanel $*"; }
as_alice() { echo capture-only-1 | runuser -u alice -- sudo -S -p '' "$CP" "$@" --yes >/dev/null 2>&1 || echo "  not done: ctrlpanel $*"; }
say() { echo "setup: $*"; }

say "two accounts: alice, an admin with an SSH key, and bob with one sudo rule; root's own key"
useradd -m -s /bin/bash -c 'Alice (ops)' -G sudo alice
useradd -m -s /bin/bash -c 'Bob (web)' bob
echo 'alice:capture-only-1' | chpasswd
mkdir -p -m 700 /root/.ssh; ssh-keygen -q -t ed25519 -N '' -C root@web01 -f /root/.ssh/id_ed25519
install -d -m 700 -o alice -g alice /home/alice/.ssh
cat /root/.ssh/id_ed25519.pub /work/alice-laptop.pub > /home/alice/.ssh/authorized_keys
chage -m 1 -M 180 -W 14 -I 30 alice
install -d -m 700 -o bob -g bob /home/bob/.ssh; ssh-keygen -q -t ed25519 -N '' -C uploads@build -f /tmp/build
(printf 'from="192.0.2.0/24",restrict,command="/usr/bin/rrsync /var/www/html" '; cat /tmp/build.pub) > /home/bob/.ssh/authorized_keys
chown bob:bob /home/bob/.ssh/authorized_keys; chmod 600 /home/bob/.ssh/authorized_keys; rm -f /tmp/build /tmp/build.pub
runuser -u alice -- ssh-keygen -q -t ed25519 -N 'capture-only-1' -C alice@web01 -f /home/alice/.ssh/id_ed25519
runuser -u alice -- ssh-keygen -q -t rsa -b 2048 -N '' -C deploy@web01 -f /home/alice/.ssh/deploy_rsa
chown alice:alice /home/alice/.ssh/authorized_keys; chmod 600 /home/alice/.ssh/authorized_keys
echo 'bob ALL=(root) /usr/bin/systemctl reload nginx' > /etc/sudoers.d/bob-nginx; chmod 440 /etc/sudoers.d/bob-nginx

say "nginx with a certificate that has two months left, and an old one that runs out"
openssl req -x509 -newkey rsa:2048 -nodes -days 61 -subj /CN=web01.example.net -addext subjectAltName=DNS:web01.example.net,DNS:www.example.net -keyout /etc/ssl/private/web01.key -out /etc/ssl/certs/web01.example.net.pem 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 9 -subj /CN=shop.example.net -addext subjectAltName=DNS:shop.example.net -keyout /etc/ssl/private/shop.key -out /etc/ssl/certs/shop.example.net.pem 2>/dev/null
chmod 600 /etc/ssl/private/*.key
for h in web01 shop; do
    printf 'server {\n    listen 443 ssl;\n    server_name %s.example.net;\n    ssl_certificate /etc/ssl/certs/%s.example.net.pem;\n    ssl_certificate_key /etc/ssl/private/%s.key;\n    root /var/www/html;\n}\n' $h $h $h > /etc/nginx/sites-available/$h
    ln -s ../sites-available/$h /etc/nginx/sites-enabled/$h
done
mkdir -p /var/www/html/css /var/www/html/img /var/www/html/shop
for f in index.html css/site.css img/logo.png shop/index.html shop/cart news; do head -c $((RANDOM / 3 + 900)) /dev/zero | tr '\0' x > /var/www/html/$f; done
nginx -q -t && systemctl restart nginx

say "jobs: crontab lines, a start-up entry, modules at boot, an at job"
printf '@reboot /usr/local/bin/warm-cache\n30 2 * * * /usr/local/bin/report --nightly\n' | crontab -u alice -
mkdir -p /etc/xdg/autostart
printf '[Desktop Entry]\nType=Application\nName=Backup notifier\nExec=/usr/bin/true --tray\nOnlyShowIn=GNOME;KDE;\n' > /etc/xdg/autostart/backup-notifier.desktop
printf 'br_netfilter\noverlay\n' > /etc/modules-load.d/containers.conf
echo /usr/local/bin/report | runuser -u alice -- at now + 2 days 2>/dev/null

say "a script of alice's that runs, and a service that talks to another machine"
mkdir -p /srv/shop /etc/shop
printf 'TARGET=/srv/backup\nKEEP=14\n' > /etc/shop/backup.conf
printf '#!/bin/bash\n# Copies the shop files away every half hour.\n. /etc/shop/backup.conf\nwhile :; do\n    rsync -a /srv/shop/ "$TARGET/shop/"\n    sleep 1800\ndone\n' > /usr/local/bin/backup-job.sh
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/report; chmod 755 /usr/local/bin/backup-job.sh /usr/local/bin/report
cat > /usr/local/bin/metrics-push <<'PY'
#!/usr/bin/python3
import socket, time
# keeps one connection to the metrics server and sends it a line now and then
while True:
    try:
        s = socket.create_connection(("198.51.100.80", 9091), 5)
        while True:
            s.sendall(b"up 1\n")
            time.sleep(7)
    except OSError:
        time.sleep(5)
PY
chmod 755 /usr/local/bin/metrics-push
printf '[Unit]\nDescription=Send metrics to the monitoring server\nAfter=network.target\n[Service]\nExecStart=/usr/local/bin/metrics-push\nDynamicUser=yes\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/metrics-push.service

say "a restic repository, its password file, a service and a daily timer, run once"
mkdir -p /srv/backup; head -c 24 /dev/urandom | base64 > /root/.restic-pass; chmod 600 /root/.restic-pass
restic -q -r /srv/backup/repo --password-file /root/.restic-pass init
printf '[Unit]\nDescription=Back up /etc and /home with restic\n[Service]\nType=oneshot\nExecStart=/usr/bin/restic -r /srv/backup/repo --password-file /root/.restic-pass backup /etc /home\n' > /etc/systemd/system/restic-backup.service
printf '[Unit]\nDescription=Daily restic backup\n[Timer]\nOnCalendar=*-*-* 01:30\nPersistent=true\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/restic-backup.timer
systemctl daemon-reload; systemctl enable -q --now metrics-push.service restic-backup.timer; systemctl start restic-backup.service

say "a volume of its own (an image on a loop device), an autofs map, an NFS line in fstab"
truncate -s 512M /var/lib/media.img; mkfs.ext4 -q -m 0 -L media /var/lib/media.img
mkdir -p /srv/media /etc/auto.master.d
echo '/var/lib/media.img /srv/media ext4 loop,nodev,nosuid 0 2' >> /etc/fstab
echo 'files.example.net:/export/projects /mnt/projects nfs4 _netdev,noauto 0 0' >> /etc/fstab
systemctl daemon-reload; mount /srv/media
echo '/data /etc/auto.data --timeout=300' > /etc/auto.master.d/data.autofs
echo 'projects -fstype=nfs4,rw files.example.net:/export/projects' > /etc/auto.data
for d in photos:60 video:80 manuals:12; do mkdir -p /srv/media/${d%:*}; head -c ${d#*:}000000 /dev/urandom > /srv/media/${d%:*}/${d%:*}.tar; done

say "guests: LXC, libvirt, Docker and Podman"
sh -c 'exec bash /work/setup-guests.sh' >/dev/null 2>&1 || echo "  setup-guests.sh failed"
# (made for a newer Podman: this release's doesn't know its ServiceName=)
rm -f /etc/containers/systemd/named.container; systemctl daemon-reload
rm -rf /tmp/tmp.*
docker run -d --name shop-web --restart unless-stopped -p 127.0.0.1:8080:80 local/sleep:2 /usr/bin/sleep infinity >/dev/null
docker run -d --name shop-db --restart unless-stopped -v shop-data:/data local/sleep:2 /usr/bin/sleep infinity >/dev/null
docker run --name shop-migrate local/sleep:2 /usr/bin/sleep 0
systemctl start deep.service

say "a Flatpak app and its runtime from a repository on this machine"
R=/srv/flatpak
mkdir -p $R/app/files/bin $R/rt/files/bin
printf '[Runtime]\nname=org.example.Platform\nruntime=org.example.Platform/x86_64/1\nsdk=org.example.Platform/x86_64/1\n' > $R/rt/metadata
echo demo > $R/rt/files/bin/README
printf '[Application]\nname=org.example.Notes\nruntime=org.example.Platform/x86_64/1\nsdk=org.example.Platform/x86_64/1\ncommand=notes\n' > $R/app/metadata
printf '#!/bin/sh\necho notes\n' > $R/app/files/bin/notes; chmod 755 $R/app/files/bin/notes
ostree init --repo=$R/repo --mode=archive-z2 >/dev/null
# the metadata byte for byte, trailing newline included (flatpak compares the two)
m="$(cat $R/rt/metadata; echo x)"; m="${m%x}"
ostree commit --repo=$R/repo --branch=runtime/org.example.Platform/x86_64/1 --canonical-permissions --subject=demo --add-metadata-string=xa.metadata="$m" $R/rt >/dev/null
flatpak build-finish $R/app --command=notes >/dev/null 2>&1
flatpak build-export $R/repo $R/app stable >/dev/null 2>&1
flatpak build-update-repo --title='Example apps' $R/repo >/dev/null 2>&1
flatpak remote-add --system --no-gpg-verify example $R/repo
flatpak install --system -y --noninteractive example org.example.Notes >/dev/null 2>&1

say "things to clean up: rotated logs, developers' caches, thumbnails, a trash bin, old files"
i=2; while [ $i -le 9 ]; do head -c $((RANDOM * 60 + 400000)) /dev/urandom > /var/log/nginx/access.log.$i.gz; touch -d "$((i * 21)) days ago" /var/log/nginx/access.log.$i.gz; i=$((i + 1)); done
fill() { runuser -u "$1" -- mkdir -p "$(dirname "$2")"; head -c "$3" /dev/urandom > "$2"; chown "$1:" "$2"; }
fill alice /home/alice/.cache/pip/http-v2/a/b/c 48000000
fill alice /home/alice/.npm/_cacache/content-v2/sha512/d 31000000
fill bob /home/bob/.cache/thumbnails/large/e.png 6200000
fill bob /home/bob/.local/share/Trash/files/old-site.zip 27000000
fill bob /home/bob/.local/share/Trash/info/old-site.zip.trashinfo 90
fill bob /tmp/upload-7f3a.part 18500000; touch -a -m -d '45 days ago' /tmp/upload-7f3a.part

say "a program that crashed"
# The kernel hands a crashing program's memory to a handler on the host, never to this
# container's systemd-coredump, so hand it over here: the core of one run, written to a file (for
# this second the kernel's core_pattern, one for the whole host, says so), with a second run
# still there for systemd-coredump to read about.
cp /usr/bin/sleep /usr/local/bin/thumbnailer
mkdir -p /tmp/core
pattern=$(cat /proc/sys/kernel/core_pattern); echo core > /proc/sys/kernel/core_pattern
( cd /tmp/core && ulimit -c unlimited && { /usr/local/bin/thumbnailer 60 & sleep 0.5; kill -SEGV $!; wait; } ) 2>/dev/null
echo "$pattern" > /proc/sys/kernel/core_pattern
systemd-run -q --collect --unit=thumbnails --uid=bob /usr/local/bin/thumbnailer 60; sleep 0.5
p=$(systemctl show -P MainPID thumbnails)
for core in /tmp/core/core*; do
    [ -s "$core" ] && /usr/lib/systemd/systemd-coredump "$p" "$(id -u bob)" "$(id -g bob)" 11 "$(date +%s)" 9223372036854775808 web01 1 < "$core"
done
systemctl stop thumbnails; rm -rf /tmp/core

say "a setting an old guide asked for, that Redis would rather have higher"
echo 'net.core.somaxconn = 128' > /etc/sysctl.d/60-old-guide.conf; sysctl -q -p /etc/sysctl.d/60-old-guide.conf

say "sysstat records"
sed -i 's/^ENABLED=.*/ENABLED="true"/' /etc/default/sysstat; systemctl restart sysstat

say "ufw on, with a few rules"
ufw allow 22/tcp >/dev/null; ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null
ufw allow from 192.0.2.0/24 to any port 445 proto tcp >/dev/null; ufw --force enable >/dev/null

say "a day of network samples, one every five minutes, with a backup at night"
mkdir -p /etc/ctrlpanel
printf '%s\n' 'keep 30' 'rate eth0 rx above 25 for 5' 'gateway loss above 20 for 3' 'down eth0 for 2' 'egress new-program after 0' 'egress new-port metrics-push after 0' > /etc/ctrlpanel/net-alerts.conf
chmod 644 /etc/ctrlpanel/net-alerts.conf
now=$(date +%s); t=$((now - 86400))
while [ $t -lt $((now - 60)) ]; do
    h=$(date -d @$t +%-H); m=$((RANDOM % 6))
    # megabytes in: a few at night, more in the office hours, a lot while the backup is fetched
    n=$((m * 3 + 2)); [ "$h" -ge 8 ] && [ "$h" -lt 18 ] && n=$((n * 8 + 30)); [ "$h" -eq 2 ] && n=$((900 + m * 60))
    left=$n
    while [ $left -gt 0 ]; do
        k=$((left < 200 ? left : 200)); left=$((left - k))
        curl -s -o /dev/null "http://198.51.100.80/__down?bytes=$((k * 1000000))"
    done
    head -c $((n * 30000)) /dev/zero | curl -s -o /dev/null --data-binary @- http://198.51.100.80/__up
    faketime "@$t" "$CP" net sample >/dev/null 2>&1
    t=$((t + 300))
done
panel net monitor on

say "changes made through the panel, one of them taken back"
panel logs forward add logs.example.net
as_alice shares smb add media /srv/media rw alice; printf 'capture-only-1\ncapture-only-1\n' | smbpasswd -s -a alice >/dev/null
as_alice fix files-crontab
as_alice pkg hold nginx
as_alice tune set net.ipv4.tcp_keepalive_time 600
as_alice fix ssh-banner
as_alice settings set journald.SystemMaxUse 500M
as_alice user add deploy
as_alice apps setup nginx status-page
# (a firewall change asks twice: apply it, and keep it once a new connection works)
(echo capture-only-1; echo y; echo keep) | runuser -u alice -- sudo -S -p '' "$CP" fw forward add tcp 2222 192.0.2.50:22 >/dev/null 2>&1
"$CP" rollback "$("$CP" history --json | python3 -c 'import json,sys; print(next(e["id"] for e in json.load(sys.stdin) if "keepalive" in json.dumps(e)))')" --yes >/dev/null
echo setup done
"""

if "--setup" in sys.argv:
    sys.exit(subprocess.run(["bash", "-c", SETUP]).returncode)

os.makedirs(OUT, exist_ok=True)
pid, fd, screen, stream = 0, -1, None, None
# Everything ctrlpanel has written since it started. Each shot saves all of it: replaying from the
# very start rebuilds the screen exactly, which a slice from the middle couldn't.
buf = bytearray()
cols, rows = COLS, ROWS
# what a wait didn't find, named at the end
missed = []


def panel(c=COLS, r=ROWS, cmdline=False, alone=False):
    """Start ctrlpanel in a terminal of C columns and R rows (ending the one that runs), and wait
    for its first screen, the start-up security scan and the discovery of the apps.
    A container sees the kernel command line of its host, which is nobody's business in a picture:
    for the pages that show it, CMDLINE lays an ordinary one over /proc/cmdline, for the panel alone
    (a mount namespace of its own). It also hears of every connection that closes at the other end of
    its network, in the container that plays it: ALONE leaves out the right to that
    (CAP_NET_BROADCAST), and a list shows this machine's own."""
    global pid, fd, screen, stream, cols, rows
    stop()
    cols, rows = c, r
    buf.clear()
    # pty.fork(): the child gets a new pseudo-terminal as its controlling terminal; the parent
    # gets fd, the master end, to type into and to read the screen from.
    pid, fd = pty.fork()
    if pid == 0:
        # a 256-colour, truecolor terminal with a UTF-8 locale, as on a desktop; the Night theme
        # and no animations, so the screens don't depend on the time of day or catch a frame
        # mid-way
        os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", CTRLPANEL_THEME="Night", CTRLPANEL_MOTION="off")
        if cmdline:
            os.execvp("unshare", ["unshare", "-m", "sh", "-c", 'echo "BOOT_IMAGE=/boot/vmlinuz root=/dev/vda1 ro quiet" > /run/cmdline && mount --bind /run/cmdline /proc/cmdline && exec "$0"', BIN])
        if alone:
            os.execvp("setpriv", ["setpriv", "--bounding-set", "-net_broadcast", "--inh-caps", "-net_broadcast", BIN])
        os.execv(BIN, [BIN])
    # struct winsize: rows, columns and two pixel sizes left at 0 (tty_ioctl(4)).
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    if pyte:
        screen = pyte.Screen(cols, rows)
        stream = pyte.ByteStream(screen)
        # the sidebar has the hardening score and the apps once both are known
        wait(r"0 Security +\d+%", 40)
        wait(r"Apps ─", 20)
        pump(1)
    else:
        pump(8)


def stop():
    """End the panel that runs, if one does: q, then a kill if it takes its time."""
    global pid
    if not pid:
        return
    key("q", 0.5)
    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except OSError:
        pass
    os.close(fd)
    pid = 0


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
            if stream:
                # (links, OSC 8, are for terminals that know them)
                stream.feed(re.sub(rb"\x1b\]8;[^\x07\x1b]*(?:\x07|\x1b\\)", b"", data))


def text():
    """What is on the screen now, a line per row."""
    return "\n".join(screen.display)


def wait(want, secs=15):
    """Read until the regular expression WANT is on the screen, SECS seconds at most (all of them
    without pyte). What doesn't come is noted, and the tour goes on."""
    end = time.time() + secs
    while time.time() < end:
        pump(0.2)
        if pyte and re.search(want, text()):
            return True
    if pyte:
        missed.append(want)
        print("  not on the screen after", secs, "s:", want, flush=True)
    return False


def gone(what, secs=30):
    """Read until the regular expression WHAT is no longer on the screen."""
    end = time.time() + secs
    pump(0.3)
    while time.time() < end:
        if pyte and not re.search(what, text()):
            return
        pump(0.2)
    if pyte:
        missed.append("still there: " + what)
        print("  still on the screen after", secs, "s:", what, flush=True)


def key(s, secs=0.6):
    """Type S (one key or an escape sequence) and give ctrlpanel SECS seconds to act and redraw."""
    os.write(fd, s.encode())
    pump(secs)


def typed(s):
    """Type S into a field, key by key."""
    for c in s:
        key(c, 0.08)


def find(s):
    """Filter the current table to S and keep the filter (Enter ends typing)."""
    key("/")
    typed(s)
    key(ENTER, 0.8)


def page(section, tab="", want="", secs=20):
    """Open SECTION (its key) and in it TAB, by name: v steps through the tabs until the sidebar
    marks that one, wherever it stands in the list. Then wait for WANT."""
    key(section, 0.8)
    if tab and pyte:
        for _ in range(30):
            if re.search(r"▸ " + re.escape(tab) + r" *│", "\n".join(line[:30] for line in screen.display)):
                break
            key("v", 0.4)
        else:
            missed.append(f"{section} {tab}")
            print("  no such tab:", section, tab, flush=True)
    if want:
        wait(want, secs)


def dim():
    """A message on the status line dims 12 s after it came: without this, one that announced work
    ("reading ...", "looking for ...") stands out in the picture though the work is done."""
    pump(13)


def shot(name):
    """Save the stream so far as OUT/NAME.raw, after 0.6 s more for the last redraw, and in a pause of what
    ctrlpanel writes: a slow machine's redraw comes in pieces, and a picture of half of it mixes two rows."""
    pump(0.6)
    for _ in range(40):
        had = len(buf)
        pump(0.3)
        if len(buf) == had:
            break
    with open(f"{OUT}/{name}.raw", "wb") as f:
        f.write(buf)
    if (cols, rows) != (COLS, ROWS):
        with open(f"{OUT}/{name}.size", "w") as f:
            f.write(f"{cols} {rows}\n")
    print("shot", name, len(buf), flush=True)


if ONLY == "storage-vm":
    # Storage's kernel-backed tabs (Disks with real partitions, Disk health, RAID, Btrfs, Network
    # disks), in a Fedora VM with them set up (capture-vm-setup.sh). The columns of these tables
    # need a wider terminal: this one has the shape of the others. The VM is slow without KVM: the
    # waits are long, and a table has been read once no spinner (BUSY) turns any more.
    BUSY = "[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]"
    panel(184, 54)
    missed.clear(); wait(r"0 Security +\d+%", 600)  # (longer than panel() waits for it)
    for name, tab, want in [
        ("14f-storage-disks", "Disks", r"sdb2 \(2\) .* LVM2_member"),
        ("14l-storage-disk-health", "Disk health", r"sdb +passed .* short: completed"),
        ("14h-storage-raid", "RAID", r"/dev/md0 +raid1 +2/2 members"),
        ("14i-storage-btrfs", "Btrfs", r"/snapshot-demo +snapshot, read-only"),
        ("14k-storage-network-disks", "Network disks", r"iSCSI .* logged in"),
    ]:
        page("7", tab, want, 300); gone(BUSY, 300)
        shot(name)
    stop()
    sys.exit(f"these didn't come: {', '.join(missed)}" if missed else 0)
if ONLY == "security-vm":
    # Security's Controls, then auditd's rules by purpose (D) and its sample rule sets (s), and what
    # SELinux refused (X), in the same VM: SELinux enforcing, two denials and the STIG audit rules
    # (capture-vm-setup.sh). W shows the state of each control in full; it is a setting the panel
    # keeps, so W again puts it back.
    BUSY = "[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]"
    panel(184, 54)
    missed.clear(); wait(r"0 Security +\d+%", 600)  # (longer than panel() waits for it)
    page("0", "Controls", "SELinux +enforcing", 600); gone(BUSY, 300)
    key("W"); wait("turns system-call auditing off", 60)
    shot("32-security-controls")
    key("W"); wait("columns fitted to the screen", 60)
    key("D"); wait("auditd at a glance", 300); gone(BUSY, 300)
    shot("32b-security-controls-auditd")
    key("s"); wait("30-ctrlpanel-persist-sched", 300); gone(BUSY, 300)
    shot("32d-security-auditd-samples")
    key("X"); wait(r"sshd \(sshd_t\)", 600); wait(r"rpcbind \(rpcbind_t\)", 60); gone(BUSY, 300)
    shot("32c-security-selinux")
    stop()
    sys.exit(f"these didn't come: {', '.join(missed)}" if missed else 0)

if ONLY == "closer-vm":
    # Connections while it looks closer (s), then the box of one of them: capture-closer.sh's web01, a VM,
    # as the kernel says who makes a socket only to a program outside every container. Without KVM it can
    # take seconds for a key: the next one is pressed when the last has shown.
    panel(WIDE)
    missed.clear(); wait(r"0 Security +\d+%", 900)  # (longer than panel() waits for it)
    marked = lambda: re.findall(r"▸ (.+?) *│", "\n".join(line[:30] for line in screen.display))[:1]
    key("6"); wait("├ ▸ ", 60)
    for _ in range(30):
        if (was := marked()) == ["Connections"]:
            break
        key("v", 0.2)
        until = time.time() + 60
        while marked() == was and time.time() < until:
            pump(0.2)
    wait("metrics-push", 120)
    key("s"); wait("Ask the kernel who", 120)
    key(ENTER); wait("looking closer since", 120)
    # (a client says the site's name as it connects: one that was there before has none)
    subprocess.Popen("timeout 900 curl -sk --limit-rate 300K -o /dev/null 'https://www.example.net/__down?bytes=200000000'", shell=True)
    # all of them on one screen, as the README describes it: a name, a login in the clear, a program in
    # quotes, a guess, and who tried ports. Those that are over push the others down in time.
    want = [r"eBPF program \d+", r"curl +198\.51\.100\.80:443 .* TLS +www\.example\.net", r"stock-sync .* HTTP! +stock\.example\.net", r'"curl" +198\.51\.100\.80:80 +closed', r"relay-agent .* QUIC\? ", r"192\.0\.2\.53:53 .* DNS +\S+\.example\.net", r"tried \d+ ports here"]
    until = time.time() + 300
    while (left := [w for w in want if not re.search(w, text())]) and time.time() < until:
        pump(0.5)
    missed.extend(left)
    shot("13q-network-looking-closer")
    key("/", 1); typed("process:stock-sync"); key(ENTER, 2); wait(r"1 of \d+", 60)
    key(ENTER, 2); wait("login in the clear", 60)
    dim(); shot("13r-network-connection-details")
    stop()
    sys.exit(f"these didn't come: {', '.join(missed)}" if missed else 0)


def dashboard():
    # CPU and network activity for the graphs, for as long as they reach back
    subprocess.Popen(["sh", "-c", "for s in 1 3 2 4 2 5 3 1 4; do timeout $s sha256sum /dev/zero; sleep 1; done & for i in 1 3 2 5 4 6 3 2 4 1; do iperf3 -c 192.0.2.1 -t 2 -b $((i * 40))M; sleep 1; done"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    panel()
    pump(24)
    shot("01-dashboard")


def processes():
    # alice's backup script, its environment empty but for PATH, for the pictures of one process
    subprocess.run("systemd-run -q --collect --unit=backup-job --uid=alice --working-directory=/home/alice env -i PATH=/usr/bin:/bin /usr/local/bin/backup-job.sh", shell=True)
    # something that takes CPU time
    subprocess.run("systemd-run -q --collect --unit=compress --uid=bob -p StandardOutput=null xz -9 -c /srv/media/video/video.tar", shell=True)
    panel()
    page("2", "List", r"[1-9]\d\.\d .*xz -9"); key(HOME); shot("02-processes")
    subprocess.run(["systemctl", "stop", "compress"], stderr=subprocess.DEVNULL)
    page("2", "Tree"); shot("02b-processes-tree")
    # two copies at a steady pace (dd drops the files from the page cache, so they are read again)
    page("2", "Disk I/O")
    subprocess.Popen("""mkdir -p /var/tmp/copy; cd /srv/media
        for f in video/video.tar photos/photos.tar; do sync $f; dd of=$f oflag=nocache conv=notrunc,fdatasync count=0; rsync --bwlimit=6M $f /var/tmp/copy/ & sleep 1; done
        wait; rm -rf /var/tmp/copy""", shell=True, stderr=subprocess.DEVNULL)
    wait("rsync"); pump(4); shot("02c-processes-disk-io")
    # the files the script refers to (Tab picks one), one of them open, and the control box
    page("2", "List"); find("backup-job"); key(ENTER, 1.5); wait("Files it refers to")
    key(TAB, 0.5); shot("03b-process-linked-files")
    key(ENTER, 1.5); wait("backup.conf"); shot("03c-process-linked-file-open")
    key(ESC, 0.8); key("p", 1.5); wait("OOM"); shot("03d-process-control")
    # a service's box as it opens where there is room down to its sockets
    panel(COLS, 66)
    page("2", "List"); find("systemd-journald"); key(ENTER, 1.5); wait("Sockets"); shot("03-process-internals")
    # everything about the script on a screen of 160 rows
    panel(COLS, 160)
    page("2", "List"); find("backup-job"); key(ENTER, 1.5); wait("Files it refers to"); shot("03e-process-details-full")
    # a narrow terminal, where the table's columns scroll
    panel(100, 34)
    page("2", "List"); find("alice"); key(HOME)
    for _ in range(2):
        key(RIGHT, 0.4)
    shot("02d-processes-columns-scrolled")
    subprocess.run(["systemctl", "stop", "backup-job"])


def services():
    panel()
    # (the sandboxing scores take a while)
    page("3", "Services", r"\d\.\d (OK|MEDIUM|EXPOSED|UNSAFE)", 30); shot("04-services")
    find("nginx.service"); key(ENTER, 3); shot("05-service-details")
    key(ESC); key(ESC, 0.5)
    page("3", "Timers", "restic-backup.timer"); shot("04b-services-timers")
    page("3", "Sockets", "ssh.socket"); shot("04c-services-sockets")


def startup():
    panel()
    page("4", "At boot", "nginx"); pump(2); shot("06-startup-at-boot")
    page("4", "Apps & scripts", "Backup notifier"); shot("08-startup-apps")
    page("4", "Scheduled", "restic-backup"); shot("09-startup-scheduled")
    key("n", 1); shot("09b-startup-new-job-form")
    key(ESC, 0.6)
    page("4", "VMs & containers", "shop-web"); shot("10-startup-guests")
    # stopping SSH, previewed and declined
    page("4", "At boot"); find("ssh.socket"); key("D", 1.5); wait("Preview"); shot("07-startup-stop-ssh-preview")
    key("n", 0.8)
    panel(cmdline=True)
    page("4", "Boot"); pump(3); shot("11-startup-boot")


def logs():
    panel()
    page("5", "Overview", "Rotation|rotat"); shot("12-logs")
    page("5", "Sources", "ssh"); shot("12d-logs-sources")
    page("5", "Journal", "systemd"); find("sshd"); wait("Invalid user"); shot("12e-logs-journal")
    page("5", "Crashes", "thumbnailer"); shot("12f-logs-crashes")
    panel(WIDE)
    page("5", "Files", "nginx"); shot("12b-logs-files")
    page("5", "Rules", "auth"); shot("12c-logs-rules")
    page("5", "Forwarding", "logs.example.net"); shot("12g-logs-forwarding")


def network():
    panel()
    page("6", "Listening", "sshd"); shot("13b-network-listening")
    page("6", "Routes & DNS", "192.0.2.53"); shot("13d-network-routes-dns")
    page("6", "Firewall", "ufw"); shot("13e-network-firewall")
    # a download that takes a while, for the rates
    subprocess.Popen("timeout 12 curl -s --limit-rate 9M -o /dev/null 'http://www.example.net/__down?bytes=200000000'", shell=True)
    page("6", "Traffic", r"curl +\d+ +[\d.]+M ", 30); pump(1); shot("13g-network-traffic")
    page("6", "Tools"); key("f", 1); key(TAB); typed("www.example.net"); key(ENTER); wait("packet loss"); shot("13h-network-tools")
    page("6", "Processes"); shot("13i-network-processes")
    page("6", "Forwarding"); shot("13j-network-forwarding")
    key("n", 1.5); shot("13k-network-port-forward-form")
    key(ESC, 0.6)
    page("6", "Diagnose"); key("r", 2); wait("Errors  +", 60); gone("Running", 60)
    key("t", 0.8); key(ENTER, 0.8); key(HOME); shot("13l-network-diagnose")
    page("6", "Usage", "eth0"); shot("13o-network-usage")
    panel(WIDE)
    page("6", "Interfaces", "192.0.2.10"); shot("13-network-interfaces")
    # beside what is there: a download, pages asked for and done with, and a port where nobody listens
    panel(WIDE, alone=True)
    page("6", "Connections", "192.0.2.50")
    subprocess.Popen("U='http://www.example.net/__down?bytes=200000000'; timeout 25 curl -s --limit-rate 9M -o /dev/null $U & "
                     "for i in 3 5; do timeout $i curl -s --limit-rate 300K -o /dev/null $U; done; curl -s http://198.51.100.80:4444/", shell=True)
    wait(r"curl +198\.51\.100\.80:80 +open +[\d.]+M ", 30); wait(r":4444 +failed", 40); pump(1.5)
    shot("13c-network-connections")
    panel(WIDER)
    page("6", "Rules", "443"); shot("13f-network-rules")
    page("6", "Alerts", "eth0"); shot("13p-network-alerts")
    page("6", "Egress", "metrics-push"); shot("13m-network-egress")
    # six seconds of packets, with names looked up, a page over HTTPS and one over HTTP among them
    page("6", "Capture"); key("s", 1); key(TAB); key(TAB); key("\x15"); typed("6"); key(ENTER, 1); wait("capturing")
    subprocess.run("sleep 3; curl -sk -o /dev/null https://www.example.net/; curl -s -o /dev/null http://www.example.net/news", shell=True)
    wait(r"done \("); key(HOME); dim(); shot("13n-network-capture")


def storage():
    panel()
    page("7", "Mounts", "/srv/media"); shot("14-storage")
    page("7", "Block devices", "loop"); shot("14b-storage-block-devices")
    page("7", "Disk usage"); pump(4); shot("14c-storage-disk-usage")
    page("7", "fstab", "/srv/media"); shot("14d-storage-fstab")
    panel(WIDE)
    page("7", "Automount", "projects"); shot("14g-storage-automount")
    page("7", "Backups", "restic"); shot("14j-storage-backups")
    panel(WIDER)
    page("7", "Shares", "media"); shot("14m-storage-shares")


def users():
    panel()
    page("8", "Accounts", "alice"); shot("15-users")
    find("alice"); key("e", 1.5); shot("15k-users-password-aging")
    key(ESC, 0.6); key(ESC, 0.6)
    page("8", "Groups", "sudo"); shot("15b-users-groups")
    page("8", "sudo rules", "reload nginx"); shot("15c-users-sudo")
    page("8", "Recent logins", "192.0.2.50"); shot("15e-users-recent-logins")
    page("8", "Failed logins", "203.0.113.45"); shot("15f-users-failed-logins")
    page("8", "Login environment"); pump(1); shot("15g-users-login-environment")
    page("8", "Directory"); pump(1); shot("15h-users-directory")
    key("j", 1.5); shot("15i-users-ldap-join-form")
    panel(WIDER)
    page("8", "SSH keys", "alice@laptop"); shot("15d-users-ssh-keys")
    page("8", "Key pairs", "alice@web01"); shot("15j-users-key-pairs")


def packages():
    panel()
    page("9", "Updates"); pump(4); shot("16-packages")
    page("9", "Installed", "nginx|adduser"); shot("16b-packages-installed")
    page("9", "Search"); key("f", 1); typed("prometheus"); key(ENTER, 1); wait("Search: prometheus", 30); shot("16c-packages-search")
    page("9", "Catalog"); pump(2); shot("16e-packages-catalog")
    page("9", "Recommended"); pump(1); shot("16f-packages-recommended")
    panel(WIDER)
    page("9", "Sources", "noble"); shot("16d-packages-sources")
    page("9", "Flatpak", "org.example.Notes"); shot("16g-packages-flatpak")


def kernel():
    panel(cmdline=True)
    page("-", "Overview"); pump(2); shot("17-kernel")
    # (a kernel built without modules has nothing for this page)
    if os.path.exists("/proc/modules") and open("/proc/modules").read():
        page("-", "Modules"); pump(3); shot("17b-kernel-modules")
    page("-", "Could load"); pump(3); shot("17c-kernel-could-load")
    page("-", "sysctl"); pump(1); find("net.core"); wait("somaxconn"); shot("17e-kernel-sysctl")
    page("-", "cgroups"); pump(1); shot("17f-kernel-cgroups")
    page("-", "Boot"); pump(1); shot("17g-kernel-boot")
    page("-", "Hardware"); pump(2); shot("17h-kernel-hardware")
    panel(WIDE)
    page("-", "Rootkit scan", r"loader hijacks in \d+"); pump(3); shot("17d-kernel-rootkit-scan")


def security():
    # The firewall off, for the preview of the fix that turns it on
    subprocess.run(["ufw", "disable"], stdout=subprocess.DEVNULL)
    try:
        panel()
        page("0", "Checks", r"Checks · \d\d+", 60); shot("18-security")
        # the guide to this page
        key("?", 1); shot("25-help"); key(ESC, 0.5)
        # one check, its fix previewed, a bulk fix previewed, the firewall's fix: each declined
        find("ssh-x11"); shot("19-security-check")
        key("f", 2); wait("Preview"); shot("20-fix-preview")
        key("n", 0.8); key(ESC, 0.6)
        key("a", 1); key("F", 3); wait("Preview"); shot("21-bulk-preview")
        key("n", 0.8); key("c", 0.5)
        find("svc-firewall"); key("f", 2); wait("Preview: nothing"); shot("22-firewall-preview")
        key("n", 0.8); key(ESC, 0.5)
        # (alice's changes: the longest titles, root's, would push the last columns out)
        panel(WIDE)
        page("0", "Change history", "Hold nginx"); find("alice"); wait("rolled back"); shot("23-history")
        page("0", "Certificates", "web01.example.net"); shot("18b-security-certificates")
    finally:
        subprocess.run(["ufw", "--force", "enable"], stdout=subprocess.DEVNULL)


def cleanup():
    panel()
    page("="); pump(8); shot("24-cleanup")


def tuning():
    panel()
    page("+", "Settings"); pump(2); shot("27-tuning")
    page("+", "Suggestions", "Redis"); shot("27b-tuning-suggestions")
    page("+", "Profiles"); shot("27c-tuning-profiles")
    page("+", "System settings"); find("Log in with a password"); key("i", 2); shot("27d-tuning-system-settings")


def containers():
    panel(WIDE)
    page("*", "", "shop-web"); shot("28-containers")


def troubleshoot():
    # something wrong to find: more to run than there are CPUs, and a file system nearly full
    subprocess.run("fallocate -l $(($(stat -f -c %f /srv/media) * 90 / 100 * 4096)) /srv/media/upload.part", shell=True)
    load = subprocess.Popen("for i in $(seq $(($(nproc) * 3))); do timeout 60 sha256sum /dev/zero & done; wait", shell=True)
    panel()
    pump(6)
    page("!", "Health", "/srv/media.*full"); shot("29-troubleshoot")
    page("!", "Right now (USE)"); pump(6); shot("29b-troubleshoot-use")
    subprocess.run(["pkill", "-x", "sha256sum"]); load.wait(); os.remove("/srv/media/upload.part")


def apps():
    # an app's own section: from the Dashboard, Shift+Tab wraps round to the last section and
    # steps back through the apps (sorted by title) until nginx's is open
    panel()
    key("1", 1)
    for _ in range(20):
        key(BACKTAB, 1)
        if pyte and re.search("nginx: Overview", text()):
            break
    wait("nginx: Overview"); pump(1.5); shot("30-app")
    # (its figures over some seconds, and the paths asked for)
    key("v", 20); key("l", 1); wait("Top paths, last 5 minutes · "); shot("30b-app-activity")


def settings():
    panel()
    page(",", "Settings", "Colour theme"); shot("31-settings")
    # (a report written, so that a saved one is listed)
    page(",", "Report"); key(DOWN); key(ENTER, 1); key(ENTER, 1); wait("saved +summary", 60); shot("31b-settings-report")
    page(",", "About"); shot("31c-settings-about")
    # the Day theme on the dashboard
    key("1", 2); key("T", 1.5); shot("26-theme-day")
    stop()
    # T saved Day as the theme: put Night back for the captures that come after this one
    subprocess.run(["sed", "-i", "s/^theme=.*/theme=Night/", os.path.expanduser("~/.config/ctrlpanel/config")])


def investigate():
    # Investigate after incident-demo.sh
    panel()
    # the evidence first, for a case
    page("@", "Evidence"); key("n", 1); typed("IR-2026-014"); key(TAB); key("\x15"); typed("alice"); key(TAB)
    typed("a job nobody knows runs a script in /tmp"); key(ENTER, 2); wait("Evidence collected", 240); shot("33f-investigate-evidence")
    key("\x17", 1)  # Ctrl-W closes every box
    page("@", "Start here", "done"); shot("33-investigate")
    page("@", "Timeline"); pump(5); key("o", 1.5); shot("33b-investigate-timeline")
    page("@", "Commands", "shadow"); shot("33d-investigate-commands")
    page("@", "Files", "kworker", 60); key("f", 1); typed("/tmp/.kworker.sh"); key(ENTER, 4); shot("33c-investigate-file")
    key(ESC, 1)
    # the indicators of a report, as reports write them
    page("@", "Indicators"); key("n", 1); typed("hxxp://203.0.113[.]9:8080/stage2 /tmp/.kworker.sh 203.0.113.45 evil[.]example"); key(ENTER, 2)
    wait(r"\d+ found", 180); dim(); shot("33e-investigate-indicators")


def history():
    # Troubleshoot › History: yesterday, the day perfhist-demo.sh recorded
    panel()
    page("!", "History"); pump(3)
    key("[", 8); dim(); shot("29c-troubleshoot-history")


TOUR = [dashboard, processes, services, startup, logs, network, storage, users, packages, kernel, security, cleanup,
        tuning, containers, troubleshoot, apps, settings]
PARTS = {f.__name__: f for f in TOUR + [investigate, history]}
names = ONLY.split(",") if ONLY else [f.__name__ for f in TOUR]
for n in names:
    if n not in PARTS:
        sys.exit(f"no part called {n}: {', '.join(PARTS)}, storage-vm or security-vm")
for n in names:
    print("part", n, flush=True)
    PARTS[n]()
stop()
if missed:
    sys.exit("these didn't come: " + "; ".join(missed))
print("done")
