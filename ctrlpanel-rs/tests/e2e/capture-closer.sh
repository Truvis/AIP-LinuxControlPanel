#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# web01 once more, for the pictures of Network › Connections as it looks closer: a virtual machine, as
# the kernel says who makes a socket only to a program outside every container. Made on a Linux host as
# root, from Ubuntu 24.04's cloud image, with qemu_vm.py beside this file. Then the pictures
# (capture.py --only closer-vm) and a watch as text, and the machine is gone again.
#
#   CTRLPANEL_VM_SEED=seed.iso CTRLPANEL_VM_PASSWORD=... sh capture-closer.sh PATH-TO-CTRLPANEL IMAGE [FOLDER]
#
# FOLDER (work-closer by default) gets shots/ for render.py, watch.txt and prep.qcow2: web01 with its
# packages, which the next run uses again. Needs qemu-system-x86_64, iproute2, python3 and openssl; about
# ten minutes without KVM, and five with prep.qcow2.
#
# web01 (192.0.2.10) is alone with a network namespace, capture-net, that plays its network as the second
# container of capture-web01.sh does: gateway, DNS, a web server every name resolves to, a log and a
# metrics collector, a client and a stranger, all on documentation addresses (RFC 5737). What runs on web01
# is made up: an HTTP client that logs in without TLS, something that isn't QUIC on QUIC's port, a health
# check that is over in a moment. Nothing leaves this machine but the packages' download at the start, and
# that is over before the demo begins.
#
# CAPTURE_KEEP=1 leaves the machine and its network running, for a look at it.
# Behind a proxy: http_proxy, https_proxy, CAPTURE_MIRROR and CAPTURE_CA, as in capture-web01.sh.
set -eu
CP=${1:?path to the ctrlpanel binary}
IMAGE=${2:?an Ubuntu 24.04 cloud image (qcow2)}
OUT=${3:-work-closer}
HERE=$(cd "$(dirname "$0")" && pwd)
NS=capture-net
for c in qemu-system-x86_64 qemu-img ip python3 openssl; do command -v $c >/dev/null || { echo "$c isn't here"; exit 1; }; done
mkdir -p "$OUT/shots" "$OUT/vm"
OUT=$(cd "$OUT" && pwd)
export CTRLPANEL_WORK="$OUT" CTRLPANEL_VM_DIR="$OUT/vm"
vm() { python3 "$HERE/qemu_vm.py" "$@"; }
in_net() { ip netns exec "$NS" "$@"; }
gone() {
    [ -z "${CAPTURE_KEEP:-}" ] || return 0
    set +e
    vm stop prep >/dev/null 2>&1; vm stop web01 >/dev/null 2>&1
    for p in $(ip netns pids "$NS" 2>/dev/null); do kill "$p"; done
    ip netns del "$NS" 2>/dev/null
    rm -rf "$OUT/vm"
}
trap gone EXIT
trap 'exit 1' INT TERM
cp "$CP" "$OUT/ctrlpanel"
cp "$HERE/capture.py" "$HERE/closer-lab.py" "$OUT/"
[ -z "${CAPTURE_CA:-}" ] || cp "$CAPTURE_CA" "$OUT/apt-ca.crt"

# ------------------------------------------------------------------------- what runs on web01
cat > "$OUT/web01.sh" <<'WEB01'
set -eu
umask 022
export DEBIAN_FRONTEND=noninteractive
if [ -n "${MIRROR:-}" ]; then sed -i "s|^URIs: .*|URIs: $MIRROR|" /etc/apt/sources.list.d/ubuntu.sources; fi
o=""; [ ! -e /work/apt-ca.crt ] || o="-o Acquire::https::CaInfo=/work/apt-ca.crt"
# (word splitting wanted)
apt-get $o -qq update
apt-get $o install -y -qq --no-install-recommends nginx python3-pyte >/dev/null 2>&1
apt-get clean

# the machine's name and address; no start of its own asks the network for anything
echo web01 > /etc/hostname
printf '127.0.0.1 localhost\n192.0.2.10 web01.example.net web01\n198.51.100.80 shop.example.net\n' > /etc/hosts
echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-no-network.cfg
touch /etc/cloud/cloud-init.disabled
rm -f /etc/netplan/*.yaml
cat > /etc/netplan/50-web01.yaml <<'N'
network:
  version: 2
  ethernets:
    eth0:
      match: {driver: virtio_net}
      set-name: eth0
      link-local: []
      addresses: [192.0.2.10/24]
      routes: [{to: default, via: 192.0.2.1}]
      nameservers: {addresses: [192.0.2.53]}
N
chmod 600 /etc/netplan/50-web01.yaml
# (without KVM a disk's label can come after systemd has lost its patience, and the start ends in a rescue shell)
sed -i '/^LABEL=\(BOOT\|UEFI\)/d' /etc/fstab
echo 'net.ipv6.conf.all.disable_ipv6 = 1' > /etc/sysctl.d/90-no-ipv6.conf
systemctl -q disable motd-news.timer apt-daily.timer apt-daily-upgrade.timer fwupd-refresh.timer update-notifier-download.timer update-notifier-motd.timer 2>/dev/null || true
systemctl -q mask snapd.service snapd.socket snapd.seeded.service multipathd.service multipathd.socket ModemManager.service 2>/dev/null || true
echo '*.* @@logs.example.net:514' > /etc/rsyslog.d/90-forward.conf

# the web server, as in capture.py's web01
openssl req -x509 -newkey rsa:2048 -nodes -days 61 -subj /CN=web01.example.net -addext subjectAltName=DNS:web01.example.net,DNS:www.example.net -keyout /etc/ssl/private/web01.key -out /etc/ssl/certs/web01.example.net.pem 2>/dev/null
printf 'server {\n    listen 443 ssl;\n    server_name web01.example.net;\n    ssl_certificate /etc/ssl/certs/web01.example.net.pem;\n    ssl_certificate_key /etc/ssl/private/web01.key;\n    root /var/www/html;\n}\n' > /etc/nginx/sites-available/web01
ln -sf ../sites-available/web01 /etc/nginx/sites-enabled/web01

# who talks: each a service that only the demo starts
service() { # NAME DESCRIPTION USER, the program on standard input
    cat > "/usr/local/bin/$1"; chmod 755 "/usr/local/bin/$1"
    printf '[Unit]\nDescription=%s\n[Service]\nExecStart=/usr/local/bin/%s\nUser=%s\nRestart=always\nRestartSec=3\n' "$2" "$1" "$3" > "/etc/systemd/system/$1.service"
}
useradd -r -s /usr/sbin/nologin shop
service metrics-push 'Send metrics to the monitoring server' shop <<'PY'
#!/usr/bin/python3
import socket, time
# keeps one connection to the metrics server and sends it a line now and then
s = socket.create_connection(("metrics.example.net", 9091), 5)
while True:
    s.sendall(b"up 1\n"); time.sleep(2)
PY
service stock-sync 'Bring the stock lists in line' shop <<'PY'
#!/usr/bin/python3
import socket, time
# the old interface of the stock system: a name and a password, and no TLS
s = socket.create_connection(("stock.example.net", 80), 5)
while True:
    s.sendall(b"POST /api/v1/stock?key=demo HTTP/1.1\r\nHost: stock.example.net\r\nAuthorization: Basic ZGVtbzpkZW1v\r\nContent-Length: 2\r\n\r\n[]")
    s.recv(4096); time.sleep(1.5)
PY
service relay-agent 'Something on port 443 that is no QUIC' shop <<'PY'
#!/usr/bin/python3
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    # (the first bits of a short QUIC header, or not even the port would be held against it)
    s.sendto(b"\x7f\x7e" + b"\x9d" * 238, ("198.51.100.44", 443)); time.sleep(.7)
PY
service healthcheck 'Ask whether the shop is up' shop <<'SH'
#!/bin/sh
# each time another process, which is gone in a moment
while :; do curl -s -o /dev/null -m 5 http://shop.example.net/generate_204; sleep 12; done
SH
systemctl daemon-reload
echo prepared
WEB01

cat > "$OUT/demo.sh" <<'DEMO'
# what moves while the pictures are taken (and a download, which capture.py begins)
systemctl start metrics-push stock-sync relay-agent healthcheck
DEMO

# ------------------------------------------------------------------------- the packages, then no network but ours
if [ ! -e "$OUT/prep.qcow2" ]; then
    echo "packages for web01"
    vm boot prep "$IMAGE" 2048 >/dev/null
    vm run prep "http_proxy=${http_proxy:-} https_proxy=${https_proxy:-} MIRROR=${CAPTURE_MIRROR:-} sh /work/web01.sh" 3600 > "$OUT/vm/web01.log" || { tail -20 "$OUT/vm/web01.log"; exit 1; }
    vm stop prep
    mv "$OUT/vm/prep.qcow2" "$OUT/prep.qcow2"
fi
rm -f "$OUT/apt-ca.crt" "$OUT/web01.sh"

echo "the network"
ip netns add "$NS"
in_net ip link set lo up
in_net ip tuntap add lan0 mode tap
in_net ip link set lan0 up
for a in 192.0.2.1 192.0.2.53 192.0.2.50; do in_net ip addr add $a/24 dev lan0; done
for a in 198.51.100.80 198.51.100.44 203.0.113.45 203.0.113.9; do in_net ip addr add $a/32 dev lo; done
(cd "$OUT/vm"
 openssl req -x509 -newkey rsa:2048 -nodes -keyout web.key -out web.crt -days 30 -subj "/CN=www.example.net" 2>/dev/null)
in_net python3 "$HERE/netlab_servers.py" 198.51.100.80 2001:db8::80 "$OUT/vm/web.crt" "$OUT/vm/web.key" 192.0.2.53 >/dev/null 2>&1 &
in_net python3 "$HERE/egress-hold.py" listen 514 9091 >/dev/null 2>&1 &
# the laptop looks at pages, the stranger at one of them, and somebody else tries the ports
cat > "$OUT/vm/others.py" <<'PY'
import socket, ssl, sys, time
def connect(source, port, t=5):
    s = socket.socket(); s.settimeout(t); s.bind((source, 0)); s.connect(("192.0.2.10", port)); return s
if sys.argv[1] == "ports":
    for p in range(1000, 1140):
        try: connect("203.0.113.9", p, 1).close()
        except OSError: pass
    sys.exit()
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
while True:
    try:
        a = ctx.wrap_socket(connect("192.0.2.50", 443), server_hostname="web01.example.net"); b = connect("203.0.113.45", 80)
        for _ in range(60):
            for s, n in ((a, "web01"), (b, "www")):
                s.sendall(("GET / HTTP/1.1\r\nHost: %s.example.net\r\n\r\n" % n).encode()); s.recv(65536)
            time.sleep(1)
        a.close(); b.close()
    except OSError:
        time.sleep(1)
PY

echo "web01"
(CTRLPANEL_VM_NIC="tap,ifname=lan0,script=no,downscript=no,model=virtio-net-pci"; export CTRLPANEL_VM_NIC; unset CTRLPANEL_VM_SEED; in_net python3 "$HERE/qemu_vm.py" boot web01 "$OUT/prep.qcow2" 2048 >/dev/null)
in_net python3 "$OUT/vm/others.py" pages &
(while :; do sleep 60; in_net python3 "$OUT/vm/others.py" ports; done) &
OTHERS=$!
vm run web01 "sh /work/demo.sh; sleep 20; python3 /work/capture.py --only closer-vm /work/ctrlpanel /work/shots" 3600
echo "a watch, as text"
vm run web01 "(sleep 8; curl -sk -o /dev/null https://www.example.net/news) & /work/ctrlpanel net connections watch packets hook seconds 30 2>&1" 300 > "$OUT/watch.txt"
kill $OTHERS
echo "ready: $OUT/shots for render.py, $OUT/watch.txt"
