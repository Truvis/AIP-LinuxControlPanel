#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The machine the README's screenshots show, made on a Docker host as root: web01, a booted
# Ubuntu 24.04 container, and beside it a second container that plays its network. The last step
# is capture.py --setup in web01: the demo data. Then capture.py takes the pictures.
#
#   sh capture-web01.sh PATH-TO-CTRLPANEL [NAME]      # NAME: cap2404 by default
#
# web01's only network link (eth0, 192.0.2.10) ends in NAME-net, which is its gateway
# (192.0.2.1), its DNS server (192.0.2.53) and the "internet" behind them: the addresses a
# diagnosis asks (1.1.1.1, 8.8.8.8), a web server, a log collector and a client, all on
# documentation addresses (RFC 5737). So the pictures show the same wherever they are taken, and
# nothing of the machine that took them.
#
# Use a machine you can throw away: the containers are privileged, so web01's systemd also sets the
# host's kernel parameters where they aren't a container's own. `docker rm -f NAME NAME-net`
# removes both.
#
# Files go in and out with docker cp, not a bind mount: a mount would show the host's paths on
# Storage. A proxy for apt (http_proxy, https_proxy) is given to the apt commands alone.
set -eu
CP=${1:?path to the ctrlpanel binary}
N=${2:-cap2404}
HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=${CAPTURE_IMAGE:-ubuntu:24.04}

# What the pages need to show something: a web server and its neighbours, the backup, disk and
# volume tools, guests of every kind, shares, core dumps, performance history. No recommended
# packages, or this would be a desktop.
PACKAGES="systemd systemd-sysv systemd-coredump libpam-systemd dbus polkitd udev python3 python3-pyte openssh-server openssh-client
  nginx redis-server cron at sudo ufw iptables chrony autofs restic mdadm btrfs-progs lvm2 fdisk smartmontools pciutils
  netplan.io flatpak ostree rsyslog logrotate openssl ca-certificates curl less procps psmisc kmod iproute2
  iputils-ping iputils-tracepath mtr-tiny iperf3 rsync sysstat faketime samba
  docker.io podman lxc lxc-utils libvirt-daemon-system libvirt-clients libvirt-daemon-driver-lxc"
NET_PACKAGES="python3 iproute2 iptables openssl iperf3 openssh-client curl iputils-ping"

# inst CONTAINER PACKAGE...: apt in it, through this shell's proxy if it has one. The packages stay
# in apt's cache (the image's docker-clean goes), for Clean-up. Behind a proxy that takes https
# alone and reads it: CAPTURE_MIRROR names an https mirror and CAPTURE_CA the proxy's CA file;
# both are gone again after the installation.
inst() {
    c=$1; shift
    [ -z "${CAPTURE_CA:-}" ] || docker cp -q "$CAPTURE_CA" "$c:/apt-ca.crt"
    docker exec -i -e DEBIAN_FRONTEND=noninteractive -e MIRROR="${CAPTURE_MIRROR:-}" \
        ${http_proxy:+-e http_proxy="$http_proxy"} ${https_proxy:+-e https_proxy="$https_proxy"} "$c" sh -s "$@" >/dev/null <<'INST'
set -e
umask 022
src=/etc/apt/sources.list.d/ubuntu.sources
rm -f /etc/apt/apt.conf.d/docker-clean
[ ! -e /apt-ca.crt ] || set -- -o Acquire::https::CaInfo=/apt-ca.crt "$@"
[ -z "$MIRROR" ] || { cp $src /tmp/sources; sed -i "s|^URIs: .*|URIs: $MIRROR|" $src; }
apt-get -qq update ${1:+$([ "$1" = -o ] && echo "$1 $2")}
apt-get install -y -qq --no-install-recommends "$@"
if [ -n "$MIRROR" ]; then
    # the lists under the names of Ubuntu's own servers again
    mv /tmp/sources $src
    m=$(echo "$MIRROR" | sed 's|^[a-z]*://||; s|/*$||; s|/|_|g')
    for f in /var/lib/apt/lists/"$m"_*; do
        case $f in *-security_*) h=security.ubuntu.com ;; *) h=archive.ubuntu.com ;; esac
        mv "$f" "/var/lib/apt/lists/${h}_ubuntu_${f#*/"$m"_}"
    done
fi
rm -f /apt-ca.crt
INST
}

docker rm -f "$N" "$N-net" >/dev/null 2>&1 || true
docker run -d --name "$N-net" --hostname net --privileged --pid host "$IMAGE" sleep infinity >/dev/null
# PID 1 waits until the packages are there, then becomes systemd, in a cgroup2 directory of its
# own (see sweep-boot.sh)
docker run -d --name "$N" --hostname web01 --privileged --cgroupns=host --tmpfs /var/lib/containerd "$IMAGE" sh -c '
    until [ -e /boot-now ]; do sleep 1; done; rm /boot-now
    mkdir -p /tmp/cg && mount -t cgroup2 cgroup2 /tmp/cg && g=/tmp/cg/$0-$(date +%s) && mkdir -p "$g" && echo $$ > "$g/cgroup.procs"
    umount /tmp/cg; rmdir /tmp/cg
    exec unshare --cgroup sh -c "umount -R /sys/fs/cgroup 2>/dev/null; mount -t cgroup2 cgroup2 /sys/fs/cgroup && exec /sbin/init"' "$N" >/dev/null
echo "installing (a few minutes)"
inst "$N-net" $NET_PACKAGES
# systemd-coredump's package points the kernel's core_pattern at itself, which is one setting for
# the whole host: put the host's back
pattern=$(cat /proc/sys/kernel/core_pattern)
# shellcheck disable=SC2086
inst "$N" $PACKAGES
docker exec "$N" sh -c 'ln -sf /dev/null /etc/sysctl.d/50-coredump.conf; echo "$1" > /proc/sys/kernel/core_pattern' sh "$pattern"

docker exec "$N-net" apt-get clean

echo "the network"
docker network disconnect bridge "$N"
docker cp -q "$HERE/netlab_servers.py" "$N-net:/netlab_servers.py"
docker cp -q "$HERE/egress-hold.py" "$N-net:/egress-hold.py"
docker exec -i "$N-net" sh -s "$(docker inspect -f '{{.State.Pid}}' "$N")" <<'NET'
set -e
# (web01's end gets its address from web01's own netplan file, at boot)
ip link add lan0 type veth peer name eth0 netns "$1"
ip link set lan0 up
# the gateway, the DNS server, a laptop on the same network; and behind them the addresses a
# diagnosis asks, the web server every name resolves to, and a client somewhere else
for a in 192.0.2.1 192.0.2.53 192.0.2.50; do ip addr add $a/24 dev lan0; done
for a in 1.1.1.1 8.8.8.8 198.51.100.80 203.0.113.45; do ip addr add $a/32 dev lo; done
# a CA of its own, and its certificate for the names the checks open over https
cd /root
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=Demo network CA" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout web.key -out web.csr -subj "/CN=cloudflare.com" 2>/dev/null
printf 'subjectAltName=DNS:cloudflare.com,DNS:*.cloudflare.com,DNS:*.example.net\n' > ext
openssl x509 -req -in web.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out web.crt -days 30 -extfile ext 2>/dev/null
ssh-keygen -q -t ed25519 -N '' -C alice@laptop -f /root/alice-laptop
# DNS and the web server; a port that takes logs (514) and one that takes metrics (9091); iperf3
nohup python3 /netlab_servers.py 198.51.100.80 2001:db8::80 web.crt web.key 192.0.2.53 >/dev/null 2>&1 &
nohup python3 /egress-hold.py listen 514 9091 >/dev/null 2>&1 &
iperf3 -s -D
# what the laptop and the stranger do, once web01 lets alice in: passwords guessed (refused),
# and one more every minute; then sessions of hers, one of which stays open, and pages of the web
# server now and then
cat > /client.sh <<'CLIENT'
S="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=20"
until ssh $S -b 192.0.2.50 -i /root/alice-laptop alice@192.0.2.10 true; do sleep 3; done
for u in admin oracle test ubuntu admin postgres deploy; do ssh $S -b 203.0.113.45 "$u@192.0.2.10" true; sleep 1; done
for i in 1 2 3; do ssh -tt $S -b 192.0.2.50 -i /root/alice-laptop alice@192.0.2.10 exit; sleep 2; done
while :; do sleep 60; ssh $S -b 203.0.113.45 admin@192.0.2.10 true; done &
while :; do tail -f /dev/null | ssh -tt $S -b 192.0.2.50 -i /root/alice-laptop alice@192.0.2.10; sleep 10; done &
while :; do
    U=https://192.0.2.10
    curl -sk --interface 192.0.2.50 $U/ $U/css/site.css $U/img/logo.png $U/shop/ $U/shop/cart $U/ $U/news -o /dev/null -o /dev/null -o /dev/null -o /dev/null -o /dev/null -o /dev/null -o /dev/null
    curl -s --interface 203.0.113.45 --max-time 15 --limit-rate 200 http://192.0.2.10/ -o /dev/null
    curl -s --interface 203.0.113.45 http://192.0.2.10/wp-login.php -o /dev/null
done
CLIENT
NET

echo "booting"
docker exec "$N" sh -c 'umask 022; mkdir -p /work/shots'
for f in capture.py setup-guests.sh incident-demo.sh perfhist-demo.sh; do docker cp -q "$HERE/$f" "$N:/work/$f"; done
docker cp -q "$CP" "$N:/usr/local/bin/ctrlpanel"
docker cp -q "$N-net:/root/ca.crt" - | docker cp -q - "$N:/work/"
docker cp -q "$N-net:/root/alice-laptop.pub" - | docker cp -q - "$N:/work/"
docker exec -i "$N" sh -s <<'FIX'
set -e
umask 022
# (these three are mounts of files of the host's, which Storage would list: plain files instead)
for f in resolv.conf hosts hostname; do umount /etc/$f; done
echo web01 > /etc/hostname
# (the second is a server that is gone, for Diagnose to find)
printf 'nameserver 192.0.2.53\nnameserver 192.0.2.54\n' > /etc/resolv.conf
printf '127.0.0.1 localhost\n192.0.2.10 web01.example.net web01\n' > /etc/hosts
cp /work/ca.crt /usr/local/share/ca-certificates/demo-network.crt && update-ca-certificates >/dev/null 2>&1
# the image's own account, which no server keeps
userdel -r ubuntu 2>/dev/null || true
# the address as netplan would have set it up on a server
printf 'network:\n  version: 2\n  ethernets:\n    eth0:\n      addresses: [192.0.2.10/24]\n      routes:\n        - to: default\n          via: 192.0.2.1\n      nameservers:\n        addresses: [192.0.2.53, 192.0.2.54]\n' > /etc/netplan/50-cloud-init.yaml
chmod 600 /etc/netplan/50-cloud-init.yaml
systemctl enable -q systemd-networkd
# what the image has only for Docker's sake: no service starts at installation, no man
rm -f /usr/sbin/policy-rc.d /sbin/initctl; dpkg-divert --quiet --local --rename --remove /sbin/initctl
rm -f /usr/bin/man; dpkg-divert --quiet --rename --remove /usr/bin/man
# LXC's and libvirt's own networks stay off, one bridge (Docker's) is enough, and so do Samba's
# NetBIOS and domain controller
echo 'USE_LXC_BRIDGE="false"' > /etc/default/lxc-net; systemctl disable -q nmbd samba-ad-dc 2>/dev/null; rm -f /etc/libvirt/qemu/networks/autostart/default.xml
chmod 755 /usr/local/bin/ctrlpanel; chown root:root /usr/local/bin/ctrlpanel
# a kernel without IPv6 has no [::] to listen on
[ -d /proc/sys/net/ipv6 ] || sed -i '/listen \[::\]/d' /etc/nginx/sites-available/default
# the kernel's messages are the host's: neither rsyslog nor the journal reads them here
sed -i 's/^module(load="imklog".*/#&/' /etc/rsyslog.conf
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nReadKMsg=no\n' > /etc/systemd/journald.conf.d/10-container.conf
# Podman on top of Docker's overlay file system, on a host whose cgroup2 may have no pids
# controller
mkdir -p /etc/containers
printf '[storage]\ndriver = "vfs"\nrunroot = "/run/containers/storage"\ngraphroot = "/var/lib/containers/storage"\n' > /etc/containers/storage.conf
printf '[containers]\npids_limit = 0\n' > /etc/containers/containers.conf
FIX
docker exec "$N" touch /boot-now
i=0
until s=$(docker exec "$N" systemctl is-system-running 2>/dev/null) || [ "$s" = degraded ]; do
    i=$((i + 1)); [ $i -lt 60 ] || { echo "$N didn't boot: $s"; exit 1; }
    sleep 2
done
echo "$N is up ($s); the demo data (a few minutes)"
docker exec "$N" python3 /work/capture.py --setup
docker exec -d "$N-net" sh /client.sh
sleep 30
echo "ready: docker exec $N python3 /work/capture.py"
