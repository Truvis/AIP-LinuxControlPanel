#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# PID 1 of a sweep container (sweep.py): installs what the suites need, moves itself into a
# cgroup2 directory of its own and boots systemd there. On a cgroup v1 host every container that
# mounts cgroup2 sees the same root, and two systemds sharing it stop each other's units; a
# cgroup namespace rooted at /NAME keeps each one apart.
#   sh /work/sweep-boot.sh deb|rpm|arch NAME
fam=$1 name=$2
log=/work/boot.log
deb="systemd systemd-sysv dbus openssh-server openssh-client sudo cron nginx haproxy ufw python3
     procps iproute2 kmod libcap2-bin sysstat autofs diffutils ca-certificates gnupg passwd login
     util-linux less"
rpm="systemd dbus openssh-server openssh-clients sudo cronie nginx haproxy firewalld python3 procps-ng
     iproute kmod libcap sysstat autofs diffutils gnupg2 passwd util-linux chkconfig findutils
     which tar less"
arch="systemd systemd-sysvcompat openssh sudo cronie nginx haproxy ufw python python-pyte procps-ng
      iproute2 kmod libcap sysstat diffutils gnupg pacman-contrib arch-audit util-linux less"
# what only some suites use, where the distribution packages it (restic and borgmatic aren't in
# the RHEL family without EPEL): each on its own, a missing one noted as MISSING
extra="restic borgmatic rsnapshot flatpak ostree zsh fish"
[ "$fam" = rpm ] && extra="$extra rpm-build createrepo_c"
# a TLS-intercepting proxy in front of the mirrors: its CA (EXTRA_CA in sweep.py) trusted first
ca() {
    [ -s /work/extra-ca.crt ] || return 0
    case $fam in
    deb) cp /work/extra-ca.crt /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates ;;
    rpm) cp /work/extra-ca.crt /etc/pki/ca-trust/source/anchors/extra-ca.crt && update-ca-trust ;;
    arch) cp /work/extra-ca.crt /etc/ca-certificates/trust-source/anchors/extra-ca.crt && update-ca-trust ;;
    esac
}
{
    echo "== install ($fam)"
    [ "$fam" = deb ] || ca
    case $fam in
    deb)
        export DEBIAN_FRONTEND=noninteractive
        for try in 1 2 3; do apt-get update && break; sleep 10; done
        # every package at once, or else one at a time so one missing name costs only itself
        apt-get install -y --no-install-recommends $deb python3-pyte ||
            for p in $deb python3-pyte; do apt-get install -y --no-install-recommends "$p" || echo "MISSING $p"; done
        for p in $extra; do apt-get install -y --no-install-recommends "$p" || echo "MISSING $p"; done
        ;;
    rpm)
        dnf -y install --setopt=install_weak_deps=False $rpm ||
            for p in $rpm; do dnf -y install --setopt=install_weak_deps=False "$p" || echo "MISSING $p"; done
        for p in $extra; do dnf -y install --setopt=install_weak_deps=False "$p" || echo "MISSING $p"; done
        # EL8's python3 is 3.6 and pyte needs 3.8: AppStream's python3.12 runs the terminal suites
        python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' ||
            dnf -y install --setopt=install_weak_deps=False python3.12 || echo "MISSING python3.12"
        ;;
    arch)
        pacman -Syu --noconfirm --needed $arch ||
            for p in $arch; do pacman -S --noconfirm --needed "$p" || echo "MISSING $p"; done
        for p in $extra; do pacman -S --noconfirm --needed "$p" || echo "MISSING $p"; done
        ;;
    esac
    [ "$fam" = deb ] && ca
    echo "== installed"
} >"$log" 2>&1
touch /work/installed
mkdir -p /tmp/cg && mount -t cgroup2 cgroup2 /tmp/cg && mkdir -p "/tmp/cg/$name" &&
    echo $$ >"/tmp/cg/$name/cgroup.procs" && umount /tmp/cg ||
    echo "no cgroup of its own: sharing the root" >>"$log"
exec unshare --cgroup sh -c 'umount -R /sys/fs/cgroup 2>/dev/null; mount -t cgroup2 cgroup2 /sys/fs/cgroup && exec /sbin/init'
