#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Fixtures for e2e-guests.sh and tui_test.py in the Ubuntu 26.10 container: a tiny local image
# for Docker and Podman (built from the container's own /usr/bin/sleep, so nothing is pulled),
# four LXC container configs with different groups and orders, a libvirt LXC-driver domain,
# and Podman quadlets that exercise subdirectories, ServiceName=, drop-ins and templates.
# Safe to run again. Nothing here starts a guest except the image check.
# Stop at the first failing command.
set -e

# Image with sleep and the libraries it links.
if ! docker image inspect local/sleep:2 >/dev/null 2>&1 || ! podman image exists localhost/sleep:2; then
  d=$(mktemp -d)
  # sleep and every library ldd says it loads (the dynamic loader too), links followed (cp -L);
  # docker and podman import the tree as an image, so no registry is needed.
  for f in /usr/bin/sleep $(ldd /usr/bin/sleep | grep -o '/[^ ]*'); do mkdir -p "$d/root$(dirname "$f")"; cp -L "$f" "$d/root$f"; done
  tar -C "$d/root" -cf "$d/sleep.tar" .
  docker import "$d/sleep.tar" local/sleep:2 >/dev/null
  podman import "$d/sleep.tar" localhost/sleep:2 >/dev/null
fi

# LXC: alpha (order 10) and bravo (order 1) in no group, charlie only in group web (not in the
# default BOOTGROUPS="onboot,"), delta in web and onboot (order 5).
for c in alpha bravo charlie delta; do mkdir -p /var/lib/lxc/$c/rootfs; done
printf 'lxc.uts.name = alpha\nlxc.rootfs.path = dir:/var/lib/lxc/alpha/rootfs\nlxc.start.auto = 1\nlxc.start.order = 10\n' > /var/lib/lxc/alpha/config
printf 'lxc.uts.name = bravo\nlxc.rootfs.path = dir:/var/lib/lxc/bravo/rootfs\nlxc.start.auto = 1\nlxc.start.order = 1\n' > /var/lib/lxc/bravo/config
printf 'lxc.uts.name = charlie\nlxc.rootfs.path = dir:/var/lib/lxc/charlie/rootfs\nlxc.start.auto = 1\nlxc.group = web\n' > /var/lib/lxc/charlie/config
printf 'lxc.uts.name = delta\nlxc.rootfs.path = dir:/var/lib/lxc/delta/rootfs\nlxc.start.auto = 1\nlxc.group = web\nlxc.group = onboot\nlxc.start.order = 5\n' > /var/lib/lxc/delta/config

# libvirt, LXC driver: defined, not started, autostart off.
if ! virsh -c lxc:///system dominfo cpbox >/dev/null 2>&1; then
  cat > /tmp/cpbox.xml <<'XML'
<domain type='lxc'>
  <name>cpbox</name>
  <memory unit='MiB'>64</memory>
  <os><type>exe</type><init>/bin/sh</init></os>
  <devices><console type='pty'/></devices>
</domain>
XML
  virsh -c lxc:///system define /tmp/cpbox.xml >/dev/null
fi
virsh -c lxc:///system autostart --disable cpbox >/dev/null

# Quadlets.
Q=/etc/containers/systemd
mkdir -p $Q/sub $Q/dropped.container.d
printf '[Container]\nImage=localhost/sleep:2\nExec=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' > $Q/sub/deep.container
printf '[Container]\nImage=localhost/sleep:2\nExec=/usr/bin/sleep infinity\nServiceName=renamed\n[Install]\nWantedBy=multi-user.target\n' > $Q/named.container
printf '[Container]\nImage=localhost/sleep:2\nExec=/usr/bin/sleep infinity\n' > $Q/dropped.container
printf '[Install]\nWantedBy=multi-user.target\n' > $Q/dropped.container.d/10-boot.conf
# %%i is printf's escape for %i, the template instance specifier.
printf '[Container]\nImage=localhost/sleep:2\nExec=/usr/bin/sleep %%i\n[Install]\nWantedBy=multi-user.target\nDefaultInstance=100\n' > $Q/tpl@.container
# The quadlet generator runs at daemon-reload and turns the files into units.
systemctl daemon-reload
echo "fixtures ready"
