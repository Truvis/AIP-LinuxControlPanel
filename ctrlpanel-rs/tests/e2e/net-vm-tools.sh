#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# What the network suites need in a virtual machine (sweep_vm.py, group net): NetworkManager, and the
# programs that make and check a bond, a bridge and a forward (through ufw or firewalld). The guest's own network card stays as
# it is: the suites work on veth pairs of their own.
set -e
if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y -q network-manager iptables nftables iproute2 iputils-ping bridge-utils ufw >/work/net-tools.log 2>&1
else
    dnf -y -q install NetworkManager iptables-nft nftables iproute iputils firewalld >/work/net-tools.log 2>&1
fi
systemctl enable --now NetworkManager >/dev/null 2>&1
modprobe bonding max_bonds=0
nmcli -t general status
echo "1 passed, 0 failed"
