#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Compatibility matrix: the release build (glibc 2.17, cargo-zigbuild) inside containers of
# older and newer distributions, where most tools the panel uses are missing and systemd isn't
# running, so every fallback path runs. For each image: the CLI matrix as root and as an
# unprivileged user (cli_matrix.py), the network fallback (interfaces without ip), and with
# --fuzz the full-screen panel under random input (tui_fuzz.py).
#
# usage: tests/e2e/compat.sh [--fuzz]          (from ctrlpanel-rs/; needs docker and python3)
#
# Images come from mirrors that don't rate-limit anonymous pulls (ECR Public, Quay, GHCR).
set -u
cd "$(dirname "$0")/../.."
# every release the README names, and a few older ones (IMAGES="..." picks others)
images=(
    public.ecr.aws/docker/library/debian:11
    public.ecr.aws/docker/library/debian:12
    public.ecr.aws/docker/library/debian:13
    public.ecr.aws/ubuntu/ubuntu:22.04
    public.ecr.aws/ubuntu/ubuntu:24.04
    mirror.gcr.io/library/ubuntu:26.04
    quay.io/rockylinux/rockylinux:8
    quay.io/almalinuxorg/almalinux:8
    quay.io/almalinuxorg/almalinux:9
    quay.io/almalinuxorg/almalinux:10
    quay.io/centos/centos:centos7
    quay.io/centos/centos:stream8
    quay.io/centos/centos:stream9
    quay.io/centos/centos:stream10
    quay.io/fedora/fedora:41
    quay.io/fedora/fedora:44
    public.ecr.aws/amazonlinux/amazonlinux:2023
    registry.access.redhat.com/ubi9/ubi-minimal:latest
    ghcr.io/archlinux/archlinux:latest
)
[ -n "${IMAGES:-}" ] && read -r -a images <<< "$IMAGES"
fuzz=0
[ "${1:-}" = "--fuzz" ] && fuzz=1

# the binary users get: linked against glibc 2.17, as packaging/release.sh builds it
cargo zigbuild --locked --release --target x86_64-unknown-linux-gnu.2.17 >/dev/null || { echo "cargo-zigbuild failed (pip install cargo-zigbuild ziglang)" >&2; exit 2; }
bin=${CARGO_TARGET_DIR:-$PWD/target}/x86_64-unknown-linux-gnu/release/ctrlpanel
fails=0
for img in "${images[@]}"; do
    name=cp-compat-$(echo "$img" | sed 's|.*/||; s/[:.]/-/g')
    docker rm -f "$name" >/dev/null 2>&1
    if ! docker run -d --name "$name" -v "$bin:/usr/local/bin/ctrlpanel:ro" "$img" sleep infinity >/dev/null 2>&1; then
        echo "SKIP $img (can't pull or start)"
        continue
    fi
    ifs=$(docker exec "$name" ctrlpanel net 2>&1 | awk '{print $1}' | tr '\n' ' ')
    root=$(python3 tests/e2e/cli_matrix.py "$name-root" /usr/local/bin/ctrlpanel -- docker exec "$name" 2>&1 | tail -1)
    user=$(python3 tests/e2e/cli_matrix.py "$name-nobody" /usr/local/bin/ctrlpanel -- docker exec -u 65534 "$name" 2>&1 | tail -1)
    line="$img | interfaces: $ifs| $root | $user"
    if [ $fuzz = 1 ]; then
        line="$line | fuzz: $(python3 tests/e2e/tui_fuzz.py --bin /usr/local/bin/ctrlpanel --wrap "docker exec -it -e TERM=xterm-256color $name" --sessions 6 --keys 400 2>&1 | tail -1)"
    fi
    echo "$line"
    case "$line" in *"failed 0"*"failed 0"*) ;; *) fails=$((fails + 1)) ;; esac
    [ -z "$ifs" ] && fails=$((fails + 1))
    docker rm -f "$name" >/dev/null 2>&1
done
exit $((fails > 0))
