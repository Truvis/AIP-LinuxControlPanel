#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# shellcheck disable=SC2154  # pkgname, sha256sums and the functions come from the PKGBUILD
# makepkg-sim.sh PKGBUILD_DIR TARBALL: run a PKGBUILD's prepare/build/check/package the way makepkg
# does (srcdir, pkgdir, errexit, each function in a subshell starting in srcdir), on a machine
# without pacman. Verifies the source checksum first.
# -e: stop on failure; -u: unset variables are errors; pipefail: a failing stage fails the pipe.
set -euo pipefail
pkgbuild_dir=$(cd "$1" && pwd); tarball=$(realpath "$2")
work=$(mktemp -d /tmp/makepkg-sim.XXXXXX)
srcdir=$work/src; mkdir -p "$srcdir"
# The PKGBUILD sets pkgname, sha256sums and defines its functions in this shell.
# shellcheck source=/dev/null
source "$pkgbuild_dir/PKGBUILD"
pkgdir=$work/pkg/$pkgname; mkdir -p "$pkgdir"
want=${sha256sums[0]}; got=$(sha256sum "$tarball" | cut -d' ' -f1)
[ "$want" = "$got" ] || { echo "makepkg-sim.sh: checksum mismatch: PKGBUILD $want, tarball $got"; exit 1; }
echo "==> source checksum OK ($got)"
tar -xzf "$tarball" -C "$srcdir"
export srcdir pkgdir CARCH=x86_64
# makepkg's order; a PKGBUILD needn't define all of them (declare -F tells).
for f in prepare build check package; do
    if declare -F "$f" >/dev/null; then
        echo "==> $f()"
        # a subshell starting in srcdir, with errexit, as makepkg runs each function
        ( cd "$srcdir"; set -e; "$f" ) > "$work/$f.log" 2>&1 || { echo "makepkg-sim.sh: $f() failed:"; tail -20 "$work/$f.log"; exit 1; }
        tail -3 "$work/$f.log" | sed 's/^/    /'
    fi
done
echo "==> $pkgdir"
# What the package would contain, with modes, sorted by path.
(cd "$pkgdir" && find . -mindepth 1 -printf '%M %p\n' | sort -k2)
echo "$work"
