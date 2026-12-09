#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Write ctrlpanel-rs-VERSION.tar.gz (the source, with the vendored crossterm and Cargo.lock) to
# OUTDIR (default packaging/arch) and put its sha256 into packaging/arch/PKGBUILD.
# The archive is reproducible: sorted names, root ownership, and file times set to
# SOURCE_DATE_EPOCH (default: the newest file in it). Its copy of the PKGBUILD says SKIP for the
# checksum, which can't be its own; the PKGBUILD next to the tarball carries it.
#
#   sh packaging/make-source-tarball.sh [OUTDIR]

# -e: stop at the first failure; -u: unset variables are errors.
set -eu

top=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$top/packaging/arch}
version=$(awk -F'"' '/^version = / { print $2; exit }' "$top/Cargo.toml")
name=ctrlpanel-rs
# What goes into the tarball: Cargo.toml and Cargo.lock, .cargo/config.toml (the build-id link
# flag), the vendored crossterm and the source, plus the logo, the docs, packaging and tests.
items=".cargo Cargo.toml Cargo.lock LICENSE README.md assets docs packaging src tests vendor"

# Build the tree in a private temporary directory, removed however the script ends.
work=$(mktemp -d "${TMPDIR:-/tmp}/ctrlpanel-src.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/$name"
for i in $items; do
    # -p keeps modes and times
    cp -Rp "$top/$i" "$work/$name/"
done
# Python caches, earlier tarballs and built Arch packages aren't source.
find "$work/$name" \( -name __pycache__ -o -name '*.pyc' -o -name 'ctrlpanel-rs-*.tar.gz' -o -name '*.pkg.tar.*' \) -prune -exec rm -rf {} +
# makepkg's working directories, if a local build left them
rm -rf "$work/$name/packaging/arch/src" "$work/$name/packaging/arch/pkg"
pkgbuild=$work/$name/packaging/arch/PKGBUILD
sed -i "s/^sha256sums=.*/sha256sums=('SKIP') # this tarball can't hold its own checksum: see the PKGBUILD published with it/" "$pkgbuild"

# SOURCE_DATE_EPOCH (reproducible-builds.org) or the newest file's time; the PKGBUILD copy is
# left out because the sed above just changed it.
epoch=${SOURCE_DATE_EPOCH:-$(find "$work/$name" -type f ! -path "$pkgbuild" -exec stat -c %Y {} + | sort -n | tail -n 1)}
mkdir -p "$out"
tarball=$out/$name-$version.tar.gz
# GNU tar: names sorted, owner and group 0 by number, every time set to the epoch. gzip -n
# leaves the name and time out of its header. Same input, same bytes.
(cd "$work" && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -cf - "$name") | gzip -9n > "$tarball"
sum=$(sha256sum "$tarball" | cut -d' ' -f1)
# The repository's PKGBUILD gets the checksum of the tarball published next to it.
sed -i "s/^sha256sums=.*/sha256sums=('$sum')/" "$top/packaging/arch/PKGBUILD"
echo "$tarball  $sum"
