#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Write ctrlpanel-VERSION-x86_64-linux-gnu.tar.gz: the release binary with its man page, the
# bash, zsh and fish completions, the licenses and the README, in one folder of that name. The
# Arch packages (packaging/repo) and anyone who wants the files without a package use it.
# Reproducible like the source tarball: sorted names, root ownership, every time set to
# SOURCE_DATE_EPOCH (default: the binary's own time).
#
#   sh packaging/make-binary-tarball.sh [BINARY] [OUTDIR]
#
# BINARY defaults to dist/ctrlpanel-x86_64-linux-gnu, OUTDIR to dist.

# -e: stop at the first failure; -u: unset variables are errors.
set -eu

top=$(cd "$(dirname "$0")/.." && pwd)
bin=${1:-$top/dist/ctrlpanel-x86_64-linux-gnu}
out=${2:-$top/dist}
# The version from the binary, so the name can't claim another one.
version=$("$bin" --version | awk '{ print $2 }')
[ -n "$version" ] || { echo "make-binary-tarball: can't read the version of $bin" >&2; exit 1; }
name=ctrlpanel-$version-x86_64-linux-gnu

work=$(mktemp -d "${TMPDIR:-/tmp}/ctrlpanel-bin.XXXXXX")
trap 'rm -rf "$work"' EXIT
d=$work/$name
mkdir -p "$d/completions"
install -m 0755 "$bin" "$d/ctrlpanel"
install -m 0644 "$top/packaging/ctrlpanel.1" "$d/ctrlpanel.1"
install -m 0644 "$top/packaging/completions/ctrlpanel.bash" "$top/packaging/completions/_ctrlpanel" \
    "$top/packaging/completions/ctrlpanel.fish" "$d/completions/"
install -m 0644 "$top/LICENSE" "$top/README.md" "$d/"
# release.sh writes the licenses file first; a standalone run makes its own.
if [ -f "$out/THIRD-PARTY-LICENSES.txt" ]; then
    install -m 0644 "$out/THIRD-PARTY-LICENSES.txt" "$d/"
else
    python3 "$top/packaging/third_party_licenses.py" "$d/THIRD-PARTY-LICENSES.txt" >/dev/null
    chmod 0644 "$d/THIRD-PARTY-LICENSES.txt"
fi
chmod 0755 "$d" "$d/completions"

epoch=${SOURCE_DATE_EPOCH:-$(stat -c %Y "$bin")}
mkdir -p "$out"
tarball=$out/$name.tar.gz
# GNU tar: names sorted, owner and group 0 by number, every time the epoch; gzip -n leaves the
# name and time out of its header. Same files, same bytes.
(cd "$work" && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -cf - "$name") | gzip -9n > "$tarball"
echo "$tarball"
