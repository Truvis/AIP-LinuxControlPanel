#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Build ctrlpanel-VERSION-1.x86_64.rpm from the release binary with rpmbuild.
#
#   sh packaging/rpm/build-rpm.sh [BINARY] [OUTDIR]
#
# BINARY defaults to dist/ctrlpanel-x86_64-linux-gnu, OUTDIR to dist. rpmbuild comes from the
# rpm-build package (Fedora, RHEL) or rpm (Debian, Ubuntu).

# -e: stop at the first failure; -u: unset variables are errors.
set -eu

top=$(cd "$(dirname "$0")/../.." && pwd)
bin=${1:-$top/dist/ctrlpanel-x86_64-linux-gnu}
out=${2:-$top/dist}
command -v rpmbuild >/dev/null || { echo "build-rpm: needs rpmbuild" >&2; exit 1; }

# The binary says "ctrlpanel VERSION"; it must match the spec's Version:.
version=$("$bin" --version | awk '{ print $2 }')
spec=$top/packaging/rpm/ctrlpanel.spec
specver=$(awk '/^Version:/ { print $2 }' "$spec")
[ "$version" = "$specver" ] || { echo "build-rpm: the binary is $version but the spec says $specver" >&2; exit 1; }

# rpmbuild's tree (SOURCES, BUILD, ...) in a temporary directory, removed however the script
# ends.
work=$(mktemp -d "${TMPDIR:-/tmp}/ctrlpanel-rpm.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/SOURCES" "$out"
cp "$bin" "$work/SOURCES/ctrlpanel-x86_64-linux-gnu"
cp "$top/packaging/ctrlpanel.1" "$top/packaging/completions/ctrlpanel.bash" "$top/packaging/completions/_ctrlpanel" \
    "$top/packaging/completions/ctrlpanel.fish" "$top/LICENSE" "$top/README.md" "$work/SOURCES/"
# The release writes the licenses file first; a standalone run makes its own.
if [ -f "$top/dist/THIRD-PARTY-LICENSES.txt" ]; then
    cp "$top/dist/THIRD-PARTY-LICENSES.txt" "$work/SOURCES/"
else
    python3 "$top/packaging/third_party_licenses.py" "$work/SOURCES/THIRD-PARTY-LICENSES.txt" >/dev/null
fi
# -bb: binary package only. _topdir is the temporary tree and _rpmdir where the .rpm goes.
# _build_name_fmt is a query format: %% keeps %{NAME} and the rest for rpmbuild to fill in from
# the package, and leaves out the default's ARCH/ subdirectory.
rpmbuild -bb --quiet \
    --define "_topdir $work" \
    --define "_rpmdir $out" \
    --define "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
    "$spec"
echo "$out/ctrlpanel-$version-1.x86_64.rpm"
