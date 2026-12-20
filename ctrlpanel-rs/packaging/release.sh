#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Build a complete release into dist/: the binary (for glibc 2.17, with cargo-zigbuild), the .deb
# and .rpm (when dpkg-deb and rpmbuild are there), the source tarball for the PKGBUILD, the
# binary tarball (the binary, man page, completions and licenses) for the prebuilt Arch package,
# THIRD-PARTY-LICENSES.txt, the SBOM (with cargo-cyclonedx) and SHA256SUMS over all of them. Runs
# the unit tests first, and refuses a binary that needs a glibc newer than 2.17.
#
#   sh packaging/release.sh [--no-test]
#
# cargo-zigbuild finds zig on PATH or as the ziglang Python package (pip install cargo-zigbuild
# ziglang). Without it, CTRLPANEL_HOST_GLIBC=1 builds against this machine's glibc instead: that
# binary runs only on systems with the same glibc or newer.

# -e: stop at the first command that fails; -u: an unset variable is an error, not "".
set -eu

# Work from the repository root, wherever the script is started from.
top=$(cd "$(dirname "$0")/.." && pwd)
cd "$top"
test=1
[ "${1-}" = --no-test ] && test=0
# The version from the first `version = "..."` line of Cargo.toml, which is [package]'s.
version=$(awk -F'"' '/^version = / { print $2; exit }' Cargo.toml)
target=x86_64-unknown-linux-gnu

if [ "$test" = 1 ]; then
    # --locked: build exactly what Cargo.lock pins, and fail rather than update it.
    cargo test --locked --quiet
fi

# Print an error and stop.
die() { echo "release: $*" >&2; exit 1; }
glibc=2.17
if [ "${CTRLPANEL_HOST_GLIBC-}" = 1 ]; then
    # ldd's first line ends with the glibc version (ldd (GNU libc) 2.39).
    glibc=$(ldd --version 2>/dev/null | awk 'NR == 1 { print $NF }')
    echo "release: building against this machine's glibc ($glibc), as CTRLPANEL_HOST_GLIBC=1 asks" >&2
    cargo build --locked --release
    bin=target/release/ctrlpanel
elif cargo-zigbuild --version >/dev/null 2>&1; then
    # cargo-zigbuild links against the glibc named after the target: x86_64-unknown-linux-gnu.2.17.
    cargo zigbuild --locked --release --target "$target.$glibc"
    bin=target/$target/release/ctrlpanel
else
    die "cargo-zigbuild isn't installed (pip install cargo-zigbuild ziglang, or cargo install --locked cargo-zigbuild plus zig); CTRLPANEL_HOST_GLIBC=1 builds against this machine's glibc instead"
fi
# The binary must report the version being released.
[ "$("$bin" --version)" = "ctrlpanel $version" ] || die "$bin isn't version $version"

# The newest glibc symbol version the binary asks for must not be newer than the one it was built for
if command -v objdump >/dev/null 2>&1; then
    # objdump -T lists the dynamic symbols with their versions (GLIBC_2.14 and so on); the newest
    # one is the oldest glibc the binary runs on.
    needs=$(objdump -T "$bin" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
elif command -v readelf >/dev/null 2>&1; then
    needs=$(readelf -W --dyn-syms "$bin" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
else
    die "no objdump or readelf to check which glibc $bin needs (install binutils)"
fi
[ -n "$needs" ] || die "found no glibc symbol versions in $bin"
# sort -V orders version numbers numerically (2.9 before 2.17): the built-for version must be
# the newer of the two.
[ "$(printf '%s\n%s\n' "$needs" "$glibc" | sort -V | tail -n 1)" = "$glibc" ] || die "$bin needs glibc $needs, newer than $glibc"
echo "release: $bin needs glibc $needs or newer"

# Assemble dist/ from scratch, so nothing from an earlier release slips in.
rm -rf dist
mkdir -p dist
cp "$bin" dist/ctrlpanel-x86_64-linux-gnu
python3 packaging/third_party_licenses.py dist/THIRD-PARTY-LICENSES.txt
python3 packaging/sbom.py dist/ctrlpanel.cdx.json || echo "release: no SBOM (cargo install --locked cargo-cyclonedx)" >&2
# The .deb and .rpm only where their tools exist; the release works without them.
if command -v dpkg-deb >/dev/null 2>&1; then sh packaging/deb/build-deb.sh dist/ctrlpanel-x86_64-linux-gnu dist; fi
if command -v rpmbuild >/dev/null 2>&1; then sh packaging/rpm/build-rpm.sh dist/ctrlpanel-x86_64-linux-gnu dist; fi
sh packaging/make-source-tarball.sh dist >/dev/null
# the binary with its man page, completions and licenses: what the Arch packages are made from
sh packaging/make-binary-tarball.sh dist/ctrlpanel-x86_64-linux-gnu dist >/dev/null
rm -f packaging/arch/ctrlpanel-rs-*.tar.gz   # an older release's tarball doesn't belong next to this PKGBUILD
cp dist/ctrlpanel-rs-"$version".tar.gz packaging/arch/

# The glob is expanded before the redirection creates SHA256SUMS.tmp, so the sums file doesn't
# list itself; the rename means a half-written SHA256SUMS never exists.
(cd dist && sha256sum -- * > SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS)
echo
echo "dist/ for ctrlpanel $version:"
(cd dist && ls -l)
echo
echo "Sign before publishing: with the packaging key (signs the .rpm, writes SHA256SUMS again and"
echo "SHA256SUMS.asc; the release workflow does this),"
echo "  sh packaging/repo/sign-release.sh KEYDIR dist"
echo "or the checksums alone:"
echo "  cosign sign-blob --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS"
echo "  minisign -Sm dist/SHA256SUMS"
