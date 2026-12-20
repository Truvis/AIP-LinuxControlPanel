#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The signed apt repository, in a Debian or Ubuntu container (build-repos.sh starts it): every
# .deb in /in goes to /out/apt/pool/main/c/ctrlpanel/, apt-ftparchive writes the Packages index
# and the Release file for suite "stable", component "main", amd64, and gpg signs Release twice,
# as InRelease (inline) and Release.gpg (detached), which apt reads in that order. Also writes
# the public key as /out/ctrlpanel.gpg (binary, for Signed-By) and /out/ctrlpanel.asc (armored).
#
# Mounts: /repo (this folder), /key (signing-key.asc, optional passphrase), /in, /out.
# Environment: BASE_URL (where the site will be served), HOST_UID/HOST_GID.

set -eu
. /repo/lib.sh

extra_ca
export DEBIAN_FRONTEND=noninteractive
need apt-ftparchive sh -c 'apt-get update -qq && apt-get install -y -qq --no-install-recommends apt-utils gnupg xz-utils'
need gpg sh -c 'apt-get update -qq && apt-get install -y -qq --no-install-recommends gnupg'
need xz sh -c 'apt-get update -qq && apt-get install -y -qq --no-install-recommends xz-utils'
gpg_setup

base=${BASE_URL:?BASE_URL is not set}
a=/out/apt
rm -rf "$a"
pool=$a/pool/main/c/ctrlpanel
bin=$a/dists/stable/main/binary-amd64
mkdir -p "$pool" "$bin"
n=0
for f in /in/*.deb; do
    [ -e "$f" ] || continue
    cp "$f" "$pool/"
    n=$((n + 1))
done
[ "$n" -gt 0 ] || die "no .deb in /in"

cd "$a"
# Paths in Packages are relative to the repository's root (apt joins them to the URIs line).
# Only SHA-256 and SHA-512: apt has ignored MD5 and SHA-1 for years.
apt-ftparchive -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false packages pool/main > "$bin/Packages"
gzip -9nk "$bin/Packages"
xz -9k "$bin/Packages"
cat > "$bin/Release" <<EOF
Archive: stable
Component: main
Origin: ctrlpanel
Label: ctrlpanel
Architecture: amd64
EOF
apt-ftparchive \
    -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false \
    -o APT::FTPArchive::Release::Origin=ctrlpanel \
    -o APT::FTPArchive::Release::Label=ctrlpanel \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Architectures=amd64 \
    -o "APT::FTPArchive::Release::Description=ctrlpanel packages, $base" \
    release dists/stable > /tmp/Release
# written outside the folder first, so apt-ftparchive can't list a half-written file of its own
mv /tmp/Release dists/stable/Release
gpg --local-user "$FPR" --clearsign -o dists/stable/InRelease dists/stable/Release
gpg --local-user "$FPR" --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release

# The public key, twice: binary for apt's Signed-By (works with every apt in use) and armored for
# people, rpm and pacman. export-minimal drops third-party signatures on the key.
gpg --export --export-options export-minimal "$FPR" > /out/ctrlpanel.gpg
gpg --armor --export --export-options export-minimal "$FPR" > /out/ctrlpanel.asc
echo "$FPR" > /out/FINGERPRINT

# The repository's own sources file, the one install.sh writes.
cat > "$a/ctrlpanel.sources" <<EOF
Types: deb
URIs: $base/apt
Suites: stable
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/ctrlpanel.gpg
EOF

# Check the result the way apt will: the signatures against the exported key alone.
gpgv --keyring /out/ctrlpanel.gpg dists/stable/InRelease 2>/dev/null || die "InRelease doesn't verify"
gpgv --keyring /out/ctrlpanel.gpg dists/stable/Release.gpg dists/stable/Release 2>/dev/null || die "Release.gpg doesn't verify"
own "$a" /out/ctrlpanel.gpg /out/ctrlpanel.asc /out/FINGERPRINT
echo "apt: $n package(s), signed by $FPR"
