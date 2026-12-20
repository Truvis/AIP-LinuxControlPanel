#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Build the package repositories as one static site, ready for GitHub Pages or any web server:
#
#   SITE/install.sh               the one-line installer (install-repo.sh, address and key sums filled in)
#   SITE/ctrlpanel.gpg, .asc      the public signing key (binary for apt, armored for rpm and pacman)
#   SITE/FINGERPRINT              its fingerprint
#   SITE/apt/                     apt: dists/stable (InRelease, Release.gpg), pool/, ctrlpanel.sources
#   SITE/rpm/                     dnf and yum: signed .rpm files, repodata/ (repomd.xml.asc), ctrlpanel.repo
#   SITE/arch/x86_64/             pacman: the signed package and database ctrlpanel.db
#   SITE/aur/ctrlpanel-bin/       PKGBUILD and .SRCINFO to push to the AUR
#   SITE/index.html               how to install, by hand or with install.sh
#
#   sh packaging/repo/build-repos.sh [-o SITE] [-u BASE_URL] KEYDIR PKGDIR...
#
# KEYDIR holds signing-key.asc (the armored secret key) and, if the key has one, passphrase.
# Each PKGDIR is a release's files (release.sh's dist/, or a GitHub release downloaded): every
# .deb and .rpm in them goes into the apt and dnf repositories, so older versions stay
# installable; pacman gets the newest ctrlpanel-VERSION-x86_64-linux-gnu.tar.gz. SITE defaults to
# ./site and BASE_URL to https://truvis.github.io/AIP-LinuxControlPanel.
#
# Each repository is built in a container of its own family (docker, or CONTAINER=podman):
# APT_IMAGE (Debian 12, from ECR Public's copy of the Docker official images), RPM_IMAGE
# (AlmaLinux 9, from quay.io), ARCH_IMAGE (Arch Linux's own, from ghcr.io); none from Docker Hub,
# which limits anonymous pulls. An image that already has the tools skips installing them.
# PKG_RELEASE is the Arch package's pkgrel (default 1), RELEASE_URL where the AUR PKGBUILD
# downloads the tarball from (default the GitHub releases). EXTRA_CA=FILE: a CA the containers
# trust, for a TLS-intercepting proxy in front of the mirrors.

set -eu
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "build-repos: $*" >&2; exit 1; }

site=$PWD/site
base=https://truvis.github.io/AIP-LinuxControlPanel
while getopts o:u: opt; do
    case $opt in
        o) site=$OPTARG ;;
        u) base=${OPTARG%/} ;;
        *) die "usage: build-repos.sh [-o SITE] [-u BASE_URL] KEYDIR PKGDIR..." ;;
    esac
done
shift $((OPTIND - 1))
[ $# -ge 2 ] || die "usage: build-repos.sh [-o SITE] [-u BASE_URL] KEYDIR PKGDIR..."
keydir=$(cd "$1" && pwd)
shift
[ -r "$keydir/signing-key.asc" ] || die "no signing-key.asc in $keydir"
case $base in http://*|https://*) ;; *) die "BASE_URL must start with https:// (or http:// for a test)" ;; esac

engine=${CONTAINER:-docker}
command -v "$engine" >/dev/null 2>&1 || die "needs $engine (or set CONTAINER)"
apt_img=${APT_IMAGE:-public.ecr.aws/docker/library/debian:12}
rpm_img=${RPM_IMAGE:-quay.io/almalinuxorg/almalinux:9}
arch_img=${ARCH_IMAGE:-ghcr.io/archlinux/archlinux:latest}

# What goes in: copied into one folder, so the containers see nothing else of the machine.
stage=$(mktemp -d "${TMPDIR:-/tmp}/ctrlpanel-repo.XXXXXX")
trap 'rm -rf "$stage"' EXIT
for d in "$@"; do
    [ -d "$d" ] || die "$d isn't a folder"
    for f in "$d"/*.deb "$d"/*.rpm "$d"/ctrlpanel-*-x86_64-linux-gnu.tar.gz; do
        [ -f "$f" ] && cp "$f" "$stage/"
    done
done
ls "$stage"/*.deb >/dev/null 2>&1 || die "no .deb in $*"
ls "$stage"/*.rpm >/dev/null 2>&1 || die "no .rpm in $*"
ls "$stage"/ctrlpanel-*-x86_64-linux-gnu.tar.gz >/dev/null 2>&1 || die "no binary tarball in $* (make-binary-tarball.sh)"

rm -rf "$site"
mkdir -p "$site"
site=$(cd "$site" && pwd)
# run IMAGE SCRIPT: one repository script in a fresh container, reading the packages and the key
# (read-only), writing into the site
ca=
if [ -n "${EXTRA_CA-}" ]; then
    [ -r "$EXTRA_CA" ] || die "can't read EXTRA_CA $EXTRA_CA"
    ca="-v $(cd "$(dirname "$EXTRA_CA")" && pwd)/$(basename "$EXTRA_CA"):/extra-ca.crt:ro"
fi
run() {
    # $ca unquoted: empty, or one -v option (paths with spaces aren't supported there)
    # shellcheck disable=SC2086
    "$engine" run --rm $ca \
        -e BASE_URL="$base" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
        -e PKG_RELEASE="${PKG_RELEASE:-1}" -e RELEASE_URL="${RELEASE_URL:-}" \
        -v "$here:/repo:ro" -v "$keydir:/key:ro" -v "$stage:/in:ro" -v "$site:/out" \
        "$1" sh "/repo/$2" || die "$2 failed in $1"
}
run "$apt_img" repo-apt.sh
run "$rpm_img" repo-rpm.sh
run "$arch_img" repo-arch.sh

fpr=$(cat "$site/FINGERPRINT")
gsum=$(sha256sum "$site/ctrlpanel.gpg" | cut -d' ' -f1)
asum=$(sha256sum "$site/ctrlpanel.asc" | cut -d' ' -f1)
# The installer with the address, fingerprint and key checksums filled in. | as the sed
# delimiter: the address has slashes and none of these values has a |.
sed -e "s|@BASE_URL@|$base|g" -e "s|@FINGERPRINT@|$fpr|g" -e "s|@GPG_SHA256@|$gsum|g" -e "s|@ASC_SHA256@|$asum|g" \
    "$here/install-repo.sh" > "$site/install.sh"
chmod 0644 "$site/install.sh"

# newest version in the apt pool, for the page
ver=$(ls "$site"/apt/pool/main/c/ctrlpanel/ | sed -n 's/^ctrlpanel_\(.*\)_amd64\.deb$/\1/p' | sort -V | tail -n 1)
# Quoted 'EOF' keeps $arch literal; the @...@ words are filled in after.
cat > "$site/index.html.in" <<'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ctrlpanel packages</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 52rem; margin: 2rem auto; padding: 0 1rem; color: #1d2433; }
pre { background: #f3f5f8; padding: .8rem 1rem; overflow-x: auto; border-radius: 6px; }
code { font-family: ui-monospace, monospace; font-size: .92em; }
h2 { margin-top: 2rem; border-bottom: 1px solid #dde2ea; }
@media (prefers-color-scheme: dark) { body { background: #12161f; color: #dfe5ee; } pre { background: #1d2330; } h2 { border-color: #2c3445; } a { color: #8ab4ff; } }
</style>
</head>
<body>
<h1>ctrlpanel packages</h1>
<p>Signed package repositories for <a href="https://github.com/Truvis/AIP-LinuxControlPanel">ctrlpanel</a>,
the Linux control panel for the terminal. Newest: <code>@VERSION@</code>, for x86-64 with glibc 2.17 or newer.</p>

<h2>One line</h2>
<pre><code>curl -fsSL @BASE@/install.sh | sudo sh</code></pre>
<p>It finds apt, dnf, yum or pacman, adds this repository with its key, and installs
<code>ctrlpanel</code>. Updates then come with the system's own: <code>apt upgrade</code>,
<code>dnf upgrade</code>, <code>pacman -Syu</code>. Read it first if you like:
<a href="install.sh">install.sh</a>. <code>sh -s -- --remove</code> takes it all away again.</p>

<h2>By hand</h2>
<p>The signing key's fingerprint is <code>@FPR@</code>.</p>
<p>Debian, Ubuntu and their derivatives:</p>
<pre><code>sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL @BASE@/ctrlpanel.gpg | sudo tee /etc/apt/keyrings/ctrlpanel.gpg &gt;/dev/null
curl -fsSL @BASE@/apt/ctrlpanel.sources | sudo tee /etc/apt/sources.list.d/ctrlpanel.sources &gt;/dev/null
sudo apt update &amp;&amp; sudo apt install ctrlpanel</code></pre>
<p>Fedora, RHEL, AlmaLinux, Rocky Linux, CentOS Stream, Amazon Linux 2023:</p>
<pre><code>curl -fsSL @BASE@/rpm/ctrlpanel.repo | sudo tee /etc/yum.repos.d/ctrlpanel.repo &gt;/dev/null
sudo dnf install ctrlpanel        # accept the key whose fingerprint is shown above</code></pre>
<p>Arch Linux, CachyOS, EndeavourOS, Manjaro:</p>
<pre><code>curl -fsSLo /tmp/ctrlpanel.asc @BASE@/ctrlpanel.asc
sudo pacman-key --add /tmp/ctrlpanel.asc
sudo pacman-key --lsign-key @FPR@
printf '\n[ctrlpanel]\nSigLevel = Required\nServer = @BASE@/arch/$arch\n' | sudo tee -a /etc/pacman.conf &gt;/dev/null
sudo pacman -Syu ctrlpanel</code></pre>
<p>The AUR package <code>ctrlpanel-bin</code> (this release, prebuilt) is built from
<a href="aur/ctrlpanel-bin/PKGBUILD">this PKGBUILD</a>, where the maintainer has published it there.</p>

<h2>Without a package manager</h2>
<p>Every <a href="https://github.com/Truvis/AIP-LinuxControlPanel/releases">release</a> has the binary,
a tarball with its man page and completions, the .deb and .rpm, an SBOM and SHA256SUMS.</p>
</body>
</html>
EOF
sed -e "s|@BASE@|$base|g" -e "s|@FPR@|$fpr|g" -e "s|@VERSION@|$ver|g" "$site/index.html.in" > "$site/index.html"
rm -f "$site/index.html.in"

echo "build-repos: $site for $base, key $fpr"
(cd "$site" && find . -type f | sort | sed 's|^\./|  |')
