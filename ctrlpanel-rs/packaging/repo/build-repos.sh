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
#   SITE/aur/ctrlpanel-bin/       PKGBUILD, .SRCINFO and ctrlpanel.install to push to the AUR
#   SITE/index.html               how to install, by hand or with install.sh
#
#   sh packaging/repo/build-repos.sh [-s] [-o SITE] [-u BASE_URL] KEYDIR PKGDIR...
#
# KEYDIR holds signing-key.asc (the armored secret key) and, if the key has one, passphrase.
# Each PKGDIR is a release's files (release.sh's dist/, or a GitHub release downloaded): every
# .deb and .rpm in them goes into the apt and dnf repositories, so older versions stay
# installable; pacman gets the newest ctrlpanel-VERSION-x86_64-linux-gnu.tar.gz. SITE defaults to
# ./site and BASE_URL to https://truvis.github.io/AIP-LinuxControlPanel.
#
# -s takes only releases sign-release.sh signed with this key: each PKGDIR must have SHA256SUMS
# with a valid SHA256SUMS.asc, and every package its sum there. The release workflow uses it: what
# goes into the repositories is signed again here, so a file somebody swapped on the release page
# must not get that far. A release with no signature at all (made before there was a key) is left
# out, with a word on standard error; the newest one, by its folder's name (vX.Y.Z), must have one.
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
signed=0
while getopts so:u: opt; do
    case $opt in
        s) signed=1 ;;
        o) site=$OPTARG ;;
        u) base=${OPTARG%/} ;;
        *) die "usage: build-repos.sh [-s] [-o SITE] [-u BASE_URL] KEYDIR PKGDIR..." ;;
    esac
done
shift $((OPTIND - 1))
[ $# -ge 2 ] || die "usage: build-repos.sh [-s] [-o SITE] [-u BASE_URL] KEYDIR PKGDIR..."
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
gpgdir=
# importing the key starts a gpg-agent that holds it: stopped before its folder goes
cleanup() {
    if [ -n "$gpgdir" ]; then gpgconf --homedir "$gpgdir" --kill all 2>/dev/null || true; rm -rf "$gpgdir"; fi
    rm -rf "$stage"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM
if [ "$signed" = 1 ]; then
    for t in gpg gpgv sha256sum; do command -v "$t" >/dev/null 2>&1 || die "-s needs $t"; done
    # the public half alone, in a keyring of its own: gpgv trusts nothing else
    gpgdir=$(mktemp -d "${TMPDIR:-/tmp}/gnupg.XXXXXX")
    GNUPGHOME=$gpgdir gpg --batch --quiet --import "$keydir/signing-key.asc" 2>/dev/null || die "gpg couldn't import $keydir/signing-key.asc"
    GNUPGHOME=$gpgdir gpg --batch --export > "$gpgdir/pub.gpg"
    [ -s "$gpgdir/pub.gpg" ] || die "no key in $keydir/signing-key.asc"
fi
newest=$(for d in "$@"; do basename "$d"; done | sort -V | tail -n 1)
for d in "$@"; do
    [ -d "$d" ] || die "$d isn't a folder"
    if [ "$signed" = 1 ]; then
        if [ ! -f "$d/SHA256SUMS" ] || [ ! -f "$d/SHA256SUMS.asc" ]; then
            [ "$(basename "$d")" != "$newest" ] || die "$d: this release isn't signed (no SHA256SUMS.asc): run the release workflow by hand with its tag, with the signing key set"
            echo "build-repos: left out $d: that release isn't signed" >&2
            continue
        fi
        gpgv --keyring "$gpgdir/pub.gpg" "$d/SHA256SUMS.asc" "$d/SHA256SUMS" 2>/dev/null || die "$d: SHA256SUMS.asc isn't a good signature by this key"
    fi
    for f in "$d"/*.deb "$d"/*.rpm "$d"/ctrlpanel-*-x86_64-linux-gnu.tar.gz; do
        [ -f "$f" ] || continue
        cp "$f" "$stage/"
        [ "$signed" = 1 ] || continue
        # the copy, which is what gets signed
        n=${f##*/}
        want=$(awk -v f="$n" '$2 == f || $2 == "*" f { print $1 }' "$d/SHA256SUMS")
        [ -n "$want" ] && [ "$(sha256sum < "$stage/$n" | cut -d' ' -f1)" = "$want" ] || die "$f isn't the file its signed SHA256SUMS lists"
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
