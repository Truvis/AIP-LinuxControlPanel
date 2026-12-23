#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Print a PKGBUILD that packages the prebuilt binary tarball (make-binary-tarball.sh), for Arch
# Linux and its derivatives. No compiler: the package is the release binary with its man page,
# completions and licenses.
#
#   sh pkgbuild-bin.sh NAME TARBALL [URL] [PKGREL]
#   sh pkgbuild-bin.sh --install     the package's install file, to put next to it as
#                                    ctrlpanel.install (the same as packaging/arch's)
#
# NAME ctrlpanel: for the pacman repository; the tarball is a local file next to the PKGBUILD.
# NAME ctrlpanel-bin: for the AUR, which already has the name ctrlpanel for building from source;
# URL is where the tarball is published (the GitHub release), and the package provides and
# conflicts with ctrlpanel.

set -eu
if [ "$1" = --install ]; then
    cat <<'EOF'
# Before the package goes: stop the network monitor and the metrics endpoint, if ctrlpanel was told
# to run them (units it wrote, running this binary). An upgrade doesn't call this.
pre_remove() {
    for u in ctrlpanel-netmon.timer:ctrlpanel-netmon.service ctrlpanel-metrics.socket:ctrlpanel-metrics@.service; do
        grep -qs '^ExecStart=/usr/bin/ctrlpanel ' "/etc/systemd/system/${u#*:}" || continue
        if [ -d /run/systemd/system ]; then systemctl disable --now "${u%:*}" >/dev/null 2>&1 || true; fi
    done
    if grep -qs '/usr/bin/ctrlpanel net sample' /etc/cron.d/ctrlpanel-netmon; then rm -f /etc/cron.d/ctrlpanel-netmon; fi
}
EOF
    exit 0
fi
name=$1 tarball=$2 url=${3-} rel=${4:-1}
file=${tarball##*/}
# ctrlpanel-0.6.1-x86_64-linux-gnu.tar.gz -> 0.6.1
ver=${file#ctrlpanel-}
ver=${ver%-x86_64-linux-gnu.tar.gz}
case $ver in [0-9]*.*) ;; *) echo "pkgbuild-bin: can't read a version from $file" >&2; exit 1 ;; esac
sum=$(sha256sum "$tarball" | cut -d' ' -f1)
if [ -n "$url" ]; then src="ctrlpanel-\$pkgver-x86_64-linux-gnu.tar.gz::$url"; else src="ctrlpanel-\$pkgver-x86_64-linux-gnu.tar.gz"; fi

cat <<EOF
# Arch Linux and derivatives: the prebuilt ctrlpanel release (glibc 2.17 or newer, x86-64).
# Written by packaging/repo/pkgbuild-bin.sh; the source package is packaging/arch/PKGBUILD.
pkgname=$name
pkgver=$ver
pkgrel=$rel
pkgdesc='Linux control panel for the terminal: system views, startup control, hardening audit and clean-up'
url='https://github.com/Truvis/AIP-LinuxControlPanel'
arch=('x86_64')
license=('MIT')
# the binary links only glibc (libc, libpthread, libdl, libutil)
depends=('glibc')
optdepends=('sudo: run changes as root')
install=ctrlpanel.install
EOF
if [ "$name" != ctrlpanel ]; then
    printf "provides=('ctrlpanel=%s')\nconflicts=('ctrlpanel')\n" "$ver"
fi
cat <<EOF
# released stripped, with its build id; nothing to strip or split off
options=('!strip' '!debug')
source=("$src")
sha256sums=('$sum')

package() {
    cd "ctrlpanel-\$pkgver-x86_64-linux-gnu"
    install -Dm0755 ctrlpanel "\$pkgdir/usr/bin/ctrlpanel"
    install -Dm0644 ctrlpanel.1 "\$pkgdir/usr/share/man/man1/ctrlpanel.1"
    install -Dm0644 completions/ctrlpanel.bash "\$pkgdir/usr/share/bash-completion/completions/ctrlpanel"
    install -Dm0644 completions/_ctrlpanel "\$pkgdir/usr/share/zsh/site-functions/_ctrlpanel"
    install -Dm0644 completions/ctrlpanel.fish "\$pkgdir/usr/share/fish/vendor_completions.d/ctrlpanel.fish"
    install -dm0700 "\$pkgdir/var/lib/ctrlpanel"
    install -Dm0644 LICENSE THIRD-PARTY-LICENSES.txt -t "\$pkgdir/usr/share/licenses/\$pkgname/"
    install -Dm0644 README.md -t "\$pkgdir/usr/share/doc/\$pkgname/"
}
EOF
