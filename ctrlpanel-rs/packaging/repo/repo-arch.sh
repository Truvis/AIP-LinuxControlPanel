#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The signed pacman repository, in an Arch Linux container (build-repos.sh starts it): makepkg
# packages the newest binary tarball in /in (pkgbuild-bin.sh writes the PKGBUILD), gpg signs the
# package (.sig), and repo-add writes the signed database ctrlpanel.db into /out/arch/x86_64/.
# pacman keeps one version of a package per repository, so only the newest is published here.
# Also writes the AUR's ctrlpanel-bin PKGBUILD and .SRCINFO into /out/aur/ctrlpanel-bin/, with
# the tarball's URL on the GitHub release.
#
# Mounts: /repo (this folder), /key (signing-key.asc, optional passphrase), /in, /out.
# Environment: PKG_RELEASE (pkgrel, default 1), RELEASE_URL (where the tarballs are published,
# default the GitHub releases), HOST_UID/HOST_GID.

set -eu
. /repo/lib.sh

extra_ca
need fakeroot pacman -Sy --noconfirm --needed fakeroot
need gpg pacman -Sy --noconfirm --needed gnupg
need zstd pacman -Sy --noconfirm --needed zstd
gpg_setup

rel=${PKG_RELEASE:-1}
dl=${RELEASE_URL:-https://github.com/Truvis/AIP-LinuxControlPanel/releases/download}
# the newest tarball, by version (sort -V)
tarball=$(ls /in/ctrlpanel-*-x86_64-linux-gnu.tar.gz 2>/dev/null | sort -V | tail -n 1)
[ -n "$tarball" ] || die "no ctrlpanel-VERSION-x86_64-linux-gnu.tar.gz in /in"
file=${tarball##*/}
ver=${file#ctrlpanel-}
ver=${ver%-x86_64-linux-gnu.tar.gz}

# makepkg refuses to run as root: a user of its own, with a build folder it owns.
id builder >/dev/null 2>&1 || useradd -m builder
b=$(mktemp -d /tmp/build.XXXXXX)
cp "$tarball" "$b/"
sh /repo/pkgbuild-bin.sh ctrlpanel "$b/$file" "" "$rel" > "$b/PKGBUILD"
sh /repo/pkgbuild-bin.sh --install > "$b/ctrlpanel.install"
chown -R builder "$b"
# PKGDEST: the package lands in the build folder; --nodeps: the only dependency is glibc
su builder -s /bin/sh -c "cd '$b' && PKGDEST='$b' makepkg --nodeps --noconfirm --clean > makepkg.log 2>&1" \
    || die "makepkg failed: $(tail -n 20 "$b/makepkg.log")"
pkg=$(ls "$b"/ctrlpanel-"$ver"-"$rel"-x86_64.pkg.tar.* | head -n 1)
[ -f "$pkg" ] || die "makepkg made no package"

a=/out/arch/x86_64
rm -rf "$a"
mkdir -p "$a"
cp "$pkg" "$a/"
p=$a/${pkg##*/}
gpg --local-user "$FPR" --detach-sign --no-armor -o "$p.sig" "$p"
# --sign: the database gets a .sig too (SigLevel Required checks it); --key picks the key
repo-add --quiet --sign --key "$FPR" "$a/ctrlpanel.db.tar.gz" "$p" >/dev/null 2>"$GNUPGHOME/err" \
    || die "repo-add failed: $(cat "$GNUPGHOME/err")"
# repo-add makes ctrlpanel.db and ctrlpanel.files symbolic links to the archives; a static site
# may not keep links, so they become copies.
for l in "$a"/*; do
    if [ -L "$l" ]; then t=$(readlink -f "$l"); rm "$l"; cp "$t" "$l"; fi
done
# the database has to verify against the key alone
gpg --export "$FPR" > "$b/key.gpg"
for s in "$a"/*.sig; do
    gpgv --keyring "$b/key.gpg" "$s" "${s%.sig}" 2>/dev/null || die "${s##*/} doesn't verify"
done

# The AUR package: the same PKGBUILD, named ctrlpanel-bin, the tarball from the release.
aur=/out/aur/ctrlpanel-bin
rm -rf "$aur"
mkdir -p "$aur"
sh /repo/pkgbuild-bin.sh ctrlpanel-bin "$tarball" "$dl/v$ver/$file" "$rel" > "$aur/PKGBUILD"
sh /repo/pkgbuild-bin.sh --install > "$aur/ctrlpanel.install"
chown -R builder "$aur"
su builder -s /bin/sh -c "cd '$aur' && makepkg --printsrcinfo > .SRCINFO" || die "makepkg --printsrcinfo failed"
own /out/arch "$aur"
echo "arch: ctrlpanel $ver-$rel, signed by $FPR"
