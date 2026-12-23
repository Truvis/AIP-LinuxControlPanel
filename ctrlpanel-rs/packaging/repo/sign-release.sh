#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Sign a release in DIST (release.sh's dist/) with the packaging key, before it is published:
# rpmsign signs the .rpm (rpm 6 and Fedora 45 refuse an unsigned one), the public key goes in as
# RPM-GPG-KEY-ctrlpanel, SHA256SUMS is written again over the files as they now are, and gpg
# signs it as SHA256SUMS.asc. Check a downloaded release with:
#   gpg --import RPM-GPG-KEY-ctrlpanel && gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
#
#   sh packaging/repo/sign-release.sh KEYDIR [DIST]
#
# KEYDIR holds signing-key.asc and, if the key has one, passphrase (as for build-repos.sh). Needs
# gpg and rpmsign (Debian and Ubuntu: the rpm package; Fedora and RHEL: rpm-sign).

set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
[ $# -ge 1 ] || die "usage: sign-release.sh KEYDIR [DIST]"
keydir=$(cd "$1" && pwd)
dist=${2:-$here/../../dist}
cd "$dist"
command -v gpg >/dev/null 2>&1 || die "needs gpg"
gpg_setup "$keydir"
# the gpg-agent that holds the key goes too, not only its folder
trap 'gpgconf --kill all 2>/dev/null || true; rm -rf "$GNUPGHOME"' EXIT

# __gpg: Debian's and Ubuntu's rpm look for gpg2, which they no longer ship
for f in ./*.rpm; do
    [ -e "$f" ] || continue
    command -v rpmsign >/dev/null 2>&1 || die "needs rpmsign to sign $f"
    rpmsign --addsign --define "_gpg_name $FPR" --define "_gpg_path $GNUPGHOME" --define "__gpg $(command -v gpg)" \
        --define "_gpg_digest_algo sha256" "$f" >/dev/null 2>"$GNUPGHOME/err" \
        || die "rpmsign failed on $f: $(cat "$GNUPGHOME/err")"
done
gpg --armor --export --export-options export-minimal "$FPR" > RPM-GPG-KEY-ctrlpanel
# The old sums and signature go first: the glob would list them, and the rename means a
# half-written SHA256SUMS never exists.
rm -f SHA256SUMS SHA256SUMS.asc
sha256sum -- * > "$GNUPGHOME/sums" && mv "$GNUPGHOME/sums" SHA256SUMS
gpg --local-user "$FPR" --armor --detach-sign -o SHA256SUMS.asc SHA256SUMS
gpg --export "$FPR" > "$GNUPGHOME/key.gpg"
gpgv --keyring "$GNUPGHOME/key.gpg" SHA256SUMS.asc SHA256SUMS 2>/dev/null || die "SHA256SUMS.asc doesn't verify"
echo "sign-release: signed $(ls ./*.rpm 2>/dev/null | wc -l) rpm(s), SHA256SUMS.asc, key $FPR"
