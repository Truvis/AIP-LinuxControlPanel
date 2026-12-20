#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The signed dnf/yum repository, in an RPM container (build-repos.sh starts AlmaLinux 9, whose
# rpm 4.16 writes packages every supported rpm reads): every .rpm in /in is signed with rpmsign
# into /out/rpm/, createrepo_c writes repodata/, and gpg signs repodata/repomd.xml as
# repomd.xml.asc, which dnf checks when the repository says repo_gpgcheck=1. Writes
# /out/rpm/ctrlpanel.repo too.
#
# Mounts: /repo (this folder), /key (signing-key.asc, optional passphrase), /in, /out.
# Environment: BASE_URL (where the site will be served), HOST_UID/HOST_GID.

set -eu
. /repo/lib.sh

extra_ca
pm=dnf
command -v dnf >/dev/null 2>&1 || pm=yum
need rpmsign "$pm" install -y -q rpm-sign
need createrepo_c "$pm" install -y -q createrepo_c
need gpg "$pm" install -y -q gnupg2
gpg_setup

base=${BASE_URL:?BASE_URL is not set}
r=/out/rpm
rm -rf "$r"
mkdir -p "$r"
n=0
for f in /in/*.rpm; do
    [ -e "$f" ] || continue
    cp "$f" "$r/"
    n=$((n + 1))
done
[ "$n" -gt 0 ] || die "no .rpm in /in"

# rpmsign runs gpg (__gpg: Debian's rpm looks for gpg2, which newer systems don't have) with
# GNUPGHOME=_gpg_path. --addsign leaves a package that already carries this
# key's signature as it is (a release downloaded again, already signed). SHA-256 digests: RHEL 9
# and later refuse SHA-1.
for f in "$r"/*.rpm; do
    rpmsign --addsign --define "_gpg_name $FPR" --define "_gpg_path $GNUPGHOME" --define "__gpg $(command -v gpg)" \
        --define "_gpg_digest_algo sha256" "$f" >/dev/null 2>"$GNUPGHOME/err" \
        || die "rpmsign failed on $f: $(cat "$GNUPGHOME/err")"
done
# gz metadata: every dnf and yum reads it (newer createrepo_c defaults to zstd).
createrepo_c --quiet --general-compress-type=gz "$r" >/dev/null
gpg --local-user "$FPR" --armor --detach-sign -o "$r/repodata/repomd.xml.asc" "$r/repodata/repomd.xml"

cat > "$r/ctrlpanel.repo" <<EOF
[ctrlpanel]
name=ctrlpanel
baseurl=$base/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$base/ctrlpanel.asc
metadata_expire=6h
skip_if_unavailable=1
EOF

# Check the result the way rpm and dnf will: the packages against the public key in an rpm
# database of its own, and the metadata signature with gpgv.
db=$(mktemp -d /tmp/rpmdb.XXXXXX)
gpg --armor --export "$FPR" > "$db/key.asc"
rpm --dbpath "$db" --initdb
rpm --dbpath "$db" --import "$db/key.asc"
for f in "$r"/*.rpm; do
    out=$(rpm --dbpath "$db" -K "$f" 2>&1) || die "the signature doesn't verify: $out"
    # "digests signatures OK"; an unsigned package says only "digests OK"
    case $out in *signatures\ OK*) ;; *) die "not signed: $out" ;; esac
done
gpg --export "$FPR" > "$db/key.gpg"
gpgv --keyring "$db/key.gpg" "$r/repodata/repomd.xml.asc" "$r/repodata/repomd.xml" 2>/dev/null || die "repomd.xml.asc doesn't verify"
own "$r"
echo "rpm: $n package(s), signed by $FPR"
