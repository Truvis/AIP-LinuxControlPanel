# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Shared by repo-apt.sh, repo-rpm.sh and repo-arch.sh, which build-repos.sh runs in containers,
# and sign-release.sh. Sourced, not run.

die() { echo "${0##*/}: $*" >&2; exit 1; }

# extra_ca: trust /extra-ca.crt (build-repos.sh mounts EXTRA_CA there) for the mirrors, where a
# TLS-intercepting proxy stands between the container and them.
extra_ca() {
    [ -s /extra-ca.crt ] || return 0
    if [ -d /etc/pki/ca-trust/source/anchors ]; then
        cp /extra-ca.crt /etc/pki/ca-trust/source/anchors/extra-ca.crt && update-ca-trust
    elif [ -d /etc/ca-certificates/trust-source/anchors ]; then
        cp /extra-ca.crt /etc/ca-certificates/trust-source/anchors/extra-ca.crt && update-ca-trust
    elif [ -d /usr/local/share/ca-certificates ]; then
        # Debian and Ubuntu: plain-HTTP mirrors, and update-ca-certificates only once
        # ca-certificates is installed
        cp /extra-ca.crt /usr/local/share/ca-certificates/extra-ca.crt
        if command -v update-ca-certificates >/dev/null 2>&1; then update-ca-certificates >/dev/null 2>&1; fi
    fi
    return 0
}

# need TOOL INSTALL-COMMAND...: install the tools when TOOL is missing, so a prepared image
# skips the download.
need() {
    t=$1; shift
    command -v "$t" >/dev/null 2>&1 && return 0
    "$@" >/dev/null || die "couldn't install what provides $t"
    command -v "$t" >/dev/null 2>&1 || die "$t is still missing"
}

# gpg_setup [KEYDIR]: a private GNUPGHOME with the signing key from KEYDIR/signing-key.asc (an
# armored secret key; KEYDIR defaults to /key, where build-repos.sh mounts it). If
# KEYDIR/passphrase exists, gpg reads the passphrase from it with loopback pinentry, for every
# program that calls gpg here (rpmsign and repo-add too), through gpg.conf. Sets GNUPGHOME and FPR
# (the primary key's fingerprint).
gpg_setup() {
    kd=${1:-/key}
    [ -r "$kd/signing-key.asc" ] || die "no signing key at $kd/signing-key.asc"
    GNUPGHOME=$(mktemp -d "${TMPDIR:-/tmp}/gnupg.XXXXXX")
    export GNUPGHOME
    chmod 0700 "$GNUPGHOME"
    {
        echo batch
        echo no-tty
        # SHA-2 for signatures: apt (sqv), rpm on RHEL 9 and later, and pacman refuse SHA-1
        echo "personal-digest-preferences SHA512 SHA384 SHA256"
        if [ -r "$kd/passphrase" ]; then
            echo "pinentry-mode loopback"
            echo "passphrase-file $kd/passphrase"
        fi
    } > "$GNUPGHOME/gpg.conf"
    gpg --quiet --import "$kd/signing-key.asc" 2>/dev/null || die "gpg couldn't import $kd/signing-key.asc"
    # --with-colons: the first fpr line after the first sec line is the primary key's
    FPR=$(gpg --with-colons --list-secret-keys | awk -F: '/^sec:/ { s = 1 } s && /^fpr:/ { print $10; exit }')
    [ -n "$FPR" ] || die "no secret key in $kd/signing-key.asc"
    # Fail here, with gpg's own words, rather than half-way through the repository: a test
    # signature (a wrong passphrase, an expired key or no signing subkey all stop it).
    echo test | gpg --local-user "$FPR" --detach-sign -o /dev/null 2>"$GNUPGHOME/err" || die "the key can't sign: $(cat "$GNUPGHOME/err")"
}

# own PATH...: hand the files back to the user who started build-repos.sh (HOST_UID, HOST_GID),
# so the site isn't root's on the host.
own() {
    [ -n "${HOST_UID-}" ] && chown -R "$HOST_UID:${HOST_GID:-$HOST_UID}" "$@"
    return 0
}
