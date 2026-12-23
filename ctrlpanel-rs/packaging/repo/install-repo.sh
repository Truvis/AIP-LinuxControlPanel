#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Add ctrlpanel's signed package repository and install ctrlpanel with the system's own package
# manager (apt, dnf or yum, pacman). Updates then come with the system's: apt upgrade, dnf
# upgrade, pacman -Syu. Published as install.sh at the repository's address, where
# build-repos.sh fills in the address and the key's checksums:
#
#   curl -fsSL @BASE_URL@/install.sh | sudo sh
#   curl -fsSL @BASE_URL@/install.sh | sudo sh -s -- --remove
#
# Options: --repo-only (add the repository, install nothing), --remove (remove ctrlpanel, the
# repository and its key; /var/lib/ctrlpanel, the change history, stays), --help.
# REPO_URL=URL uses another copy of the repository (a mirror, a test server).

set -eu

base=${REPO_URL:-@BASE_URL@}
base=${base%/}
fpr=@FINGERPRINT@
# sha256 of the key files this script was published with: a key fetched later must be the same
gpg_sum=@GPG_SHA256@
asc_sum=@ASC_SHA256@

say() { echo "ctrlpanel: $*"; }
usage() {
    cat <<EOF
Add ctrlpanel's package repository ($base) and install ctrlpanel with apt, dnf, yum or pacman.
  curl -fsSL $base/install.sh | sudo sh                    install
  curl -fsSL $base/install.sh | sudo sh -s -- --repo-only  add the repository only
  curl -fsSL $base/install.sh | sudo sh -s -- --remove     remove ctrlpanel and the repository
REPO_URL=URL: another copy of the repository. Updates come with apt upgrade, dnf upgrade,
pacman -Syu.
EOF
}
die() { echo "ctrlpanel: $*" >&2; exit 1; }

# fetch URL FILE: curl, or wget where curl isn't installed
fetch() {
    if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
    else die "needs curl or wget to download $1"
    fi || die "couldn't download $1"
}
# key NAME SUM DEST: download the key file NAME, check it against SUM and put it at DEST (0644)
key() {
    kt=$(mktemp)
    fetch "$base/$1" "$kt"
    got=$(sha256sum "$kt" | cut -d' ' -f1)
    case $2 in
        *@*) ;;   # an unpublished copy: nothing to compare with
        "$got") ;;
        *) rm -f "$kt"; die "$base/$1 isn't the key this script was published with (sha256 $got): stopping" ;;
    esac
    install -D -m 0644 "$kt" "$3"
    rm -f "$kt"
}

# --- apt: Debian, Ubuntu and their derivatives ------------------------------------------------
apt_list=/etc/apt/sources.list.d/ctrlpanel.sources
apt_key=/etc/apt/keyrings/ctrlpanel.gpg
apt_add() {
    install -d -m 0755 /etc/apt/keyrings
    key ctrlpanel.gpg "$gpg_sum" "$apt_key"
    # deb822 format, with the key for this repository only (Signed-By), not trusted for others
    cat > "$apt_list" <<EOF
Types: deb
URIs: $base/apt
Suites: stable
Components: main
Architectures: amd64
Signed-By: $apt_key
EOF
    chmod 0644 "$apt_list"
    # Refresh this repository alone, so another source that is down or broken can't stop it;
    # the other lists stay as they are.
    apt-get update -q -o Dir::Etc::sourcelist="$apt_list" -o Dir::Etc::sourceparts=- \
        -o APT::Get::List-Cleanup=0 || die "apt couldn't read the repository at $base/apt"
}
apt_install() { DEBIAN_FRONTEND=noninteractive apt-get install -y -q ctrlpanel; }
apt_remove() {
    if dpkg -s ctrlpanel >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get remove -y -q ctrlpanel; fi
    rm -f "$apt_list" "$apt_key"
}

# --- dnf and yum: Fedora, RHEL, AlmaLinux, Rocky, CentOS Stream, Amazon Linux ------------------
rpm_repo=/etc/yum.repos.d/ctrlpanel.repo
rpm_key=/etc/pki/rpm-gpg/RPM-GPG-KEY-ctrlpanel
rpm_add() {
    key ctrlpanel.asc "$asc_sum" "$rpm_key"
    rpm --import "$rpm_key" || die "rpm couldn't import the key"
    # gpgcheck: each package's signature; repo_gpgcheck: the metadata's (repomd.xml.asc). The
    # key is the local copy checked above, not fetched again. skip_if_unavailable: if this
    # repository is down or its signature doesn't verify, dnf says so and goes on with the
    # system's own updates (nothing unsigned is installed either way), as apt does.
    cat > "$rpm_repo" <<EOF
[ctrlpanel]
name=ctrlpanel
baseurl=$base/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file://$rpm_key
metadata_expire=6h
skip_if_unavailable=1
EOF
    chmod 0644 "$rpm_repo"
    # read the new repository now, so a missing or unsigned one fails here (skip_if_unavailable off
    # for this one call: with it, dnf ignores the broken repository and says all is well)
    $pm -q -y makecache --disablerepo='*' --enablerepo=ctrlpanel --setopt=ctrlpanel.skip_if_unavailable=0 >/dev/null || die "$pm couldn't read the repository at $base/rpm"
}
rpm_install() { $pm install -y -q ctrlpanel; }
rpm_remove() {
    if rpm -q ctrlpanel >/dev/null 2>&1; then $pm remove -y -q ctrlpanel; fi
    rm -f "$rpm_repo" "$rpm_key"
    # rpm names an imported key gpg-pubkey-ID-DATE, ID the end of the fingerprint (8, 16 or 40
    # hex digits, depending on the rpm)
    low=$(echo "$fpr" | tr 'A-F' 'a-f')
    for k in $(rpm -q gpg-pubkey 2>/dev/null); do
        id=${k#gpg-pubkey-}; id=${id%%-*}
        case $low in *"$id") rpm -e "$k" >/dev/null 2>&1 || true ;; esac
    done
}

# --- pacman: Arch Linux and its derivatives ----------------------------------------------------
pac_conf=/etc/pacman.conf
# drop the [ctrlpanel] section (to the next section or the end) from pacman.conf
pac_drop() {
    if grep -q '^\[ctrlpanel\]' "$pac_conf"; then
        awk '/^\[ctrlpanel\]/ { skip = 1; next } /^\[/ { skip = 0 } !skip' "$pac_conf" > "$pac_conf.ctrlpanel-tmp"
        cat "$pac_conf.ctrlpanel-tmp" > "$pac_conf"
        rm -f "$pac_conf.ctrlpanel-tmp"
    fi
}
pac_add() {
    # --lsign-key signs with the keyring's own local key, which a keyring nobody has set up has
    # not got (the Arch container image ships the keys without it): --init makes one, and
    # leaves a keyring that has one as it is.
    if ! gpg --homedir /etc/pacman.d/gnupg --list-secret-keys --with-colons 2>/dev/null | grep -q '^sec:'; then
        pacman-key --init >/dev/null 2>&1 || die "pacman-key --init failed"
    fi
    pk=$(mktemp)
    key ctrlpanel.asc "$asc_sum" "$pk"
    pacman-key --add "$pk" >/dev/null 2>&1 || die "pacman-key couldn't add the key"
    rm -f "$pk"
    # trust this one key locally, as for any unofficial repository
    pacman-key --lsign-key "$fpr" >/dev/null 2>&1 || die "pacman-key couldn't sign the key locally"
    pac_drop
    # Required: the packages and the database must carry valid signatures
    printf '\n[ctrlpanel]\nSigLevel = Required\nServer = %s/arch/$arch\n' "$base" >> "$pac_conf"
    # Sync this repository's database alone (a configuration with nothing else in it), so the
    # other databases stay as old as the installed system and the install below is no partial
    # upgrade. A system that has never synced at all (a fresh container) has no other
    # databases, and pacman then refuses any install: sync them all there.
    conf=$(mktemp)
    printf '[options]\nArchitecture = auto\n\n[ctrlpanel]\nSigLevel = Required\nServer = %s/arch/$arch\n' "$base" > "$conf"
    pacman --config "$conf" -Sy --noconfirm >/dev/null || { rm -f "$conf"; die "pacman couldn't read the repository at $base/arch"; }
    rm -f "$conf"
    db=$(pacman-conf DBPath 2>/dev/null || echo /var/lib/pacman/)
    for r in $(pacman-conf --repo-list 2>/dev/null); do
        if [ ! -e "${db%/}/sync/$r.db" ]; then
            say "pacman has never synced $r here: syncing every database"
            pacman -Sy --noconfirm >/dev/null || die "pacman -Sy failed"
            break
        fi
    done
}
pac_install() { pacman -S --noconfirm --needed ctrlpanel; }
pac_remove() {
    if pacman -Q ctrlpanel >/dev/null 2>&1; then pacman -R --noconfirm ctrlpanel; fi
    pac_drop
    rm -f /var/lib/pacman/sync/ctrlpanel.db /var/lib/pacman/sync/ctrlpanel.db.sig
    pacman-key --delete "$fpr" >/dev/null 2>&1 || true
}

# Everything runs from main, called on the last line: piped into sh, the script does nothing
# until all of it has arrived, so a download cut short can't run half of it.
main() {
    action=install
    for a in "$@"; do
        case $a in
            --remove) action=remove ;;
            --repo-only) action=repo ;;
            -h|--help) usage; exit 0 ;;
            *) die "unknown option $a (try --help)" ;;
        esac
    done
    case $base in *@*) die "this copy has no repository address: set REPO_URL" ;; esac

    [ "$(uname -s)" = Linux ] || die "ctrlpanel is for Linux"
    case $(uname -m) in
        x86_64|amd64) ;;
        *) die "the packages are for x86-64; on $(uname -m), build from source: https://github.com/Truvis/AIP-LinuxControlPanel#quick-start" ;;
    esac
    [ "$(id -u)" = 0 ] || die "run it as root: curl -fsSL $base/install.sh | sudo sh"

    if command -v apt-get >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then fam=apt
    elif command -v dnf >/dev/null 2>&1; then fam=rpm pm=dnf
    elif command -v yum >/dev/null 2>&1; then fam=rpm pm=yum
    elif command -v pacman >/dev/null 2>&1; then fam=pac
    else
        die "found no apt, dnf, yum or pacman here. Take the binary instead: https://github.com/Truvis/AIP-LinuxControlPanel/releases (ctrlpanel-VERSION-x86_64-linux-gnu.tar.gz)"
    fi

    case $action in
        remove)
            "${fam}_remove"
            say "removed ctrlpanel and its repository (the change history in /var/lib/ctrlpanel stays; delete it with rm -rf /var/lib/ctrlpanel)"
            ;;
        repo)
            "${fam}_add"
            say "added the repository $base; install with your package manager (the package is ctrlpanel)"
            ;;
        install)
            "${fam}_add"
            "${fam}_install"
            [ -x /usr/bin/ctrlpanel ] || die "the package manager finished, but /usr/bin/ctrlpanel isn't there"
            say "installed $(/usr/bin/ctrlpanel --version); updates come with the system's (apt upgrade, dnf upgrade, pacman -Syu)"
            # an earlier install (bootstrap.sh, install.sh) in /usr/local/bin comes first on PATH, and
            # the packages' updates would never show
            first=$(command -v ctrlpanel 2>/dev/null || true)
            case $first in
                "" | /usr/bin/ctrlpanel | /bin/ctrlpanel) ;;
                *) say "note: $first comes first on PATH, so plain 'ctrlpanel' still runs that one: remove it (packaging/install.sh --uninstall, or rm $first)" ;;
            esac
            say "start it with: sudo ctrlpanel"
            ;;
    esac
}

main "$@"
