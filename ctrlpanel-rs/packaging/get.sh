#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Install, upgrade, run once or remove a prebuilt ctrlpanel release in one line; nothing is
# compiled. It downloads the release from GitHub, checks it against the release's SHA256SUMS and
# installs the .deb with apt, the .rpm with dnf, or, on any other distribution, the binary with
# its man page and completions under /usr/local. POSIX sh. Run it as your normal user: it uses
# sudo (or doas) only for the installing itself; as root it needs neither.
#
#   (curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh) | sh
#   ... | sh -s -- --run        options go after "sh -s --"
#
# `sh get.sh --help` lists the options (usage(), below).
# Environment: CTRLPANEL_RELEASES, another copy of the releases (a mirror, a test folder:
# file:///srv/releases), laid out as GitHub's are: latest/download/FILE and download/vX.Y.Z/FILE.

set -eu

home_url=https://github.com/Truvis/AIP-LinuxControlPanel
releases=${CTRLPANEL_RELEASES:-$home_url/releases}
releases=${releases%/}
raw=https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging

# bold arrows on a terminal, plain ones in a log
if [ -t 2 ]; then b=$(printf '\033[1m') n=$(printf '\033[0m'); else b="" n=""; fi
# to stderr: with --run, stdout is ctrlpanel's own (audit --json into a file)
say() { printf '%s==>%s %s\n' "$b" "$n" "$*" >&2; }
die() { printf 'get: %s\n' "$*" >&2; exit 1; }
run() { if [ "$dry" = 1 ]; then printf '    would run: %s\n' "$*" >&2; else "$@"; fi; }

usage() {
    cat <<'EOF'
Install, upgrade, run once or remove a prebuilt ctrlpanel release (x86-64, glibc 2.17 or newer).

  curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh
  ... | sh -s -- --run        options go after "sh -s --"

With no option it installs the newest release, or upgrades to it: the .deb with apt, the .rpm
with dnf, and on any other distribution the binary under /usr/local. An install that is already
under /usr/local is upgraded there.

  --local           install under /usr/local, whatever the distribution
  --user            install under ~/.local, for you alone, without root
  --run [ARGS]      install nothing: download, check, run `ctrlpanel ARGS` and delete it again.
                    Everything after --run goes to ctrlpanel. Without ARGS the panel opens
  --version X.Y.Z   that release instead of the newest one (also to go back to an older one)
  --uninstall       remove ctrlpanel (with --user, the one in ~/.local); the change history in
                    /var/lib/ctrlpanel stays
  --dry-run         download and check, then say what would be run
  -h, --help        this text
Environment: CTRLPANEL_RELEASES (another copy of the releases, such as a mirror)
EOF
}

# fetch URL FILE: with curl, or wget where curl isn't installed. From GitHub, HTTPS only, also
# after a redirect.
fetch() {
    if command -v curl >/dev/null 2>&1; then
        case $1 in
            https:*) curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1" </dev/null ;;
            *) curl -fsSL -o "$2" "$1" </dev/null ;;
        esac
    elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1" </dev/null
    else die "needs curl or wget to download the release"
    fi || die "couldn't download $1"
}

# The SHA-256 of a file with whichever tool is there: coreutils, Perl's shasum or openssl.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
    elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | sed 's/.*= *//'
    fi
}

# get NAME: download a file of the release into $tmp and check it; nothing unchecked is used
get() {
    want=$(awk -v f="$1" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS")
    [ -n "$want" ] || die "release $version has no $1 (its SHA256SUMS doesn't list it): see $home_url/releases"
    say "downloading $1"
    fetch "$base/$1" "$tmp/$1"
    got=$(sha256_of "$tmp/$1")
    [ -n "$got" ] || die "no sha256sum, shasum or openssl to check $1 with: not using it"
    [ "$got" = "$want" ] || die "$1 doesn't match the release's SHA256SUMS (it is $got): not using it"
    say "checked $1 against SHA256SUMS"
}

# A directory of our own in which a program can run: /tmp is often mounted noexec on a hardened
# server, and both --run and install.sh start the binary from here.
pick_tmp() {
    for d in "${TMPDIR:-/tmp}" "${HOME:-/nonexistent}" /var/tmp "$PWD"; do
        if [ ! -d "$d" ] || [ ! -w "$d" ]; then continue; fi
        t=$(mktemp -d "$d/.ctrlpanel-get.XXXXXX" 2>/dev/null) || continue
        if printf '#!/bin/sh\nexit 0\n' > "$t/probe" && chmod 700 "$t/probe" && "$t/probe" 2>/dev/null; then
            rm -f "$t/probe"
            tmp=$t
            return 0
        fi
        rm -rf "$t"
    done
    die "no directory lets a program run (${TMPDIR:-/tmp}, ${HOME:-no home}, /var/tmp, $PWD: noexec or read-only); set TMPDIR to one that does"
}

# As root, run things directly; otherwise through sudo or doas, which ask for the password on
# the terminal, not on stdin.
as_root() {
    if [ "$(id -u)" = 0 ]; then run "$@"
    elif command -v sudo >/dev/null 2>&1; then run sudo "$@"
    elif command -v doas >/dev/null 2>&1; then run doas "$@"
    else die "this needs root for: $* (no sudo or doas here: run it as root, or use --user)"
    fi
}

version_of() { "$1" --version 2>/dev/null </dev/null | awk '{ print $2; exit }'; }
is_deb() { command -v dpkg-query >/dev/null 2>&1 && [ "$(dpkg-query -W -f '${Status}' ctrlpanel 2>/dev/null)" = "install ok installed" ]; }
is_rpm() { command -v rpm >/dev/null 2>&1 && rpm -q ctrlpanel >/dev/null 2>&1; }
# older A B: is version A older than B?
older() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; }

# install.sh, from the release's source archive: it puts the files in place and removes them
installer() {
    get "ctrlpanel-rs-$version.tar.gz"
    tar xzf "$tmp/ctrlpanel-rs-$version.tar.gz" -C "$tmp" ctrlpanel-rs/packaging
    sh="$tmp/ctrlpanel-rs/packaging/install.sh"
}

# The binary, from the archive that has it, under the name SHA256SUMS knows it by, so that
# install.sh checks it once more
binary() {
    name=ctrlpanel-$version-x86_64-linux-gnu
    get "$name.tar.gz"
    tar xzf "$tmp/$name.tar.gz" -C "$tmp" "$name/ctrlpanel"
    bin=$tmp/ctrlpanel-x86_64-linux-gnu
    mv "$tmp/$name/ctrlpanel" "$bin"
    chmod 755 "$bin"
    "$bin" --version >/dev/null 2>"$tmp/err" </dev/null || die "the release doesn't run here: $(head -n 1 "$tmp/err")"
}

uninstall() {
    if [ "$how" = user ]; then
        [ -e "$HOME/.local/bin/ctrlpanel" ] || die "ctrlpanel isn't in $HOME/.local/bin"
        installer
        run sh "$sh" --user --uninstall </dev/null
        return
    fi
    found=0
    if is_deb; then found=1; as_root apt-get remove -y ctrlpanel </dev/null >&2; fi
    if is_rpm; then found=1; as_root dnf remove -y ctrlpanel </dev/null >&2; fi
    if [ -e /usr/local/bin/ctrlpanel ]; then
        found=1
        installer
        as_root sh "$sh" --uninstall </dev/null
    fi
    [ "$found" = 1 ] || die "ctrlpanel isn't installed here (for one in ~/.local add --user)"
    [ "$dry" = 1 ] || say "removed; /var/lib/ctrlpanel, the change history, stays if there is one"
}

run_once() {
    binary
    # Out of the way of ctrlpanel's own output, and on a line of its own
    say "running ctrlpanel $version without installing it"
    # The script itself came in on stdin; the panel and every question need the terminal.
    rc=0
    if [ -t 0 ]; then "$bin" "$@" || rc=$?
    elif (: </dev/tty) 2>/dev/null; then "$bin" "$@" </dev/tty || rc=$?
    else "$bin" "$@" </dev/null || rc=$?
    fi
    return "$rc"
}

install_deb() {
    file=ctrlpanel_$version-1_amd64.deb
    get "$file"
    # apt reads the file as its own user, _apt
    chmod 755 "$tmp"
    chmod 644 "$tmp/$file"
    set -- install -y "$tmp/$file"
    if [ -n "$old" ] && older "$version" "$old"; then set -- install -y --allow-downgrades "$tmp/$file"; fi
    as_root env DEBIAN_FRONTEND=noninteractive apt-get "$@" </dev/null >&2
    cmd=/usr/bin/ctrlpanel remove="apt remove ctrlpanel"
}

install_rpm() {
    file=ctrlpanel-$version-1.x86_64.rpm
    get "$file"
    act=install
    if [ -n "$old" ] && older "$version" "$old"; then act=downgrade; fi
    as_root dnf "$act" -y "$tmp/$file" </dev/null >&2
    cmd=/usr/bin/ctrlpanel remove="dnf remove ctrlpanel"
}

install_files() {
    binary
    installer
    if [ "$how" = user ]; then
        run env TMPDIR="$tmp" sh "$sh" --user --bin "$bin" </dev/null >&2
        cmd=$HOME/.local/bin/ctrlpanel
    else
        # sudo doesn't pass TMPDIR on by itself
        as_root env TMPDIR="$tmp" sh "$sh" --bin "$bin" </dev/null >&2
        cmd=/usr/local/bin/ctrlpanel
    fi
    remove=""
}

main() {
    how="" action=install dry=0 version="" tmp="" old="" remove="" cmd=""
    while [ $# -gt 0 ]; do
        case $1 in
            --local) how=local ;;
            --user) how=user ;;
            --version) [ $# -ge 2 ] || die "--version needs a version, such as 0.6.5"; version=$2; shift ;;
            --version=*) version=${1#--version=} ;;
            --uninstall) action=uninstall ;;
            --dry-run | -n) dry=1 ;;
            -h | --help) usage; exit 0 ;;
            --run) action=run; shift; break ;;
            *) die "unknown option $1 (see --help)" ;;
        esac
        shift
    done
    version=${version#v}
    case $version in *[!0-9.]* | .* | *. | *..*) die "$version isn't a version, such as 0.6.5" ;; esac
    [ "$how" != user ] || [ -n "${HOME-}" ] || die "--user needs HOME"

    [ "$(uname -s)" = Linux ] || die "ctrlpanel runs on Linux only"
    # a release runs on x86-64 with glibc; everywhere else bootstrap.sh builds it
    source="build it on this machine instead: curl -fsSL $raw/bootstrap.sh | sh"
    [ "$(uname -m)" = x86_64 ] || die "releases are for x86_64 and this is $(uname -m): $source"
    if ls /lib/ld-musl-* >/dev/null 2>&1 && ! ls /lib64/ld-linux-x86-64.so.2 >/dev/null 2>&1; then
        die "releases need glibc and this system uses musl: $source"
    fi

    pick_tmp
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    # The newest version, from the names in its SHA256SUMS: no API, so no rate limit and no
    # JSON to read. The files then come from that version's own address, which a release
    # published in the meantime doesn't change.
    if [ -n "$version" ]; then
        base=$releases/download/v$version
        fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
    else
        fetch "$releases/latest/download/SHA256SUMS" "$tmp/SHA256SUMS"
        version=$(sed -n 's/^[0-9a-f]\{64\} [ *]ctrlpanel-rs-\([0-9][0-9.]*\)\.tar\.gz$/\1/p' "$tmp/SHA256SUMS" | head -n 1)
        [ -n "$version" ] || die "the newest release's SHA256SUMS doesn't name a version: see $home_url/releases"
        base=$releases/download/v$version
    fi

    case $action in
        run) run_once "$@"; exit $? ;;
        uninstall) uninstall; exit 0 ;;
    esac

    # Where: an install that is there is upgraded where it is. A package and /usr/local side by
    # side would hide one another (/usr/local/bin comes first on PATH).
    if [ -z "$how" ]; then
        if is_deb; then how=deb
        elif is_rpm; then how=rpm
        elif [ -e /usr/local/bin/ctrlpanel ]; then
            how=local
            say "ctrlpanel is under /usr/local here: upgrading it there"
        elif [ -e /run/ostree-booted ]; then how=local # /usr is read-only there
        elif command -v apt-get >/dev/null 2>&1; then how=deb
        elif command -v dnf >/dev/null 2>&1; then how=rpm
        else how=local
        fi
    elif [ "$how" = local ] && { is_deb || is_rpm; }; then
        die "ctrlpanel is installed as a package here; remove that first (--uninstall), or leave --local out to upgrade it"
    fi
    case $how in
        deb | rpm) old=$(version_of /usr/bin/ctrlpanel) || old="" ;;
        local) old=$(version_of /usr/local/bin/ctrlpanel) || old="" ;;
        user) old=$(version_of "$HOME/.local/bin/ctrlpanel") || old="" ;;
    esac
    if [ "$old" = "$version" ]; then
        say "ctrlpanel $version is installed already"
        exit 0
    fi

    case $how in
        deb) install_deb ;;
        rpm) install_rpm ;;
        *) install_files ;;
    esac
    if [ "$dry" = 1 ]; then say "dry run: nothing was changed"; exit 0; fi

    new=$(version_of "$cmd") || new=""
    [ "$new" = "$version" ] || die "$cmd says it is version ${new:-unknown}, not $version"
    s=""; [ "$(id -u)" = 0 ] || s="sudo "
    if [ -n "$old" ]; then say "ctrlpanel $old -> $version"; else say "installed ctrlpanel $version"; fi
    first=$(command -v ctrlpanel 2>/dev/null || true)
    if [ "$how" = user ]; then
        say "run it with: $cmd   (read-only without root; ${s:-as root: }$cmd to make changes)"
        opts=" -s -- --user" un=" -s -- --user --uninstall"
    else
        say "run it with: ${s}ctrlpanel   (or ctrlpanel audit for a read-only audit)"
        opts="" un=" -s -- --uninstall"
        if [ -n "$first" ] && [ "$first" != "$cmd" ] && [ ! "$first" -ef "$cmd" ]; then
            say "note: $first comes first on PATH, so plain 'ctrlpanel' runs that one"
        fi
    fi
    say "upgrade later with the same line${opts:+, again ending in | sh$opts}"
    say "remove it with ${remove:+$s$remove, or }the same line ending in | sh$un"
}

# The whole script is read before anything runs, and in braces also this line: a download cut
# short does nothing.
{ main "$@"; }
