#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Build and install ctrlpanel from source in one go: work out the distribution, install what's
# missing (git, curl, a C linker, CA certificates; Rust 1.88 or newer through rustup if the
# machine has no Rust that new), clone or update the repository, build it with the locked
# dependencies, and install the binary, man page and completions with packaging/install.sh.
# POSIX sh. Run it as your normal user: it uses sudo only to install packages and the result
# (as root it needs no sudo). Nothing is installed that is already there.
#
#   (curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh) | sh
#   ... | sh -s -- --user           options go after "sh -s --"
#
# Options:
#   --user          install under ~/.local instead of /usr/local (no root needed if the build
#                   tools are there already)
#   --dir DIR       where the clone goes (default ~/AIP-LinuxControlPanel; an existing clone is
#                   updated with a fast-forward pull)
#   --ref REF       the branch or tag to build (default main)
#   --no-deps       don't install packages; fail if something is missing
#   --dry-run       say what would be done, do nothing
#   -h, --help      this text
# Environment: CTRLPANEL_REPO (the repository URL), CTRLPANEL_DIR and CTRLPANEL_REF (as --dir
# and --ref).

set -eu

repo=${CTRLPANEL_REPO:-https://github.com/Truvis/AIP-LinuxControlPanel.git}
dir=${CTRLPANEL_DIR:-$HOME/AIP-LinuxControlPanel}
ref=${CTRLPANEL_REF:-main}
user=0 deps=1 dry=0
# the oldest Rust the code builds with (Cargo.toml's rust-version)
need_major=1 need_minor=88

# bold arrows on a terminal, plain ones in a log
if [ -t 1 ]; then b=$(printf '\033[1m') n=$(printf '\033[0m'); else b="" n=""; fi
say() { printf '%s==>%s %s\n' "$b" "$n" "$*"; }
die() { printf 'bootstrap: %s\n' "$*" >&2; exit 1; }
# the options, printed from here: piped into sh, there is no script file to read them from
usage() {
    cat <<'EOF'
Build and install ctrlpanel from source: the build tools and Rust if they are missing, the
repository, the binary, the man page and the completions.

  curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh | sh
  ... | sh -s -- --user       options go after "sh -s --"

Options:
  --user          install under ~/.local instead of /usr/local
  --dir DIR       where the clone goes (default ~/AIP-LinuxControlPanel)
  --ref REF       the branch or tag to build (default main)
  --no-deps       don't install packages; fail if something is missing
  --dry-run       say what would be done, do nothing
  -h, --help      this text
Environment: CTRLPANEL_REPO, CTRLPANEL_DIR, CTRLPANEL_REF
EOF
}
run() { if [ $dry = 1 ]; then printf '    would run: %s\n' "$*"; else "$@"; fi; }

while [ $# -gt 0 ]; do
    case $1 in
        --user) user=1 ;;
        --dir) [ $# -ge 2 ] || die "--dir needs a directory"; dir=$2; shift ;;
        --dir=*) dir=${1#--dir=} ;;
        --ref) [ $# -ge 2 ] || die "--ref needs a branch or tag"; ref=$2; shift ;;
        --ref=*) ref=${1#--ref=} ;;
        --no-deps) deps=0 ;;
        --dry-run | -n) dry=1 ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown option $1 (see --help)" ;;
    esac
    shift
done

[ "$(uname -s)" = Linux ] || die "ctrlpanel runs on Linux only"

# --------------------------------------------------------------------------- privilege

# as root, run things directly; otherwise through sudo (asked once, up front)
if [ "$(id -u)" = 0 ]; then
    as_root() { run "$@"; }
elif command -v sudo >/dev/null 2>&1; then
    as_root() { run sudo "$@"; }
else
    as_root() { die "this needs root for: $* (no sudo here; run as root, or use --user --no-deps with the tools installed)"; }
fi

# --------------------------------------------------------------------------- distribution

# shellcheck disable=SC1091
[ -r /etc/os-release ] && . /etc/os-release
id_all=" ${ID:-} ${ID_LIKE:-} "
if command -v apt-get >/dev/null 2>&1; then pm=apt
elif command -v dnf >/dev/null 2>&1; then pm=dnf
elif command -v yum >/dev/null 2>&1; then pm=yum
elif command -v pacman >/dev/null 2>&1; then pm=pacman
elif command -v zypper >/dev/null 2>&1; then pm=zypper
elif command -v apk >/dev/null 2>&1; then pm=apk
else pm=none
fi
say "${PRETTY_NAME:-this Linux} ($pm)"
case "$id_all" in
    *" debian "* | *" ubuntu "* | *" rhel "* | *" fedora "* | *" centos "* | *" arch "*) ;;
    *) say "note: ctrlpanel is tested on Debian, Ubuntu, the RHEL family and Arch; this may work, or not" ;;
esac

# what each tool is called in the package manager
pkgs_for() {
    case $pm:$1 in
        apt:cc) echo build-essential ;;
        dnf:cc | yum:cc) echo gcc ;;
        pacman:cc) echo gcc ;;
        zypper:cc) echo gcc ;;
        apk:cc) echo build-base ;;
        *) echo "$1" ;;
    esac
}

missing=""
for t in git curl cc; do
    command -v $t >/dev/null 2>&1 || missing="$missing $(pkgs_for $t)"
done
# Rust links through cc against the C library's development files, which gcc alone doesn't
# bring on Debian and Ubuntu
if [ $pm = apt ] && command -v cc >/dev/null 2>&1 && ! dpkg -s libc6-dev >/dev/null 2>&1; then missing="$missing libc6-dev"; fi
# the CA bundle git, curl and cargo use for HTTPS
[ -s /etc/ssl/certs/ca-certificates.crt ] || [ -s /etc/pki/tls/certs/ca-bundle.crt ] || [ -s /etc/ssl/ca-bundle.pem ] || missing="$missing ca-certificates"

if [ -n "$missing" ]; then
    [ $deps = 1 ] || die "missing:$missing (--no-deps given)"
    say "installing:$missing"
    # $missing is a list of package names, split on purpose
    # shellcheck disable=SC2086
    case $pm in
        apt) as_root sh -c "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq --no-install-recommends $missing >/dev/null" ;;
        dnf) as_root dnf install -y -q $missing ;;
        yum) as_root yum install -y -q $missing ;;
        # -S alone where the package database is there; a full -Syu where it isn't (Arch
        # doesn't support upgrading only some packages)
        pacman) as_root pacman -S --needed --noconfirm $missing || as_root pacman -Syu --needed --noconfirm $missing ;;
        zypper) as_root zypper -n -q install $missing ;;
        apk) as_root apk add -q $missing ;;
        none) die "no known package manager: install$missing yourself, then run this again" ;;
    esac
else
    say "git, curl, a C linker and CA certificates are there"
fi

# --------------------------------------------------------------------------- Rust

# true when rustc is there and at least need_major.need_minor
rust_ok() {
    v=$(rustc --version 2>/dev/null | awk '{print $2}') || return 1
    [ -n "$v" ] || return 1
    major=${v%%.*} rest=${v#*.} minor=${rest%%.*}
    [ "$major" -gt $need_major ] || { [ "$major" -eq $need_major ] && [ "$minor" -ge $need_minor ]; }
}

# rustup's installer downloads rustup-init into `mktemp -d` (under $TMPDIR, else /tmp) and runs
# it there, which fails where /tmp is mounted noexec ("Cannot execute .../rustup-init"). It gets
# the first of $TMPDIR (or /tmp), $HOME and /var/tmp in which a program
# can run, in a directory of its own that goes at the end.
scratch=""
trap '[ -z "$scratch" ] || rm -rf "$scratch"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
pick_scratch() {
    for base in "${TMPDIR:-/tmp}" "$HOME" /var/tmp; do
        if [ ! -d "$base" ] || [ ! -w "$base" ]; then continue; fi
        d=$(mktemp -d "$base/.ctrlpanel-bootstrap.XXXXXX" 2>/dev/null) || continue
        if printf '#!/bin/sh\nexit 0\n' > "$d/probe" && chmod 700 "$d/probe" && "$d/probe" 2>/dev/null; then
            rm -f "$d/probe"
            scratch=$d
            [ "$base" = "${TMPDIR:-/tmp}" ] || say "${TMPDIR:-/tmp} doesn't let programs run (mounted noexec?): rustup's installer runs from $base instead"
            return 0
        fi
        rm -rf "$d"
    done
    return 1
}

# shellcheck disable=SC1091
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
if rust_ok && command -v cargo >/dev/null 2>&1; then
    say "Rust $(rustc --version | awk '{print $2}') is new enough"
elif command -v rustup >/dev/null 2>&1; then
    say "updating Rust with rustup (need $need_major.$need_minor or newer)"
    run rustup toolchain install stable --profile minimal
    run rustup default stable
else
    say "installing Rust with rustup into $HOME/.cargo (need $need_major.$need_minor or newer)"
    if [ $dry = 1 ]; then
        printf '    would run: curl https://sh.rustup.rs | sh -s -- -y --profile minimal\n'
    else
        pick_scratch || die "no directory lets a program run (${TMPDIR:-/tmp}, $HOME, /var/tmp all noexec or read-only): set TMPDIR to one that does"
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | TMPDIR=$scratch sh -s -- -y --profile minimal
        # shellcheck disable=SC1091
        . "$HOME/.cargo/env"
    fi
fi
[ $dry = 1 ] || rust_ok || die "Rust is still older than $need_major.$need_minor: $(rustc --version 2>/dev/null)"

# --------------------------------------------------------------------------- source

if [ -d "$dir/.git" ]; then
    say "updating $dir ($ref)"
    run git -C "$dir" fetch -q --depth 1 origin "$ref"
    run git -C "$dir" checkout -q FETCH_HEAD
else
    say "cloning $repo ($ref) into $dir"
    run git clone -q --depth 1 --branch "$ref" "$repo" "$dir"
fi

# --------------------------------------------------------------------------- build and install

src=$dir/ctrlpanel-rs
say "building (a few minutes; the release build optimises across every crate)"
if [ $dry = 1 ]; then
    printf '    would run: cargo build --release --locked --target-dir target (in %s)\n' "$src"
else
    # --target-dir: here, whatever CARGO_TARGET_DIR or a cargo config of the user's says
    (cd "$src" && cargo build --release --locked --target-dir target)
fi

if [ $user = 1 ]; then
    say "installing under ~/.local"
    run sh "$src/packaging/install.sh" --user --bin "$src/target/release/ctrlpanel"
    bin=$HOME/.local/bin/ctrlpanel
else
    say "installing under /usr/local"
    as_root sh "$src/packaging/install.sh" --bin "$src/target/release/ctrlpanel"
    bin=/usr/local/bin/ctrlpanel
fi

[ $dry = 1 ] && { say "dry run: nothing was changed"; exit 0; }
# the hints say sudo only to someone who isn't root already
s=""; [ "$(id -u)" = 0 ] || s="sudo "
# an upgrade is this line again with the options that put this install where it is: without
# them it would land in /usr/local, or clone a second copy into the default directory
again=""
[ $user = 0 ] || again=" --user"
if [ "$dir" != "$HOME/AIP-LinuxControlPanel" ]; then
    case $dir in *[!A-Za-z0-9_./~+-]*) again="$again --dir '$dir'" ;; *) again="$again --dir $dir" ;; esac
fi
if [ -n "$again" ]; then up="upgrade later by running the install line again as ... | sh -s --$again"
else up="upgrade later by running the install line again"
fi
say "installed: $("$bin" --version 2>/dev/null || echo "$bin")"
if [ $user = 1 ]; then
    say "run it with: $bin   (read-only without root; ${s:-as root: }$bin to make changes)"
    say "$up"
    say "remove with: sh $src/packaging/install.sh --user --uninstall"
else
    # with its path: sudo doesn't look in /usr/local/bin on RHEL and its rebuilds
    say "run it with: ${s}$bin   (or $bin audit for a read-only audit)"
    say "$up"
    say "remove with: ${s}sh $src/packaging/install.sh --uninstall"
fi
