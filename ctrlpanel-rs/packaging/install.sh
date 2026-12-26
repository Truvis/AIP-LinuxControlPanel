#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Install, upgrade or remove ctrlpanel from a release: the binary, its man page and the bash,
# zsh and fish completions. POSIX sh; run it from the unpacked release.
#
#   sudo sh packaging/install.sh                 install or upgrade under /usr/local
#   sh packaging/install.sh --user               just for you, under ~/.local (no root)
#   sudo sh packaging/install.sh --uninstall     remove it; keep /var/lib/ctrlpanel
#   sudo sh packaging/install.sh --purge         remove it and the change history
#
# Options:
#   --bin FILE        the binary to install (default: dist/ctrlpanel-x86_64-linux-gnu, or
#                     target/release/ctrlpanel after a build)
#   --prefix DIR      install under DIR instead of /usr/local
#   --user            install under ~/.local for the current user
#   --no-man          leave out the man page
#   --no-completions  leave out the shell completions
#   --uninstall       remove what was installed (the change history stays)
#   --purge           remove it, the change history and the network monitor's samples (asks first)
#   --yes             don't ask before --purge deletes the history
#   --dry-run         show what would happen, change nothing
#   -h, --help        this text
# DESTDIR=DIR stages the files under DIR, for building packages.
#
# The binary is checked against SHA256SUMS next to it, when that file is there, and refused if
# it doesn't match. The installed files are listed in PREFIX/share/ctrlpanel/installed-files,
# which --uninstall reads.

# -e: stop at the first failure; -u: unset variables are errors.
set -eu

# The script's name for messages, and the arguments, to repeat the command in the root hint.
prog=${0##*/}
here=$(cd "$(dirname "$0")" && pwd)
args=$*
bin="" prefix="" user=0 man=1 comp=1 action=install yes=0 dry=0
# DESTDIR stages the files under another root (for packages); empty installs for real.
destdir=${DESTDIR-}

say() { printf '%s\n' "$*"; }
die() { printf '%s: %s\n' "$prog" "$*" >&2; exit 1; }

# Options. The help is lines 2-27 of this file, printed without their "# ": keep the header
# that long, or change the numbers below.
while [ $# -gt 0 ]; do
    case $1 in
        --bin) [ $# -ge 2 ] || die "--bin needs a file"; bin=$2; shift ;;
        --bin=*) bin=${1#--bin=} ;;
        --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; prefix=$2; shift ;;
        --prefix=*) prefix=${1#--prefix=} ;;
        --user) user=1 ;;
        --no-man) man=0 ;;
        --no-completions) comp=0 ;;
        --uninstall) action=uninstall ;;
        --purge) action=purge ;;
        --yes | -y) yes=1 ;;
        --dry-run | -n) dry=1 ;;
        -h | --help) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option $1 (see $prog --help)" ;;
    esac
    shift
done

# The binary is a Linux ELF, and the paths below are Linux ones.
[ "$(uname -s)" = Linux ] || die "ctrlpanel runs on Linux only"
case $prefix in "" | /*) ;; *) die "--prefix needs an absolute path" ;; esac

# Where things go
if [ "$user" = 1 ]; then
    [ -z "$prefix" ] || die "--user and --prefix don't go together"
    [ -n "${HOME-}" ] || die "--user needs HOME"
    prefix=$HOME/.local
    data=${XDG_DATA_HOME:-$HOME/.local/share}
    bashdir=$data/bash-completion/completions
    zshdir=$data/zsh/site-functions
    fishdir=${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions
else
    prefix=${prefix:-/usr/local}
    data=$prefix/share
    bashdir=$data/bash-completion/completions
    zshdir=$data/zsh/site-functions
    fishdir=/etc/fish/completions
    if [ "$prefix" = /usr ]; then
        fishdir=/usr/share/fish/vendor_completions.d
        if [ -f /etc/debian_version ]; then zshdir=/usr/share/zsh/vendor-completions; fi
    elif [ -z "$destdir" ] && command -v zsh >/dev/null 2>&1; then
        # zsh puts /usr/local/share/zsh/site-functions on $fpath whatever prefix it was built
        # for (Debian, Ubuntu, Fedora, RHEL, Arch), unless it was built with --disable-site-fndir
        # (Guix); then take the first site-functions folder it does have.
        fpath_dirs=$(zsh -fc 'print -l $fpath' 2>/dev/null || true)
        if ! printf '%s\n' "$fpath_dirs" | grep -qx "$zshdir"; then
            other=$(printf '%s\n' "$fpath_dirs" | grep '/site-functions$' | head -n 1 || true)
            if [ -n "$other" ]; then zshdir=$other; fi
        fi
    fi
    # fish reads /etc/fish/completions always, but $prefix/share/fish/vendor_completions.d only
    # when XDG_DATA_DIRS lists $prefix/share, which an SSH session often doesn't set.
fi
bindir=$prefix/bin
mandir=$data/man/man1
manifest=$data/ctrlpanel/installed-files
state=/var/lib/ctrlpanel

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ctrlpanel-install.XXXXXX")
copy="" # a second one, when nothing runs from the first (see "runs" below)
part="" # the file put() is writing
trap 'rm -rf "$tmp" ${copy:+"$copy"} ${part:+"$part"}' EXIT
# A signal ends the script through exit (128 + the signal number), so the EXIT trap above
# still removes the temporary directory.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM

# Writing under /usr/local (or another system prefix) needs root, unless only staging, only
# looking (--dry-run) or installing for the user.
need_root() {
    if [ -z "$destdir" ] && [ "$user" = 0 ] && [ "$(id -u)" != 0 ] && [ "$dry" = 0 ]; then
        die "this needs root: sudo sh $0${args:+ $args}   (or --user, to install just for you)"
    fi
}

# The SHA-256 of a file with whichever tool is there: coreutils, Perl's shasum or openssl.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
    elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | sed 's/.*= *//'
    else return 1
    fi
}

# Only these names are ever removed, whatever the list of installed files says.
ours() {
    case ${1##*/} in ctrlpanel | ctrlpanel.1 | _ctrlpanel | ctrlpanel.fish | installed-files) return 0 ;; esac
    return 1
}

# Remove one file of the installation, as listed (without DESTDIR).
drop() {
    if ! ours "$1"; then say "skipped $1: not a file ctrlpanel installs"; return 0; fi
    if [ -e "$destdir$1" ] || [ -L "$destdir$1" ]; then
        if [ "$dry" = 1 ]; then say "would remove $1"; else rm -f "$destdir$1"; say "removed $1"; fi
        removed=$((removed + 1))
    fi
}

# The network monitor (ctrlpanel net monitor on) and the metrics endpoint are units ctrlpanel
# wrote, running this binary: stopped and disabled before it goes, or the timer would fail every
# minute and the socket go on listening. Their files stay, as other settings do; --purge deletes
# them with the samples.
monitor_off() {
    [ "$user" = 0 ] && [ -z "$destdir" ] || return 0
    units=/etc/systemd/system
    for u in ctrlpanel-netmon.timer:ctrlpanel-netmon.service ctrlpanel-metrics.socket:ctrlpanel-metrics@.service; do
        # only when the unit runs the copy being removed
        grep -qs "^ExecStart=$bindir/ctrlpanel " "$units/${u#*:}" || continue
        if [ "$dry" = 1 ]; then say "would stop and disable ${u%:*}"; continue; fi
        if [ -d /run/systemd/system ]; then systemctl disable --now "${u%:*}" >/dev/null 2>&1 || true; fi
        say "stopped ${u%:*}"
        if [ "$action" = purge ]; then rm -f "$units/${u%:*}" "$units/${u#*:}"; fi
    done
    if grep -qs "$bindir/ctrlpanel net sample" /etc/cron.d/ctrlpanel-netmon; then
        if [ "$dry" = 1 ]; then say "would remove /etc/cron.d/ctrlpanel-netmon"; else rm -f /etc/cron.d/ctrlpanel-netmon; say "removed /etc/cron.d/ctrlpanel-netmon"; fi
    fi
    if [ "$dry" = 0 ] && [ "$action" = purge ] && [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
}

case $action in
    uninstall | purge)
        need_root
        monitor_off
        removed=0
        if [ -f "$destdir$manifest" ]; then
            while IFS= read -r f; do
                [ -n "$f" ] && drop "$f"
            done < "$destdir$manifest"
        else
            # no list (an install from before it existed): the places an install would use
            for f in "$bindir/ctrlpanel" "$mandir/ctrlpanel.1" "$bashdir/ctrlpanel" "$zshdir/_ctrlpanel" "$fishdir/ctrlpanel.fish"; do
                drop "$f"
            done
        fi
        drop "$manifest"
        # the list's directory goes only if it is empty now
        if [ "$dry" = 0 ]; then rmdir "$destdir$data/ctrlpanel" 2>/dev/null || true; fi
        if [ "$removed" = 0 ]; then say "ctrlpanel isn't installed under $prefix"; fi
        if [ "$user" = 1 ]; then
            [ ! -d "$state" ] || say "$state belongs to the system-wide install; not touched"
        elif [ -d "$destdir$state" ] && [ "$action" = uninstall ]; then
            say "kept $state (the change history and backups; --purge deletes it)"
        elif [ -d "$destdir$state" ]; then
            n=$(find "$destdir$state/changes" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d ' ')
            say "$state holds the change history ($n change(s)) and the originals of the files they changed."
            say "Without it those changes can't be rolled back (their journal entries stay)."
            if [ "$yes" = 0 ] && [ "$dry" = 0 ]; then
                # never delete the history on a guess: without a terminal, --yes must say so
                [ -t 0 ] || die "not deleting $state without --yes (no terminal to ask on)"
                printf 'Delete %s? [y/N] ' "$state"
                read -r answer || answer=""
                case $answer in y | Y | yes) ;; *) say "kept $state"; exit 0 ;; esac
            fi
            if [ "$dry" = 1 ]; then say "would delete $state"; else rm -rf "$destdir$state"; say "deleted $state"; fi
            # the network monitor's samples
            net=$destdir/var/lib/ctrlpanel-net
            if [ -d "$net" ]; then
                if [ "$dry" = 1 ]; then say "would delete $net"; else rm -rf "$net"; say "deleted $net"; fi
            fi
        fi
        exit 0
        ;;
esac

# Install
need_root
# readable for everybody, whatever umask root or sudo has here
[ "$user" = 1 ] || umask 022
if [ -z "$bin" ]; then
    # A release unpacked next to this script, a dist/ from release.sh, or a local build.
    for c in "$here/../dist/ctrlpanel-x86_64-linux-gnu" "$here/ctrlpanel-x86_64-linux-gnu" "$here/../target/release/ctrlpanel" "$here/ctrlpanel"; do
        if [ -f "$c" ]; then bin=$c; break; fi
    done
    [ -n "$bin" ] || die "no binary found next to this script; pass --bin FILE"
fi
[ -f "$bin" ] || die "$bin: no such file"
# a bare name is a file here, not a command to look for in PATH (where an older one may be)
case $bin in */*) ;; *) bin=./$bin ;; esac

sums=$(dirname "$bin")/SHA256SUMS
name=$(basename "$bin")
if [ -f "$sums" ]; then
    # sha256sum lines are "HASH  NAME", or "HASH *NAME" for binary mode.
    want=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1 }' "$sums")
    if [ -n "$want" ]; then
        got=$(sha256_of "$bin") || die "no sha256sum, shasum or openssl to check $name against SHA256SUMS"
        [ "$got" = "$want" ] || die "$name doesn't match SHA256SUMS (it is $got): not installing it"
        say "checked $name against SHA256SUMS"
    else
        say "note: SHA256SUMS doesn't list $name, so it wasn't checked"
    fi
else
    say "note: no SHA256SUMS next to $name, so it wasn't checked"
fi

# The binary must run on this machine (architecture, glibc); its --version also names what is
# being installed.
runs=0
try() { new=$("$1" --version 2>"$tmp/err"); }
if [ -x "$bin" ] && try "$bin"; then runs=1
else
    # A file downloaded with a browser or curl isn't executable, and nothing runs from a
    # directory mounted noexec, as /tmp often is on a hardened server: try a copy that is
    # executable, in the first of these directories where it runs.
    for d in "" "${HOME:-/var/tmp}" /var/tmp; do
        at=$tmp
        if [ -n "$d" ]; then
            [ -z "$copy" ] || rm -rf "$copy"
            copy=$(mktemp -d "$d/.ctrlpanel-install.XXXXXX" 2>/dev/null) || { copy=""; continue; }
            at=$copy
        fi
        if ! cp "$bin" "$at/ctrlpanel" || ! chmod 0755 "$at/ctrlpanel"; then continue; fi
        if try "$at/ctrlpanel"; then runs=1 bin=$at/ctrlpanel; break; fi
    done
fi
if [ "$runs" = 0 ]; then
    why=$(head -n 1 "$tmp/err")
    if [ -n "$destdir" ]; then
        new=$name # staging for another machine: take the man page and completions from the source tree
    # musl systems (Alpine) can't run a glibc binary: say so plainly.
    elif ldd --version 2>&1 | grep -qi musl || ls /lib/ld-musl-* >/dev/null 2>&1; then
        die "$name doesn't run here: it needs glibc, and this system uses musl. Build from source instead (docs/DEPLOY.md, From source)"
    else
        die "$name doesn't run here${why:+ ($why)}. Release builds need Linux on x86_64 with glibc 2.17 or newer; this is $(uname -m)"
    fi
fi

old=""
if [ -z "$destdir" ] && [ -x "$bindir/ctrlpanel" ]; then
    old=$("$bindir/ctrlpanel" --version 2>/dev/null || true)
fi

# Every path this install puts, to write the list and to spot stale files afterwards.
: > "$tmp/files"
put() { # put MODE SOURCE DEST: install SOURCE as DEST atomically (a rename in DEST's directory)
    dir=$destdir${3%/*}
    printf '%s\n' "$3" >> "$tmp/files"
    if [ "$dry" = 1 ]; then say "would install $3"; return 0; fi
    # listed before it is copied, so an install cut short leaves nothing --uninstall can't find
    if [ "$3" != "$manifest" ] && ! grep -qxF "$3" "$destdir$manifest" 2>/dev/null; then
        mkdir -p "$destdir${manifest%/*}"
        printf '%s\n' "$3" >> "$destdir$manifest"
    fi
    mkdir -p "$dir"
    # Copy to a temporary name in the same directory, then rename: the rename is atomic, so the
    # path is always the old file or the new one, and a running ctrlpanel keeps its old copy.
    part=$dir/.ctrlpanel-install.$$
    cp "$2" "$part"
    chmod "$1" "$part"
    mv -f "$part" "$destdir$3"
    part=""
}

newer() { # newer A B: is version A newer than B? (no, without a sort that has -V)
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V 2>/dev/null | tail -n 1)" = "$1" ]
}
if [ -z "$old" ]; then what=installed
elif [ "$old" = "$new" ]; then what=reinstalled
elif newer "$new" "$old"; then what=upgraded
elif newer "$old" "$new"; then what=downgraded
else what=replaced
fi

put 0755 "$bin" "$bindir/ctrlpanel"
# What happened, in words: the dry run only adds the versions to "would install".
case $dry:$what in
    1:upgraded | 1:downgraded | 1:replaced) say "  that is $old -> $new" ;;
    1:*) ;;
    *:installed | *:reinstalled) say "$what $bindir/ctrlpanel ($new)" ;;
    *) say "$what $bindir/ctrlpanel: $old -> $new" ;;
esac

# The man page and completions come from the binary itself, so they always match it.
emit() { # emit OUT ARGS...: what `ctrlpanel ARGS` prints. A binary that can't run here (staged
    # for another machine) gets the files in this release it is built from; one that runs but
    # doesn't print them (older than 0.4.2) gets none: they would describe another version.
    out=$1
    shift
    if [ "$runs" = 1 ]; then
        "$bin" "$@" > "$out" 2>/dev/null && [ -s "$out" ]
        return
    fi
    case $1 in
        manpage) from=$here/ctrlpanel.1 ;;
        *) case $2 in
            bash) from=$here/completions/ctrlpanel.bash ;;
            zsh) from=$here/completions/_ctrlpanel ;;
            *) from=$here/completions/ctrlpanel.fish ;;
        esac ;;
    esac
    [ -f "$from" ] || die "$name doesn't run here and $from isn't in this release"
    cp "$from" "$out"
}
skipped=0
add() { # add DEST ARGS...: install what `ctrlpanel ARGS` prints as DEST
    dest=$1
    shift
    if emit "$tmp/part" "$@"; then
        put 0644 "$tmp/part" "$dest"
        if [ "$dry" = 0 ]; then say "installed $dest"; fi
    else
        skipped=1
    fi
}

if [ "$man" = 1 ]; then add "$mandir/ctrlpanel.1" manpage; fi
if [ "$comp" = 1 ]; then
    add "$bashdir/ctrlpanel" completions bash
    case $prefix in
        /usr | /usr/local) ;;
        *) [ "$user" = 1 ] || say "  bash-completion looks in $bashdir only if XDG_DATA_DIRS lists $data" ;;
    esac
    # zsh and fish completions only where those shells are (always when staging or for the user).
    if [ -n "$destdir" ] || [ "$user" = 1 ] || command -v zsh >/dev/null 2>&1; then
        add "$zshdir/_ctrlpanel" completions zsh
        if [ "$user" = 1 ] && grep -qxF "$zshdir/_ctrlpanel" "$tmp/files"; then
            say "  zsh: add  fpath=($zshdir \$fpath)  before compinit in ~/.zshrc"
        fi
    fi
    if [ -n "$destdir" ] || [ "$user" = 1 ] || command -v fish >/dev/null 2>&1; then
        add "$fishdir/ctrlpanel.fish" completions fish
    fi
fi
if [ "$skipped" = 1 ]; then
    say "note: $new doesn't print its man page and completions (0.4.2 and later do), so they weren't installed"
fi

# The state directory, so audit rules on it load before the first change (ctrlpanel would
# create it then). Not in the list: --uninstall keeps it, --purge deletes it.
if [ "$user" = 0 ] && [ "$dry" = 0 ] && [ ! -d "$destdir$state" ]; then
    mkdir -p "$destdir$state"
    chmod 0700 "$destdir$state"
fi

# Files an earlier install listed that this one didn't put there (--no-man this time, zsh gone,
# an older binary): remove them, so nothing stale stays and --uninstall still finds everything.
removed=0
if [ -f "$destdir$manifest" ]; then
    while IFS= read -r f; do
        if [ -n "$f" ] && ! grep -qxF "$f" "$tmp/files"; then drop "$f"; fi
    done < "$destdir$manifest"
fi

# What was installed, for --uninstall (paths on the target, without DESTDIR)
if [ "$dry" = 0 ]; then
    cp "$tmp/files" "$tmp/list"
    put 0644 "$tmp/list" "$manifest"
fi

if [ -z "$destdir" ]; then
    first=$(command -v ctrlpanel 2>/dev/null || true)
    if [ -n "$first" ] && [ "$first" != "$bindir/ctrlpanel" ]; then
        say "note: $first comes first on PATH, so plain 'ctrlpanel' still runs that one"
    fi
fi
if [ "$user" = 1 ]; then
    # Colons around PATH make the first and last entries match like the others.
    case :${PATH-}: in
        *:"$bindir":*) ;;
        *) say "note: $bindir isn't on your PATH" ;;
    esac
    say "Without root the panel is read-only; changes need: sudo $bindir/ctrlpanel"
elif [ -z "$destdir" ] && [ "$dry" = 0 ]; then
    # root already: no sudo needed (and some systems have none). With its path, unless plain
    # ctrlpanel is this one: sudo doesn't look in /usr/local/bin on RHEL and its rebuilds.
    if [ "$(id -u)" != 0 ]; then next="sudo $bindir/ctrlpanel"
    elif [ "${first-}" = "$bindir/ctrlpanel" ] && [ -z "${SUDO_USER-}" ]; then next=ctrlpanel
    elif [ -n "${SUDO_USER-}" ]; then next="sudo $bindir/ctrlpanel"
    else next=$bindir/ctrlpanel
    fi
    say "Next: $next   (or $bindir/ctrlpanel --help)"
fi
