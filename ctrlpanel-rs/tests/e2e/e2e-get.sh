#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# packaging/get.sh, the one line that installs a prebuilt release.
#
#   sh tests/e2e/e2e-get.sh            offline, without root: a made-up release in a folder, with a
#                                      shell script for a binary (the test workflow runs this)
#   sh e2e-get.sh live OLD NEW         as root in a throwaway container, with the published
#                                      releases OLD and NEW (the newest): install, upgrade, go
#                                      back, run once, remove. It installs and removes packages,
#                                      adds an account and mounts a noexec /tmp
#
# live looks for get.sh beside this file, or in ../../packaging. CTRLPANEL_RELEASES=file:///FOLDER
# (or an address) takes the releases from a copy: GitHub limits how often one address downloads.

# -u: an unset variable is an error. Not -e: a failed check must not end the run.
set -u
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -z "${out-}" ] || printf '%s\n' "$out" | tail -n 5 | sed 's/^/          /'; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# has TEXT / hasnt TEXT: in the last output
has() { case $out in *"$1"*) return 0 ;; esac; return 1; }
hasnt() { ! has "$1"; }
section() { echo; echo "== $1"; }
finish() { echo; echo "$pass passed, $fail failed"; [ "$fail" = 0 ]; exit; }

here=$(cd "$(dirname "$0")" && pwd)
get=$here/get.sh
[ -f "$get" ] || get=$(cd "$here/../../packaging" && pwd)/get.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# ------------------------------------------------------------------------------- live
if [ "${1-}" = live ]; then
    prev=$2 new=$3
    . /etc/os-release
    echo "$PRETTY_NAME: $prev, then $new"
    if command -v apt-get >/dev/null 2>&1; then way=deb bin=/usr/bin/ctrlpanel
    elif command -v dnf >/dev/null 2>&1; then way=rpm bin=/usr/bin/ctrlpanel
    else way=local bin=/usr/local/bin/ctrlpanel
    fi
    # as the README has it: the script comes in on stdin
    line() { out=$(sh -s -- "$@" < "$get" 2>&1); rc=$?; }
    ver() { "$1" --version 2>/dev/null | cut -d' ' -f2; }
    left() { ls -d /tmp/.ctrlpanel-get.* /var/tmp/.ctrlpanel-get.* "$HOME"/.ctrlpanel-get.* /tmp/ctrlpanel-install.* 2>/dev/null; }

    section "run once"
    line --run --version
    check "runs $new" has "ctrlpanel $new"
    check "exit status 0" test "$rc" = 0
    check "nothing is installed" test ! -e "$bin"
    check "audit --json is valid JSON on stdout" sh -c 'sh -s -- --run audit --json < "$1" 2>/dev/null | python3 -c "import json, sys; json.load(sys.stdin)"' _ "$get"

    section "install ($way), upgrade, go back"
    line --version "$prev"
    check "installs $prev" test "$rc:$(ver $bin)" = "0:$prev"
    [ "$way" = deb ] && check "dpkg knows it" sh -c 'dpkg-query -W ctrlpanel | grep -q "$1"' _ "$prev"
    [ "$way" = rpm ] && check "rpm knows it" sh -c 'rpm -q ctrlpanel | grep -q "$1"' _ "$prev"
    check "a change is recorded" ctrlpanel settings set login.UMASK 027 --yes
    line --dry-run
    check "--dry-run says what it would run" has "would run"
    check "and changes nothing" test "$(ver $bin)" = "$prev"
    line
    check "the line alone upgrades to $new" test "$rc:$(ver $bin)" = "0:$new"
    check "and says so" has "ctrlpanel $prev -> $new"
    line
    check "once more: installed already, exit 0" has "ctrlpanel $new is installed already"
    check "it runs: audit" sh -c 'ctrlpanel audit >/dev/null; test $? -le 2'
    line --version "$prev"
    check "--version goes back to $prev" test "$rc:$(ver $bin)" = "0:$prev"
    line
    check "and forward again" test "$rc:$(ver $bin)" = "0:$new"
    if [ "$way" != local ]; then
        line --local
        check "--local beside a package is refused" test "$rc" = 1
        check "and says why" has "installed as a package here"
    fi
    line --uninstall
    check "--uninstall removes it" test "$rc" = 0 -a ! -e "$bin"
    check "the change history stays" sh -c 'test "$(ls /var/lib/ctrlpanel/changes | wc -l)" = 1'
    line --uninstall
    check "with nothing there, it says so" has "isn't installed here"

    section "under /usr/local"
    line --local --version "$prev"
    check "--local installs there" test "$rc:$(ver /usr/local/bin/ctrlpanel)" = "0:$prev"
    line
    check "the line alone upgrades it there" test "$rc:$(ver /usr/local/bin/ctrlpanel)" = "0:$new"
    check "and installs no package beside it" test ! -e /usr/bin/ctrlpanel
    line --uninstall
    check "--uninstall removes it" test "$rc" = 0 -a ! -e /usr/local/bin/ctrlpanel

    section "as an ordinary user"
    id gettest >/dev/null 2>&1 || useradd -m gettest
    cp "$get" /home/gettest/get.sh && chmod 644 /home/gettest/get.sh
    # what a container needs to reach GitHub goes along (a proxy, its CA)
    usr() { out=$(setpriv --reuid=gettest --regid=gettest --init-groups env HOME=/home/gettest sh -c "cd; $1" 2>&1); rc=$?; }
    usr 'sh -s -- --user < get.sh'
    check "--user installs under ~/.local" test "$rc:$(ver /home/gettest/.local/bin/ctrlpanel)" = "0:$new"
    usr 'sh -s -- --run --version < get.sh'
    check "--run works" has "ctrlpanel $new"
    usr 'sh -s -- --user --uninstall < get.sh; ls ~/.local/bin'
    check "--user --uninstall removes it" test ! -e /home/gettest/.local/bin/ctrlpanel
    if command -v sudo >/dev/null 2>&1; then
        echo 'gettest ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/gettest; chmod 440 /etc/sudoers.d/gettest
        # sudo leaves the proxy out, as it does for anyone; what runs under it needs no network
        usr 'sh < get.sh'
        check "the line alone installs through sudo" test "$rc:$(ver $bin)" = "0:$new"
        check "and says sudo in what comes next" has "sudo ctrlpanel"
        usr 'sh -s -- --uninstall < get.sh'
        check "and removes through sudo" test "$rc" = 0 -a ! -e "$bin"
        rm -f /etc/sudoers.d/gettest
    else
        usr 'sh < get.sh'
        check "without sudo it says what to do" has "or use --user"
    fi

    section "/tmp mounted noexec"
    if mount -t tmpfs -o noexec,nosuid,nodev,mode=1777 tmpfs /tmp 2>/dev/null; then
        line --run --version
        check "--run works" has "ctrlpanel $new"
        line --local
        check "--local works" test "$rc:$(ver /usr/local/bin/ctrlpanel)" = "0:$new"
        line --uninstall
        umount /tmp
    else echo "  -     can't mount here (needs a privileged container)"
    fi
    out=$(left)
    check "nothing is left in the temporary directories" test -z "$out"
    finish
fi

# ---------------------------------------------------------------------------- offline
top=$(cd "$here/../.." && pwd)
mirror=$work/releases
export CTRLPANEL_RELEASES="file://$mirror" HOME="$work/home" TMPDIR="$work/tmp"
mkdir -p "$HOME" "$TMPDIR"
unset XDG_DATA_HOME XDG_CONFIG_HOME

# release VERSION: a release with a shell script for a binary
release() {
    r=$mirror/download/v$1 a=ctrlpanel-$1-x86_64-linux-gnu
    mkdir -p "$r" "$work/b/$a" "$work/b/ctrlpanel-rs"
    cat > "$work/b/$a/ctrlpanel" <<STUB
#!/bin/sh
case \${1-} in
    --version) echo "ctrlpanel $1" ;;
    manpage | completions) echo "for $1" ;;
    fail) exit 7 ;;
    in) cat ;;
    *) echo "args:\$#:\$*" ;;
esac
STUB
    chmod 755 "$work/b/$a/ctrlpanel"
    cp -R "$top/packaging" "$work/b/ctrlpanel-rs/"
    tar czf "$r/$a.tar.gz" -C "$work/b" "$a"
    tar czf "$r/ctrlpanel-rs-$1.tar.gz" -C "$work/b" ctrlpanel-rs
    cp "$work/b/$a/ctrlpanel" "$r/ctrlpanel-x86_64-linux-gnu"
    echo deb > "$r/ctrlpanel_$1-1_amd64.deb"
    echo rpm > "$r/ctrlpanel-$1-1.x86_64.rpm"
    (cd "$r" && sha256sum ./* | sed 's| \./| |' > "$work/sums" && mv "$work/sums" SHA256SUMS)
    rm -rf "$mirror/latest" && mkdir -p "$mirror/latest"
    ln -s "../download/v$1" "$mirror/latest/download"
}
line() { out=$(sh -s -- "$@" < "$get" 2>&1); rc=$?; }
mine=$HOME/.local/bin/ctrlpanel
release 1.9.0

section "install for one user"
line --user
check "installs the newest" test "$rc:$("$mine" --version)" = "0:ctrlpanel 1.9.0"
check "checks both downloads" test "$(printf '%s\n' "$out" | grep -c 'against SHA256SUMS')" = 3
check "man page" grep -q 'for 1.9.0' "$HOME/.local/share/man/man1/ctrlpanel.1"
line --user
check "a second time: installed already" has "1.9.0 is installed already"
release 1.10.0
line --user
check "upgrades to a newer release" has "ctrlpanel 1.9.0 -> 1.10.0"
line --user --version 1.9.0
check "--version goes back" test "$rc:$("$mine" --version)" = "0:ctrlpanel 1.9.0"
line --user --version=v1.10.0
check "--version=v1.10.0 too" test "$rc:$("$mine" --version)" = "0:ctrlpanel 1.10.0"
line --user --uninstall
check "--uninstall removes it" test "$rc" = 0 -a ! -e "$mine"
line --user --uninstall
check "nothing to remove: says so, exit 1" test "$rc" = 1

section "run once"
line --run
check "without arguments" has "args:0:"
line --run audit --json --user
check "everything after --run is ctrlpanel's" has "args:3:audit --json --user"
line --run fail
check "its exit status comes through" test "$rc" = 7
out=$(sh -s -- --run --version < "$get" 2>/dev/null)
check "stdout is ctrlpanel's alone" test "$out" = "ctrlpanel 1.10.0"
if command -v setsid >/dev/null 2>&1; then
    out=$(setsid sh -s -- --run in < "$get" 2>/dev/null)
    check "the program doesn't get the script as its input" test -z "$out"
fi
check "nothing is installed" test ! -e "$mine"

section "what it refuses"
r=$mirror/download/v1.10.0
cp "$r/ctrlpanel-1.10.0-x86_64-linux-gnu.tar.gz" "$work/keep"
cp "$mirror/download/v1.9.0/ctrlpanel-1.9.0-x86_64-linux-gnu.tar.gz" "$r/ctrlpanel-1.10.0-x86_64-linux-gnu.tar.gz"
line --user
check "a file that doesn't match its checksum" test "$rc" = 1 -a ! -e "$mine"
check "and says which" has "ctrlpanel-1.10.0-x86_64-linux-gnu.tar.gz doesn't match"
line --run --version
check "for --run too" hasnt "ctrlpanel 1.9.0"
mv "$work/keep" "$r/ctrlpanel-1.10.0-x86_64-linux-gnu.tar.gz"
cp "$r/SHA256SUMS" "$work/keep"
grep -v x86_64-linux-gnu.tar.gz "$work/keep" > "$r/SHA256SUMS"
line --user
check "a file SHA256SUMS doesn't list" has "has no ctrlpanel-1.10.0-x86_64-linux-gnu.tar.gz"
echo '<html>' > "$r/SHA256SUMS"
line --user
check "a page in place of SHA256SUMS" has "doesn't name a version"
mv "$work/keep" "$r/SHA256SUMS"
line --user --version 3.0.0
check "a release that isn't there" has "couldn't download"
for v in ../1.9.0 1.9.0/x '1.9;x' .1 1..2; do
    line --user --version "$v"
    check "--version $v" has "isn't a version"
done
line --frobnicate
check "an option it doesn't have" has "unknown option --frobnicate"
mkdir -p "$work/fake"
printf '#!/bin/sh\n[ "${1-}" = -m ] && echo aarch64 || echo Linux\n' > "$work/fake/uname"
chmod 755 "$work/fake/uname"
out=$(PATH="$work/fake:$PATH" sh -s -- --user < "$get" 2>&1)
check "another architecture: says how to build it" has "bootstrap.sh | sh"
check "nothing was installed by any of these" test ! -e "$mine"

section "a download cut short"
# the script up to every one of its lines, and up to every character of its last one
n=$(wc -l < "$get") did=0 i=1
while [ "$i" -lt "$n" ]; do
    out=$(head -n "$i" "$get" | sh -s -- --user 2>&1)
    if [ -e "$mine" ] || has "==>"; then did=$((did + 1)); fi
    i=$((i + 1))
done
size=$(wc -c < "$get") i=2
while [ "$i" -lt 20 ]; do
    out=$(head -c "$((size - i))" "$get" | sh -s -- --user 2>&1)
    if [ -e "$mine" ] || has "==>"; then did=$((did + 1)); fi
    i=$((i + 1))
done
out=""
check "does nothing, wherever it is cut" test "$did" = 0

section "--dry-run"
line --local --dry-run
check "says what it would run" has "would run"
check "and changes nothing" test ! -e "$mine"
out=$(ls -A "$TMPDIR")
check "nothing is left in the temporary directory" test -z "$out"
finish
