#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The package repositories (packaging/repo), as root in a plain container of any distribution
# (pkgrepo_sweep.py starts them): the one-line installer, an update through the system's own
# package manager, a repository signed with another key (refused), a key that isn't the one the
# installer was published with (refused), running it again, --repo-only, --remove, and not root.
#
# Mounts: /sites/site1 (release 1), /sites/site2 (releases 1 and 2), /sites/site-evil (release 3,
# signed with another key), /serve (what the test web server serves at REPO_URL, rewritten here
# to "publish" a site), /ca.crt (optional: a CA the mirrors need).

# -u: an unset variable is an error. Not -e: a failed check must not end the run.
set -u
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
repo=${REPO_URL:?REPO_URL is not set}
publish() { find /serve -mindepth 1 -delete; cp -a "/sites/$1/." /serve/; }
fpr=$(cat /sites/site1/FINGERPRINT)

. /etc/os-release
echo "$PRETTY_NAME, repository $repo"

# --- what a minimal image lacks: curl, and a CA for mirrors behind a TLS-intercepting proxy ---
if command -v apt-get >/dev/null; then
    fam=apt
    export DEBIAN_FRONTEND=noninteractive
    command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates >/dev/null; }
    if [ -s /ca.crt ]; then cp /ca.crt /usr/local/share/ca-certificates/extra-ca.crt; update-ca-certificates >/dev/null 2>&1; fi
elif command -v dnf >/dev/null || command -v yum >/dev/null; then
    fam=rpm
    if [ -s /ca.crt ]; then cp /ca.crt /etc/pki/ca-trust/source/anchors/extra-ca.crt; update-ca-trust; fi
else
    fam=pac
    if [ -s /ca.crt ]; then cp /ca.crt /etc/ca-certificates/trust-source/anchors/extra-ca.crt; update-ca-trust; fi
fi
pm=dnf; command -v dnf >/dev/null || pm=yum

# ver: the installed package's version-release
ver() {
    case $fam in
        apt) dpkg-query -W -f '${Version}' ctrlpanel 2>/dev/null ;;
        rpm) rpm -q --qf '%{VERSION}-%{RELEASE}' ctrlpanel 2>/dev/null ;;
        pac) pacman -Q ctrlpanel 2>/dev/null | awk '{ print $2 }' ;;
    esac
}
# upgrade: what a user runs to get updates (refreshing this repository at once rather than
# waiting for its metadata to expire); the output goes to /tmp/up.log
upgrade() {
    case $fam in
        apt) { apt-get update -q; apt-get install -y -q --only-upgrade ctrlpanel; } > /tmp/up.log 2>&1 ;;
        rpm) $pm -y --refresh --disablerepo='*' --enablerepo=ctrlpanel upgrade ctrlpanel > /tmp/up.log 2>&1 ;;
        pac) pacman -Sy --noconfirm ctrlpanel > /tmp/up.log 2>&1 ;;
    esac
}
# configured: the repository's file (or pacman.conf section) and its key are in place
configured() {
    case $fam in
        apt) test -s /etc/apt/keyrings/ctrlpanel.gpg && grep -q "^Signed-By: /etc/apt/keyrings/ctrlpanel.gpg" /etc/apt/sources.list.d/ctrlpanel.sources ;;
        rpm) grep -q '^gpgcheck=1' /etc/yum.repos.d/ctrlpanel.repo && grep -q '^repo_gpgcheck=1' /etc/yum.repos.d/ctrlpanel.repo && test -s /etc/pki/rpm-gpg/RPM-GPG-KEY-ctrlpanel ;;
        pac) test "$(grep -c '^\[ctrlpanel\]' /etc/pacman.conf)" = 1 && pacman-key --list-keys "$fpr" ;;
    esac
}
gone() {
    case $fam in
        apt) test ! -e /etc/apt/sources.list.d/ctrlpanel.sources && test ! -e /etc/apt/keyrings/ctrlpanel.gpg ;;
        rpm) test ! -e /etc/yum.repos.d/ctrlpanel.repo && test ! -e /etc/pki/rpm-gpg/RPM-GPG-KEY-ctrlpanel && ! rpm -q gpg-pubkey --qf '%{VERSION}\n' 2>/dev/null | grep -qi "$(echo "$fpr" | cut -c33-40)" ;;
        pac) ! grep -q '^\[ctrlpanel\]' /etc/pacman.conf && ! pacman-key --list-keys "$fpr" ;;
    esac
}
rel1=0.6.5-1 rel2=0.6.5-2

section "not root"
publish site1
curl -fsSL "$repo/install.sh" -o /tmp/install.sh
if command -v setpriv >/dev/null; then nr="setpriv --reuid=65534 --regid=65534 --clear-groups"; else nr="chroot --userspec=65534:65534 /"; fi
out=$($nr env REPO_URL="$repo" sh /tmp/install.sh 2>&1); rc=$?
check "refuses (exit $rc)" test "$rc" != 0
check "and says to run it as root" sh -c 'echo "$1" | grep -q "run it as root"' _ "$out"

section "one line: curl | sh"
out=$(curl -fsSL "$repo/install.sh" | REPO_URL="$repo" sh 2>&1); rc=$?
check "exit 0" test "$rc" = 0
[ "$rc" = 0 ] || echo "$out" | tail -n 15 | sed 's/^/        /'
check "installed $(ver), from the repository" test "$(ver)" = "$rel1"
check "says what it installed" sh -c 'echo "$1" | grep -q "installed ctrlpanel 0.6.5"' _ "$out"
check "ctrlpanel --version" sh -c 'test "$(ctrlpanel --version)" = "ctrlpanel 0.6.5"'
check "binary in /usr/bin" test -x /usr/bin/ctrlpanel
check "bash completion" test -s /usr/share/bash-completion/completions/ctrlpanel
check "state directory /var/lib/ctrlpanel, 0700" sh -c 'test "$(stat -c %a /var/lib/ctrlpanel)" = 700'
check "repository and key configured" configured
case $fam in
    apt) check "key only for this repository (not in trusted.gpg.d)" sh -c '! ls /etc/apt/trusted.gpg.d/ | grep -qi ctrlpanel' ;;
    # the header signature rpmsign adds (rpm 4 and 6 both report it this way)
    rpm) check "the installed package is signed by the key: $(rpm -q --qf '%{RSAHEADER:pgpsig}' ctrlpanel 2>/dev/null | cut -d, -f1)" sh -c 'rpm -q --qf "%{RSAHEADER:pgpsig}" ctrlpanel | grep -qi "Key ID $1"' _ "$(echo "$fpr" | cut -c25-40)" ;;
    pac) check "the package's signature is recorded" sh -c 'pacman -Qi ctrlpanel | grep -q "^Validated By .*Signature"' ;;
esac

section "run it again"
out=$(sh /tmp/install.sh 2>&1); rc=$?
check "exit 0" test "$rc" = 0
check "still configured once" configured
check "still $rel1" test "$(ver)" = "$rel1"

section "an update is published (release 2)"
publish site2
upgrade; rc=$?
check "the package manager updates it (exit $rc)" test "$rc" = 0
[ "$rc" = 0 ] || tail -n 15 /tmp/up.log | sed 's/^/        /'
check "now $(ver)" test "$(ver)" = "$rel2"

section "a repository signed with another key (release 3)"
publish site-evil
upgrade; rc=$?
check "still $rel2: release 3 isn't installed" test "$(ver)" = "$rel2"
case $fam in
    apt) check "apt says the repository isn't signed by a known key" grep -Eq "NO_PUBKEY|not signed|signature" /tmp/up.log ;;
    # dnf 4 exits 1; dnf 5 skips the repository (skip_if_unavailable) and exits 0
    rpm) check "$pm refuses the metadata's signature" grep -qi "repomd.xml GPG signature verification error" /tmp/up.log ;;
    pac) check "pacman refuses the database (exit $rc)" test "$rc" != 0 ;;
esac
grep -Eim 2 "NO_PUBKEY|not signed|signature|gpg|invalid|unknown trust" /tmp/up.log | sed 's/^/        /'

section "--remove"
publish site2
# history to keep: an empty /var/lib/ctrlpanel goes with the package, as an empty folder a
# package owns does
echo '{}' > /var/lib/ctrlpanel/marker.json
out=$(sh /tmp/install.sh --remove 2>&1); rc=$?
check "exit 0" test "$rc" = 0
check "the package is gone" sh -c '! command -v ctrlpanel'
check "the repository and its key are gone" gone
check "the change history stays" test -s /var/lib/ctrlpanel/marker.json

section "a key that isn't the one the installer was published with"
publish site2
cp /sites/site-evil/ctrlpanel.gpg /sites/site-evil/ctrlpanel.asc /serve/
out=$(sh /tmp/install.sh 2>&1); rc=$?
check "refuses (exit $rc)" test "$rc" != 0
check "and says why" sh -c 'echo "$1" | grep -q "the key this script was published with"' _ "$out"
check "nothing configured" gone
check "nothing installed" sh -c '! command -v ctrlpanel'

section "--repo-only, then the package manager"
publish site2
out=$(sh /tmp/install.sh --repo-only 2>&1); rc=$?
check "exit 0" test "$rc" = 0
check "nothing installed yet" sh -c '! command -v ctrlpanel'
case $fam in
    apt) apt-get install -y -q ctrlpanel > /tmp/in.log 2>&1 ;;
    rpm) $pm install -y -q ctrlpanel > /tmp/in.log 2>&1 ;;
    pac) pacman -S --noconfirm ctrlpanel > /tmp/in.log 2>&1 ;;
esac
check "the package manager installs $(ver)" test "$(ver)" = "$rel2"
sh /tmp/install.sh --remove >/dev/null 2>&1
check "removed again" gone

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
