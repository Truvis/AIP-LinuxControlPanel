#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The repository catalog through ctrlpanel, as root in a container with network access to the
# mirrors and the vendors' sites (curl and the CA certificates installed). The distribution's
# own repositories are turned on and off and the package manager itself reads the result
# (apt-get update and apt-cache policy, dnf makecache and repolist, pacman-conf); every rollback
# must put the files back byte for byte. Third-party repositories are added with their vendor's
# key, which ctrlpanel downloads and checks against the published fingerprint: apt and dnf then
# verify the repository's signed metadata (apt's InRelease, dnf's repomd with repo_gpgcheck) or a
# package's signature with that key, so a wrong key fails here.
#   sh e2e-repos.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
state() { "$CP" pkg repos --json 2>/dev/null | python3 -c "import json,sys; print(next((r['state'] for r in json.load(sys.stdin) if r['id']=='$1'), 'missing'))" 2>/dev/null || "$CP" pkg repos 2>/dev/null | awk -v id="$1" '$2==id{print $1; f=1} END{if(!f) print "missing"}'; }
is() { s=$(state "$1"); [ "$s" = "$2" ]; }
sum() { cat "$@" 2>/dev/null | sha256sum; }
on() { "$CP" pkg repo on "$1" --yes >/tmp/r.out 2>&1; }
off() { "$CP" pkg repo off "$1" --yes >/tmp/r.out 2>&1; }
back() { "$CP" rollback latest --yes >/tmp/rb.out 2>&1; }
. /etc/os-release
section "setup ($PRETTY_NAME)"

case "$ID" in
debian | ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    SRC="/etc/apt/sources.list /etc/apt/sources.list.d"
    snap() { find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum; }
    # apt-get update's exit code isn't the test: a mirror caught mid-sync serves an index of
    # another size than its signed InRelease says ("File has unexpected size"), which fails the
    # whole run with nothing of ctrlpanel's at fault. What is tested: no signature error, and no
    # repository without a Release file. The reasons are printed when it fails.
    update() {
        apt-get update >/tmp/u.out 2>&1
        if grep -q 'NO_PUBKEY\|is not signed\|EXPKEYSIG\|BADSIG\|GPG error\|does not have a Release file' /tmp/u.out; then grep -E '^(E|W|Err):' /tmp/u.out | head -4 | sed 's/^/        /' >&2; return 1; fi
        grep -q 'unexpected size\|Hash Sum mismatch' /tmp/u.out && echo "        (the mirror served some indexes mid-sync: $(grep -c 'unexpected size\|Hash Sum mismatch' /tmp/u.out) failed to fetch, not ctrlpanel's doing)" >&2
        return 0
    }
    policy() { apt-cache policy 2>/dev/null | grep -q -- "$1"; }
    update
    ORIG=$(snap)
    check "the archive reads cleanly before anything changes" update
    if [ "$ID" = debian ]; then
        section "Debian's own"
        check "main is on" is main on
        check "contrib is off" is contrib off
        on contrib
        check "contrib on: apt-get update reads it" update
        check "and apt-cache policy lists $VERSION_CODENAME/contrib" policy "$VERSION_CODENAME/contrib"
        check "the catalog says on" is contrib on
        back
        check "rollback: the sources byte for byte as before" sh -c "[ \"\$(find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
        on backports
        check "backports on: apt reads $VERSION_CODENAME-backports" sh -c "apt-get update >/dev/null 2>&1; apt-cache policy | grep -q '$VERSION_CODENAME-backports'"
        check "at priority 100 (installed only when asked for)" sh -c "apt-cache policy | grep -B0 '$VERSION_CODENAME-backports/main' | grep -q '^ *100 '"
        back
        off security
        check "security off: apt no longer reads $VERSION_CODENAME-security" sh -c "apt-get update >/dev/null 2>&1; ! apt-cache policy | grep -q '$VERSION_CODENAME-security'"
        check "the catalog says off" is security off
        on security
        check "security on again: the stanza is back as it was" sh -c "[ \"\$(find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
        rm -f /var/lib/apt/lists/*_source_Sources*   # none left from an earlier run
        on deb-src
        check "source packages on: apt fetches the Sources indexes" sh -c "apt-get update >/dev/null 2>&1; ls /var/lib/apt/lists/ | grep -q '_source_Sources'"
        back
        check "main can't be turned off" sh -c "! '$CP' pkg repo off main --yes >/tmp/m.out 2>&1 && grep -q 'needed by the system' /tmp/m.out"
    else
        section "Ubuntu's own"
        check "main, restricted, universe, multiverse are on" sh -c "for c in main restricted universe multiverse; do [ \"\$('$CP' pkg repos | awk -v id=\$c '\$2==id{print \$1}')\" = on ] || exit 1; done"
        off multiverse
        check "multiverse off: apt no longer reads it" sh -c "apt-get update >/dev/null 2>&1; ! apt-cache policy | grep -q '/multiverse'"
        check "the catalog says off" is multiverse off
        back
        check "rollback: byte for byte" sh -c "[ \"\$(find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
        on proposed
        check "proposed on: apt reads $VERSION_CODENAME-proposed" sh -c "apt-get update >/dev/null 2>&1; apt-cache policy | grep -q '$VERSION_CODENAME-proposed'"
        back
        rm -f /var/lib/apt/lists/*_source_Sources*   # none left from an earlier run
        on deb-src
        check "source packages on: apt fetches the Sources indexes" sh -c "apt-get update >/dev/null 2>&1; ls /var/lib/apt/lists/ | grep -q '_source_Sources'"
        back
        check "rollback: byte for byte" sh -c "[ \"\$(find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
    fi
    section "third party: the key checked by ctrlpanel, then the signed InRelease by apt"
    for r in microsoft pgdg chrome hashicorp; do
        s=$(state $r)
        if [ "$s" != off ]; then
            echo "  --    $r: $s here, skipped"
            continue
        fi
        on $r
        check "$r added (key fingerprint checked)" grep -q 'checked against the fingerprint published' /tmp/r.out
        check "$r: apt-get update verifies its InRelease with that key" update
        check "$r: the catalog says on" is $r on
        back
        check "$r rolled back: nothing of it left" sh -c "[ \"\$(find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
    done
    check "Docker is shown, not added: its apt key fingerprint isn't published" sh -c "! '$CP' pkg repo on docker --yes >/tmp/d.out 2>&1 && grep -q 'fingerprint' /tmp/d.out"
    update
    ;;
fedora | almalinux | rocky)
    snap() { find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum; }
    enabled() { dnf repolist --enabled 2>/dev/null | awk '{print $1}' | grep -qx "$1"; }
    # the smallest package of repository $1, downloaded, and its signature checked against only
    # the keys that repository's gpgkey= names, imported into a database of their own
    signed_by() {
        rm -rf /tmp/sig && mkdir -p /tmp/sig/db && cd /tmp/sig || return 1
        pkg=$(dnf -q --repo="$1" repoquery --qf '%{size} %{name}\n' 2>/dev/null | sort -n | awk 'NF==2{print $2; exit}')
        [ -n "$pkg" ] && dnf -q -y download --repo="$1" "$pkg" >/dev/null 2>&1 || return 1
        for k in $(sed -n "/^\[$1\]/,/^\[/p" /etc/yum.repos.d/*.repo | grep '^gpgkey' | grep -o 'file://[^ ]*' | sed 's,file://,,'); do
            rpmkeys --dbpath /tmp/sig/db --import "$k" || return 1
        done
        out=$(rpmkeys --dbpath /tmp/sig/db -K /tmp/sig/*.rpm)
        cd / && echo "$out" && echo "$out" | grep -q 'signatures OK'
    }
    ORIG=$(snap)
    if [ "$ID" = fedora ]; then
        section "Fedora's own"
        check "fedora and updates are on" sh -c "'$CP' pkg repos | grep -q '^on .*fedora ' && '$CP' pkg repos | grep -q '^on .*updates '"
        check "updates-testing is off" is updates-testing off
        on updates-testing
        check "updates-testing on: dnf lists it enabled" enabled updates-testing
        check "and reads it" dnf -q makecache --repo=updates-testing
        back
        check "rollback: byte for byte" sh -c "[ \"\$(find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
        check "updates can't be turned off" sh -c "! '$CP' pkg repo off updates --yes >/tmp/m.out 2>&1 && grep -q 'needed by the system' /tmp/m.out"
        THIRD="rpmfusion-free"
    else
        section "$NAME's own"
        check "baseos and appstream are on" sh -c "'$CP' pkg repos | grep -q '^on .*baseos ' && '$CP' pkg repos | grep -q '^on .*appstream '"
        check "crb is off" is crb off
        on crb
        check "crb on: dnf lists it enabled" enabled crb
        back
        check "rollback: byte for byte" sh -c "[ \"\$(find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
        on epel
        check "EPEL: CRB turned on first, then the distribution's epel-release installed" sh -c "enabled() { dnf repolist --enabled 2>/dev/null | awk '{print \$1}' | grep -qx \"\$1\"; }; enabled crb && enabled epel && rpm -q epel-release"
        back
        check "rollback: epel-release removed and CRB off again" sh -c "! rpm -q epel-release && [ \"\$(find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
        THIRD="microsoft hashicorp elrepo rpmfusion-free"
    fi
    section "third party: the key checked by ctrlpanel, then signed metadata or a package by dnf"
    for r in $THIRD; do
        s=$(state $r)
        if [ "$s" != off ]; then
            echo "  --    $r: $s here, skipped"
            continue
        fi
        on $r
        check "$r added (key fingerprint checked)" grep -q 'checked against the fingerprint published' /tmp/r.out
        check "$r: dnf reads it" dnf -y -q makecache
        case "$r" in
        microsoft) check "$r: its repomd signature verified with that key (repo_gpgcheck=1)" dnf -y -q --repo=packages-microsoft-com-prod makecache ;;
        *)
            repo=$(grep -l "$(echo "$r" | cut -d- -f1)" /etc/yum.repos.d/*.repo | xargs grep -h '^\[' | tr -d '[]' | grep -v -- '-debuginfo\|-source\|-testing\|-kernel\|-extras' | head -1)
            check "$r: a package from [$repo] is signed by the key ctrlpanel wrote" signed_by "$repo"
            ;;
        esac
        check "$r: the catalog says on" is $r on
        back
        check "$r rolled back: byte for byte" sh -c "[ \"\$(find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
    done
    ;;
arch)
    section "Arch's own (pacman-conf reads the result; nothing is synced)"
    ORIG=$(sum /etc/pacman.conf)
    check "core and extra are on" sh -c "pacman-conf --repo-list | grep -qx core && pacman-conf --repo-list | grep -qx extra"
    check "multilib is off" is multilib off
    on multilib
    check "multilib on: pacman-conf lists it" sh -c "pacman-conf --repo-list | grep -qx multilib"
    check "the note says to upgrade with pacman -Syu" grep -q 'pacman -Syu' /tmp/r.out
    back
    check "rollback: byte for byte" sh -c "[ \"\$(cat /etc/pacman.conf | sha256sum)\" = \"$ORIG\" ]"
    on extra-testing
    check "extra-testing brings core-testing, both above their stable repositories" sh -c "[ \"\$(pacman-conf --repo-list | tr '\n' ' ')\" = 'core-testing core extra-testing extra ' ]"
    back
    on kde-unstable
    check "kde-unstable is added on top, with both testing repositories" sh -c "[ \"\$(pacman-conf --repo-list | tr '\n' ' ')\" = 'kde-unstable core-testing core extra-testing extra ' ]"
    back
    check "rollback: byte for byte" sh -c "[ \"\$(cat /etc/pacman.conf | sha256sum)\" = \"$ORIG\" ]"
    check "core can't be turned off" sh -c "! '$CP' pkg repo off core --yes >/tmp/m.out 2>&1 && grep -q 'needed by the system' /tmp/m.out"
    check "staging is never turned on" sh -c "! '$CP' pkg repo on staging --yes >/tmp/m.out 2>&1 && grep -q 'Do not enable' /tmp/m.out"
    check "Chaotic-AUR is shown, not added: only a key ID is published" sh -c "! '$CP' pkg repo on chaotic-aur --yes >/tmp/m.out 2>&1 && grep -q 'key ID' /tmp/m.out"
    ;;
*)
    echo "nothing to test on $ID"
    ;;
esac

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
