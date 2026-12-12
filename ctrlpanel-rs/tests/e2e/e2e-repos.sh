#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The repository catalog through ctrlpanel, as root in a container with network access to the
# mirrors and the vendors' sites (curl and the CA certificates installed). The distribution's
# own repositories are turned on and off and the package manager itself reads the result
# (apt-get update and apt-cache policy, dnf makecache and repolist, pacman-conf); every rollback
# must put the files back byte for byte. Every third-party repository the catalog offers on the
# release is added with its vendor's key, which ctrlpanel downloads and checks against the pinned
# fingerprint: apt verifies the repository's signed Release with that key (and lists it), dnf
# reads every section and a package of it verifies against that key, so a wrong key fails here.
# Each one's key is then refreshed (the vendor's is the same), it is removed, the removal rolled
# back, then the addition, and the files must be byte for byte as before. Then: a key file another
# entry names is kept on removal, MariaDB and MySQL can't be on together, a stale stored key is
# written again by a refresh, and on the 8 releases the module streams are turned off and reset.
#   sh e2e-repos.sh [path to ctrlpanel]   (OWN_ONLY=1: only the distribution's own; ONLY=id,id: only those third-party entries)

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -s /tmp/kev.txt ] && sed 's/^/        /' /tmp/kev.txt && rm -f /tmp/kev.txt; true; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
state() { "$CP" pkg repos --json 2>/dev/null | python3 -c "import json,sys; print(next((r['state'] for r in json.load(sys.stdin) if r['id']=='$1'), 'missing'))" 2>/dev/null || "$CP" pkg repos 2>/dev/null | awk -v id="$1" '$2==id{print $1; f=1} END{if(!f) print "missing"}'; }
is() { s=$(state "$1"); [ "$s" = "$2" ]; }
sum() { cat "$@" 2>/dev/null | sha256sum; }
# the sources (and keys) as they were when ORIG was taken, byte for byte
same() { [ "$(snap)" = "$ORIG" ]; }
on() {
    "$CP" pkg repo on "$1" --yes --dry-run >/tmp/r.plan 2>&1
    : >/tmp/r.out.new
    for f in $(grep -o "/etc/[^ ]*\.\(sources\|repo\)" /tmp/r.plan | sort -u); do [ -e "$f" ] || echo "write $f" >>/tmp/r.out.new; done
    "$CP" pkg repo on "$1" --yes >/tmp/r.out 2>&1
}
off() { "$CP" pkg repo off "$1" --yes >/tmp/r.out 2>&1; }
back() { "$CP" rollback latest --yes >/tmp/rb.out 2>&1; }
# the repository key check's status is $1
kstat() {
    got=$("$CP" audit --json 2>/dev/null | python3 -c "import json,sys; c=next(c for c in json.load(sys.stdin)['checks'] if c['id']=='upd-repo-keys'); print(c['status']); print(c.get('detail','')); print(chr(10).join(str(i) for i in c.get('items',[]))[:800])")
    # on a mismatch the check's evidence is kept for bad() to print
    [ "$(echo "$got" | head -1)" = "$1" ] || { echo "$got" | tail -n +2 > /tmp/kev.txt; return 1; }
}
# roll back the fix only when it applied (else the newest earlier change would go)
fixed_back() { grep -q '^applied' /tmp/f.out && back; }
# the third-party entries offered here and not set up yet (keyed or a distribution package)
offered() { "$CP" pkg repos --json 2>/dev/null | python3 -c "import json,os,sys; only=[x for x in os.environ.get('ONLY','').split(',') if x]; print(' '.join(r['id'] for r in json.load(sys.stdin) if r['origin']=='thirdparty' and r['state']=='off' and (not only or r['id'] in only)))"; }
# the files a plan in $1 wrote (the preview lists each step)
wrote() { grep -o "/etc/[^ ]*\.\(sources\|repo\)" "$1" | sort -u; }
# add, check, refresh, remove, then roll back the removal and the addition: every step's result
# read by the package manager, and the sources byte for byte as before at the end. $1: the id,
# $2: the command that checks the package manager reads what was written (given the files), $3:
# what it checks.
cycle() {
    r=$1 reads=$2 what=$3
    keys0=$(rpm -q gpg-pubkey --qf '%{VERSION} ' 2>/dev/null)
    cycle_ "$@"
    keys1=$(rpm -q gpg-pubkey --qf '%{VERSION} ' 2>/dev/null)
    # rpm's trust as it was (keys a step imported and a rollback left behind show here)
    [ "$keys0" = "$keys1" ] || echo "        rpm's trusted keys changed in the $r cycle: [$keys0] -> [$keys1]"
}
cycle_() {
    r=$1 reads=$2 what=$3
    on "$r"
    if ! grep -q 'reads it at its next refresh\|epel-release' /tmp/r.out; then bad "$r added: $(tail -3 /tmp/r.out | tr '\n' ' ')"; return; fi
    # the files it wrote that weren't there (not those of what it turned on first, like CRB)
    files=$(for f in $(wrote /tmp/r.out); do grep -q "^write $f\$" /tmp/r.out.new 2>/dev/null && echo "$f"; done)
    [ -n "$files" ] || files=$(wrote /tmp/r.out)
    if grep -q 'signing key' /tmp/r.out; then
        check "$r added, its key checked against the pinned fingerprint ($(grep -o 'published at\|recorded from' /tmp/r.out | head -1))" grep -q 'checked against the fingerprint' /tmp/r.out
        check "$r: refreshing its key finds the vendor's the same" sh -c "! '$CP' pkg repo refresh $r --yes >/tmp/k.out 2>&1 && grep -q 'same key' /tmp/k.out"
        # a refresh that applied anyway is rolled back, so the rollbacks below undo what they should
        grep -q '^applied' /tmp/k.out && back
    fi
    check "$r: $what" $reads $files
    check "$r: the catalog says on" is "$r" on
    off "$r"
    gone=$(grep -o 'remove /etc/[^ ]*' /tmp/r.out | cut -d' ' -f2 | sort -u | tr '\n' ' ')
    check "$r removed: the catalog says off" is "$r" off
    check "$r removed: what it set up is gone ($(echo $gone | wc -w) files)" sh -c "[ -n '$gone' ] || grep -q 'dnf -y remove' /tmp/r.out || exit 1; for f in $gone; do [ ! -e \$f ] || exit 1; done"
    back
    check "$r: rolling the removal back puts it back" is "$r" on
    back
    check "$r: rolling the addition back leaves nothing (byte for byte)" same
}
# the release series of entry $1 set up here is $2 ("none": not one ctrlpanel set up)
series_is() { [ "$("$CP" pkg repos --json 2>/dev/null | python3 -c "import json,sys; print(next((r['series_here'] or 'none') for r in json.load(sys.stdin) if r['id']=='$1'))")" = "$2" ]; }
# the repository files a plan in $1 created or edited
written() { grep -o "\(create\|edit\) /etc/[^ ]*\.\(sources\|repo\)" "$1" | cut -d' ' -f2 | sort -u; }
# entry $1 added with release series $2 (not its default), read by the package manager ($4,
# given the files) with package $5's version from that series (series_ver, per family; @ in the
# name stands for the series), moved to
# series $3 and read again (a file named after the old series gone), removed, then every step
# rolled back: the move's rollback gives $2 again, and the sources end byte for byte as before
series_cycle() {
    sr=$1 sa=$2 sb=$3 sreads=$4 spkg=$5
    is "$sr" off || { echo "  skip  $sr is set up already"; return 0; }
    "$CP" pkg repo on "$sr" "$sa" --yes >/tmp/s.out 2>&1
    check "$sr $sa added" grep -q "Add .* $sa" /tmp/s.out
    check "$sr: the catalog says series $sa here" series_is "$sr" "$sa"
    check "$sr $sa: the package manager reads it" $sreads $(written /tmp/s.out)
    check "$sr $sa: $(echo "$spkg" | sed "s/@/$sa/") comes from $sa" series_ver "$(echo "$spkg" | sed "s/@/$sa/")" "${sa%x}"
    "$CP" pkg repo on "$sr" "$sb" --yes >/tmp/s2.out 2>&1
    check "$sr moved from $sa to $sb" grep -q "Switch .* from $sa to $sb" /tmp/s2.out
    check "$sr: the catalog says series $sb here" series_is "$sr" "$sb"
    check "$sr $sb: the package manager reads it" $sreads $(written /tmp/s2.out)
    check "$sr $sb: $(echo "$spkg" | sed "s/@/$sb/") comes from $sb" series_ver "$(echo "$spkg" | sed "s/@/$sb/")" "${sb%x}"
    for sf in $(written /tmp/s.out); do
        written /tmp/s2.out | grep -qx "$sf" || check "$sr: $sf, $sa's file, is gone" test ! -e "$sf"
    done
    check "$sr: moving to $sb again is refused" sh -c "! '$CP' pkg repo on $sr $sb --yes >/tmp/s3.out 2>&1 && grep -q 'already on' /tmp/s3.out"
    off "$sr"
    check "$sr removed: the catalog says off" is "$sr" off
    back
    check "$sr: rolling the removal back gives $sb again" series_is "$sr" "$sb"
    back
    check "$sr: rolling the move back gives $sa again" series_is "$sr" "$sa"
    back
    check "$sr: rolling the addition back leaves nothing (byte for byte)" same
}
. /etc/os-release
section "setup ($PRETTY_NAME)"

case "$ID" in
debian | ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    SRC="/etc/apt/sources.list /etc/apt/sources.list.d"
    snap() { find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings /etc/apt/preferences.d -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum; }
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
        check "rollback: the sources byte for byte as before" same
        on backports
        check "backports on: apt reads $VERSION_CODENAME-backports" sh -c "apt-get update >/dev/null 2>&1; apt-cache policy | grep -q '$VERSION_CODENAME-backports'"
        check "at priority 100 (installed only when asked for)" sh -c "apt-cache policy | grep -B0 '$VERSION_CODENAME-backports/main' | grep -q '^ *100 '"
        back
        off security
        check "security off: apt no longer reads $VERSION_CODENAME-security" sh -c "apt-get update >/dev/null 2>&1; ! apt-cache policy | grep -q '$VERSION_CODENAME-security'"
        check "the catalog says off" is security off
        on security
        check "security on again: the stanza is back as it was" same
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
        check "rollback: byte for byte" same
        on proposed
        check "proposed on: apt reads $VERSION_CODENAME-proposed" sh -c "apt-get update >/dev/null 2>&1; apt-cache policy | grep -q '$VERSION_CODENAME-proposed'"
        back
        rm -f /var/lib/apt/lists/*_source_Sources*   # none left from an earlier run
        on deb-src
        check "source packages on: apt fetches the Sources indexes" sh -c "apt-get update >/dev/null 2>&1; ls /var/lib/apt/lists/ | grep -q '_source_Sources'"
        back
        check "rollback: byte for byte" same
    fi
    section "third party: every entry offered here added, read by apt, refreshed, removed and rolled back"
    # apt verifies the InRelease (or Release.gpg) with the key the entry names, and lists the
    # repository in its policy only when that worked
    apt_reads() {
        update || return 1
        for f in "$@"; do
            case $f in *.sources) ;; *) continue ;; esac
            u=$(sed -n 's/^URIs: *//p' "$f" | head -1 | sed 's,/*$,,')
            apt-cache policy | grep -qF "$u" || { echo "        apt-cache policy doesn't list $u" >&2; return 1; }
        done
    }
    for r in $(offered); do
        cycle "$r" apt_reads "apt verifies its Release with that key and lists it"
    done
    section "third party: what removing and adding must respect"
    if is microsoft off; then
        on microsoft
        key=$(sed -n 's/^Signed-By: *//p' /etc/apt/sources.list.d/microsoft-prod.sources)
        printf 'Types: deb\nURIs: https://packages.microsoft.com/repos/code\nSuites: stable\nComponents: main\nSigned-By: %s\n' "$key" >/etc/apt/sources.list.d/vscode.sources
        off microsoft
        check "removing Microsoft's prod repository keeps its key while VS Code's entry names it" sh -c "[ -e $key ] && grep -q 'keeps $key' /tmp/r.out"
        # VS Code's repository is signed with Microsoft's original key, prod's on newer releases
        # with its 2025 key
        [ "$key" = /etc/apt/keyrings/microsoft.asc ] && check "and apt still verifies VS Code's repository with it" apt_reads /etc/apt/sources.list.d/vscode.sources
        rm -f /etc/apt/sources.list.d/vscode.sources "$key"
        check "byte for byte once both are gone" same
    fi
    if is mariadb off && is mysql off; then
        on mariadb
        check "MySQL can't be added while MariaDB is set up" sh -c "! '$CP' pkg repo on mysql --yes >/tmp/c.out 2>&1 && grep -q \"can't be on with it\" /tmp/c.out"
        off mariadb
    fi
    section "release series: added with one, read by apt, moved to another, removed, rolled back"
    series_ver() { apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ { print $2 }' | grep -qF "$2"; }
    has() { "$CP" pkg repos --json 2>/dev/null | python3 -c "import json,sys; sys.exit('$2' not in next(r['series'] for r in json.load(sys.stdin) if r['id']=='$1'))"; }
    # 11.4 first: Debian 12's and Ubuntu 24.04's own MariaDB is 10.11
    if has mariadb 11.4; then
        series_cycle mariadb 11.4 11.8 apt_reads mariadb-server
    elif has mariadb 12.3; then
        series_cycle mariadb 12.3 11.8 apt_reads mariadb-server
        check "MariaDB 10.11 isn't offered for this release: refused" sh -c "! '$CP' pkg repo on mariadb 10.11 --yes >/tmp/s.out 2>&1 && grep -q \"isn't offered for this release (here: 11.8, 12.3)\" /tmp/s.out"
    fi
    has mysql 9.7 && series_cycle mysql 9.7 8.4 apt_reads mysql-community-server
    # Elastic's file is named after the series: the 8.x file gone once moved to 9.x
    has elastic 8.x && series_cycle elastic 8.x 9.x apt_reads elasticsearch
    has kubernetes 1.35 && series_cycle kubernetes 1.35 1.37 apt_reads kubeadm
    check "a series it doesn't have is refused" sh -c "! '$CP' pkg repo on kubernetes 1.20 --yes >/tmp/s.out 2>&1 && grep -q \"isn't one of its release series\" /tmp/s.out"
    check "byte for byte after" same
    if is kubernetes off; then
        on kubernetes
        k=/etc/apt/keyrings/kubernetes.asc
        rm -f $k
        "$CP" pkg repo refresh kubernetes --yes >/tmp/k.out 2>&1
        check "a missing stored key is written again by a refresh" sh -c "[ -s $k ] && grep -q 'was missing' /tmp/k.out"
        check "and the expiry is shown in the catalog" sh -c "'$CP' pkg repos | grep -q 'key /etc/apt/keyrings/kubernetes.asc expire'"
        off kubernetes
        check "byte for byte after" same
    fi
    section "global keys moved to keyrings of their own (the upd-repo-keys fix)"
    # the sources and every key apt reads, the global keyring included
    ksnap() { find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum; }
    listed() { apt-get update >/dev/null 2>&1; apt-cache policy | grep -qF "$1"; }
    unlisted() { ! listed "$1"; }
    apt3=0
    [ "$(apt --version 2>/dev/null | awk '{print $2}' | cut -d. -f1)" -ge 3 ] 2>/dev/null && apt3=1
    dist=debian
    [ "$ID" = debian ] || dist=ubuntu
    KORIG=$(ksnap)
    # Docker's key put in trusted.gpg.d by hand, its entry naming no key, as older guides did
    if is docker off && curl -fsSL "https://download.docker.com/linux/$dist/gpg" -o /etc/apt/trusted.gpg.d/cpck-docker.asc; then
        echo "deb [arch=$(dpkg --print-architecture)] https://download.docker.com/linux/$dist $VERSION_CODENAME stable" >/etc/apt/sources.list.d/cpck-docker.list
        rm -f /var/lib/apt/lists/download.docker.com_*
        check "the fix refuses while apt has no signed index of Docker's repository" sh -c "! '$CP' fix upd-repo-keys --yes >/tmp/f.out 2>&1 && grep -q 'refresh the package lists' /tmp/f.out"
        check "with the global key, apt reads Docker's repository" listed download.docker.com
        check "the check warns (a third-party key in trusted.gpg.d, an entry without Signed-By)" kstat warn
        "$CP" fix upd-repo-keys --yes >/tmp/f.out 2>&1
        check "the fix moved Docker's key to /etc/apt/keyrings/download-docker-com.asc and named it in the entry" sh -c "[ -f /etc/apt/keyrings/download-docker-com.asc ] && [ ! -e /etc/apt/trusted.gpg.d/cpck-docker.asc ] && grep -q '^deb \[arch=[a-z0-9]* signed-by=/etc/apt/keyrings/download-docker-com.asc\] ' /etc/apt/sources.list.d/cpck-docker.list"
        check "apt verifies Docker's InRelease with that keyring alone" listed download.docker.com
        check "the check passes" kstat pass
        fixed_back
        check "rollback: the global key and the entry back, byte for byte" sh -c "[ -f /etc/apt/trusted.gpg.d/cpck-docker.asc ] && ! grep -q signed-by /etc/apt/sources.list.d/cpck-docker.list && [ ! -e /etc/apt/keyrings/download-docker-com.asc ]"
        rm -f /etc/apt/sources.list.d/cpck-docker.list /etc/apt/trusted.gpg.d/cpck-docker.asc
    fi
    # Tailscale's binary key in the legacy keyring /etc/apt/trusted.gpg, as apt-key add left it
    if is tailscale off && [ ! -e /etc/apt/trusted.gpg ] && curl -fsSL "https://pkgs.tailscale.com/stable/$dist/$VERSION_CODENAME.noarmor.gpg" -o /etc/apt/trusted.gpg; then
        echo "deb https://pkgs.tailscale.com/stable/$dist $VERSION_CODENAME main" >/etc/apt/sources.list.d/cpck-ts.list
        if [ $apt3 = 1 ]; then
            # apt 3 no longer reads the legacy keyring: the repository breaks, as after an upgrade
            check "apt $(apt --version | awk '{print $2}') doesn't read /etc/apt/trusted.gpg: Tailscale's repository fails" unlisted pkgs.tailscale.com
            check "the check fails, naming the legacy keyring" kstat fail
        else
            check "with the legacy keyring, apt reads Tailscale's repository" listed pkgs.tailscale.com
            check "the check warns (its entry looks like the archive's; the index apt keeps says Tailscale)" kstat warn
        fi
        "$CP" fix upd-repo-keys --yes >/tmp/f.out 2>&1
        check "the fix moved the key out of /etc/apt/trusted.gpg into /etc/apt/keyrings/pkgs-tailscale-com.asc" sh -c "[ -f /etc/apt/keyrings/pkgs-tailscale-com.asc ] && [ ! -e /etc/apt/trusted.gpg ] && grep -q 'signed-by=/etc/apt/keyrings/pkgs-tailscale-com.asc' /etc/apt/sources.list.d/cpck-ts.list"
        check "apt verifies Tailscale's InRelease with that keyring alone" listed pkgs.tailscale.com
        check "the check passes" kstat pass
        fixed_back
        check "rollback: /etc/apt/trusted.gpg back" sh -c "[ -s /etc/apt/trusted.gpg ] && [ ! -e /etc/apt/keyrings/pkgs-tailscale-com.asc ]"
        rm -f /etc/apt/sources.list.d/cpck-ts.list /etc/apt/trusted.gpg
    fi
    check "the sources and keys as they were before these" sh -c "[ \"\$(find /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/keyrings /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$KORIG\" ]"
    update
    ;;
fedora | almalinux | rocky | centos | rhel)
    snap() { find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum; }
    enabled() { dnf repolist --enabled 2>/dev/null | awk '{print $1}' | grep -qx "$1"; }
    # the smallest package of repository $1, downloaded, and its signature checked against only
    # the keys that repository's gpgkey= names, imported into a database of their own
    signed_by() {
        rm -rf /tmp/sig && mkdir -p /tmp/sig/db && cd /tmp/sig || return 1
        # Kubernetes' packages are excluded unless asked for: dnf5 and dnf4 spell that differently
        if dnf --version 2>/dev/null | grep -q dnf5; then all='--setopt=disable_excludes=*' size='%{download_size}'; else all='--disableexcludes=all' size='%{size}'; fi
        pkg=$(dnf -q --repo="$1" "$all" repoquery --qf "$size %{name}\n" 2>/dev/null | sort -n | awk 'NF==2{print $2; exit}')
        [ -n "$pkg" ] && dnf -q -y download --repo="$1" "$all" "$pkg" >/dev/null 2>&1 || return 1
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
        check "rollback: byte for byte" same
        check "updates can't be turned off" sh -c "! '$CP' pkg repo off updates --yes >/tmp/m.out 2>&1 && grep -q 'needed by the system' /tmp/m.out"
    elif [ "$ID" = almalinux ] || [ "$ID" = rocky ]; then
        section "$NAME's own"
        check "baseos and appstream are on" sh -c "'$CP' pkg repos | grep -q '^on .*baseos ' && '$CP' pkg repos | grep -q '^on .*appstream '"
        # CRB is PowerTools on the 8 releases, and on by default in AlmaLinux 10
        cr=crb
        [ "${VERSION_ID%%.*}" = 8 ] && cr=powertools
        if is $cr off; then
            on $cr
            check "$cr on: dnf lists it enabled" enabled $cr
            back
            check "rollback: byte for byte" same
            on epel
            check "EPEL: $cr turned on first, then the distribution's epel-release installed" sh -c "enabled() { dnf repolist --enabled 2>/dev/null | awk '{print \$1}' | grep -qx \"\$1\"; }; enabled $cr && enabled epel && rpm -q epel-release"
            back
            check "rollback: epel-release removed and $cr off again" sh -c "! rpm -q epel-release && [ \"\$(find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
        else
            check "$cr is on by default here" is $cr on
        fi
    elif [ "$ID" = centos ]; then
        section "CentOS Stream's own"
        check "baseos, appstream and extras-common are on" sh -c "'$CP' pkg repos | grep -q '^on .*baseos ' && '$CP' pkg repos | grep -q '^on .*appstream ' && '$CP' pkg repos | grep -q '^on .*extras-common '"
        check "baseos can't be turned off" sh -c "! '$CP' pkg repo off baseos --yes >/tmp/m.out 2>&1 && grep -q 'needed by the system' /tmp/m.out"
        for r in crb highavailability nfv rt resilientstorage; do
            is $r off || { bad "$r isn't off by default: $(state $r)"; continue; }
            on $r
            check "$r on: dnf lists it enabled" enabled $r
            check "  and reads it" dnf -q makecache --repo=$r
            back
            check "  rollback: byte for byte" same
        done
        on epel
        check "EPEL: crb turned on first, then epel-release installed from extras-common" sh -c "enabled() { dnf repolist --enabled 2>/dev/null | awk '{print \$1}' | grep -qx \"\$1\"; }; enabled crb && enabled epel && rpm -q epel-release"
        if [ "${VERSION_ID%%.*}" = 9 ]; then
            on epel-next
            check "EPEL Next (Stream 9): epel-next-release installed, read by dnf" sh -c "rpm -q epel-next-release && dnf -q makecache --repo=epel-next"
            back
            check "  rollback: epel-next-release removed" sh -c "! rpm -q epel-next-release"
        else
            check "no EPEL Next on Stream ${VERSION_ID%%.*}" sh -c "'$CP' pkg repos | grep -q ' epel-next ' && exit 1 || exit 0"
        fi
        back
        check "rollback: epel-release removed and crb off again, byte for byte" sh -c "! rpm -q epel-release && [ \"\$(find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
    fi
    if [ "${OWN_ONLY:-0}" = 1 ]; then
        echo; echo "passed $pass, failed $fail"; [ "$fail" = 0 ]; exit $?
    fi
    section "third party: every entry offered here added, read by dnf, refreshed, removed and rolled back"
    # dnf reads each section it wrote (repo_gpgcheck=1 ones verify their signed repomd), and the
    # smallest package of the first is signed by the key it names
    dnf_reads() {
        for f in "$@"; do
            for id in $(grep -h '^\[' "$f" | tr -d '[]'); do
                dnf -q -y makecache --repo="$id" >/dev/null 2>&1 || { echo "        dnf can't read [$id]" >&2; return 1; }
            done
        done
        first=$(grep -h '^\[' "$1" | tr -d '[]' | head -1)
        signed_by "$first"
    }
    for r in $(offered); do
        case "$r" in
        epel) cycle "$r" "true" "the distribution's epel-release, signature-checked by dnf" ;;
        *) cycle "$r" dnf_reads "dnf reads every section, and a package of it is signed by that key" ;;
        esac
    done
    if [ "$VERSION_ID" != "${VERSION_ID#8}" ] && is pgdg off; then
        section "the 8 releases: module streams"
        on pgdg
        check "PostgreSQL's repository turned the distribution's postgresql module off" sh -c "dnf -q module list --disabled postgresql 2>/dev/null | grep -q postgresql"
        check "so dnf offers PGDG's server" sh -c "dnf -q repoquery postgresql18-server 2>/dev/null | grep -q postgresql18-server"
        off pgdg
        check "removing it resets the module" sh -c "! dnf -q module list --disabled postgresql 2>/dev/null | grep -q postgresql"
        check "byte for byte after" same
    fi
    section "release series: added with one, read by dnf, moved to another, removed, rolled back"
    series_ver() { dnf -q repoquery --qf '%{version}\n' "$1" 2>/dev/null | grep -qF "$2"; }
    has() { "$CP" pkg repos --json 2>/dev/null | python3 -c "import json,sys; sys.exit('$2' not in next((r['series'] for r in json.load(sys.stdin) if r['id']=='$1'), []))"; }
    has pgdg 16 && series_cycle pgdg 16 17 dnf_reads postgresql@-server
    has mariadb 10.11 && series_cycle mariadb 10.11 11.8 dnf_reads MariaDB-server
    has mysql 9.7 && series_cycle mysql 9.7 8.4 dnf_reads mysql-community-server
    has elastic 8.x && series_cycle elastic 8.x 9.x dnf_reads elasticsearch
    check "byte for byte after" same
    section "keys rpm trusts (upd-repo-keys): rpm checks every package against all of them"
    rkeys() { rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\n' 2>/dev/null | sort; }
    has_grafana() { rpm -q gpg-pubkey --qf '%{SUMMARY}\n' 2>/dev/null | grep -qi grafana; }
    no_grafana() { ! has_grafana; }
    RK=$(rkeys)
    check "as shipped, every key rpm trusts is named: the check passes" kstat pass
    if is grafana off; then
        on grafana
        # what dnf does the first time a package from it is installed
        rpmkeys --import /etc/pki/rpm-gpg/grafana.asc
        check "Grafana's repository added and its key imported: named, the check passes" kstat pass
        off grafana
        check "removing the repository takes its key out of rpm's trust too" no_grafana
        back
        check "rolling the removal back imports the key again" has_grafana
        # the repository's file deleted by hand: its key stays trusted for every package
        cp /etc/yum.repos.d/grafana.repo /tmp/grafana.repo && rm -f /etc/yum.repos.d/grafana.repo
        check "a key no repository names: the check warns" kstat warn
        "$CP" fix upd-repo-keys --yes >/tmp/f.out 2>&1
        check "the fix takes it out of rpm's trust" no_grafana
        check "the check passes" kstat pass
        fixed_back
        check "the fix's rollback imports it again" has_grafana
        # back as it was: the repository's file again, then the catalog removes it (and its key)
        cp /tmp/grafana.repo /etc/yum.repos.d/grafana.repo
        off grafana
        check "rpm's keys and the repository files as they were" sh -c "[ \"\$(rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\n' 2>/dev/null | sort)\" = \"$RK\" ] && [ \"\$(find /etc/yum.repos.d /etc/dnf/repos.override.d /etc/pki/rpm-gpg -type f 2>/dev/null | sort | xargs cat 2>/dev/null | sha256sum)\" = \"$ORIG\" ]"
    fi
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
