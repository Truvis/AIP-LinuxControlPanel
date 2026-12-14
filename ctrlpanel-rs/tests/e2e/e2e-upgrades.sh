#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Package upgrades through the panel, as root in a sweep container (Debian/Ubuntu, the RHEL
# family and Fedora, Arch). A local HTTP repository plays the mirror, so each case happens for
# certain:
#   - stale lists: the client reads the mirror's index, then the mirror replaces lab-conf 2.0 with
#     2.1 and deletes 2.0. A plain `apt-get upgrade` (or dnf with cached metadata) asks for 2.0 and
#     gets 404, as a server did in the field; `ctrlpanel pkg upgrade` refreshes first and works.
#   - a changed configuration file (lab-conf ships a new /etc/lab-conf.conf, the local one was
#     edited): kept, with the package's next to it, and no prompt to hang on.
#   - another package manager holding the dpkg lock: the upgrade waits for it.
#   - kept back: lab-pkg 2.0 needs lab-old removed: an upgrade leaves it, the preview says why, a
#     full upgrade (dist-upgrade) removes lab-old and the preview says so first.
#   - held (apt-mark hold), phased (Phased-Update-Percentage: 0, apt 2.7.11+), an interrupted dpkg
#     (a journal entry in /var/lib/dpkg/updates): previews and the repair.
#   - security only (unattended-upgrade, dnf --security), nothing left to do.
#   bash e2e-upgrades.sh [path to ctrlpanel]
set -u
# docker exec runs with umask 0: dpkg-deb refuses a 0777 control directory
umask 022
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
. /etc/os-release
echo "$PRETTY_NAME"
R=/srv/labrepo
PORT=8088
mkdir -p $R
(cd $R && setsid nohup python3 -m http.server $PORT --bind 127.0.0.1 >/tmp/labrepo.log 2>&1 &)
for _ in $(seq 50); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $PORT), 1)" 2>/dev/null && break; sleep 0.2; done

# --------------------------------------------------------------------------------- Debian
deb_pkg() { # name version "Depends: ..." conffile-content
    local d=/tmp/build/$1-$2
    rm -rf "$d" && mkdir -p "$d/DEBIAN" "$d/etc"
    { echo "Package: $1"; echo "Version: $2"; echo "Architecture: all"; echo "Maintainer: lab <lab@example.invalid>"
      [ -n "$3" ] && echo "$3"; echo "Description: ctrlpanel upgrade lab package"; } >"$d/DEBIAN/control"
    if [ -n "${4:-}" ]; then echo "$4" >"$d/etc/$1.conf"; echo "/etc/$1.conf" >"$d/DEBIAN/conffiles"; fi
    # a file of its own: dpkg drops a package with no files as "completely replaced" when
    # another is installed
    mkdir -p "$d/usr/share/$1" && echo "$2" >"$d/usr/share/$1/version"
    dpkg-deb -Zgzip --build "$d" "$R/${1}_${2}_all.deb" >/dev/null
}
deb_index() { # the mirror's Packages file, from the .debs it holds now (no dpkg-dev needed)
    : >$R/Packages
    for f in $R/*.deb; do
        dpkg-deb -f "$f" >>$R/Packages
        { echo "Filename: ./$(basename "$f")"; echo "Size: $(stat -c %s "$f")"; echo "SHA256: $(sha256sum "$f" | cut -d' ' -f1)"; echo; } >>$R/Packages
    done
}
apt_ver() { dpkg-query -W -f '${Version}' "$1" 2>/dev/null; }

deb() {
    export DEBIAN_FRONTEND=noninteractive
    # container images keep the lists compressed: plain files, so this test can read them
    rm -f /etc/apt/apt.conf.d/docker-gzip-indexes
    apt-get install -y -q python3 >/dev/null 2>&1
    # what an earlier run left
    dpkg --purge lab-conf lab-pkg lab-new lab-phase lab-old >/dev/null 2>&1
    rm -rf /etc/lab-conf.conf* /etc/apt/sources.list.d/lab.list /var/lib/dpkg/updates/0000 /tmp/build /tmp/old $R/*
    # installed: lab-conf 1.0 (its conffile then edited), lab-old 1.0, lab-pkg 1.0, lab-phase 1.0
    mkdir -p /tmp/build /tmp/old
    deb_pkg lab-conf 1.0 "" "setting = shipped-1.0"
    deb_pkg lab-old 1.0 ""
    deb_pkg lab-pkg 1.0 ""
    deb_pkg lab-phase 1.0 ""
    dpkg -i $R/*.deb >/dev/null && ok "lab packages 1.0 installed" || { bad "lab packages didn't install"; return; }
    mv $R/*.deb /tmp/old/
    echo "setting = edited-here" >/etc/lab-conf.conf
    # the mirror: lab-conf 2.0 (a new conffile), lab-pkg 2.0 (needs lab-new and breaks lab-old),
    # lab-new 1.0, lab-phase 2.0 (phased at 0%)
    deb_pkg lab-conf 2.0 "" "setting = shipped-2.0"
    deb_pkg lab-pkg 2.0 "Depends: lab-new
Breaks: lab-old"
    deb_pkg lab-new 1.0 ""
    deb_pkg lab-phase 2.0 ""
    deb_index
    python3 - $R/Packages <<'EOF'
import sys
p = sys.argv[1]
t = open(p).read().split("\n\n")
open(p, "w").write("\n\n".join(s + "\nPhased-Update-Percentage: 0" if s.startswith("Package: lab-phase\n") and "Version: 2.0" in s else s for s in t))
EOF
    echo "deb [trusted=yes] http://127.0.0.1:$PORT ./" >/etc/apt/sources.list.d/lab.list
    rm -rf /var/lib/apt/lists/* && apt-get update -q >/dev/null 2>&1 && ok "the client read the mirror (lab-conf 2.0 on offer)" || bad "apt-get update failed"

    # previews (dry runs read the cached lists)
    "$CP" pkg upgrade --dry-run >/tmp/p.txt 2>&1
    grep -q "Upgrade all packages (" /tmp/p.txt && ok "the preview counts what an upgrade installs: $(grep -o 'Upgrade all packages ([0-9]* packages)' /tmp/p.txt)" || bad "preview: $(head -5 /tmp/p.txt | tr '\n' ' ')"
    grep -q "kept back: .*lab-pkg" /tmp/p.txt && ok "it says lab-pkg is kept back and a full upgrade can install it" || bad "kept back not explained: $(grep -i kept /tmp/p.txt)"
    grep -q "apt-get update" /tmp/p.txt && ok "the plan refreshes the lists first" || bad "no refresh step"
    grep -q "force-confold" /tmp/p.txt && grep -q "DPkg::Lock::Timeout" /tmp/p.txt && ok "it keeps changed configuration files and waits for the dpkg lock" || bad "missing apt options"
    if dpkg --compare-versions "$(apt_ver apt)" ge 2.7.11; then
        grep -q "phased rollout.*lab-phase" /tmp/p.txt && ok "lab-phase is shown as deferred by phasing" || bad "phasing not shown: $(grep -i phas /tmp/p.txt)"
    fi
    "$CP" pkg upgrade full --dry-run >/tmp/f.txt 2>&1
    # apt's 3.0 solver (Ubuntu 26.04's default) won't remove lab-old, installed by hand, to
    # upgrade lab-pkg, even in a dist-upgrade; the classic solver does
    SOLVER3=0; apt-config dump APT::Solver | grep -qx 'APT::Solver "3.0";' && SOLVER3=1
    if [ $SOLVER3 = 1 ]; then
        grep -q "kept back even by a full upgrade: installing them removes lab-old, installed by hand, which apt's 3.0 solver won't remove" /tmp/f.txt && grep -q "ctrlpanel pkg install NAME" /tmp/f.txt &&
            ok "the full upgrade's preview says apt's 3.0 solver keeps lab-pkg back for lab-old, and how to install it" || bad "full preview (3.0 solver): $(grep -iE 'kept|remov' /tmp/f.txt | tr '\n' ' ')"
    else
        grep -q "REMOVES 1 packages: lab-old" /tmp/f.txt && ok "the full upgrade's preview says it removes lab-old" || bad "full preview: $(grep -iE 'remov|Full' /tmp/f.txt | tr '\n' ' ')"
    fi
    "$CP" pkg install lab-pkg --dry-run >/tmp/i.txt 2>&1
    grep -q "REMOVES 1 package(s) to make room (they conflict with it): lab-old" /tmp/i.txt && ok "installing lab-pkg by name: the preview says it removes lab-old" || bad "install preview: $(grep -iE 'remov|install' /tmp/i.txt | tr '\n' ' ')"
    grep -q "dist-upgrade" /tmp/f.txt && ok "a full upgrade is apt-get dist-upgrade" || bad "full: no dist-upgrade"
    apt-mark hold lab-conf >/dev/null
    "$CP" pkg upgrade --dry-run >/tmp/h.txt 2>&1
    grep -q "held .*lab-conf" /tmp/h.txt && ok "a held package is named as held" || bad "hold not shown: $(grep -i held /tmp/h.txt)"
    apt-mark unhold lab-conf >/dev/null

    # an interrupted install: dpkg's journal holds an entry
    mkdir -p /var/lib/dpkg/updates
    dpkg-query -s lab-old | sed '/^$/q' >/var/lib/dpkg/updates/0000
    apt-get check 2>&1 | grep -q "dpkg was interrupted" && ok "apt refuses: dpkg was interrupted" || bad "the journal entry didn't interrupt apt"
    "$CP" pkg upgrade --dry-run 2>&1 | grep -q "dpkg --force-confdef --force-confold --configure -a" && ok "the upgrade plan repairs it first" || bad "no repair step in the upgrade plan"
    "$CP" pkg repair --yes >/tmp/r.txt 2>&1 && ok "pkg repair ran" || bad "repair: $(tail -3 /tmp/r.txt | tr '\n' ' ')"
    ls /var/lib/dpkg/updates | grep -q . && bad "the journal is still dirty" || ok "dpkg's journal is clean again"

    # security only, through unattended-upgrade
    apt-get install -y -q unattended-upgrades >/dev/null 2>&1
    if command -v unattended-upgrade >/dev/null; then
        n=$(apt list --upgradable 2>/dev/null | grep -c -- "-security")
        if [ "$n" -gt 0 ]; then
            "$CP" pkg upgrade security --yes >/tmp/s.txt 2>&1 && ok "security updates installed ($n pending before)" || bad "security: $(tail -3 /tmp/s.txt | tr '\n' ' ')"
            m=$(apt list --upgradable 2>/dev/null | grep -c -- "-security")
            [ "$m" -lt "$n" ] && ok "security updates pending: $n before, $m after" || bad "security updates pending: $n before, $m after"
        else
            "$CP" pkg upgrade security --yes 2>&1 | grep -q "no security updates are pending" && ok "no security updates: said so" || bad "security with none pending"
        fi
    fi

    # the mirror moves on: lab-conf 2.0 is replaced by 2.1 and deleted; the client's lists are stale
    rm -f $R/lab-conf_2.0_all.deb
    deb_pkg lab-conf 2.1 "" "setting = shipped-2.1"
    deb_index
    apt-get -y -o Dpkg::Options::=--force-confold --with-new-pkgs upgrade >/tmp/old.txt 2>&1
    grep -q "Failed to fetch.*lab-conf_2.0_all.deb  404" /tmp/old.txt && ok "reproduced: the old way (no refresh) fails with 404 on lab-conf 2.0" || bad "no 404 reproduced: $(grep -E '^E:' /tmp/old.txt | head -2 | tr '\n' ' ')"
    [ "$(apt_ver lab-conf)" = 1.0 ] && ok "and nothing was installed" || bad "lab-conf is $(apt_ver lab-conf)"

    # another package manager holds the dpkg lock for 25 seconds
    python3 -c "
import fcntl, time
f = open('/var/lib/dpkg/lock-frontend', 'w')
fcntl.lockf(f, fcntl.LOCK_EX)
time.sleep(25)" &
    sleep 1
    t0=$(date +%s)
    "$CP" pkg upgrade --yes >/tmp/u.txt 2>&1 && ok "ctrlpanel pkg upgrade worked on the stale lists" || bad "upgrade: $(grep -iE 'error|failed|E:' /tmp/u.txt | head -3 | tr '\n' ' ')"
    t=$(($(date +%s) - t0))
    [ "$t" -ge 20 ] && ok "it waited for the dpkg lock (${t}s)" || bad "it didn't wait for the lock (${t}s)"
    wait
    [ "$(apt_ver lab-conf)" = 2.1 ] && ok "lab-conf is 2.1 (refreshed first)" || bad "lab-conf is $(apt_ver lab-conf)"
    grep -q "edited-here" /etc/lab-conf.conf && ok "the edited configuration file was kept" || bad "/etc/lab-conf.conf: $(cat /etc/lab-conf.conf)"
    [ -f /etc/lab-conf.conf.dpkg-dist ] && ok "the package's new one is next to it (.dpkg-dist)" || bad "no .dpkg-dist"
    [ "$(apt_ver lab-pkg)" = 1.0 ] && [ -n "$(apt_ver lab-old)" ] && ok "lab-pkg kept back, lab-old still installed" || bad "lab-pkg $(apt_ver lab-pkg), lab-old '$(apt_ver lab-old)'"
    [ -z "$(apt list --upgradable 2>/dev/null | grep -- -security)" ] && ok "no archive security updates left" || bad "archive security updates left"

    # the full upgrade
    "$CP" pkg upgrade full --yes >/tmp/d.txt 2>&1 && ok "full upgrade ran" || bad "full: $(grep -iE 'error|E:' /tmp/d.txt | head -3 | tr '\n' ' ')"
    if [ $SOLVER3 = 1 ]; then
        [ "$(apt_ver lab-pkg)" = 1.0 ] && [ -n "$(apt_ver lab-old)" ] && ok "apt's 3.0 solver kept lab-pkg back, as the preview said" || bad "3.0 solver: lab-pkg $(apt_ver lab-pkg), lab-old '$(apt_ver lab-old)'"
        "$CP" pkg install lab-pkg --yes >/tmp/i2.txt 2>&1 && ok "installed by name, as the preview offered" || bad "pkg install lab-pkg: $(grep -iE 'error|E:' /tmp/i2.txt | head -3 | tr '\n' ' ')"
    fi
    [ "$(apt_ver lab-pkg)" = 2.0 ] && [ -n "$(apt_ver lab-new)" ] && ok "lab-pkg 2.0 and lab-new installed" || bad "lab-pkg $(apt_ver lab-pkg), lab-new '$(apt_ver lab-new)'"
    dpkg-query -W -f '${Status}' lab-old 2>/dev/null | grep -q "^install ok installed" && bad "lab-old still installed" || ok "lab-old removed"
    "$CP" pkg upgrade --yes >/tmp/n.txt 2>&1
    rc=$?
    { [ $rc = 0 ] && grep -qE "everything is up to date|nothing to install now" /tmp/n.txt; } && ok "nothing left: \"$(head -1 /tmp/n.txt | cut -c1-90)\"" || bad "nothing-to-do run: rc $rc: $(head -2 /tmp/n.txt | tr '\n' ' ')"
    rm -f /etc/apt/sources.list.d/lab.list /etc/lab-conf.conf.dpkg-dist
    dpkg --purge lab-conf lab-pkg lab-new lab-phase lab-old >/dev/null 2>&1
}

# --------------------------------------------------------------------------------- RPM
rpm_pkg() { # name version
    mkdir -p /tmp/rpmb/SPECS /tmp/rpmb/RPMS
    cat >/tmp/rpmb/SPECS/$1.spec <<EOF
Name: $1
Version: $2
Release: 1
Summary: ctrlpanel upgrade lab package
License: MIT
BuildArch: noarch
%description
lab
%files
EOF
    rpmbuild -bb --define "_topdir /tmp/rpmb" /tmp/rpmb/SPECS/$1.spec >/dev/null 2>&1
    cp /tmp/rpmb/RPMS/noarch/$1-$2-1.noarch.rpm $R/
}
rpm_ver() { rpm -q --qf '%{VERSION}' "$1" 2>/dev/null; }

rpmfam() {
    PM=dnf; command -v dnf >/dev/null || PM=yum
    rpm -e lab-conf >/dev/null 2>&1
    rm -rf $R/* /etc/yum.repos.d/lab.repo /tmp/rpmb
    $PM -y -q install rpm-build createrepo_c >/dev/null 2>&1 || $PM -y -q install rpm-build createrepo >/dev/null 2>&1
    command -v rpmbuild >/dev/null && command -v createrepo_c >/dev/null || { bad "rpm-build or createrepo_c missing"; return; }
    rpm_pkg lab-conf 1.0
    rpm -i $R/lab-conf-1.0-1.noarch.rpm && ok "lab-conf 1.0 installed" || bad "lab-conf 1.0"
    rm -f $R/*.rpm
    rpm_pkg lab-conf 2.0
    createrepo_c -q $R
    printf '[lab]\nname=lab\nbaseurl=http://127.0.0.1:%s/\nenabled=1\ngpgcheck=0\nmetadata_expire=1d\n' $PORT >/etc/yum.repos.d/lab.repo
    $PM -q makecache >/dev/null 2>&1 && ok "the client read the mirror (lab-conf 2.0 on offer)" || bad "makecache"

    "$CP" pkg upgrade --dry-run >/tmp/p.txt 2>&1
    grep -qE "Upgrade all packages \([0-9]+ packages\)" /tmp/p.txt && ok "the preview counts: $(grep -oE 'Upgrade all packages \([0-9]+ packages\)' /tmp/p.txt)" || bad "preview: $(head -4 /tmp/p.txt | tr '\n' ' ')"
    [ "$PM" = dnf ] && { grep -q -- "--refresh" /tmp/p.txt && ok "the upgrade refreshes the metadata (--refresh)" || bad "no --refresh"; }
    "$CP" pkg upgrade full --dry-run >/tmp/f.txt 2>&1
    grep -q "distro-sync" /tmp/f.txt && ok "a full upgrade is distro-sync" || bad "full: $(head -3 /tmp/f.txt | tr '\n' ' ')"
    "$CP" pkg upgrade security --dry-run >/tmp/s.txt 2>&1
    grep -qE "Install security updates \(|everything is up to date" /tmp/s.txt && ok "security preview: $(grep -oE 'Install security updates \([0-9]+ packages\)|everything is up to date' /tmp/s.txt | head -1)" || bad "security preview: $(head -3 /tmp/s.txt | tr '\n' ' ')"

    # the mirror replaces lab-conf 2.0 with 2.1; the client's metadata is cached for a day
    rm -f $R/lab-conf-2.0-1.noarch.rpm
    rpm_pkg lab-conf 2.1
    createrepo_c -q --update $R 2>/dev/null || createrepo_c -q $R
    $PM -y upgrade lab-conf >/tmp/old.txt 2>&1
    { grep -qiE "404|All mirrors were tried|Cannot download|No more mirrors" /tmp/old.txt && [ "$(rpm_ver lab-conf)" = 1.0 ]; } && ok "reproduced: with cached metadata, $PM asks for the deleted 2.0 and fails" || bad "no stale failure: $(grep -iE 'error|404' /tmp/old.txt | head -2 | tr '\n' ' ') (lab-conf $(rpm_ver lab-conf))"
    "$CP" pkg upgrade --yes >/tmp/u.txt 2>&1 && ok "ctrlpanel pkg upgrade worked" || bad "upgrade: $(grep -iE 'error|fail' /tmp/u.txt | head -3 | tr '\n' ' ')"
    [ "$(rpm_ver lab-conf)" = 2.1 ] && ok "lab-conf is 2.1 (metadata refreshed first)" || bad "lab-conf is $(rpm_ver lab-conf)"
    "$CP" pkg upgrade --yes >/tmp/n.txt 2>&1
    rc=$?
    { [ $rc = 0 ] && grep -q "everything is up to date" /tmp/n.txt; } && ok "nothing left: said so, exit 0" || bad "nothing-to-do run: rc $rc: $(head -2 /tmp/n.txt | tr '\n' ' ')"
    rm -f /etc/yum.repos.d/lab.repo
    rpm -e lab-conf >/dev/null 2>&1
}

# --------------------------------------------------------------------------------- Arch
arch() {
    # checkupdates needs fakeroot, which pacman-contrib only suggests
    pacman -S --needed --noconfirm fakeroot >/dev/null 2>&1
    n=$(checkupdates 2>/dev/null | wc -l)
    "$CP" pkg upgrade --dry-run >/tmp/p.txt 2>&1
    if [ "$n" -gt 0 ]; then
        grep -q "archlinux-keyring" /tmp/p.txt && grep -q "pacman -Su" /tmp/p.txt && ok "the keyring first, then -Su" || bad "plan: $(head -6 /tmp/p.txt | tr '\n' ' ')"
        grep -q "($n packages)" /tmp/p.txt && ok "the preview counts $n updates" || bad "count: $(grep -o '([0-9]* packages)' /tmp/p.txt)"
        "$CP" pkg upgrade --yes >/tmp/u.txt 2>&1 && ok "upgraded" || bad "upgrade: $(grep -iE 'error' /tmp/u.txt | head -3 | tr '\n' ' ')"
    fi
    "$CP" pkg upgrade --yes 2>&1 | grep -q "everything is up to date" && ok "nothing left: said so" || bad "nothing-to-do run"
    "$CP" pkg upgrade security --dry-run 2>&1 | grep -q "full upgrades only" && ok "security-only: Arch has full upgrades only" || bad "arch security message"
}

if command -v apt-get >/dev/null; then deb; elif command -v pacman >/dev/null; then arch; else rpmfam; fi
pkill -f "[h]ttp.server $PORT" 2>/dev/null
echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
