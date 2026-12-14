#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# dnf through ctrlpanel, as root in a booted container of the RHEL family with network access to
# its mirrors: dnf 4 (AlmaLinux 9, RHEL 9) and dnf5 (Fedora 41 on) print different things, and
# dnf5 refuses `--` after install. Search, the dry run behind a preview, install and remove with
# their rollbacks, versionlock holds, pending updates with the security ones flagged, the
# pending-security fix, the automatic-updates fix and its rollback, and a metadata refresh.
# A pending security update is made by putting a package back to the release's version.
#   sh e2e-rpm.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
# the status of one audit check
status() { "$CP" audit --json 2>/dev/null | python3 -c "import json,sys; print(next(c['status'] for c in json.load(sys.stdin)['checks'] if c['id']=='$1'))"; }
if command -v dnf5 >/dev/null && ! command -v dnf-3 >/dev/null; then GEN=dnf5 TIMER=dnf5-automatic.timer; else GEN="dnf 4" TIMER=dnf-automatic-install.timer; fi

section "setup ($(. /etc/os-release; echo "$PRETTY_NAME"), $GEN)"
dnf -y -q remove tree >/dev/null 2>&1
dnf -q versionlock delete tree >/dev/null 2>&1
rm -f /etc/dnf/automatic.conf.d/50-ctrlpanel.conf
systemctl disable --now "$TIMER" >/dev/null 2>&1
[ "$GEN" = "dnf 4" ] && dnf -y -q install python3-dnf-plugin-versionlock >/dev/null 2>&1
# a pending security update: expat as the release shipped it (Fedora's release repository is
# "fedora"; on AlmaLinux the oldest version still in the repositories)
if [ "$GEN" = dnf5 ]; then dnf -y -q downgrade --repo fedora expat >/dev/null 2>&1; else dnf -y -q downgrade expat >/dev/null 2>&1; fi
check "expat has an update waiting" sh -c "dnf -q check-update expat >/dev/null 2>&1; [ \$? = 100 ]"
# expat's update isn't always a security one (Fedora 44's is an enhancement, FEDORA-2026-bc2c2b5273):
# then the first package a pending security advisory names. The package is the word ending in an
# architecture, on dnf 4's three columns and dnf5's five alike.
sec_pkgs() { dnf -q updateinfo list "$1" --security 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i ~ /\.(x86_64|noarch|aarch64|i686)$/) print $i}' | sed -E 's/-[^-]+-[^-]+\.[^.]+$//' | sort -u; }
SEC=$(sec_pkgs --updates)
# none pending (seen on AlmaLinux 10.3: expat's update isn't a security one, and the
# image had every security fix): put back the version before an installed security fix, where the
# repositories still hold it
if [ -z "$SEC" ]; then
    for p in $(sec_pkgs --installed | grep -vxE 'glibc.*|systemd.*|dnf.*|rpm.*|python3.*|openssl.*|kernel.*' | head -8); do
        dnf -y -q downgrade "$p" >/dev/null 2>&1 || continue
        SEC=$(sec_pkgs --updates)
        [ -n "$SEC" ] && break
    done
fi
echo "$SEC" | grep -qx expat && SEC=expat || SEC=$(echo "$SEC" | head -1)
# CentOS Stream's repositories publish no advisories (no updateinfo): nothing is flagged security
ADVISORIES=$(dnf -q updateinfo list --updates 2>/dev/null | grep -c .)
if [ "$ADVISORIES" -gt 0 ]; then
    check "a pending security update to test with (${SEC:-none})" [ -n "$SEC" ]
else
    echo "  skip  no repository here publishes advisories (CentOS Stream): the security-update checks"
fi

section "packages"
check "search finds tree by name" sh -c "'$CP' pkg search tree | grep -q '^tree '"
"$CP" pkg install tree --dry-run >/tmp/r1 2>&1; rc=$?
check "the install preview lists what dnf's dry run would install" sh -c "[ $rc = 0 ] && grep -q 'tree' /tmp/r1 && ! grep -qi 'unknown argument' /tmp/r1"
"$CP" pkg install tree --yes >/tmp/r2 2>&1
check "install" rpm -q tree
"$CP" rollback latest --yes >/tmp/r3 2>&1
check "rollback: removed again" sh -c '! rpm -q tree'
"$CP" pkg install tree --yes >/dev/null 2>&1
"$CP" pkg hold tree --yes >/tmp/r4 2>&1
check "hold: versionlock has it, and the report names it" sh -c "dnf -q versionlock list | grep -q tree && '$CP' report packages | grep 'Held at their version' | grep -qw tree"
"$CP" pkg unhold tree --yes >/tmp/r5 2>&1
check "release the hold" sh -c "! dnf -q versionlock list 2>/dev/null | grep -q tree"
"$CP" pkg remove tree --yes >/tmp/r6 2>&1
check "remove" sh -c '! rpm -q tree'
"$CP" rollback latest --yes >/tmp/r7 2>&1
check "rollback: installed again" rpm -q tree
"$CP" pkg refresh --yes >/tmp/r8 2>&1
check "refresh the metadata" grep -q applied /tmp/r8

section "updates"
if [ -n "$SEC" ]; then
check "the report lists $SEC's update, flagged security" sh -c "'$CP' report packages | grep -E '^\\| *$SEC ' | grep -q security"
"$CP" audit --json 2>/dev/null | python3 -c "import json,sys; c=next(c for c in json.load(sys.stdin)['checks'] if c['id']=='upd-pending-security'); print(c['status']); print(len(c['items'])); print('\n'.join(c['items']))" >/tmp/r9
check "upd-pending-security fails and names $SEC's advisory" sh -c "[ \"\$(sed -n 1p /tmp/r9)\" = fail ] && grep -q '$SEC' /tmp/r9"
check "and counts no header row as an advisory" sh -c "! grep -q '^Name ' /tmp/r9"
before=$(rpm -q "$SEC")
"$CP" fix upd-pending-security --yes >/tmp/r10 2>&1
check "its fix installs the security update" sh -c "[ \"\$(rpm -q $SEC)\" != '$before' ] && dnf -q check-update $SEC >/dev/null 2>&1"
s=$(status upd-pending-security)
if [ "$s" = pass ]; then
    ok "then it passes"
else
    # another security update dnf can't install (Amazon Linux 2023 with ostree: gnupg2-minimal):
    # the fix must say which, and the one it could install is no longer pending
    left=$(dnf -q check-update --security 2>/dev/null | awk 'NF == 3 && $1 ~ /\./ {print $1}' | tr '\n' ' ')
    check "then $SEC isn't pending, and the fix named what dnf skipped ($left)" sh -c "grep -q \"dnf skipped security updates it couldn't install\" /tmp/r10 && dnf -q check-update --security $SEC >/dev/null 2>&1 && ! echo '$left' | grep -qw '$SEC'"
fi
fi

section "automatic updates ($TIMER)"
s=$(status upd-auto)
check "upd-auto fails before ($s)" [ "$s" = fail ]
"$CP" fix upd-auto --yes >/tmp/r11 2>&1; rc=$?
check "its fix applies" sh -c "[ $rc = 0 ] && grep -q applied /tmp/r11"
check "the timer is enabled and running" sh -c "systemctl is-enabled -q $TIMER && systemctl is-active -q $TIMER"
if [ "$GEN" = dnf5 ]; then
    check "the drop-in applies security updates" sh -c "grep -qx 'apply_updates = yes' /etc/dnf/automatic.conf.d/50-ctrlpanel.conf && grep -qx 'upgrade_type = security' /etc/dnf/automatic.conf.d/50-ctrlpanel.conf"
fi
s=$(status upd-auto)
check "upd-auto passes ($s)" [ "$s" = pass ]
"$CP" rollback latest --yes >/tmp/r12 2>&1
check "rollback: the timer off again" sh -c "! systemctl is-enabled -q $TIMER && ! systemctl is-active -q $TIMER"
[ "$GEN" = dnf5 ] && check "and the drop-in gone" sh -c "[ ! -e /etc/dnf/automatic.conf.d/50-ctrlpanel.conf ]"

dnf -y -q remove tree >/dev/null 2>&1
echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
