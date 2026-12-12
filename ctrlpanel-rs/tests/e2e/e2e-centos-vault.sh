#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The end-of-life CentOS releases (7 and Stream 8, in their quay.io/centos images): their
# mirrors are gone, so the package manager fails until the catalog's vault entry points the
# repositories at vault.centos.org. Then the package manager reads them and installs a package,
# the entry shows on, turning it off puts every .repo file back byte for byte, and so does the
# rollback of turning it on.
#   sh e2e-centos-vault.sh [path to ctrlpanel]
set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
. /etc/os-release
echo "$PRETTY_NAME"
PM=dnf; command -v dnf >/dev/null || PM=yum
snap() { cat /etc/yum.repos.d/*.repo | sha256sum; }
state() { "$CP" pkg repos 2>/dev/null | awk -v id="$1" '$2==id{print $1; f=1} END{if(!f) print "missing"}'; }
ORIG=$(snap)

$PM -q clean all >/dev/null 2>&1
$PM -q makecache >/tmp/mc.txt 2>&1 && bad "the package manager works before the change: nothing to fix" || ok "$PM fails on the dead mirrors: $(grep -m1 -io 'could not resolve host[^;]*\|cannot find a valid baseurl[^.]*\|failed to download metadata[^.]*\|404[^.]*' /tmp/mc.txt)"
s=$(state vault); [ "$s" = off ] && ok "the catalog offers the vault entry (off)" || bad "vault state: $s"
"$CP" pkg repos 2>/dev/null | grep -E " (base|updates|extras|centosplus|baseos|appstream|powertools|extras-common|ha) " | sed 's/^/        /'

"$CP" pkg repo on vault --yes >/tmp/v.out 2>&1 && ok "vault turned on" || { bad "vault on: $(tail -3 /tmp/v.out | tr '\n' ' ')"; }
grep -q "end of life" /tmp/v.out && ok "the preview says the release is past its end of life"
grep -q "makecache" /tmp/v.out && ok "the change was checked with $PM makecache before it was kept"
[ "$(state vault)" = on ] && ok "the vault entry shows on" || bad "vault state after: $(state vault)"
grep -l "#ctrlpanel-was:" /etc/yum.repos.d/*.repo | sed 's/^/        changed /'
# every vault path written, the repositories that are off too, has its metadata there
n=0 miss=""
for u in $(grep -h '^baseurl=https://vault.centos.org/' /etc/yum.repos.d/*.repo | sed 's/^baseurl=//; s/\$basearch/x86_64/g' | sort -u); do
    n=$((n + 1))
    [ "$(curl -s -o /dev/null -w '%{http_code}' "${u%/}/repodata/repomd.xml")" = 200 ] || miss="$miss $u"
done
[ -z "$miss" ] && ok "all $n vault paths written answer (repodata/repomd.xml)" || bad "vault paths missing:$miss"
$PM -q makecache >/dev/null 2>&1 && ok "$PM makecache works on the vault" || bad "$PM makecache still fails"
$PM -y -q install tree >/dev/null 2>&1 && command -v tree >/dev/null && ok "a package installs from the vault (tree)" || bad "tree didn't install"
"$CP" pkg repo off vault --yes >/tmp/v2.out 2>&1 && ok "vault turned off" || bad "vault off: $(tail -3 /tmp/v2.out | tr '\n' ' ')"
[ "$(snap)" = "$ORIG" ] && ok "every .repo file is back byte for byte" || bad "the .repo files differ from the originals"
"$CP" rollback latest --yes >/dev/null 2>&1 && [ "$(state vault)" = on ] && ok "rolling back the off puts the vault back" || bad "rollback of off"
# then the on itself, by its id in the change history
id=$("$CP" history 2>/dev/null | awk '/Turn on vault/ && / applied/ {print $2; exit}')
[ -n "$id" ] && "$CP" rollback "$id" --yes >/dev/null 2>&1
[ "$(snap)" = "$ORIG" ] && ok "rolling back the on: the .repo files are as they were" || bad "after the rollbacks the .repo files differ"

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
