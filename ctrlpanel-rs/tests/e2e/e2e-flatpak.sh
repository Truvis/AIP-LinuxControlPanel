#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Flatpak through `ctrlpanel flatpak`, as root in a booted container with flatpak and ostree
# installed: a remote added and deleted (and brought back by its rollback), an app installed and
# removed (each rolled back), the refusals (an unsigned remote over the network, a remote in use,
# a runtime an app needs), and what an unprivileged user may do.
# The repository is built here and is tiny: an app and a runtime made by hand (a runtime's build
# directory needs an SDK to start from, so it is committed with ostree, with the metadata flatpak
# reads in xa.metadata). Nothing is downloaded.
#   sh e2e-flatpak.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
# installed APP: whether flatpak lists it (app or runtime)
installed() { flatpak list --columns=application | grep -qx "$1"; }
remote() { flatpak remotes --columns=name | grep -qx "$1"; }
# ostree refuses world-writable content, and containers often run with umask 0
umask 022

section "setup: a local repository with an app and its runtime (flatpak $(flatpak --version | cut -d' ' -f2))"
R=/srv/fp
for a in org.ctrlpanel.Test.Hello org.ctrlpanel.Test.Platform; do flatpak uninstall --system -y --noninteractive "$a" >/dev/null 2>&1; done
flatpak remote-delete --system --force ctest >/dev/null 2>&1
rm -rf $R && mkdir -p $R/app/files/bin $R/rt/files/bin
printf '[Runtime]\nname=org.ctrlpanel.Test.Platform\nruntime=org.ctrlpanel.Test.Platform/x86_64/1\nsdk=org.ctrlpanel.Test.Platform/x86_64/1\n' > $R/rt/metadata
echo test > $R/rt/files/bin/README
printf '[Application]\nname=org.ctrlpanel.Test.Hello\nruntime=org.ctrlpanel.Test.Platform/x86_64/1\nsdk=org.ctrlpanel.Test.Platform/x86_64/1\ncommand=hello\n' > $R/app/metadata
printf '#!/bin/sh\necho hello\n' > $R/app/files/bin/hello
chmod 755 $R/app/files/bin/hello
ostree init --repo=$R/repo --mode=archive-z2 >/dev/null
# the metadata byte for byte, trailing newline included (flatpak compares the two)
m="$(cat $R/rt/metadata; echo x)"; m="${m%x}"
ostree commit --repo=$R/repo --branch=runtime/org.ctrlpanel.Test.Platform/x86_64/1 --canonical-permissions --subject="test runtime" --add-metadata-string=xa.metadata="$m" $R/rt >/dev/null
flatpak build-finish $R/app --command=hello >/dev/null 2>&1
flatpak build-export $R/repo $R/app stable >/dev/null 2>&1
flatpak build-update-repo --title="ctrlpanel test" $R/repo >/dev/null 2>&1
check "the repository is there" test -f $R/repo/summary

section "remotes"
"$CP" flatpak remote-add evil https://example.org/repo unsigned --yes >/tmp/f1 2>&1; rc=$?
check "unsigned over the network: refused, exit 1" sh -c "[ $rc = 1 ] && grep -q local /tmp/f1 && ! flatpak remotes --columns=name | grep -qx evil"
"$CP" flatpak remote-add '--gpg-import=/etc/shadow' /srv --yes >/tmp/f2 2>&1; rc=$?
check "a name that is an option: refused" [ $rc = 1 ]
"$CP" flatpak remote-add flathub --dry-run >/tmp/f3 2>&1; rc=$?
# Arch's flatpak package ships Flathub (/usr/share/flatpak/remotes.d), which flatpak adds itself
if flatpak remotes --system --columns=name | grep -qx flathub; then
    check "remote-add flathub where it is already there (Arch ships it): refused, saying so" sh -c "[ $rc = 1 ] && grep -q 'already a remote called flathub' /tmp/f3"
else
    check "remote-add flathub alone: Flathub's own .flatpakrepo (dry run)" grep -q 'https://flathub.org/repo/flathub.flatpakrepo' /tmp/f3
fi
"$CP" flatpak remote-add ctest $R/repo unsigned --yes >/tmp/f4 2>&1
check "a local repository, unsigned: added" remote ctest
check "listed as system, unsigned" sh -c "'$CP' flatpak | grep -q 'ctest .*system (unsigned)'"
check "its apps are listed" sh -c "'$CP' flatpak available ctest | grep -q org.ctrlpanel.Test.Hello"
check "JSON" sh -c "'$CP' flatpak --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert any(r[\"name\"]==\"ctest\" and r[\"unsigned\"] for r in d[\"remotes\"])'"

section "apps"
"$CP" flatpak install ctest org.ctrlpanel.Test.Hello --yes >/tmp/f5 2>&1
check "install: the app and its runtime" sh -c "flatpak list --columns=application | grep -qx org.ctrlpanel.Test.Hello && flatpak list --columns=application | grep -qx org.ctrlpanel.Test.Platform"
"$CP" flatpak install ctest org.ctrlpanel.Test.Hello --yes >/tmp/f6 2>&1; rc=$?
check "installed again: refused" sh -c "[ $rc = 1 ] && grep -q 'already installed' /tmp/f6"
"$CP" flatpak remote-delete ctest --yes >/tmp/f7 2>&1; rc=$?
check "delete the remote it came from: refused, it is named" sh -c "[ $rc = 1 ] && grep -q org.ctrlpanel.Test.Hello /tmp/f7 && flatpak remotes --columns=name | grep -qx ctest"
"$CP" flatpak remove org.ctrlpanel.Test.Platform --yes >/tmp/f8 2>&1; rc=$?
check "remove the runtime the app needs: refused, the app is named" sh -c "[ $rc = 1 ] && grep -q 'needed by org.ctrlpanel.Test.Hello' /tmp/f8"
"$CP" rollback latest --yes >/tmp/f9 2>&1
check "rollback of the install: the app is gone" sh -c "! flatpak list --columns=application | grep -qx org.ctrlpanel.Test.Hello"
check "the runtime stays (unused)" installed org.ctrlpanel.Test.Platform
"$CP" flatpak unused --yes >/tmp/f10 2>&1
check "unused: the runtime is removed" sh -c "! flatpak list --columns=application | grep -qx org.ctrlpanel.Test.Platform"
"$CP" flatpak install ctest org.ctrlpanel.Test.Hello stable --yes >/tmp/f11 2>&1
check "install with a branch" installed org.ctrlpanel.Test.Hello
"$CP" flatpak remove org.ctrlpanel.Test.Hello --yes >/tmp/f12 2>&1
check "remove" sh -c "! flatpak list --columns=application | grep -qx org.ctrlpanel.Test.Hello"
"$CP" rollback latest --yes >/tmp/f13 2>&1
check "rollback of the removal: installed again from its remote" installed org.ctrlpanel.Test.Hello
"$CP" flatpak update --yes >/tmp/f14 2>&1; rc=$?
check "update: runs (nothing to update)" [ $rc = 0 ]

section "deleting a remote, and its rollback"
"$CP" flatpak remove org.ctrlpanel.Test.Hello --yes >/dev/null 2>&1
"$CP" flatpak unused --yes >/dev/null 2>&1
cp /var/lib/flatpak/repo/config /tmp/config.before
"$CP" flatpak remote-delete ctest --yes >/tmp/f15 2>&1
check "deleted" sh -c "! flatpak remotes --columns=name | grep -qx ctest"
"$CP" rollback latest --yes >/tmp/f16 2>&1
check "rollback: the remote is back, configuration byte for byte" sh -c "flatpak remotes --columns=name | grep -qx ctest && cmp -s /var/lib/flatpak/repo/config /tmp/config.before"
check "and it works: its apps are listed" sh -c "'$CP' flatpak available ctest | grep -q org.ctrlpanel.Test.Hello"

section "an unprivileged user"
if command -v setpriv >/dev/null; then
    as_nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; }
    check "nobody can list" sh -c "cd / && HOME=/tmp setpriv --reuid=65534 --regid=65534 --clear-groups '$CP' flatpak | grep -q ctest"
    as_nobody "$CP" flatpak remote-delete ctest --yes >/tmp/f17 2>&1; rc=$?
    check "nobody can't change anything" sh -c "[ $rc = 1 ] && grep -q 'needs root' /tmp/f17 && flatpak remotes --columns=name | grep -qx ctest"
fi

"$CP" flatpak remote-delete ctest --yes >/dev/null 2>&1
echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
