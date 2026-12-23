#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Check that every script in the tree parses: the packaging scripts as POSIX sh (dash where there
# is one, since bash accepts more), the test scripts with the shell they name, the Python files,
# the sudoers example, and that the Arch install file is the one pkgbuild-bin.sh writes. Runs
# nothing. The test workflow calls it; run it by hand before a release.
#
#   sh packaging/check-scripts.sh

set -eu
top=$(cd "$(dirname "$0")/.." && pwd)
cd "$top"
posix=sh
if command -v dash >/dev/null 2>&1; then posix=dash; fi
bad=0 n=0
check() { # check FILE COMMAND...: the command, given the file, must succeed
    f=$1
    shift
    n=$((n + 1))
    if ! "$@" "$f"; then echo "check-scripts: $f doesn't parse" >&2; bad=1; fi
}
for f in packaging/*.sh packaging/*/*.sh packaging/arch/ctrlpanel.install; do check "$f" "$posix" -n; done
for f in tests/e2e/*.sh; do
    # the interpreter its first line names; bash for one without a first line
    case $(head -n 1 "$f") in *bash*) check "$f" bash -n ;; '#!'*) check "$f" "$posix" -n ;; *) check "$f" bash -n ;; esac
done
check packaging/arch/PKGBUILD bash -n
for f in packaging/*.py docs/*.py tests/e2e/*.py tests/e2e/*/*.py; do
    check "$f" python3 -c 'import ast, sys; ast.parse(open(sys.argv[1], "rb").read(), sys.argv[1])'
done
if command -v visudo >/dev/null 2>&1; then check packaging/examples/sudoers-ctrlpanel-audit visudo -cqf; fi
if ! sh packaging/repo/pkgbuild-bin.sh --install | cmp -s - packaging/arch/ctrlpanel.install; then
    echo "check-scripts: packaging/arch/ctrlpanel.install and pkgbuild-bin.sh --install differ" >&2
    bad=1
fi
[ "$bad" = 0 ] && echo "check-scripts: $n files parse"
exit "$bad"
