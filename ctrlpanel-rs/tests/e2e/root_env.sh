#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# As root, ctrlpanel must not run programs from a PATH or interpreter paths kept from a user
# (su without -, sudo -E): a planted nft and systemctl early in PATH, and a planted Python module
# on PYTHONPATH, must never run. Run as root, from ctrlpanel-rs/:
#
#   sh tests/e2e/root_env.sh target/release/ctrlpanel
set -u
bin=${1:-target/release/ctrlpanel}
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
for p in nft systemctl iptables ufw firewall-cmd; do
    printf '#!/bin/sh\ntouch %s/RAN-%s\n' "$dir" "$p" > "$dir/$p"
    chmod 755 "$dir/$p"
done
# a module a root Python tool would import first if PYTHONPATH were kept
printf 'open("%s/RAN-python", "w").close()\n' "$dir" > "$dir/sitecustomize.py"
PATH="$dir:$PATH" PYTHONPATH="$dir" "$bin" fw status > /dev/null 2>&1
PATH="$dir:$PATH" PYTHONPATH="$dir" "$bin" startup --json > /dev/null 2>&1
if ls "$dir"/RAN-* > /dev/null 2>&1; then
    echo "FAIL: planted programs ran as root: $(cd "$dir" && ls RAN-* | tr '\n' ' ')"
    exit 1
fi
echo "ok: nothing planted in PATH or PYTHONPATH ran"
