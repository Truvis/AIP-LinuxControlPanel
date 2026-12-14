#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Tuning on a real kernel, as root (a VM: a container shows its host's kernel): what this
# distribution's kernel has that the kernel's documentation doesn't (tune check), every setting
# with choices previewed at its value now, a value typed in that isn't a choice, and a change
# made and rolled back for a few settings that are safe to change, checked in /proc/sys and in
# the sysctl.d file.
#   bash e2e-tuning.sh BINARY
set -u
BIN=$1
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $*"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $*"; }
has() { if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else bad "$3: no '$2' in: $(printf '%s' "$1" | tail -4)"; fi; }
section() { echo; echo "== $1"; }
. /etc/os-release
echo "== $PRETTY_NAME, kernel $(uname -r)"
FILE=/etc/sysctl.d/99-zzz-ctrlpanel-custom.conf
now() { cat "/proc/sys/$(echo "$1" | tr . /)" 2>/dev/null; }

section "tune check: values this kernel has that the panel doesn't offer or describe"
out=$("$BIN" tune check 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
if [ $rc = 0 ]; then ok "every value here is described (exit 0)"; else bad "tune check exit $rc: a value has no description"; fi
j=$("$BIN" tune check --json 2>/dev/null)
if printf '%s' "$j" | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null; then ok "  --json parses"; else bad "  --json: $(printf '%s' "$j" | head -2)"; fi

section "every setting with choices: its value now previews cleanly"
n=0 badn=0
while IFS=$'\t' read -r id value; do
    n=$((n + 1))
    p=$("$BIN" --dry-run tune set "$id" "$value" 2>&1) || { badn=$((badn + 1)); echo "     $id = $value: $(printf '%s' "$p" | tail -1)"; }
done < <("$BIN" tune --json | python3 -c 'import json,sys
for r in json.load(sys.stdin):
    if r["value"] is not None and r["choices"] and ":" not in r["id"]:
        print(r["id"] + "\t" + r["value"])')
if [ $n -gt 10 ] && [ $badn = 0 ]; then ok "$n settings previewed at their value"; else bad "$badn of $n settings didn't preview at their own value"; fi

section "a value typed in that isn't a choice"
p=$("$BIN" --dry-run tune set kernel.perf_event_paranoid 3 2>&1); rc=$?
if [ $rc = 0 ]; then ok "perf_event_paranoid 3 (Debian's and Ubuntu's level) previews"; else bad "perf_event_paranoid 3: exit $rc: $(printf '%s' "$p" | tail -2)"; fi
has "$p" "3: Debian's and Ubuntu's kernels" "  saying what 3 means"
p=$("$BIN" --dry-run tune set kernel.perf_event_paranoid 7 2>&1)
has "$p" "the kernel decides" "an undocumented number previews, the kernel deciding"
p=$("$BIN" --dry-run tune set kernel.perf_event_paranoid most 2>&1); rc=$?
if [ $rc != 0 ]; then ok "not a number: refused (exit $rc)"; else bad "\"most\" was accepted"; fi
has "$p" "a whole number" "  saying why"

section "set and roll back: the value now and the line at boot"
# KEY:VALUE:ANOTHER (ANOTHER where the value is already VALUE)
for kv in kernel.perf_event_paranoid:3:2 fs.protected_fifos:2:1 kernel.kptr_restrict:2:1 net.ipv4.tcp_slow_start_after_idle:0:1; do
    IFS=: read -r key want alt <<< "$kv"
    before=$(now "$key")
    [ -n "$before" ] || { echo "     ($key: not in this kernel)"; continue; }
    [ "$before" = "$want" ] && want=$alt
    line_before=$(grep -c "^$key = " "$FILE" 2>/dev/null)
    "$BIN" --yes tune set "$key" "$want" > /tmp/tun.out 2>&1; rc=$?
    if [ $rc = 0 ] && [ "$(now "$key")" = "$want" ] && grep -q "^$key = $want$" "$FILE"; then
        ok "$key $before -> $want: in /proc/sys and in $FILE"
    else
        bad "$key -> $want: exit $rc, now $(now "$key"): $(tail -2 /tmp/tun.out)"
    fi
    "$BIN" --yes rollback latest > /tmp/tun.rb 2>&1; rc=$?
    if [ $rc = 0 ] && [ "$(now "$key")" = "$before" ] && [ "$(grep -c "^$key = " "$FILE" 2>/dev/null)" = "$line_before" ]; then
        ok "  rolled back: $before again, the file as it was"
    else
        bad "  rollback: exit $rc, now $(now "$key") (was $before): $(tail -2 /tmp/tun.rb)"
    fi
done

echo
echo "tuning: $pass passed, $fail failed"
[ $fail = 0 ]
