#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Troubleshoot › History where systemd doesn't run (a plain container): sysstat installed, samples
# around a boot record taken with sa1 directly, then read back through the panel; turning
# recording on is refused (nothing here would run the collector). For distributions whose systemd
# can't boot in a container on a cgroup v1 host (258 and later: Ubuntu 26.04, Arch).
#   sh e2e-perfhist-read.sh   (ctrlpanel at /work/ctrlpanel)
CP=/work/ctrlpanel
pass=0 fail=0
t() { if eval "$2" >/dev/null 2>&1; then pass=$((pass+1)); echo "  ok    $1"; else fail=$((fail+1)); echo "  FAIL  $1"; fi; }
if command -v apt-get >/dev/null; then export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null; apt-get install -y -qq sysstat python3 xz-utils >/dev/null 2>&1; else pacman -Sy --noconfirm sysstat python xz >/dev/null 2>&1; fi
SA1=$(ls /usr/libexec/sysstat/sa1 /usr/lib/sa/sa1 /usr/lib/sysstat/sa1 2>/dev/null | head -1)
echo "== $(sar -V | head -1)"
$SA1 1 1; sleep 2; $SA1 1 1; sleep 1; $SA1 --boot; sleep 1; $SA1 1 1; sleep 2; $SA1 1 1
"$CP" troubleshoot history days --json > /tmp/st.json
py() { python3 -c "import json; d=json.load(open('/tmp/st.json')); print($1)"; }
t "installed, no systemd: not recording, and why" '[ "$(py "(d[\"installed\"], d[\"systemd\"], d[\"collecting\"])")" = "(True, False, False)" ] && [ -n "$(py "d[\"notes\"][0]")" ]'
t "one day listed" '[ "$(py "len(d[\"days\"])")" = 1 ]'
"$CP" troubleshoot history --json | python3 -c "import json,sys; d=json.load(sys.stdin)['day']; print(len(d['samples']), len(d['restarts']), d['cpus'])" > /tmp/day
t "its samples and the restart read back ($(cat /tmp/day))" '[ "$(cut -d" " -f1 /tmp/day)" -ge 2 ] && [ "$(cut -d" " -f2 /tmp/day)" = 1 ]'
"$CP" troubleshoot history > /tmp/txt 2>&1
t "the text view" 'grep -q "peak CPU busy" /tmp/txt && grep -q "started (" /tmp/txt'
"$CP" troubleshoot history on --dry-run > /tmp/on 2>&1; rc=$?
t "on is refused: nothing here runs the collector" '[ $rc != 0 ] && grep -q "no systemd here" /tmp/on'
echo "passed $pass, failed $fail"
[ $fail = 0 ]
