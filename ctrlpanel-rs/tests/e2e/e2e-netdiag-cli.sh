#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Network › Diagnose's commands in a plain container of any distribution, as root and as nobody:
# whatever tools the image lacks (curl, ping, mtr, iperf3, python), every command answers (JSON
# that parses as far as grep can tell, all twelve layers, no panic), says what is missing
# instead of failing, and refuses bad input. No data is sent beyond the checks' few requests.
#
#   sh e2e-netdiag-cli.sh            (the binary at /work/ctrlpanel)

set -u
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
CP=${CP:-/work/ctrlpanel}
T=/tmp/ndcli
mkdir -p "$T"
. /etc/os-release
echo "$PRETTY_NAME"

# as_nobody CMD...: setpriv where there is one, else coreutils chroot
as_nobody() {
    if command -v setpriv >/dev/null; then setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp/ndcli-home "$@"
    else chroot --userspec=65534:65534 / env HOME=/tmp/ndcli-home "$@"
    fi
}
mkdir -p /tmp/ndcli-home && chown 65534:65534 /tmp/ndcli-home 2>/dev/null

for who in root nobody; do
    echo "== as $who"
    run() { if [ "$who" = root ]; then "$@"; else as_nobody "$@"; fi; }
    run "$CP" net diagnose --json > "$T/d.json" 2> "$T/d.err"; rc=$?
    case $rc in 0|2) ok "net diagnose exits $rc" ;; *) bad "net diagnose exits $rc: $(head -3 "$T/d.err")" ;; esac
    n=$(grep -o '"layer"' "$T/d.json" | wc -l)
    [ "$n" = 12 ] && ok "twelve layers in the JSON" || bad "$n layers in the JSON"
    grep -q '"verdict"' "$T/d.json" && ok "a verdict: $(grep -o '"verdict": "[^"]*' "$T/d.json" | cut -c13-90)" || bad "no verdict"
    grep -q panicked "$T/d.err" && bad "diagnose panicked: $(cat "$T/d.err")" || ok "no panic"
    # human output too
    run "$CP" net diagnose > "$T/h.txt" 2>&1
    grep -q "Link" "$T/h.txt" && ok "human output lists the layers" || bad "human output: $(head -3 "$T/h.txt")"
    for v in compare tcp history; do
        run "$CP" net "$v" --json > "$T/$v.json" 2> "$T/$v.err"; rc=$?
        [ "$rc" = 0 ] && ok "net $v --json exits 0" || bad "net $v exits $rc: $(head -2 "$T/$v.err")"
        head -c 1 "$T/$v.json" | grep -q '\[' && ok "net $v gives a JSON list" || bad "net $v output: $(head -c 120 "$T/$v.json")"
    done
    run "$CP" net path 1.1.1.1 --json > "$T/p.json" 2> "$T/p.err"; rc=$?
    if [ "$rc" = 0 ]; then ok "net path ran ($(grep -o '"tool": "[^"]*' "$T/p.json"))"
    elif grep -q "installed" "$T/p.err"; then ok "net path says what is missing: $(cat "$T/p.err")"
    else bad "net path exits $rc: $(head -2 "$T/p.err")"; fi
    run "$CP" net lan 127.0.0.1 seconds 1 --json > "$T/l.json" 2> "$T/l.err"; rc=$?
    if command -v iperf3 >/dev/null; then [ "$rc" != 0 ] && ok "net lan to nothing listening fails ($(head -1 "$T/l.err"))" || bad "net lan to nothing listening succeeded"
    else grep -q "iperf3 isn't installed" "$T/l.err" && ok "net lan says iperf3 is missing" || bad "net lan: $(head -2 "$T/l.err")"; fi
    # bad input
    run "$CP" net diagnose nosuchif0 > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && grep -q "no interface" "$T/e.err" && ok "an unknown interface is refused" || bad "unknown interface: exit $rc $(cat "$T/e.err")"
    run "$CP" net speed server 'ftp://x' > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "a bad server URL is refused" || bad "bad server: exit $rc"
    run "$CP" net path 'a;id' > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "a host with a ; is refused" || bad "bad host: exit $rc"
    run "$CP" net diagnose target '-oProxyCommand=x' > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "a target starting with - is refused" || bad "bad target: exit $rc"
    run "$CP" net speed size huge > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "an unknown size is refused" || bad "bad size: exit $rc"
done

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
