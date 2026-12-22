#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Network › Diagnose's and the monitor's commands (Usage, Alerts, Egress, the metrics for
# Prometheus, packet capture, GeoIP and WHOIS) in a plain container of any distribution, as root and as nobody:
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
    # the monitor (Usage and Alerts): status, a dry-run sample, the refusals
    run "$CP" net monitor --json > "$T/m.json" 2> "$T/m.err"; rc=$?
    [ "$rc" = 0 ] && grep -q '"via"' "$T/m.json" && ok "net monitor --json" || bad "net monitor: exit $rc $(head -2 "$T/m.err")"
    run "$CP" net sample --dry-run --json > "$T/s.json" 2> "$T/s.err"; rc=$?
    [ "$rc" = 0 ] && grep -q '"read"' "$T/s.json" && ok "net sample --dry-run reads the interfaces, writes nothing" || bad "dry-run sample: exit $rc $(head -2 "$T/s.err")"
    run "$CP" net alerts > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 0 ] && ok "net alerts" || bad "net alerts: exit $rc $(head -2 "$T/e.err")"
    run "$CP" net alerts add rate eth0 sideways above 5 --dry-run > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "a bad rule is refused: $(head -1 "$T/e.err")" || bad "bad rule: exit $rc"
    run "$CP" net usage range 2h > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && grep -q "1h, 6h, 24h, 7d or 30d" "$T/e.err" && ok "an unknown range is refused" || bad "bad range: exit $rc $(cat "$T/e.err")"
    if [ "$who" = nobody ]; then
        run "$CP" net sample > /dev/null 2> "$T/e.err"; rc=$?
        [ "$rc" = 1 ] && grep -q "needs root" "$T/e.err" && ok "a sample as nobody: refused" || bad "sample as nobody: exit $rc $(cat "$T/e.err")"
    fi
    # egress and Prometheus: the metrics as text and over HTTP on stdin/stdout (what the socket's
    # service runs), the profile's absence explained, bad input refused
    run "$CP" net metrics > "$T/m.prom" 2> "$T/e.err"; rc=$?
    [ "$rc" = 0 ] && grep -q '^# TYPE ctrlpanel_net_receive_bytes_total counter$' "$T/m.prom" && grep -q '^ctrlpanel_build_info{version="' "$T/m.prom" && ok "net metrics: the text format" || bad "net metrics: exit $rc $(head -2 "$T/e.err")"
    printf 'GET /metrics HTTP/1.1\r\nHost: x\r\nAccept: text/plain;version=0.0.4\r\n\r\n' > "$T/req"
    run "$CP" net metrics --http < "$T/req" > "$T/h.txt" 2> "$T/e.err"; rc=$?
    [ "$rc" = 0 ] && head -1 "$T/h.txt" | grep -q '^HTTP/1.1 200 OK' && grep -q '^ctrlpanel_net_up{' "$T/h.txt" && ok "net metrics --http: 200 and the metrics" || bad "metrics --http: exit $rc $(head -2 "$T/h.txt") $(head -2 "$T/e.err")"
    printf 'DELETE / HTTP/1.1\r\n\r\n' | run "$CP" net metrics --http > "$T/h.txt" 2>&1
    head -1 "$T/h.txt" | grep -q ' 405 ' && ok "net metrics --http: DELETE is 405" || bad "405: $(head -2 "$T/h.txt")"
    : | run "$CP" net metrics --http > "$T/h.txt" 2>&1; rc=$?
    [ "$rc" = 0 ] && head -1 "$T/h.txt" | grep -q ' 405 ' && ok "net metrics --http: an empty request answered, no hang" || bad "empty request: exit $rc $(head -2 "$T/h.txt")"
    run "$CP" net egress > "$T/e.txt" 2>&1; rc=$?
    [ "$rc" = 1 ] && grep -q "no egress profile" "$T/e.txt" && ok "net egress before monitoring: says so" || bad "net egress: exit $rc $(head -2 "$T/e.txt")"
    run "$CP" net alerts add egress new-dest '*' --dry-run > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "egress new-dest * refused: $(head -1 "$T/e.err" | cut -c1-80)" || bad "new-dest *: exit $rc"
    run "$CP" net monitor prometheus on listen nonsense --dry-run > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "prometheus on listen nonsense: refused" || bad "bad listen: exit $rc"
    run "$CP" net monitor textfile relative/dir --dry-run > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "textfile relative/dir: refused" || bad "relative textfile dir: exit $rc"
    # packet capture: root captures (a DNS lookup made meanwhile), nobody is refused and reads
    if [ "$who" = root ]; then
        rm -f "$T/c.pcap"
        "$CP" net capture any seconds 3 write "$T/c.pcap" --json > "$T/c.json" 2> "$T/e.err" &
        cp=$!
        sleep 1
        getent hosts example.com > /dev/null 2>&1 || getent hosts localhost > /dev/null 2>&1
        wait "$cp"; rc=$?
        [ "$rc" = 0 ] && grep -q '"summary"' "$T/c.json" && ok "net capture any: $(grep -o '"passed": [0-9]*' "$T/c.json" | head -1), $(grep -c '"proto": "DNS"' "$T/c.json") DNS" || bad "net capture: exit $rc $(head -2 "$T/e.err")"
        m=$(stat -c %a "$T/c.pcap" 2>/dev/null)
        [ "$m" = 600 ] && ok "the capture file is 0600" || bad "capture file mode: $m"
        "$CP" net capture read "$T/c.pcap" quiet > "$T/r.txt" 2> "$T/e.err"; rc=$?
        [ "$rc" = 0 ] && grep -q "Captured" "$T/r.txt" && ok "net capture read: $(head -1 "$T/r.txt" | cut -c1-70)" || bad "read: exit $rc $(head -2 "$T/e.err")"
        "$CP" net capture lo seconds 1 write "$T/c.pcap" > /dev/null 2> "$T/e.err"; rc=$?
        [ "$rc" = 1 ] && grep -q "exists already" "$T/e.err" && ok "an existing file isn't overwritten" || bad "overwrite: exit $rc"
        chmod 644 "$T/c.pcap"
    else
        run "$CP" net capture any seconds 1 > /dev/null 2> "$T/e.err"; rc=$?
        [ "$rc" = 1 ] && grep -q "needs root" "$T/e.err" && ok "net capture as nobody: refused" || bad "capture as nobody: exit $rc $(cat "$T/e.err")"
        run "$CP" net capture read "$T/c.pcap" --json > "$T/r.json" 2> "$T/e.err"; rc=$?
        [ "$rc" = 0 ] && grep -q '"summary"' "$T/r.json" && ok "net capture read as nobody (a file it may read)" || bad "read as nobody: exit $rc $(head -2 "$T/e.err")"
    fi
    run "$CP" net capture read /etc/hostname > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && grep -q "not a pcap" "$T/e.err" && ok "a file that isn't a capture: refused" || bad "not a capture: exit $rc $(cat "$T/e.err")"
    run "$CP" net capture read "$T/c.pcap" filter host example.org > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "a host name in a filter: refused" || bad "filter name: exit $rc"
    # GeoIP and WHOIS: no database first, then DB-IP's Lite files in /usr/share/GeoIP (where
    # geoipupdate and the distributions put theirs, given in /work); WHOIS of private, reserved
    # and documentation numbers is answered here, with no network
    if [ "$who" = root ]; then
        rm -rf /usr/share/GeoIP /var/lib/ctrlpanel-net/geoip
        "$CP" net geoip > "$T/g.txt" 2>&1; rc=$?
        [ "$rc" = 0 ] && grep -q "none in" "$T/g.txt" && ok "net geoip with no database: says where it looked" || bad "net geoip: exit $rc $(head -2 "$T/g.txt")"
        "$CP" net geoip 8.8.8.8 10.0.0.1 > "$T/g.txt" 2> "$T/g.err"; rc=$?
        [ "$rc" = 0 ] && grep -q "not in the databases" "$T/g.txt" && grep -q "private" "$T/g.txt" && grep -q "net geoip update" "$T/g.err" && ok "no database: 8.8.8.8 not placed, 10.0.0.1 private, how to get one" || bad "no database: exit $rc $(cat "$T/g.txt" "$T/g.err" | head -3)"
        "$CP" net geoip remove > /dev/null 2> "$T/e.err"; rc=$?
        [ "$rc" = 1 ] && grep -q "no databases of the panel's" "$T/e.err" && ok "net geoip remove with none: says so" || bad "remove with none: exit $rc $(cat "$T/e.err")"
        mkdir -p /usr/share/GeoIP && cp /work/dbip-country-lite.mmdb /work/dbip-asn-lite.mmdb /usr/share/GeoIP/ && chmod 644 /usr/share/GeoIP/*.mmdb
    fi
    run "$CP" net geoip 8.8.8.8 2001:4860:4860::8888 193.0.6.139 fe80::1 > "$T/g.txt" 2> "$T/g.err"; rc=$?
    [ "$rc" = 0 ] && grep -q "^8.8.8.8 *US (United States)  AS15169 Google LLC" "$T/g.txt" && grep -q "NL (The Netherlands)  AS3333" "$T/g.txt" && grep -q "^fe80::1 *link-local" "$T/g.txt" && ok "net geoip: $(head -1 "$T/g.txt" | tr -s ' ' | cut -c1-72)" || bad "net geoip: exit $rc $(cat "$T/g.txt" "$T/g.err" | head -4)"
    run "$CP" net geoip --json 1.1.1.1 > "$T/g.json" 2> "$T/g.err"; rc=$?
    [ "$rc" = 0 ] && grep -q '"asn": 13335' "$T/g.json" && grep -q '"country": "AU"' "$T/g.json" && ok "net geoip --json 1.1.1.1: AU, AS13335" || bad "geoip --json: exit $rc $(head -c 200 "$T/g.json") $(head -2 "$T/g.err")"
    run "$CP" net geoip > "$T/g.txt" 2>&1
    grep -q "/usr/share/GeoIP/dbip-country-lite.mmdb .*(in use)" "$T/g.txt" && grep -q "DB-IP" "$T/g.txt" && ok "the databases found in /usr/share/GeoIP, in use, credited" || bad "net geoip status: $(head -4 "$T/g.txt")"
    run "$CP" net geoip 'a;b' > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "net geoip 'a;b': refused" || bad "geoip a;b: exit $rc"
    for q in 10.0.0.1 fd00::1 AS64512 2001:db8::1; do
        run "$CP" net whois "$q" > "$T/w.txt" 2>&1; rc=$?
        [ "$rc" = 0 ] && grep -q "not sent" "$T/w.txt" && ok "net whois $q: $(grep 'what it is' "$T/w.txt" | sed 's/.*what it is *//') (not sent)" || bad "whois $q: exit $rc $(head -3 "$T/w.txt")"
    done
    run "$CP" net whois --json 192.168.1.1 > "$T/w.json" 2>&1
    grep -q '"local": "a private address"' "$T/w.json" && ok "net whois --json 192.168.1.1: answered here" || bad "whois --json: $(head -c 200 "$T/w.json")"
    run "$CP" net whois > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 2 ] && grep -q usage "$T/e.err" && ok "net whois with nothing: the usage" || bad "whois with nothing: exit $rc"
    run "$CP" net whois -- --x > /dev/null 2> "$T/e.err"; rc=$?
    [ "$rc" = 1 ] && ok "net whois --x: refused ($(head -1 "$T/e.err" | cut -c1-50))" || bad "whois --x: exit $rc"
    if [ "$who" = nobody ]; then
        run "$CP" net geoip update > /dev/null 2> "$T/e.err"; rc=$?
        [ "$rc" = 1 ] && grep -q "needs root" "$T/e.err" && ok "net geoip update as nobody: needs root" || bad "update as nobody: exit $rc $(cat "$T/e.err")"
    fi
done

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
