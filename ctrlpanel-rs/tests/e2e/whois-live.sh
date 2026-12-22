#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# SPDX-License-Identifier: MIT
#
# `ctrlpanel net whois` against the live registries: addresses and AS numbers held by each of
# the five RIRs (and two national registries behind them), domains under four registries, and
# the numbers that must never leave the machine.
#
# Each answer is checked against the same registry's raw RDAP JSON, fetched here with curl and
# read with jq (a second, independent reading): the name, the handle, the country, the
# registration date and the abuse contacts must match. Then strace shows that private, reserved
# and documentation numbers start no curl and open no connection, and that a second lookup uses
# the cached bootstrap file instead of fetching IANA's again.
#
#   tests/e2e/whois-live.sh BINARY      (root, network access to the registries)
set -u
B=${1:?usage: whois-live.sh BINARY}
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

# the abuse e-mail addresses anywhere in an answer, sorted
abuse='[.. | objects | select((.roles? // []) | index("abuse")) | (.vcardArray[1]? // [])[] | select(.[0] == "email") | .[3] | sub("^mailto:"; "")] | unique | join(",")'

check() {
    local q=$1 want_reg=$2
    if ! "$B" net whois "$q" --json >"$T/ours.json" 2>"$T/err"; then
        bad "$q: $(cat "$T/err")"
        return
    fi
    local url
    url=$(jq -r .url "$T/ours.json")
    case $url in https://*) ;; *) bad "$q: answered from $url, not HTTPS"; return ;; esac
    case $url in *"$want_reg"*) ;; *) bad "$q: answered by $url, expected $want_reg"; return ;; esac
    if ! curl -sS -f --proto =https --max-time 20 -H 'Accept: application/rdap+json' -o "$T/raw.json" "$url"; then
        bad "$q: fetching $url again failed"
        return
    fi
    local kind name handle country reg ab
    kind=$(jq -r .objectClassName "$T/raw.json")
    if [[ $kind == domain ]]; then name=$(jq -r '.ldhName // ""' "$T/raw.json"); else name=$(jq -r '.name // ""' "$T/raw.json"); fi
    handle=$(jq -r '.handle // ""' "$T/raw.json")
    country=$(jq -r '.country // ""' "$T/raw.json")
    reg=$(jq -r '[.events[]? | select(.eventAction == "registration") | .eventDate] | last // ""' "$T/raw.json")
    ab=$(jq -r "$abuse" "$T/raw.json")
    local o_name o_handle o_country o_reg o_ab
    o_name=$(jq -r '.name' "$T/ours.json" | sed 's/ (.*)$//')
    o_handle=$(jq -r .handle "$T/ours.json")
    o_country=$(jq -r .country "$T/ours.json")
    o_reg=$(jq -r .registered "$T/ours.json")
    o_ab=$(jq -r '.abuse | unique | join(",")' "$T/ours.json")
    local diffs=""
    [[ $name == "$o_name" ]] || diffs+=" name[$name|$o_name]"
    [[ $handle == "$o_handle" ]] || diffs+=" handle[$handle|$o_handle]"
    [[ $country == "$o_country" ]] || diffs+=" country[$country|$o_country]"
    [[ $reg == "$o_reg" ]] || diffs+=" registered[$reg|$o_reg]"
    [[ $ab == "$o_ab" ]] || diffs+=" abuse[$ab|$o_ab]"
    if [[ -z $diffs ]]; then
        ok "$q: $kind ${name:-$handle} ${country:+($country) }via ${url#https://} abuse ${ab:-none}"
    else
        bad "$q via $url:$diffs"
    fi
}

echo "== addresses and AS numbers, each registry"
check 8.8.8.8 rdap.arin.net
check 2001:4860:4860::8888 rdap.arin.net
check AS15169 rdap.arin.net
check 193.0.6.139 rdap.db.ripe.net
check 2001:67c:2e8:22::c100:68b rdap.db.ripe.net
check AS3333 rdap.db.ripe.net
check 1.1.1.1 rdap.apnic.net
check 2001:dc0:2001:11::194 rdap.apnic.net
check AS4608 rdap.apnic.net
check 200.160.2.3 registro.br
check 200.7.84.1 rdap.lacnic.net
check AS28000 rdap.lacnic.net
check 196.216.2.1 rdap.afrinic.net
check 2001:42d0::200:80:1 rdap.afrinic.net
check AS33764 rdap.afrinic.net
echo "== domains"
check google.com rdap.verisign.com
check www.ripe.net rdap.verisign.com
check bbc.co.uk rdap.nominet.uk
check wikipedia.org rdap

echo "== nothing leaves the machine for these"
for q in 10.1.2.3 192.168.0.1 172.16.5.5 100.64.0.9 127.0.0.1 169.254.169.254 192.0.2.7 198.51.100.1 203.0.113.5 224.0.0.251 fe80::1 fd12::5 ::1 2001:db8::5 ::ffff:10.0.0.1 AS64512 AS4200000001 AS64500 AS0 AS23456; do
    strace -f -qq -e trace=execve,connect -o "$T/st" "$B" net whois "$q" >"$T/out" 2>&1
    if grep -q 'execve("[^"]*curl' "$T/st" || grep -q 'connect(.*AF_INET' "$T/st"; then
        bad "$q: a connection or curl: $(grep -m1 -E 'curl|AF_INET' "$T/st")"
    elif grep -q "not sent" "$T/out"; then
        ok "$q: $(grep 'what it is' "$T/out" | sed 's/^what it is *//; s/\x1b\[[0-9;]*m//g') (no curl, no connection)"
    else
        bad "$q: $(head -c 200 "$T/out")"
    fi
done
for q in 10.1.2.3 fe80::1; do
    strace -f -qq -e trace=execve,connect -o "$T/st" "$B" net geoip "$q" >"$T/out" 2>&1
    if grep -qE 'execve\("[^"]*curl|connect\(.*AF_INET' "$T/st"; then bad "net geoip $q: a connection"; else ok "net geoip $q: $(awk '{print $2}' "$T/out") (no connection)"; fi
done
strace -f -qq -e trace=execve,connect -o "$T/st" "$B" net geoip 8.8.8.8 >"$T/out" 2>&1
if grep -qE 'execve\("[^"]*curl|connect\(.*AF_INET' "$T/st"; then bad "net geoip 8.8.8.8 made a connection"; else ok "net geoip 8.8.8.8: read here: $(head -1 "$T/out" | tr -s ' ')"; fi

echo "== the bootstrap files are cached"
ls -l /var/lib/ctrlpanel-net/rdap/ 2>&1 | sed 's/^/     /'
mode=$(stat -c %a /var/lib/ctrlpanel-net/rdap)
[[ $mode == 700 ]] && ok "the cache directory is 0700" || bad "the cache directory is $mode"
strace -f -qq -e trace=execve -o "$T/st" "$B" net whois 9.9.9.9 >/dev/null 2>&1
n=$(grep -c 'execve("[^"]*curl.* = 0$' "$T/st")
grep -q 'data.iana.org' "$T/st" && bad "a second lookup fetched IANA's bootstrap again" || ok "a second lookup used the cached bootstrap ($n run of curl: the query itself)"

echo "== refused"
for q in "-x" "--output=/tmp/x" "a b.com" "http://x/" "AS99999999999" "x"; do
    if "$B" net whois -- "$q" >"$T/out" 2>&1; then bad "'$q' was accepted"; else ok "'$q' refused: $(head -1 "$T/out")"; fi
done

echo
echo "$pass passed, $fail failed"
[[ $fail == 0 ]]
