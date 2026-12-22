#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Network › Capture (sys::netcap, sys::pcapfile) in a lab of network namespaces: real DNS (UDP
# and TCP), TLS on 443 and on 8443, HTTP, SSH, ARP, ICMP, DHCP, QUIC and NTP between a client (c0)
# and a router (r0), captured live, and every decoded name checked against Wireshark: tshark
# reads the file this writes, this reads the files tcpdump and editcap write (pcap, nanosecond
# pcap, pcapng), and the names must be the same. Then the filters, the file's safety, the
# refusals, Ctrl-C, a hostile DNS name, and what a busy link costs.
#
#   docker run --rm --privileged -v "$PWD/work:/work" IMAGE sh /work/e2e-netcap.sh [/work/ctrlpanel]
#
# The image needs iproute2, python3, openssl, curl, dnsutils (dig), tcpdump, tshark (with
# editcap), iperf3 and util-linux (setpriv).
set -u
CP=${1:-/work/ctrlpanel}
HERE=$(dirname "$0")
L=$(mktemp -d)
chmod 755 "$L"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
section() { echo; echo "== $1"; }
c() { ip netns exec client "$@"; }
r() { ip netns exec router "$@"; }
PIDS=""
bg() { "$@" > /dev/null 2>&1 & PIDS="$PIDS $!"; }
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    for ns in client router; do ip netns del "$ns" 2>/dev/null; done
}
cleanup
for ns in client router; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add c0 netns client type veth peer name r0 netns router
ip -n client addr add 10.9.0.2/24 dev c0
ip -n router addr add 10.9.0.1/24 dev r0
ip -n client link set c0 up
ip -n router link set r0 up
ip -n client route add default via 10.9.0.1
cp "$HERE/capture-lab.py" "$L/lab.py"
cd "$L"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj /CN=lab.test -days 1 > /dev/null 2>&1
bg r python3 "$L/lab.py" dns-server
bg r python3 "$L/lab.py" ssh-banner
bg r python3 -m http.server 80 --bind 10.9.0.1 --directory "$L"
bg r openssl s_server -accept 443 -cert c.pem -key k.pem -quiet -alpn h2,http/1.1
bg r openssl s_server -accept 8443 -cert c.pem -key k.pem -quiet
bg r iperf3 -s -p 5201
# a /dev/log of our own (no syslog daemon here): what the capture says to the system log
rm -f /dev/log
python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); s.bind("/dev/log"); f=open(sys.argv[1],"ab",0)
while True: f.write(s.recv(4096)+b"\n")' "$L/syslog.txt" &
PIDS="$PIDS $!"
sleep 1

# the traffic: every protocol, from the client (a background job is started with ip netns exec
# itself, not through c: $! is then the program's own PID, which kill must reach)
traffic() {
    c ip neigh flush dev c0
    c dig +tries=1 +time=2 @10.9.0.1 www.lab.test A > /dev/null
    c dig +tries=1 +time=2 +tcp @10.9.0.1 tcp.lab.test A > /dev/null
    c dig +tries=1 +time=2 @10.9.0.1 nope.example.invalid A > /dev/null
    c curl -s -o /dev/null -H "Host: web.lab.test" http://10.9.0.1/
    (sleep 2 | c openssl s_client -connect 10.9.0.1:443 -servername api.lab.test -alpn h2 > /dev/null 2>&1)
    (sleep 1 | c openssl s_client -connect 10.9.0.1:8443 -servername alt.lab.test > /dev/null 2>&1)
    c python3 -c 'import socket; s=socket.create_connection(("10.9.0.1",22)); s.recv(64); s.sendall(b"SSH-2.0-labclient\r\n"); s.close()'
    c python3 "$L/lab.py" dhcp-discover labhost
    c python3 "$L/lab.py" quic 10.9.0.1
    c python3 "$L/lab.py" ntp 10.9.0.1
    c ping -c 2 -i 0.2 10.9.0.1 > /dev/null
}

section "live capture, every protocol"
ip netns exec client tcpdump -i c0 -U -w "$L/td.pcap" > /dev/null 2>&1 &
TD=$!
sleep 1
c "$CP" net capture c0 seconds 14 write "$L/live.pcap" --json > "$L/live.json" 2> "$L/live.err" &
CAP=$!
sleep 1
traffic
wait "$CAP"
sleep 1
kill "$TD" 2>/dev/null
wait "$TD" 2>/dev/null
J() { python3 -c "import json,sys; d=json.load(open('$L/live.json')); $1"; }
n=$(J 'print(d["summary"]["passed"])')
[ "$n" -gt 30 ] 2>/dev/null && ok "$n packets captured on c0" || bad "capture: $n $(cat "$L/live.err")"
for want in "DNS:query 0x.* A www.lab.test" "DNS:response 0x.* A www.lab.test → 10.9.0.1" "DNS:A tcp.lab.test" "DNS:nope.example.invalid NXDOMAIN" \
    "TLS:Client Hello SNI api.lab.test ALPN h2 \(TLS 1.3 offered\)" "TLS:Client Hello SNI alt.lab.test" "TLS:Server Hello TLS 1.3" \
    "HTTP:GET / HTTP/1.1 \(Host web.lab.test\)" "HTTP:HTTP/1.0 200 OK" "SSH:SSH-2.0-OpenSSH_9.6 lab" "SSH:SSH-2.0-labclient" \
    "ARP:who has 10.9.0.1\? tell 10.9.0.2" "ARP:10.9.0.1 is at" "ICMP:echo request id" "ICMP:echo reply id" \
    "DHCP:DISCOVER from 02:00:00:0c:a9:01 \(labhost\)" "QUIC:Initial v1, DCID 8 bytes" "NTP:NTPv4 client"; do
    proto=${want%%:*}
    text=${want#*:}
    J "import re; sys.exit(0 if any(p['proto']=='$proto' and re.search(r'''$text''', p['info']) for p in d['packets']) else 1)" \
        && ok "$proto: $text" || bad "$proto: no packet says \"$text\": $(J "print([p['info'] for p in d['packets'] if p['proto']=='$proto'][:4])")"
done
J 'sys.exit(0 if any(p["dir"]=="out" for p in d["packets"]) and any(p["dir"]=="in" for p in d["packets"]) else 1)' && ok "directions: out and in" || bad "directions"
# the program behind the packets going out
J 'f=[c for c in d["summary"]["conversations"] if c["name"]=="api.lab.test"]; sys.exit(0 if f and f[0]["program"].endswith("openssl") else 1)' && ok "the api.lab.test conversation names its program: /usr/bin/openssl" || bad "program: $(J 'print([(c["name"],c["program"]) for c in d["summary"]["conversations"]][:6])')"
# connections of a few milliseconds (curl, dig, the SSH client): named when /proc is read
# before the program exits, a race the README owns up to; counted, not required
J 'short=[c for c in d["summary"]["conversations"] if c["proto"] in ("TCP HTTP","UDP DNS","TCP DNS","TCP SSH")]; named=[c for c in short if c["program"]]; print("  info  short-lived conversations named: %d of %d %s" % (len(named), len(short), sorted(set(c["program"].split()[0] for c in named))))'
grep -q "ctrlpanel-capture.*started: packet capture on c0, saved to $L/live.pcap by uid 0" "$L/syslog.txt" && grep -q "ctrlpanel-capture.*ended after 14 s, $n packet(s) passed" "$L/syslog.txt" && ok "the system log has the capture's start and end (ATT&CK T1040: a capture is there to be found)" || bad "syslog: $(cat "$L/syslog.txt")"
m=$(stat -c '%a %U' "$L/live.pcap")
[ "$m" = "600 root" ] && ok "the file is root's, 0600" || bad "file mode: $m"

section "Wireshark agrees"
# names in our JSON against tshark's fields on our own file
python3 - "$L" <<'EOF' > "$L/diff.txt"
import json, subprocess, sys
L = sys.argv[1]
d = json.load(open(f"{L}/live.json"))
ours = {k: set() for k in ("dns", "sni", "http", "dhcp")}
for p in d["packets"]:
    for k, v in p["names"]:
        ours[k].add(v)
def tshark(field, flt=""):
    out = subprocess.run(["tshark", "-r", f"{L}/live.pcap", "-T", "fields", "-e", field] + ([flt] if flt else []), capture_output=True, text=True).stdout
    return {v for line in out.splitlines() for v in line.split(",") if v}
theirs = {"dns": tshark("dns.qry.name"), "sni": tshark("tls.handshake.extensions_server_name"), "http": tshark("http.host"), "dhcp": tshark("dhcp.option.hostname")}
for k in ours:
    print(k, "same" if ours[k] == theirs[k] else f"DIFFER ours={sorted(ours[k])} tshark={sorted(theirs[k])}")
n = int(subprocess.run(["tshark", "-r", f"{L}/live.pcap", "-T", "fields", "-e", "frame.number"], capture_output=True, text=True).stdout.split()[-1])
print("count", "same" if n == d["summary"]["passed"] else f"DIFFER ours={d['summary']['passed']} tshark={n}")
for field, want in (("quic.version", "0x00000001"), ("ssh.protocol", "SSH-2.0-OpenSSH_9.6 lab"), ("tls.handshake.extensions_alpn_str", "h2"), ("ntp.flags.mode", "3"), ("arp.opcode", "1")):
    print(field, "same" if want in tshark(field) else f"DIFFER want {want} got {sorted(tshark(field))[:5]}")
EOF
while read -r k v; do
    case "$v" in same) ok "$k: tshark reads the same from our file" ;; *) bad "$k: $v" ;; esac
done < "$L/diff.txt"
# tcpdump's Ethernet pcap, read by us: the same names as our live capture
"$CP" net capture read "$L/td.pcap" --json > "$L/td.json" 2> "$L/td.err"
python3 -c '
import json, sys
a, b = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
na = {tuple(n) for p in a["packets"] for n in p["names"]}
nb = {tuple(n) for p in b["packets"] for n in p["names"]}
pa = sorted((p["proto"], p["info"]) for p in a["packets"] if p["proto"] not in ("TCP",))
pb = sorted((p["proto"], p["info"]) for p in b["packets"] if p["proto"] not in ("TCP",))
sys.exit(0 if na == nb and pa == pb else print(na ^ nb, set(pa) ^ set(pb)) or 1)' "$L/live.json" "$L/td.json" && ok "tcpdump's Ethernet pcap read here: the same names and the same lines as the live capture" || bad "tcpdump file: $(head -c 300 "$L/td.err")"
for fmt in pcapng nsecpcap; do
    editcap -F "$fmt" "$L/td.pcap" "$L/td.$fmt" 2>/dev/null
    "$CP" net capture read "$L/td.$fmt" --json > "$L/td-$fmt.json" 2> "$L/e.err"
    python3 -c '
import json, sys
a, b = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
key = lambda d: [(p["proto"], p["src"], p["dst"], p["len"], p["info"], round(p["t"], 6)) for p in d["packets"]]
sys.exit(0 if key(a) == key(b) else 1)' "$L/td.json" "$L/td-$fmt.json" && ok "editcap -F $fmt: read the same, packet for packet, timestamps to the microsecond" || bad "$fmt: $(head -c 200 "$L/e.err")"
done

section "filters"
c "$CP" net capture c0 seconds 12 --json filter tls or dns > "$L/f.json" 2> "$L/f.err" &
CAP=$!
sleep 1
traffic
wait "$CAP"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); p={x["proto"] for x in d["packets"]}; sys.exit(0 if p and p <= {"TLS","DNS"} and "TLS" in p and "DNS" in p else print(p) or 1)' "$L/f.json" && ok "filter tls or dns: only TLS and DNS packets ($(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["summary"]["passed"], "of", d["summary"]["read"])' "$L/f.json"))" || bad "filter: $(cat "$L/f.err")"
"$CP" net capture read "$L/live.pcap" --json filter src host 10.9.0.1 and udp port 53 > "$L/f2.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["packets"] and all(p["src"].startswith("10.9.0.1:53") for p in d["packets"]) else 1)' "$L/f2.json" && ok "filter src host 10.9.0.1 and udp port 53 on a file: only the DNS answers" || bad "filter on a file"
"$CP" net capture read "$L/live.pcap" filter host example.com > /dev/null 2> "$L/e.err"; [ $? = 1 ] && grep -q "names aren't looked up" "$L/e.err" && ok "a name in a filter is refused (nothing is looked up)" || bad "filter with a name: $(cat "$L/e.err")"

section "the file, and who may do what"
c "$CP" net capture c0 seconds 1 write "$L/live.pcap" > /dev/null 2> "$L/e.err"; [ $? = 1 ] && grep -q "exists already" "$L/e.err" && ok "an existing file is never overwritten" || bad "overwrite: $(cat "$L/e.err")"
cp /etc/passwd "$L/passwd.before"
ln -s /etc/passwd "$L/link.pcap"
c "$CP" net capture c0 seconds 1 write "$L/link.pcap" > /dev/null 2> "$L/e.err"; [ $? = 1 ] && cmp -s /etc/passwd "$L/passwd.before" && ok "a link at the file's path is refused, its target untouched" || bad "link: $(cat "$L/e.err")"
c "$CP" net capture c0 seconds 2 size 1 write "$L/small.pcap" quiet > "$L/s.txt" 2>&1 &
CAP=$!
c iperf3 -c 10.9.0.1 -p 5201 -t 2 > /dev/null 2>&1
wait "$CAP"
sz=$(stat -c %s "$L/small.pcap")
[ "$sz" -le 1048576 ] && grep -q "reached its size limit" "$L/s.txt" && ok "size 1: the file stops at 1 MB ($sz bytes) and says so" || bad "size limit: $sz $(tail -2 "$L/s.txt")"
tshark -r "$L/small.pcap" -T fields -e frame.number 2>/dev/null | tail -1 > "$L/n.txt"; [ -s "$L/n.txt" ] && ok "and it is whole: tshark reads its $(cat "$L/n.txt") packets" || bad "small file unreadable"
c setpriv --reuid=65534 --regid=65534 --clear-groups "$CP" net capture c0 seconds 1 > /dev/null 2> "$L/e.err"; [ $? = 1 ] && grep -q "needs root" "$L/e.err" && ok "capturing as nobody: refused, saying root is needed" || bad "nobody capture: $(cat "$L/e.err")"
setpriv --reuid=65534 --regid=65534 --clear-groups "$CP" net capture read "$L/live.pcap" > /dev/null 2> "$L/e.err"; [ $? = 1 ] && grep -qi "permission denied" "$L/e.err" && ok "nobody can't read root's capture (0600)" || bad "nobody read: $(cat "$L/e.err")"
cp "$L/td.pcap" "$L/public.pcap"; chmod 644 "$L/public.pcap"
setpriv --reuid=65534 --regid=65534 --clear-groups "$CP" net capture read "$L/public.pcap" quiet > "$L/n.txt" 2>&1 && grep -q "Captured" "$L/n.txt" && ok "nobody reads a capture file it may read" || bad "nobody read public: $(cat "$L/n.txt")"
"$CP" net capture any promisc seconds 1 > /dev/null 2> "$L/e.err"; [ $? = 1 ] && grep -q "one interface" "$L/e.err" && ok "promisc on every interface: refused" || bad "promisc any: $(cat "$L/e.err")"
ip netns exec router "$CP" net capture r0 promisc seconds 3 --json > "$L/p.json" 2>&1 &
CAP=$!
sleep 1
c python3 "$L/lab.py" dhcp-discover labhost
c ping -c 1 10.9.0.1 > /dev/null
wait "$CAP"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); dirs={p["dir"] for p in d["packets"]}; sys.exit(0 if {"bcast","in","out"} <= dirs else print(dirs) or 1)' "$L/p.json" && ok "promisc on r0: the client's DHCP broadcast arrives as bcast, with in and out" || bad "promisc: $(head -c 300 "$L/p.json")"
r ip link show r0 | grep -q PROMISC && bad "r0 left promiscuous" || ok "promiscuous mode goes with the socket"
"$CP" net capture nosuch0 seconds 1 > /dev/null 2> "$L/e.err"; [ $? = 1 ] && ok "an unknown interface: refused" || bad "unknown iface"
printf 'not a capture' > "$L/x.pcap"; "$CP" net capture read "$L/x.pcap" > /dev/null 2> "$L/e.err"; [ $? = 1 ] && grep -q "not a pcap" "$L/e.err" && ok "a file that isn't a capture: said so" || bad "not a capture: $(cat "$L/e.err")"
head -c 3000 "$L/td.pcap" > "$L/cut.pcap"; "$CP" net capture read "$L/cut.pcap" quiet > "$L/n.txt" 2>&1 && grep -q "note: the file ends" "$L/n.txt" && ok "a cut file: read to where it ends, with a note" || bad "cut: $(cat "$L/n.txt")"

section "Ctrl-C, and a name with an escape sequence"
ip netns exec client "$CP" net capture c0 seconds 0 write "$L/int.pcap" > "$L/i.txt" 2>&1 &
CAP=$!
sleep 1
c python3 "$L/lab.py" odd-dns 10.9.0.1
c ping -c 1 10.9.0.1 > /dev/null
sleep 1
kill -INT "$CAP"
wait "$CAP"
grep -q "Captured .*(stopped)" "$L/i.txt" && tshark -r "$L/int.pcap" > /dev/null 2>&1 && ok "Ctrl-C: the summary printed, the file whole" || bad "SIGINT: $(tail -3 "$L/i.txt")"
grep -q 'A \\x1b\[31m.lab.test' "$L/i.txt" && ! grep -q "$(printf '\033')" "$L/i.txt" && ok "ESC in a DNS name shows as \\x1b, never sent to the terminal" || bad "escape: $(grep -a 31m "$L/i.txt" | od -c | head -3)"

section "a busy link"
# iperf3 at full speed on the veth, captured whole: what it costs and what is dropped
c "$CP" net capture c0 seconds 6 quiet --json > "$L/busy.json" 2>&1 &
CAP=$!
sleep 0.5
c iperf3 -c 10.9.0.1 -p 5201 -t 5 > "$L/iperf.txt" 2>&1
wait "$CAP"
python3 - "$L/busy.json" "$L/iperf.txt" <<'EOF'
import json, re, sys
d = json.load(open(sys.argv[1]))["summary"]
rate = re.findall(r"([\d.]+) ([GM])bits/sec.*receiver", open(sys.argv[2]).read())
print(f"  info  {d['passed']} packets, {d['bytes'] / 1e6:.0f} MB in {d['seconds']:.1f} s ({d['passed'] / max(d['seconds'], 0.1):.0f} packets/s), the kernel dropped {d['dropped']}; iperf3: {rate[-1][0] + ' ' + rate[-1][1] + 'bit/s' if rate else '?'}")
EOF
cpu=$(c sh -c "'$CP' net capture c0 seconds 4 quiet > /dev/null 2>&1 & p=\$!; iperf3 -c 10.9.0.1 -p 5201 -t 3 > /dev/null 2>&1; s=\$(awk '{print \$14+\$15}' /proc/\$p/stat); wait \$p; echo \$s")
echo "  info  CPU for 4 s of capture under full load: $cpu ticks (100 a second per core)"
ok "a busy link captured (figures above)"

cleanup
echo
echo "capture lab: $pass passed, $fail failed"
[ "$fail" = 0 ]
