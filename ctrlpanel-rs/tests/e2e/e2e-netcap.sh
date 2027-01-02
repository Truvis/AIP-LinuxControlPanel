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
# pcap, pcapng), and the names must be the same. Then a request's secrets, the process without
# rights that reads the packets (what it may, what is left when it or the command is killed), the
# filters, the file's safety, the refusals, Ctrl-C, a hostile DNS name, and what a busy link costs.
#
#   docker run --rm --privileged -v "$PWD/work:/work" IMAGE sh /work/e2e-netcap.sh [/work/ctrlpanel]
#
# The image needs iproute2, python3, openssl, curl, dnsutils (dig), tcpdump, tshark (with
# editcap), iperf3 and util-linux (setpriv).
set -u
# the names here are the lab's own: no proxy answers for them
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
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
C0MAC=$(c cat /sys/class/net/c0/address)
cd "$L"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj /CN=lab.test -days 1 > /dev/null 2>&1
bg r python3 "$L/lab.py" dns-server
bg r python3 "$L/lab.py" ssh-banner
bg r python3 -m http.server 80 --bind 10.9.0.1 --directory "$L"
bg r openssl s_server -accept 443 -cert c.pem -key k.pem -quiet -alpn h2,http/1.1
# this one doesn't end a connection by itself: its client is there for three seconds
bg r sh -c "sleep 1000 | openssl s_server -accept 8443 -cert c.pem -key k.pem -quiet"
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
    c curl -s -o /dev/null -H "Host: web.lab.test" "http://10.9.0.1/login?token=CANARY1"
    (sleep 2 | c openssl s_client -connect 10.9.0.1:443 -servername api.lab.test -alpn h2 > /dev/null 2>&1)
    (sleep 3 | c openssl s_client -connect 10.9.0.1:8443 -servername alt.lab.test > /dev/null 2>&1)
    c python3 -c 'import socket; s=socket.create_connection(("10.9.0.1",22)); s.recv(64); s.sendall(b"SSH-2.0-labclient\r\n"); s.close()'
    c python3 "$L/lab.py" dhcp-discover labhost
    c python3 "$L/lab.py" quic 10.9.0.1
    c python3 "$L/lab.py" quic-hello 10.9.0.1
    r python3 "$L/lab.py" vlan r0 "$C0MAC"
    c python3 "$L/lab.py" ntp 10.9.0.1
    c ping -c 2 -i 0.2 10.9.0.1 > /dev/null
}

section "live capture, every protocol"
ip netns exec client tcpdump -i c0 -U -w "$L/td.pcap" > /dev/null 2>&1 &
TD=$!
sleep 1
c "$CP" net capture c0 seconds 17 write "$L/live.pcap" --json > "$L/live.json" 2> "$L/live.err" &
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
    "DHCP:DISCOVER from 02:00:00:0c:a9:01 \(labhost\)" "QUIC:Initial v1, DCID 8 bytes" "QUIC:Client Hello SNI example.com" "NTP:NTPv4 client"; do
    proto=${want%%:*}
    text=${want#*:}
    J "import re; sys.exit(0 if any(p['proto']=='$proto' and re.search(r'''$text''', p['info']) for p in d['packets']) else 1)" \
        && ok "$proto: $text" || bad "$proto: no packet says \"$text\": $(J "print([p['info'] for p in d['packets'] if p['proto']=='$proto'][:4])")"
done
J 'v=[p for p in d["packets"] if p.get("vlan")]; sys.exit(0 if len(v)==1 and v[0]["vlan"]==100 and v[0]["dst"]=="10.9.0.2:7001" else print(v) or 1)' && ok "a packet on VLAN 100: its number is there, though the kernel took the tag off" || bad "VLAN"
J 'sys.exit(0 if any(p["dir"]=="out" for p in d["packets"]) and any(p["dir"]=="in" for p in d["packets"]) else 1)' && ok "directions: out and in" || bad "directions"
# the program at this end of a connection, from the live list of connections (it looks once a second): the
# client here, not the server in the other namespace of the same machine
J 'f=[c for c in d["summary"]["conversations"] if c["name"]=="alt.lab.test"]; p=[p["program"] for p in d["packets"] if "alt.lab.test" in p["info"]]; sys.exit(0 if f and f[0]["program"]=="/usr/bin/openssl" and p==["/usr/bin/openssl"] else 1)' && ok "the alt.lab.test conversation and its packets name their program: /usr/bin/openssl" || bad "program: $(J 'print([(c["name"],c["program"]) for c in d["summary"]["conversations"]][:6])')"
# connections of a few milliseconds (curl, dig, the SSH client): over before the list looks, so
# seldom named; counted, not required
J 'short=[c for c in d["summary"]["conversations"] if c["proto"] in ("TCP HTTP","UDP DNS","TCP DNS","TCP SSH")]; named=[c for c in short if c["program"]]; print("  info  short-lived conversations named: %d of %d %s" % (len(named), len(short), sorted(set(c["program"].split()[0] for c in named))))'
grep -q "ctrlpanel-capture.*started: packet capture on c0, saved to $L/live.pcap by uid 0" "$L/syslog.txt" && grep -q "ctrlpanel-capture.*ended after 17 s, $n packet(s) passed" "$L/syslog.txt" && ok "the system log has the capture's start and end (ATT&CK T1040: a capture is there to be found)" || bad "syslog: $(cat "$L/syslog.txt")"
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
for field, want in (("quic.version", "0x00000001"), ("ssh.protocol", "SSH-2.0-OpenSSH_9.6 lab"), ("tls.handshake.extensions_alpn_str", "h2"), ("ntp.flags.mode", "3"), ("arp.opcode", "1"), ("vlan.id", "100")):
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

section "a request's secrets"
grep -q CANARY "$L/live.json" && bad "what follows the ? is in the output" || ok "a request line ends at its ?: what follows is nowhere in --json"
J 'sys.exit(0 if any(p["info"].startswith("GET /login?... HTTP/1.1") for p in d["packets"]) else 1)' && ok "the path before it stays" || bad "path: $(J 'print([p["info"] for p in d["packets"] if p["proto"]=="HTTP"])')"
grep -q CANARY1 "$L/live.pcap" && ok "the saved file has all of it" || bad "the saved file lacks the request"
"$CP" net capture read "$L/live.pcap" filter http > "$L/n.txt" 2>&1; grep -q CANARY "$L/n.txt" && bad "read: what follows the ? is shown" || ok "read shows no more than the live capture"
"$CP" net capture read "$L/live.pcap" whole filter http > "$L/n.txt" 2>&1; grep -q "GET /login?token=CANARY1 HTTP/1.1" "$L/n.txt" && ok "whole: the request line as it was sent" || bad "whole: $(grep GET "$L/n.txt")"

section "the process that reads the packets"
# what the kernel says of it, as root on a live capture and as an ordinary user on a file (the
# command is started with ip netns exec itself, not through c: $! and its children are the real ones)
is() { awk -v k="$2:" '$1==k {$1=""; print substr($0, 2)}' "/proc/$1/status"; }
wait_for() { for _ in 1 2 3 4 5 6 7 8 9 10; do W=$(pgrep -P "$1"); [ -n "$W" ] && return; sleep 0.1; done; }
ip netns exec client "$CP" net capture c0 seconds 60 write "$L/kill.pcap" > "$L/k.txt" 2> "$L/k.err" &
CAP=$!
sleep 1
wait_for "$CAP"
[ "$(is "$W" Uid)" = "65534 65534 65534 65534" ] && [ "$(is "$W" Gid)" = "65534 65534 65534 65534" ] && [ -z "$(is "$W" Groups)" ] &&
    [ "$(is "$W" CapInh)$(is "$W" CapPrm)$(is "$W" CapEff)$(is "$W" CapBnd)$(is "$W" CapAmb | tr -d 0)" = "$(printf '%064d' 0)" ] &&
    [ "$(is "$W" NoNewPrivs) $(is "$W" Seccomp)" = "1 2" ] && ok "it is uid 65534 without a capability, a group or a way back, behind seccomp" || bad "rights: $(grep -E '^(Uid|Cap|NoNew|Seccomp|Groups)' "/proc/$W/status" | tr '\n' ' ')"
i=$(c awk 'NR==2 {print $NF}' /proc/net/packet)
ls -l "/proc/$W/fd" | grep -q "socket:\[$i\]" && ! ls -l "/proc/$CAP/fd" | grep -q "socket:\[$i\]" && ok "it holds the packet socket; the command, which is root, doesn't" || bad "packet socket $i: $(ls -l "/proc/$CAP/fd" | tail -5)"
grep -q "decoded without rights (uid 65534" "$L/k.err" && ok "and the command says so" || bad "nothing said: $(cat "$L/k.err")"
c ping -c 2 -i 0.2 10.9.0.1 > /dev/null
sleep 1.2
kill -9 "$W"
wait "$CAP"
[ $? = 1 ] && grep -q "the process that reads packets was killed" "$L/k.err" && grep -q "echo request" "$L/k.txt" && grep -q "Saved .* to $L/kill.pcap" "$L/k.txt" && ok "killed: the command ends with 1, says so, and shows what came until then" || bad "killed: $(tail -n 3 "$L/k.txt"; tail -n 3 "$L/k.err")"
[ "$(tshark -r "$L/kill.pcap" -Y icmp 2>/dev/null | wc -l)" = 4 ] && ok "its file is whole up to there" || bad "file: $(tshark -r "$L/kill.pcap" 2>&1 | tail -n 3)"
grep -q "ended after . s, .* packet(s) passed (the process that reads packets was killed" "$L/syslog.txt" && ok "the system log has that end too" || bad "syslog: $(tail -n 2 "$L/syslog.txt")"
ip netns exec client "$CP" net capture c0 promisc seconds 60 > /dev/null 2>&1 &
CAP=$!
sleep 1
wait_for "$CAP"
kill -9 "$CAP"
wait "$CAP" 2> /dev/null
sleep 0.5
[ -n "$W" ] && ! kill -0 "$W" 2> /dev/null && ! c ip -d link show c0 | grep -q "promiscuity 1" && ok "the command killed: the process goes with it, and promiscuous mode" || bad "left behind: $W $(c ip -d link show c0 | head -2)"
ip netns exec client "$CP" net capture c0 seconds 60 > "$L/k.txt" 2> "$L/k.err" &
CAP=$!
sleep 1
wait_for "$CAP"
c ping -c 1 10.9.0.1 > /dev/null
sleep 1.2
kill -STOP "$W"
t0=$(date +%s)
kill -INT "$CAP"
wait "$CAP"
[ $(($(date +%s) - t0)) -le 5 ] && grep -q "silent for 2 seconds" "$L/k.err" && grep -q Captured "$L/k.txt" && ok "one that hangs doesn't keep Ctrl-C waiting" || bad "hangs: $(tail -n 2 "$L/k.err")"
cp "$L/td.pcap" "$L/public.pcap"; chmod 644 "$L/public.pcap"
python3 -c 'import sys; b=open(sys.argv[1],"rb").read(); f=open(sys.argv[2],"wb"); f.write(b[:24]); [f.write(b[24:]) for _ in range(60_000_000//len(b))]' "$L/public.pcap" "$L/large.pcap"
chmod 644 "$L/large.pcap"
setpriv --reuid=1000 --regid=1000 --clear-groups "$CP" net capture read "$L/large.pcap" quiet > "$L/n.txt" 2>&1 &
CAP=$!
wait_for "$CAP"
s="$(is "$W" Uid) $(is "$W" CapEff) $(is "$W" Seccomp)"
[ "$s" = "1000 1000 1000 1000 0000000000000000 2" ] && ok "a file is read behind seccomp as well when an ordinary user reads it" || bad "file as uid 1000: $s"
wait "$CAP"
grep -q Captured "$L/n.txt" && ok "to its end ($(stat -c %s "$L/large.pcap") bytes)" || bad "large file: $(cat "$L/n.txt")"

section "filters"
c "$CP" net capture c0 seconds 14 --json filter tls or dns > "$L/f.json" 2> "$L/f.err" &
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
head -c 3000 "$L/td.pcap" > "$L/cut.pcap"; "$CP" net capture read "$L/cut.pcap" quiet > "$L/n.txt" 2>&1 && grep -q "note: the process that reads packets says: the file ends" "$L/n.txt" && ok "a cut file: read to where it ends, with a note" || bad "cut: $(cat "$L/n.txt")"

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
cpu=$(c sh -c "'$CP' net capture c0 seconds 4 quiet > /dev/null 2>&1 & p=\$!; iperf3 -c 10.9.0.1 -p 5201 -t 3 > /dev/null 2>&1; s=\$(cat /proc/\$p/stat /proc/\$(pgrep -P \$p)/stat 2> /dev/null | awk '{n+=\$14+\$15} END {print n}'); wait \$p; echo \$s")
echo "  info  CPU for 4 s of capture under full load: $cpu ticks (100 a second per core)"
ok "a busy link captured (figures above)"

cleanup
echo
echo "capture lab: $pass passed, $fail failed"
[ "$fail" = 0 ]
