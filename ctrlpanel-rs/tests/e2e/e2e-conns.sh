#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# `ctrlpanel net connections` and `watch` (sys::sockdiag, conns, who, connfilter) against connections
# whose bytes are known: conns-lab.py is both ends, one here and one in a network namespace of its own
# joined by a veth pair (cl-other), and its own count, ss(8) and Python's hashlib are the judges. One
# watch runs beside everything that opens and closes, and is judged at the end, more than a minute after
# the connections that leave something behind in the kernel (FIN-WAIT-2, TIME-WAIT).
#
#   sh e2e-conns.sh /work/ctrlpanel
#
# Root, on a booted system (sweep.py's containers, a virtual machine), with iproute2, python3 (3.6 or
# later) and util-linux (setpriv, unshare, nsenter); strace counts the entered namespaces where it is
# there. It takes under two minutes, ten in an emulated machine; no check looks at the clock. What it
# makes is gone at the end: the namespaces cl-other, cl-idle and cl-quiet, the links cl0 and cl2, the unit
# cl-get, a folder under /tmp.
#
# Each address of the other end takes one kind of connection, so that no port number says it twice.
set -u
CP=${1:-/work/ctrlpanel}
case $CP in /*) ;; *) CP=$PWD/$CP ;; esac
HERE=$(dirname "$0")
L=$(mktemp -d /tmp/conns-lab.XXXXXX)
chmod 755 "$L"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
section() { echo; echo "== $1"; }
PIDS=""
# bg NAME COMMAND...: in the background, its output in NAME.out; its PID is $P_NAME
bg() {
    n=$1
    shift
    "$@" > "$L/$n.out" 2> "$L/$n.err" &
    eval "P_$n=$!"
    PIDS="$PIDS $!"
}
# within SECONDS COMMAND...: until it succeeds; the time is only for a machine that is stuck
within() {
    t=$(($(date +%s) + $1))
    shift
    until "$@"; do
        [ "$(date +%s)" -lt "$t" ] || return 1
        sleep 0.3
    done
}
ready() { within 60 grep -qs ready "$L/$1.out" || bad "the lab's $1 didn't start: $(tail -1 "$L/$1.err")"; }
# judge WHAT ARGS...: the judge below prints a line for each check
judge() {
    LAB=$L CP=$CP python3 "$L/judge.py" "$@" > "$L/verdict" 2>&1 || bad "judge $1: $(grep . "$L/verdict" | tail -1)"
    while read -r word line; do
        case $word in ok) ok "$line" ;; FAIL) bad "$line" ;; info) echo "  info  $line" ;; esac
    done < "$L/verdict"
}
# the same for a question whose answer is its exit code
judge_quiet() { LAB=$L CP=$CP python3 "$L/judge.py" "$@" > /dev/null 2>&1; }
# stop NAME [SIGNAL]: ends one of them; its exit code is $C_NAME
stop() {
    eval "p=\$P_$1"
    kill -"${2:-TERM}" "$p" 2>/dev/null
    wait "$p"
    eval "C_$1=$?"
    PIDS=$(echo " $PIDS " | sed "s/ $p / /")
}
# mark N: a connection to 10.91.0.N, held until a look of the watch has found it: what was there before
# it was seen by that look too
mark() {
    bg mark "$PY" "$LABPY" hold 10.91.0.$1 1 3600
    ready mark
    within 90 judge_quiet looked w.out 10.91.0.$1 opened || bad "the watch found no connection to 10.91.0.$1"
    stop mark
}
UNIT=
FW=
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    PIDS=
    [ -n "$UNIT" ] && systemctl stop cl-get.service 2>/dev/null
    [ -n "$FW" ] && firewall-cmd -q --zone=trusted --remove-interface=cl0 --remove-interface=cl2 2>/dev/null
    for ns in cl-other cl-idle cl-quiet; do ip netns del "$ns" 2>/dev/null; done
    umount "$L/quiet" 2>/dev/null
    for l in cl0 cl2; do ip link del "$l" 2>/dev/null; done
    wait 2>/dev/null
}
trap 'cleanup; rm -rf "$L"' EXIT
trap 'exit 1' INT TERM HUP
cleanup
cp "$HERE/conns-lab.py" "$L/conns-lab.py"
NOBODY="setpriv --reuid=65534 --regid=65534 --clear-groups"
# a folder nobody may enter (a home, a share): the program where everybody can run it
$NOBODY "$CP" --version > /dev/null 2>&1 || { cp "$CP" "$L/ctrlpanel" && chmod 755 "$L/ctrlpanel" && CP=$L/ctrlpanel; }

cat > "$L/judge.py" <<'EOF'
"""One check a line: "ok TEXT", "FAIL TEXT" or "info TEXT". Python 3.6 or later."""
import base64, collections, concurrent.futures, fcntl, hashlib, ipaddress, json, os, pty, pwd, re, resource, select, signal, struct, subprocess, sys, termios, time
LAB, CP = os.environ["LAB"], os.environ["CP"]
OTHER, HERE = "10.91.0.", "10.91.0.1"
SCRIPT = LAB + "/conns-lab.py"
# the names of the Elastic Common Schema 9.6 that watch --json may use; its own are under "ctrlpanel"
ECS = set("""@timestamp container.id container.name container.runtime destination.as.number destination.as.organization.name destination.bytes
destination.geo.country_iso_code destination.ip destination.port ecs.version event.action
event.category event.dataset event.duration event.end event.kind event.module event.outcome event.start event.type host.name message network.community_id
network.direction network.transport network.type process.executable process.name process.pid source.as.number source.as.organization.name source.bytes
source.geo.country_iso_code source.ip source.port user.id user.name""".split())
STAMP = re.compile(r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")


def check(good, text, why=""):
    print("ok" if good else "FAIL", text if good or not why else text + ": " + str(why)[:700])


def run(*cmd, **kw):
    kw.setdefault("timeout", 120)
    p = subprocess.run([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def listed(*words):
    """The list as JSON, with these words after `net connections`."""
    code, out, err = run(CP, "net", "connections", "--json", *words)
    if code:
        raise SystemExit("net connections %s: %s" % (" ".join(words), err))
    return json.loads(out)


def text(name):
    with open(os.path.join(LAB, name)) as f:
        return f.read()


def lab(name):
    """What a client of the lab counted itself."""
    return json.loads(text(name).strip().splitlines()[-1])


def netns(pid):
    return os.stat("/proc/%s/ns/net" % pid).st_ino


def space(r, what="inode"):
    """A row's network namespace: its number, or its name. A container hears of connections that closed in
    the namespace of its host too: their row has only the name nsid N."""
    return (r["network_namespace"] or {}).get(what)


def key(r):
    return (space(r), r["protocol"], r["local"]["ip"], r["local"]["port"], r["remote"]["ip"], r["remote"]["port"])


def community(proto, a, ap, b, bp):
    """https://github.com/corelight/community-id-spec, version 1, seed 0, computed here again."""
    a, b = sorted([(ipaddress.ip_address(a).packed, ap), (ipaddress.ip_address(b).packed, bp)])
    head = struct.pack("!H", 0) + a[0] + b[0] + struct.pack("!BBHH", {"tcp": 6, "udp": 17}[proto], 0, a[1], b[1])
    return "1:" + base64.b64encode(hashlib.sha1(head).digest()).decode()


def ss(*args):
    """The sockets as ss(8) tells them: {(local, remote): (state, everything else)}."""
    out, sockets = run("ss", "-Hn", *args)[1], []
    for line in out.splitlines():
        # what belongs to a socket is on the lines under it, further in
        if line[:1].isspace() and sockets:
            sockets[-1] += " " + line.strip()
        elif line.strip():
            sockets.append(line)
    found = {}
    for s in sockets:
        w = s.split()
        found[(w[3], w[4])] = (w[0], " ".join(w[5:]))
    return found


def number(name, s):
    m = re.search(r"\b%s:(\d+)" % name, s)
    return int(m.group(1)) if m else None


# --------------------------------------------------------------------------------- the list

def the_download(pid):
    """The unit's connection: the list between two looks of ss."""
    before = ss("-tpie", "dst", OTHER + "2", "dport", "=", ":7002")
    rows = listed("filter", "dst:" + OTHER + "2", "port:7002", "is:out")["connections"]
    after = ss("-tpie", "dst", OTHER + "2", "dport", "=", ":7002")
    check(len(rows) == 1 and len(before) == 1, "one download, one row", (len(rows), before))
    if len(rows) != 1 or len(before) != 1:
        return
    r, p, (ends, (state, more)) = rows[0], rows[0]["process"], list(before.items())[0]
    check([p["pid"], p["known_by"]] == [int(pid), "holder"] and "pid=%s," % pid in more, "its process: %s, as systemd and ss have it" % pid, p)
    exe = os.readlink("/proc/%s/exe" % pid)
    check([p["name"], p["executable"], p["script"], p["deleted"]] == [text("/proc/%s/comm" % pid).strip(), exe, SCRIPT, False], "its program: %s, running %s" % (exe, SCRIPT), p)
    check(p["uid"] == 65534 and "uid:65534" in more, "its user: 65534, as in ss", p)
    check(p["unit"] == "cl-get.service", "its unit: cl-get.service", "%s, /proc/%s/cgroup: %s" % (p["unit"], pid, text("/proc/%s/cgroup" % pid).split("\n")[0::9]))
    check(r["direction"] == "out" and not r["local_only"], "its direction: out", r["direction"])
    check([r["state"], r["kernel_state"], state] == ["open", "ESTAB", "ESTAB"], "its state: open, ESTAB", (r["state"], r["kernel_state"], state))
    check(ends == tuple("%s:%s" % (r[e]["ip"], r[e]["port"]) for e in ("local", "remote")), "both ends: %s to %s" % ends, (r["local"], r["remote"]))
    low, high = number("bytes_received", more), number("bytes_received", after.get(ends, ("", ""))[1])
    check(low is not None and high is not None and low <= r["bytes_in"] <= high and low < high, "received: between what ss says before and after (%s, %s, %s)" % (low, r["bytes_in"], high), (low, r["bytes_in"], high))
    check(r["bytes_out"] == len("2000000 bytes a second"), "sent: the 22 bytes of the request", r["bytes_out"])
    check((r["bytes_in_per_second"] or 0) > 0 and r["bytes_out_per_second"] == 0, "it moves: %s bytes a second in, none out" % r["bytes_in_per_second"], r["bytes_out_per_second"])
    check(r["where"] == "private" and r["container"] is None and r["opened"] is None, "a private address, in no container, open before the list began", r)


def all_of_ss():
    """Every connection of this namespace that ss has, and none besides."""
    def end(t):
        # 10.0.0.1%eth0:68, [fe80::1]%eth0:22, [::ffff:10.0.0.1]:80
        host, _, port = t.rpartition(":")
        ip = ipaddress.ip_address(host.replace("[", "").replace("]", "").split("%")[0])
        return str(getattr(ip, "ipv4_mapped", None) or ip), int(port)

    def have(net):
        steady, all_ = set(), set()
        for ends, (state, _) in ss(net).items():
            if state not in ("UNCONN", "LISTEN", "TIME-WAIT") and not ends[1].endswith(":*"):
                both = (end(ends[0]), end(ends[1]))
                all_.add(both)
                if state in ("ESTAB", "SYN-SENT", "CLOSE-WAIT"):
                    steady.add(both)
        return steady, all_
    for proto, net in (("tcp", "-ta"), ("udp", "-ua")):
        # again when something else here opened and closed one between the two looks of ss
        for _ in range(3):
            before = have(net)
            rows = listed("all", "filter", "proto:" + proto)["connections"]
            after = have(net)
            mine = set(((r["local"]["ip"], r["local"]["port"]), (r["remote"]["ip"], r["remote"]["port"])) for r in rows if space(r) == netns("self") and r["state"] in ("open", "ending", "new"))
            gone, new = (before[0] & after[0]) - mine, mine - before[1] - after[1]
            if mine and not gone and not new:
                break
        check(mine and not gone and not new, "%s: every connection of ss is in the list (%s), and no other" % (proto, len(mine)), "missing %s, too many %s" % (sorted(gone)[:5], sorted(new)[:5]))


def the_text():
    code, out, err = run(CP, "net", "connections")
    lines = out.splitlines()
    heads = ["AGE", "PROGRAM", "PID", "DIR", "REMOTE", "STATE", "IN/S", "OUT/S", "ROUND TRIP", "CONTAINER"]
    # (and where the other ends are, on a machine that has a GeoIP database)
    check(code == 0 and re.split(r"\s{2,}", lines[0].strip()) in (heads, heads + ["WHERE"]), "as text: its ten columns", lines[:1] or err)
    m = re.match(r"(\d+) connections?(?:, \d+ still there)?\.", lines[-1])
    check(m and int(m.group(1)) == len(lines) - 2, "its last line counts its rows: " + lines[-1][:60], lines[-1])
    m = re.search(r" (\d+) more between this machine's own programs: ctrlpanel net connections all\.", lines[-1])
    check(m and int(m.group(1)) >= 6 and "127.0.0.1" not in "\n".join(lines[:-1]), "those between its own programs are left out, counted (%s)" % (m and m.group(1)), lines[-1])
    check("\x1b" not in out, "no colours in a pipe")
    held = listed("all", "filter", "dst:" + HERE, "port:7000", "is:out")["connections"]
    lines = run(CP, "net", "connections", "all", "filter", "dst:" + HERE, "port:7000", "is:out")[1].splitlines()[1:-1]
    ports = sorted(int(m.group(1)) for m in (re.search(r"  out :(\d+)  ", l) for l in lines) if m)
    check(len(held) >= 3 and ports == sorted(r["local"]["port"] for r in held) and len(set(lines)) == len(lines), "each line has the port it went out from: %s to one place, no two the same" % len(lines), lines)
    d = listed()
    check(d["status"]["local_left_out"] >= 6 and not any(r["local_only"] for r in d["connections"]), "so are they in JSON: local_left_out %s" % d["status"]["local_left_out"])


def renamed(pid):
    rows = listed("filter", "pid:" + pid)["connections"]
    p = rows[0]["process"] if rows else {}
    exe = os.readlink("/proc/%s/exe" % pid)
    check(p.get("name") == "kworker/9:9" and p.get("executable") == exe and p.get("script") == SCRIPT, "a process that calls itself kworker/9:9 is still %s, running %s" % (exe, SCRIPT), p)
    line = [l for l in run(CP, "net", "connections", "filter", "pid:" + pid)[1].splitlines() if pid in l.split()]
    check(line and "kworker/9:9 conns-lab.py" in line[0], "the text names both: kworker/9:9 conns-lab.py", line)


def spaces(server, other, lonely, lonely_client):
    """Connections of other network namespaces: the one joined by a veth pair, and one without a number."""
    d = listed("all")
    ns, own = netns(server), netns("self")
    inside = [r for r in d["connections"] if space(r) == ns]
    came = [r for r in inside if r["local"] == {"ip": OTHER + "2", "port": 7002}]
    check(len(came) == 1 and came[0]["direction"] == "in" and came[0]["process"]["pid"] == int(server) and came[0]["process"]["script"] == SCRIPT, "cl-other: the download's other end came in on 7002, to process %s" % server, came)
    went = [r for r in inside if r["process"]["pid"] == int(other)]
    check(len(went) == 3 and all(r["direction"] == "out" and r["remote"] == {"ip": HERE, "port": 7000} for r in went), "cl-other: its own three go out, to %s:7000" % HERE, went)
    check(inside and all(space(r, "name") == "cl-other" and r["container"] is None for r in inside), "all %s of them are in cl-other, the name ip netns gave" % len(inside), sorted(set(str(r["network_namespace"]) for r in inside)))
    mine = [r for r in d["connections"] if space(r) == own]
    check(mine and all(space(r, "name") is None for r in mine), "this machine's own %s have no such name" % len(mine))
    here = [r for r in mine if r["remote"]["ip"] == OTHER + "2" and r["direction"] == "in"]
    check(len(here) == 3 and set(r["local"]["port"] for r in here) == {7000}, "and the same three come in here, on 7000", here)
    ns = netns(lonely)
    ends = [(r["direction"], r["process"]["pid"], r["local_only"]) for r in d["connections"] if space(r) == ns]
    check(sorted(ends) == sorted([("out", int(lonely_client), True)] * 2 + [("in", int(lonely), True)] * 2), "a namespace without a name or a number: both ends of its two connections, each with its process", ends)
    number = [l for l in run("ip", "netns", "list-id")[1].splitlines() if l.strip()]
    check(d["status"]["namespaces"] >= 2 and d["status"]["namespaces_missed"] == 0, "%s other namespaces read, none missed" % d["status"]["namespaces"], d["status"])
    print("info", "numbers of namespaces here:", "; ".join(number) or "none")


def words(get, server, renamed_pid, silent):
    """Every word picks what it should: compared with the whole list, taken before and after."""
    get, server, renamed_pid, silent = int(get), int(server), int(renamed_pid), int(silent)
    first = listed("all")["connections"]
    ip, port = (lambda r, e: r[e]["ip"] or ""), (lambda r, e: r[e]["port"] or 0)
    ends = ("local", "remote")
    pid = lambda r: r["process"]["pid"]
    net = lambda n: (lambda r: any(ipaddress.ip_address(r[e]["ip"]) in ipaddress.ip_network(n) for e in ends if r[e]["ip"] and (":" in r[e]["ip"]) == (":" in n)))
    script = lambda r: r["process"]["script"] or ""
    cases = [
        ("process:conns-lab.py", lambda r: script(r) == SCRIPT),
        ("process:KWORKER", lambda r: pid(r) == renamed_pid),
        ("process:=kworker/9:9", lambda r: pid(r) == renamed_pid),
        ("process:=late.py", lambda r: script(r).endswith("/late.py")),
        ("process:=conns-lab.py", lambda r: script(r) == SCRIPT),
        ("process:kworker/?:*", lambda r: pid(r) == renamed_pid),
        ("pid:%s" % get, lambda r: pid(r) == get),
        ("pid:%s,%s" % (get, server), lambda r: pid(r) in (get, server)),
        ("pid:%s-%s" % (get, get + 1), lambda r: pid(r) in (get, get + 1)),
        ("unit:cl-get.service", lambda r: pid(r) == get),
        ("user:65534", lambda r: r["process"]["uid"] == 65534),
        ("user:root", lambda r: r["process"]["uid"] == 0),
        ("container:cl-other", lambda r: space(r) == netns(server)),
        ("container:*", lambda r: space(r) != netns("self")),
        ("port:7002", lambda r: 7002 in (port(r, "local"), port(r, "remote"))),
        ("port:7002,7004", lambda r: {7002, 7004} & {port(r, "local"), port(r, "remote")}),
        ("port:7001-7003", lambda r: any(7001 <= port(r, e) <= 7003 for e in ends)),
        ("sport:7002", lambda r: port(r, "local") == 7002),
        ("dport:7002", lambda r: port(r, "remote") == 7002),
        ("host:10.91.0.4", lambda r: "10.91.0.4" in (ip(r, "local"), ip(r, "remote"))),
        ("host:127.0.0.0/8", net("127.0.0.0/8")),
        ("host:10.91.0.96/27", net("10.91.0.96/27")),
        ("host:10.91.", lambda r: any(ip(r, e).startswith("10.91.") for e in ends)),
        ("src:10.91.0.2", lambda r: ip(r, "local") == "10.91.0.2"),
        ("dst:10.91.0.2", lambda r: ip(r, "remote") == "10.91.0.2"),
        ("dst:*.99", lambda r: ip(r, "remote").endswith(".99")),
        ("state:open", lambda r: r["kernel_state"] == "ESTAB"),
        ("state:new", lambda r: pid(r) == silent),
        ("state:syn-sent", lambda r: pid(r) == silent),
        ("state:ending", lambda r: port(r, "remote") == 7004),
        ("state:close-wait", lambda r: r["kernel_state"] == "CLOSE-WAIT"),
        ("state:new,ending", lambda r: pid(r) == silent or port(r, "remote") == 7004),
        ("proto:udp", lambda r: port(r, "remote") == 7003 or r["protocol"] == "udp"),
        ("proto:tcp", lambda r: r["protocol"] == "tcp"),
        ("is:out", lambda r: r["direction"] == "out"),
        ("is:in", lambda r: r["direction"] == "in"),
        ("is:local", lambda r: ip(r, "local") == ip(r, "remote")),
        ("where:loopback", lambda r: ip(r, "remote").startswith("127.") or ip(r, "remote") == "::1"),
        ("where:private", lambda r: r["where"] == "private"),
        ("not port:7002", lambda r: 7002 not in (port(r, "local"), port(r, "remote"))),
        ("!port:7002", lambda r: 7002 not in (port(r, "local"), port(r, "remote"))),
        ("-- -port:7002", lambda r: 7002 not in (port(r, "local"), port(r, "remote"))),
        ("port:7002 is:out", lambda r: port(r, "remote") == 7002),
        ("not is:local not port:7000 proto:tcp", lambda r: not r["local_only"] and 7000 not in (port(r, "local"), port(r, "remote")) and r["protocol"] == "tcp"),
        ("kworker", lambda r: pid(r) == renamed_pid),
        ('"kworker/9:9"', lambda r: pid(r) == renamed_pid),
        ("10.91.0.99", lambda r: ip(r, "remote") == "10.91.0.99"),
        ("SYN-SENT", lambda r: pid(r) == silent),
    ]
    if any(":" in ip(r, "remote") for r in first):
        cases += [
            ("is:ipv6", lambda r: ":" in ip(r, "remote")),
            ("not is:ipv6", lambda r: ":" not in ip(r, "remote")),
            ("host:fd91::/64", net("fd91::/64")),
            ("dst:fd91::4", lambda r: ip(r, "remote") == "fd91::4"),
            ("host:fd91:0:0::0004", lambda r: "fd91::4" in (ip(r, "local"), ip(r, "remote"))),
            ("host:::1", lambda r: "::1" in (ip(r, "local"), ip(r, "remote"))),
        ]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        got = list(pool.map(lambda c: listed("all", "filter", *c[0].split(" "))["connections"], cases))
    last = listed("all")["connections"]
    # a connection that comes or goes meanwhile is no judge
    same = dict((key(r), r) for r in last if (key(r), r["state"]) in set((key(f), f["state"]) for f in first))
    wrong = 0
    for (w, holds), rows in zip(cases, got):
        want = set(k for k, r in same.items() if holds(r))
        have = set(key(r) for r in rows) & set(same)
        if want == have and want and (len(want) < len(same)):
            continue
        wrong += 1
        name = lambda k: "%s:%s>%s:%s" % k[2:]
        check(False, "filter %s" % w, "of %s, %s should pass and %s do; missing %s, too many %s" % (len(same), len(want), len(have), [name(k) for k in want - have][:4], [name(k) for k in have - want][:4]))
    check(not wrong, "%s filters, each picks from %s connections what the lab says it should" % (len(cases), len(same)), "%s don't" % wrong)


def proven():
    """Who began it: a program listens on the port it connects from, one listens no more, one has a low port."""
    way = lambda *words: [(r["direction"], r["local"]["port"], r["remote"]["port"], space(r, "name")) for r in listed("filter", *words)["connections"]]
    check(sorted(way("dst:" + OTHER + "45", "sport:8443,1054", "is:out")) == [("out", 1054, 7000, None), ("out", 8443, 7000, None)], "from a port that is listened on here too, and from a low one: both went out", way("dst:" + OTHER + "45"))
    check(not way("dst:" + OTHER + "45", "is:in"), "and neither came in")
    both = sorted((d, l == 44444, n) for d, l, r, n in way("port:44444"))
    check(both == [("in", True, None), ("out", False, "cl-other")], "one that came in to a port the kernel gives, which nobody listens on any more: in here, out there", both)


def undecided(port):
    """A connection of which nobody can tell who started it: said where a word asks for that."""
    to = "dst:" + OTHER + "45"
    d = listed("filter", "is:out", to)
    want = "1 more whose program, user, port or direction isn't known: leave that word out to see them"
    check(not d["connections"] and want in d["status"]["missing"], "UDP from port %s, which is open for all here as well: is:out can't tell, and says so" % port, d)
    rows = listed("filter", "not", "is:in", "not", "dport:80,443", to)["connections"]
    check([(r["direction"], r["local"]["port"]) for r in rows] == [(None, int(port))], "not is:in has it", rows)
    line = run(CP, "net", "connections", "filter", "is:out", to)[1].strip()
    check(line.startswith("0 of ") and " May be missing: " in line and want in line, "as text: " + line, line)


def places():
    """where: without a database can't find an address on the Internet, and says so."""
    if json.loads(run(CP, "net", "geoip", "--json")[1]).get("databases"):
        return print("info", "there are GeoIP databases here")
    to, want = "dst:11.91.0.99", "places: no GeoIP database here, so where: knows only private, loopback and the like"
    for words, n in ((["where:US"], 0), (["not", "where:US"], 1)):
        d = listed("filter", *(words + [to]))
        check(len(d["connections"]) == n and want in d["status"]["missing"], "filter %s: %s, and that there is no GeoIP database" % (" ".join(words), n), d["status"])
    code, out, err = run(CP, "net", "connections", "watch", "seconds", "1", "filter", "where:US", to)
    check(code == 0 and want in err and want in out, "a watch says so at its start and at its end", (out, err))


def wrong_words():
    """A sentence that names the word, exit code 1, and nothing on standard output."""
    cases = [
        (["filter", "port:x"], "port:x: a port"), (["filter", "port:0"], "port:0: a port"), (["filter", "port:70000"], "port:70000: a port"),
        (["filter", "port:9-1"], "from the lower number to the higher"), (["filter", "port:"], "port:: needs a value: port:443"),
        (["filter", "pid:curl"], "pid:curl: a process ID"), (["filter", "user:no-such-user"], "no account of that name"),
        (["filter", "state:gone"], "state:gone: new, open, ending, closed, failed, idle"), (["filter", "proto:icmp"], "proto:icmp: tcp or udp, or a protocol"),
        (["filter", "is:big"], "is:big: is: takes out, in"), (["filter", "host:example.com"], "names aren't looked up"),
        (["filter", "host:10.0.0.0/33"], "a number from 0 to 32"), (["filter", "host:10.0.0.5:443"], "host:10.0.0.5 port:443"),
        (["filter", "host:fe80::1%eth0"], "without its zone"), (["filter", "prot:tcp"], "prot:tcp: not a word known here"),
        (["filter", "port:7000", "or", "port:7002"], "or: every word must hold; ports go in a list: port:80,443"), (["filter", "port:7000", "&&", "is:out"], "&&: every word must hold"),
        (["filter", "(", "port:7000", ")"], "(: every word must hold"), (["filter", "port", "7000"], "port: the value goes right after a colon: port:443"),
        (["filter", "port=7000"], "port=7000: the value goes right after a colon"), (["filter", "process:python3,sh"], "one at a time; quote a comma"),
        (["filter", "state:time-wait"], "TIME-WAIT isn't listed: both ends have closed"), (["filter", ""], "filter needs words after it"), (["watch", "filter", " "], "filter needs words after it"),
        (["filter", "port:443", "not"], "not: needs a word after it"), (["filter", '"abc'], "isn't closed"), (["filter"], "filter needs words after it"),
        (["port:443"], "go after `filter`"), (["seconds", "5"], "seconds goes with watch"), (["watch", "seconds", "soon"], "seconds soon: a number"),
        (["watch", "filter", "port:x"], "port:x: a port"), (["everything"], "everything: not a word this takes"),
        (["packets"], "packets goes with watch"), (["watch", "eth0", "packets"], "an interface goes after packets"), (["watch", "filter", "port:443", "hook"], "hook goes before filter"),
        (["watch", "packets", "nosuch0"], "no interface here has that name"), (["filter", "app:gopher"], "a protocol, or several with commas"), (["filter", "vlan:x"], "the number of a VLAN"),
    ]
    wrong = 0
    for w, want in cases:
        for more in ([], ["--json"]):
            code, out, err = run(CP, "net", "connections", *(w + more))
            if code != 1 or out or want not in err or "panicked" in err:
                wrong += 1
                check(False, "net connections %s" % " ".join(w + more), "exit code %s, said: %s%s" % (code, out[:100], err[:200]))
    check(not wrong, "%s wrong words, each refused with a sentence that names it and exit code 1" % len(cases), "%s aren't" % wrong)


def full():
    """What can't be written is an error, not a panic."""
    for more, where in (("", "> /dev/full"), ("--json", "2> /dev/full")):
        # what the watch says of itself goes to standard error, the sum of --json too
        code, out, err = run("sh", "-c", '"$0" net connections watch seconds 1 filter port:1 %s %s' % (more, where), CP)
        check(code == 1 and "panicked" not in err and (more or "can't write the sum: No space left on device" in err), "a sum that can't be written%s: exit code 1, no panic" % (" (--json)" if more else ""), (code, out, err))


def nobody(get):
    cmd = "setpriv --reuid=65534 --regid=65534 --clear-groups".split() + [CP, "net", "connections"]
    code, out, err = run(*(cmd + ["all", "--json"]))
    check(code == 0 and not err, "it runs as nobody", (code, err))
    d = json.loads(out)
    st, rows = d["status"], d["connections"]
    check(st["root"] is False and any("the programs of other users" in m and "without root" in m for m in st["missing"]), "it says what is missing: " + (st["missing"] or ["nothing"])[0], st)
    mine = [r["process"] for r in rows if r["process"]["uid"] == 65534]
    check([(p["pid"], p["known_by"]) for p in mine] == [(int(get), "holder")], "nobody's own program is named: %s" % get, mine)
    others = [r["process"] for r in rows if r["process"]["uid"] == 0]
    check(len(others) >= 8 and all((p["pid"], p["name"], p["known_by"]) == (None, None, "needs-root") for p in others), "root's %s: no program, as that needs root" % len(others), [p for p in others if p["known_by"] != "needs-root"][:3])
    down = [r for r in rows if r["process"]["uid"] == 65534]
    check(down and down[0]["bytes_in"] > 0 and down[0]["rtt_ms"] is not None, "the kernel's counters are there without root")
    check(set(space(r) for r in rows) <= {netns("self")}, "nothing of other namespaces")
    code, out, err = run(*(cmd + ["all"]))
    check(code == 0 and "May be missing: the programs of other users, and connections inside containers: this runs without root" in out.splitlines()[-1], "as text: the last line says so", out.splitlines()[-1:])


def blind(shut):
    """What can't be looked into from here, or isn't there: no program is made up, and the reason is said."""
    less = "setpriv --bounding-set -sys_ptrace --inh-caps -sys_ptrace".split()
    ways = [("root without CAP_SYS_PTRACE", less, "its process can't be looked into from here (that takes CAP_SYS_PTRACE)"),
            ("root with its own PIDs alone", "unshare -p -f --mount-proc".split(), "its process may be outside this PID namespace (container)")]
    for what, cmd, why in ways:
        code, out, err = run(*(cmd + [CP, "net", "connections", "all", "--json"]))
        d = json.loads(out) if code == 0 else {"connections": [], "status": {"missing": [err]}}
        # a service of root's that has given up more rights than this can still be looked into (NetworkManager)
        rows = [r["process"] for r in d["connections"] if r["state"] == "open" and space(r) == netns("self") and (r["process"]["known_by"] != "holder" or r["process"]["name"] == "python3")]
        words = set(p["known_by"] for p in rows)
        check(len(rows) >= 8 and words <= {"unseen", "listener"} and "unseen" in words and all(p["uid"] is not None for p in rows), "%s: none of %s is called no process's, and whose they are is known" % (what, len(rows)), (words, len(rows), err))
        check(any(m.startswith("the program of ") and why in m for m in d["status"]["missing"]), "and it says why: " + why, d["status"]["missing"])
    # an ordinary user's own process, that only root may look into
    mine = [r["process"] for r in json.loads(run(*("setpriv --reuid=65534 --regid=65534 --clear-groups".split() + [CP, "net", "connections", "--json", "filter", "dst:" + OTHER + "2", "user:65534"]))[1])["connections"]]
    check(sorted(p["known_by"] for p in mine) == ["holder", "needs-root"], "nobody's own process that refuses: it needs root", mine)
    row = [r["process"] for r in listed("filter", "pid:%s" % shut)["connections"]]
    check([(p["known_by"], p["uid"]) for p in row] == [("holder", 65534)], "and root names it", row)
    # a kernel that doesn't tell of closed sockets
    with open(LAB + "/osrelease", "w") as f:
        f.write("3.10.0-1160.el7.x86_64\n")
    code, out, err = run("unshare", "-m", "sh", "-c", 'mount --bind "$0" /proc/sys/kernel/osrelease && exec "$1" net connections all', LAB + "/osrelease", CP)
    check(code == 0 and "what opens and closes between two looks: the kernel's messages about closed sockets can't be read: this kernel doesn't report closed sockets (that began with 4.2)" in out.splitlines()[-1], "a kernel before 4.2: the last line says what that means", (code, out.splitlines()[-1:], err))


def held_oddly(away):
    """A program that isn't where its connection is, one that nobody has taken yet, and code from a pipe."""
    rows = [r for r in listed("all", "filter", "port:7010")["connections"] if r["state"] == "open"]
    check(len(rows) == 2 and set(space(r) for r in rows) == {netns("self")} and all(r["process"]["known_by"] == "holder" for r in rows), "a server that went to a network of its own: both ends are where the connection is", [(space(r), r["process"]) for r in rows])
    rows = sorted((r["direction"], space(r, "name"), r["process"]["known_by"], r["process"]["pid"]) for r in listed("all", "filter", "port:7012")["connections"])
    check(rows == [("in", "cl-idle", "holder", int(away)), ("out", "cl-idle", "holder", int(away))], "a namespace that no process is in, kept by ip netns: both ends of its connection, with their process", rows)
    rows = {r["direction"]: r["process"] for r in listed("all", "filter", "port:7011")["connections"]}
    check({d: p["known_by"] for d, p in rows.items()} == {"out": "holder", "in": "listener"}, "one that waits to be accepted has the program that listens", rows)
    code = b"import socket, sys, time\ns = socket.create_connection((sys.argv[1], 7000))\nprint('ready', flush=True)\ntime.sleep(3600)\n"
    p = subprocess.Popen(["python3", "-", OTHER + "46"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    q = subprocess.Popen(["python3", "-Ic", code.decode() + "# password=hunter2", OTHER + "46"], stdout=subprocess.PIPE)
    p.stdin.write(code)
    p.stdin.close()
    said = [x.stdout.readline() for x in (p, q)]
    out = run(CP, "net", "connections", "--json", "filter", "dst:" + OTHER + "46")[1]
    rows = {r["process"]["pid"]: r["process"]["script"] for r in json.loads(out)["connections"]}
    check(said == [b"ready\n"] * 2 and rows == {p.pid: None, q.pid: "-c"}, "a program from standard input has no script, one given as text is -c", (said, rows))
    check("hunter2" not in out and "hunter2" not in run(CP, "net", "connections", "filter", "dst:" + OTHER + "46")[1], "and its text is nowhere in the list")
    for x in (p, q):
        x.kill()
        x.wait()


def ends_kept():
    """Closed here first, the other side not done: the kernel keeps a small entry that is no connection."""
    fin = lambda: set(k for k, v in ss("-ta").items() if v[0] in ("FIN-WAIT-2", "TIME-WAIT") and k[1].startswith(OTHER + "14:"))
    # they are FIN-WAIT-1, and still connections, until the other end has acknowledged: 40 ms or so
    before, end = fin(), time.monotonic() + 30
    while len(before) < 20 and time.monotonic() < end:
        time.sleep(0.1)
        before = fin()
    rows = [r for r in listed("all")["connections"] if r["remote"]["ip"] == OTHER + "14"]
    left = before & fin()
    check(left and not rows, "%s of them are still FIN-WAIT-2 or TIME-WAIT in ss, and none is in a new list" % len(left), [(r["state"], r["kernel_state"], r["local"]) for r in rows][:5] if left else "ss shows none: nothing was tried")


def many(client, server):
    n = 2000
    seen = len(ss("-t", "dst", OTHER + "17"))
    d = listed("all", "filter", "host:" + OTHER + "17")
    rows, late = d["connections"], [r for r in d["connections"] if r["process"]["known_by"] == "not-yet"]
    # the list waits eight seconds at most for the programs: on a slow machine it can come without some, and
    # says so (the watch has them all at the end)
    whose = lambda r, pid: r["process"]["pid"] == int(pid) or r["process"]["known_by"] == "not-yet"
    out = [r for r in rows if r["direction"] == "out" and whose(r, client)]
    came = [r for r in rows if r["direction"] == "in" and whose(r, server)]
    check(seen == n and len(out) == n and len(set(r["local"]["port"] for r in out)) == n, "2,000 connections held at once: all here, each with its process", (seen, len(out), len(rows)))
    check(len(came) == n and len(rows) == 2 * n, "and all 2,000 in cl-other", (len(came), len(rows)))
    check(bool(late) == any("not found yet" in m for m in d["status"]["missing"]), "a program that isn't found in time is said to be missing (%s here)" % len(late), d["status"]["missing"])
    check(d["status"]["over_the_limit"] == 0 and d["status"]["open"] >= 2 * n, "none over the limit, %s open in all" % d["status"]["open"], d["status"])
    last = run(CP, "net", "connections", "filter", "dst:" + OTHER + "17")[1].splitlines()[-1]
    check(last.startswith("2000 of "), "as text: " + last[:60], last)


def processor():
    """What 30 seconds of watching cost beside them, held against ss(8) on the same machine: a slow or
    emulated one makes both dearer."""
    def cost(*cmd):
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        done = run(*cmd)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        return after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime, done
    there = ["ip", "netns", "exec", "cl-other"]
    once = min(cost("ss", "-Htnpi")[0] + cost(*(there + ["ss", "-Htnpi"]))[0] for _ in range(3))
    used, (code, out, err) = cost(CP, "net", "connections", "watch", "all", "seconds", "30")
    m = re.search(r"; (\d+) open before", out)
    check(code == 0 and m and int(m.group(1)) >= 4000 and 0 < used < 30 * once, "30 seconds of watching them: %.2f s of one processor; ss -tnpi once a second in both namespaces would take %.2f s" % (used, 30 * once), (code, used, once, out[-300:], err[-200:]))


def entered():
    """Into each namespace once, not at every look: strace counts, over ten looks and more."""
    trace = LAB + "/trace"
    others = listed("all")["status"]["namespaces"]
    p = subprocess.Popen(["strace", "-f", "-qq", "-e", "trace=setns,sendto", "-o", trace, CP, "net", "connections", "watch", "all"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    end, looks = time.monotonic() + 900, 0
    while looks < 10 and time.monotonic() < end and p.poll() is None:
        time.sleep(1)
        # four questions for each namespace, this one too, at every look
        looks = len(re.findall(r"\bsendto\([^\n]*(?:SOCK_DIAG|nlmsg_type=0x14|\\24\\0)", text("trace"))) // (4 * (others + 1)) if os.path.exists(trace) else 0
    for q in os.listdir("/proc"):
        try:
            if q.isdigit() and int(text("/proc/%s/stat" % q).rpartition(")")[2].split()[1]) == p.pid:
                os.kill(int(q), signal.SIGINT)
        except OSError:
            pass
    out = p.communicate(timeout=60)[0].decode()
    calls = len(re.findall(r"\bsetns\(", text("trace")))
    check(looks >= 10 and 0 < calls <= 2 * others + 2 and "(stopped)" in out, "%s setns calls for %s other namespaces in %s looks" % (calls, others, looks), (calls, others, looks, out[-200:]))


def stalled():
    """A reader that takes nothing: Ctrl-C ends the watch, and so does its time."""
    for more, how in (([], "Ctrl-C"), (["seconds", "4"], "seconds 4")):
        p = subprocess.Popen([CP, "net", "connections", "watch", "all"] + more + ["--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        held, end = b"\0" * 4, time.monotonic() + 120
        # 64 KiB, less what is left of each page where a line didn't fit
        while struct.unpack("i", held)[0] < 45000 and time.monotonic() < end and p.poll() is None:
            time.sleep(0.2)
            held = fcntl.ioctl(p.stdout, termios.FIONREAD, held)
        full = struct.unpack("i", held)[0]
        if not more:
            p.send_signal(signal.SIGINT)
        try:
            code = p.wait(120)
        except subprocess.TimeoutExpired:
            code = "it hangs"
            p.kill()
        out, err = (x.decode() for x in p.communicate())
        n = collections.Counter(json.loads(l)["event"]["action"] for l in out.splitlines())
        m = SUM.search(err)
        check(full >= 45000 and code == 0 and m and bool(m.group("stopped")) == (not more) and "nobody read on" in err, "nobody reads what watch --json writes: %s ends it, with the sum" % how, (full, code, err[-300:]))
        check(m and (int(m.group("opened")), int(m.group("closed")), int(m.group("before"))) == (n["connection-opened"], n["connection-closed"], n["connection-open"]) and n["connection-open"] > 20, "which counts what was written: %s there before" % n["connection-open"], (n, err[-300:]))


def head():
    """`| head -1` ends the watch, also when nothing more happens."""
    for w, what in ((["--json"], "watch --json | head -1"), (["filter", "dst:%s9" % OTHER], "watch | head -1")):
        # a session of its own: whatever hangs can be ended as a whole
        p = subprocess.Popen(["sh", "-c", '( "$0" net connections watch all "$@"; echo "code $?" >&2 ) | head -1', CP] + w, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=os.setsid)
        end = time.monotonic() + 60
        while p.poll() is None and time.monotonic() < end:
            if len(w) > 1:
                run("python3", SCRIPT, "short", OTHER + "9", 1)
            select.select([], [], [], 0.5)
        done = p.poll() is not None
        if not done:
            os.killpg(p.pid, signal.SIGKILL)
        out, err = (x.decode() for x in p.communicate())
        # 141: ended by the signal a closed pipe gives (SIGPIPE), as most programs are
        check(done and len(out.splitlines()) == 1 and re.search(r"^code (0|141)$", err, re.M) and "panicked" not in err, "%s: one line, and it ends" % what, (done, out[:200], err[-200:]))


def ctrl_c():
    """In a terminal: lines, Ctrl-C, the sum."""
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm"
        os.execv(CP, [CP, "net", "connections", "watch", "all", "filter", "dst:%s9" % OTHER, "port:7000"])
    got, sent, end = b"", False, time.monotonic() + 60
    while time.monotonic() < end:
        if select.select([fd], [], [], 0.5)[0]:
            try:
                got += os.read(fd, 65536)
            except OSError:
                break
        elif not sent and b"  closed" not in re.sub(rb"\x1b\[[0-9;]*m", b"", got):
            run("python3", SCRIPT, "short", OTHER + "9", 1)
        elif not sent:
            os.write(fd, b"\x03")
            sent = True
    try:
        os.kill(pid, 0 if not sent else signal.SIGCONT)
    except OSError:
        pass
    done, status = os.waitpid(pid, os.WNOHANG)
    for _ in range(50):
        if done:
            break
        time.sleep(0.1)
        done, status = os.waitpid(pid, os.WNOHANG)
    if not done:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    t = re.sub(r"\x1b\[[0-9;]*m", "", got.decode("utf-8", "replace")).replace("\r", "").replace("^C", "")
    m = re.search(r"Watched [\d.]+ s \(stopped\): (\d+) opened, (\d+) closed, 0 failed; those that closed received ", t)
    lines = [len(re.findall(r"^\d\d:\d\d:\d\d\.\d{3}  %s  " % w, t, re.M)) for w in ("opened", "closed")]
    check(done and status == 0 and m and [int(x) for x in m.groups()] == lines and lines[1] > 0, "Ctrl-C in a terminal ends a watch with its sum: %s" % (m and m.group(0)), (done, status, t[-500:]))


# --------------------------------------------------------------------------------- the watch

def events(name):
    ev = []
    for n, line in enumerate(text(name).splitlines(), 1):
        try:
            ev.append(json.loads(line))
        except ValueError as e:
            raise SystemExit("%s, line %s isn't JSON (%s): %s" % (name, n, e, line[:200]))
    return ev


class Watch:
    """The events of a watch, by connection."""

    def __init__(self, name):
        self.name, self.events, self.conns = name, events(name), collections.OrderedDict()
        for e in self.events:
            if "ctrlpanel" in e:
                self.conns.setdefault(e["ctrlpanel"]["connection"]["id"], []).append(e)

    def to(self, ip, here, proto="tcp", ns=None):
        """Those to this address (its last number), as this end (here) or the other had them."""
        found = []
        for c in self.conns.values():
            e = c[-1]
            space = e["ctrlpanel"].get("network_namespace", {}).get("name")
            if e["network"]["transport"] == proto and e.get("destination", {}).get("ip") == ip and ((space is None) if here else space == "cl-other") and "failed" != e["ctrlpanel"]["connection"]["state"]:
                found.append(c)
        return found


def acts(c):
    return [e["event"]["action"][len("connection-"):] for e in c]


BOTH = ["opened", "closed"]


def moved(e):
    """What this end sent and received."""
    a, b = e.get("source", {}).get("bytes"), e.get("destination", {}).get("bytes")
    return (b, a) if e["network"]["direction"] == "ingress" else (a, b)


def exact(what, conns, n, sent, received, more=lambda e: True):
    """n of them, each opened once and closed once, with exactly these bytes: one more received where the
    kernel counts the other end's FIN."""
    odd = [(acts(c), c[-1].get("source"), c[-1].get("destination")) for c in conns if acts(c) != BOTH]
    check(len(conns) == n and not odd, "%s: exactly %s opened and %s closed" % (what, n, n), (len(conns), odd[:3]))
    last = [c[-1] for c in conns]
    odd = [(moved(e), e) for e in last if moved(e)[0] != sent or moved(e)[1] not in (received, received + 1) or not more(e)]
    check(last and not odd, "each of them with its bytes, %s sent and %s received" % (sent, received), odd[:2] or "none")
    return conns


def short(name):
    """The 200 there and the 50 back, by both ends, and the client's own sum."""
    w = Watch(name)
    out = exact("200 short ones, their end here", w.to(OTHER + "10", True), 200, 100, 300)
    mine, there = lab("short.out"), sum(c[-1]["destination"].get("bytes", 0) for c in out)
    check(mine["n"] == 200 and sum(c[-1]["source"].get("bytes", 0) for c in out) == mine["sent"] and mine["received"] <= there <= mine["received"] + 200, "together what the client counted: %s sent, %s received (and a FIN for each at most)" % (mine["sent"], mine["received"]), (mine, there))
    return w, out


def traffic(server, here_server, lonely, held):
    w, out = short("w.out")
    lost = [e for e in w.events if e["event"]["action"] == "events-lost"]
    # it hears the closes of the whole machine: when they are too many it leaves them for a while
    deaf = re.search(r"closed sockets can't be read: (.*?)[.;]", text("w.err"))
    check(not lost and not deaf, "no message of the kernel was lost", "%s times%s: the counts below can't be right" % (len(lost), deaf and ", or left (%s)" % deaf.group(1) or ""))
    named = [c[-1]["process"].get("name") for c in out if "process" in c[-1]]
    check(set(named) <= {"python3"}, "their program is python3 or not known, never another (%s of 200 known)" % len(named), set(named))
    by = lambda pid: (lambda e: e["process"].get("pid") == int(pid) and e["ctrlpanel"]["process"]["known_by"] in ("holder", "listener"))
    exact("the other end of them, in cl-other", w.to(OTHER + "10", False), 200, 300, 100, by(server))
    exact("50 the other way, their end in cl-other", w.to("10.91.0.30", False), 50, 100, 300)
    exact("the ends here, each with the program that listens", w.to("10.91.0.30", True), 50, 300, 100, by(here_server))

    failed = [c for c in w.conns.values() if c[-1]["ctrlpanel"]["connection"]["state"] == "failed" and c[-1].get("destination", {}).get("ip") == OTHER + "11"]
    check(len(failed) == 20 and all(acts(c) == ["closed"] and c[0]["event"].get("outcome") == "failure" for c in failed) and not w.to(OTHER + "11", True), "20 refused ones: 20 failed, none opened", (len(failed), [acts(c) for c in failed][:3], len(w.to(OTHER + "11", True))))

    reset = w.to(OTHER + "12", True)
    state = lambda c: (acts(c), c[-1]["ctrlpanel"]["connection"].get("end"), c[-1]["ctrlpanel"]["connection"]["state"])
    odd = [state(c) for c in reset if state(c) != (BOTH, "reset", "closed") or "outcome" in c[-1]["event"]]
    check(len(reset) == 10 and not odd, "10 that their program resets at once (SO_LINGER 0): opened and closed, none failed", (len(reset), odd[:3]))
    odd = [c[-1]["source"] for c in reset if c[-1].get("source", {}).get("bytes", 1000) not in (0, 1000)]
    check(reset and not odd, "their bytes, where a look had not seen them: not known", odd[:3])
    slow = w.to(OTHER + "13", True)
    totals = [(state(c), moved(c[-1])) for c in slow]
    check(totals == [((BOTH, "reset", "closed"), (1000, 300))], "one reset after a look had seen it: closed, with the 1,000 and 300 bytes known until then", totals)

    left = exact("20 closed here first, a minute and more ago", w.to(OTHER + "14", True), 20, 100, 0)
    exact("and their other ends, which stayed", w.to(OTHER + "14", False), 20, 0, 100)
    ago = time.time() - max(time.mktime(time.strptime(c[-1]["event"]["end"][:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone for c in left) if left else 0
    check(ago > 60, "no ghost of them came in the %d seconds since" % ago)

    got, udp = lab("udp.out"), w.to(OTHER + "2", True, "udp")
    check([acts(c) for c in udp] == [BOTH] and "bytes" not in udp[0][-1]["source"] and got["n"] == 1, "a UDP socket that sent %s bytes: one opened, one closed, and no count, as the kernel has none" % got["sent"], [(acts(c), c[-1].get("source")) for c in udp])
    looked = [e for e in w.events if OTHER + "15" in (e.get("source", {}).get("ip"), e.get("destination", {}).get("ip"))]
    check(lab("lookup.out")["n"] == 20 and not looked, "20 UDP sockets connected without sending (getaddrinfo): nothing", looked[:2])

    get, down = lab("get.out"), w.to(OTHER + "2", True)
    e = down[0][-1] if len(down) == 1 else {"source": {}, "destination": {}, "process": {}}
    check(len(down) == 1 and acts(down[0]) == ["open", "closed"] and e["source"].get("bytes") == get["sent"] and e["destination"].get("bytes") in (get["received"], get["received"] + 1), "the download at its end: %s bytes, as the client counted them" % get["received"], (get, [acts(c) for c in down], e["source"], e["destination"]))
    check(e["process"].get("executable") and e.get("user") == {"id": "65534", "name": pwd.getpwuid(65534).pw_name} and "start" not in e["event"], "its close still says whose it was, by number and name, and no time of an opening nobody saw", e)

    exact("the 2,000 held ones, closed at once", w.to(OTHER + "17", True), 2000, 0, 0, by(held))
    exact("and their other ends", w.to(OTHER + "17", False), 2000, 0, 0, by(server))

    ns = [c for c in w.conns.values() if c[-1]["ctrlpanel"].get("network_namespace", {}).get("inode") == int(lonely)]
    ends = collections.Counter((tuple(acts(c)), c[-1]["ctrlpanel"]["connection"].get("end")) for c in ns)
    check(ends == {(("open", "closed"), "missed"): 4}, "the namespace without a number: its four ends closed, each once, at the look after", dict(ends))


def quiet(name):
    """Sockets in a namespace that no process is in: only the kernel's messages tell of them."""
    w = Watch(name)
    came = w.to("10.92.0.1", True)
    came = [c for c in came if c[-1]["network"]["direction"] == "ingress"]
    check(len(came) == 20 and all(acts(c) == BOTH for c in came), "20 from a namespace that no process is in: opened and closed here", len(came))
    its = [c for c in w.conns.values() if c[-1].get("destination", {}).get("ip") == "10.92.0.1" and c[-1]["network"]["direction"] != "ingress"]
    check(len(its) == 20 and all(acts(c) == ["closed"] for c in its), "their other ends, told by the kernel alone: 20 closed", (len(its), [acts(c) for c in its][:3]))
    lines = [l for l in text("t.out").splitlines() if "  10.92.0.1:7000 " in l and re.search(r"  in (nsid \d+|cl-quiet)$", l)]
    check(len(lines) == 20, "as text they are: closed, in nsid N", (len(lines), [l for l in text("t.out").splitlines() if "10.92.0.1:7000" in l][-1:]))
    check(lines and not any("was open before" in l for l in lines), "none of them is said to have been open before: they began beside the watch, unseen", lines[:1])
    check(its and all(re.match(r"(nsid \d+|cl-quiet)$", c[-1]["ctrlpanel"].get("network_namespace", {}).get("name") or "") for c in its), "in JSON too each says that it isn't this machine's own", its and [its[0][-1][k] for k in ("ctrlpanel", "source", "destination")])


def form(name):
    """Every line: its names, its times, its Community ID; and every connection's life."""
    w = Watch(name)
    used, bad_id, ids, odd = set(), [], 0, []

    def leaves(at, v):
        if isinstance(v, dict) and at != "ctrlpanel":
            for k in v:
                leaves(at + "." + k if at else k, v[k])
        else:
            used.add(at)
    for e in w.events:
        leaves("", e)
        n, s, d = e.get("network", {}), e.get("source", {}), e.get("destination", {})
        if "community_id" in n:
            ids += 1
            if community(n["transport"], s["ip"], s["port"], d["ip"], d["port"]) != n["community_id"]:
                bad_id.append((s, d, n))
        elif s.get("port") and d.get("port") and s.get("ip") and d.get("ip"):
            bad_id.append((s, d, "none given"))
        ev = e["event"]
        times = [e["@timestamp"]] + [ev[k] for k in ("start", "end") if k in ev]
        if not all(STAMP.match(t) for t in times) or times[1:] != sorted(times[1:]) or e["ecs"]["version"] != "9.6.0" or ev["category"] != ["network"] or ev["kind"] != "event" or not isinstance(ev["type"], list):
            odd.append(e)
        for k in ("source", "destination"):
            if "ip" in e.get(k, {}):
                ipaddress.ip_address(e[k]["ip"])
    check(used - {"ctrlpanel"} <= ECS and {"event.action", "network.community_id", "source.ip", "process.pid"} <= used, "%s lines of JSON, every name one of the Elastic Common Schema or under ctrlpanel" % len(w.events), used - ECS)
    check(ids > 500 and not bad_id, "%s Community IDs, the same as computed here" % ids, bad_id[:2] or ids)
    check(not odd, "their times are UTC, and an end never comes before its start", odd[:1])
    lives = collections.Counter(tuple(acts(c)) for c in w.conns.values())
    good = {("open",), ("open", "closed"), ("opened",), ("opened", "closed"), ("closed",)}
    check(set(lives) <= good, "no connection opens or closes twice, or opens after its end (%s connections)" % len(w.conns), lives)


SUM = re.compile(r"Watched [\d.]+ s(?P<stopped> \(stopped\))?: (?P<opened>\d+) opened, (?P<closed>\d+) closed, (?P<failed>\d+) failed(?:, (?P<asked>\d+) asked for, no answer yet)?(?:; (?:"
                 r"those that closed received (?P<least>at least )?(?P<rx>.+?) and sent (?:at least )?(?P<tx>.+?)(?: \((?P<blind>\d+) of them without a count\))?|(?P<unknown>the bytes of those that closed aren't known)))?; (?P<before>\d+) open before\.")


def size(n):
    """As the program writes sizes."""
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return "%d B" % n if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024.0


def told(name):
    """The lines of a watch as text, by their word: how many."""
    n = collections.Counter(re.findall(r"^\d\d:\d\d:\d\d\.\d{3}  (\w+) ", text(name), re.M))
    return dict((w, n[w]) for w in ("new", "opened", "closed", "failed"))


def sums(json_code, text_code):
    """Ctrl-C ends each watch with a sum of its own lines."""
    w, m = Watch("w.out"), SUM.search(text("w.err"))
    m = m.groupdict() if m else {}
    n = collections.Counter(e["event"]["action"] for e in w.events)
    over = [e for e in w.events if e["event"]["action"] == "connection-closed"]
    failed = [c for c in w.conns.values() if c[-1]["event"].get("outcome") == "failure"]
    # one that was only asked for has an event too, with the state new
    asked = [c for c in failed if len(c) > 1 and c[0]["ctrlpanel"]["connection"]["state"] == "new"]
    closed = [e for e in over if e["event"].get("outcome") != "failure"]
    side = lambda e, mine: e.get("source" if (e["network"]["direction"] != "ingress") == mine else "destination", {}).get("bytes")
    blind = [e for e in closed if side(e, True) is None and side(e, False) is None]
    late = [e for e in closed if e not in blind and e["ctrlpanel"]["connection"]["end"] != "told"]
    want = {"stopped": " (stopped)", "opened": str(n["connection-opened"] - len(asked)), "closed": str(len(closed)), "failed": str(len(failed)), "asked": None, "unknown": None, "before": str(n["connection-open"]),
            "rx": size(sum(side(e, False) or 0 for e in closed)), "tx": size(sum(side(e, True) or 0 for e in closed)), "blind": str(len(blind)) if blind else None, "least": "at least " if blind or late else None}
    check(json_code == "0" and m == want, "Ctrl-C: watch --json ends with a sum of its %s lines, apart from them, exit code 0" % len(w.events), (json_code, sorted(set(m.items()) ^ set(want.items()), key=str), text("w.err")[-300:]))
    check(m.get("least") and int(m.get("blind") or 0) >= 1, "which doesn't take bytes nobody knows for none: at least %s, %s of them without a count" % (m.get("rx"), m.get("blind")), m)
    t, lines = text("t.out"), told("t.out")
    m = SUM.search(t)
    check(text_code == "0" and m and {k: int(m.group(k)) for k in ("opened", "closed", "failed")} == {k: lines[k] for k in ("opened", "closed", "failed")} and lines["closed"] > 500, "watch as text: %(opened)s opened, %(closed)s closed, %(failed)s failed, as in its lines" % lines, (text_code, lines, t[-300:]))
    check(re.search(r"^\S+  failed  .*10\.91\.0\.11:.*  no connection", t, re.M) and re.search(r"^\S+  closed  .*10\.91\.0\.10:7000 .*  over between two looks, received 30[01] B, sent 100 B$", t, re.M), "its lines say what happened: no connection, over between two looks, the bytes", [l for l in t.splitlines() if ".10:7000" in l][:2])
    ports = re.findall(r"  out :(\d+) +10\.91\.0\.10:7000\b", t)
    check(len(ports) == 400 and set(collections.Counter(ports).values()) == {2}, "and which: the port it went out from, once in opened and once in closed", (len(ports), ports[:4]))


def unnamed(code):
    """A filter by program can't tell the short ones whose program was gone: it counts them."""
    w = Watch("p.out")
    ours = w.to(OTHER + "10", True)
    m = re.search(r"May be missing: .*?(\d+) more whose program, user, port or direction isn't known: leave that word out to see them", text("p.err"))
    names = set(c[-1]["ctrlpanel"]["process"].get("script") for c in ours)
    check(code == "0" and all(acts(c) == BOTH for c in ours) and names <= {SCRIPT} and len(ours) + int(m.group(1) if m else 0) == 200, "watch filter process:conns-lab.py: %s of the 200 short ones named, %s counted as not known" % (len(ours), m and m.group(1)), (code, names, text("p.err")[-400:]))


def asked(code):
    """What nobody answers never opened; what is answered late opens then."""
    t, lines = text("a.out"), told("a.out")
    m = SUM.search(t)
    new = re.findall(r"^\S+  new     .*  10\.91\.0\.(\d+):7000 +no answer yet$", t, re.M)
    check(sorted(new) == ["98", "99", "99", "99", "99"] and lines["new"] == 5, "five asked for, without an answer: new, and not opened", t[-900:])
    words = re.findall(r"^\S+  (\w+) .*  10\.91\.0\.98:7000", t, re.M)
    check(words == ["new", "opened", "closed"], "one of them was answered later: new, opened, closed", words)
    check(re.search(r"^\S+  failed  .*  10\.91\.0\.99:\S+ +no connection after \d+s$", t, re.M) and lines["failed"] == 1, "one was given up: failed", lines)
    check(code == "0" and m and (int(m.group("opened")), int(m.group("closed")), int(m.group("failed")), m.group("asked")) == (lines["opened"], lines["closed"], 1, "3") and lines["opened"] == lines["closed"] - t.count("its start wasn't seen"), "the sum says so: %s" % (m and m.group(0)), (code, lines, t[-400:]))


def last_look(*names):
    """What opened after the last look and before Ctrl-C is there: a look was made for it. Where that takes
    too long the watch says so."""
    # (what closes in the first moment of a watch can have been there before it: that has no opening either)
    found = [[acts(c) for c in Watch(n).to(OTHER + "44", True) if acts(c) not in (BOTH, ["closed"])] for n in names]
    says = ["no last look came in time" in text(n[:-3] + "err") for n in names]
    check(all(f == [["opened"]] or s and not f for f, s in zip(found, says)), "%s watches stopped right after something opened: each has it%s" % (len(names), ", or says that no look came in time (%s)" % sum(says) if any(says) else ""), (found, [text(n[:-3] + "err")[-200:] for n in names]))


def picked():
    """Watches with a filter saw only what it picks."""
    f = Watch("f.out")
    # (what the kernel lost is said in between, and is no connection)
    of = lambda w: [e for e in w.events if "ctrlpanel" in e]
    check(len(f.conns) >= 20 and all(e["ctrlpanel"]["connection"]["state"] == "failed" for e in of(f)) and sum(e.get("destination", {}).get("ip") == OTHER + "11" for e in of(f)) == 20, "watch filter state:failed: the 20 refused ones, and nothing that opened", collections.Counter(e["ctrlpanel"]["connection"]["state"] for e in of(f)))
    n, out = short("n.out")
    names = set(c[-1].get("process", {}).get("name") for c in out)
    check(names == {None} and not any("network_namespace" in e["ctrlpanel"] and e["ctrlpanel"]["network_namespace"].get("inode") != netns("self") for e in of(n)), "the same as nobody: the counts of root, no program of another user, nothing of other namespaces", names)
    check("may be missing: the programs of other users" in text("n.err"), "and it says so at the start")


def six(server, client, client4):
    """IPv6, and IPv4 that came to an IPv6 socket."""
    w = Watch("w.out")
    exact("30 short ones over IPv6, their end here", w.to("fd91::2", True), 30, 100, 300, lambda e: e["network"]["type"] == "ipv6")
    exact("and in cl-other", w.to("fd91::2", False), 30, 300, 100, lambda e: e["process"].get("pid") == int(server))
    failed = [c for c in w.conns.values() if c[-1]["ctrlpanel"]["connection"]["state"] == "failed" and c[-1].get("destination", {}).get("ip") == "fd91::3"]
    check(len(failed) == 5, "5 refused over IPv6: failed", len(failed))
    exact("10 over IPv4 to a socket that takes both, their end there", w.to(OTHER + "20", False), 10, 300, 100, lambda e: e["network"]["type"] == "ipv4")
    exact("and here", w.to(OTHER + "20", True), 10, 100, 300, lambda e: e["network"]["type"] == "ipv4")
    rows = listed("all", "filter", "pid:%s,%s,%s" % (server, client, client4))["connections"]
    ends = [(r["direction"], r["local"]["ip"], r["remote"]["ip"]) for r in rows]
    check(sorted(ends) == sorted([("out", "fd91::1", "fd91::4"), ("in", "fd91::4", "fd91::1"), ("out", HERE, OTHER + "21"), ("in", OTHER + "21", HERE)]), "one held open over each: a row at each end, the IPv4 one as IPv4", ends)
    check(rows and all(community("tcp", r["local"]["ip"], r["local"]["port"], r["remote"]["ip"], r["remote"]["port"]) == r["community_id"] for r in rows), "their Community IDs in the list", [r["community_id"] for r in rows])


def seen(name, ip):
    """Exit code 0 once the watch has a line about this address."""
    sys.exit(0 if ip + ":" in text(name) or '"%s"' % ip in text(name) else 1)


def looked(name, ip, action):
    """Exit code 0 once a look of the watch found this one open (and then, once it closed)."""
    for e in events(name):
        if e.get("destination", {}).get("ip") == ip and e["event"]["action"] == "connection-" + action and (action == "closed" or e["ctrlpanel"]["connection"]["state"] == "open"):
            sys.exit(0)
    sys.exit(1)


globals()[sys.argv[1]](*sys.argv[2:])
EOF

section "the lab"
[ -d /run/systemd/system ] || { bad "this needs a booted system (systemd)"; exit 1; }
PY=$(command -v python3)
LABPY=$L/conns-lab.py
for ns in cl-other cl-idle cl-quiet; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add cl0 type veth peer name cl1 netns cl-other
ip link add cl2 type veth peer name cl3 netns cl-quiet
for a in 1 30; do ip addr add 10.91.0.$a/24 dev cl0; done
for a in 2 4 9 10 11 12 13 14 15 17 18 20 21 41 42 44 45 46 97; do ip -n cl-other addr add 10.91.0.$a/24 dev cl1; done
ip addr add 10.92.0.1/24 dev cl2
ip -n cl-quiet addr add 10.92.0.2/24 dev cl3
SIX=
if [ -e /proc/net/if_inet6 ] && ip addr add fd91::1/64 dev cl0 nodad 2>/dev/null; then
    SIX=1
    for a in 2 3 4; do ip -n cl-other addr add fd91::$a/64 dev cl1 nodad; done
fi
ip link set cl0 up
ip link set cl2 up
ip -n cl-other link set cl1 up
ip -n cl-quiet link set cl3 up
# this one is kept by a file that `ip netns` doesn't know, and no process will be in it
touch "$L/quiet"
mount --bind /run/netns/cl-quiet "$L/quiet" && ip netns del cl-quiet
# nobody has this address: what is asked of it stays unanswered
for a in 98 99; do ip neigh add 10.91.0.$a lladdr 02:00:00:00:00:99 dev cl0 nud permanent; done
# nor this one, which is no private address: it goes no further than cl0
ip route add 11.91.0.99/32 dev cl0
ip neigh add 11.91.0.99 lladdr 02:00:00:00:00:99 dev cl0 nud permanent
# a firewall here must let the other two in
if [ "$(systemctl is-active firewalld 2>/dev/null)" = active ]; then
    FW=1
    firewall-cmd -q --zone=trusted --add-interface=cl0 --add-interface=cl2
fi
bg server ip netns exec cl-other "$PY" "$LABPY" serve 0.0.0.0
bg here "$PY" "$LABPY" serve 0.0.0.0
bg lonely unshare -n sh -c "ip link set lo up; exec '$PY' '$LABPY' serve 127.0.0.1"
for s in server here lonely; do ready $s; done
[ "$fail" = 0 ] || exit 1
UNIT=1
: > "$L/get.out"
chmod 666 "$L/get.out"
systemd-run --quiet --unit=cl-get -p User=nobody sh -c "exec '$PY' '$LABPY' get 10.91.0.2 3600 2000000 > '$L/get.out'"
bg renamed "$PY" "$LABPY" rename kworker/9:9 10.91.0.4 3600
bg local "$PY" "$LABPY" hold 127.0.0.1 3 3600
bg other ip netns exec cl-other "$PY" "$LABPY" hold 10.91.0.1 3 3600
bg inside nsenter -t "$P_lonely" -n "$PY" "$LABPY" hold 127.0.0.1 2 3600
bg datagrams "$PY" "$LABPY" udp 10.91.0.2 3600
# another script than the rest, for the filters by program
cp "$LABPY" "$L/late.py"
bg late "$PY" "$L/late.py" late 10.91.0.18 2 3600
for s in get renamed local other inside datagrams late; do ready $s; done
if [ -n "$SIX" ]; then
    export LAB_PORT=7100
    bg server6 ip netns exec cl-other "$PY" "$LABPY" serve ::
    bg here6 "$PY" "$LABPY" serve ::
    for s in server6 here6; do ready $s; done
    bg held6 "$PY" "$LABPY" hold fd91::4 1 3600
    bg held4 "$PY" "$LABPY" hold 10.91.0.21 1 3600
    bg local6 "$PY" "$LABPY" hold ::1 1 3600
    for s in held6 held4 local6; do ready $s; done
    unset LAB_PORT
fi
GET=$(systemctl show -p MainPID cl-get.service | cut -d= -f2)
[ "$fail" = 0 ] || exit 1
ok "a download by a unit, connections in two namespaces, a renamed process, UDP, some that end late${SIX:+, IPv6}"

section "the list, ss and the client"
judge the_download "$GET"
judge all_of_ss
judge the_text
judge renamed "$P_renamed"
judge spaces "$P_server" "$P_other" "$P_lonely" "$P_inside"

section "the words that pick connections"
bg silent "$PY" "$LABPY" silent 10.91.0.99 3 3600
ready silent
judge words "$GET" "$P_server" "$P_renamed" "$P_silent"
judge wrong_words
bg fixed "$PY" "$LABPY" both udp 1053 10.91.0.45 3600
ready fixed
judge undecided 1053
stop fixed
# who began a TCP connection is proven, whatever its ports look like
bg once "$PY" "$LABPY" once 44444 3600
within 60 grep -qs listening "$L/once.out"
bg came ip netns exec cl-other env LAB_PORT=44444 "$PY" "$LABPY" hold 10.91.0.1 1 3600
bg both "$PY" "$LABPY" both tcp 8443 10.91.0.45 3600
bg low "$PY" "$LABPY" from 1054 10.91.0.45 3600
for s in once came both low; do ready $s; done
judge proven
for s in came once both low; do stop $s; done
bg far "$PY" "$LABPY" silent 11.91.0.99 1 3600
ready far
judge places
stop far

section "as nobody"
judge nobody "$GET"

section "what can't be looked into, and odd holders"
bg shut $NOBODY "$PY" "$LABPY" shut 10.91.0.2 3600
bg moved "$PY" "$LABPY" moved 3600
bg waiting "$PY" "$LABPY" waiting 3600
bg away env LAB_NETNS=/run/netns/cl-idle "$PY" "$LABPY" away 3600
for s in shut moved waiting away; do ready $s; done
judge blind "$P_shut"
judge held_oddly "$P_away"
for s in shut moved waiting away; do stop $s; done
stop silent
stop datagrams

section "a watch beside everything that opens and closes"
bg w "$CP" net connections watch all --json
bg t "$CP" net connections watch all
bg n $NOBODY "$CP" net connections watch all --json
bg f "$CP" net connections watch --json filter state:failed
# a line about a connection made for that says that a watch has begun
begun() {
    "$PY" "$LABPY" "$2" "${3:-10.91.0.9}" 1 > /dev/null
    judge_quiet seen "$1.out" "${3:-10.91.0.9}"
}
for w in w t n; do within 90 begun $w short || bad "the watch $w never said a thing: $(tail -1 "$L/$w.err")"; done
within 90 begun f refused || bad "the watch f never said a thing: $(tail -1 "$L/f.err")"
lab() { n=$1; shift; "$@" > "$L/$n.out" 2> "$L/$n.err" || bad "the lab's $n: $(tail -1 "$L/$n.err")"; }
# this one has begun once it has found a connection whose program it knows
bg p "$CP" net connections watch all --json filter process:conns-lab.py host:10.91.0.8/30 dport:7000
bg mark "$PY" "$LABPY" hold 10.91.0.9 1 3600
ready mark
within 90 judge_quiet seen p.out 10.91.0.9 || bad "the watch p never said a thing: $(tail -1 "$L/p.err")"
stop mark
lab short "$PY" "$LABPY" short 10.91.0.10 200
# and it has heard of all of them once it has found another: that is its third event about this address
bg mark "$PY" "$LABPY" hold 10.91.0.9 1 3600
ready mark
again() { [ "$(grep -c '"10.91.0.9"' "$L/p.out")" -ge 3 ]; }
within 90 again || bad "the watch p found no other connection"
stop p INT
stop mark
judge unnamed "$C_p"
lab back ip netns exec cl-other "$PY" "$LABPY" short 10.91.0.30 50
lab refused "$PY" "$LABPY" refused 10.91.0.11 20
lab abort "$PY" "$LABPY" abort 10.91.0.12 10
lab lookup "$PY" "$LABPY" lookup 10.91.0.15 20
lab quiet env LAB_NETNS="$L/quiet" "$PY" "$LABPY" short 10.92.0.1 20
if [ -n "$SIX" ]; then
    export LAB_PORT=7100
    lab short6 "$PY" "$LABPY" short fd91::2 30
    lab refused6 "$PY" "$LABPY" refused fd91::3 5
    lab mapped "$PY" "$LABPY" short 10.91.0.20 10
    unset LAB_PORT
fi
lab leave "$PY" "$LABPY" leave 10.91.0.14 20
LEFT=$(date +%s)
judge ends_kept
# these are ended once a look has seen them with all their bytes: one that found the connection made after
# them did
bg reset "$PY" "$LABPY" reset 10.91.0.13 3600
bg udp "$PY" "$LABPY" udp 10.91.0.2 3600
ready reset
ready udp
mark 41
stop reset
stop udp
LONELY=$(stat -L -c %i "/proc/$P_lonely/ns/net")
stop inside
systemctl stop cl-get.service
UNIT=

section "namespaces are entered once"
if command -v strace > /dev/null; then judge entered; else echo "  info  no strace here"; fi

section "2,000 connections"
bg held "$PY" "$LABPY" hold 10.91.0.17 2000 3600
ready held
judge many "$P_held" "$P_server"
judge processor
judge stalled
stop held

section "how a watch ends"
judge head
judge ctrl_c
judge full
for w in e1 e2 e3; do
    bg $w "$CP" net connections watch all --json filter dst:10.91.0.44
    within 90 begun $w short 10.91.0.44 || bad "the watch $w never said a thing: $(tail -1 "$L/$w.err")"
    bg late1 "$PY" "$LABPY" hold 10.91.0.44 1 3600
    ready late1
    stop $w INT
    stop late1
done
judge last_look e1.out e2.out e3.out

section "asked for, and answered late or never"
bg a "$CP" net connections watch all filter dst:10.91.0.96/30
within 90 begun a short 10.91.0.97 || bad "the watch a never said a thing: $(tail -1 "$L/a.err")"
bg silent "$PY" "$LABPY" silent 10.91.0.99 3 3600
bg gaveup "$PY" "$LABPY" silent 10.91.0.99 1 3600
bg answered "$PY" "$LABPY" hold 10.91.0.98 1 3600
news() { [ "$(grep -c '  new  ' "$L/a.out")" = 5 ]; }
within 90 news || bad "the watch has no five new ones: $(tail -3 "$L/a.out")"
# somebody has the address now: the kernel asks again after 1, 3, 7, 15 seconds
ip -n cl-other addr add 10.91.0.98/24 dev cl1
ip neigh replace 10.91.0.98 lladdr "$(ip -n cl-other -o link show cl1 | sed 's/.*link.ether \([0-9a-f:]*\).*/\1/')" dev cl0 nud permanent
ready answered
within 90 grep -q 'opened .*10[.]91[.]0[.]98:7000' "$L/a.out" || bad "the watch never said that it opened"
stop answered
stop gaveup
# the kernel's message about a close can take a moment
over() { grep -q '  closed .*10[.]91[.]0[.]98:' "$L/a.out" && grep -q '  failed .*10[.]91[.]0[.]99:' "$L/a.out"; }
within 90 over || bad "the watch never said that one closed and one failed: $(tail -3 "$L/a.out")"
stop a INT
stop silent
judge asked "$C_a"

section "the watch beside everything"
# the ghosts have a minute and more to come
while [ $(($(date +%s) - LEFT)) -lt 70 ]; do sleep 1; done
mark 42
within 90 judge_quiet looked w.out 10.91.0.42 closed || bad "the watch never saw the last connection close"
stop w INT
stop t INT
stop n INT
stop f INT
judge sums "$C_w" "$C_t"

section "what the watch saw"
judge traffic "$P_server" "$P_here" "$LONELY" "$P_held"
judge quiet w.out
judge picked
judge form w.out

section "IPv6"
if [ -n "$SIX" ]; then judge six "$P_server6" "$P_held6" "$P_held4"; else echo "  info  this system has no IPv6"; fi

section "nothing is left"
cleanup
left="$(ip netns list | grep '^cl-') $(ip -o link | grep -o 'cl[0-3]@[^:]*') $(systemctl list-units --all --no-legend 'cl-get*') $(grep -ls "$L/[a-z-]*[.]py" /proc/[0-9]*/cmdline)"
[ -z "$(echo "$left" | tr -d ' \n')" ] && ok "no namespace, link, unit or process" || bad "left behind: $left"

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
