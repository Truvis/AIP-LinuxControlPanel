#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# The closer look, `ctrlpanel net connections watch packets hook` (sys::closer, caplook, capworker, flow,
# proto, quic, connhook), against programs that know what they did: closer-lab.py is both ends, one here and
# one in a network namespace of its own joined by a veth pair (cz-other). Clients that are gone at once count
# their own bytes; the names in TLS, QUIC, HTTP and DNS are the lab's own; every secret holds one word, which
# must turn up nowhere.
#
#   sh e2e-closer.sh /work/ctrlpanel
#
# Root, iproute2, python3 (3.6 or later) and util-linux (setpriv, unshare). It takes about three minutes, and
# no check looks at the clock. The kernel loads the program that notes who makes each socket only for a
# program with the machine's own process numbers, so in a container:
#
#   docker run --rm --privileged --pid=host --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup -v DIR:/work ...
#
# Elsewhere the refusal's words are checked, what needs that program is left out, and the last line says so.
# Not twice at a time on one machine. What it makes is gone at the end: the namespaces cz-other, cz-box and cz-part, the
# links cz0 and cz2, nft's table cz_nat, a folder under /tmp, and /dev/log where there was none.
#
# Each address of the other end takes one kind of connection, so that no port number says it twice.
set -u
CP=${1:-/work/ctrlpanel}
case $CP in /*) ;; *) CP=$PWD/$CP ;; esac
HERE=$(dirname "$0")
L=$(mktemp -d /tmp/closer-lab.XXXXXX)
chmod 755 "$L"
pass=0 fail=0 left_out=""
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
# not WHAT WHY: what can't be asked here
not() { left_out="$left_out; $1: $2"; echo "  info  left out: $1: $2"; }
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
    wait "$p" 2>/dev/null
    eval "C_$1=$?"
    PIDS=$(echo " $PIDS " | sed "s/ $p / /")
}
# mark N NAME...: a connection to 10.93.0.N, held until each of these watches has told of it, and then of its end:
# they have told of everything before it too
mark() {
    to=10.93.0.$1
    shift
    bg mark "$PY" "$LABPY" talk ssh "$to" 3600
    ready mark
    for m in "$@"; do within 90 judge_quiet told "$m.out" "$to" opened || bad "the watch $m told of no connection to $to: $(tail -1 "$L/$m.err")"; done
    stop mark
    for m in "$@"; do within 90 judge_quiet told "$m.out" "$to" closed || bad "the watch $m told of no end of the one to $to: $(tail -1 "$L/$m.err")"; done
}
lab() { o=$1; shift; "$PY" "$LABPY" "$@" > "$L/$o.out" 2> "$L/$o.err" || bad "the lab's $o: $(tail -1 "$L/$o.err")"; }
other() { ip netns exec cz-other "$@"; }
# the words of a refusal, and nothing begun
refused() { # WHAT WORDS COMMAND...
    what=$1 words=$2
    shift 2
    "$@" > "$L/r.out" 2> "$L/r.err"
    c=$?
    if [ $c = 1 ] && grep -qF -- "$words" "$L/r.err" && [ ! -s "$L/r.out" ] && ! grep -q "^watching" "$L/r.err"; then ok "$what: refused: $words"; else bad "$what: exit $c, $(head -c 400 "$L/r.err" "$L/r.out" | tr '\n' ' ')"; fi
}
FW=
LOG=
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    PIDS=
    [ -n "$FW" ] && firewall-cmd -q --zone=trusted --remove-interface=cz0 --remove-interface=cz2 2>/dev/null
    nft delete table ip cz_nat 2>/dev/null
    for ns in cz-other cz-box cz-part; do ip netns del "$ns" 2>/dev/null; done
    for l in cz0 cz2; do ip link del "$l" 2>/dev/null; done
    [ -n "$LOG" ] && rm -f /dev/log
    LOG=
    wait 2>/dev/null
}
trap 'cleanup; rm -rf "$L"' EXIT
trap 'exit 1' INT TERM HUP
cleanup
cp "$HERE/closer-lab.py" "$L/closer-lab.py"
NOBODY="setpriv --reuid=65534 --regid=65534 --clear-groups"
# a folder nobody may enter (a home, a share): the program where everybody can run it
$NOBODY "$CP" --version > /dev/null 2>&1 || { cp "$CP" "$L/ctrlpanel" && chmod 755 "$L/ctrlpanel" && CP=$L/ctrlpanel; }

cat > "$L/judge.py" <<'EOF'
"""One check a line: "ok TEXT", "FAIL TEXT" or "info TEXT". Python 3.6 or later."""
import base64, collections, ctypes, json, os, platform, re, socket, struct, subprocess, sys, time
LAB, CP = os.environ["LAB"], os.environ["CP"]
OTHER, HERE = "10.93.0.", "10.93.0.1"
SCRIPT = LAB + "/closer-lab.py"


def check(good, text, why=""):
    print("ok" if good else "FAIL", text if good or not why else text + ": " + " ".join(str(why).split())[:900])


def text(name):
    with open(os.path.join(LAB, name), errors="backslashreplace") as f:
        return f.read()


def lab(name):
    """What a client of the lab counted itself."""
    return json.loads(text(name).strip().splitlines()[-1])


def events(name):
    ev = []
    lines = text(name).split("\n")
    # (the last one may still be on its way)
    for n, line in enumerate(lines[:-1], 1):
        try:
            ev.append(json.loads(line))
        except ValueError as e:
            raise SystemExit("%s, line %s isn't JSON (%s): %s" % (name, n, e, line[:200]))
    return ev


def at(e, path):
    """A field of an event, by its name with dots; None where there is none."""
    for k in path.split("."):
        e = e.get(k) if isinstance(e, dict) else None
    return e


def inside():
    """How the programs of cz-other are to be named: their namespace; or the container that this whole suite runs in."""
    with open("/proc/%s/cgroup" % text("server.pid").strip()) as f:
        ids = re.findall(r"[0-9a-f]{64}", f.read())
    return ("container.name", ids[0][:12]) if ids else ("ctrlpanel.network_namespace.name", "cz-other")


def called():
    print(inside()[1])


class Watch:
    """The events of a watch, by connection."""

    def __init__(self, name):
        self.name, self.events, self.conns = name, events(name), collections.OrderedDict()
        for e in self.events:
            if "connection" in e.get("ctrlpanel", {}):
                self.conns.setdefault(e["ctrlpanel"]["connection"]["id"], []).append(e)
        self.there = os.stat("/proc/%s/ns/net" % text("server.pid").strip()).st_ino

    def to(self, last, here=True, proto=None, port=None):
        """Those to 10.93.0.LAST, as this end (here) or the one in cz-other has them. The end that began is the source
        for both."""
        found = []
        for c in self.conns.values():
            e = c[-1]
            its = at(e, "ctrlpanel.network_namespace.inode") == self.there
            if at(e, "destination.ip") == OTHER + str(last) and its != here and proto in (None, at(e, "network.transport")) and port in (None, at(e, "destination.port")):
                found.append(c)
        return found


def acts(c):
    return [e["event"]["action"][len("connection-"):] for e in c]


BOTH = ["opened", "closed"]


# --------------------------------------------------------------------------------- the clients that are gone

def crowd(name, kind, last, hook):
    """200 clients, each against its own count."""
    w, told, hook = Watch(name), lab("crowd-%s.out" % kind), hook == "1"
    n = len(told)
    trouble = [t["trouble"] for t in told if "trouble" in t]
    check(n == 200 and not trouble, "%s clients of %s, each a process that was gone at once" % (n, kind), trouble[:3])
    by = collections.defaultdict(list)
    for c in w.to(last):
        by[at(c[-1], "source.port")].append(c)
    want = ["closed"] if kind == "refused" else BOTH
    odd = [(t["port"], [acts(c) for c in by[t["port"]]]) for t in told if [acts(c) for c in by[t["port"]]] != [want]]
    check(not odd and len(by) == n, "each is one connection, told of as %s, and there are no others" % " and ".join(want), (len(by), len(odd), odd[:3]))
    mine = [(t, by[t["port"]][0][-1]) for t in told if by[t["port"]]]
    if kind == "refused":
        odd = [e for _, e in mine if at(e, "event.outcome") != "failure" or at(e, "ctrlpanel.connection.state") != "failed" or at(e, "destination.port") != 7999]
        check(mine and not odd, "failed, with the port they asked for", odd[:1])
    else:
        # (once the other end is done, TCP counts its FIN as a byte received)
        extra = (0, 1) if kind == "tcp" else (0,)
        odd = [(t, e["source"], e["destination"]) for t, e in mine if at(e, "source.bytes") != t["sent"] or at(e, "destination.bytes") is None or at(e, "destination.bytes") - t["received"] not in extra]
        check(mine and not odd, "to the byte: %s sent and %s received" % (sum(t["sent"] for t in told), sum(t["received"] for t in told)), (len(odd), odd[:2]))
        odd = [e for _, e in mine if "bytes_at_least" in e["ctrlpanel"]["connection"]]
        check(not odd, "and none of it is said to be a lower limit", odd[:1])
    if kind in ("udp", "sendto"):
        odd = [(t, e["source"], e["destination"]) for t, e in mine if [at(e, "source.packets"), at(e, "destination.packets")] != t["datagrams"]]
        check(mine and not odd, "with their datagrams: %s sent, %s received" % tuple(sum(t["datagrams"][i] for t in told) for i in (0, 1)), (len(odd), odd[:2]))
    if not hook:
        return
    odd = [(t["pid"], e.get("process"), at(e, "ctrlpanel.process")) for t, e in mine if at(e, "process.pid") != t["pid"] or at(e, "ctrlpanel.process.known_by") not in ("maker", "holder")]
    check(mine and not odd, "each with the process that made it: %s of %s" % (len(mine) - len(odd), n), (len(odd), odd[:3]))
    odd = [(t["uid"], e.get("user")) for t, e in mine if at(e, "user.id") != str(t["uid"])]
    check(mine and not odd, "and its user: every second one 65534", (len(odd), odd[:3]))
    # looked up while it lived: its file; else only what it called itself
    seen = [e for _, e in mine if at(e, "process.executable")]
    odd = [(t["name"], e.get("process"), at(e, "ctrlpanel.process")) for t, e in mine
           if (not at(e, "process.executable").startswith("/usr/") or at(e, "ctrlpanel.process.script") != SCRIPT if at(e, "process.executable") else at(e, "process.name") != t["name"])]
    check(mine and not odd, "and its name: the program's file for %s, for the others what each called itself" % len(seen), (len(odd), odd[:3]))


def many(name):
    """More than are kept."""
    w, told = Watch(name), lab("many.out")
    for here in (True, False):
        its = w.to(15, here)
        odd = [(acts(c), c[-1].get("source"), c[-1].get("destination")) for c in its if acts(c) != BOTH or at(c[-1], "source.bytes") not in (100, 101) or at(c[-1], "destination.bytes") not in (50, 51)]
        check(told["n"] == len(its) == 2200 and not odd, "2,200 connections of one program%s: each opened, closed, and with its bytes" % ("" if here else ", their other ends"), (told, len(its), odd[:2]))


def reused(name):
    """A port that one program had just before another sent from it: a close is no proof of what comes after it."""
    w, t = Watch(name), lab("reused.out")
    its = [c for c in w.to(14) if at(c[-1], "source.port") == t["port"]]
    e = its[0][-1] if len(its) == 1 else {}
    check(e and acts(its[0]) == BOTH and at(e, "process.pid") == t["second"] and [at(e, "source.bytes"), at(e, "destination.bytes")] == [t["sent"], t["received"]], "from a port that another program had just before: it is the one that sent, not the first", (len(its), t, e))


def as_text(kind, last, hook):
    """The same as lines."""
    told, lines = lab("crowd-%s.out" % kind), text("t.out").splitlines()
    udp = "/udp" if kind in ("udp", "sendto") else ""
    odd = []
    for t in told:
        mine = [l for l in lines if re.search(r"  out :%d +10\.93\.0\.%s:\d+%s(  |$)" % (t["port"], last, udp), l)]
        # (looked at just before the answer came: then a line says so first)
        words = [l.split()[1] for l in mine if not (kind == "tcp" and l is mine[0] and l.split()[1] == "new" and "no answer yet" in l)]
        who = r'("%s"|%s closer-lab\.py|python\S* closer-lab\.py) +%d  ' % (t["name"], t["name"], t["pid"]) if hook == "1" else ""
        ends = ("no connection" if kind == "refused" else r"received (%s) B, sent %d B" % ("|".join(str(t["received"] + x) for x in ((0, 1) if kind == "tcp" else (0,))), t["sent"]))
        if words != (["failed"] if kind == "refused" else BOTH) or not all(re.search(who, l) for l in mine) or not re.search(ends, mine[-1]) and t["sent"] < 1024 and t["received"] < 1023:
            odd.append((t, mine))
    check(told and not odd, "as text: %s lines for them, each with its port%s and its bytes" % (len(told) * (1 if kind == "refused" else 2), ", its process, its name" if hook == "1" else ""), (len(odd), odd[:2]))


def other_ends(name, server):
    """What the servers in cz-other had of it: one socket without another end has a row for each client."""
    w, (field, called) = Watch(name), inside()
    for kind, last in (("udp", 10), ("sendto", 11), ("tcp", 12)):
        told = {t["port"]: t for t in lab("crowd-%s.out" % kind)}
        found = w.to(last, False)
        ports = collections.Counter(at(c[-1], "source.port") for c in found)
        check(set(ports) == set(told) and set(ports.values()) == {1}, "the servers' ends of the %s ones: one for each of %s clients" % (kind, len(told)), (len(found), [x for x in ports.most_common(2)], sorted(set(told) - set(ports))[:3]))
        odd = [(e.get("process"), e.get("container"), at(e, "ctrlpanel.network_namespace"), at(e, "network.direction")) for c in found for e in c
               if at(e, "process.pid") != int(server) or at(e, field) != called or at(e, "network.direction") != "ingress"]
        check(found and not odd, "came in, taken by the server, in %s" % called, (len(odd), odd[:2]))
        # UDP has no end but silence: these are over a minute after their last packet
        odd = [(acts(c), at(c[-1], "ctrlpanel.connection.end"), c[-1]["source"], c[-1]["destination"], told[at(c[-1], "source.port")]) for c in found if at(c[-1], "source.port") in told and (
            acts(c) != BOTH or at(c[-1], "ctrlpanel.connection.end") != ("told" if kind == "tcp" else "silent")
            or at(c[-1], "destination.bytes") != told[at(c[-1], "source.port")]["received"]
            or at(c[-1], "source.bytes") - told[at(c[-1], "source.port")]["sent"] not in ((0, 1) if kind == "tcp" else (0,)))]
        check(found and not odd, "each %s, with the same bytes from the other side" % ("closed as the client did" if kind == "tcp" else "over after a minute of silence"), (len(odd), odd[:2]))


    mine = set(t["port"] for t in lab("crowd-tcp.out"))
    lines = re.findall(r"^\S+  (opened|closed) .* %s  in :7000 +10\.93\.0\.1:(\d+) .*  in (\S+)$" % server, text("t.out"), re.M)
    n = collections.Counter((word, place) for word, port, place in lines if int(port) in mine)
    # (the 2,200 of one program came to the same port, and can have had one of theirs)
    check(set(n) == {("opened", called), ("closed", called)} and min(n.values()) >= 200, "as text the servers' ends of the tcp ones are in %s too" % called, n)


def silent(name):
    """Exit code 0 once the servers' ends of all UDP clients are over."""
    w = Watch(name)
    sys.exit(0 if all(acts(c)[-1] == "closed" for last in (10, 11) for c in w.to(last, False)) else 1)


# --------------------------------------------------------------------------------- names and protocols

def one(w, what, last, here, port, client, fields, proto=None):
    """The one connection there, with these fields in the line about its end."""
    found = [c for c in w.to(last, here, proto, port) if at(c[-1], "source.port") == client["port"]]
    side = "" if here else ", at its other end too"
    if len(found) != 1:
        return check(False, what + side, "%s connections from port %s" % (len(found), client["port"]))
    e = found[0][-1]
    odd = {k: at(e, k) for k, v in fields.items() if (not re.match(v[1:] + "$", str(at(e, k))) if isinstance(v, str) and v[:1] == "~" else at(e, k) != v)}
    check(not odd, "%s%s" % (what, side), "%s in %s" % (odd, e))


def names(name):
    w = Watch(name)
    tls, server, note, proto = "network.protocol", "tls.client.server_name", "ctrlpanel.protocol.note", "network.transport"
    for here in (True, False):
        c = lab("tls.out")
        one(w, "TLS%s: www.closer.test" % (" (a whole one)" if c["whole"] else ""), 20, here, 7443, c, {tls: "tls", server: "www.closer.test"})
        c = lab("pieces.out")
        one(w, "a ClientHello of %s bytes in three packets: pieces.closer.test" % c["hello"], 21, here, 9443, c, {tls: "tls", server: "pieces.closer.test", note: "offers TLS 1.3, h2, http/1.1"})
        one(w, "QUIC version 1, nobody answers: one.closer.test", 22, here, 443, lab("quic1.out"), {tls: "quic", server: "one.closer.test", note: "version 1, offers h3", proto: "udp"})
        one(w, "QUIC version 2 on port 4433: two.closer.test", 22, here, 4433, lab("quic2.out"), {tls: "quic", server: "two.closer.test", note: "version 2, offers h3", proto: "udp"})
        one(w, "a QUIC ClientHello in two datagrams, its end first: long.closer.test", 22, here, 9443, lab("quic3.out"), {tls: "quic", server: "long.closer.test", proto: "udp"})
        one(w, "HTTP on port 8081: shop.closer.test, and that a login goes in the clear", 23, here, 8081, lab("http.out"), {tls: "http", "url.domain": "shop.closer.test", note: "~.*login in the clear.*"})
        one(w, "DNS over UDP: a1.closer.test", 24, here, 53, lab("dns1.out"), {tls: "dns", "dns.question.name": "a1.closer.test", proto: "udp"})
        one(w, "DNS over TCP, a name that isn't: nope.closer.test", 24, here, 53, lab("dns2.out"), {tls: "dns", "dns.question.name": "nope.closer.test", note: "~.*NXDOMAIN.*", proto: "tcp"})
    one(w, "bytes of no protocol, to an address that a DNS answer had just named: a1.closer.test", 78, True, 9443, lab("after.out"), {tls: None, "destination.domain": "a1.closer.test", server: None, "ctrlpanel.protocol.by_port": None})
    its = [[at(e, server) for e in c] for c in w.to(29) if at(c[-1], "source.port") == lab("twice.out")["port"]]
    check(its == [["first.closer.test"] * 2, ["second.closer.test"] * 2], "two connections with the same two ends, right after each other: each has its own name", its)
    said = {"QUIC one.closer.test": "22:443/udp", "TLS pieces.closer.test": "21:9443", "HTTP shop.closer.test": "23:8081", "DNS a1.closer.test": "24:53/udp", "DNS nope.closer.test": "24:53"}
    lines = text("t.out")
    odd = [k for k, v in said.items() if not re.search(r"^\S+  closed .*  10\.93\.0\.%s +%s, " % (re.escape(v), re.escape(k)), lines, re.M)]
    check(not odd, "as text: " + ", ".join(sorted(said)), odd)


def talks(name, words):
    """Each on a port of its own, so that only its bytes can say what it is."""
    w, want = Watch(name), {"mysql": "~.*login in the clear.*", "redis": "~.*login in the clear.*", "mqtt": "~.*login in the clear.*", "ftp": "~.*login in the clear.*", "ssh": "~OpenSSH.*", "bittorrent": "~.*Transmission.*"}
    good = []
    for word in words.split(","):
        c = lab("talk-%s.out" % word)
        found = [x for x in w.to(25) + w.to(25, False) if at(x[-1], "source.port") == c["port"]]
        odd = [(at(x[-1], "network.protocol"), at(x[-1], "ctrlpanel.protocol")) for x in found if at(x[-1], "network.protocol") != word or word in want and not re.match(want[word][1:] + "$", str(at(x[-1], "ctrlpanel.protocol.note")))]
        if len(found) == 2 and not odd:
            good.append(word)
        else:
            check(False, "%s by its bytes, at both ends" % word, (len(found), odd))
    check(len(good) == len(words.split(",")), "by their bytes, on ports of other numbers where the protocol allows it, at both ends: " + ", ".join(good))


def by_port(name):
    w = Watch(name)
    one(w, "40 bytes of nothing to TCP port 443: TLS only by its port, and no protocol", 26, True, 443, lab("junk1.out"), {"network.protocol": None, "ctrlpanel.protocol.by_port": "tls", "tls.client.server_name": None})
    one(w, "the same to UDP port 443: QUIC only by its port", 27, True, 443, lab("junk2.out"), {"network.protocol": None, "ctrlpanel.protocol.by_port": "quic", "network.transport": "udp"})
    t = text("t.out")
    check(re.search(r"  10\.93\.0\.26:443 +TLS\?, ", t) and re.search(r"  10\.93\.0\.27:443/udp +QUIC\?, ", t), "as text with a question mark: TLS? and QUIC?", re.findall(r".*10\.93\.0\.2[67]:.*", t)[:4])


SUM = re.compile(r"Watched [\d.]+ s(?: \(stopped\))?: (\d+) opened, (\d+) closed, (\d+) failed(?:, \d+ asked for, no answer yet)?")


def picked(code):
    """Watches with a filter saw what it picks, all of it, and nothing else."""
    w, (field, called) = Watch("w.out"), inside()
    ends = lambda e: (at(e, "network.transport"), at(e, "source.ip"), at(e, "source.port"), at(e, "destination.ip"), at(e, "destination.port"), at(e, "ctrlpanel.network_namespace.inode"))
    # the watches with a filter began after the first mark and ended after the last: 40 to 49 aren't compared
    # (nor the two with the same two ends: whether the first still gets its name is another check's business)
    twice = lab("twice.out")["port"]
    mine = lambda x: [c for c in x.conns.values() if re.match(r"10\.93\.0\.(2\d|78)$", str(at(c[-1], "destination.ip"))) and at(c[-1], "source.port") != twice]
    proto = lambda e: at(e, "network.protocol")
    name = lambda e: at(e, "tls.client.server_name") or at(e, "url.domain") or at(e, "dns.question.name") or at(e, "destination.domain") or ""
    for f, words, picks in (
            ("f1", "app:tls,quic", lambda e: proto(e) in ("tls", "quic")),
            ("f2", "name:.closer.test not app:dns", lambda e: name(e).endswith(".closer.test") and proto(e) != "dns"),
            ("f3", "port:443 not app:tls,quic", lambda e: at(e, "destination.port") == 443 and proto(e) not in ("tls", "quic")),
            ("f4", "proto:dns is:out", lambda e: proto(e) == "dns" and at(e, "network.direction") == "egress"),
            ("f5", "iface:cz0 app:ssh,ntp,dns is:in", lambda e: at(e, "observer.ingress.interface.name") == "cz0" and proto(e) in ("ssh", "ntp", "dns") and at(e, "network.direction") == "ingress"),
            ("f6", "container:%s app:quic,http is:in" % called, lambda e: at(e, field) == called and proto(e) in ("quic", "http") and at(e, "network.direction") == "ingress")):
        want, got = set(ends(c[-1]) for c in mine(w) if picks(c[-1])), collections.Counter(ends(c[-1]) for c in mine(Watch(f + ".out")))
        once = [c for c in mine(Watch(f + ".out")) if acts(c) not in (BOTH, ["closed"], ["opened"])]
        check(want and set(got) == want and set(got.values()) == {1} and not once, "filter %s: the %s that it picks, each once" % (words, len(want)), "missing %s, too many %s" % (sorted(want - set(got), key=str)[:3], (sorted(set(got) - want, key=str)[:3], once[:1])))
    check(code == "0" and SUM.search(text("f1.err")), "each ends with its sum, exit code 0", (code, text("f1.err")[-300:]))


def secrets():
    """The lab's secrets all hold one word: it is in what it sent, and in nothing that the watches wrote."""
    words = [b"kanari", b"4b616e617269"] + [base64.b64encode(p + b"KanariUser:KanariPw")[i:i + 12].lower() for i, p in ((0, b""), (4, b"x"), (4, b"xx"))]
    files = [f for f in os.listdir(LAB) if f.endswith((".out", ".err", ".log")) and not f.startswith(("crowd", "server"))]
    size, found = 0, []
    for f in files:
        with open(os.path.join(LAB, f), "rb") as h:
            data = h.read().lower()
        size += len(data)
        found += [(f, data[max(0, data.find(x) - 60):data.find(x) + 40]) for x in words if x in data]
    with open(SCRIPT, "rb") as f:
        sent = f.read().lower().count(words[0])
    check(size > 200000 and sent > 30 and not found, "no path, query, password, token, cookie, community, topic or key of the lab's in %s files of what the watches wrote (%s bytes)" % (len(files), size), found[:3])


# --------------------------------------------------------------------------------- closed ports, tried from outside

def knocked(name, count):
    w, count = Watch(name), int(count)
    lines = [c[-1] for c in w.conns.values() if "10.93.0.77" in (at(c[-1], "source.ip"), at(c[-1], "destination.ip"))]
    check(not lines, "none of it is told of as a connection", lines[:2])
    for f in (name[:-3] + "err", "t.out"):
        m = re.search(r" Tried here without an answer: (.*?)\. ?", text(f).split("Watched")[-1])
        ports = re.search(r"10\.93\.0\.77 \((\d+) ports\)", text(f).split("Watched")[-1])
        check(ports and int(ports.group(1)) == count + 1, "the sum%s: 10.93.0.77 tried %s ports, and one that is open 40 times" % ("" if f != "t.out" else " as text", count), text(f)[-500:])


# --------------------------------------------------------------------------------- the process without rights, and what the kernel has of it

def children(pid):
    found = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open("/proc/%s/stat" % p) as f:
                    if f.read().rsplit(")", 1)[1].split()[1] == str(pid):
                        found.append(int(p))
            except OSError:
                pass
    return found


def status(pid):
    with open("/proc/%s/status" % pid) as f:
        return dict(l.rstrip("\n").split(":\t", 1) for l in f if ":\t" in l)


def rights(pid):
    kids = children(pid)
    check(len(kids) == 1, "packets are read by a process of its own", kids)
    if len(kids) != 1:
        return
    p, own = kids[0], status(pid)
    s = status(p)
    want = {"Uid": "\t".join(["65534"] * 4), "Gid": "\t".join(["65534"] * 4), "Groups": "", "NoNewPrivs": "1", "Seccomp": "2"}
    want.update({k: "0" * 16 for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")})
    odd = {k: s.get(k) for k, v in want.items() if (s.get(k) or "").strip() != v}
    check(not odd, "it is nobody in no group, has no capability and can get none, and seccomp is on", odd)
    check(own["Uid"].split()[0] == "0" and int(own["CapEff"], 16) and own["Seccomp"] != "2", "(the one that started it has all that)", own)
    with open("/proc/%s/stat" % p) as f:
        nice = int(f.read().rsplit(")", 1)[1].split()[16])
    check(nice == 10, "it gives way to other programs (nice 10)", nice)
    fds = {n: os.readlink("/proc/%s/fd/%s" % (p, n)) for n in os.listdir("/proc/%s/fd" % p)}
    socks = [v for v in fds.values() if v.startswith("socket:")]
    files = [v for v in fds.values() if not re.match(r"(socket|pipe|anon_inode):", v) and v != "/dev/null"]
    with open("/proc/net/packet") as f:
        packet = [l.split()[-1] for l in f.read().splitlines()[1:]]
    check(len(socks) == 1 and socks[0][8:-1] in packet and not files, "it has one packet socket and pipes, and no file", fds)
    check(status(p)["Threads"].strip() == "1", "and one thread", s.get("Threads"))
    print("info", "it takes %s of memory, the watch %s" % (s.get("VmRSS", "?").strip(), own.get("VmRSS", "?").strip()))


class Bpf:
    """What bpf(2) says is loaded (linux/bpf.h)."""
    NR = {"x86_64": 321, "aarch64": 280}.get(platform.machine())
    PROG, MAP, LINK = (11, 13), (12, 14), (31, 30)

    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)

    def call(self, cmd, attr):
        a = ctypes.create_string_buffer(attr.ljust(128, b"\0"))
        return self.libc.syscall(self.NR, cmd, a, 128), a.raw

    def ids(self, kind):
        n, out = 0, []
        while True:
            r, a = self.call(kind[0], struct.pack("=II", n, 0))
            if r:
                return out
            n = struct.unpack("=I", a[4:8])[0]
            out.append(n)

    def info(self, kind, n, room=b""):
        """The bytes of bpf_prog_info, bpf_map_info or bpf_link_info; None when it is gone."""
        fd, _ = self.call(kind[1], struct.pack("=I", n))
        if fd < 0:
            return None
        info = ctypes.create_string_buffer(room.ljust(256, b"\0"))
        self.call(15, struct.pack("=IIQ", fd, 256, ctypes.addressof(info)))
        os.close(fd)
        return info.raw

    def maps(self, prog):
        """struct bpf_prog_info: nr_map_ids at 52, map_ids at 56."""
        ids = (ctypes.c_uint32 * 16)()
        i = self.info(self.PROG, prog, b"\0" * 52 + struct.pack("=IQ", 16, ctypes.addressof(ids)))
        return set(ids[:min(16, struct.unpack("=I", i[52:56])[0])]) if i else set()

    def around(self, prog):
        """A program's table, all programs that use the same one, and what holds these in place."""
        maps = self.maps(prog)
        progs = set(p for p in self.ids(self.PROG) if maps & self.maps(p))
        links = set(n for n in self.ids(self.LINK) for i in [self.info(self.LINK, n)] if i and struct.unpack("=I", i[8:12])[0] in progs)
        return {"programs": sorted(progs), "tables": sorted(maps), "links": sorted(links)}


def program(name):
    m = re.search(r"^eBPF program (\d+) notes who makes each socket", text(name), re.M)
    return int(m.group(1)) if m else None


def noted(name, pid, hook, out):
    """Write down what belongs to a watch, to look for it when that is over."""
    b, n = Bpf(), program(name)
    have = {"bpf": b.around(n) if n else {}, "worker": [], "watch": int(pid)}
    for k in children(pid):
        fds = [os.readlink("/proc/%s/fd/%s" % (k, x)) for x in os.listdir("/proc/%s/fd" % k)]
        have["worker"].append([k, [x[8:-1] for x in fds if x.startswith("socket:")]])
    with open(os.path.join(LAB, out), "w") as f:
        json.dump(have, f)
    if hook:
        g = have["bpf"]
        check(n and 1 <= len(g["programs"]) <= 3 and len(g["tables"]) == 1 and len(g["links"]) == len(g["programs"]), "the kernel has program %s and its table, %s programs in all, each held in place by a link" % (n, len(g.get("programs", []))), g)


def gone(what, file):
    """None of it is there any more. (The kernel takes a moment to take a table away.)"""
    have, b, left = json.loads(text(file)), Bpf(), {}
    for _ in range(100):
        g = have["bpf"]
        left = {"programs": [x for x in g.get("programs", []) if b.info(b.PROG, x)], "links": [x for x in g.get("links", []) if b.info(b.LINK, x)], "tables": [x for x in g.get("tables", []) if b.info(b.MAP, x)],
                "processes": [k for k in [x[0] for x in have["worker"]] + [have["watch"]] if os.path.exists("/proc/%s/exe" % k)]}
        with open("/proc/net/packet") as f:
            packet = [l.split()[-1] for l in f.read().splitlines()[1:]]
        left["packet sockets"] = [s for x in have["worker"] for s in x[1] if s in packet]
        if not any(left.values()):
            break
        time.sleep(0.1)
    n = "%s programs, %s links, %s table" % tuple(len(have["bpf"].get(k, [])) for k in ("programs", "links", "tables"))
    check(have["worker"] and not any(left.values()), "%s: nothing is left (%s, the process that read packets, its socket)" % (what, n), left)


def plain(pid):
    """A watch that wasn't told to look closer."""
    with open("/proc/net/packet") as f:
        packet = f.read().splitlines()[1:]
    check(not children(pid) and not packet and program("p.err") is None and "reading packets" not in text("p.err"), "without packets and hook: no process, no packet socket, no eBPF program", (children(pid), packet, text("p.err")[:300]))
    w = Watch("p.out")
    found = w.to(41)
    check(found and not any("protocol" in e["network"] or "protocol" in e["ctrlpanel"] or "tls" in e or "observer" in e for c in found for e in c), "and it says nothing of protocols and names", found[:1])


# --------------------------------------------------------------------------------- ends, and what stands in the system log

def lost(name):
    """What a machine that is too busy brings about: then some of the checks before this must have failed."""
    t = text(name[:-3] + "err")
    gone = [e for e in events(name) if e["event"]["action"] == "events-lost"]
    why = re.findall(r"the kernel dropped [^;.]*|the kernel forgot [^;.]*|can't be read: [^;.]*", t)
    check(not gone and not why, "nothing was lost on the way: no message about a closed socket, no packet, no maker", (len(gone), why))


def ended(name, code, want):
    t = text(name)
    m = SUM.search(t)
    check(code == want and (want != "0" or m), "exit code %s%s" % (want, ", with its sum" if want == "0" else ""), (code, t[-300:]))


def without_worker(name):
    """The process that reads packets was killed: the list goes on, and says so."""
    w, t = Watch(name), text(name[:-3] + "err")
    said = re.search(r"^may be missing: protocols, names and the bytes of UDP: no packets are read: (.+)$", t, re.M)
    check(said and "killed" in said.group(1), "it says so: no packets are read: %s" % (said and said.group(1)), t[-600:])
    found = w.to(43)
    check(found and acts(found[0]) == BOTH and at(found[0][-1], "network.protocol") is None, "and goes on: a connection made after that opens and closes, without a protocol", found[:1])


def syslog(name, hook, watch, uid="0"):
    """Start and end of a closer look, in its own words."""
    lines = [l for l in text("sys.log").splitlines() if "closer look at connections" in l or "no packets are read" in l]
    what = r"closer look at connections: packets are read on %s" % ("every interface" if watch != "one" else "cz0")
    if hook == "1":
        what += r", eBPF program %s notes which process makes a socket" % program(name)
    start = [l for l in lines if re.search(r"started: " + what + r", by uid 0", l)]
    end = [l for l in lines if re.search(r"ended after \d+ s: " + what + r", by uid 0", l)]
    check(len(start) >= 1 and len(end) >= 1 if hook != "1" else len(start) == len(end) == 1, "the system log has its start and its end%s" % (", with the program's number" if hook == "1" else ""), (start, end, lines[-4:]))


def listen_audit():
    """Every record of the kernel's audit (linux/audit.h), from the machine's own network namespace: the only one that
    hears them. "off" when nothing is audited here, or this may not ask."""
    try:
        with open("/proc/1/ns/net") as f:
            if ctypes.CDLL(None, use_errno=True).setns(f.fileno(), 0x40000000):
                raise OSError(ctypes.get_errno(), "setns")
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
        s.settimeout(5)
        # AUDIT_GET, answered with a struct audit_status: its mask, and whether it is enabled
        s.send(struct.pack("=IHHII", 16, 1000, 1, 1, 0))
        d = s.recv(8192)
        if struct.unpack("=H", d[4:6])[0] == 2:
            raise OSError(-struct.unpack("=i", d[16:20])[0], "not from here")
        if not struct.unpack("=I", d[20:24])[0]:
            raise OSError("nothing is audited")
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
        s.bind((0, 1))
    except OSError as e:
        print("off:", e, flush=True)
        return
    print("ready", flush=True)
    while True:
        d = s.recv(65536)
        print(struct.unpack("=H", d[4:6])[0], d[16:].decode("utf-8", "replace").strip("\0"), flush=True)


def audit(name):
    """1334 is AUDIT_BPF: the kernel writes one record as a program is loaded, and one as it goes."""
    ops, n = [], program(name)
    for _ in range(50):
        ops = re.findall(r"^1334 .*prog-id=%s op=(\w+)" % n, text("audit.out"), re.M)
        if len(ops) > 1:
            break
        time.sleep(0.1)
    # (no check: no machine that ran this so far had its audit switched on)
    print("info", "the kernel's audit says of program %s: %s" % (n, ", ".join(ops) or "nothing"))


def scan(pid):
    """The rootkit scan while it runs: what is our own is no finding, and one that copies it is."""
    def about():
        p = subprocess.run([CP, "scan", "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        found = []

        def walk(x):
            if isinstance(x, dict):
                if "what" in x and re.search(r"packet|sniff|ctrlpanel|eBPF|bpf", json.dumps(x), re.I):
                    found.append((x.get("level"), x.get("place"), x.get("what")))
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(json.loads(p.stdout.decode()))
        return found
    kids = children(pid)
    first = about()
    ours = [f for f in first if re.search(r"\b(%s)\b" % "|".join(map(str, kids + [int(pid)])), str(f))]
    check(kids and not ours, "the rootkit scan finds nothing in it (%s other findings about packets and eBPF here)" % (len(first) - len(ours)), ours[:3])
    copy = subprocess.Popen(["python3", "-c", "import ctypes, socket, time\ns = socket.socket(17, 3, socket.htons(3))\nctypes.CDLL(None).prctl(15, b'ctrlpanel-cap', 0, 0, 0)\nprint(1, flush=True)\ntime.sleep(600)"], stdout=subprocess.PIPE)
    copy.stdout.readline()
    then = about()
    copy.kill()
    copy.wait()
    check([f for f in then if str(copy.pid) in str(f)], "and finds a program of another file that took its name", then[:4])


def translated(name):
    """A port here that is another namespace's, by nft's dnat: one connection, one line at each end."""
    w = Watch(name)
    for file, site, what in (("nat1.out", "new.closer.test", ", while nobody knew its address yet"), ("nat.out", "nat.closer.test", "")):
        c = lab(file)
        # (one of the 2,200 can have had the same port)
        rows = [x for x in w.conns.values() if at(x[-1], "source.port") == c["port"] and at(x[-1], "source.ip") in (OTHER + "2", HERE) and at(x[-1], "destination.port") in (8088, 8081)]
        ends = sorted((at(x[-1], "source.ip"), at(x[-1], "destination.ip"), at(x[-1], "destination.port"), at(x[-1], "network.direction"), at(x[-1], "network.protocol"), at(x[-1], "url.domain")) for x in rows)
        want = sorted([(OTHER + "2", HERE, 8088, "egress", "http", site), (OTHER + "2", "10.93.1.2", 8081, "ingress", "http", site)])
        check(ends == want, "a port here that nft hands on to cz-box%s: one connection with a line at each end, named at both" % what, ends)
    there = os.stat("/proc/%s/ns/net" % text("server.pid").strip()).st_ino
    for t in lab("crowd-nat.out"):
        rows = [x for x in w.conns.values() if at(x[-1], "source.port") == t["port"] and at(x[-1], "source.ip") == OTHER + "2" and at(x[-1], "network.transport") == "udp"]
        got = sorted((at(x[-1], "destination.ip"), at(x[-1], "destination.port"), at(x[-1], "network.direction"), at(x[0], "ctrlpanel.network_namespace.inode") == there) for x in rows)
        if got != sorted([(HERE, 8003, "egress", True), ("10.93.1.2", 7003, "ingress", False)]) or not all(at(x[-1], "source.bytes") in (None, t["sent"]) and at(x[-1], "destination.bytes") in (None, t["received"]) for x in rows):
            check(False, "20 clients over UDP the same way: each a line at each end", (t, got, [x[-1] for x in rows]))
            break
    else:
        check(True, "20 clients over UDP the same way: each a line at each end, with its bytes")


def claimed(name, box):
    """cz-box says that it has an address of cz-other's, and sends in the name of this machine, and of cz-other."""
    w, box = Watch(name), os.stat("/proc/%s/ns/net" % box).st_ino
    odd = []
    for t in lab("crowd-claim.out"):
        rows = [x[-1] for x in w.conns.values() if at(x[-1], "source.port") == t["port"] and at(x[-1], "destination.ip") == OTHER + "30"]
        where = sorted("there" if n == w.there else "box" if n == box else "here" for n in (at(e, "ctrlpanel.network_namespace.inode") for e in rows))
        if where != ["here", "there"] or not all(at(e, "source.bytes") in (None, t["sent"]) and at(e, "destination.bytes") in (None, t["received"]) for e in rows):
            odd.append((t, where, rows))
    check(not odd, "an address of cz-other's that cz-box gives itself too: 20 clients, each with a line here and one in cz-other, none in cz-box", (len(odd), odd[:1]))
    rows = [x[-1] for x in w.conns.values() if (at(x[-1], "destination.ip"), at(x[-1], "destination.port")) in ((OTHER + "31", 7004), (OTHER + "77", 7004))]
    where = [(at(e, "source.ip"), at(e, "ctrlpanel.network_namespace.inode") == box) for e in rows]
    check(where == [(HERE, True)], "what cz-box sends in the name of this machine, and of cz-other, from ports that programs have there: neither is said to have sent it, and the first is a line of its own", (where, rows[:2]))


def parted(name, part):
    """cz-part has a part of cz0 (macvlan): its own lines, and what it sends and asks in this machine's name isn't this machine's."""
    w, part = Watch(name), os.stat("/proc/%s/ns/net" % part).st_ino
    rows = [x[-1] for x in w.conns.values() if (at(x[-1], "destination.ip"), at(x[-1], "destination.port")) in ((OTHER + "21", 7004), (OTHER + "20", 7004))]
    where = sorted((at(e, "source.ip"), at(e, "ctrlpanel.network_namespace.inode") == part, at(e, "process.name")) for e in rows)
    check(where == [(HERE, True, None), (OTHER + "60", True, where[-1][2] if where else None)], "what cz-part, with a part of cz0, sends in the name of this machine, from a port that a program here has: its own line, without that program", (where, rows))
    its = [x[-1] for x in w.conns.values() if at(x[-1], "destination.port") == 9444]
    check(len(its) == 1 and at(its[0], "source.ip") == HERE and "part.closer.test" not in json.dumps(its), "and the name that it asked for that way isn't that of this machine's connection to the address it got", its)


def one_link(name, whole):
    """A watch of one interface, beside one of all."""
    lo, cz = lab("lo.out")["port"], lab("cz.out")["port"]
    for w, want in ((Watch(whole), "lo.closer.test"), (Watch(name), None)):
        its = [c[-1] for c in w.conns.values() if {at(c[-1], "source.port"), at(c[-1], "destination.port")} == {lo, 7443} and at(c[-1], "destination.ip") == "127.0.0.1"]
        # (its server is there for less than a second, and maybe no look saw it listen: the other end says which side began)
        check(sorted(at(e, "network.direction") for e in its) == ["egress", "ingress"] and set(at(e, "tls.client.server_name") for e in its) == {want}, "over loopback: both ends, and %s" % ("lo.closer.test, for the watch of all interfaces" if want else "no name for the one of cz0"), [(at(e, "network.direction"), e["source"], e["destination"], at(e, "tls.client.server_name"), at(e, "ctrlpanel.connection")) for e in its])
    its = [c[-1] for c in Watch(name).to(45) if at(c[-1], "source.port") == cz]
    check(len(its) == 1 and at(its[0], "tls.client.server_name") == "cz.closer.test" and at(its[0], "observer.ingress.interface.name") == "cz0", "and over cz0 its name", its)


def since_before(name):
    """UDP that was there before the packets were read: what is counted is a lower limit."""
    w, c = Watch(name), lab("before.out")
    its = [x for x in w.to(28) if at(x[-1], "source.port") == c["port"]]
    e = its[0][-1] if len(its) == 1 else {}
    check(e and acts(its[0])[-1] == "closed" and at(e, "ctrlpanel.connection.bytes_at_least") is True and 0 < at(e, "source.bytes") < c["sent"] and "start" not in e["event"], "UDP from before the watch: at least %s of its %s bytes, and no time of a start" % (at(e, "source.bytes"), c["sent"]), (len(its), e, c))


def told(name, ip, action):
    """Exit code 0 once this watch has a line about it."""
    if name.startswith("t."):
        sys.exit(0 if re.search(r"^\S+  %s .*  %s:" % (action, re.escape(ip)), text(name), re.M) else 1)
    # (the other end may be told of first)
    sys.exit(0 if any(action in acts(c) and "opened" in acts(c) for c in Watch(name).to(ip.rsplit(".", 1)[1])) else 1)


globals()[sys.argv[1]](*sys.argv[2:])
EOF

section "the lab"
PY=$(command -v python3)
LABPY=$L/closer-lab.py
[ "$("$PY" "$LABPY" proof)" = proven ] && ok "its AES, GCM and QUIC keys are those of RFC 9001 and RFC 9369" || bad "the lab can't make QUIC packets: $("$PY" "$LABPY" proof 2>&1 | tail -1)"
for ns in cz-other cz-box; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add cz0 type veth peer name cz1 netns cz-other
ip link add cz2 type veth peer name cz3 netns cz-box
ip addr add 10.93.0.1/24 dev cz0
for a in 2 9 10 11 12 13 14 15 20 21 22 23 24 25 26 27 28 29 40 41 42 43 44 45 46 47 48; do ip -n cz-other addr add 10.93.0.$a/24 dev cz1; done
ip addr add 10.93.1.1/24 dev cz2
ip -n cz-box addr add 10.93.1.2/24 dev cz3
for l in cz0 cz2; do ip link set $l up; done
ip -n cz-other link set cz1 up
ip -n cz-box link set cz3 up
ip -n cz-box route add 10.93.0.0/24 via 10.93.1.1
# nobody has these addresses: what asks from there is somebody outside
for a in 77 78; do ip neigh add 10.93.0.$a lladdr 02:00:00:00:00:77 dev cz0 nud permanent; done
# a firewall here must let the others in
if [ "$(systemctl is-active firewalld 2>/dev/null)" = active ] && firewall-cmd -q --state 2>/dev/null; then
    FW=1
    firewall-cmd -q --zone=trusted --add-interface=cz0 --add-interface=cz2
fi
bg server ip netns exec cz-other "$PY" "$LABPY" serve
ready server
echo "$P_server" > "$L/server.pid"
# what the system log is told; where there is none, this is it
START=$(date +%s)
if [ ! -e /dev/log ]; then
    LOG=1
    bg syslog "$PY" -c "import os, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind('/dev/log')
os.chmod('/dev/log', 0o666)
print('ready', flush=True)
with open(sys.argv[1], 'w') as f:
    while True:
        print(s.recv(65536).decode('utf-8', 'backslashreplace'), file=f, flush=True)" "$L/sys.log"
    ready syslog
fi
bg audit env LAB="$L" CP="$CP" "$PY" "$L/judge.py" listen_audit
within 30 grep -qE "ready|off" "$L/audit.out" || bad "the kernel's audit: no answer: $(tail -1 "$L/audit.err")"
said() { [ -n "$LOG" ] || journalctl -q -o cat -t ctrlpanel-capture --since "@$START" > "$L/sys.log" 2>&1; }
[ "$fail" = 0 ] || exit 1
ok "servers for TCP, UDP, TLS, QUIC, HTTP, DNS and more in a network namespace of their own"

section "orders and rights"
W="$CP net connections watch"
refused "packets without watch" "packets goes with watch: ctrlpanel net connections watch packets" "$CP" net connections packets
refused "hook without watch" "hook goes with watch: ctrlpanel net connections watch hook" "$CP" net connections hook
refused "an interface before packets" "cz0: an interface goes after packets: packets cz0" $W cz0 packets
refused "one after hook" "cz0: not a word this takes" $W hook cz0
refused "one that isn't there" "packets nosuch0: no interface here has that name; there are " $W packets nosuch0
refused "packets after filter" "packets goes before filter: ctrlpanel net connections watch packets filter ..." $W filter port:443 packets
refused "hook after filter" "hook goes before filter: ctrlpanel net connections watch hook filter ..." $W packets filter hook
refused "a wrong protocol" "app:nosuch" $W packets filter app:nosuch
refused "packets as nobody" "reading packets needs root: sudo ctrlpanel net connections watch packets" $NOBODY $W packets
refused "hook as nobody" "loading the eBPF program that notes who makes each socket needs root: sudo ctrlpanel net connections watch hook" $NOBODY $W hook
refused "both as nobody" "reading packets, and loading the eBPF program that notes who makes each socket, need root: sudo ctrlpanel net connections watch packets hook" $NOBODY $W packets hook
"$CP" --dry-run net connections watch packets cz0 hook > "$L/dry.out" 2> "$L/dry.err"
c=$?
cat "$L/dry.out" "$L/dry.err" > "$L/dry"
[ $c = 0 ] && grep -q "watch connections open and close, reading packets on cz0, having the kernel note who makes each socket" "$L/dry" && ! grep -q "^watching" "$L/dry" && ok "with --dry-run it says what it would do, and does nothing" || bad "dry run: exit $c, $(head -c 400 "$L/dry")"
# root without the rights that it takes: the list goes on, and says what it lacks
setpriv --bounding-set=-net_raw $W packets seconds 1 > "$L/noraw.out" 2> "$L/noraw.err"
c=$?
[ $c = 0 ] && grep -q "^may be missing: .*protocols, names and the bytes of UDP: no packets are read: " "$L/noraw.err" && grep -q "Watched 1.* s: " "$L/noraw.out" && ok "root without CAP_NET_RAW: $(grep -o "no packets are read: [^;]*" "$L/noraw.err" | head -1)" || bad "without CAP_NET_RAW: exit $c, $(head -c 600 "$L/noraw.err")"

section "the program by which the kernel says who makes a socket"
HOOK= HOOKED=
$W hook seconds 2 > "$L/probe.out" 2> "$L/probe.err"
grep -q "^eBPF program [0-9]* notes who makes each socket until this ends" "$L/probe.err" && HOOK=hook HOOKED=1
why=$(grep -o "the kernel doesn't note who makes each socket: .*" "$L/probe.err" | head -1 | cut -d: -f2- | sed 's/^ //')
INSIDE="not from inside a container (a PID namespace): the kernel notes the machine's own process numbers, which are others than here"
# the first PID namespace has a number of its own (linux/proc_ns.h, PROC_PID_INIT_INO)
if [ "$(readlink /proc/self/ns/pid)" = "pid:[4026531836]" ]; then
    [ -n "$HOOK" ] && ok "it is loaded: $(grep -o "^eBPF program.*" "$L/probe.err")" || bad "it isn't loaded, though the machine's own process numbers are here: $why"
    unshare --pid --fork --mount-proc $W hook seconds 2 > "$L/inside.out" 2> "$L/inside.err"
    grep -qF "the programs of connections soon over: the kernel doesn't note who makes each socket: $INSIDE" "$L/inside.err" && ok "in a PID namespace it isn't: $INSIDE" || bad "in a PID namespace: $(head -c 600 "$L/inside.err")"
    if [ -n "$HOOK" ]; then
        setpriv --bounding-set=-sys_admin,-bpf,-perfmon,-net_admin $W hook seconds 1 > "$L/nobpf.out" 2> "$L/nobpf.err" || setpriv --bounding-set=-sys_admin $W hook seconds 1 > "$L/nobpf.out" 2> "$L/nobpf.err"
        grep -q "^may be missing: .*the kernel doesn't note who makes each socket: " "$L/nobpf.err" && ! grep -q "^eBPF program" "$L/nobpf.err" && ok "root without CAP_SYS_ADMIN: $(grep -o "note who makes each socket: [^;]*" "$L/nobpf.err" | head -1)" || bad "without CAP_SYS_ADMIN: $(head -c 600 "$L/nobpf.err")"
    fi
else
    [ -z "$HOOK" ] && [ "$why" = "$INSIDE" ] && ok "in this PID namespace it isn't loaded: $why" || bad "in a PID namespace: loaded, or refused in other words: $why"
    not "who makes a socket" "this runs in a PID namespace"
fi

section "only when it is told to"
bg p $W all --json
# a line about a connection made for that says that a watch has begun
begun() { # NAME WORD: the word it says about it
    "$PY" "$LABPY" talk ssh 10.93.0.9 > /dev/null
    grep '10[.]93[.]0[.]9[":]' "$L/$1.out" | grep -q "$2"
}
within 90 begun p opened || bad "the watch p never said a thing: $(tail -1 "$L/p.err")"
mark 41 p
judge plain "$P_p"
stop p INT

section "clients that are gone at once"
bg before "$PY" "$LABPY" steady 10.93.0.28 7003 100 3600
ready before
bg w $W all packets $HOOK --json
bg t $W all packets $HOOK
within 90 begun w '"protocol":"ssh"' || within 90 begun w '"protocol": "ssh"' || bad "the watch w never said a thing: $(tail -1 "$L/w.err")"
within 90 begun t "  SSH" || bad "the watch t never said a thing: $(tail -1 "$L/t.err")"
[ "$fail" = 0 ] || { tail -3 "$L/w.err" "$L/t.err"; exit 1; }
judge noted w.err "$P_w" "$HOOKED" w.have
for k in "udp 10.93.0.10 7003" "sendto 10.93.0.11 7003" "tcp 10.93.0.12 7000" "refused 10.93.0.13 7999"; do
    lab "crowd-${k%% *}" crowd $k 200 8
done
lab reused reused 10.93.0.14 7003
mark 42 w t
for k in "udp 10" "sendto 11" "tcp 12" "refused 13"; do
    judge crowd w.out $k "$HOOKED"
    judge as_text $k "$HOOKED"
done
[ -n "$HOOKED" ] && judge reused w.out

section "the process that reads packets, while it does"
judge rights "$P_w"
judge scan "$P_w"

section "names, and protocols by their bytes"
# more that go out than the 2,000 closed ones that the list keeps: those that come in are the first to be forgotten
# from now on, and what packets say of them has to be in their lines all the same
lab many many 10.93.0.15 7000 2200
mark 48 w t
judge many w.out
# (what they had before this, and the marks, aren't compared)
bg f1 $W all packets --json filter app:tls,quic host:10.93.0.0/26
bg f2 $W all packets --json filter name:.closer.test not app:dns
bg f3 $W all packets --json filter port:443 not app:tls,quic
bg f4 $W all packets --json filter proto:dns is:out
bg f5 $W all packets --json filter iface:cz0 app:ssh,ntp,dns is:in
bg one $W all packets cz0 --json
bg f6 $W all packets --json filter "container:$(LAB=$L CP=$CP "$PY" "$L/judge.py" called)" app:quic,http is:in
begin() { # NAME: once it reads packets, each finds one that its filter picks
    "$PY" "$LABPY" tls 10.93.0.44 7443 begun.closer.test > /dev/null 2>&1
    "$PY" "$LABPY" dns 10.93.0.44 begun.closer.test > /dev/null
    "$PY" "$LABPY" junk tcp 10.93.0.44 443 > /dev/null
    "$PY" "$LABPY" quic 10.93.0.44 443 begun.closer.test > /dev/null
    grep -q '10[.]93[.]0[.]44"' "$L/$1.out"
}
for f in f1 f2 f3 f4 f5 f6 one; do within 90 begin $f || bad "the watch $f never said a thing: $(tail -1 "$L/$f.err")"; done
lab tls tls 10.93.0.20 7443 www.closer.test
lab pieces pieces 10.93.0.21 9443 pieces.closer.test
lab quic1 quic 10.93.0.22 443 one.closer.test
lab quic2 quic 10.93.0.22 4433 two.closer.test 2
lab quic3 quic 10.93.0.22 9443 long.closer.test long
lab http http 10.93.0.23 8081 shop.closer.test
# (the lab's DNS says 10.93.0.78 for it)
lab dns1 dns 10.93.0.24 a1.closer.test
lab dns2 dns 10.93.0.24 nope.closer.test tcp
lab after junk udp 10.93.0.78 9443
lab twice twice 10.93.0.29 9443 first.closer.test second.closer.test
TALKS=ssh,mysql,postgresql,redis,mqtt,ftp,bittorrent,snmp,stun,wireguard,openvpn,ntp,ssdp,netbios
for t in $(echo $TALKS | tr , ' '); do lab talk-$t talk $t 10.93.0.25; done
lab junk1 junk tcp 10.93.0.26 443
lab junk2 junk udp 10.93.0.27 443
# the same site over the loopback device, which the watch of cz0 alone doesn't read
bg local "$PY" "$LABPY" serve 7443
ready local
lab lo tls 127.0.0.1 7443 lo.closer.test
lab cz tls 10.93.0.45 7443 cz.closer.test
stop local
mark 46 w t one
judge names w.out
judge talks w.out $TALKS
judge by_port w.out

section "an address that is translated"
# a port here is handed on to cz-box, as a container's published port is
box() { ip netns exec cz-box "$@"; }
for l in cz0 cz2; do sysctl -qw net.ipv4.conf.$l.forwarding=1 2>/dev/null || echo 1 > /proc/sys/net/ipv4/conf/$l/forwarding; done
bg box ip netns exec cz-box "$PY" "$LABPY" serve 8081 7003
ready box
echo 'table ip cz_nat { chain pre { type nat hook prerouting priority -100; iifname "cz0" tcp dport 8088 dnat to 10.93.1.2:8081; iifname "cz0" udp dport 8003 dnat to 10.93.1.2:7003; }; }' > "$L/nat.nft"
if nft -f "$L/nat.nft" 2> "$L/nft.err" && other timeout 20 "$PY" "$LABPY" http 10.93.0.1 8088 new.closer.test > "$L/nat1.out" 2> "$L/nat1.err"; then
    other "$PY" "$LABPY" http 10.93.0.1 8088 nat.closer.test > "$L/nat.out" 2> "$L/nat.err" || bad "the lab's nat: $(tail -1 "$L/nat.err")"
    other "$PY" "$LABPY" crowd udp 10.93.0.1 8003 20 4 > "$L/crowd-nat.out" 2> "$L/crowd-nat.err" || bad "the lab's crowd-nat: $(tail -1 "$L/crowd-nat.err")"
    NAT=1
else
    NAT=
    not "translated addresses" "nft can't translate here, or a firewall drops what is handed on: $(tail -1 "$L/nft.err")"
fi

section "an address of somebody else"
# root in a container can give itself any address, and write any sender into its packets
ip -n cz-other addr add 10.93.0.30/24 dev cz1
ip -n cz-box addr add 10.93.0.30/32 dev lo
bg named "$PY" "$LABPY" serve 7003
ready named
# (a look at the addresses there are, every three seconds)
sleep 4
lab crowd-claim crowd sendto 10.93.0.30 7003 20 4
for f in "10.93.0.1 7003 10.93.0.31 7004" "10.93.0.2 7003 10.93.0.77 7004"; do box "$PY" "$LABPY" forge $f 6 > "$L/forge.out" 2> "$L/forge.err" || bad "the lab's forge: $(tail -1 "$L/forge.err")"; done
# one with a part of a card sends by that card, as this machine does: only the link address is another
PART=
ip netns add cz-part
if ip link add cz4 link cz0 type macvlan mode bridge 2> "$L/part.err" && ip link set cz4 netns cz-part; then
    PART=1
    for c in "link set lo up" "link set cz4 up" "addr add 10.93.0.60/24 dev cz4"; do ip -n cz-part $c; done
    bg part ip netns exec cz-part "$PY" "$LABPY" serve 7005
    ready part
    sleep 8
    part() { ip netns exec cz-part "$PY" "$LABPY" "$@" > "$L/part1.out" 2> "$L/part1.err" || bad "the lab's part: $(tail -1 "$L/part1.err")"; }
    # (to addresses that somebody has: it asks for their link addresses itself)
    part forge 10.93.0.1 7003 10.93.0.21 7004 6
    part forge 10.93.0.60 7006 10.93.0.20 7004 6
    part forge 10.93.0.1 7007 10.93.0.2 53 1 part.closer.test
    sleep 1
    lab after-part junk udp 10.93.0.78 9444
else
    not "a container with a part of a network card" "$(tail -1 "$L/part.err")"
fi
stop named

section "closed ports, tried from outside"
bg door "$PY" "$LABPY" serve 7000
ready door
other env LAB_MAC="$(cat /sys/class/net/cz0/address)" "$PY" "$LABPY" knock 10.93.0.77 10.93.0.1 cz1 300 7000 > "$L/knock.out" 2> "$L/knock.err" || bad "the lab's knock: $(tail -1 "$L/knock.err")"
stop door
# (what nobody answers counts as tried after ten seconds)
sleep 12

section "the watches end"
stop before
# UDP has no end but silence
within 150 judge_quiet silent w.out || echo "  info  the servers' ends are still open: $(tail -1 "$L/w.err")"
mark 47 w t
for w in f1 f2 f3 f4 f5 f6 one t; do stop $w INT; done
stop w INT
judge ended w.err "$C_w" 0
judge ended t.out "$C_t" 0
judge lost w.out
judge gone "after Ctrl-C" w.have
judge other_ends w.out "$P_server"
judge picked "$C_f1"
judge one_link one.out w.out
judge since_before w.out
judge knocked w.out 300
[ -n "$NAT" ] && judge translated w.out
judge claimed w.out "$P_box"
[ -n "$PART" ] && judge parted w.out "$P_part"
said
judge syslog w.err "$HOOKED" all
judge syslog one.err "" one
if grep -q ready "$L/audit.out"; then [ -z "$HOOKED" ] || judge audit w.err; else echo "  info  the kernel's audit $(head -1 "$L/audit.out")"; fi

section "however it ends, nothing is left"
# (with a time: long enough that the machine gets to it)
for s in 10 60 300; do
    bg e1 $W all packets $HOOK seconds $s --json
    within $s begun e1 ssh && judge_quiet noted e1.err "$P_e1" "$HOOKED" e1.have && [ -s "$L/e1.have" ] && kill -0 "$P_e1" 2>/dev/null && break
    stop e1 KILL
done
eval "wait $P_e1"
judge ended e1.err $? 0
judge gone "after its time" e1.have
for how in TERM KILL; do
    bg e2 $W all packets $HOOK --json
    within 90 begun e2 ssh || bad "the watch e2 never said a thing: $(tail -1 "$L/e2.err")"
    judge_quiet noted e2.err "$P_e2" "$HOOKED" e2.have
    stop e2 $how
    judge gone "after SIG$how" e2.have
    # (nothing can be said any more after SIGKILL)
    [ $how = TERM ] && said && judge syslog e2.err "$HOOKED" all
done
bg e3 $W all packets $HOOK --json
within 90 begun e3 ssh || bad "the watch e3 never said a thing: $(tail -1 "$L/e3.err")"
judge_quiet noted e3.err "$P_e3" "$HOOKED" e3.have
kill -KILL "$("$PY" -c 'import json, sys; print(json.load(open(sys.argv[1]))["worker"][0][0])' "$L/e3.have")"
within 60 grep -q "no packets are read" "$L/e3.err" || bad "the watch e3 doesn't say that packets are read no more: $(tail -1 "$L/e3.err")"
mark 43 e3
judge without_worker e3.out
stop e3 INT
judge ended e3.err "$C_e3" 0
judge gone "the process that reads packets killed, and then Ctrl-C" e3.have
said
grep -q "no packets are read any more: the process that reads packets was killed" "$L/sys.log" && ok "the system log says that no packets are read any more" || bad "the system log of the killed process: $(tail -3 "$L/sys.log")"

section "the lab's secrets"
judge secrets

section "nothing of the lab is left"
cleanup
left="$(ip netns list | grep '^cz-') $(ip -o link | grep -o 'cz[0-3]@[^:]*') $(nft list tables 2>/dev/null | grep cz_nat) $(grep -ls "$L/[a-z-]*[.]py" /proc/[0-9]*/cmdline)"
[ -z "$(echo "$left" | tr -d ' \n')" ] && ok "no namespace, link, table or process" || bad "left behind: $left"

echo
echo "$pass passed, $fail failed${left_out:+ (left out$(echo "$left_out" | cut -c2-))}"
[ "$fail" = 0 ]
