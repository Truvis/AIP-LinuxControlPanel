#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Firewall scenarios: each in a container of its own (with CAP_NET_ADMIN, so the rules live in
# the container's network namespace and the host's firewall is never touched), set up the way
# the distribution or an administrator would, then judged and changed with ctrlpanel:
#
#   - nothing installed                       no firewall; `fw setup` offers to install one
#   - Debian's nftables with its default conf  nft is there, but nothing drops: OFF
#   - a hand-written nftables ruleset (drop)   ON; rules added into its input chain, kept in the
#                                              include file, back after a reload, gone on delete
#   - Arch's shipped /etc/nftables.conf        ON; the same, on Arch's file
#   - iptables (nf_tables backend), INPUT DROP ON; rules added with a comment, deleted again
#   - ufw enabled                              ON, managed by ufw
#   - Docker's tables beside ufw               the warning that published ports bypass ufw
#   - firewalld running (Fedora)               ON, managed by firewalld; ports, rich rules (IPv4
#                                              and IPv6 unless a source is given; tcp and udp for
#                                              protocol any), runtime and permanent, a change not
#                                              kept, delete and rollback, a reload keeps them
#
# firewalld runs without systemd here: dbus-daemon and firewalld are started by hand, and
# ctrlpanel finds it through `firewall-cmd --state`. EXTRA_CA=/path/to/ca.crt adds a CA to the
# containers' trust (a TLS-intercepting proxy in front of the package mirrors).
#
# usage: tests/e2e/firewall_matrix.py BINARY   (from ctrlpanel-rs/; needs docker; the binary must
#        run on the images, so use the glibc 2.17 build: cargo zigbuild --release --target
#        x86_64-unknown-linux-gnu.2.17)
import json
import os
import subprocess
import sys

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/x86_64-unknown-linux-gnu/release/ctrlpanel"
DEB = "public.ecr.aws/docker/library/debian:12"
UBU = "public.ecr.aws/ubuntu/ubuntu:22.04"
ARCH = "ghcr.io/archlinux/archlinux:latest"
FED = "quay.io/fedora/fedora:41"
APT = "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq {} >/dev/null 2>&1"

# A hand-written ruleset: input drops by default, allows loopback, established and SSH.
OWN = """#!/usr/sbin/nft -f
flush ruleset
table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        iif lo accept
        ct state established,related accept
        tcp dport 22 accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
}
"""

fails = 0
skipped = 0


def sh(name, cmd, stdin=None):
    """Run a shell command in the container; (exit code, output)."""
    p = subprocess.run(["docker", "exec", "-i", name, "sh", "-c", cmd], input=stdin, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def check(label, ok, detail=""):
    global fails
    print(f"  {'ok  ' if ok else 'FAIL'} {label}" + ("" if ok else f"\n        {detail.strip()[:900]}"))
    if not ok:
        fails += 1


def status(name):
    code, out = sh(name, "ctrlpanel fw status --json")
    try:
        return json.loads(out[out.index("{"):])
    except ValueError:
        return {"_raw": out, "_code": code}


def scenario(title, image, setup, body):
    name = "cp-fw-" + "".join(c if c.isalnum() else "-" for c in title.lower())[:40]
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    ca = os.environ.get("EXTRA_CA")
    extra = ["-v", f"{ca}:/etc/pki/ca-trust/source/anchors/extra.crt:ro"] if ca else []
    r = subprocess.run(["docker", "run", "-d", "--name", name, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "-v", f"{BIN}:/usr/local/bin/ctrlpanel:ro", *extra, image, "sleep", "infinity"], capture_output=True, text=True)
    print(f"== {title} ({image})")
    if r.returncode != 0:
        global skipped
        skipped += 1
        print(f"  SKIP: {r.stderr.strip()[:200]}")
        return
    try:
        code, out = sh(name, setup)
        if code != 0:
            check("setup", False, out)
            return
        body(name)
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def raw_nft(conf):
    """The rule cycle on a hand-written nftables ruleset in `conf`."""

    def body(name):
        s = status(name)
        check("ON for IPv4 and IPv6, managed by nftables", s.get("v4") and s.get("v6") and s.get("manager") == "Nftables", json.dumps(s))
        check("the input chain is found", s.get("input") == ["inet", "filter", "input"], json.dumps(s.get("input")))
        code, out = sh(name, "ctrlpanel fw add allow 8080 tcp from 10.0.0.0/8 --yes", "keep\n")
        check("fw add: applied and kept", code == 0 and "nft insert rule inet filter input ip saddr 10.0.0.0/8 tcp dport 8080 accept" in out, out)
        code, out = sh(name, "nft list chain inet filter input")
        check("the rule is in the chain, with its comment", 'comment "ctrlpanel: allow from 10.0.0.0/8 to any port 8080 proto tcp"' in out, out)
        code, out = sh(name, f"cat /etc/nftables.d/ctrlpanel.nft; grep -c 'include \"/etc/nftables.d/ctrlpanel.nft\"' {conf}; nft -c -f {conf} && echo CHECKED")
        check("kept in the include file, included once, and the configuration checks", "insert rule inet filter input ip saddr 10.0.0.0/8" in out and "\n1\n" in out and "CHECKED" in out, out)
        code, out = sh(name, f"nft flush ruleset; nft -f {conf} && nft list chain inet filter input")
        check("after a reload (as at boot) the rule is back", "ctrlpanel: allow from 10.0.0.0/8" in out, out)
        code, out = sh(name, "ctrlpanel fw")
        check("fw lists it as rule 0", "0  allow from 10.0.0.0/8 to any port 8080 proto tcp" in out, out)
        code, out = sh(name, "ctrlpanel fw add allow 8080 tcp from 10.0.0.0/8 --yes", "keep\n")
        check("adding it again is refused", code != 0 and "already has" in out, out)
        code, out = sh(name, "ctrlpanel fw add deny 6000:6007 any --yes", "keep\n")
        check("a range without a protocol is refused (as with ufw)", code != 0 and "needs a protocol" in out, out)
        code, out = sh(name, "ctrlpanel fw add deny 6000:6007 udp --yes", "keep\n")
        check("a udp range is added", code == 0, out)
        code, out = sh(name, "ctrlpanel fw add reject 5353 any --yes", "keep\n")
        check("a port for tcp and udp is added", code == 0, out)
        code, out = sh(name, "nft list chain inet filter input")
        check("the range, and one rule for both protocols", "udp dport 6000-6007 drop" in out and "meta l4proto { tcp, udp } th dport 5353 reject" in out, out)
        # rules are numbered in chain order (the order they are evaluated in): find the allow's number
        code, lst = sh(name, "ctrlpanel fw")
        num = next((l.split()[0] for l in lst.splitlines() if "allow from 10.0.0.0/8" in l), "x")
        code, out = sh(name, f"ctrlpanel fw delete {num} --yes", "keep\n")
        out = lst + out
        code2, out2 = sh(name, f"nft list chain inet filter input; cat /etc/nftables.d/ctrlpanel.nft; nft flush ruleset; nft -f {conf} && nft list chain inet filter input")
        check("fw delete: gone from the chain, the file and after a reload; the others stay", code == 0 and out2.count("ctrlpanel: allow from 10.0.0.0/8") == 0 and out2.count("ctrlpanel: deny 6000:6007/udp") == 3, out + out2)
        code, out = sh(name, "ctrlpanel fw add allow 9090 tcp --yes", "no\n")
        code2, out2 = sh(name, "nft list chain inet filter input; cat /etc/nftables.d/ctrlpanel.nft")
        check("not kept: rolled back live and in the file", "9090" not in out2, out + out2)
        code, out = sh(name, "ctrlpanel fw add limit 22 tcp --yes", "keep\n")
        check("ufw's limit is refused for nftables", code != 0 and "allow, deny or reject" in out, out)

    return body


def main():
    scenario("nothing installed", DEB, "true", lambda n: (
        (lambda s: check("OFF, nothing in charge", not s.get("v4") and s.get("manager") == "None", json.dumps(s)))(status(n)),
        (lambda r: check("fw setup offers to install ufw", r[0] == 0 and "ufw" in r[1] and "install" in r[1].lower(), r[1]))(sh(n, "ctrlpanel fw setup --dry-run")),
        (lambda r: check("fw add explains there is no firewall in charge", r[0] != 0 and "no firewall is in charge" in r[1], r[1]))(sh(n, "ctrlpanel fw add allow 80 --yes", "keep\n")),
    ))

    def debian_default(n):
        s = status(n)
        check("nft installed and Debian's conf loaded: OFF", not s.get("v4") and not s.get("v6"), json.dumps(s))
        check("the panel says it isn't filtering", any("isn't filtering" in w or "not a firewall" in w for w in s.get("warnings", [])), json.dumps(s.get("warnings")))
        code, out = sh(n, "ctrlpanel audit --json")
        a = json.loads(out[out.index("{"):]).get("checks", []) if "{" in out else []
        fw = [c for c in a if c.get("id") == "svc-firewall"]
        check("the hardening check fails", bool(fw) and fw[0].get("status") in ("FAIL", "Fail", "fail"), json.dumps(fw)[:400])

    scenario("Debian nftables default conf", DEB, APT.format("nftables") + " && nft -f /etc/nftables.conf", debian_default)
    scenario("hand-written nftables (Debian)", DEB, APT.format("nftables") + f" && cat > /etc/nftables.conf <<'EOF'\n{OWN}EOF\nnft -f /etc/nftables.conf", raw_nft("/etc/nftables.conf"))
    # the Arch image ships nftables and its example configuration
    scenario("Arch shipped nftables.conf", ARCH, "nft -f /etc/nftables.conf", raw_nft("/etc/nftables.conf"))

    def iptables_nft(n):
        s = status(n)
        check("ON for IPv4, managed by iptables", s.get("v4") and s.get("manager") == "Iptables", json.dumps(s))
        code, out = sh(n, "ctrlpanel fw add allow 8443 tcp --yes", "keep\n")
        check("fw add: iptables -I with a comment", code == 0 and "iptables -I INPUT -p tcp --dport 8443 -m comment --comment" in out, out)
        code, out = sh(n, "iptables -S INPUT")
        check("the rule is loaded", "ctrlpanel: allow 8443/tcp" in out, out)
        code, out = sh(n, "ctrlpanel fw")
        check("fw lists it", "allow 8443/tcp" in out, out)
        code, out = sh(n, "ctrlpanel fw delete 0 --yes", "keep\n")
        code2, out2 = sh(n, "iptables -S INPUT; ip6tables -S INPUT")
        check("fw delete: gone (IPv4 and IPv6)", code == 0 and "8443" not in out2, out + out2)

    scenario("iptables (nf_tables), INPUT DROP", UBU, APT.format("iptables") + " && iptables -P INPUT DROP && ip6tables -P INPUT DROP", iptables_nft)

    def ufw_on(n):
        s = status(n)
        check("ON, managed by ufw", s.get("v4") and s.get("manager") == "Ufw", json.dumps(s))
        code, out = sh(n, "ctrlpanel fw add allow 8080 tcp --yes", "keep\n")
        check("fw add goes through ufw", code == 0 and "ufw allow 8080/tcp" in out, out)
        code, out = sh(n, "iptables -N DOCKER-USER; ctrlpanel fw status")
        check("Docker's chains: left alone, and that ufw doesn't cover its ports is pointed out", "Docker" in out and "doesn't protect them" in out, out)
        # rule sets: what listens now, then a preset that removes the rest
        code, out = sh(n, "ctrlpanel fw preset")
        check("fw preset lists the rule sets", code == 0 and "listening" in out and "web" in out and "SSH is always allowed" in out, out)
        sh(n, "ctrlpanel fw delete 0 --yes", "keep\n")
        sh(n, "(python3 -m http.server 8000 >/dev/null 2>&1 &); python3 -c 'import socket,time; s=socket.socket(); s.bind((\"127.0.0.1\", 5432)); s.listen(); time.sleep(600)' >/dev/null 2>&1 & sleep 1")
        code, out = sh(n, "ctrlpanel fw preset listening --yes", "keep\n")
        code2, added = sh(n, "ufw show added")
        check("listening: SSH and the web server allowed; the loopback-only listener not", code == 0 and "ufw allow 22/tcp" in added and "ufw allow 8000/tcp" in added and "5432" not in added, out + added)
        sh(n, "ufw allow 9999/tcp >/dev/null")
        code, out = sh(n, "ctrlpanel fw preset web only --yes", "keep\n")
        code2, added = sh(n, "ufw show added")
        check("web only: 80 and 443 added, 9999 and 8000 removed, SSH kept", code == 0 and all(f"ufw allow {p}" in added for p in ["22/tcp", "80/tcp", "443/tcp", "443/udp"]) and "9999" not in added and "8000" not in added, out + added)
        code, out = sh(n, "ctrlpanel rollback latest --yes")
        code2, added = sh(n, "ufw show added")
        check("rollback: back as before the preset", "ufw allow 9999/tcp" in added and "ufw allow 8000/tcp" in added and "80/tcp" not in added, out + added)
        code, out = sh(n, "ctrlpanel fw preset nosuch --yes")
        check("an unknown rule set is refused", code == 1 and "no rule set" in out, out)

    scenario("ufw enabled", UBU, APT.format("ufw nftables python3-minimal") + " && ufw --force enable >/dev/null", ufw_on)

    def firewalld_on(n):
        s = status(n)
        check("ON for IPv4 and IPv6, managed by firewalld", s.get("v4") and s.get("v6") and s.get("manager") == "Firewalld", json.dumps(s))
        ports = lambda: sh(n, "echo $(firewall-cmd --list-ports) / $(firewall-cmd --permanent --list-ports)")[1].strip()
        rich = lambda: sh(n, "firewall-cmd --list-rich-rules; echo /; firewall-cmd --permanent --list-rich-rules")[1]
        code, out = sh(n, "ctrlpanel fw add allow 8080 tcp --yes", "keep\n")
        check("allow a port: runtime and permanent", code == 0 and ports() == "8080/tcp / 8080/tcp", out + ports())
        code, out = sh(n, "ctrlpanel fw add deny 7070 any --yes", "keep\n")
        r = rich()
        want = ['rule port port="7070" protocol="tcp" drop', 'rule port port="7070" protocol="udp" drop']
        check("deny, protocol any: a tcp and a udp rich rule, no family (IPv4 and IPv6), runtime and permanent", code == 0 and all(r.count(w) == 2 for w in want), out + r)
        code, out = sh(n, "nft list table inet firewalld | grep -c 'dport 7070'")
        check("firewalld put them in its nftables table", code == 0 and int(out.strip() or 0) >= 2, out)
        code, out = sh(n, "ctrlpanel fw add allow 9090 tcp from 192.0.2.0/24 --yes", "keep\n")
        check("from a network: a rich rule with its family", code == 0 and 'rule family="ipv4" source address="192.0.2.0/24" port port="9090" protocol="tcp" accept' in rich(), out)
        code, out = sh(n, "ctrlpanel fw add reject 6060 udp --yes", "no\n")
        check("not kept: rolled back, runtime and permanent", code == 1 and "6060" not in rich(), out)
        code, out = sh(n, "ctrlpanel fw list")
        idx = next((l.split()[0] for l in out.splitlines() if l.split()[1:3] == ["port", "8080/tcp"]), None)
        check("listed", idx is not None, out)
        if idx is not None:
            code, out = sh(n, f"ctrlpanel fw delete {idx} --yes", "keep\n")
            check("delete: gone from runtime and permanent", code == 0 and ports() == "/", out + ports())
            code, out = sh(n, "ctrlpanel rollback latest --yes")
            check("rollback: back in both", code == 0 and ports() == "8080/tcp / 8080/tcp", out + ports())
        code, out = sh(n, "firewall-cmd --reload >/dev/null && firewall-cmd --list-ports && firewall-cmd --list-rich-rules")
        check("firewall-cmd --reload keeps them (they are permanent)", "8080/tcp" in out and "7070" in out and "9090" in out, out)
        code, out = sh(n, "ctrlpanel fw add limit 22 tcp --yes", "keep\n")
        check("ufw's limit is refused for firewalld", code != 0 and "allow, deny or reject" in out, out)
        # rule sets: the mail preset, then only it (mdns and the stray ports go; ssh and
        # dhcpv6-client stay)
        code, out = sh(n, "ctrlpanel fw preset mail --yes", "keep\n")
        p = ports()
        check("mail: its five ports, runtime and permanent; SSH already a service, not added again", code == 0 and all(f"{x}/tcp" in p for x in [25, 465, 587, 993, 995]) and "22/tcp" not in p, out + p)
        code, out = sh(n, "ctrlpanel fw preset mail only --yes", "keep\n")
        code2, svc = sh(n, "firewall-cmd --list-services; firewall-cmd --list-ports; firewall-cmd --list-rich-rules")
        check("mail only: mdns and the other ports and rich allows go; ssh and dhcpv6-client stay", code == 0 and "ssh" in svc and "dhcpv6-client" in svc and "mdns" not in svc and "8080" not in svc and "9090" not in svc and "25/tcp" in svc, out + svc)
        code, out = sh(n, "ctrlpanel rollback latest --yes")
        code2, svc = sh(n, "firewall-cmd --permanent --list-services; firewall-cmd --permanent --list-ports")
        check("rollback: mdns and 8080 back, permanent too", "mdns" in svc and "8080/tcp" in svc, out + svc)

    fwd = ("(update-ca-trust 2>/dev/null; dnf -y -q install firewalld dbus-daemon >/dev/null 2>&1) && mkdir -p /run/dbus && dbus-daemon --system --fork && firewalld"
           " && for i in $(seq 1 30); do [ \"$(firewall-cmd --state 2>/dev/null)\" = running ] && break; sleep 1; done; firewall-cmd --state")
    scenario("firewalld running", FED, fwd, firewalld_on)

    # a run that skipped scenarios didn't test them: that is not a pass
    print(f"\n{fails} failed, {skipped} skipped" if fails or skipped else "\nall passed")
    sys.exit(1 if fails else 2 if skipped else 0)


main()
