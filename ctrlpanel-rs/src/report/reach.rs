// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Whether other hosts reach a listening port. What ufw or firewalld lists is the start, but not
//! all there is: ufw's own before.rules, firewalld's policies and direct rules, Docker, Tailscale
//! and rules added by hand let traffic in without appearing there. So a port is called blocked only
//! when the rules the kernel has loaded say so too: they are followed the way the kernel does, and
//! where a rule matches on something this doesn't know, the answer is "unknown", never "blocked".

use super::{verdict, Fw};
use crate::sys::fwrules::{FwChain, FwRule};
use crate::sys::net::Listener;

/// The rules the kernel has loaded, as far as they were read.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Loaded {
    /// Not asked for: what the firewall's tool lists is all there is to go by.
    #[default]
    Unasked,
    /// They couldn't be read.
    Unreadable,
    /// Every chain.
    Chains(Vec<FwChain>),
}

/// What happens to new connections from other hosts to a port, as far as the rules say.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fate {
    /// Dropped or rejected, whoever sends them.
    Dropped,
    /// A rule that matches on something unknown here may accept them.
    Unknown(String),
    /// Accepted from some hosts, on some interfaces or for some addresses.
    Partly(String),
    /// Accepted.
    Accepted(String),
}

/// How a rule's conditions fit a new connection from another host to the port, from any address and
/// on any interface: worst last, so that the conditions of a jump and of the rules behind it combine
/// with `max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fits {
    /// Always.
    All,
    /// For some of them.
    Some,
    /// It matches on something this doesn't know.
    Perhaps,
}

/// What happens to traffic from other hosts to a listening socket, and whether it gets in (or may).
pub fn reach(fw: &Fw, l: &Listener) -> (String, bool) {
    // Docker and rootful Podman hold a published port open themselves, and send what arrives on to
    // the container before the chains for this machine see it
    if let Some(by) = [("docker-proxy", "Docker"), ("conmon", "Podman")].iter().find(|(p, _)| l.process.split_once('/').is_some_and(|x| x.1 == *p))
        && fw.active != Some(false)
        && fw.tool != "none"
    {
        return (format!("open: published by {}, whose rules come before {}'s", by.1, fw.tool), true);
    }
    let (why, open) = verdict(fw, l.port, &l.proto);
    let unread = why.starts_with("unknown") && matches!(fw.tool.as_str(), "ufw" | "firewalld");
    if open && !unread {
        return (why, open);
    }
    match &fw.loaded {
        Loaded::Unasked => (why, open),
        Loaded::Unreadable => (format!("unknown: {why} as {} lists it, but the loaded rules couldn't be read to check that", fw.tool), true),
        Loaded::Chains(c) => match fate(c, l) {
            Fate::Dropped if unread => ("blocked by the loaded rules".into(), false),
            Fate::Dropped => (why, false),
            Fate::Accepted(r) => (format!("open: a loaded rule {} doesn't list accepts it ({r})", fw.tool), true),
            Fate::Partly(r) => (format!("open in part: a loaded rule accepts it ({r})"), true),
            Fate::Unknown(r) => (format!("unknown: a loaded rule may accept it ({r})"), true),
        },
    }
}

/// Follow the loaded rules for a listener: for IPv4, IPv6 or both, whichever it takes, the more open
/// of the two.
fn fate(chains: &[FwChain], l: &Listener) -> Fate {
    let v6 = l.local.contains('[') || l.proto.ends_with('6');
    // a socket on [::] takes IPv4 too (net.ipv6.bindv6only is off by default)
    let v4 = !v6 || l.local.starts_with("[::]") || l.local.starts_with(":::");
    let mut all: Vec<(&str, Fate)> = Vec::new();
    for (on, family, name) in [(v4, "ipv4", "IPv4"), (v6, "ipv6", "IPv6")] {
        if on {
            all.push((name, family_fate(chains, l, family, name)));
        }
    }
    let (name, most) = all.iter().max_by(|a, b| a.1.cmp(&b.1)).cloned().unwrap_or(("", Fate::Dropped));
    match most {
        // the other family is closed: say which one this is about
        Fate::Accepted(r) if all.iter().any(|(_, f)| *f == Fate::Dropped) => Fate::Partly(format!("over {name}, {r}")),
        f => f,
    }
}

/// The same for one family: a packet has to pass every input chain, so one that drops it decides.
fn family_fate(chains: &[FwChain], l: &Listener, family: &str, name: &str) -> Fate {
    let base = l.proto.trim_end_matches('6');
    let hooks: Vec<&FwChain> = chains.iter().filter(|c| c.hook.as_deref() == Some("input") && (c.family == family || c.family == "both")).collect();
    let mut worst = Fate::Accepted(format!("no rule filters {name}"));
    for c in hooks {
        let mut w = Walk { chains, port: l.port, proto: base, some: Vec::new(), perhaps: Vec::new() };
        let end = w.chain(c, Fits::All, "", 0);
        let end = end.unwrap_or_else(|| if c.policy.as_deref() == Some("drop") { Fate::Dropped } else { Fate::Accepted(format!("chain {} accepts by default", c.name)) });
        let f = match end {
            Fate::Dropped => w.some.into_iter().next().map(Fate::Partly).or_else(|| w.perhaps.into_iter().next().map(Fate::Unknown)).unwrap_or(Fate::Dropped),
            f => f,
        };
        worst = worst.min(f);
    }
    worst
}

/// A walk through a chain and those it jumps to.
struct Walk<'a> {
    chains: &'a [FwChain],
    port: u16,
    proto: &'a str,
    /// Rules on the way that accept some of the traffic, and those that perhaps do.
    some: Vec<String>,
    perhaps: Vec<String>,
}

impl Walk<'_> {
    /// Follow a chain whose rules see traffic as `fits` says (`via`: on which interface, from where).
    /// Some: what happens to all of it; None: it goes on in the chain that jumped here.
    fn chain(&mut self, c: &FwChain, mut fits: Fits, via: &str, depth: usize) -> Option<Fate> {
        if depth > 16 {
            self.perhaps.push(format!("chain {}", c.name));
            return None;
        }
        for r in &c.rules {
            let Some((f, only)) = self.fits(r) else { continue };
            let f = f.max(fits);
            let only = [via, &only].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join(", ");
            let what = [&only, &format!("chain {}", c.name)].iter().filter(|x| !x.is_empty()).map(|x| x.as_str()).collect::<Vec<_>>().join(", ");
            match (r.action.as_str(), f) {
                ("accept", Fits::All) => return Some(Fate::Accepted(what)),
                ("accept", Fits::Some) => self.some.push(what),
                ("accept", Fits::Perhaps) => self.perhaps.push(format!("{what}: {}", if r.other.is_empty() { "one it jumps to" } else { r.other.trim() })),
                ("drop" | "reject", Fits::All) => return Some(Fate::Dropped),
                ("return", Fits::All) => return None,
                // some of it left the chain here: the rest of the chain is about what is left
                ("return", _) => fits = fits.max(f),
                ("queue" | "nfqueue", _) => self.perhaps.push(format!("{what}: a program decides (queue)")),
                // a rule with no verdict nftables could put in words here: a verdict map, an
                // iptables extension
                ("", _) if r.other.contains("vmap") || r.other.contains("xt ") => self.perhaps.push(format!("{what}: {}", r.other.trim())),
                _ => {
                    let Some(t) = r.target_chain() else { continue };
                    match self.chains.iter().find(|x| x.name == t && x.table == c.table && x.family == c.family) {
                        Some(next) => {
                            let end = self.chain(next, f, &only, depth + 1);
                            if f == Fits::All && end.is_some() {
                                return end;
                            }
                        }
                        // targets that hand the packet elsewhere; any other goes on to the next rule
                        None if matches!(t, "TPROXY" | "SYNPROXY") => self.perhaps.push(format!("{what}: {t}")),
                        None => {}
                    }
                }
            }
        }
        None
    }

    /// Whether a rule is about new connections from other hosts to the port, and for which of them;
    /// None when it isn't.
    fn fits(&self, r: &FwRule) -> Option<(Fits, String)> {
        let mut f = Fits::All;
        let mut only: Vec<String> = Vec::new();
        let mut some = |t: String| {
            f = f.max(Fits::Some);
            only.push(t);
        };
        match r.iif.strip_prefix('!') {
            // everything but loopback is all there is from other hosts
            Some("lo") => {}
            Some(i) => some(format!("not on {i}")),
            None if r.iif.is_empty() => {}
            None if r.iif.split(',').all(local_interface) => return None,
            None => some(format!("on {}", r.iif)),
        }
        if !listed(&r.proto, |p| matches!(p, "all" | "0") || p == self.proto || p == if self.proto == "tcp" { "6" } else { "17" }) {
            return None;
        }
        if r.dport.contains('@') {
            f = Fits::Perhaps;
        } else if !listed(&r.dport, |p| p.split_once('-').map_or_else(|| p.parse() == Ok(self.port), |(a, b)| a.parse().is_ok_and(|a: u16| a <= self.port) && b.parse().is_ok_and(|b: u16| self.port <= b))) {
            return None;
        }
        let mut some = |t: String| {
            f = f.max(Fits::Some);
            only.push(t);
        };
        if ["127.", "::1"].iter().any(|x| r.src.starts_with(x) || r.dst.starts_with(x)) {
            return None;
        }
        for (what, a) in [("from", &r.src), ("to", &r.dst)] {
            if !matches!(a.as_str(), "" | "0.0.0.0/0" | "::/0") {
                some(match a.strip_prefix('!') {
                    Some(a) => format!("not {what} {a}"),
                    None => format!("{what} {a}"),
                });
            }
        }
        if !r.sport.is_empty() {
            some(format!("from port {}", r.sport));
        }
        // (a connection's first packet; DNAT is about ports sent on from elsewhere)
        if !r.state.is_empty() && !listed(&r.state, |s| matches!(s, "new" | "untracked")) {
            return None;
        }
        // what a rule without a verdict matches on doesn't matter
        if !matches!(r.action.as_str(), "log" | "mark") {
            f = f.max(other_matches(r)?);
        }
        Some((f, only.join(", ")))
    }
}

/// Whether a rule's field, a list with commas or its opposite with a ! before it, takes a value
/// `is` says yes to; an empty one takes any.
fn listed(field: &str, is: impl Fn(&str) -> bool) -> bool {
    match field.strip_prefix('!') {
        Some(f) => !f.split(',').any(|x| is(x.trim())),
        None => field.is_empty() || field.split(',').any(|x| is(x.trim())),
    }
}

/// Loopback, and the bridges and pairs that only lead to containers and virtual machines here.
pub fn local_interface(name: &str) -> bool {
    let n = name.trim();
    n == "lo" || ["docker", "virbr", "veth", "lxcbr", "lxdbr", "incusbr", "podman", "cni", "vnet"].iter().any(|p| n.starts_with(p)) || n.strip_prefix("br-").is_some_and(|x| x.len() == 12 && x.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// What a rule matches on besides the columns ([`FwRule::other`]: iptables' other -m matches,
/// nftables expressions): None when it isn't about TCP or UDP sent to this machine.
fn other_matches(r: &FwRule) -> Option<Fits> {
    let mut f = Fits::All;
    let mut w = r.other.split_whitespace().peekable();
    while let Some(x) = w.next() {
        // an option's value is the words up to the next option
        let mut value = String::new();
        while x.starts_with('-') && w.peek().is_some_and(|n| !n.starts_with('-') && *n != "!") {
            value.push_str(w.next().unwrap_or(""));
        }
        match x {
            "-m" if matches!(value.as_str(), "addrtype" | "limit" | "recent" | "hashlimit" | "connlimit" | "pkttype") => {}
            "--dst-type" | "--pkt-type" => {
                if !matches!(value.to_ascii_uppercase().as_str(), "LOCAL" | "UNICAST" | "HOST") {
                    return None;
                }
            }
            "--reject-with" => {}
            "--icmp-type" | "--icmpv6-type" | "icmp" | "icmpv6" => return None,
            "limit" | "quota" | "--set" | "--update" | "--rcheck" | "--seconds" | "--hitcount" | "--name" | "--mask" | "--rsource" => f = f.max(Fits::Some),
            _ if x.starts_with("--limit") || x.starts_with("--hashlimit") || x.starts_with("--connlimit") => f = f.max(Fits::Some),
            // firewalld accepts what it has sent on to another port itself: its forward ports, which
            // its zones list
            _ if r.table == "firewalld" && r.other.contains("\"status\"") && r.other.contains("dnat") => return None,
            _ => return Some(Fits::Perhaps),
        }
    }
    Some(f)
}

/// Real rulesets (tests/fixtures/firewall): ufw 0.36.2 on Ubuntu 24.04 and firewalld 1.3.4 on
/// AlmaLinux 9, with rules of each kind, and what other programs add beside them.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{parse_firewalld_zones, parse_ufw};
    use crate::sys::fwrules::{parse_iptables, parse_nft};

    fn on(port: u16, proto: &str, local: &str) -> Listener {
        Listener { proto: proto.into(), local: format!("{local}:{port}"), remote: String::new(), state: "LISTEN".into(), process: "812/thing".into(), port, exposed: true }
    }

    fn ufw() -> Fw {
        let mut fw = parse_ufw(include_str!("../../tests/fixtures/firewall/ufw-status.txt"));
        let mut c = parse_iptables("ipv4", include_str!("../../tests/fixtures/firewall/ufw-iptables.txt"));
        c.extend(parse_iptables("ipv6", include_str!("../../tests/fixtures/firewall/ufw-ip6tables.txt")));
        fw.loaded = Loaded::Chains(c);
        fw
    }

    /// Every port ufw lets in is said to be open, whatever the rule looks like; the rules beside
    /// ufw's own list count too.
    #[test]
    fn ports_open_past_ufw_are_never_blocked() {
        let mut fw = ufw();
        // Tailscale's rule comes first and takes everything on its interface: nothing is closed there
        let r = reach(&fw, &on(5000, "tcp", "0.0.0.0"));
        assert!(r.1 && r.0.starts_with("open in part") && r.0.contains("on tailscale0"), "{r:?}");
        if let Loaded::Chains(c) = &mut fw.loaded {
            for c in c.iter_mut() {
                c.rules.retain(|r| r.iif != "tailscale0");
            }
        }
        for (port, proto, says) in [
            (22, "tcp", "allowed by rule 22/tcp (OpenSSH)"),
            (8080, "tcp", "allowed on eth0"),
            (2222, "tcp", "allowed by rule 2222/tcp"),
            (443, "tcp", "allowed by rule 443/tcp"),
            (8443, "tcp", "allowed from 192.168.100.200, to 172.17.0.99"),
            (6003, "tcp", "allowed on a-long-if-name"),
            (25, "tcp", "allowed by rule 25/tcp"),
            (53, "udp", "allowed from 10.7.0.0/16"),
            // not in ufw's list: a line in before.rules, and what ufw itself puts there
            (7000, "tcp", "open: a loaded rule ufw doesn't list"),
            (5353, "udp", "open in part: a loaded rule accepts it (to 224.0.0.251/32"),
        ] {
            let r = reach(&fw, &on(port, proto, "0.0.0.0"));
            assert!(r.1 && r.0.starts_with(says), "{port}/{proto}: {r:?}");
        }
        for (port, proto, says) in [(5000, "tcp", "blocked by the default policy (deny)"), (9100, "tcp", "blocked by the default policy (deny)"), (7000, "udp", "blocked by the default policy (deny)"), (9300, "tcp", "blocked by rule 9300"), (443, "udp", "blocked by the default policy (deny)")] {
            assert_eq!(reach(&fw, &on(port, proto, "0.0.0.0")), (says.to_string(), false), "{port}/{proto}");
        }
        // a socket for both families: IPv6 has no rule for it either, but would with the chain gone
        assert!(!reach(&fw, &on(5000, "tcp6", "[::]")).1);
        if let Loaded::Chains(c) = &mut fw.loaded {
            c.retain(|c| c.family != "ipv6");
        }
        let r = reach(&fw, &on(5000, "tcp6", "[::]"));
        assert!(r.1 && r.0.contains("over IPv6, no rule filters IPv6"), "{r:?}");
        assert!(!reach(&fw, &on(5000, "tcp", "0.0.0.0")).1, "an IPv4 socket has nothing to do with it");
        // the rules can't be read: no word on being closed
        fw.loaded = Loaded::Unreadable;
        assert!(reach(&fw, &on(5000, "tcp", "0.0.0.0")).0.starts_with("unknown") && reach(&fw, &on(5000, "tcp", "0.0.0.0")).1);
    }

    /// Published container ports never pass the chains ufw or firewalld put their rules in.
    #[test]
    fn published_container_ports_are_open() {
        let fw = ufw();
        for (p, by) in [("812/docker-proxy", "Docker"), ("812/conmon", "Podman")] {
            let r = reach(&fw, &Listener { process: p.into(), ..on(5000, "tcp", "0.0.0.0") });
            assert!(r.1 && r.0.contains(by), "{r:?}");
        }
    }

    /// firewalld: every active zone, its rich rules and forward ports, and the zones a source or an
    /// interface leads to; a zone that isn't in use doesn't count.
    #[test]
    fn ports_open_past_firewalld_are_never_blocked() {
        let svc = |n: &str| match n {
            "ssh" => vec![(22, 22, "tcp".to_string())],
            "http" => vec![(80, 80, "tcp".to_string())],
            "samba-client" => vec![(138, 138, "udp".to_string())],
            "cockpit" => vec![(9090, 9090, "tcp".to_string())],
            _ => vec![],
        };
        let mut fw = parse_firewalld_zones("public", include_str!("../../tests/fixtures/firewall/firewalld-zones.txt"), &svc);
        assert_eq!((fw.default_in.as_str(), fw.active), ("reject", Some(true)));
        let chains = parse_nft(include_str!("../../tests/fixtures/firewall/firewalld-nft.json"));
        fw.loaded = Loaded::Chains(chains.clone());
        for (port, proto, says) in [
            (22, "tcp", "allowed by rule ssh"),
            (80, "tcp", "allowed by rule"),
            (8080, "tcp", "allowed from 10.0.0.0/24"),
            (8081, "tcp", "allowed by rule port 80 sent on to 8081"),
            (9000, "tcp", "allowed in zone internal (wg0)"),
            (3306, "tcp", "allowed in zone trusted (10.8.0.0/24)"),
        ] {
            let r = reach(&fw, &on(port, proto, "0.0.0.0"));
            assert!(r.1 && r.0.starts_with(says), "{port}/{proto}: {r:?}");
        }
        // what the zones don't show, the loaded rules do
        fw.rules.retain(|r| r.partly.is_empty());
        let r = reach(&fw, &on(3306, "tcp", "0.0.0.0"));
        assert!(r.1 && r.0.starts_with("open in part") && r.0.contains("from 10.8.0.0/24"), "{r:?}");
        let mut c = chains;
        for c in &mut c {
            c.rules.retain(|r| r.src != "10.8.0.0/24");
        }
        fw.loaded = Loaded::Chains(c);
        for (port, proto) in [(3306, "tcp"), (6666, "tcp"), (53, "udp")] {
            assert_eq!(reach(&fw, &on(port, proto, "0.0.0.0")), ("blocked by the default policy (reject)".to_string(), false), "{port}");
        }
        // a service with ports nobody could tell is looked up in the loaded rules
        fw.unread.push("service odd".into());
        assert_eq!(reach(&fw, &on(53, "udp", "0.0.0.0")), ("blocked by the loaded rules".to_string(), false));
    }

    /// A rule that matches on something this doesn't know may accept anything: unknown, not blocked.
    #[test]
    fn what_is_not_understood_is_unknown() {
        let mut fw = parse_ufw("Status: active\nDefault: deny (incoming), allow (outgoing)\n\nTo                         Action      From\n--                         ------      ----\n");
        for (rule, open) in [
            ("-A INPUT -m set --match-set office src -j ACCEPT", true),
            ("-A INPUT -m mark --mark 0x1 -j ACCEPT", true),
            ("-A INPUT -p tcp -m multiport --dports 80,443,3000:3010 -j ACCEPT", true),
            ("-A INPUT ! -i lo -j ACCEPT", true),
            ("-A INPUT -s 127.0.0.0/8 -j ACCEPT", false),
            ("-A INPUT -i virbr0 -p tcp --dport 3001 -j ACCEPT", false),
            ("-A INPUT -m addrtype --dst-type MULTICAST -j ACCEPT", false),
            ("-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", false),
            ("-A INPUT -m conntrack --ctstate NEW -m limit --limit 3/min -j ACCEPT", true),
            ("-A INPUT -p udp -j ACCEPT", false),
            ("-A INPUT -s 10.0.0.0/8 -j DROP\n-A INPUT -p tcp --dport 3001 -j ACCEPT", true),
            ("-A INPUT -j DROP\n-A INPUT -p tcp --dport 3001 -j ACCEPT", false),
            ("-A INPUT -s 10.0.0.1/32 -j other\n-A other -p tcp --dport 3001 -j ACCEPT", true),
            ("-A INPUT -j other\n-A other -s 10.0.0.1/32 -j RETURN\n-A other -j DROP\n-A INPUT -p tcp --dport 3001 -j ACCEPT", true),
        ] {
            fw.loaded = Loaded::Chains(parse_iptables("ipv4", &format!("-P INPUT DROP\n{rule}\n")));
            let r = reach(&fw, &on(3001, "tcp", "0.0.0.0"));
            assert_eq!(r.1, open, "{rule}: {r:?}");
            assert_eq!(r.0.starts_with("unknown"), rule.contains("set") || rule.contains("mark"), "{rule}: {r:?}");
        }
        let json = r#"{"nftables":[{"chain":{"family":"inet","table":"t","name":"in","type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"t","chain":"in","expr":[{"vmap":{"key":{"meta":{"key":"iifname"}},"data":{"set":[["eth0",{"jump":{"target":"lan"}}]]}}}]}}]}"#;
        fw.loaded = Loaded::Chains(parse_nft(json));
        assert!(reach(&fw, &on(3001, "tcp", "0.0.0.0")).0.starts_with("unknown"));
    }
}
