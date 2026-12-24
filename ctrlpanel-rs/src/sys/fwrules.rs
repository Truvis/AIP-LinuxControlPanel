// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Every packet filter rule on the host, in one shape, organized by interface the way OPNsense
//! organizes its rules: rules that name no interface first ("all interfaces", OPNsense's
//! floating rules), then each interface's, in the order the kernel evaluates them, each with
//! where it came from.
//!
//! | Source | What | Reference |
//! |---|---|---|
//! | `iptables -S -v`, `ip6tables -S -v` (legacy and nf_tables) | `-P CHAIN POLICY -c P B`, `-N CHAIN`, `-A CHAIN [! -i IF] [! -o IF] [-p PROTO] [-s/-d ADDR] [-m MATCH ...] -c PKTS BYTES -j TARGET` | iptables(8): -S with -v prints the counters; iptables-extensions(8) |
//! | `nft -j list ruleset` | tables, chains (hook, priority, policy), rules with their expressions: meta iifname/oifname, payload saddr/daddr/sport/dport, ct state, counter, verdicts | libnftables-json(5) |
//!
//! The direction comes from the chain's hook: input is traffic to this server, forward is
//! traffic passing through it, output is traffic from it. A chain that rules jump to takes the
//! hook, and the interface, of the rules that jump to it. -i applies in INPUT and FORWARD, -o in
//! FORWARD and OUTPUT (iptables(8)); `eth+` and `eth*` match by prefix.
//!
//! Who a rule belongs to comes from its chain or table (Docker, ufw, firewalld, fail2ban,
//! libvirt, Kubernetes: sys::firewall::owner_of), its comment (ctrlpanel's own), and where its
//! text appears: a wg-quick PostUp or PreUp line in /etc/wireguard/*.conf, or the saved rules
//! file (/etc/iptables/rules.v4, /etc/sysconfig/iptables, /etc/iptables/iptables.rules).

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::sys::firewall::{Owner, owner_of};

/// The way a rule's traffic goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Dir {
    /// To this server (input).
    #[default]
    In,
    /// Passing through it (forward).
    Through,
    /// From it (output).
    Out,
}

impl Dir {
    pub fn label(self) -> &'static str {
        match self {
            Dir::In => "to this server",
            Dir::Through => "passing through",
            Dir::Out => "from this server",
        }
    }
    fn of_hook(h: &str) -> Option<Dir> {
        match h.to_ascii_lowercase().as_str() {
            "input" => Some(Dir::In),
            "forward" => Some(Dir::Through),
            "output" => Some(Dir::Out),
            _ => None,
        }
    }
}

/// One rule, whatever made it.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct FwRule {
    /// "ipv4", "ipv6" or "both" (nftables inet).
    pub family: String,
    /// The nftables table, or "filter" for iptables.
    pub table: String,
    pub chain: String,
    /// Its place in its chain, from 1.
    pub pos: usize,
    /// nftables' handle (0 for iptables).
    pub handle: u64,
    /// The interface it comes in on ("" for any); a leading ! inverts.
    pub iif: String,
    /// The interface it leaves by.
    pub oif: String,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub sport: String,
    pub dport: String,
    /// Connection states it matches (established, related, new...).
    pub state: String,
    /// accept, drop, reject, return, log, or the chain it jumps to ("→ DOCKER-USER").
    pub action: String,
    /// What else it matches that has no column (other -m matches, opaque expressions).
    pub other: String,
    pub comment: String,
    pub packets: u64,
    pub bytes: u64,
    /// The rule as its tool prints it.
    pub text: String,
}

impl FwRule {
    /// What it does, for a table: its action, and where that is empty, what it is instead (a map whose
    /// elements aren't known, an iptables extension nft has no words for, a rule that only matches).
    pub fn verdict(&self) -> String {
        if !self.action.is_empty() {
            return self.action.clone();
        }
        if self.other.contains("vmap") {
            return "map".into();
        }
        match self.other.split("xt ").nth(1).and_then(|r| r.split_whitespace().next()) {
            Some(x) => format!("xt {x}"),
            None => "no action".into(),
        }
    }

    /// The chain it jumps or goes to, if any.
    pub fn target_chain(&self) -> Option<&str> {
        self.action.strip_prefix("→ ")
    }
}

/// A chain: its hook (base chains), policy and rules.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct FwChain {
    pub family: String,
    pub table: String,
    pub name: String,
    /// input, forward, output, prerouting, postrouting; None for a chain rules jump to.
    pub hook: Option<String>,
    pub prio: i64,
    /// accept or drop (base chains).
    pub policy: Option<String>,
    pub policy_packets: u64,
    pub rules: Vec<FwRule>,
}

/// nftables' family name for ours (ipv4 is ip, ipv6 ip6, both inet).
fn fam_of(f: &str) -> &str {
    match f {
        "ipv4" => "ip",
        "ipv6" => "ip6",
        "both" => "inet",
        f => f,
    }
}

impl FwChain {
    pub fn owner(&self) -> Owner {
        owner_of(fam_of(&self.family), &self.table, &self.name)
    }
}

/// Split an iptables -S line into words, a double-quoted string being one word.
fn words(s: &str) -> Vec<String> {
    crate::sys::firewall::shell_words(s)
}

/// `iptables -S -v` (or ip6tables) of the filter table: its chains with policies and counters,
/// and every rule.
pub fn parse_iptables(family: &str, out: &str) -> Vec<FwChain> {
    let mut chains: Vec<FwChain> = Vec::new();
    let chain = |chains: &mut Vec<FwChain>, name: &str| -> usize {
        if let Some(i) = chains.iter().position(|c| c.name == name) {
            return i;
        }
        let builtin = matches!(name, "INPUT" | "FORWARD" | "OUTPUT");
        chains.push(FwChain { family: family.into(), table: "filter".into(), name: name.into(), hook: builtin.then(|| name.to_ascii_lowercase()), ..Default::default() });
        chains.len() - 1
    };
    for l in out.lines().map(str::trim) {
        let w = words(l);
        match w.first().map(String::as_str) {
            Some("-P") if w.len() >= 3 => {
                let i = chain(&mut chains, &w[1]);
                chains[i].policy = Some(w[2].to_ascii_lowercase());
                if let Some(c) = w.iter().position(|x| x == "-c") {
                    chains[i].policy_packets = w.get(c + 1).and_then(|v| v.parse().ok()).unwrap_or(0);
                }
            }
            Some("-N") if w.len() >= 2 => {
                chain(&mut chains, &w[1]);
            }
            Some("-A") if w.len() >= 2 => {
                let i = chain(&mut chains, &w[1]);
                let mut r = ipt_rule(&w[2..]);
                r.family = family.into();
                r.table = "filter".into();
                r.chain = w[1].clone();
                r.pos = chains[i].rules.len() + 1;
                r.text = l.to_string();
                chains[i].rules.push(r);
            }
            _ => {}
        }
    }
    chains
}

/// The parts of one iptables rule (the words after `-A CHAIN`).
fn ipt_rule(w: &[String]) -> FwRule {
    let mut r = FwRule::default();
    let mut other: Vec<String> = Vec::new();
    let mut not = false;
    let mut i = 0;
    // an option without a value (--rsource, --physdev-is-bridged) has the next option after it, not one
    // of its own; a number can be negative
    fn value_of(w: Option<&String>) -> Option<&str> {
        w.map(String::as_str).filter(|v| *v != "!" && !v.strip_prefix('-').is_some_and(|r| r.starts_with(|c: char| c == '-' || c.is_ascii_alphabetic())))
    }
    let neg = |not: &mut bool, v: &str| -> String {
        let s = if *not { format!("!{v}") } else { v.to_string() };
        *not = false;
        s
    };
    while i < w.len() {
        let a = w[i].as_str();
        let v = w.get(i + 1).map(String::as_str).unwrap_or("");
        match a {
            "!" => {
                not = true;
                i += 1;
                continue;
            }
            "-i" | "--in-interface" => r.iif = neg(&mut not, v),
            "-o" | "--out-interface" => r.oif = neg(&mut not, v),
            "-p" | "--protocol" => r.proto = neg(&mut not, v),
            "-s" | "--source" => r.src = neg(&mut not, v),
            "-d" | "--destination" => r.dst = neg(&mut not, v),
            "--dport" | "--destination-port" | "--dports" | "--destination-ports" => r.dport = neg(&mut not, &v.replace(':', "-")),
            "--sport" | "--source-port" | "--sports" | "--source-ports" => r.sport = neg(&mut not, &v.replace(':', "-")),
            "--ctstate" | "--state" => r.state = neg(&mut not, &v.to_ascii_lowercase()),
            "--comment" => r.comment = v.to_string(),
            "-c" => {
                r.packets = v.parse().unwrap_or(0);
                r.bytes = w.get(i + 2).and_then(|b| b.parse().ok()).unwrap_or(0);
                i += 3;
                continue;
            }
            "-j" | "--jump" | "-g" | "--goto" => {
                r.action = match v {
                    "ACCEPT" | "DROP" | "REJECT" | "RETURN" | "LOG" | "MASQUERADE" | "DNAT" | "SNAT" | "REDIRECT" | "NFQUEUE" | "MARK" | "CT" | "TCPMSS" => v.to_ascii_lowercase(),
                    t => format!("→ {t}"),
                };
                // the target's own options (--reject-with icmp-port-unreachable, --log-prefix)
                let mut j = i + 2;
                while j < w.len() && w[j].starts_with("--") && w[j] != "--comment" {
                    let value = value_of(w.get(j + 1));
                    other.push([Some(w[j].as_str()), value].into_iter().flatten().collect::<Vec<_>>().join(" "));
                    j += if value.is_some() { 2 } else { 1 };
                }
                i = j;
                continue;
            }
            // which match a rule loads says nothing by itself: what it matches is in its options
            "-m" | "--match" => {
                if !matches!(v, "tcp" | "udp" | "conntrack" | "state" | "comment" | "multiport" | "icmp" | "icmp6") {
                    other.push(format!("-m {v}"));
                }
            }
            x if x.starts_with("--") => {
                let value = value_of(w.get(i + 1));
                other.push(format!("{}{}", if not { "! " } else { "" }, [Some(x), value].into_iter().flatten().collect::<Vec<_>>().join(" ")));
                if value.is_none() {
                    not = false;
                    i += 1;
                    continue;
                }
            }
            _ => {
                i += 1;
                continue;
            }
        }
        not = false;
        i += 2;
    }
    r.other = other.join(" ");
    r
}

/// The value of an nftables match's right side, as text: a number, a name, a prefix, a range or
/// a set.
fn nft_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) => a.iter().map(nft_value).collect::<Vec<_>>().join(","),
        Value::Object(o) => {
            if let Some(p) = o.get("prefix") {
                format!("{}/{}", nft_value(p.get("addr").unwrap_or(&Value::Null)), nft_value(p.get("len").unwrap_or(&Value::Null)))
            } else if let Some(Value::Array(r)) = o.get("range") {
                format!("{}-{}", r.first().map(nft_value).unwrap_or_default(), r.get(1).map(nft_value).unwrap_or_default())
            } else if let Some(s) = o.get("set") {
                nft_value(s)
            } else {
                v.to_string()
            }
        }
        _ => String::new(),
    }
}

/// One nftables rule's expressions, in the columns.
pub fn nft_rule(expr: &[Value]) -> FwRule {
    let mut r = FwRule::default();
    let mut other: Vec<String> = Vec::new();
    // a statement other than a verdict, for a rule that has none
    let mut does: Option<String> = None;
    for e in expr {
        if let Some(m) = e.get("match") {
            let left = m.get("left").unwrap_or(&Value::Null);
            let right = nft_value(m.get("right").unwrap_or(&Value::Null));
            let op = m.get("op").and_then(Value::as_str).unwrap_or("==");
            let val = if op == "!=" { format!("!{right}") } else { right };
            if let Some(k) = left.get("meta").and_then(|x| x.get("key")).and_then(Value::as_str) {
                match k {
                    "iifname" | "iif" => r.iif = val,
                    "oifname" | "oif" => r.oif = val,
                    "l4proto" => r.proto = val,
                    "nfproto" => {}
                    k => other.push(format!("meta {k} {val}")),
                }
            } else if let Some(p) = left.get("payload") {
                let (proto, field) = (p.get("protocol").and_then(Value::as_str).unwrap_or(""), p.get("field").and_then(Value::as_str).unwrap_or(""));
                match field {
                    "saddr" => r.src = val,
                    "daddr" => r.dst = val,
                    "dport" => {
                        r.dport = val;
                        if r.proto.is_empty() {
                            r.proto = proto.into();
                        }
                    }
                    "sport" => {
                        r.sport = val;
                        if r.proto.is_empty() {
                            r.proto = proto.into();
                        }
                    }
                    "protocol" | "nexthdr" => r.proto = val,
                    f => other.push(format!("{proto} {f} {val}")),
                }
            } else if left.get("ct").and_then(|c| c.get("key")).and_then(Value::as_str) == Some("state") {
                r.state = val;
            } else {
                other.push(format!("{} {op} {val}", left));
            }
        } else if let Some(c) = e.get("counter") {
            r.packets = c.get("packets").and_then(Value::as_u64).unwrap_or(0);
            r.bytes = c.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        } else if let Some(t) = e.get("jump").or_else(|| e.get("goto")) {
            r.action = format!("→ {}", t.get("target").and_then(Value::as_str).unwrap_or(""));
        } else if let Some(x) = e.get("xt") {
            // an iptables extension nft can't show in its own words
            other.push(format!("xt {}", x.get("name").and_then(Value::as_str).unwrap_or("?")));
        } else if let Some(k) = ["accept", "drop", "reject", "return", "continue", "queue", "masquerade", "snat", "dnat", "redirect"].into_iter().find(|k| e.get(*k).is_some()) {
            r.action = k.into();
        } else if e.get("log").is_some() {
            if r.action.is_empty() {
                r.action = "log".into();
            }
        } else if let Some(o) = e.as_object().and_then(|o| o.keys().next()) {
            other.push(o.clone());
            if !matches!(o.as_str(), "vmap" | "limit" | "quota") {
                does.get_or_insert_with(|| o.clone());
            }
        }
    }
    r.other = other.join(" ");
    // no verdict: something else it does (sets a mark, skips tracking), or it only counts. A map or an
    // extension stays without: what becomes of the packet there isn't known (report::reach)
    if r.action.is_empty() && !r.other.contains("vmap") && !r.other.contains("xt ") {
        r.action = does.or_else(|| expr.iter().any(|e| e.get("counter").is_some()).then(|| "count".into())).unwrap_or_default();
    }
    r
}

/// A rule with a verdict map (`iifname vmap { lo : accept, eth0 : jump world }`) as the rules it
/// stands for, one for each element: what the map looks up equal to the element's key, then its verdict.
/// The keys exclude each other, but for `*`, which is for what no other has: last. `elements` gives a
/// named map's. The rule as it is, when they aren't known.
fn unfold(expr: &[Value], elements: &dyn Fn(&str) -> Option<Vec<Value>>) -> Vec<Vec<Value>> {
    let as_is = || vec![expr.to_vec()];
    let Some((at, map)) = expr.iter().enumerate().find_map(|(i, e)| Some((i, e.get("vmap")?))) else { return as_is() };
    let (key, data) = (map.get("key").unwrap_or(&Value::Null), map.get("data").unwrap_or(&Value::Null));
    let found = match data.as_str() {
        Some(name) => elements(name.trim_start_matches('@')),
        None => data.get("set").and_then(Value::as_array).cloned(),
    };
    let Some(found) = found.filter(|f| !f.is_empty()) else { return as_is() };
    fn matches(key: &Value, value: &Value, out: &mut Vec<Value>) {
        // an element with a time limit or a counter of its own wraps its key
        let value = value.get("elem").and_then(|e| e.get("val")).unwrap_or(value);
        match (key.get("concat").and_then(Value::as_array), value.get("concat").and_then(Value::as_array)) {
            (Some(k), Some(v)) => k.iter().zip(v).for_each(|(k, v)| matches(k, v, out)),
            _ if value.as_str() == Some("*") => {}
            _ => out.push(serde_json::json!({"match": {"op": "==", "left": key, "right": value}})),
        }
    }
    let mut out: Vec<(bool, Vec<Value>)> = Vec::new();
    for e in &found {
        let (Some(k), Some(verdict)) = (e.get(0), e.get(1)) else { return as_is() };
        let mut one = expr[..at].to_vec();
        let before = one.len();
        matches(key, k, &mut one);
        let any = one.len() == before;
        one.push(verdict.clone());
        out.push((any, one));
    }
    out.sort_by_key(|(any, _)| *any);
    out.into_iter().map(|(_, e)| e).collect()
}

/// `nft -j list ruleset`: the filter chains of every table (nat and mangle are left to the
/// forwarding view), with their rules.
pub fn parse_nft(json: &str) -> Vec<FwChain> {
    let Ok(v) = serde_json::from_str::<Value>(json) else { return Vec::new() };
    let items = v.get("nftables").and_then(Value::as_array).cloned().unwrap_or_default();
    let s = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let fam = |f: &str| match f {
        "ip" => "ipv4".to_string(),
        "ip6" => "ipv6".to_string(),
        "inet" => "both".to_string(),
        f => f.to_string(),
    };
    let table = |o: &Value| (s(o, "family"), s(o, "table"));
    let there: std::collections::BTreeSet<((String, String), String)> = items.iter().filter_map(|i| i.get("chain")).map(|c| (table(c), s(c, "name"))).collect();
    let mut chains: Vec<FwChain> = Vec::new();
    for it in &items {
        if let Some(c) = it.get("chain") {
            // a base chain of type filter, or a regular chain (rules jump to it)
            if c.get("type").and_then(Value::as_str).is_some_and(|t| t != "filter") {
                continue;
            }
            chains.push(FwChain { family: fam(&s(c, "family")), table: s(c, "table"), name: s(c, "name"), hook: c.get("hook").and_then(Value::as_str).map(str::to_string), prio: c.get("prio").and_then(Value::as_i64).unwrap_or(0), policy: c.get("policy").and_then(Value::as_str).map(str::to_string), ..Default::default() });
        } else if let Some(r) = it.get("rule") {
            let (f, t, ch) = (fam(&s(r, "family")), s(r, "table"), s(r, "chain"));
            let Some(c) = chains.iter_mut().find(|c| c.family == f && c.table == t && c.name == ch) else { continue };
            let expr = r.get("expr").and_then(Value::as_array).cloned().unwrap_or_default();
            let named = |name: &str| items.iter().filter_map(|i| i.get("map")).find(|m| table(m) == table(r) && s(m, "name") == name).and_then(|m| m.get("elem")?.as_array().cloned());
            let mut rules: Vec<FwRule> = unfold(&expr, &named).iter().map(|e| nft_rule(e)).collect();
            // a jump to a chain that isn't in the output: the map stays one rule, not known
            if expr.iter().any(|e| e.get("vmap").is_some()) && rules.iter().filter_map(FwRule::target_chain).any(|t| !there.contains(&(table(r), t.to_string()))) {
                rules = vec![nft_rule(&expr)];
            }
            let pos = c.rules.last().map_or(0, |l| l.pos) + 1;
            for mut rule in rules {
                rule.family.clone_from(&f);
                rule.table.clone_from(&t);
                rule.chain.clone_from(&ch);
                rule.handle = r.get("handle").and_then(Value::as_u64).unwrap_or(0);
                rule.comment = r.get("comment").and_then(Value::as_str).unwrap_or(&rule.comment).to_string();
                rule.pos = pos;
                c.rules.push(rule);
            }
        }
    }
    chains
}

/// A packet count, short: 950, 12.3K, 4.5M, 1.2G.
pub fn hits(n: u64) -> String {
    match n {
        0..1000 => n.to_string(),
        1000..1_000_000 => format!("{:.1}K", n as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1}M", n as f64 / 1e6),
        _ => format!("{:.1}G", n as f64 / 1e9),
    }
}

/// Whether an interface pattern from a rule (`eth+`, `eth*`, `!lo`, `wg0`) names `name`.
pub fn if_matches(pattern: &str, name: &str) -> bool {
    let p = pattern.trim_start_matches('!');
    let hit = match p.strip_suffix('+').or_else(|| p.strip_suffix('*')) {
        Some(pre) => name.starts_with(pre),
        None => p == name,
    };
    hit != pattern.starts_with('!')
}

/// A rule placed in the view: its direction, the interfaces it really applies on (its own, or
/// those of the rule that jumped to its chain), how deep in jumps it sits, and who owns it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Placed {
    pub rule: FwRule,
    pub dir: Dir,
    pub iif: String,
    pub oif: String,
    /// 0 for a rule in a base chain, 1 for one in a chain a base chain jumps to...
    pub depth: usize,
    pub owner: String,
    /// Housekeeping rules of ufw and firewalld and the like ("automatic rules" in OPNsense):
    /// shown when asked.
    pub automatic: bool,
}

/// Every rule in evaluation order per direction: each base chain's rules (lowest priority first),
/// with the rules of the chains they jump to placed right after the jump, carrying the jump's
/// interfaces. Chains nothing reaches are left out (they filter nothing).
pub fn place(chains: &[FwChain], provenance: &dyn Fn(&FwRule) -> Option<String>) -> Vec<Placed> {
    let mut base: Vec<&FwChain> = chains.iter().filter(|c| c.hook.as_deref().and_then(Dir::of_hook).is_some()).collect();
    base.sort_by_key(|c| (c.hook.as_deref().and_then(Dir::of_hook), c.prio, c.family.clone()));
    /// The walk through the chains: where it has been (to stop at loops), and what it found.
    struct Walk<'a> {
        chains: &'a [FwChain],
        prov: &'a dyn Fn(&FwRule) -> Option<String>,
        out: Vec<Placed>,
        seen: Vec<String>,
    }
    impl Walk<'_> {
        fn chain(&mut self, c: &FwChain, dir: Dir, iif: &str, oif: &str, depth: usize) {
            let key = format!("{}/{}/{}", c.family, c.table, c.name);
            if self.seen.contains(&key) || depth > 8 {
                return;
            }
            self.seen.push(key);
            for r in &c.rules {
                let ri = if r.iif.is_empty() { iif.to_string() } else { r.iif.clone() };
                let ro = if r.oif.is_empty() { oif.to_string() } else { r.oif.clone() };
                // a jump into a chain another program owns (Docker's, ufw's) is that program's; the
                // rest of iptables' own chains are just "iptables"
                let target_owner = r.target_chain().map(|t| owner_of(fam_of(&c.family), &c.table, t)).filter(|o| *o != Owner::IptablesNft && *o != Owner::Own);
                let owner = (self.prov)(r).unwrap_or_else(|| match (target_owner, c.owner()) {
                    (Some(o), _) => o.label().to_string(),
                    (None, Owner::IptablesNft) => "iptables".to_string(),
                    (None, o) => o.label().to_string(),
                });
                // housekeeping: ufw's chains but its user ones; firewalld's but a zone's or a policy's
                // allow and deny chains, apart from its built-in allow-host-ipv6 policy
                let automatic = matches!(c.owner(), Owner::Ufw) && !c.name.contains("-user-")
                    || matches!(c.owner(), Owner::Firewalld) && (!(c.name.ends_with("_allow") || c.name.ends_with("_deny")) || c.name.contains("allow-host-ipv6"));
                self.out.push(Placed { rule: r.clone(), dir, iif: ri.clone(), oif: ro.clone(), depth, owner, automatic });
                if let Some(t) = r.target_chain()
                    && let Some(next) = self.chains.iter().find(|x| x.name == t && x.table == c.table && x.family == c.family)
                {
                    self.chain(next, dir, &ri, &ro, depth + 1);
                }
            }
            self.seen.pop();
        }
    }
    let mut w = Walk { chains, prov: provenance, out: Vec::new(), seen: Vec::new() };
    for c in base {
        let dir = c.hook.as_deref().and_then(Dir::of_hook).unwrap_or_default();
        w.chain(c, dir, "", "", 0);
    }
    w.out
}

/// The same rule in IPv4's chain and IPv6's (iptables and ip6tables keep them apart) shown
/// once, for both, with its hits added; ipv4 rules keep their place, matching ipv6 ones go.
pub fn merge_families(placed: Vec<Placed>) -> Vec<Placed> {
    let key = |p: &Placed| {
        let r = &p.rule;
        vec![format!("{:?}", p.dir), p.depth.to_string(), p.iif.clone(), p.oif.clone(), r.table.clone(), r.chain.clone(), r.proto.clone(), r.src.clone(), r.dst.clone(), r.sport.clone(), r.dport.clone(), r.state.clone(), r.action.clone(), r.comment.clone(), r.other.clone()]
    };
    let mut out: Vec<Placed> = Vec::new();
    // the IPv4 rules already taken by an IPv6 one, so two equal rules pair one to one
    let mut used: Vec<bool> = Vec::new();
    for p in placed {
        if p.rule.family == "ipv6" {
            let k = key(&p);
            if let Some(i) = (0..out.len()).find(|&i| !used[i] && out[i].rule.family == "ipv4" && key(&out[i]) == k) {
                used[i] = true;
                let o = &mut out[i];
                o.rule.family = "both".into();
                o.rule.packets += p.rule.packets;
                o.rule.bytes += p.rule.bytes;
                continue;
            }
        }
        out.push(p);
        used.push(false);
    }
    out
}

/// The interfaces a view has tabs for: the host's (`ip -o link` names) and any a rule names,
/// wildcards included, sorted with lo last.
pub fn tabs(host: &[String], placed: &[Placed]) -> Vec<String> {
    let mut v: Vec<String> = host.to_vec();
    for p in placed {
        for i in [&p.iif, &p.oif] {
            let n = i.trim_start_matches('!');
            if !n.is_empty() && !v.iter().any(|x| x == n) && !host.iter().any(|h| if_matches(n, h)) {
                v.push(n.to_string());
            }
        }
    }
    v.sort_by_key(|n| (n == "lo", n.clone()));
    v.dedup();
    v
}

/// The rules shown on an interface's tab: those whose in or out interface names it (by name or
/// prefix), and not those that exclude it. `None` is the "all interfaces" tab: rules that name
/// no interface, or only one to exclude.
pub fn on_tab<'a>(placed: &'a [Placed], tab: Option<&str>) -> Vec<&'a Placed> {
    placed
        .iter()
        .filter(|p| match tab {
            None => (p.iif.is_empty() || p.iif.starts_with('!')) && (p.oif.is_empty() || p.oif.starts_with('!')),
            Some(t) => [&p.iif, &p.oif].iter().any(|i| !i.is_empty() && !i.starts_with('!') && if_matches(i, t)),
        })
        .collect()
}

/// Per direction, the policy of the base chains: what happens to what no rule decided.
pub fn policies(chains: &[FwChain]) -> BTreeMap<Dir, Vec<String>> {
    let mut m: BTreeMap<Dir, Vec<String>> = BTreeMap::new();
    let fam = |f: &str| match f {
        "ipv4" => "IPv4",
        "ipv6" => "IPv6",
        "both" => "IPv4 and IPv6",
        f => f,
    }
    .to_string();
    // a last rule that drops or rejects everything decides before the policy does (firewalld's
    // filter_INPUT ends in `reject with icmpx admin-prohibited` under an accept policy)
    let catch_all = |r: &FwRule| {
        let only_target_opts = r.other.split(" --").all(|o| o.is_empty() || o.trim_start_matches("--").starts_with("reject-with"));
        [&r.iif, &r.oif, &r.proto, &r.src, &r.dst, &r.sport, &r.dport, &r.state].iter().all(|v| v.is_empty()) && only_target_opts && matches!(r.action.as_str(), "drop" | "reject")
    };
    for c in chains {
        if let (Some(d), Some(policy)) = (c.hook.as_deref().and_then(Dir::of_hook), &c.policy) {
            let last = c.rules.last().filter(|r| catch_all(r)).map(|r| r.action.clone());
            let p = last.clone().unwrap_or_else(|| policy.clone());
            let at = format!("{}{}{}", c.name, if c.table == "filter" { String::new() } else { format!(" in table {}", c.table) }, if last.is_some() { ", by its last rule" } else { "" });
            let v = m.entry(d).or_default();
            // the same policy for IPv4 and IPv6 in the same chain: one line
            let twin = v.iter().position(|x| x.starts_with(&format!("{p} {at} (")) && ((c.family == "ipv6" && x.ends_with("(IPv4)")) || (c.family == "ipv4" && x.ends_with("(IPv6)"))));
            match twin {
                Some(i) => v[i] = format!("{p} {at} (IPv4 and IPv6)"),
                None => v.push(format!("{p} {at} ({})", fam(&c.family))),
            }
        }
    }
    m
}

/// Where a rule's text comes from, when it isn't the chain's owner: wg-quick's PostUp or PreUp
/// commands in /etc/wireguard/*.conf (with %i as the interface), or a saved rules file. Each is
/// (label, the iptables words of each -A/-I line it holds).
pub fn sources_from(files: &[(String, String)]) -> Vec<(String, Vec<Vec<String>>)> {
    let mut v = Vec::new();
    for (path, text) in files {
        let mut cmds: Vec<Vec<String>> = Vec::new();
        let iface = path.rsplit('/').next().unwrap_or("").trim_end_matches(".conf").to_string();
        let wg = path.starts_with("/etc/wireguard/");
        for l in text.lines() {
            let l = l.trim();
            let body = if wg {
                let Some((k, val)) = l.split_once('=') else { continue };
                if !matches!(k.trim(), "PostUp" | "PreUp") {
                    continue;
                }
                val.replace("%i", &iface)
            } else {
                l.to_string()
            };
            // a line can hold several commands joined with ;
            for part in body.split(';') {
                let w = words(part.trim());
                let start = w.iter().position(|x| x == "-A" || x == "-I");
                if let Some(s) = start {
                    let mut cmd: Vec<String> = w[s..].to_vec();
                    // -I CHAIN [N]: the position isn't part of the rule
                    if cmd[0] == "-I" && cmd.get(2).is_some_and(|n| n.chars().all(|c| c.is_ascii_digit())) {
                        cmd.remove(2);
                    }
                    cmd[0] = "-A".into();
                    cmds.push(cmd);
                }
            }
        }
        if !cmds.is_empty() {
            let label = if wg { format!("wg-quick ({})", path.rsplit('/').next().unwrap_or(path)) } else { format!("saved rules ({path})") };
            v.push((label, cmds));
        }
    }
    v
}

/// The label of the source whose command is this rule: the same chain and the same parts.
pub fn provenance_of(rule: &FwRule, sources: &[(String, Vec<Vec<String>>)]) -> Option<String> {
    sources.iter().find_map(|(label, cmds)| {
        cmds.iter()
            .any(|c| {
                c.get(1).is_some_and(|ch| *ch == rule.chain) && {
                    let mut r = ipt_rule(&c[2..]);
                    r.packets = rule.packets;
                    r.bytes = rule.bytes;
                    // -m udp is implied by -p udp --dport in iptables -S output: compare the parts
                    (r.iif.as_str(), r.oif.as_str(), r.proto.as_str(), r.src.trim_end_matches("/32"), r.dst.trim_end_matches("/32"), r.sport.as_str(), r.dport.as_str(), r.state.as_str(), r.action.as_str())
                        == (rule.iif.as_str(), rule.oif.as_str(), rule.proto.as_str(), rule.src.trim_end_matches("/32"), rule.dst.trim_end_matches("/32"), rule.sport.as_str(), rule.dport.as_str(), rule.state.as_str(), rule.action.as_str())
                }
            })
            .then(|| label.clone())
    })
}

/// Everything read once: every chain, the rules placed in evaluation order, the interface tabs,
/// each direction's policies, and what couldn't be read.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Snapshot {
    pub chains: Vec<FwChain>,
    pub placed: Vec<Placed>,
    pub tabs: Vec<String>,
    pub policies: BTreeMap<Dir, Vec<String>>,
    /// Where the rules were read from ("iptables -S -v (nf_tables)", "nft -j list ruleset").
    pub sources: Vec<String>,
    pub notes: Vec<String>,
}

/// The files that make rules at boot or when an interface comes up.
const RULE_FILES: [&str; 6] = ["/etc/iptables/rules.v4", "/etc/iptables/rules.v6", "/etc/sysconfig/iptables", "/etc/sysconfig/ip6tables", "/etc/iptables/iptables.rules", "/etc/iptables/ip6tables.rules"];

/// Read every rule: iptables' filter table through its own tool (nf_tables or legacy, IPv4 and
/// IPv6) with counters, and everything else nftables holds (firewalld, raw nftables, Docker's
/// nftables mode); then place them, with where each came from.
pub fn read(ctx: &crate::security::Ctx) -> Snapshot {
    let mut s = Snapshot::default();
    let mut ipt_read = false;
    let variant = if ctx.have("iptables") { ctx.cmd(&["iptables", "-V"]).out } else { String::new() };
    let legacy_tables = ctx.root.read_string("/proc/net/ip_tables_names").is_some_and(|t| t.lines().any(|l| l.trim() == "filter"));
    for (bin, fam) in [("iptables", "ipv4"), ("ip6tables", "ipv6")] {
        // legacy iptables only when its filter table exists: listing it would load the modules
        let nft = variant.contains("nf_tables");
        if !ctx.have(bin) || (!nft && !legacy_tables) {
            continue;
        }
        let o = ctx.cmd(&[bin, "-S", "-v"]);
        if o.ok() {
            s.chains.extend(parse_iptables(fam, &o.out));
            ipt_read = true;
            s.sources.push(format!("{bin} -S -v ({})", if nft { "nf_tables" } else { "legacy" }));
        } else if !ctx.is_root {
            s.notes.push("the rules need root to read (run ctrlpanel with sudo)".into());
            break;
        }
    }
    if ctx.have("nft") {
        let o = ctx.cmd(&["nft", "-j", "list", "ruleset"]);
        if o.ok() {
            let mut n = parse_nft(&o.out);
            // iptables-nft's own tables were read through iptables, with its words and counters
            if ipt_read {
                n.retain(|c| !(matches!(c.family.as_str(), "ipv4" | "ipv6") && c.table == "filter"));
            }
            if !n.is_empty() {
                s.sources.push("nft -j list ruleset".into());
            }
            s.chains.extend(n);
        }
    }
    let files: Vec<(String, String)> = ctx.glob("/etc/wireguard/*.conf").into_iter().chain(RULE_FILES.iter().map(|f| f.to_string())).filter_map(|f| ctx.root.read_string(&f).map(|t| (f, t))).collect();
    let src = sources_from(&files);
    let tag = crate::sys::firewall::TAG.trim();
    s.placed = merge_families(place(&s.chains, &|r| if r.comment.starts_with(tag) { Some("ctrlpanel".into()) } else { provenance_of(r, &src) }));
    let host: Vec<String> = ctx.root.list("/sys/class/net");
    s.tabs = tabs(&host, &s.placed);
    s.policies = policies(&s.chains);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rules from a server in the field (iptables-nft, Docker, WireGuard over a bond), as
    /// `iptables -S -v` prints them.
    const FIELD: &str = "-P INPUT ACCEPT -c 1200 99000
-P FORWARD ACCEPT -c 0 0
-P OUTPUT ACCEPT -c 900 88000
-N DOCKER
-N DOCKER-BRIDGE
-N DOCKER-CT
-N DOCKER-FORWARD
-N DOCKER-INTERNAL
-N DOCKER-USER
-A INPUT -p udp -m udp --dport 54036 -c 31 4096 -j ACCEPT
-A FORWARD -c 10 800 -j DOCKER-USER
-A FORWARD -c 10 800 -j DOCKER-FORWARD
-A FORWARD -i wg0 -c 5 400 -j ACCEPT
-A FORWARD -i bond0 -o wg0 -c 2 160 -j ACCEPT
-A DOCKER ! -i br-ba3139196322 -o br-ba3139196322 -c 0 0 -j DROP
-A DOCKER ! -i docker0 -o docker0 -c 0 0 -j DROP
-A DOCKER-BRIDGE -o br-ba3139196322 -c 0 0 -j DOCKER
-A DOCKER-BRIDGE -o docker0 -c 0 0 -j DOCKER
-A DOCKER-CT -o br-ba3139196322 -m conntrack --ctstate RELATED,ESTABLISHED -c 0 0 -j ACCEPT
-A DOCKER-CT -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -c 0 0 -j ACCEPT
-A DOCKER-FORWARD -c 0 0 -j DOCKER-CT
-A DOCKER-FORWARD -c 0 0 -j DOCKER-INTERNAL
-A DOCKER-FORWARD -c 0 0 -j DOCKER-BRIDGE
-A DOCKER-FORWARD -i br-ba3139196322 -c 0 0 -j ACCEPT
-A DOCKER-FORWARD -i docker0 -c 0 0 -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp -m multiport --dports 80,443 -m comment --comment \"ctrlpanel: web\" -c 0 0 -j REJECT --reject-with icmp-port-unreachable
";

    #[test]
    fn field_rules_by_interface() {
        let c = parse_iptables("ipv4", FIELD);
        let input = c.iter().find(|c| c.name == "INPUT").unwrap();
        assert_eq!((input.policy.as_deref(), input.policy_packets, input.rules.len()), (Some("accept"), 1200, 2));
        let wgport = &input.rules[0];
        assert_eq!((wgport.proto.as_str(), wgport.dport.as_str(), wgport.action.as_str(), wgport.packets, wgport.bytes, wgport.other.as_str()), ("udp", "54036", "accept", 31, 4096, ""));
        let web = &input.rules[1];
        assert_eq!((web.src.as_str(), web.dport.as_str(), web.action.as_str(), web.comment.as_str(), web.other.as_str()), ("10.0.0.0/8", "80,443", "reject", "ctrlpanel: web", "--reject-with icmp-port-unreachable"));
        let docker = c.iter().find(|c| c.name == "DOCKER").unwrap();
        assert_eq!((docker.rules[0].iif.as_str(), docker.rules[0].oif.as_str()), ("!br-ba3139196322", "br-ba3139196322"));
        // placed: the jumps carry their chains' rules in after them, in the forward direction
        let wg = |r: &FwRule| (r.chain == "FORWARD" && r.iif == "wg0").then(|| "wg-quick (wg0.conf)".to_string());
        let p = place(&c, &wg);
        let fwd: Vec<&Placed> = p.iter().filter(|x| x.dir == Dir::Through).collect();
        assert_eq!(fwd[0].rule.action, "→ DOCKER-USER");
        assert_eq!((fwd[2].rule.chain.as_str(), fwd[2].depth, fwd[2].rule.action.as_str()), ("DOCKER-FORWARD", 1, "→ DOCKER-CT"), "DOCKER-FORWARD's rules right after the jump to it");
        assert_eq!((fwd[3].rule.chain.as_str(), fwd[3].depth), ("DOCKER-CT", 2), "and DOCKER-CT's after its own jump");
        assert!(fwd.iter().any(|x| x.rule.chain == "FORWARD" && x.iif == "wg0" && x.owner == "wg-quick (wg0.conf)"));
        assert!(fwd.iter().filter(|x| x.rule.chain == "FORWARD" && x.rule.target_chain().is_none()).all(|x| x.owner != "Docker"), "FORWARD's own rules aren't Docker's (its jumps are)");
        assert!(fwd.iter().any(|x| x.rule.chain == "DOCKER" && x.owner == "Docker"));
        // tabs: the host's interfaces and those rules name; lo last
        let t = tabs(&["lo".into(), "bond0".into(), "wg0".into(), "docker0".into()], &p);
        assert_eq!(t, ["bond0", "br-ba3139196322", "docker0", "wg0", "lo"]);
        // wg0's tab: the two forward rules that name it (one in, one out)
        let w: Vec<&Placed> = on_tab(&p, Some("wg0"));
        assert_eq!(w.len(), 2);
        // all interfaces: the WireGuard port, the web rule, the jumps, and Docker's "everything but docker0" rules
        let all = on_tab(&p, None);
        assert!(all.iter().any(|x| x.rule.dport == "54036") && all.iter().any(|x| x.rule.comment == "ctrlpanel: web"));
        assert_eq!(policies(&c)[&Dir::In], ["accept INPUT (IPv4)"]);
        // the same rule for IPv4 and IPv6 is one row
        let mut both = parse_iptables("ipv4", "-P FORWARD ACCEPT\n-A FORWARD -i wg0 -c 2 20 -j ACCEPT\n");
        both.extend(parse_iptables("ipv6", "-P FORWARD ACCEPT\n-A FORWARD -i wg0 -c 3 30 -j ACCEPT\n"));
        let m = merge_families(place(&both, &|_| None));
        assert_eq!((m.len(), m[0].rule.family.as_str(), m[0].rule.packets), (1, "both", 5));
        assert_eq!(policies(&both)[&Dir::Through], ["accept FORWARD (IPv4 and IPv6)"]);
        // a last rule rejecting everything decides, as firewalld's does under its accept policy
        let fwd = parse_iptables("ipv4", "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n");
        assert_eq!(policies(&fwd)[&Dir::In], ["reject INPUT, by its last rule (IPv4)"]);
        // a jump into Docker's chain is Docker's
        assert!(p.iter().any(|x| x.rule.action == "→ DOCKER-USER" && x.owner == "Docker"));
    }

    #[test]
    fn interface_patterns() {
        assert!(if_matches("eth+", "eth0") && if_matches("eth*", "eth1") && !if_matches("eth+", "wg0"));
        assert!(if_matches("!lo", "eth0") && !if_matches("!lo", "lo") && if_matches("wg0", "wg0"));
    }

    /// nftables: firewalld-like and hand-written expressions.
    #[test]
    fn nft_expressions() {
        let json = r#"{"nftables": [
 {"table": {"family": "inet", "name": "filter", "handle": 1}},
 {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
 {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 4, "expr": [
   {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}},
 {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 5, "expr": [
   {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
   {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "192.168.1.0", "len": 24}}}},
   {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [22, 443]}}},
   {"counter": {"packets": 7, "bytes": 420}}, {"accept": null}], "comment": "ssh and web"}},
 {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 6, "expr": [
   {"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"jump": {"target": "extra"}}]}},
 {"chain": {"family": "inet", "table": "filter", "name": "extra", "handle": 2}},
 {"rule": {"family": "inet", "table": "filter", "chain": "extra", "handle": 7, "expr": [
   {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": {"range": [60000, 61000]}}}, {"xt": {"type": "match", "name": "recent"}}, {"drop": null}]}},
 {"chain": {"family": "ip", "table": "nat", "name": "postrouting", "handle": 3, "type": "nat", "hook": "postrouting", "prio": 100}}
]}"#;
        let c = parse_nft(json);
        assert_eq!(c.len(), 2, "the nat chain is left to the forwarding view");
        let r = &c[0].rules;
        assert_eq!((r[0].state.as_str(), r[0].action.as_str()), ("established,related", "accept"));
        assert_eq!((r[1].iif.as_str(), r[1].src.as_str(), r[1].proto.as_str(), r[1].dport.as_str(), r[1].packets, r[1].comment.as_str()), ("eth0", "192.168.1.0/24", "tcp", "22,443", 7, "ssh and web"));
        assert_eq!((r[2].iif.as_str(), r[2].action.as_str()), ("!lo", "→ extra"));
        assert_eq!((c[1].rules[0].dport.as_str(), c[1].rules[0].other.as_str(), c[1].rules[0].action.as_str()), ("60000-61000", "xt recent", "drop"));
        let p = place(&c, &|_| None);
        assert_eq!(p.len(), 4);
        assert_eq!((p[3].rule.chain.as_str(), p[3].iif.as_str(), p[3].depth), ("extra", "!lo", 1), "the jump's interface carries into its chain");
        assert_eq!(on_tab(&p, Some("eth0")).len(), 1);
        assert_eq!(policies(&c)[&Dir::In], ["drop input (IPv4 and IPv6)"]);
    }

    /// A verdict map (nftables' own server example has them) is as many rules as it has elements: the
    /// view had one line with nothing on it, and none of the chains the map jumps to.
    #[test]
    fn verdict_maps_are_rules() {
        let chain = |name: &str, base: &str| format!(r#"{{"chain": {{"family": "inet", "table": "f", "name": "{name}"{base}}}}}"#);
        let rule = |chain: &str, expr: &str| format!(r#"{{"rule": {{"family": "inet", "table": "f", "chain": "{chain}", "handle": 9, "expr": [{expr}]}}}}"#);
        let json = |rules: &[String]| format!(r#"{{"nftables": [{}, {}, {}, {}]}}"#, chain("world", ""), chain("in", r#", "type": "filter", "hook": "input", "prio": 0, "policy": "drop""#), r#"{"map": {"family": "inet", "name": "ports", "table": "f", "type": "inet_service", "map": "verdict", "elem": [[22, {"accept": null}], [{"elem": {"val": 443, "timeout": 60}}, {"drop": null}]]}}"#, rules.join(", "));
        let state = r#"{"counter": {"packets": 9, "bytes": 90}}, {"vmap": {"key": {"ct": {"key": "state"}}, "data": {"set": [["invalid", {"drop": null}], ["established", {"accept": null}], ["related", {"accept": null}]]}}}"#;
        let iface = r#"{"vmap": {"key": {"meta": {"key": "iifname"}}, "data": {"set": [["*", {"drop": null}], ["lo", {"accept": null}], ["eth0", {"jump": {"target": "world"}}]]}}}"#;
        let both = r#"{"vmap": {"key": {"concat": [{"meta": {"key": "iifname"}}, {"payload": {"protocol": "tcp", "field": "dport"}}]}, "data": {"set": [[{"concat": ["wg0", 8080]}, {"accept": null}]]}}}"#;
        let named = r#"{"vmap": {"key": {"payload": {"protocol": "tcp", "field": "dport"}}, "data": "@ports"}}"#;
        let c = parse_nft(&json(&[rule("world", r#"{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [22, 443]}}}, {"accept": null}"#), rule("in", state), rule("in", iface), rule("in", both), rule("in", named)]));
        let p = place(&c, &|_| None);
        let shown: Vec<String> = p.iter().map(|x| format!("{}{} in:{} state:{} {}:{}", "  ".repeat(x.depth), x.rule.verdict(), x.iif, x.rule.state, x.rule.proto, x.rule.dport)).collect();
        assert_eq!(shown, [
            "drop in: state:invalid :", "accept in: state:established :", "accept in: state:related :",
            // the element for everything else last: any other wins over it
            "accept in:lo state: :", "→ world in:eth0 state: :", "  accept in:eth0 state: tcp:22,443", "drop in: state: :",
            "accept in:wg0 state: tcp:8080",
            "accept in: state: tcp:22", "drop in: state: tcp:443",
        ], "{p:#?}");
        // one rule of its chain, whatever the number of its elements
        assert_eq!(p.iter().filter(|x| x.rule.chain == "in").map(|x| x.rule.pos).collect::<Vec<_>>(), [1, 1, 1, 2, 2, 2, 3, 4, 4]);
        assert_eq!((p[0].rule.packets, on_tab(&p, Some("eth0")).len()), (9, 2));
        // a map whose elements aren't in the output, and rules that only count or mark: never blank
        for (expr, want) in [
            (r#"{"vmap": {"key": {"meta": {"key": "iifname"}}, "data": "@gone"}}"#, "map"),
            (r#"{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}}, {"vmap": {"key": {"meta": {"key": "iifname"}}, "data": "@gone"}}"#, "map"),
            (r#"{"counter": {"packets": 1, "bytes": 2}}"#, "count"),
            (r#"{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}}"#, "mangle"),
            (r#"{"xt": {"type": "target", "name": "TCPMSS"}}"#, "xt TCPMSS"),
            ("", "no action"),
        ] {
            let c = parse_nft(&json(&[rule("in", expr)]));
            assert_eq!(c.iter().find(|c| c.name == "in").unwrap().rules[0].verdict(), want, "{expr}");
        }
    }

    /// An iptables match whose last option takes no value took the -c after it for one, so such a rule
    /// had no hits, ever.
    #[test]
    fn options_without_a_value() {
        let c = parse_iptables("ipv4", "-P INPUT DROP -c 0 0\n-A INPUT -p tcp -m tcp --dport 22 -m recent --update --seconds 60 --hitcount 4 --name SSH --mask 255.255.255.255 --rsource -c 7 420 -j DROP\n-A INPUT -m physdev --physdev-is-bridged -c 3 30 -j LOG --log-tcp-options --log-prefix \"x \"\n");
        let r = &c[0].rules;
        assert_eq!((r[0].packets, r[0].bytes, r[0].action.as_str(), r[0].other.as_str()), (7, 420, "drop", "-m recent --update --seconds 60 --hitcount 4 --name SSH --mask 255.255.255.255 --rsource"));
        assert_eq!((r[1].packets, r[1].action.as_str(), r[1].other.as_str()), (3, "log", "-m physdev --physdev-is-bridged --log-tcp-options --log-prefix x "));
    }

    /// wg-quick's PostUp lines and a saved rules file name the rules they make.
    #[test]
    fn where_rules_come_from() {
        let files = vec![
            ("/etc/wireguard/wg0.conf".to_string(), "[Interface]\nPostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -i bond0 -o %i -j ACCEPT; iptables -I INPUT 1 -p udp --dport 54036 -j ACCEPT\nPostDown = iptables -D FORWARD -i %i -j ACCEPT\n".to_string()),
            ("/etc/iptables/rules.v4".to_string(), "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 10.0.0.0/8 -p tcp -m multiport --dports 80,443 -j REJECT --reject-with icmp-port-unreachable\nCOMMIT\n".to_string()),
        ];
        let src = sources_from(&files);
        assert_eq!(src.len(), 2);
        assert_eq!(src[0].1.len(), 3, "PostDown isn't a source");
        let c = parse_iptables("ipv4", FIELD);
        let rule = |chain: &str, i: usize| c.iter().find(|x| x.name == chain).unwrap().rules[i].clone();
        assert_eq!(provenance_of(&rule("FORWARD", 2), &src).as_deref(), Some("wg-quick (wg0.conf)"));
        assert_eq!(provenance_of(&rule("FORWARD", 3), &src).as_deref(), Some("wg-quick (wg0.conf)"));
        assert_eq!(provenance_of(&rule("INPUT", 0), &src).as_deref(), Some("wg-quick (wg0.conf)"), "-I INPUT 1 is the same rule");
        assert_eq!(provenance_of(&rule("FORWARD", 0), &src), None, "Docker's jump");
    }
}
