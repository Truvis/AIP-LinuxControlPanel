// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The host firewall as it really is, and its rules whatever is in charge of them.
//!
//! Having nft or iptables installed is not a firewall: Debian and Ubuntu install nftables with
//! its service disabled, and Debian's default /etc/nftables.conf accepts everything; Fedora and
//! RHEL turn on firewalld instead; Arch enables nothing. A firewall is a loaded ruleset whose
//! input hook drops or rejects what nothing allowed. So the verdict here comes from the ruleset
//! itself (`nft -j list ruleset`, libnftables-json(5)), per address family: a base chain on the
//! input hook with policy drop, or one whose last rule drops or rejects unconditionally (nft(8):
//! a drop ends evaluation; an accept only ends its own base chain). Legacy iptables rules, which
//! nft can't see, are read too, but only when legacy tables exist (listing them would load the
//! modules otherwise).
//!
//! Each table and chain is given an owner by name: ufw's chains, firewalld's table, iptables-nft's
//! tables, Docker, libvirt, Kubernetes and fail2ban; the rest are the administrator's own. What
//! belongs to Docker, libvirt, Kubernetes and fail2ban is never touched.
//!
//! Who is in charge decides how rules are added and removed: ufw and firewalld through their own
//! commands (sys::manage); raw nftables by inserting into the administrator's own input chain
//! (an accept in a table of our own could not open a port: a drop in theirs would still win),
//! each rule tagged with a `ctrlpanel:` comment so it can be found again, and kept across reboots
//! in an include file the main configuration loads last, checked with `nft -c -f` first; plain
//! iptables with `-I`/`-D` and a comment, saved only when no other software's chains would be
//! saved with it.

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::sys::manage::Rule;
use crate::util::sanitize;

/// The file of ctrlpanel's own nftables rules, loaded at the end of the main configuration.
pub const NFT_INCLUDE: &str = "/etc/nftables.d/ctrlpanel.nft";
/// Every comment on a rule ctrlpanel added starts with this.
pub const TAG: &str = "ctrlpanel: ";

/// Who a table or chain belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Owner {
    Ufw,
    Firewalld,
    IptablesNft,
    Docker,
    Libvirt,
    Kubernetes,
    Fail2ban,
    Own,
}

impl Owner {
    /// The name shown for it.
    pub fn label(self) -> &'static str {
        match self {
            Owner::Ufw => "ufw",
            Owner::Firewalld => "firewalld",
            Owner::IptablesNft => "iptables (nf_tables)",
            Owner::Docker => "Docker",
            Owner::Libvirt => "libvirt",
            Owner::Kubernetes => "Kubernetes (kube-proxy)",
            Owner::Fail2ban => "fail2ban",
            Owner::Own => "your own nftables rules",
        }
    }

    /// Software that manages its own rules: they are shown, never changed.
    pub fn hands_off(self) -> bool {
        matches!(self, Owner::Docker | Owner::Libvirt | Owner::Kubernetes | Owner::Fail2ban)
    }
}

/// The owner of chain `chain` in table `table` of `family`, by the names each tool uses
/// (Docker's DOCKER* chains and docker-bridges tables, libvirt's LIBVIRT_* chains and
/// libvirt_network tables, kube-proxy's KUBE-* chains and kube-proxy table, fail2ban's f2b-
/// table and chains, ufw's ufw-/ufw6- chains, firewalld's firewalld table, and the uppercase
/// built-in chains iptables-nft creates in its ip and ip6 tables).
pub fn owner_of(family: &str, table: &str, chain: &str) -> Owner {
    let up = chain.to_ascii_uppercase();
    if up.starts_with("DOCKER") || table.starts_with("docker") {
        Owner::Docker
    } else if up.starts_with("LIBVIRT") || table.starts_with("libvirt") {
        Owner::Libvirt
    } else if up.starts_with("KUBE-") || table == "kube-proxy" {
        Owner::Kubernetes
    } else if chain.starts_with("f2b-") || table.starts_with("f2b") {
        Owner::Fail2ban
    } else if chain.starts_with("ufw-") || chain.starts_with("ufw6-") || chain.starts_with("ufw") && chain.contains('-') {
        Owner::Ufw
    } else if table == "firewalld" {
        Owner::Firewalld
    } else if (matches!(family, "ip" | "ip6") && matches!(table, "filter" | "nat" | "mangle" | "raw" | "security")
        // ebtables-nft's and arptables-nft's tables: made by the tools (firewalld 0.9 on RHEL 8
        // leaves them, empty, after it stops), with chains named the same way
        || family == "bridge" && matches!(table, "filter" | "nat" | "broute")
        || family == "arp" && table == "filter")
        && chain.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c == '-' || c.is_ascii_digit())
    {
        Owner::IptablesNft
    } else {
        Owner::Own
    }
}

/// One nftables chain.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Chain {
    pub family: String,
    pub table: String,
    pub name: String,
    /// The hook of a base chain (input, forward, output...); None for a regular chain.
    pub hook: Option<String>,
    pub prio: i64,
    /// The base chain's policy (accept or drop).
    pub policy: Option<String>,
    /// How many rules it has.
    pub rules: usize,
    /// How many of them only jump to one of ufw's chains: ufw leaves those in iptables' INPUT
    /// when it is turned off (its chains then empty), so they filter nothing.
    pub ufw_jumps: usize,
    /// The verdict of its last rule when that rule matches everything (drop, reject, accept).
    pub last: Option<String>,
    /// Its table is dormant: not evaluated.
    pub dormant: bool,
}

impl Chain {
    /// Its owner (see [`owner_of`]).
    pub fn owner(&self) -> Owner {
        owner_of(&self.family, &self.table, &self.name)
    }

    /// An input base chain that drops what nothing allowed: policy drop, or a last rule that
    /// drops or rejects everything.
    pub fn blocks(&self) -> bool {
        !self.dormant && self.hook.as_deref() == Some("input") && (self.policy.as_deref() == Some("drop") || matches!(self.last.as_deref(), Some("drop" | "reject")))
    }
}

/// One rule, as far as the panel needs it: where it is, its handle, and its comment.
#[derive(Clone, Debug, Default, Serialize)]
pub struct NftRule {
    pub family: String,
    pub table: String,
    pub chain: String,
    pub handle: u64,
    pub comment: Option<String>,
}

/// The ruleset: its chains and rules.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Ruleset {
    pub chains: Vec<Chain>,
    pub rules: Vec<NftRule>,
    /// Every table, as (family, name).
    pub tables: Vec<(String, String)>,
}

/// A rule that is only a jump (or goto) to one of ufw's chains, with at most a counter before it.
fn jumps_to_ufw(expr: &[Value]) -> bool {
    let Some((last, before)) = expr.split_last() else { return false };
    let target = last.get("jump").or_else(|| last.get("goto")).and_then(|j| j.get("target")).and_then(Value::as_str).unwrap_or("");
    owner_of("ip", "filter", target) == Owner::Ufw && before.iter().all(|e| e.get("counter").is_some())
}

/// The verdict a rule's expressions end in, when nothing before it matches packets: counters,
/// logging and comments don't narrow what a rule applies to; anything else does.
fn unconditional_verdict(expr: &[Value]) -> Option<String> {
    let (last, before) = expr.split_last()?;
    let verdict = ["drop", "reject", "accept"].into_iter().find(|v| last.get(v).is_some())?;
    before.iter().all(|e| e.get("counter").is_some() || e.get("log").is_some()).then(|| verdict.to_string())
}

/// Parse `nft -j list ruleset` (libnftables-json(5)): tables (with their dormant flag), chains
/// and rules.
pub fn parse_nft(json: &str) -> Result<Ruleset, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("nft -j list ruleset: {e}"))?;
    let items = v.get("nftables").and_then(Value::as_array).ok_or("nft -j list ruleset: no nftables array")?;
    let s = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let mut dormant: BTreeSet<(String, String)> = BTreeSet::new();
    let mut set = Ruleset::default();
    for it in items {
        if let Some(t) = it.get("table") {
            set.tables.push((s(t, "family"), s(t, "name")));
            let flags = t.get("flags");
            let is_dormant = match flags {
                Some(Value::String(f)) => f == "dormant",
                Some(Value::Array(a)) => a.iter().any(|f| f.as_str() == Some("dormant")),
                _ => false,
            };
            if is_dormant {
                dormant.insert((s(t, "family"), s(t, "name")));
            }
        } else if let Some(c) = it.get("chain") {
            set.chains.push(Chain {
                family: s(c, "family"),
                table: s(c, "table"),
                name: s(c, "name"),
                hook: c.get("hook").and_then(Value::as_str).map(str::to_string),
                prio: c.get("prio").and_then(Value::as_i64).unwrap_or(0),
                policy: c.get("policy").and_then(Value::as_str).map(str::to_string),
                ..Chain::default()
            });
        } else if let Some(r) = it.get("rule") {
            let (family, table, chain) = (s(r, "family"), s(r, "table"), s(r, "chain"));
            let expr = r.get("expr").and_then(Value::as_array).cloned().unwrap_or_default();
            if let Some(c) = set.chains.iter_mut().find(|c| c.family == family && c.table == table && c.name == chain) {
                c.rules += 1;
                c.last = unconditional_verdict(&expr);
                if jumps_to_ufw(&expr) {
                    c.ufw_jumps += 1;
                }
            }
            set.rules.push(NftRule { family, table, chain, handle: r.get("handle").and_then(Value::as_u64).unwrap_or(0), comment: r.get("comment").and_then(Value::as_str).map(str::to_string) });
        }
    }
    for c in &mut set.chains {
        c.dormant = dormant.contains(&(c.family.clone(), c.table.clone()));
    }
    Ok(set)
}

/// Legacy iptables INPUT rules, from `iptables-legacy -S INPUT` style output: whether they
/// drop by default (policy DROP, or a last rule that drops or rejects everything), and how many
/// rules there are.
pub fn legacy_blocks(out: &str) -> (bool, usize) {
    let mut policy_drop = false;
    let mut last_all: Option<bool> = None;
    let mut n = 0;
    for l in out.lines().map(str::trim) {
        if l == "-P INPUT DROP" {
            policy_drop = true;
        } else if let Some(rest) = l.strip_prefix("-A INPUT ") {
            // ufw's jumps into its own chains stay in INPUT when ufw is turned off; they filter
            // nothing once those chains are empty, so they don't count as rules of the
            // administrator's
            if !rest.trim().strip_prefix("-j ").is_some_and(|t| owner_of("ip", "filter", t.trim()) == Owner::Ufw) {
                n += 1;
            }
            // a rule that is only a jump to DROP or REJECT (maybe with --reject-with) matches all
            let w: Vec<&str> = rest.split_whitespace().collect();
            last_all = Some(matches!(w.as_slice(), ["-j", "DROP"] | ["-j", "REJECT"] | ["-j", "REJECT", "--reject-with", _]));
        }
    }
    (policy_drop || last_all == Some(true), n)
}

/// Who manages the firewall.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Default)]
pub enum Manager {
    Ufw,
    Firewalld,
    Nftables,
    Iptables,
    #[default]
    None,
}

impl Manager {
    /// The tool name rules go through (as sys::manage names them).
    pub fn tool(self) -> &'static str {
        match self {
            Manager::Ufw => "ufw",
            Manager::Firewalld => "firewalld",
            Manager::Nftables => "nftables",
            Manager::Iptables => "iptables",
            Manager::None => "none",
        }
    }
}

/// The firewall as it is.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// Who is in charge.
    pub manager: Manager,
    /// Incoming IPv4 and IPv6 traffic that nothing allowed is dropped or rejected.
    pub v4: bool,
    pub v6: bool,
    /// What makes it so: the chains (or legacy rules) that drop by default.
    pub why: Vec<String>,
    /// What is installed, with its state ("ufw: installed, inactive").
    pub tools: Vec<String>,
    /// The firewall services and their state ("nftables.service: disabled, inactive").
    pub services: Vec<String>,
    /// Software whose rules are present and left alone (Docker, fail2ban...).
    pub others: Vec<String>,
    /// Things that need attention.
    pub warnings: Vec<String>,
    /// Raw nftables: the input chain the panel adds rules to (family, table, chain).
    pub input: Option<(String, String, String)>,
    /// Why the ruleset couldn't be read, if it couldn't.
    pub read_error: Option<String>,
    /// The parsed ruleset, when it could be read.
    #[serde(skip)]
    pub ruleset: Option<Ruleset>,
}

impl State {
    /// One line: is there a firewall, and who runs it.
    pub fn summary(&self) -> String {
        let on = match (self.v4, self.v6) {
            (true, true) => "ON for IPv4 and IPv6".to_string(),
            (true, false) => "ON for IPv4 only (IPv6 is open)".to_string(),
            (false, true) => "ON for IPv6 only (IPv4 is open)".to_string(),
            (false, false) => "OFF: nothing drops incoming traffic".to_string(),
        };
        let who = match self.manager {
            Manager::None => "no firewall manager is in charge".to_string(),
            m => format!("managed by {}", match m {
                Manager::Nftables => "nftables (your own ruleset)",
                Manager::Iptables => "iptables",
                m => m.tool(),
            }),
        };
        match self.read_error {
            // nothing read: with no manager found, whether one is in charge can't be told either
            // (ufw's own state needs root too)
            Some(_) if !self.v4 && !self.v6 && self.manager == Manager::None => "Firewall: unknown (the rules, and so who manages them, need root to read)".into(),
            Some(_) if !self.v4 && !self.v6 => format!("Firewall: unknown ({who}; the rules need root to read)"),
            _ => format!("Firewall: {on}; {who}"),
        }
    }
}

/// The main nftables configuration the service loads, by family.
pub fn nft_main_conf(family: Family) -> &'static str {
    if family == Family::Rhel { "/etc/sysconfig/nftables.conf" } else { "/etc/nftables.conf" }
}

/// `systemctl is-enabled` and `is-active` of a unit, or None when it doesn't exist. A unit with
/// no unit file in the usual directories isn't asked about (systemctl is slow next to a stat).
fn unit_state(ctx: &Ctx, unit: &str) -> Option<(String, String)> {
    if !ctx.is_fake() && !crate::sys::confedit::UNIT_DIRS.iter().any(|d| std::path::Path::new(&format!("{d}/{unit}")).exists()) {
        return None;
    }
    let e = ctx.cmd(&["systemctl", "is-enabled", unit]);
    let en = e.out.trim().to_string();
    if en.is_empty() || en.contains("not-found") || e.err.contains("not found") || e.err.contains("No such file") {
        return None;
    }
    let a = ctx.cmd(&["systemctl", "is-active", unit]).out.trim().to_string();
    Some((en, a))
}

/// Work out the firewall's state.
pub fn state(ctx: &Ctx) -> State {
    let mut st = State::default();
    // ufw: installed, and active? (its service reads active on Ubuntu even when ufw is off, so
    // `ufw status` decides)
    let mut ufw_active = false;
    if ctx.have("ufw") {
        let o = ctx.cmd(&["ufw", "status", "verbose"]);
        ufw_active = o.out.contains("Status: active");
        let what = if !o.ok() && o.out.trim().is_empty() { "installed (its state needs root)".to_string() } else if ufw_active { "active".into() } else { "installed, inactive".into() };
        st.tools.push(format!("ufw: {what}"));
    }
    let mut firewalld_running = false;
    if ctx.have("firewall-cmd") {
        let o = ctx.cmd(&["firewall-cmd", "--state"]);
        // without root, polkit refuses even --state ("Authorization failed", exit 253): the
        // service's own state answers then
        let refused = !o.ok() && o.out.trim().is_empty() && (o.err.contains("Authorization failed") || !ctx.is_root);
        let active = refused && ctx.cmd(&["systemctl", "is-active", "firewalld.service"]).out.trim() == "active";
        firewalld_running = o.out.trim() == "running" || active;
        let what = if active { "running (its state and rules need root to read)" } else if firewalld_running { "running" } else { "installed, not running" };
        st.tools.push(format!("firewalld: {what}"));
    }
    if ctx.have("nft") {
        let v = ctx.cmd(&["nft", "--version"]).out.split_whitespace().nth(1).unwrap_or("").to_string();
        st.tools.push(format!("nft {v}: the kernel packet filter's tool (installed is not a firewall: the rules below decide)").replace("nft : ", "nft: "));
    }
    let mut variant = String::new();
    if ctx.have("iptables") {
        let v = ctx.cmd(&["iptables", "-V"]).out;
        variant = if v.contains("nf_tables") { "nf_tables".into() } else if v.contains("legacy") { "legacy".into() } else { String::new() };
        st.tools.push(format!("iptables: {}", sanitize(v.trim())));
    }
    for unit in ["nftables.service", "ufw.service", "firewalld.service", "netfilter-persistent.service", "iptables.service"] {
        if let Some((en, act)) = unit_state(ctx, unit) {
            st.services.push(if act.is_empty() { format!("{unit}: {en}") } else { format!("{unit}: {en}, {act}") });
        }
    }

    // the ruleset
    let mut own_inputs: Vec<&Chain> = Vec::new();
    let mut others: BTreeSet<Owner> = BTreeSet::new();
    let mut ipt_nft_input = false;
    let mut nft_rules_present = false;
    if ctx.have("nft") {
        let o = ctx.cmd(&["nft", "-j", "list", "ruleset"]);
        if o.ok() {
            match parse_nft(&o.out) {
                Ok(rs) => st.ruleset = Some(rs),
                Err(e) => st.read_error = Some(e),
            }
        } else {
            st.read_error = Some(if ctx.is_root { o.reason() } else { "the ruleset needs root to read (run ctrlpanel with sudo)".into() });
        }
    } else if ctx.have("iptables") && variant == "nf_tables" {
        // no nft (Ubuntu 22.04's image has none): iptables-nft's own view of its rules, for IPv4
        // and, through ip6tables, IPv6
        for (bin, v6) in [("iptables", false), ("ip6tables", true)] {
            if v6 && !ctx.have(bin) {
                continue;
            }
            let o = ctx.cmd(&[bin, "-S", "INPUT"]);
            if o.ok() {
                let (b, n) = legacy_blocks(&o.out);
                if b {
                    if v6 {
                        st.v6 = true;
                    } else {
                        st.v4 = true;
                    }
                    st.why.push(format!("{bin} (nf_tables): INPUT drops by default"));
                }
                ipt_nft_input |= n > 0 || b;
            }
        }
    }
    if let Some(rs) = &st.ruleset {
        nft_rules_present = !rs.rules.is_empty();
        // a table names its owner too, before it has chains
        for (f, t) in &rs.tables {
            let o = owner_of(f, t, "");
            if o.hands_off() {
                others.insert(o);
            }
        }
        for c in &rs.chains {
            let o = c.owner();
            if o.hands_off() {
                others.insert(o);
            }
            if c.blocks() {
                let fam_v4 = matches!(c.family.as_str(), "ip" | "inet");
                let fam_v6 = matches!(c.family.as_str(), "ip6" | "inet");
                st.v4 |= fam_v4;
                st.v6 |= fam_v6;
                st.why.push(format!("{} {} chain {}: {} ({})", c.family, c.table, c.name, if c.policy.as_deref() == Some("drop") { "policy drop".to_string() } else { format!("ends in {}", c.last.clone().unwrap_or_default()) }, o.label()));
            }
            // traffic to this machine passes ip, ip6 and inet input hooks; a bridge family's input
            // hook sees frames bridged to it, an arp family's ARP
            if o == Owner::Own && c.hook.as_deref() == Some("input") && !c.dormant && matches!(c.family.as_str(), "ip" | "ip6" | "inet") {
                own_inputs.push(c);
            }
            if o == Owner::IptablesNft && c.name == "INPUT" && (c.rules > c.ufw_jumps || c.policy.as_deref() == Some("drop")) {
                ipt_nft_input = true;
            }
        }
    }
    // legacy iptables: only when its tables exist (listing them would load the modules)
    let mut legacy_rules = 0;
    for (proc_names, bin, v6) in [("/proc/net/ip_tables_names", "iptables-legacy", false), ("/proc/net/ip6_tables_names", "ip6tables-legacy", true)] {
        if ctx.file(proc_names).is_some_and(|t| t.lines().any(|l| l.trim() == "filter")) && ctx.have(bin) {
            let o = ctx.cmd(&[bin, "-S", "INPUT"]);
            let (b, n) = legacy_blocks(&o.out);
            legacy_rules += n;
            if b {
                if v6 {
                    st.v6 = true;
                } else {
                    st.v4 = true;
                }
                st.why.push(format!("{bin}: INPUT drops by default"));
            }
        }
    }
    st.others = others.iter().map(|o| o.label().to_string()).collect();

    // who is in charge
    st.manager = if firewalld_running {
        Manager::Firewalld
    } else if ufw_active {
        Manager::Ufw
    } else if !own_inputs.is_empty() {
        // prefer an inet chain that drops, then any that drops, then the first
        let pick = own_inputs.iter().find(|c| c.family == "inet" && c.blocks()).or_else(|| own_inputs.iter().find(|c| c.blocks())).unwrap_or(&own_inputs[0]);
        st.input = Some((pick.family.clone(), pick.table.clone(), pick.name.clone()));
        Manager::Nftables
    } else if ipt_nft_input || legacy_rules > 0 {
        Manager::Iptables
    } else {
        Manager::None
    };

    // ufw writes through iptables-nft: its INPUT chains are ufw's
    if st.manager == Manager::Ufw {
        for w in &mut st.why {
            *w = w.replace("(iptables (nf_tables))", "(ufw, through iptables)");
        }
    }
    // what needs attention
    if firewalld_running && ufw_active {
        st.warnings.push("ufw and firewalld are both running: two managers fight over the rules (use one, stop the other)".into());
    }
    if legacy_rules > 0 && nft_rules_present {
        st.warnings.push("legacy iptables rules and nftables rules are both loaded: both are evaluated, and a drop in either wins; each tool sees only its own".into());
    }
    if ufw_active && st.services.iter().any(|s| s.starts_with("nftables.service: enabled")) && ctx.file(nft_main_conf(ctx.family)).is_some_and(|c| c.contains("flush ruleset")) {
        st.warnings.push(format!("nftables.service is enabled and {} flushes the ruleset: restarting it wipes ufw's rules", nft_main_conf(ctx.family)));
    }
    if ufw_active && others.contains(&Owner::Docker) {
        st.warnings.push("Docker is present: ports it publishes are routed before ufw's rules see them, so ufw doesn't protect them (use DOCKER-USER, or publish on 127.0.0.1)".into());
    }
    if st.manager == Manager::Nftables && st.services.iter().any(|s| s.starts_with("nftables.service: disabled")) {
        st.warnings.push("nftables.service is disabled: the rules in memory won't be loaded again after a reboot".into());
    }
    if st.manager == Manager::Nftables && !st.v4 && !st.v6 {
        st.warnings.push("nftables rules are loaded but none drop incoming traffic (Debian's default /etc/nftables.conf accepts everything): it isn't filtering yet".into());
    }
    if st.manager == Manager::None && ctx.have("nft") && st.read_error.is_none() {
        st.warnings.push("nftables (nft) is installed but no rules drop incoming traffic: nft is the tool, not a firewall. Set one up (Network > Firewall: s, or ctrlpanel fw setup), or load a ruleset of your own".into());
    }
    st
}

// ------------------------------------------------------------------------------- rules

/// A safe nftables name (family, table, chain): letters, digits, underscores and hyphens.
fn nft_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// A comment of ours: the tag and the rule's text in ufw's words (so the form can read it back),
/// only characters a shell line and nft's parser take as they are.
fn comment_of(text: &str) -> String {
    format!("{TAG}{text}").chars().filter(|c| c.is_ascii_alphanumeric() || " .:/-_,".contains(*c)).take(120).collect()
}

/// The text of a rule on an interface, in ufw's words: `ACTION in on IF [from ADDR] to any port
/// PORT [proto P]` (ufw takes no shorter form with an interface); without one, [`rule_text`].
fn rule_text_on(action: &str, port: &str, proto: &str, from: &str, iface: &str) -> String {
    if iface.is_empty() {
        return rule_text(action, port, proto, from);
    }
    let mut t = format!("{action} in on {iface}");
    if !from.is_empty() {
        t.push_str(&format!(" from {from}"));
    }
    t.push_str(&format!(" to any port {port}"));
    if proto != "any" {
        t.push_str(&format!(" proto {proto}"));
    }
    t
}

/// The text of a rule in ufw's words: `ACTION PORT[/PROTO]` or `ACTION from ADDR to any port
/// PORT [proto P]` (manage::fw_fields reads it back).
fn rule_text(action: &str, port: &str, proto: &str, from: &str) -> String {
    if from.is_empty() {
        if proto == "any" { format!("{action} {port}") } else { format!("{action} {port}/{proto}") }
    } else if proto == "any" {
        format!("{action} from {from} to any port {port}")
    } else {
        format!("{action} from {from} to any port {port} proto {proto}")
    }
}

/// The nftables rule for an already checked action, port, protocol and source, inserted at the
/// top of `chain`: its add command, and the delete (by its comment, as nft deletes by handle).
pub fn nft_rule(chain: &(String, String, String), action: &str, port: &str, proto: &str, from: &str) -> Result<Rule, String> {
    nft_rule_on(chain, action, port, proto, from, "")
}

/// [`nft_rule`] for packets coming in on `iface` (`iifname`; a trailing * or + matches by
/// prefix), or on any interface when it is empty.
pub fn nft_rule_on(chain: &(String, String, String), action: &str, port: &str, proto: &str, from: &str, iface: &str) -> Result<Rule, String> {
    let (fam, table, ch) = chain;
    if !(nft_name(fam) && nft_name(table) && nft_name(ch)) {
        return Err("the input chain's name isn't one ctrlpanel handles".into());
    }
    let verdict = match action {
        "allow" | "accept" => "accept",
        "deny" | "drop" => "drop",
        "reject" => "reject",
        a => return Err(format!("{a}: nftables rules are allow, deny or reject")),
    };
    let v6 = from.contains(':');
    if !from.is_empty() && ((fam == "ip" && v6) || (fam == "ip6" && !v6)) {
        return Err(format!("{from} doesn't fit the {fam} chain {table} {ch}"));
    }
    let nport = port.replace(':', "-");
    let mut m: Vec<String> = Vec::new();
    if !iface.is_empty() {
        let pat = match iface.strip_suffix('+') {
            Some(p) => format!("{p}*"),
            None => iface.to_string(),
        };
        m.extend(["iifname".into(), format!("\"{pat}\"")]);
    }
    if !from.is_empty() {
        m.extend([if v6 { "ip6" } else { "ip" }.to_string(), "saddr".into(), from.to_string()]);
    }
    match proto {
        "tcp" | "udp" => m.extend([proto.to_string(), "dport".into(), nport]),
        _ => m.extend(["meta".into(), "l4proto".into(), "{".into(), "tcp,".into(), "udp".into(), "}".into(), "th".into(), "dport".into(), nport]),
    }
    let text = rule_text_on(if verdict == "accept" { "allow" } else if verdict == "drop" { "deny" } else { "reject" }, port, proto, from, iface);
    let comment = comment_of(&text);
    let mut add: Vec<String> = ["nft", "insert", "rule", fam, table, ch].iter().map(|s| s.to_string()).collect();
    add.extend(m);
    add.extend([verdict.to_string(), "comment".into(), format!("\"{comment}\"")]);
    Ok(Rule { text, add: vec![add], del: vec![nft_delete(chain, &comment)] })
}

/// The command that deletes every rule in `chain` carrying `comment` (nft deletes by handle,
/// which only exists once the rule does, so the handle is looked up when it runs). The names and
/// the comment are checked to hold nothing a shell would act on.
fn nft_delete(chain: &(String, String, String), comment: &str) -> Vec<String> {
    let (fam, table, ch) = chain;
    let script = format!(
        "nft -a list chain {fam} {table} {ch} | grep -F 'comment \"{comment}\"' | sed -n 's/.*# handle \\([0-9][0-9]*\\)$/\\1/p' | while read -r h; do nft delete rule {fam} {table} {ch} handle \"$h\"; done"
    );
    vec!["sh".into(), "-c".into(), script]
}

/// The rules ctrlpanel added to the nftables input chain, from the ruleset and the chain's
/// listing (`nft -a list chain`, which shows each rule as nft would read it back).
pub fn nft_rules(st: &State) -> Vec<Rule> {
    let (Some(rs), Some(chain)) = (&st.ruleset, &st.input) else { return Vec::new() };
    rs.rules
        .iter()
        .filter(|r| (&r.family, &r.table, &r.chain) == (&chain.0, &chain.1, &chain.2))
        .filter_map(|r| r.comment.as_deref()?.strip_prefix(TAG).map(str::to_string))
        .filter_map(|text| {
            let (action, port, proto, from) = crate::sys::manage::fw_fields(&text)?;
            let iface = crate::sys::manage::fw_iface(&text).unwrap_or_default();
            nft_rule_on(chain, &action, &port, &proto, if from == "any" { "" } else { &from }, &iface).ok()
        })
        .collect()
}

/// The iptables rules for an already checked rule: one per protocol (any is tcp and udp) and per
/// address family the source allows (none: IPv4 and, when ip6tables is there, IPv6).
pub fn ipt_rule(ctx: &Ctx, action: &str, port: &str, proto: &str, from: &str) -> Result<Rule, String> {
    ipt_rule_on(ctx, action, port, proto, from, "")
}

/// [`ipt_rule`] for packets coming in on `iface` (`-i`; a trailing + matches by prefix).
pub fn ipt_rule_on(ctx: &Ctx, action: &str, port: &str, proto: &str, from: &str, iface: &str) -> Result<Rule, String> {
    let target = match action {
        "allow" | "accept" => "ACCEPT",
        "deny" | "drop" => "DROP",
        "reject" => "REJECT",
        a => return Err(format!("{a}: iptables rules are allow, deny or reject")),
    };
    let text = rule_text_on(if target == "ACCEPT" { "allow" } else if target == "DROP" { "deny" } else { "reject" }, port, proto, from, iface);
    let comment = comment_of(&text);
    let mut bins: Vec<&str> = Vec::new();
    if from.is_empty() || !from.contains(':') {
        bins.push("iptables");
    }
    if (from.is_empty() && ctx.have("ip6tables")) || from.contains(':') {
        bins.push("ip6tables");
    }
    let protos: Vec<&str> = if proto == "any" { vec!["tcp", "udp"] } else { vec![proto] };
    let (mut add, mut del) = (Vec::new(), Vec::new());
    for b in &bins {
        for p in &protos {
            let mut spec: Vec<String> = vec!["INPUT".into()];
            if !iface.is_empty() {
                spec.extend(["-i".into(), iface.replace('*', "+")]);
            }
            if !from.is_empty() {
                spec.extend(["-s".into(), from.to_string()]);
            }
            spec.extend(["-p".into(), p.to_string(), "--dport".into(), port.to_string(), "-m".into(), "comment".into(), "--comment".into(), comment.clone(), "-j".into(), target.into()]);
            let mut a = vec![b.to_string(), "-I".into()];
            a.extend(spec.clone());
            let mut d = vec![b.to_string(), "-D".into()];
            d.extend(spec);
            add.push(a);
            del.push(d);
        }
    }
    Ok(Rule { text, add, del })
}

/// The iptables rules ctrlpanel added, from `iptables -S INPUT` output: each line of ours turned
/// back into its -I and -D commands (`-D` takes the same specification).
pub fn ipt_rules(bin: &str, out: &str) -> Vec<Rule> {
    out.lines()
        .filter(|l| l.contains(&format!("--comment \"{TAG}")) || l.contains(&format!("--comment {TAG}")))
        .filter_map(|l| {
            let words = shell_words(l.trim().strip_prefix("-A ")?);
            let text = words.iter().position(|w| w == "--comment").and_then(|i| words.get(i + 1)).and_then(|c| c.strip_prefix(TAG))?.to_string();
            let mut add = vec![bin.to_string(), "-I".into()];
            add.extend(words.clone());
            let mut del = vec![bin.to_string(), "-D".into()];
            del.extend(words);
            Some(Rule { text, add: vec![add], del: vec![del] })
        })
        .collect()
}

/// Split an iptables -S line into words, keeping a double-quoted string as one word.
pub(crate) fn shell_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    // the quote that is open: " (iptables -S) or ' (ufw show added writes comments that way)
    let mut quote: Option<char> = None;
    let mut any = false;
    for c in s.chars() {
        match c {
            '"' | '\'' if quote.is_none() || quote == Some(c) => {
                quote = if quote.is_none() { Some(c) } else { None };
                any = true;
            }
            ' ' if quote.is_none() => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// Other software's chains in iptables output (Docker, fail2ban, libvirt, Kubernetes): saving
/// the whole ruleset would make their rules permanent.
pub fn foreign_chains(out: &str) -> Vec<String> {
    let mut v: Vec<String> = out
        .lines()
        .filter_map(|l| l.strip_prefix("-N ").or_else(|| l.strip_prefix(':')).map(|n| n.split_whitespace().next().unwrap_or("").to_string()))
        .filter(|n| owner_of("ip", "filter", n).hands_off() || n.starts_with("f2b-"))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// How iptables rules are kept across reboots here, if they are: the save command.
pub fn ipt_saver(ctx: &Ctx) -> Option<Vec<String>> {
    if ctx.have("netfilter-persistent") {
        return Some(vec!["netfilter-persistent".into(), "save".into()]);
    }
    let enabled = |u: &str| unit_state(ctx, u).is_some_and(|(e, _)| e == "enabled");
    if ctx.family == Family::Rhel && enabled("iptables.service") {
        return Some(vec!["sh".into(), "-c".into(), "iptables-save > /etc/sysconfig/iptables".into()]);
    }
    if ctx.family == Family::Arch && enabled("iptables.service") {
        return Some(vec!["sh".into(), "-c".into(), "iptables-save > /etc/iptables/iptables.rules".into()]);
    }
    None
}

/// The include file's lines for a set of our rules: each rule's add command, as nft reads it from
/// a file (`insert rule ...`).
pub fn include_text(rules: &[Rule]) -> String {
    let mut s = String::from("# ctrlpanel's own firewall rules, loaded last by the main nftables configuration.\n# Written by ctrlpanel: change them with ctrlpanel (Network > Rules) or by hand, then nft -c -f to check.\n");
    for r in rules {
        if let Some(a) = r.add.first() {
            s.push_str(&a[1..].join(" "));
            s.push('\n');
        }
    }
    s
}

/// The steps that keep raw nftables rules across reboots: the include file with `rules`, the
/// include line at the end of the main configuration (added once), and `nft -c -f` on the main
/// configuration, which must pass. None, with the reason, when the main configuration doesn't
/// define the chain (the ruleset was loaded some other way).
pub fn nft_persist(ctx: &Ctx, chain: &(String, String, String), rules: &[Rule]) -> Result<Vec<Step>, String> {
    let main = nft_main_conf(ctx.family);
    let Some(conf) = ctx.file(main) else { return Err(format!("{main} doesn't exist: the rule lasts until the next reboot")) };
    if !(conf.contains(&chain.1) && conf.contains(&chain.2)) {
        return Err(format!("{main} doesn't define {} {} {}: the rule lasts until the next reboot", chain.0, chain.1, chain.2));
    }
    let mut steps = vec![Step::Mkdir { path: "/etc/nftables.d".into(), mode: 0o755 }, Step::Write { path: NFT_INCLUDE.into(), content: include_text(rules), mode: 0o600 }];
    let line = format!("include \"{NFT_INCLUDE}\"");
    if !conf.lines().any(|l| l.trim() == line) {
        let mut c = conf.clone();
        if !c.ends_with('\n') {
            c.push('\n');
        }
        c.push_str(&format!("\n# ctrlpanel's own rules, last so their chains exist (see {NFT_INCLUDE})\n{line}\n"));
        steps.push(Step::Write { path: main.into(), content: c, mode: 0o644 });
    }
    steps.push(Step::Check { argv: vec!["nft".into(), "-c".into(), "-f".into(), main.into()] });
    Ok(steps)
}

/// The manager's own view, for the Firewall tab: `ufw status verbose`, `firewall-cmd
/// --list-all`, the nftables ruleset as nft prints it, or `iptables -S` (a heading, then lines).
pub fn detail(ctx: &Ctx, st: &State) -> (String, Vec<String>) {
    // without root the tools refuse ("Operation not permitted (you must be root)", polkit's
    // "Authorization failed"): the state already says the rules need root, so nothing is added
    let lines = |o: crate::util::Output| if o.ok() { crate::util::sanitize_lines(&o.out) } else if !ctx.is_root { Vec::new() } else { vec![o.reason()] };
    match st.manager {
        Manager::Ufw => ("ufw status verbose".into(), lines(ctx.cmd(&["ufw", "status", "verbose"]))),
        Manager::Firewalld => ("firewall-cmd --list-all".into(), lines(ctx.cmd(&["firewall-cmd", "--list-all"]))),
        Manager::Iptables => {
            let mut v = lines(ctx.cmd(&["iptables", "-S"]));
            if ctx.have("ip6tables") {
                v.push(String::new());
                v.extend(lines(ctx.cmd(&["ip6tables", "-S"])));
            }
            ("iptables -S, ip6tables -S".into(), v)
        }
        _ if ctx.have("nft") => ("nft list ruleset".into(), lines(ctx.cmd(&["nft", "list", "ruleset"])).into_iter().take(400).collect()),
        _ => (String::new(), Vec::new()),
    }
}

/// The file an administrator edits for the firewall in charge, when it is a hand-written one:
/// the main nftables configuration, or the saved iptables rules (where the distribution keeps
/// them). None for ufw and firewalld, whose rules go through their own commands.
pub fn config_file(ctx: &Ctx, st: &State) -> Option<String> {
    match st.manager {
        Manager::Nftables => Some(nft_main_conf(ctx.family).into()),
        Manager::None if ctx.have("nft") => Some(nft_main_conf(ctx.family).into()),
        Manager::Iptables => Some(match ctx.family {
            Family::Rhel => "/etc/sysconfig/iptables".into(),
            Family::Arch => "/etc/iptables/iptables.rules".into(),
            _ => "/etc/iptables/rules.v4".into(),
        }),
        _ => None,
    }
}

/// The tool whose rules the panel manages here: the manager in charge, or, when nothing is in
/// charge yet, an installed ufw or firewalld (rules can be added before it is turned on).
pub fn rule_tool(ctx: &Ctx, st: &State) -> Result<&'static str, String> {
    match st.manager {
        Manager::None if ctx.have("ufw") => Ok("ufw"),
        Manager::None if ctx.have("firewall-cmd") && st.tools.iter().any(|t| t == "firewalld: running") => Ok("firewalld"),
        Manager::None => Err("no firewall is in charge here: set one up first (Network > Firewall: s, or ctrlpanel fw setup)".into()),
        m => Ok(m.tool()),
    }
}

/// The rules added to the firewall in charge, with the tool's name: ufw's and firewalld's as
/// they list them; for raw nftables and iptables, the ones ctrlpanel added (tagged by comment;
/// the administrator's own rules are theirs to edit in their configuration).
pub fn rules(ctx: &Ctx, st: &State) -> Result<(String, Vec<Rule>), String> {
    // without root, ufw and firewall-cmd refuse ("You need to be root", polkit's "Authorization
    // failed."): say that, with the tool
    let refused = |tool: &str, o: &crate::util::Output| if ctx.is_root { o.reason() } else { format!("{tool}'s rules need root to read (run ctrlpanel with sudo)") };
    match rule_tool(ctx, st)? {
        "ufw" => {
            let o = ctx.cmd(&["ufw", "show", "added"]);
            if o.ok() { Ok(("ufw".into(), crate::sys::manage::ufw_rules(&o.out))) } else { Err(refused("ufw", &o)) }
        }
        "firewalld" => {
            let p = ctx.cmd(&["firewall-cmd", "--list-ports"]);
            if !p.ok() {
                return Err(refused("firewalld", &p));
            }
            Ok(("firewalld".into(), crate::sys::manage::firewalld_rules(&p.out, &ctx.cmd(&["firewall-cmd", "--list-services"]).out, &ctx.cmd(&["firewall-cmd", "--list-rich-rules"]).out)))
        }
        "nftables" => Ok(("nftables".into(), nft_rules(st))),
        _ => {
            let mut v = ipt_rules("iptables", &ctx.cmd(&["iptables", "-S", "INPUT"]).out);
            if ctx.have("ip6tables") {
                v.extend(ipt_rules("ip6tables", &ctx.cmd(&["ip6tables", "-S", "INPUT"]).out));
            }
            // one rule per text: the tcp, udp, IPv4 and IPv6 commands of one rule together
            let mut out: Vec<Rule> = Vec::new();
            for r in v {
                match out.iter_mut().find(|x| x.text == r.text) {
                    Some(x) => {
                        x.add.extend(r.add);
                        x.del.extend(r.del);
                    }
                    None => out.push(r),
                }
            }
            Ok(("iptables".into(), out))
        }
    }
}

/// The rule for `action` on `port`, `proto` and `from`, for the firewall in charge.
pub fn rule(ctx: &Ctx, st: &State, action: &str, port: &str, proto: &str, from: &str) -> Result<Rule, String> {
    rule_on(ctx, st, action, port, proto, from, "")
}

/// [`rule`] for traffic coming in on one interface (empty or "any": every interface): iptables'
/// -i, nftables' iifname, ufw's `in on`; firewalld scopes by zone, so there the rule goes to
/// the default zone, and only for an interface in it.
pub fn rule_on(ctx: &Ctx, st: &State, action: &str, port: &str, proto: &str, from: &str, iface: &str) -> Result<Rule, String> {
    let iface = crate::sys::manage::fw_iface_check(iface)?;
    if iface.is_empty() {
        return rule_any(ctx, st, action, port, proto, from);
    }
    let tool = rule_tool(ctx, st)?;
    let (action, port, proto, from, _) = crate::sys::manage::fw_check(action, port, proto, from)?;
    match tool {
        "nftables" => {
            let chain = st.input.clone().ok_or("no input chain of your own to add the rule to")?;
            nft_rule_on(&chain, &action, &port, &proto, &from, &iface)
        }
        "iptables" => ipt_rule_on(ctx, &action, &port, &proto, &from, &iface),
        "ufw" => {
            if !matches!(action.as_str(), "allow" | "deny" | "reject" | "limit") {
                return Err("the action is allow, deny, reject or limit".into());
            }
            Ok(crate::sys::manage::ufw_rules(&format!("ufw {}", rule_text_on(&action, &port, &proto, &from, &iface))).remove(0))
        }
        _ => {
            // firewalld: a zone per interface; the panel's rules live in the default zone
            let zone = ctx.cmd(&["firewall-cmd", &format!("--get-zone-of-interface={iface}")]).out.trim().to_string();
            let default = ctx.cmd(&["firewall-cmd", "--get-default-zone"]).out.trim().to_string();
            if !zone.is_empty() && zone != "no zone" && zone != default {
                return Err(format!("{iface} is in firewalld's zone {zone}, and the panel adds rules to the default zone ({default}): firewall-cmd --zone={zone} --add-port=... adds one there"));
            }
            crate::sys::manage::fw_rule("firewalld", &action, &port, &proto, if from.is_empty() { "any" } else { &from })
        }
    }
}

/// [`rule`] on every interface.
fn rule_any(ctx: &Ctx, st: &State, action: &str, port: &str, proto: &str, from: &str) -> Result<Rule, String> {
    let tool = rule_tool(ctx, st)?;
    match tool {
        "nftables" | "iptables" => {
            let (action, port, proto, from, _) = crate::sys::manage::fw_check(action, port, proto, from)?;
            if tool == "nftables" {
                let chain = st.input.clone().ok_or("no input chain of your own to add the rule to")?;
                nft_rule(&chain, &action, &port, &proto, &from)
            } else {
                ipt_rule(ctx, &action, &port, &proto, &from)
            }
        }
        t => crate::sys::manage::fw_rule(t, action, port, proto, from),
    }
}

/// Add (or delete) a rule with the firewall in charge, behind the keep timer. ufw and firewalld
/// keep their own rules; raw nftables rules are kept in [`NFT_INCLUDE`], which the main
/// configuration loads last, checked with `nft -c -f`; iptables rules are saved with the
/// distribution's tool when nothing else's chains would be saved with them.
pub fn rule_plan(ctx: &Ctx, st: &State, rule: &Rule, add: bool, systemd: bool) -> Result<Plan, String> {
    let (old, new): (&[Rule], &[Rule]) = if add { (&[], std::slice::from_ref(rule)) } else { (std::slice::from_ref(rule), &[]) };
    batch_plan(ctx, st, old, new, None, systemd)
}

/// Change a rule: the old one deleted and the new one added as one change with one keep timer.
pub fn replace_plan(ctx: &Ctx, st: &State, old: &Rule, new: &Rule, systemd: bool) -> Result<Plan, String> {
    batch_plan(ctx, st, std::slice::from_ref(old), std::slice::from_ref(new), None, systemd)
}

/// Delete the `old` rules and add the `new` ones as one change behind one keep timer (a system
/// profile adds several at once), titled `title` or after the rules.
pub fn batch_plan(ctx: &Ctx, st: &State, old: &[Rule], new: &[Rule], title: Option<String>, systemd: bool) -> Result<Plan, String> {
    use crate::sys::keep;
    let tool = rule_tool(ctx, st)?;
    if old.is_empty() && new.is_empty() {
        return Err("nothing to change".into());
    }
    // one rule at a time through ufw or firewalld: their own plans
    if !matches!(tool, "nftables" | "iptables") && title.is_none() && old.len() + new.len() <= 2 && old.len() <= 1 && new.len() <= 1 {
        return Ok(match (old.first(), new.first()) {
            (Some(o), Some(n)) => crate::sys::manage::fw_replace_plan(o, n, systemd),
            (None, Some(n)) => crate::sys::manage::fw_plan(n, true, systemd),
            (Some(o), None) => crate::sys::manage::fw_plan(o, false, systemd),
            (None, None) => unreachable!("checked above"),
        });
    }
    let texts = |v: &[Rule]| v.iter().map(|r| r.text.clone()).collect::<Vec<_>>().join(", ");
    let title = title.unwrap_or_else(|| match (old.is_empty(), new.is_empty()) {
        (false, false) => format!("Change the firewall rule {} to {}", texts(old), texts(new)),
        (true, false) => format!("Add the firewall rule {} ({tool})", texts(new)),
        _ => format!("Delete the firewall rule {} ({tool})", texts(old)),
    });
    let what = format!("the firewall rule change ({})", if new.is_empty() { texts(old) } else { texts(new) });
    let mut plan = Plan::new(title, "firewall");
    // the live change: delete the old rules, add the new ones, each undone by the opposite; the
    // keep timer deletes the new ones and puts the old ones back
    let mut revert: Vec<String> = Vec::new();
    for o in old {
        for (g, b) in o.del.iter().zip(&o.add) {
            plan.steps.push(Step::Run { argv: g.clone(), undo: Some(b.clone()) });
        }
    }
    for n in new {
        for (g, b) in n.add.iter().zip(&n.del) {
            plan.steps.push(Step::Run { argv: g.clone(), undo: Some(b.clone()) });
        }
        revert.extend(n.del.iter().map(|a| keep::line(a)));
    }
    for o in old {
        revert.extend(o.add.iter().map(|a| keep::line(a)));
    }
    match tool {
        "nftables" => {
            let chain = st.input.clone().ok_or("no input chain of your own")?;
            let mut ours = nft_rules(st);
            ours.retain(|r| !old.iter().any(|o| o.text == r.text));
            for n in new {
                if !ours.iter().any(|r| r.text == n.text) {
                    ours.push(n.clone());
                }
            }
            match nft_persist(ctx, &chain, &ours) {
                Ok(steps) => {
                    let touched: Vec<keep::Touched> = steps
                        .iter()
                        .filter_map(|s| match s {
                            Step::Write { path, content, .. } => Some(keep::Touched { path: path.clone(), new: Some(content.clone()), existed: ctx.exists(path) }),
                            _ => None,
                        })
                        .collect();
                    plan.steps.extend(steps);
                    keep::files(&mut plan, "firewall", &touched, &revert, &what, systemd);
                    plan.notes.push(format!("kept across reboots in {NFT_INCLUDE}, which {} loads last", nft_main_conf(ctx.family)));
                }
                Err(why) => {
                    keep::commands(&mut plan, "firewall", &revert, &what, systemd);
                    plan.notes.push(why);
                }
            }
        }
        "iptables" => {
            let mut all = ctx.cmd(&["iptables", "-S"]).out;
            if ctx.have("ip6tables") {
                all.push_str(&ctx.cmd(&["ip6tables", "-S"]).out);
            }
            let foreign = foreign_chains(&all);
            match ipt_saver(ctx) {
                Some(saver) if foreign.is_empty() => {
                    // saved after the change; a rollback saves again once the rules are undone (the
                    // no-op's undo runs last, as undos run in reverse), and so does the keep timer
                    plan.steps.insert(0, Step::Run { argv: vec!["true".into()], undo: Some(saver.clone()) });
                    plan.steps.push(Step::Run { argv: saver.clone(), undo: None });
                    revert.push(keep::line(&saver));
                    plan.notes.push("saved, so it is loaded again at boot".into());
                }
                Some(_) => plan.notes.push(format!("not saved for the next boot: saving would also make the rules of {} permanent (add it to the saved rules file by hand)", foreign.join(", "))),
                None => plan.notes.push("nothing saves iptables rules here (iptables-persistent or iptables-services does): the rule lasts until the next reboot".into()),
            }
            keep::commands(&mut plan, "firewall", &revert, &what, systemd);
        }
        _ => keep::commands(&mut plan, "firewall", &revert, &what, systemd),
    }
    Ok(plan)
}

/// Turn a firewall on where none is in charge: ufw or firewalld if installed (SSH stays
/// reachable, behind the keep timer: the hardening check's own fix), else install the family's
/// usual one (ufw on Debian, Ubuntu and Arch, firewalld on the RHEL family) to turn on next.
pub fn setup_plan(ctx: &Ctx, st: &State) -> Result<Plan, String> {
    if st.manager != Manager::None {
        return Err(format!("{}: there is a firewall manager in charge already", st.summary()));
    }
    if ctx.have("ufw") || ctx.have("firewall-cmd") {
        let check = crate::security::catalog::all().into_iter().find(|c| c.id == "svc-firewall").ok_or("the firewall check is missing")?;
        let f = crate::security::checks::firewall_detect(ctx, &check);
        let mut p = crate::security::checks::firewall_fix(ctx, &check, &f)?;
        // the same choice as the fix: firewalld first on the RHEL family, ufw first elsewhere
        let firewalld = ctx.have("firewall-cmd") && (ctx.family == Family::Rhel || !ctx.have("ufw"));
        p.title = format!("Turn on the firewall ({})", if firewalld { "firewalld" } else { "ufw" });
        return Ok(p);
    }
    let pkg = if ctx.family == Family::Rhel { "firewalld" } else { "ufw" };
    let mut p = crate::sys::manage::install(ctx, pkg)?;
    p.notes.push(format!("then turn it on: s again in Network > Firewall (or ctrlpanel fw setup), which keeps SSH reachable first; {pkg} manages the nftables rules, so nothing else is needed"));
    Ok(p)
}

#[cfg(test)]
mod tests {

    /// Rules unreadable: with a manager found (firewalld from its service), it is named; with
    /// none found, the summary doesn't claim none is in charge.
    #[test]
    fn summary_when_rules_need_root() {
        let st = State { read_error: Some("needs root".into()), manager: Manager::Firewalld, ..Default::default() };
        assert_eq!(st.summary(), "Firewall: unknown (managed by firewalld; the rules need root to read)");
        let none = State { read_error: Some("needs root".into()), ..Default::default() };
        assert_eq!(none.summary(), "Firewall: unknown (the rules, and so who manages them, need root to read)");
        assert!(State::default().summary().ends_with("no firewall manager is in charge"));
    }
    use super::*;

    /// Debian's default /etc/nftables.conf, loaded: an inet filter table whose chains have no
    /// policy (accept): nft is there, but there is no firewall.
    const DEBIAN_DEFAULT: &str = r#"{"nftables": [{"metainfo": {"version": "1.0.6"}}, {"table": {"family": "inet", "name": "filter", "handle": 1}}, {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}, {"chain": {"family": "inet", "table": "filter", "name": "forward", "handle": 2, "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}]}"#;

    /// A hand-written firewall (Arch's shipped config): input policy drop, with rules; and
    /// Docker's and fail2ban's tables beside it; a ctrlpanel rule at the top.
    const OWN_DROP: &str = r#"{"nftables": [{"table": {"family": "inet", "name": "filter", "handle": 1}}, {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}, {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 9, "comment": "ctrlpanel: allow 8080/tcp", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 8080}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 4, "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}}, {"table": {"family": "ip", "name": "docker-bridges", "handle": 2}}, {"chain": {"family": "ip", "table": "docker-bridges", "name": "filter-FORWARD", "handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}}, {"table": {"family": "inet", "name": "f2b-table", "handle": 3}}, {"chain": {"family": "inet", "table": "f2b-table", "name": "f2b-chain", "handle": 1, "type": "filter", "hook": "input", "prio": -1, "policy": "accept"}}]}"#;

    /// firewalld's table: policy accept, but the input chain ends in a plain reject; and ufw's
    /// iptables-nft tables: INPUT policy drop with ufw chains.
    const FIREWALLD: &str = r#"{"nftables": [{"table": {"family": "inet", "name": "firewalld", "handle": 5}}, {"chain": {"family": "inet", "table": "firewalld", "name": "filter_INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 10, "policy": "accept"}}, {"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "handle": 7, "expr": [{"jump": {"target": "filter_INPUT_ZONES"}}]}}, {"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "handle": 8, "expr": [{"counter": null}, {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]}}]}"#;
    /// After `ufw disable` (Debian 12's iptables-nft): INPUT policy accept, a counter-and-jump into
    /// each ufw chain, the chains empty.
    const UFW_OFF: &str = r#"{"nftables": [{"table": {"family": "ip", "name": "filter", "handle": 1}}, {"chain": {"family": "ip", "table": "filter", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}, {"chain": {"family": "ip", "table": "filter", "name": "ufw-before-input", "handle": 2}}, {"chain": {"family": "ip", "table": "filter", "name": "ufw-after-input", "handle": 3}}, {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 4, "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"jump": {"target": "ufw-before-input"}}]}}, {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 5, "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"jump": {"target": "ufw-after-input"}}]}}]}"#;
    const UFW: &str = r#"{"nftables": [{"table": {"family": "ip", "name": "filter", "handle": 1}}, {"chain": {"family": "ip", "table": "filter", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}, {"chain": {"family": "ip", "table": "filter", "name": "ufw-before-input", "handle": 2}}, {"table": {"family": "ip6", "name": "filter", "handle": 2}}, {"chain": {"family": "ip6", "table": "filter", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}]}"#;

    fn ctx(cmds: &[(&str, i32, &str)]) -> Ctx {
        Ctx::fake(crate::fsys::Root(std::env::temp_dir().join("ctrlpanel-fw-none")), Family::Debian, cmds)
    }

    /// Owners by the names each tool uses.
    #[test]
    fn owners() {
        assert_eq!(owner_of("ip", "filter", "DOCKER-USER"), Owner::Docker);
        assert_eq!(owner_of("ip", "docker-bridges", "filter-FORWARD"), Owner::Docker);
        assert_eq!(owner_of("inet", "f2b-table", "f2b-chain"), Owner::Fail2ban);
        assert_eq!(owner_of("ip", "filter", "ufw-before-input"), Owner::Ufw);
        assert_eq!(owner_of("inet", "firewalld", "filter_INPUT"), Owner::Firewalld);
        assert_eq!(owner_of("ip", "filter", "INPUT"), Owner::IptablesNft);
        assert_eq!(owner_of("ip", "libvirt_network", "guest_input"), Owner::Libvirt);
        assert_eq!(owner_of("ip", "kube-proxy", "services"), Owner::Kubernetes);
        assert_eq!(owner_of("inet", "filter", "input"), Owner::Own);
    }

    /// The verdict comes from the ruleset: Debian's default isn't a firewall; a drop policy is;
    /// firewalld's final reject is; ufw's INPUT drop is, for both families.
    #[test]
    fn verdicts() {
        let s = state(&ctx(&[("nft --version", 0, "nftables v1.0.6 (Lester Gooch #5)"), ("nft -j list ruleset", 0, DEBIAN_DEFAULT)]));
        assert!(!s.v4 && !s.v6);
        assert_eq!(s.manager, Manager::Nftables, "an input chain of one's own is in charge even when it accepts");
        let s2 = state(&ctx(&[("nft -j list ruleset", 0, r#"{"nftables": []}"#)]));
        assert_eq!(s2.manager, Manager::None);
        // the empty tables iptables-nft, ebtables-nft and arptables-nft make (AlmaLinux 8 after
        // firewalld stops): no firewall, not a hand-written one
        let tools = |fam: &str, table: &str| format!(r#"{{"table": {{"family": "{fam}", "name": "{table}", "handle": 1}}}}, {{"chain": {{"family": "{fam}", "table": "{table}", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}}}"#);
        let empty = format!(r#"{{"nftables": [{}, {}, {}, {}]}}"#, tools("ip", "filter"), tools("ip6", "filter"), tools("bridge", "filter"), tools("arp", "filter"));
        let s3 = state(&ctx(&[("nft -j list ruleset", 0, &empty)]));
        assert_eq!(s3.manager, Manager::None, "{:?}", s3.why);
        assert!(!s3.v4 && !s3.v6);
        // a bridge table of one's own with an input hook still isn't the host's firewall
        let own_bridge = format!(r#"{{"nftables": [{}]}}"#, tools("bridge", "mybr").replace("INPUT", "in"));
        assert_eq!(state(&ctx(&[("nft -j list ruleset", 0, &own_bridge)])).manager, Manager::None);
        assert!(s2.warnings.iter().any(|w| w.contains("not a firewall")), "{:?}", s2.warnings);
        assert!(s2.summary().contains("OFF"));

        let s = state(&ctx(&[("nft -j list ruleset", 0, OWN_DROP)]));
        assert!(s.v4 && s.v6);
        assert_eq!(s.manager, Manager::Nftables);
        assert_eq!(s.input, Some(("inet".into(), "filter".into(), "input".into())));
        assert_eq!(s.others, vec!["Docker".to_string(), "fail2ban".into()]);
        assert_eq!(nft_rules(&s).len(), 1);
        assert_eq!(nft_rules(&s)[0].text, "allow 8080/tcp");

        let s = state(&ctx(&[("firewall-cmd --state", 0, "running"), ("nft -j list ruleset", 0, FIREWALLD)]));
        assert!(s.v4 && s.v6);
        assert_eq!(s.manager, Manager::Firewalld);

        let s = state(&ctx(&[("ufw status verbose", 0, "Status: active\nDefault: deny (incoming)"), ("nft -j list ruleset", 0, UFW)]));
        assert!(s.v4 && s.v6);
        assert_eq!(s.manager, Manager::Ufw);
        let s = state(&ctx(&[("ufw status verbose", 0, "Status: inactive"), ("nft -j list ruleset", 0, UFW)]));
        assert_eq!(s.manager, Manager::Iptables, "ufw off but its iptables rules loaded");
        // what `ufw disable` leaves: INPUT accepts, with jumps into ufw's now empty chains; no
        // manager is in charge, so the firewall can be turned on again
        let s = state(&ctx(&[("ufw status verbose", 0, "Status: inactive"), ("nft -j list ruleset", 0, UFW_OFF)]));
        assert_eq!(s.manager, Manager::None, "{s:?}");
        assert_eq!(legacy_blocks("-P INPUT ACCEPT\n-A INPUT -j ufw-before-logging-input\n-A INPUT -j ufw-before-input\n"), (false, 0));
        assert_eq!(legacy_blocks("-P INPUT ACCEPT\n-A INPUT -j ufw-before-input\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"), (false, 1));

        let s = state(&ctx(&[("nft -j list ruleset", 1, "")]));
        assert!(s.read_error.is_some());

        // no nft (Ubuntu 22.04's image): iptables and ip6tables (nf_tables) tell both families
        let v4 = "-P INPUT DROP\n-A INPUT -j ufw-before-logging-input\n";
        let v6 = "-P INPUT DROP\n-A INPUT -j ufw6-before-logging-input\n";
        let s = state(&ctx(&[("ufw status verbose", 0, "Status: active"), ("iptables -V", 0, "iptables v1.8.7 (nf_tables)"), ("iptables -S INPUT", 0, v4), ("ip6tables -S INPUT", 0, v6)]));
        assert!(s.v4 && s.v6 && s.manager == Manager::Ufw, "{s:?}");
        let s = state(&ctx(&[("ufw status verbose", 0, "Status: active"), ("iptables -V", 0, "iptables v1.8.7 (nf_tables)"), ("iptables -S INPUT", 0, v4), ("ip6tables -S INPUT", 0, "-P INPUT ACCEPT\n")]));
        assert!(s.v4 && !s.v6, "IPv6 really open");
    }

    /// Rules on one interface: ufw's full form (it takes no shorter one with an interface),
    /// iptables' -i, nftables' iifname; the text reads back with its interface; firewalld only
    /// for an interface in the default zone.
    #[test]
    fn interface_rules() {
        use crate::sys::manage::{fw_fields, fw_iface, fw_iface_check};
        assert_eq!(rule_text_on("allow", "22", "tcp", "", "eth0"), "allow in on eth0 to any port 22 proto tcp");
        assert_eq!(rule_text_on("deny", "53", "any", "10.0.0.0/8", "wg0"), "deny in on wg0 from 10.0.0.0/8 to any port 53");
        assert_eq!(rule_text_on("allow", "22", "tcp", "", ""), "allow 22/tcp");
        assert_eq!(fw_fields("allow in on eth0 to any port 22 proto tcp"), Some(("allow".into(), "22".into(), "tcp".into(), "any".into())));
        assert_eq!(fw_fields("deny in on wg0 from 10.0.0.0/8 to any port 53"), Some(("deny".into(), "53".into(), "any".into(), "10.0.0.0/8".into())));
        assert_eq!((fw_iface("allow in on eth0 to any port 22"), fw_iface("allow 22/tcp")), (Some("eth0".into()), None));
        assert!(fw_iface_check("eth0").is_ok() && fw_iface_check("eth+").is_ok() && fw_iface_check("any").unwrap().is_empty());
        assert!(fw_iface_check("eth0;reboot").is_err() && fw_iface_check("-i").is_err() && fw_iface_check("averyveryverylongname").is_err());
        let c = ctx(&[("ip6tables --version", 0, "")]);
        let r = ipt_rule_on(&c, "allow", "8080", "tcp", "", "wg0").unwrap();
        assert!(r.add[0].join(" ").starts_with("iptables -I INPUT -i wg0 -p tcp --dport 8080"), "{:?}", r.add[0]);
        assert_eq!(r.text, "allow in on wg0 to any port 8080 proto tcp");
        let n = nft_rule_on(&("inet".into(), "filter".into(), "input".into()), "allow", "443", "tcp", "", "eth+").unwrap();
        assert!(n.add[0].join(" ").contains("iifname \"eth*\" tcp dport 443 accept"), "{:?}", n.add[0]);
        // ufw in charge: the full form
        let st = State { manager: Manager::Ufw, ..Default::default() };
        let u = rule_on(&ctx(&[]), &st, "allow", "22", "tcp", "any", "eth0").unwrap();
        assert_eq!(u.add[0].join(" "), "ufw allow in on eth0 to any port 22 proto tcp");
        // firewalld: an interface in another zone is refused, one in the default zone is fine
        let st = State { manager: Manager::Firewalld, ..Default::default() };
        let other = ctx(&[("firewall-cmd --get-zone-of-interface=eth1", 0, "internal\n"), ("firewall-cmd --get-default-zone", 0, "public\n")]);
        assert!(rule_on(&other, &st, "allow", "22", "tcp", "any", "eth1").unwrap_err().contains("zone internal"));
        let same = ctx(&[("firewall-cmd --get-zone-of-interface=eth0", 0, "public\n"), ("firewall-cmd --get-default-zone", 0, "public\n")]);
        assert!(rule_on(&same, &st, "allow", "22", "tcp", "any", "eth0").is_ok());
    }

    /// Legacy iptables: a drop policy, a final reject (RHEL's sample), and an open INPUT.
    #[test]
    fn legacy() {
        assert_eq!(legacy_blocks("-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n"), (true, 1));
        assert_eq!(legacy_blocks("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"), (true, 2));
        assert_eq!(legacy_blocks("-P INPUT ACCEPT\n-A INPUT -s 10.0.0.1/32 -j DROP\n"), (false, 1));
    }

    /// nft rules: the add inserts at the top with our comment; the delete finds it by the
    /// comment; a source of the wrong family and names a shell would act on are refused.
    #[test]
    fn nft() {
        let ch = ("inet".to_string(), "filter".to_string(), "input".to_string());
        let r = nft_rule(&ch, "allow", "8080", "tcp", "10.0.0.0/8").unwrap();
        assert_eq!(r.add[0].join(" "), "nft insert rule inet filter input ip saddr 10.0.0.0/8 tcp dport 8080 accept comment \"ctrlpanel: allow from 10.0.0.0/8 to any port 8080 proto tcp\"");
        assert!(r.del[0][2].contains("grep -F 'comment \"ctrlpanel: allow from 10.0.0.0/8 to any port 8080 proto tcp\"'"));
        let any = nft_rule(&ch, "deny", "6000:6007", "any", "").unwrap();
        assert!(any.add[0].join(" ").contains("meta l4proto { tcp, udp } th dport 6000-6007 drop"));
        assert!(nft_rule(&("ip".into(), "filter".into(), "input".into()), "allow", "22", "tcp", "2001:db8::/32").is_err());
        assert!(nft_rule(&("inet".into(), "f;x".into(), "input".into()), "allow", "22", "tcp", "").is_err());
        assert!(nft_rule(&ch, "limit", "22", "tcp", "").is_err());
        assert_eq!(crate::sys::manage::fw_fields(&r.text), Some(("allow".into(), "8080".into(), "tcp".into(), "10.0.0.0/8".into())));
        let inc = include_text(&[r]);
        assert!(inc.lines().last().unwrap().starts_with("insert rule inet filter input ip saddr"));
    }

    /// iptables rules: both families for no source, tcp and udp for any, and our rules read back
    /// from -S output with the same specification for -D; foreign chains are found.
    #[test]
    fn iptables() {
        let c = ctx(&[("ip6tables -S", 0, "")]);
        let r = ipt_rule(&c, "allow", "8080", "any", "").unwrap();
        assert_eq!(r.add.len(), 4);
        assert_eq!(r.add[0].join(" "), "iptables -I INPUT -p tcp --dport 8080 -m comment --comment ctrlpanel: allow 8080 -j ACCEPT");
        assert_eq!(r.del[3][0], "ip6tables");
        let v4 = ipt_rule(&c, "deny", "22", "tcp", "192.0.2.7").unwrap();
        assert_eq!(v4.add.len(), 1);
        let out = "-P INPUT DROP\n-N DOCKER-USER\n-N f2b-sshd\n-A INPUT -p tcp -m tcp --dport 8080 -m comment --comment \"ctrlpanel: allow 8080/tcp\" -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n";
        let rs = ipt_rules("iptables", out);
        assert_eq!(rs.len(), 1);
        assert_eq!(rs[0].text, "allow 8080/tcp");
        assert_eq!(rs[0].del[0].join(" "), "iptables -D INPUT -p tcp -m tcp --dport 8080 -m comment --comment ctrlpanel: allow 8080/tcp -j ACCEPT");
        assert_eq!(foreign_chains(out), vec!["DOCKER-USER".to_string(), "f2b-sshd".into()]);
    }
}
