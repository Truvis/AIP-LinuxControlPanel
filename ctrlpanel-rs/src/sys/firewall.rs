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
    /// The interface name it matches, a trailing * included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iifname: Option<String>,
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

/// The interface a rule's `iifname` match names, if it has one.
fn iifname_of(expr: &[Value]) -> Option<String> {
    expr.iter().filter_map(|e| e.get("match")).find(|m| m.pointer("/left/meta/key").and_then(Value::as_str) == Some("iifname"))?.get("right")?.as_str().map(str::to_string)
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
            set.rules.push(NftRule { family, table, chain, handle: r.get("handle").and_then(Value::as_u64).unwrap_or(0), comment: r.get("comment").and_then(Value::as_str).map(str::to_string), iifname: iifname_of(&expr) });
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
    for (on, unit) in [(ufw_active, "ufw.service"), (firewalld_running, "firewalld.service")] {
        if on && st.services.iter().any(|s| s.starts_with(&format!("{unit}: disabled"))) {
            st.warnings.push(format!("{unit} doesn't start at boot: the firewall is gone after a restart (systemctl enable {unit})"));
        }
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
/// only characters a single-quoted shell word and nft's quoted string take as they are. The rule
/// is made again from it, so every character an interface may have (fw_iface_check: eth+, ppp*)
/// has to be kept.
fn comment_of(text: &str) -> String {
    format!("{TAG}{text}").chars().filter(|c| c.is_ascii_alphanumeric() || " .:/-_,+*@".contains(*c)).take(120).collect()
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
        .filter_map(|r| Some((r.comment.as_deref()?.strip_prefix(TAG)?.to_string(), r.iifname.clone())))
        .filter_map(|(text, iifname)| {
            let (action, port, proto, from) = crate::sys::manage::fw_fields(&text)?;
            let mut iface = crate::sys::manage::fw_iface(&text).unwrap_or_default();
            // an older ctrlpanel left the + of ppp+ out of the comment: the rule itself has it
            if !iface.is_empty() && !iface.ends_with(['+', '*']) && iifname.as_deref() == Some(format!("{iface}*").as_str()) {
                iface.push('+');
            }
            let mut r = nft_rule_on(chain, &action, &port, &proto, if from == "any" { "" } else { &from }, &iface).ok()?;
            // found again by the comment it has now, not the one it would get today
            let live = comment_of(&text);
            if live == format!("{TAG}{text}") {
                r.del = vec![nft_delete(chain, &live)];
            }
            Some(r)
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

/// The include file's lines for our rules, given in the chain's order (the first checked first):
/// each rule's add command, as nft reads it from a file (`insert rule ...`). An insert puts its
/// rule at the top, above the ones before it in the file, so the last rule is written first: the
/// chain comes out of a reload in the order it had.
pub fn include_text(rules: &[Rule]) -> String {
    let mut s = String::from("# ctrlpanel's own firewall rules, loaded last by the main nftables configuration.\n# Written by ctrlpanel: change them with ctrlpanel (Network > Rules) or by hand, then nft -c -f to check.\n");
    for r in rules.iter().rev() {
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

/// One command of a change to the rules, and the one that takes it back. Undos run last to first,
/// so each is written for the rules as they are right after its own command.
type Cmd = (Vec<String>, Vec<String>);

/// A change to the rules: its commands, the rules that were there already (nothing is run for
/// them, and nothing may take them away on a rollback), and what the preview says about it.
#[derive(Debug, Default)]
pub(crate) struct Change {
    pub(crate) cmds: Vec<Cmd>,
    pub(crate) there: Vec<String>,
    pub(crate) notes: Vec<String>,
}

/// `at`, which adds a rule at its place, or `plain`, which adds it where the tool puts a new one,
/// when the tool refuses the place: by the time an undo runs there may be fewer rules.
pub(crate) fn placed(at: &[String], plain: &[String]) -> Vec<String> {
    crate::engine::owned(&["sh", "-c", &format!("{} 2>/dev/null || {}", crate::sys::keep::line(at), crate::sys::keep::line(plain))])
}

/// `argv` with `words` put in at `i`.
fn with_words(argv: &[String], i: usize, words: &[&str]) -> Vec<String> {
    let mut v = argv.to_vec();
    v.splice(i..i, words.iter().map(|w| w.to_string()));
    v
}

/// The number and the protocol of a service name, as ufw looks it up in /etc/services: any when
/// it is there for both tcp and udp.
fn service_port(ctx: &Ctx, name: &str) -> Option<(String, &'static str)> {
    let text = ctx.file("/etc/services")?;
    let (mut port, mut tcp, mut udp) = (None, false, false);
    for l in text.lines() {
        let w: Vec<&str> = l.split('#').next().unwrap_or("").split_whitespace().collect();
        let Some((num, proto)) = w.get(1).and_then(|p| p.split_once('/')) else { continue };
        if w[0] == name || w[2..].contains(&name) {
            port.get_or_insert_with(|| num.to_string());
            tcp |= proto == "tcp";
            udp |= proto == "udp";
        }
    }
    Some((port?, if tcp == udp { "any" } else if tcp { "tcp" } else { "udp" }))
}

/// A ufw rule taken apart: as `ufw show added` prints one, or as it was typed.
#[derive(Debug, Default)]
struct UfwRule {
    route: bool,
    action: String,
    /// in or out (a route rule: in).
    dir: String,
    /// The interfaces after `in on` and `out on`.
    ifs: [String; 2],
    /// log or log-all.
    log: String,
    /// From and to: the address (any for none), `port` or `app`, and which.
    addr: [String; 2],
    what: [&'static str; 2],
    port: [String; 2],
    proto: String,
    comment: String,
}

impl UfwRule {
    fn parse(ctx: &Ctx, text: &str) -> UfwRule {
        let words = shell_words(text);
        let mut w = words.iter().map(String::as_str).peekable();
        let mut r = UfwRule { route: w.next_if_eq(&"route").is_some(), dir: "in".into(), addr: ["any".into(), "any".into()], proto: "any".into(), ..Default::default() };
        r.action = w.next().unwrap_or("").to_string();
        let mut end = 1;
        while let Some(x) = w.next() {
            match x {
                "in" | "out" => {
                    if w.next_if_eq(&"on").is_some() {
                        r.ifs[usize::from(x == "out")] = w.next().unwrap_or("").to_string();
                    }
                    if !r.route {
                        r.dir = x.to_string();
                    }
                }
                "log" | "log-all" => r.log = x.to_string(),
                "comment" => r.comment = w.next().unwrap_or("").to_string(),
                "from" | "to" => {
                    end = usize::from(x == "to");
                    r.addr[end] = network(w.next().unwrap_or("any"));
                }
                "proto" => r.proto = w.next().unwrap_or("any").to_string(),
                // `app NAME`, `port P`, or the short form: P, P/PROTO, a service or an application
                x => {
                    let p = if matches!(x, "port" | "app") { w.next().unwrap_or("any") } else { x };
                    let (num, proto) = p.split_once('/').map_or((p, None), |(a, b)| (a, Some(b)));
                    let (what, port, proto) = if x == "app" {
                        ("app", p.to_string(), None)
                    } else if num.starts_with(|c: char| c.is_ascii_digit()) {
                        let mut list: Vec<&str> = num.split(',').collect();
                        list.sort_unstable();
                        ("port", list.join(","), proto)
                    } else if let Some((n, pr)) = service_port(ctx, num) {
                        ("port", n, proto.or((r.proto == "any").then_some(pr)))
                    } else {
                        ("app", p.to_string(), None)
                    };
                    (r.what[end], r.port[end]) = (what, port);
                    if let Some(proto) = proto {
                        r.proto = proto.to_string();
                    }
                }
            }
        }
        r
    }

    /// What it applies to: all of it but the action, the logging and the comment. ufw keeps one rule
    /// for each: `ufw allow 22/tcp` over `limit 22/tcp comment 'SSH'` replaces that rule where it
    /// stands ("Rule updated"), and `ufw delete allow 22/tcp` then leaves none (UFWRule.match in its
    /// common.py).
    fn applies_to(&self) -> String {
        format!("{} {} {:?} {:?} {:?} {:?} {}", self.route, self.dir, self.ifs, self.addr, self.what, self.port, self.proto)
    }

    /// Whether it names an address of the IPv6 (or IPv4) family: it is then a rule of that one only.
    fn names(&self, v6: bool) -> bool {
        self.addr.iter().any(|a| a.split('/').next().is_some_and(|a| if v6 { a.parse::<std::net::Ipv6Addr>().is_ok() } else { a.parse::<std::net::Ipv4Addr>().is_ok() }))
    }

    /// The command that adds the IPv6 (or IPv4) half of a rule of both families. ufw keeps the
    /// halves as two rules, and `ufw show added` prints them as the one they came from.
    fn half(&self, v6: bool) -> Vec<String> {
        let mut v = vec!["ufw"];
        if self.route {
            v.push("route");
        }
        v.push(&self.action);
        for (dir, i) in ["in", "out"].iter().zip(&self.ifs) {
            if !i.is_empty() {
                v.extend([dir, "on", i]);
            } else if *dir == "out" && self.dir == "out" {
                v.push(dir);
            }
        }
        if !self.log.is_empty() {
            v.push(&self.log);
        }
        for (n, end) in ["from", "to"].into_iter().enumerate() {
            let any = if n == 1 { "any" } else if v6 { "::/0" } else { "0.0.0.0/0" };
            if n == 0 || !self.port[n].is_empty() {
                v.extend([end, any]);
            }
            if !self.port[n].is_empty() {
                v.extend([self.what[n], &self.port[n]]);
            }
        }
        if self.proto != "any" {
            v.extend(["proto", &self.proto]);
        }
        if !self.comment.is_empty() {
            v.extend(["comment", &self.comment]);
        }
        crate::engine::owned(&v)
    }
}

/// An address or a network as ufw writes it: no /32 or /128, and an IPv4 network without host
/// bits. Anything else as it is.
fn network(a: &str) -> String {
    use std::net::IpAddr;
    let (ip, p) = a.split_once('/').unwrap_or((a, ""));
    match (ip.parse::<IpAddr>(), p.parse::<u32>()) {
        (Ok(IpAddr::V4(i)), Ok(p)) if p < 32 => format!("{}/{p}", std::net::Ipv4Addr::from(u32::from(i) & (u32::MAX.checked_shl(32 - p).unwrap_or(0)))),
        (Ok(IpAddr::V6(i)), Ok(p)) if p < 128 => format!("{i}/{p}"),
        (Ok(i), _) => i.to_string(),
        _ => a.to_string(),
    }
}

/// ufw's rules as its files keep them, IPv4's (user.rules) and IPv6's (user6.rules), one `### tuple
/// ###` line each: for every line, which of the rules of `ufw show added` it belongs to. That
/// listing has a rule of both families once, and an app profile of several port lists once.
/// `ufw insert` counts these lines (see [`UfwPlace::put`]). None when they don't add up to the `n` rules listed.
fn ufw_lists(ctx: &Ctx, n: usize) -> Option<[Vec<usize>; 2]> {
    let mut seen: Vec<Vec<String>> = Vec::new();
    let lists = ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"].map(|f| {
        let text = ctx.file(f).unwrap_or_default();
        text.lines()
            .filter_map(|l| l.strip_prefix("### tuple ### "))
            .map(|l| {
                // ACTION PROTO DPORT DST SPORT SRC [DAPP SAPP] DIRECTION [comment=HEX]
                let mut t: Vec<String> = l.split_whitespace().map(|w| if w == "::/0" { "0.0.0.0/0".to_string() } else { w.to_string() }).collect();
                if t.iter().filter(|w| !w.starts_with("comment=")).count() >= 8 {
                    t[1].clear();
                    for (app, port) in [(6, 2), (7, 4)] {
                        if t[app] != "-" {
                            t[port].clear();
                        }
                    }
                }
                seen.iter().position(|x| *x == t).unwrap_or_else(|| {
                    seen.push(t);
                    seen.len() - 1
                })
            })
            .collect::<Vec<usize>>()
    });
    (seen.len() == n).then_some(lists)
}

/// The command that adds a rule (or a half of one) at its place, and the plain one, which adds it
/// last; the same twice when last is its place.
type AtPlace = (Vec<String>, Vec<String>);

/// Where a rule taken out of ufw's lists stood: its line in each, and the lists without it.
struct UfwPlace {
    at: [Option<usize>; 2],
    lists: [Vec<usize>; 2],
}

impl UfwPlace {
    /// Take rule `id` out of the lists.
    fn take(lists: &mut [Vec<usize>; 2], id: usize) -> UfwPlace {
        let at = [0, 1].map(|f| lists[f].iter().position(|x| *x == id));
        lists.iter_mut().for_each(|l| l.retain(|x| *x != id));
        UfwPlace { at, lists: lists.clone() }
    }

    /// The commands that put `rule` there, and whether all of it goes to its place. `back`: it is the rule that was there, and comes back
    /// only in the families it had.
    ///
    /// `ufw insert N` places a rule of both families by its IPv4 half; the IPv6 one goes before the
    /// twin of the IPv4 rule that follows, or last where that rule has none. Where this isn't its
    /// place, the halves go in one by one (IPv6's first: its number counts IPv4's rules too).
    fn put(&self, rule: &Rule, r: &UfwRule, back: bool) -> (Vec<AtPlace>, bool) {
        let [v4, v6] = &self.lists;
        // ufw takes a number up to how many rules a list has, an app profile counted once, but then
        // counts its lines: below a profile of several port lists the last places can't be named
        let count = |l: &[usize]| l.iter().collect::<BTreeSet<_>>().len();
        let at = |f: usize, add: Vec<String>| {
            let Some(p) = self.at[f] else { return ((add.clone(), add), false) };
            if p == self.lists[f].len() {
                return ((add.clone(), add), true);
            }
            if p >= count(&self.lists[f]) {
                return ((add.clone(), add), false);
            }
            let n = if f == 1 { count(v4) + p + 1 } else { p + 1 };
            ((with_words(&add, if r.route { 2 } else { 1 }, &["insert", &n.to_string()]), add), true)
        };
        let whole = |f: usize| {
            let (cmd, placed) = at(f, rule.add[0].clone());
            (vec![cmd], placed)
        };
        if r.names(true) {
            return whole(1);
        }
        if r.names(false) || (v6.is_empty() && self.at[1].is_none()) {
            return whole(0);
        }
        // the IPv6 half's place is found by numbers that count such a profile twice
        let twice = |p: usize| (1..p).any(|i| v4[..i].contains(&v4[i]));
        if let [Some(p), Some(q)] = self.at
            && v4.get(p) == v6.get(q)
            && !twice(p)
        {
            return whole(0);
        }
        let halves: Vec<_> = [1, 0].into_iter().filter(|f| self.at[*f].is_some() || !back).map(|f| at(f, r.half(f == 1))).collect();
        let placed = halves.iter().all(|h| h.1);
        (halves.into_iter().map(|h| h.0).collect(), placed)
    }
}

/// A change to ufw's rules, given the ones it has (`ufw show added`). A rule that would replace one
/// (see [`UfwRule::applies_to`]) is undone by adding that one again, which puts it back in the same
/// place; a deleted one goes back to its place, and an edited one (`edit`: the one in `old` becomes
/// the one in `new`) keeps it.
pub(crate) fn ufw_change(ctx: &Ctx, have: &[Rule], old: &[Rule], new: &[Rule], edit: bool) -> Result<Change, String> {
    use crate::sys::{keep, manage::ufw_delete};
    let mut c = Change::default();
    let applies: Vec<String> = have.iter().map(|r| UfwRule::parse(ctx, &r.text).applies_to()).collect();
    if edit && UfwRule::parse(ctx, &old[0].text).applies_to() == UfwRule::parse(ctx, &new[0].text).applies_to() {
        c.cmds.push((new[0].add[0].clone(), old[0].add[0].clone()));
        return Ok(c);
    }
    let mut lists = ufw_lists(ctx, have.len());
    let mut left: Vec<usize> = (0..have.len()).collect();
    let mut place = None;
    for o in old {
        let id = have.iter().position(|h| h.text == o.text);
        if id.is_none() && !have.is_empty() {
            continue; // gone already: an undo would add it
        }
        place = id.and_then(|id| {
            left.retain(|x| *x != id);
            lists.as_mut().map(|l| UfwPlace::take(l, id))
        });
        let (cmds, exact) = place.as_ref().map_or_else(Default::default, |p| p.put(o, &UfwRule::parse(ctx, &o.text), true));
        let back = match cmds {
            v if v.iter().any(|(at, plain)| at != plain) || v.len() > 1 => {
                let each: Vec<String> = v.iter().map(|(at, plain)| if at == plain { keep::line(plain) } else { format!("{{ {} 2>/dev/null || {}; }}", keep::line(at), keep::line(plain)) }).collect();
                crate::engine::owned(&["sh", "-c", &each.join(" && ")])
            }
            _ => o.add[0].clone(),
        };
        if !exact {
            c.notes.push(format!("a rollback may put {} last, not in its place: check the order then with ufw status numbered", o.text));
        }
        c.cmds.push((o.del[0].clone(), back));
    }
    for n in new {
        let r = UfwRule::parse(ctx, &n.text);
        match left.iter().find(|i| applies[**i] == r.applies_to()).map(|i| &have[*i]) {
            Some(h) if UfwRule::parse(ctx, &h.text).action == r.action => c.there.push(h.text.clone()),
            Some(h) if edit => return Err(format!("ufw already has {} for the same traffic: change that rule, or delete it first", h.text)),
            Some(h) => {
                c.cmds.push((n.add[0].clone(), h.add[0].clone()));
                c.notes.push(format!("ufw keeps one rule for the same traffic: {} takes the place of {} (a rollback puts it back)", n.text, h.text));
            }
            None if edit => {
                let (cmds, placed) = place.as_ref().map_or_else(|| (vec![(n.add[0].clone(), n.add[0].clone())], false), |p| p.put(n, &r, false));
                c.cmds.extend(cmds.into_iter().map(|(at, plain)| (at, ufw_delete(&plain))));
                if !placed {
                    c.notes.push(format!("{} (or its IPv6 half) goes last, not in the old rule's place: check the order with ufw status numbered", n.text));
                }
            }
            None => c.cmds.push((n.add[0].clone(), n.del[0].clone())),
        }
    }
    Ok(c)
}

/// The ports of a firewall-cmd `--add-port=LOW[-HIGH]/PROTOCOL`: (low, high, protocol).
fn port_arg(argv: &[String]) -> Option<(u16, u16, &str)> {
    let (range, proto) = argv.last()?.strip_prefix("--add-port=")?.split_once('/')?;
    let (lo, hi) = range.split_once('-').unwrap_or((range, range));
    Some((lo.parse().ok()?, hi.parse().ok()?, proto))
}

/// A change to firewalld's rules in the default zone. A rule is several commands (now and
/// permanent, tcp and udp), and firewall-cmd says success for one that changes nothing
/// (ALREADY_ENABLED), so only what isn't there is added: its undo would take away what was.
fn firewalld_change(ctx: &Ctx, old: &[Rule], new: &[Rule]) -> Change {
    let mut c = Change::default();
    // the add commands of what each configuration has; None when it can't be read
    let list = |permanent: bool| -> Option<Vec<Vec<String>>> {
        let q = |what: &str| if permanent { ctx.cmd(&["firewall-cmd", "--permanent", what]) } else { ctx.cmd(&["firewall-cmd", what]) };
        let ports = q("--list-ports");
        let rules = crate::sys::manage::firewalld_rules(&ports.out, &q("--list-services").out, &q("--list-rich-rules").out);
        ports.ok().then(|| rules.into_iter().map(|r| r.add[usize::from(permanent)].clone()).collect())
    };
    let mut have = [list(false), list(true)];
    let which = |add: &[String]| usize::from(add.iter().any(|a| a == "--permanent"));
    let covers = |list: &[Vec<String>], add: &[String]| list.iter().any(|h| h == add || port_arg(h).zip(port_arg(add)).is_some_and(|(h, a)| h.2 == a.2 && h.0 <= a.0 && a.1 <= h.1));
    for o in old {
        for (del, add) in o.del.iter().zip(&o.add) {
            let there = &mut have[which(add)];
            // what the new rule has too stays, with no moment without it
            if new.iter().any(|n| n.add.contains(add)) || there.as_ref().is_some_and(|l| !covers(l, add)) {
                continue;
            }
            c.cmds.push((del.clone(), add.clone()));
            there.iter_mut().for_each(|l| l.retain(|h| h != add));
        }
    }
    for n in new {
        let before = c.cmds.len();
        for (add, del) in n.add.iter().zip(&n.del) {
            let there = have[which(add)].get_or_insert_with(Vec::new);
            if covers(there, add) {
                continue;
            }
            // firewalld joins overlapping ranges: taking the new one away again would cut a piece
            // out of the old one, so that is added again after it
            if let Some((lo, hi, proto)) = port_arg(add) {
                for h in there.iter().filter(|h| port_arg(h).is_some_and(|h| h.2 == proto && h.0 <= hi && lo <= h.1)) {
                    c.cmds.push((vec!["true".into()], h.clone()));
                }
            }
            c.cmds.push((add.clone(), del.clone()));
            there.push(add.clone());
        }
        if c.cmds.len() == before {
            c.there.push(n.text.clone());
        }
    }
    c
}

/// A change to our iptables rules: a new rule goes to the top of INPUT, an edited one where the old
/// one was, and an undo puts a deleted one back at its line.
fn ipt_change(ctx: &Ctx, have: &[Rule], old: &[Rule], new: &[Rule], edit: bool) -> Change {
    let mut c = Change::default();
    // INPUT's rules in each tool, the first checked first, as -S writes them after "-A "
    let mut lines: std::collections::BTreeMap<String, Vec<Vec<String>>> = ["iptables", "ip6tables"].map(|b| (b.to_string(), ctx.cmd(&[b, "-S", "INPUT"]).out.lines().filter_map(|l| l.trim().strip_prefix("-A ")).map(shell_words).collect())).into();
    let mut at: std::collections::BTreeMap<String, usize> = Default::default();
    let insert = |add: &[String], i: usize| if i == 0 { add.to_vec() } else { with_words(add, 3, &[&(i + 1).to_string()]) };
    for o in old {
        for (del, add) in o.del.iter().zip(&o.add) {
            let list = lines.entry(del[0].clone()).or_default();
            let i = list.iter().position(|l| *l == del[2..]);
            if let Some(i) = i {
                list.remove(i);
                at.entry(del[0].clone()).or_insert(i);
            }
            c.cmds.push((del.clone(), match i.unwrap_or(0) { 0 => add.clone(), i => placed(&insert(add, i), add) }));
        }
    }
    for n in new {
        if have.iter().any(|h| h.text == n.text) {
            c.there.push(n.text.clone());
            continue;
        }
        for (add, del) in n.add.iter().zip(&n.del) {
            let i = if edit { at.get(&add[0]).copied().unwrap_or(0) } else { 0 };
            c.cmds.push((insert(add, i), del.clone()));
        }
    }
    c
}

/// The same for our rules in the nftables chain `chain`; and the chain's own rules of ours after
/// it, the first checked first, for the include file.
fn nft_change(st: &State, chain: &(String, String, String), old: &[Rule], new: &[Rule], edit: bool) -> (Change, Vec<Rule>) {
    let mut c = Change::default();
    let mut ours = nft_rules(st);
    // each rule of the chain by the command that would delete it (ours are found by their comment)
    let mut lines: Vec<Vec<String>> = st.ruleset.iter().flat_map(|rs| &rs.rules).filter(|r| (&r.family, &r.table, &r.chain) == (&chain.0, &chain.1, &chain.2)).map(|r| nft_delete(chain, r.comment.as_deref().unwrap_or(""))).collect();
    // `insert rule ... index N` goes before the rule numbered N from 0; past the last, `add` appends
    let insert = |add: &[String], i: usize, len: usize| match i {
        0 => add.to_vec(),
        i if i < len => with_words(add, 6, &["index", &i.to_string()]),
        _ => with_words(&add[2..], 0, &["nft", "add"]),
    };
    let (mut at, mut slot) = (0, 0);
    for o in old {
        let i = lines.iter().position(|l| *l == o.del[0]);
        lines.retain(|l| *l != o.del[0]);
        at = i.unwrap_or(0);
        slot = ours.iter().position(|r| r.text == o.text).unwrap_or(0);
        ours.retain(|r| r.text != o.text);
        c.cmds.push((o.del[0].clone(), if at == 0 { o.add[0].clone() } else { placed(&insert(&o.add[0], at, lines.len()), &o.add[0]) }));
    }
    if !edit {
        (at, slot) = (0, 0);
    }
    for n in new {
        if ours.iter().any(|r| r.text == n.text) {
            c.there.push(n.text.clone());
            continue;
        }
        c.cmds.push((insert(&n.add[0], at, lines.len()), n.del[0].clone()));
        ours.insert(slot, n.clone());
    }
    (c, ours)
}

/// The files a plan's steps write, for the keep timer to put back: all of them, or a file the
/// timer removes stays named in a configuration it left as the change made it.
pub(crate) fn touched(ctx: &Ctx, steps: &[Step]) -> Vec<crate::sys::keep::Touched> {
    steps
        .iter()
        .filter_map(|s| match s {
            Step::Write { path, content, .. } => Some(crate::sys::keep::Touched { path: path.clone(), new: Some(content.clone()), existed: ctx.exists(path) }),
            _ => None,
        })
        .collect()
}

/// Delete the `old` rules and add the `new` ones as one change behind one keep timer (a system
/// profile adds several at once), titled `title` or after the rules. A rule that is there already
/// is left alone, and so stays when the change is undone.
pub fn batch_plan(ctx: &Ctx, st: &State, old: &[Rule], new: &[Rule], title: Option<String>, systemd: bool) -> Result<Plan, String> {
    use crate::sys::keep;
    let tool = rule_tool(ctx, st)?;
    if old.is_empty() && new.is_empty() {
        return Err("nothing to change".into());
    }
    // one rule becomes another, at the same place; a preset or a profile names its own change
    let edit = title.is_none() && old.len() == 1 && new.len() == 1;
    let texts = |v: &[Rule]| v.iter().map(|r| r.text.clone()).collect::<Vec<_>>().join(", ");
    // ufw's and firewalld's rules are theirs, and named as they name them
    let with = if matches!(tool, "nftables" | "iptables") { format!(" ({tool})") } else { String::new() };
    let title = title.unwrap_or_else(|| match (old.is_empty(), new.is_empty()) {
        (false, false) => format!("Change the firewall rule {} to {}", texts(old), texts(new)),
        (true, false) => format!("Add the firewall rule {}{with}", texts(new)),
        _ => format!("Delete the firewall rule {}{with}", texts(old)),
    });
    let what = format!("the firewall rule change ({})", if new.is_empty() { texts(old) } else { texts(new) });
    let mut ours = Vec::new();
    let change = match tool {
        "ufw" => ufw_change(ctx, &rules(ctx, st)?.1, old, new, edit)?,
        "nftables" => {
            let (c, after) = nft_change(st, st.input.as_ref().ok_or("no input chain of your own")?, old, new, edit);
            ours = after;
            c
        }
        "iptables" => ipt_change(ctx, &rules(ctx, st)?.1, old, new, edit),
        _ => firewalld_change(ctx, old, new),
    };
    if change.cmds.is_empty() || (edit && !change.there.is_empty()) {
        return Err(if change.there.is_empty() { "nothing to change".into() } else { format!("{tool} already has {}", change.there.join(", ")) });
    }
    let mut plan = Plan::new(title, "firewall");
    // the live change, each command undone by its opposite; the keep timer runs the same undos in
    // the same order, last to first
    let mut revert: Vec<String> = change.cmds.iter().rev().map(|(_, back)| keep::line(back)).collect();
    for (go, back) in change.cmds {
        plan.steps.push(Step::Run { argv: go, undo: Some(back) });
    }
    plan.notes.extend(change.notes);
    if !change.there.is_empty() {
        plan.notes.push(format!("there already, so left as they are: {}", change.there.join(", ")));
    }
    match tool {
        "nftables" => {
            let chain = st.input.clone().ok_or("no input chain of your own")?;
            // a rule with an address is of that family anyway
            if chain.0 != "inet" && new.iter().any(|r| !r.text.contains(" from ")) {
                let (this, other) = if chain.0 == "ip" { ("IPv4", "IPv6") } else { ("IPv6", "IPv4") };
                plan.notes.push(format!("{this} only: {} {} {} doesn't see {other}, which needs the same rule in its own chain (or one inet chain for both)", chain.0, chain.1, chain.2));
            }
            match nft_persist(ctx, &chain, &ours) {
                Ok(steps) => {
                    let touched = touched(ctx, &steps);
                    plan.steps.extend(steps);
                    keep::files(&mut plan, "firewall", &touched, &revert, &what, systemd);
                    plan.notes.push(if st.services.iter().any(|s| s.starts_with("nftables.service: disabled")) {
                        format!("written to {NFT_INCLUDE}, but nothing loads it at boot: nftables.service is disabled (systemctl enable nftables.service)")
                    } else {
                        format!("kept across reboots in {NFT_INCLUDE}, which {} loads last", nft_main_conf(ctx.family))
                    });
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

        // on, but only until the next restart
        for (state_of, warned) in [("disabled\n", true), ("enabled\n", false)] {
            let s = state(&ctx(&[("firewall-cmd --state", 0, "running"), ("nft -j list ruleset", 0, FIREWALLD), ("systemctl is-enabled firewalld.service", 0, state_of), ("systemctl is-active firewalld.service", 0, "active\n")]));
            assert_eq!(s.warnings.iter().any(|w| w.contains("gone after a restart")), warned, "{:?}", s.warnings);
        }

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

    /// A context with these files as well as the scripted commands.
    fn ctx_with(tag: &str, files: &[(&str, &str)], cmds: &[(&str, i32, &str)]) -> Ctx {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-fw-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = crate::fsys::Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        Ctx::fake(root, Family::Debian, cmds)
    }

    /// Each command of a plan that changes the rules, and its undo.
    fn cmds(p: &Plan) -> Vec<(String, String)> {
        p.steps.iter().filter_map(|s| if let Step::Run { argv, undo } = s { Some((argv.join(" "), undo.clone().unwrap_or_default().join(" "))) } else { None }).filter(|(a, u)| !a.starts_with("cp ") && !u.contains("systemctl stop")).collect()
    }

    /// The keep timer's script.
    fn timer(p: &Plan) -> String {
        p.steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last().cloned() } else { None }).unwrap_or_default()
    }

    const UFW_ADDED: &str = "Added user rules (see 'ufw status' for running firewall):\nufw limit 22/tcp comment 'SSH'\nufw allow 8080/tcp\nufw deny from 203.0.113.0/24 to any port 443 proto tcp\nufw allow 443/tcp\n";
    const UFW_V4: &str = "*filter\n### RULES ###\n\n### tuple ### limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=535348\n-A ufw-user-input -p tcp --dport 22 -j ufw-user-limit-accept\n\n### tuple ### allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in\n\n### tuple ### deny tcp 443 0.0.0.0/0 any 203.0.113.0/24 in\n\n### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in\n";
    const UFW_V6: &str = "### tuple ### limit tcp 22 ::/0 any ::/0 in comment=535348\n### tuple ### allow tcp 8080 ::/0 any ::/0 in\n### tuple ### allow tcp 443 ::/0 any ::/0 in\n";

    /// ufw replaces a rule for the same traffic, and `ufw delete` of the new one leaves none: the undo
    /// and the keep timer put the old rule back. (They deleted the only rule for SSH.) A rule that is
    /// there but for its comment is refused; one named by its service is the same rule.
    #[test]
    fn ufw_replaced_rules_come_back() {
        let c = ctx_with("ufw-replaced", &[("/etc/services", "ssh\t22/tcp\t# SSH\ndomain 53/tcp\ndomain 53/udp\n")], &[("ufw show added", 0, UFW_ADDED)]);
        let st = State { manager: Manager::Ufw, ..Default::default() };
        let ssh = "ufw limit 22/tcp comment SSH";
        for (action, port) in [("allow", "22"), ("deny", "22"), ("allow", "ssh")] {
            let p = rule_plan(&c, &st, &rule(&c, &st, action, port, if port == "22" { "tcp" } else { "any" }, "any").unwrap(), true, true).unwrap();
            let v = cmds(&p);
            assert_eq!((v.len(), v[0].1.as_str()), (1, ssh), "{action} {port}: {v:?}");
            assert_eq!(timer(&p), ssh);
            assert!(p.notes.iter().any(|n| n.contains("takes the place of limit 22/tcp")), "{:?}", p.notes);
        }
        let same = rule(&c, &st, "limit", "22", "tcp", "any").unwrap();
        assert_eq!(rule_plan(&c, &st, &same, true, true).unwrap_err(), "ufw already has limit 22/tcp comment 'SSH'");
        // editing 8080 into SSH's rule: refused; SSH's own rule, limit to allow: in place
        let have = rules(&c, &st).unwrap().1;
        let allow = rule(&c, &st, "allow", "22", "tcp", "any").unwrap();
        assert!(replace_plan(&c, &st, &have[1], &allow, true).unwrap_err().contains("already has limit 22/tcp"));
        assert_eq!(cmds(&replace_plan(&c, &st, &have[0], &allow, true).unwrap()), [("ufw allow 22/tcp".to_string(), ssh.to_string())]);
        // several at once (a profile): what is there already is left alone, by a rollback too
        let p = batch_plan(&c, &st, &[], &[same, rule(&c, &st, "allow", "25", "tcp", "any").unwrap()], Some("t".into()), true).unwrap();
        assert_eq!(cmds(&p), [("ufw allow 25/tcp".to_string(), "ufw delete allow 25/tcp".to_string())]);
        assert!(p.notes.iter().any(|n| n.starts_with("there already") && n.contains("limit 22/tcp")), "{:?}", p.notes);
        // the same traffic, however it is written
        let same = |a: &str, b: &str| UfwRule::parse(&c, a).applies_to() == UfwRule::parse(&c, b).applies_to();
        assert!(same("allow 53", "deny to any port domain") && same("allow 443,80/tcp", "deny proto tcp to any port 80,443") && same("allow in 25", "reject log 25"));
        assert!(same("allow from 10.1.2.3/8", "deny from 10.0.0.0/8") && same("allow from 10.0.0.1/32", "deny from 10.0.0.1"));
        assert!(!same("allow 53", "allow 53/tcp") && !same("allow in on eth0 to any port 53", "allow 53") && !same("allow 53", "route allow 53") && !same("allow 53", "allow out 53"));
    }

    /// ufw's order: a deleted rule goes back to its place, an edited one keeps it (they went last,
    /// behind an allow that then won). In IPv6's list too, where `ufw insert` alone would misplace it.
    #[test]
    fn ufw_rules_keep_their_place() {
        let st = State { manager: Manager::Ufw, ..Default::default() };
        let v4 = ctx_with("ufw-place4", &[("/etc/ufw/user.rules", UFW_V4), ("/etc/ufw/user6.rules", "")], &[("ufw show added", 0, UFW_ADDED)]);
        let have = rules(&v4, &st).unwrap().1;
        let deny = "deny from 203.0.113.0/24 to any port 443 proto tcp";
        let back = format!("sh -c {{ ufw insert 3 {deny} 2>/dev/null || ufw {deny}; }}");
        let p = rule_plan(&v4, &st, &have[2], false, true).unwrap();
        assert_eq!(cmds(&p), [(format!("ufw delete {deny}"), back.clone())]);
        assert!(!p.notes.iter().any(|n| n.contains("status numbered")), "{:?}", p.notes);
        let new = rule(&v4, &st, "deny", "443", "tcp", "203.0.113.0/25").unwrap();
        let p = replace_plan(&v4, &st, &have[2], &new, true).unwrap();
        assert_eq!(cmds(&p), [(format!("ufw delete {deny}"), back), ("ufw insert 3 deny from 203.0.113.0/25 to any port 443 proto tcp".into(), "ufw delete deny from 203.0.113.0/25 to any port 443 proto tcp".into())]);
        // the timer undoes the last first
        assert!(timer(&p).starts_with("ufw delete deny from 203.0.113.0/25 "), "{}", timer(&p));
        // the last one goes last by itself
        assert_eq!(cmds(&rule_plan(&v4, &st, &have[3], false, true).unwrap())[0].1, "ufw allow 443/tcp");
        // both families: the rule after 8080 is IPv4's only, so each half is given its own number
        let v6 = ctx_with("ufw-place6", &[("/etc/ufw/user.rules", UFW_V4), ("/etc/ufw/user6.rules", UFW_V6)], &[("ufw show added", 0, UFW_ADDED)]);
        let u = &cmds(&rule_plan(&v6, &st, &have[1], false, true).unwrap())[0].1;
        assert!(u.contains("ufw insert 5 allow from ::/0 to any port 8080 proto tcp 2>/dev/null") && u.contains("ufw insert 2 allow from 0.0.0.0/0 to any port 8080 proto tcp 2>/dev/null"), "{u}");
        assert!(cmds(&rule_plan(&v6, &st, &have[0], false, true).unwrap())[0].1.contains("ufw insert 1 limit 22/tcp comment SSH 2>/dev/null"));
        // its files say something else than its listing: no place is claimed
        let odd = ctx_with("ufw-place-odd", &[("/etc/ufw/user.rules", "### tuple ### allow tcp 1 0.0.0.0/0 any 0.0.0.0/0 in\n")], &[("ufw show added", 0, UFW_ADDED)]);
        let p = rule_plan(&odd, &st, &have[2], false, true).unwrap();
        assert!(cmds(&p)[0].1 == format!("ufw {deny}") && p.notes.iter().any(|n| n.contains("ufw status numbered")), "{:?}", p.notes);
        // an app profile of two port lists is one rule and two lines
        let app = ctx_with("ufw-app", &[("/etc/ufw/user.rules", "### tuple ### allow udp 137,138 0.0.0.0/0 any 0.0.0.0/0 Samba - in\n### tuple ### allow tcp 139,445 0.0.0.0/0 any 0.0.0.0/0 Samba - in\n### tuple ### allow tcp 25 0.0.0.0/0 any 0.0.0.0/0 in\n")], &[]);
        assert_eq!(ufw_lists(&app, 2), Some([vec![0, 0, 1], vec![]]));
    }

    /// firewalld: only what a configuration doesn't have is added, so a rollback doesn't close what was
    /// open; a range joined with another is cut out of it no more; an edit leaves the shared half.
    #[test]
    fn firewalld_overlaps() {
        let st = State { manager: Manager::Firewalld, ..Default::default() };
        let c = ctx(&[("firewall-cmd --list-ports", 0, "2222/tcp 8000-8100/tcp\n"), ("firewall-cmd --permanent --list-ports", 0, "8000-8100/tcp\n")]);
        let plan = |port: &str, proto: &str| rule_plan(&c, &st, &rule(&c, &st, "allow", port, proto, "any").unwrap(), true, true);
        assert_eq!(cmds(&plan("2222", "any").unwrap()).iter().map(|x| x.1.as_str()).collect::<Vec<_>>(), ["firewall-cmd --permanent --remove-port=2222/tcp", "firewall-cmd --remove-port=2222/udp", "firewall-cmd --permanent --remove-port=2222/udp"], "2222/tcp was open now");
        assert!(plan("8080", "tcp").unwrap_err().contains("already has"), "inside the range");
        let v = cmds(&plan("8050:8200", "tcp").unwrap());
        assert_eq!(v[0], ("true".to_string(), "firewall-cmd --add-port=8000-8100/tcp".to_string()), "added again after the undo of the next one");
        assert_eq!(v[1].1, "firewall-cmd --remove-port=8050-8200/tcp");
        let have = rules(&c, &st).unwrap().1;
        let v = cmds(&replace_plan(&c, &st, &have[0], &rule(&c, &st, "allow", "2222", "any", "any").unwrap(), true).unwrap());
        assert!(!v.iter().any(|x| x.0 == "firewall-cmd --remove-port=2222/tcp"), "{v:?}");
    }

    /// A ruleset with these comments on the rules of `ip`/`inet` filter input, first to last.
    fn nft_ctx(tag: &str, family: &str, rules: &[(&str, &str)]) -> Ctx {
        let rules: String = rules.iter().enumerate().map(|(i, (c, ifname))| format!(r#", {{"rule": {{"family": "{family}", "table": "filter", "chain": "input", "handle": {}, "comment": "{c}", "expr": [{{"match": {{"op": "==", "left": {{"meta": {{"key": "iifname"}}}}, "right": "{ifname}"}}}}, {{"accept": null}}]}}}}"#, i + 2)).collect();
        let json = format!(r#"{{"nftables": [{{"table": {{"family": "{family}", "name": "filter", "handle": 1}}}}, {{"chain": {{"family": "{family}", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}}}{rules}]}}"#);
        ctx_with(tag, &[("/etc/nftables.conf", &format!("table {family} filter {{\n\tchain input {{ }}\n}}\n"))], &[("nft -j list ruleset", 0, &json)])
    }

    /// The include file a plan writes, without its comments.
    fn include_of(p: &Plan) -> Vec<String> {
        p.steps.iter().find_map(|s| if let Step::Write { path, content, .. } = s { (path == NFT_INCLUDE).then(|| content.lines().filter(|l| !l.starts_with('#')).map(str::to_string).collect()) } else { None }).unwrap_or_default()
    }

    /// The include file puts the rules in the order they have now: each `insert` goes above the one
    /// before it. (A reload turned the order round: a deny came out above the allow before it.) An
    /// edited rule and a deleted one that comes back keep their place.
    #[test]
    fn nft_order() {
        let c = nft_ctx("nft-order", "inet", &[("ctrlpanel: allow from 10.0.0.5 to any port 22 proto tcp", ""), ("ctrlpanel: deny from 10.0.0.0/8 to any port 22 proto tcp", ""), ("mine", "")]);
        let st = state(&c);
        let p = rule_plan(&c, &st, &rule(&c, &st, "allow", "443", "tcp", "any").unwrap(), true, true).unwrap();
        let inc = include_of(&p);
        assert!(inc.len() == 3 && inc[0].contains("10.0.0.0/8") && inc[1].contains("10.0.0.5") && inc[2].contains("443"), "{inc:?}");
        let have = rules(&c, &st).unwrap().1;
        let p = replace_plan(&c, &st, &have[1], &rule(&c, &st, "deny", "22", "tcp", "10.1.0.0/16").unwrap(), true).unwrap();
        let (inc, v) = (include_of(&p), cmds(&p));
        assert!(inc[0].contains("10.1.0.0/16") && inc[1].contains("10.0.0.5"), "{inc:?}");
        assert!(v[0].1.contains("nft insert rule inet filter input index 1 ip saddr 10.0.0.0/8") && v[0].1.contains("|| nft insert rule inet filter input ip saddr"), "{v:?}");
        assert!(v[1].0.starts_with("nft insert rule inet filter input index 1 ip saddr 10.1.0.0/16"), "{v:?}");
        assert!(replace_plan(&c, &st, &have[1], &have[0], true).unwrap_err().contains("already has"));
        // the last of the chain: past the end, `add`
        let c = nft_ctx("nft-last", "inet", &[("ctrlpanel: allow 80/tcp", ""), ("ctrlpanel: allow 22/tcp", "")]);
        let st = state(&c);
        let u = &cmds(&rule_plan(&c, &st, &rules(&c, &st).unwrap().1[1], false, true).unwrap())[0].1;
        assert!(u.starts_with("sh -c nft add rule inet filter input tcp dport 22 accept"), "{u}");
    }

    /// An interface pattern survives the comment the rule is made again from (ppp+ came back as ppp,
    /// which matches no link), also for a rule an older version wrote; an ip chain is said to be
    /// IPv4's only.
    #[test]
    fn nft_wildcards_and_families() {
        let c = nft_ctx("nft-wild", "inet", &[("ctrlpanel: allow in on wg* to any port 53", "wg*"), ("ctrlpanel: allow in on ppp to any port 22 proto tcp", "ppp*"), ("ctrlpanel: allow in on tun to any port 25 proto tcp", "tun")]);
        let st = state(&c);
        let v = nft_rules(&st);
        assert_eq!(v.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), ["allow in on wg* to any port 53", "allow in on ppp+ to any port 22 proto tcp", "allow in on tun to any port 25 proto tcp"]);
        assert!(v[1].del[0][2].contains("comment \"ctrlpanel: allow in on ppp to any"), "found by the comment it has");
        let r = rule_on(&c, &st, "allow", "8080", "tcp", "any", "eth+").unwrap();
        assert!(r.add[0].last().unwrap() == "\"ctrlpanel: allow in on eth+ to any port 8080 proto tcp\"" && r.del[0][2].contains("in on eth+ to"), "{r:?}");
        let p = rule_plan(&c, &st, &r, true, true).unwrap();
        assert!(include_of(&p).iter().any(|l| l.contains("iifname \"ppp*\"")) && !p.notes.iter().any(|n| n.contains("only:")), "{:?}", include_of(&p));
        let c = nft_ctx("nft-ip", "ip", &[]);
        let st = state(&c);
        let notes = |from: &str| rule_plan(&c, &st, &rule(&c, &st, "deny", "3306", "tcp", from).unwrap(), true, true).unwrap().notes;
        assert!(notes("any").iter().any(|n| n.starts_with("IPv4 only: ip filter input")), "{:?}", notes("any"));
        assert!(!notes("10.0.0.1").iter().any(|n| n.starts_with("IPv4 only")));
    }

    /// iptables: a deleted rule goes back to its line, an edited one keeps it.
    #[test]
    fn ipt_places() {
        let line = |spec: &str, text: &str, target: &str| format!("-A INPUT {spec} -m comment --comment \"ctrlpanel: {text}\" -j {target}\n");
        let s = format!("-P INPUT DROP\n{}{}-A INPUT -j LOG\n", line("-s 10.0.0.5/32 -p tcp -m tcp --dport 22", "allow from 10.0.0.5 to any port 22 proto tcp", "ACCEPT"), line("-s 10.0.0.0/8 -p tcp -m tcp --dport 22", "deny from 10.0.0.0/8 to any port 22 proto tcp", "DROP"));
        let c = ctx(&[("iptables -S INPUT", 0, &s), ("iptables -S", 0, &s)]);
        let st = State { manager: Manager::Iptables, ..Default::default() };
        let have = rules(&c, &st).unwrap().1;
        let u = cmds(&rule_plan(&c, &st, &have[1], false, true).unwrap())[0].1.clone();
        assert!(u.starts_with("sh -c iptables -I INPUT 2 -s 10.0.0.0/8 ") && u.contains("|| iptables -I INPUT -s 10.0.0.0/8 "), "{u}");
        assert!(cmds(&rule_plan(&c, &st, &have[0], false, true).unwrap())[0].1.starts_with("iptables -I INPUT -s 10.0.0.5/32 "));
        let p = replace_plan(&c, &st, &have[1], &rule(&c, &st, "deny", "22", "tcp", "10.1.0.0/16").unwrap(), true).unwrap();
        assert!(cmds(&p)[1].0.starts_with("iptables -I INPUT 2 -s 10.1.0.0/16 "), "{:?}", cmds(&p));
    }
}
