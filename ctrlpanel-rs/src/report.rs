// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Markdown reports: a snapshot of the machine for an audit trail, a ticket or a change review.
//! The full report holds every section; each section can also be written on its own. Tables
//! carry the details; Mermaid diagrams (which GitHub, GitLab and most Markdown viewers draw)
//! show the firewall's traffic path; bars in code blocks show usage at a glance.
//!
//! Reports only read. They can hold host names, user names, addresses and configuration, so the
//! panel writes them mode 0600 in a 0700 directory.

use std::fmt::Write as _;

pub mod process;
mod reach;

use crate::distro::{Distro, Family};
use crate::security::{self, catalog, Ctx, Status};
use crate::sys;
use crate::util::{fmt_bytes, sanitize};

/// The sections, in report order: id, title.
pub const SECTIONS: [(&str, &str); 12] = [
    ("summary", "Summary"),
    ("security", "Hardening audit"),
    ("firewall", "Firewall and exposure"),
    ("network", "Network"),
    ("users", "Accounts and access"),
    ("services", "Services"),
    ("packages", "Packages and updates"),
    ("storage", "Storage"),
    ("hardware", "Hardware health"),
    ("certificates", "TLS certificates"),
    ("modules", "Kernel modules"),
    ("tuning", "Kernel tuning"),
];

/// A Markdown table cell: one line, its pipes escaped (GitHub-flavoured Markdown shows `\|` in a
/// cell as `|`, so a command line reads as it ran), and nothing a terminal would act on.
fn cell(s: &str) -> String {
    sanitize(&s.replace(['\n', '\r', '\t'], " ")).replace('|', "\\|").trim().to_string()
}

/// A Mermaid node label: the characters Mermaid gives meaning to taken out.
fn mm(s: &str) -> String {
    sanitize(s).chars().map(|c| if "\"[]{}()<>|#;`".contains(c) { ' ' } else { c }).collect::<String>().trim().to_string()
}

/// A bar of `width` cells for `frac` (0 to 1), for code blocks.
fn bar(frac: f64, width: usize) -> String {
    let n = ((frac.clamp(0.0, 1.0) * width as f64).round() as usize).min(width);
    format!("{}{}", "█".repeat(n), "░".repeat(width - n))
}

/// A Markdown table from a header and rows.
fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let mut s = format!("| {} |\n|{}|\n", head.join(" | "), head.iter().map(|_| "---").collect::<Vec<_>>().join("|"));
    for r in rows {
        let _ = writeln!(s, "| {} |", r.iter().map(|c| cell(c)).collect::<Vec<_>>().join(" | "));
    }
    s
}

// ------------------------------------------------------------------------------- firewall

/// What the firewall lets in, as far as its front-end says.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fw {
    /// ufw, firewalld, nftables or none.
    pub tool: String,
    /// Running (None: couldn't tell).
    pub active: Option<bool>,
    /// The policy for incoming traffic no rule matches: deny, reject, drop, allow, or "".
    pub default_in: String,
    /// Rules for incoming traffic: (what, ports, protocol or "" for both, allow, from).
    pub rules: Vec<FwRule>,
    /// The firewall's state in one line, from the loaded rules (sys::firewall::State::summary).
    pub summary: String,
    /// What needs attention (two managers, rules lost at reboot, Docker bypassing ufw...).
    pub warnings: Vec<String>,
    /// Rules the tool lists that this couldn't make sense of: a port none of the others allow may be
    /// open by one of these.
    pub unread: Vec<String>,
    /// The rules the kernel has loaded, to check what the tool's list says against.
    pub loaded: reach::Loaded,
}

/// One incoming rule.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FwRule {
    /// As the tool names it (22/tcp, 80,443/tcp, OpenSSH, ssh).
    pub what: String,
    /// The ports it covers.
    pub ports: Vec<(u16, u16)>,
    /// It covers every port.
    pub any_port: bool,
    /// tcp, udp, or "" for both.
    pub proto: String,
    /// Allows (true) or denies, rejects or limits (limit counts as allow).
    pub allow: bool,
    /// Where from (Anywhere, an address, a network).
    pub from: String,
    /// What else limits it, in words: "on eth0", "to 10.0.0.5", "in zone internal (eth1)".
    pub partly: String,
}

/// "22", "80,443", "6000:6007" into port ranges.
pub(crate) fn port_ranges(s: &str) -> Vec<(u16, u16)> {
    s.split(',')
        .filter_map(|p| match p.split_once([':', '-']) {
            Some((a, b)) => Some((a.trim().parse().ok()?, b.trim().parse().ok()?)),
            None => p.trim().parse().ok().map(|n| (n, n)),
        })
        .collect()
}

/// The words in ufw's Action column for incoming traffic: (what it prints, whether it lets in).
/// LIMIT lets in, up to six connections in 30 seconds from one address (ufw(8)).
const UFW_IN: [(&str, bool); 4] = [(" ALLOW IN ", true), (" LIMIT IN ", true), (" DENY IN ", false), (" REJECT IN ", false)];

/// The same for traffic that leaves or passes through: none of it is about ports here.
const UFW_ELSEWHERE: [&str; 8] = [" ALLOW OUT ", " LIMIT OUT ", " DENY OUT ", " REJECT OUT ", " ALLOW FWD ", " LIMIT FWD ", " DENY FWD ", " REJECT FWD "];

/// `ufw status verbose`: the status line, the default policy, and the rules table (To, Action,
/// From). The action is looked for by its words: a long To takes up the space between the columns.
/// The IPv6 twin of a rule is left out, a rule for IPv6 alone isn't, and a line this can't read is
/// kept in `unread`.
pub fn parse_ufw(out: &str) -> Fw {
    let mut fw = Fw { tool: "ufw".into(), ..Fw::default() };
    let mut in_table = false;
    let mut v6 = Vec::new();
    for l in out.lines() {
        let t = l.trim();
        if let Some(st) = t.strip_prefix("Status:") {
            fw.active = Some(st.trim() == "active");
        } else if let Some(d) = t.strip_prefix("Default:") {
            fw.default_in = d.split(',').find(|p| p.contains("(incoming)")).map(|p| p.replace("(incoming)", "").trim().to_string()).unwrap_or_default();
        } else if t.starts_with("--") {
            in_table = true;
        } else if in_table && !t.is_empty() {
            let padded = format!("{t} ");
            let first = |words: &str| padded.find(words);
            let Some((at, words, allow)) = UFW_IN.iter().filter_map(|(w, allow)| first(w).map(|i| (i, *w, *allow))).min() else {
                if !UFW_ELSEWHERE.iter().any(|w| first(w).is_some()) {
                    fw.unread.push(sanitize(t));
                }
                continue;
            };
            let (to, from) = (padded[..at].trim(), &padded[at + words.len()..]);
            // "(log)" and "# comment" follow From in a column of their own
            let from = from.trim().split("  ").next().unwrap_or("").split(" (log").next().unwrap_or("").trim();
            match ufw_rule(to, allow, from) {
                Some(r) if to.contains("(v6)") || from.contains("(v6)") => v6.push(r),
                Some(r) => fw.rules.push(r),
                None => fw.unread.push(sanitize(t)),
            }
        }
    }
    for r in v6 {
        if !fw.rules.iter().any(|x| (&x.what, &x.from, x.allow, &x.proto) == (&r.what, &r.from, r.allow, &r.proto)) {
            let partly = [r.partly.as_str(), "over IPv6"].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join(", ");
            fw.rules.push(FwRule { partly, ..r });
        }
    }
    fw
}

/// One row of ufw's table: To is `[ADDRESS ]PORTS[/PROTO][ (PROFILE)][ on INTERFACE]`, or an address
/// or Anywhere alone (every port). None for anything else, such as a profile whose ports it doesn't
/// give.
fn ufw_rule(to: &str, allow: bool, from: &str) -> Option<FwRule> {
    let (to, from) = (to.replace(" (v6)", ""), from.replace(" (v6)", ""));
    let mut partly = Vec::new();
    let mut t = to.trim();
    if let Some((rest, iface)) = t.rsplit_once(" on ") {
        partly.push(format!("on {iface}"));
        t = rest.trim();
    }
    if t.ends_with(')')
        && let Some((rest, _)) = t.split_once(" (")
    {
        t = rest.trim();
    }
    let address = |x: &str| x.split('/').next().is_some_and(|a| a.parse::<std::net::IpAddr>().is_ok());
    let w: Vec<&str> = t.split_whitespace().collect();
    let ports = match w.as_slice() {
        [a] if address(a) => {
            partly.push(format!("to {a}"));
            "Anywhere"
        }
        [p] => p,
        [a, p] if address(a) => {
            partly.push(format!("to {a}"));
            p
        }
        _ => return None,
    };
    let (p, proto) = ports.split_once('/').unwrap_or((ports, ""));
    let any_port = p == "Anywhere";
    // every item has to be a port: "Samba", a profile, isn't one
    let list = if any_port { Vec::new() } else { p.split(',').map(|x| port_ranges(x).first().copied()).collect::<Option<Vec<_>>>()? };
    Some(FwRule { what: to.trim().into(), ports: list, any_port, proto: proto.into(), allow, from, partly: partly.join(", ") })
}

/// A firewalld service's ports by its name: (first, last, protocol) for each.
pub type ServicePorts = dyn Fn(&str) -> Vec<(u16, u16, String)>;

/// `firewall-cmd --list-all` for one zone: its target, services (their ports from the service
/// definitions `svc_ports` gives), ports, forward ports and rich rules. firewalld's "default" target
/// rejects what no rule allows.
pub fn parse_firewalld(state_ok: bool, out: &str, svc_ports: &ServicePorts) -> Fw {
    let mut fw = Fw { tool: "firewalld".into(), active: Some(state_ok), ..Fw::default() };
    let allow = |what: String, ports: Vec<(u16, u16)>, proto: String| FwRule { what, ports, proto, allow: true, from: "Anywhere".into(), ..FwRule::default() };
    for l in out.lines().map(str::trim) {
        if let Some(t) = l.strip_prefix("target:") {
            let t = t.trim().to_ascii_lowercase();
            fw.default_in = match t.as_str() {
                "default" | "%%reject%%" => "reject".into(),
                "accept" => "allow".into(),
                other => other.trim_matches('%').to_string(),
            };
        } else if let Some(s) = l.strip_prefix("services:") {
            for svc in s.split_whitespace() {
                fw.rules.extend(service_rules(svc, svc_ports).into_iter().map(|(ports, proto)| allow(svc.into(), ports, proto)));
            }
        } else if let Some(s) = l.strip_prefix("ports:") {
            for p in s.split_whitespace() {
                let (pp, proto) = p.split_once('/').unwrap_or((p, ""));
                fw.rules.push(allow(p.into(), port_ranges(pp), proto.into()));
            }
        } else if let Some(s) = l.strip_prefix("protocols:") {
            fw.rules.extend(s.split_whitespace().map(|p| FwRule { any_port: true, ..allow(format!("protocol {p}"), Vec::new(), p.into()) }));
        } else if let Some(s) = l.strip_prefix("source-ports:") {
            // whoever connects chooses the port they connect from
            for p in s.split_whitespace() {
                let (from, proto) = p.split_once('/').unwrap_or((p, ""));
                fw.rules.push(FwRule { any_port: true, partly: format!("from port {from}"), ..allow(format!("source port {p}"), Vec::new(), proto.into()) });
            }
        } else if l.contains("port=") && l.contains(":toport=") {
            // what arrives at the port is sent on: to another port here, which that opens too, or to
            // another host
            for p in l.split_whitespace().map(|p| p.trim_start_matches("forward-ports:")).filter(|p| p.starts_with("port=")) {
                let part = |k: &str| p.split(':').find_map(|x| x.strip_prefix(k)).unwrap_or("");
                let (at, to) = (part("port="), part("toport="));
                let mut ports = port_ranges(at);
                // (an IPv6 address has colons of its own)
                let to = match p.split_once(":toaddr=").map(|(_, a)| a).filter(|a| !a.is_empty()) {
                    Some(host) if to.is_empty() => host.into(),
                    Some(host) => format!("{host} port {to}"),
                    None => {
                        ports.extend(port_ranges(to));
                        to.into()
                    }
                };
                fw.rules.push(allow(format!("port {at} sent on to {to}"), ports, part("proto=").into()));
            }
        } else if l.starts_with("rule ") && l.split_whitespace().any(|w| w == "accept") {
            match rich_rule(l, svc_ports) {
                Some(r) => fw.rules.extend(r),
                None => fw.unread.push(sanitize(l)),
            }
        }
    }
    fw
}

/// A service's ports for each of its protocols; one entry without ports for a service that has none
/// known here.
fn service_rules(svc: &str, svc_ports: &ServicePorts) -> Vec<(Vec<(u16, u16)>, String)> {
    let mut v: Vec<(Vec<(u16, u16)>, String)> = Vec::new();
    for (a, b, proto) in svc_ports(svc) {
        match v.iter_mut().find(|x| x.1 == proto) {
            Some(x) => x.0.push((a, b)),
            None => v.push((vec![(a, b)], proto)),
        }
    }
    if v.is_empty() { vec![(Vec::new(), String::new())] } else { v }
}

/// A rich rule that accepts (firewalld.richlanguage(5)): `rule [family=".."] [source address=".."]
/// ELEMENT accept`, for the elements that open ports; without one it accepts everything. None when
/// it can't be told what it opens.
fn rich_rule(l: &str, svc_ports: &ServicePorts) -> Option<Vec<FwRule>> {
    // name="value", after the word it belongs to: `port port="8080" protocol="tcp"`
    let value = |k: &str| l.split_once(&format!("{k}=\"")).and_then(|(_, r)| r.split('"').next()).map(str::to_string);
    let has = |w: &str| l.split_whitespace().any(|x| x == w);
    let mut partly = Vec::new();
    if let Some(d) = value("destination address").or_else(|| value("destination NOT address")) {
        partly.push(format!("to {d}"));
    }
    let from = match (value("source address"), value("source NOT address"), has("source")) {
        (Some(a), _, _) => a,
        (_, Some(a), _) => format!("not {a}"),
        (_, _, true) => "some hosts".into(),
        _ => "Anywhere".into(),
    };
    let rule = |what: &str, ports: Vec<(u16, u16)>, proto: String| FwRule { what: format!("{what} (rich rule)").trim_start().into(), any_port: ports.is_empty(), ports, proto, allow: true, from: from.clone(), partly: partly.join(", ") };
    if has("icmp-block") || l.contains(" icmp-type ") || has("masquerade") || has("forward-port") {
        return if has("forward-port") { None } else { Some(Vec::new()) };
    }
    if let Some(p) = value(" port port") {
        return Some(vec![rule(&p, Some(port_ranges(&p)).filter(|v| !v.is_empty())?, value("protocol").unwrap_or_default())]);
    }
    if let Some(s) = value("service name") {
        let v: Vec<FwRule> = service_rules(&s, svc_ports).into_iter().filter(|(p, _)| !p.is_empty()).map(|(p, proto)| rule(&s, p, proto)).collect();
        return (!v.is_empty()).then_some(v);
    }
    if let Some(p) = value("protocol value") {
        return Some(vec![rule(&format!("protocol {p}"), Vec::new(), p.clone())]);
    }
    Some(vec![rule("", Vec::new(), String::new())])
}

/// `firewall-cmd --list-all-zones`: the default zone, and the other zones in use (an interface or a
/// source leads to them), whose rules let in what arrives there. Zones for the bridges of containers
/// and virtual machines here are left out: nothing from other hosts comes through those.
pub fn parse_firewalld_zones(default: &str, out: &str, svc_ports: &ServicePorts) -> Fw {
    let mut fw = Fw { tool: "firewalld".into(), active: Some(true), ..Fw::default() };
    let mut others = Vec::new();
    for block in out.split("\n\n") {
        // "public (active)", or since firewalld 2.0 "public (default, active)"
        let Some(head) = block.lines().find(|l| !l.trim().is_empty()) else { continue };
        let name = head.split_whitespace().next().unwrap_or("");
        let z = parse_firewalld(true, block, svc_ports);
        if name == default {
            fw = z;
            continue;
        }
        let members: Vec<&str> = block.lines().filter_map(|l| l.trim().strip_prefix("interfaces:").or_else(|| l.trim().strip_prefix("sources:"))).flat_map(str::split_whitespace).collect();
        if !head.contains("active") || members.iter().all(|m| reach::local_interface(m)) {
            continue;
        }
        let at = format!("in zone {name} ({})", members.join(", "));
        if z.default_in == "allow" {
            others.push(FwRule { what: format!("zone {name}"), any_port: true, allow: true, from: "Anywhere".into(), partly: at.clone(), ..FwRule::default() });
        }
        others.extend(z.rules.into_iter().map(|r| FwRule { partly: if r.partly.is_empty() { at.clone() } else { format!("{at}, {}", r.partly) }, ..r }));
        fw.unread.extend(z.unread);
    }
    fw.rules.extend(others);
    fw
}

/// Whether a service's definition is only the ports [`firewalld_service_ports`] reads: not one that
/// includes other services, or opens protocols or source ports.
fn plain_service(name: &str) -> bool {
    service_definition(name).is_some_and(|t| !["<include ", "<protocol ", "<source-port "].iter().any(|x| t.contains(x)))
}

/// A firewalld service's definition: /etc/firewalld/services wins over /usr/lib/firewalld/services.
fn service_definition(name: &str) -> Option<String> {
    let safe = name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    ["/etc/firewalld/services", "/usr/lib/firewalld/services"].iter().find_map(|d| if safe { std::fs::read_to_string(format!("{d}/{name}.xml")).ok() } else { None })
}

/// A firewalld service's ports from its definition: `<port protocol="tcp" port="22"/>`.
pub(crate) fn firewalld_service_ports(name: &str) -> Vec<(u16, u16, String)> {
    let text = service_definition(name).unwrap_or_default();
    let attr = |tag: &str, a: &str| tag.split(&format!("{a}=\"")).nth(1).and_then(|r| r.split('"').next()).map(str::to_string);
    text.split("<port ")
        .skip(1)
        .filter_map(|tag| {
            let tag = tag.split('>').next()?;
            let r = port_ranges(&attr(tag, "port")?);
            Some((r.first()?.0, r.first()?.1, attr(tag, "protocol").unwrap_or_default()))
        })
        .collect()
}

/// The firewall as this machine runs it.
pub fn firewall_now(family: Family) -> Fw {
    use sys::firewall::Manager;
    let ctx = Ctx::system(family);
    let st = sys::firewall::state(&ctx);
    let mut fw = match st.manager {
        Manager::Ufw => parse_ufw(&ctx.cmd(&["ufw", "status", "verbose"]).out),
        Manager::Firewalld => {
            let default = ctx.cmd(&["firewall-cmd", "--get-default-zone"]).out.trim().to_string();
            let mut fw = parse_firewalld_zones(&default, &ctx.cmd(&["firewall-cmd", "--list-all-zones"]).out, &firewalld_service_ports);
            // (a service's name has none of what the other kinds of rules are called)
            let odd: Vec<String> = fw.rules.iter().filter(|r| r.ports.is_empty() && !r.any_port && !plain_service(&r.what)).map(|r| format!("service {}", r.what)).collect();
            fw.unread.extend(odd);
            fw
        }
        // a hand-written ruleset: its default is known, its rules aren't read port by port
        m @ (Manager::Nftables | Manager::Iptables) => Fw { tool: m.tool().into(), active: Some(true), default_in: if st.v4 { "drop".into() } else { "accept".into() }, ..Fw::default() },
        Manager::None => Fw { tool: "none".into(), active: Some(false), ..Fw::default() },
    };
    if matches!(st.manager, Manager::Ufw | Manager::Firewalld) {
        let s = sys::fwrules::read(&ctx);
        fw.loaded = if s.sources.is_empty() { reach::Loaded::Unreadable } else { reach::Loaded::Chains(s.chains) };
    }
    fw.summary = st.summary();
    fw.warnings = st.warnings.clone();
    fw
}

/// What happens to traffic from other hosts to `port`/`proto` by the rules the firewall's tool
/// lists, and whether it gets in, or may (`reach` checks what is said to be blocked against the
/// loaded rules). The first rule that covers the port decides, but one that denies only some hosts or
/// interfaces leaves the rest to the rules after it.
pub fn verdict(fw: &Fw, port: u16, proto: &str) -> (String, bool) {
    if fw.tool == "none" || fw.active == Some(false) {
        return ("open: no active firewall".into(), true);
    }
    if fw.tool == "nftables" || fw.tool == "iptables" {
        return (format!("unknown: {} rules of your own (read them in Network > Firewall)", fw.tool), true);
    }
    let base = proto.trim_end_matches('6');
    let mut denied: Option<&FwRule> = None;
    for r in fw.rules.iter().filter(|r| (r.any_port || r.ports.iter().any(|(a, b)| (*a..=*b).contains(&port))) && (r.proto.is_empty() || r.proto == base)) {
        let from = if r.from.starts_with("Anywhere") || r.from.is_empty() { String::new() } else { format!("from {}", r.from) };
        let some = [from.as_str(), &r.partly].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join(", ");
        match (r.allow, some.is_empty()) {
            (true, true) => return (format!("allowed by rule {}", r.what), true),
            (true, false) => return (format!("allowed {some} (rule {})", r.what), true),
            (false, true) => return (format!("blocked by rule {}", r.what), false),
            (false, false) => denied = denied.or(Some(r)),
        }
    }
    match fw.default_in.as_str() {
        "allow" | "accept" => ("open: the default policy allows it".into(), true),
        "" => ("no rule; default policy unknown".into(), true),
        _ if !fw.unread.is_empty() => (format!("unknown: {} has a rule this report can't read ({})", fw.tool, fw.unread[0]), true),
        p => match denied {
            Some(r) => (format!("blocked by rule {} for some, by the default policy ({p}) for the rest", r.what), false),
            None => (format!("blocked by the default policy ({p})"), false),
        },
    }
}

/// A Mermaid flowchart of the traffic path: other hosts, the firewall and its incoming policy,
/// and each listening port with whether traffic reaches it; ports bound to loopback hang off
/// "this host only". At most 40 ports are drawn; the table has all of them.
pub fn firewall_diagram(fw: &Fw, listeners: &[sys::net::Listener]) -> String {
    let mut s = String::from("```mermaid\nflowchart LR\n");
    let state = match fw.active {
        Some(true) => "active",
        Some(false) => "inactive",
        None => "state unknown",
    };
    if fw.tool == "none" {
        s.push_str("  net([\"Other hosts\"]) --> fw{\"no firewall\"}\n");
    } else {
        let _ = writeln!(s, "  net([\"Other hosts\"]) --> fw{{\"{} {state}<br/>incoming: {}\"}}", mm(&fw.tool), mm(if fw.default_in.is_empty() { "?" } else { &fw.default_in }));
    }
    let mut local = false;
    for (i, l) in listeners.iter().take(40).enumerate() {
        let who = if l.process.starts_with("? (") { "?".to_string() } else { holder(&l.process) };
        let label = format!("{}<br/>{} {}", mm(&who), mm(&l.proto), mm(&l.local));
        if l.exposed {
            let (why, open) = reach::reach(fw, l);
            let short = if fw.tool == "nftables" { "rules not interpreted" } else if why.starts_with("unknown") { "unknown" } else if open { "reaches it" } else { "blocked" };
            if open {
                let _ = writeln!(s, "  fw -->|\"{short}\"| p{i}[\"{label}\"]");
            } else {
                let _ = writeln!(s, "  fw -. \"{short}\" .-> p{i}[\"{label}\"]");
            }
        } else {
            if !local {
                s.push_str("  lo([\"This host only\"])\n");
                local = true;
            }
            let _ = writeln!(s, "  lo --- p{i}[\"{label}\"]");
        }
    }
    s.push_str("```\n");
    s
}

// ------------------------------------------------------------------------------- sections

/// "1 day, 3 hours", "0 days, 1 hour".
fn uptime_words(secs: u64) -> String {
    let (d, h) = (secs / 86_400, secs % 86_400 / 3600);
    format!("{d} day{}, {h} hour{}", if d == 1 { "" } else { "s" }, if h == 1 { "" } else { "s" })
}

/// The addresses other hosts know this one by: each interface's addresses and its MAC (what an
/// asset inventory records, CIS Controls v8 safeguard 1.1), loopback and address-less ones left
/// out, at most `max` interfaces.
fn addresses(ifaces: &[sys::net::Iface], max: usize) -> String {
    let with: Vec<String> = ifaces.iter().filter(|i| i.name != "lo" && !i.addrs.is_empty()).map(|i| format!("{} {} ({})", i.name, i.addrs.join(" "), i.mac)).collect();
    let more = with.len().saturating_sub(max);
    let mut s = with.into_iter().take(max).collect::<Vec<_>>().join("; ");
    if more > 0 {
        let _ = write!(s, "; and {more} more (Network section)");
    }
    if s.is_empty() { "none".into() } else { s }
}

/// The machine: maker and model from DMI, the CPUs and the memory.
fn hardware() -> String {
    let dmi = |f: &str| crate::util::read(&format!("/sys/class/dmi/id/{f}")).trim().to_string();
    let model = [dmi("sys_vendor"), dmi("product_name")].into_iter().filter(|x| !x.is_empty() && !x.eq_ignore_ascii_case("To Be Filled By O.E.M.")).collect::<Vec<_>>().join(" ");
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    let mem_kb: u64 = crate::util::read("/proc/meminfo").lines().find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse().ok()).unwrap_or(0);
    let mut parts = Vec::new();
    if !model.is_empty() {
        parts.push(model);
    }
    if cpus > 0 {
        parts.push(format!("{cpus} CPU{}", if cpus == 1 { "" } else { "s" }));
    }
    if mem_kb > 0 {
        parts.push(format!("{} memory", fmt_bytes(mem_kb * 1024)));
    }
    parts.join(", ")
}

/// Whether the clock is kept in step with a time server, as systemd-timesyncd, chrony or ntpd
/// report it to timedated; None where timedatectl can't say.
fn clock_synced() -> Option<bool> {
    let o = crate::util::run(&["timedatectl", "show", "-p", "NTPSynchronized", "--value"]);
    match o.out.trim() {
        "yes" if o.ok() => Some(true),
        "no" if o.ok() => Some(false),
        _ => None,
    }
}

/// The report's heading block: host, its addresses and hardware, system, kernel, when (with the
/// zone and whether the clock is synchronized, so times in the report can be lined up with other
/// records), by what.
fn header(d: &Distro, title: &str) -> String {
    let host = crate::util::read("/proc/sys/kernel/hostname").trim().to_string();
    let kernel = crate::util::read("/proc/sys/kernel/osrelease").trim().to_string();
    let up = sys::proc::uptime_secs();
    let mut now = crate::util::fmt_stamp(crate::util::now_epoch() as i64);
    if crate::util::container_kind().is_some() {
        now.push_str(", clock kept by the container's host");
    } else {
        match clock_synced() {
            Some(true) => now.push_str(", clock synchronized"),
            Some(false) => now.push_str(", clock NOT synchronized to a time server"),
            None => {}
        }
    }
    let mut s = format!("# {title}: {}\n\n", cell(&host));
    let mut rows = vec![vec!["Host".into(), host], vec!["Addresses".into(), addresses(&sys::net::interfaces(), 4)]];
    let hw = hardware();
    if !hw.is_empty() {
        rows.push(vec!["Hardware".into(), hw]);
    }
    rows.extend([
        vec!["System".into(), if d.name.contains(&d.version) { d.name.clone() } else { format!("{} {}", d.name, d.version) }],
        vec!["Kernel".into(), kernel],
        vec!["Up".into(), uptime_words(up)],
        vec!["Virtualization".into(), crate::util::virt()],
        vec!["Generated".into(), now],
        vec!["By".into(), format!("ctrlpanel {}{}", env!("CARGO_PKG_VERSION"), if crate::util::is_root() { " as root" } else { " as a normal user: root-only files weren't read" })],
    ]);
    s.push_str(&table(&["", ""], &rows));
    s.push('\n');
    s
}

/// The audit, run once and shared by the sections that use it.
struct Audit {
    /// The checks, in catalog order.
    cat: Vec<security::Check>,
    /// Their findings, in the same order.
    findings: Vec<security::Finding>,
}

impl Audit {
    /// Run the whole audit.
    fn run(ctx: &Ctx) -> Audit {
        let cat = catalog::all();
        let findings = security::audit(ctx, &cat);
        Audit { cat, findings }
    }

    /// Run only the checks named, for a section that needs a few verdicts (Packages: reboot
    /// pending, automatic updates) without the whole audit.
    fn only(ctx: &Ctx, ids: &[&str]) -> Audit {
        let cat: Vec<security::Check> = catalog::all().into_iter().filter(|c| ids.contains(&c.id)).collect();
        let findings = security::audit(ctx, &cat);
        Audit { cat, findings }
    }

    /// How many checks have each status.
    fn count(&self, st: Status) -> usize {
        self.findings.iter().filter(|f| f.status == st).count()
    }

    /// One check and its finding, by id.
    fn get(&self, id: &str) -> Option<(&security::Check, &security::Finding)> {
        self.cat.iter().position(|c| c.id == id).map(|i| (&self.cat[i], &self.findings[i]))
    }

    /// The indexes of the checks with status `st`, most severe first, then in catalog order.
    fn by_severity(&self, st: Status) -> Vec<usize> {
        let mut v: Vec<usize> = (0..self.cat.len()).filter(|&i| self.findings[i].status == st).collect();
        v.sort_by_key(|&i| std::cmp::Reverse(self.cat[i].severity.weight()));
        v
    }
}

/// How to fix a check: the panel's command where it has an automatic fix, else by hand.
fn fix_hint(c: &security::Check) -> String {
    match (c.has_fix(), c.bulk) {
        (true, true) => format!("`ctrlpanel fix {}`", c.id),
        (true, false) => format!("`ctrlpanel fix {}` (on its own: read the preview, it can lock people out or break things)", c.id),
        _ => "by hand (see the references)".into(),
    }
}

/// `s` cut to `n` characters at a word boundary, with an ellipsis when cut.
fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let cut: String = s.chars().take(n).collect();
    format!("{}…", cut.rsplit_once(' ').map_or(cut.as_str(), |(a, _)| a).trim_end_matches([',', ';', ':']))
}

/// How the score is worked out, in one line under it.
fn score_method(a: &Audit) -> String {
    let judged = a.count(Status::Pass) + a.count(Status::Fail) + a.count(Status::Warn);
    format!(
        "The score weighs each check by its severity (high 3, medium 2, low 1); a warning earns half. {judged} checks were judged; {} don't apply to this machine and {} {} informational or couldn't be run, and those don't count.",
        a.count(Status::Na),
        a.count(Status::Error) + a.count(Status::Info),
        if a.count(Status::Error) + a.count(Status::Info) == 1 { "is" } else { "are" }
    )
}

/// The "pid/name" of a listener as a name, or what holds it when no process here does.
fn holder(process: &str) -> String {
    if process.starts_with("? (") && crate::util::is_root() {
        "no process here holds it (the kernel, as for nfsd, or another PID namespace)".into()
    } else {
        process.split_once('/').map_or(process, |(_, n)| n).to_string()
    }
}

/// holder() in a word or two, for lists.
fn holder_short(process: &str) -> String {
    if process.starts_with("? (") { "(no visible process)".into() } else { holder(process) }
}

/// Summary: what a reader acting on the report needs first. The score and how it is counted,
/// the headline numbers, and the high-severity failures with their fixes (NIST SP 800-115
/// section 8: findings with a risk rating and a recommended mitigation).
fn summary(a: &Audit, fw: &Fw, listeners: &[sys::net::Listener], upd: &Result<Vec<sys::packages::Update>, String>, disks: &[DiskRow], certs: Option<&[sys::certs::Cert]>, temps: Option<&[sys::hw::Temp]>) -> String {
    let mut s = String::from("## Summary\n\n");
    if let Some(sc) = security::score(&a.cat, &a.findings) {
        let _ = writeln!(s, "```text\nHardening score  {} {sc}%\n```\n\n{}\n", bar(sc as f64 / 100.0, 30), score_method(a));
    }
    // each port once (IPv4 and IPv6 sockets of one service), in port order
    let reached = listeners.iter().filter(|l| l.exposed).map(|l| (l, reach::reach(fw, l))).filter(|(_, (_, open))| *open);
    let open: Vec<String> = reached.map(|(l, (why, _))| (l.port, l.proto.trim_end_matches('6').to_string(), holder_short(&l.process), if why.starts_with("unknown") { " (perhaps)" } else { "" })).collect::<std::collections::BTreeSet<_>>().into_iter().map(|(p, pr, h, perhaps)| format!("{p}/{pr} {h}{perhaps}")).collect();
    let failed = sys::systemd::units("service").map(|u| u.iter().filter(|x| x.active == "failed").map(|x| x.name.clone()).collect::<Vec<_>>());
    let high_fail = a.findings.iter().zip(&a.cat).filter(|(f, c)| f.status == Status::Fail && c.severity == security::Severity::High).count();
    let full: Vec<String> = disks.iter().filter(|r| r.pct >= 90.0).map(|r| format!("{} {:.0}%", r.target, r.pct)).collect();
    let mut rows = vec![
        vec!["Checks failing".into(), format!("{} ({high_fail} of them high severity)", a.count(Status::Fail))],
        vec!["Checks warning".into(), a.count(Status::Warn).to_string()],
        vec!["Checks passing".into(), a.count(Status::Pass).to_string()],
        vec!["Firewall".into(), format!("{} ({})", fw.tool, match fw.active { Some(true) => "active", Some(false) => "inactive", None => "unknown" })],
        vec!["Ports other hosts can reach".into(), if open.is_empty() { "none".into() } else { format!("{}: {}", open.len(), open.join(", ")) }],
        vec!["Pending updates".into(), upd.as_ref().map_or_else(|e| format!("unknown: {e}"), |u| format!("{} ({} security)", u.len(), u.iter().filter(|x| x.security).count()))],
        vec!["Reboot or restart needed for installed fixes".into(), yes_no(a, "upd-reboot-pending", true)],
        vec!["Automatic security updates".into(), yes_no(a, "upd-auto", false)],
        vec!["Failed services".into(), match &failed { Ok(f) if f.is_empty() => "none".into(), Ok(f) => format!("**{}**: {}", f.len(), f.join(", ")), Err(_) => "unknown (systemd isn't running)".into() }],
        vec!["File systems 90% full or more".into(), if full.is_empty() { "none".into() } else { format!("**{}**", full.join(", ")) }],
    ];
    if let Some(temps) = temps {
        let over: Vec<String> = temps.iter().filter(|t| t.level() >= sys::hw::Heat::Hot).map(|t| format!("{} {:.0} °C ({} at {:.0})", t.label, t.celsius, t.level().label().to_lowercase(), t.passed().map_or(0.0, |l| l.celsius))).collect();
        let v = match (temps.is_empty(), over.is_empty()) {
            (true, _) => "no sensors (normal in a VM)".to_string(),
            (false, true) => format!("none ({} sensor{})", temps.len(), if temps.len() == 1 { "" } else { "s" }),
            _ => format!("**{}**", over.join(", ")),
        };
        rows.push(vec!["Temperatures at or over a hot or critical limit".into(), v]);
    }
    if let Some(certs) = certs {
        let now = crate::util::now_epoch() as i64;
        let soon: Vec<String> = certs.iter().filter(|c| c.expires > 0 && c.expires - now < 30 * 86_400).map(|c| format!("{} ({})", c.name, if c.expires < now { "expired".into() } else { format!("{} days", (c.expires - now) / 86_400) })).collect();
        rows.push(vec!["TLS certificates expired or expiring within 30 days".into(), if soon.is_empty() { "none".into() } else { format!("**{}**", soon.join(", ")) }]);
    }
    s.push_str(&table(&["", ""], &rows));
    s.push('\n');
    let high: Vec<usize> = a.by_severity(Status::Fail).into_iter().filter(|&i| a.cat[i].severity == security::Severity::High).collect();
    s.push_str("### Fix first\n\n");
    if high.is_empty() {
        s.push_str("No high-severity check fails. The Hardening audit lists the medium and low ones.\n\n");
    } else {
        s.push_str("The high-severity checks that fail, with what was found and how to fix each:\n\n");
        for (n, &i) in high.iter().enumerate() {
            let (c, f) = (&a.cat[i], &a.findings[i]);
            let _ = writeln!(s, "{}. **{}** (`{}`): {}. Fix: {}", n + 1, cell(c.title), c.id, cell(&clip(&f.detail, 220)), fix_hint(c));
        }
        s.push('\n');
    }
    s
}

/// The hardening audit: the score by category, then every failing and warning check, most
/// severe first, with its evidence, how to fix it and its references, then the passing ones in
/// one line each and the ones that don't apply with the reason.
fn security_section(a: &Audit, d: &Distro) -> String {
    let mut s = String::from("## Hardening audit\n\n");
    let _ = writeln!(s, "{}\n", score_method(a));
    // by category, a bar of the share passing
    let mut cats: Vec<security::Category> = Vec::new();
    for c in &a.cat {
        if !cats.contains(&c.category) {
            cats.push(c.category);
        }
    }
    s.push_str("```text\n");
    for cat in &cats {
        let idx: Vec<usize> = (0..a.cat.len()).filter(|&i| a.cat[i].category == *cat).collect();
        let judged: Vec<usize> = idx.iter().copied().filter(|&i| matches!(a.findings[i].status, Status::Pass | Status::Fail | Status::Warn)).collect();
        let pass = judged.iter().filter(|&&i| a.findings[i].status == Status::Pass).count();
        if judged.is_empty() {
            let _ = writeln!(s, "{:<46} {:<20} not applicable here", cat.title(), "");
        } else {
            let _ = writeln!(s, "{:<46} {} {pass}/{}", cat.title(), bar(pass as f64 / judged.len() as f64, 20), judged.len());
        }
    }
    s.push_str("```\n\n");
    for (title, st) in [("Failing", Status::Fail), ("Warnings", Status::Warn)] {
        let rows: Vec<Vec<String>> = a
            .by_severity(st)
            .into_iter()
            .map(|i| {
                let (c, f) = (&a.cat[i], &a.findings[i]);
                let refs: Vec<String> = c.refs.list_for(d).into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}: {v}")).collect();
                // the detail, then the first few specifics behind it (the evidence)
                let mut found = f.detail.clone();
                if !f.items.is_empty() && !f.items.iter().all(|x| found.contains(x.as_str())) {
                    let more = if f.items.len() > 4 { format!("; and {} more", f.items.len() - 4) } else { String::new() };
                    found = format!("{found}: {}{more}", f.items.iter().take(4).cloned().collect::<Vec<_>>().join("; "));
                }
                vec![format!("`{}`", c.id), c.severity.label().into(), c.title.into(), found, fix_hint(c), refs.join("; ")]
            })
            .collect();
        let _ = writeln!(s, "### {title} ({})\n", rows.len());
        if rows.is_empty() {
            s.push_str("None.\n\n");
        } else {
            s.push_str(&table(&["Check", "Severity", "What", "Found", "Fix", "References"], &rows));
            s.push('\n');
        }
    }
    let passing: Vec<String> = (0..a.cat.len()).filter(|&i| a.findings[i].status == Status::Pass).map(|i| format!("`{}`", a.cat[i].id)).collect();
    let _ = writeln!(s, "### Passing ({})\n\n{}\n", passing.len(), passing.join(", "));
    let na: Vec<String> = (0..a.cat.len()).filter(|&i| a.findings[i].status == Status::Na).map(|i| format!("`{}` ({})", a.cat[i].id, cell(&a.findings[i].detail))).collect();
    if !na.is_empty() {
        let _ = writeln!(s, "<details><summary>Not applicable here ({})</summary>\n\n{}\n\n</details>\n", na.len(), na.join("<br>\n"));
    }
    let other: Vec<String> = (0..a.cat.len()).filter(|&i| matches!(a.findings[i].status, Status::Error | Status::Info)).map(|i| format!("`{}` ({}: {})", a.cat[i].id, a.findings[i].status.label(), cell(&a.findings[i].detail))).collect();
    if !other.is_empty() {
        let _ = writeln!(s, "<details><summary>Not judged ({})</summary>\n\n{}\n\n</details>\n", other.len(), other.join("<br>\n"));
    }
    s
}

/// The firewall, the traffic path drawn, and every listening port with whether other hosts reach it.
fn firewall_section(fw: &Fw, listeners: &[sys::net::Listener]) -> String {
    let mut s = String::from("## Firewall and exposure\n\n");
    if !fw.summary.is_empty() {
        let _ = writeln!(s, "**{}**\n", cell(&fw.summary));
    }
    for w in &fw.warnings {
        let _ = writeln!(s, "> {}\n", cell(w));
    }
    if fw.tool == "nftables" || fw.tool == "iptables" {
        let _ = writeln!(s, "> A hand-written {} ruleset: ctrlpanel judges it by what drops by default, not rule by rule, so whether each port below is reachable is shown as unknown. Network > Firewall shows the rules.\n", fw.tool);
    }
    if fw.tool == "none" {
        s.push_str("No firewall is in charge: incoming traffic reaches every port that listens on a non-loopback address.\n\n");
    } else {
        let _ = writeln!(
            s,
            "{} is {}; incoming traffic no rule matches is **{}**.\n",
            fw.tool,
            match fw.active {
                Some(true) => "active",
                Some(false) => "not active",
                None => "in an unknown state",
            },
            if fw.default_in.is_empty() { "unknown" } else { &fw.default_in }
        );
    }
    s.push_str(&firewall_diagram(fw, listeners));
    s.push('\n');
    if !fw.rules.is_empty() {
        s.push_str("### Incoming rules\n\n");
        let rows: Vec<Vec<String>> = fw.rules.iter().map(|r| vec![r.what.clone(), if r.allow { "allow".into() } else { "deny".into() }, if r.proto.is_empty() { "any".into() } else { r.proto.clone() }, if r.partly.is_empty() { r.from.clone() } else { format!("{} ({})", r.from, r.partly) }]).collect();
        s.push_str(&table(&["Rule", "Action", "Protocol", "From"], &rows));
        s.push('\n');
    }
    s.push_str("### Listening ports\n\n");
    let rows: Vec<Vec<String>> = listeners
        .iter()
        .map(|l| {
            let (why, open) = if l.exposed { reach::reach(fw, l) } else { ("this host only (loopback)".into(), false) };
            let process = if l.process.starts_with("? (") { holder(&l.process) } else { l.process.clone() };
            vec![l.port.to_string(), l.proto.clone(), l.local.clone(), process, if l.exposed && open { format!("**{why}**") } else { why }]
        })
        .collect();
    s.push_str(&table(&["Port", "Protocol", "Address", "Process", "From other hosts"], &rows));
    s.push('\n');
    s
}

/// Interfaces and their addresses, the routes (the default gateway first) and the resolvers: the
/// live configuration, not the files that set it at boot (NIST SP 800-86 section 6.2.2).
fn network_section() -> String {
    let mut s = String::from("## Network\n\n");
    let rows: Vec<Vec<String>> = sys::net::interfaces().iter().map(|i| vec![i.name.clone(), i.state.clone(), i.addrs.join(", "), i.mac.clone(), i.mtu.clone()]).collect();
    s.push_str(&table(&["Interface", "State", "Addresses", "MAC", "MTU"], &rows));
    let mut routes = sys::net::routes();
    // the default routes first: they say where traffic for everything else goes
    routes.sort_by_key(|r| !r.starts_with("default"));
    s.push_str("\n### Routes\n\n");
    s.push_str(&if routes.is_empty() { "None read (ip is missing, or no routes).\n".to_string() } else { format!("```text\n{}\n```\n", routes.join("\n")) });
    let dns = sys::net::dns();
    s.push_str("\n### Name resolution\n\n");
    s.push_str(&if dns.is_empty() { "No nameserver in /etc/resolv.conf.\n".to_string() } else { format!("```text\n{}\n```\n", dns.join("\n")) });
    s.push('\n');
    s
}

/// Days of no login after which an account counts as dormant (CIS Controls v8 safeguard 5.3:
/// "Delete or disable any dormant accounts after a period of 45 days of inactivity").
const DORMANT_DAYS: i64 = 45;

/// Accounts for an access review (CIS Controls v8 safeguards 5.1 to 5.4): every account that
/// has a way in (a login shell, a password or an SSH key), what kind it is, its password's age,
/// its last login and whether it has gone dormant; then who can act as root and how; the sudo
/// rules as written; who is logged in now.
fn users_section() -> String {
    let mut s = String::from("## Accounts and access\n\n");
    let acc = sys::users::accounts();
    let shadow = crate::util::read("/etc/shadow");
    let logins = sys::users::last_login_times();
    let now = crate::util::now_epoch() as i64;
    let today = now / 86_400;
    let min = sys::users::uid_min();
    let date = |e: i64| crate::util::fmt_local(e).split(' ').next().unwrap_or("").to_string();
    let mut rows = Vec::new();
    let mut quiet = 0;
    let mut dormant = Vec::new();
    for a in &acc {
        let keys = sys::users::authorized_key_count(&a.home);
        let has_pw = matches!(a.password.as_str(), "set" | "EMPTY");
        // without root, the shadow file and other people's ~/.ssh can't be read: their ways in
        // are unknown, not none
        let blind = shadow.is_empty() && !crate::util::is_root();
        if !(a.uid == 0 || sys::users::login_shell(&a.shell) || has_pw || keys > 0) {
            quiet += 1;
            continue;
        }
        let kind = if a.uid == 0 { "root" } else if a.uid >= min && a.uid < 65_534 { "person" } else { "system" };
        let mut ways = Vec::new();
        if has_pw {
            ways.push(if a.password == "EMPTY" { "**empty password**".to_string() } else { "password".into() });
        }
        if keys > 0 {
            ways.push(format!("SSH key{} ({keys})", if keys == 1 { "" } else { "s" }));
        }
        if ways.is_empty() && blind {
            ways.push("unknown without root (passwords and SSH keys can't be read)".into());
        } else if ways.is_empty() {
            ways.push(if sys::users::login_shell(&a.shell) { "shell only: su or sudo from another account".into() } else { "none".into() });
        }
        let aging = sys::aging::parse(&shadow, &a.name);
        let changed = match aging.as_ref().and_then(|g| g.last) {
            Some(0) => "must change at next login".to_string(),
            Some(d) => format!("{} ({} days ago)", sys::aging::day_to_date(d), today - d),
            None if shadow.is_empty() => "(root needed)".into(),
            None => String::new(),
        };
        let expires = match aging.as_ref().and_then(|g| g.max).filter(|m| has_pw && *m >= 0 && *m < 99_999) {
            Some(m) => aging.as_ref().and_then(|g| g.last).filter(|l| *l > 0).map(|l| format!(", expires {}", sys::aging::day_to_date(l + m))).unwrap_or_default(),
            None if has_pw => ", never expires".into(),
            None => String::new(),
        };
        let can_get_in = has_pw || keys > 0;
        let last = match logins.as_ref().and_then(|l| l.get(&a.name)) {
            Some(&t) => {
                let days = (now - t) / 86_400;
                if can_get_in && days > DORMANT_DAYS {
                    dormant.push(a.name.clone());
                    format!("{} (**{days} days ago: dormant**)", date(t))
                } else {
                    format!("{} ({days} days ago)", date(t))
                }
            }
            None if logins.is_none() => "unknown (no login records could be read)".into(),
            None => {
                // never logged in: dormant once its password has sat unused that long
                let set = aging.as_ref().and_then(|g| g.last).filter(|d| *d > 0).map(|d| today - d);
                match set {
                    Some(n) if can_get_in && n > DORMANT_DAYS => {
                        dormant.push(a.name.clone());
                        format!("never (**dormant**: password set {n} days ago)")
                    }
                    _ => "never".into(),
                }
            }
        };
        rows.push(vec![a.name.clone(), a.uid.to_string(), kind.into(), ways.join(", "), format!("{}{expires}", a.password), changed, last, a.shell.clone(), a.groups.join(", ")]);
    }
    s.push_str("### Accounts with a way in\n\n");
    let _ = writeln!(
        s,
        "Every account with a login shell, a password or an SSH key. Last logins come from lastlog and the login history (wtmp); logins that don't write them (su, sudo, cron, some desktop sessions) don't count. An account that could log in but hasn't for {DORMANT_DAYS} days is marked dormant (CIS Controls v8 safeguard 5.3). {quiet} other accounts have no shell, password or key (services).\n"
    );
    s.push_str(&table(&["Account", "UID", "Kind", "Ways in", "Password", "Password changed", "Last login", "Shell", "Groups"], &rows));
    if !dormant.is_empty() {
        let _ = writeln!(s, "\n**Dormant:** {}. Lock them (`usermod -L`, `chage -E 0`) or remove them if nobody needs them.", dormant.join(", "));
    }
    // who can act as root: sudo rules (groups expanded to their members) and root-equivalent groups
    s.push_str("\n### Who can act as root\n\n");
    let rules = sys::users::parse_sudo_rules(&sys::users::sudoers());
    let groups = sys::users::groups();
    let members = |g: &str| -> Vec<String> { acc.iter().filter(|a| a.groups.iter().any(|x| x == g)).map(|a| a.name.clone()).collect() };
    let mut root_rows: Vec<Vec<String>> = Vec::new();
    for r in &rules {
        let (names, how) = match r.who.strip_prefix('%') {
            Some(g) => (members(g), format!("sudo rule for group {g}")),
            None => (vec![r.who.clone()], "sudo rule".into()),
        };
        let names = if names.is_empty() { vec!["(no members)".to_string()] } else { names };
        for n in names {
            root_rows.push(vec![n, how.clone(), r.what.clone(), if r.nopasswd { "**no** (NOPASSWD)".into() } else { "yes".into() }, r.file.clone()]);
        }
    }
    // groups whose members are as good as root on their own (the sudo groups' power comes from
    // the rules above); groups that only read (adm, shadow) are listed after the table
    let root_like = |g: &str| matches!(g, "docker" | "lxd" | "incus-admin" | "disk" | "libvirt" | "kvm");
    let mut lesser = Vec::new();
    for g in groups.iter().filter(|g| !g.note.is_empty() && !matches!(g.name.as_str(), "root" | "sudo" | "wheel" | "admin")) {
        let m = members(&g.name);
        if root_like(&g.name) {
            for n in m {
                root_rows.push(vec![n, format!("member of {}", g.name), g.note.into(), String::new(), "/etc/group".into()]);
            }
        } else if !m.is_empty() {
            lesser.push(format!("{} ({}): {}", g.name, m.join(", "), g.note));
        }
    }
    // root itself is root: its own rows say nothing
    root_rows.retain(|r| r[0] != "root");
    // the sudo rules can't be read without root: the usual sudo groups' members still can be
    let sudo_unread = rules.is_empty() && sys::users::sudoers().iter().any(|l| l.contains("(root needed)"));
    if sudo_unread {
        for g in ["sudo", "wheel", "admin"] {
            for n in members(g) {
                if n != "root" {
                    root_rows.push(vec![n, format!("member of {g}"), "usually all commands (the rule that says so needs root to read)".into(), "unknown".into(), "/etc/group".into()]);
                }
            }
        }
    }
    root_rows.sort_by(|a, b| a[0].cmp(&b[0]));
    s.push_str("Accounts that sudo lets run commands as root (groups expanded to their members) and members of groups that are as good as root. root itself is left out.\n\n");
    if sudo_unread {
        s.push_str("**The sudo rules can't be read without root** (/etc/sudoers is root's): this lists the members of the usual sudo groups; run the report as root for the rules themselves.\n\n");
    }
    s.push_str(&if root_rows.is_empty() { "Nobody but root (no sudo rules or privileged groups could be read).\n".into() } else { table(&["Account", "How", "What it allows", "Password asked", "Where"], &root_rows) });
    if !lesser.is_empty() {
        let _ = writeln!(s, "\nOther privileged groups: {}.", lesser.join("; "));
    }
    let sudo = sys::users::sudoers();
    if !sudo.is_empty() {
        let _ = writeln!(s, "\n<details><summary>sudo rules as written</summary>\n\n```text\n{}\n```\n\n</details>", sudo.iter().map(|l| sanitize(l)).collect::<Vec<_>>().join("\n"));
    }
    let sess = sys::users::sessions();
    if !sess.is_empty() {
        s.push_str("\n### Logged in now\n\n");
        let rows: Vec<Vec<String>> = sess.iter().map(|x| vec![x.user.clone(), x.line.clone(), x.from.clone(), x.since.clone()]).collect();
        s.push_str(&table(&["User", "Terminal", "From", "Since"], &rows));
    }
    s.push('\n');
    s
}

/// Failed services, and the services running now.
fn services_section() -> String {
    let mut s = String::from("## Services\n\n");
    match sys::systemd::units("service") {
        Ok(u) => {
            let failed: Vec<Vec<String>> = u.iter().filter(|x| x.active == "failed").map(|x| vec![x.name.clone(), x.description.clone()]).collect();
            let _ = writeln!(s, "### Failed ({})\n", failed.len());
            s.push_str(&if failed.is_empty() { "None.\n".into() } else { table(&["Unit", "Description"], &failed) });
            let running: Vec<Vec<String>> = u.iter().filter(|x| x.sub == "running").map(|x| vec![x.name.clone(), x.enabled.clone(), x.description.clone()]).collect();
            let _ = writeln!(s, "\n### Running ({})\n", running.len());
            s.push_str(&table(&["Unit", "At boot", "Description"], &running));
        }
        Err(e) => {
            let _ = writeln!(s, "systemd isn't available: {}", cell(&e));
        }
    }
    s.push('\n');
    s
}

/// When the package lists were last refreshed: the newest Release file apt fetched, the newest
/// repomd.xml dnf (4 or 5) cached, pacman's newest sync database. None when none is there.
fn metadata_time(f: Family) -> Option<i64> {
    use std::os::unix::fs::MetadataExt;
    let newest = |paths: Vec<std::path::PathBuf>| paths.iter().filter_map(|p| std::fs::metadata(p).ok()).map(|m| m.mtime()).max();
    let list = |dir: &str| -> Vec<std::path::PathBuf> { std::fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default() };
    match f {
        Family::Debian => newest(list("/var/lib/apt/lists").into_iter().filter(|p| p.to_string_lossy().ends_with("Release")).collect()),
        Family::Rhel => newest(["/var/cache/dnf", "/var/cache/libdnf5"].iter().flat_map(|d| list(d)).map(|p| p.join("repodata/repomd.xml")).collect()),
        Family::Arch => newest(list("/var/lib/pacman/sync").into_iter().filter(|p| p.extension().is_some_and(|e| e == "db")).collect()),
        Family::Other => None,
    }
}

/// The newest package the rpm database holds: (install time, name-version-release).
fn last_rpm_install() -> Option<(i64, String)> {
    crate::util::run(&["rpm", "-qa", "--qf", "%{INSTALLTIME} %{NAME}-%{VERSION}-%{RELEASE}\\n"])
        .out
        .lines()
        .filter_map(|l| {
            let (t, n) = l.split_once(' ')?;
            Some((t.parse::<i64>().ok()?, sanitize(n)))
        })
        .max_by_key(|x| x.0)
}

/// "3 hours ago", "12 days ago".
fn ago(secs: i64) -> String {
    let secs = secs.max(0);
    match secs {
        s if s < 3600 => format!("{} minutes ago", s / 60),
        s if s < 2 * 86_400 => format!("{} hours ago", s / 3600),
        s => format!("{} days ago", s / 86_400),
    }
}

/// A check's verdict in a few words, for the summary and Packages.
fn yes_no(a: &Audit, id: &str, yes_is_bad: bool) -> String {
    match a.get(id) {
        Some((_, f)) if f.status == Status::Pass => format!("{}: {}", if yes_is_bad { "no" } else { "on" }, f.detail),
        Some((_, f)) if matches!(f.status, Status::Fail | Status::Warn) => format!("**{}**: {}", if yes_is_bad { "yes" } else { "off" }, f.detail),
        Some((_, f)) => format!("can't tell: {}", f.detail),
        None => "can't tell".into(),
    }
}

/// Patch status as NIST SP 800-40 Rev. 4 asks after it: how fresh the package lists are, when
/// the last change went in, whether installed fixes still wait for a restart, whether updates
/// install themselves; then every pending update, security first, with its advisory where the
/// package manager names one, and the held packages.
fn packages_section(d: &Distro, upd: &Result<Vec<sys::packages::Update>, String>, refreshed: Option<i64>, a: &Audit) -> String {
    let mut s = String::from("## Packages and updates\n\n");
    let now = crate::util::now_epoch() as i64;
    let mut rows = vec![vec!["Package manager".into(), sys::packages::manager(d.family).to_string()]];
    rows.push(vec![
        "Package lists last refreshed".into(),
        match (d.family, refreshed) {
            (Family::Arch, _) => "checkupdates fetched its own fresh copy for this report".into(),
            (_, Some(t)) => format!("{} ({})", crate::util::fmt_stamp(t), ago(now - t)),
            (_, None) => "never, or not found: the pending list below may be empty for that reason".into(),
        },
    ]);
    if let Some(c) = sys::packages::recent_changes(d.family, 1).first() {
        rows.push(vec!["Last package change".into(), format!("{} ({} {} {})", c.time, c.action, c.name, c.version)]);
    } else if d.family == Family::Rhel
        && let Some((t, p)) = last_rpm_install()
    {
        // dnf5 keeps no dnf.rpm.log: the rpm database knows when each package went in
        rows.push(vec!["Last package change".into(), format!("{} (installed {p})", crate::util::fmt_stamp(t))]);
    }
    match upd {
        Ok(u) => rows.push(vec!["Pending updates".into(), format!("{}, {} of them security", u.len(), u.iter().filter(|x| x.security).count())]),
        Err(e) => rows.push(vec!["Pending updates".into(), format!("couldn't be listed: {e}")]),
    }
    rows.push(vec!["Reboot or restart needed for installed fixes".into(), yes_no(a, "upd-reboot-pending", true)]);
    rows.push(vec!["Automatic security updates".into(), yes_no(a, "upd-auto", false)]);
    let holds = sys::repos::holds(d.family);
    if !holds.is_empty() {
        rows.push(vec!["Held at their version".into(), holds.join(", ")]);
    }
    s.push_str(&table(&["", ""], &rows));
    s.push('\n');
    if let Ok(u) = upd
        && !u.is_empty()
    {
        let mut u = u.clone();
        u.sort_by(|a, b| b.security.cmp(&a.security).then(a.name.cmp(&b.name)));
        let adv = u.iter().any(|x| !x.advisory.is_empty());
        let rows: Vec<Vec<String>> = u
            .iter()
            .map(|x| {
                let mut r = vec![x.name.clone(), if x.from.is_empty() { "?".into() } else { x.from.clone() }, x.to.clone(), if x.security { "security".into() } else { String::new() }];
                if adv {
                    r.push(x.advisory.clone());
                }
                r
            })
            .collect();
        let head: &[&str] = if adv { &["Package", "Installed", "Available", "Kind", "Advisory"] } else { &["Package", "Installed", "Available", "Kind"] };
        s.push_str(&table(head, &rows));
        s.push('\n');
    }
    s
}

/// One file system for the Storage section and the summary.
pub struct DiskRow {
    /// Where it is mounted (the first place, when it is mounted at several).
    pub target: String,
    /// The device or source.
    pub source: String,
    /// The file system type.
    pub fstype: String,
    /// Size, used and available to unprivileged users, in bytes.
    pub size: u64,
    pub used: u64,
    pub avail: u64,
    /// Use as df counts it: used / (used + available), so root's reserve shows as full.
    pub pct: f64,
    /// Share of inodes in use, where the file system has a fixed number.
    pub inode_pct: Option<f64>,
    /// Mounted read-only.
    pub ro: bool,
    /// The other places the same file system is mounted (bind mounts).
    pub also: Vec<String>,
}

/// The file systems with their usage, each once: a path mounted twice keeps its first entry,
/// a bind mount of a file system already listed is noted on that row, and bind-mounted single
/// files (a container's /etc/hosts) and the overlay roots of containers running here are left
/// out.
pub fn disk_rows(mounts: &[sys::storage::Mount]) -> Vec<DiskRow> {
    let mut rows: Vec<DiskRow> = Vec::new();
    let mut seen_dev: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for m in mounts.iter().filter(|m| m.size > 0) {
        if rows.iter().any(|r| r.target == m.target) || std::fs::metadata(&m.target).is_ok_and(|md| md.is_file()) {
            continue;
        }
        // a container engine's root file systems for its containers (overlay under
        // /var/lib/docker or /var/lib/containers): theirs to report, not the host's
        if m.fstype == "overlay" && m.target != "/" {
            continue;
        }
        if !m.dev.is_empty()
            && let Some(&i) = seen_dev.get(&m.dev)
        {
            rows[i].also.push(m.target.clone());
            continue;
        }
        let denom = m.used + m.avail;
        rows.push(DiskRow {
            target: m.target.clone(),
            source: m.source.clone(),
            fstype: m.fstype.clone(),
            size: m.size,
            used: m.used,
            avail: m.avail,
            pct: if denom > 0 { m.used as f64 * 100.0 / denom as f64 } else { 0.0 },
            inode_pct: (m.inodes > 0).then(|| (m.inodes - m.inodes_free.min(m.inodes)) as f64 * 100.0 / m.inodes as f64),
            ro: m.options.split(',').any(|o| o == "ro"),
            also: Vec::new(),
        });
        if !m.dev.is_empty() {
            seen_dev.insert(m.dev.clone(), rows.len() - 1);
        }
    }
    rows
}

/// File systems: size, used, free, use as df counts it with a bar, inodes, and what to note.
fn storage_section(disks: &[DiskRow]) -> String {
    let mut s = String::from("## Storage\n\n");
    let rows: Vec<Vec<String>> = disks
        .iter()
        .map(|r| {
            let mut notes = Vec::new();
            if r.pct >= 90.0 {
                notes.push("**90% or more full**".to_string());
            }
            if r.inode_pct.is_some_and(|p| p >= 90.0) {
                notes.push("**inodes nearly used up**".into());
            }
            if r.ro {
                notes.push("read-only".into());
            }
            if !r.also.is_empty() {
                notes.push(format!("also mounted at {}", r.also.join(", ")));
            }
            vec![
                r.target.clone(),
                r.source.clone(),
                r.fstype.clone(),
                fmt_bytes(r.size),
                fmt_bytes(r.used),
                fmt_bytes(r.avail),
                format!("`{}` {:.0}%", bar(r.pct / 100.0, 10), r.pct),
                r.inode_pct.map(|p| format!("{p:.0}%")).unwrap_or_else(|| "n/a".into()),
                notes.join("; "),
            ]
        })
        .collect();
    s.push_str(&if rows.is_empty() { "No file systems could be measured.\n".into() } else { table(&["Mount", "Device", "Type", "Size", "Used", "Free", "Use", "Inodes used", "Notes"], &rows) });
    s.push('\n');
    s
}

/// Hardware health: every temperature with its level and each limit's source, then SMART.
fn hardware_section(temps: &[sys::hw::Temp], smart: Option<&[sys::smart::Drive]>, hints: &[String], in_container: bool) -> String {
    use sys::hw::Heat;
    let mut s = String::from("## Hardware health\n\n");
    if in_container {
        s.push_str("This runs in a container: the sensors and drives belong to its host.\n\n");
        return s;
    }
    s.push_str("Each sensor is judged against the limits its own hardware gives: warm is close to hot; hot is where the hardware throttles, or its maker says it is too hot; critical is where it shuts down, or the kernel shuts the machine down. A ~ marks ctrlpanel's rule of thumb, used where the hardware gives no number.\n\n");
    if temps.is_empty() {
        s.push_str("No temperature sensors (normal in a VM). On hardware, load the sensor driver: coretemp or k10temp for the CPU, drivetemp for SATA drives; NVMe drives report on their own.\n\n");
    } else {
        let at = |t: &sys::hw::Temp, h: Heat| t.limits.iter().find(|l| l.level == h).map(|l| format!("{}{:.0} °C", if l.assumed { "~" } else { "" }, l.celsius)).unwrap_or_else(|| "n/a".into());
        let rows: Vec<Vec<String>> = temps
            .iter()
            .map(|t| {
                let h = t.level();
                let state = if h >= Heat::Hot { format!("**{}**", h.label()) } else { h.label().to_string() };
                let from: Vec<String> = t.limits.iter().map(|l| format!("{}: {}", l.level.label().to_lowercase(), l.source)).collect();
                let mut name = t.label.clone();
                if let Some(z) = &t.zone {
                    name.push_str(&format!(" ({z})"));
                }
                vec![name, t.driver.clone(), format!("{:.1} °C", t.celsius), state, at(t, Heat::Warm), at(t, Heat::Hot), at(t, Heat::Critical), from.join("; ")]
            })
            .collect();
        s.push_str(&table(&["Sensor", "Driver", "Now", "State", "Warm at", "Hot at", "Critical at", "Where the limits come from"], &rows));
        s.push('\n');
    }
    for h in hints {
        s.push_str(&format!("- {h}\n"));
    }
    if !hints.is_empty() {
        s.push('\n');
    }
    s.push_str("### Drives (SMART)\n\n");
    match smart {
        None => s.push_str("Not read: smartctl needs root and the smartmontools package.\n\n"),
        Some([]) => s.push_str("No drive answered smartctl (virtual disks usually don't).\n\n"),
        Some(d) => {
            use sys::smart::Level;
            let rows: Vec<Vec<String>> = d
                .iter()
                .map(|x| {
                    let health = match x.level() {
                        Level::Failing => format!("**{}**", x.health()),
                        _ => x.health(),
                    };
                    let na = || "n/a".to_string();
                    vec![x.dev.clone(), x.model.clone(), health, x.celsius.map(|c| format!("{c:.0} °C")).unwrap_or_else(na), x.hours.map(sys::smart::hours_text).unwrap_or_else(na), x.bad_sectors().map(|b| b.to_string()).unwrap_or_else(na), x.wear.map(|w| format!("{w}%")).unwrap_or_else(na), x.last_test()]
                })
                .collect();
            s.push_str(&table(&["Drive", "Model", "SMART health", "Temperature", "Powered on", "Bad sectors", "Wear", "Last self-test"], &rows));
            s.push('\n');
            // everything below a passing verdict, worst first, with what it means
            let notes: Vec<String> = d.iter().flat_map(|x| x.issues().into_iter().filter(|i| i.level >= Level::Note).map(move |i| format!("- {} {}: {}. {}\n", x.dev, i.level.label(), i.what, i.why))).collect();
            for n in &notes {
                s.push_str(n);
            }
            if !notes.is_empty() {
                s.push('\n');
            }
        }
    }
    s
}

/// The certificates the report covers: server ones (from configurations, Let's Encrypt and the
/// listening ports), and CAs only where something other than the trust store uses them.
fn report_certs(d: &Distro, listeners: &[sys::net::Listener]) -> Vec<sys::certs::Cert> {
    let ports: Vec<u16> = listeners.iter().filter(|l| l.proto.starts_with("tcp")).map(|l| l.port).collect();
    let mut certs = sys::certs::collect(d.family, &ports);
    certs.retain(|c| !c.ca || c.found.iter().any(|(_, w)| !w.starts_with("trusted CA")));
    certs.sort_by_key(|c| c.expires);
    certs
}

/// Certificates, soonest expiry first: what they cover, when they expire, who issued them,
/// whether the chain is trusted here, the key, and where they are used.
fn certificates_section(certs: &[sys::certs::Cert]) -> String {
    let mut s = String::from("## TLS certificates\n\n");
    let now = crate::util::now_epoch() as i64;
    let rows: Vec<Vec<String>> = certs
        .iter()
        .map(|c| {
            let days = c.days_left(now);
            let date = if c.expires > 0 { sys::aging::day_to_date(c.expires.div_euclid(86_400)) } else { c.not_after.clone() };
            let issuer = if c.self_signed { format!("self-signed ({})", c.issuer) } else { c.issuer.clone() };
            let trusted = match &c.chain {
                Ok(()) => "yes".to_string(),
                Err(e) => format!("no: {e}"),
            };
            vec![
                c.name.clone(),
                c.sans.join(", "),
                date,
                if days < 0 { "**expired**".into() } else if days < 30 { format!("**{days} days**") } else { format!("{days} days") },
                issuer,
                trusted,
                c.key.clone(),
                c.found.iter().map(|(p, w)| if w.is_empty() { p.clone() } else { format!("{p} ({w})") }).collect::<Vec<_>>().join(", "),
            ]
        })
        .collect();
    s.push_str(&if rows.is_empty() { "None found in server configurations, Let's Encrypt or on listening ports.\n".into() } else { table(&["Name", "Covers", "Expires", "Left", "Issuer", "Trusted here", "Key", "Where"], &rows) });
    s.push('\n');
    s
}

/// Modules that aren't plainly the kernel's, and the idle ones.
fn modules_section(d: &Distro, in_container: bool) -> String {
    let root = crate::fsys::Root::default();
    let inv = sys::modules::with_provenance(&root, d.family, sys::modules::inventory(&root));
    let mut s = String::from("## Kernel modules\n\n");
    if in_container {
        s.push_str("A container shares its host's kernel: these are the host's modules, managed there.\n\n");
    }
    if inv.loaded.is_empty() {
        s.push_str("No modules are loaded: the kernel has its drivers built in, or /proc/modules can't be read here.\n\n");
        return s;
    }
    let _ = writeln!(s, "{} loaded.\n", inv.loaded.len());
    let rows: Vec<Vec<String>> = inv.loaded.iter().filter(|p| p.trust != sys::modules::Trust::Kernel).map(|p| vec![p.name.clone(), p.trust.label().into(), p.package.clone(), p.why.clone()]).collect();
    s.push_str("### Not plainly the kernel's\n\n");
    s.push_str(&if rows.is_empty() { "None.\n".into() } else { table(&["Module", "Verdict", "Package", "Why"], &rows) });
    let idle: Vec<String> = inv.loaded.iter().filter(|p| p.usage.state == sys::modules::UseState::Idle).map(|p| format!("`{}`", p.name)).collect();
    let _ = writeln!(s, "\n### Idle ({})\n\nNothing references them and they drive no device: {}\n", idle.len(), if idle.is_empty() { "none".into() } else { idle.join(", ") });
    s
}

/// Settings changed from their defaults, and the suggestions for this machine.
fn tuning_section(ctx: &Ctx) -> String {
    use sys::tuning as tn;
    let rows = tn::read(ctx);
    let mut s = String::from("## Kernel tuning\n\n");
    if ctx.in_container {
        s.push_str("A container shares its host's kernel: these are the host's settings, and they are changed there.\n\n");
    }
    s.push_str("### Changed from the default\n\n");
    let changed: Vec<Vec<String>> = rows.iter().filter(|r| r.changed()).map(|r| vec![r.label(), r.value.clone().unwrap_or_default(), r.default.clone().map_or_else(|| r.knob().default.to_string(), |b| format!("{b} (the buckets)")), r.boot.as_ref().map(|b| b.1.clone()).unwrap_or_else(|| if r.dev.is_some() { "none found (the disk's driver may pick its own)".into() } else { "none found (changed since boot)".into() })]).collect();
    s.push_str(&if changed.is_empty() { "None.\n".into() } else { table(&["Setting", "Now", "Default", "Set at boot by"], &changed) });
    let sug = tn::suggest(&rows, &tn::Facts::gather(&crate::fsys::Root::default()));
    let _ = writeln!(s, "\n### Suggested ({})\n", sug.len());
    let srows: Vec<Vec<String>> = sug.iter().map(|x| vec![tn::KNOBS[x.knob].name.into(), x.want.clone(), x.why.clone(), x.source.clone()]).collect();
    s.push_str(&if srows.is_empty() { "None for what runs here.\n".into() } else { table(&["Setting", "Suggested", "Why", "Advice from"], &srows) });
    s.push('\n');
    s
}

/// A report: `section` is "full" or one of SECTIONS' ids.
pub fn build(d: &Distro, section: &str) -> Result<String, String> {
    let title = match section {
        "full" => "System report",
        s => SECTIONS.iter().find(|x| x.0 == s).map(|x| x.1).ok_or_else(|| format!("no report section {s}: full, {}", SECTIONS.iter().map(|x| x.0).collect::<Vec<_>>().join(", ")))?,
    };
    let ctx = Ctx::system(d.family);
    let want = |id: &str| section == "full" || section == id;
    let mut s = header(d, title);
    let listeners = if want("summary") || want("firewall") || want("certificates") { sys::net::sockets(true) } else { Vec::new() };
    let fw = if want("summary") || want("firewall") { firewall_now(d.family) } else { Fw::default() };
    let (fam, want_upd) = (d.family, want("summary") || want("packages"));
    let (audit, refreshed, upd) = std::thread::scope(|sc| {
        // the update check (seconds of apt or dnf) runs beside the audit; the package lists'
        // age is read before it, which may refresh expired lists itself (dnf does)
        let upd = sc.spawn(move || {
            let refreshed = metadata_time(fam);
            (refreshed, if want_upd { sys::packages::updates(fam) } else { Ok(Vec::new()) })
        });
        // the whole audit for the summary and the audit section; Packages alone needs two verdicts
        let audit = if want("summary") || want("security") {
            Some(Audit::run(&ctx))
        } else if want("packages") {
            Some(Audit::only(&ctx, &["upd-reboot-pending", "upd-auto"]))
        } else {
            None
        };
        let (refreshed, upd) = upd.join().unwrap_or_else(|_| (None, Err("the update check stopped unexpectedly".to_string())));
        (audit, refreshed, upd)
    });
    let disks = if want("summary") || want("storage") { disk_rows(&sys::storage::mounts(false)) } else { Vec::new() };
    let certs = (want("summary") || want("certificates")).then(|| report_certs(d, &listeners));
    // the container host's sensors aren't this system's
    // the hardware section reads every sensor (GPUs, the BMC, SMART as root); the summary the
    // sysfs ones
    let hw_all = (want("hardware") && !ctx.in_container && ctx.root.is_real()).then(|| sys::hw::everything(&ctx.root));
    let temps = (want("summary") || want("hardware")).then(|| match &hw_all {
        _ if ctx.in_container => Vec::new(),
        Some((t, _)) => t.clone(),
        None => sys::hw::temps(&ctx.root),
    });
    let smart = (want("hardware") && crate::util::is_root() && crate::util::which("smartctl") && !ctx.in_container).then(|| hw_all.as_ref().map(|h| h.1.clone()).unwrap_or_default());
    let hints = if want("hardware") && !ctx.in_container { sys::hw::hints(&ctx.root, temps.as_deref().unwrap_or(&[])) } else { Vec::new() };
    if section == "full" {
        s.push_str("Sections: ");
        // links to the headings, as GitHub and most viewers anchor them
        s.push_str(&SECTIONS.iter().map(|(_, t)| format!("[{t}](#{})", t.to_lowercase().replace(' ', "-").replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', ""))).collect::<Vec<_>>().join(" · "));
        s.push_str("\n\n");
    }
    if let Some(a) = &audit
        && want("summary")
    {
        s.push_str(&summary(a, &fw, &listeners, &upd, &disks, certs.as_deref(), if ctx.in_container { None } else { temps.as_deref() }));
    }
    if let Some(a) = &audit
        && want("security")
    {
        s.push_str(&security_section(a, d));
    }
    if want("firewall") {
        s.push_str(&firewall_section(&fw, &listeners));
    }
    if want("network") {
        s.push_str(&network_section());
    }
    if want("users") {
        s.push_str(&users_section());
    }
    if want("services") {
        s.push_str(&services_section());
    }
    if let Some(a) = &audit
        && want("packages")
    {
        s.push_str(&packages_section(d, &upd, refreshed, a));
    }
    if want("storage") {
        s.push_str(&storage_section(&disks));
    }
    if want("hardware") {
        s.push_str(&hardware_section(temps.as_deref().unwrap_or(&[]), smart.as_deref(), &hints, ctx.in_container));
    }
    if let Some(c) = &certs
        && want("certificates")
    {
        s.push_str(&certificates_section(c));
    }
    if want("modules") {
        s.push_str(&modules_section(d, ctx.in_container));
    }
    if want("tuning") {
        s.push_str(&tuning_section(&ctx));
    }
    s.push_str("---\n\n*Generated by ctrlpanel (AIP Linux Control Panel). A snapshot: it reads, it changes nothing.*\n");
    Ok(s)
}

/// Where the panel saves reports: /var/lib/ctrlpanel/reports as root, else ~/ctrlpanel-reports.
pub fn default_dir() -> String {
    if crate::util::is_root() { "/var/lib/ctrlpanel/reports".into() } else { format!("{}/ctrlpanel-reports", std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())) }
}

/// Write `text` as a new file in `dir` (made 0700 if missing), mode 0600; returns its path.
pub fn save(dir: &str, section: &str, text: &str) -> Result<String, String> {
    save_as(dir, section, "md", text)
}

/// [`save`] with another file extension (Copy's text files). With --dry-run nothing is written: every
/// file of this kind comes through here.
pub fn save_as(dir: &str, section: &str, ext: &str, text: &str) -> Result<String, String> {
    save_or_say(dir, section, ext, text, crate::util::dry_run())
}

/// [`save_as`], which says what it would do when this is a `dry` run.
fn save_or_say(dir: &str, section: &str, ext: &str, text: &str, dry: bool) -> Result<String, String> {
    if dry {
        return Err(format!("dry run: the file would be written to {dir}"));
    }
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    // given up on while the text was made: nothing is written at all
    if crate::progress::cancelled() {
        return Err("cancelled".into());
    }
    crate::progress::writing();
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{dir}: {e}"))?;
    let host: String = crate::util::read("/proc/sys/kernel/hostname").trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    let stamp = crate::util::fmt_local(crate::util::now_epoch() as i64).replace([' ', ':'], "").replace('-', "");
    // a second report in the same minute gets -2, -3...; create_new never overwrites
    let base = format!("{}/ctrlpanel-{section}-{host}-{stamp}", dir.trim_end_matches('/'));
    let mut n = 1;
    let (path, mut f) = loop {
        let path = if n == 1 { format!("{base}.{ext}") } else { format!("{base}-{n}.{ext}") };
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(f) => break (path, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(format!("{path}: {e}")),
        }
    };
    if let Err(e) = f.write_all(text.as_bytes()) {
        // half a report looks like a whole one
        let _ = std::fs::remove_file(&path);
        return Err(format!("{path}: {e}"));
    }
    crate::progress::wrote(path.as_str());
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dry run writes no report, no copy and no export, and makes no directory for one.
    #[test]
    fn a_dry_run_saves_nothing() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-report-dry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        let e = save_or_say(&d, "x", "txt", "text", true).unwrap_err();
        assert!(e.starts_with("dry run:") && e.contains(&d) && !dir.exists(), "{e}");
        let p = save_or_say(&d, "x", "txt", "text", false).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "text");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Hardware health: each sensor's level and limits with their sources, ~ for a rule of
    /// thumb, hot in bold; the summary's row; SMART unread said so; a container says whose.
    #[test]
    fn hardware_health() {
        use sys::hw::{Heat, Limit, Temp};
        let l = |level, celsius, source: &str, assumed| Limit { level, celsius, source: source.into(), assumed };
        let temps = vec![
            Temp { label: "CPU package".into(), driver: "coretemp".into(), celsius: 54.0, read: vec![("temp1_crit".into(), 100.0)], limits: vec![l(Heat::Warm, 90.0, "10 °C under the critical limit (ctrlpanel's margin)", true), l(Heat::Critical, 100.0, "TjMax (temp1_crit)", false)], zone: None, highest: None },
            Temp { label: "acpitz temp1".into(), driver: "acpitz".into(), celsius: 88.0, read: Vec::new(), limits: vec![l(Heat::Hot, 85.0, "passive trip point (thermal_zone0 trip_point_2)", false), l(Heat::Critical, 105.0, "critical trip point", false)], zone: Some("thermal_zone0".into()), highest: None },
        ];
        let s = hardware_section(&temps, None, &[], false);
        assert!(s.contains("| CPU package | coretemp | 54.0 °C | good | ~90 °C | n/a | 100 °C | warm: 10 °C under the critical limit (ctrlpanel's margin); critical: TjMax (temp1_crit) |"), "{s}");
        assert!(s.contains("| acpitz temp1 (thermal_zone0) | acpitz | 88.0 °C | **hot** | n/a | 85 °C | 105 °C |"), "{s}");
        assert!(s.contains("Not read: smartctl needs root"));
        assert!(hardware_section(&[], Some(&[]), &[], false).contains("No temperature sensors") && hardware_section(&[], Some(&[]), &[], false).contains("No drive answered"));
        assert!(hardware_section(&temps, None, &[], true).contains("belong to its host") && !hardware_section(&temps, None, &[], true).contains("CPU package"));
        assert_eq!(SECTIONS.iter().position(|x| x.0 == "hardware"), Some(8));
    }

    /// ufw's verbose status: status, incoming policy, rules with ranges and lists, v6 lines left out.
    #[test]
    fn ufw_status() {
        let out = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n80,443/tcp                 ALLOW IN    Anywhere\n6000:6007/tcp              DENY IN     10.0.0.0/8\n5432                       ALLOW IN    192.168.1.0/24\n22/tcp (v6)                ALLOW IN    Anywhere (v6)\n";
        let fw = parse_ufw(out);
        assert_eq!((fw.active, fw.default_in.as_str()), (Some(true), "deny"));
        assert_eq!(fw.rules.len(), 4);
        assert_eq!(fw.rules[1].ports, vec![(80, 80), (443, 443)]);
        assert_eq!(fw.rules[2].ports, vec![(6000, 6007)]);
        assert!(!fw.rules[2].allow);
        assert_eq!(verdict(&fw, 443, "tcp6"), ("allowed by rule 80,443/tcp".to_string(), true));
        assert!(verdict(&fw, 6003, "tcp").0.contains("blocked by rule"));
        assert!(verdict(&fw, 5432, "tcp").0.contains("from 192.168.1.0/24"));
        assert_eq!(verdict(&fw, 3306, "tcp"), ("blocked by the default policy (deny)".to_string(), false));
        assert!(!verdict(&fw, 53, "udp").1, "udp not covered by a tcp rule");
    }

    /// The lines ufw prints besides the plain ones, each with what it means for its port: application
    /// profiles, interfaces, addresses, IPv6 alone, comments, routed traffic; one it can't read.
    #[test]
    fn ufw_lines() {
        let one = |line: &str| parse_ufw(&format!("Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n\nTo                         Action      From\n--                         ------      ----\n{line}\n"));
        for (line, port, proto, says) in [
            ("22/tcp (OpenSSH)           ALLOW IN    Anywhere                  ", 22, "tcp", "allowed by rule 22/tcp (OpenSSH)"),
            ("80,443/tcp (Nginx Full)    ALLOW IN    Anywhere                   # web", 443, "tcp6", "allowed by rule 80,443/tcp (Nginx Full)"),
            ("8080/tcp on eth0           ALLOW IN    Anywhere                  ", 8080, "tcp", "allowed on eth0 (rule 8080/tcp on eth0)"),
            ("6000:6007/tcp on a-long-if-name ALLOW IN    Anywhere                  ", 6001, "tcp", "allowed on a-long-if-name"),
            ("10.0.0.5 8443/tcp          ALLOW IN    192.168.1.0/24            ", 8443, "tcp", "allowed from 192.168.1.0/24, to 10.0.0.5"),
            ("Anywhere                   ALLOW IN    10.0.0.0/8                ", 5000, "udp", "allowed from 10.0.0.0/8"),
            ("Anywhere on wg0            ALLOW IN    Anywhere                  ", 5000, "udp", "allowed on wg0"),
            ("22/tcp (v6)                ALLOW IN    Anywhere (v6)             ", 22, "tcp6", "allowed over IPv6"),
            ("2001:db8::1 22/tcp         ALLOW IN    2001:db8::/32             ", 22, "tcp6", "allowed from 2001:db8::/32"),
            ("25/tcp                     ALLOW IN    Anywhere                   (log)", 25, "tcp", "allowed by rule 25/tcp"),
            ("443/tcp                    DENY IN     10.9.0.0/16               \n443/tcp                    ALLOW IN    Anywhere                  ", 443, "tcp", "allowed by rule 443/tcp"),
            ("Samba                      ALLOW IN    Anywhere                  ", 445, "tcp", "unknown"),
            ("22/tcp                     LIMIT IN    Anywhere                  ", 22, "tcp", "allowed by rule 22/tcp"),
        ] {
            let (why, open) = verdict(&one(line), port, proto);
            assert!(open && why.starts_with(says), "{line}: {why}");
        }
        for (line, port, proto, says) in [
            ("22/tcp                     DENY FWD    Anywhere                  ", 22, "tcp", "blocked by the default policy (deny)"),
            ("22/tcp                     ALLOW FWD   Anywhere                  ", 22, "tcp", "blocked by the default policy (deny)"),
            ("22/tcp                     ALLOW OUT   Anywhere                  ", 22, "tcp", "blocked by the default policy (deny)"),
            ("Anywhere/esp               ALLOW IN    Anywhere/esp              ", 22, "tcp", "blocked by the default policy (deny)"),
            ("9300                       REJECT IN   Anywhere                  ", 9300, "udp", "blocked by rule 9300"),
            ("443/tcp                    DENY IN     10.9.0.0/16               ", 443, "tcp", "blocked by rule 443/tcp"),
        ] {
            assert!(!verdict(&one(line), port, proto).1, "{line}");
            assert!(verdict(&one(line), port, proto).0.starts_with(says), "{line}: {}", verdict(&one(line), port, proto).0);
        }
    }

    /// A port firewalld sends on is open, whoever listens on it here: traffic to it goes to the other
    /// port, or to another host. That port can only be reached through it.
    #[test]
    fn firewalld_forward_ports() {
        let out = "public (active)\n  target: default\n  services: ssh\n  ports: \n  forward-ports: \n\tport=80:proto=tcp:toport=8081:toaddr=\n\tport=443:proto=tcp:toport=8443:toaddr=10.0.0.7\n\tport=25:proto=tcp:toport=:toaddr=2001:db8::7\n  source-ports: \n";
        let fw = parse_firewalld(true, out, &|_: &str| vec![(22, 22, "tcp".to_string())]);
        assert_eq!(verdict(&fw, 80, "tcp"), ("allowed by rule port 80 sent on to 8081".into(), true));
        assert_eq!(verdict(&fw, 8081, "tcp"), ("allowed by rule port 80 sent on to 8081".into(), true));
        assert_eq!(verdict(&fw, 443, "tcp"), ("allowed by rule port 443 sent on to 10.0.0.7 port 8443".into(), true));
        assert_eq!(verdict(&fw, 25, "tcp"), ("allowed by rule port 25 sent on to 2001:db8::7".into(), true));
        assert!(!verdict(&fw, 8443, "tcp").1 && !verdict(&fw, 80, "udp").1);
    }

    /// firewalld: the default target rejects; services take their ports from the definitions.
    #[test]
    fn firewalld_list() {
        let out = "public (active)\n  target: default\n  interfaces: eth0\n  services: ssh dhcpv6-client\n  ports: 8443/tcp 6000-6007/udp\n";
        let svc = |n: &str| if n == "ssh" { vec![(22, 22, "tcp".to_string())] } else { vec![] };
        let fw = parse_firewalld(true, out, &svc);
        assert_eq!(fw.default_in, "reject");
        assert!(verdict(&fw, 22, "tcp").1 && verdict(&fw, 8443, "tcp").1 && verdict(&fw, 6005, "udp").1);
        assert!(!verdict(&fw, 3306, "tcp").1);
        let none = Fw { tool: "none".into(), active: Some(false), ..Fw::default() };
        assert_eq!(verdict(&none, 22, "tcp"), ("open: no active firewall".to_string(), true));
    }

    /// The diagram: reachable ports solid, blocked ones dotted, loopback under "this host only",
    /// and nothing Mermaid would read as syntax inside a label.
    #[test]
    fn diagram() {
        let fw = parse_ufw("Status: active\nDefault: deny (incoming), allow (outgoing)\nTo  Action  From\n--  ------  ----\n22/tcp                     ALLOW IN    Anywhere\n");
        let l = |port: u16, local: &str, proc_: &str, exposed: bool| sys::net::Listener { proto: "tcp".into(), local: local.into(), remote: String::new(), state: "LISTEN".into(), process: proc_.into(), port, exposed };
        let d = firewall_diagram(&fw, &[l(22, "0.0.0.0:22", "812/sshd", true), l(631, "0.0.0.0:631", "90/cups[d]", true), l(5432, "127.0.0.1:5432", "77/postgres", false)]);
        assert!(d.contains("fw -->|\"reaches it\"| p0[\"sshd<br/>tcp 0.0.0.0:22\"]"), "{d}");
        assert!(d.contains("fw -. \"blocked\" .-> p1[\"cups d<br/>tcp 0.0.0.0:631\"]"), "{d}");
        assert!(d.contains("lo --- p2[\"postgres<br/>tcp 127.0.0.1:5432\"]"), "{d}");
        assert!(d.starts_with("```mermaid\nflowchart LR\n") && d.ends_with("```\n"));
    }

    /// Cells escape pipes (so a command reads as it ran) and lose line breaks; bars are their width.
    #[test]
    fn cells_and_bars() {
        assert_eq!(cell("a|b\nc"), "a\\|b c");
        assert_eq!(bar(0.5, 10).chars().count(), 10);
        assert_eq!(bar(2.0, 4), "████");
        assert!(table(&["A"], &[vec!["x || true".into()]]).contains("| x \\|\\| true |"));
    }

    /// Each file system once: a second mount of a path, a bind mount of a listed file system and
    /// a mount with no size are folded or left out; use counts root's reserve as df does.
    #[test]
    fn disk_rows_fold() {
        use sys::storage::Mount;
        let m = |target: &str, dev: &str, size: u64, used: u64, avail: u64| Mount { target: target.into(), source: "/dev/vda".into(), fstype: "ext4".into(), options: "rw".into(), size, used, avail, inodes: 100, inodes_free: 5, dev: dev.into(), answer: None };
        let overlay = Mount { fstype: "overlay".into(), ..m("/var/lib/docker/rootfs/overlayfs/e14776", "0:42", 100, 50, 40) };
        let rows = disk_rows(&[m("/", "254:0", 100, 50, 40), m("/dev/shm", "0:24", 10, 0, 10), m("/dev/shm", "0:28", 10, 0, 10), m("/var/lib/docker", "254:0", 100, 50, 40), m("/proc", "0:21", 0, 0, 0), overlay]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].also, vec!["/var/lib/docker".to_string()]);
        assert!((rows[0].pct - 55.555).abs() < 0.01, "{}", rows[0].pct);
        assert_eq!(rows[0].inode_pct.map(|p| p.round()), Some(95.0));
        assert!(storage_section(&rows).contains("inodes nearly used up"));
    }

    /// Words for uptime, cut text, and the holder of a socket no process here owns.
    #[test]
    fn small_words() {
        assert_eq!(uptime_words(3600), "0 days, 1 hour");
        assert_eq!(uptime_words(86_400 + 7200), "1 day, 2 hours");
        assert_eq!(clip("one two three four", 9), "one two…");
        assert_eq!(clip("short", 9), "short");
        assert_eq!(holder("812/sshd"), "sshd");
    }
}
