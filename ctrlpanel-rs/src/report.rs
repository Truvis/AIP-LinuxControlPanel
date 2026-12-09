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

use crate::distro::{Distro, Family};
use crate::security::{self, catalog, Ctx, Status};
use crate::sys;
use crate::util::{fmt_bytes, sanitize};

/// The sections, in report order: id, title.
pub const SECTIONS: [(&str, &str); 11] = [
    ("summary", "Summary"),
    ("security", "Hardening audit"),
    ("firewall", "Firewall and exposure"),
    ("network", "Network"),
    ("users", "Accounts and access"),
    ("services", "Services"),
    ("packages", "Packages and updates"),
    ("storage", "Storage"),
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
}

/// One incoming rule.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FwRule {
    /// As the tool names it (22/tcp, 80,443/tcp, OpenSSH, ssh).
    pub what: String,
    /// The ports it covers; empty when they couldn't be worked out (an application profile).
    pub ports: Vec<(u16, u16)>,
    /// tcp, udp, or "" for both.
    pub proto: String,
    /// Allows (true) or denies, rejects or limits (limit counts as allow).
    pub allow: bool,
    /// Where from (Anywhere, an address, a network).
    pub from: String,
}

/// "22", "80,443", "6000:6007" into port ranges.
fn port_ranges(s: &str) -> Vec<(u16, u16)> {
    s.split(',')
        .filter_map(|p| match p.split_once([':', '-']) {
            Some((a, b)) => Some((a.trim().parse().ok()?, b.trim().parse().ok()?)),
            None => p.trim().parse().ok().map(|n| (n, n)),
        })
        .collect()
}

/// `ufw status verbose`: the status line, the default policy, and the rules table (To, Action,
/// From, split at runs of two or more spaces; the v6 duplicates are left out).
pub fn parse_ufw(out: &str) -> Fw {
    let mut fw = Fw { tool: "ufw".into(), ..Fw::default() };
    let mut in_table = false;
    for l in out.lines() {
        let t = l.trim();
        if let Some(st) = t.strip_prefix("Status:") {
            fw.active = Some(st.trim() == "active");
        } else if let Some(d) = t.strip_prefix("Default:") {
            fw.default_in = d.split(',').find(|p| p.contains("(incoming)")).map(|p| p.replace("(incoming)", "").trim().to_string()).unwrap_or_default();
        } else if t.starts_with("--") {
            in_table = true;
        } else if in_table && !t.is_empty() && !t.contains("(v6)") {
            let cols: Vec<&str> = t.split("  ").map(str::trim).filter(|c| !c.is_empty()).collect();
            if cols.len() < 3 || cols[1].contains("OUT") {
                continue;
            }
            let (to, action, from) = (cols[0], cols[1], cols[2]);
            let (ports, proto) = match to.split_once('/') {
                Some((p, pr)) => (port_ranges(p), pr.to_string()),
                None => (port_ranges(to), String::new()),
            };
            fw.rules.push(FwRule { what: to.into(), ports, proto, allow: action.starts_with("ALLOW") || action.starts_with("LIMIT"), from: from.into() });
        }
    }
    fw
}

/// A firewalld service's ports by its name: (first, last, protocol) for each.
pub type ServicePorts = dyn Fn(&str) -> Vec<(u16, u16, String)>;

/// `firewall-cmd --list-all` for the default zone: its target, services (their ports from the
/// service definitions `svc_ports` gives) and ports. firewalld's "default" target rejects what
/// no rule allows.
pub fn parse_firewalld(state_ok: bool, out: &str, svc_ports: &ServicePorts) -> Fw {
    let mut fw = Fw { tool: "firewalld".into(), active: Some(state_ok), ..Fw::default() };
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
                let p = svc_ports(svc);
                let proto = p.first().map(|x| x.2.clone()).unwrap_or_default();
                fw.rules.push(FwRule { what: svc.into(), ports: p.iter().map(|x| (x.0, x.1)).collect(), proto, allow: true, from: "Anywhere".into() });
            }
        } else if let Some(s) = l.strip_prefix("ports:") {
            for p in s.split_whitespace() {
                let (pp, proto) = p.split_once('/').unwrap_or((p, ""));
                fw.rules.push(FwRule { what: p.into(), ports: port_ranges(pp), proto: proto.into(), allow: true, from: "Anywhere".into() });
            }
        }
    }
    fw
}

/// A firewalld service's ports from its definition (/etc/firewalld/services wins over
/// /usr/lib/firewalld/services): `<port protocol="tcp" port="22"/>`.
fn firewalld_service_ports(name: &str) -> Vec<(u16, u16, String)> {
    let safe = name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    let text = ["/etc/firewalld/services", "/usr/lib/firewalld/services"].iter().find_map(|d| if safe { std::fs::read_to_string(format!("{d}/{name}.xml")).ok() } else { None }).unwrap_or_default();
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
        Manager::Firewalld => parse_firewalld(true, &ctx.cmd(&["firewall-cmd", "--list-all"]).out, &firewalld_service_ports),
        // a hand-written ruleset: its default is known, its rules aren't read port by port
        m @ (Manager::Nftables | Manager::Iptables) => Fw { tool: m.tool().into(), active: Some(true), default_in: if st.v4 { "drop".into() } else { "accept".into() }, ..Fw::default() },
        Manager::None => Fw { tool: "none".into(), active: Some(false), ..Fw::default() },
    };
    fw.summary = st.summary();
    fw.warnings = st.warnings.clone();
    fw
}

/// What happens to traffic from other hosts to `port`/`proto`, and whether it gets in.
pub fn verdict(fw: &Fw, port: u16, proto: &str) -> (String, bool) {
    if fw.tool == "none" || fw.active == Some(false) {
        return ("open: no active firewall".into(), true);
    }
    if fw.tool == "nftables" || fw.tool == "iptables" {
        return (format!("unknown: {} rules of your own (read them in Network > Firewall)", fw.tool), true);
    }
    let base = proto.trim_end_matches('6');
    if let Some(r) = fw.rules.iter().find(|r| r.ports.iter().any(|(a, b)| (*a..=*b).contains(&port)) && (r.proto.is_empty() || r.proto == base)) {
        return if r.allow {
            (if r.from.starts_with("Anywhere") || r.from.is_empty() { format!("allowed by rule {}", r.what) } else { format!("allowed from {} (rule {})", r.from, r.what) }, true)
        } else {
            (format!("blocked by rule {}", r.what), false)
        };
    }
    match fw.default_in.as_str() {
        "allow" | "accept" => ("open: the default policy allows it".into(), true),
        "" => ("no rule; default policy unknown".into(), true),
        p => (format!("blocked by the default policy ({p})"), false),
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
    let _ = writeln!(s, "  net([\"Other hosts\"]) --> fw{{\"{} {state}<br/>incoming: {}\"}}", mm(&fw.tool), mm(if fw.default_in.is_empty() { "?" } else { &fw.default_in }));
    let mut local = false;
    for (i, l) in listeners.iter().take(40).enumerate() {
        let who = l.process.split('/').nth(1).unwrap_or(&l.process);
        let label = format!("{}<br/>{} {}", mm(who), mm(&l.proto), mm(&l.local));
        if l.exposed {
            let (why, open) = verdict(fw, l.port, &l.proto);
            let short = if fw.tool == "nftables" { "rules not interpreted" } else if open { "reaches it" } else { "blocked" };
            if open {
                let _ = writeln!(s, "  fw -->|\"{short}\"| p{i}[\"{label}\"]");
            } else {
                let _ = writeln!(s, "  fw -. \"{short}\" .-> p{i}[\"{label}\"]");
            }
            let _ = why;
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

/// The report's heading block: host, system, kernel, when, by what.
fn header(d: &Distro, title: &str) -> String {
    let host = crate::util::read("/proc/sys/kernel/hostname").trim().to_string();
    let kernel = crate::util::read("/proc/sys/kernel/osrelease").trim().to_string();
    let up = sys::proc::uptime_secs();
    let now = crate::util::fmt_local(crate::util::now_epoch() as i64);
    let mut s = format!("# {title}: {}\n\n", cell(&host));
    s.push_str(&table(
        &["", ""],
        &[
            vec!["Host".into(), host],
            vec!["System".into(), if d.name.contains(&d.version) { d.name.clone() } else { format!("{} {}", d.name, d.version) }],
            vec!["Kernel".into(), kernel],
            vec!["Up".into(), format!("{} days, {} hours", up / 86_400, up % 86_400 / 3600)],
            vec!["Virtualization".into(), crate::util::virt()],
            vec!["Generated".into(), now],
            vec!["By".into(), format!("ctrlpanel {}{}", env!("CARGO_PKG_VERSION"), if crate::util::is_root() { " as root" } else { " as a normal user: root-only files weren't read" })],
        ],
    ));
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

    /// How many checks have each status.
    fn count(&self, st: Status) -> usize {
        self.findings.iter().filter(|f| f.status == st).count()
    }
}

/// Summary: the score and the headline numbers.
fn summary(d: &Distro, a: &Audit, fw: &Fw, listeners: &[sys::net::Listener]) -> String {
    let mut s = String::from("## Summary\n\n");
    let score = security::score(&a.cat, &a.findings);
    if let Some(sc) = score {
        let _ = writeln!(s, "```text\nHardening score  {} {sc}%\n```\n", bar(sc as f64 / 100.0, 30));
    }
    let open: Vec<&sys::net::Listener> = listeners.iter().filter(|l| l.exposed && verdict(fw, l.port, &l.proto).1).collect();
    let upd = sys::packages::updates(d.family).ok();
    let failed = sys::systemd::units("service").map(|u| u.iter().filter(|x| x.active == "failed").count()).unwrap_or(0);
    let rows = vec![
        vec!["Checks failing".into(), a.count(Status::Fail).to_string()],
        vec!["Checks warning".into(), a.count(Status::Warn).to_string()],
        vec!["Checks passing".into(), a.count(Status::Pass).to_string()],
        vec!["Firewall".into(), format!("{} ({})", fw.tool, match fw.active { Some(true) => "active", Some(false) => "inactive", None => "unknown" })],
        vec!["Ports other hosts can reach".into(), open.len().to_string()],
        vec!["Pending updates".into(), upd.as_ref().map_or("unknown".into(), |u| format!("{} ({} security)", u.len(), u.iter().filter(|x| x.security).count()))],
        vec!["Failed services".into(), failed.to_string()],
    ];
    s.push_str(&table(&["", ""], &rows));
    s.push('\n');
    s
}

/// The hardening audit: the score by category, then every failing and warning check with its
/// evidence and references, then the passing ones in one line each.
fn security_section(a: &Audit) -> String {
    let mut s = String::from("## Hardening audit\n\n");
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
        let rows: Vec<Vec<String>> = (0..a.cat.len())
            .filter(|&i| a.findings[i].status == st)
            .map(|i| {
                let (c, f) = (&a.cat[i], &a.findings[i]);
                let refs: Vec<String> = c.refs.list().into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}: {v}")).collect();
                // the detail, then the first few specifics behind it (the evidence)
                let mut found = f.detail.clone();
                if !f.items.is_empty() && !f.items.iter().all(|x| found.contains(x.as_str())) {
                    let more = if f.items.len() > 4 { format!("; and {} more", f.items.len() - 4) } else { String::new() };
                    found = format!("{found}: {}{more}", f.items.iter().take(4).cloned().collect::<Vec<_>>().join("; "));
                }
                vec![format!("`{}`", c.id), c.severity.label().into(), c.title.into(), found, refs.join("; ")]
            })
            .collect();
        let _ = writeln!(s, "### {title} ({})\n", rows.len());
        if rows.is_empty() {
            s.push_str("None.\n\n");
        } else {
            s.push_str(&table(&["Check", "Severity", "What", "Found", "References"], &rows));
            s.push('\n');
        }
    }
    let passing: Vec<String> = (0..a.cat.len()).filter(|&i| a.findings[i].status == Status::Pass).map(|i| format!("`{}`", a.cat[i].id)).collect();
    let _ = writeln!(s, "### Passing ({})\n\n{}\n", passing.len(), passing.join(", "));
    let na: Vec<String> = (0..a.cat.len()).filter(|&i| a.findings[i].status == Status::Na).map(|i| format!("`{}` ({})", a.cat[i].id, cell(&a.findings[i].detail))).collect();
    if !na.is_empty() {
        let _ = writeln!(s, "<details><summary>Not applicable here ({})</summary>\n\n{}\n\n</details>\n", na.len(), na.join("<br>\n"));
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
    s.push_str(&firewall_diagram(fw, listeners));
    s.push('\n');
    if !fw.rules.is_empty() {
        s.push_str("### Incoming rules\n\n");
        let rows: Vec<Vec<String>> = fw.rules.iter().map(|r| vec![r.what.clone(), if r.allow { "allow".into() } else { "deny".into() }, if r.proto.is_empty() { "any".into() } else { r.proto.clone() }, r.from.clone()]).collect();
        s.push_str(&table(&["Rule", "Action", "Protocol", "From"], &rows));
        s.push('\n');
    }
    s.push_str("### Listening ports\n\n");
    let rows: Vec<Vec<String>> = listeners
        .iter()
        .map(|l| {
            let (why, open) = if l.exposed { verdict(fw, l.port, &l.proto) } else { ("this host only (loopback)".into(), false) };
            vec![l.port.to_string(), l.proto.clone(), l.local.clone(), l.process.clone(), if l.exposed && open { format!("**{why}**") } else { why }]
        })
        .collect();
    s.push_str(&table(&["Port", "Protocol", "Address", "Process", "From other hosts"], &rows));
    s.push('\n');
    s
}

/// Interfaces and their addresses.
fn network_section() -> String {
    let mut s = String::from("## Network\n\n");
    let rows: Vec<Vec<String>> = sys::net::interfaces().iter().map(|i| vec![i.name.clone(), i.state.clone(), i.addrs.join(", "), i.mac.clone()]).collect();
    s.push_str(&table(&["Interface", "State", "Addresses", "MAC"], &rows));
    s.push('\n');
    s
}

/// People's accounts, who can become root, sudo rules, who is logged in.
fn users_section() -> String {
    let mut s = String::from("## Accounts and access\n\n");
    let acc = sys::users::accounts();
    let rows: Vec<Vec<String>> = acc.iter().filter(|a| a.human || a.uid == 0).map(|a| vec![a.name.clone(), a.uid.to_string(), a.password.clone(), a.shell.clone(), a.groups.join(", ")]).collect();
    s.push_str("### Accounts that can log in\n\n");
    s.push_str(&table(&["Account", "UID", "Password", "Shell", "Groups"], &rows));
    s.push_str("\n### Privileged groups\n\n");
    let rows: Vec<Vec<String>> = sys::users::groups().iter().filter(|g| !g.note.is_empty() && !g.members.is_empty()).map(|g| vec![g.name.clone(), g.members.join(", "), g.note.into()]).collect();
    s.push_str(&table(&["Group", "Members", "Why it matters"], &rows));
    let sudo = sys::users::sudoers();
    if !sudo.is_empty() {
        let _ = writeln!(s, "\n### sudo rules\n\n```text\n{}\n```", sudo.iter().map(|l| sanitize(l)).collect::<Vec<_>>().join("\n"));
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

/// Pending updates, security first, and held packages.
fn packages_section(d: &Distro) -> String {
    let mut s = String::from("## Packages and updates\n\n");
    match sys::packages::updates(d.family) {
        Ok(mut u) => {
            u.sort_by(|a, b| b.security.cmp(&a.security).then(a.name.cmp(&b.name)));
            let _ = writeln!(s, "{} pending, {} of them security updates (from cached metadata).\n", u.len(), u.iter().filter(|x| x.security).count());
            if !u.is_empty() {
                let rows: Vec<Vec<String>> = u.iter().map(|x| vec![x.name.clone(), x.from.clone(), x.to.clone(), if x.security { "security".into() } else { String::new() }]).collect();
                s.push_str(&table(&["Package", "Installed", "Available", ""], &rows));
            }
        }
        Err(e) => {
            let _ = writeln!(s, "Updates couldn't be listed: {}", cell(&e));
        }
    }
    let holds = sys::repos::holds(d.family);
    if !holds.is_empty() {
        let _ = writeln!(s, "\nHeld at their version: {}", holds.join(", "));
    }
    s.push('\n');
    s
}

/// Mounts with usage bars.
fn storage_section() -> String {
    let mut s = String::from("## Storage\n\n```text\n");
    for m in sys::storage::mounts(false).iter().filter(|m| m.size > 0) {
        let frac = m.used as f64 / m.size as f64;
        let _ = writeln!(s, "{:<28} {} {:>3.0}%  {} of {}  {}", crate::util::ellipsize(&m.target, 28), bar(frac, 20), frac * 100.0, fmt_bytes(m.used), fmt_bytes(m.size), m.fstype);
    }
    s.push_str("```\n\n");
    s
}

/// Certificates, soonest expiry first.
fn certificates_section(d: &Distro, listeners: &[sys::net::Listener]) -> String {
    let mut s = String::from("## TLS certificates\n\n");
    let ports: Vec<u16> = listeners.iter().filter(|l| l.proto.starts_with("tcp")).map(|l| l.port).collect();
    let mut certs = sys::certs::collect(d.family, &ports);
    certs.retain(|c| !c.ca || c.found.iter().any(|(_, w)| !w.starts_with("trusted CA")));
    certs.sort_by_key(|c| c.expires);
    let now = crate::util::now_epoch() as i64;
    let rows: Vec<Vec<String>> = certs
        .iter()
        .map(|c| {
            let days = (c.expires - now) / 86_400;
            vec![c.name.clone(), c.not_after.clone(), if days < 0 { "**expired**".into() } else if days < 30 { format!("**{days} days**") } else { format!("{days} days") }, c.issuer.clone(), c.found.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>().join(", ")]
        })
        .collect();
    s.push_str(&if rows.is_empty() { "None found in server configurations, Let's Encrypt or on listening ports.\n".into() } else { table(&["Name", "Expires", "Left", "Issuer", "Where"], &rows) });
    s.push('\n');
    s
}

/// Modules that aren't plainly the kernel's, and the idle ones.
fn modules_section(d: &Distro) -> String {
    let root = crate::fsys::Root::default();
    let inv = sys::modules::with_provenance(&root, d.family, sys::modules::inventory(&root));
    let mut s = format!("## Kernel modules\n\n{} loaded.\n\n", inv.loaded.len());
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
    let mut s = String::from("## Kernel tuning\n\n### Changed from the default\n\n");
    let changed: Vec<Vec<String>> = rows.iter().filter(|r| r.changed()).map(|r| vec![r.label(), r.value.clone().unwrap_or_default(), r.knob().default.into(), r.boot.as_ref().map(|b| b.1.clone()).unwrap_or_default()]).collect();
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
    let audit = (want("summary") || want("security")).then(|| Audit::run(&ctx));
    if section == "full" {
        s.push_str("Sections: ");
        // links to the headings, as GitHub and most viewers anchor them
        s.push_str(&SECTIONS.iter().map(|(_, t)| format!("[{t}](#{})", t.to_lowercase().replace(' ', "-").replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', ""))).collect::<Vec<_>>().join(" · "));
        s.push_str("\n\n");
    }
    if let Some(a) = &audit
        && want("summary")
    {
        s.push_str(&summary(d, a, &fw, &listeners));
    }
    if let Some(a) = &audit
        && want("security")
    {
        s.push_str(&security_section(a));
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
    if want("packages") {
        s.push_str(&packages_section(d));
    }
    if want("storage") {
        s.push_str(&storage_section());
    }
    if want("certificates") {
        s.push_str(&certificates_section(d, &listeners));
    }
    if want("modules") {
        s.push_str(&modules_section(d));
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
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{dir}: {e}"))?;
    let host: String = crate::util::read("/proc/sys/kernel/hostname").trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    let stamp = crate::util::fmt_local(crate::util::now_epoch() as i64).replace([' ', ':'], "").replace('-', "");
    // a second report in the same minute gets -2, -3...; create_new never overwrites
    let base = format!("{}/ctrlpanel-{section}-{host}-{stamp}", dir.trim_end_matches('/'));
    let mut n = 1;
    let (path, mut f) = loop {
        let path = if n == 1 { format!("{base}.md") } else { format!("{base}-{n}.md") };
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(f) => break (path, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(format!("{path}: {e}")),
        }
    };
    f.write_all(text.as_bytes()).map_err(|e| format!("{path}: {e}"))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
