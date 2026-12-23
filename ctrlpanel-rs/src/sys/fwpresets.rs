// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Firewall rule sets applied at once: presets by task (a web server, a mail server...) and one
//! built from what listens now, each a list of allows the firewall in charge gets as one change
//! behind the keep timer. With "only these", the other allow rules go, so incoming traffic is
//! denied unless something on the list needs it: deny by default, as NIST SP 800-41 rev. 1
//! (section 4.1) recommends for incoming TCP and UDP.
//!
//! SSH is always on the list (the ports sshd listens on, and the one this session came in on),
//! and so are the DHCP client ports when other rules are removed, so a change can't cut off the
//! session or the machine's address. Ports are IANA's (service-names-port-numbers registry).

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::engine::Plan;
use crate::security::Ctx;
use crate::sys::firewall::{self, State};
use crate::sys::manage::Rule;
use crate::sys::net::Listener;

/// One port to allow, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Want {
    /// The port.
    pub port: u16,
    /// tcp or udp.
    pub proto: String,
    /// What it is for: the processes listening on it, or the preset's name for it.
    pub why: String,
    /// SSH: always allowed, from anywhere.
    pub ssh: bool,
    /// Chosen; a port that is usually not a service (a client's, an ephemeral one) starts unchosen.
    pub on: bool,
}

/// A preset: a task and the ports it needs.
pub struct Preset {
    /// Its name on the command line.
    pub id: &'static str,
    /// Its title.
    pub title: &'static str,
    /// The ports, each with the service's name: (port, protocol, name).
    pub ports: &'static [(u16, &'static str, &'static str)],
}

/// The presets (ports from IANA's service-names-port-numbers registry). SSH comes with each.
pub const PRESETS: &[Preset] = &[
    Preset { id: "ssh", title: "SSH only", ports: &[] },
    Preset { id: "web", title: "Web server (HTTP, HTTPS, HTTP/3)", ports: &[(80, "tcp", "http"), (443, "tcp", "https"), (443, "udp", "https (HTTP/3, QUIC)")] },
    Preset { id: "mail", title: "Mail server (SMTP, submission, IMAPS, POP3S)", ports: &[(25, "tcp", "smtp"), (465, "tcp", "submissions"), (587, "tcp", "submission"), (993, "tcp", "imaps"), (995, "tcp", "pop3s")] },
    Preset { id: "dns", title: "DNS server", ports: &[(53, "tcp", "domain"), (53, "udp", "domain")] },
    Preset { id: "ntp", title: "Time server (NTP)", ports: &[(123, "udp", "ntp")] },
    Preset { id: "dhcp", title: "DHCP server", ports: &[(67, "udp", "bootps")] },
    Preset { id: "files", title: "File server (NFSv4, SMB)", ports: &[(2049, "tcp", "nfs"), (445, "tcp", "microsoft-ds (SMB)")] },
    Preset { id: "postgres", title: "PostgreSQL", ports: &[(5432, "tcp", "postgresql")] },
    Preset { id: "mysql", title: "MySQL / MariaDB", ports: &[(3306, "tcp", "mysql")] },
    Preset { id: "redis", title: "Redis", ports: &[(6379, "tcp", "redis")] },
    Preset { id: "mongodb", title: "MongoDB", ports: &[(27017, "tcp", "mongodb")] },
    Preset { id: "desktop", title: "Remote desktop (RDP, VNC)", ports: &[(3389, "tcp", "ms-wbt-server (RDP)"), (5900, "tcp", "rfb (VNC)")] },
];

/// The ports SSH is reached on: where sshd listens, and the server port of this session
/// (SSH_CONNECTION is "client port server port"); 22 when neither is known.
pub fn ssh_ports(listeners: &[Listener], session: Option<&str>) -> BTreeSet<u16> {
    let mut p: BTreeSet<u16> = listeners.iter().filter(|l| l.exposed && l.proto.starts_with("tcp") && proc_name(&l.process) == "sshd").map(|l| l.port).collect();
    if let Some(port) = session.and_then(|s| s.split_whitespace().nth(3)).and_then(|p| p.parse::<u16>().ok()) {
        p.insert(port);
    }
    if p.is_empty() {
        p.insert(22);
    }
    p
}

/// The program in a Listener's "pid/name".
fn proc_name(p: &str) -> &str {
    p.split_once('/').map(|(_, n)| n).unwrap_or(p)
}

/// The SSH entries every list starts with.
fn ssh_wants(ssh: &BTreeSet<u16>) -> Vec<Want> {
    ssh.iter().map(|&port| Want { port, proto: "tcp".into(), why: "ssh (always allowed: this keeps you connected)".into(), ssh: true, on: true }).collect()
}

/// Why a listening port starts unchosen: a client's port, local discovery, or one from the
/// ephemeral range that changes when the program restarts.
fn usually_not_a_service(port: u16, proto: &str) -> Option<&'static str> {
    match (port, proto) {
        (68, "udp") => Some("the DHCP client's port"),
        (546, "udp") => Some("the DHCPv6 client's port"),
        (5353, "udp") => Some("multicast DNS (local discovery)"),
        (5355, _) => Some("LLMNR (local name resolution)"),
        (p, _) if p >= 32768 => Some("an ephemeral port: it changes when the program restarts"),
        _ => None,
    }
}

/// The list built from what listens now: one entry per port and protocol of the sockets other
/// machines can reach (loopback-only ones need no rule), with the programs holding them; SSH
/// first.
pub fn from_listening(listeners: &[Listener], ssh: &BTreeSet<u16>) -> Vec<Want> {
    let mut by: BTreeMap<(u16, String), BTreeSet<String>> = BTreeMap::new();
    for l in listeners.iter().filter(|l| l.exposed) {
        let proto = if l.proto.starts_with("tcp") { "tcp" } else { "udp" };
        let name = match proc_name(&l.process) {
            "-" | "" => "nothing holds it".to_string(),
            n if n.starts_with('?') => "a process you can see as root".to_string(),
            n => n.to_string(),
        };
        by.entry((l.port, proto.to_string())).or_default().insert(name);
    }
    let mut v = ssh_wants(ssh);
    for ((port, proto), names) in by {
        if proto == "tcp" && ssh.contains(&port) {
            continue;
        }
        let names = names.into_iter().collect::<Vec<_>>().join(", ");
        let odd = usually_not_a_service(port, &proto);
        v.push(Want { port, proto: proto.clone(), why: odd.map_or_else(|| names.clone(), |o| format!("{names}: {o}")), ssh: false, on: odd.is_none() });
    }
    v
}

/// A preset's list, SSH first.
pub fn from_preset(p: &Preset, ssh: &BTreeSet<u16>) -> Vec<Want> {
    let mut v = ssh_wants(ssh);
    v.extend(p.ports.iter().filter(|(port, proto, _)| !(*proto == "tcp" && ssh.contains(port))).map(|&(port, proto, name)| Want { port, proto: proto.into(), why: name.into(), ssh: false, on: true }));
    v
}

/// A port as a rule names it (a number, a range low:high or low-high, or a service name) as the
/// range of numbers it covers; service names are looked up in /etc/services.
fn port_range(ctx: &Ctx, port: &str, proto: &str) -> Option<(u16, u16)> {
    if let Ok(n) = port.parse::<u16>() {
        return Some((n, n));
    }
    if let Some((a, b)) = port.split_once([':', '-']) {
        return Some((a.parse().ok()?, b.parse().ok()?));
    }
    // /etc/services: "name port/proto aliases"
    let text = ctx.file("/etc/services").unwrap_or_default();
    text.lines().map(|l| l.split('#').next().unwrap_or("")).find_map(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        let (num, pr) = w.get(1)?.split_once('/')?;
        let names = &w[..1].iter().chain(w.iter().skip(2)).copied().collect::<Vec<_>>();
        (names.contains(&port) && (proto == "any" || pr == proto)).then(|| num.parse::<u16>().ok().map(|n| (n, n))).flatten()
    })
}

/// What a rule allows, as (low, high, protocols, from); None for a rule that isn't an allow or
/// that can't be read (left alone). ufw's limit allows too, only not too often.
fn allows(ctx: &Ctx, r: &Rule) -> Option<(u16, u16, Vec<&'static str>, String)> {
    // ufw's, firewalld's, and ctrlpanel's own nftables and iptables rules all read back here; ufw's
    // `allow NAME` (a service from /etc/services, or an app profile) too, and without the comment one may
    // end in (comment 'SSH')
    let text = r.text.split(" comment ").next().unwrap_or("");
    let (action, port, proto, from) = crate::sys::manage::fw_fields(text).or_else(|| match text.split_whitespace().collect::<Vec<_>>().as_slice() {
        [a, name] if !name.starts_with(|c: char| c.is_ascii_digit()) => Some((a.to_string(), name.to_string(), "any".into(), "any".into())),
        _ => None,
    })?;
    if !matches!(action.as_str(), "allow" | "limit") {
        return None;
    }
    let protos: Vec<&'static str> = match proto.as_str() {
        "tcp" => vec!["tcp"],
        "udp" => vec!["udp"],
        _ => vec!["tcp", "udp"],
    };
    // a service name: its port for either protocol
    let (lo, hi) = port_range(ctx, &port, "any")?;
    Some((lo, hi, protos, if from == "any" { String::new() } else { from }))
}

/// Whether a rule lets incoming traffic in though [`allows`] can't tell which (a ufw app profile,
/// a firewalld service that isn't in /etc/services, a rich rule without a port): with "only these"
/// it stays, so the preview names it.
fn unread(ctx: &Ctx, r: &Rule) -> bool {
    let w: Vec<&str> = r.text.split_whitespace().collect();
    let opens = match w.as_slice() {
        ["allow" | "limit", "out", ..] => false,
        ["allow" | "limit" | "service" | "port", ..] => true,
        ["rule", .., last] => *last == "accept",
        _ => false,
    };
    opens && allows(ctx, r).is_none()
}

/// The change that makes the firewall allow `wants` (the chosen ones), from `from` (empty: from
/// anywhere; SSH is always from anywhere), and with `only`, removes the other allow rules too
/// (the DHCP client ports and SSH stay). One change, behind the keep timer.
pub fn plan(ctx: &Ctx, st: &State, title: &str, wants: &[Want], from: &str, only: bool, systemd: bool) -> Result<Plan, String> {
    let (tool, existing) = firewall::rules(ctx, st)?;
    let chosen: Vec<&Want> = wants.iter().filter(|w| w.on || w.ssh).collect();
    let from = from.trim();
    // a rule on one interface doesn't allow the port on the others
    let covered = |w: &Want, rules: &[Rule]| {
        rules.iter().filter(|r| crate::sys::manage::fw_iface(&r.text).is_none()).filter_map(|r| allows(ctx, r)).any(|(lo, hi, protos, f)| (lo..=hi).contains(&w.port) && protos.contains(&w.proto.as_str()) && (f.is_empty() || (!w.ssh && f == from)))
    };
    let mut new: Vec<Rule> = Vec::new();
    for w in &chosen {
        if covered(w, &existing) {
            continue;
        }
        let src = if w.ssh { "" } else { from };
        new.push(firewall::rule(ctx, st, "allow", &w.port.to_string(), &w.proto, if src.is_empty() { "any" } else { src })?);
    }
    let mut old: Vec<Rule> = Vec::new();
    if only {
        let keep = |lo: u16, hi: u16, protos: &[&str]| {
            chosen.iter().any(|w| (lo..=hi).contains(&w.port) && protos.contains(&w.proto.as_str())) || (protos.contains(&"udp") && ((lo..=hi).contains(&68) || (lo..=hi).contains(&546)))
        };
        for r in &existing {
            if let Some((lo, hi, protos, _)) = allows(ctx, r)
                && !keep(lo, hi, &protos)
            {
                old.push(r.clone());
            }
        }
    }
    if new.is_empty() && old.is_empty() {
        return Err("the firewall already allows exactly these".into());
    }
    let mut p = firewall::batch_plan(ctx, st, &old, &new, Some(format!("Firewall ({tool}): {title}")), systemd)?;
    let ports = |v: &[&Want]| v.iter().map(|w| format!("{}/{}", w.port, w.proto)).collect::<Vec<_>>().join(", ");
    p.notes.insert(0, format!("allowed afterwards: {}{}", ports(&chosen), if from.is_empty() { String::new() } else { format!(" (SSH from anywhere; the rest from {from})") }));
    if only {
        p.notes.push("the other allow rules go, and what no rule allows is left to the firewall's default policy; the DHCP client ports (68/udp, 546/udp) stay open so the machine keeps its address".into());
        let left: Vec<&str> = existing.iter().filter(|r| unread(ctx, r)).map(|r| r.text.as_str()).collect();
        if !left.is_empty() {
            p.notes.push(format!("still open: {} (the panel can't tell the ports; delete the ones you don't need)", left.join(", ")));
        }
    }
    if !st.v4 && !st.v6 {
        p.notes.push("incoming traffic isn't filtered yet: until the firewall is on (Network > Firewall: s), these rules change nothing".into());
    }
    let skipped: Vec<String> = wants.iter().filter(|w| !w.on && !w.ssh).map(|w| format!("{}/{} ({})", w.port, w.proto, w.why)).collect();
    if !skipped.is_empty() {
        p.notes.push(format!("not allowed: {}", skipped.join("; ")));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(proto: &str, local: &str, port: u16, process: &str) -> Listener {
        let exposed = !(local.starts_with("127.") || local.starts_with("[::1]"));
        Listener { proto: proto.into(), local: local.into(), remote: String::new(), state: "LISTEN".into(), process: process.into(), port, exposed }
    }

    /// From what listens: loopback left out, IPv4 and IPv6 merged, client and ephemeral ports
    /// unchosen, SSH first and from the session too.
    #[test]
    fn listening_list() {
        let ls = vec![
            l("tcp", "0.0.0.0:22", 22, "812/sshd"),
            l("tcp6", "[::]:22", 22, "812/sshd"),
            l("tcp", "0.0.0.0:443", 443, "900/nginx"),
            l("tcp6", "[::]:443", 443, "901/nginx"),
            l("tcp", "127.0.0.1:5432", 5432, "700/postgres"),
            l("udp", "0.0.0.0:68", 68, "600/dhclient"),
            l("udp", "0.0.0.0:5353", 5353, "550/avahi-daemon"),
            l("udp", "0.0.0.0:41234", 41234, "500/chronyd"),
            l("tcp", "0.0.0.0:8080", 8080, "? (run as root)"),
        ];
        let ssh = ssh_ports(&ls, Some("192.0.2.9 50123 192.0.2.1 2222"));
        assert_eq!(ssh.iter().copied().collect::<Vec<_>>(), [22, 2222], "sshd's port and this session's");
        let v = from_listening(&ls, &ssh);
        let got: Vec<(u16, &str, bool, bool)> = v.iter().map(|w| (w.port, w.proto.as_str(), w.ssh, w.on)).collect();
        assert_eq!(got, [(22, "tcp", true, true), (2222, "tcp", true, true), (68, "udp", false, false), (443, "tcp", false, true), (5353, "udp", false, false), (8080, "tcp", false, true), (41234, "udp", false, false)]);
        assert_eq!(v.iter().find(|w| w.port == 443).unwrap().why, "nginx");
        assert!(v.iter().all(|w| w.port != 5432), "loopback only: no rule needed");
        assert_eq!(ssh_ports(&[], None).into_iter().collect::<Vec<_>>(), [22]);
    }

    /// The change on ufw: what is allowed already isn't added again (a range or a service name
    /// counts), what isn't chosen isn't added; with only, the other allows go, but SSH, the DHCP
    /// client ports and deny rules stay.
    #[test]
    fn plan_on_ufw() {
        use crate::distro::Family;
        use crate::fsys::Root;
        let added = "Added user rules (see 'ufw status' for running firewall):\nufw allow 22/tcp\nufw allow 6000:6007/tcp\nufw allow http\nufw allow 68/udp\nufw deny 23/tcp\nufw allow 3306/tcp\n";
        let dir = std::env::temp_dir().join(format!("ctrlpanel-fwpresets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = Root(dir.clone());
        root.write_atomic("/etc/services", b"http\t\t80/tcp\t\twww\nssh\t\t22/tcp\n", 0o644, None).unwrap();
        let ctx = Ctx::fake(root, Family::Debian, &[("ufw show added", 0, added), ("ufw status", 0, "Status: active\n")]);
        let st = State { manager: firewall::Manager::Ufw, v4: true, v6: true, ..Default::default() };
        let mut wants = from_preset(PRESETS.iter().find(|p| p.id == "web").unwrap(), &[22].into());
        wants.push(Want { port: 6001, proto: "tcp".into(), why: "x".into(), ssh: false, on: true });
        wants.push(Want { port: 9999, proto: "tcp".into(), why: "unchosen".into(), ssh: false, on: false });
        let p = plan(&ctx, &st, "web", &wants, "", false, false).unwrap();
        let runs: Vec<String> = p.steps.iter().filter_map(|s| if let crate::engine::Step::Run { argv, .. } = s { Some(argv.join(" ")) } else { None }).collect();
        assert_eq!(runs, ["ufw allow 443/tcp", "ufw allow 443/udp"], "22, 80 (http) and 6001 (in 6000:6007) are allowed already; 9999 isn't chosen");
        assert!(p.notes.iter().any(|n| n.contains("not allowed: 9999/tcp")), "{:?}", p.notes);
        let only = plan(&ctx, &st, "web", &wants, "", true, false).unwrap();
        let runs: Vec<String> = only.steps.iter().filter_map(|s| if let crate::engine::Step::Run { argv, .. } = s { Some(argv.join(" ")) } else { None }).collect();
        assert!(runs.contains(&"ufw delete allow 3306/tcp".to_string()), "{runs:?}");
        assert!(!runs.iter().any(|r| r.contains("delete allow 22/tcp") || r.contains("delete allow 68/udp") || r.contains("delete deny")), "SSH, the DHCP client and deny rules stay: {runs:?}");
        assert!(!runs.iter().any(|r| r.contains("delete allow 6000:6007")), "the range covers a chosen port: {runs:?}");
        assert!(!only.notes.iter().any(|n| n.contains("still open")), "{:?}", only.notes);
        // ufw's limit lets SSH in (it was replaced by an allow), a rule's comment isn't part of what it
        // allows, a port allowed on one interface isn't open on the others, and what can't be read is
        // said to stay open
        let added = "ufw limit 22/tcp comment 'SSH'\nufw allow 'Nginx Full'\nufw allow out 25\nufw allow in on wg0 to any port 443 proto tcp\nufw allow 3306/tcp comment 'db'\n";
        let ctx = Ctx::fake(ctx.root.clone(), Family::Debian, &[("ufw show added", 0, added)]);
        let only = plan(&ctx, &st, "web", &from_preset(PRESETS.iter().find(|p| p.id == "web").unwrap(), &[22].into()), "", true, false).unwrap();
        let runs: Vec<String> = only.steps.iter().filter_map(|s| if let crate::engine::Step::Run { argv, .. } = s { Some(argv.join(" ")) } else { None }).collect();
        assert_eq!(runs, ["ufw delete allow 3306/tcp comment db", "ufw allow 80/tcp", "ufw allow 443/tcp", "ufw allow 443/udp"]);
        assert!(only.notes.iter().any(|n| n.starts_with("still open: allow 'Nginx Full' (")), "{:?}", only.notes);
        // a preset with a source: SSH stays from anywhere
        let db = from_preset(PRESETS.iter().find(|p| p.id == "postgres").unwrap(), &[2222].into());
        let p = plan(&ctx, &st, "PostgreSQL", &db, "192.0.2.0/24", false, false).unwrap();
        let runs: Vec<String> = p.steps.iter().filter_map(|s| if let crate::engine::Step::Run { argv, .. } = s { Some(argv.join(" ")) } else { None }).collect();
        assert_eq!(runs, ["ufw allow 2222/tcp", "ufw allow from 192.0.2.0/24 to any port 5432 proto tcp"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A preset: SSH, then its ports; nothing doubled when SSH is one of them.
    #[test]
    fn preset_list() {
        let ssh: BTreeSet<u16> = [22].into();
        let web = PRESETS.iter().find(|p| p.id == "web").unwrap();
        let v = from_preset(web, &ssh);
        assert_eq!(v.iter().map(|w| format!("{}/{}", w.port, w.proto)).collect::<Vec<_>>(), ["22/tcp", "80/tcp", "443/tcp", "443/udp"]);
        let ids: BTreeSet<&str> = PRESETS.iter().map(|p| p.id).collect();
        assert_eq!(ids.len(), PRESETS.len(), "ids are unique");
    }
}
