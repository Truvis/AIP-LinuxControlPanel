// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! One module per section of the control panel.

// one section per discovered app (nginx, sshd, ...), added after the fixed sections
mod apps;
// disk space to reclaim: package cache, unused packages, old kernels, journal, temporary files
mod cleanup;
// the overview: host facts, CPU, memory, network, pressure, disks; host name, time zone, NTP
mod dashboard;
// kernel internals: taint, security modules, mitigations, modules, preload, sysctl, cgroups
mod kernel;
// where logs go and what is logged: journal, syslog rules, audit, log files, sources
mod logs;
// Logs > Journal.
mod journal;
// interfaces, listening sockets, connections, routes and DNS, the firewall and its rules
mod network;
// Network › Diagnose and its pages: layered checks, speed, path, compare, LAN, live rates, TCP
mod netdiag;
mod netcap;
// Network › Connections and Traffic: the live list of connections.
mod netlive;
pub(crate) use netlive::short_text;
mod netmon;
// updates (security ones flagged), installed packages, search, install and remove
mod packages;
// processes with their namespaces, cgroup, capabilities, seccomp and open files; signals
pub(crate) mod processes;
// The process tree shared by Processes, Network and the apps.
pub(crate) mod ptree;
// The process popup: one window and one set of actions for a process, from any section.
pub(crate) mod procpop;
// the hardening audit, its fixes, and the change history with rollback
mod security;
// Security > Certificates.
mod certs;
// Security > Controls > AppArmor and SELinux.
mod mac;
// Security > Controls: auditd, AppArmor, SELinux, fail2ban and AIDE, each with its rules.
mod controls;
// systemd services, timers and sockets
mod services;
// everything that starts by itself, and boot settings
mod startup;
// mounts, block devices, disk usage and fstab
mod storage;
// Storage > Disks.
mod disks;
// Storage > Disk health (SMART).
mod diskhealth;
// An app's Activity tab.
mod appactivity;
// accounts, groups, sudo rules, SSH keys, recent and failed logins
mod users;
// Tuning: common kernel settings, suggestions for this machine, profiles
mod tuning;
// Docker and Podman containers, libvirt VMs.
mod containers;
// What is wrong right now, worst first, and where to look next.
mod troubleshoot;
// For the day something looks wrong: a time line, commands, one file, indicators, evidence.
pub(crate) mod investigate;
// The panel's own settings, the Markdown reports and About.
pub(crate) mod settings;

use ratatui::text::{Line, Span};

// app sections are made at run time, as discovery finds the apps
pub use apps::AppView;
pub use tuning::takes_words;
#[cfg(test)]
pub use network::with_connections;

use crate::app::{Act, Field, Shared, View};
use crate::ui::*;


/// Processes' place in `all` (counting from 0), for the Dashboard's links.
pub const PROCESSES: usize = 1;
/// Services' place in `all`, for the Dashboard's links.
pub const SERVICES: usize = 2;
/// Users' place in `all`.
pub const USERS: usize = 7;
/// Packages' place in `all`.
pub const PACKAGES: usize = 8;
/// Storage's place in the list.
pub const STORAGE: usize = 6;
/// Storage's Disk health tab.
pub const DISK_HEALTH: usize = 6;
/// Security's place in `all`.
pub const SECURITY: usize = 9;
/// Tuning's place in `all`.
pub const TUNING: usize = 12;
/// Containers' place in `all`.
pub const CONTAINERS: usize = 13;
/// Troubleshoot's place in `all`.
pub const TROUBLESHOOT: usize = 14;
/// Troubleshoot's "Right now (USE)" tab.
pub const TROUBLE_NOW: usize = 1;
/// Network's place in `all`.
pub const NETWORK: usize = 5;
/// Network's Traffic tab.
pub const NET_TRAFFIC: usize = 6;
/// Network's Live rates tab.
pub const NET_LIVE: usize = 15;
/// Logs' place in `all`, and its Journal tab.
pub const LOGS: usize = 4;
pub const LOG_JOURNAL: usize = 4;
/// Settings' place in `all`: the last fixed section.
pub const SETTINGS: usize = 16;
/// Investigate's place in `all`.
pub const INVESTIGATE: usize = 15;
/// Startup's place in `all`.
pub const STARTUP: usize = 3;
/// Kernel's place in `all`, and its Rootkit scan page.
pub const KERNEL: usize = 10;
pub const ROOTKIT: usize = 3;

/// The fixed sections, in the order of the section bar; the constants above must stay in step
/// with it.
pub fn all(sh: &Shared) -> Vec<Box<dyn View>> {
    vec![
        Box::new(dashboard::Dashboard::default()),
        Box::new(processes::Processes::default()),
        Box::new(services::Services::default()),
        Box::new(startup::Startup::default()),
        Box::new(logs::Logs::default()),
        Box::new(network::Network::default()),
        Box::new(storage::Storage::default()),
        Box::new(users::Users::default()),
        Box::new(packages::Packages::default()),
        Box::new(security::Security::new(sh)),
        Box::new(kernel::Kernel::default()),
        Box::new(cleanup::Cleanup::default()),
        Box::new(tuning::Tuning::default()),
        Box::new(containers::Containers::default()),
        Box::new(troubleshoot::Troubleshoot::default()),
        Box::new(investigate::Investigate::default()),
        Box::new(settings::Settings::default()),
    ]
}

/// WHOIS for an address, an AS number or a domain name: the registry's record (sys::rdap),
/// asked on a background thread and shown as a popup. The address's GeoIP place leads it.
pub fn whois(q: &str) -> Act {
    let q = match crate::sys::rdap::parse(q) {
        Ok(q) => q,
        Err(e) => return Act::warn(e),
    };
    let asking = match &q {
        crate::sys::rdap::Query::Ip(ip) if crate::sys::geo::special(*ip).is_some() => format!("{q}"),
        _ => format!("Asking the registry about {q} (RDAP over HTTPS)"),
    };
    Act::Lookup {
        title: asking,
        note: "asking over the network; nothing changes here",
        job: Box::new(move || {
            let a = crate::sys::rdap::lookup(&q)?;
            let mut rows = a.rows();
            if let crate::sys::rdap::Query::Ip(ip) = &q {
                let g = crate::sys::geo::shared();
                let p = g.lookup(*ip);
                if p.special.is_empty() && (!p.country.is_empty() || p.asn.is_some()) {
                    let mut v = vec![p.label()];
                    if !p.network.is_empty() {
                        v.push(format!("[{}]", p.network));
                    }
                    if let Some(c) = g.credit() {
                        v.push(format!("({c})"));
                    }
                    rows.insert(1, ("GeoIP".into(), v.join("  ")));
                }
            }
            Ok((format!("WHOIS {q}"), kv_lines(&rows)))
        }),
    }
}

/// The GeoIP databases: which are used, and a download of DB-IP's free ones (root).
pub fn geo_form(root: bool) -> Act {
    use crate::sys::geo;
    if !root {
        return Act::warn("downloading GeoIP databases needs root");
    }
    let g = geo::shared();
    let used: Vec<String> = g.used().iter().map(|(k, f)| format!("{k}: {} ({})", f.path, crate::util::sanitize(&f.database_type))).collect();
    let mine = ["dbip-country-lite.mmdb", "dbip-asn-lite.mmdb"].iter().any(|f| std::path::Path::new(geo::GEO_DIR).join(f).exists());
    let mut choices = vec!["download or update DB-IP Lite"];
    if mine {
        choices.push("remove the panel's DB-IP copies");
    }
    Act::Form {
        title: " GeoIP databases ".into(),
        tag: "geo-db",
        fields: vec![Field::choice(
            "Do",
            choices[0],
            &choices,
            &format!(
                "{}. DB-IP's free Country and ASN Lite databases come from download.db-ip.com (about 10 MB, monthly; CC BY 4.0, credited where shown) into {}; lookups then read them here, nothing is sent",
                if used.is_empty() { "No database is in use".to_string() } else { format!("In use: {}", used.join("; ")) },
                geo::GEO_DIR
            ),
        )],
    }
}

/// Detail-dialog lines from key/value pairs.
pub fn kv_lines(pairs: &[(String, String)]) -> Vec<Line<'static>> {
    pairs.iter().map(|(k, v)| kv(k, v.clone(), FG)).collect()
}

/// A unit's state as systemctl show gives it, or why there is none: with no systemd reached
/// (a container or chroot started without it) systemctl shows nothing at all.
pub fn unit_state(unit: &str) -> Vec<Line<'static>> {
    let st = crate::sys::systemd::show(unit);
    if st.is_empty() {
        return vec![Line::from(Span::styled("  none to show: systemctl didn't answer (no systemd running here, or no bus to it)", fg(MUTED)))];
    }
    kv_lines(&st)
}

/// Lines of one color, for text panes and dialogs.
pub fn plain(lines: &[String], color: ratatui::style::Color) -> Vec<Line<'static>> {
    lines.iter().map(|l| Line::from(Span::styled(l.clone(), fg(color)))).collect()
}

/// A unit's newest 200 journal entries, for the l key of Services and Startup: read in the
/// background, as finding a quiet unit's entries in a journal of gigabytes takes seconds.
pub fn unit_log(unit: &str) -> Act {
    let unit = unit.to_string();
    Act::read(format!("Reading {unit}'s journal"), move || Ok((format!("{unit}: newest journal entries (End jumps to the newest)"), unit_log_lines(&unit))))
}

fn unit_log_lines(unit: &str) -> Vec<Line<'static>> {
    use crate::sys::systemd::{self, JournalQuery};
    let q = JournalQuery { lines: 200, priority: None, unit: Some(unit.to_string()), kernel: false, since: None, boot: false, ..Default::default() };
    match systemd::journal(&q) {
        Ok(v) if v.is_empty() => vec![Line::from(Span::styled("no journal entries for this unit", fg(MUTED)))],
        Ok(v) => v
            .iter()
            .map(|e| {
                let c = match e.priority {
                    0..=3 => RED,
                    4 => YELLOW,
                    _ => FG,
                };
                Line::from(vec![Span::styled(format!("{} ", e.time.get(5..).unwrap_or(&e.time).trim_end_matches('Z')), fg(DIM)), Span::styled(format!("{}[{}]: ", e.ident, e.pid), fg(MUTED)), Span::styled(e.message.clone(), fg(c))])
            })
            .collect(),
        Err(e) => vec![Line::from(Span::styled(e, fg(RED)))],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::TRow;
    use ratatui::crossterm::event::KeyCode;

    /// A table takes j, k, g and G to move. A section whose keys include one of them has to handle
    /// it before its table does, or the key bar offers a key that only moves the selection (g: new
    /// volume group, get the audit samples back).
    #[test]
    fn no_key_on_offer_is_taken_by_the_table() {
        let mut distro = crate::distro::detect();
        // no package manager to ask: the tabs only have to be shown, not read
        distro.family = crate::distro::Family::Other;
        let sh = Shared { distro, is_root: false, dry_run: true, summary: Default::default(), notice: None };
        let (mut dead, mut tried) = (Vec::new(), 0);
        for mut v in all(&sh) {
            for i in 0..v.tabs().len().max(1) {
                if !v.tabs().is_empty() {
                    v.set_tab(i, &sh);
                }
                // the tab as it opens, then each of its own pages (the chips drawn as tabs)
                let pages: Vec<KeyCode> = v.chips().iter().filter(|c| c.tab > 0).map(|c| c.key).collect();
                for page in std::iter::once(None).chain(pages.into_iter().map(Some)) {
                    if let Some(k) = page {
                        v.key(k.into(), &sh);
                    }
                    let mut keys: Vec<(char, &str)> = Vec::new();
                    for (h, what) in v.hints() {
                        keys.extend(h.split([' ', '/']).filter(|k| ["j", "k", "g", "G"].contains(k)).flat_map(str::chars).map(|k| (k, what)));
                    }
                    for (k, what) in keys {
                        let Some(t) = v.table() else { continue };
                        t.set_rows((0..3).map(|n| TRow::new(n.to_string(), vec![n.to_string(); 12])).collect());
                        t.state.select(Some(1));
                        let a = v.key(KeyCode::Char(k).into(), &sh);
                        tried += 1;
                        if matches!(a, Act::None) && v.table().is_some_and(|t| t.state.selected() != Some(1)) {
                            dead.push(format!("{} › {}: {k}, {what}", v.name(), v.tabs().get(i).unwrap_or(&"")));
                        }
                    }
                }
            }
        }
        assert!(dead.is_empty(), "these keys only move the selection:\n  {}", dead.join("\n  "));
        assert!(tried >= 4, "only {tried} keys tried: users' g, Volumes' g, the samples' g and G in Network at least");
    }
}
