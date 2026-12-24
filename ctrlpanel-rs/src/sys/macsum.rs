// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! AppArmor and SELinux in words: what SELinux or AppArmor is doing on this machine, what an
//! administrator changed from the policy, and what was denied lately with the likely fix.
//!
//! | What | Read from | Reference |
//! |---|---|---|
//! | SELinux mode and policy | `getenforce`, /etc/selinux/config (SELINUX=, SELINUXTYPE=) | selinux_config(5) |
//! | Booleans: on now, at boot, described | `semanage boolean -l` ("name (state , default) description"), `-l -C` for the local ones | semanage-boolean(8) |
//! | Local customizations | `semanage export` (one line per change made with semanage) | semanage-export(8) |
//! | SELinux denials | `ausearch -m AVC,USER_AVC -ts today --raw`, explained by `audit2why` | ausearch(8), audit2why(1) |
//! | AppArmor profiles and processes | /sys/kernel/security/apparmor/profiles, /proc/PID/attr/apparmor/current (or attr/current) | apparmor(7) |
//! | AppArmor denials | the kernel log (`journalctl -k`): apparmor="DENIED" | apparmor(7) |

use std::collections::HashMap;

use crate::sys::controls::Tone;
use crate::sys::mac::{Mac, Rule};

/// The key=value fields of an audit or kernel record ("comm=\"httpd\"" gives comm, httpd).
pub fn fields(line: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        // a key: letters, digits, _ and -, then =
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-') {
            i += 1;
        }
        if i < b.len() && b[i] == b'=' && i > start {
            let key = &line[start..i];
            i += 1;
            let value = if i < b.len() && b[i] == b'"' {
                let s = i + 1;
                let e = line[s..].find('"').map_or(line.len(), |p| s + p);
                i = (e + 1).min(line.len());
                &line[s..e]
            } else {
                let s = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                &line[s..i]
            };
            out.push((key.to_string(), crate::util::sanitize(value)));
        } else {
            i = i.max(start + 1);
        }
    }
    out
}

fn get<'a>(f: &'a [(String, String)], k: &str) -> &'a str {
    f.iter().find(|(x, _)| x == k).map_or("", |(_, v)| v.as_str())
}

/// The type of an SELinux context: system_u:system_r:httpd_t:s0 gives httpd_t.
pub fn ctx_type(c: &str) -> &str {
    c.split(':').nth(2).unwrap_or(c)
}

/// The time of an audit record, from msg=audit(1765432100.123:456), as seconds since the epoch.
fn audit_time(line: &str) -> Option<i64> {
    let s = line.split("audit(").nth(1)?;
    s.split(['.', ':']).next()?.parse().ok()
}

/// A label that would let the program do what it was refused, for the forms of the Ports and
/// File contexts pages.
#[derive(Clone, Debug, PartialEq)]
pub enum Label {
    /// Label the port with the program's port type.
    Port { ty: String, proto: String, port: String },
    /// Label the files under `path` with the program's content type.
    Files { path: String, ty: String },
}

/// The port type a service's domain may bind and connect to, for the services an administrator
/// most often moves to another port (the types are the targeted policy's; Red Hat's "Using
/// SELinux" guide shows ssh_port_t and http_port_t for exactly this).
const PORT_TYPES: [(&str, &str); 9] = [
    ("sshd_t", "ssh_port_t"),
    ("httpd_t", "http_port_t"),
    ("smbd_t", "smbd_port_t"),
    ("postgresql_t", "postgresql_port_t"),
    ("mysqld_t", "mysqld_port_t"),
    ("named_t", "dns_port_t"),
    ("squid_t", "squid_port_t"),
    ("redis_t", "redis_port_t"),
    ("postfix_master_t", "smtp_port_t"),
];

/// The file type a service reads its shared content through (smbd_t: samba_share_t for a
/// share; httpd_t: httpd_sys_content_t for web content; ftpd_t: public_content_t).
const CONTENT_TYPES: [(&str, &str); 4] = [("smbd_t", "samba_share_t"), ("httpd_t", "httpd_sys_content_t"), ("ftpd_t", "public_content_t"), ("rsync_t", "public_content_t")];

/// Denials of the same thing, grouped.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Denial {
    /// The program, and its SELinux domain or AppArmor profile: "httpd (httpd_t)".
    pub who: String,
    /// The SELinux domain or the AppArmor profile alone.
    pub subject: String,
    /// What it was refused: "name_connect on tcp_socket postgresql_port_t (port 5432)".
    pub what: String,
    /// How many times.
    pub count: usize,
    /// When last, seconds since the epoch (0: unknown).
    pub last: i64,
    /// Logged but allowed: the domain is permissive, or the profile in complain mode.
    pub allowed: bool,
    /// Why, in words (audit2why's "Was caused by", or the panel's reading of it).
    pub cause: String,
    /// What would fix it, in words.
    pub fix: String,
    /// The SELinux booleans audit2why says would allow it (any one of them).
    pub booleans: Vec<String>,
    /// The narrower fix: a label for the port or the files.
    pub label: Option<Label>,
    /// The port (src= or dest=) and the path or name of the last record.
    pub port: String,
    pub path: String,
    /// Up to five of the raw records.
    pub raw: Vec<String>,
    /// SELinux: source type, target type, class (to match audit2why's blocks).
    key: (String, String, String, String),
}

/// SELinux AVC records (raw audit lines with "avc:  denied"), grouped by program, source type,
/// target type, class and permissions; the newest first.
pub fn parse_avcs(text: &str) -> Vec<Denial> {
    let mut out: Vec<Denial> = Vec::new();
    for line in text.lines().filter(|l| l.contains("avc:") && l.contains("denied")) {
        let perms = line.split('{').nth(1).and_then(|s| s.split('}').next()).unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ");
        let f = fields(line);
        let (comm, stype, ttype, class) = (get(&f, "comm"), ctx_type(get(&f, "scontext")), ctx_type(get(&f, "tcontext")), get(&f, "tclass"));
        if stype.is_empty() || class.is_empty() {
            continue;
        }
        let key = (stype.to_string(), ttype.to_string(), class.to_string(), perms.clone());
        let detail = match (get(&f, "name"), get(&f, "path"), get(&f, "dest"), get(&f, "src")) {
            (_, p, _, _) if !p.is_empty() => format!(" ({p})"),
            (n, _, _, _) if !n.is_empty() => format!(" ({n})"),
            (_, _, d, _) if !d.is_empty() => format!(" (port {d})"),
            (_, _, _, s) if !s.is_empty() => format!(" (port {s})"),
            _ => String::new(),
        };
        let t = audit_time(line).unwrap_or(0);
        let allowed = get(&f, "permissive") == "1";
        let port = [get(&f, "src"), get(&f, "dest")].into_iter().find(|p| !p.is_empty() && class.ends_with("_socket")).unwrap_or("").to_string();
        let path = [get(&f, "path"), get(&f, "name")].into_iter().find(|p| !p.is_empty()).unwrap_or("").to_string();
        // smbd's comm carries the client: smbd[127.0.0.1]
        let comm = comm.split('[').next().unwrap_or(comm);
        // another port, or files in another directory, need another label: a group of their own
        let place = if !port.is_empty() { port.clone() } else { path.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default() };
        // (only where a label is the fix: rpcbind's random ports stay one group)
        let labelled = PORT_TYPES.iter().chain(CONTENT_TYPES.iter()).any(|(s, _)| *s == stype);
        let same_place = |d: &Denial| !labelled || if !port.is_empty() { d.port == port } else { d.path.rsplit_once('/').map(|(x, _)| x) == Some(place.as_str()) || (d.path.is_empty() && place.is_empty()) };
        match out.iter_mut().find(|d| d.key == key && d.who.starts_with(&format!("{comm} (")) && same_place(d)) {
            Some(d) => {
                d.count += 1;
                if t >= d.last {
                    d.last = t;
                    d.what = format!("{perms} on {class} {ttype}{detail}");
                    d.port = port;
                    d.path = path;
                }
                d.allowed &= allowed;
                if d.raw.len() < 5 {
                    d.raw.push(crate::util::sanitize(line));
                }
            }
            None => out.push(Denial {
                who: format!("{} ({stype})", if comm.is_empty() { "?" } else { comm }),
                subject: stype.to_string(),
                what: format!("{perms} on {class} {ttype}{detail}"),
                count: 1,
                last: t,
                allowed,
                raw: vec![crate::util::sanitize(line)],
                key,
                port,
                path,
                ..Default::default()
            }),
        }
    }
    for d in &mut out {
        advise(d);
    }
    out.sort_by(|a, b| b.last.cmp(&a.last).then(b.count.cmp(&a.count)));
    out
}

/// The types of files nobody gave one: made or mounted where the policy has no rule. A file with any
/// other type has it for a reason, and another label on it takes something away from its owner.
const UNLABELLED: [&str; 7] = ["default_t", "unlabeled_t", "file_t", "var_t", "mnt_t", "tmp_t", "user_tmp_t"];

/// What would fix a denial, narrowest first: a label for the port or the files when the
/// program's type for them is known (for files, when they have no type of their own and aren't the
/// system's: the path in a record is whatever the program was made to look at), then the boolean audit2why names (which applies to every
/// program of the domain, or every domain for nis_enabled), else a policy module.
pub fn advise(d: &mut Denial) {
    let (stype, ttype, class, perms) = d.key.clone();
    let generic_port = matches!(ttype.as_str(), "unreserved_port_t" | "reserved_port_t" | "hi_reserved_port_t" | "port_t" | "ephemeral_port_t");
    d.label = if class.ends_with("_socket") && (perms.contains("name_bind") || perms.contains("name_connect")) && !d.port.is_empty() {
        PORT_TYPES.iter().find(|(s, _)| *s == stype).filter(|_| generic_port).map(|(_, t)| Label::Port { ty: t.to_string(), proto: if class.starts_with("udp") { "udp".into() } else { "tcp".into() }, port: d.port.clone() })
    } else if matches!(class.as_str(), "file" | "dir" | "lnk_file") && d.path.starts_with('/') && UNLABELLED.contains(&ttype.as_str()) {
        // the directory the file is in, and everything under it
        let dir = if class == "dir" { d.path.as_str() } else { d.path.rsplit_once('/').map_or("", |(p, _)| p) };
        CONTENT_TYPES.iter().find(|(s, _)| *s == stype).filter(|_| !crate::sys::mac::in_system_dir(dir)).map(|(_, t)| Label::Files { path: format!("{dir}(/.*)?"), ty: t.to_string() })
    } else {
        None
    };
    let mut fix: Vec<String> = Vec::new();
    match &d.label {
        Some(Label::Port { ty, proto, port }) => fix.push(format!("label {proto} port {port} {ty} (l), so only this service may use it")),
        Some(Label::Files { path, ty }) => fix.push(format!("label {path} {ty} (l), so the service may use those files and no others")),
        None => {}
    }
    match d.booleans.as_slice() {
        [] => {}
        [b] if b == "nis_enabled" => fix.push("audit2why names nis_enabled (f), which lets every confined service bind and connect to any unreserved port: a label is narrower".into()),
        [b] => fix.push(format!("{}turn {b} on (f): setsebool -P {b} 1", if d.label.is_some() { "or " } else { "" })),
        bs => fix.push(format!("{}turn on one of {} (f offers {}), each wider than a label", if d.label.is_some() { "or " } else { "" }, bs.join(", "), bs[0])),
    }
    if fix.is_empty() {
        fix.push(if class.ends_with("_socket") && (perms.contains("name_bind") || perms.contains("name_connect")) {
            format!("label the port for the program's port type (Ports, P); now it is {ttype}")
        } else if matches!(class.as_str(), "file" | "dir" | "lnk_file") && matches!(ttype.as_str(), "default_t" | "unlabeled_t" | "file_t" | "user_home_t" | "admin_home_t" | "tmp_t" | "var_t" | "usr_t" | "etc_t") {
            format!("the files are {ttype}: give them the type the program reads (File contexts, F)")
        } else {
            "only a local policy module (audit2allow -M) would allow it: check it is wanted first".into()
        });
    }
    d.fix = fix.join("; ");
}

/// audit2why's explanations, given its output for the same records: a boolean that allows the
/// access ("setsebool -P NAME 1"), a missing allow rule, or a constraint.
pub fn apply_audit2why(denials: &mut [Denial], text: &str) {
    // each record's explanation follows its "type=AVC" line, up to the next one
    let mut blocks: Vec<(String, String)> = Vec::new();
    for l in text.lines() {
        if l.starts_with("type=") {
            blocks.push((l.to_string(), String::new()));
        } else if let Some((_, b)) = blocks.last_mut() {
            b.push_str(l.trim());
            b.push('\n');
        }
    }
    for (rec, why) in blocks {
        let f = fields(&rec);
        let perms = rec.split('{').nth(1).and_then(|s| s.split('}').next()).unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ");
        let key = (ctx_type(get(&f, "scontext")).to_string(), ctx_type(get(&f, "tcontext")).to_string(), get(&f, "tclass").to_string(), perms);
        for d in denials.iter_mut().filter(|d| d.key == key) {
        let mut bools: Vec<String> = why.lines().filter_map(|l| l.trim_start_matches('#').trim().strip_prefix("setsebool -P ")).filter_map(|r| r.split_whitespace().next()).map(String::from).collect();
        bools.dedup();
        if !bools.is_empty() {
            d.cause = if bools.len() == 1 { format!("the policy allows it only with the boolean {} on", bools[0]) } else { format!("the policy allows it only with one of the booleans {} on", bools.join(", ")) };
            d.booleans = bools;
            advise(d);
        } else if why.contains("Missing type enforcement") {
            d.cause = "no rule in the policy allows it".into();
        } else if why.contains("constraint") {
            d.cause = "a policy constraint forbids it (users, roles or levels differ)".into();
        } else if why.contains("dontaudit") || why.contains("Unknown - would be allowed") {
            d.cause = "allowed by the policy now (fixed since, or a reload changed it)".into();
        }
        }
    }
}

/// AppArmor denials from kernel log lines (apparmor="DENIED", or "ALLOWED" for a profile in
/// complain mode), grouped by profile, operation and object.
pub fn parse_aa_denials(text: &str) -> Vec<Denial> {
    let mut out: Vec<Denial> = Vec::new();
    for line in text.lines().filter(|l| l.contains("apparmor=\"DENIED\"") || l.contains("apparmor=\"ALLOWED\"")) {
        let f = fields(line);
        let (profile, op, name, comm) = (get(&f, "profile"), get(&f, "operation"), get(&f, "name"), get(&f, "comm"));
        let mask = get(&f, "denied_mask");
        let what = format!("{op}{}{}", if name.is_empty() { String::new() } else { format!(" {name}") }, if mask.is_empty() { String::new() } else { format!(" ({mask})") });
        let who = format!("{} ({profile})", if comm.is_empty() { "?" } else { comm });
        let allowed = get(&f, "apparmor") == "ALLOWED";
        let t = audit_time(line).unwrap_or(0);
        match out.iter_mut().find(|d| d.who == who && d.what == what && d.allowed == allowed) {
            Some(d) => {
                d.count += 1;
                d.last = d.last.max(t);
                if d.raw.len() < 5 {
                    d.raw.push(crate::util::sanitize(line));
                }
            }
            None => out.push(Denial {
                who,
                subject: profile.to_string(),
                what,
                count: 1,
                last: t,
                allowed,
                cause: if allowed { format!("{profile} is in complain mode: logged, not blocked") } else { format!("the profile {profile} has no rule for it") },
                fix: if allowed { "add the rule before putting the profile back in enforce mode (o: local overrides)".into() } else { format!("if {comm} needs it, add a rule to {profile}'s local overrides (o on Profiles), or try the profile in complain mode (c) to see everything it needs") },
                raw: vec![crate::util::sanitize(line)],
                ..Default::default()
            }),
        }
    }
    out.sort_by(|a, b| b.last.cmp(&a.last).then(b.count.cmp(&a.count)));
    out
}

/// A boolean as `semanage boolean -l` lists it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BoolInfo {
    /// On now.
    pub on: bool,
    /// On at boot (the value kept in the policy store).
    pub boot: bool,
    /// What it allows, in the policy's words.
    pub desc: String,
    /// Set locally (semanage boolean -l -C): differs from the policy's own default.
    pub local: bool,
}

/// `semanage boolean -l`: "httpd_can_network_connect (off  ,  off)  Allow httpd to can
/// network connect"; `local` names the locally changed ones (semanage export's "boolean -m"
/// lines: the list `semanage boolean -l -C` gives, without a second slow call).
pub fn parse_semanage_booleans(all: &str, local: &[String]) -> HashMap<String, BoolInfo> {
    let rows = |t: &str| -> Vec<(String, bool, bool, String)> {
        t.lines()
            .filter_map(|l| {
                let (name, rest) = l.split_once('(')?;
                let (states, desc) = rest.split_once(')')?;
                let (a, b) = states.split_once(',')?;
                let name = name.trim();
                (!name.is_empty() && !name.contains(' ')).then(|| (name.to_string(), a.trim() == "on", b.trim() == "on", crate::util::sanitize(desc.trim())))
            })
            .collect()
    };
    rows(all).into_iter().map(|(n, on, boot, desc)| (n.clone(), BoolInfo { on, boot, desc, local: local.contains(&n) })).collect()
}

/// The booleans `semanage export` says were set locally ("boolean -m -1 NAME").
pub fn export_booleans(export: &str) -> Vec<String> {
    export.lines().filter(|l| l.trim_start().starts_with("boolean -m")).filter_map(|l| l.split_whitespace().last()).map(|n| n.trim_matches('\'').to_string()).collect()
}

/// `semanage export`: the local customizations, one semanage command per line ("boolean -m -1
/// httpd_can_network_connect", "port -a -t http_port_t -r 's0' -p tcp 8081"), in words.
pub fn parse_export(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.ends_with(" -D") && !l.starts_with('#'))
        .map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let last = w.last().copied().unwrap_or("").trim_matches('\'');
            let arg = |flag: &str| w.iter().position(|x| *x == flag).and_then(|i| w.get(i + 1)).map(|s| s.trim_matches('\''));
            match w.first().copied() {
                Some("boolean") => format!("boolean {last} set {}", if w.contains(&"-1") || w.contains(&"--on") { "on" } else { "off" }),
                Some("port") => format!("port {} {last} labelled {}", arg("-p").unwrap_or("?"), arg("-t").unwrap_or("?")),
                Some("fcontext") if w.contains(&"-e") => format!("files under {last} labelled like {}", arg("-e").unwrap_or("?")),
                Some("fcontext") => format!("files {last} labelled {}", arg("-t").unwrap_or("?")),
                Some("permissive") => format!("domain {last} permissive"),
                Some("login") => format!("login {last} mapped to {}", arg("-s").unwrap_or("?")),
                Some("user") => format!("SELinux user {last}"),
                Some("module") => format!("module {last} {}", if w.contains(&"-d") { "disabled" } else { "changed" }),
                _ => l.to_string(),
            }
        })
        .collect()
}

/// What the Overview page shows: the state in words, the recent denials, the local changes.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub lines: Vec<(Tone, String, String)>,
    pub denials: Vec<Denial>,
    /// What an administrator changed from the policy, in words.
    pub local: Vec<String>,
    /// SELinux booleans with their descriptions, by name.
    pub booleans: HashMap<String, BoolInfo>,
    /// AppArmor: running processes confined by each profile.
    pub running: HashMap<String, usize>,
}

/// SELinux in words, from what was read.
pub fn selinux_lines(m: &Mac, policy: &str, booleans: &HashMap<String, BoolInfo>, local: &[String], denials: &[Denial]) -> Vec<(Tone, String, String)> {
    let mut v: Vec<(Tone, String, String)> = Vec::new();
    let now = m.mode.to_lowercase();
    let boot = m.boot_mode.to_lowercase();
    let (t, s) = match now.as_str() {
        "enforcing" => (Tone::Good, "enforcing: what the policy doesn't allow is refused and logged".to_string()),
        "permissive" => (Tone::Warn, "permissive: nothing is refused, denials are only logged (a mode for finding what a policy lacks)".to_string()),
        "disabled" => (Tone::Bad, "disabled: no SELinux protection".to_string()),
        _ => (Tone::Note, format!("{} (getenforce)", m.mode)),
    };
    v.push((t, "Mode".into(), s));
    if !boot.is_empty() && boot != now {
        v.push((Tone::Warn, "At boot".into(), format!("{boot} (/etc/selinux/config): the mode now was set by hand and lasts until reboot (m sets both)")));
    }
    if !policy.is_empty() {
        let what = match policy {
            "targeted" => "targeted: network services and some programs are confined, users and the rest run unconfined",
            "mls" => "mls: multi-level security, every process and file carries a sensitivity level",
            "minimum" => "minimum: only the programs chosen are confined",
            _ => "",
        };
        v.push((Tone::Note, "Policy".into(), if what.is_empty() { policy.to_string() } else { what.to_string() }));
    }
    if !booleans.is_empty() {
        let on = booleans.values().filter(|b| b.on).count();
        let mut changed: Vec<&String> = booleans.iter().filter(|(_, b)| b.local).map(|(n, _)| n).collect();
        changed.sort();
        let pending: Vec<&String> = { let mut p: Vec<&String> = booleans.iter().filter(|(_, b)| b.on != b.boot).map(|(n, _)| n).collect(); p.sort(); p };
        let mut s = format!("{} of {} on; {} changed from the policy", on, booleans.len(), changed.len());
        if !changed.is_empty() {
            s.push_str(&format!(": {}", changed.iter().take(6).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
            if changed.len() > 6 {
                s.push_str(&format!(", +{} more", changed.len() - 6));
            }
        }
        v.push((Tone::Note, "Booleans".into(), s));
        if !pending.is_empty() {
            v.push((Tone::Warn, "Not kept".into(), format!("{} set without -P, back at reboot: {}", pending.len(), pending.iter().take(6).map(|s| s.as_str()).collect::<Vec<_>>().join(", "))));
        }
    }
    v.push(if local.is_empty() { (Tone::Good, "Changes".into(), "none made to the policy here (semanage export is empty)".into()) } else { (Tone::Note, "Changes".into(), format!("{} made with semanage (packages make some): {}", local.len(), local.join(" · "))) });
    v.push(denials_line(denials, "SELinux"));
    v
}

/// The line about the recent denials.
fn denials_line(denials: &[Denial], what: &str) -> (Tone, String, String) {
    let refused: usize = denials.iter().filter(|d| !d.allowed).map(|d| d.count).sum();
    let logged: usize = denials.iter().filter(|d| d.allowed).map(|d| d.count).sum();
    if refused + logged == 0 {
        return (Tone::Good, "Denials".into(), format!("none today: {what} refused nothing"));
    }
    let mut s = format!("{refused} refused today, {} different", denials.iter().filter(|d| !d.allowed).count());
    if logged > 0 {
        s.push_str(&format!("; {logged} only logged (permissive or complain)"));
    }
    s.push_str(" · Enter on one says why and what would fix it");
    (if refused > 0 { Tone::Warn } else { Tone::Note }, "Denials".into(), s)
}

/// AppArmor in words: profiles by mode, the processes they confine, programs with a profile
/// that run unconfined, and the recent denials.
pub fn apparmor_lines(m: &Mac, running: &HashMap<String, usize>, unconfined_with_profile: &[String], denials: &[Denial]) -> Vec<(Tone, String, String)> {
    let n = |s: &str| m.rules.iter().filter(|r| r.state == s).count();
    let mut v: Vec<(Tone, String, String)> = vec![(Tone::Good, "Mode".into(), "enabled: each profile confines the program it names; programs without one run unconfined".into())];
    let mut parts = vec![format!("{} enforce", n("enforce"))];
    for (s, w) in [("complain", "complain (log only)"), ("kill", "kill"), ("unconfined", "unconfined"), ("disabled", "disabled")] {
        if n(s) > 0 {
            parts.push(format!("{} {w}", n(s)));
        }
    }
    v.push((if n("complain") > 0 { Tone::Note } else { Tone::Good }, "Profiles".into(), parts.join(", ")));
    let procs: usize = running.values().sum();
    v.push((Tone::Note, "Confined".into(), format!("{procs} running process{} under {} profile{}", if procs == 1 { "" } else { "es" }, running.len(), if running.len() == 1 { "" } else { "s" })));
    if !unconfined_with_profile.is_empty() {
        v.push((Tone::Warn, "Unconfined".into(), format!("{} run without the profile they have (started before it loaded: restart them): {}", unconfined_with_profile.len(), unconfined_with_profile.join(", "))));
    }
    v.push(denials_line(denials, "AppArmor"));
    v
}

/// The label of each process (/proc/PID/attr/apparmor/current, else attr/current): (pid,
/// executable, label).
fn process_labels() -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let pid = e.file_name().to_string_lossy().into_owned();
        if !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let label = std::fs::read_to_string(format!("/proc/{pid}/attr/apparmor/current")).or_else(|_| std::fs::read_to_string(format!("/proc/{pid}/attr/current"))).unwrap_or_default();
        let label = label.trim_end_matches(['\0', '\n']).trim().to_string();
        if label.is_empty() {
            continue;
        }
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        out.push((pid, exe, label));
    }
    out
}

/// The profile of an AppArmor label: "/usr/sbin/cupsd (enforce)" gives /usr/sbin/cupsd;
/// "unconfined" gives None.
pub fn label_profile(label: &str) -> Option<&str> {
    if label == "unconfined" {
        return None;
    }
    Some(label.rsplit_once(" (").map_or(label, |(p, _)| p))
}

/// The program a named profile attaches to: "profile aasleep /usr/local/bin/aasleep {" gives
/// /usr/local/bin/aasleep (apparmor.d(5): a profile's name, then its attachment). A path-named
/// profile attaches to its name.
pub fn attachment(name: &str, text: &str) -> Option<String> {
    if name.starts_with('/') {
        return Some(name.to_string());
    }
    text.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("profile") && w.next() == Some(name)).then(|| w.next()).flatten().filter(|a| a.starts_with('/')).map(|a| a.trim_end_matches('{').to_string())
    })
}

/// Running processes per profile, and the programs that have a profile (attached by path) but
/// run unconfined. `attach` maps a profile to the program it attaches to.
pub fn confinement(rules: &[Rule], labels: &[(String, String, String)], attach: &HashMap<String, String>) -> (HashMap<String, usize>, Vec<String>) {
    let mut running: HashMap<String, usize> = HashMap::new();
    let mut loose: Vec<String> = Vec::new();
    for (_, exe, label) in labels {
        match label_profile(label) {
            Some(p) => *running.entry(p.to_string()).or_default() += 1,
            None => {
                let has = rules.iter().any(|r| matches!(r.state.as_str(), "enforce" | "complain") && (r.name == *exe || attach.get(&r.name) == Some(exe)));
                if !exe.is_empty() && has && !loose.contains(exe) {
                    loose.push(exe.clone());
                }
            }
        }
    }
    loose.sort();
    (running, loose)
}

/// Read the summary for what `m` says is enforced (commands that take seconds: call it in the
/// background).
pub fn read(m: &Mac) -> Summary {
    use crate::util::{run, which};
    match m.kind.as_str() {
        "selinux" => {
            let export = if which("semanage") { run(&["semanage", "export"]).out } else { String::new() };
            let booleans = if which("semanage") { parse_semanage_booleans(&run(&["semanage", "boolean", "-l"]).out, &export_booleans(&export)) } else { HashMap::new() };
            let local = parse_export(&export);
            let policy = crate::util::read("/etc/selinux/config").lines().find_map(|l| l.trim().strip_prefix("SELINUXTYPE=").map(|v| v.trim().to_string())).unwrap_or_default();
            let mut denials = Vec::new();
            if which("ausearch") {
                let raw = run(&["ausearch", "-m", "AVC,USER_AVC", "-ts", "today", "--raw"]).out;
                denials = parse_avcs(&raw);
                if !denials.is_empty() && which("audit2why") {
                    // a fixed pipeline: nothing in it comes from the records
                    let why = run(&["sh", "-c", "ausearch -m AVC,USER_AVC -ts today --raw 2>/dev/null | audit2why 2>/dev/null"]).out;
                    apply_audit2why(&mut denials, &why);
                }
            }
            let mut lines = selinux_lines(m, &policy, &booleans, &local, &denials);
            if !crate::util::is_root() {
                // semanage and the audit log are root's: say so rather than "none"
                lines.retain(|(_, l, _)| l != "Changes" && l != "Denials");
                lines.push((Tone::Note, "Root".into(), "the local changes, the booleans' descriptions and the denials need root to read (run ctrlpanel with sudo)".into()));
            } else if !which("semanage") {
                lines.push((Tone::Note, "Tools".into(), "semanage isn't installed (policycoreutils-python-utils): booleans are shown without descriptions".into()));
            }
            Summary { lines, denials, local, booleans, running: HashMap::new() }
        }
        "apparmor" => {
            let attach: HashMap<String, String> = m.rules.iter().filter_map(|r| attachment(&r.name, &crate::util::read(&r.file)).map(|a| (r.name.clone(), a))).collect();
            let (running, loose) = confinement(&m.rules, &process_labels(), &attach);
            let log = run(&["journalctl", "-k", "--since", "today", "-o", "cat", "--no-pager", "-g", "apparmor=\"(DENIED|ALLOWED)\""]).out;
            let denials = parse_aa_denials(&log);
            Summary { lines: apparmor_lines(m, &running, &loose, &denials), denials, local: Vec::new(), booleans: HashMap::new(), running }
        }
        _ => Summary::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ausearch -m AVC,USER_AVC -ts today --raw on Fedora 44 (targeted, enforcing): rpcbind's
    /// random UDP port, a Samba share left var_t, sshd moved to port 2222 unlabelled.
    const AVC: &str = r#"type=AVC msg=audit(1797042410.938:326): avc:  denied  { name_bind } for  pid=2869 comm="rpcbind" src=63430 scontext=system_u:system_r:rpcbind_t:s0 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=udp_socket permissive=0
type=AVC msg=audit(1797070120.017:92): avc:  denied  { name_bind } for  pid=1168 comm="rpcbind" src=63463 scontext=system_u:system_r:rpcbind_t:s0 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=udp_socket permissive=0
type=AVC msg=audit(1797070202.757:156): avc:  denied  { getattr } for  pid=1372 comm="smbd[127.0.0.1]" path="/srv/plain/readme.txt" dev="vda3" ino=34274 scontext=system_u:system_r:smbd_t:s0 tcontext=unconfined_u:object_r:var_t:s0 tclass=file permissive=0
type=AVC msg=audit(1797070203.597:158): avc:  denied  { name_bind } for  pid=1376 comm="sshd" src=2222 scontext=system_u:system_r:sshd_t:s0-s0:c0.c1023 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=tcp_socket permissive=0
type=AVC msg=audit(1797070203.605:159): avc:  denied  { name_bind } for  pid=1376 comm="sshd" src=2222 scontext=system_u:system_r:sshd_t:s0-s0:c0.c1023 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=tcp_socket permissive=0"#;

    /// audit2why's reading of the same records.
    const WHY: &str = r#"type=AVC msg=audit(1797042410.938:326): avc:  denied  { name_bind } for  pid=2869 comm="rpcbind" src=63430 scontext=system_u:system_r:rpcbind_t:s0 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=udp_socket permissive=0

	Was caused by:
	The boolean nis_enabled was set incorrectly. 
	Description:
	Allow nis to enabled

	Allow access by executing:
	# setsebool -P nis_enabled 1
type=AVC msg=audit(1797070120.017:92): avc:  denied  { name_bind } for  pid=1168 comm="rpcbind" src=63463 scontext=system_u:system_r:rpcbind_t:s0 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=udp_socket permissive=0

	Was caused by:
	The boolean nis_enabled was set incorrectly. 
	Description:
	Allow nis to enabled

	Allow access by executing:
	# setsebool -P nis_enabled 1
type=AVC msg=audit(1797070202.757:156): avc:  denied  { getattr } for  pid=1372 comm="smbd[127.0.0.1]" path="/srv/plain/readme.txt" dev="vda3" ino=34274 scontext=system_u:system_r:smbd_t:s0 tcontext=unconfined_u:object_r:var_t:s0 tclass=file permissive=0

	Was caused by:
	One of the following booleans was set incorrectly.
	Description:
	Allow samba to export all ro

	Allow access by executing:
	# setsebool -P samba_export_all_ro 1
	Description:
	Allow samba to export all rw

	Allow access by executing:
	# setsebool -P samba_export_all_rw 1
type=AVC msg=audit(1797070203.597:158): avc:  denied  { name_bind } for  pid=1376 comm="sshd" src=2222 scontext=system_u:system_r:sshd_t:s0-s0:c0.c1023 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=tcp_socket permissive=0

	Was caused by:
	The boolean nis_enabled was set incorrectly. 
	Description:
	Allow nis to enabled

	Allow access by executing:
	# setsebool -P nis_enabled 1
type=AVC msg=audit(1797070203.605:159): avc:  denied  { name_bind } for  pid=1376 comm="sshd" src=2222 scontext=system_u:system_r:sshd_t:s0-s0:c0.c1023 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=tcp_socket permissive=0

	Was caused by:
	The boolean nis_enabled was set incorrectly. 
	Description:
	Allow nis to enabled

	Allow access by executing:
	# setsebool -P nis_enabled 1"#;

    /// A label is offered only for files with no type of their own, in a directory that is somebody's
    /// data. Whoever can make a service look at /etc/shadow chooses the path in the record: "label
    /// /etc(/.*)? httpd_sys_content_t" would have opened /etc to the web server and broken the rest.
    #[test]
    fn no_label_is_offered_for_system_files() {
        let avc = |comm: &str, dom: &str, path: &str, ty: &str, class: &str| format!("type=AVC msg=audit(1797070202.757:156): avc:  denied  {{ getattr }} for  pid=1372 comm=\"{comm}\" path=\"{path}\" dev=\"vda3\" ino=34274 scontext=system_u:system_r:{dom}:s0 tcontext=system_u:object_r:{ty}:s0 tclass={class} permissive=0");
        for (path, ty, class) in [("/etc/shadow", "shadow_t", "file"), ("/etc/motd", "default_t", "file"), ("/root/x", "default_t", "file"), ("/x", "default_t", "file"), ("/srv/db/key", "postgresql_db_t", "file"), ("/home/ann/x", "default_t", "file"), ("/var/lib", "var_t", "dir"), ("/usr/share/x/y", "usr_t", "file"), ("/tmp/x/y", "default_t", "file")] {
            let d = parse_avcs(&avc("php-fpm", "httpd_t", path, ty, class));
            assert_eq!(d[0].label, None, "{path} {ty}");
            assert!(!d[0].fix.contains("label /"), "{}", d[0].fix);
        }
        let d = parse_avcs(&avc("php-fpm", "httpd_t", "/srv/web/site/index.html", "default_t", "file"));
        assert_eq!(d[0].label, Some(Label::Files { path: "/srv/web/site(/.*)?".into(), ty: "httpd_sys_content_t".into() }));
    }

    /// Grouped by program and what was refused, newest first, with audit2why's booleans and
    /// the narrower label first where the program's type is known.
    #[test]
    fn selinux_denials() {
        let two = format!("{AVC}\n{}", AVC.lines().last().unwrap().replace("src=2222", "src=2223").replace("1797070203.605", "1797070300.000"));
        let t = parse_avcs(&two);
        assert_eq!(t.len(), 4, "another port is another group (another label fixes it)");
        assert!(t[0].what.ends_with("(port 2223)") && t[0].count == 1, "{:?}", t[0]);
        let mut d = parse_avcs(AVC);
        assert_eq!(d.len(), 3, "{d:#?}");
        apply_audit2why(&mut d, WHY);
        let ssh = &d[0];
        assert_eq!((ssh.who.as_str(), ssh.count), ("sshd (sshd_t)", 2));
        assert_eq!(ssh.what, "name_bind on tcp_socket unreserved_port_t (port 2222)");
        assert_eq!(ssh.booleans, ["nis_enabled"]);
        assert_eq!(ssh.label, Some(Label::Port { ty: "ssh_port_t".into(), proto: "tcp".into(), port: "2222".into() }));
        assert!(ssh.fix.starts_with("label tcp port 2222 ssh_port_t (l)") && ssh.fix.contains("nis_enabled (f), which lets every confined service"), "{}", ssh.fix);
        let smb = &d[1];
        assert_eq!(smb.who, "smbd (smbd_t)", "the client in smbd's comm is dropped");
        assert_eq!(smb.booleans, ["samba_export_all_ro", "samba_export_all_rw"]);
        assert_eq!(smb.label, Some(Label::Files { path: "/srv/plain(/.*)?".into(), ty: "samba_share_t".into() }));
        assert!(smb.cause.contains("one of the booleans samba_export_all_ro, samba_export_all_rw"), "{}", smb.cause);
        assert!(smb.fix.contains("or turn on one of samba_export_all_ro, samba_export_all_rw (f offers samba_export_all_ro)"), "{}", smb.fix);
        // rpcbind has no port type of its own here: the boolean, with its warning
        let rpc = &d[2];
        assert_eq!((rpc.count, rpc.label.clone()), (2, None));
        assert!(rpc.fix.starts_with("audit2why names nis_enabled"), "{}", rpc.fix);
        assert!(d.iter().all(|x| !x.allowed));
        // a permissive domain's records are logged, not refused
        let p = parse_avcs(&AVC.replace("permissive=0", "permissive=1"));
        assert!(p.iter().all(|x| x.allowed));
        let (t, _, s) = denials_line(&d, "SELinux");
        assert_eq!(t, Tone::Warn);
        assert!(s.starts_with("5 refused today, 3 different"), "{s}");
    }

    /// semanage's boolean listing, its local changes and export.
    #[test]
    fn selinux_local_changes() {
        let all = "SELinux boolean                State  Default Description

abrt_anon_write                (off  ,  off)  Allow abrt to anon write
httpd_can_network_connect      (on   ,  off)  Allow httpd to can network connect
virt_use_nfs                   (on   ,   on)  Allow virt to use nfs
";
        let export = "boolean -D
login -D
fcontext -D
boolean -m -1 virt_use_nfs
boolean -m -0 httpd_enable_cgi
port -a -t ssh_port_t -r 's0' -p tcp 2222
fcontext -a -f a -t samba_share_t -r 's0' '/srv/team(/.*)?'
permissive -a httpd_t
";
        assert_eq!(export_booleans(export), ["virt_use_nfs", "httpd_enable_cgi"]);
        let b = parse_semanage_booleans(all, &export_booleans(export));
        assert_eq!(b.len(), 3);
        assert_eq!(b["httpd_can_network_connect"], BoolInfo { on: true, boot: false, desc: "Allow httpd to can network connect".into(), local: false });
        assert!(b["virt_use_nfs"].local && !b["abrt_anon_write"].local);
        assert_eq!(parse_export(export), ["boolean virt_use_nfs set on", "boolean httpd_enable_cgi set off", "port tcp 2222 labelled ssh_port_t", "files /srv/team(/.*)? labelled samba_share_t", "domain httpd_t permissive"]);
        let m = Mac { kind: "selinux".into(), mode: "Permissive".into(), boot_mode: "enforcing".into(), rules: Vec::new() };
        let lines = selinux_lines(&m, "targeted", &b, &parse_export(export), &[]);
        let l = |k: &str| lines.iter().find(|(_, x, _)| x == k).map(|(t, _, v)| (*t, v.clone())).unwrap();
        assert_eq!(l("Mode").0, Tone::Warn);
        assert!(l("At boot").1.starts_with("enforcing"));
        assert!(l("Booleans").1.starts_with("2 of 3 on; 1 changed from the policy: virt_use_nfs"), "{:?}", l("Booleans"));
        assert!(l("Not kept").1.contains("httpd_can_network_connect"));
        assert_eq!(l("Denials").0, Tone::Good);
    }

    /// AppArmor's kernel records, and which processes a profile confines.
    #[test]
    fn apparmor_denials_and_confinement() {
        let log = r#"audit: type=1400 audit(1765432100.123:88): apparmor="DENIED" operation="open" class="file" profile="/usr/sbin/cupsd" name="/etc/secret.conf" pid=812 comm="cupsd" requested_mask="r" denied_mask="r" fsuid=0 ouid=0
audit: type=1400 audit(1765432160.000:89): apparmor="DENIED" operation="open" class="file" profile="/usr/sbin/cupsd" name="/etc/secret.conf" pid=812 comm="cupsd" requested_mask="r" denied_mask="r" fsuid=0 ouid=0
audit: type=1400 audit(1765432170.000:90): apparmor="ALLOWED" operation="exec" profile="myapp" name="/usr/bin/curl" pid=900 comm="myapp" requested_mask="x" denied_mask="x" fsuid=0 ouid=0
audit: type=1400 audit(1765432100.000:91): apparmor="ALLOWED" operation="open" class="file" profile="/usr/sbin/cupsd" name="/etc/secret.conf" pid=812 comm="cupsd" requested_mask="r" denied_mask="r" fsuid=0 ouid=0"#;
        let d = parse_aa_denials(log);
        assert_eq!(d.len(), 3, "the same access logged in complain mode is a group of its own: {d:#?}");
        assert!(d.iter().any(|x| x.who.starts_with("cupsd") && x.allowed && x.count == 1));
        let d: Vec<Denial> = d.into_iter().filter(|x| !(x.who.starts_with("cupsd") && x.allowed)).collect();
        assert_eq!((d[0].who.as_str(), d[0].allowed), ("myapp (myapp)", true));
        assert_eq!((d[1].who.as_str(), d[1].what.as_str(), d[1].count), ("cupsd (/usr/sbin/cupsd)", "open /etc/secret.conf (r)", 2));
        let rules = vec![Rule { name: "/usr/sbin/cupsd".into(), state: "enforce".into(), file: String::new() }, Rule { name: "/usr/sbin/nginx".into(), state: "enforce".into(), file: String::new() }];
        let labels = vec![
            ("1".to_string(), "/usr/sbin/cupsd".to_string(), "/usr/sbin/cupsd (enforce)".to_string()),
            ("2".into(), "/usr/sbin/nginx".into(), "unconfined".into()),
            ("3".into(), "/usr/bin/bash".into(), "unconfined".into()),
        ];
        let rules2 = { let mut r = rules.clone(); r.push(Rule { name: "aasleep".into(), state: "enforce".into(), file: String::new() }); r };
        let mut attach = HashMap::new();
        attach.insert("aasleep".to_string(), attachment("aasleep", "abi <abi/3.0>,\nprofile aasleep /usr/local/bin/aasleep {\n}\n").unwrap());
        let mut labels2 = labels.clone();
        labels2.push(("4".into(), "/usr/local/bin/aasleep".into(), "unconfined".into()));
        assert_eq!(confinement(&rules2, &labels2, &attach).1, ["/usr/local/bin/aasleep", "/usr/sbin/nginx"], "a named profile is matched by its attachment");
        let (running, loose) = confinement(&rules, &labels, &HashMap::new());
        assert_eq!(running.get("/usr/sbin/cupsd"), Some(&1));
        assert_eq!(loose, ["/usr/sbin/nginx"], "nginx has a profile but runs unconfined");
        assert_eq!(label_profile("snap.lxd.daemon (complain)"), Some("snap.lxd.daemon"));
        let m = Mac { kind: "apparmor".into(), mode: "enabled".into(), boot_mode: String::new(), rules };
        let lines = apparmor_lines(&m, &running, &loose, &d);
        assert!(lines.iter().any(|(t, l, v)| l == "Unconfined" && *t == Tone::Warn && v.contains("restart")), "{lines:?}");
    }

    #[test]
    fn audit_fields() {
        let f = fields(r#"type=AVC msg=audit(1765432100.123:456): avc:  denied  { name_connect } for  pid=1234 comm="httpd" dest=5432 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:postgresql_port_t:s0 tclass=tcp_socket permissive=0"#);
        assert_eq!(get(&f, "comm"), "httpd");
        assert_eq!(get(&f, "dest"), "5432");
        assert_eq!(ctx_type(get(&f, "tcontext")), "postgresql_port_t");
        assert_eq!(get(&f, "permissive"), "0");
    }
}
