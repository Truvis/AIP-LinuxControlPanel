// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Mandatory access control: SELinux (RHEL family, Fedora) and AppArmor (Debian, Ubuntu,
//! SUSE). The mode, SELinux's booleans, AppArmor's profiles, and the changes an administrator
//! makes most: a boolean on or off, a profile in complain or enforce mode, the SELinux mode.
//!
//! | What | Read from | Change with (undo) | Reference |
//! |---|---|---|---|
//! | SELinux mode now | `getenforce` | `setenforce 0/1` (the other) | setenforce(8) |
//! | SELinux mode at boot | /etc/selinux/config SELINUX= | the file (its old text) | selinux_config(5) |
//! | SELinux booleans | `getsebool -a` | `setsebool -P NAME on/off` (the other) | setsebool(8) |
//! | SELinux port labels | `semanage port -l` (`-C`: the local ones) | `semanage port -a`/`-m`/`-d` (the opposite) | semanage-port(8) |
//! | AppArmor profiles | /sys/kernel/security/apparmor/profiles | `aa-complain FILE` / `aa-enforce FILE` (the other) | aa-complain(8), aa-enforce(8) |
//!
//! Turning SELinux off for good is the `selinux=0` kernel argument on RHEL 9 and later
//! (Startup > Boot adds kernel parameters); SELINUX=disabled in the config no longer turns it
//! off there.

use crate::engine::{Plan, Step};

/// One SELinux port type's ports for one protocol, as `semanage port -l` lists them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PortLabel {
    /// The port type, such as http_port_t.
    pub ty: String,
    /// tcp, udp, dccp or sctp.
    pub proto: String,
    /// The ports and ranges, comma-separated as semanage prints them.
    pub ports: String,
    /// The ports among them that are local customizations (semanage port -l -C), which `-d`
    /// can remove; the rest are the policy's.
    pub local: String,
}

/// `semanage port -l` output ("SELinux Port Type  Proto  Port Number" and rows of type, protocol
/// and a comma-separated list), with the local customizations from `semanage port -l -C` marked.
pub fn parse_ports(all: &str, local: &str) -> Vec<PortLabel> {
    let rows = |text: &str| -> Vec<(String, String, String)> {
        text.lines()
            .filter(|l| !l.starts_with("SELinux Port Type") && !l.trim().is_empty())
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                let (ty, proto) = (w.next()?, w.next()?);
                matches!(proto, "tcp" | "udp" | "dccp" | "sctp").then(|| (crate::util::sanitize(ty), proto.to_string(), crate::util::sanitize(&w.collect::<Vec<_>>().join(" "))))
            })
            .collect()
    };
    let local: Vec<(String, String, String)> = rows(local);
    rows(all).into_iter().map(|(ty, proto, ports)| {
        let mine = local.iter().find(|(t, p, _)| *t == ty && *p == proto).map(|x| x.2.clone()).unwrap_or_default();
        PortLabel { ty, proto, ports, local: mine }
    }).collect()
}

/// Port labels and their local customizations, read now (semanage is slow to start: call it in
/// the background).
pub fn ports() -> Result<Vec<PortLabel>, String> {
    if !crate::util::which("semanage") {
        return Err("semanage isn't installed (policycoreutils-python-utils)".into());
    }
    let all = crate::util::run(&["semanage", "port", "-l"]);
    if !all.ok() {
        return Err(all.reason());
    }
    Ok(parse_ports(&all.out, &crate::util::run(&["semanage", "port", "-l", "-C"]).out))
}

/// Whether `port` (a number or a low-high range) is among a row's comma-separated ports.
fn has_port(list: &str, port: &str) -> bool {
    list.split(',').map(str::trim).any(|p| p == port)
}

/// The plan that labels `port` (N or N-M) for `proto` with port type `ty`: `-a` for a port the
/// policy doesn't label, `-m` for one it labels otherwise; either is undone by `-d`, which puts
/// the policy's label back. Removing (`add` false) a local label is undone by adding it again.
pub fn port_plan(labels: &[PortLabel], ty: &str, proto: &str, port: &str, add: bool) -> Result<Plan, String> {
    let ty = ty.trim();
    let port = port.trim();
    if !(ty.ends_with("_t") && ty.len() <= 64 && ty.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')) {
        return Err("Type: a port type such as http_port_t or ssh_port_t".into());
    }
    if !matches!(proto, "tcp" | "udp" | "dccp" | "sctp") {
        return Err("Protocol: tcp, udp, dccp or sctp".into());
    }
    let ok_port = |p: &str| p.parse::<u16>().is_ok_and(|n| n > 0);
    if !(ok_port(port) || port.split_once('-').is_some_and(|(a, b)| ok_port(a) && ok_port(b))) {
        return Err("Port: a number or a range such as 8080 or 8080-8089".into());
    }
    if !add {
        if !labels.iter().any(|l| l.ty == ty && l.proto == proto && has_port(&l.local, port)) {
            return Err(format!("{ty} {proto} {port} isn't a local label: the policy's own can't be removed, only relabelled"));
        }
        return Ok(Plan::new(format!("Remove the SELinux port label {ty} {proto} {port}"), "security").step(Step::run_undo(&["semanage", "port", "-d", "-t", ty, "-p", proto, port], &["semanage", "port", "-a", "-t", ty, "-p", proto, port])));
    }
    if labels.iter().any(|l| l.ty == ty && l.proto == proto && has_port(&l.ports, port)) {
        return Err(format!("{proto} {port} is {ty} already"));
    }
    let other = labels.iter().find(|l| l.proto == proto && has_port(&l.ports, port)).map(|l| l.ty.clone());
    let flag = if other.is_some() { "-m" } else { "-a" };
    let mut p = Plan::new(format!("Label {proto} port {port} as {ty}"), "security").step(Step::run_undo(&["semanage", "port", flag, "-t", ty, "-p", proto, port], &["semanage", "port", "-d", "-t", ty, "-p", proto, port]));
    if let Some(o) = other {
        p.notes.push(format!("the policy labels it {o} now: services confined to {o} lose it"));
    }
    p.notes.push("services confined to the type can bind the port once it is labelled (a service on a non-standard port needs this, e.g. sshd on 2222 needs ssh_port_t)".into());
    Ok(p)
}

/// What the kernel enforces.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mac {
    /// "selinux", "apparmor", or "" for neither.
    pub kind: String,
    /// SELinux: Enforcing, Permissive, Disabled. AppArmor: enabled.
    pub mode: String,
    /// SELinux: the mode at boot from /etc/selinux/config.
    pub boot_mode: String,
    /// SELinux booleans (name, on) or AppArmor profiles (name, enforced).
    pub rules: Vec<Rule>,
}

/// A boolean or a profile.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rule {
    /// The SELinux boolean's or the AppArmor profile's name.
    pub name: String,
    /// SELinux: on/off. AppArmor: enforce, complain, kill, unconfined.
    pub state: String,
    /// AppArmor: the file the profile is defined in, when found.
    pub file: String,
}

/// `getsebool -a`: "httpd_can_network_connect --> off".
pub fn parse_getsebool(out: &str) -> Vec<Rule> {
    out.lines().filter_map(|l| l.split_once(" --> ")).map(|(n, s)| Rule { name: n.trim().into(), state: s.trim().into(), file: String::new() }).collect()
}

/// /sys/kernel/security/apparmor/profiles: "/usr/sbin/cupsd (enforce)".
pub fn parse_profiles(text: &str) -> Vec<Rule> {
    let mut v: Vec<Rule> = text
        .lines()
        .filter_map(|l| {
            let (n, m) = l.rsplit_once(" (")?;
            Some(Rule { name: n.to_string(), state: m.trim_end_matches(')').to_string(), file: String::new() })
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// The SELINUX= value of /etc/selinux/config.
pub fn config_mode(text: &str) -> String {
    text.lines().find_map(|l| l.trim().strip_prefix("SELINUX=")).unwrap_or("").trim().to_string()
}

/// `text` (an /etc/selinux/config) with SELINUX= set to `mode`.
pub fn set_config_mode(text: &str, mode: &str) -> String {
    let mut done = false;
    let mut out: String = text
        .lines()
        .map(|l| {
            if !done && l.trim_start().starts_with("SELINUX=") {
                done = true;
                format!("SELINUX={mode}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    if !done {
        out.push_str(&format!("SELINUX={mode}\n"));
    }
    out
}

/// The file in /etc/apparmor.d that defines profile `name` (a path-named profile's file is
/// named after the path with / as .; a named profile is found by its `profile NAME` line).
pub fn profile_file(name: &str, files: &[(String, String)]) -> Option<String> {
    let by_path = name.trim_start_matches('/').replace('/', ".");
    files
        .iter()
        .find(|(f, _)| f.rsplit('/').next() == Some(by_path.as_str()))
        .or_else(|| files.iter().find(|(_, t)| t.lines().any(|l| {
            let l = l.trim();
            l.starts_with(&format!("profile {name} ")) || l.starts_with(&format!("profile {name}{{")) || l.starts_with(&format!("{name} {{")) || l.starts_with(&format!("{name} flags="))
        })))
        .map(|(f, _)| f.clone())
}

/// What this machine enforces now.
pub fn read() -> Mac {
    if crate::util::which("getenforce") && std::path::Path::new("/sys/fs/selinux").exists() {
        let mode = crate::util::run(&["getenforce"]).out.trim().to_string();
        let boot_mode = config_mode(&crate::util::read("/etc/selinux/config"));
        let rules = parse_getsebool(&crate::util::run(&["getsebool", "-a"]).out);
        return Mac { kind: "selinux".into(), mode, boot_mode, rules };
    }
    if crate::util::read("/sys/module/apparmor/parameters/enabled").trim() == "Y" {
        let mut rules = parse_profiles(&crate::util::read("/sys/kernel/security/apparmor/profiles"));
        let files: Vec<(String, String)> = std::fs::read_dir("/etc/apparmor.d")
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_file())
            .map(|e| (e.path().to_string_lossy().into_owned(), std::fs::read_to_string(e.path()).unwrap_or_default()))
            .collect();
        for r in &mut rules {
            r.file = profile_file(&r.name, &files).unwrap_or_default();
        }
        return Mac { kind: "apparmor".into(), mode: "enabled".into(), boot_mode: String::new(), rules };
    }
    Mac::default()
}

/// The plan that turns SELinux boolean `name` on or off, for good (-P), undone by the other.
pub fn boolean_plan(name: &str, on: bool) -> Result<Plan, String> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("unexpected boolean name".into());
    }
    let (a, b) = if on { ("on", "off") } else { ("off", "on") };
    let mut p = Plan::new(format!("SELinux boolean {name}: {a}"), "security").step(Step::run_undo(&["setsebool", "-P", name, a], &["setsebool", "-P", name, b]));
    p.notes.push("-P keeps it across reboots; rebuilding the policy can take a few seconds".into());
    Ok(p)
}

/// The plan that puts AppArmor profile `r` in complain (logs, allows) or enforce mode.
pub fn profile_plan(r: &Rule, enforce: bool) -> Result<Plan, String> {
    if r.file.is_empty() {
        return Err(format!("{}: no file in /etc/apparmor.d defines it (a profile loaded by a program, such as a snap's, is managed by that program)", r.name));
    }
    let (a, b) = if enforce { ("aa-enforce", "aa-complain") } else { ("aa-complain", "aa-enforce") };
    let mut p = Plan::new(format!("AppArmor {}: {}", r.name, if enforce { "enforce" } else { "complain" }), "security").step(Step::run_undo(&[a, &r.file], &[b, &r.file]));
    p.notes.push(if enforce { "denials are blocked again: a program that needs more than its profile allows fails" } else { "the profile only logs what it would deny (journal: apparmor=\"ALLOWED\"): use it to find what a profile is missing" }.into());
    Ok(p)
}

/// The plan that sets the SELinux mode now and at boot (enforcing or permissive).
pub fn mode_plan(cur_now: &str, config: &str, mode: &str) -> Result<Plan, String> {
    let (now, other) = match mode {
        "enforcing" => ("1", "0"),
        "permissive" => ("0", "1"),
        _ => return Err("enforcing or permissive (turning SELinux off is the selinux=0 kernel parameter, in Startup > Boot)".into()),
    };
    let mut p = Plan::new(format!("SELinux: {mode}"), "security");
    if cur_now.eq_ignore_ascii_case("disabled") {
        p.notes.push("SELinux is off in this boot: the mode applies at the next boot, and the first boot relabels every file (it can take long)".into());
    } else if !cur_now.eq_ignore_ascii_case(mode) {
        p.steps.push(Step::run_undo(&["setenforce", now], &["setenforce", other]));
    }
    p.steps.push(Step::Write { path: "/etc/selinux/config".into(), content: set_config_mode(config, mode), mode: 0o644 });
    if mode == "enforcing" {
        p.notes.push("enforcing blocks what the policy doesn't allow at once: check the recent denials first (Logs > Journal, text avc:)".into());
    } else {
        p.notes.push("permissive only logs denials: the protection is off while it stays so".into());
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// semanage's listing with a local label; add, modify (a port the policy labels otherwise),
    /// remove a local one; the policy's own can't be removed; bad input refused.
    #[test]
    fn port_labels() {
        let all = "SELinux Port Type              Proto    Port Number\n\nhttp_port_t                    tcp      8080, 80, 81, 443\nssh_port_t                     tcp      2222, 22\nhttp_cache_port_t              tcp      8081, 3128\n";
        let local = "SELinux Port Type              Proto    Port Number\n\nssh_port_t                     tcp      2222\n";
        let l = parse_ports(all, local);
        assert_eq!(l.len(), 3);
        assert_eq!((l[1].local.as_str(), l[0].local.as_str()), ("2222", ""));
        assert_eq!(l[0].ports, "8080, 80, 81, 443");
        let p = port_plan(&l, "http_port_t", "tcp", "8888", true).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semanage port -a -t http_port_t -p tcp 8888" && u.join(" ") == "semanage port -d -t http_port_t -p tcp 8888"));
        let m = port_plan(&l, "http_port_t", "tcp", "3128", true).unwrap();
        assert!(matches!(&m.steps[0], Step::Run { argv, .. } if argv[2] == "-m") && m.notes[0].contains("http_cache_port_t"));
        assert!(port_plan(&l, "http_port_t", "tcp", "80", true).unwrap_err().contains("already"));
        assert!(port_plan(&l, "ssh_port_t", "tcp", "2222", false).is_ok());
        assert!(port_plan(&l, "ssh_port_t", "tcp", "22", false).unwrap_err().contains("isn't a local label"));
        assert!(port_plan(&l, "http_port_t;x", "tcp", "1", true).is_err() && port_plan(&l, "http_port_t", "icmp", "1", true).is_err() && port_plan(&l, "http_port_t", "tcp", "0", true).is_err());
    }

    /// The tools' output and the files.
    #[test]
    fn parses() {
        let b = parse_getsebool("httpd_can_network_connect --> off\nssh_sysadm_login --> on\n");
        assert_eq!((b[0].name.as_str(), b[0].state.as_str(), b[1].state.as_str()), ("httpd_can_network_connect", "off", "on"));
        let p = parse_profiles("/usr/sbin/cupsd (enforce)\nnvidia_modprobe (complain)\n/snap/snapd/x (enforce)\n");
        assert_eq!(p.len(), 3);
        assert_eq!((p[1].name.as_str(), p[1].state.as_str()), ("/usr/sbin/cupsd", "enforce"));
        let files = vec![("/etc/apparmor.d/usr.sbin.cupsd".to_string(), String::new()), ("/etc/apparmor.d/nvidia_modprobe".to_string(), "profile nvidia_modprobe flags=(complain) {\n}\n".to_string())];
        assert_eq!(profile_file("/usr/sbin/cupsd", &files).as_deref(), Some("/etc/apparmor.d/usr.sbin.cupsd"));
        assert_eq!(profile_file("nvidia_modprobe", &files).as_deref(), Some("/etc/apparmor.d/nvidia_modprobe"));
        assert!(profile_file("/snap/snapd/x", &files).is_none());
        let cfg = "# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n";
        assert_eq!(config_mode(cfg), "enforcing");
        assert_eq!(set_config_mode(cfg, "permissive"), "# comment\nSELINUX=permissive\nSELINUXTYPE=targeted\n");
    }

    /// Plans and their undo.
    #[test]
    fn plans() {
        let p = boolean_plan("httpd_can_network_connect", true).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "setsebool -P httpd_can_network_connect on" && u.join(" ") == "setsebool -P httpd_can_network_connect off"));
        assert!(boolean_plan("x; rm", true).is_err());
        let r = Rule { name: "/usr/sbin/cupsd".into(), state: "enforce".into(), file: "/etc/apparmor.d/usr.sbin.cupsd".into() };
        assert!(matches!(&profile_plan(&r, false).unwrap().steps[0], Step::Run { argv, .. } if argv.join(" ") == "aa-complain /etc/apparmor.d/usr.sbin.cupsd"));
        assert!(profile_plan(&Rule { file: String::new(), ..r }, false).is_err());
        let m = mode_plan("Enforcing", "SELINUX=enforcing\n", "permissive").unwrap();
        assert!(matches!(&m.steps[0], Step::Run { argv, .. } if argv.join(" ") == "setenforce 0"));
        assert!(mode_plan("Enforcing", "", "disabled").is_err());
    }
}
