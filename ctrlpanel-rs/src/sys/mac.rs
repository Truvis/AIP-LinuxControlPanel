// Copyright (c) 2026 TRUValue Information Security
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
//! | AppArmor profiles | /sys/kernel/security/apparmor/profiles | `aa-complain FILE` / `aa-enforce FILE` (the other) | aa-complain(8), aa-enforce(8) |
//!
//! Turning SELinux off for good is the `selinux=0` kernel argument on RHEL 9 and later
//! (Startup > Boot adds kernel parameters); SELINUX=disabled in the config no longer turns it
//! off there.

use crate::engine::{Plan, Step};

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
