// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The system language and keyboard (localectl), and how the clock is kept in time (chrony or
//! systemd-timesyncd).
//!
//! | What | Read with | Change with (undo) | Reference |
//! |---|---|---|---|
//! | locale | `localectl status` (System Locale: LANG=...) | `localectl set-locale LANG=X` (the old one) | localectl(1) |
//! | console keymap | `localectl status` (VC Keymap:) | `localectl set-keymap X` (the old one) | localectl(1) |
//! | time sync | `chronyc tracking`, `chronyc sources`; else `timedatectl timesync-status` | the config file (chrony.conf, timesyncd.conf) | chronyc(1), timedatectl(1) |

use crate::engine::{Plan, Step};
use crate::util::{run, sanitize, which};

/// `localectl status` as (LANG, console keymap).
pub fn parse_status(out: &str) -> (String, String) {
    let field = |k: &str| out.lines().find_map(|l| l.trim().strip_prefix(k)).map(|v| v.trim().to_string()).unwrap_or_default();
    let lang = field("System Locale:").split_whitespace().find_map(|w| w.strip_prefix("LANG=")).unwrap_or("").to_string();
    (lang, field("VC Keymap:"))
}

/// The locale and keymap now.
pub fn current() -> (String, String) {
    parse_status(&run(&["localectl", "status"]).out)
}

/// A locale or keymap name: letters, digits and . _ - @.
fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() < 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
}

/// The plan that sets the locale and the console keymap (an empty value, or the same one,
/// leaves it as it is), each undone by the old value.
pub fn plan(cur: &(String, String), lang: &str, keymap: &str) -> Result<Plan, String> {
    let mut p = Plan::new("Set the system language and keyboard", "dashboard");
    if !lang.is_empty() && lang != cur.0 {
        if !valid(lang) {
            return Err("Locale: a name such as en_US.UTF-8 or de_DE.UTF-8".into());
        }
        let known = run(&["localectl", "list-locales"]).out;
        if !known.trim().is_empty() && !known.lines().any(|l| l.trim() == lang) {
            return Err(format!("{lang} isn't generated here (localectl list-locales lists those that are; locale-gen or the langpacks add more)"));
        }
        let old = if cur.0.is_empty() { "C.UTF-8".to_string() } else { cur.0.clone() };
        p.steps.push(Step::run_undo(&["localectl", "set-locale", &format!("LANG={lang}")], &["localectl", "set-locale", &format!("LANG={old}")]));
        p.notes.push("programs started from now on use it; a new login picks it up".into());
    }
    if !keymap.is_empty() && keymap != cur.1 {
        if !valid(keymap) {
            return Err("Keymap: a name such as us, de or fr".into());
        }
        let old = if cur.1.is_empty() { "us".to_string() } else { cur.1.clone() };
        p.steps.push(Step::run_undo(&["localectl", "set-keymap", keymap], &["localectl", "set-keymap", &old]));
        p.notes.push("the console keyboard; a desktop has its own setting".into());
    }
    if p.steps.is_empty() {
        return Err("nothing changed".into());
    }
    Ok(p)
}

/// How the clock is kept in time, in lines: the daemon's own report, and its config file
/// (which the popup lists, to open and edit).
pub fn timesync() -> Vec<String> {
    let mut v = Vec::new();
    if which("chronyc") {
        v.push("chrony".to_string());
        v.extend(run(&["chronyc", "tracking"]).out.lines().map(|l| format!("  {}", sanitize(l))));
        v.push(String::new());
        v.push("Sources (^ server, = peer; * the one in use, + combined, - not combined, ? unreachable)".into());
        v.extend(run(&["chronyc", "sources"]).out.lines().map(|l| format!("  {}", sanitize(l))));
        v.push(String::new());
        for f in ["/etc/chrony/chrony.conf", "/etc/chrony.conf"] {
            if std::path::Path::new(f).exists() {
                v.push(format!("Configuration: {f}"));
            }
        }
        if std::path::Path::new("/etc/chrony/sources.d").is_dir() {
            v.push("Extra servers go in /etc/chrony/sources.d/NAME.sources (server NAME iburst), read with chronyc reload sources".into());
        }
        return v;
    }
    // `timedatectl timesync-status` asks systemd-timesyncd over D-Bus, and with the daemon
    // stopped it waits for the bus call to time out (15 s on Debian 12, 25 s on Ubuntu 22.04),
    // which would freeze the panel: it is asked only while the daemon runs.
    if run(&["systemctl", "is-active", "--quiet", "systemd-timesyncd.service"]).ok() {
        let o = run(&["timedatectl", "timesync-status"]);
        if o.ok() {
            v.push("systemd-timesyncd".to_string());
            v.extend(o.out.lines().map(|l| format!("  {}", sanitize(l))));
        } else {
            v.push(format!("systemd-timesyncd didn't answer: {}", o.reason()));
        }
    } else {
        v.push("no time sync daemon is running: neither chrony nor systemd-timesyncd (NTP on/off starts whichever is installed)".to_string());
    }
    v.push(String::new());
    v.push("Configuration: /etc/systemd/timesyncd.conf (NTP= lists the servers)".into());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// localectl's report, and the plan with its undo.
    #[test]
    fn locale() {
        let st = "   System Locale: LANG=en_US.UTF-8\n                  LC_TIME=en_GB.UTF-8\n       VC Keymap: us\n      X11 Layout: us\n";
        let cur = parse_status(st);
        assert_eq!(cur, ("en_US.UTF-8".to_string(), "us".to_string()));
        let p = plan(&cur, "", "de").unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "localectl set-keymap de" && u.join(" ") == "localectl set-keymap us"));
        assert!(plan(&cur, "en_US.UTF-8", "us").is_err());
        assert!(plan(&cur, "", "de;rm").is_err());
    }
}
