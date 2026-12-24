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
//! | console keymap | `localectl status` (VC Keymap:) | `localectl --no-convert set-keymap X` (the old one) | localectl(1) |
//! | time sync | `chronyc tracking`, `chronyc sources`; else `timedatectl timesync-status` | the config file (chrony.conf, timesyncd.conf) | chronyc(1), timedatectl(1) |

use crate::engine::{Plan, Step};
use crate::util::{run, sanitize, which};

/// `localectl status` as (LANG, console keymap).
pub fn parse_status(out: &str) -> (String, String) {
    // what isn't set is "(unset)", or "n/a" before systemd 250: words of localectl's, not a value
    let field = |k: &str| out.lines().find_map(|l| l.trim().strip_prefix(k)).map(|v| v.trim().to_string()).filter(|v| v != "(unset)" && v != "n/a").unwrap_or_default();
    let lang = field("System Locale:").split_whitespace().find_map(|w| w.strip_prefix("LANG=")).unwrap_or("").to_string();
    (lang, field("VC Keymap:"))
}

/// The locale and keymap now.
pub fn current() -> (String, String) {
    let (lang, keymap) = parse_status(&run(&["localectl", "status"]).out);
    let layout = Keyboard::here().and_then(|k| k.file).map(|f| layout(&f));
    (lang, layout.unwrap_or(keymap))
}

/// Debian's console keyboard: its localectl sets no console keymap ("not supported in Debian"), the
/// layout is in /etc/default/keyboard (keyboard(5)), which console-setup applies at boot.
#[derive(Default)]
struct Keyboard {
    /// The file, where the package that has it is installed.
    file: Option<String>,
    /// The layouts there are (xkb-data's list); empty where that isn't installed.
    layouts: Vec<String>,
    /// setupcon is here, which applies the file to the consoles now.
    setupcon: bool,
}

/// Debian's keyboard file.
const KEYBOARD: &str = "/etc/default/keyboard";

impl Keyboard {
    /// This system's, on the Debian family.
    fn here() -> Option<Keyboard> {
        (crate::distro::detect().family == crate::distro::Family::Debian).then(|| Keyboard {
            file: std::fs::read_to_string(KEYBOARD).ok(),
            layouts: parse_layouts(&crate::util::read("/usr/share/X11/xkb/rules/base.lst")),
            setupcon: crate::util::which("setupcon"),
        })
    }
}

/// The layouts in xkb-data's rules/base.lst: the names under "! layout".
fn parse_layouts(t: &str) -> Vec<String> {
    t.lines().skip_while(|l| l.trim() != "! layout").skip(1).take_while(|l| !l.starts_with('!')).filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect()
}

/// The layout a keyboard(5) file sets.
fn layout(file: &str) -> String {
    file.lines().filter_map(|l| l.trim().strip_prefix("XKBLAYOUT=")).next_back().unwrap_or("").trim_matches(['"', '\'']).to_string()
}

/// A keyboard(5) file with this layout, and no variant: that was one of the old layout's.
fn with_layout(file: &str, layout: &str) -> String {
    let mut lines: Vec<String> = file.lines().filter(|l| !["XKBLAYOUT=", "XKBVARIANT="].iter().any(|k| l.trim_start().starts_with(k))).map(str::to_string).collect();
    lines.extend([format!("XKBLAYOUT=\"{layout}\""), "XKBVARIANT=\"\"".to_string()]);
    lines.join("\n") + "\n"
}

/// A locale or keymap name: letters, digits and . _ - @.
fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() < 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
}

/// The plan that sets the locale and the console keymap (an empty value, or the same one,
/// leaves it as it is), each undone by the old value.
pub fn plan(cur: &(String, String), lang: &str, keymap: &str) -> Result<Plan, String> {
    plan_with(cur, lang, keymap, if keymap.is_empty() { None } else { Keyboard::here() })
}

/// [`plan`], with Debian's keyboard file on that family.
fn plan_with(cur: &(String, String), lang: &str, keymap: &str, debian: Option<Keyboard>) -> Result<Plan, String> {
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
        if let Some(k) = debian {
            let file = k.file.ok_or("the console keyboard is set by the console-setup package here, which isn't installed (ctrlpanel pkg install console-setup)")?;
            if !k.layouts.is_empty() && !k.layouts.iter().any(|l| l == keymap) {
                return Err(format!("there is no keyboard layout {keymap} here: a name such as us, de or fr (/usr/share/X11/xkb/rules/base.lst has them all)"));
            }
            p.steps.push(Step::Write { path: KEYBOARD.into(), content: with_layout(&file, keymap), mode: 0o644 });
            if k.setupcon {
                p.after.push(crate::engine::owned(&["setupcon", "-k"]));
            }
            p.notes.push("the consoles, and a desktop where it has no setting of its own; an encrypted disk's prompt at boot after update-initramfs -u".into());
        } else {
            // (nothing listed: no keymaps installed, or no localectl to ask)
            let known = if cfg!(test) { String::new() } else { run(&["localectl", "list-keymaps"]).out };
            if !known.trim().is_empty() && !known.lines().any(|l| l.trim() == keymap) {
                return Err(format!("there is no keymap {keymap} here (localectl list-keymaps has them all)"));
            }
            // without --no-convert localectl changes the X11 layout as well, to its nearest match, and
            // the undo can't bring back what that was (localectl(1)); an empty name sets none, as before
            p.steps.push(Step::run_undo(&["localectl", "--no-convert", "set-keymap", keymap], &["localectl", "--no-convert", "set-keymap", &cur.1]));
            p.notes.push("the console keyboard; a desktop has its own setting".into());
        }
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
        // -n: addresses as they are; a name for each is a DNS query, which can take seconds
        v.extend(run(&["chronyc", "-n", "tracking"]).out.lines().map(|l| format!("  {}", sanitize(l))));
        v.push(String::new());
        v.push("Sources (^ server, = peer; * the one in use, + combined, - not combined, ? unreachable)".into());
        v.extend(run(&["chronyc", "-n", "sources"]).out.lines().map(|l| format!("  {}", sanitize(l))));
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

    /// Debian's and Ubuntu's localectl sets no console keymap: "not supported in Debian", "Access denied".
    /// The layout goes into keyboard(5)'s file there.
    #[test]
    fn debians_keyboard() {
        const FILE: &str = "# KEYBOARD CONFIGURATION FILE\n\nXKBMODEL=\"pc105\"\nXKBLAYOUT=\"us\"\nXKBVARIANT=\"dvorak\"\nXKBOPTIONS=\"\"\n\nBACKSPACE=\"guess\"\n";
        let layouts = parse_layouts("! model\n  pc105  Generic\n\n! layout\n  us              English (US)\n  de              German\n\n! variant\n  dvorak us: x\n");
        assert_eq!((layout(FILE), &layouts), ("us".to_string(), &vec!["us".to_string(), "de".to_string()]));
        let cur = ("C.UTF-8".to_string(), "us".to_string());
        let set = |file: Option<&str>, to: &str| plan_with(&cur, "", to, Some(Keyboard { file: file.map(str::to_string), layouts: layouts.clone(), setupcon: true }));
        let p = set(Some(FILE), "de").unwrap();
        let Step::Write { path, content, .. } = &p.steps[0] else { panic!("{:?}", p.steps) };
        assert_eq!((path.as_str(), layout(content).as_str(), p.steps.len(), p.after[0].join(" ").as_str()), (KEYBOARD, "de", 1, "setupcon -k"));
        assert!(content.contains("XKBMODEL=\"pc105\"") && !content.contains("dvorak"), "us's variant isn't one of de's: {content}");
        assert!(set(Some(FILE), "de-latin1").unwrap_err().contains("no keyboard layout de-latin1"));
        assert!(set(None, "de").unwrap_err().contains("console-setup"));
    }

    /// localectl's report, and the plan with its undo.
    #[test]
    fn locale() {
        let st = "   System Locale: LANG=en_US.UTF-8\n                  LC_TIME=en_GB.UTF-8\n       VC Keymap: us\n      X11 Layout: us\n";
        let cur = parse_status(st);
        assert_eq!(cur, ("en_US.UTF-8".to_string(), "us".to_string()));
        // --no-convert: without it localectl sets the desktop's (X11) layout too, which the undo can't
        // bring back (localectl(1))
        let plan = |cur: &(String, String), lang: &str, keymap: &str| plan_with(cur, lang, keymap, None);
        let p = plan(&cur, "", "de").unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "localectl --no-convert set-keymap de" && u.join(" ") == "localectl --no-convert set-keymap us"));
        // none set: localectl's word for that isn't a keymap, and the rollback failed on it
        for (none, sys) in [("(unset)", "(unset)"), ("n/a", "n/a")] {
            let cur = parse_status(&format!("System Locale: {sys}\n    VC Keymap: {none}\n   X11 Layout: {none}\n"));
            assert_eq!(cur, (String::new(), String::new()));
            let p = plan(&cur, "", "de").unwrap();
            assert!(matches!(&p.steps[0], Step::Run { undo: Some(u), .. } if u == &["localectl", "--no-convert", "set-keymap", ""]), "{:?}", p.steps);
        }
        assert!(plan(&cur, "en_US.UTF-8", "us").is_err());
        assert!(plan(&cur, "", "de;rm").is_err());
    }
}
