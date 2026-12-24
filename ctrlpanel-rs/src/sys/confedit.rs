// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Editing a configuration file the panel shows (a logging rule file, the resolver settings,
//! a sudoers file...): the plan that writes it, checks it with the program's own checker, and
//! makes the program read it again. The engine backs the old file up first, undoes the write
//! if the check fails, and records the change so it can be rolled back later.
//!
//! | Files | Check (runs after the write; a failure undoes it) | Then | Reference |
//! |---|---|---|---|
//! | /etc/rsyslog.conf, /etc/rsyslog.d/ | `rsyslogd -N1` | `systemctl try-restart rsyslog.service` | rsyslogd(8), -N |
//! | /etc/syslog-ng/ | `syslog-ng --syntax-only` | `systemctl try-reload-or-restart syslog-ng.service` | syslog-ng(8) |
//! | /etc/logrotate.conf, /etc/logrotate.d/ | `logrotate -d /etc/logrotate.conf` (debug: changes nothing) | read at the next run | logrotate(8) |
//! | /etc/systemd/journald.conf(.d) | | `systemctl restart systemd-journald.service` | journald.conf(5) |
//! | /etc/systemd/resolved.conf(.d) | | `systemctl try-restart systemd-resolved.service` | resolved.conf(5) |
//! | /etc/resolv.conf | | read at every lookup | resolv.conf(5) |
//! | /etc/audit/rules.d/ | | `augenrules --load` | augenrules(8) |
//! | /etc/audit/auditd.conf | | auditd reads it when it restarts | auditd.conf(5) |
//! | /etc/sudoers, /etc/sudoers.d/ | `visudo -cf FILE` | read at every sudo | visudo(8) |
//! | /etc/udev/rules.d/ | | `udevadm control --reload` | udevadm(8) |
//! | /etc/systemd/system/ units | | `systemctl daemon-reload` | systemctl(1) |
//! | /etc/crontab, /etc/cron.d/ | | cron rereads changed files | cron(8) |
//! | /etc/chrony/sources.d/ | | `chronyc reload sources` | chronyc(1) |
//! | /etc/chrony.conf, /etc/chrony/ | | `systemctl try-restart chrony.service chronyd.service` | chrony.conf(5) |
//! | /etc/systemd/timesyncd.conf(.d) | | `systemctl try-restart systemd-timesyncd.service` | timesyncd.conf(5) |
//! | /etc/security/limits.conf, limits.d/ | | read at each login (pam_limits); services ignore it | limits.conf(5) |
//! | /etc/environment, /etc/profile.d/ | | read at each login | pam_env.conf(5), bash(1) |
//! | /etc/hosts | | read at every lookup | hosts(5) |
//! | /etc/issue, /etc/issue.net, /etc/motd | | shown at the next login | issue(5), motd(5) |
//! | /etc/apparmor.d/PROFILE | `apparmor_parser -Q -K FILE` (parses, loads nothing) | `apparmor_parser -r FILE` (not for a disabled profile) | apparmor_parser(8) |
//! | /etc/apparmor.d/local/PROFILE | `apparmor_parser -Q -K` on the profile that includes it | `apparmor_parser -r` on that profile | apparmor.d(5) |
//! | /etc/apparmor.d/abstractions/, tunables/ ... | | `systemctl reload apparmor.service` (every profile) | apparmor.d(5) |

use crate::engine::{Plan, Step};

/// What to check and what to run after writing a file, by its path.
pub struct Handling {
    /// The check, run after the write: a non-zero exit undoes it.
    pub check: Option<Vec<String>>,
    /// Commands that make the program read the file again.
    pub after: Vec<Vec<String>>,
    /// The mode of a new file.
    pub mode: u32,
    /// What the person should know.
    pub note: String,
}

/// argv from words.
fn v(words: &[&str]) -> Vec<String> {
    words.iter().map(|s| s.to_string()).collect()
}

/// How a file is checked and reloaded. `have` says whether a program is installed: a check
/// whose checker is missing would always fail, so it is left out (and the note says so).
pub fn handling(path: &str, have: impl Fn(&str) -> bool) -> Handling {
    let under = |dir: &str| path.starts_with(dir);
    let is = |f: &str| path == f;
    let mut h = Handling { check: None, after: Vec::new(), mode: 0o644, note: String::new() };
    // AppArmor: aa-disable links a profile's file into disable/
    let disabled = |base: &str| !base.is_empty() && std::fs::symlink_metadata(format!("/etc/apparmor.d/disable/{base}")).is_ok();
    let check = |h: &mut Handling, prog: &str, argv: Vec<String>, what: &str| {
        if have(prog) {
            h.check = Some(argv);
            h.note = format!("{what} checks it after writing; if the check fails, the change is undone");
        } else {
            h.note = format!("{prog} isn't installed, so nothing checks the file before it is used");
        }
    };
    if is("/etc/rsyslog.conf") || under("/etc/rsyslog.d/") {
        check(&mut h, "rsyslogd", v(&["rsyslogd", "-N1"]), "rsyslogd -N1");
        h.after.push(v(&["systemctl", "try-restart", "rsyslog.service"]));
    } else if under("/etc/syslog-ng/") {
        check(&mut h, "syslog-ng", v(&["syslog-ng", "--syntax-only"]), "syslog-ng --syntax-only");
        h.after.push(v(&["systemctl", "try-reload-or-restart", "syslog-ng.service"]));
    } else if is("/etc/logrotate.conf") || under("/etc/logrotate.d/") {
        check(&mut h, "logrotate", v(&["logrotate", "-d", "/etc/logrotate.conf"]), "logrotate -d (a dry run)");
        h.note.push_str("; logrotate reads it at its next run");
    } else if is("/etc/systemd/journald.conf") || under("/etc/systemd/journald.conf.d/") {
        h.after.push(v(&["systemctl", "restart", "systemd-journald.service"]));
        h.note = "journald restarts to read it; nothing checks the file first (an unknown setting is logged and ignored)".into();
    } else if is("/etc/systemd/resolved.conf") || under("/etc/systemd/resolved.conf.d/") {
        h.after.push(v(&["systemctl", "try-restart", "systemd-resolved.service"]));
        h.note = "systemd-resolved restarts to read it, if it runs".into();
    } else if is("/etc/resolv.conf") {
        h.note = "programs read it at every lookup; if a network tool or systemd-resolved manages it, the tool may write over your change".into();
    } else if under("/etc/audit/rules.d/") {
        if have("augenrules") {
            h.after.push(v(&["augenrules", "--load"]));
        }
        h.mode = 0o640;
        h.note = "augenrules merges rules.d and loads the result; rules locked with -e 2 change only after a reboot".into();
    } else if is("/etc/audit/auditd.conf") {
        h.mode = 0o640;
        h.note = "auditd reads it when it restarts (on RHEL-family systems: service auditd restart)".into();
    } else if is("/etc/sudoers") || under("/etc/sudoers.d/") {
        check(&mut h, "visudo", v(&["visudo", "-cf", path]), "visudo -c");
        h.mode = 0o440;
    } else if under("/etc/udev/rules.d/") {
        h.after.push(v(&["udevadm", "control", "--reload"]));
        h.note = "udev reloads its rules; they apply to devices added from now on".into();
    } else if under("/etc/systemd/system/") {
        h.after.push(v(&["systemctl", "daemon-reload"]));
        h.note = "systemd reloads its units; a running unit uses the change when it restarts".into();
    } else if under("/etc/chrony/sources.d/") {
        if have("chronyc") {
            h.after.push(v(&["chronyc", "reload", "sources"]));
        }
        h.note = "chrony reads the sources again; it keeps its time while it changes servers".into();
    } else if is("/etc/chrony.conf") || under("/etc/chrony/") {
        h.after.push(v(&["systemctl", "try-restart", "chrony.service", "chronyd.service"]));
        h.note = "chrony restarts to read it, if it runs".into();
    } else if is("/etc/systemd/timesyncd.conf") || under("/etc/systemd/timesyncd.conf.d/") {
        h.after.push(v(&["systemctl", "try-restart", "systemd-timesyncd.service"]));
        h.note = "systemd-timesyncd restarts to read it, if it runs".into();
    } else if is("/etc/security/limits.conf") || under("/etc/security/limits.d/") {
        h.note = "applies at each new login (pam_limits); services ignore it: set LimitNOFILE= and friends on the service (Services, L)".into();
    } else if is("/etc/environment") || under("/etc/profile.d/") {
        h.note = "applies at each new login; services don't read it (Environment= on the service does)".into();
    } else if is("/etc/hosts") {
        h.note = "read at every lookup, so it applies at once (where nsswitch.conf lists files first, as usual)".into();
    } else if is("/etc/issue") || is("/etc/issue.net") || is("/etc/motd") {
        h.note = "shown at the next login (issue on consoles before it; issue.net over SSH only when sshd's Banner names it; motd after it)".into();
    } else if is("/etc/nftables.conf") || is("/etc/sysconfig/nftables.conf") || under("/etc/nftables.d/") || under("/etc/nftables/") {
        // the main configuration is what nftables.service loads, included files with it
        let main = if is("/etc/sysconfig/nftables.conf") || under("/etc/nftables/") { "/etc/sysconfig/nftables.conf" } else { "/etc/nftables.conf" };
        check(&mut h, "nft", v(&["nft", "-c", "-f", main]), "nft -c -f (a check that loads nothing)");
        h.mode = 0o600;
        h.note.push_str(&format!("; not applied now, so a mistake can't lock you out: systemctl restart nftables (or nft -f {main}) loads it"));
    } else if is("/etc/iptables/rules.v4") || is("/etc/iptables/iptables.rules") || is("/etc/sysconfig/iptables") {
        check(&mut h, "iptables-restore", v(&["iptables-restore", "--test", path]), "iptables-restore --test");
        h.mode = 0o600;
        h.note.push_str("; not applied now, so a mistake can't lock you out: it loads at boot, or with iptables-restore");
    } else if is("/etc/iptables/rules.v6") || is("/etc/iptables/ip6tables.rules") || is("/etc/sysconfig/ip6tables") {
        check(&mut h, "ip6tables-restore", v(&["ip6tables-restore", "--test", path]), "ip6tables-restore --test");
        h.mode = 0o600;
        h.note.push_str("; not applied now, so a mistake can't lock you out: it loads at boot, or with ip6tables-restore");
    } else if let Some(rest) = path.strip_prefix("/etc/apparmor.d/") {
        // a profile (a file right in the directory), a profile's local override, or a part
        // many profiles include
        let profile = if rest.contains('/') { rest.strip_prefix("local/").filter(|b| !b.contains('/')).map(|b| format!("/etc/apparmor.d/{b}")) } else { Some(path.to_string()) };
        match profile {
            Some(prof) => {
                check(&mut h, "apparmor_parser", v(&["apparmor_parser", "-Q", "-K", &prof]), "apparmor_parser -Q (parses the profile, loads nothing)");
                let base = prof.rsplit('/').next().unwrap_or("");
                if disabled(base) {
                    h.note.push_str("; the profile is disabled, so nothing is loaded: it applies once it is enabled again");
                } else if have("apparmor_parser") {
                    h.after.push(v(&["apparmor_parser", "-r", &prof]));
                    h.note.push_str("; apparmor_parser -r loads it, and running programs it confines get the new rules at once");
                }
            }
            None => {
                h.after.push(v(&["systemctl", "try-reload-or-restart", "apparmor.service"]));
                h.note = "every profile is reloaded to pick it up; nothing checks it first, and a profile that no longer parses keeps its old rules (Security > Controls > AppArmor shows which)".into();
            }
        }
    } else if is("/etc/crontab") || under("/etc/cron.d/") {
        h.note = "cron rereads changed files by itself".into();
    } else {
        h.note = "nothing checks this file: a mistake shows only when the program reads it (the change can be rolled back)".into();
    }
    h
}

/// The follow-up commands for the units that are here. `systemctl try-restart` does nothing for a unit
/// that doesn't run, but fails for one systemd has no file for ("Unit chrony.service not found") or
/// that is masked, and a follow-up that fails undoes the edit: those are left out, and a unit named
/// twice (chronyd.service is an alias of chrony.service on Debian and Ubuntu) is restarted once.
/// `show` answers `systemctl show -p Id,LoadState` for units, a block each.
fn follow_up(after: &[Vec<String>], show: &dyn Fn(&[String]) -> String) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for a in after {
        let [prog, verb, units @ ..] = a.as_slice() else { continue };
        if prog != "systemctl" || !verb.starts_with("try-") {
            out.push(a.clone());
            continue;
        }
        let mut here: Vec<String> = Vec::new();
        for block in show(units).split("\n\n") {
            let get = |k: &str| block.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim().to_string();
            let id = get("Id=");
            if get("LoadState=") == "loaded" && !id.is_empty() && !here.contains(&id) {
                here.push(id);
            }
        }
        if !here.is_empty() {
            out.push([vec![prog.clone(), verb.clone()], here].concat());
        }
    }
    out
}

/// The plan that writes `content` to `path`, checks it and has it read again.
pub fn plan(path: &str, content: &str, existed: bool) -> Plan {
    let h = handling(path, crate::util::which);
    let mut p = Plan::new(format!("{} {path}", if existed { "Edit" } else { "Create" }), "edit");
    p.steps.push(Step::Write { path: path.to_string(), content: content.to_string(), mode: h.mode });
    if let Some(c) = h.check {
        p.steps.push(Step::Check { argv: c });
    }
    p.after = follow_up(&h.after, &|units| {
        let units: Vec<&str> = units.iter().map(String::as_str).collect();
        crate::util::run(&[["systemctl", "show", "-p", "Id,LoadState", "--"].as_slice(), units.as_slice()].concat()).out
    });
    if p.after.len() < h.after.len() {
        p.notes.push("the service that reads it isn't here (or is masked): nothing is restarted".into());
    }
    if !h.note.is_empty() {
        p.notes.push(h.note);
    }
    // the services that read this file and run now: offered a restart once the edit is in
    let users = units_reading(path, &UNIT_DIRS, |d| std::fs::read_dir(d).ok().map(|it| it.flatten().map(|e| e.path().to_string_lossy().into_owned()).collect()).unwrap_or_default(), |f| std::fs::read_to_string(f).ok());
    p.restart = running(&users);
    if !p.restart.is_empty() {
        p.notes.push(running_note(&p.restart));
    } else if !users.is_empty() {
        p.notes.push(format!("{} use{} this file but {} not running: the change applies when {} start{}", users.join(", "), if users.len() == 1 { "s" } else { "" }, if users.len() == 1 { "is" } else { "are" }, if users.len() == 1 { "it" } else { "they" }, if users.len() == 1 { "s" } else { "" }));
    }
    p
}

/// The note for the running units that read the file. The panel asks whether to restart them once it is
/// saved; the command line says how, so neither is promised here.
fn running_note(units: &[String]) -> String {
    let one = units.len() == 1;
    format!("{} use{} this file and {} running: the change applies when {}", units.join(", "), if one { "s" } else { "" }, if one { "is" } else { "are" }, if one { "it restarts" } else { "they restart" })
}

/// Where unit files live, the administrator's first (systemd.unit(5), "Unit File Load Path").
pub const UNIT_DIRS: [&str; 5] = ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];

/// The kinds of unit a restart means something for.
const RESTARTABLE: [&str; 3] = ["service", "socket", "timer"];

/// The units that read `path`: the unit itself when `path` is a unit file or one of its drop-ins
/// (NAME.service, NAME.service.d/x.conf), otherwise every unit whose file or drop-ins name the
/// path as a whole word (ExecStart=, EnvironmentFile=, ConfigurationDirectory... a script or a
/// config file it passes on the command line). `list` lists a directory's entries as full paths,
/// `read` reads a file; both are parameters so tests need no real systemd.
pub fn units_reading(path: &str, dirs: &[&str], list: impl Fn(&str) -> Vec<String>, read: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let unit_of = |name: &str| -> Option<String> {
        let (_, kind) = name.rsplit_once('.')?;
        RESTARTABLE.contains(&kind).then(|| name.to_string())
    };
    for d in dirs {
        if let Some(rest) = path.strip_prefix(&format!("{d}/")) {
            // NAME.service, or NAME.service.d/override.conf
            let first = rest.split('/').next().unwrap_or("");
            let name = first.strip_suffix(".d").unwrap_or(first);
            if rest.contains('/') == first.ends_with(".d") {
                // a template's instances (foo@.service) can't be restarted by that name
                return unit_of(name).filter(|n| !n.contains("@.")).into_iter().collect();
            }
        }
    }
    let mentions = |text: &str| {
        text.match_indices(path).any(|(i, _)| {
            let before = text[..i].chars().next_back();
            let after = text[i + path.len()..].chars().next();
            // "-" may come before: EnvironmentFile=-/etc/default/x (a missing file is no error)
            !before.is_some_and(|c| c.is_alphanumeric() || "/._".contains(c)) && !after.is_some_and(|c| c.is_alphanumeric() || "/._-".contains(c))
        })
    };
    let mut out: Vec<String> = Vec::new();
    for d in dirs {
        for f in list(d) {
            let name = f.rsplit('/').next().unwrap_or("").to_string();
            // drop-in directories: NAME.service.d/*.conf
            let (unit, files) = if let Some(n) = name.strip_suffix(".d") {
                (n.to_string(), list(&f).into_iter().filter(|x| x.ends_with(".conf")).collect())
            } else {
                (name.clone(), vec![f.clone()])
            };
            let Some(unit) = unit_of(&unit).filter(|n| !n.contains("@.")) else { continue };
            if out.contains(&unit) {
                continue;
            }
            if files.iter().any(|x| read(x).is_some_and(|t| mentions(&t))) {
                out.push(unit);
            }
        }
    }
    out
}

/// Which of `units` run now (`systemctl is-active` prints one state per unit, in order).
pub fn running(units: &[String]) -> Vec<String> {
    if units.is_empty() || !crate::util::which("systemctl") {
        return Vec::new();
    }
    let mut argv = vec!["systemctl", "is-active", "--"];
    argv.extend(units.iter().map(String::as_str));
    let out = crate::util::run(&argv);
    units.iter().zip(out.out.lines()).filter(|(_, s)| matches!(s.trim(), "active" | "reloading" | "activating")).map(|(u, _)| u.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the panel asks whether to restart what reads the file: the note, which the command line shows
    /// too, says when the change applies instead.
    #[test]
    fn the_note_promises_no_question() {
        let n = running_note(&["cron.service".to_string()]);
        assert!(n.starts_with("cron.service uses this file and is running") && n.contains("when it restarts") && !n.contains("asked"), "{n}");
        assert!(running_note(&["a.service".to_string(), "b.service".into()]).contains("when they restart"));
    }

    /// The right check and follow-up for each kind of file; a missing checker is left out.
    #[test]
    fn checks_and_reloads_by_path() {
        let all = |_: &str| true;
        let h = handling("/etc/rsyslog.d/50-default.conf", all);
        assert_eq!(h.check, Some(v(&["rsyslogd", "-N1"])));
        assert_eq!(h.after, [v(&["systemctl", "try-restart", "rsyslog.service"])]);
        let h = handling("/etc/sudoers.d/admins", all);
        assert_eq!((h.check, h.mode), (Some(v(&["visudo", "-cf", "/etc/sudoers.d/admins"])), 0o440));
        assert_eq!(handling("/etc/logrotate.d/nginx", all).check, Some(v(&["logrotate", "-d", "/etc/logrotate.conf"])));
        assert_eq!(handling("/etc/systemd/resolved.conf", all).after, [v(&["systemctl", "try-restart", "systemd-resolved.service"])]);
        assert_eq!(handling("/etc/audit/rules.d/audit.rules", all).after, [v(&["augenrules", "--load"])]);
        assert!(handling("/etc/resolv.conf", all).check.is_none());
        // AppArmor: a profile is parsed, then loaded; a local override, through its profile;
        // an abstraction, by reloading every profile
        let h = handling("/etc/apparmor.d/usr.bin.tcpdump", all);
        assert_eq!(h.check, Some(v(&["apparmor_parser", "-Q", "-K", "/etc/apparmor.d/usr.bin.tcpdump"])));
        assert_eq!(h.after, [v(&["apparmor_parser", "-r", "/etc/apparmor.d/usr.bin.tcpdump"])]);
        let h = handling("/etc/apparmor.d/local/usr.bin.man", all);
        assert_eq!((h.check, h.after), (Some(v(&["apparmor_parser", "-Q", "-K", "/etc/apparmor.d/usr.bin.man"])), vec![v(&["apparmor_parser", "-r", "/etc/apparmor.d/usr.bin.man"])]));
        let h = handling("/etc/apparmor.d/abstractions/base", all);
        assert_eq!((h.check, h.after), (None, vec![v(&["systemctl", "try-reload-or-restart", "apparmor.service"])]));
        // the checker isn't installed: no check, and the note says so
        let h = handling("/etc/rsyslog.conf", |p| p != "rsyslogd");
        assert!(h.check.is_none() && h.note.contains("isn't installed"), "{}", h.note);
        // and the plan: write, then check
        let p = plan("/etc/systemd/journald.conf", "[Journal]\n", true);
        assert!(matches!(&p.steps[0], Step::Write { path, .. } if path == "/etc/systemd/journald.conf"));
        assert_eq!(p.after, [v(&["systemctl", "restart", "systemd-journald.service"])]);
    }

    /// A unit file or drop-in names its own unit; any other file, the units that mention it.
    #[test]
    fn units_that_read_a_file() {
        let dirs = ["/etc/systemd/system", "/usr/lib/systemd/system"];
        let list = |d: &str| -> Vec<String> {
            match d {
                "/etc/systemd/system" => vec!["/etc/systemd/system/app.service".into(), "/etc/systemd/system/web.service.d".into(), "/etc/systemd/system/multi-user.target.wants".into()],
                "/etc/systemd/system/web.service.d" => vec!["/etc/systemd/system/web.service.d/override.conf".into()],
                "/usr/lib/systemd/system" => vec!["/usr/lib/systemd/system/other.service".into(), "/usr/lib/systemd/system/tmpl@.service".into()],
                _ => vec![],
            }
        };
        let read = |f: &str| -> Option<String> {
            Some(match f {
                "/etc/systemd/system/app.service" => "[Service]\nExecStart=/usr/local/bin/app.sh --config /etc/app/app.conf\n",
                "/etc/systemd/system/web.service.d/override.conf" => "[Service]\nEnvironmentFile=-/etc/default/web\n",
                "/usr/lib/systemd/system/other.service" => "ExecStart=/usr/local/bin/app.sh.bak\n",
                "/usr/lib/systemd/system/tmpl@.service" => "ExecStart=/usr/local/bin/app.sh %i\n",
                _ => return None,
            }.to_string())
        };
        assert_eq!(units_reading("/etc/systemd/system/app.service", &dirs, list, read), ["app.service"]);
        assert_eq!(units_reading("/etc/systemd/system/web.service.d/override.conf", &dirs, list, read), ["web.service"]);
        assert!(units_reading("/etc/systemd/system/multi-user.target", &dirs, list, read).is_empty());
        // a whole word only: app.sh.bak isn't app.sh; a template can't be restarted by name
        assert_eq!(units_reading("/usr/local/bin/app.sh", &dirs, list, read), ["app.service"]);
        assert_eq!(units_reading("/etc/app/app.conf", &dirs, list, read), ["app.service"]);
        assert_eq!(units_reading("/etc/default/web", &dirs, list, read), ["web.service"]);
        assert!(units_reading("/etc/app", &dirs, list, read).is_empty());
    }

    /// chrony's unit is chronyd.service on RHEL, Fedora and Arch, and try-restart fails for a unit that
    /// isn't there ("Unit chrony.service not found", exit 5): every edit of chrony.conf was undone.
    #[test]
    fn only_units_that_are_there_are_restarted() {
        let chrony = handling("/etc/chrony.conf", |_: &str| true).after;
        let go = |after: &[Vec<String>], show: &str| follow_up(after, &|_| show.to_string());
        let rhel = "Id=chrony.service\nLoadState=not-found\n\nId=chronyd.service\nLoadState=loaded\n";
        assert_eq!(go(&chrony, rhel), [v(&["systemctl", "try-restart", "chronyd.service"])]);
        // Debian and Ubuntu: chronyd.service is another name of chrony.service, restarted once
        let debian = "Id=chrony.service\nLoadState=loaded\n\nId=chrony.service\nLoadState=loaded\n";
        assert_eq!(go(&chrony, debian), [v(&["systemctl", "try-restart", "chrony.service"])]);
        // a service that was removed or masked, its file still there: nothing to restart
        let timesyncd = handling("/etc/systemd/timesyncd.conf", |_: &str| true).after;
        for state in ["not-found", "masked"] {
            assert!(go(&timesyncd, &format!("Id=systemd-timesyncd.service\nLoadState={state}\n")).is_empty(), "{state}");
        }
        assert!(go(&timesyncd, "").is_empty(), "no systemd to ask, none to restart it");
        // what isn't a try-restart runs as it is
        let journald = handling("/etc/systemd/journald.conf", |_: &str| true).after;
        assert_eq!(go(&journald, ""), journald);
    }
}
