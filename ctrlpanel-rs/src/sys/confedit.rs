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
    } else if is("/etc/crontab") || under("/etc/cron.d/") {
        h.note = "cron rereads changed files by itself".into();
    } else {
        h.note = "nothing checks this file: a mistake shows only when the program reads it (the change can be rolled back)".into();
    }
    h
}

/// The plan that writes `content` to `path`, checks it and has it read again.
pub fn plan(path: &str, content: &str, existed: bool) -> Plan {
    let h = handling(path, crate::util::which);
    let mut p = Plan::new(format!("{} {path}", if existed { "Edit" } else { "Create" }), "edit");
    p.steps.push(Step::Write { path: path.to_string(), content: content.to_string(), mode: h.mode });
    if let Some(c) = h.check {
        p.steps.push(Step::Check { argv: c });
    }
    p.after = h.after;
    if !h.note.is_empty() {
        p.notes.push(h.note);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // the checker isn't installed: no check, and the note says so
        let h = handling("/etc/rsyslog.conf", |p| p != "rsyslogd");
        assert!(h.check.is_none() && h.note.contains("isn't installed"), "{}", h.note);
        // and the plan: write, then check
        let p = plan("/etc/systemd/journald.conf", "[Journal]\n", true);
        assert!(matches!(&p.steps[0], Step::Write { path, .. } if path == "/etc/systemd/journald.conf"));
        assert_eq!(p.after, [v(&["systemctl", "restart", "systemd-journald.service"])]);
    }
}
