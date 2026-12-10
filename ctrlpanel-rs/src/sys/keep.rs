// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The keep timer for changes that can cut off the session making them (network interfaces,
//! firewall rules, remote-access settings): a transient systemd timer, started before the
//! change, that undoes it by itself after [`SECS`] seconds unless the change is kept (k in the
//! panel, `keep` at the command line). The panel rolls back on its own when the time runs out
//! while it still runs; the timer covers the case where the session is gone.

use crate::engine::{sha256, Keep, Plan, Step};
use crate::util::now_epoch;

/// How long the person has to keep a change: three minutes, time enough to open a second
/// session and log in.
pub const SECS: u64 = 180;

/// A file the change writes (`new` is its content) or removes (`new` is None).
#[derive(Clone, Debug)]
pub struct Touched {
    /// The file's path.
    pub path: String,
    /// What the change writes there, or None when it removes the file.
    pub new: Option<String>,
    /// Whether the file was there before, so the timer knows to put a copy back or to remove it.
    pub existed: bool,
}

/// Single-quote a word for /bin/sh: each ' becomes '\'' (close the quote, an escaped quote,
/// reopen).
pub fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A word for a shell command line, quoted only when it needs to be.
pub fn word(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_./:@%+=,-".contains(c)) { s.to_string() } else { sq(s) }
}

/// An argv as a shell command line.
pub fn line(argv: &[String]) -> String {
    argv.iter().map(|a| word(a)).collect::<Vec<_>>().join(" ")
}

/// A safe piece of a unit name from free text: ASCII letters and digits kept, anything else a
/// hyphen, no hyphens at the ends, at most 40 characters.
pub fn slug(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect::<String>().trim_matches('-').chars().take(40).collect()
}

/// A keep timer that puts `files` back, but only while every one of them still holds this
/// change (so it does nothing once the change was rolled back or changed again), and then runs
/// the `reapply` shell commands. The steps go in front of the plan's own steps.
pub fn files(plan: &mut Plan, name: &str, files: &[Touched], reapply: &[String], what: &str, systemd: bool) {
    files_with(plan, name, files, &[], reapply, what, systemd)
}

/// The same, with shell commands run before the files are put back (while they still hold the
/// change): ifupdown takes an interface down with the stanza it was brought up with.
pub fn files_with(plan: &mut Plan, name: &str, files: &[Touched], before: &[String], reapply: &[String], what: &str, systemd: bool) {
    // A unit name unique to this change: the name's slug and the time.
    let unit = format!("ctrlpanel-keep-{}-{}", slug(name), now_epoch());
    let mut steps = Vec::new();
    let mut still = Vec::new();
    let mut restore = Vec::new();
    for (i, t) in files.iter().enumerate() {
        // The still-check: a written file must still hash to what this change wrote, a removed one
        // must still be gone. If anything changed it since (a rollback, a later edit), the timer
        // leaves every file alone.
        match &t.new {
            Some(c) => still.push(format!("[ \"$(sha256sum < {} | cut -d' ' -f1)\" = {} ]", sq(&t.path), sha256(c.as_bytes()))),
            None => still.push(format!("[ ! -e {} ]", sq(&t.path))),
        }
        // A file that existed is copied to /run/ctrlpanel first (cp -p keeps mode, owner and times)
        // and the timer copies it back; a file the change creates is just removed. /run is a tmpfs,
        // so the copies go at reboot, as does the transient timer itself.
        if t.existed {
            let orig = format!("/run/ctrlpanel/{unit}.{i}.orig");
            if steps.is_empty() {
                steps.push(Step::Mkdir { path: "/run/ctrlpanel".into(), mode: 0o700 });
            }
            steps.push(Step::run_undo(&["cp", "-p", "--", &t.path, &orig], &["rm", "-f", "--", &orig]));
            restore.push(format!("cp -p -- {} {}", sq(&orig), sq(&t.path)));
        } else {
            restore.push(format!("rm -f -- {}", sq(&t.path)));
        }
    }
    // The script: the still-checks joined with &&, then, only if they all hold, the restores and
    // the reapply commands in one { ...; } group.
    let mut script = if still.is_empty() { "true".to_string() } else { still.join(" && ") };
    let mut tail: Vec<String> = before.to_vec();
    tail.extend(restore);
    tail.extend(reapply.iter().cloned());
    if !tail.is_empty() {
        script = format!("{script} && {{ {}; }}", tail.join("; "));
    }
    finish(plan, steps, &unit, script, what, systemd);
}

/// A keep timer that runs the `revert` shell commands (for changes made through a tool, like
/// `nmcli connection modify`, rather than by writing files).
pub fn commands(plan: &mut Plan, name: &str, revert: &[String], what: &str, systemd: bool) {
    let unit = format!("ctrlpanel-keep-{}-{}", slug(name), now_epoch());
    finish(plan, Vec::new(), &unit, revert.join("; "), what, systemd);
}

/// Start the timer as the plan's first steps and set the plan's keep. The timer is a Guard
/// step: if it can't be set up, nothing is changed. Without systemd there is no timer, so the
/// panel's countdown is the only thing that rolls the change back, and only while the session
/// lasts.
fn finish(plan: &mut Plan, mut steps: Vec<Step>, unit: &str, script: String, what: &str, systemd: bool) {
    if systemd {
        steps.push(Step::Guard {
            argv: vec![
                "systemd-run".into(),
                format!("--unit={unit}"),
                // Fire SECS seconds after the timer starts; AccuracySec=1s stops systemd from letting it slip
                // by up to a minute, the default accuracy (systemd.timer(5)).
                format!("--on-active={SECS}"),
                "--timer-property=AccuracySec=1s".into(),
                format!("--description=ctrlpanel: undo {what} unless it is kept"),
                "/bin/sh".into(),
                "-c".into(),
                script,
            ],
        });
        // a no-op whose undo stops the timer, so a change that fails or is rolled back
        // doesn't leave a timer behind to undo it a second time (a kept change's timer is
        // already gone, and stopping a unit that isn't there is no problem)
        steps.push(Step::run_undo(&["true"], &["sh", "-c", "systemctl stop \"$1\" 2>/dev/null || true", "sh", &format!("{unit}.timer")]));
        plan.keep = Some(Keep { secs: SECS, unit: format!("{unit}.timer") });
    } else {
        plan.keep = Some(Keep { secs: SECS, unit: String::new() });
        plan.notes.push("there is no systemd here to undo the change on its own: if this session drops before you keep it, the change stays".into());
    }
    // In front of the plan's own steps, so the safety net is in place before anything changes.
    plan.steps.splice(0..0, steps);
}

/// The timer's script and steps, with and without systemd.
#[cfg(test)]
mod tests {
    use super::*;

    /// The script checks each file (a hash for written ones, absence for removed ones), restores
    /// copies or removes new files, then reapplies; the copy steps and the stop-on-undo step come
    /// before the plan's own.
    #[test]
    fn file_guard_checks_restores_and_reapplies() {
        let mut plan = Plan::new("t", "test");
        plan.steps.push(Step::Write { path: "/etc/a".into(), content: "new".into(), mode: 0o644 });
        let t = [Touched { path: "/etc/a".into(), new: Some("new".into()), existed: true }, Touched { path: "/etc/b".into(), new: None, existed: true }, Touched { path: "/etc/c".into(), new: Some("c".into()), existed: false }];
        files(&mut plan, "eth0", &t, &["netplan apply".into()], "the change to eth0", true);
        let k = plan.keep.clone().expect("keep");
        assert!(k.unit.starts_with("ctrlpanel-keep-eth0-") && k.unit.ends_with(".timer"));
        assert!(matches!(&plan.steps[0], Step::Mkdir { path, .. } if path == "/run/ctrlpanel"));
        let Step::Guard { argv } = &plan.steps[3] else { panic!("{:?}", plan.steps) };
        let script = argv.last().unwrap();
        assert!(script.contains(&format!("= {} ]", sha256(b"new"))), "{script}");
        assert!(script.contains("[ ! -e '/etc/b' ]"), "{script}");
        assert!(script.contains("cp -p -- '/run/ctrlpanel/") && script.contains("rm -f -- '/etc/c'"), "{script}");
        assert!(script.ends_with("netplan apply; }"), "{script}");
        assert!(matches!(&plan.steps[4], Step::Run { argv, undo: Some(u) } if argv == &["true"] && u[2].contains("systemctl stop") && u[4].ends_with(".timer")));
        assert!(matches!(plan.steps.last(), Some(Step::Write { .. })));
    }

    /// Without systemd: no steps, an empty unit, and a note that the change stays if the session
    /// drops.
    #[test]
    fn without_systemd_the_change_still_waits_for_keep() {
        let mut plan = Plan::new("t", "test");
        commands(&mut plan, "x", &["nmcli connection up uuid U".into()], "it", false);
        assert_eq!(plan.keep.as_ref().map(|k| k.unit.as_str()), Some(""));
        assert!(plan.steps.is_empty() && !plan.notes.is_empty());
    }
}
