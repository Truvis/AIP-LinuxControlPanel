// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Rebooting and powering off, now or later, and whether the machine needs it: a reboot for an
//! updated kernel or library the distribution flagged, and the services still running code
//! that an update replaced.
//!
//! | Question | Read from | Reference |
//! |---|---|---|
//! | reboot required (Debian, Ubuntu) | /run/reboot-required, and the packages in /run/reboot-required.pkgs | update-notifier-common, Ubuntu Server docs (Automatic updates) |
//! | reboot required (RHEL family) | `dnf needs-restarting -r` (exit 1: needed) | dnf-plugins-core needs-restarting(1) |
//! | reboot required (any) | the running kernel's modules directory is gone (/usr/lib/modules/$(uname -r)) | the package manager removed the running kernel |
//! | services to restart | /proc/PID/maps lines naming a deleted file (the library was replaced on disk), PID to unit from /proc/PID/cgroup | proc(5), needrestart's method |
//! | scheduled shutdown | login1 Manager property ScheduledShutdown (st) | org.freedesktop.login1(5) |
//!
//! Scheduling: `shutdown -r|-P +MINUTES MESSAGE`, cancelled by `shutdown -c` (shutdown(8)). A
//! clock time is turned into minutes to its next occurrence: shutdown(8) takes "hh:mm" as today,
//! and one already past shuts down at once.

use crate::engine::{Plan, Step};

/// What needs a reboot or a restart.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Needs {
    /// Why a reboot is needed, if it is ("linux-image-6.8.0-50-generic", "the running kernel's
    /// modules were removed"...).
    pub reboot: Option<String>,
    /// Services running code from replaced files: unit and the files.
    pub services: Vec<(String, Vec<String>)>,
    /// Processes in login sessions running replaced code (restarted by logging in again).
    pub sessions: usize,
}

/// What the machine is scheduled to do: "reboot" or "poweroff", and when (seconds since the
/// epoch).
pub fn scheduled() -> Option<(String, u64)> {
    let o = crate::util::run(&["busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "ScheduledShutdown"]);
    parse_scheduled(&o.out)
}

/// busctl's `(st) "reboot" 1765000000000000` as the kind and the time in seconds; nothing
/// scheduled reads `(st) "" 0`.
pub fn parse_scheduled(out: &str) -> Option<(String, u64)> {
    let rest = out.trim().strip_prefix("(st)")?.trim();
    let (kind, usec) = rest.strip_prefix('"')?.split_once('"')?;
    let usec: u64 = usec.trim().parse().ok()?;
    (!kind.is_empty() && usec > 0).then(|| (kind.to_string(), usec / 1_000_000))
}

/// The replaced files a process maps: lines of its maps naming a file that ends " (deleted)",
/// under the system's library and program directories (memfd and /tmp files are left out).
pub fn deleted_maps(maps: &str) -> Vec<String> {
    let mut v: Vec<String> = maps
        .lines()
        .filter_map(|l| l.strip_suffix(" (deleted)"))
        // maps columns: address perms offset dev inode pathname
        .filter_map(|l| l.split_whitespace().nth(5).map(|p| p.to_string()))
        .filter(|p| ["/usr/", "/lib", "/bin/", "/sbin/", "/opt/"].iter().any(|d| p.starts_with(d)))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// The unit a process belongs to, from its /proc/PID/cgroup (the v2 line "0::/system.slice/x.service"):
/// Some(service) for a system service, None for anything else (a login session, a user's own
/// services, the kernel).
pub fn unit_of(cgroup: &str) -> Option<String> {
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("");
    let rest = path.strip_prefix("/system.slice/")?;
    // a service in a sub-slice (system-getty.slice/getty@tty1.service): the first service part
    rest.split('/').find(|p| p.ends_with(".service")).map(str::to_string)
}

/// Whether `dnf needs-restarting -r` says a reboot is needed: exit 1 and the words, as dnf exits 1 for any
/// failure too (dnf 4 without the plugin: "No such command"; a repository out of reach).
pub fn dnf_wants_reboot(o: &crate::util::Output) -> bool {
    o.code == 1 && o.out.contains("Reboot is required")
}

/// What needs a reboot or a restart, now (reads every process's maps: run it off the UI thread).
pub fn needs(fam: crate::distro::Family) -> Needs {
    let mut n = Needs::default();
    if std::path::Path::new("/run/reboot-required").exists() {
        let pkgs = std::fs::read_to_string("/run/reboot-required.pkgs").unwrap_or_default();
        let list: Vec<&str> = pkgs.split_whitespace().collect();
        n.reboot = Some(if list.is_empty() { "the package manager asked for one".into() } else { format!("updated: {}", list.join(", ")) });
    }
    if n.reboot.is_none() && fam == crate::distro::Family::Rhel && crate::util::which("dnf") {
        let o = crate::util::run(&["dnf", "-q", "needs-restarting", "-r"]);
        if dnf_wants_reboot(&o) {
            n.reboot = Some("dnf needs-restarting: core libraries or the kernel were updated".into());
        }
    }
    let release = crate::util::read_trim("/proc/sys/kernel/osrelease");
    // only when other kernels are installed: a machine booted from a kernel it doesn't manage
    // (a container, a VM given its kernel by the host) has no modules directory at all
    let installed = ["/usr/lib/modules", "/lib/modules"].iter().any(|d| std::fs::read_dir(d).is_ok_and(|mut e| e.next().is_some()));
    if n.reboot.is_none() && installed && !release.is_empty() && !["/usr/lib/modules", "/lib/modules"].iter().any(|d| std::path::Path::new(&format!("{d}/{release}")).exists()) {
        n.reboot = Some(format!("the running kernel ({release}) was removed or replaced"));
    }
    let mut by_unit: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(maps) = crate::sys::proc::text(format!("/proc/{pid}/maps")) else { continue };
        let files = deleted_maps(&maps);
        if files.is_empty() {
            continue;
        }
        match unit_of(&crate::sys::proc::text(format!("/proc/{pid}/cgroup")).unwrap_or_default()) {
            Some(u) => {
                let v = by_unit.entry(u).or_default();
                v.extend(files);
                v.sort();
                v.dedup();
            }
            None => n.sessions += 1,
        }
    }
    n.services = by_unit.into_iter().collect();
    n
}

/// When a power change happens: now, in some minutes, or at a clock time.
#[derive(Clone, Debug, PartialEq)]
pub enum When {
    /// Right away.
    Now,
    /// After this many minutes.
    In(u32),
    /// At this clock time (hour, minute), today or else tomorrow.
    At(u32, u32),
}

/// Minutes from `now` (hour, minute) to the next `at` (hour, minute): tomorrow when it has
/// passed today; at least 1.
pub fn minutes_until(now: (u32, u32), at: (u32, u32)) -> u32 {
    let (n, a) = (now.0 * 60 + now.1, at.0 * 60 + at.1);
    let d = if a > n { a - n } else { a + 24 * 60 - n };
    d.max(1)
}

/// "HH:MM" as hour and minute.
pub fn parse_clock(s: &str) -> Option<(u32, u32)> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some((h, m))
}

/// logind keeps the time of a shutdown: without it shutdown says "proceeding with immediate shutdown" and
/// goes down at once, whatever time it was given.
const LOGIND: &str = "systemctl is-active --quiet systemd-logind.service || { echo \"systemd-logind isn't running, so nothing would wait for that time: the machine would go down at once\" >&2; exit 1; }";

/// The plan that reboots (or powers off) `when`, telling logged-in users `message`. `local_now`
/// is the local time as hour and minute; `sessions` how many people are logged in; `remote`
/// whether this panel runs over SSH.
pub fn plan(reboot: bool, when: &When, message: &str, local_now: (u32, u32), sessions: usize, remote: bool) -> Plan {
    let (verb, flag) = if reboot { ("Reboot", "-r") } else { ("Power off", "-P") };
    let msg = if message.trim().is_empty() { format!("{} by the administrator (ctrlpanel)", if reboot { "Rebooting" } else { "Powering off" }) } else { message.trim().to_string() };
    let mut p = match when {
        When::Now => {
            let mut p = Plan::new(format!("{verb} now"), "power").step(Step::run(&["systemctl", if reboot { "reboot" } else { "poweroff" }]));
            p.notes.push("this happens at once and can't be taken back".into());
            p
        }
        When::In(_) | When::At(..) => {
            let mins = match when {
                When::In(m) => (*m).max(1),
                When::At(h, mi) => minutes_until(local_now, (*h, *mi)),
                When::Now => 1,
            };
            let at = format!("+{mins}");
            let span = if mins >= 60 { format!("{} h {} min", mins / 60, mins % 60) } else { format!("{mins} min") };
            let title = match when {
                When::At(h, mi) => format!("{verb} at {h:02}:{mi:02} (in {span})"),
                _ => format!("{verb} in {span}"),
            };
            let mut p = Plan::new(title, "power").step(Step::check(&["sh", "-c", LOGIND])).step(Step::run_undo(&["shutdown", flag, &at, &msg], &["shutdown", "-c"]));
            p.notes.push(format!("logged-in users are told: \"{msg}\"; until then, rolling this change back (or shutdown -c) cancels it"));
            p.notes.push("logins are refused in the last 5 minutes before it (pam_nologin)".into());
            p
        }
    };
    if sessions > 0 {
        p.notes.push(format!("{sessions} login session{} open: unsaved work in them is lost", if sessions == 1 { " is" } else { "s are" }));
    }
    if remote && !reboot {
        p.notes.push("you are connected over SSH: after a power off nothing brings this machine back without console or out-of-band access".into());
    } else if remote {
        p.notes.push("you are connected over SSH: the session drops; reconnect once the machine is back".into());
    }
    p
}

/// The plan that restarts the services running replaced code.
pub fn restart_plan(services: &[(String, Vec<String>)]) -> Plan {
    let names: Vec<&str> = services.iter().map(|(u, _)| u.as_str()).collect();
    let mut p = Plan::new(format!("Restart {} service{} using replaced files", names.len(), if names.len() == 1 { "" } else { "s" }), "power");
    for u in &names {
        p.steps.push(Step::run(&["systemctl", "try-restart", u]));
    }
    for (u, files) in services {
        let shown: Vec<&str> = files.iter().take(3).map(String::as_str).collect();
        p.notes.push(format!("{u} still runs {}{}", shown.join(", "), if files.len() > 3 { format!(" and {} more", files.len() - 3) } else { String::new() }));
    }
    if names.iter().any(|u| u.starts_with("ssh")) {
        p.notes.push("the SSH server is among them: open sessions usually survive, new logins wait a moment".into());
    }
    if names.iter().any(|u| matches!(*u, "dbus.service" | "dbus-broker.service" | "systemd-logind.service")) {
        p.notes.push("dbus or logind is among them: restarting it can end desktop sessions; a reboot is the safer way".into());
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    /// dnf exits 1 for any failure too: without its plugin, or with a repository out of reach, no reboot is
    /// needed for that. dnf 4's and dnf5's own words say it is.
    #[test]
    fn a_reboot_is_needed_when_dnf_says_so() {
        let o = |code, out: &str, err: &str| crate::util::Output { code, out: out.into(), err: err.into() };
        assert!(dnf_wants_reboot(&o(1, "Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\nMore information: https://access.redhat.com/solutions/27943\n", "")));
        assert!(!dnf_wants_reboot(&o(1, "", "No such command: needs-restarting. Please use /usr/bin/dnf --help\nIt could be a DNF plugin command, try: \"dnf install 'dnf-command(needs-restarting)'\"\n")));
        assert!(!dnf_wants_reboot(&o(1, "", "Error: Failed to download metadata for repo 'appstream': Cannot download repomd.xml\n")));
        assert!(!dnf_wants_reboot(&o(0, "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n", "")));
    }

    /// Reading the scheduled shutdown, maps and cgroups.
    #[test]
    fn parses() {
        assert_eq!(parse_scheduled("(st) \"reboot\" 1765000000000000\n"), Some(("reboot".into(), 1_765_000_000)));
        assert_eq!(parse_scheduled("(st) \"\" 0\n"), None);
        let maps = "7f00-7f01 r-xp 00000000 08:01 123 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n7f02-7f03 r--p 0 00:00 0 /memfd:x (deleted)\n7f04-7f05 r-xp 0 08:01 9 /usr/lib/libc.so.6\n";
        assert_eq!(deleted_maps(maps), ["/usr/lib/x86_64-linux-gnu/libssl.so.3"]);
        assert_eq!(unit_of("0::/system.slice/nginx.service\n"), Some("nginx.service".into()));
        assert_eq!(unit_of("0::/system.slice/system-getty.slice/getty@tty1.service\n"), Some("getty@tty1.service".into()));
        assert_eq!(unit_of("0::/user.slice/user-1000.slice/session-3.scope\n"), None);
    }

    /// A clock time is the next one; scheduled plans cancel as their undo; now is one-way.
    #[test]
    fn plans() {
        assert_eq!(minutes_until((10, 0), (10, 30)), 30);
        assert_eq!(minutes_until((23, 0), (1, 0)), 120);
        assert_eq!(minutes_until((10, 0), (10, 0)), 1440);
        assert_eq!(parse_clock("02:30"), Some((2, 30)));
        assert!(parse_clock("24:00").is_none() && parse_clock("x").is_none());
        let p = plan(true, &When::At(2, 0), "", (23, 0), 1, true);
        assert!(matches!(&p.steps[0], Step::Check { argv } if argv[2] == LOGIND), "without logind it would happen at once: {:?}", p.steps);
        assert!(matches!(&p.steps[1], Step::Run { argv, undo: Some(u) } if argv[..3] == ["shutdown", "-r", "+180"] && u == &["shutdown", "-c"]));
        let p = plan(false, &When::Now, "", (0, 0), 0, true);
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: None } if argv == &["systemctl", "poweroff"]));
        assert!(p.notes.iter().any(|n| n.contains("out-of-band")));
    }
}
