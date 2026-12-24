// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Backups: what backs this machine up, when it last succeeded, and whether it is due.
//!
//! What is looked for (nothing else is found):
//!
//! | Where | What |
//! |---|---|
//! | systemd services in /etc/systemd/system, /run/systemd/system, /usr/local/lib/systemd/system, /usr/lib/systemd/system, /lib/systemd/system | ExecStart= (or the script it runs) calls one of [`TOOLS`]; or, for the first three, the name says backup |
//! | their timers | [Timer] Unit=, or the same name; instances of a template enabled in timers.target.wants |
//! | /etc/crontab, /etc/cron.d, /var/spool/cron(/crontabs) | a line that calls one of the tools, or a script that does |
//! | /etc/cron.hourly, daily, weekly, monthly | a script that calls one of the tools |
//!
//! When a systemd job last succeeded and failed comes from the journal: systemd logs
//! UNIT_SUCCESS (7ad2d189f7e94e70a38c781354912448) and UNIT_FAILURE_RESULT
//! (d9b373ed55a64feb8242e02dbe79a49c, with UNIT_RESULT=) at the end of each run
//! (sd-messages.h). `systemctl show` alone can't tell: systemd 239 unloads a finished oneshot
//! service and forgets its result, and a start its conditions skip logs neither message (it
//! logs UNIT_STARTED, which a real oneshot run logs too). Cron keeps no result: the last start
//! of a cron line is cron's own log line ("(root) CMD (command)": SYSLOG_IDENTIFIER CRON on
//! Debian, CROND for cronie), and rsnapshot's newest snapshot directory carries the time of the
//! run that made it.
//!
//! Cron silently skips some files: Debian's cron those in /etc/cron.d whose names have
//! characters other than letters, digits, _ and - (run-parts naming), and group- or
//! other-writable ones ("INSECURE MODE"); cronie any crontab whose mode has bits outside
//! 0644 or lacks owner read (`(mode & 07533) != 0400`, "BAD FILE MODE", database.c), so an
//! executable /etc/cron.d file too. run-parts runs only executable scripts in cron.daily and
//! the others, and Debian's only those named like the cron.d files.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;

/// What a job does with the data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub enum Kind {
    /// It copies it somewhere (restic, borg, rsnapshot...).
    #[default]
    Backup,
    /// It keeps snapshots on the same disk (snapper, timeshift): no help when the disk dies.
    Snapshot,
    /// A backup server drives it (bacula-fd...): the schedule and the results are the server's.
    Agent,
}

/// A tool looked for: the program a job runs, and what it does.
pub struct Tool {
    /// Its program name.
    pub bin: &'static str,
    /// What it does.
    pub kind: Kind,
}

/// The tools looked for. A command that names several is the first one's here (borgmatic runs
/// borg). rclone counts with sync, copy, move or bisync only (it also mounts).
pub const TOOLS: &[Tool] = &[
    Tool { bin: "borgmatic", kind: Kind::Backup },
    Tool { bin: "restic", kind: Kind::Backup },
    Tool { bin: "borg", kind: Kind::Backup },
    Tool { bin: "rsnapshot", kind: Kind::Backup },
    Tool { bin: "duply", kind: Kind::Backup },
    Tool { bin: "duplicity", kind: Kind::Backup },
    Tool { bin: "rdiff-backup", kind: Kind::Backup },
    Tool { bin: "backupninja", kind: Kind::Backup },
    Tool { bin: "proxmox-backup-client", kind: Kind::Backup },
    Tool { bin: "kopia", kind: Kind::Backup },
    Tool { bin: "btrbk", kind: Kind::Backup },
    Tool { bin: "syncoid", kind: Kind::Backup },
    Tool { bin: "rclone", kind: Kind::Backup },
    Tool { bin: "bacula-fd", kind: Kind::Agent },
    Tool { bin: "bareos-fd", kind: Kind::Agent },
    Tool { bin: "urbackupclientbackend", kind: Kind::Agent },
    Tool { bin: "veeamservice", kind: Kind::Agent },
    Tool { bin: "snapper", kind: Kind::Snapshot },
    Tool { bin: "timeshift", kind: Kind::Snapshot },
    Tool { bin: "sanoid", kind: Kind::Snapshot },
    Tool { bin: "zfs-auto-snapshot", kind: Kind::Snapshot },
];

/// Units and cron files with backup in the name that aren't backups of the machine.
const NOT_BACKUPS: &[&str] = &["dpkg-db-backup", "proxmox-backup", "proxmox-backup-proxy", "proxmox-backup-banner"];

/// The unit directories, the admin's first: a name in an earlier one hides the later ones.
const UNIT_DIRS: [&str; 5] = ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];

/// systemd's UNIT_SUCCESS message: a unit deactivated after a successful run.
pub const MSG_SUCCESS: &str = "7ad2d189f7e94e70a38c781354912448";
/// systemd's UNIT_FAILURE_RESULT message: a unit failed, with UNIT_RESULT=.
pub const MSG_FAILURE: &str = "d9b373ed55a64feb8242e02dbe79a49c";

/// Where a job writes, and where that is.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Dest {
    /// As the job names it (a path, a URL, host:path...).
    pub target: String,
    /// Where that is.
    pub place: Place,
}

/// Where a destination is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub enum Place {
    /// Another machine (a URL, host:path, a cloud store).
    Remote,
    /// A network file system mounted here (the type and mount point).
    Network(String, String),
    /// Another file system on this machine (its mount point).
    OtherFs(String),
    /// The file system / is on.
    SameAsRoot,
    /// Not known.
    #[default]
    Unknown,
}

impl Place {
    /// In words.
    pub fn text(&self) -> String {
        match self {
            Place::Remote => "another machine".into(),
            Place::Network(t, m) => format!("a network share ({t} at {m})"),
            Place::OtherFs(m) => format!("this machine, the file system at {m}"),
            Place::SameAsRoot => "this machine, the same file system as /".into(),
            Place::Unknown => "the path doesn't say where".into(),
        }
    }
}

/// One backup or snapshot job.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Job {
    /// Its name: the service, or the cron file with the line number.
    pub name: String,
    /// The tool it runs, or the program for a job named backup.
    pub tool: String,
    /// What the tool does.
    pub kind: Kind,
    /// systemd: the service.
    pub service: String,
    /// systemd: its timer (empty: none).
    pub timer: String,
    /// The unit file or crontab.
    pub file: String,
    /// The command line.
    pub command: String,
    /// cron: the user it runs as.
    pub user: String,
    /// cron: the variables set above the line. Not in --json: a crontab is where RESTIC_PASSWORD= is kept.
    #[serde(skip)]
    pub env: Vec<(String, String)>,
    /// The schedule as written (OnCalendar= values, cron fields, "cron.daily").
    pub schedule: String,
    /// How many seconds apart that is (None: once per boot, or not known).
    pub every: Option<u64>,
    /// It runs by itself: an active timer, a cron line cron reads, an agent's service enabled.
    pub scheduled: bool,
    /// Why it doesn't, when it doesn't.
    pub off: String,
    /// Running now.
    pub running: bool,
    /// The last success and failure, seconds since 1970.
    pub last_ok: Option<u64>,
    /// See `last_ok`.
    pub last_fail: Option<u64>,
    /// How that failure ended (exit-code, signal, timeout...).
    pub fail_result: String,
    /// The last start, where nothing records the end: cron's log; for a timer, its last
    /// trigger, which a Persistent= timer also sets when it first starts.
    pub last_start: Option<u64>,
    /// The next run (a timer's).
    pub next: Option<u64>,
    /// Where it writes.
    pub dests: Vec<Dest>,
    /// The tool's configuration files.
    pub configs: Vec<String>,
    /// A note: no configuration, skipped runs...
    pub note: String,
    /// The note means it does nothing: no configuration.
    pub idle: bool,
}

/// How a job is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Health {
    /// Its last run failed.
    Failing,
    /// Due: no success for more than two runs' time, or none on record though it started.
    Overdue,
    /// It doesn't run by itself, or does nothing when it does.
    Off,
    /// Nothing to judge yet: running, not run yet, cron without a record.
    Unknown,
    /// Fine.
    Ok,
}

impl Job {
    /// Health and a few words on it, judged at `now`.
    pub fn health(&self, now: u64) -> (Health, String) {
        let ago = |t: u64| format!("{} ago", crate::util::fmt_duration(now.saturating_sub(t)));
        if self.kind == Kind::Agent {
            return if self.running { (Health::Ok, "running: the backup server starts its backups".into()) } else { (Health::Off, format!("the agent isn't running{}", if self.off.is_empty() { String::new() } else { format!(" ({})", self.off) })) };
        }
        if self.running {
            return (Health::Unknown, "running now".into());
        }
        if !self.scheduled {
            return (Health::Off, if self.off.is_empty() { "doesn't run by itself".into() } else { self.off.clone() });
        }
        if self.idle {
            return (Health::Off, self.note.clone());
        }
        let late = |t: u64| self.every.is_some_and(|e| now.saturating_sub(t) > 2 * e + 3600);
        match (self.last_ok, self.last_fail) {
            (ok, Some(f)) if ok.is_none_or(|o| f > o) => (Health::Failing, format!("failed {}{}{}", ago(f), if self.fail_result.is_empty() { String::new() } else { format!(" ({})", self.fail_result) }, ok.map(|o| format!("; last success {}", ago(o))).unwrap_or_else(|| "; no success on record".into()))),
            (Some(o), _) if late(o) => (Health::Overdue, format!("last success {}: overdue", ago(o))),
            (Some(o), _) => (Health::Ok, format!("succeeded {}", ago(o))),
            // A timer's last trigger isn't proof of a run: a Persistent= timer's stamp file is
            // written when the timer first starts. Overdue only once two runs' time has passed.
            (None, _) if !self.service.is_empty() => match self.last_start {
                Some(s) if late(s) => (Health::Overdue, format!("no run on record since its timer started {}", ago(s))),
                _ => (Health::Unknown, "not run yet".into()),
            },
            (None, _) => match self.last_start {
                Some(s) if late(s) => (Health::Overdue, format!("last started {}: overdue (cron keeps no result)", ago(s))),
                Some(s) => (Health::Unknown, format!("started {} (cron keeps no result)", ago(s))),
                None => (Health::Unknown, "no record of a run (cron keeps no result)".into()),
            },
        }
    }

    /// Where it writes, in a few words.
    pub fn where_to(&self) -> String {
        if self.dests.is_empty() {
            return match self.kind {
                Kind::Snapshot => "this machine (snapshots)".into(),
                Kind::Agent => "the backup server".into(),
                // idle: no configuration, so no destination yet
                Kind::Backup if self.idle => "nowhere yet: it has no configuration".into(),
                Kind::Backup => "not named in its command or configuration".into(),
            };
        }
        self.dests.iter().map(|d| format!("{} ({})", d.target, d.place.text())).collect::<Vec<_>>().join(", ")
    }

    /// Every destination it names is on this machine.
    pub fn stays_here(&self) -> bool {
        self.kind == Kind::Snapshot || (!self.dests.is_empty() && self.dests.iter().all(|d| matches!(d.place, Place::SameAsRoot | Place::OtherFs(_))))
    }
}

/// The backup jobs found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// The jobs: systemd ones first, by name, then cron's.
    pub jobs: Vec<Job>,
    /// systemd runs here: timers and results can be read.
    pub systemd: bool,
    /// The journal could be read (root, or the systemd-journal or adm group).
    pub journal: bool,
}

// ------------------------------------------------------------------------------------ parsing

/// Words of a command line, roughly as sh would split them: quotes removed, `;`, `&&`, `||`
/// and `|` as words of their own.
pub fn words(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut it = cmd.chars().peekable();
    let push = |cur: &mut String, out: &mut Vec<String>| {
        if !cur.is_empty() {
            out.push(std::mem::take(cur));
        }
    };
    while let Some(c) = it.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => quote = Some(c),
            (None, '\\') => {
                if let Some(n) = it.next() {
                    cur.push(n);
                }
            }
            (None, c) if c.is_whitespace() => push(&mut cur, &mut out),
            (None, ';' | '|' | '&' | '(' | ')' | '`') => {
                push(&mut cur, &mut out);
                out.push(c.to_string());
            }
            (None, c) => cur.push(c),
        }
    }
    push(&mut cur, &mut out);
    out
}

/// The last path component.
fn base(w: &str) -> &str {
    w.trim_end_matches('/').rsplit('/').next().unwrap_or(w)
}

/// The tool a command runs: (its index in TOOLS, the word's position), the first in TOOLS
/// order. A path's directory counts too (/usr/lib/snapper/systemd-helper is snapper's).
pub fn tool_in(words: &[String]) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for (pos, w) in words.iter().enumerate() {
        let b = base(w);
        let dir = w.rsplit('/').nth(1).unwrap_or("");
        for (i, t) in TOOLS.iter().enumerate() {
            let hit = b == t.bin || (w.contains('/') && dir == t.bin);
            let hit = hit && (t.bin != "rclone" || words.get(pos + 1..).unwrap_or_default().iter().find(|x| !x.starts_with('-')).is_some_and(|s| matches!(s.as_str(), "sync" | "copy" | "move" | "bisync")));
            if hit && best.is_none_or(|(bi, _)| i < bi) {
                best = Some((i, pos));
            }
        }
    }
    best
}

/// A file a command runs that may be a script worth reading: an absolute path outside the
/// system's program directories.
fn script_of(words: &[String]) -> Option<&str> {
    let w = words.iter().find(|w| !w.contains('=') && !matches!(base(w), "sh" | "bash" | "dash" | "env" | "nice" | "ionice" | "flock" | "chronic" | "systemd-inhibit" | "timeout" | "-c"))?;
    (w.starts_with('/') && !["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/libexec/", "/usr/lib/"].iter().any(|p| w.starts_with(p))).then_some(w.as_str())
}

/// A unit file (and its drop-ins, in order): the [Service] ExecStart= lines (an empty one
/// clears those before it), Environment= assignments, EnvironmentFile= paths, Type=, and the
/// [Timer] OnCalendar=, OnUnitActiveSec=/OnUnitInactiveSec=, OnBootSec= and Unit= values.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UnitFile {
    pub exec: Vec<String>,
    pub env: Vec<(String, String)>,
    pub env_files: Vec<String>,
    pub calendar: Vec<String>,
    pub active_sec: Vec<String>,
    pub boot: bool,
    pub unit: String,
}

/// Parse unit file texts, the main file first, then its drop-ins.
pub fn parse_unit(texts: &[String]) -> UnitFile {
    let mut u = UnitFile::default();
    for text in texts {
        let mut section = String::new();
        let mut lines = text.lines().peekable();
        while let Some(l) = lines.next() {
            let mut l = l.trim().to_string();
            while l.ends_with('\\') {
                l.pop();
                match lines.next() {
                    Some(n) => {
                        l.push(' ');
                        l.push_str(n.trim());
                    }
                    None => break,
                }
            }
            if l.starts_with('#') || l.starts_with(';') || l.is_empty() {
                continue;
            }
            if l.starts_with('[') {
                section = l.trim_matches(|c| c == '[' || c == ']').to_string();
                continue;
            }
            let Some((k, v)) = l.split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim());
            match (section.as_str(), k) {
                ("Service", "ExecStart") if v.is_empty() => u.exec.clear(),
                // prefixes: - ignore failure, @ argv[0], + : ! privileges
                ("Service", "ExecStart") => u.exec.push(v.trim_start_matches(['-', '@', '+', ':', '!']).to_string()),
                ("Service", "Environment") => {
                    for w in words(v) {
                        if let Some((a, b)) = w.split_once('=') {
                            u.env.push((a.to_string(), b.to_string()));
                        }
                    }
                }
                ("Service", "EnvironmentFile") if !v.is_empty() => u.env_files.push(v.trim_start_matches('-').to_string()),
                ("Timer", "OnCalendar") if v.is_empty() => u.calendar.clear(),
                ("Timer", "OnCalendar") => u.calendar.push(v.to_string()),
                ("Timer", "OnUnitActiveSec" | "OnUnitInactiveSec") if !v.is_empty() => u.active_sec.push(v.to_string()),
                ("Timer", "OnBootSec" | "OnStartupSec") => u.boot = true,
                ("Timer", "Unit") => u.unit = v.to_string(),
                _ => {}
            }
        }
    }
    u
}

/// KEY=value lines (an EnvironmentFile=, /etc/default/...): quotes removed, comments skipped.
pub fn parse_env(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter_map(|l| l.trim_start_matches("export ").split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches(['"', '\'']).to_string()))
        .collect()
}

/// How many values a calendar or cron field has in `span` (None: all of them).
fn field_count(f: &str, span: u64) -> Option<u64> {
    if f == "*" {
        return None;
    }
    let mut n = 0;
    for part in f.split(',') {
        if let Some((_, step)) = part.split_once('/') {
            n += span / step.parse::<u64>().ok().filter(|s| *s > 0)?;
        } else if let Some((a, b)) = part.split_once("..").or_else(|| part.split_once('-').filter(|(a, _)| !a.is_empty())) {
            let (a, b) = (a.parse::<u64>().unwrap_or(0), b.parse::<u64>().unwrap_or(0));
            n += b.saturating_sub(a) + 1;
        } else {
            n += 1;
        }
    }
    Some(n.max(1))
}

/// Days of the week a calendar weekday field names (Mon, Mon..Fri, Sat,Sun).
fn weekdays(f: &str) -> u64 {
    const D: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    let idx = |s: &str| D.iter().position(|d| s.to_ascii_lowercase().starts_with(d));
    f.split(',')
        .map(|p| match p.split_once("..").or_else(|| p.split_once('-')) {
            Some((a, b)) => match (idx(a), idx(b)) {
                (Some(a), Some(b)) if b >= a => (b - a + 1) as u64,
                (Some(a), Some(b)) => (7 - a + b + 1) as u64,
                _ => 1,
            },
            None => 1,
        })
        .sum::<u64>()
        .clamp(1, 7)
}

/// Seconds between runs of an OnCalendar= expression (systemd.time(7)), roughly: hourly,
/// daily, weekly, monthly and the like, and the explicit forms of them; None when unknown.
pub fn calendar_every(expr: &str) -> Option<u64> {
    const H: u64 = 3600;
    const D: u64 = 86400;
    let e = expr.trim();
    match e.to_ascii_lowercase().as_str() {
        "minutely" => return Some(60),
        "hourly" => return Some(H),
        "daily" => return Some(D),
        "weekly" => return Some(7 * D),
        "monthly" => return Some(31 * D),
        "quarterly" => return Some(92 * D),
        "semiannually" => return Some(183 * D),
        "yearly" | "annually" => return Some(366 * D),
        _ => {}
    }
    let mut wd: Option<&str> = None;
    let (mut date, mut time) = ("*-*-*", "00:00:00");
    for w in e.split_whitespace() {
        if w.contains(':') {
            time = w;
        } else if w.contains('-') && w.chars().next().is_some_and(|c| c.is_ascii_digit() || c == '*') {
            date = w;
        } else if w.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && !w.contains('/') {
            wd = Some(w);
        } else if w.starts_with('*') || w.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            date = w;
        }
    }
    let t: Vec<&str> = time.split(':').collect();
    let (hour, minute) = (t.first().copied().unwrap_or("0"), t.get(1).copied().unwrap_or("0"));
    if hour == "*" {
        return Some(H / field_count(minute, 60).unwrap_or(60).max(1));
    }
    if let Some(n) = field_count(hour, 24).filter(|n| *n > 1) {
        return Some(D / n);
    }
    if let Some(w) = wd {
        return Some(7 * D / weekdays(w));
    }
    let d: Vec<&str> = date.split('-').collect();
    let (month, day) = match d.len() {
        3 => (d[1], d[2]),
        2 => (d[0], d[1]),
        _ => ("*", "*"),
    };
    match (field_count(month, 12), field_count(day, 31)) {
        (None, None) => Some(D),
        (None, Some(n)) => Some(31 * D / n),
        (Some(m), _) => Some(366 * D / m),
    }
}

/// Seconds of a systemd time span (systemd.time(7)): "1d", "12h", "1h 30min", "90", "2w".
pub fn span_secs(s: &str) -> Option<u64> {
    let mut total = 0f64;
    let mut num = String::new();
    let mut unit = String::new();
    let mut any = false;
    let flush = |num: &mut String, unit: &mut String, total: &mut f64| -> Option<()> {
        if num.is_empty() {
            return if unit.is_empty() { Some(()) } else { None };
        }
        let n: f64 = num.parse().ok()?;
        let m = match unit.as_str() {
            "" | "s" | "sec" | "second" | "seconds" => 1.0,
            "us" | "usec" | "µs" => 1e-6,
            "ms" | "msec" => 1e-3,
            "m" | "min" | "minute" | "minutes" => 60.0,
            "h" | "hr" | "hour" | "hours" => 3600.0,
            "d" | "day" | "days" => 86400.0,
            "w" | "week" | "weeks" => 604800.0,
            "M" | "month" | "months" => 2_629_800.0,
            "y" | "year" | "years" => 31_557_600.0,
            _ => return None,
        };
        *total += n * m;
        num.clear();
        unit.clear();
        Some(())
    };
    for c in s.trim().chars() {
        if c.is_ascii_digit() || c == '.' {
            if !unit.is_empty() {
                flush(&mut num, &mut unit, &mut total)?;
            }
            num.push(c);
            any = true;
        } else if c.is_whitespace() {
            if !unit.is_empty() {
                flush(&mut num, &mut unit, &mut total)?;
            }
        } else {
            unit.push(c);
        }
    }
    flush(&mut num, &mut unit, &mut total)?;
    (any && total >= 1.0).then_some(total as u64)
}

/// Seconds between runs of a cron schedule: five fields, or @hourly and the like (None:
/// @reboot, or unknown).
pub fn cron_every(sched: &str) -> Option<u64> {
    const H: u64 = 3600;
    const D: u64 = 86400;
    match sched.trim() {
        "@hourly" => return Some(H),
        "@daily" | "@midnight" => return Some(D),
        "@weekly" => return Some(7 * D),
        "@monthly" => return Some(31 * D),
        "@yearly" | "@annually" => return Some(366 * D),
        "@reboot" => return None,
        _ => {}
    }
    let f: Vec<&str> = sched.split_whitespace().collect();
    let [min, hour, dom, mon, dow] = f[..] else { return None };
    if hour == "*" {
        return Some(H / field_count(min, 60).unwrap_or(60).max(1));
    }
    if let Some(n) = field_count(hour, 24).filter(|n| *n > 1) {
        return Some(D / n);
    }
    match (field_count(mon, 12), field_count(dom, 31), dow) {
        (Some(m), _, _) => Some(366 * D / m),
        (None, Some(n), _) => Some(31 * D / n),
        (None, None, "*") => Some(D),
        (None, None, w) => {
            let n = w.split(',').map(|p| p.split_once('-').and_then(|(a, b)| Some(b.parse::<u64>().ok()?.saturating_sub(a.parse().ok()?) + 1)).unwrap_or(1)).sum::<u64>();
            Some(7 * D / n.clamp(1, 7))
        }
    }
}

/// Seconds since 1970 of a time as `env TZ=UTC systemctl show` prints it ("Thu 2026-12-10
/// 15:06:02 UTC"), or "@1796915162"; None for "", "n/a" and anything else.
pub fn systemd_time(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(n) = s.strip_prefix('@') {
        return n.parse().ok();
    }
    let w: Vec<&str> = s.split_whitespace().collect();
    let (date, time) = match w[..] {
        [_, d, t, ..] if d.contains('-') => (d, t),
        [d, t, ..] if d.contains('-') => (d, t),
        _ => return None,
    };
    let d: Vec<i64> = date.split('-').filter_map(|x| x.parse().ok()).collect();
    let t: Vec<i64> = time.split(':').filter_map(|x| x.parse().ok()).collect();
    let ([y, m, dd], [hh, mm, ss]) = (&d[..], &t[..]) else { return None };
    let (y, m, dd, hh, mm, ss) = (*y, *m, *dd, *hh, *mm, *ss);
    crate::util::epoch_of(y, m, dd, hh, mm, ss)
}

/// `systemctl show` of several units: their properties by Id.
pub fn parse_show(text: &str) -> HashMap<String, HashMap<String, String>> {
    let mut out = HashMap::new();
    for block in text.split("\n\n") {
        let mut m: HashMap<String, String> = HashMap::new();
        for l in block.lines() {
            if let Some((k, v)) = l.split_once('=') {
                m.entry(k.to_string()).and_modify(|e| {
                    e.push('\n');
                    e.push_str(v);
                }).or_insert_with(|| v.to_string());
            }
        }
        if let Some(id) = m.get("Id").cloned() {
            out.insert(id, m);
        }
    }
    out
}

/// The newest journal entry `journalctl -o json -r -n 1` printed: (seconds since 1970, its
/// UNIT_RESULT).
pub fn journal_entry(text: &str) -> Option<(u64, String)> {
    let v: serde_json::Value = serde_json::from_str(text.lines().next()?).ok()?;
    let us: u64 = v.get("__REALTIME_TIMESTAMP")?.as_str()?.parse().ok()?;
    Some((us / 1_000_000, v.get("UNIT_RESULT").and_then(|r| r.as_str()).unwrap_or("").to_string()))
}

/// borgmatic's repositories in its configuration: `repositories:` followed by `- path: X` (1.7.10
/// and later) or `- X` items, at the top or under `location:` (before 1.8).
pub fn borgmatic_repos(yaml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut indent: Option<usize> = None;
    for l in yaml.lines() {
        let t = l.trim_start();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        let ind = l.len() - t.len();
        if t.starts_with("repositories:") {
            indent = Some(ind);
            if let Some(inline) = t.strip_prefix("repositories:").map(str::trim).filter(|s| s.starts_with('[')) {
                out.extend(inline.trim_matches(['[', ']']).split(',').map(|s| s.trim().trim_matches(['"', '\'']).to_string()).filter(|s| !s.is_empty()));
                indent = None;
            }
            continue;
        }
        let Some(i) = indent else { continue };
        if ind < i || (ind == i && !t.starts_with('-')) {
            indent = None;
            continue;
        }
        let item = t.strip_prefix("- ").map(str::trim);
        let path = match item {
            Some(it) if it.starts_with("path:") => it.trim_start_matches("path:").trim(),
            Some(it) if !it.contains(": ") && !it.ends_with(':') => it,
            None if t.starts_with("path:") => t.trim_start_matches("path:").trim(),
            _ => continue,
        };
        let p = path.trim_matches(['"', '\'']);
        if !p.is_empty() {
            out.push(p.to_string());
        }
    }
    out
}

/// rsnapshot.conf (tab-separated): snapshot_root, and the first retain (or interval) level.
pub fn rsnapshot_conf(text: &str) -> (String, String) {
    let (mut root, mut level) = (String::new(), String::new());
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').filter(|s| !s.is_empty()).collect();
        match f[..] {
            ["snapshot_root", r, ..] => root = r.trim().to_string(),
            ["retain" | "interval", n, ..] if level.is_empty() => level = n.trim().to_string(),
            _ => {}
        }
    }
    (root, level)
}

/// The mounts: (device, mount point, type), the escapes in /proc/self/mounts undone.
pub fn parse_mounts(text: &str) -> Vec<(String, String, String)> {
    let un = |s: &str| s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\");
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 3).then(|| (un(f[0]), un(f[1]), f[2].to_string()))
        })
        .collect()
}

/// Network file system types.
const NETWORK_FS: &[&str] = &["nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "fuse.rclone", "glusterfs", "fuse.glusterfs", "ceph", "fuse.ceph", "davfs", "fuse.davfs", "9p", "afs", "lustre", "beegfs", "gpfs"];

/// Where a destination is, by its form and, for a local path, the mount it is under.
pub fn place(target: &str, mounts: &[(String, String, String)]) -> Place {
    let t = target.trim();
    let path = t.strip_prefix("file://").or_else(|| t.strip_prefix("local:")).unwrap_or(t);
    if path.starts_with('/') {
        let root_dev = mounts.iter().rfind(|m| m.1 == "/").map(|m| m.0.clone());
        let under = |mp: &str| mp == "/" || path == mp || path.starts_with(&format!("{}/", mp.trim_end_matches('/')));
        return match mounts.iter().filter(|m| under(&m.1)).max_by_key(|m| m.1.len()) {
            Some((_, mp, ty)) if NETWORK_FS.contains(&ty.as_str()) => Place::Network(ty.clone(), mp.clone()),
            Some((dev, mp, _)) if mp != "/" && root_dev.as_ref() != Some(dev) => Place::OtherFs(mp.clone()),
            Some(_) => Place::SameAsRoot,
            None => Place::Unknown,
        };
    }
    if t.contains("://")
        || ["s3:", "b2:", "azure:", "gs:", "swift:", "rest:", "rclone:", "sftp:"].iter().any(|p| t.starts_with(p))
        || t.split_once(':').is_some_and(|(h, _)| !h.is_empty() && !h.contains('/'))
    {
        return Place::Remote;
    }
    Place::Unknown
}

/// The value after an option in `w` (-r X, --repo X, --repo=X).
fn opt_val(w: &[String], names: &[&str]) -> Option<String> {
    for (i, x) in w.iter().enumerate() {
        for n in names {
            if x == n {
                return w.get(i + 1).cloned();
            }
            if let Some(v) = x.strip_prefix(&format!("{n}=")) {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// The words after the tool's own word, up to the end of its command (; | &&).
fn tool_args(w: &[String], pos: usize) -> Vec<String> {
    w.iter().skip(pos + 1).take_while(|x| !matches!(x.as_str(), ";" | "|" | "&" | ")" | "`")).cloned().collect()
}

/// The arguments that aren't options (an option's value counts as one: callers take the last).
fn plain_args(args: &[String]) -> Vec<String> {
    args.iter().filter(|a| !a.starts_with('-') && !a.contains('=')).cloned().collect()
}

// --------------------------------------------------------------------------------- reading

/// Unit files by name: (the path it is read from, the texts of the file and its drop-ins).
type Units = BTreeMap<String, (String, Vec<String>)>;

/// The unit files of the service and timer kinds, the first directory's copy of each name,
/// with drop-ins from every directory. Package units (/usr/lib, /lib) are read when their
/// name or ExecStart= can matter: all of them, since a package's ExecStart is what names its
/// tool.
fn unit_files(ctx: &Ctx) -> Units {
    let mut out: Units = BTreeMap::new();
    for dir in UNIT_DIRS {
        for n in ctx.list(dir) {
            if !(n.ends_with(".service") || n.ends_with(".timer")) || out.contains_key(&n) {
                continue;
            }
            let path = format!("{dir}/{n}");
            let Some(text) = ctx.file(&path) else { continue };
            let mut texts = vec![text];
            for d in UNIT_DIRS {
                let ddir = format!("{d}/{n}.d");
                for c in ctx.list(&ddir).into_iter().filter(|c| c.ends_with(".conf")) {
                    texts.extend(ctx.file(&format!("{ddir}/{c}")));
                }
            }
            out.insert(n, (path, texts));
        }
    }
    out
}

/// What a command line runs: its tool (and the word's position), reading a script it runs
/// when the line itself names none. Returns (tool index, the words the tool is found in, its
/// position there).
fn find_tool(ctx: &Ctx, cmd: &str) -> Option<(usize, Vec<String>, usize)> {
    let w = words(cmd);
    if let Some((i, pos)) = tool_in(&w) {
        return Some((i, w, pos));
    }
    let script = script_of(&w)?;
    let text = ctx.file(script).filter(|t| t.len() < 256 * 1024 && !t.contains('\0'))?;
    let body: String = text.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
    let sw = words(&body);
    tool_in(&sw).map(|(i, pos)| (i, sw, pos))
}

/// The destinations a job names, and the configuration files it reads.
fn dests_of(ctx: &Ctx, tool: &str, w: &[String], pos: usize, env: &[(String, String)], mounts: &[(String, String, String)]) -> (Vec<Dest>, Vec<String>) {
    let args = tool_args(w, pos);
    let envv = |k: &str| env.iter().rev().find(|(a, _)| a == k).map(|(_, v)| v.clone()).filter(|v| !v.is_empty());
    let mut targets: Vec<String> = Vec::new();
    let mut configs: Vec<String> = Vec::new();
    match tool {
        "restic" => {
            let file = opt_val(&args, &["--repository-file"]).or_else(|| envv("RESTIC_REPOSITORY_FILE"));
            targets.extend(opt_val(&args, &["-r", "--repo", "--repository"]).or_else(|| envv("RESTIC_REPOSITORY")).or_else(|| file.and_then(|f| ctx.file(&f)).map(|t| t.trim().to_string())));
        }
        "borg" => {
            targets.extend(opt_val(&args, &["--repo", "-r"]).or_else(|| args.iter().find(|a| a.contains("::")).map(|a| a.split("::").next().unwrap_or("").to_string()).filter(|s| !s.is_empty())).or_else(|| envv("BORG_REPO")));
        }
        "borgmatic" => {
            let mut files: Vec<String> = Vec::new();
            if let Some(c) = opt_val(&args, &["-c", "--config"]) {
                files.push(c);
            } else {
                files.push("/etc/borgmatic/config.yaml".into());
                files.extend(ctx.list("/etc/borgmatic.d").into_iter().filter(|n| n.ends_with(".yaml") || n.ends_with(".yml")).map(|n| format!("/etc/borgmatic.d/{n}")));
                files.push("/root/.config/borgmatic/config.yaml".into());
            }
            for f in files {
                if let Some(t) = ctx.file(&f).filter(|t| !t.trim().is_empty()) {
                    targets.extend(borgmatic_repos(&t));
                    configs.push(f);
                }
            }
        }
        "rsnapshot" => {
            let f = opt_val(&args, &["-c"]).unwrap_or_else(|| "/etc/rsnapshot.conf".into());
            if let Some(t) = ctx.file(&f) {
                let (root, _) = rsnapshot_conf(&t);
                targets.extend(Some(root).filter(|r| !r.is_empty()));
                configs.push(f);
            }
        }
        // rclone sync|copy SRC DEST
        "rclone" => targets.extend(plain_args(&args).last().cloned()),
        "duplicity" => targets.extend(args.iter().find(|a| a.contains("://")).cloned()),
        "rdiff-backup" => targets.extend(plain_args(&args).last().cloned()),
        "proxmox-backup-client" => targets.extend(opt_val(&args, &["--repository"]).or_else(|| envv("PBS_REPOSITORY"))),
        "syncoid" => targets.extend(plain_args(&args).last().cloned()),
        "btrbk" => {
            let f = opt_val(&args, &["-c", "--config"]).unwrap_or_else(|| if ctx.exists("/etc/btrbk/btrbk.conf") { "/etc/btrbk/btrbk.conf".into() } else { "/etc/btrbk.conf".into() });
            if let Some(t) = ctx.file(&f) {
                configs.push(f);
                for l in t.lines() {
                    let ws: Vec<&str> = l.split_whitespace().collect();
                    if ws.first() == Some(&"target") {
                        // `target [send-receive|raw] <path>`
                        targets.extend(ws.last().map(|s| s.to_string()));
                    }
                }
            }
        }
        "duply" => {
            if let Some(profile) = plain_args(&args).first() {
                for f in [format!("/etc/duply/{profile}/conf"), format!("/root/.duply/{profile}/conf")] {
                    if let Some(t) = ctx.file(&f) {
                        targets.extend(parse_env(&t).into_iter().rfind(|(k, _)| k == "TARGET").map(|(_, v)| v));
                        configs.push(f);
                        break;
                    }
                }
            }
        }
        "snapper" => configs.extend(ctx.list("/etc/snapper/configs").into_iter().map(|n| format!("/etc/snapper/configs/{n}"))),
        "timeshift" => configs.extend(["/etc/timeshift/timeshift.json"].iter().filter(|f| ctx.exists(f)).map(|s| s.to_string())),
        _ => {}
    }
    targets.dedup();
    (targets.into_iter().map(|t| Dest { place: place(&t, mounts), target: t }).collect(), configs)
}

/// A job that does nothing for want of configuration: the note.
fn unconfigured(ctx: &Ctx, tool: &str, configs: &[String]) -> Option<String> {
    match tool {
        "borgmatic" if configs.is_empty() => Some("no configuration (/etc/borgmatic/config.yaml, /etc/borgmatic.d): borgmatic.service skips each run".into()),
        "snapper" if configs.is_empty() => Some("no snapper configuration in /etc/snapper/configs: nothing is snapshotted".into()),
        "btrbk" if configs.is_empty() => Some("no configuration (/etc/btrbk/btrbk.conf)".into()),
        "backupninja" if ctx.list("/etc/backup.d").is_empty() => Some("no actions in /etc/backup.d: backupninja does nothing".into()),
        _ => None,
    }
}

/// The systemd jobs: candidate services and their timers.
fn systemd_jobs(ctx: &Ctx, mounts: &[(String, String, String)]) -> Vec<Job> {
    let units = unit_files(ctx);
    // timer → the service it starts
    let mut timers: BTreeMap<String, (String, UnitFile)> = BTreeMap::new();
    for (n, (_, texts)) in units.iter().filter(|(n, _)| n.ends_with(".timer")) {
        let u = parse_unit(texts);
        let svc = if u.unit.is_empty() { n.trim_end_matches(".timer").to_string() + ".service" } else { u.unit.clone() };
        timers.insert(n.clone(), (svc, u));
    }
    // instances of templates enabled in timers.target.wants
    let mut instances: Vec<(String, String)> = Vec::new();
    for t in ctx.list("/etc/systemd/system/timers.target.wants") {
        if let Some((tpl, inst)) = t.strip_suffix(".timer").and_then(|s| s.split_once('@')).filter(|(_, i)| !i.is_empty()) {
            instances.push((format!("{tpl}@.service"), inst.to_string()));
            if let Some((_, u)) = timers.get(&format!("{tpl}@.timer")).cloned() {
                timers.insert(t.clone(), (format!("{tpl}@{inst}.service"), u));
            }
        }
    }
    let mut jobs = Vec::new();
    let mut add = |name: String, path: &str, texts: &[String], inst: Option<&str>| {
        let fix = |s: &str| inst.map_or(s.to_string(), |i| s.replace("%i", i).replace("%I", i));
        let u = parse_unit(texts);
        let admin = !(path.starts_with("/usr/lib/") || path.starts_with("/lib/"));
        let stem = name.trim_end_matches(".service").split('@').next().unwrap_or("").to_string();
        let named = admin && stem.to_ascii_lowercase().contains("backup") && !NOT_BACKUPS.contains(&stem.as_str());
        let mut found: Option<(usize, Vec<String>, usize)> = None;
        for e in &u.exec {
            if let Some(f) = find_tool(ctx, &fix(e)) {
                found = Some(f);
                break;
            }
        }
        if found.is_none() && !named {
            return;
        }
        let command = u.exec.iter().map(|e| fix(e)).collect::<Vec<_>>().join("; ");
        // snapper's clean-up deletes snapshots: not a job of interest
        if found.as_ref().is_some_and(|(i, w, _)| TOOLS[*i].bin == "snapper" && w.iter().any(|x| x == "--cleanup" || x == "cleanup")) {
            return;
        }
        let mut env = u.env.iter().map(|(k, v)| (k.clone(), fix(v))).collect::<Vec<_>>();
        for f in &u.env_files {
            env.extend(ctx.file(&fix(f)).map(|t| parse_env(&t)).unwrap_or_default());
        }
        let (tool, kind, dests, configs) = match &found {
            Some((i, w, pos)) => {
                let (d, c) = dests_of(ctx, TOOLS[*i].bin, w, *pos, &env, mounts);
                (TOOLS[*i].bin.to_string(), TOOLS[*i].kind, d, c)
            }
            None => (words(&command).first().map(|w| base(w).to_string()).unwrap_or_default(), Kind::Backup, Vec::new(), Vec::new()),
        };
        let note = unconfigured(ctx, &tool, &configs);
        jobs.push(Job { name: name.clone(), service: name, kind, file: path.to_string(), command, idle: note.is_some(), note: note.unwrap_or_default(), dests, configs, tool, ..Default::default() });
    };
    for (n, (path, texts)) in units.iter().filter(|(n, _)| n.ends_with(".service") && !n.ends_with("@.service")) {
        add(n.clone(), path, texts, None);
    }
    for (tpl, inst) in &instances {
        if let Some((path, texts)) = units.get(tpl) {
            add(tpl.replace("@.service", &format!("@{inst}.service")), path, texts, Some(inst));
        }
    }
    // their timers
    for j in &mut jobs {
        if let Some((t, (_, u))) = timers.iter().find(|(_, (s, _))| *s == j.service) {
            j.timer = t.clone();
            let mut sched: Vec<String> = u.calendar.clone();
            sched.extend(u.active_sec.iter().map(|s| format!("every {s}")));
            if u.boot && sched.is_empty() {
                sched.push("at boot".into());
            }
            j.schedule = sched.join(", ");
            j.every = u.calendar.iter().filter_map(|c| calendar_every(c)).chain(u.active_sec.iter().filter_map(|s| span_secs(s))).min();
            j.scheduled = ctx.exists(&format!("/etc/systemd/system/timers.target.wants/{t}"));
            if !j.scheduled {
                j.off = format!("{t} isn't enabled");
            }
        } else if j.kind == Kind::Agent {
            j.scheduled = true;
        } else {
            j.off = "no timer starts it".into();
        }
    }
    jobs
}

/// A crontab's `NAME = value` line as cron reads it (load_env, cronie's env.c): quotes around the name or
/// the value go, spaces around them too. None for anything else, and for a name no shell has.
fn cron_env(line: &str) -> Option<(String, String)> {
    let l = line.trim();
    let quoted = |s: &str| s.chars().next().filter(|c| matches!(c, '"' | '\''));
    let (name, rest) = match quoted(l) {
        Some(q) => l[1..].split_once(q)?,
        None => l.split_at(l.find(|c: char| c == '=' || c.is_whitespace())?),
    };
    let v = rest.trim_start().strip_prefix('=')?.trim_start();
    let value = match quoted(v) {
        Some(q) => v[1..].split_once(q).filter(|(_, after)| after.trim().is_empty())?.0,
        None => v,
    };
    let word = !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    word.then(|| (name.to_string(), value.to_string()))
}

/// A cron line's command as cron splits it (do_command.c): `\%` is a `%`; the first bare `%` ends the
/// command, and what follows it is the command's input, where each further one starts a new line.
fn cron_command(cmd: &str) -> (String, Option<String>) {
    let mut out = String::new();
    let mut it = cmd.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        match (c, it.peek().map(|(_, n)| *n)) {
            ('%', _) => return (out, Some(cmd[i + 1..].to_string())),
            ('\\', Some('%')) => {
                out.push('%');
                it.next();
            }
            // a pair: the second backslash escapes nothing
            ('\\', Some(n)) => {
                out.extend(['\\', n]);
                it.next();
            }
            _ => out.push(c),
        }
    }
    (out, None)
}

/// A crontab line: (schedule, user, command); None for comments, settings and blank lines.
/// System crontabs (/etc/crontab, /etc/cron.d) have the user field.
pub fn cron_line(l: &str, system: bool) -> Option<(String, String, String)> {
    let t = l.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let first = t.split_whitespace().next()?;
    if first.contains('=') && !first.starts_with('@') {
        return None;
    }
    let (sched, rest) = if first.starts_with('@') {
        (first.to_string(), t[first.len()..].trim_start())
    } else {
        let mut rest = t;
        let mut f = Vec::new();
        for _ in 0..5 {
            let r = rest.trim_start();
            let end = r.find(char::is_whitespace)?;
            f.push(&r[..end]);
            rest = &r[end..];
        }
        (f.join(" "), rest.trim_start())
    };
    let (user, cmd) = if system {
        let end = rest.find(char::is_whitespace)?;
        (rest[..end].to_string(), rest[end..].trim().to_string())
    } else {
        (String::new(), rest.to_string())
    };
    (!cmd.is_empty()).then_some((sched, user, cmd))
}

/// Why cron skips a crontab file, if it does (see the module notes); `cron_d`: it is in
/// /etc/cron.d.
pub fn cron_skips(family: Family, name: &str, meta: Option<crate::fsys::Meta>, cron_d: bool) -> Option<String> {
    let debian = matches!(family, Family::Debian);
    if debian && cron_d && !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Some(format!("cron skips /etc/cron.d/{name}: only letters, digits, _ and - in the name"));
    }
    let m = meta?;
    if debian && m.mode & 0o022 != 0 {
        return Some(format!("cron skips it: group- or other-writable (mode {:o})", m.mode));
    }
    if !debian && m.mode & 0o7533 != 0o400 {
        return Some(format!("cron skips it: mode {:o} (cronie wants 0644 or tighter, not executable)", m.mode));
    }
    if cron_d && m.uid != 0 {
        return Some("cron skips it: not owned by root".into());
    }
    None
}

/// The cron jobs.
fn cron_jobs(ctx: &Ctx, mounts: &[(String, String, String)]) -> Vec<Job> {
    let mut files: Vec<(String, bool, String)> = Vec::new(); // (path, system, user)
    if ctx.exists("/etc/crontab") {
        files.push(("/etc/crontab".into(), true, String::new()));
    }
    files.extend(ctx.list("/etc/cron.d").into_iter().map(|n| (format!("/etc/cron.d/{n}"), true, String::new())));
    for dir in ["/var/spool/cron/crontabs", "/var/spool/cron"] {
        for n in ctx.list(dir) {
            let p = format!("{dir}/{n}");
            if ctx.root.stat(&p).is_some_and(|m| !m.is_dir) {
                files.push((p, false, n));
            }
        }
    }
    let mut jobs = Vec::new();
    for (path, system, owner) in files {
        let Some(text) = ctx.file(&path) else { continue };
        let name = base(&path).to_string();
        let cron_d = path.starts_with("/etc/cron.d/");
        let skip = cron_skips(ctx.family, &name, ctx.root.stat(&path), cron_d);
        let mut env: Vec<(String, String)> = Vec::new();
        for (i, l) in text.lines().enumerate() {
            // a variable holds for the lines below it
            if let Some((k, v)) = cron_env(l) {
                env.retain(|(n, _)| *n != k);
                env.push((k, v));
                continue;
            }
            let Some((sched, user, cmd)) = cron_line(l, system) else { continue };
            let named = name.to_ascii_lowercase().contains("backup") && !NOT_BACKUPS.contains(&name.as_str());
            let found = find_tool(ctx, &cmd);
            if found.is_none() && !named {
                continue;
            }
            if found.as_ref().is_some_and(|(i, w, _)| TOOLS[*i].bin == "snapper" && w.iter().any(|x| x == "--cleanup" || x == "cleanup")) {
                continue;
            }
            let (tool, kind, dests, configs) = match &found {
                Some((t, w, pos)) => {
                    let (d, c) = dests_of(ctx, TOOLS[*t].bin, w, *pos, &[], mounts);
                    (TOOLS[*t].bin.to_string(), TOOLS[*t].kind, d, c)
                }
                None => (words(&cmd).first().map(|w| base(w).to_string()).unwrap_or_default(), Kind::Backup, Vec::new(), Vec::new()),
            };
            let note = unconfigured(ctx, &tool, &configs);
            jobs.push(Job {
                name: format!("{path}:{}", i + 1),
                tool,
                kind,
                file: path.clone(),
                user: if system { user } else { owner.clone() },
                env: env.clone(),
                every: cron_every(&sched),
                schedule: sched,
                scheduled: skip.is_none(),
                off: skip.clone().unwrap_or_default(),
                command: cmd,
                dests,
                configs,
                idle: note.is_some(),
                note: note.unwrap_or_default(),
                ..Default::default()
            });
        }
    }
    for (dir, every) in [("hourly", 3600), ("daily", 86400), ("weekly", 7 * 86400), ("monthly", 31 * 86400)] {
        let d = format!("/etc/cron.{dir}");
        for n in ctx.list(&d) {
            let p = format!("{d}/{n}");
            let Some(text) = ctx.file(&p).filter(|t| t.len() < 256 * 1024 && !t.contains('\0')) else { continue };
            let body: String = text.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
            let w = words(&body);
            let named = n.to_ascii_lowercase().contains("backup") && !NOT_BACKUPS.contains(&n.as_str());
            let found = tool_in(&w);
            if found.is_none() && !named {
                continue;
            }
            let meta = ctx.root.stat(&p);
            let off = if meta.is_some_and(|m| m.mode & 0o111 == 0) {
                "run-parts skips it: not executable".to_string()
            } else if matches!(ctx.family, Family::Debian) && !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                format!("run-parts skips {n}: only letters, digits, _ and - in the name")
            } else {
                String::new()
            };
            let (tool, kind, dests, configs) = match found {
                Some((t, pos)) => {
                    let (de, c) = dests_of(ctx, TOOLS[t].bin, &w, pos, &[], mounts);
                    (TOOLS[t].bin.to_string(), TOOLS[t].kind, de, c)
                }
                None => (n.clone(), Kind::Backup, Vec::new(), Vec::new()),
            };
            let note = unconfigured(ctx, &tool, &configs);
            jobs.push(Job { name: p.clone(), tool, kind, file: p.clone(), user: "root".into(), schedule: format!("cron.{dir}"), every: Some(every), scheduled: off.is_empty(), off, command: p, dests, configs, idle: note.is_some(), note: note.unwrap_or_default(), ..Default::default() });
        }
    }
    jobs
}

/// The newest entry of a journal query, as (seconds since 1970, UNIT_RESULT).
fn journal_last(ctx: &Ctx, matches: &[&str]) -> Option<(u64, String)> {
    let mut argv = vec!["journalctl", "-o", "json", "-q", "--no-pager", "-r", "-n", "1"];
    argv.extend_from_slice(matches);
    let o = ctx.cmd(&argv);
    if o.code != 0 {
        return None;
    }
    journal_entry(&o.out)
}

/// The backup jobs here, with what systemd and the journal know of their runs.
pub fn read(ctx: &Ctx) -> State {
    let mounts = parse_mounts(&ctx.file("/proc/self/mounts").unwrap_or_default());
    let systemd = ctx.exists("/run/systemd/system") && ctx.have("systemctl");
    let journal = ctx.have("journalctl") && ctx.is_root;
    let mut jobs = systemd_jobs(ctx, &mounts);
    if systemd && !jobs.is_empty() {
        let mut names: Vec<String> = jobs.iter().map(|j| j.service.clone()).collect();
        names.extend(jobs.iter().filter(|j| !j.timer.is_empty()).map(|j| j.timer.clone()));
        let mut argv = vec!["env", "LC_ALL=C", "TZ=UTC", "systemctl", "show", "--no-pager", "-p", "Id,LoadState,ActiveState,SubState,Result,ExecMainExitTimestamp,InactiveEnterTimestamp,UnitFileState,LastTriggerUSec,NextElapseUSecRealtime,ConditionResult"];
        argv.extend(names.iter().map(String::as_str));
        let show = parse_show(&ctx.cmd(&argv).out);
        let get = |u: &str, k: &str| show.get(u).and_then(|m| m.get(k)).cloned().unwrap_or_default();
        for j in &mut jobs {
            let st = get(&j.service, "ActiveState");
            j.running = matches!(st.as_str(), "activating" | "active" | "reloading" | "deactivating");
            if st == "failed" {
                j.last_fail = systemd_time(&get(&j.service, "ExecMainExitTimestamp")).or_else(|| systemd_time(&get(&j.service, "InactiveEnterTimestamp")));
                j.fail_result = get(&j.service, "Result");
            }
            if j.kind == Kind::Agent {
                let f = get(&j.service, "UnitFileState");
                j.scheduled = matches!(f.as_str(), "enabled" | "enabled-runtime" | "static" | "alias" | "indirect" | "generated");
                if !j.scheduled && !f.is_empty() {
                    j.off = format!("its service is {f}");
                }
            }
            if !j.timer.is_empty() {
                let ts = get(&j.timer, "ActiveState");
                if !ts.is_empty() {
                    j.scheduled = ts == "active";
                    j.off = if j.scheduled { String::new() } else { format!("{} is {}", j.timer, if get(&j.timer, "UnitFileState") == "enabled" { ts } else { get(&j.timer, "UnitFileState") }) };
                }
                j.last_start = systemd_time(&get(&j.timer, "LastTriggerUSec"));
                j.next = systemd_time(&get(&j.timer, "NextElapseUSecRealtime"));
            }
            if get(&j.service, "ConditionResult") == "no" && !j.idle {
                j.note = "its last start was skipped: a Condition= in the unit wasn't met".into();
            }
        }
    }
    if journal {
        for j in jobs.iter_mut().filter(|j| j.kind != Kind::Agent) {
            let unit = format!("UNIT={}", j.service);
            let ok = format!("MESSAGE_ID={MSG_SUCCESS}");
            let bad = format!("MESSAGE_ID={MSG_FAILURE}");
            if let Some((t, _)) = journal_last(ctx, &["_PID=1", &unit, &ok]) {
                j.last_ok = Some(t);
            }
            if let Some((t, r)) = journal_last(ctx, &["_PID=1", &unit, &bad])
                && j.last_fail.is_none_or(|f| t >= f)
            {
                j.last_fail = Some(t);
                if !r.is_empty() {
                    j.fail_result = r;
                }
            }
        }
    }
    let mut cron = cron_jobs(ctx, &mounts);
    for j in &mut cron {
        if j.tool == "rsnapshot" {
            let w = words(&j.command);
            // rsnapshot [-c FILE] LEVEL
            let level = tool_in(&w).and_then(|(_, pos)| plain_args(&tool_args(&w, pos)).last().cloned());
            if let (Some(level), Some(d)) = (level, j.dests.first()) {
                let newest = format!("{}/{level}.0", d.target.trim_end_matches('/'));
                if let Ok(m) = std::fs::metadata(ctx.root.p(&newest)).and_then(|m| m.modified()) {
                    j.last_ok = m.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs());
                }
            }
        }
        // run-parts' scripts (cron.daily...) have no line of their own in cron's log
        if journal && !j.user.is_empty() && !j.schedule.starts_with("cron.") {
            // cron logs what it runs: up to the first bare %, with \% as % (Debian's cron and cronie)
            let msg = format!("MESSAGE=({}) CMD ({})", j.user, cron_command(&j.command).0);
            j.last_start = journal_last(ctx, &[&msg]).map(|e| e.0);
        }
    }
    jobs.extend(cron);
    State { jobs, systemd, journal }
}

/// The job named `which` (its name, service, timer, or the start of its name).
pub fn find<'a>(st: &'a State, which: &str) -> Result<&'a Job, String> {
    st.jobs
        .iter()
        .find(|j| j.name == which || j.service == which || (!j.timer.is_empty() && j.timer == which) || j.service.trim_end_matches(".service") == which)
        .ok_or_else(|| {
            if st.jobs.is_empty() {
                "no backup job was found here (`ctrlpanel backups` says what was looked for)".to_string()
            } else {
                format!("no backup job {} ({})", crate::util::sanitize(which), st.jobs.iter().map(|j| j.name.as_str()).collect::<Vec<_>>().join(", "))
            }
        })
}

// ----------------------------------------------------------------------------------- plans

/// Run a job now. A systemd job: its service starts in the background (`systemctl start
/// --no-block`), as its timer would. A cron line: a transient service runs the command as its
/// user (`systemd-run`), so that it goes on after ctrlpanel and its output is in the journal; with
/// what cron gives it: its shell, `%` and `\%` ([`cron_command`]), its home as the directory (the
/// crontab's HOME=, and then only that one: where it isn't there, cron doesn't run the job), and the
/// crontab's variables.
///
/// systemd replaces `${NAME}` in a service's arguments itself, with nothing where the service has no such
/// variable: `find ${D}/ -mtime +30` in a cron line that sets D reached sh as `find / -mtime +30`. So every
/// `$` is passed as `$$`, which every version turns back into one (systemd.service(5), COMMAND LINES;
/// systemd-run's --expand-environment=no is of version 254).
///
/// The variables go in a file of root's only that systemd reads as it starts the service, and that is
/// deleted then: on the command line a password would show in ps, in the preview and in the history.
pub fn run_plan(j: &Job, systemd: bool) -> Result<Plan, String> {
    if j.kind == Kind::Agent {
        return Err(format!("{} is an agent: its backups start from the backup server", j.service));
    }
    if j.running {
        return Err(format!("{} is running already", j.name));
    }
    let mut p = Plan::new(format!("Run {} now", j.name), "backups");
    if !j.service.is_empty() {
        p.steps.push(Step::run(&["systemctl", "start", "--no-block", &j.service]));
        p.notes.push(format!("{} starts in the background; l shows its log, and this tab its result when it ends", j.service));
    } else {
        if !systemd {
            return Err("running a cron job now needs systemd (systemd-run); run its command in a terminal instead".into());
        }
        let unit = transient_unit(&j.name);
        let user = if j.user.is_empty() { "root".to_string() } else { j.user.clone() };
        let mut argv = owned(&["systemd-run", "--unit", &unit, "--uid", &user, "--description", &format!("{} (ctrlpanel: run now)", j.name)]);
        let set = |name: &str| j.env.iter().find(|(k, v)| k == name && v.starts_with('/')).map(|(_, v)| v.as_str());
        argv.push(format!("--property=WorkingDirectory={}", set("HOME").unwrap_or("-~")));
        let env_file = format!("/run/{unit}.env");
        if !j.env.is_empty() {
            // the quoting every version of systemd reads the same way (systemd.exec(5), EnvironmentFile=)
            let quote = |v: &str| v.chars().flat_map(|c| matches!(c, '"' | '\\' | '`' | '$').then_some('\\').into_iter().chain([c])).collect::<String>();
            p.steps.push(Step::Write { path: env_file.clone(), content: j.env.iter().map(|(k, v)| format!("{k}=\"{}\"\n", quote(v))).collect(), mode: 0o600 });
            argv.push(format!("--property=EnvironmentFile={env_file}"));
            p.notes.push(format!("with the variables the crontab sets above the line: {}", j.env.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(", ")));
        }
        argv.push("--".into());
        let shell = set("SHELL").unwrap_or("/bin/sh");
        let (command, input) = cron_command(&j.command);
        // in the input too, \% is a %; every other % ends a line, a last one what is the last anyway
        let input = input.map(|t| t.replace("\\%", "\0")).map(|t| t.strip_suffix('%').unwrap_or(&t).to_string()).filter(|t| !t.is_empty());
        let mut run: Vec<String> = match input {
            None => owned(&[shell, "-c", &command]),
            Some(_) => owned(&["/bin/sh", "-c", "s=$1 c=$2; shift 2; printf '%s\\n' \"$@\" | \"$s\" -c \"$c\"", "sh", shell, &command]),
        };
        run.extend(input.iter().flat_map(|t| t.split('%')).map(|l| l.replace('\0', "%")));
        argv.extend(run.iter().map(|a| a.replace('$', "$$")));
        p.steps.push(Step::Run { argv, undo: None });
        if !j.env.is_empty() {
            p.steps.push(Step::Delete { path: env_file });
        }
        p.notes.push(format!("the command runs as {user} in the transient service {unit}.service; its output: journalctl -u {unit}"));
    }
    Ok(p)
}

/// The transient unit a cron job's "run now" uses.
pub fn transient_unit(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    format!("ctrlpanel-run-{}", s.trim_matches('-'))
}

/// Turn a job's timer on (enable it and start it) or off. `now`: what it is, so that a rollback puts back
/// that, and one that is so already is left alone.
pub fn timer_plan(j: &Job, on: bool, now: crate::sys::systemd::Now) -> Result<Plan, String> {
    if j.timer.is_empty() {
        return Err(if j.service.is_empty() { format!("{} is a cron line: edit {} (e) to change it", j.name, j.file) } else { format!("{} has no timer", j.service) });
    }
    if if on { now.enabled && now.active } else { !now.enabled && !now.active } {
        return Err(format!("{} is {} already", j.timer, if on { "on" } else { "off" }));
    }
    let mut p = Plan::new(format!("{} {}", if on { "Turn on" } else { "Turn off" }, j.timer), "backups");
    p.steps.push(if on { crate::sys::systemd::start_step(&j.timer, now) } else { crate::sys::systemd::stop_step(&j.timer, now) });
    if !on {
        p.notes.push(format!("{} won't run by itself until turned on again", j.service));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsys::Root;

    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// A fake root with `files` (path, text, mode) and `cmds`.
    fn ctx(family: Family, files: &[(&str, &str, u32)], cmds: &[(&str, i32, &str)]) -> Ctx {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-backups-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir);
        for (p, c, mode) in files {
            root.write_atomic(p, c.as_bytes(), *mode, None).unwrap();
        }
        Ctx::fake(root, family, cmds)
    }

    #[test]
    fn words_and_tools() {
        assert_eq!(words(r#"sh -c "restic -r /srv/r backup /etc && echo ok""#), vec!["sh", "-c", "restic -r /srv/r backup /etc && echo ok"]);
        assert_eq!(words("a 'b c' d\\ e;f|g"), vec!["a", "b c", "d e", ";", "f", "|", "g"]);
        let t = |c: &str| tool_in(&words(c)).map(|(i, _)| TOOLS[i].bin);
        assert_eq!(t("systemd-inhibit --who=borgmatic --what=sleep:shutdown /usr/bin/borgmatic --verbosity -2"), Some("borgmatic"));
        assert_eq!(t("/usr/bin/borg create /srv/b::x /etc"), Some("borg"));
        assert_eq!(t("/usr/lib/snapper/systemd-helper --timeline"), Some("snapper"));
        assert_eq!(t("rclone mount remote: /mnt/r"), None, "a mount isn't a backup");
        assert_eq!(t("rclone --fast-list sync /srv remote:bk"), Some("rclone"));
        assert_eq!(t("/usr/libexec/dpkg/dpkg-db-backup"), None);
        assert_eq!(t("echo restic-like"), None);
    }

    #[test]
    fn schedules() {
        let d = 86400;
        for (e, want) in [("daily", d), ("*-*-* 02:30:00", d), ("hourly", 3600), ("*-*-* *:00:00", 3600), ("*-*-* *:00/15:00", 900), ("weekly", 7 * d), ("Mon *-*-* 00:00:00", 7 * d), ("Mon..Fri 03:00", 7 * d / 5), ("Sat,Sun 01:00", 7 * d / 2), ("*-*-01 00:00:00", 31 * d), ("monthly", 31 * d), ("*-*-* 00,12:00:00", d / 2), ("*-*-* 0/6:00:00", d / 4), ("03:15", d)] {
            assert_eq!(calendar_every(e), Some(want), "{e}");
        }
        for (s, want) in [("1d", 86400), ("12h", 43200), ("1h 30min", 5400), ("1h30min", 5400), ("90", 90), ("2w", 1_209_600), ("15min", 900)] {
            assert_eq!(span_secs(s), Some(want), "{s}");
        }
        assert_eq!(span_secs("soon"), None);
        for (s, want) in [("30 2 * * *", Some(d)), ("0 */4 * * *", Some(d / 6)), ("0 * * * *", Some(3600)), ("*/15 * * * *", Some(900)), ("0 3 * * 1", Some(7 * d)), ("30 2 1 * *", Some(31 * d)), ("@daily", Some(d)), ("@reboot", None), ("0 3 * * 1-5", Some(7 * d / 5))] {
            assert_eq!(cron_every(s), want, "{s}");
        }
        assert_eq!(systemd_time("Thu 2026-12-10 15:06:02 UTC"), Some(1_796_915_162));
        assert_eq!(systemd_time("@1796915162"), Some(1_796_915_162));
        assert_eq!((systemd_time(""), systemd_time("n/a")), (None, None));
    }

    #[test]
    fn parsers() {
        let yaml = "source_directories:\n    - /etc\nrepositories:\n    - path: ssh://bk@nas/./borg\n      label: nas\n    - path: /srv/borg\nkeep_daily: 7\n";
        assert_eq!(borgmatic_repos(yaml), vec!["ssh://bk@nas/./borg", "/srv/borg"]);
        let old = "location:\n    source_directories:\n        - /home\n    repositories:\n        - user@host:backups\n        - '/mnt/usb/borg'\nretention:\n    keep_daily: 7\n";
        assert_eq!(borgmatic_repos(old), vec!["user@host:backups", "/mnt/usb/borg"]);
        assert_eq!(borgmatic_repos("repositories: [\"/a\", '/b']\n"), vec!["/a", "/b"]);
        assert_eq!(rsnapshot_conf("config_version\t1.2\nsnapshot_root\t/var/cache/rsnapshot/\nretain\talpha\t6\nretain\tbeta\t7\n"), ("/var/cache/rsnapshot/".to_string(), "alpha".to_string()));
        let m = parse_mounts("/dev/vda1 / ext4 rw 0 0\n/dev/vdb1 /mnt/usb ext4 rw 0 0\nnas:/bk /mnt/nas nfs4 rw 0 0\n/dev/vda1 /home ext4 rw 0 0\n");
        assert_eq!(place("/srv/borg", &m), Place::SameAsRoot);
        assert_eq!(place("/home/x/repo", &m), Place::SameAsRoot, "another mount of the same device");
        assert_eq!(place("/mnt/usb/borg", &m), Place::OtherFs("/mnt/usb".into()));
        assert_eq!(place("/mnt/nas/r", &m), Place::Network("nfs4".into(), "/mnt/nas".into()));
        assert_eq!(place("local:/mnt/usb/r", &m), Place::OtherFs("/mnt/usb".into()));
        for r in ["ssh://bk@nas/./borg", "user@host:backups", "s3:s3.amazonaws.com/b", "sftp:u@h:/r", "remote:bk", "rest:https://h/"] {
            assert_eq!(place(r, &m), Place::Remote, "{r}");
        }
        assert_eq!(place("relative/dir", &m), Place::Unknown);
        let show = "Id=a.service\nActiveState=failed\nExecStart={ path=/x ; argv[]=/x }\n\nId=a.timer\nActiveState=active\nEnvironmentFiles=/e1 (ignore_errors=no)\nEnvironmentFiles=/e2 (ignore_errors=yes)\n";
        let s = parse_show(show);
        assert_eq!(s["a.service"]["ActiveState"], "failed");
        assert_eq!(s["a.timer"]["EnvironmentFiles"], "/e1 (ignore_errors=no)\n/e2 (ignore_errors=yes)");
        let line = r#"{"__REALTIME_TIMESTAMP":"1796915534227640","MESSAGE":"borgmatic.service: Failed with result 'exit-code'.","UNIT_RESULT":"exit-code"}"#;
        assert_eq!(journal_entry(line), Some((1_796_915_534, "exit-code".into())));
        assert_eq!(cron_line("30 3 * * * root /usr/bin/rsnapshot beta", true), Some(("30 3 * * *".into(), "root".into(), "/usr/bin/rsnapshot beta".into())));
        assert_eq!(cron_line("@daily restic backup /home", false), Some(("@daily".into(), String::new(), "restic backup /home".into())));
        assert_eq!(cron_line("MAILTO=root", true), None);
        assert_eq!(cron_line("# 0 */4 * * * root /usr/bin/rsnapshot alpha", true), None);
        let u = parse_unit(&["[Service]\nType=oneshot\nEnvironment=\"A=1 2\" B=3\nEnvironmentFile=-/etc/restic/env\nExecStart=/usr/bin/restic \\\n  backup /etc\n".into(), "[Service]\nExecStart=\nExecStart=-/usr/bin/restic backup /home\n".into()]);
        assert_eq!(u.exec, vec!["/usr/bin/restic backup /home"]);
        assert_eq!(u.env, vec![("A".into(), "1 2".into()), ("B".into(), "3".into())]);
        assert_eq!(u.env_files, vec!["/etc/restic/env"]);
    }

    #[test]
    fn cron_rules() {
        use crate::fsys::Meta;
        let m = |mode, uid| Some(Meta { mode, uid, gid: 0, len: 1, is_dir: false });
        assert!(cron_skips(Family::Debian, "backup.conf", m(0o644, 0), true).unwrap().contains("name"));
        assert!(cron_skips(Family::Debian, "backup", m(0o664, 0), true).unwrap().contains("writable"));
        assert_eq!(cron_skips(Family::Debian, "backup", m(0o755, 0), true), None, "Debian's cron runs an executable cron.d file");
        assert!(cron_skips(Family::Rhel, "backup", m(0o755, 0), true).unwrap().contains("cronie"));
        assert!(cron_skips(Family::Rhel, "backup", m(0o664, 0), true).unwrap().contains("cronie"));
        assert_eq!(cron_skips(Family::Rhel, "backup.conf", m(0o644, 0), true), None, "cronie takes dots");
        assert_eq!(cron_skips(Family::Rhel, "backup", m(0o600, 0), true), None);
        assert!(cron_skips(Family::Debian, "backup", m(0o644, 1000), true).unwrap().contains("root"));
    }

    const BORGMATIC_SERVICE: &str = "[Unit]\nDescription=borgmatic backup\nConditionFileNotEmpty=|/etc/borgmatic/config.yaml\n[Service]\nType=oneshot\nExecStart=systemd-inhibit --who=\"borgmatic\" --what=\"sleep:shutdown\" --why=\"Prevent interrupting scheduled backup\" /usr/bin/borgmatic --verbosity -2 --syslog-verbosity 1\n";
    const BORGMATIC_TIMER: &str = "[Unit]\nDescription=Run borgmatic backup\n[Timer]\nOnCalendar=daily\nPersistent=true\nRandomizedDelaySec=3h\n[Install]\nWantedBy=timers.target\n";

    /// Debian 13 as tested: borgmatic (package units, enabled timer) to a local repository,
    /// a restic unit of the admin's with an EnvironmentFile, dpkg's own "backup", rsnapshot's
    /// commented-out cron file and an active one.
    fn debian() -> Vec<(&'static str, &'static str, u32)> {
        vec![
            ("/proc/self/mounts", "overlay / overlay rw 0 0\n/dev/vdb1 /mnt/usb ext4 rw 0 0\n", 0o444),
            ("/run/systemd/system/.keep", "", 0o644),
            ("/usr/lib/systemd/system/borgmatic.service", BORGMATIC_SERVICE, 0o644),
            ("/usr/lib/systemd/system/borgmatic.timer", BORGMATIC_TIMER, 0o644),
            ("/usr/lib/systemd/system/dpkg-db-backup.service", "[Service]\nType=oneshot\nExecStart=/usr/libexec/dpkg/dpkg-db-backup\n", 0o644),
            ("/usr/lib/systemd/system/dpkg-db-backup.timer", "[Timer]\nOnCalendar=daily\n", 0o644),
            ("/usr/lib/systemd/system/cron.service", "[Service]\nExecStart=/usr/sbin/cron -f\n", 0o644),
            ("/etc/systemd/system/timers.target.wants/borgmatic.timer", BORGMATIC_TIMER, 0o644),
            ("/etc/systemd/system/timers.target.wants/restic-backup.timer", "", 0o644),
            ("/etc/systemd/system/restic-backup.service", "[Service]\nType=oneshot\nEnvironmentFile=/etc/restic/env\nExecStart=/usr/bin/restic backup --tag nightly /srv/data\n", 0o644),
            ("/etc/systemd/system/restic-backup.timer", "[Timer]\nOnCalendar=*-*-* 02:30:00\nPersistent=true\n[Install]\nWantedBy=timers.target\n", 0o644),
            ("/etc/restic/env", "RESTIC_REPOSITORY=/mnt/usb/restic\nRESTIC_PASSWORD=pw\n", 0o600),
            ("/etc/borgmatic/config.yaml", "source_directories:\n    - /srv/data\nrepositories:\n    - path: /srv/borg\n      label: local\n", 0o600),
            ("/etc/rsnapshot.conf", "config_version\t1.2\nsnapshot_root\t/srv/rsnap/\nretain\talpha\t6\n", 0o644),
            ("/etc/cron.d/rsnapshot", "# 0 */4\t\t* * *\t\troot\t/usr/bin/rsnapshot alpha\n", 0o644),
            ("/etc/cron.d/rsnap-test", "0 */4 * * * root /usr/bin/rsnapshot -c /etc/rsnapshot.conf alpha\n", 0o644),
            ("/etc/cron.d/offsite.backup", "0 5 * * * root rclone sync --bwlimit 1M /srv/data b2:bucket\n", 0o644),
            ("/etc/cron.daily/dpkg", "#!/bin/sh\n/usr/libexec/dpkg/dpkg-db-backup\n", 0o755),
            ("/srv/rsnap/alpha.0/localhost/x", "x", 0o644),
        ]
    }

    const SHOW: &str = "Id=borgmatic.service\nLoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainExitTimestamp=Thu 2026-12-10 15:12:14 UTC\nConditionResult=yes\n\nId=restic-backup.service\nActiveState=inactive\nResult=success\nExecMainExitTimestamp=Thu 2026-12-10 15:14:07 UTC\n\nId=borgmatic.timer\nActiveState=active\nUnitFileState=enabled\nLastTriggerUSec=\nNextElapseUSecRealtime=Fri 2026-12-11 02:19:25 UTC\n\nId=restic-backup.timer\nActiveState=active\nUnitFileState=enabled\nLastTriggerUSec=Thu 2026-12-10 02:30:00 UTC\nNextElapseUSecRealtime=Fri 2026-12-11 02:30:00 UTC\n";
    const SHOW_CMD: &str = "env LC_ALL=C TZ=UTC systemctl show --no-pager -p Id,LoadState,ActiveState,SubState,Result,ExecMainExitTimestamp,InactiveEnterTimestamp,UnitFileState,LastTriggerUSec,NextElapseUSecRealtime,ConditionResult borgmatic.service restic-backup.service borgmatic.timer restic-backup.timer";

    fn jctl(m: &str) -> String {
        format!("journalctl -o json -q --no-pager -r -n 1 {m}")
    }

    #[test]
    fn debian_jobs() {
        let files = debian();
        let ok_b = jctl(&format!("_PID=1 UNIT=borgmatic.service MESSAGE_ID={MSG_SUCCESS}"));
        let bad_b = jctl(&format!("_PID=1 UNIT=borgmatic.service MESSAGE_ID={MSG_FAILURE}"));
        let ok_r = jctl(&format!("_PID=1 UNIT=restic-backup.service MESSAGE_ID={MSG_SUCCESS}"));
        let cronlog = jctl("MESSAGE=(root) CMD (/usr/bin/rsnapshot -c /etc/rsnapshot.conf alpha)");
        let cmds = [
            ("systemctl", 0, ""),
            (SHOW_CMD, 0, SHOW),
            (ok_b.as_str(), 0, r#"{"__REALTIME_TIMESTAMP":"1796915162101451"}"#),
            (bad_b.as_str(), 0, r#"{"__REALTIME_TIMESTAMP":"1796915534227640","UNIT_RESULT":"exit-code"}"#),
            (ok_r.as_str(), 0, r#"{"__REALTIME_TIMESTAMP":"1796915647000000"}"#),
            (cronlog.as_str(), 0, r#"{"__REALTIME_TIMESTAMP":"1796900000000000"}"#),
        ];
        let st = read(&ctx(Family::Debian, &files, &cmds));
        assert!(st.systemd && st.journal);
        let names: Vec<&str> = st.jobs.iter().map(|j| j.name.as_str()).collect();
        assert_eq!(names, vec!["borgmatic.service", "restic-backup.service", "/etc/cron.d/offsite.backup:1", "/etc/cron.d/rsnap-test:1"], "not dpkg's, not the commented-out line");
        let now = 1_796_916_000;
        let b = &st.jobs[0];
        assert_eq!((b.tool.as_str(), b.timer.as_str(), b.schedule.as_str(), b.every), ("borgmatic", "borgmatic.timer", "daily", Some(86400)));
        assert!(b.scheduled);
        assert_eq!(b.configs, vec!["/etc/borgmatic/config.yaml"]);
        assert_eq!(b.dests, vec![Dest { target: "/srv/borg".into(), place: Place::SameAsRoot }]);
        assert_eq!((b.last_ok, b.last_fail, b.fail_result.as_str()), (Some(1_796_915_162), Some(1_796_915_534), "exit-code"));
        let (h, why) = b.health(now);
        assert_eq!(h, Health::Failing, "{why}");
        assert!(why.contains("exit-code") && why.contains("last success"), "{why}");
        assert!(b.stays_here());
        let r = &st.jobs[1];
        assert_eq!((r.tool.as_str(), r.schedule.as_str(), r.dests[0].target.as_str()), ("restic", "*-*-* 02:30:00", "/mnt/usb/restic"));
        assert_eq!(r.dests[0].place, Place::OtherFs("/mnt/usb".into()));
        assert_eq!((r.last_start, r.next), (Some(1_796_869_800), Some(1_796_956_200)));
        assert_eq!(r.health(now).0, Health::Ok);
        assert_eq!(r.health(now + 3 * 86400).0, Health::Overdue);
        let o = &st.jobs[2];
        assert_eq!((o.tool.as_str(), o.scheduled), ("rclone", false), "Debian's cron skips a cron.d name with a dot");
        assert!(o.off.contains("name"));
        assert_eq!((o.dests[0].target.as_str(), &o.dests[0].place), ("b2:bucket", &Place::Remote));
        assert_eq!(o.health(now).0, Health::Off);
        let s = &st.jobs[3];
        // cron skips a file in /etc/cron.d that root doesn't own: run by a user other than root,
        // the test's file is that user's
        let roots = unsafe { libc::geteuid() } == 0;
        assert_eq!((s.tool.as_str(), s.every, s.scheduled, s.dests[0].target.as_str()), ("rsnapshot", Some(14400), roots, "/srv/rsnap/"));
        if !roots {
            assert!(s.off.contains("not owned by root"), "{}", s.off);
        }
        assert!(s.last_ok.is_some(), "the newest snapshot directory's time");
        assert_eq!(s.last_start, Some(1_796_900_000), "cron's log line");
        // as a user: no journal, so only what systemctl show says
        let mut c = ctx(Family::Debian, &files, &cmds);
        c.is_root = false;
        let st = read(&c);
        assert!(!st.journal);
        assert_eq!((st.jobs[0].last_ok, st.jobs[0].last_fail), (None, Some(1_796_915_534)));
    }

    #[test]
    fn health_rules() {
        let now = 1_800_000_000;
        let base = Job { service: "x.service".into(), timer: "x.timer".into(), scheduled: true, every: Some(86400), ..Default::default() };
        assert_eq!(base.health(now).0, Health::Unknown, "not run yet");
        assert_eq!(Job { last_start: Some(now - 100), ..base.clone() }.health(now).0, Health::Unknown, "a Persistent= timer's stamp: written when it starts");
        assert_eq!(Job { last_start: Some(now - 3 * 86400), ..base.clone() }.health(now).0, Health::Overdue, "no run on record for two runs' time");
        assert_eq!(Job { last_ok: Some(now - 86400), ..base.clone() }.health(now).0, Health::Ok);
        assert_eq!(Job { last_ok: Some(now - 3 * 86400), ..base.clone() }.health(now).0, Health::Overdue);
        assert_eq!(Job { last_ok: Some(now - 10), last_fail: Some(now - 100), ..base.clone() }.health(now).0, Health::Ok, "it failed, then succeeded");
        assert_eq!(Job { running: true, last_fail: Some(now - 100), ..base.clone() }.health(now).0, Health::Unknown);
        assert_eq!(Job { scheduled: false, off: "x.timer is disabled".into(), ..base.clone() }.health(now), (Health::Off, "x.timer is disabled".into()));
        assert_eq!(Job { idle: true, note: "no configuration".into(), ..base.clone() }.health(now).0, Health::Off);
        let agent = Job { kind: Kind::Agent, service: "bacula-fd.service".into(), scheduled: true, ..Default::default() };
        assert_eq!(agent.health(now).0, Health::Off);
        assert_eq!(Job { running: true, ..agent }.health(now).0, Health::Ok);
        let cron = Job { scheduled: true, every: Some(86400), ..Default::default() };
        assert_eq!(cron.health(now).0, Health::Unknown);
        assert_eq!(Job { last_start: Some(now - 5 * 86400), ..cron.clone() }.health(now).0, Health::Overdue);
    }

    /// Fedora: snapper's units (timeline counts, clean-up doesn't), no snapper configuration;
    /// a template restic@.service with an enabled instance timer; a script a timer runs; a
    /// cronie cron.d file that is executable (skipped) and a cron.daily script.
    #[test]
    fn templates_scripts_snapshots() {
        let files = [
            ("/usr/lib/systemd/system/snapper-timeline.service", "[Service]\nExecStart=/usr/lib/snapper/systemd-helper --timeline\n", 0o644),
            ("/usr/lib/systemd/system/snapper-timeline.timer", "[Timer]\nOnCalendar=hourly\n", 0o644),
            ("/usr/lib/systemd/system/snapper-cleanup.service", "[Service]\nExecStart=/usr/lib/snapper/systemd-helper --cleanup\n", 0o644),
            ("/usr/lib/systemd/system/snapper-cleanup.timer", "[Timer]\nOnBootSec=10m\nOnUnitActiveSec=1d\n", 0o644),
            ("/etc/systemd/system/restic@.service", "[Service]\nType=oneshot\nEnvironmentFile=/etc/restic/%i.env\nExecStart=/usr/bin/restic backup /%I\n", 0o644),
            ("/etc/systemd/system/restic@.timer", "[Timer]\nOnCalendar=*-*-* 01:00\n", 0o644),
            ("/etc/systemd/system/timers.target.wants/restic@home.timer", "", 0o644),
            ("/etc/restic/home.env", "RESTIC_REPOSITORY=sftp:bk@nas:/r\n", 0o600),
            ("/etc/systemd/system/nightly.service", "[Service]\nExecStart=/usr/local/sbin/nightly.sh\n", 0o644),
            ("/etc/systemd/system/nightly.timer", "[Timer]\nOnUnitActiveSec=12h\n", 0o644),
            ("/usr/local/sbin/nightly.sh", "#!/bin/sh\n# borg is mentioned in this comment only\nexport BORG_REPO=/srv/borg\nborg create ::{now} /etc\n", 0o755),
            ("/etc/cron.d/backup", "0 2 * * * root /usr/bin/duplicity /home sftp://bk@nas//dup\n", 0o755),
            ("/etc/cron.daily/backup.sh", "#!/bin/sh\nrsync -a /srv /mnt/usb\n", 0o755),
        ];
        let st = read(&ctx(Family::Rhel, &files, &[]));
        let names: Vec<&str> = st.jobs.iter().map(|j| j.name.as_str()).collect();
        assert_eq!(names, vec!["nightly.service", "snapper-timeline.service", "restic@home.service", "/etc/cron.d/backup:1", "/etc/cron.daily/backup.sh"]);
        assert!(!st.systemd, "no /run/systemd/system: systemd isn't running");
        let n = &st.jobs[0];
        assert_eq!((n.tool.as_str(), n.schedule.as_str(), n.every, n.scheduled), ("borg", "every 12h", Some(43200), false));
        assert_eq!(n.off, "nightly.timer isn't enabled");
        let s = &st.jobs[1];
        assert_eq!((s.tool.as_str(), s.kind, s.idle), ("snapper", Kind::Snapshot, true));
        assert!(s.note.contains("/etc/snapper/configs"));
        let r = &st.jobs[2];
        assert_eq!((r.command.as_str(), r.timer.as_str(), r.scheduled), ("/usr/bin/restic backup /home", "restic@home.timer", true));
        assert_eq!(r.dests, vec![Dest { target: "sftp:bk@nas:/r".into(), place: Place::Remote }]);
        let c = &st.jobs[3];
        assert_eq!((c.tool.as_str(), c.scheduled), ("duplicity", false), "cronie skips an executable cron.d file");
        assert_eq!(c.dests[0].target, "sftp://bk@nas//dup");
        let d = &st.jobs[4];
        assert_eq!((d.tool.as_str(), d.every, d.scheduled), ("backup.sh", Some(86400), true), "cronie's run-parts takes dots");
    }

    #[test]
    fn plans() {
        let j = Job { name: "restic-backup.service".into(), service: "restic-backup.service".into(), timer: "restic-backup.timer".into(), ..Default::default() };
        let p = run_plan(&j, true).unwrap();
        assert_eq!(p.steps, vec![Step::run(&["systemctl", "start", "--no-block", "restic-backup.service"])]);
        use crate::sys::systemd::Now;
        let on = Now { enabled: true, active: true };
        assert!(timer_plan(&j, true, on).unwrap_err().contains("on already") && timer_plan(&j, false, Now::default()).unwrap_err().contains("off already"));
        // started by hand, not enabled: turning it off is undone by starting it alone
        let p = timer_plan(&j, false, Now { enabled: false, active: true }).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { undo: Some(u), .. } if u.join(" ") == "systemctl start restic-backup.timer"), "{:?}", p.steps);
        let p = timer_plan(&j, false, on).unwrap();
        assert_eq!(p.steps, vec![Step::run_undo(&["systemctl", "disable", "--now", "restic-backup.timer"], &["systemctl", "enable", "--now", "restic-backup.timer"])]);
        assert!(run_plan(&Job { running: true, ..j.clone() }, true).is_err());
        let c = Job { name: "/etc/cron.d/b:1".into(), user: "backup".into(), command: "restic backup /home".into(), ..Default::default() };
        let p = run_plan(&c, true).unwrap();
        let Step::Run { argv, undo: None } = &p.steps[0] else { panic!() };
        assert_eq!(argv[..5], owned(&["systemd-run", "--unit", "ctrlpanel-run-etc-cron-d-b-1", "--uid", "backup"])[..]);
        assert_eq!(argv.last().unwrap(), "restic backup /home");
        assert!(run_plan(&c, false).is_err());
        assert!(timer_plan(&c, true, Now::default()).unwrap_err().contains("cron line"));
        assert!(run_plan(&Job { kind: Kind::Agent, service: "bacula-fd.service".into(), ..Default::default() }, true).is_err());
    }

    /// What systemd makes of an ExecStart= argument before it runs it (replace_env_argv, src/basic/env-util.c)
    /// where no variable is set: `${NAME}` goes, `$$` is one `$`, any other `$` inside a word stays.
    fn after_systemd(arg: &str) -> String {
        let (mut out, mut rest) = (String::new(), arg);
        while let Some(i) = rest.find('$') {
            out.push_str(&rest[..i]);
            rest = &rest[i + 1..];
            if let Some(r) = rest.strip_prefix('$') {
                out.push('$');
                rest = r;
            } else if let Some((_, r)) = rest.strip_prefix('{').and_then(|r| r.split_once('}')) {
                rest = r;
            } else {
                out.push('$');
            }
        }
        out + rest
    }

    /// "Run now" runs what cron would: systemd expands `${NAME}` in a command's arguments itself, so
    /// `${D}/old` in a cron line reached sh as `/old`. The shell gets every `$`, `\%` as `%`, what
    /// follows a bare `%` as input, and the variables set above the line (and only those), which stay out of
    /// the command line, the preview and the history: a crontab is where RESTIC_PASSWORD= is kept.
    #[test]
    fn a_cron_line_runs_as_cron_runs_it() {
        let tab = "SHELL=/bin/bash\nMAILTO=\"\"\nRESTIC_PASSWORD = 'pa\\$\"s s'\n30 2 * * * root D=/srv/backup; echo ${D}/etc-$(date +\\%F) $$ $D\nLATER=no\n5 5 * * * root restic -r /r backup \\\\%one%two\n";
        let st = read(&ctx(Family::Debian, &[("/etc/cron.d/backup", tab, 0o644)], &[]));
        assert_eq!(st.jobs.iter().map(|j| j.name.as_str()).collect::<Vec<_>>(), ["/etc/cron.d/backup:4", "/etc/cron.d/backup:6"]);
        let p = run_plan(&st.jobs[0], true).unwrap();
        let run = p.steps.iter().find_map(|s| if let Step::Run { argv, .. } = s { Some(argv.clone()) } else { None }).unwrap();
        let at = run.iter().position(|a| a == "--").unwrap();
        assert_eq!(run[at + 1..].iter().map(|a| after_systemd(a)).collect::<Vec<_>>(), ["/bin/bash", "-c", "D=/srv/backup; echo ${D}/etc-$(date +%F) $$ $D"]);
        // the variables: in a file of root's only, made before the run and gone after it
        let Some(Step::Write { path, content, mode: 0o600 }) = p.steps.first() else { panic!("{:?}", p.steps) };
        assert_eq!(content, "SHELL=\"/bin/bash\"\nMAILTO=\"\"\nRESTIC_PASSWORD=\"pa\\\\\\$\\\"s s\"\n");
        assert!(run.contains(&format!("--property=EnvironmentFile={path}")), "{run:?}");
        assert!(matches!(p.steps.last(), Some(Step::Delete { path: d }) if d == path), "{:?}", p.steps);
        // not on the screen, and not in a record that a rollback could think it can undo
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-backups-cron-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        let e = crate::engine::Engine::new(root.clone(), false);
        let shown = |p: &Plan| e.preview(p).into_iter().map(|l| l.text).chain(p.notes.iter().cloned()).collect::<Vec<_>>().join("\n");
        assert!(shown(&p).contains("RESTIC_PASSWORD") && !shown(&p).contains("s s"), "{}", shown(&p));
        let mut dry = p.clone();
        dry.steps[1] = Step::run(&["true"]);
        let rec = e.apply(&dry).unwrap();
        assert!(!rec.undoable() && !root.exists(path), "{rec:?}");
        let _ = std::fs::remove_dir_all(&root.0);
        // no variable above the line, and input after the first bare %
        let p = run_plan(&Job { name: "/etc/cron.d/b:1".into(), user: "bob".into(), command: "cat > x%one%two \\% three".into(), ..Default::default() }, true).unwrap();
        let [Step::Run { argv, undo: None }] = &p.steps[..] else { panic!("{:?}", p.steps) };
        assert_eq!(argv[argv.len() - 4..].iter().map(|a| after_systemd(a)).collect::<Vec<_>>(), ["/bin/sh", "cat > x", "one", "two % three"]);
        // a doubled backslash is one pair: the % after it is bare
        assert_eq!(cron_command(&st.jobs[1].command), ("restic -r /r backup \\\\".to_string(), Some("one%two".to_string())));
        for (l, want) in [("A=1", Some(("A", "1"))), ("  A = b c  ", Some(("A", "b c"))), ("\"A\"='b '", Some(("A", "b "))), ("A=", Some(("A", ""))), ("A='b' c", None), ("30 2 * * * root A=1", None), ("@daily root A=1 x", None), ("# A=1", None)] {
            assert_eq!(cron_env(l), want.map(|(k, v)| (k.to_string(), v.to_string())), "{l}");
        }
    }

    /// cron's log line has the command as cron runs it, not as the crontab writes it: a job whose line has
    /// `\%` (every `date +\%F`) had no last start.
    #[test]
    fn the_last_start_of_a_line_with_a_percent_sign() {
        let entry = r#"{"__REALTIME_TIMESTAMP":"1796900000000000"}"#;
        for (line, logged) in [(r"tar czf /srv/b-$(date +\%F).tgz /home", "tar czf /srv/b-$(date +%F).tgz /home"), ("borg create /srv/b::x /home%yes", "borg create /srv/b::x /home")] {
            let q = format!("journalctl -o json -q --no-pager -r -n 1 MESSAGE=(root) CMD ({logged})");
            let st = read(&ctx(Family::Debian, &[("/etc/cron.d/backup", &format!("30 2 * * * root {line}\n"), 0o644), ("/usr/bin/journalctl", "", 0o755)], &[(&q, 0, entry)]));
            assert_eq!(st.jobs[0].last_start, Some(1_796_900_000), "{line}: {:?}", st.jobs);
        }
    }

    /// cron starts a job in the crontab's HOME= where it sets one (crontab(5)): `find . -delete` meant for
    /// /srv/backups ran in root's home. Not there: the job fails, as with cron, and doesn't run in /.
    #[test]
    fn a_cron_line_runs_in_the_home_its_crontab_sets() {
        for (tab, dir) in [("HOME=/srv/my backups\n", "/srv/my backups"), ("HOME=relative\n", "-~"), ("PATH=/bin\n", "-~"), ("", "-~")] {
            let st = read(&ctx(Family::Debian, &[("/etc/cron.d/backup", &format!("{tab}30 2 * * * root find . -mtime +30 -delete\n"), 0o644)], &[]));
            let p = run_plan(&st.jobs[0], true).unwrap();
            let run = p.steps.iter().find_map(|s| if let Step::Run { argv, .. } = s { Some(argv.clone()) } else { None }).unwrap();
            assert_eq!(run.iter().filter_map(|a| a.strip_prefix("--property=WorkingDirectory=")).collect::<Vec<_>>(), [dir], "{tab}");
        }
    }
}
