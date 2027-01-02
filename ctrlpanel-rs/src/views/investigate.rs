// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Investigate: for the day something looks wrong. Where to start and in which order, a time line of
//! everything, the commands people typed, one file in depth, a search for known indicators, and a copy
//! of the evidence (see sys::forensics). It reads; only the evidence collection writes, into its own
//! archive.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};

use crate::app::{Act, Field, Loader, Shared, View};
use crate::security::Ctx;
use crate::sys::forensics::evidence::{self, Order};
use crate::sys::forensics::file::{self, Candidates, Facts};
use crate::sys::forensics::history::{self, Command};
use crate::sys::forensics::indicators::{self, Sweep, Wanted};
use crate::sys::forensics::timeline::{self, stamp, Event, Source, Timeline};
use crate::sys::preload::Level;
use crate::ui::*;
use crate::util::{fmt_bytes, sanitize};

/// Its pages, in order.
const START: usize = 0;
const TIME: usize = 1;
const COMMANDS: usize = 2;
const FILES: usize = 3;
const INDICATORS: usize = 4;
pub const EVIDENCE: usize = 5;

/// Which events the time line shows: the key, the tab's name, the sources.
const GROUPS: &[(char, &str, &[Source])] = &[
    ('a', "Everything", &[]),
    ('l', "Logins", &[Source::Login, Source::Privilege, Source::Account]),
    ('c', "Changes", &[Source::Package, Source::File, Source::Panel, Source::Account]),
    ('p', "Programs", &[Source::Program, Source::Job, Source::Service, Source::Command]),
    ('m', "Machine", &[Source::Machine, Source::Kernel]),
];
/// The windows offered, and how long each is.
const WINDOWS: [(&str, i64); 6] = [("the last hour", 3600), ("the last 6 hours", 21_600), ("the last day", 86_400), ("the last 3 days", 259_200), ("the last week", 604_800), ("the last 30 days", 2_592_000)];
const OWN_WINDOW: &str = "from and to";

/// What the Start page needs from the machine.
#[derive(Clone, Debug, Default)]
struct Overview {
    archives: Vec<(String, u64, i64)>,
    /// Why they can't be listed.
    unread: String,
}

impl Overview {
    fn read(family: crate::distro::Family) -> Overview {
        match evidence::archives(&Ctx::system(family), evidence::DIR) {
            Ok(archives) => Overview { archives, unread: String::new() },
            Err(unread) => Overview { archives: Vec::new(), unread },
        }
    }
}

/// The section.
#[derive(Default)]
pub struct Investigate {
    sub: usize,
    table: TableView,
    /// The time line's window: the last so many seconds, or from and to.
    last: Option<i64>,
    span: (i64, i64),
    /// Where the window was before looking around one event.
    before: Option<(Option<i64>, (i64, i64))>,
    line: Timeline,
    line_job: Loader<Timeline>,
    line_read: bool,
    group: usize,
    /// Only what deserves a look, on the time line and among the commands.
    only: bool,
    commands: Vec<Command>,
    notes: Vec<(String, Level, String)>,
    commands_job: Loader<(Vec<Command>, Vec<(String, Level, String)>)>,
    commands_read: bool,
    all_commands: bool,
    files: Candidates,
    files_job: Loader<Candidates>,
    files_read: bool,
    sweep: Sweep,
    sweep_job: Loader<Result<Sweep, String>>,
    sweep_note: String,
    over: Overview,
    /// Seconds since 1970 when the shown time line was read.
    now: i64,
}

/// The first steps, in order: (step, what it is for, where it is done, key of what Enter opens).
const STEPS: &[(&str, &str, &str)] = &[
    ("1  Collect the evidence", "before anything else: processes and connections are gone after a restart, logs after a clean-up", "Evidence"),
    ("2  Note what you know", "when it was noticed, by whom, what was seen; every step from here on, with its time", "Settings › Report"),
    ("3  Who is connected", "connections now, and the programs behind them; cut the machine off only once you have a copy", "Network › Connections"),
    ("4  What runs", "programs with signs: deleted files, temporary directories, shells below services", "Processes"),
    ("5  What hides", "a rootkit shows where two ways of looking disagree", "Kernel › Rootkit scan"),
    ("6  What happened when", "everything on one time line; start from the first thing you are sure of and look around it", "Timeline"),
    ("7  What was typed", "commands from the shell histories, compared with what intruders do", "Commands"),
    ("8  How they come back", "start-up entries, scheduled jobs, keys, accounts, sudo rules", "Startup › Apps & scripts"),
    ("9  Who may log in", "the keys allowed for each account", "Users › SSH keys"),
    ("10 What programs were changed", "the files on disk compared with their packages (the deep scan, S)", "Kernel › Rootkit scan"),
    ("11 Known indicators", "checksums, addresses and names from a report, searched here", "Indicators"),
    ("12 Contain and rebuild", "change every password and key this machine knew; a system somebody was root on is installed anew, not cleaned", "Guide"),
];

fn color(l: Level) -> Color {
    match l {
        Level::Alert => RED,
        Level::Review => YELLOW,
        Level::Info => FG,
    }
}
use ratatui::style::Color;

impl Investigate {
    fn window(&self) -> (i64, i64) {
        let now = crate::util::now_epoch() as i64;
        match (self.last, self.span) {
            (Some(n), _) => (now - n, now),
            (None, (0, 0)) => (now - 86_400, now),
            (None, s) => s,
        }
    }

    fn read_line(&mut self, sh: &Shared) {
        if self.line_job.busy() {
            return;
        }
        let (fam, (from, to)) = (sh.distro.family, self.window());
        self.line_job.start(move || {
            // The tests open this page dozens of times at once, and each time line has the dates of up to 400,000 files of the
            // real machine: together that took gigabytes. One after the other there
            #[cfg(test)]
            static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
            #[cfg(test)]
            let _one = ONE.lock();
            timeline::collect(&Ctx::system(fam), from, to)
        });
    }

    fn load(&mut self, sh: &Shared) {
        let fam = sh.distro.family;
        match self.sub {
            TIME => self.read_line(sh),
            COMMANDS if !self.commands_job.busy() => self.commands_job.start(move || history::collect(&Ctx::system(fam).root)),
            FILES if !self.files_job.busy() => self.files_job.start(move || file::candidates(&Ctx::system(fam))),
            _ => self.over = Overview::read(fam),
        }
    }

    /// The events the page shows now.
    fn shown(&self) -> Vec<(usize, &Event)> {
        let g = GROUPS[self.group].2;
        self.line.events.iter().enumerate().rev().filter(|(_, e)| (g.is_empty() || g.contains(&e.source)) && (!self.only || e.level != Level::Info)).collect()
    }

    fn rebuild(&mut self) {
        let rows = match self.sub {
            START => {
                let state = |s: &str| match s {
                    "Evidence" => match self.over.archives.first() {
                        Some((_, n, t)) => (format!("done {} ({})", stamp(*t).get(..16).unwrap_or(""), fmt_bytes(*n)), GREEN),
                        None if !self.over.unread.is_empty() => ("can't be read".into(), MUTED),
                        None => ("not yet".into(), YELLOW),
                    },
                    "Timeline" if self.line_read => (format!("{} worth a look", self.line.events.iter().filter(|e| e.level != Level::Info).count()), FG),
                    "Commands" if self.commands_read => (format!("{} worth a look", self.commands.iter().filter(|c| c.level != Level::Info).count()), FG),
                    "Indicators" if !self.sweep.indicators.is_empty() => {
                        let (n, part) = (self.sweep.matches.len(), !self.sweep.left_out.is_empty());
                        (format!("{n} found{}", if part { ", part left out" } else { "" }), if n > 0 { RED } else if part { YELLOW } else { GREEN })
                    }
                    _ => (String::new(), FG),
                };
                STEPS.iter().enumerate().map(|(i, (s, w, at))| { let (st, c) = state(at); TRow::new(i.to_string(), vec![s.to_string(), at.to_string(), st, w.to_string()]).color(1, CYAN).color(2, c).named(s[3..].to_string()) }).collect()
            }
            TIME => self
                .shown()
                .into_iter()
                .map(|(i, e)| TRow::new(i.to_string(), vec![stamp(e.at), e.source.label().to_string(), e.who.clone(), e.what.clone()]).color(1, MUTED).color(3, color(e.level)).search(format!("{} {}", e.why, e.from)).named(crate::util::ellipsize(&e.what, 60)))
                .collect(),
            COMMANDS => {
                let mut v: Vec<TRow> = self.notes.iter().enumerate().map(|(i, (p, l, w))| TRow::new(format!("n{i}"), vec![String::new(), "(the file)".into(), p.clone(), w.clone()]).color(3, color(*l)).named(p.clone())).collect();
                v.extend(self.commands.iter().enumerate().rev().filter(|(_, c)| self.all_commands || c.level != Level::Info).map(|(i, c)| {
                    TRow::new(format!("c{i}"), vec![if c.at > 0 { stamp(c.at) } else { "not noted".into() }, c.user.clone(), c.text.clone(), c.why.clone()]).color(0, if c.at > 0 { FG } else { DIM }).color(2, color(c.level)).color(3, MUTED).search(c.file.clone()).named(crate::util::ellipsize(&c.text, 60))
                }));
                v
            }
            FILES => self.files.files.iter().map(|c| TRow::new(c.path.clone(), vec![c.path.clone(), fmt_bytes(c.size), stamp(c.changed), c.why.clone()]).color(0, color(c.level)).color(3, MUTED)).collect(),
            INDICATORS => self.sweep.matches.iter().enumerate().map(|(i, m)| TRow::new(i.to_string(), vec![m.indicator.value.clone(), m.indicator.kind.label().into(), m.place.clone(), m.what.clone()]).color(0, color(m.level)).color(1, MUTED)).collect(),
            _ => self.over.archives.iter().map(|(p, n, t)| TRow::new(p.clone(), vec![p.rsplit('/').next().unwrap_or(p).to_string(), fmt_bytes(*n), stamp(*t), p.rsplit_once('/').map_or("", |(d, _)| d).to_string()]).color(3, MUTED)).collect(),
        };
        self.table.set_rows(rows);
    }

    fn index(&self) -> Option<usize> {
        self.table.selected()?.key.parse().ok()
    }

    /// A window around the selected event, and back.
    fn around(&mut self, sh: &Shared) -> Act {
        if let Some((last, span)) = self.before.take() {
            (self.last, self.span) = (last, span);
            self.read_line(sh);
            return Act::info("back to the whole window");
        }
        let Some(at) = self.index().and_then(|i| self.line.events.get(i)).map(|e| e.at) else { return Act::warn("select an event first: t shows what happened in the ten minutes around it") };
        self.before = Some((self.last, self.span));
        (self.last, self.span) = (None, (at - 600, at + 600));
        (self.group, self.only) = (0, false);
        self.read_line(sh);
        Act::info(format!("the ten minutes before and after {}: t goes back", stamp(at)))
    }

    /// One event in full.
    fn event(&self, e: &Event) -> Act {
        let mut l = vec![kv("When", format!("{}  ({})", crate::util::fmt_stamp(e.at), crate::util::iso_utc(e.at.max(0) as u64)), FG), kv("What", e.what.clone(), color(e.level)), kv("Kind", e.source.label(), FG)];
        if !e.who.is_empty() {
            l.push(kv("Account", e.who.clone(), FG));
        }
        if e.times > 1 {
            l.push(kv("How often", e.times.to_string(), FG));
        }
        l.push(kv("Read from", e.from.clone(), FG));
        if !e.why.is_empty() {
            l.extend([Line::from(""), Line::from(Span::styled(format!("Worth a look: {}.", crate::app::sentence(&e.why)), fg(color(e.level))))]);
        }
        l.extend([Line::from(""), Line::from("The time is what the source wrote. Compare sources that can't be changed together: a file's birth time, the journal, another machine's log.")]);
        Act::Detail(crate::util::ellipsize(&e.what, 60), l)
    }

    /// Start a search for the indicators in `text`; a file with the bytes of `source` is the list they came
    /// from.
    fn look_for(&mut self, text: &str, source: Vec<u8>, sh: &Shared) -> Result<Act, String> {
        let want = Wanted { source, ..indicators::parse(text) };
        if want.list.is_empty() {
            let why = want.ordinary.iter().next().map_or(String::new(), |(w, why)| format!(" ({w}: {why})"));
            return Err(format!("no indicator in that: a checksum, an address, a domain, a path or a file name{why}"));
        }
        let fam = sh.distro.family;
        let n = want.list.len();
        self.sweep_note = format!("looking for {n} indicators: checksums mean reading every program, which takes a while");
        self.sweep_job.start(move || Ok(indicators::sweep(&Ctx::system(fam), want)));
        Ok(Act::work(self.sweep_note.clone()))
    }
}

/// The box of one file: everything about it, what stands out first.
pub fn facts_lines(f: &Facts) -> Vec<Line<'static>> {
    let mut l = Vec::new();
    if f.notes.is_empty() {
        l.push(Line::from(Span::styled("Nothing about it stands out.", fg(GREEN))));
    } else {
        l.push(heading("What stands out"));
        for n in &f.notes {
            l.push(Line::from(vec![Span::styled(format!("  {:<7} ", n.level.label()), bold(color(n.level))), Span::styled(if n.why.is_empty() { format!("{}.", crate::app::sentence(&n.what)) } else { format!("{}: {}.", crate::app::sentence(&n.what), n.why) }, fg(FG))]));
        }
    }
    l.push(Line::from(""));
    l.push(heading("What it is"));
    l.extend([kv("Content", f.kind.clone(), FG), kv("Size", format!("{} ({} bytes)", fmt_bytes(f.size), f.size), FG), kv("Package", f.package.clone(), FG)]);
    if let Some(s) = &f.sums {
        l.extend([kv("SHA-256", s.sha256.clone(), FG), kv("SHA-1", s.sha1.clone(), FG), kv("MD5", s.md5.clone(), FG)]);
    }
    l.push(Line::from(""));
    l.push(heading("Times (local)"));
    for (n, t, _) in &f.times {
        let (k, what) = n.split_once(": ").unwrap_or((n, ""));
        l.push(kv(k, format!("{t}  {what}"), FG));
    }
    l.push(Line::from(""));
    l.push(heading("Who may do what"));
    l.extend(f.rights.iter().map(|(k, v)| kv(k, v.clone(), FG)));
    l.push(Line::from(""));
    l.push(heading("Who uses it now"));
    if f.used_by.is_empty() {
        l.push(Line::from("  No process runs it or has it open."));
    }
    l.extend(f.used_by.iter().take(40).map(|(pid, n, how)| Line::from(format!("  {n} (process {pid}) {how}"))));
    l.push(Line::from(""));
    l.push(heading("What starts it"));
    if f.started_by.is_empty() {
        l.push(Line::from("  No start-up entry, job, login file or rule names it."));
    }
    l.extend(f.started_by.iter().map(|(p, t)| Line::from(vec![Span::styled(format!("  {p}  "), fg(CYAN)), Span::styled(t.clone(), fg(FG))])));
    if let Some(e) = &f.elf {
        l.push(Line::from(""));
        l.push(heading("The program"));
        l.push(kv("Loaded by", if !e.interpreter.is_empty() { e.interpreter.clone() } else if e.kind.contains("program") { "nothing: statically linked".into() } else { "the programs that use it".into() }, FG));
        l.push(kv("Libraries", if e.needed.is_empty() { "none".into() } else { e.needed.join(", ") }, FG));
        if !e.runpath.is_empty() {
            l.push(kv("Looks first in", e.runpath.join(", "), FG));
        }
        if !e.build_id.is_empty() {
            l.push(kv("Build ID", e.build_id.clone(), FG));
        }
        l.push(kv("Names inside", if e.cut && e.stripped { "not known: the file is too long to be read to its end here" } else if e.stripped { "taken out (stripped), as distributions do" } else { "still there" }, FG));
        l.push(kv("Randomness", format!("{:.1} of 8 bits per byte{}", e.entropy, if e.entropy > 7.2 { ": compressed or encrypted for the most part" } else { "" }), FG));
        if !e.made_with.is_empty() {
            l.push(kv("Made with", e.made_with.join(", "), FG));
        }
    }
    if !f.inside.is_empty() {
        l.push(Line::from(""));
        l.push(heading("Telling text inside"));
        for (w, s) in &f.inside {
            l.push(Line::from(vec![Span::styled(format!("  {}  ", sanitize(s)), fg(CYAN)), Span::styled(w.clone(), fg(MUTED))]));
        }
    }
    l
}

/// Examine `path` in the background, then show it: from any page that shows files.
pub fn examine(path: &str, sh: &Shared) -> Act {
    let (p, fam) = (path.to_string(), sh.distro.family);
    Act::Lookup { title: format!("Examining {path}"), note: "reading the file and who uses it; nothing changes, and for root its access time stays", job: Box::new(move || { let f = file::examine(&Ctx::system(fam), &p)?; Ok((format!("Examined: {}", crate::util::ellipsize(&p, 60)), facts_lines(&f))) }) }
}

/// What an archive check found, for a box.
pub fn checked_lines(path: &str, c: &evidence::Checked) -> Vec<Line<'static>> {
    let mut l = vec![Line::from(Span::styled(if c.whole() { "Everything in it is as it was collected." } else { "It isn't as it was collected." }, bold(if c.whole() { GREEN } else { RED }))), Line::from("")];
    l.push(kv("Archive", path.to_string(), FG));
    l.push(kv("SHA-256", c.sha256.clone(), FG));
    l.push(kv("File beside it", match c.beside { Some(true) => "agrees", Some(false) => "has another checksum: the archive or that file was changed", None => "missing: compare with the checksum you noted" }, if c.beside == Some(false) { RED } else { FG }));
    l.push(kv("Members", format!("{} as collected, {} changed or added, {} missing", c.good, c.bad.len(), c.missing.len()), FG));
    l.extend(c.bad.iter().take(100).map(|(n, w)| Line::from(Span::styled(format!("  {}: {w}", sanitize(n)), fg(RED)))));
    l.extend(c.missing.iter().take(100).map(|n| Line::from(Span::styled(format!("  {}: missing", sanitize(n)), fg(RED)))));
    l.push(Line::from(""));
    l.push(Line::from("This compares the archive with itself. Whoever could change it could change the checksums too: what counts is the SHA-256 you wrote down when it was made."));
    l.push(Line::from(""));
    l.push(heading("Case"));
    l.extend(c.case.lines().map(|x| Line::from(sanitize(x))));
    l
}

impl View for Investigate {
    fn name(&self) -> &'static str {
        "Investigate"
    }

    fn busy(&self) -> bool {
        self.line_job.busy() || self.commands_job.busy() || self.files_job.busy() || self.sweep_job.busy()
    }

    fn tabs(&self) -> &'static [&'static str] {
        &["Start here", "Timeline", "Commands", "Files", "Indicators", "Evidence"]
    }

    fn tab(&self) -> usize {
        self.sub
    }

    fn set_tab(&mut self, i: usize, sh: &Shared) -> Act {
        self.sub = i.min(EVIDENCE);
        self.table = TableView::default();
        let read = match self.sub { TIME => self.line_read, COMMANDS => self.commands_read, FILES => self.files_read, _ => false };
        if !read {
            self.load(sh);
        }
        self.rebuild();
        Act::None
    }

    fn activate(&mut self, sh: &Shared) {
        self.load(sh);
        self.rebuild();
    }

    fn poll(&mut self, _sh: &Shared) {
        let mut new = false;
        if let Some(t) = self.line_job.poll() {
            (self.line, self.line_read, new) = (t, true, true);
            self.now = crate::util::now_epoch() as i64;
        }
        if let Some((c, n)) = self.commands_job.poll() {
            (self.commands, self.notes, self.commands_read, new) = (c, n, true, true);
        }
        if let Some(f) = self.files_job.poll() {
            (self.files, self.files_read, new) = (f, true, true);
        }
        if let Some(s) = self.sweep_job.poll() {
            match s {
                Ok(s) => {
                    // what was left out comes first: the line has room for its start
                    self.sweep_note = s.answer().iter().rev().map(|l| crate::app::sentence(l)).collect::<Vec<_>>().join(". ");
                    self.sweep = s;
                }
                Err(e) => self.sweep_note = e,
            }
            new = true;
        }
        if new {
            self.rebuild();
        }
    }

    fn tick(&mut self, sh: &Shared) {
        // an archive made a moment ago is listed, and selected, without asking for it
        if matches!(self.sub, START | EVIDENCE) {
            let now = Overview::read(sh.distro.family);
            if now.archives != self.over.archives {
                let newest = now.archives.first().filter(|n| !self.over.archives.contains(n)).map(|n| n.0.clone());
                self.over = now;
                self.rebuild();
                if let Some(k) = newest.filter(|_| self.sub == EVIDENCE) {
                    self.table.select_key(&k);
                }
            }
        }
    }

    fn tab_note(&self, sh: &Shared) -> String {
        if !sh.is_root {
            return "without root most of it can't be read: other accounts' files, logs and programs".into();
        }
        match self.sub {
            INDICATORS => self.sweep_note.clone(),
            FILES if !self.files.left_out.is_empty() => format!("This isn't the whole list. Left out: {}", self.files.left_out.join("; ")),
            TIME if self.line_read => {
                let bad: Vec<String> = self.line.read.iter().filter_map(|(n, r)| r.as_ref().err().map(|e| format!("{n}: {e}"))).collect();
                let cut = self.line.cut.then(|| "more than 20,000 events, so of some kinds only the newest: choose a shorter window (w)".to_string());
                cut.into_iter().chain(bad).collect::<Vec<_>>().join("; ")
            }
            _ => String::new(),
        }
    }

    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let busy = |b: bool| if b { format!(" {}", spinner()) } else { String::new() };
        let (title, head, w): (String, &[&str], Vec<Constraint>) = match self.sub {
            START => ("Something looks wrong: what to do, in this order (Enter: go there)".into(), &["STEP", "WHERE", "STATE", "WHY"], vec![Constraint::Length(33), Constraint::Length(25), Constraint::Length(22), Constraint::Min(30)]),
            TIME => {
                let (a, b) = (self.line.from, self.line.to);
                let t = if self.line_read { format!("{} to {}", stamp(a).get(..16).unwrap_or(""), stamp(b).get(..16).unwrap_or("")) } else { "reading".into() };
                (format!("What happened, newest first: {t}{}", busy(self.line_job.busy())), &["TIME", "KIND", "WHO", "WHAT"], vec![Constraint::Length(20), Constraint::Length(10), Constraint::Length(12), Constraint::Min(40)])
            }
            COMMANDS => (format!("Commands from the shell histories{}{}", if self.all_commands { "" } else { ", those worth a look" }, busy(self.commands_job.busy())), &["TIME", "USER", "COMMAND", "WHY"], vec![Constraint::Length(20), Constraint::Length(11), Constraint::Min(34), Constraint::Min(34)]),
            FILES => (format!("Files that deserve a look (Enter: examine · f: another file){}", busy(self.files_job.busy())), &["FILE", "SIZE", "CHANGED", "WHY"], vec![Constraint::Length(38), Constraint::Length(10), Constraint::Length(20), Constraint::Min(30)]),
            INDICATORS => (format!("Known indicators, looked for on this machine (n: new search){}", busy(self.sweep_job.busy())), &["INDICATOR", "KIND", "FOUND IN", "TEXT"], vec![Constraint::Length(34), Constraint::Length(11), Constraint::Length(36), Constraint::Min(30)]),
            _ => (format!("Evidence archives in {} (n: collect)", evidence::DIR), &["ARCHIVE", "SIZE", "MADE", "IN"], vec![Constraint::Min(46), Constraint::Length(10), Constraint::Length(20), Constraint::Length(30)]),
        };
        if self.table.len() == 0 && self.table.filter.is_empty() {
            let msg = match self.sub {
                TIME if self.line_job.busy() => "Reading login records, the journal, package logs and file times…".to_string(),
                TIME => "Nothing in this window. w chooses another one.".into(),
                COMMANDS if self.commands_job.busy() => "Reading the shell histories…".into(),
                COMMANDS => "No command stands out. o shows all of them.".into(),
                FILES if self.files_job.busy() => "Looking through the program, temporary and home directories…".into(),
                FILES => "No file stands out by its place. f examines one you name.".into(),
                INDICATORS if self.sweep_job.busy() => format!("{}…", crate::app::sentence(&self.sweep_note)),
                INDICATORS if !self.sweep.indicators.is_empty() => format!("None of the {} indicators was found. {}\n\nThat doesn't say the machine is clean: addresses and files change from one victim to the next.", self.sweep.indicators.len(), self.sweep_note),
                INDICATORS => "n: paste the indicators of a report (checksums, addresses, domains, paths, file names), or name a file that holds them. Nothing is sent anywhere.".into(),
                _ if !self.over.unread.is_empty() => format!("{}.", self.over.unread),
                _ => "No evidence was collected here yet. n collects it: processes, connections and the kernel's state first, then logs and configuration, into one archive with checksums and a log of every step.".into(),
            };
            placeholder(f, area, &title, &msg, MUTED);
            return;
        }
        self.table.render(f, area, &title, head, &w, true);
    }

    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }

    fn chips(&self) -> Vec<Chip> {
        match self.sub {
            TIME => {
                let mut v: Vec<Chip> = GROUPS.iter().enumerate().map(|(i, (k, n, _))| Chip::tab(1, *n, KeyCode::Char(*k), self.group == i)).collect();
                v.push(Chip::new("Only worth a look", KeyCode::Char('o'), self.only));
                v
            }
            COMMANDS => vec![Chip::new("Every command", KeyCode::Char('o'), self.all_commands)],
            _ => Vec::new(),
        }
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            START => vec![("Enter", "go there")],
            TIME => vec![("Enter", "details"), ("t", if self.before.is_some() { "back to the whole window" } else { "ten minutes around it" }), ("w", "window"), ("E", "export"), ("r", "read again")],
            COMMANDS => vec![("Enter", "details"), ("r", "read again")],
            FILES => vec![("Enter", "examine"), ("f", "find a file by its path"), ("r", "read again")],
            INDICATORS => vec![("Enter", "details"), ("n", "new search")],
            _ => vec![("Enter", "check and show"), ("n", "new collection"), ("f", "find another archive to check"), ("r", "read again")],
        }
    }

    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        match (self.sub, k.code) {
            (START, KeyCode::Enter) => match self.index() {
                Some(0) => self.set_tab(EVIDENCE, sh),
                Some(1) => Act::Open(crate::views::SETTINGS, 1),
                Some(2) => Act::Open(crate::views::NETWORK, 2),
                Some(3) => Act::Open(crate::views::PROCESSES, 0),
                Some(4 | 9) => Act::Open(crate::views::KERNEL, crate::views::ROOTKIT),
                Some(5) => self.set_tab(TIME, sh),
                Some(6) => self.set_tab(COMMANDS, sh),
                Some(7) => Act::Open(crate::views::STARTUP, 1),
                Some(8) => Act::Open(crate::views::USERS, 3),
                Some(10) => self.set_tab(INDICATORS, sh),
                Some(_) => Act::Detail("Contain and rebuild".into(), crate::guide::lines("Investigate", "Start here")),
                None => Act::None,
            },
            (TIME, KeyCode::Char(c)) if GROUPS.iter().any(|(k, ..)| *k == c) => {
                self.group = GROUPS.iter().position(|(k, ..)| *k == c).unwrap_or(0);
                self.rebuild();
                Act::None
            }
            (TIME, KeyCode::Char('o')) => {
                self.only = !self.only;
                self.rebuild();
                Act::None
            }
            (TIME, KeyCode::Char('t')) => self.around(sh),
            (TIME, KeyCode::Char('w')) => {
                let names: Vec<&str> = WINDOWS.iter().map(|(n, _)| *n).chain([OWN_WINDOW]).collect();
                let now = self.last.or((self.span == (0, 0)).then_some(86_400)).and_then(|l| WINDOWS.iter().find(|(_, n)| *n == l)).map_or(OWN_WINDOW, |(n, _)| *n);
                let (a, b) = self.window();
                Act::Form {
                    title: "The time line's window".into(),
                    tag: "window",
                    fields: vec![
                        Field::choice("Show", now, &names, "how far back to look. A long window reads more logs and takes longer"),
                        Field::new("From", stamp(a), "local time, as 2026-12-24 10:00, or how long ago: 90m, 6h, 3d").when(0, OWN_WINDOW),
                        Field::new("To", stamp(b), "local time, or \"now\"").when(0, OWN_WINDOW),
                    ],
                }
            }
            (TIME, KeyCode::Char('E')) => Act::Form {
                title: "Export the time line".into(),
                tag: "export",
                fields: vec![
                    Field::choice("Format", "CSV", &["CSV", "JSON", "body file"], "CSV has the columns Timesketch reads (message, datetime, timestamp_desc) and opens in a spreadsheet. JSON has everything. The body file lists every file's times for mactime(1) of The Sleuth Kit"),
                    Field::new("Directory", crate::report::default_dir(), "where to write it; in a case, not on the machine you examine"),
                ],
            },
            (TIME, KeyCode::Enter) => match self.index().and_then(|i| self.line.events.get(i)) {
                Some(e) => self.event(e),
                None => Act::None,
            },
            (COMMANDS, KeyCode::Char('o')) => {
                self.all_commands = !self.all_commands;
                self.rebuild();
                Act::None
            }
            (COMMANDS, KeyCode::Enter) => {
                let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                if let Some((p, l, w)) = key.strip_prefix('n').and_then(|i| i.parse::<usize>().ok()).and_then(|i| self.notes.get(i)) {
                    return Act::Detail(p.clone(), vec![kv("File", p.clone(), FG), kv("What", w.clone(), color(*l)), Line::from(""), Line::from("A history can be switched off or cleared by its owner at any time. The audit log (Security › auditd) records commands where nobody but root can change them.")]);
                }
                let Some((i, c)) = key.strip_prefix('c').and_then(|i| i.parse::<usize>().ok()).and_then(|i| self.commands.get(i).map(|c| (i, c))) else { return Act::None };
                let mut l = vec![kv("Command", c.text.clone(), color(c.level)), kv("Account", c.user.clone(), FG), kv("When", if c.at > 0 { crate::util::fmt_stamp(c.at) } else { "the shell didn't note it (bash does with HISTTIMEFORMAT set)".into() }, FG), kv("Written in", if c.line > 0 { format!("{}, line {}", c.file, c.line) } else { c.file.clone() }, FG)];
                if !c.why.is_empty() {
                    l.extend([Line::from(""), Line::from(Span::styled(format!("Worth a look: {}.", crate::app::sentence(&c.why)), fg(color(c.level))))]);
                }
                l.extend([Line::from(""), heading("Around it")]);
                for (j, o) in self.commands.iter().enumerate().skip(i.saturating_sub(8)).take(17).filter(|(_, o)| o.file == c.file) {
                    l.push(Line::from(vec![Span::styled(if j == i { "  ▸ " } else { "    " }, bold(ACCENT)), Span::styled(o.text.clone(), fg(if j == i { FG } else { MUTED }))]));
                }
                Act::Detail(crate::util::ellipsize(&c.text, 60), l)
            }
            (FILES, KeyCode::Enter) => match self.table.selected().map(|r| r.key.clone()) {
                Some(p) => examine(&p, sh),
                None => Act::None,
            },
            (FILES, KeyCode::Char('f')) => Act::Input { title: "Examine a file", prompt: "The file to examine: its whole path".into(), initial: String::new(), tag: "examine" },
            (INDICATORS, KeyCode::Char('n')) => {
                if self.sweep_job.busy() {
                    return Act::warn("still looking for the last ones");
                }
                Act::Form {
                    title: "Look for indicators".into(),
                    tag: "sweep",
                    fields: vec![
                        Field { multiline: true, ..Field::new("Text", "", "paste a report, a ticket or a list: checksums (MD5, SHA-1, SHA-256), addresses, networks, domains, URLs, paths and file names are picked out of it, also written as hxxp://evil[.]example") },
                        Field::new("Or a file", "", "the path of a file that holds them"),
                    ],
                }
            }
            (INDICATORS, KeyCode::Enter) => match self.index().and_then(|i| self.sweep.matches.get(i)) {
                Some(m) => Act::Detail(m.indicator.value.clone(), vec![
                    kv("Indicator", m.indicator.value.clone(), color(m.level)), kv("Kind", m.indicator.kind.label(), FG), kv("Found in", m.place.clone(), FG), kv("Text", m.what.clone(), FG), Line::from(""),
                    Line::from(match m.level { Level::Alert => "This machine has it, runs it or talks to it. Collect the evidence before you touch anything.", _ => "It is only mentioned here, in a log or by its name, or a package installed it: that can be somebody else's attempt, another file of the same name, or software that belongs here. Look at the lines around it, or at who installed the package." }),
                ]),
                None => Act::None,
            },
            (EVIDENCE, KeyCode::Char('n')) => {
                if !sh.is_root {
                    return Act::warn("collecting evidence needs root");
                }
                Act::Form {
                    title: "Collect evidence".into(),
                    tag: "collect",
                    fields: vec![
                        Field::new("Case", "", "the number of the case or ticket; it goes into the archive"),
                        Field::new("Collected by", if crate::util::actor() == "uid 0" { "root".into() } else { crate::util::actor() }, "who answers for this copy (the chain of custody starts here)"),
                        Field::new("Why", "", "in a line: what was noticed, and when"),
                        Field::new("Directory", evidence::DIR, "where the archive goes. Better on another disk or a share than on the machine itself: writing here can overwrite deleted files, and an intruder can read it"),
                        Field::check("Logs and files", true, "also logs, /etc, start-up entries, temporary files and shell histories, which are copied as they are and can hold a password somebody typed. Without them only what a restart would erase: processes, connections, the kernel's state"),
                        Field::check("Secrets", false, "also password files, private keys and the programs' environments. Leave them out unless the case needs them: then whoever gets the archive gets the passwords. What is left out is listed"),
                    ],
                }
            }
            (EVIDENCE, KeyCode::Enter) => match self.table.selected().map(|r| r.key.clone()) {
                Some(p) => check(p),
                None => Act::None,
            },
            (EVIDENCE, KeyCode::Char('f')) => Act::Input { title: "Check an archive", prompt: "The archive to check: its whole path".into(), initial: String::new(), tag: "check" },
            (_, KeyCode::Char('r')) => {
                self.load(sh);
                self.rebuild();
                Act::work("reading again")
            }
            _ => Act::None,
        }
    }

    fn input(&mut self, tag: &str, value: String, sh: &Shared) -> Act {
        let p = value.trim().to_string();
        if !p.starts_with('/') {
            return Act::warn("a whole path, please: it starts with /");
        }
        match tag {
            "examine" => examine(&p, sh),
            "check" => check(p),
            _ => Act::None,
        }
    }

    fn form(&mut self, tag: &str, v: Vec<String>, sh: &Shared) -> Result<Act, String> {
        let get = |i: usize| v.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
        match tag {
            "window" => {
                if let Some((_, n)) = WINDOWS.iter().find(|(w, _)| *w == get(0)) {
                    (self.last, self.span) = (Some(*n), (0, 0));
                } else {
                    let now = crate::util::now_epoch() as i64;
                    let at = |i: usize, n: &str| timeline::moment(&get(i), now).ok_or(format!("{n}: a time such as 2026-12-24 10:00, or 6h for six hours ago"));
                    let (a, b) = (at(1, "From")?, at(2, "To")?);
                    if a >= b {
                        return Err("From has to be before To".into());
                    }
                    (self.last, self.span) = (None, (a, b));
                }
                self.before = None;
                self.read_line(sh);
                Ok(Act::work("reading the new window"))
            }
            "export" => {
                let (what, dir, line, fam) = (get(0), get(1), self.line.clone(), sh.distro.family);
                if sh.dry_run {
                    return Ok(Act::info(format!("dry run: the file would be written to {dir}")));
                }
                let into = dir.clone();
                Ok(Act::write("Exporting the time line", &into, move || {
                    let (name, ext, text) = match what.as_str() {
                        "JSON" => ("timeline", "json", serde_json::to_string_pretty(&line).map_err(|e| e.to_string())?),
                        "CSV" => ("timeline", "csv", timeline::csv(&line)),
                        _ => ("bodyfile", "txt", timeline::bodyfile_of(&Ctx::system(fam).root).0),
                    };
                    crate::report::save_as(&dir, name, ext, &text).map(|p| format!("written to {p}"))
                }))
            }
            "sweep" => {
                let mut text = v.first().cloned().unwrap_or_default();
                let p = get(1);
                let mut source = Vec::new();
                if !p.is_empty() {
                    source = crate::fsys::read_file(std::path::Path::new(&p)).map_err(|e| crate::util::unreadable(&p, &e))?;
                    text.push('\n');
                    text.push_str(&String::from_utf8_lossy(&source));
                }
                self.look_for(&text, source, sh)
            }
            "collect" => {
                let o = Order { case: get(0), examiner: get(1), note: get(2), dir: get(3), files: get(4) == "yes", secrets: get(5) == "yes" };
                if sh.dry_run {
                    return Ok(Act::info(format!("dry run: the evidence would be collected into {}", o.dir)));
                }
                if !std::path::Path::new(&o.dir).is_dir() && o.dir != evidence::DIR {
                    return Err(format!("{} isn't a directory: mount the disk or make it first", o.dir));
                }
                let fam = sh.distro.family;
                Ok(Act::Lookup {
                    title: "Collecting the evidence".into(),
                    note: "copying what disappears first, then logs and files, into one archive; nothing else is written",
                    job: Box::new(move || {
                        crate::progress::writing();
                        let d = evidence::collect(&Ctx::system(fam), &o, &crate::progress::say)?;
                        // cancelled after its last look at that: the archive goes, and its checksum
                        crate::progress::wrote(d.archive.as_str());
                        crate::progress::wrote(format!("{}.sha256", d.archive));
                        let mut l = vec![Line::from(Span::styled("Collected. Write this checksum down somewhere else: it is what proves later that the archive wasn't changed.", fg(GREEN))), Line::from(""), kv("Archive", d.archive.clone(), FG), kv("SHA-256", d.sha256.clone(), bold_color()), kv("Size", fmt_bytes(d.bytes), FG), kv("Members", d.members.to_string(), FG), kv("Took", crate::util::fmt_duration(d.seconds), FG)];
                        l.push(Line::from(""));
                        l.push(heading("Not collected"));
                        if d.missed.is_empty() {
                            l.push(Line::from("  Nothing was left out."));
                        }
                        l.extend(d.missed.iter().take(200).map(|(w, why)| Line::from(vec![Span::styled(format!("  {}  ", sanitize(w)), fg(FG)), Span::styled(why.clone(), fg(MUTED))])));
                        if d.missed.len() > 200 {
                            l.push(Line::from(format!("  and {} more: not-collected.tsv in the archive has them all.", d.missed.len() - 200)));
                        }
                        l.push(Line::from(""));
                        l.push(Line::from("It is readable by root only. Copy it to a machine you trust, check it there (`sha256sum -c`), and work on a copy. RFC 3227, SP 800-86."));
                        Ok(("Evidence collected".into(), l))
                    }),
                })
            }
            _ => Ok(Act::None),
        }
    }

    fn page_text(&mut self) -> Option<String> {
        None
    }
}

/// The colour of the one value that has to be written down.
fn bold_color() -> Color {
    YELLOW
}

/// Check an archive in the background, then show what came of it.
fn check(p: String) -> Act {
    Act::read(format!("Checking {p}"), move || { let c = evidence::verify(&p)?; Ok((format!("Archive: {}", p.rsplit('/').next().unwrap_or(&p)), checked_lines(&p, &c))) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Neither the export of the time line nor a collection writes anything in a dry run, which says so instead.
    #[test]
    fn a_dry_run_writes_no_export() {
        let sh = |dry_run| Shared { distro: crate::distro::detect(), is_root: true, dry_run, summary: Default::default(), notice: None };
        let dir = std::env::temp_dir().join(format!("ctrlpanel-export-dry-{}", std::process::id())).to_string_lossy().into_owned();
        let mut v = Investigate::default();
        for (tag, values) in [("export", vec!["body file".to_string(), dir.clone()]), ("export", vec!["CSV".into(), dir.clone()]), ("collect", vec![String::new(), String::new(), String::new(), dir.clone(), "yes".into(), "no".into()])] {
            let Ok(Act::Status(said, _)) = v.form(tag, values, &sh(true)) else { panic!("{tag}: it would write") };
            assert!(said.starts_with("dry run:") && said.contains(&dir), "{said}");
        }
        assert!(matches!(v.form("export", vec!["CSV".into(), dir], &sh(false)), Ok(Act::Background { .. })));
    }
}
