// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Where logs go and what is logged: the journal and the syslog daemon, every log file with
//! what writes it, the routing and audit rules in words, and which programs log. It shows no
//! log lines (Services and Startup show a unit's recent entries with l).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

use crate::app::{Act, Loader, Shared, View};
use crate::security::Ctx;
use crate::app::Field;
use crate::sys::logfwd::{self, Proto};
use crate::sys::logging::{self, Kind, Report, Source};
use crate::ui::*;
use crate::util::{fmt_bytes, fmt_duration, now_epoch};

/// The tabs.
const SUBS: [&str; 7] = ["Overview", "Files", "Rules", "Sources", "Journal", "Crashes", "Forwarding"];
/// The tab indexes.
const OVERVIEW: usize = 0;
/// The log files.
const FILES: usize = 1;
/// The routing and audit rules.
const RULES: usize = 2;
/// The programs that log.
const SOURCES: usize = 3;
/// The journal, queried.
const JOURNAL: usize = 4;
/// Programs that crashed (systemd-coredump).
const CRASHES: usize = 5;
/// What sends logs off the machine, and forwards to add.
const FORWARDING: usize = 6;

/// The Logs section.
#[derive(Default)]
pub struct Logs {
    /// The tab shown.
    sub: usize,
    /// The current tab's table.
    table: TableView,
    /// The overview.
    text: TextPane,
    /// Reads the configuration and the files in the background.
    loader: Loader<Report>,
    /// The latest report.
    report: Option<Report>,
    /// Counts the journal's sources in the background.
    src_loader: Loader<Result<Vec<Source>, String>>,
    /// The latest sources, or why they couldn't be read.
    sources: Option<Result<Vec<Source>, String>>,
    /// The Journal tab.
    journal: crate::views::journal::Journal,
    /// The crashes, or why they can't be listed.
    crashes: Option<Result<Vec<crate::sys::diag::Crash>, String>>,
    /// Reads them in the background: coredumpctl searches the journal, which grows with the
    /// system, and on the UI thread the tab waited for it.
    crash_loader: Loader<Result<Vec<crate::sys::diag::Crash>, String>>,
    /// Reads what forwards logs, in the background.
    fwd_loader: Loader<logfwd::State>,
    /// What forwards logs.
    fwd: Option<logfwd::State>,
}

/// A syslog priority's name and color.
fn prio_style(p: u8) -> (&'static str, Color) {
    let c = match p {
        0..=3 => RED,
        4 => YELLOW,
        5 => CYAN,
        6 => FG,
        _ => DIM,
    };
    (logging::priority_name(p), c)
}

/// Open a configuration file in the editor (an empty one if it doesn't exist yet).
fn edit(path: &str) -> Act {
    let exists = crate::fsys::Root::default().exists(path);
    Act::Edit { path: path.to_string(), initial: if exists { None } else { Some(String::new()) } }
}

/// "5m ago" from a time in seconds since the epoch.
fn ago(t: u64) -> String {
    match now_epoch().saturating_sub(t) {
        _ if t == 0 => "-".into(),
        0..60 => "now".into(),
        d => format!("{} ago", fmt_duration(d)),
    }
}

impl Logs {
    /// Read everything again.
    fn load(&mut self, sh: &Shared) {
        let fam = sh.distro.family;
        self.loader.start(move || logging::collect(&Ctx::system(fam)));
    }

    /// Read what forwards logs.
    fn load_fwd(&mut self, sh: &Shared) {
        let fam = sh.distro.family;
        self.fwd_loader.start(move || logfwd::read(&Ctx::system(fam)));
    }

    /// The Forwarding table from what was read.
    fn fwd_rows(&mut self) {
        let Some(st) = &self.fwd else { return };
        let rows = st
            .forwards
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let mut r = TRow::new(i.to_string(), vec![f.via.clone(), f.target.clone(), f.how.clone(), f.place.clone(), if f.ours { "yes".into() } else { "-".into() }]).color(1, CYAN).color(3, DIM);
                if f.how.contains("not running") {
                    r = r.color(2, YELLOW);
                }
                if f.ours {
                    r = r.color(4, GREEN);
                }
                r
            })
            .collect();
        self.table.set_rows(rows);
    }

    /// The selected forward.
    fn sel_fwd(&self) -> Option<&logfwd::Forward> {
        let i: usize = self.table.selected()?.key.parse().ok()?;
        self.fwd.as_ref()?.forwards.get(i)
    }

    /// Forwarding's keys: a add, u upload, x remove, e edit, t test, Enter details.
    fn fwd_key(&mut self, k: KeyEvent) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        let Some(st) = &self.fwd else { return Act::None };
        match k.code {
            KeyCode::Char('a') => Act::Form {
                title: " Send logs to a collector (rsyslog) ".into(),
                tag: "logfwd-add",
                fields: vec![
                    Field::new("Collector", "", "its host name or IP address"),
                    Field::choice("Protocol", "tcp", &["tcp", "tls", "udp"], "TCP and TLS queue on disk while the collector is down; UDP is sent or lost; TLS encrypts and checks the collector's certificate"),
                    Field::new("Port", "", "empty: 514, or 6514 for TLS"),
                    Field { show_if: Some((1, "tls".into())), ..Field::new("CA file", "", "the PEM certificate that signed the collector's (its name must be the collector's)") },
                ],
            },
            KeyCode::Char('u') => Act::Form {
                title: " Upload the journal (systemd-journal-upload) ".into(),
                tag: "logfwd-upload",
                fields: vec![
                    Field::new("URL", "", "http://HOST:19532 or https://HOST:19532, where systemd-journal-remote listens"),
                    Field::new("Client key", "", "https only: this machine's private key (PEM), readable by the service"),
                    Field::new("Client certificate", "", "https only: this machine's certificate (PEM)"),
                    Field::new("CA file", "", "https only: the CA that signed the collector's certificate"),
                ],
            },
            KeyCode::Char('x') | KeyCode::Delete => match self.sel_fwd() {
                None => Act::info("select a forward to remove"),
                Some(f) if f.via == "journal-upload" => Act::plan(logfwd::upload_off_plan(st)),
                Some(f) => Act::plan(logfwd::remove_plan(st, &f.target)),
            },
            KeyCode::Char('e') => match self.sel_fwd() {
                Some(f) if !f.file.is_empty() => edit(&f.file),
                Some(_) => Act::info("an agent's own configuration: see its documentation"),
                None => Act::None,
            },
            KeyCode::Char('t') => match logfwd::send_test() {
                Ok(m) => Act::info(format!("logged \"{m}\": look for it on the collector")),
                Err(e) => Act::warn(e),
            },
            KeyCode::Enter => match self.sel_fwd() {
                Some(f) => Act::Detail(
                    format!("{} → {}", f.via, f.target),
                    vec![kv("Sent by", f.via.clone(), FG), kv("To", f.target.clone(), CYAN), kv("How", f.how.clone(), FG), kv("Set in", f.place.clone(), DIM), kv("Set up by", if f.ours { "ctrlpanel (x removes it)" } else { "not ctrlpanel: edit it where it is set" }, if f.ours { GREEN } else { MUTED })],
                ),
                None => Act::None,
            },
            _ => Act::None,
        }
    }

    /// Count the journal's sources (after a report, whose rules say where entries go).
    fn load_sources(&mut self, sh: &Shared) {
        let Some(r) = &self.report else { return };
        let (rules, gets) = (r.rules.clone(), r.syslog_gets_journal);
        let fam = sh.distro.family;
        self.src_loader.start(move || logging::sources(&Ctx::system(fam), &rules, gets));
    }

    /// Refill the current tab from the report.
    fn rebuild(&mut self) {
        let Some(r) = &self.report else { return };
        match self.sub {
            OVERVIEW => self.text.set(overview(r)),
            FILES => {
                let rows = r
                    .files
                    .iter()
                    .map(|f| {
                        let rot = if f.rotated > 0 { f.rotated.to_string() } else { "-".into() };
                        let size = if f.size == 0 && f.modified == 0 && f.path != "/var/log/journal" { "missing".to_string() } else { fmt_bytes(f.size) };
                        let mut row = TRow::new(f.path.clone(), vec![f.path.clone(), size, rot, ago(f.modified), f.writers.join("; "), f.open_by.join(", "), f.what.clone()]).search(f.rotation.clone());
                        if f.writers.is_empty() {
                            row = row.color(4, DIM);
                        }
                        if !f.open_by.is_empty() {
                            row = row.color(5, GREEN);
                        }
                        row.color(0, CYAN)
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            RULES => {
                let rows = r
                    .rules
                    .iter()
                    .enumerate()
                    .map(|(i, x)| {
                        let c = match x.dest.kind {
                            Kind::Remote => YELLOW,
                            Kind::Discard => DIM,
                            _ => FG,
                        };
                        TRow::new(i.to_string(), vec![x.source.clone(), x.meaning.clone(), x.dest.label(), x.filter.clone(), x.place.clone()]).color(2, c).color(3, MUTED).color(4, DIM)
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            _ => {
                let rows = match &self.sources {
                    Some(Ok(v)) => v
                        .iter()
                        .map(|s| {
                            let (w, c) = prio_style(s.worst);
                            let dests = if s.dests.is_empty() { "journal only".to_string() } else { format!("journal, {}", s.dests.join(", ")) };
                            TRow::new(s.ident.clone(), vec![s.ident.clone(), s.unit.clone(), s.count.to_string(), w.to_string(), ago(s.last / 1_000_000), s.transport.clone(), dests]).color(3, c).color(0, CYAN)
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                self.table.set_rows(rows);
            }
        }
    }

    /// The Overview's files: j journald.conf, s the syslog daemon's main file, a auditd.conf, r
    /// logrotate.conf; None when that program isn't there.
    fn overview_file(&self, c: char) -> Option<String> {
        let r = self.report.as_ref()?;
        match c {
            'j' => Some("/etc/systemd/journald.conf".into()),
            's' => r.syslog_files.first().cloned(),
            'a' => r.audit.installed.then(|| "/etc/audit/auditd.conf".into()),
            'r' => (!r.rotations.is_empty() || r.rotate_how != "logrotate isn't installed").then(|| "/etc/logrotate.conf".into()),
            _ => None,
        }
    }

    /// The file behind the selected row: a rule's file; for a log file, the file of the first
    /// rule that writes it, else its logrotate block's file.
    fn selected_file(&self) -> Option<String> {
        let (r, sel) = (self.report.as_ref()?, self.table.selected()?);
        match self.sub {
            RULES => sel.key.parse::<usize>().ok().and_then(|i| r.rules.get(i)).map(|x| x.file.clone()).filter(|f| !f.is_empty()),
            FILES => r
                .rules
                .iter()
                .find(|x| x.dest.kind == Kind::File && x.dest.target == sel.key && !x.file.is_empty())
                .map(|x| x.file.clone())
                .or_else(|| r.rotations.iter().find(|b| b.covers(&sel.key)).and_then(|b| b.place.rsplit_once(':').map(|(f, _)| f.to_string()))),
            _ => None,
        }
    }

    /// The selected row's details.
    fn detail(&self) -> Act {
        let (Some(r), Some(sel)) = (&self.report, self.table.selected()) else { return Act::None };
        match self.sub {
            FILES => {
                let Some(f) = r.files.iter().find(|f| f.path == sel.key) else { return Act::None };
                let mut l = vec![
                    kv("File", f.path.clone(), CYAN),
                    kv("Size", fmt_bytes(f.size), FG),
                    kv("Last write", ago(f.modified), FG),
                    kv("Rotated", if f.rotated > 0 { format!("{} older copies, {}", f.rotated, fmt_bytes(f.rotated_size)) } else { "none next to it".into() }, FG),
                    kv("Rotation", if f.rotation.is_empty() { "nothing rotates it".into() } else { f.rotation.clone() }, FG),
                    kv("Open by", if f.open_by.is_empty() { if r.saw_all_processes { "no process right now".into() } else { "no process of yours (root sees all)".into() } } else { f.open_by.join(", ") }, GREEN),
                    Line::from(""),
                    heading("What goes in"),
                ];
                l.push(Line::from(Span::styled(if f.what.is_empty() { "unknown: no rule or known program writes it".into() } else { f.what.clone() }, fg(FG))));
                let writes: Vec<&logging::Rule> = r.rules.iter().filter(|x| x.dest.kind == Kind::File && x.dest.target == f.path).collect();
                if !writes.is_empty() {
                    l.push(Line::from(""));
                    l.push(heading("Rules that write here"));
                    for x in writes {
                        l.push(kvw(&x.source, format!("{}  ({})", x.filter, x.place), 12, FG));
                    }
                }
                if let Some(b) = r.rotations.iter().find(|b| b.covers(&f.path)) {
                    l.push(Line::from(""));
                    l.push(heading("logrotate"));
                    l.push(kvw("Block", format!("{} ({})", b.patterns.join(" "), b.place), 12, FG));
                }
                Act::Detail(f.path.clone(), l)
            }
            RULES => {
                let Some(x) = sel.key.parse::<usize>().ok().and_then(|i| r.rules.get(i)) else { return Act::None };
                let l = vec![kv("From", x.source.clone(), FG), kv("Messages", x.meaning.clone(), FG), kv("Filter", x.filter.clone(), MUTED), kv("Goes to", x.dest.label(), CYAN), kv("Written in", x.place.clone(), DIM)];
                Act::Detail("Rule".into(), l)
            }
            SOURCES => {
                let Some(Ok(v)) = &self.sources else { return Act::None };
                let Some(s) = v.iter().find(|s| s.ident == sel.key) else { return Act::None };
                let (w, c) = prio_style(s.worst);
                let mut l = vec![
                    kv("Program", s.ident.clone(), CYAN),
                    kv("Unit", s.unit.clone(), FG),
                    kv("How", s.transport.clone(), FG),
                    kv("Entries", format!("{} of the newest {} in this boot", s.count, logging::SAMPLE), FG),
                    kv("Worst", w, c),
                    kv("Newest", ago(s.last / 1_000_000), FG),
                    Line::from(""),
                    heading("Facilities and priorities seen"),
                ];
                for (f, p) in &s.seen {
                    l.push(Line::from(Span::styled(format!("  {}.{}", logging::facility_name(*f), logging::priority_name(*p)), fg(FG))));
                }
                l.push(Line::from(""));
                l.push(heading("Goes to"));
                l.push(Line::from(Span::styled("  the journal", fg(FG))));
                for d in &s.dests {
                    l.push(Line::from(Span::styled(format!("  {d}"), fg(FG))));
                }
                if !r.syslog_gets_journal && r.syslog != "none" {
                    l.push(Line::from(Span::styled(format!("  ({} doesn't receive the journal: {})", r.syslog, r.syslog_input), fg(MUTED))));
                }
                Act::Detail(s.ident.clone(), l)
            }
            _ => Act::None,
        }
    }
}

/// The overview: what collects logs, where they are kept, what is forwarded, what decides
/// what is recorded.
fn overview(r: &Report) -> Vec<Line<'static>> {
    let yn = |b: Option<bool>| match b {
        Some(true) => ("running", GREEN),
        Some(false) => ("not running", YELLOW),
        None => ("unknown", MUTED),
    };
    // KEY  VALUE  set in FILE | default  what it does
    let setting = |s: &logging::Setting| {
        let from = if s.from.starts_with("default") || s.from.is_empty() { "default".to_string() } else { format!("set in {}", s.from.rsplit('/').next().unwrap_or(&s.from)) };
        Line::from(vec![
            Span::styled(format!("  {:<20}", s.key), fg(MUTED)),
            Span::styled(format!("{:<24} ", s.value), bold(FG)),
            Span::styled(format!("{from:<22} "), fg(if from == "default" { DIM } else { ACCENT })),
            Span::styled(s.meaning.clone(), fg(MUTED)),
        ])
    };
    let mut l = vec![heading("Journal (systemd-journald)")];
    let (st, c) = yn(r.journal.running);
    l.push(kv("  State", st, c));
    l.push(kv("  Storage", r.journal.storage.clone(), if r.journal.storage.starts_with("persistent") { GREEN } else { YELLOW }));
    l.push(kv("  Files", format!("{} journal files, {} in {}", r.journal.files, fmt_bytes(r.journal.size), if r.journal.dirs.is_empty() { "-".into() } else { r.journal.dirs.join(", ") }), FG));
    if let Some(u) = &r.journal.upload {
        l.push(kv("  Uploads to", u.clone(), YELLOW));
    }
    l.push(Line::from(""));
    l.extend(r.journal.settings.iter().map(setting));
    l.push(Line::from(""));
    l.push(heading("Syslog daemon"));
    if r.syslog == "none" {
        l.push(Line::from(Span::styled("  none installed: the journal is the only system log", fg(FG))));
    } else {
        l.push(kv("  Daemon", format!("{} ({})", r.syslog, if r.syslog_running { "running" } else { "not running" }), if r.syslog_running { GREEN } else { YELLOW }));
        l.push(kv("  Gets the journal", r.syslog_input.clone(), if r.syslog_gets_journal { FG } else { YELLOW }));
        l.push(kv("  Config", r.syslog_files.join(", "), FG));
        let files = r.rules.iter().filter(|x| x.source == r.syslog && x.dest.kind == Kind::File).count();
        l.push(kv("  Rules", format!("{} rules, {} of them write files (Rules tab)", r.rules.iter().filter(|x| x.source == r.syslog).count(), files), FG));
        if !r.receives_remote.is_empty() {
            l.push(kv("  Listens", format!("accepts other hosts' logs: {}", r.receives_remote.join(", ")), YELLOW));
        }
    }
    let remote: Vec<String> = r.rules.iter().filter(|x| x.dest.kind == Kind::Remote).map(|x| format!("{} ({}: {})", x.dest.label(), x.source, x.meaning)).collect();
    l.push(kv("  Sent off-host", if remote.is_empty() { "nothing: logs stay on this machine".into() } else { remote.join("; ") }, if remote.is_empty() { YELLOW } else { GREEN }));
    l.push(Line::from(""));
    l.push(heading("Audit (auditd)"));
    if !r.audit.installed {
        l.push(Line::from(Span::styled("  not installed: no audit trail of file access, commands or logins beyond the journal", fg(YELLOW))));
    } else {
        let (st, c) = yn(r.audit.running);
        l.push(kv("  State", st, c));
        l.push(kv("  Log", r.audit.log_file.clone(), FG));
        l.push(kv("  Rules", format!("{} ({})", r.audit.rules.len(), if r.audit.rules_from.is_empty() { "none found" } else { &r.audit.rules_from }), if r.audit.rules.is_empty() { YELLOW } else { FG }));
        l.extend(r.audit.settings.iter().map(setting));
    }
    l.push(Line::from(""));
    l.push(heading("Rotation (logrotate)"));
    l.push(kv("  Runs", r.rotate_how.clone(), FG));
    l.push(kv("  Blocks", format!("{} (each file's rotation is in the Files tab)", r.rotations.len()), FG));
    if !r.saw_all_processes {
        l.push(Line::from(""));
        l.push(Line::from(Span::styled("Run as root to see every process's open log files and the audit rules loaded in the kernel.", fg(YELLOW))));
    }
    l
}

impl View for Logs {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Logs"
    }

    fn busy(&self) -> bool {
        self.loader.busy() || self.journal.busy()
    }

    /// Read the configuration and the files.
    fn activate(&mut self, sh: &Shared) {
        self.load(sh);
        if self.sub == FORWARDING {
            self.load_fwd(sh);
        }
    }

    /// Take in a finished report (and start counting sources when that tab is shown).
    fn poll(&mut self, sh: &Shared) {
        self.journal.poll();
        if let Some(r) = self.crash_loader.poll() {
            if let Ok(v) = &r {
                let rows = v.iter().map(|c| TRow::new(c.pid.clone(), vec![c.time.clone(), c.exe.clone(), c.pid.clone(), c.uid.clone(), c.signal.clone(), c.corefile.clone(), c.size.clone()]).color(4, RED).color(5, if c.corefile == "present" { FG } else { DIM })).collect();
                self.table.set_rows(rows);
            }
            self.crashes = Some(r);
        }
        if let Some(r) = self.loader.poll() {
            self.report = Some(r);
            if self.sub == SOURCES {
                self.load_sources(sh);
            }
            self.rebuild();
        }
        if let Some(st) = self.fwd_loader.poll() {
            self.fwd = Some(st);
            if self.sub == FORWARDING {
                self.fwd_rows();
            }
        }
        if let Some(s) = self.src_loader.poll() {
            self.sources = Some(s);
            if self.sub == SOURCES {
                self.rebuild();
            }
        }
    }

    /// The current tab.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        if self.sub == JOURNAL {
            self.journal.draw(f, area);
            return;
        }
        if self.sub == FORWARDING {
            match &self.fwd {
                None => placeholder(f, area, "Forwarding", &format!("{} reading what sends logs off this machine…", spinner()), MUTED),
                Some(st) if st.forwards.is_empty() => placeholder(f, area, &format!("Forwarding · {}", logfwd::summary(st)), "logs stay on this machine: nothing sends them anywhere. a sends a copy to a collector with rsyslog; u uploads the journal", YELLOW),
                Some(st) => {
                    let title = format!("Forwarding · {}", logfwd::summary(st));
                    self.table.render(f, area, &title, &["SENT BY", "TO", "HOW", "SET IN", "PANEL'S"], &[Constraint::Length(16), Constraint::Length(30), Constraint::Min(30), Constraint::Length(44), Constraint::Length(8)], true);
                }
            }
            return;
        }
        if self.sub == CRASHES {
            match &self.crashes {
                None => placeholder(f, area, "Crashes", "reading coredumpctl…", MUTED),
                Some(Err(e)) => placeholder(f, area, "Crashes", e, MUTED),
                Some(Ok(v)) if v.is_empty() => placeholder(f, area, "Crashes", "no program has crashed with a core dump (coredumpctl list is empty)", GREEN),
                Some(Ok(_)) => self.table.render(f, area, "Crashes: programs that dumped core, newest first (Enter: coredumpctl info)", &["TIME", "PROGRAM", "PID", "UID", "SIGNAL", "CORE", "SIZE"], &[Constraint::Length(28), Constraint::Min(24), Constraint::Length(8), Constraint::Length(6), Constraint::Length(8), Constraint::Length(10), Constraint::Length(8)], true),
            }
            return;
        }
        let busy = if self.loader.busy() || self.src_loader.busy() { format!(" {}", spinner()) } else { String::new() };
        if self.report.is_none() {
            placeholder(f, area, "Logs", &format!("{} reading the logging configuration…", spinner()), MUTED);
            return;
        }
        match self.sub {
            OVERVIEW => self.text.render(f, area, &format!("Where logs go{busy}"), true),
            FILES => self.table.render(
                f,
                area,
                &format!("Log files{busy}"),
                &["FILE", "SIZE", "OLD", "WRITTEN", "WRITTEN BY", "OPEN BY", "WHAT GOES IN (Enter: rotation, rules)"],
                &[Constraint::Length(34), Constraint::Length(9), Constraint::Length(3), Constraint::Length(10), Constraint::Length(24), Constraint::Length(18), Constraint::Min(20)],
                true,
            ),
            RULES => self.table.render(
                f,
                area,
                &format!("What is logged where{busy}"),
                &["FROM", "MESSAGES", "GOES TO", "FILTER", "WRITTEN IN"],
                &[Constraint::Length(10), Constraint::Min(30), Constraint::Length(36), Constraint::Length(28), Constraint::Length(30)],
                true,
            ),
            _ => match &self.sources {
                Some(Err(e)) => placeholder(f, area, "Programs that log", e, YELLOW),
                None => placeholder(f, area, "Programs that log", &format!("{} counting the journal's sources…", spinner()), MUTED),
                Some(Ok(v)) if v.is_empty() => placeholder(f, area, "Programs that log", "the journal has no entries for this boot", MUTED),
                Some(Ok(_)) => self.table.render(
                    f,
                    area,
                    &format!("Programs that log (newest {} entries of this boot){busy}", logging::SAMPLE),
                    &["PROGRAM", "UNIT", "ENTRIES", "WORST", "LATEST", "HOW", "GOES TO"],
                    &[Constraint::Length(22), Constraint::Length(28), Constraint::Length(8), Constraint::Length(8), Constraint::Length(10), Constraint::Length(8), Constraint::Min(20)],
                    true,
                ),
            },
        }
    }

    /// Enter: details of the selected file, rule or program.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        if self.sub == JOURNAL {
            return self.journal.key(k);
        }
        if self.sub == FORWARDING {
            return self.fwd_key(k);
        }
        if self.sub == CRASHES {
            if self.table.nav(k.code) {
                return Act::None;
            }
            if k.code == KeyCode::Enter
                && let Some(pid) = self.table.selected().map(|r| r.key.clone()).filter(|p| p.chars().all(|c| c.is_ascii_digit()))
            {
                return Act::read(format!("Reading the crash of process {pid}"), move || {
                    let o = crate::util::run(&["coredumpctl", "info", "--no-pager", &pid]);
                    let lines: Vec<String> = o.out.lines().map(crate::util::sanitize).collect();
                    Ok((format!("Crash of process {pid}"), crate::views::plain(&lines, FG)))
                });
            }
            return Act::None;
        }
        if self.sub == OVERVIEW {
            if let KeyCode::Char(c @ ('j' | 's' | 'a' | 'r')) = k.code {
                return self.overview_file(c).map_or_else(|| Act::info("that program isn't installed here"), |p| edit(&p));
            }
            self.text.nav(k.code);
            return Act::None;
        }
        if self.table.nav(k.code) {
            return Act::None;
        }
        match k.code {
            KeyCode::Enter => self.detail(),
            KeyCode::Char('e') => match self.selected_file() {
                Some(p) => edit(&p),
                None => Act::info("no configuration file is known for this row"),
            },
            _ => Act::None,
        }
    }

    /// The editor closed: write the file, check it with its program's own checker, reload.
    fn edited(&mut self, path: &str, content: String, existed: bool, _sh: &Shared) -> Act {
        Act::Confirm(crate::sys::confedit::plan(path, &content, existed))
    }

    /// Buttons: in Overview, the main configuration files; in Files and Rules, the file behind
    /// the selected row.
    fn chips(&self) -> Vec<Chip> {
        match self.sub {
            OVERVIEW => {
                let mut v = vec![Chip::button("✎ journald.conf (j)", KeyCode::Char('j'))];
                if self.overview_file('s').is_some() {
                    v.push(Chip::button(format!("✎ {} (s)", self.report.as_ref().map_or("syslog", |r| r.syslog.as_str())), KeyCode::Char('s')));
                }
                if self.overview_file('a').is_some() {
                    v.push(Chip::button("✎ auditd.conf (a)", KeyCode::Char('a')));
                }
                if self.overview_file('r').is_some() {
                    v.push(Chip::button("✎ logrotate.conf (r)", KeyCode::Char('r')));
                }
                v
            }
            RULES => vec![Chip::button("✎ Edit the rule's file (e)", KeyCode::Char('e'))],
            FILES => vec![Chip::button("✎ Edit what writes it (e)", KeyCode::Char('e'))],
            JOURNAL => self.journal.chips(),
            FORWARDING => {
                let mut v = vec![Chip::button("+ Send to a collector (a)", KeyCode::Char('a')), Chip::button("⇪ Upload the journal (u)", KeyCode::Char('u')), Chip::button("✉ Test message (t)", KeyCode::Char('t'))];
                if self.sel_fwd().is_some_and(|f| f.ours) {
                    v.push(Chip::button("✕ Remove (x)", KeyCode::Char('x')));
                }
                if self.sel_fwd().is_some_and(|f| !f.file.is_empty()) {
                    v.push(Chip::button("✎ Edit its file (e)", KeyCode::Char('e')));
                }
                v
            }
            _ => Vec::new(),
        }
    }

    /// The tabs.
    fn tabs(&self) -> &'static [&'static str] {
        &SUBS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.sub
    }

    /// Show tab `i`; Sources counts the journal the first time.
    fn set_tab(&mut self, i: usize, sh: &Shared) -> Act {
        self.sub = i;
        if i == CRASHES {
            self.table = TableView::default();
            // "reading coredumpctl…" until it answers
            self.crashes = None;
            self.crash_loader.start(crate::sys::diag::coredumps);
            return Act::None;
        }
        if i == JOURNAL {
            self.journal.load();
            return Act::None;
        }
        if i == FORWARDING {
            self.table = TableView::default();
            self.fwd_rows();
            if !self.fwd_loader.busy() {
                self.load_fwd(sh);
            }
            return Act::None;
        }
        self.table = TableView::default();
        self.text = TextPane::default();
        if i == SOURCES && self.sources.is_none() && !self.src_loader.busy() {
            self.load_sources(sh);
        }
        self.rebuild();
        Act::None
    }

    /// What the tab is about.
    fn tab_note(&self, sh: &Shared) -> String {
        if self.sub == FORWARDING {
            return "a copy off the machine survives a wiped or broken host: TCP or TLS to a collector, or the journal uploaded".into();
        }
        if self.sub == JOURNAL {
            return if sh.is_root { String::new() } else { "without root: your own entries and, in groups adm or systemd-journal, the system's".into() };
        }
        match (self.sub, &self.report) {
            (_, Some(r)) if !r.saw_all_processes => "run as root to see every process's open files".into(),
            _ => String::new(),
        }
    }

    /// The keys of this section.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            OVERVIEW => vec![("j/s/a/r", "edit journald/edit syslog/edit auditd/edit logrotate"), ("R", "read again")],
            SOURCES => vec![("Enter", "details"), ("R", "read again")],
            JOURNAL => self.journal.hints(),
            CRASHES => vec![("Enter", "coredumpctl info")],
            FORWARDING => vec![("a", "send to a collector"), ("u", "upload the journal"), ("x", "remove the panel's"), ("e", "edit its file"), ("t", "test message"), ("Enter", "details")],
            _ => vec![("Enter", "details"), ("e", "edit its file"), ("R", "read again")],
        }
    }

    /// The current tab's table.
    fn table(&mut self) -> Option<&mut TableView> {
        match self.sub {
            OVERVIEW => None,
            JOURNAL => Some(&mut self.journal.table),
            CRASHES => Some(&mut self.table),
            _ => Some(&mut self.table),
        }
    }

    /// The text pane's every line, where the tab shown isn't a table.
    fn page_text(&mut self) -> Option<String> {
        if self.table().is_some() {
            return None;
        }
        Some(self.text.plain()).filter(|t| !t.trim().is_empty())
    }

    /// The Journal's filters.
    fn form(&mut self, tag: &str, values: Vec<String>, sh: &Shared) -> Result<Act, String> {
        let v = |i: usize| values.get(i).map_or("", |s| s.trim());
        match tag {
            "journal" => self.journal.form(&values),
            "logfwd-add" | "logfwd-upload" => {
                let ctx = Ctx::system(sh.distro.family);
                let st = self.fwd.clone().unwrap_or_else(|| logfwd::read(&ctx));
                let plan = if tag == "logfwd-add" {
                    let port = if v(2).is_empty() { None } else { Some(v(2).parse::<u16>().map_err(|_| "Port: a number from 1 to 65535".to_string())?) };
                    logfwd::add_plan(&ctx, &st, v(0), port, Proto::parse(v(1)).unwrap_or(Proto::Tcp), v(3))?
                } else {
                    logfwd::upload_plan(&ctx, &st, v(0), v(1), v(2), v(3))?
                };
                Ok(Act::Confirm(plan))
            }
            _ => Ok(Act::None),
        }
    }

    /// A change finished: read the configuration again, and the forwards.
    fn applied(&mut self, sh: &Shared) {
        self.load(sh);
        self.load_fwd(sh);
    }
}
