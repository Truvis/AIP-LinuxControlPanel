// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Security › Controls: one row per security control (auditd, AppArmor, SELinux, fail2ban,
//! AIDE) saying whether it is here and doing its job, and a sub-section each for the ones the
//! panel manages here (Security › auditd, fail2ban, AIDE, under Controls in the sidebar):
//! auditd's loaded rules, rule files and the distribution's sample rule sets; fail2ban's jails
//! and banned addresses; AIDE's database, what it watches and a check run now.
//! A control that isn't installed offers its installation. AppArmor and SELinux have
//! sub-sections of their own too (Security › Controls › AppArmor, SELinux): Security shows the
//! profile and policy pages there (views::mac) for the one the kernel enforces.

use std::collections::HashMap;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{Act, Field, Loader};
use crate::distro::Family;
use crate::security::{Ctx, Status};
use crate::sys::auditrules::{self, SampleRule};
use crate::sys::controls::{self, AidePage, AideReport, AuditGroup, AuditPage, F2b, Health, Overview, Tone, Tool};
use crate::ui::*;

/// The pages: the overview and one per managed control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Overview,
    Audit,
    /// AppArmor's and SELinux's pages are Security's (views::mac): they are here for their place.
    AppArmor,
    Selinux,
    Fail2ban,
    Aide,
}

/// The pages in their sidebar order (Security's Controls tab and the ones after it), with their
/// names and the keys that jump to them (A, R, T and W are the panel's own).
pub const PAGES: [(Page, &str, char); 6] = [(Page::Overview, "Overview", 'O'), (Page::Audit, "auditd", 'D'), (Page::AppArmor, "AppArmor", 'P'), (Page::Selinux, "SELinux", 'X'), (Page::Fail2ban, "fail2ban", 'F'), (Page::Aide, "AIDE", 'I')];

/// AppArmor's place in [`PAGES`] (SELinux's is the next).
pub const APPARMOR: usize = 2;

/// Open a control's sub-section as a sidebar click does (Security › Controls › auditd): an
/// action of its own, so the shell doesn't take Enter for "show this row" once it is open.
fn open(page: Page) -> Act {
    let i = PAGES.iter().position(|(p, _, _)| *p == page).unwrap_or(0);
    Act::Open(crate::views::SECURITY, super::security::CONTROLS + i)
}

/// What auditd's page lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum AuditList {
    /// The rules loaded now, grouped by what they record.
    #[default]
    Rules,
    /// Every loaded rule, as auditctl -l prints it.
    Raw,
    /// The files in /etc/audit/rules.d.
    Files,
    /// ctrlpanel's sample sets and the distribution's.
    Samples,
    /// The rules of the default file (sys::auditrules::CUSTOM), each with its comment.
    Mine,
    /// The rules of one sample, to pick some for the default file.
    Pick,
}

/// What AIDE's page lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum AideList {
    /// The selection lines: what it watches and how.
    #[default]
    Watches,
    /// The last check run here: what was added, removed or changed.
    Check,
}

/// A page read in the background.
enum Got {
    Audit(AuditPage),
    F2b(F2b),
    Aide(AidePage),
}

#[derive(Default)]
pub struct ControlsView {
    family: Option<Family>,
    /// The overview rows, once read.
    rows: Vec<Overview>,
    loader: Loader<Vec<Overview>>,
    /// The overview table.
    pub table: TableView,
    page: Page,
    audit: Option<AuditPage>,
    f2b: Option<F2b>,
    aide: Option<AidePage>,
    page_loader: Loader<Got>,
    /// The table of the page shown, when it isn't the overview.
    page_table: TableView,
    audit_list: AuditList,
    aide_list: AideList,
    /// The last `aide --check` run here, and the run in progress.
    aide_report: Option<Result<AideReport, String>>,
    aide_loader: Loader<Result<AideReport, String>>,
    /// The hardening checks' verdicts, by id, from the Checks tab.
    checks: HashMap<String, Status>,
    /// The sample whose rules are being picked, and its rules.
    pick_from: String,
    pick: Vec<SampleRule>,
    /// The rules picked (their places in `pick`).
    picked: std::collections::BTreeSet<usize>,
}

/// The overview's colour for a control's health.
fn health_color(h: Health) -> ratatui::style::Color {
    match h {
        Health::Good => GREEN,
        Health::Partial => YELLOW,
        Health::Missing => RED,
        Health::NotHere => DIM,
    }
}

/// The colour of a summary line.
fn tone_color(t: Tone) -> ratatui::style::Color {
    match t {
        Tone::Good => GREEN,
        Tone::Note => FG,
        Tone::Warn => YELLOW,
        Tone::Bad => RED,
    }
}

/// A row of auditd's grouped list.
fn group_row(i: usize, g: &AuditGroup) -> TRow {
    let (state, c) = if g.off {
        ("turns off", RED)
    } else if g.exclusions {
        ("excluded", MUTED)
    } else if g.dead {
        ("stopped", RED)
    } else {
        ("recording", GREEN)
    };
    let watches = if g.when.is_empty() { g.targets.clone() } else { format!("{} · {}", g.targets, g.when) };
    TRow::new(i.to_string(), vec![g.name.clone(), state.into(), g.rules.len().to_string(), g.key.clone(), watches]).color(0, if g.off { RED } else if g.dead { DIM } else { FG }).color(1, c)
}

/// A rule with a long system-call list cut short: a watch comes out of auditctl -l with every
/// call its permission covers (40 and more), which says less than its path and perm.
fn short_rule(r: &str) -> String {
    r.split(' ')
        .map(|w| {
            let calls: Vec<&str> = w.split(',').collect();
            if calls.len() > 8 && calls.iter().all(|c| !c.is_empty() && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')) { format!("{},… ({} calls)", calls[..4].join(","), calls.len()) } else { w.to_string() }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a group records, where it comes from, and its rules with what each one records.
fn group_detail(a: &AuditPage, g: &AuditGroup) -> Vec<Line<'static>> {
    let mut l = Vec::new();
    if !g.about.is_empty() {
        l.push(kv("Records", g.about.clone(), FG));
    }
    if !g.key.is_empty() {
        l.push(kv("Key", format!("{}   (ausearch -k {} finds its records)", g.key, g.key), FG));
    }
    if !g.targets.is_empty() {
        l.push(kv("Watches", g.targets.clone(), FG));
    }
    if !g.when.is_empty() {
        l.push(kv("When", g.when.clone(), FG));
    }
    if !g.files.is_empty() {
        l.push(kv("From", g.files.iter().map(|f| format!("{}/{f}", controls::RULES_D)).collect::<Vec<_>>().join(", "), FG));
    }
    if g.off {
        l.push(kv("State", "loaded: every other rule here records nothing (e turns recording back on)", RED));
    } else if g.dead {
        l.push(kv("State", "loaded, but records nothing: system-call recording is off (e turns it back on)", RED));
    }
    l.push(Line::from(""));
    l.push(heading(&format!("The {} rule{} ({})", g.rules.len(), if g.rules.len() == 1 { "" } else { "s" }, if a.rules_from.is_empty() { "auditctl -l" } else { &a.rules_from })));
    for i in &g.rules {
        if let Some((r, d)) = a.rules.get(*i) {
            l.push(Line::from(Span::styled(format!("  {}", crate::util::sanitize(&short_rule(r))), fg(FG))));
            l.push(Line::from(Span::styled(format!("    = {d}"), fg(MUTED))));
        }
    }
    l
}

/// The form that builds one audit rule for the default file.
fn rule_form() -> Act {
    let watches = ["a file or folder", "a program being run", "system calls"];
    let who: Vec<&str> = auditrules::Who::CHOICES.iter().map(|(n, _)| *n).collect();
    Act::Form {
        title: " New audit rule ".into(),
        tag: "audit-rule",
        fields: vec![
            Field::choice("Watch", watches[0], &watches, "what the rule records: access to a path, a program starting, or system calls"),
            Field::new("Path", "", "a file, or a folder and everything under it: /etc/ssh/sshd_config, /etc/cron.d").when(0, watches[0]),
            Field::new("Program", "", "the program's full path: /usr/bin/nc, /usr/bin/curl").when(0, watches[1]),
            Field::new("System calls", "", "names, comma-separated: ptrace, init_module,finit_module, mount (one rule per ABI)").when(0, watches[2]),
            Field::check("Reads", false, "record reading it (busy files fill the log fast)").when(0, watches[0]),
            Field::check("Writes", true, "record writing to it (and creating, renaming, deleting under a folder)").when(0, watches[0]),
            Field::check("Runs", false, "record running it").when(0, watches[0]),
            Field::check("Attribute changes", true, "record chmod, chown, extended attributes and timestamps set by hand").when(0, watches[0]),
            Field::choice("Who", who[0], &who, "whose actions: anyone, people who logged in (auid 1000+), people acting as root (sudo, su), or services"),
            Field::new("Key", "", "the name ausearch -k finds its records by; empty: made from the path or the call"),
            Field::new("Why", "", "a comment written above the rule: what it catches (an ATT&CK ID such as T1053.003 is recognised)"),
        ],
    }
}

/// A rule with its comment and what to do with it.
fn rule_detail(r: &SampleRule) -> Vec<Line<'static>> {
    let mut l = vec![kv("Catches", r.what(), FG)];
    for c in r.comment.iter().skip(1) {
        l.push(Line::from(Span::styled(format!("              {}", crate::util::sanitize(c)), fg(FG))));
    }
    if !r.attack.is_empty() {
        l.push(kv("ATT&CK", r.attack.join(", "), FG));
    }
    l.push(kv("Tier", if r.broad { "broad: a wider net, more records" } else { "specific" }.to_string(), if r.broad { YELLOW } else { FG }));
    if !r.key.is_empty() {
        l.push(kv("Key", format!("{}   (ausearch -k {} -i shows what it recorded)", r.key, r.key), FG));
    }
    if !r.sources().is_empty() {
        l.push(kv("Sources", crate::util::sanitize(&r.sources()), MUTED));
    }
    if !r.test().is_empty() {
        l.push(kv("Try it", crate::util::sanitize(&r.test()), MUTED));
    }
    l.push(Line::from(""));
    l.push(heading("The rule"));
    l.push(Line::from(Span::styled(format!("  {}", crate::util::sanitize(&r.rule)), fg(ACCENT))));
    l.push(Line::from(Span::styled(format!("  = {}", crate::sys::logging::describe_audit_rule(&r.rule)), fg(MUTED))));
    l
}

impl ControlsView {
    /// auditd's summary, then the hardening checks' verdict on it.
    fn audit_summary(&self) -> Vec<(Tone, String, String)> {
        let Some(a) = &self.audit else { return Vec::new() };
        let mut v = controls::audit_summary(a);
        let checks = self.checks_cell(Tool::Auditd);
        // "see Checks": they haven't run yet
        if checks != "none" && checks != "see Checks" {
            let tone = if checks.contains("fail") { Tone::Bad } else if checks.contains("warn") { Tone::Warn } else if checks.contains("pass") { Tone::Good } else { Tone::Note };
            v.push((tone, "Checks".into(), format!("{checks} (Security › Checks says which and fixes them)")));
        }
        v
    }

    /// The summary box at the top of auditd's page; the area left below it.
    fn draw_summary(&self, f: &mut Frame, area: Rect) -> Rect {
        let lines = self.audit_summary();
        let label = 14usize;
        let width = (area.width as usize).saturating_sub(4 + label).max(20);
        let mut text: Vec<Line> = Vec::new();
        for (tone, l, t) in &lines {
            for (n, part) in crate::app::wrap_words(t, width).into_iter().enumerate() {
                let head = if n == 0 { format!("{l:<w$}", w = label) } else { " ".repeat(label) };
                text.push(Line::from(vec![Span::styled(head, fg(MUTED)), Span::styled(part, fg(tone_color(*tone)))]));
            }
        }
        let h = (text.len() as u16 + 2).min(area.height.saturating_sub(6) / 2 + 2);
        let [top, rest] = Layout::vertical([Constraint::Length(h), Constraint::Min(4)]).areas(area);
        f.render_widget(Paragraph::new(text).block(block("auditd at a glance", false)), top);
        rest
    }

    /// The tab, for a distribution family.
    pub fn new(family: Family) -> ControlsView {
        ControlsView { family: Some(family), ..Default::default() }
    }

    fn family(&self) -> Family {
        self.family.unwrap_or(Family::Other)
    }

    /// The page shown, as its place in [`PAGES`] (0 the overview).
    pub fn page_index(&self) -> usize {
        PAGES.iter().position(|(p, _, _)| *p == self.page).unwrap_or(0)
    }

    /// A control's state on the overview and whether it is installed, once read.
    pub fn state_of(&self, t: Tool) -> Option<(String, bool)> {
        self.rows.iter().find(|o| o.tool == t).map(|o| (o.state.clone(), o.installed))
    }

    /// AppArmor's installation, offered where it isn't in force (Security › Controls › AppArmor).
    pub fn install_apparmor(&self) -> Act {
        self.install(Tool::AppArmor)
    }

    /// Open page `i` of [`PAGES`] (from Security's sub-sections), reading it afresh.
    pub fn open(&mut self, i: usize) {
        self.show(PAGES.get(i).map_or(Page::Overview, |(p, _, _)| *p));
    }

    /// The Checks tab's verdicts, for the overview's CHECKS column.
    pub fn set_checks(&mut self, v: HashMap<String, Status>) {
        self.checks = v;
        self.rebuild();
    }

    /// Read the overview again, and the page shown.
    pub fn activate(&mut self) {
        let fam = self.family();
        if !self.loader.fresh() {
            self.loader.start(move || controls::overview(&Ctx::system(fam)));
        }
        if self.page != Page::Overview {
            self.load(self.page);
        }
    }

    /// Start reading a page.
    fn load(&mut self, page: Page) {
        let fam = self.family();
        match page {
            Page::Audit => self.page_loader.start(move || Got::Audit(controls::audit_page(&Ctx::system(fam)))),
            Page::Fail2ban => self.page_loader.start(move || Got::F2b(controls::fail2ban(&Ctx::system(fam)))),
            Page::Aide => self.page_loader.start(move || Got::Aide(controls::aide_page(&Ctx::system(fam)))),
            Page::Overview | Page::AppArmor | Page::Selinux => {}
        }
    }

    /// Show a page, reading it afresh.
    fn show(&mut self, page: Page) {
        self.page = page;
        self.page_table = TableView::default();
        if page == Page::Overview {
            self.activate();
        } else {
            self.load(page);
            self.rebuild_page();
        }
    }

    /// Take in what finished reading.
    pub fn poll(&mut self) {
        if let Some(r) = self.loader.poll() {
            self.rows = r;
            self.rebuild();
        }
        if let Some(g) = self.page_loader.poll() {
            match g {
                Got::Audit(a) => self.audit = Some(a),
                Got::F2b(f) => self.f2b = Some(f),
                Got::Aide(a) => self.aide = Some(a),
            }
            self.rebuild_page();
        }
        if let Some(r) = self.aide_loader.poll() {
            self.aide_report = Some(r);
            self.rebuild_page();
        }
    }

    /// The CHECKS column: how the hardening checks about a control stand.
    fn checks_cell(&self, t: Tool) -> String {
        if t.checks().is_empty() {
            return "none".into();
        }
        let got: Vec<Status> = t.checks().iter().filter_map(|id| self.checks.get(*id).copied()).collect();
        if got.is_empty() {
            return "see Checks".into();
        }
        let n = |s: Status| got.iter().filter(|x| **x == s).count();
        let mut parts = Vec::new();
        for (s, w) in [(Status::Fail, "fail"), (Status::Warn, "warn"), (Status::Pass, "pass"), (Status::Na, "n/a")] {
            if n(s) > 0 {
                parts.push(format!("{} {w}", n(s)));
            }
        }
        parts.join(", ")
    }

    /// Refill the overview.
    fn rebuild(&mut self) {
        let rows = self
            .rows
            .iter()
            .map(|o| {
                let checks = self.checks_cell(o.tool);
                let cc = if checks.contains("fail") { RED } else if checks.contains("warn") { YELLOW } else if checks.contains("pass") { GREEN } else { DIM };
                TRow::new(o.tool.id(), vec![o.tool.name().into(), o.state.clone(), o.rules.clone(), o.boot.clone(), checks, o.tool.what().into()]).color(1, health_color(o.health)).color(4, cc)
            })
            .collect();
        self.table.set_rows(rows);
    }

    /// Refill the page's table.
    fn rebuild_page(&mut self) {
        let rows: Vec<TRow> = match self.page {
            Page::Overview | Page::AppArmor | Page::Selinux => return,
            Page::Audit => match (&self.audit, self.audit_list) {
                (None, _) => Vec::new(),
                (Some(a), AuditList::Rules) => a.groups.iter().enumerate().map(|(i, g)| group_row(i, g)).collect(),
                (Some(a), AuditList::Raw) => a
                    .rules
                    .iter()
                    .enumerate()
                    .map(|(i, (r, d))| {
                        let g = a.groups.iter().find(|g| g.rules.contains(&i));
                        let c = if g.is_some_and(|g| g.off) { RED } else if g.is_some_and(|g| g.dead) { DIM } else { FG };
                        // the key has a column of its own
                        let k = g.map(|g| g.key.clone()).unwrap_or_default();
                        let d = d.strip_suffix(&format!(" (key {k})")).unwrap_or(d).to_string();
                        TRow::new(i.to_string(), vec![d, k, r.clone()]).color(0, c)
                    })
                    .collect(),
                (Some(a), AuditList::Files) => a.files.iter().map(|f| TRow::new(f.name.clone(), vec![f.name.clone(), f.rules.to_string(), f.about.clone()])).collect(),
                (Some(a), AuditList::Samples) => {
                    // ctrlpanel's sets first, one per kind of attack, then the distribution's
                    let mut v: Vec<TRow> = auditrules::SETS
                        .iter()
                        .map(|s| {
                            let added = a.files.iter().any(|f| f.name == s.file);
                            TRow::new(format!("cp:{}", s.file), vec![s.file.to_string(), auditrules::parse_rules(s.text).len().to_string(), if added { "added".into() } else { String::new() }, "ctrlpanel".into(), format!("{}: {}", s.title, s.noise)])
                                .color(2, GREEN)
                                .color(3, ACCENT)
                        })
                        .collect();
                    v.extend(a.samples.iter().map(|s| {
                        let stig = controls::STIG_SET.contains(&s.name.as_str());
                        TRow::new(s.name.clone(), vec![s.name.clone(), s.rules.to_string(), if s.added { "added".into() } else { String::new() }, if stig { "STIG set".into() } else { "distribution".into() }, s.about.clone()]).color(2, GREEN).color(3, MUTED)
                    }));
                    v
                }
                (Some(a), AuditList::Mine) => auditrules::parse_rules(a.custom.as_deref().unwrap_or(""))
                    .iter()
                    .enumerate()
                    .map(|(i, r)| TRow::new(i.to_string(), vec![r.what(), r.key.clone(), r.attack.join(" "), r.rule.clone()]).color(1, ACCENT))
                    .collect(),
                (Some(_), AuditList::Pick) => self
                    .pick
                    .iter()
                    .enumerate()
                    .map(|(i, r)| {
                        let on = self.picked.contains(&i);
                        TRow::new(i.to_string(), vec![if on { "✓".into() } else { String::new() }, r.what(), r.key.clone(), r.attack.join(" "), if r.broad { "broad".into() } else { "specific".into() }, r.rule.clone()])
                            .color(0, GREEN)
                            .color(4, if r.broad { YELLOW } else { FG })
                    })
                    .collect(),
            },
            Page::Fail2ban => match &self.f2b {
                None => Vec::new(),
                Some(f) => {
                    let mut v: Vec<TRow> = f
                        .jails
                        .iter()
                        .map(|j| {
                            TRow::new(j.name.clone(), vec![j.name.clone(), "on".into(), j.banned_now.to_string(), j.banned_total.to_string(), j.failed_now.to_string(), j.failed_total.to_string(), j.watches.clone()])
                                .color(1, GREEN)
                                .color(2, if j.banned_now > 0 { YELLOW } else { FG })
                        })
                        .collect();
                    // the configured jails that aren't running, after the running ones
                    for (name, on) in &f.sections {
                        if !f.jails.iter().any(|j| &j.name == name) {
                            let state = if *on && f.running { "on, not running" } else if *on { "on in the configuration" } else { "off" };
                            v.push(TRow::new(name.clone(), vec![name.clone(), state.into(), String::new(), String::new(), String::new(), String::new(), String::new()]).color(1, if *on { YELLOW } else { DIM }));
                        }
                    }
                    v
                }
            },
            Page::Aide => match (self.aide_list, &self.aide_report, &self.aide) {
                (AideList::Check, Some(Ok(r)), _) => r
                    .added
                    .iter()
                    .map(|p| (p, "added", GREEN))
                    .chain(r.removed.iter().map(|p| (p, "removed", RED)))
                    .chain(r.changed.iter().map(|p| (p, "changed", YELLOW)))
                    .map(|(p, w, c)| TRow::new(format!("{w}:{p}"), vec![p.clone(), w.into()]).color(1, c))
                    .collect(),
                (AideList::Watches, _, Some(a)) => a.rules.iter().enumerate().map(|(i, r)| TRow::new(i.to_string(), vec![r.path.clone(), r.group.clone(), r.file.clone()]).color(0, if r.path.starts_with('!') { DIM } else { FG })).collect(),
                _ => Vec::new(),
            },
        };
        self.page_table.set_rows(rows);
    }

    /// The title of the page shown: what the control is doing, and the keys.
    fn title(&self) -> String {
        let busy = if self.page_loader.busy() || self.aide_loader.busy() { format!(" {}", spinner()) } else { String::new() };
        match self.page {
            Page::Overview => format!("Security controls{} (Enter: open, or install what's missing · i: install)", if self.loader.busy() { format!(" {}", spinner()) } else { String::new() }),
            Page::AppArmor | Page::Selinux => String::new(),
            Page::Audit => {
                let Some(a) = &self.audit else { return format!("auditd{busy}") };
                let st = |k: &str| a.status.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
                let on = match st("enabled").as_str() {
                    "2" => "auditing on, rules locked until reboot",
                    "1" => "auditing on",
                    "0" => "auditing off",
                    _ => "status unknown (root reads it)",
                };
                let what = match self.audit_list {
                    AuditList::Rules => format!("what the {} loaded rules record, by purpose (Enter: the rules · L: every rule)", a.rules.len()),
                    AuditList::Raw => format!("{} rules {}", a.rules.len(), if a.rules_from.is_empty() { String::new() } else { format!("({})", a.rules_from) }),
                    AuditList::Files => format!("{} files in /etc/audit/rules.d (Enter: read · x: remove)", a.files.len()),
                    AuditList::Samples if a.samples.is_empty() => if a.samples_note.is_empty() { "no sample rule sets on this system".into() } else { a.samples_note.clone() },
                    AuditList::Samples => format!("{} sets of ctrlpanel's, one per kind of attack, then the distribution's{} (Enter: read · a: add the file · r: pick rules)", auditrules::SETS.len(), if a.sample_dir.is_empty() { String::new() } else { format!(" in {}", a.sample_dir) }),
                    AuditList::Mine if a.custom.is_none() => format!("no rules of your own yet: n builds one, Samples › r picks them ({})", auditrules::CUSTOM),
                    AuditList::Mine => format!("your rules, in {} (n: new · x: remove · E: edit the file)", auditrules::CUSTOM),
                    AuditList::Pick => format!("{} rules of {}, {} picked (space: pick · a: add the picked to your rules · s: back)", self.pick.len(), self.pick_from, self.picked.len()),
                };
                if matches!(self.audit_list, AuditList::Rules | AuditList::Raw) {
                    // the state is in the summary above the table
                    return format!("auditd: {what}{busy}");
                }
                format!("auditd: {on} · lost {} · {what}{busy}", if st("lost").is_empty() { "?".into() } else { st("lost") })
            }
            Page::Fail2ban => match &self.f2b {
                None => format!("fail2ban{busy}"),
                Some(f) if !f.installed => "fail2ban is not installed (i: install it with the sshd jail on)".into(),
                Some(f) => {
                    let banned: u64 = f.jails.iter().map(|j| j.banned_now).sum();
                    let err = if f.error.is_empty() { String::new() } else { format!(" · {}", f.error) };
                    format!("fail2ban: {} · {} jails running, {banned} banned now{err} (Enter: turn a jail on/off · u: unban · b: banned list){busy}", if f.running { "running" } else { "not running" }, f.jails.len())
                }
            },
            Page::Aide => {
                if self.aide_loader.busy() {
                    return format!("AIDE: checking every watched file against the database (minutes on a large system){busy}");
                }
                let Some(a) = &self.aide else { return format!("AIDE{busy}") };
                if !a.installed {
                    return "AIDE is not installed (i: install it, build its database and schedule a daily check)".into();
                }
                let db = match &a.db {
                    Some((p, t, n)) => format!("database {p} from {} ({})", crate::util::fmt_local(*t), crate::util::fmt_bytes(*n)),
                    None => "no database yet (i: initialise)".into(),
                };
                let sched = a.scheduled.clone().map(|s| format!("checked by {s}")).unwrap_or_else(|| "no scheduled check".into());
                match (self.aide_list, &self.aide_report) {
                    (AideList::Check, Some(Ok(r))) => format!("AIDE check: {} added, {} removed, {} changed · {db} (u: accept as the new baseline){busy}", r.added.len(), r.removed.len(), r.changed.len()),
                    (AideList::Check, Some(Err(e))) => format!("AIDE check failed: {e}"),
                    (AideList::Check, None) => format!("AIDE: no check run here yet · {db} (c: check now){busy}"),
                    (AideList::Watches, _) => format!("AIDE: {db} · {sched} · {} selection lines (c: check now · u: update the database){busy}", a.rules.len()),
                }
            }
        }
    }

    /// The page shown.
    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let title = self.title();
        match self.page {
            Page::Overview if self.rows.is_empty() => placeholder(f, area, "Security controls", &format!("{} looking for auditd, AppArmor, SELinux, fail2ban and AIDE…", spinner()), MUTED),
            Page::AppArmor | Page::Selinux => {}
            Page::Overview => self.table.render(f, area, &title, &["CONTROL", "STATE", "RULES", "AT BOOT", "CHECKS", "WHAT IT DOES"], &[Constraint::Length(10), self.table.widest(1, 36, 60), Constraint::Length(30), Constraint::Length(18), Constraint::Length(14), Constraint::Min(30)], true),
            Page::Audit => match self.audit_list {
                AuditList::Rules | AuditList::Raw if self.audit.is_some() => {
                    let rest = self.draw_summary(f, area);
                    if self.audit_list == AuditList::Rules {
                        self.page_table.render(f, rest, &title, &["WHAT IT RECORDS", "STATE", "RULES", "KEY", "WATCHES"], &[Constraint::Length(34), Constraint::Length(10), Constraint::Length(5), Constraint::Length(20), Constraint::Min(40)], true)
                    } else {
                        self.page_table.render(f, rest, &title, &["RECORDS", "KEY", "RULE"], &[Constraint::Length(60), Constraint::Length(18), Constraint::Min(40)], true)
                    }
                }
                AuditList::Rules | AuditList::Raw => self.page_table.render(f, area, &title, &["WHAT IT RECORDS"], &[Constraint::Min(40)], true),
                AuditList::Files => self.page_table.render(f, area, &title, &["FILE", "RULES", "ABOUT"], &[Constraint::Length(36), Constraint::Length(6), Constraint::Min(30)], true),
                AuditList::Samples => self.page_table.render(f, area, &title, &["SAMPLE", "RULES", "", "FROM", "ABOUT"], &[Constraint::Length(40), Constraint::Length(6), Constraint::Length(6), Constraint::Length(12), Constraint::Min(30)], true),
                AuditList::Mine => self.page_table.render(f, area, &title, &["WHAT IT CATCHES", "KEY", "ATT&CK", "RULE"], &[Constraint::Length(48), Constraint::Length(24), Constraint::Length(12), Constraint::Min(40)], true),
                AuditList::Pick => self.page_table.render(f, area, &title, &["", "WHAT IT CATCHES", "KEY", "ATT&CK", "TIER", "RULE"], &[Constraint::Length(1), Constraint::Length(48), Constraint::Length(24), Constraint::Length(12), Constraint::Length(8), Constraint::Min(40)], true),
            },
            Page::Fail2ban => self.page_table.render(f, area, &title, &["JAIL", "STATE", "BANNED", "EVER BANNED", "FAILING", "FAILED", "WATCHES"], &[Constraint::Length(24), Constraint::Length(24), Constraint::Length(7), Constraint::Length(12), Constraint::Length(8), Constraint::Length(7), Constraint::Min(30)], true),
            Page::Aide => match self.aide_list {
                AideList::Check => self.page_table.render(f, area, &title, &["ENTRY", "WHAT"], &[Constraint::Min(50), Constraint::Length(10)], true),
                AideList::Watches => self.page_table.render(f, area, &title, &["WATCHES (! skips)", "ATTRIBUTES", "FILE"], &[Constraint::Min(40), Constraint::Length(30), Constraint::Length(36)], true),
            },
        }
    }

    /// The table shown, for the / filter.
    pub fn table_mut(&mut self) -> &mut TableView {
        if self.page == Page::Overview { &mut self.table } else { &mut self.page_table }
    }

    /// The selected overview row's tool.
    fn selected_tool(&self) -> Option<Tool> {
        let id = self.table.selected()?.key.clone();
        Tool::parse(&id)
    }

    /// Offer a tool's installation: the plan is worked out in the background (the package
    /// manager is asked what it has).
    fn install(&self, t: Tool) -> Act {
        let fam = self.family();
        Act::Prepare { title: format!("Preparing {}'s installation", t.name()), job: Box::new(move || controls::install_plan(&Ctx::system(fam), t)) }
    }

    /// The page keys, then the page's own.
    pub fn key(&mut self, k: KeyEvent) -> Act {
        if let KeyCode::Char(c) = k.code
            && let Some((page, _, _)) = PAGES.iter().find(|(_, _, key)| *key == c)
        {
            // AppArmor's and SELinux's pages are Security's to show
            if matches!(page, Page::AppArmor | Page::Selinux) {
                return open(*page);
            }
            self.show(*page);
            return Act::None;
        }
        // g gets the samples back where they are listed, before it is the table's (its first row)
        let samples = self.page == Page::Audit && self.audit_list == AuditList::Samples;
        if !(samples && k.code == KeyCode::Char('g')) && self.table_mut().nav(k.code) {
            return Act::None;
        }
        // r looks again on the overview; on auditd's page it picks rules from a sample (R, the
        // panel's own refresh, reads any page again)
        if k.code == KeyCode::Char('r') && self.page == Page::Overview {
            self.activate();
            return Act::info("looking at the controls again");
        }
        match self.page {
            Page::Overview => self.overview_key(k.code),
            Page::Audit => self.audit_key(k.code),
            Page::Fail2ban => self.f2b_key(k.code),
            Page::Aide => self.aide_key(k.code),
            Page::AppArmor | Page::Selinux => Act::None,
        }
    }

    fn overview_key(&mut self, k: KeyCode) -> Act {
        let Some(t) = self.selected_tool() else { return Act::None };
        let row = self.rows.iter().find(|o| o.tool == t).cloned();
        match k {
            KeyCode::Enter => match (t, row) {
                // their sub-sections: the profiles and policy when in force, else why not
                (Tool::AppArmor, Some(o)) if o.installed => open(Page::AppArmor),
                (Tool::Selinux, _) => open(Page::Selinux),
                (_, Some(o)) if o.health == Health::NotHere => Act::info(format!("{}: {}", t.name(), o.state)),
                (Tool::AppArmor, _) => self.install(t),
                (_, Some(o)) if !o.installed => self.install(t),
                (Tool::Auditd, _) => open(Page::Audit),
                (Tool::Fail2ban, _) => open(Page::Fail2ban),
                (Tool::Aide, _) => open(Page::Aide),
            },
            KeyCode::Char('i') => match row {
                Some(o) if o.installed && !(t == Tool::Aide && o.health == Health::Partial && o.state.contains("no database")) && !(t == Tool::Auditd && o.state.contains("not running")) => Act::info(format!("{} is already installed", t.name())),
                _ => self.install(t),
            },
            _ => Act::None,
        }
    }

    /// The selected row's key on a page.
    fn page_key_sel(&self) -> Option<String> {
        self.page_table.selected().map(|r| r.key.clone())
    }

    fn audit_key(&mut self, k: KeyCode) -> Act {
        let fam = self.family();
        match k {
            KeyCode::Char('l') | KeyCode::Char('L') | KeyCode::Char('f') | KeyCode::Char('s') | KeyCode::Char('m') => {
                self.audit_list = match k {
                    KeyCode::Char('f') => AuditList::Files,
                    KeyCode::Char('s') => AuditList::Samples,
                    KeyCode::Char('L') => AuditList::Raw,
                    KeyCode::Char('m') => AuditList::Mine,
                    _ => AuditList::Rules,
                };
                self.page_table = TableView::default();
                self.rebuild_page();
                Act::None
            }
            KeyCode::Char('i') => self.install(Tool::Auditd),
            KeyCode::Char('n') => rule_form(),
            KeyCode::Char('r') if self.audit_list == AuditList::Samples => {
                let (Some(a), Some(sel)) = (&self.audit, self.page_key_sel()) else { return Act::None };
                let (name, text) = match sel.strip_prefix("cp:").and_then(auditrules::set) {
                    Some(set) => (set.file.to_string(), set.text.to_string()),
                    None => match a.samples.iter().find(|f| f.name == sel) {
                        Some(f) => (f.name.clone(), std::fs::read_to_string(&f.path).unwrap_or_default()),
                        None => return Act::None,
                    },
                };
                self.pick = auditrules::parse_rules(&text).into_iter().filter(|r| !r.rule.starts_with('-') || r.rule.starts_with("-a") || r.rule.starts_with("-w")).collect();
                if self.pick.is_empty() {
                    return Act::info(format!("{name} has no rules to pick (only settings)"));
                }
                self.pick_from = name;
                self.picked.clear();
                self.audit_list = AuditList::Pick;
                self.page_table = TableView::default();
                self.rebuild_page();
                Act::None
            }
            KeyCode::Char(' ') if self.audit_list == AuditList::Pick => {
                if let Some(i) = self.page_key_sel().and_then(|k| k.parse::<usize>().ok()) {
                    if !self.picked.remove(&i) {
                        self.picked.insert(i);
                    }
                    self.rebuild_page();
                    self.page_table.move_by(1);
                }
                Act::None
            }
            KeyCode::Char('a') if self.audit_list == AuditList::Pick => {
                let Some(a) = &self.audit else { return Act::None };
                // the picked rules, or the one under the cursor when none is picked
                let idx: Vec<usize> = if self.picked.is_empty() { self.page_key_sel().and_then(|k| k.parse().ok()).into_iter().collect() } else { self.picked.iter().copied().collect() };
                let rules: Vec<SampleRule> = idx.iter().filter_map(|i| self.pick.get(*i).cloned()).collect();
                if rules.is_empty() {
                    return Act::None;
                }
                let (custom, from) = (a.custom.clone(), self.pick_from.clone());
                Act::Prepare {
                    title: "Fitting the rules to this machine".into(),
                    job: Box::new(move || {
                        let (ok, out) = auditrules::fit_picked(&rules, &auditrules::Machine::here());
                        if ok.is_empty() {
                            return Err(format!("none of them can load here: {}", out.first().map(|(_, w)| w.as_str()).unwrap_or("")));
                        }
                        let mut p = auditrules::add_rules_plan(&Ctx::system(fam), custom.as_deref(), &ok, &format!("picked from {from}"))?;
                        for (r, why) in &out {
                            p.notes.push(format!("left out: {r} ({why})"));
                        }
                        Ok(p)
                    }),
                }
            }
            KeyCode::Char('x') if self.audit_list == AuditList::Mine => {
                let (Some(a), Some(i)) = (&self.audit, self.page_key_sel().and_then(|k| k.parse::<usize>().ok())) else { return Act::None };
                let text = a.custom.clone().unwrap_or_default();
                match auditrules::parse_rules(&text).get(i) {
                    Some(r) => Act::plan(auditrules::remove_rule_plan(&Ctx::system(fam), &text, &r.rule)),
                    None => Act::None,
                }
            }
            KeyCode::Char('E') if self.audit_list == AuditList::Mine => {
                let exists = self.audit.as_ref().is_some_and(|a| a.custom.is_some());
                Act::Edit { path: auditrules::CUSTOM.into(), initial: if exists { None } else { Some(auditrules::CUSTOM_HEADER.into()) } }
            }
            KeyCode::Char('g') => Act::plan(controls::get_samples_plan(&Ctx::system(fam))),
            KeyCode::Char('e') => match &self.audit {
                Some(a) => Act::plan(controls::syscalls_on_plan(&Ctx::system(fam), a)),
                None => Act::None,
            },
            KeyCode::Char('p') => Act::Prepare { title: "Looking for setuid, setgid and file-capability programs".into(), job: Box::new(move || controls::privileged_rules_plan(&Ctx::system(fam))) },
            KeyCode::Enter => {
                let (Some(a), Some(sel)) = (&self.audit, self.page_key_sel()) else { return Act::None };
                // a rule with its comment: picked from a sample, or one of yours
                let rule = match self.audit_list {
                    AuditList::Pick => sel.parse::<usize>().ok().and_then(|i| self.pick.get(i)).cloned(),
                    AuditList::Mine => sel.parse::<usize>().ok().and_then(|i| auditrules::parse_rules(a.custom.as_deref().unwrap_or("")).get(i).cloned()),
                    _ => None,
                };
                if let Some(r) = rule {
                    return Act::Detail(if r.key.is_empty() { "Audit rule".into() } else { r.key.clone() }, rule_detail(&r));
                }
                if let Some(set) = sel.strip_prefix("cp:").and_then(auditrules::set) {
                    let mut l = vec![heading(set.title), Line::from(Span::styled(format!("  {}", set.noise), fg(YELLOW))), Line::from("")];
                    l.extend(set.text.lines().map(|x| Line::from(Span::styled(x.to_string(), fg(if x.trim_start().starts_with('#') { MUTED } else { FG })))));
                    return Act::Detail(set.file.into(), l);
                }
                let file = match self.audit_list {
                    AuditList::Files => a.files.iter().find(|f| f.name == sel),
                    AuditList::Samples => a.samples.iter().find(|f| f.name == sel),
                    AuditList::Raw => {
                        let Some((r, d)) = sel.parse::<usize>().ok().and_then(|i| a.rules.get(i)) else { return Act::None };
                        return Act::Detail("Audit rule".into(), vec![kv("Rule", r.clone(), FG), kv("Records", d.clone(), FG)]);
                    }
                    AuditList::Rules => {
                        let Some(g) = sel.parse::<usize>().ok().and_then(|i| a.groups.get(i)) else { return Act::None };
                        return Act::Detail(g.name.clone(), group_detail(a, g));
                    }
                    AuditList::Mine | AuditList::Pick => return Act::None,
                };
                let Some(f) = file else { return Act::None };
                let text = std::fs::read_to_string(&f.path).unwrap_or_else(|e| format!("can't read {}: {e}", f.path));
                let mut l = vec![heading(&f.path)];
                if let Some(w) = controls::sample_warning(&f.name, &text) {
                    l.push(Line::from(Span::styled(format!("  {w}"), fg(YELLOW))));
                }
                l.push(Line::from(""));
                l.extend(text.lines().map(|x| Line::from(Span::styled(crate::util::sanitize(x), fg(if x.trim_start().starts_with('#') { MUTED } else { FG })))));
                Act::Detail(f.name.clone(), l)
            }
            KeyCode::Char('a') if self.audit_list == AuditList::Samples => {
                let (Some(a), Some(sel)) = (&self.audit, self.page_key_sel()) else { return Act::None };
                if let Some(set) = sel.strip_prefix("cp:").and_then(auditrules::set) {
                    let files: Vec<String> = a.files.iter().map(|f| f.name.clone()).collect();
                    // fitting reads the machine's call tables and paths: in the background
                    return Act::Prepare { title: format!("Fitting {} to this machine", set.file), job: Box::new(move || auditrules::add_set_plan(&Ctx::system(fam), set, &files, &auditrules::Machine::here(), &auditrules::homes())) };
                }
                Act::plan(controls::add_samples_plan(&Ctx::system(fam), a, &[sel.as_str()]))
            }
            KeyCode::Char('S') => {
                let Some(a) = &self.audit else { return Act::None };
                let missing: Vec<&str> = controls::STIG_SET.iter().copied().filter(|n| !a.files.iter().any(|f| f.name == *n)).collect();
                if missing.is_empty() {
                    return Act::info("the STIG set's four files are already in /etc/audit/rules.d");
                }
                Act::plan(controls::add_samples_plan(&Ctx::system(fam), a, &missing))
            }
            KeyCode::Char('x') if self.audit_list == AuditList::Files => {
                let (Some(a), Some(sel)) = (&self.audit, self.page_key_sel()) else { return Act::None };
                match a.files.iter().find(|f| f.name == sel) {
                    Some(f) => Act::plan(controls::remove_rules_plan(&Ctx::system(fam), f)),
                    None => Act::None,
                }
            }
            _ => Act::None,
        }
    }

    fn f2b_key(&mut self, k: KeyCode) -> Act {
        let fam = self.family();
        let Some(f) = &self.f2b else { return Act::None };
        if !f.installed {
            return if k == KeyCode::Char('i') { self.install(Tool::Fail2ban) } else { Act::None };
        }
        let sel = self.page_key_sel();
        let jail = sel.as_ref().and_then(|s| f.jails.iter().find(|j| &j.name == s));
        match k {
            KeyCode::Enter | KeyCode::Char(' ') => {
                let Some(name) = sel else { return Act::None };
                let on = jail.is_none() && !f.sections.iter().any(|(n, on)| *n == name && *on);
                Act::plan(controls::jail_plan(&Ctx::system(fam), &name, on))
            }
            KeyCode::Char('b') => {
                let Some(j) = jail else { return Act::info("that jail isn't running") };
                let mut l = vec![heading(&format!("Banned now in {}", j.name))];
                l.extend(j.banned.iter().map(|ip| Line::from(Span::styled(format!("  {ip}"), fg(FG)))));
                if j.banned.is_empty() {
                    l.push(Line::from(Span::styled("  nobody", fg(MUTED))));
                }
                l.push(Line::from(""));
                l.push(kv("Watches", j.watches.clone(), MUTED));
                Act::Detail(format!("fail2ban {}", j.name), l)
            }
            KeyCode::Char('u') => {
                let Some(j) = jail else { return Act::info("that jail isn't running") };
                if j.banned.is_empty() {
                    return Act::info(format!("nobody is banned in {}", j.name));
                }
                let ips: Vec<&str> = j.banned.iter().map(String::as_str).collect();
                Act::Form { title: format!("Unban an address in {}", j.name), fields: vec![Field::new("Jail", j.name.clone(), "the jail"), Field::choice("Address", ips[0], &ips, "the address to let in again")], tag: "f2b-unban" }
            }
            _ => Act::None,
        }
    }

    fn aide_key(&mut self, k: KeyCode) -> Act {
        let fam = self.family();
        match k {
            KeyCode::Char('i') => self.install(Tool::Aide),
            KeyCode::Char('c') => {
                if self.aide_loader.busy() {
                    return Act::info("a check is already running");
                }
                if !self.aide.as_ref().is_some_and(|a| a.installed && a.db.is_some()) {
                    return Act::warn("AIDE needs a database to check against: i initialises it");
                }
                self.aide_loader.start(move || controls::aide_check(&Ctx::system(fam)));
                self.aide_report = None;
                self.aide_list = AideList::Check;
                self.page_table = TableView::default();
                self.rebuild_page();
                Act::info("AIDE is checking every watched file; the result shows here when it finishes")
            }
            KeyCode::Char(c @ ('w' | 'l')) => {
                self.aide_list = if c == 'w' { AideList::Watches } else { AideList::Check };
                self.page_table = TableView::default();
                self.rebuild_page();
                Act::None
            }
            KeyCode::Char('u') => Act::Prepare { title: "Preparing AIDE's database update".into(), job: Box::new(move || controls::aide_update_plan(&Ctx::system(fam))) },
            _ => Act::None,
        }
    }

    /// The unban form, and the audit rule form.
    pub fn form(&mut self, tag: &str, values: &[String]) -> Result<Act, String> {
        match (tag, values) {
            ("f2b-unban", [jail, ip]) => Ok(Act::plan(controls::unban_plan(jail.trim(), ip.trim()))),
            ("audit-rule", [watch, path, program, calls, r, w, x, att, who, key, why]) => {
                let watch = match watch.as_str() {
                    "a program being run" => auditrules::Watch::Program,
                    "system calls" => auditrules::Watch::Calls,
                    _ => auditrules::Watch::Path,
                };
                let target = if watch == auditrules::Watch::Program { program } else { path };
                let perms: String = [(r, 'r'), (w, 'w'), (x, 'x'), (att, 'a')].iter().filter(|(v, _)| *v == "yes").map(|(_, c)| *c).collect();
                let who = auditrules::Who::CHOICES.iter().find(|(n, _)| n == who).map_or(auditrules::Who::Anyone, |(_, w)| *w);
                let key = if key.trim().is_empty() { if watch == auditrules::Watch::Calls { format!("calls_{}", calls.split([',', ' ']).find(|c| !c.is_empty()).unwrap_or("rule")) } else { auditrules::key_for(target) } } else { key.trim().to_string() };
                let lines = auditrules::build(watch, target, &perms, calls, who, &key, &if watch == auditrules::Watch::Calls { auditrules::abis() } else { vec!["b64"] })?;
                let why = if why.trim().is_empty() { format!("added with the rule form: {}", if watch == auditrules::Watch::Calls { calls.trim() } else { target.trim() }) } else { why.trim().to_string() };
                let rules: Vec<SampleRule> = lines.iter().map(|l| SampleRule { comment: vec![crate::util::sanitize(&why)], key: key.clone(), rule: l.clone(), attack: auditrules::attack_ids(&why), broad: false }).collect();
                let fam = self.family();
                Ok(Act::plan(auditrules::add_rules_plan(&Ctx::system(fam), self.audit.as_ref().and_then(|a| a.custom.as_deref()), &rules, "added with the rule form")))
            }
            _ => Ok(Act::None),
        }
    }

    /// The page's own views (its "Show" row) and its buttons; which page is shown is the
    /// sidebar's (Security › Controls, auditd, fail2ban, AIDE).
    pub fn chips(&self) -> Vec<Chip> {
        match self.page {
            Page::Overview => vec![Chip::button("+ Install (i)", KeyCode::Char('i'))],
            Page::AppArmor | Page::Selinux => Vec::new(),
            Page::Audit => {
                let mut v = vec![
                    Chip::tab(1, "By purpose (l)", KeyCode::Char('l'), self.audit_list == AuditList::Rules),
                    Chip::tab(1, "Every rule (L)", KeyCode::Char('L'), self.audit_list == AuditList::Raw),
                    Chip::tab(1, "My rules (m)", KeyCode::Char('m'), self.audit_list == AuditList::Mine),
                    Chip::tab(1, "Files (f)", KeyCode::Char('f'), self.audit_list == AuditList::Files),
                    Chip::tab(1, "Samples (s)", KeyCode::Char('s'), self.audit_list == AuditList::Samples),
                ];
                if self.audit_list == AuditList::Pick {
                    v.push(Chip::tab(1, format!("Picking from {} (r)", self.pick_from), KeyCode::Char('r'), true));
                }
                v.extend([Chip::button("+ New rule (n)", KeyCode::Char('n')), Chip::button("+ STIG set (S)", KeyCode::Char('S'))]);
                v
            }
            Page::Fail2ban => vec![Chip::button("⇄ On/off (Enter)", KeyCode::Enter), Chip::button("Unban (u)", KeyCode::Char('u'))],
            Page::Aide => vec![
                Chip::tab(1, "What it watches (w)", KeyCode::Char('w'), self.aide_list == AideList::Watches),
                Chip::tab(1, "Last check (l)", KeyCode::Char('l'), self.aide_list == AideList::Check),
                Chip::button("▶ Check now (c)", KeyCode::Char('c')),
                Chip::button("Update database (u)", KeyCode::Char('u')),
            ],
        }
    }

    /// The keys.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.page {
            Page::Overview => vec![("Enter", "open / install"), ("i", "install"), ("D P X F I", "auditd, AppArmor, SELinux, fail2ban, AIDE"), ("r", "read again")],
            Page::AppArmor | Page::Selinux => Vec::new(),
            Page::Audit => match self.audit_list {
                AuditList::Rules | AuditList::Raw => {
                    let mut v = vec![("l L m f s", "by purpose, every rule, mine, files, samples"), ("Enter", "the rules"), ("n", "new rule")];
                    if self.audit.as_ref().is_some_and(|a| !a.never_in.is_empty()) {
                        v.push(("e", "turn recording back on"));
                    }
                    v.extend([("p", "add rules for privileged programs"), ("S", "add the STIG set")]);
                    v
                }
                AuditList::Files => vec![("l L m f s", "the lists"), ("Enter", "read"), ("x", "remove file"), ("n", "new rule"), ("p", "add rules for privileged programs")],
                AuditList::Samples => vec![("l L m f s", "the lists"), ("Enter", "read"), ("a", "add the file"), ("r", "pick rules"), ("n", "new rule"), ("S", "add the STIG set"), ("g", "get samples back")],
                AuditList::Mine => vec![("l L m f s", "the lists"), ("n", "new rule"), ("Enter", "the rule"), ("x", "remove"), ("E", "edit the file")],
                AuditList::Pick => vec![("Space", "pick"), ("a", "add to my rules"), ("Enter", "the rule"), ("s", "back to samples")],
            },
            Page::Fail2ban => vec![("Enter", "jail on/off"), ("u", "unban"), ("b", "banned list"), ("i", "install")],
            Page::Aide => vec![("c", "check now"), ("u", "update database"), ("w l", "what it watches, last check"), ("i", "install")],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page keys don't take the panel's own (A about, R refresh, T theme, W columns) nor the
    /// pages' action keys.
    #[test]
    fn page_keys() {
        for (_, _, k) in PAGES {
            assert!(!['A', 'R', 'T', 'W', 'S'].contains(&k), "{k}");
            assert!(k.is_ascii_uppercase());
        }
    }
}
