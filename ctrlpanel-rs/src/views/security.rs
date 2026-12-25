// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Hardening: the audit (pass/fail with evidence, rationale, risk and references), fixes one
//! at a time or for a reviewed selection, and the change history with rollback.

use std::collections::BTreeSet;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{Act, Loader, Shared, View};
use crate::distro::Family;
use crate::engine::Record;
use crate::security::{self, catalog, checks, fixable, Check, Ctx, Finding, Status};
use crate::ui::*;

/// The Controls tab; the controls' own pages (auditd, AppArmor, SELinux, fail2ban, AIDE) follow
/// it, in the order of views::controls::PAGES.
pub const CONTROLS: usize = 3;
/// Controls › AppArmor (SELinux is the next): the profile and policy pages (views::mac).
const APPARMOR: usize = CONTROLS + crate::views::controls::APPARMOR;

/// The Security section: the hardening audit with its fixes, and the change history.
pub struct Security {
    /// The distribution family, for the audit context.
    family: Family,
    /// The running distribution, so a check's references list its own benchmarks first.
    distro: crate::distro::Distro,
    /// Every check, in catalog order.
    catalog: Vec<Check>,
    /// The audit's result for each check, in the same order as `catalog`.
    findings: Vec<Finding>,
    /// Runs the audit in the background.
    loader: Loader<Vec<Finding>>,
    /// The checks table.
    table: TableView,
    /// The selected check explained: status, evidence, why, risk, references.
    detail: TextPane,
    /// Checks selected for a combined fix (F).
    picked: BTreeSet<&'static str>,
    /// o: show failing, warning and errored checks only.
    only_problems: bool,
    /// z: show the change history instead of the checks.
    history_mode: bool,
    /// Why the history can't be read here (root only), shown in its place.
    history_denied: Option<String>,
    /// The change records, newest first.
    history: Vec<Record>,
    /// The history table.
    htable: TableView,
    /// When the last audit finished (UTC).
    audited: Option<String>,
    /// The Certificates tab, shown instead of the checks while `cert_mode`.
    certs: crate::views::certs::Certs,
    /// The Certificates tab is shown.
    cert_mode: bool,
    /// AppArmor's and SELinux's pages under Controls (views::mac): profiles, policy, denials.
    mac: crate::views::mac::MacView,
    /// Controls › AppArmor or SELinux is shown.
    mac_mode: bool,
    /// Which of the two: "apparmor" or "selinux".
    mac_want: &'static str,
    /// The Controls tab (auditd, AppArmor, SELinux, fail2ban, AIDE).
    controls: crate::views::controls::ControlsView,
    /// The Controls tab is shown.
    controls_mode: bool,
}

impl Security {
    /// Controls › AppArmor or SELinux when the kernel doesn't enforce that one: what it enforces
    /// instead and what can be done, in words. None while it is read, and when it is in force.
    fn lsm_elsewhere(&self) -> Option<Vec<Line<'static>>> {
        use crate::sys::controls::Tool;
        let have = self.mac.lsm()?;
        // the one in force: its pages; neither: the LSM order page, where one is turned on
        if have == self.mac_want || have.is_empty() {
            return None;
        }
        let (name, other) = if self.mac_want == "apparmor" { ("AppArmor", "SELinux") } else { ("SELinux", "AppArmor") };
        let tool = if self.mac_want == "apparmor" { Tool::AppArmor } else { Tool::Selinux };
        let state = self.controls.state_of(tool).map(|(s, _)| s).unwrap_or_default();
        let mut l = vec![Line::from(Span::styled(format!("{name} isn't what this kernel enforces."), Style::new().fg(YELLOW).add_modifier(Modifier::BOLD))), Line::from("")];
        if !state.is_empty() {
            l.push(kv("State", state, FG));
        }
        l.push(Line::from(""));
        l.push(Line::from(format!("This kernel enforces {other}: its profiles and policy are under Security › Controls › {other}. One of the two runs at a time, so {name} has nothing to manage here.")));
        Some(l)
    }

    /// The section with the full catalog and no results yet.
    pub fn new(sh: &Shared) -> Security {
        Security {
            family: sh.distro.family,
            distro: sh.distro.clone(),
            catalog: catalog::all(),
            findings: vec![],
            loader: Loader::default(),
            table: TableView::default(),
            detail: TextPane::default(),
            picked: BTreeSet::new(),
            only_problems: false,
            history_mode: false,
            history_denied: None,
            history: vec![],
            htable: TableView::default(),
            audited: None,
            certs: Default::default(),
            cert_mode: false,
            mac: crate::views::mac::MacView::new(sh.distro.family),
            mac_mode: false,
            mac_want: "apparmor",
            controls: crate::views::controls::ControlsView::new(sh.distro.family),
            controls_mode: false,
        }
    }

    /// A check by id, with its index (which is also its finding's index).
    fn check(&self, id: &str) -> Option<(usize, &Check)> {
        self.catalog.iter().enumerate().find(|(_, c)| c.id == id)
    }

    /// Refill the checks table, problems first; the first column marks selected (■) and
    /// automatically fixable (·) checks.
    fn rebuild(&mut self) {
        let mut order: Vec<(&Check, &Finding)> = self.catalog.iter().zip(&self.findings).collect();
        // problems first (fail, error, warn), then info and pass, N/A last; catalog order within
        order.sort_by_key(|(_, f)| std::cmp::Reverse(if f.status == Status::Na { 0 } else { f.status.rank() }));
        let rows = order
            .into_iter()
            .filter(|(_, f)| !self.only_problems || matches!(f.status, Status::Fail | Status::Warn | Status::Error))
            .map(|(c, f)| {
                let (label, color) = status_style(f.status);
                let mark = if self.picked.contains(c.id) { "■" } else if fixable(c, f) { "·" } else { " " };
                TRow::new(c.id, vec![mark.into(), label, c.severity.label().into(), c.category.label().into(), c.title.into()])
                    .color(0, ACCENT)
                    .color(1, color)
                    .color(2, match c.severity {
                        security::Severity::High => RED,
                        security::Severity::Medium => YELLOW,
                        security::Severity::Low => MUTED,
                    })
                    .color(3, DIM)
                    .search(format!("{} {}", c.id, f.detail))
            })
            .collect();
        self.table.set_rows(rows);
        self.update_detail();
    }

    /// Show the selected check in the detail pane.
    fn update_detail(&mut self) {
        let Some(id) = self.table.selected().map(|r| r.key.clone()) else {
            self.detail.set(vec![]);
            return;
        };
        let Some((i, c)) = self.check(&id) else { return };
        let Some(f) = self.findings.get(i) else { return };
        let (label, color) = status_style(f.status);
        let mut v = vec![
            Line::from(Span::styled(c.title.to_string(), bold(FG))),
            Line::from(Span::styled(format!("{} · {} · severity {}", c.id, c.category.label(), c.severity.label()), fg(MUTED))),
            Line::from(""),
            Line::from(vec![Span::styled(format!(" {label} "), ratatui::style::Style::new().fg(BG).bg(color)), Span::styled(format!("  {}", f.detail), fg(FG))]),
            Line::from(""),
        ];
        let fix = if !c.has_fix() {
            ("guidance only: no automatic fix".to_string(), MUTED)
        } else if !c.bulk {
            ("automatic fix (f); excluded from bulk selection because of lockout or breakage risk".to_string(), YELLOW)
        } else {
            ("automatic fix: f for this one, space to add it to a selection".to_string(), GREEN)
        };
        v.push(kv("Fix", fix.0, fix.1));
        v.push(Line::from(""));
        v.push(heading("Why it matters"));
        v.push(Line::from(Span::styled(c.why.to_string(), fg(FG))));
        if !c.risk.is_empty() {
            v.push(Line::from(""));
            v.push(heading("What the fix can break"));
            v.push(Line::from(Span::styled(c.risk.to_string(), fg(YELLOW))));
        }
        if !f.items.is_empty() {
            v.push(Line::from(""));
            v.push(heading("Evidence"));
            for it in f.items.iter().take(60) {
                v.push(Line::from(Span::styled(format!("  • {it}"), fg(FG))));
            }
        }
        let refs = c.refs.list_for(&self.distro);
        if !refs.is_empty() {
            v.push(Line::from(""));
            v.push(heading("References"));
            for (k, val) in refs {
                v.push(Line::from(vec![Span::styled(format!("  {k}: "), fg(MUTED)), Span::styled(val.to_string(), fg(CYAN))]));
            }
        }
        // what opens: written out as addresses, which a click and the terminal's own links take
        let links = crate::refs::find(&[c.why, c.risk, c.refs.other, security::learn::more(c.id)].join("\n"), true).into_iter().filter(|l| !security::learn::foreign(&l.path, self.family)).collect::<Vec<_>>();
        if !links.is_empty() {
            v.push(Line::from(""));
            v.push(heading("Read more (click an address)"));
            for l in links {
                v.push(Line::from(vec![Span::styled(format!("  {}", l.path), fg(CYAN)), Span::styled(format!("  {}", l.note), fg(MUTED))]));
            }
        }
        self.detail.scroll = 0;
        self.detail.set(v);
    }

    /// Refill the history table.
    fn rebuild_history(&mut self) {
        let rows = self
            .history
            .iter()
            .map(|r| {
                let state = r.state();
                TRow::new(r.id.clone(), vec![r.time.clone(), r.title.clone(), r.source.clone(), r.actor.clone(), state.clone()]).color(4, if r.rolled_back.is_some() { DIM } else { GREEN }).color(0, MUTED)
            })
            .collect();
        self.htable.set_rows(rows);
    }

    /// One plan that fixes these checks together, made against the system as it is now.
    fn fix(&self, ids: &[&'static str]) -> Act {
        let checks: Vec<&Check> = ids.iter().filter_map(|id| self.check(id).map(|(_, c)| c)).collect();
        if checks.is_empty() {
            return Act::None;
        }
        // Each fix reads files and runs checkers (sshd -T, visudo...): many take seconds, so the
        // plan is worked out in the background while the panel says so.
        let owned: Vec<Check> = checks.into_iter().cloned().collect();
        let family = self.family;
        let n = owned.len();
        Act::Prepare {
            title: if n == 1 { format!("Fix: {}", owned[0].title) } else { format!("Fix {n} checks") },
            job: Box::new(move || {
                let refs: Vec<&Check> = owned.iter().collect();
                security::plan_fix(&Ctx::system(family), &refs)
            }),
        }
    }

    /// The line above the table: score, counts per status, the selection and the audit time.
    fn summary_line(&self) -> Line<'static> {
        if self.findings.is_empty() {
            return Line::from(Span::styled(format!(" {} auditing {} checks…", spinner(), self.catalog.len()), fg(MUTED)));
        }
        let score = security::score(&self.catalog, &self.findings);
        let mut spans = vec![Span::styled(" Hardening score ", fg(MUTED))];
        if let Some(s) = score {
            spans.push(Span::styled(format!("{s}%"), bold(if s >= 80 { GREEN } else if s >= 60 { YELLOW } else { RED })));
        }
        for (st, n) in checks::status_counts(&self.findings) {
            if n > 0 {
                let (l, c) = status_style(st);
                spans.push(Span::styled(format!("   {n} {l}"), fg(c)));
            }
        }
        if !self.picked.is_empty() {
            spans.push(Span::styled(format!("   {} selected (F fixes them)", self.picked.len()), bold(ACCENT)));
        }
        if let Some(t) = &self.audited {
            spans.push(Span::styled(format!("   audited {t}"), fg(DIM)));
        }
        if self.loader.busy() {
            spans.push(Span::styled(format!("   {} re-auditing", spinner()), fg(MUTED)));
        }
        Line::from(spans)
    }
}

impl View for Security {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Security"
    }

    /// Run the audit in the background, and load the change history.
    fn activate(&mut self, sh: &Shared) {
        let fam = self.family;
        if !self.loader.fresh() {
            self.loader.start(move || {
                let ctx = Ctx::system(fam);
                security::audit(&ctx, &catalog::all())
            });
        }
        self.history = sh.engine().history();
        self.rebuild_history();
    }

    /// Take in a finished audit: drop selections that are no longer fixable and share the score
    /// with the dashboard and the sidebar.
    fn poll(&mut self, sh: &Shared) {
        self.certs.poll();
        self.mac.poll();
        self.controls.poll();
        if let Some(f) = self.loader.poll() {
            self.findings = f;
            self.audited = Some(crate::util::iso_utc(crate::util::now_epoch()).replace('T', " "));
            self.picked.retain(|id| {
                self.catalog.iter().zip(&self.findings).any(|(c, f)| c.id == *id && fixable(c, f))
            });
            // the Controls tab shows how the checks about each control stand
            self.controls.set_checks(self.catalog.iter().zip(&self.findings).map(|(c, f)| (c.id.to_string(), f.status)).collect());
            let mut s = sh.summary.borrow_mut();
            s.score = security::score(&self.catalog, &self.findings);
            s.failing = self.findings.iter().filter(|f| f.status == Status::Fail).count();
            drop(s);
            self.rebuild();
        }
    }

    /// The summary line, then the checks with the detail pane, or the history.
    fn draw(&mut self, f: &mut Frame, area: Rect, sh: &Shared) {
        let [top, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(5)]).areas(area);
        if self.cert_mode {
            self.certs.draw(f, area);
            return;
        }
        if self.mac_mode {
            match self.lsm_elsewhere() {
                Some(lines) => f.render_widget(Paragraph::new(lines).wrap(ratatui::widgets::Wrap { trim: false }).block(block(if self.mac_want == "apparmor" { "AppArmor" } else { "SELinux" }, false)), area),
                None => self.mac.draw(f, area),
            }
            return;
        }
        if self.controls_mode {
            self.controls.draw(f, area);
            return;
        }
        f.render_widget(Paragraph::new(self.summary_line()), top);
        if let (true, Some(why)) = (self.history_mode, &self.history_denied) {
            placeholder(f, body, "Change history", why, YELLOW);
            return;
        }
        if self.history_mode {
            self.htable.render(
                f,
                body,
                "Change history (Enter rolls back the selected change)",
                &["TIME", "CHANGE", "SOURCE", "BY", "STATE"],
                &[Constraint::Length(21), Constraint::Min(30), Constraint::Length(22), Constraint::Length(16), Constraint::Length(26)],
                true,
            );
            return;
        }
        let [list, detail] = Layout::horizontal([Constraint::Percentage(56), Constraint::Percentage(44)]).areas(body);
        let mut title = "Checks".to_string();
        if !sh.is_root {
            title.push_str(" · run as root for complete results");
        }
        if self.findings.is_empty() {
            placeholder(f, list, &title, &format!("{} running {} checks…", spinner(), self.catalog.len()), MUTED);
        } else {
            self.table.render(f, list, &title, &["", "STATUS", "SEV", "AREA", "CHECK"], &[Constraint::Length(1), Constraint::Length(6), Constraint::Length(6), Constraint::Length(8), Constraint::Min(20)], true);
        }
        self.detail.render(f, detail, "Details (J/K scroll)", false);
    }

    /// History: Enter or u rolls back the selected change, z or Esc goes back. Checks: f fixes
    /// one, space selects, a selects every low-risk fix, c clears, F fixes the selection, o
    /// filters, J/K scroll the details, z opens the history, u rolls back the last change.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.cert_mode {
            return self.certs.key(k, sh);
        }
        if self.mac_mode {
            if self.lsm_elsewhere().is_some() {
                return Act::None;
            }
            // neither in force: AppArmor's tools can be installed from its page
            if k.code == KeyCode::Char('i') && self.mac_want == "apparmor" && self.mac.lsm() == Some("") {
                return self.controls.install_apparmor();
            }
            return self.mac.key(k);
        }
        if self.controls_mode {
            return self.controls.key(k);
        }
        if self.history_mode {
            if self.htable.nav(k.code) {
                return Act::None;
            }
            return match k.code {
                KeyCode::Char('z') | KeyCode::Esc => {
                    self.history_mode = false;
                    Act::None
                }
                KeyCode::Enter | KeyCode::Char('u') => {
                    let Some(id) = self.htable.selected().map(|r| r.key.clone()) else { return Act::None };
                    match self.history.iter().find(|r| r.id == id) {
                        Some(r) if r.rolled_back.is_some() => Act::info("that change was already rolled back"),
                        Some(r) if !r.undoable() => Act::info("that change can't be undone: its steps were one-way"),
                        Some(r) => Act::Rollback(r.clone()),
                        None => Act::None,
                    }
                }
                _ => Act::None,
            };
        }
        if self.table.nav(k.code) {
            self.update_detail();
            return Act::None;
        }
        match k.code {
            KeyCode::Char('J') => {
                self.detail.nav(KeyCode::Down);
                Act::None
            }
            KeyCode::Char('K') => {
                self.detail.nav(KeyCode::Up);
                Act::None
            }
            KeyCode::Enter | KeyCode::Char('f') => {
                let Some(id) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                let Some((_, c)) = self.check(&id) else { return Act::None };
                let cid = c.id;
                self.fix(&[cid])
            }
            KeyCode::Char(' ') => {
                let Some(id) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                let Some((i, c)) = self.check(&id) else { return Act::None };
                let (cid, can_fix, bulk) = (c.id, self.findings.get(i).is_some_and(|f| fixable(c, f)), c.bulk);
                let act = if self.picked.remove(cid) {
                    Act::None
                } else if !can_fix {
                    Act::info("nothing to fix automatically for this check")
                } else if !bulk {
                    Act::warn("this fix has lockout or breakage risk, so it isn't part of a selection: fix it on its own with f")
                } else {
                    self.picked.insert(cid);
                    Act::None
                };
                self.rebuild();
                self.table.move_by(1);
                self.update_detail();
                act
            }
            KeyCode::Char('a') => {
                let ids: Vec<&'static str> = self.catalog.iter().zip(&self.findings).filter(|(c, f)| c.bulk && fixable(c, f)).map(|(c, _)| c.id).collect();
                let n = ids.len();
                self.picked.extend(ids);
                self.rebuild();
                Act::info(format!("selected {n} fixable checks (risky ones are left out); review with F"))
            }
            KeyCode::Char('c') => {
                self.picked.clear();
                self.rebuild();
                Act::None
            }
            KeyCode::Char('F') => {
                if self.picked.is_empty() {
                    return Act::info("select checks with space (or a for all low-risk fixes) first");
                }
                let ids: Vec<&'static str> = self.picked.iter().copied().collect();
                self.fix(&ids)
            }
            KeyCode::Char('o') => {
                self.only_problems = !self.only_problems;
                self.rebuild();
                Act::None
            }
            KeyCode::Char('z') => self.set_tab(1, sh),
            KeyCode::Char('u') => {
                if let Err(e) = sh.engine().history_access() {
                    return Act::info(e);
                }
                // Changes made from other sections since this list was loaded count too.
                self.history = sh.engine().history();
                self.rebuild_history();
                match self.history.iter().find(|r| r.undoable()) {
                    Some(r) => Act::Rollback(r.clone()),
                    None => Act::info("no change to roll back"),
                }
            }
            _ => Act::None,
        }
    }

    /// Keep the detail pane on the selected check while filtering.
    fn on_filter(&mut self) {
        self.update_detail();
    }

    /// After a change: clear the selection and audit again.
    fn applied(&mut self, sh: &Shared) {
        if self.cert_mode {
            self.certs.activate(sh);
        }
        if self.mac_mode {
            self.mac.activate();
        }
        if self.controls_mode {
            self.controls.activate();
        }
        self.picked.clear();
        self.activate(sh);
    }

    /// The keys of the current mode.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        if self.cert_mode {
            return self.certs.hints();
        }
        if self.mac_mode {
            if self.lsm_elsewhere().is_some() {
                return Vec::new();
            }
            let mut v = self.mac.hints();
            if self.mac_want == "apparmor" && self.mac.lsm() == Some("") {
                v.insert(0, ("i", "install AppArmor"));
            }
            return v;
        }
        if self.controls_mode {
            return self.controls.hints();
        }
        if self.history_mode {
            if self.history_denied.is_some() { Vec::new() } else { vec![("Enter", "roll back")] }
        } else {
            vec![("f", "fix"), ("Space", "select"), ("a", "select low-risk"), ("F", "fix selected"), ("u", "undo last")]
        }
    }

    /// AppArmor and SELinux: their forms (the SELinux mode, a port label, a file context, a new AppArmor
    /// profile, the LSM order...).
    fn form(&mut self, tag: &str, values: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        if tag.starts_with("f2b-") || tag.starts_with("audit-") {
            return self.controls.form(tag, &values);
        }
        self.mac.form(tag, &values)
    }

    /// AppArmor: a profile or its local overrides, edited (checked with
    /// apparmor_parser, then loaded: see confedit).
    fn edited(&mut self, path: &str, content: String, existed: bool, _sh: &Shared) -> Act {
        Act::Confirm(crate::sys::confedit::plan(path, &content, existed))
    }

    /// Certificates: the CA path typed for n.
    fn input(&mut self, tag: &str, value: String, sh: &Shared) -> Act {
        self.certs.input(tag, value, sh)
    }

    /// The checks, the change history (z also switches), certificates, access control, and the
    /// security controls: their overview, then a page each for the ones the panel manages.
    fn tabs(&self) -> &'static [&'static str] {
        &["Checks", "Change history", "Certificates", "Controls", "auditd", "AppArmor", "SELinux", "fail2ban", "AIDE"]
    }

    /// auditd, AppArmor, SELinux, fail2ban and AIDE sit under Controls in the sidebar tree.
    fn tab_depth(&self, i: usize) -> u8 {
        u8::from(i > CONTROLS)
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        if self.controls_mode {
            CONTROLS + self.controls.page_index()
        } else if self.mac_mode {
            if self.mac_want == "apparmor" { APPARMOR } else { APPARMOR + 1 }
        } else if self.cert_mode {
            2
        } else {
            usize::from(self.history_mode)
        }
    }

    /// Show the checks (0) or the change history (1), which is read afresh each time and opens
    /// on the newest change.
    fn set_tab(&mut self, i: usize, sh: &Shared) -> Act {
        self.cert_mode = i == 2;
        self.mac_mode = i == APPARMOR || i == APPARMOR + 1;
        self.controls_mode = i >= CONTROLS && !self.mac_mode;
        if self.mac_mode {
            self.history_mode = false;
            self.mac_want = if i == APPARMOR { "apparmor" } else { "selinux" };
            self.mac.activate();
            // the overview says why the other one isn't here
            self.controls.activate();
            return Act::None;
        }
        if i >= CONTROLS {
            self.history_mode = false;
            self.controls.open(i - CONTROLS);
            return Act::None;
        }
        if i == 2 {
            self.history_mode = false;
            self.certs.activate(sh);
            return Act::None;
        }
        if i == 0 {
            self.history_mode = false;
            return Act::None;
        }
        // without root the tab opens and says why it is empty: refusing to switch kept v (next
        // sub-tab) on Checks, with Certificates and Controls behind it out of reach
        self.history_denied = sh.engine().history_access().err();
        self.history = if self.history_denied.is_some() { Vec::new() } else { sh.engine().history() };
        self.rebuild_history();
        // a selection kept from an earlier visit would point at an older change once new ones
        // are on top
        self.htable.state.select(if self.htable.len() > 0 { Some(0) } else { None });
        self.history_mode = true;
        Act::None
    }

    /// Problems only (o), on the checks.
    fn chips(&self) -> Vec<Chip> {
        if self.mac_mode {
            return if self.lsm_elsewhere().is_some() { Vec::new() } else { self.mac.chips() };
        }
        if self.controls_mode {
            return self.controls.chips();
        }
        if self.history_mode || self.cert_mode { Vec::new() } else { vec![Chip::new("Problems only", KeyCode::Char('o'), self.only_problems)] }
    }

    /// The table shown, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.mac_mode {
            Some(self.mac.table_mut())
        } else if self.controls_mode {
            Some(self.controls.table_mut())
        } else if self.cert_mode {
            Some(&mut self.certs.table)
        } else if self.history_mode {
            Some(&mut self.htable)
        } else {
            Some(&mut self.table)
        }
    }

    /// The hardening score after the sidebar label, colored by how good it is.
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        if self.findings.is_empty() {
            return None;
        }
        security::score(&self.catalog, &self.findings).map(|s| (format!("{s}%"), if s >= 80 { GREEN } else if s >= 60 { YELLOW } else { RED }))
    }
}
