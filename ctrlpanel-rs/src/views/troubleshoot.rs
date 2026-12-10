// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Troubleshoot: what is wrong right now, worst first, with why it matters and where to look
//! next (Enter goes there); and the USE grid (utilization, saturation, errors per resource) from
//! a few seconds of sampling. The checks are sys::troubleshoot's.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;
use ratatui::text::Line;

use crate::app::{Act, Loader, Shared, View};
use crate::security::Ctx;
use crate::sys::troubleshoot::{self, Report, Sev};
use crate::ui::*;

/// The tabs.
const TABS: [&str; 2] = ["Health", "Right now (USE)"];

/// How long a run samples the counters, in seconds.
const SAMPLE: f64 = 3.0;

/// The Troubleshoot section.
#[derive(Default)]
pub struct Troubleshoot {
    /// The tab shown.
    sub: usize,
    /// The last run.
    report: Option<Report>,
    /// Runs the checks in the background.
    loader: Loader<Report>,
    /// The findings, or the grid.
    table: TableView,
}

/// A severity's cell and color.
fn sev_cell(s: Option<Sev>) -> (String, Color) {
    match s {
        Some(Sev::Critical) => ("CRITICAL".into(), RED),
        Some(Sev::Warn) => ("warn".into(), YELLOW),
        Some(Sev::Info) => ("info".into(), CYAN),
        None => (String::new(), GREEN),
    }
}

impl Troubleshoot {
    /// Fill the table for the tab shown.
    fn rebuild(&mut self) {
        let Some(r) = &self.report else { return };
        let rows = if self.sub == 0 {
            r.findings
                .iter()
                .enumerate()
                .map(|(i, x)| {
                    let (lv, c) = sev_cell(Some(x.sev));
                    TRow::new(i.to_string(), vec![lv, x.resource.to_string(), x.what.clone(), x.next.label.to_string()]).color(0, c).color(2, if x.sev == Sev::Info { FG } else { c }).search(x.why.clone())
                })
                .collect()
        } else {
            r.grid
                .iter()
                .enumerate()
                .map(|(i, g)| {
                    let mut row = TRow::new(i.to_string(), vec![g.resource.to_string(), g.utilization.0.clone(), g.saturation.0.clone(), g.errors.0.clone()]);
                    for (col, cell) in [(1, &g.utilization), (2, &g.saturation), (3, &g.errors)] {
                        row = row.color(col, sev_cell(cell.1).1);
                    }
                    row
                })
                .collect()
        };
        self.table.set_rows(rows);
    }

    /// Run the checks again.
    fn run(&mut self, sh: &Shared) {
        if !self.loader.busy() {
            let family = sh.distro.family;
            self.loader.start(move || troubleshoot::run(&Ctx::system(family), SAMPLE));
        }
    }
}

impl View for Troubleshoot {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Troubleshoot"
    }

    /// Run the checks when the section opens (and on R).
    fn activate(&mut self, sh: &Shared) {
        self.run(sh);
    }

    /// Take in a run.
    fn poll(&mut self, _sh: &Shared) {
        if let Some(r) = self.loader.poll() {
            self.report = Some(r);
            self.rebuild();
        }
    }

    /// The findings, or the grid.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let Some(r) = &self.report else {
            placeholder(f, area, "Troubleshoot", &format!("{} checking errors, then saturation, then utilization ({SAMPLE:.0} s of sampling)…", spinner()), MUTED);
            return;
        };
        let running = if self.loader.busy() { format!(" · {} checking again", spinner()) } else { String::new() };
        if self.sub == 0 {
            if r.findings.is_empty() {
                placeholder(f, area, "Troubleshoot", &format!("nothing wrong found ({:.0} s sampled){running} · r: check again", r.sampled), GREEN);
                return;
            }
            let crit = r.findings.iter().filter(|x| x.sev == Sev::Critical).count();
            let warn = r.findings.iter().filter(|x| x.sev == Sev::Warn).count();
            let t = format!("{crit} critical, {warn} warnings, worst first (Enter: go there · i: why · r: check again){running}");
            self.table.render(f, area, &t, &["", "RESOURCE", "WHAT", "LOOK NEXT"], &[Constraint::Length(9), Constraint::Length(12), Constraint::Min(40), Constraint::Length(28)], true);
        } else {
            let t = format!("Utilization, saturation and errors over {:.1} s (Brendan Gregg's USE method){running}", r.sampled);
            self.table.render(f, area, &t, &["RESOURCE", "UTILIZATION", "SATURATION", "ERRORS"], &[Constraint::Length(10), Constraint::Length(30), Constraint::Min(30), Constraint::Length(30)], true);
        }
    }

    /// Enter goes where the finding points; i explains it; r runs the checks again.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        let pick = || -> Option<troubleshoot::Finding> {
            let i: usize = self.table.selected()?.key.parse().ok()?;
            self.report.as_ref()?.findings.get(i).cloned()
        };
        match k.code {
            KeyCode::Char('r') => {
                self.run(sh);
                Act::info(format!("checking again ({SAMPLE:.0} s of sampling)"))
            }
            KeyCode::Enter if self.sub == 0 => match pick() {
                Some(x) => Act::Open(x.next.section, x.next.tab),
                None => Act::None,
            },
            KeyCode::Char('i') if self.sub == 0 => match pick() {
                Some(x) => {
                    let (lv, c) = sev_cell(Some(x.sev));
                    Act::Detail(x.resource.to_string(), vec![kv("Level", lv, c), kv("What", x.what.clone(), FG), kv("Look next", x.next.label, CYAN), Line::from(""), Line::from(x.why.clone())])
                }
                None => Act::None,
            },
            _ => Act::None,
        }
    }

    /// The keys.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        if self.sub == 0 { vec![("Enter", "go there"), ("i", "why"), ("r", "check again")] } else { vec![("r", "check again")] }
    }

    /// The tabs.
    fn tabs(&self) -> &'static [&'static str] {
        &TABS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.sub
    }

    /// Show a tab.
    fn set_tab(&mut self, i: usize, _sh: &Shared) -> Act {
        self.sub = i;
        self.table = TableView::default();
        self.rebuild();
        Act::None
    }

    /// What couldn't be checked here.
    fn tab_note(&self, _sh: &Shared) -> String {
        self.report.as_ref().map(|r| r.skipped.join("; ")).unwrap_or_default()
    }

    /// The table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }

    /// How many critical findings, after the sidebar label.
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        let r = self.report.as_ref()?;
        let crit = r.findings.iter().filter(|x| x.sev == Sev::Critical).count();
        let warn = r.findings.iter().filter(|x| x.sev == Sev::Warn).count();
        if crit > 0 {
            Some((format!("{crit}!"), RED))
        } else if warn > 0 {
            Some((warn.to_string(), YELLOW))
        } else {
            None
        }
    }
}
