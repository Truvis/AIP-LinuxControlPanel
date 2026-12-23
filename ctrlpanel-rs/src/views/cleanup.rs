// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Clean-up: what each task would free, what it would remove, and running it with the
//! distribution's own tool after a preview.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

use crate::app::{Act, Loader, Shared, View};
use crate::cleanup::{self, Estimate, TASKS};
use crate::distro::Family;
use crate::ui::*;
use crate::util::fmt_bytes;

/// The Clean-up section: the tasks with what each would free, and the selected one explained.
#[derive(Default)]
pub struct Cleanup {
    /// The task table.
    table: TableView,
    /// The selected task: why, the risk, the estimate and the candidates.
    detail: TextPane,
    /// Measures every task in the background.
    loader: Loader<Vec<Estimate>>,
    /// The estimates, in TASKS order; empty while measuring.
    est: Vec<Estimate>,
    /// The distribution family, kept from activate.
    family: Option<Family>,
}

impl Cleanup {
    /// Refill the task table: unavailable tasks dimmed, those with something to free green.
    fn rebuild(&mut self) {
        let rows = TASKS
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let e = self.est.get(i);
                let size = e.map(Estimate::size_label).unwrap_or_else(|| spinner().into());
                let detail = e.map(|e| e.detail.clone()).unwrap_or_default();
                let c = match e {
                    Some(e) if !e.available => DIM,
                    Some(e) if e.ready => GREEN,
                    _ => MUTED,
                };
                TRow::new(t.id, vec![t.title.into(), size, detail]).color(1, c).color(0, if e.is_some_and(|e| !e.available) { DIM } else { FG }).color(2, MUTED)
            })
            .collect();
        self.table.set_rows(rows);
        self.update_detail();
    }

    /// Show the selected task in the detail pane.
    fn update_detail(&mut self) {
        let Some(id) = self.table.selected().map(|r| r.key.clone()) else { return };
        let Some((i, t)) = TASKS.iter().enumerate().find(|(_, t)| t.id == id) else { return };
        let mut v = vec![Line::from(Span::styled(t.title, bold(FG))), Line::from(""), Line::from(Span::styled(t.why, fg(FG)))];
        if !t.risk.is_empty() {
            v.push(Line::from(""));
            v.push(Line::from(Span::styled(format!("Careful: {}", t.risk), fg(YELLOW))));
        }
        if let Some(e) = self.est.get(i) {
            v.push(Line::from(""));
            v.push(kv("Would free", e.size_label(), if e.ready { GREEN } else { MUTED }));
            v.push(kv("Found", e.detail.clone(), FG));
            if !e.items.is_empty() {
                v.push(Line::from(""));
                v.push(heading("Candidates"));
                v.extend(e.items.iter().take(200).map(|s| Line::from(Span::styled(format!("  {s}"), fg(FG)))));
            }
        }
        self.detail.scroll = 0;
        self.detail.set(v);
    }

    /// Bytes all the ready tasks would free together.
    fn total(&self) -> u64 {
        self.est.iter().filter(|e| e.ready).filter_map(|e| e.bytes).sum()
    }
}

impl View for Cleanup {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Clean-up"
    }

    /// Measure every task again in the background (R comes here too).
    fn activate(&mut self, sh: &Shared) {
        let f = sh.distro.family;
        self.family = Some(f);
        if !self.loader.fresh() {
            self.est.clear();
            self.loader.start(move || TASKS.iter().map(|t| cleanup::estimate(t, f)).collect());
        }
        self.rebuild();
    }

    /// Take in the estimates.
    fn poll(&mut self, _sh: &Shared) {
        if let Some(e) = self.loader.poll() {
            self.est = e;
            self.rebuild();
        }
    }

    /// The task table, titled with the total, over the detail pane.
    fn draw(&mut self, f: &mut Frame, area: Rect, sh: &Shared) {
        let [list, detail] = Layout::vertical([Constraint::Length(TASKS.len() as u16 + 3), Constraint::Min(5)]).areas(area);
        let title = if self.loader.busy() { format!("Clean-up {} measuring", spinner()) } else { format!("Clean-up · about {} can be freed", fmt_bytes(self.total())) };
        let title = if sh.is_root { title } else { format!("{title} · some sizes need root") };
        self.table.render(f, list, &title, &["TASK", "FREES", "WHAT WAS FOUND"], &[Constraint::Length(32), Constraint::Length(11), Constraint::Min(20)], true);
        self.detail.render(f, detail, "Details (J/K scroll)", false);
    }

    /// Enter or x previews and runs the selected task (when it is available and has something to
    /// free); J/K scroll the details.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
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
            KeyCode::Enter | KeyCode::Char('x') => {
                let Some(id) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                let Some((i, t)) = TASKS.iter().enumerate().find(|(_, t)| t.id == id) else { return Act::None };
                match self.est.get(i) {
                    Some(e) if !e.available => return Act::info(e.detail.clone()),
                    Some(e) if !e.ready => return Act::info(format!("nothing to clean: {}", e.detail)),
                    None => return Act::info("still measuring"),
                    _ => {}
                }
                // some work the list out again (apt-get -s autoremove, the files in /var/crash)
                let family = sh.distro.family;
                Act::Prepare { title: format!("Preparing: {}", t.title), job: Box::new(move || cleanup::plan(t, family)) }
            }
            _ => Act::None,
        }
    }

    /// Keep the detail pane on the selected task while filtering.
    fn on_filter(&mut self) {
        self.update_detail();
    }

    /// The keys of this section.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("Enter", "preview and run"), ("R", "measure again")]
    }

    /// The task table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }

    /// The total after the sidebar label, once it reaches 100 MiB.
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        let t = self.total();
        (t >= 100 * 1024 * 1024).then(|| (fmt_bytes(t).replace(".0", "").replace(" ", ""), YELLOW))
    }
}
