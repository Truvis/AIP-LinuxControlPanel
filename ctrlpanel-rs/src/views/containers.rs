// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Containers: Docker and Podman containers and libvirt VMs, whether each runs, and starting,
//! stopping, restarting, logs, settings, restart policy and deleting (see sys::containers).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;

use crate::app::{Act, Field, Loader, Shared, View};
use crate::sys::containers::{self, Item};
use crate::ui::*;

/// The Containers section.
#[derive(Default)]
pub struct Containers {
    /// What the engines report.
    items: Vec<Item>,
    /// Engines that answered with an error.
    notes: Vec<String>,
    /// Asks the engines in the background.
    loader: Loader<(Vec<Item>, Vec<String>)>,
    /// The table.
    table: TableView,
    /// Read at least once.
    loaded: bool,
    /// The container the restart-policy form is for.
    target: Option<Item>,
}

impl Containers {
    /// The selected item.
    fn selected(&self) -> Option<&Item> {
        let k = self.table.selected()?.key.clone();
        self.items.iter().find(|i| format!("{}/{}", i.engine, i.name) == k)
    }

    /// Refill the table: running first.
    fn rebuild(&mut self) {
        let mut v = self.items.clone();
        v.sort_by(|a, b| b.running().cmp(&a.running()).then(a.name.cmp(&b.name)));
        let rows = v
            .iter()
            .map(|i| {
                let c: Color = if i.running() { GREEN } else if i.state.contains("paused") { YELLOW } else { DIM };
                TRow::new(format!("{}/{}", i.engine, i.name), vec![i.name.clone(), i.engine.clone(), i.state.clone(), i.status.clone(), i.image.clone(), i.ports.clone(), i.restart.clone()]).color(2, c)
            })
            .collect();
        self.table.set_rows(rows);
    }
}

impl View for Containers {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Containers"
    }

    /// Ask the engines, in the background.
    fn activate(&mut self, _sh: &Shared) {
        if !self.loader.busy() {
            self.loader.start(containers::all);
        }
    }

    /// Take in the answer.
    fn poll(&mut self, _sh: &Shared) {
        if let Some((items, notes)) = self.loader.poll() {
            self.items = items;
            self.notes = notes;
            self.loaded = true;
            self.rebuild();
        }
    }

    /// Every 5 seconds while shown: states change by themselves.
    fn tick(&mut self, sh: &Shared) {
        if crate::util::now_epoch().is_multiple_of(5) {
            self.activate(sh);
        }
    }

    /// The table, or why there is nothing.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        if !self.loaded {
            placeholder(f, area, "Containers", &format!("{} asking docker, podman and libvirt…", spinner()), MUTED);
            return;
        }
        if self.items.is_empty() {
            let why = if self.notes.is_empty() { "no containers or VMs".to_string() } else { self.notes.join("; ") };
            placeholder(f, area, "Containers", &why, MUTED);
            return;
        }
        self.table.render(
            f,
            area,
            "Containers and VMs (Enter: settings · l: logs)",
            &["NAME", "ENGINE", "STATE", "STATUS", "IMAGE", "PORTS", "RESTART"],
            &[Constraint::Length(24), Constraint::Length(8), Constraint::Length(10), Constraint::Length(26), Constraint::Length(30), Constraint::Length(24), Constraint::Min(14)],
            true,
        );
    }

    /// s, x, r: start, stop, restart; l: logs; Enter: settings; p: restart policy; D: delete.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        let Some(i) = self.selected().cloned() else { return Act::None };
        match k.code {
            KeyCode::Char('s') => Act::plan(containers::action_plan(&i, "start")),
            KeyCode::Char('x') => Act::plan(containers::action_plan(&i, "stop")),
            KeyCode::Char('r') => Act::plan(containers::action_plan(&i, "restart")),
            KeyCode::Char('D') => Act::plan(containers::remove_plan(&i)),
            KeyCode::Char('l') => Act::read(format!("Reading {}'s log", i.name), move || Ok((format!("{}: newest log lines", i.name), crate::views::plain(&containers::logs(&i), FG)))),
            KeyCode::Enter => Act::read(format!("Reading {}'s settings", i.name), move || {
                let pairs = containers::inspect(&i);
                let w = pairs.iter().map(|(k, _)| k.len()).max().unwrap_or(8) + 2;
                Ok((format!("{} ({})", i.name, i.engine), pairs.into_iter().map(|(k, v)| kvw(&k, v, w, FG)).collect()))
            }),
            KeyCode::Char('p') if i.engine == "docker" => {
                let cur = i.restart.split(':').next().filter(|p| !p.is_empty()).unwrap_or("no").to_string();
                self.target = Some(i);
                Act::Form { title: " Restart policy ".into(), tag: "restart", fields: vec![Field::choice("Policy", &cur, &["no", "always", "unless-stopped", "on-failure"], "when Docker starts it again by itself (at boot too, for always and unless-stopped)")] }
            }
            KeyCode::Char('p') => Act::info("restart policies are set here for Docker; for Podman, set Restart= in its quadlet or unit"),
            _ => Act::None,
        }
    }

    /// The restart policy chosen.
    fn form(&mut self, tag: &str, v: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        match (tag, &self.target) {
            ("restart", Some(i)) => containers::restart_policy_plan(i, v.first().map_or("", String::as_str)).map(Act::Confirm),
            _ => Ok(Act::None),
        }
    }

    /// Engines that didn't answer.
    fn tab_note(&self, _sh: &Shared) -> String {
        self.notes.join("; ")
    }

    /// The keys.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("Enter", "settings"), ("s/x/r", "start/stop/restart"), ("l", "logs"), ("p", "restart policy"), ("D", "delete (stopped)")]
    }

    /// The table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }

    /// How many run, after the sidebar label.
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        let n = self.items.iter().filter(|i| i.running()).count();
        (n > 0).then(|| (n.to_string(), GREEN))
    }
}
