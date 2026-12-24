// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! systemd services, timers and sockets: state, enablement, sandboxing exposure score,
//! start/stop/restart/enable/disable through the change engine, and a jump to the logs.

use std::collections::HashMap;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;
use ratatui::text::Line;

use crate::app::{Act, Field, Loader, Shared, View};
use crate::sys::startup::{self, UnitAction, UnitFile};
use crate::sys::systemd::{self, Timer, Unit};
use crate::ui::*;

/// The sub-views, cycled with v.
const SUBS: [&str; 3] = ["Services", "Timers", "Sockets"];

/// The Services section: services, timers or sockets with their state, enablement and
/// sandboxing exposure, and the actions on them.
#[derive(Default)]
pub struct Services {
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The table of the current sub-view.
    table: TableView,
    /// Loads services or sockets in the background.
    units: Loader<Result<Vec<Unit>, String>>,
    /// Loads timers in the background.
    timers: Loader<Result<Vec<Timer>, String>>,
    /// Scores every service's sandboxing with `systemd-analyze security`, which is slow, once.
    expo: Loader<HashMap<String, (f64, String)>>,
    /// Exposure score (0 to 10, lower is better) and label per service.
    exposure: HashMap<String, (f64, String)>,
    /// The services or sockets last loaded.
    data_units: Vec<Unit>,
    /// The timers last loaded.
    data_timers: Vec<Timer>,
    /// Why nothing can be listed (no systemd, say), shown instead of the table.
    err: Option<String>,
    /// f: show only failed units.
    failed_only: bool,
    /// The service the limits form is for.
    limits_for: String,
    /// How many services have failed, for the sidebar badge.
    failed: usize,
}

/// Color for an ACTIVE state: green up, red failed, yellow in between.
fn active_color(a: &str) -> Color {
    match a {
        "active" => GREEN,
        "failed" => RED,
        "activating" | "deactivating" | "reloading" => YELLOW,
        _ => DIM,
    }
}

/// Color for systemd-analyze security's exposure labels, from SAFE and OK to EXPOSED and
/// UNSAFE.
fn exposure_color(label: &str) -> Color {
    match label {
        "OK" | "SAFE" => GREEN,
        "MEDIUM" => YELLOW,
        "EXPOSED" | "UNSAFE" => RED,
        _ => DIM,
    }
}

impl Services {
    /// Load the current sub-view in the background, or say why systemd can't be asked.
    fn load(&mut self) {
        self.err = None;
        let kind = if self.sub == 2 { "socket" } else { "service" };
        // whether systemd answers is asked on the loader's thread too: a D-Bus round trip, up to
        // half a second on a busy system, and on the UI thread every tab switch waited for it
        if self.sub == 1 {
            self.timers.start(|| systemd::available().and_then(|()| systemd::timers()));
        } else {
            self.units.start(move || systemd::available().and_then(|()| systemd::units(kind)));
        }
    }

    /// Refill the table from the loaded data, honoring the failed-only filter.
    fn rebuild(&mut self) {
        if self.sub == 1 {
            let rows = self.data_timers.iter().map(|t| TRow::new(t.unit.clone(), vec![t.unit.clone(), t.next.clone(), t.last.clone(), t.activates.clone()])).collect();
            self.table.set_rows(rows);
            return;
        }
        let rows = self
            .data_units
            .iter()
            // units that are only referenced (load state not-found) aren't installed: skip them
            .filter(|u| u.load != "not-found" && (!self.failed_only || u.active == "failed"))
            .map(|u| {
                let (score, label) = self.exposure.get(&u.name).map(|(s, l)| (format!("{s:.1}"), l.clone())).unwrap_or_default();
                TRow::new(u.name.clone(), vec![u.name.clone(), u.active.clone(), u.sub.clone(), u.enabled.replace("enabled-runtime", "runtime"), if score.is_empty() { String::new() } else { format!("{score} {label}") }, u.description.clone()])
                    .color(1, active_color(&u.active))
                    .color(2, active_color(&u.active))
                    .color(3, if u.enabled.starts_with("enabled") { FG } else { DIM })
                    .color(4, exposure_color(&label))
            })
            .collect();
        self.table.set_rows(rows);
    }

    /// The selected row's unit name.
    fn selected_unit(&self) -> Option<String> {
        self.table.selected().map(|r| r.key.clone())
    }

    /// Offer start, stop, restart, enable or disable for the selected unit. A start or stop is
    /// undone by its opposite; a restart can't be taken back. Enabling and disabling go through
    /// the Startup section's plans, so both sections follow the same rules.
    fn action(&self, verb: &str) -> Act {
        let Some(u) = self.selected_unit() else { return Act::None };
        if !systemd::valid_unit(&u) {
            return Act::warn("unexpected unit name");
        }
        if verb == "enable" || verb == "disable" {
            // Same rules as the Startup section: core units, templates, static units, risk notes.
            // Ask systemd for the current state (the list may be stale), so the undo is right.
            let uf = match startup::lookup_unit(&u) {
                Ok(x) => x,
                Err(e) => match self.data_units.iter().find(|x| x.name == u) {
                    Some(x) => UnitFile { name: x.name.clone(), kind: u.rsplit('.').next().unwrap_or("").into(), state: x.enabled.clone(), active: x.active.clone(), ..Default::default() },
                    None => return Act::warn(e),
                },
            };
            return Act::plan(startup::unit_plan(&crate::fsys::Root::default(), &uf, if verb == "enable" { UnitAction::Enable } else { UnitAction::Disable }));
        }
        Act::plan(systemd::unit_action_plan(verb, &u, systemd::unit_now(&crate::util::run, &u).active))
    }
}

impl Services {
    /// Edit the selected unit, as `systemctl edit` does. `drop_in`: its override file,
    /// /etc/systemd/system/UNIT.d/override.conf (new: commented with the unit file, for
    /// reference). Otherwise the unit file itself: one in /etc in place; a vendor one as a full
    /// copy in /etc/systemd/system, which then takes its place (`systemctl edit --full`;
    /// systemd.unit(5), unit load path). Saving reloads systemd and offers a restart.
    fn edit_unit(&self, drop_in: bool) -> Act {
        let Some(u) = self.selected_unit() else { return Act::None };
        if !systemd::valid_unit(&u) || u.contains("@.") {
            return Act::warn("a template unit is edited through one of its instances");
        }
        let frag = crate::util::run(&["systemctl", "show", "-p", "FragmentPath", "--value", "--", &u]).out.trim().to_string();
        let root = crate::fsys::Root::default();
        let vendor = if frag.is_empty() { String::new() } else { root.read(&frag).ok().and_then(|b| String::from_utf8(b).ok()).unwrap_or_default() };
        if drop_in {
            let path = format!("/etc/systemd/system/{u}.d/override.conf");
            if root.exists(&path) {
                return Act::Edit { path, initial: None };
            }
            let section = match u.rsplit('.').next() {
                Some("socket") => "Socket",
                Some("timer") => "Timer",
                Some("mount") => "Mount",
                Some("path") => "Path",
                _ => "Service",
            };
            let mut t = format!("# Override for {u}: settings here win over the unit file (systemd.unit(5), drop-ins).\n# A list setting such as ExecStart= adds to the original: clear it first with an empty ExecStart=\n\n[{section}]\n\n");
            if !vendor.is_empty() {
                t.push_str(&format!("# {frag}, for reference:\n"));
                for l in vendor.lines() {
                    t.push_str(&format!("#   {l}\n"));
                }
            }
            return Act::Edit { path, initial: Some(t) };
        }
        if frag.is_empty() {
            return Act::warn(format!("{u} has no unit file (it is generated or transient): use o for an override"));
        }
        if frag.starts_with("/etc/") {
            return Act::Edit { path: frag, initial: None };
        }
        // a copy in /etc takes the vendor file's place; a package update no longer changes it
        Act::Edit { path: format!("/etc/systemd/system/{u}"), initial: Some(vendor) }
    }
}

impl View for Services {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Services"
    }

    /// Load the current sub-view, and score sandboxing in the background the first time.
    fn activate(&mut self, _sh: &Shared) {
        self.load();
        if self.exposure.is_empty() && !self.expo.busy() {
            self.expo.start(systemd::exposure_all);
        }
    }

    /// Pick up loaded units, timers or exposure scores; the failed count also goes to the sidebar.
    fn poll(&mut self, sh: &Shared) {
        if let Some(r) = self.units.poll() {
            match r {
                Ok(v) => {
                    if self.sub == 0 {
                        self.failed = v.iter().filter(|u| u.active == "failed").count();
                        sh.summary.borrow_mut().failed_units = Some(self.failed);
                    }
                    self.data_units = v;
                    self.rebuild();
                }
                Err(e) => self.err = Some(e),
            }
        }
        if let Some(r) = self.timers.poll() {
            match r {
                Ok(v) => {
                    self.data_timers = v;
                    self.rebuild();
                }
                Err(e) => self.err = Some(e),
            }
        }
        if let Some(e) = self.expo.poll() {
            self.exposure = e;
            self.rebuild();
        }
    }

    /// The sub-view tabs and the table, or the reason nothing can be listed.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let body = area;
        if let Some(e) = &self.err {
            placeholder(f, body, SUBS[self.sub], e, RED);
            return;
        }
        let loading = if self.units.busy() || self.timers.busy() { format!(" {}", spinner()) } else { String::new() };
        if self.sub == 1 {
            self.table.render(f, body, &format!("Timers{loading}"), &["TIMER", "NEXT", "LAST", "ACTIVATES"], &[Constraint::Percentage(35), Constraint::Length(14), Constraint::Length(14), Constraint::Min(20)], true);
        } else {
            let title = format!("{}{}{}", SUBS[self.sub], loading, if self.expo.busy() { "  (scoring sandboxing…)" } else { "" });
            self.table.render(
                f,
                body,
                &title,
                &["UNIT", "ACTIVE", "SUB", "ENABLED", "EXPOSURE", "DESCRIPTION"],
                &[Constraint::Percentage(30), Constraint::Length(10), Constraint::Length(9), Constraint::Length(9), Constraint::Length(13), Constraint::Min(20)],
                true,
            );
        }
    }

    /// v switches sub-view, f toggles failed-only (not for timers, which show no state), s/x/r start, stop
    /// and restart, e/d enable and disable, L sets a service's resource limits, l jumps to the logs, Enter
    /// shows details.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        match k.code {
            KeyCode::Char('f') if self.sub != 1 => {
                self.failed_only = !self.failed_only;
                self.rebuild();
                Act::None
            }
            KeyCode::Char('s') => self.action("start"),
            KeyCode::Char('x') => self.action("stop"),
            KeyCode::Char('r') => self.action("restart"),
            KeyCode::Char('e') => self.action("enable"),
            KeyCode::Char('u') => self.edit_unit(false),
            KeyCode::Char('o') => self.edit_unit(true),
            KeyCode::Char('L') if self.sub == 0 => {
                let Some(u) = self.selected_unit().filter(|u| u.ends_with(".service") && !u.contains("@.")) else { return Act::info("resource limits are set on a service") };
                use crate::sys::svclimits;
                let cur = svclimits::parse(&std::fs::read_to_string(svclimits::path(&u)).unwrap_or_default());
                self.limits_for = u.clone();
                Act::Form {
                    title: format!(" Resource limits of {u} "),
                    tag: "limits",
                    fields: vec![
                        Field::new("Memory max", cur.memory_max, "512M, 2G, 25% (of RAM) or infinity; empty: no limit set here"),
                        Field::new("CPU quota", cur.cpu_quota, "a percentage of one CPU: 50%, 200% (two CPUs)"),
                        Field::new("Tasks max", cur.tasks_max, "the most processes and threads"),
                        Field::new("Nice", cur.nice, "-20 (first) to 19 (last)"),
                        Field::new("Open files", cur.nofile, "a number, or SOFT:HARD"),
                    ],
                }
            }
            KeyCode::Char('d') => self.action("disable"),
            KeyCode::Char('l') => {
                // for a timer, the logs of the unit it activates
                let u = if self.sub == 1 { self.table.selected().and_then(|r| r.cells.get(3).cloned()) } else { self.selected_unit() };
                u.map_or(Act::None, |u| crate::views::unit_log(&u))
            }
            KeyCode::Enter => {
                let Some(u) = self.selected_unit() else { return Act::None };
                Act::read(format!("Reading {u}"), move || {
                    let mut lines = vec![heading("State")];
                    lines.extend(crate::views::unit_state(&u));
                    if u.ends_with(".service") {
                        lines.push(Line::from(""));
                        lines.push(heading("Sandboxing (systemd-analyze security, worst items first)"));
                        lines.extend(crate::views::plain(&systemd::exposure_detail(&u), YELLOW));
                    }
                    lines.push(Line::from(""));
                    lines.push(heading("Unit file and drop-ins"));
                    lines.extend(crate::views::plain(&systemd::cat(&u), FG));
                    Ok((u, lines))
                })
            }
            _ => Act::None,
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

    /// Show tab `i`.
    fn set_tab(&mut self, i: usize, _sh: &Shared) -> Act {
        self.sub = i;
        self.table = TableView::default();
        self.load();
        Act::None
    }

    /// Failed only (f), where the state is shown.
    fn chips(&self) -> Vec<Chip> {
        if self.sub == 1 { Vec::new() } else { vec![Chip::new("Failed only", KeyCode::Char('f'), self.failed_only)] }
    }

    /// The limits form: a drop-in, written like any unit file (systemd reloads; a restart is
    /// offered, which applies them).
    fn form(&mut self, tag: &str, v: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        if tag != "limits" {
            return Ok(Act::None);
        }
        use crate::sys::svclimits::{self, Limits};
        let get = |i: usize| v.get(i).cloned().unwrap_or_default();
        let l = Limits { memory_max: get(0), cpu_quota: get(1), tasks_max: get(2), nice: get(3), nofile: get(4) };
        let path = svclimits::path(&self.limits_for);
        let text = svclimits::dropin(&self.limits_for, &l)?;
        let existed = std::path::Path::new(&path).exists();
        let mut p = crate::sys::confedit::plan(&path, &text, existed);
        p.title = format!("Resource limits of {}", self.limits_for);
        Ok(Act::Confirm(p))
    }

    /// A unit file or override written: systemd reloads, then a restart is offered.
    fn edited(&mut self, path: &str, content: String, existed: bool, _sh: &Shared) -> Act {
        let mut p = crate::sys::confedit::plan(path, &content, existed);
        if !existed && !path.ends_with("override.conf") {
            p.notes.push("a full copy in /etc/systemd/system replaces the packaged unit: package updates to it no longer apply until you remove the copy".into());
        }
        Act::Confirm(p)
    }

    /// The keys of the tab shown: resource limits are a service's, and timers show no state to filter by.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        let mut v = vec![("Enter", "details"), ("s/x/r", "start/stop/restart"), ("e/d", "enable/disable"), ("u", "edit unit"), ("o", "override")];
        if self.sub == 0 {
            v.push(("L", "resource limits"));
        }
        v.push(("l", "logs"));
        if self.sub != 1 {
            v.push(("f", "failed"));
        }
        v
    }

    /// The current table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }

    /// The number of failed services, in red, after the sidebar label.
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        (self.failed > 0).then(|| (format!("{}✗", self.failed), RED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyModifiers;

    /// Every key in the bar does something on every tab: start, stop, restart, resource limits and
    /// Failed only were offered on Timers, where pressing them did nothing and said nothing.
    #[test]
    fn every_key_in_the_bar_acts() {
        let sh = Shared { distro: crate::distro::detect(), is_root: true, dry_run: true, summary: Default::default(), notice: None };
        for (sub, unit) in ["d3test.service", "d3test.timer", "d3test.socket"].into_iter().enumerate() {
            let mut v = Services { sub, ..Default::default() };
            v.table.set_rows(vec![TRow::new(unit, vec![unit.into(), "active".into(), "running".into(), "d3test.service".into()])]);
            v.table.select_pos(0);
            let toggles: Vec<KeyCode> = v.chips().iter().map(|c| c.key).collect();
            assert_eq!(toggles.is_empty(), sub == 1, "timers show no state, so there is nothing to show the failed ones of");
            for (keys, what) in v.hints() {
                for k in keys.split('/') {
                    let code = if k == "Enter" { KeyCode::Enter } else { KeyCode::Char(k.chars().next().unwrap()) };
                    let a = v.key(KeyEvent::new(code, KeyModifiers::NONE), &sh);
                    assert!(!matches!(a, Act::None) || toggles.contains(&code), "{}: {k} ({what}) does nothing", SUBS[sub]);
                }
            }
        }
    }
}
