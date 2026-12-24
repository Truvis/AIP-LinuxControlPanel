// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Startup: what starts at boot, at login and on a schedule, and the boot settings. Every
//! change goes through the engine (preview, backup, rollback).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

use crate::app::{Act, Field, Loader, Shared, View};
use crate::distro::Family;
use crate::fsys::Root;
use crate::sys::startup::{self as st, BootReport, Guest, Item, UnitAction, UnitFile};
use crate::sys::systemd::{self, Timer};
use crate::ui::*;

/// The sub-views, cycled with v.
const SUBS: [&str; 5] = ["At boot", "Apps & scripts", "Scheduled", "VMs & containers", "Boot"];
/// The index of the VMs & containers sub-view.
const GUESTS: usize = 3;
/// The index of the Boot sub-view (a text pane, not a table).
const BOOT: usize = 4;

/// Everything the section lists, loaded together in the background.
#[derive(Default)]
struct Data {
    /// Service, socket, timer and path unit files.
    units: Vec<UnitFile>,
    /// Why the units couldn't be listed, if they couldn't.
    units_err: Option<String>,
    /// Autostart items other than units (desktop entries, rc.local, modules, hooks, ...).
    items: Vec<Item>,
    /// Scheduled items: cron, anacron, periodic scripts, at jobs.
    sched: Vec<Item>,
    /// systemd timers with their next and last run.
    timers: Vec<Timer>,
    /// The boot loader settings and boot time report.
    report: Option<BootReport>,
    /// VMs and containers that can start with the host.
    guests: Vec<Guest>,
    /// Managers that answered with an error, shown in the tab line.
    guest_notes: Vec<String>,
}

/// The Startup section.
#[derive(Default)]
pub struct Startup {
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// a: list every unit, not only those that start at boot.
    all: bool,
    /// The table of the current sub-view.
    table: TableView,
    /// The Boot sub-view's text.
    text: TextPane,
    /// Loads everything on a background thread.
    loader: Loader<Data>,
    /// What was loaded last.
    data: Data,
    /// The distribution family, kept from activate for the plans made later.
    family: Option<Family>,
}

/// Color for a unit's enablement state.
fn boot_color(state: &str) -> Color {
    match state {
        "enabled" => GREEN,
        "masked" | "masked-runtime" => RED,
        "disabled" => DIM,
        _ => MUTED,
    }
}

/// Color for a unit's ACTIVE state.
fn active_color(a: &str) -> Color {
    match a {
        "active" => GREEN,
        "failed" => RED,
        "activating" | "reloading" => YELLOW,
        _ => DIM,
    }
}

/// A boot time cell: red from 15 s, yellow from 5 s, blank below half a millisecond.
fn secs_cell(s: Option<f64>) -> (String, Color) {
    match s {
        Some(v) if v >= 15.0 => (format!("{v:.1}s"), RED),
        Some(v) if v >= 5.0 => (format!("{v:.1}s"), YELLOW),
        Some(v) if v >= 0.0005 => (format!("{v:.2}s"), FG),
        _ => (String::new(), DIM),
    }
}

impl Startup {
    /// The distribution family, Other until activate has run.
    fn family(&self) -> Family {
        self.family.unwrap_or(Family::Other)
    }

    /// Units for the At boot list: those that start at boot, masked ones, ones enabled for this
    /// boot only and generated ones (or every unit with a); boot starters first, then the slowest.
    fn boot_units(&self) -> Vec<&UnitFile> {
        let mut v: Vec<&UnitFile> = self
            .data
            .units
            .iter()
            .filter(|u| u.kind != "timer")
            .filter(|u| self.all || u.at_boot() || u.masked() || matches!(u.state.as_str(), "enabled-runtime" | "generated"))
            .collect();
        v.sort_by(|a, b| {
            b.at_boot()
                .cmp(&a.at_boot())
                .then(b.boot_secs.unwrap_or(-1.0).partial_cmp(&a.boot_secs.unwrap_or(-1.0)).unwrap_or(std::cmp::Ordering::Equal))
                .then(a.name.cmp(&b.name))
        });
        v
    }

    /// Timers as rows of the Scheduled list, with whether they're on and their next run.
    fn timer_rows(&self) -> Vec<TRow> {
        self.data
            .units
            .iter()
            .filter(|u| u.kind == "timer")
            .map(|u| {
                let t = self.data.timers.iter().find(|t| t.unit == u.name);
                let on = u.at_boot() || u.running();
                let state = match (u.at_boot(), u.running()) {
                    (true, true) => "on".to_string(),
                    (true, false) => "on at boot, stopped now".to_string(),
                    // static timers are started at boot by other units (timers.target)
                    (false, true) if u.state == "static" => "on (static)".to_string(),
                    (false, true) => "running until reboot".to_string(),
                    _ if u.masked() => "masked".to_string(),
                    _ => format!("off ({})", u.state),
                };
                let when = t.map(|t| if t.next == "-" { "-".to_string() } else { format!("next {}", t.next) }).unwrap_or_default();
                let detail = t.map(|t| format!("runs {}; last {}", t.activates, t.last)).unwrap_or_else(|| u.description.clone());
                TRow::new(format!("unit:{}", u.name), vec![u.name.clone(), "systemd timer".into(), state, when, "system".into(), detail])
                    .color(2, if on { GREEN } else { DIM })
                    .color(1, MUTED)
                    .color(5, MUTED)
            })
            .collect()
    }

    /// One item as a table row: locked ones muted, on green, off-with-a-reason yellow.
    fn item_row(it: &Item) -> TRow {
        let c = if !it.changeable {
            MUTED
        } else if it.enabled {
            GREEN
        } else if it.state.contains(':') {
            YELLOW
        } else {
            DIM
        };
        // a sign of tampering marks the name and colours the row's detail
        let signs = crate::sys::suspect::startup_signs(&format!("{} {}", it.detail, it.path));
        let name = if signs.is_empty() { it.name.clone() } else { format!("⚠ {}", it.name) };
        TRow::new(it.id.clone(), vec![name, it.kind.label().into(), it.state.clone(), it.when.clone(), it.scope.clone(), it.detail.clone()])
            .color(2, c)
            .color(1, MUTED)
            .color(5, if signs.is_empty() { MUTED } else { RED })
            .color(0, if signs.is_empty() { FG } else { RED })
            .search(format!("{} {} {}", it.path, it.note, signs.join(" ")))
    }

    /// Refill the current sub-view from the loaded data.
    fn rebuild(&mut self) {
        match self.sub {
            0 => {
                let rows = self
                    .boot_units()
                    .into_iter()
                    .map(|u| {
                        let (secs, sc) = secs_cell(u.boot_secs);
                        let desc = if u.dropins.is_empty() { u.description.clone() } else { format!("(+drop-in) {}", u.description) };
                        TRow::new(format!("unit:{}", u.name), vec![u.name.clone(), u.boot_label(), u.active.clone(), secs, desc])
                            .color(1, boot_color(&u.state))
                            .color(2, active_color(&u.active))
                            .color(3, sc)
                            .color(4, MUTED)
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            1 => {
                let rows = self.data.items.iter().map(Self::item_row).collect();
                self.table.set_rows(rows);
            }
            2 => {
                let mut rows = self.timer_rows();
                rows.extend(self.data.sched.iter().map(Self::item_row));
                self.table.set_rows(rows);
            }
            GUESTS => {
                let rows = self
                    .data
                    .guests
                    .iter()
                    .map(|g| {
                        let now = match g.running {
                            Some(true) => "running",
                            Some(false) => "stopped",
                            None => "",
                        };
                        TRow::new(g.id.clone(), vec![g.name.clone(), g.kind.label().into(), g.state.clone(), g.order.clone(), now.into(), g.detail.clone()])
                            .color(2, if !g.changeable { MUTED } else if g.autostart && g.note.is_empty() { GREEN } else if g.autostart { YELLOW } else { DIM })
                            .color(1, MUTED)
                            .color(4, if g.running == Some(true) { GREEN } else { DIM })
                            .color(5, MUTED)
                            .search(format!("{} {}", g.path, g.note))
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            _ => self.text.set(self.boot_lines()),
        }
    }

    /// The Boot sub-view: settings, the keys that apply, the boot entries, the slowest units and
    /// the critical chain.
    fn boot_lines(&self) -> Vec<Line<'static>> {
        let Some(r) = &self.data.report else { return vec![Line::from(Span::styled(format!("loading {}", spinner()), fg(MUTED)))] };
        let mut v = vec![heading("Boot settings")];
        for (k, val) in &r.facts {
            let c = match k.as_str() {
                "Changes" => MUTED,
                "Boots into" | "Menu timeout" => CYAN,
                _ => FG,
            };
            v.push(kvw(k, val.clone(), 16, c));
        }
        let b = &r.boot;
        let mut can = vec!["t default target"];
        if b.timeout_editable {
            can.push("w menu timeout");
        }
        if b.params_editable {
            can.push("p / x add / remove a kernel parameter");
        }
        if r.entries.mode != st::EntryMode::None && !r.entries.entries.is_empty() {
            can.push("b default boot entry");
        }
        v.push(kvw("Keys", can.join(" · "), 16, ACCENT));
        if b.running_cmdline != b.cmdline.clone().unwrap_or_default() && b.cmdline.is_some() && b.loader != st::LoaderKind::SystemdBoot {
            v.push(Line::from(Span::styled("  The configured command line differs from the running one: it takes effect at the next boot (or the boot loader adds more).", fg(MUTED))));
        }
        if !r.entries.entries.is_empty() {
            v.push(Line::from(""));
            v.push(heading(&format!("Boot entries (b changes the default: {})", r.entries.how)));
            for (i, e) in r.entries.entries.iter().enumerate() {
                let mark = if e.default { "  default" } else { "" };
                v.push(Line::from(vec![Span::styled(format!("  {:>2}  ", i + 1), fg(ACCENT)), Span::styled(e.title.clone(), fg(if e.default { GREEN } else { FG })), Span::styled(mark.to_string(), bold(GREEN))]));
            }
        }
        v.push(Line::from(""));
        v.push(heading("Slowest units this boot (systemd-analyze blame)"));
        if r.blame.is_empty() {
            v.push(Line::from(Span::styled("  not available", fg(DIM))));
        }
        for (u, s) in &r.blame {
            let (txt, c) = secs_cell(Some(*s));
            v.push(Line::from(vec![Span::styled(format!("  {txt:>9}  "), fg(c)), Span::styled(u.clone(), fg(FG))]));
        }
        v.push(Line::from(""));
        v.push(heading("Critical chain (what the boot waited for)"));
        if r.chain.is_empty() {
            v.push(Line::from(Span::styled("  not available", fg(DIM))));
        }
        v.extend(r.chain.iter().map(|l| Line::from(Span::styled(format!("  {l}"), fg(FG)))));
        v
    }

    /// The selected row's key.
    fn selected(&self) -> Option<String> {
        self.table.selected().map(|r| r.key.clone())
    }

    /// The unit a row key (`unit:NAME`) names.
    fn unit(&self, key: &str) -> Option<&UnitFile> {
        let name = key.strip_prefix("unit:")?;
        self.data.units.iter().find(|u| u.name == name)
    }

    /// The item a row key names, in either list.
    fn item(&self, key: &str) -> Option<&Item> {
        self.data.items.iter().chain(&self.data.sched).find(|i| i.id == key)
    }

    /// The unit's state right now (the list may be minutes old), so each step's undo is right.
    fn fresh(u: &UnitFile) -> UnitFile {
        st::lookup_unit(&u.name).map(|mut f| {
            f.boot_secs = u.boot_secs;
            f
        }).unwrap_or_else(|_| u.clone())
    }

    /// The plan for an action on the selected unit, made from its state right now.
    fn unit_act(&self, a: UnitAction) -> Act {
        let Some(key) = self.selected() else { return Act::None };
        match self.unit(&key) {
            Some(u) => Act::plan(st::unit_plan(&Root::default(), &Self::fresh(u), a)),
            None => Act::None,
        }
    }

    /// e/d/space in the item lists (and on timers in Scheduled).
    fn toggle(&self, want: Option<bool>) -> Act {
        let Some(key) = self.selected() else { return Act::None };
        if let Some(u) = self.unit(&key) {
            let u = Self::fresh(u);
            let on = u.at_boot() || u.running();
            let enable = want.unwrap_or(!on);
            return Act::plan(st::unit_plan(&Root::default(), &u, if enable { UnitAction::EnableNow } else { UnitAction::DisableNow }));
        }
        let Some(it) = self.item(&key) else { return Act::None };
        let enable = want.unwrap_or(!it.enabled);
        Act::plan(st::toggle_plan(&Root::default(), it, enable))
    }

    /// The guest a row key names.
    fn guest(&self, key: &str) -> Option<&Guest> {
        self.data.guests.iter().find(|g| g.id == key)
    }

    /// The detail dialog for the selected guest, unit or item, with its file when it has one.
    fn details(&self) -> Act {
        let Some(key) = self.selected() else { return Act::None };
        if let Some(g) = self.guest(&key) {
            let mut lines = vec![
                kvw("Type", g.kind.label(), 10, FG),
                kvw("At boot", g.state.clone(), 10, if g.autostart { GREEN } else { DIM }),
                kvw("Order", g.order.clone(), 10, FG),
                kvw("Where", g.detail.clone(), 10, FG),
                kvw("Id", g.id.clone(), 10, MUTED),
            ];
            if !g.note.is_empty() {
                lines.push(kvw("Note", g.note.clone(), 10, YELLOW));
            }
            if let Some(text) = (!g.path.is_empty()).then(|| Root::default().read_string(&g.path)).flatten() {
                lines.push(Line::from(""));
                lines.push(heading(&g.path));
                lines.extend(crate::util::sanitize_lines(&text).into_iter().take(200).map(|l| Line::from(Span::styled(format!("  {l}"), fg(FG)))));
            }
            return Act::Detail(g.name.clone(), lines);
        }
        if let Some(name) = key.strip_prefix("unit:") {
            let name = name.to_string();
            return Act::read(format!("Reading {name}"), move || {
                let mut lines = vec![heading("State")];
                lines.extend(crate::views::unit_state(&name));
                lines.push(Line::from(""));
                lines.push(heading("Unit file and drop-ins"));
                lines.extend(crate::views::plain(&systemd::cat(&name), FG));
                Ok((name, lines))
            });
        }
        let Some(it) = self.item(&key) else { return Act::None };
        let mut lines = vec![
            kvw("Type", it.kind.label(), 10, FG),
            kvw("State", it.state.clone(), 10, if it.enabled { GREEN } else { DIM }),
            kvw("When", it.when.clone(), 10, FG),
            kvw("Who", it.scope.clone(), 10, FG),
            kvw("Where", it.detail.clone(), 10, FG),
            kvw("Id", it.id.clone(), 10, MUTED),
        ];
        let signs = crate::sys::suspect::startup_signs(&format!("{} {}", it.detail, it.path));
        if !signs.is_empty() {
            lines.push(Line::from(""));
            lines.push(heading("Signs (worth a look; legitimate setups can match too)"));
            for x in signs {
                lines.push(Line::from(Span::styled(format!("  ⚠ {x}"), fg(RED))));
            }
        }
        if !it.note.is_empty() {
            lines.push(kvw("Note", it.note.clone(), 10, YELLOW));
        }
        if !it.changeable {
            lines.push(kvw("Changes", "ctrlpanel only shows this item", 10, MUTED));
        }
        if let Some(text) = (!it.path.is_empty()).then(|| Root::default().read_string(&it.path)).flatten() {
            lines.push(Line::from(""));
            lines.push(heading(&it.path));
            lines.extend(crate::util::sanitize_lines(&text).into_iter().take(200).map(|l| Line::from(Span::styled(format!("  {l}"), fg(FG)))));
        }
        Act::Detail(it.name.clone(), lines)
    }
}

impl View for Startup {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Startup"
    }

    /// Load everything in the background (units, items, schedules, timers, the boot report and
    /// guests), unless a load is running.
    fn activate(&mut self, sh: &Shared) {
        let fam = sh.distro.family;
        self.family = Some(fam);
        if self.loader.fresh() {
            return;
        }
        self.loader.start(move || {
            let root = Root::default();
            let (units, units_err) = match st::unit_files() {
                Ok(u) => (u, None),
                Err(e) => (Vec::new(), Some(e)),
            };
            let (guests, guest_notes) = st::guests(&root);
            Data { units, units_err, items: st::autostart_items(&root, fam), sched: st::scheduled_items(&root, fam), timers: systemd::timers().unwrap_or_default(), report: Some(st::boot_report(&root, fam)), guests, guest_notes }
        });
    }

    /// Take in a finished load and refill the current sub-view.
    fn poll(&mut self, _sh: &Shared) {
        if let Some(d) = self.loader.poll() {
            self.data = d;
            self.rebuild();
        }
    }

    /// The sub-view tabs (with errors or manager notes) and the current table or the Boot text.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let body = area;
        let busy = if self.loader.busy() { format!(" {}", spinner()) } else { String::new() };
        let widths_items = [Constraint::Length(30), Constraint::Length(15), Constraint::Length(24), Constraint::Length(16), Constraint::Length(12), Constraint::Min(16)];
        match self.sub {
            0 => {
                let n = self.data.units.iter().filter(|u| u.kind != "timer" && u.at_boot()).count();
                let target = self.data.report.as_ref().and_then(|r| r.facts.iter().find(|(k, _)| k == "Boots into").map(|(_, v)| v.split_whitespace().next().unwrap_or("").to_string())).unwrap_or_default();
                let scope = if self.all { "all unit files (a: only boot)" } else { "a: show all" };
                let title = format!("At boot · {n} units start at boot · default {target} · {scope}{busy}");
                self.table.render(f, body, &title, &["UNIT", "AT BOOT", "NOW", "BOOT TIME", "DESCRIPTION"], &[Constraint::Length(40), Constraint::Length(14), Constraint::Length(10), Constraint::Length(10), Constraint::Min(16)], true);
            }
            1 => self.table.render(f, body, &format!("Apps & scripts · desktop autostart, boot and login scripts, modules, hooks, user units{busy}"), &["NAME", "TYPE", "STATE", "WHEN", "WHO", "DETAIL"], &widths_items, true),
            2 => self.table.render(f, body, &format!("Scheduled · systemd timers, cron, anacron, cron.daily and friends, at jobs{busy}"), &["WHAT", "TYPE", "STATE", "WHEN", "WHO", "DETAIL"], &widths_items, true),
            GUESTS => {
                let n = self.data.guests.iter().filter(|g| g.autostart).count();
                self.table.render(
                    f,
                    body,
                    &format!("VMs & containers · {n} start with the host · Proxmox, libvirt, LXC, Incus, Docker, Podman{busy}"),
                    &["NAME", "TYPE", "AT BOOT", "ORDER", "NOW", "DETAIL"],
                    &[Constraint::Length(24), Constraint::Length(15), Constraint::Length(36), Constraint::Length(12), Constraint::Length(8), Constraint::Min(16)],
                    true,
                )
            }
            _ => self.text.render(f, body, &format!("Boot{busy}"), true),
        }
    }

    /// v switches sub-view. In Boot: b, t, w, p and x ask for the default entry, target, timeout
    /// or a kernel parameter. Elsewhere: unit actions (e/d/E/D/m/M), toggles for items and
    /// guests, the startup order, a jump to the logs, and details.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        // Scheduled: a new job, as a systemd timer or a cron.d entry
        if self.sub == 2 && k.code == KeyCode::Char('n') {
            use crate::sys::schedule::PRESETS;
            let who = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
            let timer = crate::util::which("systemctl") && std::path::Path::new("/run/systemd/system").exists();
            return Act::Form {
                title: " New scheduled job ".into(),
                tag: "schedule",
                fields: vec![
                    Field::new("Name", "", "letters, digits, - and _: it names the files"),
                    Field::new("Command", "", "one line, run by /bin/sh (pipes and redirections work)"),
                    Field::new("Run as", who, "the account it runs as"),
                    Field::choice("Kind", if timer { "systemd timer" } else { "cron" }, &["systemd timer", "cron"], "a timer logs to the journal and can catch up missed runs; cron is everywhere"),
                    Field::choice("Schedule", "daily", &PRESETS, "once: at a date and time (as at does); the others again and again"),
                    Field { show_if: Some((4, "custom".into())), ..Field::new("Custom", "", "timer: an OnCalendar= expression (Mon *-*-* 02:00, *:0/15); cron: five fields (30 2 * * 1-5)") },
                    Field { show_if: Some((4, "once".into())), ..Field::new("When", "", "a date and time, YYYY-MM-DD HH:MM (local time); with cron chosen, at runs it") },
                    Field { show_if: Some((3, "systemd timer".into())), ..Field::new("Random delay", "0", "minutes to spread the start over (timer only)") },
                    Field { show_if: Some((3, "systemd timer".into())), ..Field::check("Catch up", true, "run a missed run when the machine is next up (timer only)") },
                ],
            };
        }
        if self.sub == BOOT {
            let boot = self.data.report.as_ref().map(|r| r.boot.clone());
            return match k.code {
                KeyCode::Char('b') => match self.data.report.as_ref().map(|r| &r.entries) {
                    Some(e) if e.mode != st::EntryMode::None && !e.entries.is_empty() => Act::Input { title: "Default boot entry", prompt: format!("Boot entry number (1-{}) to boot by default", e.entries.len()), initial: String::new(), tag: "default_entry" },
                    Some(e) => Act::info(e.how.clone()),
                    None => Act::info("still loading"),
                },
                KeyCode::Char('t') => Act::Input { title: "Boot target", prompt: "Boot into: graphical (desktop) or multi-user (console)".into(), initial: String::new(), tag: "target" },
                KeyCode::Char('w') => match boot {
                    Some(b) if b.timeout_editable => Act::Input { title: "Boot menu timeout", prompt: "Boot menu timeout in seconds (0-600)".into(), initial: b.timeout.unwrap_or_default(), tag: "timeout" },
                    Some(b) => Act::info(if b.loader == st::LoaderKind::Grub { b.how } else { "ctrlpanel changes the boot menu timeout for GRUB only".into() }),
                    None => Act::info("still loading"),
                },
                KeyCode::Char('p') | KeyCode::Char('x') => match boot {
                    Some(b) if b.params_editable => {
                        let add = k.code == KeyCode::Char('p');
                        Act::Input {
                            title: "Kernel parameter", prompt: if add { "Kernel parameter to add (for example intel_iommu=on)".into() } else { "Kernel parameter to remove (name, or name=value)".into() },
                            initial: String::new(),
                            tag: if add { "param_add" } else { "param_del" },
                        }
                    }
                    Some(b) => Act::info(b.how),
                    None => Act::info("still loading"),
                },
                code => {
                    self.text.nav(code);
                    Act::None
                }
            };
        }
        if self.table.nav(k.code) {
            return Act::None;
        }
        match (self.sub, k.code) {
            (_, KeyCode::Enter) => self.details(),
            // F2: the selected item's file in the editor (e and d turn items on and off here)
            (1 | 2, KeyCode::F(2)) => match self.selected().and_then(|k| self.item(&k).map(|i| i.path.clone())) {
                Some(p) if !p.is_empty() && !p.starts_with("/proc") => Act::Edit { path: p, initial: None },
                _ => Act::info("this item has no file to edit"),
            },
            (0, KeyCode::Char('a')) => {
                self.all = !self.all;
                self.rebuild();
                Act::info(if self.all { "showing every service, socket and path unit" } else { "showing units that start at boot, and masked ones" })
            }
            (0, KeyCode::Char('e')) => self.unit_act(UnitAction::Enable),
            (0, KeyCode::Char('d')) => self.unit_act(UnitAction::Disable),
            (0, KeyCode::Char('E')) => self.unit_act(UnitAction::EnableNow),
            (0, KeyCode::Char('D')) => self.unit_act(UnitAction::DisableNow),
            (0, KeyCode::Char('m')) => self.unit_act(UnitAction::Mask),
            (0, KeyCode::Char('M')) => self.unit_act(UnitAction::Unmask),
            (0 | 2, KeyCode::Char('l')) => match self.selected().and_then(|k| k.strip_prefix("unit:").map(str::to_string)) {
                Some(u) => crate::views::unit_log(&u),
                None => Act::info("logs are available for systemd units"),
            },
            (1 | 2, KeyCode::Char('e')) => self.toggle(Some(true)),
            (1 | 2, KeyCode::Char('d')) => self.toggle(Some(false)),
            (1 | 2, KeyCode::Char(' ')) => self.toggle(None),
            (GUESTS, KeyCode::Char('e' | 'd' | ' ')) => {
                let Some(g) = self.selected().and_then(|k| self.guest(&k).cloned()) else { return Act::None };
                // Ask the manager again: the list may be minutes old, and the undo needs the
                // setting as it is now.
                let g = st::find_guest(&Root::default(), &g.id).unwrap_or(g);
                let enable = match k.code {
                    KeyCode::Char('e') => true,
                    KeyCode::Char('d') => false,
                    _ => !g.autostart,
                };
                Act::plan(st::guest_plan(&Root::default(), &g, enable))
            }
            (GUESTS, KeyCode::Char('o')) => match self.selected().and_then(|k| self.guest(&k).cloned()) {
                Some(g) if matches!(g.kind, st::GuestKind::ProxmoxVm | st::GuestKind::ProxmoxCt) => Act::Input { title: "Startup order", prompt: format!("Startup order for {} (order=N[,up=S][,down=S])", g.name), initial: g.order.clone(), tag: "order" },
                Some(g) if g.kind == st::GuestKind::Lxc => Act::Input { title: "Startup order", prompt: format!("lxc.start.order for {} (lower starts first)", g.name), initial: g.order.clone(), tag: "order" },
                Some(g) => Act::info(format!("{} has no startup order ctrlpanel can set", g.kind.label())),
                None => Act::None,
            },
            _ => Act::None,
        }
    }

    /// Turn an answer into its plan: a guest's startup order, the default boot entry, the
    /// target, the menu timeout, or a kernel parameter to add or remove.
    fn input(&mut self, tag: &str, value: String, _sh: &Shared) -> Act {
        let fam = self.family();
        let root = Root::default();
        let v = value.trim();
        if v.is_empty() {
            return Act::None;
        }
        if tag == "order" {
            return match self.selected().and_then(|k| self.guest(&k).cloned()) {
                Some(g) => Act::plan(st::order_plan(&root, &st::find_guest(&root, &g.id).unwrap_or(g), v)),
                None => Act::None,
            };
        }
        let Some(r) = self.data.report.as_ref() else { return Act::info("still loading") };
        let b = r.boot.clone();
        if tag == "default_entry" {
            return Act::plan(st::default_entry_plan(&root, fam, &r.entries, &b, v));
        }
        match tag {
            "target" => Act::plan(st::target_plan(v)),
            "timeout" => Act::plan(st::timeout_plan(&root, fam, &b, v)),
            "param_add" => Act::plan(st::param_plan(&root, fam, &b, v, true)),
            "param_del" => Act::plan(st::param_plan(&root, fam, &b, v, false)),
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
        self.text = TextPane::default();
        self.rebuild();
        Act::None
    }

    /// Why units couldn't be listed, or what the guest tools said.
    fn tab_note(&self, _sh: &Shared) -> String {
        match (self.sub, &self.data.units_err) {
            (0 | 2, Some(e)) => e.clone(),
            (GUESTS, _) => self.data.guest_notes.join("; "),
            _ => String::new(),
        }
    }

    /// The new scheduled job's form.
    fn form(&mut self, tag: &str, v: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        if tag != "schedule" {
            return Ok(Act::None);
        }
        use crate::sys::schedule;
        let get = |i: usize| v.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
        let delay: u32 = if get(7).is_empty() { 0 } else { get(7).parse().map_err(|_| "Random delay: minutes, a whole number")? };
        // Custom and When share the job's one schedule text: only one of them is shown
        let custom = if get(4) == "once" { get(6) } else { get(5) };
        let job = schedule::Job { name: get(0), command: get(1), user: get(2), cron: get(3) == "cron", preset: get(4), custom, delay_min: delay, catch_up: get(8) == "yes" };
        let root = Root::default();
        schedule::plan(&job, |p| root.exists(p), schedule::next_elapse).map(Act::Confirm)
    }

    /// The editor closed on a file this section shows: write it, check it, reload.
    fn edited(&mut self, path: &str, content: String, existed: bool, _sh: &Shared) -> Act {
        Act::Confirm(crate::sys::confedit::plan(path, &content, existed))
    }

    /// Toggles and buttons for the toolbar.
    fn chips(&self) -> Vec<Chip> {
        match self.sub {
            0 => vec![Chip::new("All units", KeyCode::Char('a'), self.all)],
            1 | 2 => vec![Chip::button("✎ Edit file (F2)", KeyCode::F(2))],
            _ => Vec::new(),
        }
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            0 => vec![("e/d", "start at boot/not at boot"), ("E/D", "also start now/also stop now"), ("m/M", "mask/unmask"), ("a", "all units"), ("l", "logs"), ("Enter", "details")],
            1 => vec![("e/d", "turn on/turn off"), ("Space", "switch it"), ("Enter", "details")],
            2 => vec![("n", "new job"), ("e/d", "turn on/turn off"), ("Space", "switch it"), ("l", "logs"), ("Enter", "details")],
            GUESTS => vec![("e/d", "start at boot/not at boot"), ("Space", "switch it"), ("o", "startup order"), ("Enter", "details")],
            _ => vec![("t", "default target"), ("w", "menu timeout"), ("p/x", "add a kernel parameter/remove one"), ("b", "default entry")],
        }
    }

    /// The current table, for the / filter (none in the Boot sub-view).
    fn table(&mut self) -> Option<&mut TableView> {
        (self.sub < BOOT).then_some(&mut self.table)
    }

    /// The text pane's every line, where the tab shown isn't a table.
    fn page_text(&mut self) -> Option<String> {
        if self.table().is_some() {
            return None;
        }
        Some(self.text.plain()).filter(|t| !t.trim().is_empty())
    }
}
