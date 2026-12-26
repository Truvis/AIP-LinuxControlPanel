// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Storage › Disk health: each drive's SMART data (sys::smart) in a table, worst first, with
//! everything about one drive on Enter; self-tests, aborting one, turning SMART on, reading a
//! sleeping drive, and loading drivetemp for live SATA temperatures.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{Act, Loader};
use crate::sys::smart::{self, Drive, Level, Tone};
use crate::ui::*;

/// What was read: the drives, and the sensor hints about them (drivetemp).
type Snapshot = (Vec<Drive>, Vec<String>);

/// The Disk health tab.
#[derive(Default)]
pub struct DiskHealth {
    /// The drives, worst first.
    drives: Vec<Drive>,
    /// What would give live temperatures (hw::hints about drives).
    hints: Vec<String>,
    /// Reads them in the background (smartctl per drive).
    loader: Loader<Snapshot>,
    /// Read once at least.
    read: bool,
    /// The table.
    pub table: TableView,
}

/// A level's colour.
fn colour(l: Level) -> ratatui::style::Color {
    match l {
        Level::Failing => RED,
        Level::Warn => YELLOW,
        Level::Note => CYAN,
        Level::Ok => GREEN,
    }
}

/// Every drive, and the drive hints; `wake` reads that drive even if it is spun down.
fn read(wake: Option<String>) -> Snapshot {
    let mut drives = smart::scan();
    if let Some(w) = wake
        && let Some(d) = drives.iter_mut().find(|d| d.name == w)
        && let Ok(x) = smart::read_one(&w, true)
    {
        *d = x;
    }
    drives.sort_by(|a, b| b.level().cmp(&a.level()).then_with(|| crate::ui::natural(&a.name, &b.name)));
    let root = crate::fsys::Root::default();
    let hints = crate::sys::hw::hints(&root, &crate::sys::hw::temps(&root)).into_iter().filter(|h| h.contains("drivetemp")).collect();
    (drives, hints)
}

impl DiskHealth {
    /// Read the drives again, in the background.
    pub fn activate(&mut self) {
        if !self.loader.fresh() && crate::util::is_root() && crate::util::which("smartctl") {
            self.loader.start(|| read(None));
        }
    }

    /// A self-test runs on some drive: the tab reads again every 30 seconds meanwhile.
    pub fn testing(&self) -> bool {
        self.drives.iter().any(|d| d.running.is_some())
    }

    /// Whether something is being read or tested.
    pub fn busy(&self) -> bool {
        self.loader.busy()
    }

    /// Take in what was read.
    pub fn poll(&mut self) {
        if let Some((d, h)) = self.loader.poll() {
            self.drives = d;
            self.hints = h;
            self.read = true;
            self.rebuild();
        }
    }

    fn rebuild(&mut self) {
        let na = || "-".to_string();
        let rows = self
            .drives
            .iter()
            .map(|d| {
                let l = d.level();
                let c = if d.asleep || (l == Level::Ok && d.passed != Some(true)) { DIM } else { colour(l) };
                TRow::new(
                    d.name.clone(),
                    vec![
                        d.name.clone(),
                        d.health(),
                        d.celsius.map(|c| format!("{c:.0} °C")).unwrap_or_else(na),
                        d.hours.map(smart::hours_text).unwrap_or_else(na),
                        d.bad_sectors().map(|b| b.to_string()).unwrap_or_else(na),
                        d.wear.map(|w| format!("{w}%")).unwrap_or_else(na),
                        d.last_test(),
                        format!("{} {}", d.model, if d.size > 0 { crate::util::fmt_bytes(d.size) } else { String::new() }).trim().to_string(),
                    ],
                )
                .color(0, ACCENT)
                .color(1, c)
                .color(4, if d.bad_sectors().unwrap_or(0) > 0 { YELLOW } else { FG })
                .color(6, if d.tests.first().is_some_and(|t| t.passed == Some(false)) { YELLOW } else if d.running.is_some() { CYAN } else { MUTED })
                .color(7, MUTED)
            })
            .collect();
        self.table.set_rows(rows);
    }

    fn selected(&self) -> Option<&Drive> {
        let k = self.table.selected()?.key.clone();
        self.drives.iter().find(|d| d.name == k)
    }

    /// The table, with the hints above it; or why there is nothing to show.
    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let why = if !crate::util::is_root() {
            Some("SMART needs root: smartctl opens the drives. Run ctrlpanel with sudo.".to_string())
        } else if !crate::util::which("smartctl") {
            Some("smartctl isn't installed: install smartmontools (Packages › Recommended tools).".to_string())
        } else if self.drives.is_empty() {
            Some(if self.loader.busy() || !self.read { format!("{} reading the drives…", spinner()) } else { "No drive SMART can read here (virtual disks have none).".into() })
        } else {
            None
        };
        if let Some(w) = why {
            placeholder(f, area, "Disk health (SMART)", &w, MUTED);
            return;
        }
        let hint_h = if self.hints.is_empty() { 0 } else { (self.hints.len() as u16 * 2).min(area.height / 3) };
        let [top, list] = Layout::vertical([Constraint::Length(hint_h), Constraint::Min(5)]).areas(area);
        if hint_h > 0 {
            let lines: Vec<Line> = self.hints.iter().map(|h| Line::from(vec![Span::styled("▸ ", fg(YELLOW)), Span::styled(h.clone(), fg(MUTED))])).collect();
            f.render_widget(Paragraph::new(lines).wrap(ratatui::widgets::Wrap { trim: true }), top);
        }
        let title = if self.loader.busy() { format!("Disk health (SMART) {}", spinner()) } else { "Disk health (SMART): Enter: everything · s/L: short/long self-test · x: abort · e: SMART on · w: wake and read · d: drivetemp".into() };
        self.table.render(
            f,
            list,
            &title,
            &["DRIVE", "HEALTH", "TEMP", "POWERED ON", "BAD SECTORS", "WEAR", "LAST SELF-TEST", "MODEL"],
            &[Constraint::Length(9), Constraint::Min(24), Constraint::Length(7), Constraint::Length(16), Constraint::Length(11), Constraint::Length(6), Constraint::Length(30), Constraint::Length(28)],
            true,
        );
    }

    /// Enter, s, L, x, e, w, d, r.
    pub fn key(&mut self, k: KeyEvent) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        if k.code == KeyCode::Char('r') {
            self.activate();
            return Act::work("reading the drives again");
        }
        if k.code == KeyCode::Char('d') {
            return Act::Prepare { title: "Load drivetemp now and at every boot".into(), job: Box::new(|| {
                let mut p = crate::sys::modules::add_now_and_boot(&crate::fsys::Root::default(), "drivetemp")?;
                p.notes.push("drivetemp reads each SATA drive's temperature for the sensors, live; on some drives a read resets the spin-down timer (the kernel's drivetemp.rst: read less often than twice the spin-down time)".into());
                Ok(p)
            }) };
        }
        let Some(d) = self.selected().cloned() else { return Act::None };
        let plan = |r: Result<crate::engine::Plan, String>| match r {
            Ok(p) => Act::Confirm(p),
            Err(e) => Act::warn(e),
        };
        match k.code {
            KeyCode::Enter => Act::Detail(format!("{} {}", d.dev, d.model), detail_lines(&d)),
            KeyCode::Char('s') => plan(smart::test_plan(&d, "short")),
            KeyCode::Char('L') => plan(smart::test_plan(&d, "long")),
            KeyCode::Char('x') => plan(smart::abort_plan(&d)),
            KeyCode::Char('e') => plan(smart::enable_plan(&d)),
            KeyCode::Char('w') if !d.asleep => Act::info(format!("{} is awake: it was read already", d.name)),
            KeyCode::Char('w') => {
                if !self.loader.busy() {
                    let n = d.name.clone();
                    self.loader.start(move || read(Some(n)));
                }
                Act::work(format!("waking {} to read it", d.name))
            }
            _ => Act::None,
        }
    }

    /// The keys, for the bar.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        let mut v = vec![("Enter", "everything"), ("s", "short self-test"), ("L", "long self-test"), ("x", "abort the test"), ("e", "SMART on"), ("r", "read again")];
        if self.selected().is_some_and(|d| d.asleep) {
            v.push(("w", "wake and read"));
        }
        if !self.hints.is_empty() {
            v.push(("d", "load drivetemp"));
        }
        v
    }
}

/// A drive's details, coloured.
fn detail_lines(d: &Drive) -> Vec<Line<'static>> {
    smart::detail(d)
        .into_iter()
        .map(|(tone, s)| {
            let st = match tone {
                Tone::Head => bold(ACCENT),
                Tone::Text => fg(FG),
                Tone::Dim => fg(DIM),
                Tone::Issue(l) => bold(colour(l)),
            };
            Line::from(Span::styled(s, st))
        })
        .collect()
}
