// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The Settings section: the panel's own settings, the Markdown reports (write one, or open
//! one written before) and About. Each row opens the form or the file it names; the forms
//! themselves are the shell's (see [`crate::app::Panel`]).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::widgets::{Paragraph, Wrap};

use crate::app::{Act, Panel, Shared, View};
use crate::ui::*;

/// The tabs.
const TABS: [&str; 3] = ["Settings", "Report", "About"];
/// The Report tab.
pub const REPORT: usize = 1;
/// The About tab.
pub const ABOUT: usize = 2;

/// What each report covers, by its id in [`crate::report::SECTIONS`], and "full".
const COVERS: [(&str, &str); 13] = [
    ("full", "every section below in one file, with a table of contents"),
    ("summary", "the score, what to fix first, and the host at a glance"),
    ("security", "every hardening check by category: failing and warning ones with evidence, fix and references"),
    ("firewall", "the firewall in charge, its incoming rules and what listens on each port"),
    ("network", "interfaces and addresses, routes (default gateway first) and resolvers"),
    ("users", "an access review: accounts with a way in, password age, last login, who can be root"),
    ("services", "failed units first, then what runs and what starts at boot"),
    ("packages", "patch status: list freshness, last change, restart needed, pending updates, security first"),
    ("storage", "file systems and their use, block devices, mounts"),
    ("hardware", "every temperature with its level and limits, then SMART drive health"),
    ("certificates", "TLS certificates, soonest expiry first: names, issuer, key"),
    ("modules", "kernel modules that aren't plainly the kernel's, and the idle ones"),
    ("tuning", "kernel settings changed from their defaults, and the suggestions for this machine"),
];

/// A report written before: its path, size and when it was written.
#[derive(Clone, Debug, PartialEq)]
struct Saved {
    path: String,
    size: u64,
    mtime: i64,
}

/// The reports in `dir` (ctrlpanel-*.md), newest first.
fn saved_reports(dir: &str) -> Vec<Saved> {
    use std::os::unix::fs::MetadataExt;
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<Saved> = rd
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("ctrlpanel-") && n.ends_with(".md")))
        .filter_map(|e| {
            let m = e.metadata().ok().filter(|m| m.is_file())?;
            Some(Saved { path: e.path().display().to_string(), size: m.len(), mtime: m.mtime() })
        })
        .collect();
    v.sort_by(|a, b| b.mtime.cmp(&a.mtime).then(b.path.cmp(&a.path)));
    v
}

/// The Settings section.
#[derive(Default)]
pub struct Settings {
    /// The tab shown.
    tab: usize,
    /// The Settings tab's rows.
    table: TableView,
    /// The Report tab's rows.
    reports: TableView,
    /// Lines scrolled down on the About tab.
    scroll: u16,
}

impl Settings {
    /// The Settings rows, grouped (the group named on its first row): each setting, its value
    /// now (coloured by what it is: on, off, a name, something missing) and what it does.
    fn settings_rows(sh: &Shared) -> Vec<TRow> {
        let c = crate::app::Config::load();
        let hm = |m: u32| format!("{:02}:{:02}", m / 60, m % 60);
        let theme = if c.auto { format!("Auto: {} from {}, {} from {}", c.day_theme, hm(c.day_start), c.night_theme, hm(c.night_start)) } else { c.theme.clone() };
        let ctx = crate::security::Ctx::system(sh.distro.family);
        let ssh = match crate::sys::autostart::status(&ctx).who {
            None => "off".to_string(),
            Some(w) if w.all => "everyone".to_string(),
            Some(w) => w.describe(),
        };
        let (profiles, pcol) = match crate::sysprofile::list(crate::sysprofile::DIR) {
            Err(_) => ("root needed".to_string(), YELLOW),
            Ok(l) if l.is_empty() => ("none saved yet".to_string(), MUTED),
            Ok(l) => (format!("{} saved", l.len()), ACCENT),
        };
        let missing = crate::sys::recommend::missing(sh.distro.family);
        let file = crate::app::config_dir().map(|d| d.join("config").display().to_string()).unwrap_or_else(|| "(no HOME: not kept)".into());
        let onoff = |b: bool| (if b { "on" } else { "off" }.to_string(), if b { GREEN } else { MUTED });
        // (key, group, setting, (value, its colour), what it does)
        let rows: Vec<(&str, &str, &str, (String, ratatui::style::Color), String)> = vec![
            ("theme", "Look", "Colour theme", (theme, ACCENT), "the colours of every screen; T cycles them, Auto follows the time of day".into()),
            ("motion", "", "Animations", onoff(c.motion), "sliding tab underline, easing gauges, the fade behind windows".into()),
            ("wide", "", "Wide columns", onoff(c.wide), "tables show every column in full; W in any table switches it".into()),
            (
                "symbols",
                "",
                "Symbols",
                (format!("{} ({})", c.symbols, crate::glyphs::tier().name()), ACCENT),
                "what the terminal can draw: Unicode, the Linux text console's fonts, or plain ASCII (auto: from TERM and the locale)".into(),
            ),
            ("start", "Start-up", "Open at", (c.start.clone(), ACCENT), "the section shown when the panel starts".into()),
            ("ssh", "", "Open on SSH login", (ssh.clone(), if ssh == "off" { MUTED } else { GREEN }), "open the panel when someone logs in over SSH (previewed as a change; needs root)".into()),
            (
                "tools",
                "This machine",
                "Recommended tools",
                if missing.is_empty() { ("all installed".into(), GREEN) } else { (format!("{} missing", missing.len()), YELLOW) },
                if missing.is_empty() { "the tools the panel reads more with".into() } else { format!("{}: each lets the panel show more; installed as a previewed change", missing.join(", ")) },
            ),
            ("export", "", "Export a system profile", (format!("to {}", crate::sysprofile::DIR), MUTED), "chosen areas of this machine's configuration, in a file another machine can load".into()),
            ("load", "", "Load a system profile", (profiles, pcol), "a profile's settings, checks, modules, holds and limits: previewed, one change".into()),
            ("file", "Files", "Settings file", (file, MUTED), "where the settings above are kept (key=value lines); Enter opens it".into()),
        ];
        rows.into_iter().map(|(key, group, what, (value, col), about)| TRow::new(key, vec![group.into(), what.into(), value, about]).color(0, PURPLE).color(2, col)).collect()
    }

    /// The Report rows: one per report to write, then the ones written before, newest first.
    fn report_rows() -> Vec<TRow> {
        let mut rows: Vec<TRow> = std::iter::once(("full", "Full report"))
            .chain(crate::report::SECTIONS.iter().copied())
            .map(|(id, title)| {
                let covers = COVERS.iter().find(|c| c.0 == id).map_or("", |c| c.1);
                TRow::new(format!("new:{id}"), vec!["write".into(), title.into(), covers.into()]).color(0, ACCENT)
            })
            .collect();
        let dir = crate::report::default_dir();
        for s in saved_reports(&dir) {
            // the file name says ctrlpanel and Markdown for every one of them
            let file = s.path.rsplit('/').next().unwrap_or(&s.path);
            let name = file.strip_prefix("ctrlpanel-").and_then(|n| n.strip_suffix(".md")).unwrap_or(file).to_string();
            let when = crate::util::fmt_local(s.mtime);
            rows.push(TRow::new(format!("file:{}", s.path), vec!["saved".into(), name, format!("{when} · {}", crate::util::fmt_bytes(s.size))]).color(0, GREEN).search(s.path.clone()));
        }
        rows
    }

    /// Refill the tab shown.
    fn refresh(&mut self, sh: &Shared) {
        match self.tab {
            0 => self.table.set_rows(Self::settings_rows(sh)),
            REPORT => self.reports.set_rows(Self::report_rows()),
            _ => {}
        }
    }
}

impl View for Settings {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Settings"
    }

    /// Read the settings and the reports.
    fn activate(&mut self, sh: &Shared) {
        self.refresh(sh);
    }

    /// Nothing runs in the background.
    fn poll(&mut self, _sh: &Shared) {}

    /// Every 2 seconds while shown: a form saved, a report written.
    fn tick(&mut self, sh: &Shared) {
        if crate::util::now_epoch().is_multiple_of(2) {
            self.refresh(sh);
        }
    }

    /// The tab's table, or About.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        match self.tab {
            0 => self.table.render(
                f,
                area,
                "The panel's settings (Enter changes the one selected)",
                &["", "SETTING", "VALUE", "WHAT IT DOES"],
                &[Constraint::Length(13), Constraint::Length(24), Constraint::Length(34), Constraint::Min(20)],
                true,
            ),
            REPORT => {
                let dir = crate::report::default_dir();
                self.reports.render(
                    f,
                    area,
                    &format!("Markdown reports (Enter: write one, or open a saved one) · saved in {dir}"),
                    &["", "REPORT", "WHAT IT COVERS / WHEN"],
                    &[Constraint::Length(6), Constraint::Length(48), Constraint::Min(20)],
                    true,
                )
            }
            _ => {
                let lines = crate::app::about_page(area.width.saturating_sub(2) as usize, area.height.saturating_sub(2) as usize);
                let max = (lines.len() as u16).saturating_sub(area.height.saturating_sub(2));
                self.scroll = self.scroll.min(max);
                lines.iter().for_each(|l| crate::refs::drawn(&l.to_string()));
                f.render_widget(Paragraph::new(lines).block(block("About", true)).wrap(Wrap { trim: false }).scroll((self.scroll, 0)), area);
            }
        }
    }

    /// Enter opens what the row names; on About, ↑ ↓ scroll.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        match self.tab {
            0 => {
                if self.table.nav(k.code) {
                    return Act::None;
                }
                let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                match (k.code, key.as_str()) {
                    (KeyCode::Enter, "export") => Act::Panel(Panel::ProfileExport),
                    (KeyCode::Enter, "load") => Act::Panel(Panel::ProfileLoad),
                    (KeyCode::Enter, "file") => match crate::app::config_dir() {
                        Some(d) if d.join("config").exists() => Act::Panel(Panel::File(d.join("config").display().to_string())),
                        _ => Act::info("no settings saved yet: the defaults are in use"),
                    },
                    // the form, with the setting's field in focus
                    (KeyCode::Enter, k) => match ["theme", "motion", "wide", "symbols", "start", "ssh", "tools"].iter().find(|s| **s == k) {
                        Some(s) => Act::Panel(Panel::Setting(s)),
                        None => Act::None,
                    },
                    _ => Act::None,
                }
            }
            REPORT => {
                if self.reports.nav(k.code) {
                    return Act::None;
                }
                let Some(key) = self.reports.selected().map(|r| r.key.clone()) else { return Act::None };
                match k.code {
                    KeyCode::Enter => match key.split_once(':') {
                        Some(("new", id)) => Act::Panel(Panel::Report(id.to_string())),
                        Some(("file", path)) => Act::Panel(Panel::File(path.to_string())),
                        _ => Act::None,
                    },
                    _ => Act::None,
                }
            }
            _ => {
                match k.code {
                    KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => self.scroll = self.scroll.saturating_add(1),
                    KeyCode::Home => self.scroll = 0,
                    _ => {}
                }
                Act::None
            }
        }
    }

    /// The keys.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.tab {
            0 => vec![("Enter", "change or open it"), ("T", "next theme"), ("W", "wide columns")],
            REPORT => vec![("Enter", "write, or open")],
            _ => vec![("↑↓", "scroll")],
        }
    }

    /// The tab's table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        match self.tab {
            0 => Some(&mut self.table),
            REPORT => Some(&mut self.reports),
            _ => None,
        }
    }

    /// Settings, Report, About.
    fn tabs(&self) -> &'static [&'static str] {
        &TABS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.tab
    }

    /// Show another tab, read fresh.
    fn set_tab(&mut self, i: usize, sh: &Shared) -> Act {
        self.tab = i;
        self.scroll = 0;
        self.refresh(sh);
        Act::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every report has its line; saved reports are found newest first, and nothing else is.
    #[test]
    fn reports() {
        for (id, _) in crate::report::SECTIONS {
            assert!(COVERS.iter().any(|c| c.0 == id), "{id} has no description");
        }
        let d = std::env::temp_dir().join(format!("cp-settings-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let w = |n: &str, t: i64| {
            let p = d.join(n);
            std::fs::write(&p, "# r\n").unwrap();
            let tv = [libc::timespec { tv_sec: t, tv_nsec: 0 }, libc::timespec { tv_sec: t, tv_nsec: 0 }];
            let c = std::ffi::CString::new(p.display().to_string()).unwrap();
            unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), tv.as_ptr(), 0) };
        };
        w("ctrlpanel-full-h-1.md", 1000);
        w("ctrlpanel-users-h-2.md", 2000);
        w("notes.md", 3000);
        w("ctrlpanel-x.txt", 3000);
        let s = saved_reports(&d.display().to_string());
        assert_eq!(s.iter().map(|s| s.path.rsplit('/').next().unwrap()).collect::<Vec<_>>(), ["ctrlpanel-users-h-2.md", "ctrlpanel-full-h-1.md"]);
        assert!(saved_reports("/nonexistent/dir").is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
