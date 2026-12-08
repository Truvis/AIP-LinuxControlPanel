// Copyright (c) 2026 TRUValue Information Security
// SPDX-License-Identifier: MIT

//! Packages: pending updates (security ones flagged) and installed packages; refresh the
//! metadata, upgrade everything, or install only security updates; search for packages and
//! install or remove one (previewed with the package manager's dry run).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;

use crate::app::{Act, Loader, Shared, View};
use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;
use crate::sys::manage;
use crate::sys::packages::{self, Update};
use crate::ui::*;

/// The sub-views, cycled with v.
const SUBS: [&str; 5] = ["Updates", "Installed", "Search", "Sources", "Recommended"];
/// The repositories tab.
const SOURCES: usize = 3;
/// The recommended tools tab.
pub const RECOMMENDED: usize = 4;

/// The Packages section.
pub struct Packages {
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The table of the current sub-view.
    table: TableView,
    /// Lists pending updates in the background (from cached metadata).
    updates: Loader<Result<Vec<Update>, String>>,
    /// Lists installed packages in the background, only when needed (it can be long).
    installed: Loader<Result<Vec<(String, String)>, String>>,
    /// Pending updates, or why they can't be listed.
    data_updates: Result<Vec<Update>, String>,
    /// Installed packages (name, version), or why they can't be listed.
    data_installed: Result<Vec<(String, String)>, String>,
    /// Pending updates and how many are security updates, for the badge and the summary.
    counts: Option<(usize, usize)>,
    /// Runs a search in the background.
    found: Loader<Result<Vec<(String, String)>, String>>,
    /// Search results (name, summary).
    data_found: Result<Vec<(String, String)>, String>,
    /// The last search term.
    term: String,
    /// The repositories, read when Sources is shown.
    repos: Vec<crate::sys::repos::Repo>,
    /// Packages held at their version, read with the installed list.
    holds: Vec<String>,
    /// The recommended tools for this family: the tool, its package, whether it is here.
    rec: Vec<(crate::sys::recommend::Tool, &'static str, bool)>,
}

impl Packages {
    /// Refill the table: updates with security ones first, installed packages, or search results
    /// marked when already installed.
    fn rebuild(&mut self) {
        let err = |e: &String| vec![TRow::new("err", vec![e.clone()]).color(0, RED)];
        let rows = if self.sub == 0 {
            match &self.data_updates {
                Ok(v) => {
                    let mut v = v.clone();
                    v.sort_by(|a, b| b.security.cmp(&a.security).then(a.name.cmp(&b.name)));
                    v.iter()
                        .map(|u| TRow::new(u.name.clone(), vec![u.name.clone(), u.from.clone(), u.to.clone(), if u.security { "security".into() } else { String::new() }]).color(3, RED).color(0, if u.security { YELLOW } else { FG }))
                        .collect()
                }
                Err(e) => err(e),
            }
        } else if self.sub == 1 {
            match &self.data_installed {
                Ok(v) => v
                    .iter()
                    .map(|(n, ver)| {
                        let held = self.holds.iter().any(|h| h == n || h.starts_with(&format!("{n}-")) || h.starts_with(&format!("{n}:")));
                        TRow::new(n.clone(), vec![n.clone(), ver.clone(), if held { "held".into() } else { String::new() }]).color(2, YELLOW)
                    })
                    .collect(),
                Err(e) => err(e),
            }
        } else if self.sub == RECOMMENDED {
            self.rec
                .iter()
                .map(|(t, p, here)| {
                    // keyed by tool: ss and ip share a package
                    TRow::new(t.probe.to_string(), vec![if *here { "installed".into() } else { "missing".into() }, t.probe.rsplit('/').next().unwrap_or(t.probe).trim_end_matches(".py").to_string(), p.to_string(), t.adds.to_string()])
                        .color(0, if *here { GREEN } else { YELLOW })
                        .color(3, MUTED)
                })
                .collect()
        } else if self.sub == SOURCES {
            self.repos
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    TRow::new(i.to_string(), vec![if r.enabled { "on".into() } else { "off".into() }, r.uri.clone(), r.suites.clone(), r.components.clone(), r.kind.clone(), r.key.lines().next().unwrap_or("").to_string(), r.file.clone()])
                        .color(0, if r.enabled { GREEN } else { DIM })
                        .color(5, if r.key.starts_with("any trusted") || r.key.starts_with("none") { YELLOW } else { FG })
                })
                .collect()
        } else {
            let have: std::collections::HashSet<&str> = self.data_installed.as_ref().map(|v| v.iter().map(|(n, _)| n.as_str()).collect()).unwrap_or_default();
            match &self.data_found {
                Ok(v) => v.iter().map(|(n, d)| TRow::new(n.clone(), vec![n.clone(), if have.contains(n.as_str()) { "installed".into() } else { String::new() }, d.clone()]).color(1, GREEN)).collect(),
                Err(e) => err(e),
            }
        };
        self.table.set_rows(rows);
    }

    /// Offer an upgrade of everything, or of security updates only where the distribution can
    /// tell them apart. Upgrades can't be rolled back by ctrlpanel.
    fn upgrade(&self, sh: &Shared, security: bool) -> Act {
        let f = sh.distro.family;
        let Some(argv) = packages::upgrade_argv(f, security) else {
            return Act::warn(if security { "security-only upgrades need unattended-upgrades (Debian/Ubuntu) or dnf (RHEL); Arch supports full upgrades only" } else { "no supported package manager" });
        };
        let n = match (&self.data_updates, security) {
            (Ok(v), true) => v.iter().filter(|u| u.security).count(),
            (Ok(v), false) => v.len(),
            _ => 0,
        };
        Act::Confirm(
            Plan::new(if security { format!("Install security updates ({n})") } else { format!("Upgrade all packages ({n})") }, "packages")
                .step(Step::Run { argv: owned(&argv), undo: None })
                .note("package upgrades aren't rolled back automatically; services may restart, and a new kernel needs a reboot"),
        )
    }
}

impl View for Packages {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Packages"
    }

    /// List pending updates, and installed packages when that sub-view is shown.
    fn activate(&mut self, sh: &Shared) {
        let f = sh.distro.family;
        self.updates.start(move || packages::updates(f));
        if self.sub == 1 {
            self.installed.start(move || packages::installed(f));
        }
    }

    /// Take in finished lists and searches; the update counts also go to the summary.
    fn poll(&mut self, sh: &Shared) {
        if let Some(r) = self.updates.poll() {
            if let Ok(v) = &r {
                let c = (v.len(), v.iter().filter(|u| u.security).count());
                self.counts = Some(c);
                sh.summary.borrow_mut().updates = Some(c);
            }
            self.data_updates = r;
            if self.sub == 0 {
                self.rebuild();
            }
        }
        if let Some(r) = self.found.poll() {
            self.data_found = r;
            if self.sub == 2 {
                self.rebuild();
            }
        }
        if let Some(r) = self.installed.poll() {
            self.data_installed = r;
            if self.sub == 1 || self.sub == 2 {
                self.rebuild();
            }
        }
    }

    /// The sub-view tabs (with the package manager in use) and the current table.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let body = area;
        if self.sub == 2 {
            let title = if self.found.busy() { format!("Search {} {}", self.term, spinner()) } else if self.term.is_empty() { "Search (f finds packages)".into() } else { format!("Search: {}  (i installs, x removes)", self.term) };
            self.table.render(f, body, &title, &["PACKAGE", "", "SUMMARY"], &[Constraint::Length(32), Constraint::Length(10), Constraint::Min(20)], true);
        } else if self.sub == 0 {
            let title = if self.updates.busy() { format!("Pending updates {} (from cached metadata; r refreshes)", spinner()) } else { "Pending updates (from cached metadata; r refreshes)".into() };
            self.table.render(f, body, &title, &["PACKAGE", "INSTALLED", "AVAILABLE", ""], &[Constraint::Min(24), Constraint::Length(28), Constraint::Length(28), Constraint::Length(9)], true);
        } else if self.sub == RECOMMENDED {
            let missing = self.rec.iter().filter(|r| !r.2).count();
            let title = if missing == 0 { "Recommended tools: all installed".to_string() } else { format!("Recommended tools: {missing} missing; each lets the panel show more (Enter: install · a: install all missing)") };
            self.table.render(f, body, &title, &["", "TOOL", "PACKAGE", "WHAT IT ADDS"], &[Constraint::Length(10), Constraint::Length(14), Constraint::Length(30), Constraint::Min(30)], true);
        } else if self.sub == SOURCES {
            self.table.render(
                f,
                body,
                "Sources: every repository the package manager reads (t: on/off · e: edit its file)",
                &["", "URI", "SUITES / NAME", "COMPONENTS", "TYPE", "SIGNED BY", "FILE"],
                &[Constraint::Length(4), Constraint::Length(40), Constraint::Length(28), Constraint::Length(26), Constraint::Length(8), Constraint::Length(36), Constraint::Min(20)],
                true,
            );
        } else {
            let title = if self.installed.busy() { format!("Installed {}", spinner()) } else { "Installed (h: hold or release)".into() };
            self.table.render(f, body, &title, &["PACKAGE", "VERSION", ""], &[Constraint::Percentage(45), Constraint::Percentage(45), Constraint::Length(6)], true);
        }
    }

    /// v switches sub-view, r refreshes the metadata, f searches, i installs, x removes, U
    /// upgrades everything, S installs security updates only.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        match k.code {
            KeyCode::Char('r') => match packages::refresh_argv(sh.distro.family) {
                Some(a) => Act::Confirm(Plan::new("Refresh package metadata", "packages").step(Step::Run { argv: owned(&a), undo: None })),
                // Arch: checkupdates syncs its own copy of the databases, so listing again is the refresh
                None => {
                    self.activate(sh);
                    Act::info("checkupdates syncs its own copy of the package databases: refreshing")
                }
            },
            KeyCode::Char('f') => Act::Input { prompt: "Search packages (names; apt-cache search, dnf search, pacman -Ss)".into(), initial: self.term.clone(), tag: "search" },
            KeyCode::Char('i') if self.sub == 2 => match self.table.selected() {
                // the package manager's dry run takes seconds: worked out in the background
                Some(r) => {
                    let (family, pkg) = (sh.distro.family, r.key.clone());
                    Act::Prepare { title: format!("Install {pkg}"), job: Box::new(move || manage::install(&Ctx::system(family), &pkg)) }
                }
                None => Act::None,
            },
            KeyCode::Char('h') if self.sub == 1 => match self.table.selected() {
                Some(r) => {
                    let held = r.cells.get(2).is_some_and(|c| c == "held");
                    Act::plan(crate::sys::repos::hold_plan(sh.distro.family, &r.key, !held))
                }
                None => Act::None,
            },
            KeyCode::Char('t') if self.sub == SOURCES => match self.table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| self.repos.get(i)) {
                Some(r) => Act::plan(crate::sys::repos::toggle_plan(r, !r.enabled)),
                None => Act::None,
            },
            KeyCode::Char('e') if self.sub == SOURCES => match self.table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| self.repos.get(i)) {
                Some(r) => Act::Edit { path: r.file.clone(), initial: None },
                None => Act::None,
            },
            KeyCode::Char('x') if self.sub == 1 || self.sub == 2 => match self.table.selected() {
                Some(r) => {
                    let (family, pkg) = (sh.distro.family, r.key.clone());
                    Act::Prepare { title: format!("Remove {pkg}"), job: Box::new(move || manage::remove(&Ctx::system(family), &pkg)) }
                }
                None => Act::None,
            },
            KeyCode::Enter if self.sub == RECOMMENDED => match self.table.selected() {
                Some(r) if r.cells.first().is_some_and(|c| c == "missing") => Act::plan(crate::sys::recommend::install_plan(sh.distro.family, &[r.cells.get(2).map(String::as_str).unwrap_or("")])),
                Some(r) => Act::info(format!("{} is installed", r.cells.get(1).cloned().unwrap_or_default())),
                None => Act::None,
            },
            KeyCode::Char('a') if self.sub == RECOMMENDED => Act::plan(crate::sys::recommend::install_plan(sh.distro.family, &crate::sys::recommend::missing(sh.distro.family))),
            KeyCode::Char('U') => self.upgrade(sh, false),
            KeyCode::Char('S') => self.upgrade(sh, true),
            _ => Act::None,
        }
    }

    /// Search for the term typed and show the results (with installed ones marked).
    fn input(&mut self, _tag: &str, value: String, sh: &Shared) -> Act {
        self.term = value.clone();
        self.sub = 2;
        self.table = TableView::default();
        let f = sh.distro.family;
        self.found.start(move || manage::search(&Ctx::system(f), &value));
        if self.data_installed.as_ref().map_or(true, |v| v.is_empty()) {
            self.installed.start(move || packages::installed(f));
        }
        self.rebuild();
        Act::None
    }

    /// After a change: list updates and installed packages again.
    fn applied(&mut self, sh: &Shared) {
        self.rec = crate::sys::recommend::status(sh.distro.family);
        if self.sub == RECOMMENDED {
            self.rebuild();
        }
        self.repos = crate::sys::repos::all(sh.distro.family);
        self.holds = crate::sys::repos::holds(sh.distro.family);
        if self.sub == SOURCES {
            self.rebuild();
        }
        self.activate(sh);
        let f = sh.distro.family;
        if !self.installed.busy() {
            self.installed.start(move || packages::installed(f));
        }
    }

    /// A repository file edited: written, and read at the next refresh.
    fn edited(&mut self, path: &str, content: String, existed: bool, _sh: &Shared) -> Act {
        let mut p = crate::sys::confedit::plan(path, &content, existed);
        p.notes.push("the package lists change at the next refresh (r in Packages)".into());
        Act::Confirm(p)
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
    fn set_tab(&mut self, i: usize, sh: &Shared) -> Act {
        self.sub = i;
        self.table = TableView::default();
        if i == SOURCES {
            self.repos = crate::sys::repos::all(sh.distro.family);
        }
        if i == RECOMMENDED {
            self.rec = crate::sys::recommend::status(sh.distro.family);
        }
        if i == 1 {
            self.holds = crate::sys::repos::holds(sh.distro.family);
        }
        if self.sub == 1 && self.data_installed.as_ref().map_or(true, |v| v.is_empty()) {
            let f = sh.distro.family;
            self.installed.start(move || packages::installed(f));
        }
        self.rebuild();
        Act::None
    }

    /// The distribution family and its package manager.
    fn tab_note(&self, sh: &Shared) -> String {
        format!("{} via {}", sh.distro.family.label(), packages::manager(sh.distro.family))
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            0 => vec![("r", "refresh"), ("U", "upgrade all"), ("S", "security only"), ("f", "find")],
            1 => vec![("h", "hold / release"), ("x", "remove"), ("f", "find")],
            SOURCES => vec![("t", "on / off"), ("e", "edit its file"), ("r", "refresh")],
            RECOMMENDED => vec![("Enter", "install"), ("a", "install all missing")],
            _ => vec![("f", "find"), ("i", "install"), ("x", "remove")],
        }
    }

    /// The current table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }

    /// Pending updates after the sidebar label: red with ! when some are security updates.
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        match self.counts {
            Some((n, s)) if s > 0 => Some((format!("{n}!"), RED)),
            Some((n, _)) if n > 0 => Some((n.to_string(), YELLOW)),
            _ => None,
        }
    }
}

impl Default for Packages {
    /// Nothing loaded yet; the lists start empty.
    fn default() -> Self {
        Packages { sub: 0, table: TableView::default(), updates: Loader::default(), installed: Loader::default(), data_updates: Ok(vec![]), data_installed: Ok(vec![]), counts: None, found: Loader::default(), data_found: Ok(vec![]), term: String::new(), repos: Vec::new(), holds: Vec::new(), rec: Vec::new() }
    }
}
