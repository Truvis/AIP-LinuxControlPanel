// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Packages: pending updates (security ones flagged) and installed packages; refresh the
//! metadata, upgrade everything, or install only security updates; search for packages and
//! install or remove one (previewed with the package manager's dry run). Flatpak: remotes, apps
//! and runtimes; add or delete a remote, browse what a remote offers, install, remove, update.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::app::{Act, Field, Loader, Shared, View};
use crate::security::Ctx;
use crate::sys::flatpak::{self, Ref, Remote};
use crate::sys::manage;
use crate::sys::packages::{self, Update};
use crate::ui::*;

/// The sub-views, cycled with v.
const SUBS: [&str; 7] = ["Updates", "Installed", "Search", "Sources", "Catalog", "Recommended", "Flatpak"];
/// The repositories tab.
const SOURCES: usize = 3;
/// The repository catalog tab: the distribution's repositories and common third-party ones.
pub const CATALOG: usize = 4;
/// The recommended tools tab.
pub const RECOMMENDED: usize = 5;
/// The Flatpak tab.
pub const FLATPAK: usize = 6;

/// The Packages section.
pub struct Packages {
    /// dpkg installs packages here: an interrupted install can be finished (F).
    dpkg: bool,
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The table of the current sub-view.
    table: TableView,
    /// Lists pending updates in the background (from cached metadata).
    updates: Loader<Result<Vec<Update>, String>>,
    /// When the package metadata the list was read from was refreshed.
    lists_at: Option<u64>,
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
    /// The catalog's entries for this distribution and their states, read when Catalog is shown.
    cat: Vec<(&'static crate::sys::repocat::Known, crate::sys::repocat::State, crate::sys::repocat::Origin)>,
    /// The keys ctrlpanel stored for the catalog's third-party entries: entry id, key file, when it
    /// expires.
    cat_keys: Vec<(&'static str, String, Option<u64>)>,
    /// The package family the catalog was read for: its notes differ by family.
    cat_family: crate::distro::Family,
    /// The release series of the catalog's entries that have several here: entry id, the series
    /// offered for this release (the default first), the one ctrlpanel set up.
    cat_series: Vec<Series>,
    /// The entry whose release series form is open.
    series_for: Option<&'static str>,
    /// Packages held at their version, read with the installed list.
    holds: Vec<String>,
    /// Reads the holds in the background: apt-mark and dnf versionlock take a second or more
    /// (apt rebuilds its cache where none is kept), and on the UI thread every key typed in
    /// that time landed late (v past the tab it was meant for).
    holds_loader: Loader<Vec<String>>,
    /// The recommended tools for this family: the tool, its package, whether it is here.
    rec: Vec<(crate::sys::recommend::Tool, &'static str, bool)>,
    /// Reads Flatpak's remotes and installed refs in the background.
    fp: Loader<Option<flatpak::State>>,
    /// Flatpak's remotes and refs: None until read; Some(None) when flatpak isn't installed.
    fp_data: Option<Option<flatpak::State>>,
    /// Lists what a remote offers, in the background.
    fp_avail: Loader<Offer>,
    /// The remote being browsed, and what it offers (None while it is read).
    fp_browse: Option<(Remote, Option<Offer>)>,
}

/// What a remote offers, or why it couldn't be read.
type Offer = Result<Vec<Ref>, String>;

/// A catalog entry's release series: its id, those offered here, the one set up here.
type Series = (&'static str, Vec<&'static str>, Option<&'static str>);

impl Packages {
    /// The catalog and the keys ctrlpanel stored for it.
    fn load_catalog(&mut self, sh: &Shared) {
        let ctx = Ctx::system(sh.distro.family);
        self.cat = crate::sys::repocat::catalog(&ctx);
        self.cat_family = ctx.family;
        let e = crate::sys::repocat::env(&ctx);
        self.cat_keys = self.cat.iter().flat_map(|(k, _, _)| crate::sys::repocat::keys_here(&ctx, &e, k).into_iter().map(move |(p, x)| (k.id, p, x))).collect();
        self.cat_series = self
            .cat
            .iter()
            .filter_map(|(k, _, _)| {
                let offered = crate::sys::repocat::series_offered(&e, k);
                (offered.len() > 1).then(|| (k.id, offered, crate::sys::repocat::series_here(&ctx, &e, k)))
            })
            .collect();
    }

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
                        .map(|u| TRow::new(u.name.clone(), vec![u.name.clone(), u.from.clone(), u.to.clone(), if u.security { "security".into() } else { String::new() }, u.status.clone()]).color(3, RED).color(0, if u.security { YELLOW } else { FG }).color(4, MUTED))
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
        } else if self.sub == FLATPAK {
            self.flatpak_rows()
        } else if self.sub == CATALOG {
            use crate::sys::repocat::{Origin, State};
            self.cat
                .iter()
                .map(|(k, st, here)| {
                    let origin = match here {
                        Origin::Default => "default",
                        Origin::Optional => "optional",
                        Origin::ThirdParty => "3rd party",
                    };
                    let mut about = k.about.to_string();
                    if let State::Partly(w) | State::Unavailable(w) = st {
                        about = format!("{about} ({w})");
                    }
                    // the earliest expiry of a key ctrlpanel stored for it: flagged within 30 days
                    let now = crate::util::now_epoch();
                    let exp = self.cat_keys.iter().filter(|(id, _, _)| *id == k.id).filter_map(|(_, _, x)| *x).min();
                    let soon = exp.is_some_and(|x| x < now + 30 * 86400);
                    if let Some(x) = exp {
                        about = format!("{} {}{}; {about}", if x < now { "key expired" } else { "key expires" }, crate::sys::repocat::day(x), if soon { " (K: refresh)" } else { "" });
                    }
                    // the series set up here after its name; those offered (V chooses) before the description
                    let mut name = k.name.to_string();
                    if let Some((_, offered, here)) = self.cat_series.iter().find(|(id, _, _)| *id == k.id) {
                        if let Some(h) = here {
                            name = format!("{name} {h}");
                        }
                        about = format!("series {} (V); {about}", offered.join(", "));
                    }
                    // the description last: a flexible last column may be cut short rather than scroll
                    TRow::new(k.id.to_string(), vec![st.word().to_string(), name, origin.to_string(), if k.warn_for(self.cat_family).is_empty() { String::new() } else { "!".into() }, about])
                        .color(0, match st {
                            State::On if soon => YELLOW,
                            State::On => GREEN,
                            State::Partly(_) => YELLOW,
                            _ => DIM,
                        })
                        .color(2, if k.origin == Origin::ThirdParty { YELLOW } else { MUTED })
                        .color(3, YELLOW)
                        .color(5, if soon { YELLOW } else { FG })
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

    /// The Flatpak tab's rows: what a remote offers while one is browsed, else the remotes, then
    /// installed apps, then runtimes.
    fn flatpak_rows(&self) -> Vec<TRow> {
        if let Some((r, list)) = &self.fp_browse {
            let installed = |id: &str, b: &str| self.fp_data.as_ref().and_then(|d| d.as_ref()).is_some_and(|d| d.refs.iter().any(|x| x.id == id && x.branch == b && !x.runtime));
            return match list {
                None => vec![TRow::new("busy", vec![String::new(), format!("reading {} {}", r.name, spinner())])],
                // the pane shows the reason in place of the table; a row here would be one Enter
                // opens (the shell's row popup) behind it
                Some(Err(_)) => Vec::new(),
                Some(Ok(v)) if v.is_empty() => vec![TRow::new("none", vec![String::new(), format!("{} offers no apps", r.name)])],
                Some(Ok(v)) => v
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        let here = installed(&a.id, &a.branch);
                        TRow::new(format!("avail:{i}"), vec![if here { "installed".into() } else { "available".into() }, a.id.clone(), a.name.clone(), a.version.clone(), a.branch.clone(), r.name.clone(), String::new(), a.size.clone()]).color(0, if here { GREEN } else { FG })
                    })
                    .collect(),
            };
        }
        match &self.fp_data {
            None => vec![TRow::new("busy", vec![String::new(), format!("reading Flatpak {}", spinner())])],
            Some(None) => vec![TRow::new("missing", vec!["missing".into(), "flatpak isn't installed: Enter installs it".into()]).color(0, YELLOW)],
            Some(Some(d)) => {
                let mut rows: Vec<TRow> = d
                    .remotes
                    .iter()
                    .map(|r| {
                        let mut inst = r.installation.clone();
                        if r.unsigned {
                            inst.push_str(", unsigned");
                        }
                        if r.disabled {
                            inst.push_str(", disabled");
                        }
                        TRow::new(format!("remote:{}", r.name), vec!["remote".into(), r.name.clone(), r.title.clone(), String::new(), String::new(), r.url.clone(), inst, String::new()]).color(0, CYAN).color(6, if r.unsigned { YELLOW } else if r.disabled { DIM } else { FG })
                    })
                    .collect();
                rows.extend(d.refs.iter().enumerate().map(|(i, x)| {
                    TRow::new(format!("ref:{i}"), vec![if x.runtime { "runtime".into() } else { "app".into() }, x.id.clone(), x.name.clone(), x.version.clone(), x.branch.clone(), x.origin.clone(), x.installation.clone(), x.size.clone()]).color(0, if x.runtime { MUTED } else { GREEN })
                }));
                if rows.is_empty() {
                    rows.push(TRow::new("none", vec![String::new(), "no remotes yet: n adds one (Flathub is filled in)".into()]));
                }
                rows
            }
        }
    }

    /// The selected row's remote or ref (for an app a browsed remote offers: that remote too).
    fn fp_selected(&self) -> (Option<Remote>, Option<Ref>) {
        let d = self.fp_data.as_ref().and_then(|d| d.as_ref());
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return (None, None) };
        if let Some(n) = key.strip_prefix("remote:") {
            return (d.and_then(|d| d.remotes.iter().find(|r| r.name == n).cloned()), None);
        }
        if let Some(i) = key.strip_prefix("ref:").and_then(|i| i.parse::<usize>().ok()) {
            return (None, d.and_then(|d| d.refs.get(i).cloned()));
        }
        if let Some(i) = key.strip_prefix("avail:").and_then(|i| i.parse::<usize>().ok()) {
            let a = self.fp_browse.as_ref().and_then(|(_, l)| l.as_ref()).and_then(|l| l.as_ref().ok()).and_then(|l| l.get(i).cloned());
            return (self.fp_browse.as_ref().map(|(r, _)| r.clone()), a);
        }
        (None, None)
    }

    /// Read Flatpak's remotes and refs again.
    fn fp_load(&mut self, sh: &Shared) {
        let family = sh.distro.family;
        self.fp.start(move || flatpak::read(&Ctx::system(family)));
    }

    /// Keys of the Flatpak tab; None for a key it leaves to the section.
    fn fp_key(&mut self, k: KeyCode, sh: &Shared) -> Option<Act> {
        let family = sh.distro.family;
        let state = self.fp_data.clone().flatten().unwrap_or_default();
        let have = self.fp_data.as_ref().is_some_and(Option::is_some);
        Some(match k {
            KeyCode::Enter if self.table.selected().is_some_and(|r| r.key == "missing") => Act::Prepare { title: "Install flatpak".into(), job: Box::new(move || manage::install(&Ctx::system(family), "flatpak")) },
            KeyCode::Char('n') if have => {
                let (name, url) = if state.remotes.iter().any(|r| r.name == flatpak::FLATHUB.0) { ("", "") } else { flatpak::FLATHUB };
                Act::Form {
                    title: "Add a Flatpak remote".into(),
                    tag: "fp-remote",
                    fields: vec![
                        Field::new("Name", name, "what to call it: letters, digits, - _ ."),
                        Field::new("Location", url, "a .flatpakrepo URL or the repository's https:// URL; a local repository's path"),
                        Field::choice("Signatures", "checked", &["checked", "not checked"], "not checked: for a local test repository only"),
                    ],
                }
            }
            // Enter on a remote: what it offers
            KeyCode::Enter if self.fp_browse.is_none() => match self.fp_selected() {
                (Some(r), _) => {
                    let r2 = r.clone();
                    self.fp_avail.start(move || flatpak::available(&Ctx::system(family), &r2));
                    self.fp_browse = Some((r, None));
                    self.table = TableView::default();
                    self.rebuild();
                    Act::None
                }
                (_, Some(x)) => Act::info(format!("{} {} from {} ({}); x removes it", x.id, x.branch, x.origin, x.installation)),
                _ => Act::info("select a remote to see what it offers, or an app"),
            },
            KeyCode::Char('b') | KeyCode::Backspace if self.fp_browse.is_some() => {
                self.fp_browse = None;
                self.table = TableView::default();
                self.rebuild();
                Act::None
            }
            KeyCode::Char('i') | KeyCode::Enter if self.fp_browse.is_some() => match self.fp_selected() {
                (Some(r), Some(a)) => Act::plan(flatpak::install_plan(&state, &r.name, &a.id, &a.branch)),
                _ => Act::None,
            },
            KeyCode::Char('i') if have => {
                let names: Vec<&str> = state.remotes.iter().filter(|r| !r.disabled).map(|r| r.name.as_str()).collect();
                if names.is_empty() {
                    return Some(Act::info("add a remote first (n)"));
                }
                let first = self.fp_selected().0.map(|r| r.name).unwrap_or_else(|| names[0].to_string());
                Act::Form {
                    title: "Install a Flatpak app".into(),
                    tag: "fp-install",
                    fields: vec![
                        Field::choice("Remote", &first, &names, "where it comes from"),
                        Field::new("App ID", "", "like org.gnome.TextEditor (Enter on a remote lists what it offers)"),
                        Field::new("Branch", "", "empty for the remote's default (usually stable)"),
                    ],
                }
            }
            KeyCode::Char('x') if self.fp_browse.is_none() => match self.fp_selected() {
                (Some(r), _) => Act::plan(flatpak::remote_remove_plan(&state, &r.name)),
                (_, Some(x)) => Act::plan(flatpak::uninstall_plan(&state, &x)),
                _ => Act::info("select a remote, an app or a runtime to remove"),
            },
            KeyCode::Char('u') if have => Act::Confirm(flatpak::update_plan()),
            KeyCode::Char('c') if have => Act::Confirm(flatpak::unused_plan()),
            KeyCode::Char('n' | 'i' | 'u' | 'c') => Act::info(if self.fp_data.is_some() { "flatpak isn't installed: Enter installs it" } else { "still reading what flatpak has here" }),
            _ => return None,
        })
    }

    /// Offer an upgrade: of everything an upgrade can install, of security updates only where
    /// the distribution can tell them apart, or a full one (which may remove packages). The
    /// metadata is refreshed and the upgrade simulated first, on a background thread, so the
    /// confirmation says what it will do. Upgrades can't be rolled back by ctrlpanel.
    fn upgrade(&self, sh: &Shared, kind: packages::Kind) -> Act {
        let family = sh.distro.family;
        let what = match kind {
            packages::Kind::All => "the upgrade",
            packages::Kind::Security => "the security updates",
            packages::Kind::Full => "the full upgrade",
        };
        Act::Prepare {
            title: format!("Working out {what} (refreshing the package lists first)"),
            job: Box::new(move || match packages::upgrade_preview(family, kind, true) {
                Err(e) if packages::nothing_to_do(&e) => Err(format!("nothing to do: {e}")),
                r => r,
            }),
        }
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
        self.dpkg = sh.distro.family == crate::distro::Family::Debian;
        if let Some(r) = self.updates.poll() {
            self.lists_at = packages::lists_refreshed(sh.distro.family);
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
        if let Some(r) = self.fp.poll() {
            self.fp_data = Some(r);
            if self.sub == FLATPAK {
                self.rebuild();
            }
        }
        if let Some(r) = self.fp_avail.poll() {
            if let Some((_, l)) = self.fp_browse.as_mut() {
                *l = Some(r);
            }
            if self.sub == FLATPAK {
                self.rebuild();
            }
        }
        if let Some(r) = self.installed.poll() {
            self.data_installed = r;
            if self.sub == 1 || self.sub == 2 {
                self.rebuild();
            }
        }
        if let Some(h) = self.holds_loader.poll() {
            self.holds = h;
            if self.sub == 1 {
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
            // how old the lists are: an upgrade refreshes them first, but this list is read from them
            let age = match self.lists_at {
                Some(t) => format!("package lists from {} ago", crate::util::fmt_duration(crate::util::now_epoch().saturating_sub(t))),
                None => "from cached metadata".into(),
            };
            let title = if self.updates.busy() { format!("Pending updates {} ({age}; r refreshes)", spinner()) } else { format!("Pending updates ({age}; r refreshes; U, S and D refresh them first)") };
            self.table.render(f, body, &title, &["PACKAGE", "INSTALLED", "AVAILABLE", "", "NOT IN AN UPGRADE"], &[Constraint::Min(24), Constraint::Length(28), Constraint::Length(28), Constraint::Length(9), Constraint::Length(20)], true);
        } else if self.sub == RECOMMENDED {
            let missing = self.rec.iter().filter(|r| !r.2).count();
            let title = if missing == 0 { "Recommended tools: all installed".to_string() } else { format!("Recommended tools: {missing} missing; each lets the panel show more (Enter: install · a: install all missing)") };
            self.table.render(f, body, &title, &["", "TOOL", "PACKAGE", "WHAT IT ADDS"], &[Constraint::Length(10), Constraint::Length(14), Constraint::Length(30), Constraint::Min(30)], true);
        } else if let (FLATPAK, Some((r, Some(Err(e))))) = (self.sub, &self.fp_browse) {
            // a remote whose list can't be read (as root only, its server down): the reason whole,
            // and only the way back
            placeholder(f, body, &format!("{}: what it offers (b back)", if r.title.is_empty() { &r.name } else { &r.title }), e, RED);
        } else if self.sub == FLATPAK {
            let title = match &self.fp_browse {
                Some((r, _)) => format!("{}: what it offers (i or Enter installs · b back)", if r.title.is_empty() { &r.name } else { &r.title }),
                None if self.fp.busy() => format!("Flatpak {}", spinner()),
                None => "Flatpak: remotes, apps and runtimes (Enter on a remote: what it offers)".into(),
            };
            self.table.render(
                f,
                body,
                &title,
                &["", "ID / NAME", "TITLE", "VERSION", "BRANCH", "FROM", "INSTALLATION", "SIZE"],
                &[Constraint::Length(10), Constraint::Length(34), Constraint::Length(22), Constraint::Length(10), Constraint::Length(8), Constraint::Min(16), Constraint::Length(22), Constraint::Length(10)],
                true,
            );
        } else if self.sub == CATALOG {
            self.table.render(
                f,
                body,
                "Catalog: this distribution's repositories and common third-party ones (t: on/off · V: release series · i: about · !: read first)",
                &["", "REPOSITORY", "ORIGIN", "", "WHAT IT HOLDS"],
                &[Constraint::Length(7), Constraint::Length(30), Constraint::Length(10), Constraint::Length(1), Constraint::Min(30)],
                true,
            );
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
        if self.sub == FLATPAK
            && let Some(a) = self.fp_key(k.code, sh)
        {
            return a;
        }
        match k.code {
            KeyCode::Char('r') => match packages::refresh_plan(sh.distro.family) {
                Some(p) => Act::Confirm(p),
                // Arch: checkupdates syncs its own copy of the databases, so listing again is the refresh
                None => {
                    self.activate(sh);
                    Act::info("checkupdates syncs its own copy of the package databases: refreshing")
                }
            },
            KeyCode::Char('f') => {
                let how = match sh.distro.family {
                    crate::distro::Family::Debian => "apt-cache search",
                    crate::distro::Family::Rhel => "dnf search",
                    crate::distro::Family::Arch => "pacman -Ss",
                    _ => "the package manager's search",
                };
                Act::Input { title: "Search packages", prompt: format!("Search packages (names; {how})"), initial: self.term.clone(), tag: "search" }
            }
            // a package file on this machine (a download, a vendor's package)
            KeyCode::Char('l') => {
                let kind = match sh.distro.family {
                    crate::distro::Family::Debian => "a .deb",
                    crate::distro::Family::Rhel => "an .rpm",
                    crate::distro::Family::Arch => "a .pkg.tar.zst",
                    _ => "a .deb, .rpm or .pkg.tar.zst",
                };
                Act::Input { title: "Install a package file", prompt: format!("Install a package file: the full path of {kind} file"), initial: String::new(), tag: "file" }
            }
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
            KeyCode::Char('t') if self.sub == CATALOG => match self.table.selected().and_then(|r| self.cat.iter().find(|(k, _, _)| k.id == r.key)) {
                Some((k, st, _)) => {
                    let (family, id, on) = (sh.distro.family, k.id, !matches!(st, crate::sys::repocat::State::On));
                    let verb = match (on, k.origin == crate::sys::repocat::Origin::ThirdParty) {
                        (true, true) => "Add",
                        (false, true) => "Remove",
                        (true, false) => "Turn on",
                        (false, false) => "Turn off",
                    };
                    Act::Prepare { title: format!("{verb} {}", k.name), job: Box::new(move || crate::sys::repocat::set_plan(&Ctx::system(family), id, on, &crate::sys::repocat::fetch)) }
                }
                None => Act::None,
            },
            KeyCode::Char('i') | KeyCode::Enter if self.sub == CATALOG => match self.table.selected().and_then(|r| self.cat.iter().find(|(k, _, _)| k.id == r.key)) {
                Some((k, st, _)) => Act::Detail(k.name.to_string(), catalog_detail(k, st, &self.cat_keys, self.cat_series.iter().find(|(id, _, _)| *id == k.id), self.cat_family)),
                None => Act::None,
            },
            // the release series to add it with, or to move it to
            KeyCode::Char('V') if self.sub == CATALOG => match self.table.selected().and_then(|r| self.cat.iter().find(|(k, _, _)| k.id == r.key)) {
                Some((k, st, _)) => match self.cat_series.iter().find(|(id, _, _)| *id == k.id) {
                    Some((id, offered, here)) => {
                        self.series_for = Some(id);
                        let on = matches!(st, crate::sys::repocat::State::On);
                        let hint = if on {
                            "moves it to this series: its repository file is rewritten; installed packages stay as they are until an upgrade"
                        } else {
                            "the series it is added with (the first is the default)"
                        };
                        Act::Form { title: format!(" {} release series ", k.name), tag: "repo-series", fields: vec![Field::choice("Series", here.unwrap_or(offered[0]), offered, hint)] }
                    }
                    None => Act::info(format!("{} has one release series here", k.name)),
                },
                None => Act::None,
            },
            // a third-party key fetched again (its vendor extended it), checked against the same pin
            KeyCode::Char('K') if self.sub == CATALOG => match self.table.selected().and_then(|r| self.cat.iter().find(|(k, _, _)| k.id == r.key)) {
                Some((k, _, _)) => {
                    let (family, id) = (sh.distro.family, k.id);
                    Act::Prepare { title: format!("Refresh {}'s signing key", k.name), job: Box::new(move || crate::sys::repocat::refresh_plan(&Ctx::system(family), id, &crate::sys::repocat::fetch)) }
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
            KeyCode::Char('U') => self.upgrade(sh, packages::Kind::All),
            KeyCode::Char('S') => self.upgrade(sh, packages::Kind::Security),
            KeyCode::Char('D') => self.upgrade(sh, packages::Kind::Full),
            // F: fix an interrupted install (R refreshes the view everywhere)
            KeyCode::Char('F') if sh.distro.family == crate::distro::Family::Debian => {
                if packages::dpkg_interrupted() { Act::Confirm(packages::repair_plan()) } else { Act::info("no interrupted install to repair (dpkg's journal is clean)") }
            }
            _ => Act::None,
        }
    }

    /// Search for the term typed and show the results (with installed ones marked).
    fn input(&mut self, tag: &str, value: String, sh: &Shared) -> Act {
        if tag == "file" {
            let family = sh.distro.family;
            return Act::Prepare { title: format!("Install {}", value.trim()), job: Box::new(move || manage::install_file(&Ctx::system(family), &value)) };
        }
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

    /// The Flatpak forms: a remote to add, an app to install.
    fn form(&mut self, tag: &str, v: Vec<String>, sh: &Shared) -> Result<Act, String> {
        let get = |i: usize| v.get(i).map(String::as_str).unwrap_or("");
        if tag == "repo-series" {
            let id = self.series_for.take().ok_or("no catalog entry chosen")?;
            let (family, series) = (sh.distro.family, get(0).to_string());
            let name = self.cat.iter().find(|(k, _, _)| k.id == id).map_or(id, |(k, _, _)| k.name);
            return Ok(Act::Prepare { title: format!("{name} {series}"), job: Box::new(move || crate::sys::repocat::set_series_plan(&Ctx::system(family), id, true, Some(&series), &crate::sys::repocat::fetch)) });
        }
        let state = self.fp_data.clone().flatten().unwrap_or_default();
        match tag {
            "fp-remote" => flatpak::remote_add_plan(&state, get(0), get(1), get(2) == "not checked").map(Act::Confirm),
            "fp-install" => flatpak::install_plan(&state, get(0), get(1), get(2)).map(Act::Confirm),
            _ => Ok(Act::None),
        }
    }

    /// After a change: list updates and installed packages again (and Flatpak's state).
    fn applied(&mut self, sh: &Shared) {
        if self.sub == FLATPAK {
            self.fp_load(sh);
            if let Some((r, _)) = &self.fp_browse {
                let (family, r) = (sh.distro.family, r.clone());
                self.fp_avail.start(move || flatpak::available(&Ctx::system(family), &r));
            }
        }
        self.rec = crate::sys::recommend::status(sh.distro.family);
        if self.sub == RECOMMENDED {
            self.rebuild();
        }
        self.repos = crate::sys::repos::all(sh.distro.family);
        let f = sh.distro.family;
        self.holds_loader.start(move || crate::sys::repos::holds(f));
        if self.sub == SOURCES {
            self.rebuild();
        }
        if self.sub == CATALOG {
            self.load_catalog(sh);
            self.rebuild();
        }
        self.activate(sh);
        let f = sh.distro.family;
        if !self.installed.fresh() {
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
        if i == CATALOG {
            self.load_catalog(sh);
        }
        if i == RECOMMENDED {
            self.rec = crate::sys::recommend::status(sh.distro.family);
        }
        if i == FLATPAK {
            self.fp_browse = None;
            self.fp_load(sh);
        }
        if i == 1 {
            let f = sh.distro.family;
            self.holds_loader.start(move || crate::sys::repos::holds(f));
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
            0 => {
                let mut v = vec![("r", "refresh the package lists"), ("U", "upgrade all"), ("S", "all security updates"), ("D", "full upgrade of all"), ("f", "find"), ("l", "install a file")];
                if self.dpkg {
                    v.push(("F", "finish an interrupted install"));
                }
                v
            }
            1 => vec![("h", "hold / release"), ("x", "remove"), ("f", "find"), ("l", "install a file")],
            SOURCES => vec![("t", "on / off"), ("e", "edit its file"), ("r", "refresh the package lists")],
            CATALOG => vec![("t", "on / off (add / remove)"), ("V", "release series"), ("i", "about it"), ("K", "refresh its key"), ("r", "refresh the package lists")],
            RECOMMENDED => vec![("Enter", "install"), ("a", "install all missing")],
            FLATPAK if matches!(self.fp_browse, Some((_, Some(Err(_))))) => vec![("b", "back to the remotes")],
            FLATPAK if self.fp_browse.is_some() => vec![("i/Enter", "install"), ("b", "back to the remotes")],
            FLATPAK => vec![("n", "add a remote"), ("Enter", "what a remote offers"), ("i", "install"), ("x", "remove"), ("u", "update all"), ("c", "remove unused runtimes")],
            _ => vec![("f", "find"), ("i", "install"), ("x", "remove"), ("l", "install a file")],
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
        Packages { dpkg: false, sub: 0, table: TableView::default(), updates: Loader::default(), lists_at: None, installed: Loader::default(), data_updates: Ok(vec![]), data_installed: Ok(vec![]), counts: None, found: Loader::default(), data_found: Ok(vec![]), term: String::new(), repos: Vec::new(), cat: Vec::new(), cat_keys: Vec::new(), cat_family: crate::distro::Family::Other, cat_series: Vec::new(), series_for: None, holds: Vec::new(), holds_loader: Loader::default(), rec: Vec::new(), fp: Loader::default(), fp_data: None, fp_avail: Loader::default(), fp_browse: None }
    }
}

/// The Catalog tab's detail pane for one repository: what it is, its state here, what to know,
/// how ctrlpanel changes it, and where the facts come from.
fn catalog_detail(k: &crate::sys::repocat::Known, st: &crate::sys::repocat::State, keys: &[(&'static str, String, Option<u64>)], series: Option<&Series>, family: crate::distro::Family) -> Vec<Line<'static>> {
    use crate::sys::repocat::{Ctl, How, State};
    let mut v = vec![Line::from(k.about.to_string()), Line::from("")];
    let state = match st {
        State::On => "on".to_string(),
        State::Off => "off (or not set up)".to_string(),
        State::Partly(w) => format!("partly: {w}"),
        State::Unavailable(w) => format!("not available here: {w}"),
        State::Shown => "shown only".to_string(),
    };
    v.push(Line::from(format!("State here: {state}")));
    if let Some((_, offered, here)) = series {
        v.push(Line::from(match here {
            Some(h) => format!("Release series here: {h}, of {} (V moves it to another)", offered.join(", ")),
            None => format!("Release series: {} (the first by default; V chooses)", offered.join(", ")),
        }));
    }
    if k.required {
        v.push(Line::from("The system needs it: it can be turned back on, not off."));
    }
    let warn = k.warn_for(family);
    if !warn.is_empty() {
        v.push(Line::from(Span::styled(format!("Read first: {warn}"), Style::default().fg(YELLOW))));
    }
    let how = match k.ctl {
        Ctl::AptComponent(c) => format!("the {c} component, in every entry of the distribution's archive in the apt sources"),
        Ctl::AptPocket { suffix, .. } => format!("the CODENAME-{suffix} suite: next to the release's own, or its own entry turned on and off (nothing is deleted)"),
        Ctl::AptSource => "deb-src in the archive's entries (deb822 Types, or the deb-src lines)".into(),
        Ctl::Dnf(id) => format!("enabled= in the [{id}] section of its .repo file, or of dnf5's override where `dnf config-manager setopt` set it"),
        Ctl::SubMan(id) => format!("subscription-manager repos --enable/--disable ({id})"),
        Ctl::Pacman { section, .. } => format!("the [{section}] section of /etc/pacman.conf, commented in or out with its directives"),
        Ctl::Info => "ctrlpanel doesn't change it".into(),
        Ctl::Vault => "the CentOS .repo files: each mirrorlist on mirrorlist.centos.org commented out and a baseurl on vault.centos.org in its place, the original kept in a #ctrlpanel-was: comment above it; then a makecache to see the vault answer".into(),
        Ctl::Third(t) => match &t.how {
            How::Package { pkg } => format!("the distribution's own signed {pkg} package"),
            How::Keyed { fingerprints, published, .. } => format!(
                "the vendor's signing key, downloaded when the change is previewed and refused unless it is {} ({}); then the vendor's repository definition",
                fingerprints.join(" or "),
                if *published { "the fingerprint the vendor publishes" } else { "the vendor publishes none: recorded from the key its site serves, which signs its repository" }
            ),
        },
    };
    for (_, path, exp) in keys.iter().filter(|(id, _, _)| *id == k.id) {
        v.push(Line::from(format!("Key here: {path}, {}", exp.map_or("doesn't expire".to_string(), |x| format!("expires {} (K fetches the vendor's renewed key)", crate::sys::repocat::day(x))))));
    }
    v.push(Line::from(""));
    v.push(Line::from(format!("How ctrlpanel changes it: {how}. Every change is previewed and can be rolled back.")));
    v.push(Line::from(""));
    v.push(Line::from(format!("Source: {}", k.source)));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F (finish an interrupted dpkg) is offered on Updates where it works: the key was documented and
    /// did its work, and neither the key bar nor ? named it.
    #[test]
    fn the_repair_key_is_offered_on_debian() {
        for (family, offered) in [(crate::distro::Family::Debian, true), (crate::distro::Family::Rhel, false)] {
            let mut distro = crate::distro::detect();
            distro.family = family;
            let sh = Shared { distro, is_root: false, dry_run: true, summary: Default::default(), notice: None };
            let mut v = Packages::default();
            v.poll(&sh);
            assert_eq!(v.hints().iter().any(|(k, _)| *k == "F"), offered, "{family:?}");
        }
    }
}
