// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Security > Controls > AppArmor and SELinux: SELinux (mode, booleans, port labels, file contexts, permissive
//! domains, policy modules), AppArmor (profiles: modes, disable, edit, new, remove) and the
//! kernel's LSM order, with the changes an administrator makes (see sys::mac). Each page is read
//! in the background: semanage and semodule take seconds to start.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{Act, Field, Loader};
use crate::distro::Family;
use crate::sys::controls::Tone;
use crate::sys::mac::{self, FContext, FcAction, Lsm, Mac, ModAction, PortLabel, SeModule};
use crate::sys::macsum::{self, Denial, Label, Summary};
use crate::ui::*;

/// A page of the tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Page {
    /// What is enforced, in words, and the recent denials.
    #[default]
    Overview,
    /// SELinux booleans, or AppArmor profiles.
    Main,
    Ports,
    Files,
    Permissive,
    Modules,
    Lsm,
}

/// The permissive domains: (the policy's, the local ones), or why they couldn't be read.
type PermissiveList = Result<(Vec<String>, Vec<String>), String>;

/// What a page's background read returns.
enum Got {
    Ports(Result<Vec<PortLabel>, String>),
    Files(Result<Vec<FContext>, String>),
    Permissive(PermissiveList),
    Modules(Result<Vec<SeModule>, String>),
    Lsm(Lsm),
}

/// The AppArmor and SELinux pages under Security › Controls.
#[derive(Default)]
pub struct MacView {
    /// The distribution family (the boot loader's plan for lsm=).
    family: Option<Family>,
    /// What was read.
    mac: Option<Mac>,
    /// Reads it in the background (getsebool -a takes a moment).
    loader: Loader<Mac>,
    /// The table of booleans or profiles.
    pub table: TableView,
    /// The page shown.
    page: Page,
    /// The port labels, once read.
    ports: Option<Result<Vec<PortLabel>, String>>,
    /// The local file-context rules, once read.
    files: Option<Result<Vec<FContext>, String>>,
    /// The permissive domains (builtin, customized), once read.
    permissive: Option<PermissiveList>,
    /// The policy modules, once read.
    modules: Option<Result<Vec<SeModule>, String>>,
    /// The LSMs, once read.
    lsm: Option<Lsm>,
    /// Reads the page shown.
    page_loader: Loader<Got>,
    /// The page `page_loader` reads.
    loading: Option<Page>,
    /// The table of the page shown, when it isn't Main.
    page_table: TableView,
    /// The file-context rule whose type is being changed.
    fc_edit: Option<FContext>,
    /// The overview: the state in words, denials, local changes, boolean descriptions.
    summary: Option<Summary>,
    summary_loader: Loader<Summary>,
    /// Booleans: only those changed from the policy, or not kept at boot.
    changed_only: bool,
}

/// The pages each kind has: (page, label, key).
fn pages(kind: &str) -> &'static [(Page, &'static str, char)] {
    match kind {
        "selinux" => &[(Page::Overview, "Overview", 'O'), (Page::Main, "Booleans", 'B'), (Page::Ports, "Ports", 'P'), (Page::Files, "File contexts", 'F'), (Page::Permissive, "Permissive domains", 'D'), (Page::Modules, "Policy modules", 'M'), (Page::Lsm, "LSMs", 'L')],
        "apparmor" => &[(Page::Overview, "Overview", 'O'), (Page::Main, "Profiles", 'P'), (Page::Lsm, "LSMs", 'L')],
        _ => &[(Page::Lsm, "LSMs", 'L')],
    }
}

/// Is `path` an executable file?
fn executable(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// A denial in full: who, what, how often, why, what would fix it, and the records.
fn denial_lines(d: &Denial) -> Vec<Line<'static>> {
    let mut l = vec![
        kv("Program", d.who.clone(), FG),
        kv("Refused", d.what.clone(), FG),
        kv("Times", format!("{}{}", d.count, if d.allowed { " (logged, not refused: permissive or complain)" } else { "" }), if d.allowed { YELLOW } else { RED }),
    ];
    if d.last > 0 {
        l.push(kv("Last", crate::util::fmt_local(d.last), FG));
    }
    if !d.cause.is_empty() {
        l.push(kv("Why", d.cause.clone(), FG));
    }
    l.push(kv("Fix", d.fix.clone(), GREEN));
    l.push(Line::from(""));
    l.push(heading("The records"));
    for r in &d.raw {
        l.push(Line::from(Span::styled(format!("  {r}"), fg(MUTED))));
    }
    l
}

impl MacView {
    /// The tab, for a distribution family.
    pub fn new(family: Family) -> MacView {
        MacView { family: Some(family), ..Default::default() }
    }

    /// The kind read, once it has been: selinux, apparmor, or empty for neither.
    pub fn lsm(&self) -> Option<&str> {
        self.mac.as_ref().map(|m| m.kind.as_str())
    }

    /// The kind read: selinux, apparmor, or empty.
    fn kind(&self) -> &str {
        self.mac.as_ref().map_or("", |m| m.kind.as_str())
    }

    /// Read again: the mode and booleans or profiles, and the page shown.
    pub fn activate(&mut self) {
        if !self.loader.fresh() {
            self.loader.start(mac::read);
        }
        if let Some(m) = self.mac.clone()
            && !self.summary_loader.fresh()
        {
            self.summary_loader.start(move || macsum::read(&m));
        }
        if !matches!(self.page, Page::Main | Page::Overview) {
            self.load(self.page);
        }
    }

    /// Start reading a page.
    fn load(&mut self, page: Page) {
        self.loading = Some(page);
        match page {
            Page::Ports => self.page_loader.start(|| Got::Ports(mac::ports())),
            Page::Files => self.page_loader.start(|| Got::Files(mac::fcontexts())),
            Page::Permissive => self.page_loader.start(|| Got::Permissive(mac::permissive())),
            Page::Modules => self.page_loader.start(|| Got::Modules(mac::semodules())),
            Page::Lsm => self.page_loader.start(|| Got::Lsm(mac::read_lsm(&crate::fsys::Root::default()))),
            Page::Main | Page::Overview => self.loading = None,
        }
    }

    /// Show a page: its table from what was read, and a read if there is nothing yet.
    fn show(&mut self, page: Page) {
        self.page = page;
        self.page_table = TableView::default();
        let have = match page {
            Page::Main | Page::Overview => true,
            Page::Ports => self.ports.is_some(),
            Page::Files => self.files.is_some(),
            Page::Permissive => self.permissive.is_some(),
            Page::Modules => self.modules.is_some(),
            Page::Lsm => self.lsm.is_some(),
        };
        if have {
            self.rebuild();
        } else if self.loading != Some(page) || !self.page_loader.busy() {
            self.load(page);
        }
    }

    /// Whether the page shown is still being read.
    fn reading(&self) -> bool {
        self.page_loader.busy() && self.loading == Some(self.page)
    }

    /// The table shown (for the / filter).
    pub fn table_mut(&mut self) -> &mut TableView {
        if self.page == Page::Main { &mut self.table } else { &mut self.page_table }
    }

    /// The booleans or profiles, with what the summary adds: a boolean's description and
    /// state at boot, a profile's running processes.
    fn rebuild_main(&mut self) {
        let Some(m) = &self.mac else { return };
        let info = self.summary.as_ref();
        let rows = m
            .rules
            .iter()
            .filter_map(|r| {
                let c = match r.state.as_str() {
                    "on" | "enforce" => GREEN,
                    "complain" => YELLOW,
                    "disabled" => RED,
                    "off" => DIM,
                    _ => FG,
                };
                if m.kind == "selinux" {
                    let b = info.and_then(|s| s.booleans.get(&r.name));
                    let changed = b.is_some_and(|b| b.local || b.on != b.boot);
                    if self.changed_only && !changed {
                        return None;
                    }
                    let boot = b.map(|b| if b.boot { "on" } else { "off" }).unwrap_or("");
                    let note = match b {
                        Some(b) if b.on != b.boot => "not kept: set without -P",
                        Some(b) if b.local => "changed here",
                        _ => "",
                    };
                    let row = TRow::new(r.name.clone(), vec![r.name.clone(), r.state.clone(), boot.into(), note.into(), b.map(|b| b.desc.clone()).unwrap_or_default()]).color(1, c).color(3, YELLOW);
                    Some(if changed { row.color(0, YELLOW) } else { row })
                } else {
                    let n = info.and_then(|s| s.running.get(&r.name)).copied().unwrap_or(0);
                    Some(TRow::new(r.name.clone(), vec![r.name.clone(), r.state.clone(), if n > 0 { n.to_string() } else { String::new() }, r.file.clone()]).color(1, c))
                }
            })
            .collect();
        self.table.set_rows(rows);
    }

    /// The overview's table: the denials.
    fn rebuild_overview(&mut self) {
        let Some(s) = &self.summary else { return };
        let rows = s
            .denials
            .iter()
            .enumerate()
            .map(|(i, d)| {
                // today's: the time says it
                let when = if d.last > 0 { crate::util::fmt_local(d.last).rsplit(' ').next().unwrap_or("").to_string() } else { String::new() };
                TRow::new(i.to_string(), vec![d.who.clone(), d.count.to_string(), when, d.what.clone(), d.fix.clone()]).color(0, if d.allowed { YELLOW } else { RED })
            })
            .collect();
        self.page_table.set_rows(rows);
    }

    /// The denial selected on the overview.
    fn denial_sel(&self) -> Option<Denial> {
        let i = self.page_table.selected()?.key.parse::<usize>().ok()?;
        self.summary.as_ref()?.denials.get(i).cloned()
    }

    /// Fill the page's table from what was read.
    fn rebuild(&mut self) {
        let err = |e: &String| vec![TRow::new("err", vec![e.clone()]).color(0, DIM)];
        let rows: Vec<TRow> = match self.page {
            Page::Main => return self.rebuild_main(),
            Page::Overview => return self.rebuild_overview(),
            Page::Ports => match &self.ports {
                Some(Ok(v)) => v.iter().enumerate().map(|(i, l)| TRow::new(i.to_string(), vec![l.ty.clone(), l.proto.clone(), l.ports.clone(), l.local.clone()]).color(3, YELLOW)).collect(),
                Some(Err(e)) => err(e),
                None => vec![],
            },
            Page::Files => match &self.files {
                Some(Ok(v)) => v.iter().enumerate().map(|(i, c)| TRow::new(i.to_string(), vec![c.spec.clone(), c.ftype.clone(), c.ty().to_string(), c.context.clone()]).color(2, YELLOW)).collect(),
                Some(Err(e)) => err(e),
                None => vec![],
            },
            Page::Permissive => match &self.permissive {
                Some(Ok((builtin, custom))) => custom
                    .iter()
                    .map(|t| TRow::new(format!("c:{t}"), vec![t.clone(), "local (x: enforce again)".into()]).color(1, YELLOW))
                    .chain(builtin.iter().map(|t| TRow::new(format!("b:{t}"), vec![t.clone(), "the policy's".into()]).color(1, DIM)))
                    .collect(),
                Some(Err(e)) => err(e),
                None => vec![],
            },
            Page::Modules => match &self.modules {
                Some(Ok(v)) => v
                    .iter()
                    .map(|m| {
                        let state = if m.disabled { "disabled" } else { "enabled" };
                        TRow::new(format!("{}:{}", m.prio, m.name), vec![m.name.clone(), m.prio.to_string(), if m.prio == 400 { "local".into() } else { m.kind.clone() }, state.into()])
                            .color(3, if m.disabled { RED } else { GREEN })
                            .color(2, if m.prio == 400 { YELLOW } else { FG })
                    })
                    .collect(),
                Some(Err(e)) => err(e),
                None => vec![],
            },
            Page::Lsm => match &self.lsm {
                Some(l) => {
                    let mut names: Vec<String> = l.active.clone();
                    names.extend(l.builtin.iter().filter(|d| !l.active.contains(d)).cloned());
                    names
                        .iter()
                        .map(|n| {
                            let on = l.active.contains(n);
                            let pos = l.default.iter().position(|d| d == n).map_or("-".to_string(), |p| (p + 1).to_string());
                            let kind = if mac::MAJOR.contains(&n.as_str()) { "major (one at a time)" } else if n == "capability" { "always first" } else { "minor" };
                            TRow::new(n.clone(), vec![n.clone(), if on { "active".into() } else { "off".into() }, pos, kind.into()]).color(1, if on { GREEN } else { DIM })
                        })
                        .collect()
                }
                None => vec![],
            },
        };
        self.page_table.set_rows(rows);
    }

    /// Take in what was read.
    pub fn poll(&mut self) {
        if let Some(g) = self.page_loader.poll() {
            self.loading = None;
            match g {
                Got::Ports(r) => self.ports = Some(r),
                Got::Files(r) => self.files = Some(r),
                Got::Permissive(r) => self.permissive = Some(r),
                Got::Modules(r) => self.modules = Some(r),
                Got::Lsm(l) => self.lsm = Some(l),
            }
            self.rebuild();
        }
        if let Some(s) = self.summary_loader.poll() {
            self.summary = Some(s);
            self.rebuild_main();
            if self.page == Page::Overview {
                self.rebuild_overview();
            }
        }
        if let Some(m) = self.loader.poll() {
            // the summary reads the rest (semanage takes seconds)
            if !self.summary_loader.busy() {
                let m2 = m.clone();
                self.summary_loader.start(move || macsum::read(&m2));
            }
            let empty = m.kind.is_empty();
            self.mac = Some(m);
            self.rebuild_main();
            // with neither SELinux nor AppArmor, the LSMs are what there is to show
            if empty && matches!(self.page, Page::Main | Page::Overview) {
                self.show(Page::Lsm);
            }
        }
    }

    /// The page's title, with what its keys do.
    fn title(&self) -> String {
        let what = match self.page {
            Page::Main | Page::Overview => "",
            Page::Ports => "SELinux port labels (n: label a port · x: remove a local one)",
            Page::Files => "SELinux file contexts: the local rules (n: add · e: change the type · x: remove)",
            Page::Permissive => "SELinux permissive domains (n: make one permissive · x: enforce a local one again)",
            Page::Modules => "SELinux policy modules (Enter: enable/disable · i: install · x: remove a local one)",
            Page::Lsm => "",
        };
        if self.page == Page::Lsm {
            let l = self.lsm.as_ref();
            let src = match l {
                Some(l) if !l.cmdline.is_empty() => format!("order set by lsm={} at boot", l.cmdline),
                Some(l) if !l.default.is_empty() => "the kernel's built-in order (CONFIG_LSM)".into(),
                _ => "the active order".into(),
            };
            return format!("Linux security modules: {src} (Enter: set the order with lsm= · x: back to the built-in order)");
        }
        if self.reading() { format!("{what} {} reading", spinner()) } else { what.to_string() }
    }

    /// The page shown.
    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let Some(m) = &self.mac else {
            placeholder(f, area, "AppArmor and SELinux", &format!("{} reading SELinux or AppArmor…", spinner()), MUTED);
            return;
        };
        let title = self.title();
        if self.page == Page::Overview && !m.kind.is_empty() {
            return self.draw_overview(f, area);
        }
        let m = self.mac.as_ref().expect("read above");
        match (m.kind.as_str(), self.page) {
            (_, Page::Lsm) if self.lsm.is_none() => placeholder(f, area, "Linux security modules", &format!("{} reading", spinner()), MUTED),
            (_, Page::Lsm) => self.page_table.render(f, area, &title, &["LSM", "STATE", "BUILT-IN #", "KIND"], &[Constraint::Length(16), Constraint::Length(8), Constraint::Length(11), Constraint::Min(20)], true),
            ("selinux", Page::Ports) => self.page_table.render(f, area, &title, &["TYPE", "PROTO", "PORTS", "LOCAL"], &[Constraint::Length(34), Constraint::Length(6), Constraint::Min(30), Constraint::Length(16)], true),
            ("selinux", Page::Files) => {
                let empty = matches!(&self.files, Some(Ok(v)) if v.is_empty());
                if empty {
                    placeholder(f, area, &title, "no local rules: the policy's own labels apply (n adds one, such as /srv/web(/.*)? as httpd_sys_content_t)", MUTED);
                } else {
                    self.page_table.render(f, area, &title, &["PATH (REGEX)", "FILE TYPE", "TYPE", "CONTEXT"], &[Constraint::Min(30), Constraint::Length(16), Constraint::Length(28), Constraint::Length(40)], true);
                }
            }
            ("selinux", Page::Permissive) => self.page_table.render(f, area, &title, &["DOMAIN", "SET BY"], &[Constraint::Length(40), Constraint::Min(20)], true),
            ("selinux", Page::Modules) => self.page_table.render(f, area, &title, &["MODULE", "PRIORITY", "KIND", "STATE"], &[Constraint::Min(30), Constraint::Length(9), Constraint::Length(8), Constraint::Length(9)], true),
            ("selinux", _) => {
                let described = self.summary.as_ref().is_some_and(|s| !s.booleans.is_empty());
                let t = format!(
                    "SELinux booleans: {} now, {} at boot{} (Enter or space: on/off · c: changed only · m: mode)",
                    m.mode,
                    if m.boot_mode.is_empty() { "?" } else { &m.boot_mode },
                    if described { "" } else if self.summary_loader.busy() { " · reading their descriptions" } else { "" }
                );
                self.table.render(f, area, &t, &["BOOLEAN", "NOW", "AT BOOT", "", "WHAT IT ALLOWS"], &[Constraint::Length(36), Constraint::Length(5), Constraint::Length(8), Constraint::Length(26), Constraint::Min(30)], true);
            }
            ("apparmor", _) => self.table.render(
                f,
                area,
                "AppArmor profiles (c: complain · e: enforce · d: disable/enable · E: edit · o: local overrides · n: new · x: remove)",
                &["PROFILE", "MODE", "RUNNING", "FILE"],
                &[Constraint::Length(48), Constraint::Length(12), Constraint::Length(8), Constraint::Min(20)],
                true,
            ),
            _ => placeholder(f, area, "AppArmor and SELinux", "neither SELinux nor AppArmor is active in this kernel", MUTED),
        }
    }

    /// The page keys, then the page's own.
    pub fn key(&mut self, k: KeyEvent) -> Act {
        let kind = self.kind().to_string();
        if let KeyCode::Char(c) = k.code
            && let Some((page, _, _)) = pages(&kind).iter().find(|(_, _, key)| *key == c)
        {
            // P on SELinux's port labels goes back to the booleans, as it always did
            let page = if kind == "selinux" && *page == Page::Ports && self.page == Page::Ports { Page::Main } else { *page };
            self.show(page);
            return Act::None;
        }
        if self.table_mut().nav(k.code) {
            return Act::None;
        }
        match self.page {
            Page::Overview => self.overview_key(&kind, k.code),
            Page::Main => self.main_key(&kind, k.code),
            Page::Ports => self.ports_key(k.code),
            Page::Files => self.files_key(k.code),
            Page::Permissive => self.permissive_key(k.code),
            Page::Modules => self.modules_key(k.code),
            Page::Lsm => self.lsm_key(k.code),
        }
    }

    /// SELinux: Enter or space flips a boolean, m sets the mode. AppArmor: c complain, e
    /// enforce, d disable or enable, E edit, o the local overrides, n new, x remove.
    fn main_key(&mut self, kind: &str, code: KeyCode) -> Act {
        let Some(m) = &self.mac else { return Act::None };
        let sel = self.table.selected().map(|r| r.key.clone());
        let rule = sel.and_then(|n| m.rules.iter().find(|r| r.name == n).cloned());
        match (kind, code) {
            ("selinux", KeyCode::Char('c')) => {
                self.changed_only = !self.changed_only;
                self.table = TableView::default();
                self.rebuild_main();
                Act::None
            }
            ("selinux", KeyCode::Enter | KeyCode::Char(' ')) => match rule {
                Some(r) => Act::plan(mac::boolean_plan(&r.name, r.state != "on")),
                None => Act::None,
            },
            ("selinux", KeyCode::Char('m')) => {
                let cur = m.boot_mode.to_lowercase();
                Act::Form { title: " SELinux mode ".into(), tag: "selinux-mode", fields: vec![Field::choice("Mode", if cur == "permissive" { "permissive" } else { "enforcing" }, &["enforcing", "permissive"], "now and at boot; off for good is the selinux=0 kernel parameter (Startup > Boot)")] }
            }
            ("apparmor", KeyCode::Char('c')) => rule.map_or(Act::None, |r| Act::plan(mac::profile_plan(&r, false))),
            ("apparmor", KeyCode::Char('e')) => rule.map_or(Act::None, |r| Act::plan(mac::profile_plan(&r, true))),
            ("apparmor", KeyCode::Char('d')) => rule.map_or(Act::None, |r| Act::plan(mac::disable_plan(&r, r.state != "disabled"))),
            ("apparmor", KeyCode::Char('E')) => match rule {
                Some(r) if !r.file.is_empty() => Act::Edit { path: r.file, initial: None },
                Some(r) => Act::info(format!("{}: no file in /etc/apparmor.d defines it", r.name)),
                None => Act::None,
            },
            ("apparmor", KeyCode::Char('o')) => match rule {
                Some(r) if !r.file.is_empty() => match mac::local_override(&r.file, &crate::util::read(&r.file)) {
                    Some(path) => {
                        let initial = (!std::path::Path::new(&path).exists()).then(|| format!("# Site-specific rules for {} (package updates keep this file).\n", r.name));
                        Act::Edit { path, initial }
                    }
                    None => Act::info(format!("{} doesn't include a local/ override file: edit the profile itself (E)", r.name)),
                },
                Some(r) => Act::info(format!("{}: no file in /etc/apparmor.d defines it", r.name)),
                None => Act::None,
            },
            ("apparmor", KeyCode::Char('n')) => Act::Form {
                title: " New AppArmor profile ".into(),
                tag: "apparmor-new",
                fields: vec![
                    Field::new("Name", "", "the profile's name, such as myapp (saved as /etc/apparmor.d/ctrlpanel.NAME)"),
                    Field::new("Program", "", "the executable it confines, such as /usr/local/bin/myapp; it starts in complain mode"),
                ],
            },
            ("apparmor", KeyCode::Char('x')) => rule.map_or(Act::None, |r| Act::plan(mac::remove_profile_plan(&r))),
            _ => Act::None,
        }
    }

    /// The overview: Enter says why a denial happened and what would fix it; l labels the port
    /// or files (the narrow fix), f turns on the boolean audit2why names.
    fn overview_key(&mut self, kind: &str, code: KeyCode) -> Act {
        let Some(d) = self.denial_sel() else { return Act::None };
        match code {
            KeyCode::Enter => Act::Detail("Denial".into(), denial_lines(&d)),
            KeyCode::Char('f') if kind == "selinux" => match d.booleans.first() {
                Some(b) => Act::plan(mac::boolean_plan(b, true)),
                None => Act::info("no boolean allows this: l labels the port or files where that helps, else a policy module does"),
            },
            KeyCode::Char('l') if kind == "selinux" => match d.label {
                Some(Label::Port { ty, proto, port }) => Act::Prepare {
                    title: "Reading SELinux's port labels".into(),
                    job: Box::new(move || mac::ports().and_then(|labels| mac::port_plan(&labels, &ty, &proto, &port, true))),
                },
                Some(Label::Files { path, ty }) => Act::Prepare {
                    title: "Reading SELinux's file contexts".into(),
                    job: Box::new(move || {
                        let exists = mac::relabel_path(&path).is_some_and(|p| std::path::Path::new(&p).exists());
                        mac::fcontexts().and_then(|local| mac::fcontext_plan(&local, &path, "all files", &ty, FcAction::Add, exists))
                    }),
                },
                None => Act::info("no label is known to fix this one: the fix column says what would"),
            },
            // AppArmor: the profile that refused it, as on the Profiles page
            KeyCode::Char('c' | 'o' | 'E') if kind == "apparmor" => {
                let Some(rule) = self.mac.as_ref().and_then(|m| m.rules.iter().find(|r| r.name == d.subject).cloned()) else {
                    return Act::info(format!("{}: no loaded profile of that name", d.subject));
                };
                match code {
                    KeyCode::Char('c') => Act::plan(mac::profile_plan(&rule, false)),
                    _ if rule.file.is_empty() => Act::info(format!("{}: no file in /etc/apparmor.d defines it", rule.name)),
                    KeyCode::Char('E') => Act::Edit { path: rule.file, initial: None },
                    _ => match mac::local_override(&rule.file, &crate::util::read(&rule.file)) {
                        Some(path) => {
                            let initial = (!std::path::Path::new(&path).exists()).then(|| format!("# Site-specific rules for {} (package updates keep this file).\n", rule.name));
                            Act::Edit { path, initial }
                        }
                        None => Act::info(format!("{} doesn't include a local/ override file: E edits the profile itself", rule.name)),
                    },
                }
            }
            _ => Act::None,
        }
    }

    /// The overview: the summary box, then the denials.
    fn draw_overview(&mut self, f: &mut Frame, area: Rect) {
        let Some(s) = &self.summary else {
            let what = if self.kind() == "selinux" { "SELinux: reading the booleans, the local changes and today's denials (semanage takes a few seconds)…" } else { "AppArmor: reading the profiles, the processes they confine and today's denials…" };
            placeholder(f, area, "AppArmor and SELinux", &format!("{} {what}", spinner()), MUTED);
            return;
        };
        let label = 14usize;
        let width = (area.width as usize).saturating_sub(4 + label).max(20);
        let mut text: Vec<Line> = Vec::new();
        for (tone, l, t) in &s.lines {
            let c = match tone {
                Tone::Good => GREEN,
                Tone::Note => FG,
                Tone::Warn => YELLOW,
                Tone::Bad => RED,
            };
            for (n, part) in crate::app::wrap_words(t, width).into_iter().enumerate() {
                let head = if n == 0 { format!("{l:<w$}", w = label) } else { " ".repeat(label) };
                text.push(Line::from(vec![Span::styled(head, fg(MUTED)), Span::styled(part, fg(c))]));
            }
        }
        let h = (text.len() as u16 + 2).min(area.height.saturating_sub(6) / 2 + 2);
        let [top, rest] = Layout::vertical([Constraint::Length(h), Constraint::Min(4)]).areas(area);
        let what = if self.kind() == "selinux" { "SELinux at a glance" } else { "AppArmor at a glance" };
        f.render_widget(Paragraph::new(text).block(block(what, false)), top);
        let busy = if self.summary_loader.busy() { format!(" {}", spinner()) } else { String::new() };
        let keys = if self.kind() == "selinux" { "Enter: why · l: label (narrowest) · f: the boolean" } else { "Enter: why · o: local overrides · E: edit · c: complain" };
        if s.denials.is_empty() {
            placeholder(f, rest, &format!("Denials today{busy}"), "nothing was refused today", GREEN);
        } else {
            self.page_table.render(f, rest, &format!("Denials today, newest first ({keys}){busy}"), &["PROGRAM", "TIMES", "LAST", "REFUSED", "WHAT WOULD FIX IT"], &[Constraint::Length(22), Constraint::Length(5), Constraint::Length(6), Constraint::Length(40), Constraint::Min(40)], true);
        }
    }

    /// The port label selected.
    fn port_sel(&self) -> (Vec<PortLabel>, Option<PortLabel>) {
        let labels: Vec<PortLabel> = self.ports.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default();
        let sel = self.page_table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| labels.get(i).cloned());
        (labels, sel)
    }

    /// Port labels: n labels a port, x removes a local label.
    fn ports_key(&mut self, code: KeyCode) -> Act {
        let (labels, sel) = self.port_sel();
        match code {
            KeyCode::Char('n') => Act::Form {
                title: " Label a port for SELinux ".into(),
                tag: "selinux-port",
                fields: vec![
                    Field::new("Type", sel.as_ref().map(|l| l.ty.clone()).unwrap_or_else(|| "http_port_t".into()), "the port type a service is confined to: http_port_t, ssh_port_t, postgresql_port_t..."),
                    Field::choice("Protocol", "tcp", &["tcp", "udp", "dccp", "sctp"], "the transport protocol"),
                    Field::new("Port", "", "a number or a range, such as 8443 or 8080-8089"),
                ],
            },
            KeyCode::Char('x') => match sel {
                Some(l) if !l.local.is_empty() => {
                    // a type may have several local ports: the first is offered
                    let port = l.local.split(',').next().unwrap_or("").trim().to_string();
                    Act::plan(mac::port_plan(&labels, &l.ty, &l.proto, &port, false))
                }
                Some(_) => Act::info("that label is the policy's own: only local labels can be removed"),
                None => Act::None,
            },
            _ => Act::None,
        }
    }

    /// The local file-context rules, and the one selected.
    fn files_sel(&self) -> (Vec<FContext>, Option<FContext>) {
        let all: Vec<FContext> = self.files.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default();
        let sel = self.page_table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| all.get(i).cloned());
        (all, sel)
    }

    /// File contexts: n adds a rule, e (or Enter) changes one's type, x removes one.
    fn files_key(&mut self, code: KeyCode) -> Act {
        let (all, sel) = self.files_sel();
        let ftypes: Vec<&str> = mac::FTYPES.iter().map(|(n, _)| *n).collect();
        match code {
            KeyCode::Char('n') => Act::Form {
                title: " Label files for SELinux ".into(),
                tag: "selinux-fc",
                fields: vec![
                    Field::new("Path", "", "an absolute path or regex: /srv/web(/.*)? covers the directory and everything in it"),
                    Field::choice("File type", "all files", &ftypes, "which kind of file the rule applies to"),
                    Field::new("Type", "httpd_sys_content_t", "the file type: httpd_sys_content_t (web content), public_content_t, var_log_t..."),
                ],
            },
            KeyCode::Char('e') | KeyCode::Enter => match sel {
                Some(c) => {
                    let ty = c.ty().to_string();
                    let title = format!(" Type for {} ", c.spec);
                    self.fc_edit = Some(c);
                    Act::Form { title, tag: "selinux-fc-mod", fields: vec![Field::new("Type", ty, "the new file type; the files are relabelled")] }
                }
                None => Act::None,
            },
            KeyCode::Char('x') => match sel {
                Some(c) => {
                    let exists = mac::relabel_path(&c.spec).is_some_and(|p| std::path::Path::new(&p).exists());
                    Act::plan(mac::fcontext_plan(&all, &c.spec, &c.ftype, "", FcAction::Remove, exists))
                }
                None => Act::None,
            },
            _ => Act::None,
        }
    }

    /// Permissive domains: n makes one permissive, x enforces a local one again.
    fn permissive_key(&mut self, code: KeyCode) -> Act {
        let (builtin, custom) = self.permissive.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default();
        let sel = self.page_table.selected().and_then(|r| r.key.split_once(':').map(|(_, t)| t.to_string()));
        match code {
            KeyCode::Char('n') => Act::Form {
                title: " Make an SELinux domain permissive ".into(),
                tag: "selinux-permissive",
                fields: vec![Field::new("Domain", "", "the process type, such as httpd_t (ps -eZ shows it): only it stops being enforced")],
            },
            KeyCode::Char('x') => match sel {
                Some(t) => Act::plan(mac::permissive_plan(&custom, &builtin, &t, false)),
                None => Act::None,
            },
            _ => Act::None,
        }
    }

    /// Policy modules: Enter or space enables or disables, i installs, x removes a local one.
    fn modules_key(&mut self, code: KeyCode) -> Act {
        let mods: Vec<SeModule> = self.modules.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default();
        let sel = self.page_table.selected().and_then(|r| r.key.split_once(':').map(|(_, n)| n.to_string()));
        let m = sel.as_ref().and_then(|n| mods.iter().find(|m| m.name == *n));
        match code {
            KeyCode::Enter | KeyCode::Char(' ') => match m {
                Some(m) => Act::plan(mac::module_plan(&mods, &m.name, if m.disabled { &ModAction::Enable } else { &ModAction::Disable }, 0)),
                None => Act::None,
            },
            KeyCode::Char('i') => Act::Form {
                title: " Install an SELinux policy module ".into(),
                tag: "selinux-module",
                fields: vec![Field::new("File", "", "a compiled module, /path/NAME.cil or NAME.pp (audit2allow -M makes a .pp from denials)")],
            },
            KeyCode::Char('x') => match sel {
                Some(n) => Act::plan(mac::module_plan(&mods, &n, &ModAction::Remove, crate::util::now_epoch())),
                None => Act::None,
            },
            _ => Act::None,
        }
    }

    /// LSMs: Enter sets the order with lsm=, x removes lsm= (the built-in order again).
    fn lsm_key(&mut self, code: KeyCode) -> Act {
        let Some(l) = self.lsm.clone() else { return Act::None };
        match code {
            KeyCode::Enter | KeyCode::Char('e') => {
                let cur = if l.cmdline.is_empty() { l.active.iter().filter(|n| *n != "capability").cloned().collect::<Vec<_>>().join(",") } else { l.cmdline.clone() };
                Act::Form {
                    title: " LSM order (lsm=) ".into(),
                    tag: "lsm-order",
                    fields: vec![Field::new("Order", cur, &format!("comma-separated, from the next boot; built in: {}", if l.builtin.is_empty() { "can't be read here (the kernel's /boot/config file and /sys/kernel/security/lsm)".to_string() } else { l.builtin.join(",") }))],
                }
            }
            KeyCode::Char('x') => self.lsm_plan(None),
            _ => Act::None,
        }
    }

    /// The boot loader plan that sets lsm= (Some) or removes it (None).
    fn lsm_plan(&self, order: Option<String>) -> Act {
        let Some(family) = self.family else { return Act::None };
        let title = match &order {
            Some(o) => format!("Set lsm={o}"),
            None => "Remove lsm=".into(),
        };
        Act::Prepare {
            title,
            job: Box::new(move || {
                let root = crate::fsys::Root::default();
                let b = crate::sys::startup::boot_info(&root, family);
                let mut p = match &order {
                    Some(o) => crate::sys::startup::params_plan(&root, family, &b, &[&format!("lsm={o}")], true)?,
                    None => crate::sys::startup::params_plan(&root, family, &b, &["lsm"], false)?,
                };
                p.notes.push(match order {
                    Some(_) => "the order applies from the next boot; /sys/kernel/security/lsm shows it then".into(),
                    None => "the kernel's built-in order (CONFIG_LSM) applies from the next boot".into(),
                });
                Ok(p)
            }),
        }
    }

    /// A form was submitted.
    pub fn form(&mut self, tag: &str, v: &[String]) -> Result<Act, String> {
        let get = |i: usize| v.get(i).map(String::as_str).unwrap_or("").trim().to_string();
        match tag {
            "selinux-port" => {
                let (labels, _) = self.port_sel();
                mac::port_plan(&labels, &get(0), &get(1), &get(2), true).map(Act::Confirm)
            }
            "selinux-mode" => {
                let now = self.mac.as_ref().map(|m| m.mode.clone()).unwrap_or_default();
                mac::mode_plan(&now, &crate::util::read("/etc/selinux/config"), &get(0)).map(Act::Confirm)
            }
            "selinux-fc" => {
                let (all, _) = self.files_sel();
                let exists = mac::relabel_path(&get(0)).is_some_and(|p| std::path::Path::new(&p).exists());
                mac::fcontext_plan(&all, &get(0), &get(1), &get(2), FcAction::Add, exists).map(Act::Confirm)
            }
            "selinux-fc-mod" => {
                let (all, _) = self.files_sel();
                let Some(c) = self.fc_edit.take() else { return Ok(Act::None) };
                let exists = mac::relabel_path(&c.spec).is_some_and(|p| std::path::Path::new(&p).exists());
                mac::fcontext_plan(&all, &c.spec, &c.ftype, &get(0), FcAction::Modify, exists).map(Act::Confirm)
            }
            "selinux-permissive" => {
                let (builtin, custom) = self.permissive.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default();
                mac::permissive_plan(&custom, &builtin, &get(0), true).map(Act::Confirm)
            }
            "selinux-module" => {
                let file = get(0);
                if !std::path::Path::new(&file).is_file() {
                    return Err(format!("File: {file} isn't a file here"));
                }
                let mods: Vec<SeModule> = self.modules.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default();
                mac::module_plan(&mods, "", &ModAction::Install(file), 0).map(Act::Confirm)
            }
            "apparmor-new" => {
                let (name, program) = (get(0), get(1));
                let exists = std::path::Path::new(&mac::own_profile_file(&name)).exists();
                let abi = std::path::Path::new("/etc/apparmor.d/abi/3.0").exists();
                mac::new_profile_plan(&name, &program, executable(&program), exists, abi).map(Act::Confirm)
            }
            "lsm-order" => {
                let Some(l) = &self.lsm else { return Ok(Act::None) };
                let order = mac::check_lsm_order(l, &get(0))?;
                Ok(self.lsm_plan(Some(order)))
            }
            _ => Ok(Act::None),
        }
    }

    /// A page chip for each page, then the page's buttons.
    pub fn chips(&self) -> Vec<Chip> {
        let Some(m) = &self.mac else { return Vec::new() };
        let mut v: Vec<Chip> = pages(&m.kind).iter().map(|(p, label, key)| Chip::tab(1, format!("{label} ({key})"), KeyCode::Char(*key), self.page == *p)).collect();
        if v.len() == 1 {
            v.clear();
        }
        v.extend(match (m.kind.as_str(), self.page) {
            ("selinux", Page::Main) => vec![Chip::new("Changed only", KeyCode::Char('c'), self.changed_only)],
            ("apparmor", Page::Main) => vec![Chip::button("✎ Edit (E)", KeyCode::Char('E')), Chip::button("+ New (n)", KeyCode::Char('n'))],
            (_, Page::Files) => vec![Chip::button("+ Add (n)", KeyCode::Char('n'))],
            (_, Page::Modules) => vec![Chip::button("+ Install (i)", KeyCode::Char('i'))],
            (_, Page::Lsm) => vec![Chip::button("✎ Order (Enter)", KeyCode::Enter)],
            _ => vec![],
        });
        v
    }

    /// The keys.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match (self.kind(), self.page) {
            (_, Page::Lsm) => vec![("Enter", "set the order"), ("x", "built-in order")],
            ("selinux", Page::Ports) => vec![("n", "label a port"), ("x", "remove a local label")],
            ("selinux", Page::Files) => vec![("n", "add"), ("e", "change type"), ("x", "remove")],
            ("selinux", Page::Permissive) => vec![("n", "make permissive"), ("x", "enforce again")],
            ("selinux", Page::Modules) => vec![("Enter", "enable/disable"), ("i", "install"), ("x", "remove local")],
            ("selinux", Page::Overview) => vec![("Enter", "why, and the fix"), ("l", "label it (narrowest)"), ("f", "turn its boolean on"), ("B", "booleans")],
            ("apparmor", Page::Overview) => vec![("Enter", "why, and what to do"), ("o", "local overrides"), ("E", "edit its profile"), ("c", "only log it (complain)"), ("P", "profiles")],
            ("selinux", _) => vec![("Enter", "switch the boolean"), ("c", "changed only"), ("m", "mode")],
            ("apparmor", _) => vec![("c", "complain"), ("e", "enforce"), ("d", "disable/enable"), ("E", "edit"), ("o", "local overrides"), ("n", "new"), ("x", "remove")],
            _ => vec![],
        }
    }
}
