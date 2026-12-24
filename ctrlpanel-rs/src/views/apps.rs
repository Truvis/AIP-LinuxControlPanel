// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! One section per discovered app (see [`crate::sys::apps`]): what runs, where its
//! configuration lives and whether it differs from the package, the configuration as the
//! program sees it, and its log. Configuration files are edited in the user's editor and go
//! through a plan: the app's own check, a reload, and an undo if either fails.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;
use ratatui::text::Line;

use crate::app::{Act, Loader, Shared, View};
use crate::fsys::Root;
use crate::security::Ctx;
use crate::sys::apps::{self, App, Conf, Origin};
use crate::ui::*;
use crate::util::{fmt_bytes, run, sanitize, which};

/// The sub-views, cycled with v.
const SUBS: [&str; 6] = ["Overview", "Activity", "Config", "Effective", "Logs", "Processes"];
/// Activity: what the app is doing, read every 2 seconds (see views::appactivity).
const ACTIVITY: usize = 1;
/// The index of the Config sub-view, a table.
const CONFIG: usize = 2;
/// The effective configuration.
const EFFECTIVE: usize = 3;
/// Processes: the app's processes as a tree, live, with a raw drill-down; a table.
const PROCS: usize = 5;

/// What an app section loads in the background.
struct Data {
    /// The app discovered again, so the section shows its state now (None if it's gone).
    app: Option<App>,
    /// The sockets its processes listen on.
    ports: Vec<String>,
    /// The effective configuration from the profile's commands (heading, output lines).
    dumps: Vec<(String, Vec<String>)>,
    /// The last 300 journal lines of its units.
    logs: Vec<String>,
}

/// `a/b/../c` as `a/c`, without touching the file system.
fn normalize(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            x => out.push(x),
        }
    }
    format!("/{}", out.join("/"))
}

/// The section of one discovered app.
pub struct AppView {
    /// The app, as discovered (refreshed on each activate).
    app: App,
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The configuration file table.
    table: TableView,
    /// The text of Overview, Effective and Logs.
    text: TextPane,
    /// Loads `Data` in the background.
    loader: Loader<Data>,
    /// What was loaded last.
    data: Option<Data>,
    /// Processes: the app's processes as a tree (see views::ptree).
    ptree: crate::views::ptree::ProcTree,
    /// Activity: its live figures, insights and actions.
    activity: crate::views::appactivity::Activity,

}

impl AppView {
    /// A section for a newly discovered app, nothing loaded yet.
    pub fn new(app: App) -> AppView {
        // the Processes tab: this app's processes (its units' cgroups), as a tree
        let a = app.clone();
        let ptree = crate::views::ptree::ProcTree::new(crate::views::ptree::Scope::Pids(std::sync::Arc::new(move || apps::app_pids(&a))));
        AppView { app, sub: 0, table: TableView::default(), text: TextPane::default(), loader: Loader::default(), data: None, ptree, activity: Default::default() }
    }

    /// Where `n` puts a new file: the selected file's directory if it is one of the app's,
    /// otherwise the app's first directory.
    fn new_dir(&self) -> String {
        self.selected()
            .and_then(|c| c.path.rsplit_once('/').map(|(d, _)| d.to_string()))
            .filter(|d| self.app.dirs.contains(d))
            .or_else(|| self.app.dirs.first().cloned())
            .unwrap_or_default()
    }

    /// The configuration file of the selected row.
    fn selected(&self) -> Option<&Conf> {
        let key = &self.table.selected()?.key;
        self.app.confs.iter().find(|c| &c.path == key)
    }

    /// The file a configuration entry stands for: itself, or where its link points (a
    /// sites-enabled entry is a link to sites-available), resolved without touching the disk.
    fn target(c: &Conf) -> String {
        match &c.link {
            Some(t) => normalize(&if t.starts_with('/') { t.clone() } else { format!("{}/{t}", c.path.rsplit_once('/').map_or("", |(d, _)| d)) }),
            None => c.path.clone(),
        }
    }

    /// Edit an entry: the file itself, or the one its link points to when that stays in the
    /// app's own configuration (where Debian's sites-enabled links go); a secret is refused.
    fn edit(&self, c: &Conf) -> Act {
        if apps::secret(&c.path) {
            return Act::info(format!("{} looks like a secret; edit it outside ctrlpanel", c.path));
        }
        let path = Self::target(c);
        if c.link.is_some() {
            let inside = self.app.dirs.iter().any(|d| path.starts_with(&format!("{}/", d.trim_end_matches('/'))));
            if !inside || apps::secret(&path) {
                return Act::info(format!("{} is a link to {path}, outside {}'s configuration: edit that file there", c.path, self.app.title));
            }
            if !Root::default().exists(&path) {
                return Act::warn(format!("{} is a link to {path}, which doesn't exist", c.path));
            }
            return Act::Edit { path, initial: None };
        }
        Act::Edit { path, initial: if c.missing { Some(String::new()) } else { None } }
    }

    /// The app's main configuration file, for e outside the Config tab: the profile's first
    /// root that is a file (sshd_config), else, in the app's own directories, a file named after
    /// the app nearest their top (nginx.conf, haproxy.cfg), else the one nearest the top.
    fn main_conf(&self) -> Option<&Conf> {
        let usable = |c: &&Conf| !c.missing && !apps::secret(&c.path);
        let roots: &[&str] = self.app.profile().map_or(&[], |p| p.roots);
        if let Some(c) = roots.iter().find_map(|r| self.app.confs.iter().filter(usable).find(|c| c.path == *r)) {
            return Some(c);
        }
        let mut names: Vec<&str> = self.app.profile().map_or(Vec::new(), |p| p.names.to_vec());
        names.push(&self.app.id);
        let base = |c: &Conf| c.path.rsplit('/').next().unwrap_or("").to_string();
        let depth = |c: &Conf| c.path.matches('/').count();
        // in the app's own directories first: /etc/nginx/nginx.conf before /etc/default/nginx
        let inside = |c: &Conf| self.app.dirs.iter().any(|d| c.path.starts_with(&format!("{}/", d.trim_end_matches('/'))));
        let mut v: Vec<&Conf> = self.app.confs.iter().filter(usable).filter(|c| c.link.is_none()).collect();
        v.sort_by_key(|c| (!inside(c), !names.iter().any(|n| base(c).starts_with(n)), depth(c), c.path.clone()));
        v.first().copied()
    }

    /// Refill the current sub-view: the overview (units, ports, files, check, what runs after a
    /// change), the file table, the effective configuration, or the log.
    fn rebuild(&mut self) {
        let a = &self.app;
        match self.sub {
            0 => {
                let mut l = vec![heading(&a.title)];
                if !a.package.is_empty() {
                    l.push(kvw("Package", format!("{} {}", a.package, a.version), 16, FG));
                }
                for u in &a.units {
                    let c = if u.running() { GREEN } else { MUTED };
                    let mut v = format!("{} ({}), {}", u.active, u.sub, if u.enabled.is_empty() { "-" } else { &u.enabled });
                    if u.socket && !u.running() {
                        v.push_str(", started on demand by its socket");
                    }
                    if u.main_pid > 0 {
                        v.push_str(&format!(", PID {}", u.main_pid));
                    }
                    l.push(kvw(&u.name, v, 16, c));
                    if !u.argv.is_empty() {
                        l.push(kvw("  runs", u.argv.clone(), 16, MUTED));
                    }
                }
                let ports = self.data.as_ref().map(|d| d.ports.join(", ")).unwrap_or_else(|| spinner().to_string());
                l.push(kvw("Listening", if ports.is_empty() { "nothing".into() } else { ports }, 16, FG));
                let changed = a.confs.iter().filter(|c| c.changed == Some(true)).count();
                let added = a.confs.iter().filter(|c| c.origin == Origin::Added).count();
                l.push(kvw("Configuration", format!("{} files: {changed} changed from what the package shipped, {added} local (not shipped by a package)", a.confs.len()), 16, FG));
                let p = a.profile();
                l.push(kvw("Check", Some(a.checks().iter().map(|v| v.join(" ")).collect::<Vec<_>>().join(", ")).filter(|c| !c.is_empty()).unwrap_or_else(|| "none: a change is undone if the service doesn't stay up".into()), 16, FG));
                let after = a.after_change();
                l.push(kvw("After a change", if after.is_empty() { "nothing (not running)".to_string() } else { after.iter().map(|x| x.join(" ")).collect::<Vec<_>>().join(", then ") }, 16, FG));
                if p.is_some_and(|p| p.keep) {
                    l.push(kvw("Lockout guard", "changes undo themselves after 180 s unless kept", 16, YELLOW));
                }
                if let Some(d) = p.map(|p| p.doc).filter(|d| !d.is_empty()) {
                    l.push(kvw("Reference", d, 16, MUTED));
                }
                l.push(Line::from(""));
                l.push(Line::from("v: activity (live figures and actions), configuration files, effective configuration, log.  r: reload  c: check the configuration now"));
                self.text.set(l);
            }
            CONFIG => {
                let root = Root::default();
                let rows = a
                    .confs
                    .iter()
                    .map(|c| {
                        let (state, color) = match (c.missing, c.origin, c.changed) {
                            (true, ..) => ("missing", RED),
                            (_, Origin::Package, Some(true)) => ("changed", YELLOW),
                            (_, Origin::Package, _) => ("package", FG),
                            (_, Origin::Added, _) => ("local", CYAN),
                            (_, Origin::Named, _) => ("named", FG),
                            (_, Origin::Dropin, _) => ("drop-in", PURPLE),
                        };
                        let mut note = String::new();
                        if let Some(t) = &c.link {
                            note = format!("-> {t}");
                        } else if let Some((_, on)) = apps::enabled_link(&root, &c.path) {
                            note = if on { "on".into() } else { "off".into() };
                        }
                        if apps::secret(&c.path) {
                            note = format!("{note} secret: not shown").trim().to_string();
                        }
                        TRow::new(c.path.clone(), vec![state.to_string(), c.path.clone(), if c.missing { String::new() } else { fmt_bytes(c.size) }, note]).color(0, color)
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            ACTIVITY => {}
            EFFECTIVE => {
                let mut l = Vec::new();
                match &self.data {
                    None => l.push(Line::from(spinner())),
                    Some(d) if d.dumps.is_empty() => l.push(Line::from("ctrlpanel doesn't know a command that shows this app's effective configuration; see the files under Config.")),
                    Some(d) => {
                        for (label, out) in &d.dumps {
                            l.push(heading(label));
                            l.extend(out.iter().map(|x| Line::from(x.clone())));
                            l.push(Line::from(""));
                        }
                    }
                }
                self.text.set(l);
            }
            _ => {
                let lines = self.data.as_ref().map(|d| d.logs.clone()).unwrap_or_else(|| vec![spinner().to_string()]);
                self.text.set(crate::views::plain(&lines, FG));
            }
        }
    }

    /// Show a configuration file with line numbers and how it compares to the package. Secrets
    /// aren't shown, and at most the first 256 KiB is read.
    fn view_file(&self, c: &Conf) -> Act {
        if apps::secret(&c.path) {
            return Act::info(format!("{} looks like a private key or secret, so it isn't shown", c.path));
        }
        let text = Root::default().read(&c.path).map(|b| String::from_utf8_lossy(&b[..b.len().min(256 << 10)]).into_owned());
        let mut lines = vec![kv("Origin", c.origin.label(), FG)];
        if let Some(t) = &c.link {
            lines.push(kv("Link to", t.clone(), FG));
        }
        match c.changed {
            Some(true) => lines.push(kv("Package", "changed from what the package shipped", YELLOW)),
            Some(false) => lines.push(kv("Package", "as the package shipped it", FG)),
            None => {}
        }
        lines.push(Line::from(""));
        match text {
            Ok(t) => lines.extend(t.lines().enumerate().map(|(i, l)| Line::from(format!("{:>4}  {}", i + 1, sanitize(l))))),
            Err(e) => lines.push(Line::from(format!("can't read it: {e}"))),
        }
        Act::Detail(c.path.clone(), lines)
    }

    /// Run the profile's configuration check and show its output. In the background: nginx -t looks
    /// up every upstream's name, and with DNS down that takes as long as it is given.
    fn check_now(&self) -> Act {
        let checks = self.app.checks();
        if checks.is_empty() {
            return Act::info(format!("{} has no configuration check command", self.app.title));
        }
        if let Some(argv) = checks.iter().find(|a| !which(&a[0])) {
            return Act::warn(format!("{} isn't installed or isn't on the PATH", argv[0]));
        }
        let app = self.app.clone();
        Act::read(format!("Checking {}'s configuration", app.title), move || {
            // sshd -t needs /run/sshd, which only exists while sshd runs
            apps::prepare(&app);
            let mut lines = Vec::new();
            for argv in checks {
                let o = crate::util::run_owned(&argv);
                lines.extend([kv("Command", argv.join(" "), FG), kv("Result", if o.ok() { "OK".to_string() } else { format!("failed (exit {})", o.code) }, if o.ok() { GREEN } else { RED }), Line::from("")]);
                lines.extend(format!("{}{}", o.out, o.err).lines().map(|l| Line::from(sanitize(l))));
            }
            Ok((format!("{}: configuration check", app.title), lines))
        })
    }
}

impl View for AppView {
    /// The kind of section; the sidebar shows `label` instead.
    fn name(&self) -> &'static str {
        "App"
    }

    /// The app's title, for the sidebar.
    fn label(&self) -> String {
        self.app.title.clone()
    }

    /// A dot after the label: running (green), started on demand (cyan) or stopped.
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        Some(match self.app.state() {
            "running" => ("●".into(), GREEN),
            "on demand" => ("◐".into(), CYAN),
            _ => ("○".into(), DIM),
        })
    }

    /// Rediscover the app, and gather its ports, effective configuration and log, in the
    /// background.
    fn activate(&mut self, sh: &Shared) {
        let app = self.app.clone();
        let fam = sh.distro.family;
        self.loader.start(move || {
            let ctx = Ctx::system(fam);
            let fresh = apps::discover(&ctx).into_iter().find(|a| a.id == app.id);
            let cur = fresh.clone().unwrap_or(app);
            apps::prepare(&cur);
            let dumps = cur
                .profile()
                .map(|p| p.dumps.iter().filter(|(_, argv)| which(argv[0])).map(|(label, argv)| {
                    let o = run(argv);
                    let mut lines: Vec<String> = format!("{}{}", o.out, o.err).lines().map(sanitize).collect();
                    // nginx -T on a big site can print a lot: keep the pane responsive
                    if lines.len() > 5000 {
                        lines.truncate(5000);
                        lines.push("(cut at 5000 lines)".into());
                    }
                    (format!("{label}  ($ {})", argv.join(" ")), lines)
                }).collect())
                .unwrap_or_default();
            let mut argv = vec!["journalctl".to_string(), "--no-pager".into(), "-n".into(), "300".into(), "-o".into(), "short-iso".into()];
            for u in &cur.units {
                argv.push("-u".into());
                argv.push(u.name.clone());
            }
            let o = crate::util::run_owned(&argv);
            let logs = if o.ok() { o.out.lines().map(sanitize).collect() } else { vec![format!("journalctl: {}", o.reason())] };
            Data { ports: apps::ports(&cur), app: fresh, dumps, logs }
        });
    }

    /// Take in a finished load, with the rediscovered app replacing the old one.
    fn poll(&mut self, _sh: &Shared) {
        self.ptree.poll();
        self.activity.poll();
        if let Some(mut d) = self.loader.poll() {
            if let Some(a) = d.app.take() {
                self.app = a;
            }
            self.data = Some(d);
            self.rebuild();
        }
    }

    /// The sub-view tabs and the file table or the text.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let body = area;
        if self.data.is_none() && self.text.lines.is_empty() && self.sub != CONFIG {
            self.rebuild();
        }
        match self.sub {
            CONFIG => {
                if self.table.len() == 0 && !self.app.confs.is_empty() {
                    self.rebuild();
                }
                let title = format!("{}: configuration files (Enter: view  e: edit  n: new file  x: remove  t: on/off  c: check)", self.app.title);
                self.table.render(f, body, &title, &["STATE", "FILE", "SIZE", "NOTE"], &[Constraint::Length(9), Constraint::Min(30), Constraint::Length(9), Constraint::Length(28)], true)
            }
            PROCS => self.ptree.draw(f, body, &format!("{}: its processes", self.app.title)),
            ACTIVITY => self.activity.draw(f, body, &self.app),
            s => self.text.render(f, body, &format!("{}: {}", self.app.title, SUBS[s]), true),
        }
    }

    /// v switches sub-view, c checks the configuration, r reloads. In Config: Enter views a file,
    /// e edits it, n makes a new one, x removes one, t turns a site, conf or module on or off.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        match k.code {
            // the tree's keys and the process popup's actions, but c and r: check and reload
            _ if self.sub == PROCS && !matches!(k.code, KeyCode::Char('c' | 'r')) => self.ptree.key(k).unwrap_or(Act::None),
            _ if self.sub == ACTIVITY && !matches!(k.code, KeyCode::Char('c' | 'r' | 'e')) => self.activity.key(k, &self.app),
            KeyCode::Char('c') => self.check_now(),
            KeyCode::Char('r') => Act::Confirm(apps::service_plan(&self.app, "reload")),
            KeyCode::Enter if self.sub == CONFIG => self.selected().map_or(Act::None, |c| self.view_file(c)),
            KeyCode::Char('e') if self.sub == CONFIG => match self.selected() {
                Some(c) => self.edit(c),
                None => Act::None,
            },
            // elsewhere (Overview, Effective, Logs): the main configuration file, shown selected
            // in Config
            KeyCode::Char('e') => match self.main_conf().cloned() {
                Some(c) => {
                    let _ = self.set_tab(CONFIG, sh);
                    self.table.select_key(&c.path);
                    self.edit(&c)
                }
                None => Act::info(format!("{} has no configuration file to edit", self.app.title)),
            },
            KeyCode::Char('n') if self.sub == CONFIG => {
                if self.app.dirs.is_empty() {
                    return Act::info(format!("{} has no configuration directory of its own", self.app.title));
                }
                let dir = self.new_dir();
                Act::Input { title: "New file", prompt: format!("New file in {dir}/ (a name, or a path such as conf.d/name):"), initial: String::new(), tag: "newfile" }
            }
            KeyCode::Char('x') if self.sub == CONFIG => match self.selected() {
                Some(c) => Act::plan(apps::remove_plan(&self.app, c)),
                None => Act::None,
            },
            KeyCode::Char('t') if self.sub == CONFIG => match self.selected() {
                Some(c) => {
                    // on a sites-enabled link, act on the file it points to
                    let path = if c.path.contains("-enabled/") { Self::target(c) } else { c.path.clone() };
                    Act::plan(apps::toggle_plan(&self.app, &Root::default(), &path))
                }
                None => Act::None,
            },
            code => {
                if self.sub == CONFIG {
                    self.table.nav(code);
                } else {
                    self.text.nav(code);
                }
                Act::None
            }
        }
    }

    /// The name typed for a new file: where it goes (it must stay in the app's directories),
    /// then the editor on an empty file.
    fn input(&mut self, tag: &str, value: String, _sh: &Shared) -> Act {
        if tag != "newfile" {
            return Act::None;
        }
        let path = match self.app.new_file_path(&value, &self.new_dir()) {
            Ok(p) => p,
            Err(e) => return Act::warn(e),
        };
        if Root::default().exists(&path) {
            return Act::warn(format!("{path} already exists: select it and press e"));
        }
        Act::Edit { path, initial: Some(String::new()) }
    }

    /// The editor closed: the plan that writes the file, checks it and reloads.
    fn edited(&mut self, path: &str, content: String, existed: bool, _sh: &Shared) -> Act {
        Act::Confirm(apps::edit_plan(&self.app, path, &content, existed))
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
        if i == PROCS {
            self.ptree.refresh();
            return Act::None;
        }
        if i == ACTIVITY {
            self.activity.refresh(&self.app);
            return Act::None;
        }
        self.rebuild();
        Act::None
    }

    /// Processes: a new sample each second while shown; Activity every two seconds.
    fn tick(&mut self, _sh: &Shared) {
        if self.sub == PROCS {
            self.ptree.refresh();
        }
        if self.sub == ACTIVITY && crate::util::now_epoch().is_multiple_of(2) {
            self.activity.refresh(&self.app);
        }
    }

    /// The login form of Activity.
    fn form(&mut self, tag: &str, v: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        Ok(if tag == "login" { self.activity.form(&v, &self.app) } else { Act::None })
    }

    /// An action or set-up finished: read the activity again.
    fn applied(&mut self, sh: &Shared) {
        if self.sub == ACTIVITY {
            self.activity.forget();
            self.activity.refresh(&self.app);
        } else {
            self.activate(sh);
        }
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        if self.sub == PROCS {
            // c is the app's check here: resume is the popup's button
            let mut h: Vec<_> = self.ptree.hints().into_iter().filter(|(k, _)| *k != "z/c").collect();
            h.push(("z", "freeze"));
            h
        } else if self.sub == CONFIG {
            vec![("Enter", "view"), ("e", "edit"), ("n", "new"), ("x", "remove"), ("t", "on/off"), ("c", "check"), ("r", "reload the app")]
        } else if self.sub == ACTIVITY {
            let mut v = self.activity.hints(&self.app.id);
            v.push(("e", "edit config"));
            v.push(("r", "reload the app"));
            v
        } else {
            vec![("e", "edit config"), ("c", "check config"), ("r", "reload the app")]
        }
    }

    /// The file table, for the / filter, in Config.
    fn table(&mut self) -> Option<&mut TableView> {
        match self.sub {
            CONFIG => Some(&mut self.table),
            PROCS => Some(&mut self.ptree.table),
            ACTIVITY => Some(&mut self.activity.table),
            _ => None,
        }
    }

    /// The text pane's every line, where the tab shown isn't a table.
    fn page_text(&mut self) -> Option<String> {
        if self.table().is_some() {
            return None;
        }
        Some(self.text.plain()).filter(|t| !t.trim().is_empty())
    }
}

/// The view's own helpers.
#[cfg(test)]
mod tests {
    /// The configuration check can take as long as its timeout (nginx -t looks up every upstream's
    /// name): it runs in the background, and its popup is titled with the app it was asked for.
    #[test]
    fn the_configuration_check_doesnt_hold_the_panel() {
        use std::os::unix::fs::PermissionsExt;
        let exe = std::env::temp_dir().join(format!("cp-check-{}", std::process::id()));
        std::fs::write(&exe, "#!/bin/sh\nsleep 1\necho \"checked $*\"\nexit 3\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let unit = crate::sys::apps::Unit { name: "exim4.service".into(), exec: exe.display().to_string(), ..Default::default() };
        let app = crate::sys::apps::App { id: "exim".into(), title: "Exim".into(), package: String::new(), version: String::new(), units: vec![unit], profile: Some("exim"), confs: vec![], dirs: vec![] };
        let t = std::time::Instant::now();
        let a = super::AppView::new(app).check_now();
        assert!(t.elapsed() < std::time::Duration::from_millis(700), "{:?}", t.elapsed());
        let crate::app::Act::Lookup { title, job, .. } = a else { panic!("not in the background") };
        assert_eq!(title, "Checking Exim's configuration");
        let (title, lines) = job().unwrap();
        let _ = std::fs::remove_file(&exe);
        assert_eq!(title, "Exim: configuration check");
        let text: String = lines.iter().flat_map(|l| l.spans.iter().map(|s| s.content.as_ref())).collect();
        assert!(text.contains("checked -bV") && text.contains("failed (exit 3)"), "{text}");
    }

    /// Lexical normalization drops `.`, empty parts and climbs `..`.
    #[test]
    fn link_targets_are_normalized() {
        assert_eq!(super::normalize("/etc/nginx/sites-enabled/../sites-available/default"), "/etc/nginx/sites-available/default");
        assert_eq!(super::normalize("/etc/./a//b"), "/etc/a/b");
    }

    fn conf(path: &str, link: Option<&str>) -> crate::sys::apps::Conf {
        crate::sys::apps::Conf { path: path.into(), origin: crate::sys::apps::Origin::Package, changed: None, missing: false, size: 1, link: link.map(str::to_string) }
    }

    /// e on a sites-enabled link edits the file it points to (Debian's nginx and Apache), not a
    /// note to go and edit it; a link out of the app's configuration, or to nothing, says so.
    #[test]
    fn edit_follows_links() {
        use crate::app::Act;
        let dir = std::env::temp_dir().join(format!("cp-applink-{}", std::process::id()));
        let d = dir.display().to_string();
        std::fs::create_dir_all(dir.join("sites-available")).unwrap();
        std::fs::write(dir.join("sites-available/default"), "server {}\n").unwrap();
        std::fs::write(dir.join("nginx.conf"), "http {}\n").unwrap();
        let app = crate::sys::apps::App {
            id: "nginx".into(),
            title: "nginx".into(),
            package: String::new(),
            version: String::new(),
            units: Vec::new(),
            profile: Some("nginx"),
            confs: vec![
                // the service's defaults, outside the app's directory, sort first by name
                conf("/etc/default/nginx", None),
                conf(&format!("{d}/mime.types"), None),
                conf(&format!("{d}/nginx.conf"), None),
                conf(&format!("{d}/sites-enabled/default"), Some("../sites-available/default")),
                conf(&format!("{d}/sites-enabled/gone"), Some("../sites-available/gone")),
                conf(&format!("{d}/sites-enabled/out"), Some("/srv/www/site.conf")),
            ],
            dirs: vec![d.clone()],
        };
        let v = super::AppView::new(app);
        let edit = |i: usize| v.edit(&v.app.confs[i + 1]);
        assert!(matches!(edit(2), Act::Edit { ref path, initial: None } if *path == format!("{d}/sites-available/default")));
        assert!(matches!(edit(3), Act::Status(ref m, _) if m.contains("doesn't exist")));
        assert!(matches!(edit(4), Act::Status(ref m, _) if m.contains("outside nginx's configuration")));
        assert!(matches!(edit(1), Act::Edit { ref path, .. } if path.ends_with("/nginx.conf")));
        // outside Config, e goes to the file named after the app, not the first one listed
        assert_eq!(v.main_conf().map(|c| c.path.clone()), Some(format!("{d}/nginx.conf")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
