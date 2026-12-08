// Copyright (c) 2026 TRUValue Information Security
// SPDX-License-Identifier: MIT

//! One section per discovered app (see [`crate::sys::apps`]): what runs, where its
//! configuration lives and whether it differs from the package, the configuration as the
//! program sees it, and its log. Configuration files are edited in the user's editor and go
//! through a plan: the app's own check, a reload, and an undo if either fails.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

use crate::app::{Act, Loader, Shared, View};
use crate::fsys::Root;
use crate::security::Ctx;
use crate::sys::apps::{self, App, Conf, Origin};
use crate::ui::*;
use crate::util::{fmt_bytes, run, sanitize, which};

/// The sub-views, cycled with v.
const SUBS: [&str; 5] = ["Overview", "Config", "Effective", "Logs", "Processes"];
/// The index of the Config sub-view, a table.
const CONFIG: usize = 1;
/// Processes: the app's processes as a tree, live, with a raw drill-down; a table.
const PROCS: usize = 4;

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
    /// Processes: samples over time, and the sampler running in the background.
    procs: crate::sys::proctree::Tracker,
    /// Takes the samples for `procs` in the background.
    ploader: Loader<Vec<crate::sys::proctree::Sample>>,
    /// User names by uid, for the Processes table.
    users: std::collections::HashMap<u32, String>,
}

impl AppView {
    /// A section for a newly discovered app, nothing loaded yet.
    pub fn new(app: App) -> AppView {
        AppView { app, sub: 0, table: TableView::default(), text: TextPane::default(), loader: Loader::default(), data: None, procs: Default::default(), ploader: Loader::default(), users: Default::default() }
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

    /// Start a sample of the app's processes unless one is running.
    fn sample(&mut self) {
        if self.ploader.busy() {
            return;
        }
        let app = self.app.clone();
        self.ploader.start(move || crate::sys::proctree::sample(&apps::app_pids(&app)));
    }

    /// The Processes table: the tree, with each process's activity.
    fn proc_rows(&self) -> Vec<TRow> {
        use crate::sys::traffic::fmt_rate;
        self.procs
            .rows
            .iter()
            .map(|r| {
                let s = &r.s;
                let user = self.users.get(&s.uid).cloned().unwrap_or_else(|| s.uid.to_string());
                let (fds, socks) = s.fds.map_or(("?".to_string(), "?".to_string()), |(f, k)| (f.to_string(), k.to_string()));
                TRow::new(
                    s.pid.to_string(),
                    vec![
                        s.pid.to_string(),
                        user,
                        format!("{:.1}", r.cpu),
                        fmt_bytes(s.rss),
                        s.threads.to_string(),
                        fmt_rate(r.read_rate),
                        fmt_rate(r.write_rate),
                        fds,
                        socks,
                        s.state.to_string(),
                        crate::sys::proctree::tree_label(r),
                    ],
                )
                .color(0, MUTED)
                .color(2, if r.cpu >= 50.0 { YELLOW } else if r.cpu >= 1.0 { CYAN } else { FG })
                .color(5, GREEN)
                .color(6, YELLOW)
                .color(10, if r.depth == 0 { FG } else { MUTED })
            })
            .collect()
    }

    /// A process's details: what the Processes section shows (signs aside), then its raw
    /// /proc files.
    fn proc_detail(&self, pid: i32) -> Act {
        let mut lines = crate::views::processes::detail_lines(pid);
        for (h, body) in crate::sys::proctree::raw(pid) {
            lines.push(Line::from(""));
            lines.push(heading(&h));
            lines.extend(body.into_iter().map(|l| Line::from(Span::styled(format!("  {l}"), fg(FG)))));
        }
        let comm = self.procs.rows.iter().find(|r| r.s.pid == pid).map(|r| r.s.comm.clone()).unwrap_or_default();
        Act::Detail(format!("{}: {comm} (process {pid})", self.app.title), lines)
    }

    /// Offer to signal the selected process (as the Processes section does).
    fn signal(&self, sig: i32, name: &str) -> Act {
        let Some(pid) = self.table.selected().and_then(|r| r.key.parse::<i32>().ok()) else { return Act::None };
        if pid <= 1 || pid == std::process::id() as i32 {
            return Act::warn("refusing to signal PID 1 or ctrlpanel itself");
        }
        let Some(r) = self.procs.rows.iter().find(|r| r.s.pid == pid) else { return Act::None };
        let plan = crate::engine::Plan::new(format!("Send {name} to process {pid} ({})", self.app.title), "apps").step(crate::engine::Step::Signal { pid, sig, label: crate::util::ellipsize(&r.s.cmd, 60), start: r.s.start });
        Act::Confirm(plan)
    }

    /// The configuration file of the selected row.
    fn selected(&self) -> Option<&Conf> {
        let key = &self.table.selected()?.key;
        self.app.confs.iter().find(|c| &c.path == key)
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
                l.push(kvw("Check", p.filter(|p| !p.validate.is_empty()).map(|p| p.validate.join(" ")).unwrap_or_else(|| "none: a change is undone if the service doesn't stay up".into()), 16, FG));
                let after = a.after_change();
                l.push(kvw("After a change", if after.is_empty() { "nothing (not running)".to_string() } else { after.iter().map(|x| x.join(" ")).collect::<Vec<_>>().join(", then ") }, 16, FG));
                if p.is_some_and(|p| p.keep) {
                    l.push(kvw("Lockout guard", "changes undo themselves after 180 s unless kept", 16, YELLOW));
                }
                if let Some(d) = p.map(|p| p.doc).filter(|d| !d.is_empty()) {
                    l.push(kvw("Reference", d, 16, MUTED));
                }
                l.push(Line::from(""));
                l.push(Line::from("v: configuration files, effective configuration, log.  r: reload  c: check the configuration now"));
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
            2 => {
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

    /// Run the profile's configuration check now and show its output.
    fn check_now(&self) -> Act {
        match self.app.profile().filter(|p| !p.validate.is_empty()) {
            None => Act::info(format!("{} has no configuration check command", self.app.title)),
            Some(p) => {
                let argv: Vec<&str> = p.validate.to_vec();
                if !which(argv[0]) {
                    return Act::warn(format!("{} isn't installed or isn't on the PATH", argv[0]));
                }
                // sshd -t needs /run/sshd, which only exists while sshd runs
                apps::prepare(&self.app);
                let o = run(&argv);
                let mut lines = vec![kv("Command", argv.join(" "), FG), kv("Result", if o.ok() { "OK".to_string() } else { format!("failed (exit {})", o.code) }, if o.ok() { GREEN } else { RED }), Line::from("")];
                lines.extend(format!("{}{}", o.out, o.err).lines().map(|l| Line::from(sanitize(l))));
                Act::Detail(format!("{}: configuration check", self.app.title), lines)
            }
        }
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
        if let Some(samples) = self.ploader.poll() {
            self.procs.update(samples, std::time::Instant::now());
            if self.sub == PROCS {
                let rows = self.proc_rows();
                self.table.set_rows(rows);
            }
        }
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
            PROCS => {
                let n = self.procs.rows.len();
                let wait = if self.procs.rated() { String::new() } else { format!(" {}", spinner()) };
                let title = format!("{}: {n} processes, live (Enter: everything about one · x TERM · K KILL · H HUP){wait}", self.app.title);
                self.table.render(
                    f,
                    body,
                    &title,
                    &["PID", "USER", "CPU%", "MEM", "THR", "READ/S", "WRITE/S", "FDS", "SOCK", "S", "PROCESS TREE"],
                    &[Constraint::Length(8), Constraint::Length(10), Constraint::Length(6), Constraint::Length(9), Constraint::Length(4), Constraint::Length(10), Constraint::Length(10), Constraint::Length(5), Constraint::Length(5), Constraint::Length(2), Constraint::Min(20)],
                    true,
                )
            }
            s => self.text.render(f, body, &format!("{}: {}", self.app.title, SUBS[s]), true),
        }
    }

    /// v switches sub-view, c checks the configuration, r reloads. In Config: Enter views a file,
    /// e edits it, n makes a new one, x removes one, t turns a site, conf or module on or off.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        match k.code {
            KeyCode::Enter if self.sub == PROCS => match self.table.selected().and_then(|r| r.key.parse::<i32>().ok()) {
                Some(pid) => self.proc_detail(pid),
                None => Act::info("no process of this app is running"),
            },
            KeyCode::Char('x') if self.sub == PROCS => self.signal(libc::SIGTERM, "SIGTERM (ask to exit)"),
            KeyCode::Char('K') if self.sub == PROCS => self.signal(libc::SIGKILL, "SIGKILL (end at once)"),
            KeyCode::Char('H') if self.sub == PROCS => self.signal(libc::SIGHUP, "SIGHUP (reload, for most daemons)"),
            KeyCode::Char('c') => self.check_now(),
            KeyCode::Char('r') => Act::Confirm(apps::service_plan(&self.app, "reload")),
            KeyCode::Enter if self.sub == CONFIG => self.selected().map_or(Act::None, |c| self.view_file(c)),
            KeyCode::Char('e') if self.sub == CONFIG => match self.selected() {
                Some(c) if apps::secret(&c.path) => Act::info(format!("{} looks like a secret; edit it outside ctrlpanel", c.path)),
                Some(c) if c.link.is_some() => Act::info(format!("{} is a link to {}: edit that file", c.path, c.link.clone().unwrap_or_default())),
                Some(c) => Act::Edit { path: c.path.clone(), initial: if c.missing { Some(String::new()) } else { None } },
                None => Act::None,
            },
            KeyCode::Char('n') if self.sub == CONFIG => {
                if self.app.dirs.is_empty() {
                    return Act::info(format!("{} has no configuration directory of its own", self.app.title));
                }
                let dir = self.new_dir();
                Act::Input { prompt: format!("New file in {dir}/ (a name, or a path such as conf.d/name):"), initial: String::new(), tag: "newfile" }
            }
            KeyCode::Char('x') if self.sub == CONFIG => match self.selected() {
                Some(c) => Act::plan(apps::remove_plan(&self.app, c)),
                None => Act::None,
            },
            KeyCode::Char('t') if self.sub == CONFIG => match self.selected() {
                Some(c) => {
                    // on a sites-enabled link, act on the file it points to
                    let path = match &c.link {
                        Some(t) if c.path.contains("-enabled/") => normalize(&if t.starts_with('/') { t.clone() } else { format!("{}/{t}", c.path.rsplit_once('/').map_or("", |(d, _)| d)) }),
                        _ => c.path.clone(),
                    };
                    Act::plan(apps::toggle_plan(&self.app, &Root::default(), &path))
                }
                None => Act::None,
            },
            code => {
                if self.sub == CONFIG || self.sub == PROCS {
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
            if self.users.is_empty() {
                self.users = crate::sys::proc::user_names();
            }
            self.sample();
            let rows = self.proc_rows();
            self.table.set_rows(rows);
            return Act::None;
        }
        self.rebuild();
        Act::None
    }

    /// Processes: a new sample each second while shown.
    fn tick(&mut self, _sh: &Shared) {
        if self.sub == PROCS {
            self.sample();
        }
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        if self.sub == PROCS {
            vec![("Enter", "everything about it"), ("x", "TERM"), ("K", "KILL"), ("H", "HUP")]
        } else if self.sub == CONFIG {
            vec![("Enter", "view"), ("e", "edit"), ("n", "new"), ("x", "remove"), ("t", "on/off"), ("c", "check"), ("r", "reload")]
        } else {
            vec![("c", "check config"), ("r", "reload")]
        }
    }

    /// The file table, for the / filter, in Config.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.sub == CONFIG || self.sub == PROCS { Some(&mut self.table) } else { None }
    }
}

/// The view's own helpers.
#[cfg(test)]
mod tests {
    /// Lexical normalization drops `.`, empty parts and climbs `..`.
    #[test]
    fn link_targets_are_normalized() {
        assert_eq!(super::normalize("/etc/nginx/sites-enabled/../sites-available/default"), "/etc/nginx/sites-available/default");
        assert_eq!(super::normalize("/etc/./a//b"), "/etc/a/b");
    }
}
