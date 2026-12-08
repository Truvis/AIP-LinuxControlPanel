// Copyright (c) 2026 TRUValue Information Security
// SPDX-License-Identifier: MIT

//! A process tree for triage, shared by Processes, Network and each app's section: every
//! process under its parent, with who runs it, for how long, what it costs, what it listens on,
//! who it talks to and the signs that it hides what it is; subtrees fold away, and Enter opens
//! everything about one process (its details, then its raw /proc files).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};

use crate::app::{Act, Loader};
use crate::sys::preload::Level;
use crate::sys::proctree::{NetUse, Sample, Tracker};
use crate::ui::*;
use crate::util::fmt_bytes;

/// Which processes a tree shows.
#[derive(Clone)]
pub enum Scope {
    /// Every process.
    All,
    /// Only those with a socket (listening or connected), and their ancestors for context.
    Network,
    /// The processes of one app (its units' cgroups), worked out by the given function.
    Pids(std::sync::Arc<dyn Fn() -> BTreeSet<i32> + Send + Sync>),
}

/// One sample: the processes, their network use and their signs.
type Snap = (Vec<Sample>, HashMap<i32, NetUse>, HashMap<i32, Vec<crate::sys::suspect::Sign>>);

/// The tree, its folds and its table.
pub struct ProcTree {
    /// What it shows.
    scope: Scope,
    /// Rates between samples and the tree order.
    tracker: Tracker,
    /// Network use by PID, from the last sample.
    net: HashMap<i32, NetUse>,
    /// Signs by PID, from the last sample.
    signs: HashMap<i32, Vec<crate::sys::suspect::Sign>>,
    /// Takes a sample in the background.
    loader: Loader<Snap>,
    /// Folded processes: their subtrees are hidden.
    folded: HashSet<i32>,
    /// Kernel threads (children of kthreadd, PID 2) are shown.
    pub kernel: bool,
    /// The table.
    pub table: TableView,
    /// User names by uid.
    users: HashMap<u32, String>,
    /// Seconds since boot at the last sample, for each process's age.
    uptime: u64,
}

impl ProcTree {
    /// A tree of `scope`, kernel threads hidden.
    pub fn new(scope: Scope) -> ProcTree {
        ProcTree { scope, tracker: Tracker::default(), net: HashMap::new(), signs: HashMap::new(), loader: Loader::default(), folded: HashSet::new(), kernel: false, table: TableView::default(), users: HashMap::new(), uptime: 0 }
    }

    /// Take a sample in the background, unless one is being taken.
    pub fn refresh(&mut self) {
        if self.loader.busy() {
            return;
        }
        if self.users.is_empty() {
            self.users = crate::sys::proc::user_names();
        }
        let scope = self.scope.clone();
        self.loader.start(move || {
            let all: BTreeSet<i32> = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
            let net = crate::sys::proctree::net_by_pid();
            let pids = match &scope {
                Scope::All => all.clone(),
                Scope::Pids(f) => f(),
                Scope::Network => all.iter().copied().filter(|p| net.contains_key(p)).collect(),
            };
            let mut samples = crate::sys::proctree::sample(&pids);
            // network scope: the ancestors too, so each process is seen under what started it
            if matches!(scope, Scope::Network) {
                let mut have: BTreeSet<i32> = samples.iter().map(|s| s.pid).collect();
                let mut want: BTreeSet<i32> = samples.iter().map(|s| s.ppid).filter(|p| *p > 0 && !have.contains(p)).collect();
                while !want.is_empty() {
                    let more = crate::sys::proctree::sample(&want);
                    have.extend(more.iter().map(|s| s.pid));
                    want = more.iter().map(|s| s.ppid).filter(|p| *p > 0 && !have.contains(p)).collect();
                    samples.extend(more);
                }
            }
            let names = crate::sys::proc::user_names();
            let signs = crate::sys::proc::processes(&names).into_iter().filter(|p| !p.signs.is_empty()).map(|p| (p.pid, p.signs)).collect();
            (samples, net, signs)
        });
    }

    /// Take in a finished sample and rebuild the table.
    pub fn poll(&mut self) {
        if let Some((samples, net, signs)) = self.loader.poll() {
            self.tracker.update(samples, Instant::now());
            self.net = net;
            self.signs = signs;
            self.uptime = crate::sys::proc::uptime_secs();
            self.rebuild();
        }
    }

    /// The rows in tree order, without folded subtrees and (unless shown) kernel threads.
    fn rebuild(&mut self) {
        let tck = crate::sys::proc::clk_tck().max(1);
        let rows = &self.tracker.rows;
        let has_kids: HashSet<i32> = rows.iter().map(|r| r.s.ppid).collect();
        let mut out = Vec::new();
        // a folded (or hidden) process hides everything deeper than it until the depth comes back
        let mut hide_below: Option<usize> = None;
        for r in rows {
            if let Some(d) = hide_below {
                if r.depth > d {
                    continue;
                }
                hide_below = None;
            }
            let kthread = r.s.pid == 2 || r.s.ppid == 2;
            if kthread && !self.kernel {
                hide_below = Some(r.depth);
                continue;
            }
            let folded = self.folded.contains(&r.s.pid);
            if folded {
                hide_below = Some(r.depth);
            }
            let s = &r.s;
            let mark = if has_kids.contains(&s.pid) { if folded { "▸ " } else { "▾ " } } else { "  " };
            let indent = if r.depth == 0 { String::new() } else { format!("{}{}", "   ".repeat(r.depth - 1), if r.last { "└─ " } else { "├─ " }) };
            let net = self.net.get(&s.pid);
            let listen = net.map(|n| n.listen.join(" ")).unwrap_or_default();
            let remote = net.map(|n| if n.remote.len() > 3 { format!("{} +{}", n.remote[..3].join(" "), n.remote.len() - 3) } else { n.remote.join(" ") }).unwrap_or_default();
            let signs = self.signs.get(&s.pid);
            let worst = signs.and_then(|v| v.iter().map(|x| &x.level).max_by_key(|l| match l {
                Level::Alert => 2,
                Level::Review => 1,
                Level::Info => 0,
            }));
            let sign_txt = signs.map(|v| v.iter().map(|x| x.what.clone()).collect::<Vec<_>>().join("; ")).unwrap_or_default();
            let age = self.uptime.saturating_sub(s.start / tck);
            let user = self.users.get(&s.uid).cloned().unwrap_or_else(|| s.uid.to_string());
            let (fds, socks) = s.fds.map_or(("?".to_string(), "?".to_string()), |(f, k)| (f.to_string(), k.to_string()));
            out.push(TRow::new(s.pid.to_string(), vec![format!("{indent}{mark}{}", s.comm), s.pid.to_string(), user, crate::util::fmt_duration(age), format!("{:.1}", r.cpu), fmt_bytes(s.rss), listen, remote, sign_txt, s.threads.to_string(), crate::sys::traffic::fmt_rate(r.read_rate), crate::sys::traffic::fmt_rate(r.write_rate), format!("{fds}/{socks}"), s.state.to_string(), s.cmd.clone()])
                .color(0, if worst.is_some_and(|l| matches!(l, Level::Alert)) { RED } else if r.depth == 0 { FG } else { CYAN })
                .color(2, if s.uid == 0 { YELLOW } else { FG })
                .color(4, if r.cpu >= 50.0 { YELLOW } else { FG })
                .color(6, GREEN)
                .color(7, PURPLE)
                .color(8, match worst {
                    Some(Level::Alert) => RED,
                    Some(Level::Review) => YELLOW,
                    _ => DIM,
                })
                .color(10, GREEN)
                .color(11, YELLOW)
                .color(13, if s.state == 'Z' || s.state == 'D' { YELLOW } else { DIM })
                .color(14, DIM)
                .search(s.cmd.clone()));
        }
        self.table.set_rows(out);
    }

    /// The table.
    pub fn draw(&mut self, f: &mut Frame, area: Rect, title: &str) {
        // rates need two samples: a spinner until then
        let busy = if !self.tracker.rated() { format!(" {}", spinner()) } else { String::new() };
        self.table.render(
            f,
            area,
            &format!("{title}{busy} (Enter: everything about it · space: fold · [ ]: fold, unfold all · t: kernel threads)"),
            &["PROCESS", "PID", "USER", "AGE", "CPU%", "RSS", "LISTENS ON", "TALKS TO", "SIGNS", "THR", "READ/S", "WRITE/S", "FDS/SOCK", "S", "COMMAND"],
            &[Constraint::Length(34), Constraint::Length(8), Constraint::Length(10), Constraint::Length(8), Constraint::Length(6), Constraint::Length(10), Constraint::Length(18), Constraint::Length(30), Constraint::Length(28), Constraint::Length(4), Constraint::Length(10), Constraint::Length(10), Constraint::Length(9), Constraint::Length(2), Constraint::Min(24)],
            true,
        );
    }

    /// A process as last sampled.
    pub fn sample_of(&self, pid: i32) -> Option<&Sample> {
        self.tracker.rows.iter().find(|r| r.s.pid == pid).map(|r| &r.s)
    }

    /// The selected process's PID.
    pub fn selected_pid(&self) -> Option<i32> {
        self.table.selected()?.key.parse().ok()
    }

    /// Space folds or unfolds the selected subtree; [ folds every process with children, ]
    /// unfolds all; t shows or hides kernel threads; Enter opens the selected process. Other keys
    /// are the caller's (None).
    pub fn key(&mut self, k: KeyEvent) -> Option<Act> {
        if self.table.nav(k.code) {
            return Some(Act::None);
        }
        match k.code {
            KeyCode::Char(' ') => {
                let pid = self.selected_pid()?;
                if !self.folded.remove(&pid) {
                    self.folded.insert(pid);
                }
                self.rebuild();
                Some(Act::None)
            }
            KeyCode::Char('[') => {
                let parents: HashSet<i32> = self.tracker.rows.iter().map(|r| r.s.ppid).collect();
                // keep the roots open, so their direct children show
                self.folded = self.tracker.rows.iter().filter(|r| r.depth > 0 && parents.contains(&r.s.pid)).map(|r| r.s.pid).collect();
                self.rebuild();
                Some(Act::info("folded: space opens one, ] opens all"))
            }
            KeyCode::Char(']') => {
                self.folded.clear();
                self.rebuild();
                Some(Act::None)
            }
            KeyCode::Char('t') => {
                self.kernel = !self.kernel;
                self.rebuild();
                Some(Act::info(if self.kernel { "kernel threads shown" } else { "kernel threads hidden" }))
            }
            KeyCode::Enter => {
                let pid = self.selected_pid()?;
                Some(self.detail(pid))
            }
            KeyCode::Char('E') => {
                let pid = self.selected_pid()?;
                Some(export(pid, self.sample_of(pid).map(|s| s.start)))
            }
            _ => None,
        }
    }

    /// Everything about one process: its signs, network use, the details the Processes
    /// section shows, then its raw /proc files.
    pub fn detail(&self, pid: i32) -> Act {
        let mut lines = Vec::new();
        if let Some(v) = self.signs.get(&pid) {
            lines.push(heading("Signs"));
            for x in v {
                let (l, c) = match x.level {
                    Level::Alert => ("ALERT ", RED),
                    Level::Review => ("review", YELLOW),
                    Level::Info => ("note  ", DIM),
                };
                lines.push(Line::from(vec![Span::styled(format!("  {l} "), fg(c)), Span::styled(format!("{}{}", x.what, if x.attack.is_empty() { String::new() } else { format!("  [{}]", x.attack) }), fg(FG))]));
            }
            lines.push(Line::from(""));
        }
        if let Some(n) = self.net.get(&pid) {
            lines.push(heading("Network"));
            lines.push(kv("Listens on", n.listen.join(", "), GREEN));
            lines.push(kv("Connections", n.conns.to_string(), FG));
            lines.push(kv("Talks to", n.remote.join(", "), PURPLE));
            lines.push(Line::from(""));
        }
        // its place in the tree: the chain of parents up to the root
        let by_pid: HashMap<i32, &Sample> = self.tracker.rows.iter().map(|r| (r.s.pid, &r.s)).collect();
        let mut chain = Vec::new();
        let mut at = pid;
        while let Some(s) = by_pid.get(&at) {
            chain.push(format!("{} ({})", s.comm, s.pid));
            if s.ppid == at || chain.len() > 64 {
                break;
            }
            at = s.ppid;
        }
        if chain.len() > 1 {
            chain.reverse();
            lines.push(heading("Started by"));
            lines.push(Line::from(Span::styled(format!("  {}", chain.join("  →  ")), fg(FG))));
            lines.push(Line::from(""));
        }
        lines.extend(crate::views::processes::detail_lines(pid));
        for (h, body) in crate::sys::proctree::raw(pid) {
            lines.push(Line::from(""));
            lines.push(heading(&h));
            lines.extend(body.into_iter().map(|l| Line::from(Span::styled(format!("  {l}"), fg(FG)))));
        }
        let comm = by_pid.get(&pid).map(|s| s.comm.clone()).unwrap_or_default();
        Act::Detail(format!("{comm} (process {pid})"), lines)
    }

    /// Fold and kernel-thread toggles for the toolbar.
    pub fn chips(&self) -> Vec<Chip> {
        vec![Chip::new("Kernel threads", KeyCode::Char('t'), self.kernel), Chip::button("Fold all [", KeyCode::Char('[')), Chip::button("Unfold all ]", KeyCode::Char(']'))]
    }

    /// The keys, for the bar.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("Enter", "everything about it"), ("E", "export it all"), ("space", "fold"), ("[ ]", "fold, unfold all"), ("t", "kernel threads")]
    }
}

/// Write everything about process `pid` to a Markdown file in the reports folder, on a
/// background thread (see report::process). `start` is its start time as last sampled, so a PID
/// taken over by another process since is refused rather than exported.
pub fn export(pid: i32, start: Option<u64>) -> Act {
    Act::Background {
        title: format!("Exporting process {pid}"),
        job: Box::new(move || {
            let d = crate::distro::detect();
            let md = crate::report::process::build(&d, pid, start)?;
            let comm = crate::util::read(&format!("/proc/{pid}/comm"));
            let path = crate::report::save(&crate::report::default_dir(), &crate::report::process::file_part(pid, comm.trim()), &md)?;
            Ok(format!("process {pid} exported: {path} (Markdown, mode 0600)"))
        }),
    }
}
