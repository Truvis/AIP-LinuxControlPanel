// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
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
    /// Kernel threads are shown.
    pub kernel: bool,
    /// The table.
    pub table: TableView,
    /// User names by uid.
    users: HashMap<u32, String>,
    /// Seconds since boot at the last sample, for each process's age.
    uptime: u64,
    /// Network use from the last time it was read, and how many samples it has served: it is
    /// read every third sample (walking every process's open files is the costly part).
    net_memo: std::sync::Arc<std::sync::Mutex<(u32, HashMap<i32, NetUse>)>>,
    /// Open-file counts by (PID, start) from the last time they were counted (every third
    /// sample, as the network use).
    fds_memo: std::sync::Arc<std::sync::Mutex<FdCounts>>,
}

/// Open-file counts (all, sockets) by (PID, start time).
type FdCounts = HashMap<(i32, u64), (usize, usize)>;

impl ProcTree {
    /// A tree of `scope`, kernel threads hidden.
    pub fn new(scope: Scope) -> ProcTree {
        ProcTree { scope, tracker: Tracker::default(), net: HashMap::new(), signs: HashMap::new(), loader: Loader::default(), folded: HashSet::new(), kernel: false, table: TableView::default(), users: HashMap::new(), uptime: 0, net_memo: Default::default(), fds_memo: Default::default() }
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
        let memo = self.net_memo.clone();
        let fds_memo = self.fds_memo.clone();
        self.loader.start(move || {
            let all: BTreeSet<i32> = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
            let (net, count_fds) = {
                let mut m = memo.lock().unwrap_or_else(|e| e.into_inner());
                let fresh = m.0.is_multiple_of(3);
                if fresh {
                    m.1 = crate::sys::proctree::net_by_pid();
                }
                m.0 += 1;
                (m.1.clone(), fresh)
            };
            let pids = match &scope {
                Scope::All => all.clone(),
                Scope::Pids(f) => f(),
                Scope::Network => all.iter().copied().filter(|p| net.contains_key(p)).collect(),
            };
            let mut samples = crate::sys::proctree::sample_opts(&pids, count_fds);
            // open-file counts: counted every third sample, carried over in between
            {
                let mut f = fds_memo.lock().unwrap_or_else(|e| e.into_inner());
                if count_fds {
                    *f = samples.iter().filter_map(|s| Some(((s.pid, s.start), s.fds?))).collect();
                } else {
                    for s in &mut samples {
                        s.fds = f.get(&(s.pid, s.start)).copied();
                    }
                }
            }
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
            // the signs of the processes sampled, from the cache for those already seen (a second
            // scan of every process just for them would double the work)
            let root = crate::fsys::Root::default();
            let keys: Vec<(i32, u64)> = samples.iter().map(|s| (s.pid, s.start)).collect();
            let signs = crate::sys::suspect::signs_for(&root, &keys, &crate::sys::suspect::raw_sockets(&root)).into_iter().filter(|(_, v)| !v.is_empty()).collect();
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
        // Kernel threads are hidden one by one, by what each is: in a container PID 2 is a program
        // like any other, and on a host a program may have the kernel's thread for its parent (a helper
        // the kernel started, which a rootkit does too: usermodehelper). That one stays, below its parent.
        let started: HashSet<i32> = rows.iter().filter(|r| !r.s.kernel).map(|r| r.s.ppid).collect();
        // a folded process hides everything deeper than it until the depth comes back
        let mut hide_below: Option<usize> = None;
        for r in rows {
            if let Some(d) = hide_below {
                if r.depth > d {
                    continue;
                }
                hide_below = None;
            }
            if r.s.kernel && !self.kernel && !started.contains(&r.s.pid) {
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
    /// unfolds all; t shows or hides kernel threads; Enter opens the process popup, and its
    /// action keys (E, p, x, K, H, z, c, s) act on the selected process. Other keys are the
    /// caller's (None).
    pub fn key(&mut self, k: KeyEvent) -> Option<Act> {
        if self.table.nav(k.code) {
            return Some(Act::None);
        }
        match k.code {
            KeyCode::Char(' ') => {
                let pid = self.selected_pid()?;
                if !self.tracker.rows.iter().any(|r| r.s.ppid == pid) {
                    return Some(Act::info("it started nothing that still runs: there is nothing to fold"));
                }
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
                Some(Act::info("unfolded: every process shows"))
            }
            KeyCode::Char('t') => {
                self.kernel = !self.kernel;
                self.rebuild();
                Some(Act::info(if self.kernel { "kernel threads shown" } else { "kernel threads hidden" }))
            }
            // the process popup, the same from every section (views::procpop)
            KeyCode::Enter => Some(Act::Process(self.selected_pid()?)),
            // its actions (export, priority, signals), which the panel does
            code => {
                let r = self.selected_pid().and_then(|pid| self.sample_of(pid).map(|s| crate::views::procpop::ProcRef { pid, start: s.start, comm: s.cmd.clone() }));
                crate::views::procpop::key(code, r)
            }
        }
    }

    /// Fold and kernel-thread toggles for the toolbar.
    pub fn chips(&self) -> Vec<Chip> {
        vec![Chip::new("Kernel threads", KeyCode::Char('t'), self.kernel), Chip::button("Fold all [", KeyCode::Char('[')), Chip::button("Unfold all ]", KeyCode::Char(']'))]
    }

    /// The keys, for the bar.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        let mut h = vec![("Enter", "everything about it"), ("space", "fold"), ("[ ]", "fold, unfold all"), ("t", "kernel threads")];
        h.extend(crate::views::procpop::hints());
        h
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
            let comm = crate::sys::proc::text(format!("/proc/{pid}/comm")).unwrap_or_default();
            let path = crate::report::save(&crate::report::default_dir(), &crate::report::process::file_part(pid, comm.trim()), &md)?;
            Ok(format!("process {pid} exported: {path} (Markdown, mode 0600)"))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Folding a process that started nothing, or unfolding a tree with nothing folded, says so rather than
    /// look like a dead key.
    #[test]
    fn folding_nothing_says_so() {
        let s = |pid: i32, ppid: i32| Sample { pid, ppid, comm: format!("p{pid}"), state: 'S', ..Default::default() };
        let mut t = ProcTree::new(Scope::All);
        t.tracker.update(vec![s(1, 0), s(2, 1)], Instant::now());
        t.rebuild();
        let press = |t: &mut ProcTree, c| t.key(KeyEvent::from(KeyCode::Char(c)));
        assert!(matches!(press(&mut t, ']'), Some(Act::Status(..))));
        t.table.select_pos(1);
        assert!(matches!(press(&mut t, ' '), Some(Act::Status(..))) && t.folded.is_empty());
        t.table.select_pos(0);
        assert!(matches!(press(&mut t, ' '), Some(Act::None)) && t.folded.contains(&1));
        assert!(matches!(press(&mut t, ' '), Some(Act::None)) && t.folded.is_empty());
    }

    /// Kernel threads are hidden until asked for; in a container, where PID 2 is an ordinary
    /// program, it and what it started are shown, and on a host so is a program the kernel started.
    #[test]
    fn pid_2_is_kthreadd_only_where_the_kernel_says_so() {
        let s = |pid: i32, ppid: i32| Sample { pid, ppid, comm: format!("p{pid}"), state: 'S', ..Default::default() };
        let k = |pid: i32, ppid: i32| Sample { kernel: true, ..s(pid, ppid) };
        let shown = |t: &mut ProcTree, v: Vec<Sample>| {
            t.tracker.update(v, Instant::now());
            t.rebuild();
            t.table.rows.iter().map(|r| r.key.clone()).collect::<Vec<_>>()
        };
        let mut t = ProcTree::new(Scope::All);
        assert_eq!(shown(&mut t, vec![s(1, 0), s(2, 1), s(3, 2)]), ["1", "2", "3"], "a container");
        let host = || vec![s(1, 0), k(2, 0), k(3, 2), s(9, 1)];
        assert_eq!(shown(&mut t, host()), ["1", "9"]);
        t.kernel = true;
        assert_eq!(shown(&mut t, host()), ["1", "9", "2", "3"]);
        t.kernel = false;
        assert_eq!(shown(&mut t, vec![s(1, 0), k(2, 0), k(3, 2), s(7, 2), s(8, 7), s(9, 1)]), ["1", "9", "2", "7", "8"], "started by the kernel");
    }
}
