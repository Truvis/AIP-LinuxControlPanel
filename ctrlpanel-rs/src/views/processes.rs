// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Processes, with per-process internals: namespaces, cgroup, capabilities, seccomp,
//! open files and sockets. Signals go through the change engine (preview, audit log).

use std::collections::HashMap;
use std::time::Instant;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};

use crate::app::{Act, Loader, Shared, View};
use crate::sys::preload::Level;
use crate::sys::proc::{self, Proc};
use crate::ui::*;
use crate::util::fmt_bytes;

/// The tabs: the flat list, the tree for triage, and who uses the disks.
const SUBS: [&str; 3] = ["List", "Tree", "Disk I/O"];
/// The Disk I/O tab.
pub const DISK_IO: usize = 2;

/// The Processes section: every process, refreshed each second, with its internals on Enter.
pub struct Processes {
    /// The tab shown: 0 the list, 1 the tree.
    sub: usize,
    /// The tree (see views::ptree).
    tree: crate::views::ptree::ProcTree,
    /// The process table.
    table: TableView,
    /// Reads /proc on a background thread; the time is when the snapshot was taken.
    loader: Loader<(Instant, Vec<Proc>)>,
    /// CPU ticks and start time per PID in the previous snapshot: CPU% is the difference.
    prev: HashMap<i32, (u64, u64)>,
    /// When the previous snapshot was taken.
    prev_t: Option<Instant>,
    /// The latest snapshot, with CPU% filled in.
    procs: Vec<Proc>,
    /// Total memory, for the MEM% column.
    mem_total: u64,
    /// Show only processes with a sign (see sys::suspect).
    flagged_only: bool,
    /// Disk I/O: every process's read and write counters, sampled each second for rates.
    io: crate::sys::proctree::Tracker,
    /// Reads the counters on a background thread.
    io_loader: Loader<Vec<crate::sys::proctree::Sample>>,
    /// The Disk I/O table.
    io_table: TableView,
    /// Disk I/O: every process that has read or written since it started, not only the busy ones.
    io_all: bool,
    /// User names by uid, for the Disk I/O table.
    users: HashMap<u32, String>,
}

impl Default for Processes {
    /// The list, nothing read yet.
    fn default() -> Processes {
        Processes {
            sub: 0,
            tree: crate::views::ptree::ProcTree::new(crate::views::ptree::Scope::All),
            table: TableView::default(),
            loader: Loader::default(),
            prev: HashMap::new(),
            prev_t: None,
            procs: Vec::new(),
            mem_total: 0,
            flagged_only: false,
            io: Default::default(),
            io_loader: Loader::default(),
            io_table: TableView::default(),
            io_all: false,
            users: HashMap::new(),
        }
    }
}

impl Processes {
    /// Disk I/O: sample every process's storage counters in the background.
    fn io_refresh(&mut self) {
        if self.users.is_empty() {
            self.users = proc::user_names();
        }
        if !self.io_loader.busy() {
            self.io_loader.start(|| {
                let pids = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
                // without the open-file counts: this table doesn't show them, and counting reads
                // every descriptor of every process each second
                crate::sys::proctree::sample_opts(&pids, false)
            });
        }
    }

    /// Disk I/O: the processes reading or writing now, busiest first (with `io_all`, every
    /// process that has touched storage since it started, by total).
    fn io_rebuild(&mut self) {
        let mut rows: Vec<&crate::sys::proctree::Row> = self.io.rows.iter().filter(|r| if self.io_all { r.s.io.is_some_and(|(a, b)| a + b > 0) } else { r.read_rate + r.write_rate > 0.0 }).collect();
        if self.io_all {
            rows.sort_by_key(|r| std::cmp::Reverse(r.s.io.map_or(0, |(a, b)| a + b)));
        } else {
            rows.sort_by(|a, b| (b.read_rate + b.write_rate).total_cmp(&(a.read_rate + a.write_rate)));
        }
        let rate = |x: f64| if x > 0.0 { format!("{}/s", fmt_bytes(x as u64)) } else { String::new() };
        let t = rows
            .iter()
            .map(|r| {
                let (rd, wr) = r.s.io.unwrap_or((0, 0));
                let user = self.users.get(&r.s.uid).cloned().unwrap_or_else(|| r.s.uid.to_string());
                TRow::new(
                    r.s.pid.to_string(),
                    vec![r.s.pid.to_string(), crate::util::ellipsize(&user, 10), rate(r.read_rate), rate(r.write_rate), fmt_bytes(rd), fmt_bytes(wr), r.s.state.to_string(), r.s.cmd.clone()],
                )
                .color(2, CYAN)
                .color(3, YELLOW)
                .color(4, MUTED)
                .color(5, MUTED)
                // D: waiting on I/O (uninterruptible sleep)
                .color(6, if r.s.state == 'D' { YELLOW } else { DIM })
            })
            .collect();
        self.io_table.set_rows(t);
    }

    /// Refill the table busiest first (then largest memory), keeping the selection by PID; a
    /// click on a column header sorts by that column instead.
    fn rebuild(&mut self) {
        let mut v = self.procs.clone();
        v.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.rss.cmp(&a.rss)).then_with(|| a.comm.cmp(&b.comm)));
        let total = self.mem_total.max(1);
        let rows = v
            .iter()
            .filter(|p| !self.flagged_only || crate::sys::suspect::worst(&p.signs).is_some_and(|l| l != Level::Info))
            .map(|p| {
                let mp = 100.0 * p.rss as f64 / total as f64;
                let (flag, fc) = match crate::sys::suspect::worst(&p.signs) {
                    Some(Level::Alert) => ("⚠ ALERT", RED),
                    Some(Level::Review) => ("review", YELLOW),
                    Some(Level::Info) => ("note", DIM),
                    None => ("", FG),
                };
                let mut r = TRow::new(
                    p.pid.to_string(),
                    vec![
                        flag.to_string(),
                        p.pid.to_string(),
                        crate::util::ellipsize(&p.user, 10),
                        format!("{:.1}", p.cpu),
                        fmt_bytes(p.rss),
                        format!("{mp:.1}"),
                        p.threads.to_string(),
                        p.state.to_string(),
                        p.cmd.clone(),
                    ],
                )
                .color(0, fc)
                .search(p.signs.iter().map(|x| x.what.clone()).collect::<Vec<_>>().join(" "))
                .color(3, if p.cpu > 50.0 { RED } else if p.cpu > 10.0 { YELLOW } else { FG })
                .color(7, match p.state {
                    'R' => GREEN,
                    'D' => YELLOW,
                    'Z' => RED,
                    _ => DIM,
                });
                // kernel threads have no command line and show as [name]: dimmed
                if p.cmd.starts_with('[') {
                    r = r.color(8, DIM);
                }
                r
            })
            .collect();
        self.table.set_rows(rows);
    }

    /// The selected process: PID, command and start time.
    fn picked(&self) -> Option<(i32, String, u64)> {
        if self.sub == DISK_IO {
            let pid: i32 = self.io_table.selected()?.key.parse().ok()?;
            let r = self.io.rows.iter().find(|r| r.s.pid == pid)?;
            return Some((pid, r.s.cmd.clone(), r.s.start));
        }
        if self.sub == 1 {
            let pid = self.tree.selected_pid()?;
            let p = self.procs.iter().find(|p| p.pid == pid);
            return Some((pid, p.map(|p| p.cmd.clone()).unwrap_or_default(), p.map_or(0, |p| p.start_ticks)));
        }
        let row = self.table.selected()?;
        let pid: i32 = row.key.parse().ok()?;
        let comm = row.cells.get(8).cloned().unwrap_or_default();
        let start = self.procs.iter().find(|p| p.pid == pid).map_or(0, |p| p.start_ticks);
        Some((pid, comm, start))
    }
}

impl View for Processes {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Processes"
    }

    /// Take a new snapshot in the background, unless one is being taken.
    fn activate(&mut self, _sh: &Shared) {
        if self.sub == DISK_IO {
            self.io_refresh();
            return;
        }
        // the tree samples on its own; the list's sample isn't needed while it is shown
        if self.sub == 1 {
            self.tree.refresh();
            return;
        }
        if !self.loader.busy() {
            self.loader.start(|| {
                let names = proc::user_names();
                (Instant::now(), proc::processes(&names))
            });
        }
    }

    /// Take in a snapshot: work out each process's CPU% since the previous one and rebuild the
    /// table.
    fn poll(&mut self, _sh: &Shared) {
        self.tree.poll();
        if let Some(samples) = self.io_loader.poll() {
            self.io.update(samples, Instant::now());
            self.io_rebuild();
        }
        let Some((t, mut procs)) = self.loader.poll() else { return };
        let hz = proc::clk_tck() as f64;
        let dt = self.prev_t.map(|p| t.duration_since(p).as_secs_f64()).unwrap_or(0.0);
        let mut next = HashMap::new();
        for p in &mut procs {
            if let Some((ticks, start)) = self.prev.get(&p.pid)
                && *start == p.start_ticks
                && dt > 0.0
            {
                // ticks (user + system, in clock ticks of 1/hz s) used since the last snapshot, as a share
                // of the time that passed: like top, a busy multithreaded process can exceed 100%. The start
                // time check makes sure a reused PID doesn't inherit the old process's count.
                p.cpu = 100.0 * p.ticks.saturating_sub(*ticks) as f64 / hz / dt;
            }
            next.insert(p.pid, (p.ticks, p.start_ticks));
        }
        self.prev = next;
        self.prev_t = Some(t);
        self.mem_total = proc::meminfo().total;
        self.procs = procs;
        self.rebuild();
    }

    /// Refresh every second.
    fn tick(&mut self, sh: &Shared) {
        self.activate(sh);
    }

    /// The process table.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        if self.sub == 1 {
            self.tree.draw(f, area, "Process tree");
            return;
        }
        if self.sub == DISK_IO {
            let title = if self.io_all {
                "Disk I/O: every process that has read or written storage since it started, by total (Enter: internals)"
            } else if self.io.rows.is_empty() {
                "Disk I/O: reading…"
            } else {
                "Disk I/O: processes reading or writing storage now, busiest first (rates need two samples; Enter: internals)"
            };
            self.io_table.render(
                f,
                area,
                title,
                &["PID", "USER", "READ/S", "WRITE/S", "READ", "WRITTEN", "S", "COMMAND"],
                &[Constraint::Length(8), Constraint::Length(10), Constraint::Length(11), Constraint::Length(11), Constraint::Length(10), Constraint::Length(10), Constraint::Length(2), Constraint::Min(20)],
                true,
            );
            return;
        }
        self.table.render(
            f,
            area,
            "Processes",
            &["SIGNS", "PID", "USER", "CPU%", "RSS", "MEM%", "THR", "S", "COMMAND"],
            &[Constraint::Length(8), Constraint::Length(8), Constraint::Length(10), Constraint::Length(6), Constraint::Length(10), Constraint::Length(5), Constraint::Length(4), Constraint::Length(2), Constraint::Min(20)],
            true,
        );
    }

    /// Table navigation; Enter shows the internals; x, K and H send TERM, KILL and HUP.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        // the tree has its own keys (folds, Enter); the process actions below work on its row too
        if self.sub == 1 {
            if let Some(a) = self.tree.key(k) {
                return a;
            }
        } else if self.sub == DISK_IO {
            if self.io_table.nav(k.code) {
                return Act::None;
            }
            match k.code {
                KeyCode::Enter => return self.picked().map_or(Act::None, |(pid, _, _)| Act::Process(pid)),
                KeyCode::Char('a') => {
                    self.io_all = !self.io_all;
                    self.io_rebuild();
                    return Act::None;
                }
                _ => {}
            }
        } else if self.table.nav(k.code) {
            return Act::None;
        }
        match k.code {
            // the process popup, the same from every section (views::procpop)
            KeyCode::Enter => self.picked().map_or(Act::None, |(pid, _, _)| Act::Process(pid)),
            KeyCode::Char('f') => {
                self.flagged_only = !self.flagged_only;
                self.rebuild();
                Act::None
            }
            // its actions: export, priority, signals; the panel does them (App::proc_action)
            code => crate::views::procpop::key(code, self.picked().map(|(pid, comm, start)| crate::views::procpop::ProcRef { pid, start, comm })).unwrap_or(Act::None),
        }
    }

    /// The keys of this section.
    /// Only processes with a sign (f).
    fn chips(&self) -> Vec<Chip> {
        if self.sub == 1 {
            return self.tree.chips();
        }
        if self.sub == DISK_IO {
            return vec![Chip::new("Totals since start", KeyCode::Char('a'), self.io_all), Chip::button("ⓘ Internals", KeyCode::Enter)];
        }
        vec![Chip::new("Suspicious only", KeyCode::Char('f'), self.flagged_only)]
    }

    /// The tabs: the list, and the tree.
    fn tabs(&self) -> &'static [&'static str] {
        &SUBS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.sub
    }

    /// Show the list (0) or the tree (1), which samples at once.
    fn set_tab(&mut self, i: usize, _sh: &Shared) -> Act {
        self.sub = i;
        if i == 1 {
            self.tree.refresh();
        }
        if i == DISK_IO {
            self.io_refresh();
        }
        Act::None
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        // the tree's own keys and the process popup's actions; Disk I/O's toggle; the list's
        if self.sub == 1 {
            return self.tree.hints();
        }
        let mut h = vec![("Enter", "everything about it")];
        if self.sub == DISK_IO {
            h.push(("a", "totals since start"));
        }
        h.extend(crate::views::procpop::hints());
        h
    }

    /// The process table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.sub == 1 {
            return Some(&mut self.tree.table);
        }
        if self.sub == DISK_IO {
            return Some(&mut self.io_table);
        }
        Some(&mut self.table)
    }
}

/// The internals of one process, for the detail dialog: identity and memory from
/// /proc/PID/status, isolation (cgroup, namespaces, seccomp, no_new_privs, capabilities),
/// sockets, open files, and the names (never the values) of its environment variables.
pub(crate) fn detail_lines(pid: i32) -> Vec<Line<'static>> {
    let d = proc::detail(pid, &proc::socket_descriptions());
    if let Some(e) = &d.error
        && d.status.is_empty()
    {
        return vec![Line::from(Span::styled(e.clone(), fg(RED)))];
    }
    let mut v = vec![heading("Process")];
    v.push(kv("Executable", d.exe.clone(), FG));
    v.push(kv("Working dir", d.cwd.clone(), FG));
    v.push(kv("Command", d.cmdline.join(" "), FG));
    let get = |k: &str| d.status.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
    // Uid and Gid list the real, effective, saved and file system ids (proc_pid_status(5))
    for (k, label) in [("Name", "Name"), ("State", "State"), ("PPid", "Parent PID"), ("Uid", "UID r/e/s/fs"), ("Gid", "GID r/e/s/fs"), ("Groups", "Groups"), ("Threads", "Threads"), ("VmRSS", "Memory (RSS)"), ("VmSize", "Virtual size"), ("VmSwap", "Swap")] {
        let val = get(k);
        if !val.is_empty() {
            v.push(kv(label, val, FG));
        }
    }
    v.push(kv("Ctx switches", format!("{} voluntary, {} involuntary", get("voluntary_ctxt_switches"), get("nonvoluntary_ctxt_switches")), FG));
    v.push(kv("OOM score", d.oom_score.clone(), FG));
    v.push(Line::from(""));
    v.push(heading("Isolation"));
    v.push(kv("cgroup", d.cgroup.clone(), CYAN));
    if let Some(c) = &d.container {
        v.push(kv("Container", c.clone(), CYAN));
    }
    for (ns, id, own) in &d.namespaces {
        v.push(Line::from(vec![
            Span::styled(format!("{:<14}", format!("ns {ns}")), fg(MUTED)),
            Span::styled(id.clone(), fg(FG)),
            Span::styled(if *own { "  (own namespace: isolated from the host)" } else { "  (shared with PID 1)" }, fg(if *own { GREEN } else { DIM })),
        ]));
    }
    v.push(kv("Seccomp", d.seccomp.clone(), if d.seccomp == "disabled" { YELLOW } else { GREEN }));
    v.push(kv("NoNewPrivs", if d.no_new_privs == "1" { "yes (can't gain privileges through setuid)" } else { "no" }, FG));
    let caps = if d.caps_full { "all capabilities (unconfined root)".to_string() } else if d.caps_eff.is_empty() { "none".to_string() } else { d.caps_eff.join(", ") };
    v.push(kv("Capabilities", caps, if d.caps_full { RED } else if d.caps_eff.is_empty() { GREEN } else { YELLOW }));
    v.push(Line::from(""));
    v.push(heading(&format!("Sockets ({})", d.sockets.len())));
    v.extend(d.sockets.iter().map(|s| Line::from(Span::styled(format!("  {s}"), fg(CYAN)))));
    v.push(Line::from(""));
    v.push(heading(&format!("Open files ({} descriptors)", d.fd_count)));
    if let Some(e) = &d.error {
        v.push(Line::from(Span::styled(format!("  {e}"), fg(YELLOW))));
    }
    v.extend(d.fds.iter().map(|s| Line::from(Span::styled(format!("  {s}"), fg(FG)))));
    v.push(Line::from(""));
    // values stay hidden: environments often carry passwords and tokens
    v.push(heading(&format!("Environment variable names ({}; values hidden)", d.env_names.len())));
    v.push(Line::from(Span::styled(format!("  {}", d.env_names.join(" ")), fg(MUTED))));
    v
}
