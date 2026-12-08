// Copyright (c) 2026 TRUValue Information Security
// SPDX-License-Identifier: MIT

//! Processes, with per-process internals: namespaces, cgroup, capabilities, seccomp,
//! open files and sockets. Signals go through the change engine (preview, audit log).

use std::collections::HashMap;
use std::time::Instant;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};

use crate::app::{Act, Field, Loader, Shared, View};
use crate::engine::{Plan, Step};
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
    /// The process the control form (p) or the signal prompt is for: its PID, command, start
    /// time and its settings when the form opened.
    ctl: Option<(i32, String, u64, crate::sys::sched::Sched)>,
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
            ctl: None,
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
                crate::sys::proctree::sample(&pids)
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

    /// Offer to send a signal to the selected process. PID 1 and ctrlpanel itself are refused:
    /// signalling init can bring the system down, and signalling the panel ends it mid-change.
    fn signal(&self, sig: i32, name: &str) -> Act {
        let Some((pid, comm, start)) = self.picked() else { return Act::None };
        Self::signal_plan(pid, &comm, start, sig, name)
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

    /// The plan that sends `sig` to process `pid`.
    fn signal_plan(pid: i32, comm: &str, start: u64, sig: i32, name: &str) -> Act {
        if pid <= 1 || pid == std::process::id() as i32 {
            return Act::warn("refusing to signal PID 1 or ctrlpanel itself");
        }
        // the start time lets the engine check that the PID still names this process, and not a new
        // one that reused the number, before it signals
        let mut plan = Plan::new(format!("Send {name} to process {pid}"), "processes").step(Step::Signal { pid, sig, label: crate::util::ellipsize(comm, 60), start });
        if sig == libc::SIGKILL {
            plan.notes.push("SIGKILL can't be caught: the process gets no chance to save state or clean up".into());
        }
        if sig == libc::SIGSTOP {
            plan.notes.push("the process is frozen until it gets SIGCONT (c in Processes); a stopped service looks hung to its clients".into());
        }
        Act::Confirm(plan)
    }

    /// The control form for the selected process: its priority, policy, I/O class, CPUs, OOM
    /// adjustment and open-files limit, each starting at the value it has now.
    fn control(&mut self) -> Act {
        use crate::sys::sched::{self, IO_CLASSES, POLICIES};
        let Some((pid, comm, start)) = self.picked() else { return Act::None };
        let s = match sched::read(pid) {
            Ok(s) => s,
            Err(e) => return Act::warn(e),
        };
        let ncpu = std::thread::available_parallelism().map_or(1, |n| n.get());
        let fields = vec![
            Field::new("Priority (nice)", s.nice.to_string(), "-20 runs first, 19 last; 0 is the default (below 0 needs root)"),
            Field::choice("Policy", &s.policy, &POLICIES, "other: normal; batch: CPU-bound, fewer wake-ups; idle: only when the CPU is free; fifo, rr: realtime"),
            Field::new("RT priority", s.rt_prio.to_string(), "1 to 99, for the fifo and rr policies only"),
            Field::choice("I/O class", &s.io_class, &IO_CLASSES, "none: follows the nice value; idle: only when the disk is free; realtime: first"),
            Field::new("I/O level", s.io_level.to_string(), "0 (first) to 7, for best-effort and realtime"),
            Field::new("CPUs", s.cpus.clone(), &format!("the CPUs it may run on, such as 0-3,6 (this machine: 0-{})", ncpu - 1)),
            Field::new("OOM adjust", s.oom_adj.to_string(), "-1000: never killed for lack of memory; 1000: killed first"),
            Field::new("Open files", s.nofile.clone(), "the limit, SOFT:HARD (numbers or unlimited)"),
        ];
        self.ctl = Some((pid, comm.clone(), start, s));
        Act::Form { title: format!("Control process {pid} ({})", crate::util::ellipsize(&comm, 40)), fields, tag: "control" }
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
                KeyCode::Enter => {
                    let Some((pid, _, _)) = self.picked() else { return Act::None };
                    let mut lines = vec![heading("Storage I/O (/proc/PID/io)")];
                    if let Some(r) = self.io.rows.iter().find(|r| r.s.pid == pid) {
                        let (rd, wr) = r.s.io.unwrap_or((0, 0));
                        lines.push(kv("Reading now", format!("{}/s", fmt_bytes(r.read_rate as u64)), CYAN));
                        lines.push(kv("Writing now", format!("{}/s", fmt_bytes(r.write_rate as u64)), YELLOW));
                        lines.push(kv("Since it started", format!("{} read, {} written (bytes that reached storage; the page cache absorbs the rest)", fmt_bytes(rd), fmt_bytes(wr)), FG));
                        lines.push(kv("State", if r.s.state == 'D' { "D: waiting on I/O right now".into() } else { r.s.state.to_string() }, FG));
                    }
                    lines.push(Line::from(""));
                    lines.extend(detail_lines(pid));
                    return Act::Detail(format!("Process {pid}"), lines);
                }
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
            KeyCode::Enter => {
                let Some(row) = self.table.selected() else { return Act::None };
                let pid: i32 = row.key.parse().unwrap_or(0);
                // the signs first, with their techniques, then the internals
                let mut lines = Vec::new();
                if let Some(p) = self.procs.iter().find(|p| p.pid == pid)
                    && !p.signs.is_empty()
                {
                    lines.push(heading("Signs"));
                    for x in &p.signs {
                        let (l, c) = match x.level {
                            Level::Alert => ("ALERT ", RED),
                            Level::Review => ("review", YELLOW),
                            Level::Info => ("note  ", DIM),
                        };
                        let t = if x.attack.is_empty() { String::new() } else { format!("  [{}]", x.attack) };
                        lines.push(Line::from(vec![Span::styled(format!("  {l} "), fg(c)), Span::styled(format!("{}{t}", x.what), fg(FG))]));
                    }
                    lines.push(Line::from(Span::styled("  A kernel rootkit can hide from these reads; their absence proves nothing.", fg(DIM))));
                    lines.push(Line::from(""));
                }
                lines.extend(detail_lines(pid));
                // how it is scheduled and limited (p changes these)
                if let Ok(sc) = crate::sys::sched::read(pid) {
                    lines.push(Line::from(""));
                    lines.push(heading("Scheduling and limits (p changes them)"));
                    let rt = if matches!(sc.policy.as_str(), "fifo" | "rr") { format!(", RT priority {}", sc.rt_prio) } else { String::new() };
                    for (k, v) in [
                        ("Priority", format!("nice {}", sc.nice)),
                        ("Policy", format!("{}{rt}", sc.policy)),
                        ("I/O", if matches!(sc.io_class.as_str(), "best-effort" | "realtime") { format!("{}, level {}", sc.io_class, sc.io_level) } else { sc.io_class.clone() }),
                        ("CPUs", sc.cpus.clone()),
                        ("OOM adjust", sc.oom_adj.to_string()),
                        ("Open files", format!("{} (soft:hard)", sc.nofile)),
                        ("Threads", sc.tids.len().to_string()),
                    ] {
                        lines.push(kv(k, v, FG));
                    }
                }
                Act::Detail(format!("Process {pid}"), lines)
            }
            KeyCode::Char('f') => {
                self.flagged_only = !self.flagged_only;
                self.rebuild();
                Act::None
            }
            KeyCode::Char('E') => match self.picked() {
                Some((pid, _, start)) => crate::views::ptree::export(pid, (start > 0).then_some(start)),
                None => Act::None,
            },
            KeyCode::Char('x') => self.signal(libc::SIGTERM, "SIGTERM (ask to exit)"),
            KeyCode::Char('K') => self.signal(libc::SIGKILL, "SIGKILL (force)"),
            KeyCode::Char('H') => self.signal(libc::SIGHUP, "SIGHUP (reload)"),
            KeyCode::Char('z') => self.signal(libc::SIGSTOP, "SIGSTOP (freeze)"),
            KeyCode::Char('c') => self.signal(libc::SIGCONT, "SIGCONT (resume)"),
            KeyCode::Char('p') => self.control(),
            KeyCode::Char('s') => {
                let Some((pid, comm, start)) = self.picked() else { return Act::None };
                self.ctl = Some((pid, comm, start, Default::default()));
                Act::Input { prompt: format!("Signal to send to process {pid} (a name such as USR1 or TERM, or a number)"), initial: String::new(), tag: "signal" }
            }
            _ => Act::None,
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
        if self.sub == DISK_IO {
            return vec![("Enter", "internals"), ("a", "totals since start"), ("E", "export it all"), ("p", "priority, I/O class"), ("x", "TERM"), ("K", "KILL"), ("z/c", "freeze/resume")];
        }
        if self.sub == 1 {
            let mut h = self.tree.hints();
            h.extend([("p", "priority, CPUs, limits"), ("x", "TERM"), ("K", "KILL"), ("z/c", "freeze/resume"), ("s", "any signal")]);
            return h;
        }
        vec![("Enter", "internals"), ("E", "export it all"), ("p", "priority, CPUs, limits"), ("x", "TERM"), ("K", "KILL"), ("H", "HUP"), ("z/c", "freeze/resume"), ("s", "any signal")]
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

    /// The control form's values: the plan that changes what changed.
    fn form(&mut self, tag: &str, v: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        if tag != "control" {
            return Ok(Act::None);
        }
        let Some((pid, comm, _, cur)) = self.ctl.clone() else { return Ok(Act::None) };
        let num = |i: usize, what: &str| -> Result<i64, String> { v.get(i).map(|s| s.trim()).unwrap_or("").parse::<i64>().map_err(|_| format!("{what}: a whole number")) };
        let new = crate::sys::sched::Sched {
            nice: num(0, "priority")? as i32,
            policy: v.get(1).cloned().unwrap_or_default(),
            rt_prio: num(2, "RT priority")?.max(0) as u32,
            io_class: v.get(3).cloned().unwrap_or_default(),
            io_level: num(4, "I/O level")?.max(0) as u32,
            cpus: v.get(5).map(|s| s.trim().to_string()).unwrap_or_default(),
            oom_adj: num(6, "OOM adjust")? as i32,
            nofile: v.get(7).map(|s| s.trim().to_string()).unwrap_or_default(),
            tids: cur.tids.clone(),
        };
        let ncpu = std::thread::available_parallelism().map_or(1, |n| n.get());
        crate::sys::sched::plan(pid, &comm, &cur, &new, ncpu).map(Act::Confirm)
    }

    /// The signal prompt's answer.
    fn input(&mut self, tag: &str, value: String, _sh: &Shared) -> Act {
        if tag != "signal" {
            return Act::None;
        }
        let Some((pid, comm, start, _)) = self.ctl.clone() else { return Act::None };
        match crate::sys::sched::parse_signal(&value) {
            Some((name, n)) => Self::signal_plan(pid, &comm, start, n, &name),
            None => Act::warn(format!("\"{value}\" isn't a signal: a name such as TERM, USR1, STOP, or a number from 1 to 64")),
        }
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
