//! Processes, with per-process internals: namespaces, cgroup, capabilities, seccomp,
//! open files and sockets. Signals go through the change engine (preview, audit log).

use std::collections::HashMap;
use std::time::Instant;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};

use crate::app::{Act, Loader, Shared, View};
use crate::engine::{Plan, Step};
use crate::sys::preload::Level;
use crate::sys::proc::{self, Proc};
use crate::ui::*;
use crate::util::fmt_bytes;

/// The Processes section: every process, refreshed each second, with its internals on Enter.
#[derive(Default)]
pub struct Processes {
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
}

impl Processes {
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
        let Some(row) = self.table.selected() else { return Act::None };
        let pid: i32 = row.key.parse().unwrap_or(0);
        if pid <= 1 || pid == std::process::id() as i32 {
            return Act::warn("refusing to signal PID 1 or ctrlpanel itself");
        }
        let comm = row.cells.get(7).cloned().unwrap_or_default();
        // the start time lets the engine check that the PID still names this process, and not a new
        // one that reused the number, before it signals
        let start = self.procs.iter().find(|p| p.pid == pid).map_or(0, |p| p.start_ticks);
        let mut plan = Plan::new(format!("Send {name} to process {pid}"), "processes").step(Step::Signal { pid, sig, label: crate::util::ellipsize(&comm, 60), start });
        if sig == libc::SIGKILL {
            plan.notes.push("SIGKILL can't be caught: the process gets no chance to save state or clean up".into());
        }
        Act::Confirm(plan)
    }
}

impl View for Processes {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Processes"
    }

    /// Take a new snapshot in the background, unless one is being taken.
    fn activate(&mut self, _sh: &Shared) {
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
        if self.table.nav(k.code) {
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
                Act::Detail(format!("Process {pid}"), lines)
            }
            KeyCode::Char('f') => {
                self.flagged_only = !self.flagged_only;
                self.rebuild();
                Act::None
            }
            KeyCode::Char('x') => self.signal(libc::SIGTERM, "SIGTERM (ask to exit)"),
            KeyCode::Char('K') => self.signal(libc::SIGKILL, "SIGKILL (force)"),
            KeyCode::Char('H') => self.signal(libc::SIGHUP, "SIGHUP (reload)"),
            _ => Act::None,
        }
    }

    /// The keys of this section.
    /// Only processes with a sign (f).
    fn chips(&self) -> Vec<Chip> {
        vec![Chip::new("Suspicious only", KeyCode::Char('f'), self.flagged_only)]
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("Enter", "internals"), ("x", "TERM"), ("K", "KILL"), ("H", "HUP")]
    }

    /// The process table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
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
