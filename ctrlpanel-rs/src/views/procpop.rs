// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The process popup: one window for a process wherever it is opened (Processes' list, tree and
//! Disk I/O tabs, Network's process tree and traffic, each app's processes), built from fresh
//! reads of /proc, with one set of buttons. The panel itself acts on those buttons
//! (App::proc_action), so they do the same from any section, and the keys behind them (E, p, x,
//! K, H, z, c, s) do the same on a process row.

use ratatui::crossterm::event::KeyCode;
use ratatui::text::{Line, Span};

use crate::app::{Act, Field};
use crate::sys::preload::Level;
use crate::sys::sched::{self, Sched, IO_CLASSES, POLICIES};
use crate::ui::*;
use crate::util::fmt_bytes;

/// The tag of the signal question the popup's "any signal" asks.
pub const SIGNAL_TAG: &str = "proc-signal";
/// The tag of the priority, CPUs and limits form.
pub const CONTROL_TAG: &str = "proc-control";

/// The process a popup or an action is about: its PID, its start time (clock ticks after boot,
/// which tells a reused PID apart: a change checks it before it acts) and its command line.
#[derive(Clone, Debug, PartialEq)]
pub struct ProcRef {
    pub pid: i32,
    pub start: u64,
    pub comm: String,
}

impl ProcRef {
    /// Process `pid` as it is now, if it exists.
    pub fn now(pid: i32) -> Option<ProcRef> {
        let s = crate::sys::proctree::sample(&std::iter::once(pid).collect()).into_iter().next()?;
        Some(ProcRef { pid, start: s.start, comm: s.cmd })
    }
}

/// The popup's buttons, in order: what each does and its key.
pub const ACTIONS: [(&str, char); 8] = [("export it all", 'E'), ("priority, CPUs, limits", 'p'), ("TERM", 'x'), ("KILL", 'K'), ("HUP", 'H'), ("freeze", 'z'), ("resume", 'c'), ("any signal", 's')];

/// The buttons as the popup draws them.
pub fn buttons() -> Vec<(String, KeyCode)> {
    ACTIONS.iter().map(|(l, k)| (crate::app::button_text(&k.to_string(), l), KeyCode::Char(*k))).collect()
}

/// Whether `code` is one of the popup's actions.
pub fn is_action(code: KeyCode) -> bool {
    matches!(code, KeyCode::Char(c) if ACTIONS.iter().any(|(_, k)| *k == c))
}

/// The signal behind a signal key, with the name the preview gives it.
pub fn signal_of(c: char) -> Option<(i32, &'static str)> {
    match c {
        'x' => Some((libc::SIGTERM, "SIGTERM (ask to exit)")),
        'K' => Some((libc::SIGKILL, "SIGKILL (end at once)")),
        'H' => Some((libc::SIGHUP, "SIGHUP (reload, for most daemons)")),
        'z' => Some((libc::SIGSTOP, "SIGSTOP (freeze)")),
        'c' => Some((libc::SIGCONT, "SIGCONT (resume)")),
        _ => None,
    }
}

/// A key on a process row of any section: the popup's action for it (Act::ProcAction), or
/// None when it isn't one. `r` is the row's process.
pub fn key(code: KeyCode, r: Option<ProcRef>) -> Option<Act> {
    if !is_action(code) {
        return None;
    }
    Some(match r {
        Some(r) => Act::ProcAction(r, code),
        None => Act::None,
    })
}

/// The keys for a section's key bar: the popup's actions on the selected row.
pub fn hints() -> Vec<(&'static str, &'static str)> {
    vec![("E", "export it all"), ("p", "priority, CPUs, limits"), ("x", "TERM"), ("K", "KILL"), ("H", "HUP"), ("z/c", "freeze/resume"), ("s", "any signal")]
}

/// Everything about process `pid`, read now: the popup's title and lines, and the process.
pub fn build(pid: i32) -> Result<(String, Vec<Line<'static>>, ProcRef), String> {
    let r = ProcRef::now(pid).ok_or_else(|| format!("process {pid} has exited"))?;
    let root = crate::fsys::Root::default();
    let mut lines = Vec::new();

    // what it shows that it hides, first, with the techniques
    let signs = crate::sys::suspect::signs(&root, pid, &crate::sys::suspect::raw_sockets(&root));
    if !signs.is_empty() {
        lines.push(heading("Signs"));
        for x in &signs {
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

    // who it talks to
    if let Some(n) = crate::sys::proctree::net_by_pid().get(&pid) {
        lines.push(heading("Network"));
        lines.push(kv("Listens on", n.listen.join(", "), GREEN));
        lines.push(kv("Connections", n.conns.to_string(), FG));
        lines.push(kv("Talks to", n.remote.join(", "), PURPLE));
        lines.push(Line::from(""));
    }

    // its place in the tree: the chain of parents up to the first process
    let mut chain = Vec::new();
    let mut at = pid;
    while chain.len() <= 64 {
        let Some(s) = crate::sys::proctree::sample(&std::iter::once(at).collect()).into_iter().next() else { break };
        chain.push(format!("{} ({})", s.comm, s.pid));
        if s.ppid <= 0 || s.ppid == at {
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

    // what it has read and written (bytes that reached storage)
    let io = crate::util::read(&format!("/proc/{pid}/io"));
    let field = |k: &str| io.lines().find_map(|l| l.strip_prefix(k)).and_then(|v| v.trim().parse::<u64>().ok());
    if let (Some(rd), Some(wr)) = (field("read_bytes:"), field("write_bytes:")) {
        lines.push(heading("Storage I/O"));
        lines.push(kv("Since it started", format!("{} read, {} written (bytes that reached storage; the page cache absorbs the rest)", fmt_bytes(rd), fmt_bytes(wr)), FG));
        lines.push(Line::from(""));
    }

    lines.extend(crate::views::processes::detail_lines(pid));
    // its SELinux or AppArmor label (the LSM's view of it; a confined service has its own type)
    let label = crate::util::read(&format!("/proc/{pid}/attr/current")).trim_end_matches('\0').trim().to_string();
    if !label.is_empty() {
        lines.push(kv("Security label", crate::util::sanitize(&label), CYAN));
    }

    // how it is scheduled and limited (p changes these)
    if let Ok(sc) = sched::read(pid) {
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

    // and its raw /proc files
    for (h, body) in crate::sys::proctree::raw(pid) {
        lines.push(Line::from(""));
        lines.push(heading(&h));
        lines.extend(body.into_iter().map(|l| Line::from(Span::styled(format!("  {l}"), fg(FG)))));
    }
    let name = crate::sys::proc::text(format!("/proc/{pid}/comm")).unwrap_or_default();
    let title = format!("{} (process {pid})", if name.trim().is_empty() { "?".to_string() } else { crate::util::sanitize(name.trim()) });
    Ok((title, lines, r))
}

/// The priority, policy, I/O, CPUs, OOM and open-files form for process `r`, each starting at
/// the value `s` it has now.
pub fn control_form(r: &ProcRef, s: &Sched) -> Act {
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
    Act::Form { title: format!("Control process {} ({})", r.pid, crate::util::ellipsize(&r.comm, 40)), fields, tag: CONTROL_TAG }
}

/// The plan for the form's values `v`, from the settings `cur` the form started at.
pub fn control_plan(r: &ProcRef, cur: &Sched, v: &[String]) -> Result<crate::engine::Plan, String> {
    let num = |i: usize, what: &str| -> Result<i64, String> { v.get(i).map(|s| s.trim()).unwrap_or("").parse::<i64>().map_err(|_| format!("{what}: a whole number")) };
    let new = Sched {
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
    sched::plan(r.pid, &r.comm, cur, &new, ncpu)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This test's own process: every part is there, and the buttons are the actions.
    #[test]
    fn own_process() {
        let pid = std::process::id() as i32;
        let (title, lines, r) = build(pid).expect("own process");
        assert!(title.ends_with(&format!("(process {pid})")), "{title}");
        assert_eq!(r.pid, pid);
        let text: String = lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>() + "\n").collect();
        for h in ["Started by", "Process", "Scheduling and limits", "/proc/"] {
            assert!(text.contains(h), "missing {h}");
        }
        assert!(build(i32::MAX).is_err());
        assert_eq!(buttons().len(), ACTIONS.len());
        assert!(is_action(KeyCode::Char('K')) && !is_action(KeyCode::Char('q')) && !is_action(KeyCode::Enter));
        assert!(ACTIONS.iter().all(|(_, c)| *c == 'E' || *c == 'p' || *c == 's' || signal_of(*c).is_some()));
    }

    /// The form's values become the plan; a value that isn't a number keeps the form open.
    #[test]
    fn control() {
        let cur = Sched { nice: 0, policy: "other".into(), rt_prio: 0, io_class: "none".into(), io_level: 4, cpus: "0".into(), oom_adj: 0, nofile: "1024:4096".into(), tids: vec![1] };
        let r = ProcRef { pid: 4242, start: 1, comm: "x".into() };
        let v = |nice: &str| vec![nice.to_string(), "other".into(), "0".into(), "none".into(), "4".into(), "0".into(), "0".into(), "1024:4096".into()];
        assert!(control_plan(&r, &cur, &v("abc")).unwrap_err().contains("whole number"));
        let p = control_plan(&r, &cur, &v("5")).expect("plan");
        assert!(format!("{:?}", p.steps).contains("renice"));
        assert!(matches!(control_form(&r, &cur), Act::Form { tag: CONTROL_TAG, .. }));
    }
}
