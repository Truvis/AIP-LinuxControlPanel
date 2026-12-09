// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! How a process is scheduled and limited, and the plan that changes it: CPU priority (nice),
//! scheduling policy, I/O class, CPU affinity, OOM score adjustment and the open-files limit.
//! Each change is a command with its inverse (the value read before), so a rollback puts the
//! process back as it was, while it still runs.
//!
//! | Setting | Read from | Set with | Applies to | Reference |
//! |---|---|---|---|---|
//! | nice | /proc/PID/stat, field 19 | `renice -n N -p TID...` | each thread named: Linux keeps it per thread | setpriority(2) BUGS, renice(1) |
//! | policy, RT priority | /proc/PID/stat, fields 41 and 40 | `chrt -a -p --POLICY PRIO PID` | every thread (-a) | sched(7), chrt(1) |
//! | I/O class and level | `ionice -p PID` | `ionice -c C [-n L] -p TID...` | each thread named | ioprio_set(2), ionice(1) |
//! | CPU affinity | /proc/PID/status Cpus_allowed_list | `taskset -a -p -c LIST PID` | every thread (-a) | sched_setaffinity(2), taskset(1) |
//! | OOM score adjust | /proc/PID/oom_score_adj | `choom -p PID -n N` | the process | proc(5), choom(1) |
//! | open files | /proc/PID/limits | `prlimit --pid PID --nofile=SOFT:HARD` | the process | prlimit(1), getrlimit(2) |

use crate::engine::{Plan, Step};

/// A process's scheduling and limits, as read now.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sched {
    /// -20 (most favoured) to 19.
    pub nice: i32,
    /// other, batch, idle, fifo, rr (or deadline, which the panel doesn't set).
    pub policy: String,
    /// 1 to 99 for fifo and rr, else 0.
    pub rt_prio: u32,
    /// none, best-effort, idle or realtime.
    pub io_class: String,
    /// 0 (first) to 7.
    pub io_level: u32,
    /// The CPUs it may run on, as a list ("0-3,6").
    pub cpus: String,
    /// -1000 (never chosen) to 1000 (chosen first).
    pub oom_adj: i32,
    /// The open-files limit, "SOFT:HARD" (unlimited spelled so).
    pub nofile: String,
    /// The thread ids (/proc/PID/task).
    pub tids: Vec<i32>,
}

/// The policies the panel offers, in chrt's option words.
pub const POLICIES: [&str; 5] = ["other", "batch", "idle", "fifo", "rr"];
/// The I/O classes, in ionice's words, by class number.
pub const IO_CLASSES: [&str; 4] = ["none", "realtime", "best-effort", "idle"];

/// The fields of /proc/PID/stat after the command name (which may hold spaces and brackets):
/// the first is field 3, state.
fn stat_fields(stat: &str) -> Vec<&str> {
    stat.rsplit_once(')').map(|(_, rest)| rest.split_whitespace().collect()).unwrap_or_default()
}

/// The policy number of sched(7) as chrt's word.
fn policy_name(n: u32) -> &'static str {
    match n {
        0 => "other",
        1 => "fifo",
        2 => "rr",
        3 => "batch",
        5 => "idle",
        6 => "deadline",
        _ => "other",
    }
}

/// `ionice -p PID` output ("best-effort: prio 4", "idle", "none: prio 0") as class and level.
pub fn parse_ionice(out: &str) -> (String, u32) {
    let line = out.lines().next().unwrap_or("").trim();
    let (class, rest) = line.split_once(':').unwrap_or((line, ""));
    let level = rest.split_whitespace().last().and_then(|n| n.parse().ok()).unwrap_or(4);
    let class = if IO_CLASSES.contains(&class) { class } else { "none" };
    (class.to_string(), level)
}

/// "Max open files  1024  524288  files" from /proc/PID/limits as "1024:524288".
pub fn parse_nofile(limits: &str) -> String {
    limits
        .lines()
        .find(|l| l.starts_with("Max open files"))
        .map(|l| {
            let w: Vec<&str> = l["Max open files".len()..].split_whitespace().collect();
            format!("{}:{}", w.first().unwrap_or(&"?"), w.get(1).unwrap_or(&"?"))
        })
        .unwrap_or_default()
}

/// Read a process's settings, or why not (it ended, or isn't readable).
pub fn read(pid: i32) -> Result<Sched, String> {
    let rd = |f: &str| std::fs::read_to_string(format!("/proc/{pid}/{f}")).map_err(|e| format!("process {pid}: {e}"));
    let stat = rd("stat")?;
    let f = stat_fields(&stat);
    // field N is f[N - 3]
    let num = |n: usize| f.get(n - 3).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let status = rd("status")?;
    let cpus = status.lines().find_map(|l| l.strip_prefix("Cpus_allowed_list:")).unwrap_or("").trim().to_string();
    let (io_class, io_level) = parse_ionice(&crate::util::run(&["ionice", "-p", &pid.to_string()]).out);
    let mut tids: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/task")).map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()).unwrap_or_default();
    tids.sort_unstable();
    Ok(Sched {
        nice: num(19) as i32,
        policy: policy_name(num(41) as u32).to_string(),
        rt_prio: num(40) as u32,
        io_class,
        io_level,
        cpus,
        oom_adj: rd("oom_score_adj").unwrap_or_default().trim().parse().unwrap_or(0),
        nofile: parse_nofile(&rd("limits").unwrap_or_default()),
        tids,
    })
}

/// A CPU list as taskset takes it: numbers and ranges, comma separated, each CPU below `ncpu`.
pub fn valid_cpus(s: &str, ncpu: usize) -> Result<(), String> {
    let bad = || format!("\"{s}\" isn't a CPU list: numbers and ranges such as 0-3,6 (this machine has CPUs 0 to {})", ncpu.saturating_sub(1));
    if s.is_empty() {
        return Err(bad());
    }
    for part in s.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (a, b): (usize, usize) = (a.trim().parse().map_err(|_| bad())?, b.trim().parse().map_err(|_| bad())?);
        if a > b || b >= ncpu {
            return Err(bad());
        }
    }
    Ok(())
}

/// A limit as prlimit takes it: SOFT:HARD, each a number or unlimited, soft no more than hard.
fn valid_limit(s: &str) -> Result<(), String> {
    let bad = || format!("\"{s}\" isn't a limit: SOFT:HARD, numbers or unlimited (soft no higher than hard)");
    let (a, b) = s.split_once(':').ok_or_else(bad)?;
    let n = |v: &str| if v == "unlimited" { Some(u64::MAX) } else { v.parse::<u64>().ok() };
    match (n(a), n(b)) {
        (Some(x), Some(y)) if x <= y => Ok(()),
        _ => Err(bad()),
    }
}

/// The chrt arguments that set `policy` at `prio`.
fn chrt_args(policy: &str, prio: u32, pid: i32) -> Vec<String> {
    vec!["chrt".into(), "-a".into(), "-p".into(), format!("--{policy}"), prio.to_string(), pid.to_string()]
}

/// The ionice arguments that set `class` (and its level, for the classes that have one) for
/// each thread.
fn ionice_args(class: &str, level: u32, tids: &[i32]) -> Vec<String> {
    let c = IO_CLASSES.iter().position(|x| *x == class).unwrap_or(0);
    let mut v = vec!["ionice".to_string(), "-c".into(), c.to_string()];
    if class == "best-effort" || class == "realtime" {
        v.extend(["-n".to_string(), level.to_string()]);
    }
    v.push("-p".into());
    v.extend(tids.iter().map(|t| t.to_string()));
    v
}

/// The plan that takes process `pid` (named `comm`) from `cur` to `new`: a step for each
/// setting that changed, each undone by setting the old value back. Err when a value is out
/// of range or nothing changed.
pub fn plan(pid: i32, comm: &str, cur: &Sched, new: &Sched, ncpu: usize) -> Result<Plan, String> {
    if !(-20..=19).contains(&new.nice) {
        return Err("priority (nice) goes from -20 (first) to 19 (last)".into());
    }
    if !POLICIES.contains(&new.policy.as_str()) {
        return Err(format!("policy: one of {}", POLICIES.join(", ")));
    }
    let rt = matches!(new.policy.as_str(), "fifo" | "rr");
    if rt && !(1..=99).contains(&new.rt_prio) {
        return Err("a realtime policy (fifo, rr) needs a priority from 1 to 99".into());
    }
    if !IO_CLASSES.contains(&new.io_class.as_str()) || new.io_level > 7 {
        return Err("I/O: class none, best-effort, idle or realtime; level 0 (first) to 7".into());
    }
    if !(-1000..=1000).contains(&new.oom_adj) {
        return Err("OOM score adjust goes from -1000 (never chosen) to 1000 (chosen first)".into());
    }
    if new.cpus != cur.cpus {
        valid_cpus(&new.cpus, ncpu)?;
    }
    if new.nofile != cur.nofile {
        valid_limit(&new.nofile)?;
    }
    let p = pid.to_string();
    let tids: Vec<String> = if cur.tids.is_empty() { vec![p.clone()] } else { cur.tids.iter().map(|t| t.to_string()).collect() };
    let tid_refs: Vec<&str> = tids.iter().map(String::as_str).collect();
    let mut plan = Plan::new(format!("Change how process {pid} ({comm}) runs"), "processes");
    let step = |argv: Vec<String>, undo: Vec<String>| Step::Run { argv, undo: Some(undo) };
    if new.nice != cur.nice {
        let mk = |n: i32| {
            let mut v = vec!["renice".to_string(), "-n".into(), n.to_string(), "-p".into()];
            v.extend(tid_refs.iter().map(|t| t.to_string()));
            v
        };
        plan.steps.push(step(mk(new.nice), mk(cur.nice)));
        if new.nice < cur.nice {
            plan.notes.push("a lower nice value takes CPU time from everything else; below 0 only root may set it".into());
        }
    }
    let new_rt = if rt { new.rt_prio } else { 0 };
    if new.policy != cur.policy || (rt && new.rt_prio != cur.rt_prio) {
        if cur.policy == "deadline" {
            return Err("this process runs under SCHED_DEADLINE, which the panel doesn't change".into());
        }
        let old_prio = if matches!(cur.policy.as_str(), "fifo" | "rr") { cur.rt_prio } else { 0 };
        plan.steps.push(step(chrt_args(&new.policy, new_rt, pid), chrt_args(&cur.policy, old_prio, pid)));
        if rt {
            plan.notes.push("a realtime policy runs before every normal process: one that spins can starve the system (the kernel keeps 5% back, kernel.sched_rt_runtime_us)".into());
        }
    }
    if new.io_class != cur.io_class || (new.io_level != cur.io_level && matches!(new.io_class.as_str(), "best-effort" | "realtime")) {
        plan.steps.push(step(ionice_args(&new.io_class, new.io_level, &cur.tids_or(pid)), ionice_args(&cur.io_class, cur.io_level, &cur.tids_or(pid))));
        if new.io_class == "idle" {
            plan.notes.push("the idle I/O class gets the disk only when nothing else uses it (with the BFQ scheduler; others may ignore classes)".into());
        }
    }
    if new.cpus != cur.cpus {
        let mk = |l: &str| vec!["taskset".to_string(), "-a".into(), "-p".into(), "-c".into(), l.to_string(), p.clone()];
        plan.steps.push(step(mk(&new.cpus), mk(&cur.cpus)));
    }
    if new.oom_adj != cur.oom_adj {
        let mk = |n: i32| vec!["choom".to_string(), "-p".into(), p.clone(), "-n".into(), n.to_string()];
        plan.steps.push(step(mk(new.oom_adj), mk(cur.oom_adj)));
    }
    if new.nofile != cur.nofile {
        let mk = |l: &str| vec!["prlimit".to_string(), "--pid".into(), p.clone(), format!("--nofile={l}")];
        plan.steps.push(step(mk(&new.nofile), mk(&cur.nofile)));
    }
    if plan.steps.is_empty() {
        return Err("nothing changed".into());
    }
    plan.notes.push("these last while the process runs: a restart starts it with its service's or parent's settings (for a service, set Nice=, CPUSchedulingPolicy=, IOSchedulingClass=, CPUAffinity=, OOMScoreAdjust=, LimitNOFILE= in an override)".into());
    Ok(plan)
}

impl Sched {
    /// The thread ids, or the process id alone when they couldn't be listed.
    fn tids_or(&self, pid: i32) -> Vec<i32> {
        if self.tids.is_empty() { vec![pid] } else { self.tids.clone() }
    }
}

/// The signals a person may send, by name, as kill -l lists them (signal(7)).
pub const SIGNALS: [(&str, i32); 20] = [
    ("HUP", libc::SIGHUP),
    ("INT", libc::SIGINT),
    ("QUIT", libc::SIGQUIT),
    ("ABRT", libc::SIGABRT),
    ("KILL", libc::SIGKILL),
    ("USR1", libc::SIGUSR1),
    ("SEGV", libc::SIGSEGV),
    ("USR2", libc::SIGUSR2),
    ("PIPE", libc::SIGPIPE),
    ("ALRM", libc::SIGALRM),
    ("TERM", libc::SIGTERM),
    ("CHLD", libc::SIGCHLD),
    ("CONT", libc::SIGCONT),
    ("STOP", libc::SIGSTOP),
    ("TSTP", libc::SIGTSTP),
    ("TTIN", libc::SIGTTIN),
    ("TTOU", libc::SIGTTOU),
    ("URG", libc::SIGURG),
    ("WINCH", libc::SIGWINCH),
    ("PWR", libc::SIGPWR),
];

/// A signal typed as a name (TERM, SIGTERM, term) or a number (15; 34 to 64 are the realtime
/// signals).
pub fn parse_signal(s: &str) -> Option<(String, i32)> {
    let s = s.trim();
    if let Ok(n) = s.parse::<i32>() {
        let name = SIGNALS.iter().find(|(_, v)| *v == n).map(|(k, _)| format!("SIG{k}")).unwrap_or_else(|| format!("signal {n}"));
        return (1..=64).contains(&n).then_some((name, n));
    }
    let up = s.to_uppercase();
    let bare = up.strip_prefix("SIG").unwrap_or(&up);
    SIGNALS.iter().find(|(k, _)| *k == bare).map(|(k, v)| (format!("SIG{k}"), *v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cur() -> Sched {
        Sched { nice: 0, policy: "other".into(), rt_prio: 0, io_class: "none".into(), io_level: 4, cpus: "0-3".into(), oom_adj: 0, nofile: "1024:524288".into(), tids: vec![10, 11] }
    }

    /// Parsing what the tools and /proc print.
    #[test]
    fn parses() {
        assert_eq!(parse_ionice("best-effort: prio 6\n"), ("best-effort".to_string(), 6));
        assert_eq!(parse_ionice("idle\n").0, "idle");
        assert_eq!(parse_nofile("Limit  Soft Limit Hard Limit Units\nMax open files            2048                 4096                 files\n"), "2048:4096");
        let stat = "10 (a (weird) name) S 1 10 10 0 -1 4194560 100 0 0 0 1 2 0 0 20 5 2 0 100 1000 200 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 0 7 3 0 0 0";
        let f = stat_fields(stat);
        assert_eq!((f[19 - 3], f[40 - 3], f[41 - 3]), ("5", "7", "3"));
        assert_eq!(parse_signal("term"), Some(("SIGTERM".into(), 15)));
        assert_eq!(parse_signal("SIGSTOP").map(|x| x.1), Some(libc::SIGSTOP));
        assert_eq!(parse_signal("40").map(|x| x.1), Some(40));
        assert!(parse_signal("nope").is_none() && parse_signal("99").is_none());
    }

    /// A step per changed setting, each undone by the old value; per thread where Linux keeps
    /// the setting per thread.
    #[test]
    fn plans() {
        let c = cur();
        let new = Sched { nice: 10, io_class: "idle".into(), cpus: "0-1".into(), oom_adj: 500, nofile: "4096:524288".into(), ..c.clone() };
        let p = plan(10, "job", &c, &new, 4).unwrap();
        let argv: Vec<String> = p.steps.iter().map(|s| match s {
            Step::Run { argv, undo } => format!("{} / {}", argv.join(" "), undo.as_ref().unwrap().join(" ")),
            _ => String::new(),
        }).collect();
        assert_eq!(argv, [
            "renice -n 10 -p 10 11 / renice -n 0 -p 10 11",
            "ionice -c 3 -p 10 11 / ionice -c 0 -p 10 11",
            "taskset -a -p -c 0-1 10 / taskset -a -p -c 0-3 10",
            "choom -p 10 -n 500 / choom -p 10 -n 0",
            "prlimit --pid 10 --nofile=4096:524288 / prlimit --pid 10 --nofile=1024:524288",
        ]);
        let rt = plan(10, "job", &c, &Sched { policy: "fifo".into(), rt_prio: 20, ..c.clone() }, 4).unwrap();
        assert!(matches!(&rt.steps[0], Step::Run { argv, .. } if argv.join(" ") == "chrt -a -p --fifo 20 10"));
        // out of range, unchanged, bad lists
        assert!(plan(10, "j", &c, &Sched { nice: 25, ..c.clone() }, 4).is_err());
        assert!(plan(10, "j", &c, &Sched { policy: "rr".into(), rt_prio: 0, ..c.clone() }, 4).is_err());
        assert!(plan(10, "j", &c, &c, 4).is_err());
        assert!(plan(10, "j", &c, &Sched { cpus: "0-7".into(), ..c.clone() }, 4).is_err());
        assert!(plan(10, "j", &c, &Sched { nofile: "9:8".into(), ..c.clone() }, 4).is_err());
        assert!(valid_cpus("0,2-3", 4).is_ok() && valid_cpus("3-1", 4).is_err() && valid_cpus("x", 4).is_err());
    }
}
