// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! A set of processes (an app's) as a tree with their activity: CPU, memory, threads, disk
//! reads and writes per second (/proc/PID/io, proc_pid_io(5)), open files and sockets; and the
//! raw /proc files of one of them for a drill-down. Rates come from two samples.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::time::Instant;

use crate::util::sanitize;

/// One process at one moment.
#[derive(Clone, Debug, Default)]
pub struct Sample {
    /// Its process ID.
    pub pid: i32,
    /// Its parent's process ID.
    pub ppid: i32,
    /// The short name from /proc/PID/stat (sanitized).
    pub comm: String,
    /// The full command line, or "[comm]" for a kernel thread that has none (sanitized).
    pub cmd: String,
    /// The real user ID it runs as (0 when unreadable).
    pub uid: u32,
    /// The state letter from /proc/PID/stat (R running, S sleeping, D waiting on I/O...).
    pub state: char,
    /// How many threads it has.
    pub threads: u64,
    /// Resident memory, bytes.
    pub rss: u64,
    /// CPU time used, clock ticks (utime + stime).
    pub ticks: u64,
    /// When it started, clock ticks after boot (tells a reused PID apart).
    pub start: u64,
    /// A kernel thread, by its flag (PF_KTHREAD): its parent, its name and an empty command line can
    /// be a program's too.
    pub kernel: bool,
    /// Bytes read from and written to storage (read_bytes, write_bytes); None without access.
    pub io: Option<(u64, u64)>,
    /// Open file descriptors, and how many are sockets; None without access.
    pub fds: Option<(usize, usize)>,
}

/// Read the processes in `pids` now (those that exit meanwhile are left out).
pub fn sample(pids: &BTreeSet<i32>) -> Vec<Sample> {
    sample_opts(pids, true)
}

/// [`sample`], with or without the open-file counts (`fds`): counting them reads every
/// descriptor's link, the costliest part on a busy machine, and they change slowly.
pub fn sample_opts(pids: &BTreeSet<i32>, fds: bool) -> Vec<Sample> {
    let want_fds = fds;
    let page = crate::sys::proc::page_size();
    pids.iter()
        .filter_map(|&pid| {
            let stat = crate::sys::proc::text(format!("/proc/{pid}/stat")).ok()?;
            let (comm, state, ppid, ticks, _nice, threads, start, rss) = crate::sys::proc::parse_stat(&stat)?;
            let kernel = crate::sys::proc::is_kernel_thread(&stat);
            let status = crate::sys::proc::text(format!("/proc/{pid}/status")).unwrap_or_default();
            let uid = status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next()?.parse().ok()).unwrap_or(0);
            let cmd = crate::sys::proc::command_line(pid);
            let io = fs::read_to_string(format!("/proc/{pid}/io")).ok().map(|t| {
                let field = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
                (field("read_bytes:"), field("write_bytes:"))
            });
            let fds = if !want_fds { None } else { fs::read_dir(format!("/proc/{pid}/fd")).ok().map(|rd| {
                let mut n = 0;
                let mut socks = 0;
                for e in rd.flatten() {
                    n += 1;
                    if fs::read_link(e.path()).is_ok_and(|t| t.to_string_lossy().starts_with("socket:[")) {
                        socks += 1;
                    }
                }
                (n, socks)
            }) };
            let comm = sanitize(&comm);
            Some(Sample { pid, ppid, cmd: if cmd.is_empty() { format!("[{comm}]") } else { cmd }, comm, uid, state, threads, rss: rss * page, ticks, start, kernel, io, fds })
        })
        .collect()
}

/// A process with its rates since the sample before, and its depth in the tree.
#[derive(Clone, Debug)]
pub struct Row {
    /// The process as last sampled.
    pub s: Sample,
    /// How deep it is in the tree (0: its parent isn't in the set).
    pub depth: usize,
    /// Whether it is its parent's last child (for the tree's branches).
    pub last: bool,
    /// Percent of one CPU.
    pub cpu: f64,
    /// Storage bytes per second read and written.
    pub read_rate: f64,
    /// Storage bytes per second written.
    pub write_rate: f64,
}

/// Samples over time, for rates.
#[derive(Default)]
pub struct Tracker {
    /// Each process's CPU ticks and I/O bytes at the last sample, by PID.
    prev: HashMap<i32, (u64, Option<(u64, u64)>)>,
    /// When the last sample was taken; None before the first.
    at: Option<Instant>,
    /// The processes in tree order, with their rates.
    pub rows: Vec<Row>,
}

impl Tracker {
    /// Take a sample: rates against the last one, and the tree order (parents before children,
    /// children by PID).
    pub fn update(&mut self, samples: Vec<Sample>, now: Instant) {
        // an interval under 50 ms would blow small differences up into huge rates: no rates then
        let secs = self.at.map(|a| now.duration_since(a).as_secs_f64()).filter(|s| *s > 0.05);
        let tck = crate::sys::proc::clk_tck().max(1) as f64;
        let by_pid: BTreeMap<i32, Sample> = samples.into_iter().map(|s| (s.pid, s)).collect();
        let mut children: BTreeMap<i32, Vec<i32>> = BTreeMap::new();
        let mut roots = Vec::new();
        for s in by_pid.values() {
            if by_pid.contains_key(&s.ppid) && s.ppid != s.pid {
                children.entry(s.ppid).or_default().push(s.pid);
            } else {
                roots.push(s.pid);
            }
        }
        let mut rows = Vec::new();
        // depth-first, an explicit stack (a deep tree can't overflow it)
        // pushed in reverse, so the lowest PID is popped first; the first pushed (the highest PID)
        // is the last at its level
        let mut stack: Vec<(i32, usize, bool)> = roots.iter().rev().enumerate().map(|(i, p)| (*p, 0, i == 0)).collect();
        let mut seen = BTreeSet::new();
        while let Some((pid, depth, last)) = stack.pop() {
            if !seen.insert(pid) {
                continue;
            }
            let Some(s) = by_pid.get(&pid).cloned() else { continue };
            let (cpu, read_rate, write_rate) = match (secs, self.prev.get(&pid)) {
                (Some(t), Some((pticks, pio))) => {
                    // ticks per second over the interval, as a percent of one CPU
                    let cpu = s.ticks.saturating_sub(*pticks) as f64 / tck / t * 100.0;
                    let (r, w) = match (s.io, pio) {
                        (Some((r1, w1)), Some((r0, w0))) => (r1.saturating_sub(*r0) as f64 / t, w1.saturating_sub(*w0) as f64 / t),
                        _ => (0.0, 0.0),
                    };
                    (cpu, r, w)
                }
                _ => (0.0, 0.0, 0.0),
            };
            if let Some(kids) = children.get(&pid) {
                for (i, k) in kids.iter().rev().enumerate() {
                    stack.push((*k, depth + 1, i == 0));
                }
            }
            rows.push(Row { s, depth, last, cpu, read_rate, write_rate });
        }
        self.prev = rows.iter().map(|r| (r.s.pid, (r.s.ticks, r.s.io))).collect();
        self.at = Some(now);
        self.rows = rows;
    }

    /// Whether two samples have been taken (rates are known).
    pub fn rated(&self) -> bool {
        self.at.is_some()
    }
}

/// What a process does on the network: the ports it listens on and the remote addresses it is
/// connected to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetUse {
    /// Listening sockets as "tcp/22", "udp/53" (sorted, no repeats).
    pub listen: Vec<String>,
    /// Remote hosts it has a connection with, as addresses without the port (sorted).
    pub remote: Vec<String>,
    /// How many connections it has.
    pub conns: usize,
}

/// The PID from a socket's holder as net::sockets gives it ("1234/sshd"), if known.
fn holder_pid(process: &str) -> Option<i32> {
    process.split('/').next()?.parse().ok()
}

/// An address without its port: "10.0.0.5:443" is 10.0.0.5, "[2001:db8::1]:443" 2001:db8::1.
pub fn host_of(addr: &str) -> String {
    let h = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    h.trim_start_matches('[').trim_end_matches(']').to_string()
}

/// Every process's network use, by PID (sockets owned by processes this user can't see are
/// left out).
pub fn net_by_pid() -> HashMap<i32, NetUse> {
    let mut m: HashMap<i32, NetUse> = HashMap::new();
    let (listening, conns) = crate::sys::net::sockets_both();
    for l in listening {
        if let Some(pid) = holder_pid(&l.process) {
            m.entry(pid).or_default().listen.push(format!("{}/{}", l.proto.trim_end_matches('6'), l.port));
        }
    }
    for c in conns {
        if let Some(pid) = holder_pid(&c.process) {
            let e = m.entry(pid).or_default();
            e.conns += 1;
            e.remote.push(host_of(&c.remote));
        }
    }
    for n in m.values_mut() {
        n.listen.sort();
        n.listen.dedup();
        n.remote.sort();
        n.remote.dedup();
    }
    m
}

/// The raw /proc files of `pid` as (heading, lines): status in full, limits, io, sched policy
/// (stat), wchan, the memory map summarised (regions, and the files mapped), the environment's
/// names. Files it can't read say why.
pub fn raw(pid: i32) -> Vec<(String, Vec<String>)> {
    let read = |f: &str| crate::sys::proc::text(format!("/proc/{pid}/{f}")).map_err(|e| e.to_string());
    let lines = |r: Result<String, String>| match r {
        Ok(t) => t.lines().map(sanitize).collect(),
        Err(e) => vec![format!("can't read: {e}")],
    };
    let mut out = vec![
        (format!("/proc/{pid}/status"), lines(read("status"))),
        (format!("/proc/{pid}/limits"), lines(read("limits"))),
        (format!("/proc/{pid}/io (bytes; read_bytes and write_bytes reached storage)"), lines(read("io"))),
        (format!("/proc/{pid}/wchan (where it waits in the kernel)"), lines(read("wchan"))),
        (format!("/proc/{pid}/stat"), lines(read("stat"))),
    ];
    // the memory map: how many regions, how much is mapped from files, the files
    match read("maps") {
        Ok(t) => {
            let mut files: BTreeMap<String, usize> = BTreeMap::new();
            let mut regions = 0;
            for l in t.lines() {
                regions += 1;
                // maps columns: address perms offset dev inode pathname; the sixth is the file or [area]
                if let Some(p) = l.split_whitespace().nth(5).filter(|p| p.starts_with('/') || p.starts_with('[')) {
                    *files.entry(sanitize(p)).or_default() += 1;
                }
            }
            let mut v = vec![format!("{regions} regions; {} distinct files and areas", files.len())];
            v.extend(files.into_iter().take(80).map(|(f, n)| format!("{n:>4}  {f}")));
            out.push((format!("/proc/{pid}/maps (summary)"), v));
        }
        Err(e) => out.push((format!("/proc/{pid}/maps"), vec![format!("can't read: {e}")])),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses without their ports, IPv4 and IPv6.
    #[test]
    fn hosts_and_holders() {
        assert_eq!(host_of("10.0.0.5:443"), "10.0.0.5");
        assert_eq!(host_of("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(holder_pid("812/sshd"), Some(812));
        assert_eq!(holder_pid("? (run as root)"), None);
    }
    use std::time::Duration;

    fn s(pid: i32, ppid: i32, ticks: u64, io: (u64, u64)) -> Sample {
        Sample { pid, ppid, comm: format!("p{pid}"), cmd: format!("p{pid}"), ticks, io: Some(io), ..Default::default() }
    }

    #[test]
    fn tree_order_and_rates() {
        let mut t = Tracker::default();
        let t0 = Instant::now();
        // 10 is the main process; 11 and 12 its workers; 13 a child of 12; 99's parent is outside
        t.update(vec![s(12, 10, 0, (0, 0)), s(10, 1, 0, (0, 0)), s(13, 12, 0, (0, 0)), s(11, 10, 0, (0, 0)), s(99, 5, 0, (0, 0))], t0);
        let order: Vec<(i32, usize, bool)> = t.rows.iter().map(|r| (r.s.pid, r.depth, r.last)).collect();
        assert_eq!(order, [(10, 0, false), (11, 1, false), (12, 1, true), (13, 2, true), (99, 0, true)]);
        // a second later: 50 ticks of CPU and 4096 bytes written by 11
        let tck = crate::sys::proc::clk_tck();
        t.update(vec![s(10, 1, 0, (0, 0)), s(11, 10, tck / 2, (0, 4096)), s(12, 10, 0, (0, 0))], t0 + Duration::from_secs(1));
        let r = t.rows.iter().find(|r| r.s.pid == 11).unwrap();
        assert!((r.cpu - 50.0).abs() < 1.0, "{}", r.cpu);
        assert_eq!(r.write_rate, 4096.0);
        assert!(t.rows.iter().all(|r| r.s.pid != 13), "an exited process is gone");
    }

    #[test]
    fn raw_files_of_this_process() {
        let me = std::process::id() as i32;
        let r = raw(me);
        assert!(r.iter().any(|(h, l)| h.ends_with("/status") && l.iter().any(|x| x.starts_with("Name:"))));
        assert!(r.iter().any(|(h, l)| h.contains("limits") && l.iter().any(|x| x.contains("Max open files"))));
        assert!(r.iter().any(|(h, l)| h.contains("maps") && l[0].contains("regions")));
        let samples = sample(&[me].into_iter().collect());
        assert_eq!(samples.len(), 1);
        assert!(samples[0].rss > 0 && samples[0].fds.is_some());
    }
}
