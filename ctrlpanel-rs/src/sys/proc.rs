// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! /proc readers: CPU, memory, load, network counters, pressure, processes and their
//! internals (namespaces, cgroup, capabilities, seccomp, open files, sockets).

use std::collections::HashMap;
use std::fmt::Display;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use crate::sys::fds;
use crate::util::{read, read_trim, sanitize};

/// The plan that sends `sig` (named `name`, such as SIGTERM) to process `pid`, whose command is
/// `comm` and which started `start` clock ticks after boot: the engine checks the PID still names
/// that process, not a new one that reused the number, before it signals. PID 1 and ctrlpanel
/// itself are refused: signalling init can bring the system down, and signalling the panel ends
/// it mid-change.
pub fn signal_plan(pid: i32, comm: &str, start: u64, sig: i32, name: &str) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    if pid <= 1 || pid == std::process::id() as i32 {
        return Err("refusing to signal PID 1 or ctrlpanel itself".into());
    }
    let mut plan = Plan::new(format!("Send {name} to process {pid}"), "processes").step(Step::Signal { pid, sig, label: crate::util::ellipsize(comm, 60), start });
    if sig == libc::SIGKILL {
        plan.notes.push("SIGKILL can't be caught: the process gets no chance to save state or clean up".into());
    }
    if sig == libc::SIGSTOP {
        plan.notes.push("the process is frozen until it gets SIGCONT (c in Processes); a stopped service looks hung to its clients".into());
    }
    Ok(plan)
}

/// Clock ticks per second (usually 100), the unit of the CPU times in /proc. At least 1, so
/// it is safe to divide by.
pub fn clk_tck() -> u64 {
    // SAFETY: sysconf has no preconditions.
    (unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).max(1) as u64
}

/// The memory page size in bytes, the unit of rss in /proc/PID/stat.
pub fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).max(1) as u64
}

/// CPU time counters, in clock ticks since boot; usage is the change between two samples.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuTimes {
    /// Time not spent idle or waiting for I/O.
    pub busy: u64,
    /// All time counted.
    pub total: u64,
}

/// Aggregate and per-core CPU counters from /proc/stat.
pub fn cpu_times() -> (CpuTimes, Vec<CpuTimes>) {
    let mut all = CpuTimes::default();
    let mut cores = Vec::new();
    for line in read("/proc/stat").lines().filter(|l| l.starts_with("cpu")) {
        let mut f = line.split_whitespace();
        let name = f.next().unwrap_or("");
        let v: Vec<u64> = f.filter_map(|x| x.parse().ok()).collect();
        if v.len() < 4 {
            continue;
        }
        // user nice system idle iowait irq softirq steal (guest is already counted in user)
        let total: u64 = v.iter().take(8).sum();
        let idle = v[3] + v.get(4).copied().unwrap_or(0);
        let t = CpuTimes { busy: total.saturating_sub(idle), total };
        if name == "cpu" { all = t } else { cores.push(t) }
    }
    (all, cores)
}

/// Busy percentage between two samples (0 when no time passed).
pub fn cpu_pct(prev: CpuTimes, now: CpuTimes) -> f64 {
    let dt = now.total.saturating_sub(prev.total);
    if dt == 0 { 0.0 } else { 100.0 * now.busy.saturating_sub(prev.busy) as f64 / dt as f64 }
}

/// Memory figures from /proc/meminfo, in bytes.
#[derive(Clone, Debug, Default)]
pub struct Mem {
    /// MemTotal.
    pub total: u64,
    /// MemAvailable: the kernel's estimate of what can be used without swapping.
    pub available: u64,
    /// Page cache plus buffers, which the kernel gives back when needed.
    pub cached: u64,
    /// SwapTotal.
    pub swap_total: u64,
    /// SwapFree.
    pub swap_free: u64,
    /// Data waiting to be written to disk.
    pub dirty: u64,
}

/// Read /proc/meminfo; its values are in kB (KiB, really), so they are multiplied by 1024.
pub fn meminfo() -> Mem {
    let mut m = HashMap::new();
    for line in read("/proc/meminfo").lines() {
        if let Some((k, rest)) = line.split_once(':')
            && let Some(v) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok())
        {
            m.insert(k.to_string(), v * 1024);
        }
    }
    let g = |k: &str| m.get(k).copied().unwrap_or(0);
    Mem {
        total: g("MemTotal"),
        available: g("MemAvailable"),
        cached: g("Cached") + g("Buffers"),
        swap_total: g("SwapTotal"),
        swap_free: g("SwapFree"),
        dirty: g("Dirty"),
    }
}

/// The 1, 5 and 15 minute load averages, and "running/total" scheduling entities.
pub fn loadavg() -> (f64, f64, f64, String) {
    let t = read("/proc/loadavg");
    let f: Vec<&str> = t.split_whitespace().collect();
    let p = |i: usize| f.get(i).and_then(|x| x.parse().ok()).unwrap_or(0.0);
    (p(0), p(1), p(2), f.get(3).unwrap_or(&"").to_string())
}

/// Seconds since boot.
pub fn uptime_secs() -> u64 {
    read("/proc/uptime").split_whitespace().next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) as u64
}

/// (interface, rx bytes, tx bytes) from /proc/net/dev, loopback excluded.
pub fn net_counters() -> Vec<(String, u64, u64)> {
    read("/proc/net/dev")
        .lines()
        // Two header lines, then "name: rx bytes, packets, errs, drop, fifo, frame, compressed,
        // multicast, tx bytes, ...": rx bytes is the 1st number and tx bytes the 9th.
        .skip(2)
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let v: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            let name = name.trim().to_string();
            (name != "lo" && v.len() >= 9).then(|| (name, v[0], v[8]))
        })
        .collect()
}

/// Pressure stall information: (resource, some avg10, some avg60, full avg10 if any).
pub fn pressure() -> Vec<(String, f64, f64, Option<f64>)> {
    ["cpu", "memory", "io"]
        .iter()
        .filter_map(|r| {
            let t = fs::read_to_string(format!("/proc/pressure/{r}")).ok()?;
            let field = |kind: &str, key: &str| -> Option<f64> {
                let line = t.lines().find(|l| l.starts_with(kind))?;
                line.split_whitespace().find_map(|kv| kv.strip_prefix(&format!("{key}="))?.parse().ok())
            };
            Some((r.to_string(), field("some", "avg10")?, field("some", "avg60")?, field("full", "avg10")))
        })
        .collect()
}

// ---------------------------------------------------------------------------- processes

/// One process, as the process list shows it.
#[derive(Clone, Debug, Default)]
pub struct Proc {
    /// Its process id.
    pub pid: i32,
    /// The owner's name (the uid when it has none).
    pub user: String,
    /// The short command name from /proc/PID/stat (at most 15 characters).
    pub comm: String,
    /// The full command line, or `[comm]` for a kernel thread, as ps shows it.
    pub cmd: String,
    /// R running, S sleeping, D uninterruptible, Z zombie, T stopped, I idle kernel thread...
    pub state: char,
    /// Number of threads.
    pub threads: u64,
    /// Resident memory, in bytes.
    pub rss: u64,
    /// CPU time used so far (user + system), in clock ticks.
    pub ticks: u64,
    /// When it started, in clock ticks after boot: with the pid, it identifies the process.
    pub start_ticks: u64,
    /// CPU usage in percent, worked out by the view from two samples.
    pub cpu: f64,
    /// Signs that it hides what it is (see sys::suspect).
    pub signs: Vec<crate::sys::suspect::Sign>,
}

/// uid to user name, from /etc/passwd (names sanitized).
pub fn user_names() -> HashMap<u32, String> {
    read("/etc/passwd")
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((f.get(2)?.parse().ok()?, sanitize(f[0])))
        })
        .collect()
}

/// A process's file under /proc as text (stat, status, comm, cgroup...). A process names itself,
/// with any bytes it likes (prctl(2) PR_SET_NAME), and the kernel cuts a name at 15 bytes, inside
/// a letter too: read strictly as UTF-8 (`read_to_string`), such a process would be missing from
/// every list. The bytes that aren't UTF-8 become U+FFFD.
pub fn text(path: impl AsRef<Path>) -> io::Result<String> {
    Ok(String::from_utf8_lossy(&fs::read(path)?).into_owned())
}

/// The most read of one process's command line.
pub const ARGS_MAX: usize = 32 << 10;
/// The most read of one process's environment, which is only read for the process looked at.
pub const ENV_MAX: usize = 1 << 20;

/// A process's file of NUL-separated strings (cmdline, environ), `max` bytes of it at most, and
/// whether there was more. How long it is is the process's choice: megabytes of ordinary
/// arguments, and any length at all with prctl(2) PR_SET_MM_MAP, which takes no memory of its own.
/// The lists read every process's each second, so one account could take all of the panel's.
pub fn strings(path: impl AsRef<Path>, max: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut b = Vec::new();
    fs::File::open(path)?.take(max as u64 + 1).read_to_end(&mut b)?;
    let cut = b.len() > max;
    b.truncate(max);
    Ok((b, cut))
}

/// A process's arguments joined by spaces, sanitized, with a … where [`ARGS_MAX`] cut them; empty
/// for a kernel thread.
pub fn command_line(pid: impl Display) -> String {
    let (raw, cut) = strings(format!("/proc/{pid}/cmdline"), ARGS_MAX).unwrap_or_default();
    let mut cmd = sanitize(&raw.split(|b| *b == 0).filter(|s| !s.is_empty()).map(String::from_utf8_lossy).collect::<Vec<_>>().join(" "));
    if cut {
        cmd.push_str(if cmd.is_empty() { "…" } else { " …" });
    }
    cmd
}

/// The pids of every process: the /proc entries whose names are numbers.
pub fn pids() -> Vec<i32> {
    fs::read_dir("/proc")
        .map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default()
}

/// The fields of /proc/PID/stat that are used: comm, state, ppid, utime+stime (clock ticks),
/// nice, threads, start time (clock ticks after boot), rss (pages).
pub type StatFields = (String, char, i32, u64, i64, u64, u64, u64);

/// Parse /proc/PID/stat (proc_pid_stat(5)). The command name sits in parentheses and may
/// itself hold spaces and parentheses, so it runs from the first ( to the last ). The
/// indexes below count the fields after it from 0, the state (field 3 in the man page).
pub fn parse_stat(text: &str) -> Option<StatFields> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    let num = |i: usize| rest.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
    let state = rest.first()?.chars().next()?;
    let ppid = rest.get(1)?.parse().ok()?;
    let ticks = num(11) + num(12); // utime + stime
    let nice = rest.get(16).and_then(|x| x.parse().ok()).unwrap_or(0);
    Some((comm, state, ppid, ticks, nice, num(17), num(19), num(21))) // threads, starttime, rss pages
}

/// Whether /proc/PID/stat is a kernel thread's: PF_KTHREAD (include/linux/sched.h) in its flags,
/// field 9, which no program can set on itself.
pub fn is_kernel_thread(stat: &str) -> bool {
    let flags = stat.rsplit_once(')').and_then(|(_, r)| r.split_whitespace().nth(6)?.parse::<u64>().ok());
    flags.is_some_and(|f| f & 0x0020_0000 != 0)
}

/// [`parse_stat`] for a process now; None once it is gone.
pub fn stat(pid: impl Display) -> Option<StatFields> {
    parse_stat(&text(format!("/proc/{pid}/stat")).ok()?)
}

/// A snapshot of every process that can be read now; one that exits during the scan is
/// skipped.
pub fn processes(names: &HashMap<u32, String>) -> Vec<Proc> {
    let page = page_size();
    let root = crate::fsys::Root::default();
    let raw_socks = crate::sys::suspect::raw_sockets(&root);
    let mut v: Vec<Proc> = pids()
        .into_iter()
        .filter_map(|pid| {
            let (comm, state, _ppid, ticks, _nice, threads, start, rss) = stat(pid)?;
            let status = text(format!("/proc/{pid}/status")).unwrap_or_default();
            // The real uid: the first of the four numbers on the Uid: line (proc_pid_status(5)).
            let uid = status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next()?.parse().ok()).unwrap_or(0);
            let cmd = command_line(pid);
            let comm = sanitize(&comm);
            Some(Proc {
                pid,
                user: names.get(&uid).cloned().unwrap_or_else(|| uid.to_string()),
                cmd: if cmd.is_empty() { format!("[{comm}]") } else { cmd },
                comm,
                state,
                threads,
                rss: rss * page,
                ticks,
                start_ticks: start,
                cpu: 0.0,
                signs: Vec::new(),
            })
        })
        .collect();
    // the signs, from the cache for processes already seen (see suspect::signs_for)
    let keys: Vec<(i32, u64)> = v.iter().map(|p| (p.pid, p.start_ticks)).collect();
    let mut signs = crate::sys::suspect::signs_for(&root, &keys, &raw_socks);
    for p in &mut v {
        p.signs = signs.remove(&p.pid).unwrap_or_default();
    }
    v
}

/// Capability names by bit number (capabilities(7)): CAP_CHOWN is bit 0, CAP_CHECKPOINT_RESTORE
/// bit 40.
pub const CAPS: [&str; 41] = [
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
    "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
    "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
    "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap",
    "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf",
    "checkpoint_restore",
];

/// The names of the capabilities set in a hex mask, such as CapEff: in /proc/PID/status.
pub fn decode_caps(hex: &str) -> Vec<&'static str> {
    let v = u64::from_str_radix(hex.trim(), 16).unwrap_or(0);
    CAPS.iter().enumerate().filter(|(i, _)| v & (1u64 << i) != 0).map(|(_, n)| *n).collect()
}

/// Everything the process details pane shows.
#[derive(Clone, Debug, Default)]
pub struct Detail {
    /// Selected lines of /proc/PID/status (name, state, ids, memory, context switches).
    pub status: Vec<(String, String)>,
    /// The program file (the /proc/PID/exe link), or why it can't be read.
    pub exe: String,
    /// The working directory, or why it can't be read.
    pub cwd: String,
    /// The arguments.
    pub cmdline: Vec<String>,
    /// The control group (on cgroup v2, the single "0::/path" line).
    pub cgroup: String,
    /// The container that its control groups name, as "docker 3f2a91c04b7e"; None outside one.
    pub container: Option<String>,
    /// (kind, link target such as `net:[4026531840]`, differs from PID 1's).
    pub namespaces: Vec<(String, String, bool)>,
    /// The effective capabilities.
    pub caps_eff: Vec<&'static str>,
    /// It holds (nearly) every capability: a root process with nothing taken away.
    pub caps_full: bool,
    /// disabled, strict, or filter with the number of filters.
    pub seccomp: String,
    /// 1 when the process and its children can't gain privileges (setuid bits are ignored).
    pub no_new_privs: String,
    /// Open files other than sockets, with their targets (at most 200).
    pub fds: Vec<String>,
    /// How many file descriptors are open.
    pub fd_count: usize,
    /// Socket file descriptors, described.
    pub sockets: Vec<String>,
    /// Environment variable names only: values can hold passwords and tokens.
    pub env_names: Vec<String>,
    /// The OOM killer's score: higher is killed first.
    pub oom_score: String,
    /// Why something couldn't be read (another user's process without root).
    pub error: Option<String>,
}

/// A link's target, sanitized, or the error kind in parentheses ("(PermissionDenied)").
fn link(path: &str) -> String {
    fs::read_link(path).map(|p| sanitize(&p.to_string_lossy())).unwrap_or_else(|e| format!("({})", e.kind()))
}

/// The details of one process. `sockets` describes socket inodes (see
/// `socket_descriptions`). For other users' processes most of this needs root.
pub fn detail(pid: i32, sockets: &HashMap<u64, String>) -> Detail {
    let base = format!("/proc/{pid}");
    let Ok(status) = text(format!("{base}/status")) else {
        return Detail { error: Some("process has exited".into()), ..Default::default() };
    };
    let kv: Vec<(String, String)> = status
        .lines()
        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.to_string(), sanitize(v.trim()))))
        .collect();
    let get = |k: &str| kv.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
    let keep = ["Name", "State", "PPid", "Uid", "Gid", "Groups", "Threads", "VmRSS", "VmSize", "VmSwap", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"];
    let mut namespaces = Vec::new();
    // A namespace link that differs from PID 1's means the process has its own namespace of that
    // kind: a container or a sandbox.
    for ns in ["mnt", "pid", "net", "uts", "ipc", "user", "cgroup", "time"] {
        let mine = link(&format!("{base}/ns/{ns}"));
        let init = link(&format!("/proc/1/ns/{ns}"));
        if !mine.starts_with('(') {
            namespaces.push((ns.to_string(), mine.clone(), !init.starts_with('(') && mine != init));
        }
    }
    let mut fds = Vec::new();
    let mut socks = Vec::new();
    let mut fd_count = 0;
    let mut fd_error = None;
    match fs::read_dir(format!("{base}/fd")) {
        Ok(rd) => {
            let mut entries: Vec<_> = rd.flatten().collect();
            // In fd order; a socket is described by its inode, and at most 200 other fds are listed.
            entries.sort_by_key(|e| e.file_name().to_string_lossy().parse::<u64>().unwrap_or(0));
            fd_count = entries.len();
            for e in entries {
                let target = fs::read_link(e.path()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                let name = e.file_name().to_string_lossy().into_owned();
                if let Some(inode) = target.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse::<u64>().ok()) {
                    socks.push(format!("fd {name}: {}", sockets.get(&inode).cloned().unwrap_or_else(|| format!("socket inode {inode}"))));
                } else if fds.len() < 200 {
                    fds.push(format!("fd {name} -> {}", sanitize(&target)));
                }
            }
        }
        Err(e) => fd_error = Some(format!("open files: {} (root needed for other users' processes)", e.kind())),
    }
    // those that aren't among them: of a thread with files of its own, and of an io_uring
    let all = fds::sockets(Path::new("/proc"), pid as u32);
    let own: std::collections::HashSet<u64> = all.iter().filter(|s| s.task == 0 && !s.ring).map(|s| s.inode).collect();
    for s in all.iter().filter(|s| !own.contains(&s.inode)) {
        let thread = if s.task == 0 { String::new() } else { format!("thread {}, ", s.task) };
        socks.push(format!("{thread}{}fd {}: {}", if s.ring { "io_uring of " } else { "" }, s.fd, sockets.get(&s.inode).cloned().unwrap_or_else(|| format!("socket inode {}", s.inode))));
    }
    // a list cut at its limit ends in a line that says so, in the popup and in the exported report
    let cut_at = |max: usize, what: &str| format!("(cut here: only the first {} of its {what} is read)", crate::util::fmt_bytes(max as u64));
    let (env, env_cut) = strings(format!("{base}/environ"), ENV_MAX).unwrap_or_default();
    let env_names = env
        .split(|c| *c == 0)
        .filter_map(|kv| kv.split(|c| *c == b'=').next())
        .filter(|k| !k.is_empty())
        .map(|k| sanitize(&String::from_utf8_lossy(k)))
        .chain(env_cut.then(|| cut_at(ENV_MAX, "environment")))
        .collect();
    let (args, args_cut) = strings(format!("{base}/cmdline"), ARGS_MAX).unwrap_or_default();
    let caps = decode_caps(&get("CapEff"));
    let cgroup = text(format!("{base}/cgroup")).unwrap_or_default();
    // Seccomp: 0 disabled, 1 strict, 2 filter; Seccomp_filters counts the filters
    // (proc_pid_status(5)).
    let seccomp = match get("Seccomp").as_str() {
        "0" => "disabled".to_string(),
        "1" => "strict".to_string(),
        "2" => format!("filter ({} filters)", get("Seccomp_filters")),
        other => other.to_string(),
    };
    Detail {
        status: keep.iter().map(|k| (k.to_string(), get(k))).filter(|(_, v)| !v.is_empty()).collect(),
        exe: link(&format!("{base}/exe")),
        cwd: link(&format!("{base}/cwd")),
        cmdline: args.split(|c| *c == 0).filter(|s| !s.is_empty()).map(|s| sanitize(&String::from_utf8_lossy(s))).chain(args_cut.then(|| cut_at(ARGS_MAX, "arguments"))).collect(),
        cgroup: sanitize(cgroup.lines().last().unwrap_or("")),
        container: crate::sys::who::container_text(&cgroup),
        namespaces,
        caps_full: caps.len() >= 40,
        caps_eff: caps,
        seccomp,
        no_new_privs: get("NoNewPrivs"),
        fds,
        fd_count,
        sockets: socks,
        env_names,
        oom_score: read_trim(&format!("{base}/oom_score")),
        error: fd_error,
    }
}

// ---------------------------------------------------------------------------- sockets

/// One TCP or UDP socket from /proc/net.
#[derive(Clone, Debug)]
pub struct Sock {
    /// tcp, tcp6, udp or udp6.
    pub proto: &'static str,
    /// The local address:port (IPv6 in brackets).
    pub local: String,
    /// The remote address:port; all zeros for a listening or unconnected socket.
    pub remote: String,
    /// The TCP state as ss(8) names it; UNCONN or ESTAB for UDP.
    pub state: &'static str,
    /// The socket's inode, which links it to the process holding it ([`fds::sockets`]).
    pub inode: u64,
    /// The local port.
    pub port: u16,
}

/// An address as /proc/net prints it: the hex of each 32-bit word as it sits in memory. This
/// reverses the bytes of each word, which is right on a little-endian host (x86, ARM); on a
/// big-endian one the bytes come out the wrong way round. IPv4-mapped IPv6 shows as IPv4.
fn hex_ip(h: &str) -> String {
    let bytes: Vec<u8> = (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect();
    match bytes.len() {
        4 => format!("{}.{}.{}.{}", bytes[3], bytes[2], bytes[1], bytes[0]),
        16 => {
            // four little-endian 32-bit words
            let mut b = [0u8; 16];
            for w in 0..4 {
                for k in 0..4 {
                    b[w * 4 + k] = bytes[w * 4 + 3 - k];
                }
            }
            let ip = std::net::Ipv6Addr::from(b);
            match ip.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => ip.to_string(),
            }
        }
        _ => h.to_string(),
    }
}

/// "ADDR:PORT" in hex to a printable endpoint, and the port (printed as ordinary hex).
pub(crate) fn endpoint(s: &str, v6: bool) -> (String, u16) {
    let (ip, port) = s.split_once(':').unwrap_or((s, "0"));
    let port = u16::from_str_radix(port, 16).unwrap_or(0);
    let ip = hex_ip(ip);
    (if v6 && ip.contains(':') { format!("[{ip}]:{port}") } else { format!("{ip}:{port}") }, port)
}

/// The kernel's TCP state numbers (include/net/tcp_states.h) as ss(8) names them. For UDP, 07
/// (CLOSE) means unconnected and 01 connected.
fn tcp_state(code: &str, udp: bool) -> &'static str {
    match (code, udp) {
        ("07", true) => "UNCONN",
        ("01", true) => "ESTAB",
        ("01", _) => "ESTAB",
        ("02", _) => "SYN-SENT",
        ("03", _) => "SYN-RECV",
        ("04", _) => "FIN-WAIT-1",
        ("05", _) => "FIN-WAIT-2",
        ("06", _) => "TIME-WAIT",
        ("07", _) => "CLOSE",
        ("08", _) => "CLOSE-WAIT",
        ("09", _) => "LAST-ACK",
        ("0A", _) => "LISTEN",
        ("0B", _) => "CLOSING",
        _ => "?",
    }
}

/// Every TCP and UDP socket in this network namespace (what /proc/net shows the reader).
pub fn sockets() -> Vec<Sock> {
    let mut out = Vec::new();
    for (file, proto, v6, udp) in [
        ("/proc/net/tcp", "tcp", false, false),
        ("/proc/net/tcp6", "tcp6", true, false),
        ("/proc/net/udp", "udp", false, true),
        ("/proc/net/udp6", "udp6", true, true),
    ] {
        for line in read(file).lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let (local, port) = endpoint(f[1], v6);
            let (remote, _) = endpoint(f[2], v6);
            out.push(Sock {
                proto,
                local,
                remote,
                state: tcp_state(f[3], udp),
                inode: f[9].parse().unwrap_or(0),
                port,
            });
        }
    }
    out
}

/// socket inode -> "pid/name"; complete only when run as root. Also those that only a thread of a process has, and of `want` those that
/// only an io_uring has. The rings are asked when one of these has nobody else: there can be hundreds in each process of a server
/// (PostgreSQL 18 makes one for each connection it allows, and every process of it has them all), and the kernel writes out each.
pub fn socket_owners(want: impl IntoIterator<Item = u64>) -> HashMap<u64, String> {
    let (mut map, mut rings, proc) = (HashMap::new(), Vec::new(), Path::new("/proc"));
    let who = |pid: i32| format!("{pid}/{}", sanitize(text(format!("/proc/{pid}/comm")).unwrap_or_default().trim()));
    for pid in pids() {
        let (has, more) = fds::sockets_and_rings(proc, pid as u32);
        rings.extend(more.into_iter().map(|(task, fd)| (pid, task, fd)));
        if has.is_empty() {
            continue;
        }
        let who = who(pid);
        for s in has {
            // The first process seen keeps the socket: one shared across a fork lists under one of
            // them. systemd (PID 1) gives way, though: with socket activation it holds the listening
            // socket for the service it starts (ssh.socket for sshd), and the service says more.
            map.entry(s.inode).and_modify(|e: &mut String| if e.starts_with("1/") && pid != 1 { e.clone_from(&who) }).or_insert_with(|| who.clone());
        }
    }
    if !rings.is_empty() && want.into_iter().any(|i| i != 0 && !map.contains_key(&i)) {
        for (pid, task, fd) in rings {
            for i in fds::in_ring(&fds::at(proc, pid as u32, task, &format!("fdinfo/{fd}"))) {
                map.entry(i).or_insert_with(|| who(pid));
            }
        }
    }
    map
}

/// inode -> human description of the socket, for the process details pane.
pub fn socket_descriptions() -> HashMap<u64, String> {
    let mut m: HashMap<u64, String> = sockets().into_iter().map(|s| (s.inode, format!("{} {} {} -> {}", s.proto, s.state, s.local, s.remote))).collect();
    m.extend(unix_sockets(&read("/proc/net/unix")));
    m
}

/// /proc/net/unix: `Num RefCount Protocol Flags Type St Inode [Path]`, one line per socket.
pub fn unix_sockets(text: &str) -> HashMap<u64, String> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let inode = f.get(6)?.parse().ok()?;
            // Type: SOCK_STREAM 1, SOCK_DGRAM 2, SOCK_SEQPACKET 5.
            let kind = match *f.get(4)? {
                "0001" => "stream",
                "0002" => "dgram",
                "0005" => "seqpacket",
                _ => "socket",
            };
            let path = f.get(7).map(|p| sanitize(p)).unwrap_or_else(|| "(unnamed)".into());
            Some((inode, format!("unix {kind} {path}")))
        })
        .collect()
}

/// Parsers fed text as the kernel prints it.
#[cfg(test)]
mod tests {
    use super::*;

    /// A shell that has named itself `name` (printf's escapes) and waits: any program can (prctl(2)
    /// PR_SET_NAME), with any bytes. Killed when dropped.
    struct Named(std::process::Child);
    impl Named {
        fn new(name: &str) -> Named {
            Named::with(name, &[])
        }
        fn with(name: &str, args: &[String]) -> Named {
            use std::io::Read;
            let mut c = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("printf '{name}' > /proc/$$/comm; echo; read x"), "sh"])
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // the newline comes once it has its name
            c.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
            Named(c)
        }
        fn pid(&self) -> i32 {
            self.0.id() as i32
        }
    }
    impl Drop for Named {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A process whose name isn't UTF-8 (one it chose, or a long one the kernel cut inside a
    /// letter) is listed, shown and signalled like any other: it was in none of them.
    #[test]
    fn a_name_that_is_not_utf8_hides_nothing() {
        let c = Named::new("mal\\377");
        let pid = c.pid();
        let all = processes(&HashMap::new());
        let p = all.iter().find(|p| p.pid == pid).expect("in the process list");
        assert_eq!(p.comm, "mal\u{FFFD}");
        let d = detail(pid, &HashMap::new());
        assert!(d.error.is_none() && d.status.iter().any(|(k, v)| k == "Name" && v == "mal\u{FFFD}"), "{:?} {:?}", d.error, d.status);
        let s = crate::sys::proctree::sample(&[pid].into_iter().collect());
        assert_eq!(s.first().map(|s| (s.comm.as_str(), s.start)), Some(("mal\u{FFFD}", p.start_ticks)), "in the tree");
        assert!(crate::sys::proctree::raw(pid).iter().all(|(_, l)| !l.iter().any(|x| x.starts_with("can't read"))));
        assert!(crate::sys::sched::read(pid).is_ok(), "its priority");
        // and a signal reaches it: the check that the PID is still that process reads the same file
        let root = crate::fsys::Root(std::env::temp_dir().join(format!("ctrlpanel-named-{}", std::process::id())));
        let eng = crate::engine::Engine { root: root.clone(), dry_run: false };
        let r = eng.apply(&signal_plan(pid, &p.comm, p.start_ticks, libc::SIGTERM, "SIGTERM").unwrap());
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(r.is_ok(), "{r:?}");
    }

    /// A command name with spaces and parentheses doesn't shift the numbered fields.
    #[test]
    fn stat_with_spaces_and_parens_in_comm() {
        let line = "1234 (tmux: server (x)) S 1 1234 1234 0 -1 4194560 100 0 0 0 7 3 0 0 20 0 2 0 555 1000 77 18446744073709551615";
        let (comm, state, ppid, ticks, nice, threads, start, rss) = parse_stat(line).unwrap();
        assert_eq!((comm.as_str(), state, ppid, ticks, nice, threads, start, rss), ("tmux: server (x)", 'S', 1, 10, 0, 2, 555, 77));
    }

    /// A command line is as long as its process makes it, and every one is read each second: a
    /// long one is cut, and says so.
    #[test]
    fn a_huge_command_line_is_cut() {
        let c = Named::with("huge", &vec!["A".repeat(100_000); 10]);
        let pid = c.pid();
        let all = processes(&HashMap::new());
        let cmd = &all.iter().find(|p| p.pid == pid).unwrap().cmd;
        assert!(cmd.starts_with("/bin/sh -c ") && cmd.ends_with("AAA …") && cmd.len() < 40_000, "{} bytes", cmd.len());
        let s = crate::sys::proctree::sample(&[pid].into_iter().collect());
        assert_eq!(&s[0].cmd, cmd);
        let d = detail(pid, &HashMap::new());
        assert!(d.cmdline.iter().map(String::len).sum::<usize>() < 40_000 && d.cmdline.last().unwrap().contains("only the first 32.0 KiB"), "{:?}", d.cmdline.last().map(|l| l.len()));
        // one of ordinary length is whole
        let c = Named::with("short", &["x y".into()]);
        assert!(detail(c.pid(), &HashMap::new()).cmdline.ends_with(&["sh".into(), "x y".into()]));
    }

    /// The kernel's own mark, not a name or a PID, says what a kernel thread is.
    #[test]
    fn kernel_threads_by_their_flag() {
        assert!(is_kernel_thread("2 (kthreadd) S 0 0 0 0 -1 2129984 0 0"));
        assert!(!is_kernel_thread("2 (kthreadd) S 1 2 2 0 -1 4194560 0 0"));
        assert!(!is_kernel_thread("7 (a) S 0 0 0 0 -1 2129984) S 1 2 2 0 -1 4194560 0 0"));
    }

    /// IPv4, IPv6 and IPv4-mapped addresses, and state names for TCP and UDP.
    #[test]
    fn socket_addresses() {
        assert_eq!(endpoint("0100007F:0016", false), ("127.0.0.1:22".to_string(), 22));
        assert_eq!(endpoint("00000000000000000000000000000000:01BB", true).0, "[::]:443");
        assert_eq!(endpoint("0000000000000000FFFF00000100007F:0035", true).0, "127.0.0.1:53");
        assert_eq!(tcp_state("0A", false), "LISTEN");
        assert_eq!(tcp_state("07", true), "UNCONN");
    }

    /// Named and unnamed unix sockets.
    #[test]
    fn unix_socket_table() {
        let t = "Num       RefCount Protocol Flags    Type St Inode Path\n0000000000000000: 00000002 00000000 00010000 0001 01 18420 /run/systemd/journal/stdout\n0000000000000000: 00000003 00000000 00000000 0002 03 18422\n";
        let m = unix_sockets(t);
        assert_eq!(m.get(&18420).unwrap(), "unix stream /run/systemd/journal/stdout");
        assert_eq!(m.get(&18422).unwrap(), "unix dgram (unnamed)");
    }

    /// Capability masks: one bit, and all 41.
    #[test]
    fn caps() {
        assert_eq!(decode_caps("0000000000000400"), vec!["net_bind_service"]);
        assert_eq!(decode_caps("000001ffffffffff").len(), 41);
    }
}
