// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Troubleshooting: what is wrong with the machine right now, worst first, each with why it
//! matters and where to look next. Errors first, then saturation, then utilization, the order
//! Brendan Gregg's USE method and Netflix's "Linux Performance Analysis in 60,000 Milliseconds"
//! both give: errors and saturation are quick to interpret, utilization needs context.
//!
//! | Resource | Read from | Rule | Reference |
//! |---|---|---|---|
//! | CPU | /proc/stat (procs_running, per-CPU user/system/irq/softirq/steal), /proc/pressure/cpu | runnable > CPUs is saturation; system+irq+softirq > 20%; steal > 10%; cpu some avg10 > 40% | Netflix 60 s; proc_stat(5); psi.rst |
//! | Memory | /proc/pressure/memory, /proc/vmstat (pswpin, pswpout, pgmajfault, oom_kill), /proc/meminfo | memory full avg10 ≥ 60% is systemd-oomd's default kill point; any swapping means memory is short; OOM kills | psi.rst; oomd.conf(5); proc_vmstat(5); proc_meminfo(5) |
//! | Filesystems | statvfs of every mounted disk file system; /proc/self/mounts vs /etc/fstab | > 90% space or inodes; a file system remounted read-only | statvfs(3); ext4 errors=remount-ro |
//! | Disks | /proc/diskstats fields 1, 4, 5, 8, 10, 11; /proc/pressure/io; the kernel log | %util > 60% or queue > 1; io full avg10 > 10%; "I/O error", "blocked for more than" | iostats.rst; Netflix 60 s; kernel/hung_task.c |
//! | Network | /proc/net/dev errs, drop; /proc/net/snmp Tcp RetransSegs, Udp RcvbufErrors; /proc/net/netstat ListenOverflows; conntrack count/max | errors rising; retransmits > 1% of segments sent; listen queue overflows; conntrack > 80% | Gregg's Linux USE checklist; snmp_counter.rst; nf_conntrack-sysctl.rst |
//! | Processes | /proc/sys/fs/file-nr; /proc/PID/fd against "Max open files"; threads against pid_max and threads-max; zombies | > 80% of a limit | Gregg's checklist; sysctl/kernel.rst |
//! | Services | `systemctl --failed`, Result=; cgroup v2 memory.events oom_kill, pids.events max, cpu.stat nr_throttled | a failed unit; a unit's OOM kill; fork refused by TasksMax=; CPU throttled > 10% of periods | org.freedesktop.systemd1(5); cgroup-v2.rst |
//! | Btrfs | /sys/fs/btrfs/UUID (allocation, devinfo/*/error_stats, missing) | a device missing or failing (read, write, flush errors), corrupted blocks, uncorrectable scrub errors; metadata or data nearly full with little unallocated | btrfs-device(8); btrfs-progs troubleshooting index (ENOSPC) |
//! | Software RAID | /proc/mdstat and /sys/block/md*/md (degraded, sync_action, dev-*/state) | an array degraded, inactive or with a failed member; one rebuilding | md.rst |
//! | Kernel, hardware | /sys/kernel/oops_count, taint D L M W, EDAC ce_count/ue_count, HardwareCorrupted, /sys/fs/pstore, soft/hard lockup messages | any | tainted-kernels.rst; sysfs-devices-edac; pstore ABI |
//! | Time | adjtimex(2): TIME_ERROR means not synchronized | after 15 minutes up | adjtimex(2) |
//! | Temperatures | hwmon tempN_input against tempN_max, crit, emergency; thermal zone trip points (hw.rs reads each driver's limits as it documents them) | at or over the hot limit (the hardware throttles) is a warning; at or over critical (it shuts down, or the kernel powers off) is critical | hwmon sysfs-interface.rst; sysfs-class-thermal ABI |
//!
//! Thresholds that no source gives are rules of thumb, and say so in the finding. Inside a
//! container /proc shows much of the host (memory, CPU, pressure), and the kernel's checks
//! belong to the host; they are left out there.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::security::Ctx;

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Sev {
    /// Breaking something now (an OOM kill, a full file system, I/O errors).
    Critical,
    /// Hurting, or about to.
    Warn,
    /// Worth knowing (since boot, or a setting).
    Info,
}

impl Sev {
    /// The label in the panel and the command line.
    pub fn label(self) -> &'static str {
        match self {
            Sev::Critical => "CRITICAL",
            Sev::Warn => "warn",
            Sev::Info => "info",
        }
    }
}

/// Where to look next: a section and its tab (views::all's order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Goto {
    pub section: usize,
    pub tab: usize,
    /// The place, in words.
    pub label: &'static str,
}

/// The sections findings point at (views::all's order and each view's tabs).
pub mod goto {
    use super::Goto;
    pub const PROCESSES: Goto = Goto { section: 1, tab: 0, label: "Processes" };
    pub const PROC_DISKIO: Goto = Goto { section: 1, tab: 2, label: "Processes › Disk I/O" };
    pub const SERVICES: Goto = Goto { section: 2, tab: 0, label: "Services" };
    pub const JOURNAL: Goto = Goto { section: 4, tab: 4, label: "Logs › Journal (K: kernel)" };
    pub const CRASHES: Goto = Goto { section: 4, tab: 5, label: "Logs › Crashes" };
    pub const INTERFACES: Goto = Goto { section: 5, tab: 0, label: "Network › Interfaces" };
    pub const LISTENING: Goto = Goto { section: 5, tab: 1, label: "Network › Listening" };
    pub const CONNECTIONS: Goto = Goto { section: 5, tab: 2, label: "Network › Connections" };
    pub const MOUNTS: Goto = Goto { section: 6, tab: 0, label: "Storage › Mounts" };
    pub const DISK_USAGE: Goto = Goto { section: 6, tab: 2, label: "Storage › Disk usage" };
    pub const DISK_HEALTH: Goto = Goto { section: 6, tab: 6, label: "Storage › Disk health (SMART)" };
    pub const RAID: Goto = Goto { section: 6, tab: 8, label: "Storage › RAID" };
    pub const BTRFS: Goto = Goto { section: 6, tab: 9, label: "Storage › Btrfs" };
    pub const BACKUPS: Goto = Goto { section: 6, tab: 10, label: "Storage › Backups" };
    pub const KERNEL: Goto = Goto { section: 10, tab: 0, label: "Kernel › Overview" };
    pub const HARDWARE: Goto = Goto { section: 10, tab: 7, label: "Kernel › Hardware" };
    pub const SUGGESTIONS: Goto = Goto { section: 12, tab: 1, label: "Tuning › Suggestions" };
    pub const DASHBOARD: Goto = Goto { section: 0, tab: 0, label: "Dashboard (s: time sync)" };
    pub const TEMPS: Goto = Goto { section: 0, tab: 0, label: "Dashboard (c: temperatures)" };
}

/// One finding.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub sev: Sev,
    /// CPU, Memory, Filesystems, Disks, Network, Processes, Services, Kernel, Time, Hardware.
    pub resource: &'static str,
    /// What was found, with the numbers.
    pub what: String,
    /// Why it matters.
    pub why: String,
    /// Where to look next.
    pub next: Goto,
}

/// A finding; text fields are sanitized (they can quote unit names, mount points, log lines).
fn f(sev: Sev, resource: &'static str, what: impl AsRef<str>, why: impl AsRef<str>, next: Goto) -> Finding {
    Finding { sev, resource, what: crate::util::sanitize(what.as_ref()), why: crate::util::sanitize(why.as_ref()), next }
}

/// One row of the USE grid: a resource's utilization, saturation and errors, in words, each with
/// how bad it is (None: not measured here).
#[derive(Clone, Debug, Serialize)]
pub struct UseRow {
    pub resource: &'static str,
    pub utilization: (String, Option<Sev>),
    pub saturation: (String, Option<Sev>),
    pub errors: (String, Option<Sev>),
}

/// A troubleshooting run.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    /// Worst first.
    pub findings: Vec<Finding>,
    /// The USE grid from the sample.
    pub grid: Vec<UseRow>,
    /// How long the counters were sampled, in seconds.
    pub sampled: f64,
    /// What couldn't be checked here, and why.
    pub skipped: Vec<String>,
}

// ------------------------------------------------------------------------------- parsers

/// A PSI file (psi.rst): "some avg10=.. avg60=.. avg300=.. total=.." and "full ...": (some avg10,
/// some avg60, full avg10), with full absent for cpu before 5.13.
pub fn parse_psi(text: &str) -> Option<(f64, f64, Option<f64>)> {
    let val = |line: &str, key: &str| line.split_whitespace().find_map(|w| w.strip_prefix(key)).and_then(|v| v.parse::<f64>().ok());
    let some = text.lines().find(|l| l.starts_with("some "))?;
    let full = text.lines().find(|l| l.starts_with("full ")).and_then(|l| val(l, "avg10="));
    Some((val(some, "avg10=")?, val(some, "avg60=").unwrap_or(0.0), full))
}

/// "key value" lines (/proc/vmstat) or "Key: value kB" lines (/proc/meminfo) into a map.
pub fn parse_kv(text: &str) -> HashMap<String, u64> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let k = w.next()?.trim_end_matches(':').to_string();
            Some((k, w.next()?.parse().ok()?))
        })
        .collect()
}

/// /proc/net/snmp and /proc/net/netstat: pairs of a header line and a value line per protocol
/// ("Tcp: RtoAlgorithm ..." / "Tcp: 1 ..."), as "Tcp.RetransSegs" -> value.
pub fn parse_snmp(text: &str) -> HashMap<String, u64> {
    let mut m = HashMap::new();
    let lines: Vec<&str> = text.lines().collect();
    for pair in lines.chunks(2) {
        let [h, v] = pair else { continue };
        let (Some((p, keys)), Some((p2, vals))) = (h.split_once(':'), v.split_once(':')) else { continue };
        if p != p2 {
            continue;
        }
        for (k, val) in keys.split_whitespace().zip(vals.split_whitespace()) {
            if let Ok(n) = val.parse::<i64>() {
                m.insert(format!("{p}.{k}"), n.max(0) as u64);
            }
        }
    }
    m
}

/// /proc/net/dev: interface -> (rx errs, rx drop, tx errs, tx drop).
pub fn parse_netdev(text: &str) -> BTreeMap<String, [u64; 4]> {
    text.lines()
        .skip(2)
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let v: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            // rx: bytes packets errs drop fifo frame compressed multicast; tx: bytes packets errs drop ...
            (v.len() >= 12).then(|| (name.trim().to_string(), [v[2], v[3], v[10], v[11]]))
        })
        .collect()
}

/// /proc/diskstats of whole disks: name -> fields 1-11 (reads, reads merged, sectors read, ms
/// reading, writes, writes merged, sectors written, ms writing, in flight, ms doing I/O, weighted
/// ms), per iostats.rst. Partitions, loop, ram, zram and device-mapper devices are left out.
pub fn parse_diskstats(text: &str) -> BTreeMap<String, [u64; 11]> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let name = *w.get(2)?;
            let whole = (name.starts_with("sd") || name.starts_with("vd") || name.starts_with("xvd") || name.starts_with("hd")) && !name.ends_with(|c: char| c.is_ascii_digit())
                || (name.starts_with("nvme") || name.starts_with("mmcblk")) && !name.contains('p');
            if !whole {
                return None;
            }
            let mut a = [0u64; 11];
            for (i, x) in w.iter().skip(3).take(11).enumerate() {
                a[i] = x.parse().ok()?;
            }
            Some((name.to_string(), a))
        })
        .collect()
}

/// /proc/stat CPU lines: (the total line, each cpuN line), as user, nice, system, idle, iowait,
/// irq, softirq, steal (proc_stat(5)); and procs_running.
pub fn parse_stat(text: &str) -> (Vec<[u64; 8]>, u64) {
    let mut cpus = Vec::new();
    let mut running = 0;
    for l in text.lines() {
        if l.starts_with("cpu") {
            let v: Vec<u64> = l.split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
            let mut a = [0u64; 8];
            for (i, x) in v.iter().enumerate() {
                a[i] = *x;
            }
            cpus.push(a);
        } else if let Some(r) = l.strip_prefix("procs_running ") {
            running = r.trim().parse().unwrap_or(0);
        }
    }
    (cpus, running)
}

// ------------------------------------------------------------------------------- the sample

/// Counters read at one moment, for rates between two.
#[derive(Clone, Debug, Default)]
pub struct Snap {
    pub cpus: Vec<[u64; 8]>,
    pub running: Vec<u64>,
    pub vmstat: HashMap<String, u64>,
    pub disks: BTreeMap<String, [u64; 11]>,
    pub net: BTreeMap<String, [u64; 4]>,
    pub snmp: HashMap<String, u64>,
    /// cgroup v2 services: unit -> (nr_periods, nr_throttled).
    pub throttle: BTreeMap<String, (u64, u64)>,
}

/// The services' cgroups (cgroup v2: /sys/fs/cgroup/system.slice/*.service).
fn unit_cgroups(ctx: &Ctx) -> Vec<(String, String)> {
    let base = "/sys/fs/cgroup/system.slice";
    ctx.list(base).into_iter().filter(|n| n.ends_with(".service")).map(|n| (n.clone(), format!("{base}/{n}"))).collect()
}

/// Read the counters now.
pub fn snap(ctx: &Ctx) -> Snap {
    let r = |p: &str| ctx.root.read_string(p).unwrap_or_default();
    let (cpus, running) = parse_stat(&r("/proc/stat"));
    let mut snmp = parse_snmp(&r("/proc/net/snmp"));
    snmp.extend(parse_snmp(&r("/proc/net/netstat")));
    let mut throttle = BTreeMap::new();
    for (unit, dir) in unit_cgroups(ctx) {
        let st = parse_kv(&r(&format!("{dir}/cpu.stat")));
        if let (Some(p), Some(t)) = (st.get("nr_periods"), st.get("nr_throttled")) {
            throttle.insert(unit, (*p, *t));
        }
    }
    Snap { cpus, running: vec![running], vmstat: parse_kv(&r("/proc/vmstat")), disks: parse_diskstats(&r("/proc/diskstats")), net: parse_netdev(&r("/proc/net/dev")), snmp, throttle }
}

/// The rates between two snapshots `secs` apart, as findings and the USE grid's cells.
pub fn rates(a: &Snap, b: &Snap, secs: f64, zram_swap: bool) -> (Vec<Finding>, Vec<UseRow>) {
    let mut out = Vec::new();
    let secs = secs.max(0.1);
    let d = |x: u64, y: u64| y.saturating_sub(x);
    // CPU: the total line first, then each CPU
    let ncpu = b.cpus.len().saturating_sub(1).max(1);
    let share = |i: usize| -> Option<[f64; 8]> {
        let (x, y) = (a.cpus.get(i)?, b.cpus.get(i)?);
        let dv: Vec<u64> = (0..8).map(|k| d(x[k], y[k])).collect();
        let tot = dv.iter().sum::<u64>().max(1) as f64;
        let mut s = [0.0; 8];
        for k in 0..8 {
            s[k] = dv[k] as f64 * 100.0 / tot;
        }
        Some(s)
    };
    let (mut cpu_u, mut cpu_s, mut cpu_e) = (("?".to_string(), None), ("?".to_string(), None), ("-".to_string(), None));
    if let Some(t) = share(0) {
        let busy = 100.0 - t[3] - t[4];
        let kernel = t[2] + t[5] + t[6];
        let runq = b.running.iter().chain(&a.running).copied().max().unwrap_or(0) as f64;
        cpu_u = (format!("{busy:.0}% busy ({kernel:.0}% kernel)"), (busy > 90.0).then_some(Sev::Warn));
        cpu_s = (format!("{runq:.0} runnable / {ncpu} CPUs"), (runq > ncpu as f64).then_some(Sev::Warn));
        if runq > 2.0 * ncpu as f64 && busy > 80.0 {
            out.push(f(Sev::Warn, "CPU", format!("{runq:.0} tasks waiting to run on {ncpu} CPUs, {busy:.0}% busy"), "More runnable tasks than CPUs is CPU saturation: everything waits its turn (Netflix: vmstat r > CPU count).", goto::PROCESSES));
        }
        if kernel > 20.0 {
            out.push(f(Sev::Warn, "CPU", format!("{kernel:.0}% of CPU time in the kernel (system {:.0}%, irq {:.0}%, softirq {:.0}%)", t[2], t[5], t[6]), "Kernel time over 20% is worth a look: heavy I/O, interrupts from a busy NIC, or a syscall-bound program (Netflix's 60-second checklist).", goto::PROCESSES));
        }
        if t[7] > 10.0 {
            cpu_e = (format!("{:.0}% steal", t[7]), Some(Sev::Warn));
            out.push(f(Sev::Warn, "CPU", format!("{:.0}% of CPU time stolen by the hypervisor", t[7]), "The host gives this VM less CPU than it asks for: nothing inside the guest fixes it; ask the provider, or move to less contended hosts (proc_stat(5) steal). Rule of thumb: over 10%.", goto::KERNEL));
        }
        // one hot core while the machine idles: a single-threaded program
        let hot = (1..=ncpu).filter_map(|i| share(i).map(|s| (i - 1, 100.0 - s[3] - s[4]))).find(|(_, u)| *u > 95.0);
        if let Some((cpu, u)) = hot
            && busy < 50.0
            && ncpu > 1
        {
            out.push(f(Sev::Info, "CPU", format!("CPU {cpu} is {u:.0}% busy while the machine is {busy:.0}% busy"), "A single hot CPU points at a single-threaded program at its limit (Netflix); adding CPUs won't help it.", goto::PROCESSES));
        }
    }
    // memory: swapping and major faults
    let vm = |k: &str| d(*a.vmstat.get(k).unwrap_or(&0), *b.vmstat.get(k).unwrap_or(&0)) as f64 / secs;
    let (si, so, majf) = (vm("pswpin"), vm("pswpout"), vm("pgmajfault"));
    let mem_s = (format!("{:.0} pages/s swapped, {majf:.0} major faults/s", si + so), (si + so > 0.0).then_some(if zram_swap { Sev::Info } else { Sev::Warn }));
    if si + so > 0.0 {
        let why = if zram_swap { "Swapping to compressed RAM (zram) is cheap and normal under load; on disk swap it would mean memory is short." } else { "Any swapping means memory is short: programs wait on the disk for their own memory (Netflix: si/so non-zero)." };
        out.push(f(if zram_swap { Sev::Info } else { Sev::Warn }, "Memory", format!("swapping now: {si:.0} pages/s in, {so:.0} pages/s out"), why, goto::PROCESSES));
    }
    let oom = d(*a.vmstat.get("oom_kill").unwrap_or(&0), *b.vmstat.get("oom_kill").unwrap_or(&0));
    let mem_e = (format!("{} OOM kills since boot", b.vmstat.get("oom_kill").copied().unwrap_or(0)), (b.vmstat.get("oom_kill").copied().unwrap_or(0) > 0).then_some(Sev::Warn));
    if oom > 0 {
        out.push(f(Sev::Critical, "Memory", format!("{oom} OOM kill(s) during the sample"), "The kernel is killing programs to free memory right now.", goto::JOURNAL));
    }
    // disks
    let mut disk_rows = Vec::new();
    for (name, y) in &b.disks {
        let Some(x) = a.disks.get(name) else { continue };
        let ios = d(x[0], y[0]) + d(x[4], y[4]);
        let util = d(x[9], y[9]) as f64 / (secs * 10.0);
        let queue = d(x[10], y[10]) as f64 / (secs * 1000.0);
        let await_ms = if ios > 0 { (d(x[3], y[3]) + d(x[7], y[7])) as f64 / ios as f64 } else { 0.0 };
        disk_rows.push((name.clone(), util, queue, await_ms));
        if util > 60.0 || queue > 1.0 {
            out.push(f(if util > 90.0 && queue > 1.0 { Sev::Critical } else { Sev::Warn }, "Disks", format!("{name}: {util:.0}% busy, {queue:.1} requests queued, {await_ms:.1} ms per request"), "Over 60% busy tends to slow everything that touches the disk, a queue above 1 is saturation (Netflix, iostat). On NVMe, RAID and cloud volumes %util overstates it: trust the queue and the latency.", goto::PROC_DISKIO));
        }
    }
    let disk_u = disk_rows.iter().map(|r| r.1).fold(0.0, f64::max);
    let disk_q = disk_rows.iter().map(|r| r.2).fold(0.0, f64::max);
    // network
    let mut net_err = 0u64;
    for (name, y) in &b.net {
        let Some(x) = a.net.get(name) else { continue };
        let (errs, drops) = (d(x[0], y[0]) + d(x[2], y[2]), d(x[1], y[1]) + d(x[3], y[3]));
        net_err += errs;
        if errs > 0 {
            out.push(f(Sev::Warn, "Network", format!("{name}: {errs} packet errors during the sample"), "Interface errors are faults: a bad cable or port, a duplex mismatch, a driver problem (Gregg's Linux USE checklist).", goto::INTERFACES));
        } else if drops > 0 {
            out.push(f(Sev::Info, "Network", format!("{name}: {drops} packets dropped during the sample"), "Drops are saturation: a full receive ring or backlog, or packets nothing wanted (unknown protocols count too).", goto::INTERFACES));
        }
    }
    let s = |k: &str| d(*a.snmp.get(k).unwrap_or(&0), *b.snmp.get(k).unwrap_or(&0));
    let (retr, sent) = (s("Tcp.RetransSegs"), s("Tcp.OutSegs"));
    let retr_pct = if sent > 0 { retr as f64 * 100.0 / sent as f64 } else { 0.0 };
    if sent > 100 && retr_pct > 1.0 {
        out.push(f(Sev::Warn, "Network", format!("{retr_pct:.1}% of TCP segments retransmitted ({retr} of {sent})"), "Retransmits are a sign of a network or server issue: loss on the path, or a peer that can't keep up (Netflix). Rule of thumb: over 1%.", goto::CONNECTIONS));
    }
    // every overflow counts as a drop too (snmp_counter.rst); a drop can have other reasons
    let over = s("TcpExt.ListenOverflows");
    let lo = over.max(s("TcpExt.ListenDrops"));
    if over > 0 {
        out.push(f(Sev::Warn, "Network", format!("{over} connections dropped at a full listen queue during the sample"), "A server isn't accepting connections as fast as they arrive: clients time out or retry (snmp_counter.rst, ListenOverflows). Look at which listener: its backlog, or the program itself.", goto::LISTENING));
    }
    if lo > over {
        out.push(f(Sev::Warn, "Network", format!("{} connections dropped for another reason than a full listen queue during the sample", lo - over), "The kernel refused them at a listening socket, for want of memory say (snmp_counter.rst, ListenDrops).", goto::LISTENING));
    }
    // InErrors counts them too, and packets with a bad checksum (net/ipv4/udp.c)
    let udp = s("Udp.RcvbufErrors");
    if udp > 0 {
        out.push(f(Sev::Warn, "Network", format!("{udp} UDP packets lost at a full receive buffer"), "A UDP server (DNS, syslog, metrics) isn't reading fast enough, or its buffer is small: those packets are gone.", goto::LISTENING));
    }
    let bad = s("Udp.InErrors").saturating_sub(udp);
    if bad > 0 {
        out.push(f(Sev::Warn, "Network", format!("{bad} UDP packets dropped with errors"), "They arrived damaged (a bad checksum), or the kernel had no memory for them: look at the interface's own errors, and at the path they came by.", goto::INTERFACES));
    }
    // services throttled by CPUQuota=
    for (unit, (p2, t2)) in &b.throttle {
        let Some((p1, t1)) = a.throttle.get(unit) else { continue };
        let (dp, dt) = (d(*p1, *p2), d(*t1, *t2));
        if dp >= 5 && dt * 10 > dp {
            out.push(f(Sev::Warn, "Services", format!("{unit}: throttled in {dt} of {dp} CPU periods"), "Its CPUQuota= (cpu.max) stops it for the rest of each period: it runs slow while the machine may be idle (cgroup-v2.rst cpu.stat). Rule of thumb: over 10% of periods.", goto::SERVICES));
        }
    }
    let grid = vec![
        UseRow { resource: "CPU", utilization: cpu_u, saturation: cpu_s, errors: cpu_e },
        UseRow { resource: "Memory", utilization: ("-".into(), None), saturation: mem_s, errors: mem_e },
        UseRow { resource: "Disks", utilization: (format!("busiest {disk_u:.0}%"), (disk_u > 60.0).then_some(Sev::Warn)), saturation: (format!("queue {disk_q:.1}"), (disk_q > 1.0).then_some(Sev::Warn)), errors: ("-".into(), None) },
        UseRow { resource: "Network", utilization: ("see Network › Traffic".into(), None), saturation: (format!("{lo} listen drops, {retr_pct:.1}% retransmits"), (lo > 0 || retr_pct > 1.0).then_some(Sev::Warn)), errors: (format!("{net_err} interface errors"), (net_err > 0).then_some(Sev::Warn)) },
    ];
    (out, grid)
}

// ------------------------------------------------------------------------------- instant checks

/// Pressure (PSI): memory, io and cpu, from /proc/pressure; missing PSI is itself a finding.
pub fn pressure(ctx: &Ctx) -> (Vec<Finding>, Option<UseRow>) {
    let r = |k: &str| ctx.root.read_string(&format!("/proc/pressure/{k}")).as_deref().and_then(parse_psi);
    let (Some(mem), Some(io)) = (r("memory"), r("io")) else {
        let why = "Pressure stall information (PSI) says how much time tasks wait for CPU, memory and I/O; this kernel has it off. On RHEL 8 and later it is built in but off by default: the psi=1 kernel parameter (Startup › Boot) turns it on at a cost Red Hat puts under 1%.";
        // the grid keeps its Pressure row, saying why there is nothing in it
        let row = UseRow { resource: "Pressure", utilization: ("-".into(), None), saturation: ("off in this kernel (psi=1 turns it on)".into(), None), errors: ("-".into(), None) };
        return (vec![f(Sev::Info, "Kernel", "no /proc/pressure: PSI is off", why, goto::KERNEL)], Some(row));
    };
    let cpu = r("cpu");
    let mut v = Vec::new();
    if let Some(full) = mem.2 {
        if full >= 60.0 {
            v.push(f(Sev::Critical, "Memory", format!("every task stalled on memory {full:.0}% of the last 10 s (memory full avg10)"), "The machine is thrashing: systemd-oomd's default is to kill at 60% for 30 s (oomd.conf DefaultMemoryPressureLimit).", goto::PROCESSES));
        } else if full > 10.0 {
            v.push(f(Sev::Warn, "Memory", format!("every task stalled on memory {full:.0}% of the last 10 s (memory full avg10)"), "Productive work stops while memory is reclaimed (psi.rst \"full\"). Rule of thumb: over 10%.", goto::PROCESSES));
        }
    }
    if mem.0 > 10.0 && v.is_empty() {
        v.push(f(Sev::Warn, "Memory", format!("some task stalled on memory {:.0}% of the last 10 s (memory some avg10)", mem.0), "Programs wait for memory to be reclaimed or swapped in. Rule of thumb: over 10%.", goto::PROCESSES));
    }
    if let Some(full) = io.2
        && full > 10.0
    {
        v.push(f(if full > 40.0 { Sev::Critical } else { Sev::Warn }, "Disks", format!("every task stalled on I/O {full:.0}% of the last 10 s (io full avg10)"), "Nothing runs while the storage answers: a slow or failing disk, a saturated volume or a hung NFS server (psi.rst). Rule of thumb: over 10%.", goto::PROC_DISKIO));
    }
    if let Some(c) = cpu
        && c.0 > 40.0
    {
        v.push(f(if c.0 > 80.0 { Sev::Critical } else { Sev::Warn }, "CPU", format!("some task waited for a CPU {:.0}% of the last 10 s (cpu some avg10)", c.0), "Runnable tasks wait for CPU time: the machine needs fewer jobs or more CPUs. Rule of thumb: over 40%.", goto::PROCESSES));
    }
    let row = UseRow {
        resource: "Pressure",
        utilization: ("-".into(), None),
        saturation: (format!("cpu {:.0}% · memory {:.0}% · io {:.0}% (some avg10)", cpu.map_or(0.0, |c| c.0), mem.0, io.0), v.first().map(|x| x.sev)),
        errors: ("-".into(), None),
    };
    (v, Some(row))
}

/// Memory: OOM kills since boot, little memory available, swap nearly full.
pub fn memory(ctx: &Ctx) -> Vec<Finding> {
    let mut v = Vec::new();
    let vm = parse_kv(&ctx.root.read_string("/proc/vmstat").unwrap_or_default());
    if let Some(n) = vm.get("oom_kill").filter(|n| **n > 0) {
        v.push(f(Sev::Warn, "Memory", format!("{n} process(es) killed by the OOM killer since boot"), "The kernel ran out of memory and killed programs; the kernel log names them (\"Killed process\").", goto::JOURNAL));
    }
    let mi = parse_kv(&ctx.root.read_string("/proc/meminfo").unwrap_or_default());
    if let (Some(total), Some(avail)) = (mi.get("MemTotal"), mi.get("MemAvailable"))
        && *total > 0
    {
        let pct = *avail as f64 * 100.0 / *total as f64;
        if pct < 10.0 {
            v.push(f(if pct < 5.0 { Sev::Critical } else { Sev::Warn }, "Memory", format!("{pct:.0}% of memory available ({} MiB of {} MiB)", avail / 1024, total / 1024), "MemAvailable estimates what can be used without swapping (proc_meminfo(5)); below 10% the next burst swaps or triggers the OOM killer.", goto::PROCESSES));
        }
    }
    if let (Some(st), Some(sf)) = (mi.get("SwapTotal"), mi.get("SwapFree"))
        && *st > 0
    {
        let used = (st - sf.min(st)) as f64 * 100.0 / *st as f64;
        if used > 90.0 {
            v.push(f(Sev::Warn, "Memory", format!("swap {used:.0}% used"), "Above 90% (systemd-oomd's SwapUsedLimit default) the next shortage has nowhere to go.", goto::PROCESSES));
        }
    }
    if let Some(hc) = mi.get("HardwareCorrupted").filter(|n| **n > 0) {
        v.push(f(Sev::Critical, "Kernel", format!("{hc} kB of memory taken offline as corrupted"), "The kernel retired memory pages after hardware errors (proc_meminfo(5) HardwareCorrupted): a DIMM is failing.", goto::HARDWARE));
    }
    v
}

/// The file system types worth a space check.
const DISK_FS: [&str; 11] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "zfs", "jfs", "reiserfs", "bcachefs"];

/// /proc/self/mounts: (device, mount point, type, read-only), for disk file systems.
pub fn disk_mounts(mounts: &str) -> Vec<(String, String, String, bool)> {
    let mut seen = std::collections::BTreeSet::new();
    mounts
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let (dev, mp, ty, opts) = (*w.first()?, *w.get(1)?, *w.get(2)?, *w.get(3)?);
            (DISK_FS.contains(&ty) && seen.insert(mp.to_string())).then(|| (dev.to_string(), mp.replace("\\040", " "), ty.to_string(), opts.split(',').any(|o| o == "ro")))
        })
        .collect()
}

/// /etc/fstab's mount points, each with whether it asks for read-only.
pub fn fstab_mounts(fstab: &str) -> HashMap<String, bool> {
    fstab
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() >= 4).then(|| (w[1].replace("\\040", " "), w[3].split(',').any(|o| o == "ro")))
        })
        .collect()
}

/// Whether the kernel log says it remounted this device read-only ("EXT4-fs (sda1):
/// Remounting filesystem read-only", fs/ext4/super.c; XFS shuts the file system down instead:
/// "Filesystem has been shut down", fs/xfs).
pub fn remounted_ro(log: &str, dev: &str) -> bool {
    let name = dev.rsplit('/').next().unwrap_or(dev);
    !name.is_empty() && log.lines().any(|l| l.contains(&format!("({name})")) && (l.contains("Remounting filesystem read-only") || l.contains("shut down")))
}

/// Space and inodes of every writable disk file system, and file systems the kernel made
/// read-only: read-only where /etc/fstab mounts it read-write, or where the kernel log says it
/// remounted it (a read-only mount nothing asked to be writable, such as an image, is fine).
pub fn filesystems(ctx: &Ctx, log: &str) -> Vec<Finding> {
    let mut v = Vec::new();
    let mounts = disk_mounts(&ctx.root.read_string("/proc/self/mounts").unwrap_or_default());
    let fstab = fstab_mounts(&ctx.file("/etc/fstab").unwrap_or_default());
    for (dev, mp, ty, ro) in &mounts {
        if *ro {
            if fstab.get(mp) == Some(&false) || remounted_ro(log, dev) {
                v.push(f(Sev::Critical, "Filesystems", format!("{mp} ({dev}, {ty}) is read-only, and /etc/fstab mounts it read-write"), "The kernel remounts a file system read-only after errors (ext4 errors=remount-ro): writes fail until it is checked. The kernel log says why.", goto::JOURNAL));
            }
            // nothing writes to a read-only file system: its space doesn't matter
            continue;
        }
        let Some((blocks, bavail, files, ffree)) = statvfs(&ctx.root.p(mp)) else { continue };
        if blocks > 0 {
            let used = 100.0 - bavail as f64 * 100.0 / blocks as f64;
            if used > 90.0 {
                v.push(f(if used > 97.0 { Sev::Critical } else { Sev::Warn }, "Filesystems", format!("{mp} is {used:.0}% full ({dev})"), "Writes fail with \"No space left on device\" when it fills; databases and logs stop first. Rule of thumb: over 90%.", goto::DISK_USAGE));
            }
        }
        // statvfs: f_files is 0 where the file system has no fixed inode table (btrfs)
        if files > 0 {
            let used = 100.0 - ffree as f64 * 100.0 / files as f64;
            if used > 90.0 {
                v.push(f(if used > 97.0 { Sev::Critical } else { Sev::Warn }, "Filesystems", format!("{mp}: {used:.0}% of inodes used ({dev})"), "With no inodes left, creating a file fails with \"No space left\" while space remains: usually millions of small files (a cache, a mail queue, sessions).", goto::MOUNTS));
            }
        }
    }
    v
}

/// Software RAID: an array degraded, inactive or with a failed member is critical (one more
/// failed disk loses data); one rebuilding or resyncing has no redundancy until it finishes.
pub fn raid(ctx: &Ctx) -> Vec<Finding> {
    let mut v = Vec::new();
    for a in crate::sys::mdraid::read(ctx).arrays {
        let failed: Vec<&str> = a.members.iter().filter(|m| m.role() == "faulty").map(|m| m.name.as_str()).collect();
        if a.trouble() {
            let what = format!("{} ({}) is {}{}", a.name, a.level, a.health(), if failed.is_empty() { String::new() } else { format!(": {} failed", failed.join(", ")) });
            v.push(f(Sev::Critical, "Disks", what, "It runs on what is left: one more failed disk and its data is gone. Replace the failed disk: take it out (x) and add a new one (a).", goto::RAID));
        } else if matches!(a.action.as_str(), "resync" | "recover" | "reshape") {
            v.push(f(Sev::Warn, "Disks", format!("{} ({}) is {}", a.name, a.level, a.health()), "Until it finishes the array has no redundancy, and its I/O competes with everything else (the kernel's limits: /proc/sys/dev/raid/speed_limit_min and _max).", goto::RAID));
        }
    }
    v
}

/// Btrfs: a missing device, a device failing (read, write, flush errors) or scrub errors it
/// couldn't repair are critical; corrupted blocks recorded (perhaps repaired) a warning; space
/// btrfs can't allocate as `Fs::space_trouble` says.
pub fn btrfs(ctx: &Ctx) -> Vec<Finding> {
    let mut v = Vec::new();
    for fs in crate::sys::btrfs::read(ctx).filesystems {
        let name = format!("{} ({})", fs.name(), fs.mount());
        let io = fs.devices.iter().any(|d| d.missing || d.errors.iter().any(|(k, n)| *n > 0 && (k.starts_with("write") || k.starts_with("read") || k.starts_with("flush"))));
        let errs = fs.errors();
        if io || fs.scrub.uncorrectable > 0 {
            let mut what = errs.clone();
            if fs.scrub.uncorrectable > 0 {
                what.push(format!("the last scrub couldn't repair {}", fs.scrub.uncorrectable));
            }
            v.push(f(Sev::Critical, "Disks", format!("btrfs {name}: {}", what.join("; ")), "A device failing or missing, or blocks no copy could repair: data is at risk. Check the disk's SMART data, then replace it (btrfs replace).", goto::BTRFS));
        } else if !errs.is_empty() {
            v.push(f(Sev::Warn, "Disks", format!("btrfs {name}: {}", errs.join("; ")), "Corrupted blocks were found by checksum; a scrub repairs them where another copy exists. The counts stay until reset (z), so that new ones show.", goto::BTRFS));
        }
        if let Some((critical, what)) = fs.space_trouble() {
            v.push(f(if critical { Sev::Critical } else { Sev::Warn }, "Filesystems", format!("btrfs {name}: {what}"), "Btrfs allocates space in chunks: with nothing left unallocated, new metadata can't be stored, and writes fail while df shows space. Free space, then a balance (b) gives half-empty chunks back.", goto::BTRFS));
        }
    }
    v
}

/// Backup jobs whose last run failed, or that are overdue (scheduled ones only).
pub fn backups(ctx: &Ctx) -> Vec<Finding> {
    use crate::sys::backups::Health;
    let st = crate::sys::backups::read(ctx);
    let now = crate::util::now_epoch();
    let mut v = Vec::new();
    for j in st.jobs.iter().filter(|j| j.scheduled) {
        match j.health(now) {
            (Health::Failing, why) => v.push(f(Sev::Warn, "Backups", format!("{} ({}): {why}", j.name, j.tool), "Its last run failed, so the newest copy is older than it should be. Its log (l) says why: a changed password, a full or unreachable repository, and a lock left by a killed run are the usual causes. r runs it again.", goto::BACKUPS)),
            (Health::Overdue, why) => v.push(f(Sev::Warn, "Backups", format!("{} ({}): {why}", j.name, j.tool), "No success for two runs' time: the machine may have been off when it was due, its timer may not catch up (Persistent=), or it fails before systemd records a result.", goto::BACKUPS)),
            _ => {}
        }
    }
    v
}

/// statvfs(3): (f_blocks, f_bavail, f_files, f_ffree).
fn statvfs(p: &std::path::Path) -> Option<(u64, u64, u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    // SAFETY: a zeroed struct the call fills, and a NUL-terminated path.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut s) } == 0).then_some((s.f_blocks as u64, s.f_bavail as u64, s.f_files as u64, s.f_ffree as u64))
}

/// Limits: open files system-wide and per process, threads against pid_max and threads-max,
/// zombies.
pub fn limits(ctx: &Ctx) -> Vec<Finding> {
    let mut v = Vec::new();
    let r = |p: &str| ctx.root.read_string(p).unwrap_or_default();
    let fnr: Vec<u64> = r("/proc/sys/fs/file-nr").split_whitespace().filter_map(|x| x.parse().ok()).collect();
    if let [used, _, max] = fnr[..]
        && max > 0
        && used * 100 / max > 80
    {
        v.push(f(Sev::Warn, "Processes", format!("{used} of {max} file handles in use system-wide"), "At fs.file-max every program fails to open files (\"Too many open files in system\").", goto::SUGGESTIONS));
    }
    let pids: Vec<String> = ctx.list("/proc").into_iter().filter(|n| n.chars().all(|c| c.is_ascii_digit())).collect();
    let (mut threads, mut zombies) = (0u64, BTreeMap::<String, u64>::new());
    let mut near = Vec::new();
    for pid in pids.iter().take(20000) {
        let status = r(&format!("/proc/{pid}/status"));
        let kv = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string()).unwrap_or_default();
        threads += kv("Threads:").parse::<u64>().unwrap_or(0);
        if kv("State:").starts_with('Z') {
            let ppid = kv("PPid:");
            let parent = r(&format!("/proc/{ppid}/comm")).trim().to_string();
            *zombies.entry(format!("{parent}[{ppid}]")).or_default() += 1;
        }
        let soft = r(&format!("/proc/{pid}/limits")).lines().find(|l| l.starts_with("Max open files")).and_then(|l| l.split_whitespace().nth(3)).and_then(|x| x.parse::<u64>().ok());
        if let Some(soft) = soft.filter(|s| *s >= 64) {
            let open = std::fs::read_dir(ctx.root.p(&format!("/proc/{pid}/fd"))).map(|d| d.count() as u64).unwrap_or(0);
            if open * 100 / soft > 80 {
                near.push((pid.clone(), r(&format!("/proc/{pid}/comm")).trim().to_string(), open, soft));
            }
        }
    }
    for (pid, comm, open, soft) in near.iter().take(5) {
        v.push(f(Sev::Warn, "Processes", format!("{comm}[{pid}] has {open} files open of its {soft} limit"), "At its limit it fails with \"Too many open files\" (EMFILE): raise LimitNOFILE= for its service, or find the leak (Gregg's checklist).", goto::PROCESSES));
    }
    let pid_max: u64 = r("/proc/sys/kernel/pid_max").trim().parse().unwrap_or(0);
    let tmax: u64 = r("/proc/sys/kernel/threads-max").trim().parse().unwrap_or(0);
    let cap = [pid_max, tmax].into_iter().filter(|x| *x > 0).min().unwrap_or(0);
    if cap > 0 && threads * 100 / cap > 80 {
        v.push(f(Sev::Warn, "Processes", format!("{threads} threads of a {cap} limit (pid_max, threads-max)"), "At the limit fork fails (\"Resource temporarily unavailable\"): often a program leaking threads.", goto::PROCESSES));
    }
    for (parent, n) in zombies.iter().filter(|(_, n)| **n >= 20) {
        v.push(f(Sev::Warn, "Processes", format!("{n} zombie processes under {parent}"), "A parent that doesn't reap its children leaves zombies; each holds a PID until it does (a bug in the parent; restarting it clears them).", goto::PROCESSES));
    }
    v
}

/// Asks systemd for the failed units.
const FAILED_UNITS: [&str; 6] = ["systemctl", "list-units", "--failed", "--plain", "--no-legend", "--no-pager"];

/// Why the failed units aren't known, where systemd didn't say: none listed isn't none failed.
fn failed_unread(ctx: &Ctx) -> Option<String> {
    let o = ctx.cmd(&FAILED_UNITS);
    (ctx.have("systemctl") && !o.ok()).then(|| format!("failed units couldn't be read: {}", o.reason()))
}

/// Services: failed units with why, and cgroup v2 events (OOM kills, TasksMax= hits).
pub fn services(ctx: &Ctx) -> Vec<Finding> {
    let mut v = Vec::new();
    if ctx.have("systemctl") {
        let failed: Vec<String> = ctx.cmd(&FAILED_UNITS).out.lines().filter_map(|l| l.split_whitespace().next().map(str::to_string)).collect();
        if !failed.is_empty() {
            let mut argv = vec!["systemctl", "show", "-p", "Id,Result", "--"];
            argv.extend(failed.iter().map(String::as_str));
            let show = ctx.cmd(&argv).out;
            let results: HashMap<String, String> = show.split("\n\n").filter_map(|b| {
                let id = b.lines().find_map(|l| l.strip_prefix("Id="))?;
                Some((id.to_string(), b.lines().find_map(|l| l.strip_prefix("Result=")).unwrap_or("").to_string()))
            }).collect();
            for u in failed {
                let res = results.get(&u).cloned().unwrap_or_default();
                let why = match res.as_str() {
                    "oom-kill" => "The OOM killer ended it: give it more memory (MemoryMax=), or find what used it.",
                    "core-dump" => "It crashed (a core dump: Logs › Crashes has the stack).",
                    "watchdog" => "It stopped answering its watchdog and was killed.",
                    "start-limit-hit" => "It failed too often in a row and systemd stopped retrying: fix the cause, then systemctl reset-failed.",
                    "resources" => "systemd couldn't set it up (a missing directory, user or file): its log says which.",
                    "timeout" => "It didn't start or stop in time.",
                    _ => "Its log says why (Services, l).",
                };
                v.push(f(Sev::Warn, "Services", format!("{u} failed{}", if res.is_empty() { String::new() } else { format!(" ({res})") }), why, if res == "core-dump" { goto::CRASHES } else { goto::SERVICES }));
            }
        }
    }
    for (unit, dir) in unit_cgroups(ctx) {
        let ev = parse_kv(&ctx.root.read_string(&format!("{dir}/memory.events")).unwrap_or_default());
        if let Some(n) = ev.get("oom_kill").filter(|n| **n > 0) {
            v.push(f(Sev::Warn, "Services", format!("{unit}: {n} OOM kill(s) in its cgroup"), "Something in this service was killed at its memory limit (MemoryMax=, or the whole machine's) (cgroup-v2.rst memory.events).", goto::SERVICES));
        }
        let pe = parse_kv(&ctx.root.read_string(&format!("{dir}/pids.events")).unwrap_or_default());
        if let Some(n) = pe.get("max").filter(|n| **n > 0) {
            v.push(f(Sev::Warn, "Services", format!("{unit}: fork refused {n} time(s) at its task limit"), "TasksMax= stopped it from starting processes or threads (pids.events max): raise it, or find the leak.", goto::SERVICES));
        }
    }
    v
}

/// The kernel log this boot, as findings: OOM kills, I/O errors, hung tasks, lockups, machine
/// checks, a full conntrack table. Messages as the kernel prints them (mm/oom_kill.c,
/// block/blk-mq.c, kernel/hung_task.c, kernel/watchdog.c, mce/core.c, nf_conntrack_core.c).
pub fn kernel_log(log: &str) -> Vec<Finding> {
    let count = |pat: &str| log.lines().filter(|l| l.contains(pat)).count();
    let first = |pat: &str| log.lines().find(|l| l.contains(pat)).map(|l| l.trim().chars().take(160).collect::<String>()).unwrap_or_default();
    let mut v = Vec::new();
    let io = log.lines().filter(|l| l.contains(" error, dev ") || l.contains("I/O error")).count();
    if io > 0 {
        let line = log.lines().find(|l| l.contains(" error, dev ") || l.contains("I/O error")).unwrap_or("").trim().chars().take(160).collect::<String>();
        v.push(f(Sev::Critical, "Disks", format!("{io} I/O error(s) in the kernel log this boot: {line}"), "A device failed reads or writes: a failing disk, cable or controller. Back up, then check its SMART data.", goto::DISK_HEALTH));
    }
    for (pat, sev, what, why, next) in [
        ("blocked for more than", Sev::Critical, "hung task(s)", "A task waited on the kernel (usually storage or NFS) for minutes (kernel/hung_task.c).", goto::JOURNAL),
        ("soft lockup", Sev::Critical, "soft lockup(s)", "A CPU was stuck in the kernel for seconds: a driver or kernel bug, or a badly overloaded VM host.", goto::JOURNAL),
        ("hard LOCKUP", Sev::Critical, "hard lockup(s)", "A CPU stopped answering interrupts.", goto::JOURNAL),
        ("Machine check events logged", Sev::Warn, "machine check(s)", "The CPU reported hardware errors (memory, cache, bus): see the EDAC counters and the vendor's diagnostics.", goto::HARDWARE),
        ("nf_conntrack: table full", Sev::Critical, "conntrack table full", "New connections are being dropped: raise nf_conntrack_max (Tuning) or find the flood.", goto::SUGGESTIONS),
        ("invoked oom-killer", Sev::Warn, "OOM killer run(s)", "Memory ran out this boot; \"Killed process\" lines name the victims.", goto::JOURNAL),
    ] {
        let n = count(pat);
        if n > 0 {
            v.push(f(sev, if pat.contains("conntrack") { "Network" } else if pat.contains("oom") { "Memory" } else { "Kernel" }, format!("{n} {what} in the kernel log this boot: {}", first(pat)), why, next));
        }
    }
    v
}

/// Kernel and hardware counters: oopses, taint, EDAC, pstore.
pub fn kernel_state(ctx: &Ctx) -> Vec<Finding> {
    let mut v = Vec::new();
    let r = |p: &str| ctx.root.read_string(p).unwrap_or_default();
    if let Some(n) = r("/sys/kernel/oops_count").trim().parse::<u64>().ok().filter(|n| *n > 0) {
        v.push(f(Sev::Critical, "Kernel", format!("{n} kernel oops(es) since boot"), "The kernel hit a bug and killed the task in it; things may be half-broken until a reboot.", goto::JOURNAL));
    }
    let taint: u64 = r("/proc/sys/kernel/tainted").trim().parse().unwrap_or(0);
    for (bit, letter, sev, what) in [(7u32, 'D', Sev::Critical, "the kernel died recently (an oops or BUG)"), (14, 'L', Sev::Critical, "a soft lockup occurred"), (4, 'M', Sev::Critical, "the CPU reported a machine check exception"), (9, 'W', Sev::Info, "the kernel issued a warning")] {
        if taint & (1 << bit) != 0 {
            v.push(f(sev, "Kernel", format!("taint {letter}: {what}"), "Set until the next boot (tainted-kernels.rst); the kernel log this boot has the details.", goto::JOURNAL));
        }
    }
    let mut ce = 0u64;
    let mut ue = 0u64;
    for mc in ctx.list("/sys/devices/system/edac/mc").into_iter().filter(|n| n.starts_with("mc")) {
        ce += r(&format!("/sys/devices/system/edac/mc/{mc}/ce_count")).trim().parse::<u64>().unwrap_or(0);
        ue += r(&format!("/sys/devices/system/edac/mc/{mc}/ue_count")).trim().parse::<u64>().unwrap_or(0);
    }
    if ue > 0 {
        v.push(f(Sev::Critical, "Kernel", format!("{ue} uncorrectable memory error(s) (EDAC)"), "Memory returned data ECC couldn't fix: replace the DIMM the EDAC directory names.", goto::HARDWARE));
    } else if ce > 0 {
        v.push(f(Sev::Warn, "Kernel", format!("{ce} corrected memory error(s) (EDAC)"), "Corrected errors are an early sign a DIMM is beginning to fail (sysfs-devices-edac).", goto::HARDWARE));
    }
    let pstore: Vec<String> = ctx.list("/sys/fs/pstore");
    if !pstore.is_empty() {
        v.push(f(Sev::Warn, "Kernel", format!("{} crash record(s) in /sys/fs/pstore: {}", pstore.len(), pstore.iter().take(3).cloned().collect::<Vec<_>>().join(", ")), "The kernel saved its log from a crash before the last reboot: read them, then remove them so the next crash has room.", goto::JOURNAL));
    }
    v
}

/// The conntrack table against its limit.
pub fn conntrack(ctx: &Ctx) -> Vec<Finding> {
    let r = |p: &str| ctx.root.read_string(p).and_then(|s| s.trim().parse::<u64>().ok());
    match (r("/proc/sys/net/netfilter/nf_conntrack_count"), r("/proc/sys/net/netfilter/nf_conntrack_max")) {
        (Some(c), Some(m)) if m > 0 && c * 100 / m > 80 => vec![f(if c * 100 / m > 95 { Sev::Critical } else { Sev::Warn }, "Network", format!("conntrack table {}% full ({c} of {m})", c * 100 / m), "When it fills, the kernel drops new connections (\"nf_conntrack: table full\"). Tuning suggests a larger nf_conntrack_max.", goto::SUGGESTIONS)],
        _ => Vec::new(),
    }
}

/// Whether the clock is synchronized: adjtimex(2) with no changes returns TIME_ERROR (5) while
/// STA_UNSYNC is set. Only after 15 minutes up: a fresh boot hasn't synced yet.
pub fn time_sync(ctx: &Ctx) -> Vec<Finding> {
    if !ctx.root.is_real() {
        return Vec::new();
    }
    let up: f64 = ctx.root.read_string("/proc/uptime").and_then(|s| s.split_whitespace().next().and_then(|x| x.parse().ok())).unwrap_or(0.0);
    // SAFETY: modes 0 only reads the kernel's clock state into the zeroed struct.
    let state = unsafe {
        let mut t: libc::timex = std::mem::zeroed();
        libc::adjtimex(&mut t)
    };
    if state == libc::TIME_ERROR && up > 900.0 {
        return vec![f(Sev::Warn, "Time", "the clock isn't synchronized (adjtimex: TIME_ERROR)", "Without time sync the clock drifts: TLS and Kerberos fail on skew, and logs from different machines stop lining up. Dashboard › s shows the time source.", goto::DASHBOARD)];
    }
    Vec::new()
}

/// Temperatures at or over a sensor's hot or critical limit.
pub fn temperatures(ctx: &Ctx) -> Vec<Finding> {
    heat(&crate::sys::hw::temps(&ctx.root))
}

/// The sensors at or over their hot or critical limit.
fn heat(temps: &[crate::sys::hw::Temp]) -> Vec<Finding> {
    use crate::sys::hw::Heat;
    temps
        .iter()
        .filter_map(|t| {
            let l = t.passed()?.clone();
            let (sev, why) = match t.level() {
                Heat::Critical => (Sev::Critical, "At this point hardware shuts itself down or is damaged, and at a critical trip point the kernel powers the machine off. Find the cause now: a stopped fan, blocked airflow, dust, a failed pump or heatsink mount."),
                Heat::Hot => (Sev::Warn, "Above this limit the hardware throttles (runs slower) to protect itself, or its maker says it is too hot. Check the fans, airflow and dust, and what is loading it."),
                _ => return None,
            };
            let rule = if l.assumed { " (a rule of thumb: the hardware gives no limit)" } else { "" };
            Some(f(sev, "Hardware", format!("{} at {:.0} °C, at or over its {} limit of {:.0} °C: {}{rule}", t.label, t.celsius, l.level.label().to_lowercase(), l.celsius, l.source), why, goto::TEMPS))
        })
        .collect()
}

/// Drives whose SMART data shows failure or damage (sys::smart): failing is critical, signs of
/// wear a warning; notes (a cable's CRC errors, SMART off) stay in Storage › Disk health.
pub fn drives_found(drives: &[crate::sys::smart::Drive]) -> Vec<Finding> {
    use crate::sys::smart::Level;
    let mut v = Vec::new();
    for d in drives {
        let issues: Vec<_> = d.issues().into_iter().filter(|i| i.level >= Level::Warn).collect();
        let Some(worst) = issues.first() else { continue };
        let sev = if worst.level == Level::Failing { Sev::Critical } else { Sev::Warn };
        let what: Vec<&str> = issues.iter().map(|i| i.what.as_str()).collect();
        let model = if d.model.is_empty() { String::new() } else { format!(" ({})", d.model) };
        v.push(f(sev, "Disks", format!("{}{model}: {}", d.dev, what.join("; ")), &worst.why, goto::DISK_HEALTH));
    }
    v
}

/// Whether swap is compressed RAM (zram): swapping there is cheap and normal.
fn zram_swap(ctx: &Ctx) -> bool {
    ctx.root.read_string("/proc/swaps").unwrap_or_default().lines().skip(1).all(|l| l.starts_with("/dev/zram")) && ctx.root.read_string("/proc/swaps").unwrap_or_default().lines().count() > 1
}

/// The whole run: the instant checks, the kernel log, and `secs` of sampling for rates.
pub fn run(ctx: &Ctx, secs: f64) -> Report {
    let mut r = Report { sampled: secs, ..Default::default() };
    let a = snap(ctx);
    let t0 = std::time::Instant::now();
    let (mut psi, prow) = pressure(ctx);
    r.findings.append(&mut psi);
    let log = if !ctx.in_container && ctx.have("journalctl") { ctx.cmd(&["journalctl", "-k", "-b", "-o", "cat", "--no-pager", "-n", "20000"]).out } else { String::new() };
    r.findings.extend(memory(ctx));
    r.findings.extend(filesystems(ctx, &log));
    r.findings.extend(limits(ctx));
    r.findings.extend(services(ctx));
    r.skipped.extend(failed_unread(ctx));
    // a container's own jobs too (a system container running restic)
    r.findings.extend(backups(ctx));
    // the sensors read through commands and SMART (ipmitool can take seconds): read during the
    // sample window, on a thread of their own
    let hwread = (!ctx.in_container && ctx.root.is_real()).then(|| {
        let root = ctx.root.clone();
        std::thread::spawn(move || crate::sys::hw::everything(&root))
    });
    if ctx.in_container {
        r.skipped.push("kernel log, oopses, taint, EDAC, pstore, software RAID, btrfs, conntrack, time and temperatures belong to the container host; memory, CPU and pressure figures may be the host's too".into());
    } else {
        if log.is_empty() {
            r.skipped.push("the kernel log couldn't be read (needs root, or journald)".into());
        }
        r.findings.extend(kernel_log(&log));
        r.findings.extend(kernel_state(ctx));
        r.findings.extend(raid(ctx));
        r.findings.extend(btrfs(ctx));
        r.findings.extend(conntrack(ctx));
        r.findings.extend(time_sync(ctx));
        if hwread.is_none() {
            r.findings.extend(temperatures(ctx));
        }
    }
    // the rest of the sample window, reading procs_running each second (one reading catches a
    // moment, not a trend), then the second snapshot
    if ctx.root.is_real() {
        let left = (secs - t0.elapsed().as_secs_f64()).max(0.0);
        let steps = (left.ceil() as u64).max(1);
        let mut running = a.running.clone();
        for _ in 0..steps {
            std::thread::sleep(std::time::Duration::from_secs_f64(left / steps as f64));
            running.push(parse_stat(&ctx.root.read_string("/proc/stat").unwrap_or_default()).1);
        }
        let mut b = snap(ctx);
        running.sort_unstable();
        b.running = vec![running[running.len() / 2]];
        let a = Snap { running: Vec::new(), ..a };
        r.sampled = t0.elapsed().as_secs_f64();
        let (mut found, mut grid) = rates(&a, &b, r.sampled, zram_swap(ctx));
        r.findings.append(&mut found);
        r.grid.append(&mut grid);
    }
    if let Some(h) = hwread {
        let (temps, drives) = h.join().unwrap_or_default();
        r.findings.extend(heat(&temps));
        r.findings.extend(drives_found(&drives));
    }
    if let Some(row) = prow {
        r.grid.push(row);
    }
    // the cells the sample can't fill: memory in use, and the disks' errors from the kernel log
    let mi = parse_kv(&ctx.root.read_string("/proc/meminfo").unwrap_or_default());
    let io_errors = log.lines().filter(|l| l.contains(" error, dev ") || l.contains("I/O error")).count();
    for g in &mut r.grid {
        match g.resource {
            "Memory" => {
                if let (Some(t), Some(a)) = (mi.get("MemTotal"), mi.get("MemAvailable"))
                    && *t > 0
                {
                    let used = 100.0 - *a as f64 * 100.0 / *t as f64;
                    g.utilization = (format!("{used:.0}% used ({} MiB available)", a / 1024), (used > 90.0).then_some(Sev::Warn));
                }
            }
            "Disks" => {
                g.errors = if ctx.in_container || log.is_empty() { ("kernel log not readable".into(), None) } else { (format!("{io_errors} I/O errors this boot"), (io_errors > 0).then_some(Sev::Critical)) };
            }
            _ => {}
        }
    }
    r.findings.sort_by_key(|x| x.sev);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PSI as the kernel prints it (psi.rst), with and without the full line.
    #[test]
    fn psi_lines() {
        let mem = "some avg10=12.50 avg60=3.10 avg300=0.80 total=123456\nfull avg10=64.00 avg60=2.00 avg300=0.50 total=6543\n";
        assert_eq!(parse_psi(mem), Some((12.5, 3.1, Some(64.0))));
        assert_eq!(parse_psi("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"), Some((0.0, 0.0, None)));
        assert_eq!(parse_psi(""), None);
    }

    /// /proc/net/snmp pairs, a negative value (Tcp MaxConn is -1), and /proc/net/dev.
    #[test]
    fn counters() {
        let snmp = "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\nTcp: 1 200 120000 -1 100 20 0 0 5 9000 8000 160 0 0 0\nUdp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\nUdp: 50 1 0 50 7 0 0 0 0\n";
        let m = parse_snmp(snmp);
        assert_eq!((m["Tcp.RetransSegs"], m["Tcp.OutSegs"], m["Udp.RcvbufErrors"], m["Tcp.MaxConn"]), (160, 8000, 7, 0));
        let dev = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n  eth0: 5000 50 3 4 0 0 0 0 6000 60 5 6 0 0 0 0\n";
        assert_eq!(parse_netdev(dev)["eth0"], [3, 4, 5, 6]);
    }

    /// Whole disks only, and their fields.
    #[test]
    fn diskstats() {
        let t = "   8       0 sda 100 0 800 50 200 0 1600 150 0 180 200 0 0 0 0\n   8       1 sda1 90 0 700 40 190 0 1500 140 0 170 180\n 259       0 nvme0n1 1 0 8 1 1 0 8 1 0 1 2\n 259       1 nvme0n1p1 1 0 8 1 1 0 8 1 0 1 2\n   7       0 loop0 1 0 2 0 0 0 0 0 0 0 0\n 253       0 dm-0 5 0 40 2 5 0 40 2 0 4 4\n";
        let d = parse_diskstats(t);
        assert_eq!(d.keys().cloned().collect::<Vec<_>>(), vec!["nvme0n1", "sda"]);
        assert_eq!(d["sda"][9], 180);
    }

    /// Rates over two snapshots: a saturated disk, retransmits, a listen overflow, swapping,
    /// throttling, and the same counters standing still give nothing.
    #[test]
    fn sampled_rates() {
        let mut a = Snap { cpus: vec![[0; 8], [0; 8], [0; 8]], running: vec![1], ..Default::default() };
        a.disks.insert("sda".into(), [0; 11]);
        a.snmp = [("Tcp.RetransSegs".to_string(), 0), ("Tcp.OutSegs".to_string(), 0), ("TcpExt.ListenOverflows".to_string(), 0)].into();
        a.vmstat = [("pswpin".to_string(), 0), ("pswpout".to_string(), 0)].into();
        a.throttle.insert("web.service".into(), (0, 0));
        let mut b = a.clone();
        // 2 s: the disk busy 1900 of 2000 ms, 4000 ms weighted (queue 2), 100 I/Os taking 3000 ms
        b.disks.insert("sda".into(), [50, 0, 0, 1500, 50, 0, 0, 1500, 0, 1900, 4000]);
        b.snmp = [("Tcp.RetransSegs".to_string(), 50), ("Tcp.OutSegs".to_string(), 1000), ("TcpExt.ListenOverflows".to_string(), 3)].into();
        b.vmstat = [("pswpin".to_string(), 10), ("pswpout".to_string(), 30)].into();
        b.throttle.insert("web.service".into(), (20, 10));
        // two CPUs: one pegged in user time, one idle
        b.cpus = vec![[100, 0, 0, 120, 0, 0, 0, 0], [100, 0, 0, 0, 0, 0, 0, 0], [0, 0, 0, 120, 0, 0, 0, 0]];
        let (found, grid) = rates(&a, &b, 2.0, false);
        let has = |s: &str| found.iter().any(|x| x.what.contains(s));
        assert!(has("sda: 95% busy, 2.0 requests queued, 30.0 ms per request"), "{found:#?}");
        assert!(found.iter().any(|x| x.what.starts_with("sda") && x.sev == Sev::Critical));
        assert!(has("5.0% of TCP segments retransmitted"));
        assert!(has("3 connections dropped at a full listen queue"));
        assert!(has("swapping now: 5 pages/s in, 15 pages/s out"));
        assert!(has("web.service: throttled in 10 of 20 CPU periods"));
        assert!(has("CPU 0 is 100% busy while the machine is 45% busy"));
        assert_eq!(grid[0].resource, "CPU");
        // zram: swapping is information
        let (z, _) = rates(&a, &b, 2.0, true);
        assert!(z.iter().any(|x| x.what.starts_with("swapping") && x.sev == Sev::Info));
        let (none, _) = rates(&a, &a, 2.0, false);
        assert!(none.is_empty(), "{none:#?}");
    }

    /// Counters that include one another are counted once: the kernel raises ListenDrops with every
    /// ListenOverflows (snmp_counter.rst), and InErrors with every RcvbufErrors (net/ipv4/udp.c).
    #[test]
    fn packets_lost_are_counted_once() {
        let snap = |v: [u64; 4]| Snap { snmp: ["TcpExt.ListenOverflows", "TcpExt.ListenDrops", "Udp.RcvbufErrors", "Udp.InErrors"].iter().zip(v).map(|(k, n)| (k.to_string(), n)).collect(), ..Default::default() };
        let what = |v: [u64; 4]| rates(&snap([0; 4]), &snap(v), 2.0, false).0.into_iter().map(|f| f.what).collect::<Vec<_>>();
        assert_eq!(what([3, 3, 7, 7]), ["3 connections dropped at a full listen queue during the sample", "7 UDP packets lost at a full receive buffer"]);
        assert_eq!(what([3, 5, 7, 9]), ["3 connections dropped at a full listen queue during the sample", "2 connections dropped for another reason than a full listen queue during the sample", "7 UDP packets lost at a full receive buffer", "2 UDP packets dropped with errors"]);
        assert!(what([0; 4]).is_empty());
    }

    /// Mounts: disk file systems only, each once; fstab's ro entries.
    #[test]
    fn mounts() {
        let m = "/dev/sda1 / ext4 rw,relatime 0 0\nproc /proc proc rw 0 0\n/dev/sdb1 /data xfs ro,relatime 0 0\n/dev/sda1 / ext4 rw 0 0\n/dev/sr0 /media/cd iso9660 ro 0 0\n/dev/sdc1 /srv/my\\040disk ext4 rw 0 0\n";
        let d = disk_mounts(m);
        assert_eq!(d.iter().map(|x| x.1.as_str()).collect::<Vec<_>>(), vec!["/", "/data", "/srv/my disk"]);
        assert!(d[1].3, "/data is read-only");
        let fs = fstab_mounts("# c\n/dev/sdb1 /data xfs ro,noatime 0 2\nUUID=x / ext4 defaults 0 1\n");
        assert_eq!((fs.get("/data"), fs.get("/"), fs.get("/opt")), (Some(&true), Some(&false), None));
        let log = "EXT4-fs error (device sdc1): ext4_lookup:1855: inode #2: comm ls: deleted inode referenced: 131073\nEXT4-fs (sdc1): Remounting filesystem read-only\n";
        assert!(remounted_ro(log, "/dev/sdc1") && !remounted_ro(log, "/dev/sdc"));
    }

    /// The kernel's messages, as printed (the patterns the checks match).
    #[test]
    fn kernel_messages() {
        let log = "Out of memory: Killed process 4242 (java) total-vm:9GB\njava invoked oom-killer: gfp_mask=0x140cca\nI/O error, dev sdb, sector 123456 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 2\nINFO: task kworker/2:1:123 blocked for more than 122 seconds.\nwatchdog: BUG: soft lockup - CPU#3 stuck for 23s! [stress:999]\nnf_conntrack: nf_conntrack: table full, dropping packet\n";
        let v = kernel_log(log);
        let kinds: Vec<&str> = v.iter().map(|x| x.what.as_str()).collect();
        assert!(kinds.iter().any(|w| w.starts_with("1 I/O error(s)") && w.contains("dev sdb")), "{kinds:?}");
        assert!(kinds.iter().any(|w| w.starts_with("1 hung task(s)")));
        assert!(kinds.iter().any(|w| w.starts_with("1 soft lockup(s)")));
        assert!(kinds.iter().any(|w| w.starts_with("1 conntrack table full")));
        assert!(kinds.iter().any(|w| w.starts_with("1 OOM killer run(s)")));
        assert!(kernel_log("all quiet\n").is_empty());
    }

    /// systemd that doesn't answer (a busy machine, 30 seconds) isn't a system without failed units.
    #[test]
    fn unread_failed_units_are_said() {
        let root = crate::fsys::Root(std::env::temp_dir().join(format!("ctrlpanel-ts-unread-{}", std::process::id())));
        root.write_atomic("/usr/bin/systemctl", b"", 0o755, None).unwrap();
        let ask = |code: i32, out: &str| failed_unread(&Ctx::fake(root.clone(), crate::distro::Family::Debian, &[(&FAILED_UNITS.join(" "), code, out)]));
        assert!(ask(124, "").unwrap().contains("failed units couldn't be read"));
        assert_eq!((ask(0, ""), ask(0, "a.service loaded failed failed A\n")), (None, None));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A fake tree: a service's cgroup with an OOM kill and a TasksMax hit, PSI over the
    /// thresholds, an oops, taint W and D, EDAC corrected errors, pstore records.
    #[test]
    fn instant_checks_in_a_tree() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-troubleshoot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let w = |p: &str, c: &str| {
            let p = dir.join(p.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, c).unwrap();
        };
        w("/sys/fs/cgroup/system.slice/web.service/memory.events", "low 0\nhigh 0\nmax 4\noom 2\noom_kill 2\noom_group_kill 0\n");
        w("/sys/fs/cgroup/system.slice/web.service/pids.events", "max 7\n");
        w("/proc/pressure/memory", "some avg10=30.00 avg60=10.00 avg300=1.00 total=1\nfull avg10=65.00 avg60=9.00 avg300=1.00 total=1\n");
        w("/proc/pressure/io", "some avg10=1.00 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=1\n");
        w("/proc/pressure/cpu", "some avg10=2.00 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
        w("/proc/meminfo", "MemTotal:       16000000 kB\nMemAvailable:     480000 kB\nSwapTotal:       1000000 kB\nSwapFree:          50000 kB\nHardwareCorrupted:     0 kB\n");
        w("/proc/vmstat", "pswpin 5\noom_kill 3\n");
        w("/sys/kernel/oops_count", "1\n");
        w("/proc/sys/kernel/tainted", "640\n");
        w("/sys/devices/system/edac/mc/mc0/ce_count", "12\n");
        w("/sys/devices/system/edac/mc/mc0/ue_count", "0\n");
        w("/sys/fs/pstore/dmesg-efi-1", "x");
        // an NVMe drive over its threshold, a zone over its critical trip, a CPU merely warm
        w("/sys/class/hwmon/hwmon0/name", "nvme\n");
        w("/sys/class/hwmon/hwmon0/temp1_input", "76000\n");
        w("/sys/class/hwmon/hwmon0/temp1_max", "75000\n");
        w("/sys/class/hwmon/hwmon0/temp1_crit", "85000\n");
        w("/sys/class/hwmon/hwmon1/name", "coretemp\n");
        w("/sys/class/hwmon/hwmon1/temp1_input", "93000\n");
        w("/sys/class/hwmon/hwmon1/temp1_label", "Package id 0\n");
        w("/sys/class/hwmon/hwmon1/temp1_crit", "100000\n");
        w("/sys/class/thermal/thermal_zone0/type", "soc-thermal\n");
        w("/sys/class/thermal/thermal_zone0/temp", "96000\n");
        w("/sys/class/thermal/thermal_zone0/trip_point_0_type", "critical\n");
        w("/sys/class/thermal/thermal_zone0/trip_point_0_temp", "95000\n");
        let ctx = Ctx::fake(crate::fsys::Root(dir.clone()), crate::distro::Family::Debian, &[]);
        let mut all = services(&ctx);
        all.extend(pressure(&ctx).0);
        all.extend(memory(&ctx));
        all.extend(kernel_state(&ctx));
        let heat = temperatures(&ctx);
        all.extend(heat.clone());
        let has = |s: &str, sev: Sev| all.iter().any(|x| x.what.contains(s) && x.sev == sev);
        // the hot drive a warning, with the limit's source; the zone critical; the warm CPU nothing
        assert_eq!(heat.len(), 2, "{heat:#?}");
        assert!(has("nvme temp1 at 76 °C, at or over its hot limit of 75 °C: the drive's over-temperature threshold", Sev::Warn), "{heat:#?}");
        assert!(has("soc-thermal at 96 °C, at or over its critical limit of 95 °C: the kernel shuts the machine down here", Sev::Critical), "{heat:#?}");
        assert!(heat.iter().all(|x| x.next == goto::TEMPS && x.resource == "Hardware"));
        assert!(has("web.service: 2 OOM kill(s)", Sev::Warn), "{all:#?}");
        assert!(has("web.service: fork refused 7 time(s)", Sev::Warn));
        assert!(has("memory full avg10", Sev::Critical));
        assert!(has("3% of memory available", Sev::Critical));
        assert!(has("swap 95% used", Sev::Warn));
        assert!(has("3 process(es) killed by the OOM killer", Sev::Warn));
        assert!(has("1 kernel oops", Sev::Critical));
        assert!(has("taint D", Sev::Critical) && has("taint W", Sev::Info));
        assert!(has("12 corrected memory error", Sev::Warn));
        assert!(has("crash record(s) in /sys/fs/pstore", Sev::Warn));
        // no PSI: an Info finding that says how to turn it on
        std::fs::remove_dir_all(dir.join("proc/pressure")).unwrap();
        let (none, row) = pressure(&ctx);
        assert!(none[0].what.contains("PSI is off") && none[0].why.contains("psi=1"));
        // and the grid's Pressure row says so rather than going missing (RHEL 9's kernels)
        assert!(row.is_some_and(|r| r.resource == "Pressure" && r.saturation.0.contains("psi=1") && r.saturation.1.is_none()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
