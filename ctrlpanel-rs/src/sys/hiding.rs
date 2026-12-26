// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! More of the rootkit scan (sys::rootscan): views a rootkit has to fake one by one, each
//! against another view of the same thing, or against a fact it can't change.
//!
//! | Check | The views | What it catches | Reference |
//! |---|---|---|---|
//! | Kernel log | /dev/kmsg read from its oldest record vs from where `dmesg` starts (SEEK_DATA) | `dmesg -C` after a module load: the records stay in the ring buffer, `dmesg` stops showing them | kernel/printk/printk.c; ATT&CK T1070.002 |
//! | Taint reset | taint letters the kernel log printed vs /proc/sys/kernel/tainted | userspace can only add taint bits; a bit the log shows and the value lacks was cleared from kernel code (Singularity writes the mask) | proc_taint() (kernel/sysctl.c to 6.16, kernel/panic.c from 6.17); admin-guide/tainted-kernels.rst |
//! | eBPF helpers | each program's translated instructions: the helpers its calls reach, by address from /proc/kallsyms | bpf_probe_write_user (TripleCross, ebpfkit, boopkit), bpf_override_return, bpf_send_signal | kernel/bpf/syscall.c bpf_insn_prepare_dump(); Datadog Security Labs |
//! | Kprobes | /sys/kernel/debug/kprobes/list | kprobes on system calls, listing and /proc functions, and on kallsyms_lookup_name | kernel/kprobes.c; Documentation/trace/kprobes.rst |
//! | Hidden modules | the [module] of each function in ftrace's available_filter_functions vs /proc/modules | a module unlinked from the module list keeps its functions in ftrace's tables | kernel/trace/ftrace.c |
//! | Mount namespaces | every namespace's mountinfo: mounts over /proc/PID, files mounted over programs | hiding a process, or swapping ps or ss for another file, in any namespace | ATT&CK T1564.013, T1036.005 |
//! | Loader | the dynamic loader still names /etc/ld.so.preload; core programs' PT_INTERP | OrBit patches the loader's preload path; a binary pointed at another loader | Intezer (OrBit); elf(5) |
//! | Login records | wtmp, btmp, lastlog: record size, zeroed records, times in the future | log cleaners that blank or cut records (zap2, mig-logcleaner) | utmp(5); ATT&CK T1070.002 |
//!
//! Limits: as in sys::rootscan. A rootkit that hooks /dev/kmsg's reads, or both views of a
//! pair, agrees with itself: Singularity filters reads of kmsg, kallsyms and enabled_functions
//! and takes itself out of the module tree that ftrace's names come from, though not the kprobe
//! list or available_filter_functions.

use std::collections::{BTreeMap, BTreeSet};

use crate::security::Ctx;
use crate::sys::preload::{raw, Hit, Level};
use crate::sys::rootscan::{tracefs, unchecked};

/// A file read with a direct system call, as text.
fn read(ctx: &Ctx, path: &str) -> Option<String> {
    raw::read_file(&ctx.root.p(path)).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// The numeric names under /proc.
fn pids(ctx: &Ctx) -> Vec<u32> {
    raw::list_dir(&ctx.root.p("/proc")).unwrap_or_default().into_iter().filter_map(|n| n.parse().ok()).collect()
}

// ------------------------------------------------------------------------------- the kernel log

/// One kernel log record: its sequence number, its text, and whether the kernel wrote it.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub seq: u64,
    pub msg: String,
    /// Facility 0: the kernel's own. What a program writes to /dev/kmsg gets LOG_USER (1)
    /// whatever it asks for (devkmsg_write), so a forged "taints kernel" line isn't counted.
    pub kernel: bool,
}

/// A /dev/kmsg record: "PRIO,SEQ,TS_USEC,FLAGS[,...];MESSAGE" (PRIO is facility << 3 |
/// level), then " KEY=VALUE" lines.
pub fn parse_record(rec: &[u8]) -> Option<Record> {
    let text = String::from_utf8_lossy(rec);
    let (head, rest) = text.split_once(';')?;
    let mut f = head.split(',');
    let prio: u32 = f.next()?.trim().parse().ok()?;
    let seq = f.next()?.trim().parse().ok()?;
    Some(Record { seq, msg: rest.lines().next().unwrap_or("").to_string(), kernel: prio >> 3 == 0 })
}

/// The kernel log as the scan read it.
#[derive(Clone, Debug, Default)]
pub struct KernelLog {
    /// Every record, oldest first.
    pub records: Vec<Record>,
    /// Where they came from: /dev/kmsg, or the dmesg command.
    pub source: &'static str,
    /// When the log was cleared since the oldest record: the first record `dmesg` shows now
    /// (u64::MAX when it shows none).
    pub dmesg_from: Option<u64>,
}

impl KernelLog {
    /// The kernel's own messages, one a line (what programs wrote to /dev/kmsg is left out).
    pub fn text(&self) -> String {
        self.records.iter().filter(|r| r.kernel).map(|r| r.msg.as_str()).collect::<Vec<_>>().join("\n")
    }
}

/// Read /dev/kmsg: every record from the oldest the ring buffer holds (an open starts there,
/// whatever `dmesg -C` did), then where reading starts after the last clear (lseek SEEK_DATA,
/// which is what util-linux's dmesg uses).
fn read_kmsg(path: &std::path::Path) -> Option<(Vec<Record>, Option<u64>)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let open = || {
        // SAFETY: a NUL-terminated path; the descriptor is closed below.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        (fd >= 0).then_some(fd)
    };
    // one record a read; a record and its dictionary fit in a few KiB. Ok(Some(None)): a record
    // that didn't parse, skipped rather than taken for the end of the log
    let next = |fd: i32, buf: &mut [u8]| -> Result<Option<Option<Record>>, i32> {
        loop {
            // SAFETY: reads into buf within its length.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                return Ok(Some(parse_record(&buf[..n as usize])));
            }
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            // EPIPE: records were overwritten while reading; the next read goes on
            if n < 0 && e == libc::EPIPE {
                continue;
            }
            return if n < 0 && e == libc::EAGAIN { Ok(None) } else { Err(e) };
        }
    };
    let fd = open()?;
    let mut buf = vec![0u8; 16 << 10];
    let mut records = Vec::new();
    let mut reads = 0;
    while let Ok(Some(r)) = next(fd, &mut buf) {
        records.extend(r);
        reads += 1;
        if reads > 200_000 {
            break;
        }
    }
    // SAFETY: closes the descriptor opened above.
    unsafe { libc::close(fd) };
    let mut after_clear = None;
    if let Some(fd) = open() {
        // SAFETY: lseek on our own descriptor; SEEK_DATA moves /dev/kmsg to the last clear.
        if unsafe { libc::lseek(fd, 0, libc::SEEK_DATA) } >= 0 {
            after_clear = Some(match next(fd, &mut buf) {
                Ok(Some(Some(r))) => r.seq,
                _ => u64::MAX,
            });
        }
        // SAFETY: closes the second descriptor.
        unsafe { libc::close(fd) };
    }
    let first = records.first().map(|r| r.seq);
    let cleared = after_clear.filter(|a| first.is_some_and(|f| *a > f));
    Some((records, cleared))
}

/// The kernel log: /dev/kmsg on the running system (root, or kernel.dmesg_restrict=0), else
/// the dmesg command's output (the tests script it).
pub fn kernel_log(ctx: &Ctx) -> KernelLog {
    if ctx.root.is_real()
        && let Some((records, cleared)) = read_kmsg(&ctx.root.p("/dev/kmsg"))
        && !records.is_empty()
    {
        return KernelLog { records, source: "/dev/kmsg", dmesg_from: cleared };
    }
    let out = if ctx.have("dmesg") { ctx.cmd(&["dmesg"]).out } else { String::new() };
    // dmesg's text doesn't say who wrote a line: all of it counts
    KernelLog { records: out.lines().map(|l| Record { seq: 0, msg: l.to_string(), kernel: true }).collect(), source: "dmesg", dmesg_from: None }
}

/// Whether a log line is one a rootkit installer wants gone: a module tainting the kernel, a
/// forced load, the eBPF write-to-user warning.
fn telling(msg: &str) -> bool {
    msg.contains("taints kernel") || msg.contains("tainting kernel") || msg.contains("module verification failed") || msg.contains("bpf_probe_write_user") || msg.contains(": kernel tainted.")
}

/// The kernel log cleared since its oldest record: `dmesg -C` (or -c, klogctl) moves where
/// dmesg starts, the records stay in the ring buffer until it wraps. Cleared records that say
/// a module tainted the kernel make it an alert.
pub fn log_cleared(log: &KernelLog) -> (Vec<Hit>, String) {
    if log.records.is_empty() {
        return unchecked("the kernel log can't be read");
    }
    let Some(from) = log.dmesg_from else {
        return (Vec::new(), format!("{} records from {}; not cleared since the oldest", log.records.len(), log.source));
    };
    let hidden: Vec<&Record> = log.records.iter().filter(|r| r.seq < from).collect();
    let told: Vec<&&Record> = hidden.iter().filter(|r| r.kernel && telling(&r.msg)).collect();
    let what = format!(
        "cleared: dmesg starts at record {}, /dev/kmsg still holds {} records before it{}",
        if from == u64::MAX { "none (everything was cleared)".to_string() } else { from.to_string() },
        hidden.len(),
        told.first().map(|r| format!(", among them: {}", r.msg)).unwrap_or_default()
    );
    let level = if told.is_empty() { Level::Review } else { Level::Alert };
    let hit = Hit::new(level, "kernel log", "dmesg", what, "Clearing the kernel log (dmesg -C or -c) hides module loads, taint messages and eBPF warnings from dmesg; rootkit and miner install scripts do it (ATT&CK T1070.002). The records stay in the ring buffer until it wraps: this scan read them through /dev/kmsg.");
    (vec![hit], format!("{} records from {}; cleared, {} before dmesg's start", log.records.len(), log.source, hidden.len()))
}

// ------------------------------------------------------------------------------- taint reset

/// The taint letter each module message sets (kernel/module/main.c, 6.12): out-of-tree (O,
/// printed when the bit isn't set yet), unsigned (E, once a boot), a non-GPL licence (P: "NAME:
/// module license 'X' taints kernel." or "NAME: module license taints kernel."), forced past
/// its checks (F: "NAME: REASON: kernel tainted.").
const TAINT_MESSAGES: [(&str, char); 4] = [("loading out-of-tree module taints kernel", 'O'), ("module verification failed: signature and/or required key missing - tainting kernel", 'E'), ("taints kernel.", 'P'), (": kernel tainted.", 'F')];

/// Taint letters the kernel log shows were set, each with the line that shows it: the module
/// messages, and the "Tainted:" field of warnings and oopses (every letter there but G was set
/// when it was printed): "Tainted: G        W  O      6.1.0-18-amd64", and the newer
/// "Tainted: [W]=WARN, [O]=OOT_MODULE".
pub fn logged_taint(log: &str) -> BTreeMap<char, String> {
    let mut m = BTreeMap::new();
    for l in log.lines() {
        for (text, letter) in TAINT_MESSAGES {
            // the licence message is "NAME: module license 'X' taints kernel."
            if l.contains(text) && (letter != 'P' || l.contains("module license")) && (letter != 'F' || !l.contains("taints kernel")) {
                m.entry(letter).or_insert_with(|| l.trim().to_string());
            }
        }
        if let Some((_, rest)) = l.split_once("Tainted: ") {
            // the letters run until the kernel release, which starts with a digit
            let mut letters: Vec<char> = rest.split_whitespace().take_while(|t| t.chars().all(|c| c.is_ascii_uppercase())).flat_map(|t| t.chars()).collect();
            let b = rest.as_bytes();
            for i in 0..b.len().saturating_sub(3) {
                if b[i] == b'[' && b[i + 1].is_ascii_uppercase() && b[i + 2] == b']' && b[i + 3] == b'=' {
                    letters.push(b[i + 1] as char);
                }
            }
            for c in letters.into_iter().filter(|c| *c != 'G') {
                if crate::sys::rootscan::TAINT.iter().any(|(_, l, _)| *l == c) {
                    m.entry(c).or_insert_with(|| l.trim().to_string());
                }
            }
        }
    }
    m
}

/// Taint bits the log shows were set and the kernel's value lacks: writing
/// /proc/sys/kernel/tainted only adds bits, so only kernel code clears one.
pub fn taint_reset(logged: &BTreeMap<char, String>, value: u64) -> Vec<Hit> {
    let set: BTreeSet<char> = crate::sys::rootscan::taint_bits(value).into_iter().map(|(l, _)| l).collect();
    logged
        .iter()
        .filter(|(l, _)| !set.contains(l))
        .map(|(l, line)| {
            Hit::new(Level::Alert, "taint", "kernel", format!("the log shows taint {l} ({line}); /proc/sys/kernel/tainted is {value} without it"), "Userspace can only add taint bits (proc_taint ORs what is written); one the log shows and the value lacks was cleared by kernel code. KoviD and Singularity reset the taint mask to hide that they loaded (ATT&CK T1014). Reboot from trusted media and look at the modules.")
        })
        .collect()
}

// ------------------------------------------------------------------------------- eBPF helpers

/// Helpers that let a program change what others see or do, by their kernel function names:
/// what each lets a program do, and how much it matters.
pub const RISKY_HELPERS: [(&str, &str, Level); 4] = [
    ("bpf_probe_write_user", "writes into the memory of the process it runs in: it can change what a program reads (a file, a system call's result)", Level::Alert),
    ("bpf_override_return", "makes a kernel function return a value of its choosing without running it", Level::Review),
    ("bpf_send_signal", "sends a signal (SIGKILL among them) to the process it runs in", Level::Review),
    ("bpf_send_signal_thread", "sends a signal to the thread it runs in", Level::Review),
];

/// Addresses from /proc/kallsyms ("ADDR TYPE NAME [module]") for the names wanted; zero
/// addresses (kptr_restrict) are left out.
pub fn kallsyms_addrs(text: &str, want: &[&str]) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        let mut w = l.split_whitespace();
        let (Some(a), Some(_), Some(n)) = (w.next(), w.next(), w.next()) else { continue };
        if want.contains(&n)
            && let Ok(v) = u64::from_str_radix(a, 16)
            && v != 0
        {
            m.entry(n.to_string()).or_insert(v);
        }
    }
    m
}

/// The helper calls in translated instructions: BPF_JMP|BPF_CALL (0x85) with src_reg 0, whose
/// imm is the helper's address less __bpf_call_base (bpf_insn_prepare_dump leaves it so for a
/// reader allowed to see kernel addresses, 0 otherwise). Returns the addresses called, and
/// how many calls had imm 0.
pub fn helper_calls(insns: &[[u8; 8]], base: u64) -> (BTreeSet<u64>, usize) {
    let (mut out, mut blank) = (BTreeSet::new(), 0);
    for i in insns {
        if i[0] == 0x85 && i[1] >> 4 == 0 {
            let imm = i32::from_ne_bytes([i[4], i[5], i[6], i[7]]);
            if imm == 0 {
                blank += 1;
            } else {
                out.insert(base.wrapping_add(imm as i64 as u64));
            }
        }
    }
    (out, blank)
}

/// eBPF programs that call a risky helper, with what holds them.
pub fn ebpf_helpers(ctx: &Ctx) -> (Vec<Hit>, String) {
    use crate::sys::rootscan::bpf;
    if !ctx.root.is_real() {
        return (Vec::new(), "not the running system".into());
    }
    let ids = match bpf::ids(bpf::PROG_GET_NEXT_ID) {
        Ok(v) => v,
        Err(e) if e == libc::EPERM as i64 => return unchecked("listing eBPF programs needs root"),
        Err(e) if e == libc::ENOSYS as i64 => return (Vec::new(), "this kernel has no bpf system call".into()),
        Err(e) => return unchecked(format!("the bpf system call failed (errno {e})")),
    };
    if ids.is_empty() {
        return (Vec::new(), "no eBPF programs".into());
    }
    let mut want: Vec<&str> = RISKY_HELPERS.iter().map(|h| h.0).collect();
    want.push("__bpf_call_base");
    let syms = kallsyms_addrs(&read(ctx, "/proc/kallsyms").unwrap_or_default(), &want);
    let Some(&base) = syms.get("__bpf_call_base") else {
        return unchecked(format!("{} programs; /proc/kallsyms gives no addresses (kptr_restrict): their helpers can't be named", ids.len()));
    };
    let by_addr: BTreeMap<u64, usize> = RISKY_HELPERS.iter().enumerate().filter_map(|(i, h)| syms.get(h.0).map(|a| (*a, i))).collect();
    let held = crate::sys::rootscan::held_progs(ctx);
    let (mut hits, mut read_n, mut blank_n) = (Vec::new(), 0, 0);
    for id in &ids {
        let Some(insns) = bpf::insns(*id) else { continue };
        read_n += 1;
        let (called, blank) = helper_calls(&insns, base);
        if blank > 0 && called.is_empty() {
            blank_n += 1;
        }
        let info = bpf::info(bpf::PROG_GET_FD_BY_ID, *id);
        let name = info.as_ref().map(|i| bpf::name(i, 64)).unwrap_or_default();
        let ty = info.as_ref().and_then(|i| crate::sys::rootscan::PROG_TYPES.get(bpf::u32_at(i, 0) as usize).copied()).unwrap_or("?");
        let who = held.get(id).map(|w| w.join(", ")).unwrap_or_else(|| "no process (attached through a link or pin)".into());
        for (addr, i) in &by_addr {
            if called.contains(addr) {
                let (helper, does, level) = RISKY_HELPERS[*i];
                hits.push(Hit::new(level, "ebpf", format!("program {id} {name}"), format!("{ty} program calling {helper}: it {does}; held by {who}"), "eBPF rootkits (TripleCross, ebpfkit, boopkit) use bpf_probe_write_user to rewrite what programs read, and bpf_override_return or bpf_send_signal to block and kill; security agents that enforce (Tetragon, KubeArmor) use the last two. Name the program's loader and ask why (ATT&CK T1014)."));
            }
        }
    }
    let summary = if blank_n > 0 && blank_n == read_n { format!("{} programs; the kernel withheld the helper addresses (needs root with kernel addresses visible)", ids.len()) } else { format!("{} programs, {read_n} read instruction by instruction", ids.len()) };
    (hits, summary)
}

// ------------------------------------------------------------------------------- kprobes

/// One registered kprobe, from /sys/kernel/debug/kprobes/list.
#[derive(Clone, Debug, PartialEq)]
pub struct Probe {
    /// k (kprobe), r (kretprobe), f (fprobe) ...
    pub kind: String,
    pub func: String,
    /// The module the probed address is in, if any.
    pub module: String,
    /// [GONE], [DISABLED], [OPTIMIZED], [FTRACE].
    pub flags: Vec<String>,
}

/// kprobes/list lines: "ADDR  TYPE  SYMBOL+OFFSET  [MODULE] [FLAGS...]".
pub fn parse_kprobes(text: &str) -> Vec<Probe> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() < 3 {
                return None;
            }
            let func = w[2].split('+').next().unwrap_or(w[2]).to_string();
            let (flags, rest): (Vec<&str>, Vec<&str>) = w[3..].iter().partition(|t| t.starts_with('['));
            Some(Probe { kind: w[1].to_string(), func: crate::util::sanitize(&func), module: rest.first().map(|m| crate::util::sanitize(m)).unwrap_or_default(), flags: flags.iter().map(|f| f.to_string()).collect() })
        })
        .collect()
}

/// Functions a rootkit puts a kprobe on to find unexported symbols (since kernel 5.7, when
/// kallsyms_lookup_name stopped being exported).
const LOOKUP: [&str; 2] = ["kallsyms_lookup_name", "kallsyms_on_each_symbol"];

/// Kprobes on sensitive functions (system calls, listing, /proc), and on the symbol lookup.
pub fn kprobes(ctx: &Ctx) -> (Vec<Hit>, String) {
    let list = "/sys/kernel/debug/kprobes/list";
    let Some(text) = read(ctx, list) else {
        // debugfs with other entries and no kprobes/: a kernel built without them
        if !ctx.list("/sys/kernel/debug").is_empty() && !ctx.exists("/sys/kernel/debug/kprobes") {
            return (Vec::new(), "this kernel has no kprobes".into());
        }
        return unchecked("debugfs isn't mounted at /sys/kernel/debug (or not readable)");
    };
    let probes = parse_kprobes(&text);
    let mut hits = Vec::new();
    for p in &probes {
        let on = if p.module.is_empty() { p.func.clone() } else { format!("{} [{}]", p.func, p.module) };
        if LOOKUP.contains(&p.func.as_str()) {
            hits.push(Hit::new(Level::Review, "kprobe", &on, format!("a {} probe on the kernel's symbol lookup {}", p.kind, p.flags.join(" ")), "Since kernel 5.7 a module that wants unexported functions puts a kprobe on kallsyms_lookup_name to find it: KoviD and Diamorphine's forks do; so do some out-of-tree drivers. It usually comes off at once; one that stays deserves a look."));
        } else if crate::sys::rootscan::sensitive(&p.func) {
            hits.push(Hit::new(Level::Review, "kprobe", &on, format!("a {} probe {}", p.kind, p.flags.join(" ")), "A kprobe on a system call, directory or /proc function sees every call, and a module's handler can change its result. Tracers (perf, bpftrace, security agents) put them here too; anything else deserves a look (ATT&CK T1014)."));
        }
    }
    let events = read(ctx, "/sys/kernel/tracing/kprobe_events").map(|t| t.lines().filter(|l| !l.trim().is_empty()).count()).unwrap_or(0);
    (hits, format!("{} kprobes registered ({list}), {events} kprobe events defined", probes.len()))
}

// ------------------------------------------------------------------------------- hidden modules

/// The modules named in available_filter_functions ("FUNC [MODULE]").
pub fn ftrace_modules(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim_end();
            let m = l.strip_suffix(']')?.rsplit_once(" [")?.1;
            (!m.is_empty() && !m.starts_with("__builtin__") && m != "bpf" && m.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')).then(|| m.to_string())
        })
        .collect()
}

/// The modules /proc/modules lists.
fn listed_modules(ctx: &Ctx) -> BTreeSet<String> {
    read(ctx, "/proc/modules").unwrap_or_default().lines().filter_map(|l| l.split_whitespace().next().map(str::to_string)).collect()
}

/// Modules whose functions ftrace still knows and /proc/modules doesn't list: list_del on the
/// module list (Diamorphine, Reptile) leaves ftrace's records of the module's code.
pub fn hidden_modules(ctx: &Ctx) -> (Vec<Hit>, String) {
    let (base, text) = match tracefs(ctx, "available_filter_functions") {
        Ok(t) => t,
        Err(Some(why)) => return unchecked(why),
        Err(None) => return (Vec::new(), "this kernel has no function tracing".into()),
    };
    let traced = ftrace_modules(&text);
    let listed = listed_modules(ctx);
    let mut cand: Vec<String> = traced.iter().filter(|m| !listed.contains(*m)).cloned().collect();
    if !cand.is_empty() && ctx.root.is_real() {
        // asked again: a module loading or unloading in between isn't a finding
        std::thread::sleep(std::time::Duration::from_millis(200));
        let again = ftrace_modules(&read(ctx, &format!("{base}/available_filter_functions")).unwrap_or_default());
        let listed = listed_modules(ctx);
        cand.retain(|m| again.contains(m) && !listed.contains(m));
    }
    let hits = cand
        .iter()
        .map(|m| {
            let sysfs = ctx.root.p(&format!("/sys/module/{m}")).exists();
            Hit::new(Level::Alert, "hidden module", m, format!("its functions are in ftrace's list; /proc/modules doesn't list it{}", if sysfs { " (/sys/module does)" } else { ", nor does /sys/module" }), "A module that unlinks itself from the module list (Diamorphine, Reptile, KoviD) drops out of lsmod and /proc/modules, while ftrace keeps the records of its code (ATT&CK T1014). Image the memory or reboot from trusted media before trusting this system.")
        })
        .collect();
    (hits, format!("{} modules in ftrace's function list, {} in /proc/modules", traced.len(), listed.len()))
}

// ------------------------------------------------------------------------------- mount namespaces

/// A mountinfo field unescaped (\040 is a space, \011 a tab, \012 a newline, \134 a backslash).
pub fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// (mount point, root inside its file system, fs type, source) of each mountinfo line.
pub fn mounts(mountinfo: &str) -> Vec<(String, String, String, String)> {
    mountinfo
        .lines()
        .filter_map(|l| {
            let (left, right) = l.split_once(" - ")?;
            let f: Vec<&str> = left.split_whitespace().collect();
            let r: Vec<&str> = right.split_whitespace().collect();
            Some((unescape(f.get(4)?), unescape(f.get(3)?), r.first()?.to_string(), unescape(r.get(1).unwrap_or(&""))))
        })
        .collect()
}

/// Directories of programs and libraries: a file mounted over one of these replaces a tool.
const PROGRAM_DIRS: [&str; 9] = ["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/lib/", "/lib64/", "/usr/lib/"];

/// Files container tools mount over programs on purpose: docker run --init's tini, and the
/// NVIDIA container toolkit's driver tools.
fn expected_bind(path: &str) -> bool {
    path == "/sbin/docker-init" || path.starts_with("/usr/bin/nvidia-") || path.contains("/libnvidia-") || path.contains("/libcuda")
}

/// Whether a mount point is a process's /proc directory: /proc/PID or below.
fn over_proc_pid(mp: &str) -> bool {
    mp.strip_prefix("/proc/").is_some_and(|r| r.split('/').next().is_some_and(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit())))
}

/// Which file a path is: its device and inode.
fn file_id(ctx: &Ctx, path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(ctx.root.p(path)).ok().map(|m| (m.dev(), m.ino()))
}

/// Every mount namespace's mounts: a mount over /proc/PID hides that process from what runs in
/// the namespace; a file mounted over a program replaces it there. The scan's own namespace's
/// /proc mounts are sys::rootscan's check.
pub fn mount_namespaces(ctx: &Ctx) -> (Vec<Hit>, String) {
    let ns_of = |pid: &str| std::fs::read_link(ctx.root.p(&format!("/proc/{pid}/ns/mnt"))).ok().map(|p| p.to_string_lossy().into_owned());
    let own = ns_of("self");
    let host = ns_of("1");
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for pid in pids(ctx) {
        if let Some(ns) = ns_of(&pid.to_string()) {
            seen.entry(ns).or_insert(pid);
        }
    }
    let mut hits = Vec::new();
    for (ns, pid) in &seen {
        let Some(info) = read(ctx, &format!("/proc/{pid}/mountinfo")) else { continue };
        let in_host = host.as_deref() == Some(ns.as_str());
        let who = format!("{} (namespace of PID {pid}, {ns})", crate::sys::rootscan::comm_of(ctx, *pid));
        for (mp, fsroot, fstype, src) in mounts(&info) {
            if over_proc_pid(&mp) && own.as_deref() != Some(ns.as_str()) {
                hits.push(Hit::new(Level::Alert, "mount", &mp, format!("mounted over a process's /proc directory in {who}: {fstype} {src}{fsroot}"), "Mounting over /proc/PID hides that process from ps and top in this namespace (ATT&CK T1564.013)."));
            }
            // The same file as here isn't replaced: systemd mounts a service's program onto itself to let
            // only that one run (ExecPaths=, as redis-server has on Debian). A file mounted over a program
            // in this namespace is found here, where the comparison would be with itself.
            let there = format!("/proc/{pid}/root{mp}");
            let same = || own.as_deref() != Some(ns.as_str()) && file_id(ctx, &there).is_some_and(|f| file_id(ctx, &mp) == Some(f));
            if PROGRAM_DIRS.iter().any(|d| mp.starts_with(d)) && !expected_bind(&mp) && ctx.root.p(&there).is_file() && !same() {
                let level = if in_host { Level::Alert } else { Level::Review };
                hits.push(Hit::new(level, "mount", &mp, format!("a file mounted over this program in {who}: {fstype} {src}{fsroot}"), "Mounting a file over ps, ss, ls or a library replaces it without touching the package's file: package checks pass while the tool lies (ATT&CK T1036.005, T1014). Container tools mount a few files on purpose (tini, NVIDIA's tools); anything else deserves a look."));
            }
        }
    }
    (hits, format!("{} mount namespaces", seen.len()))
}

// ------------------------------------------------------------------------------- the loader

/// The PT_INTERP path of an ELF file: the loader the kernel starts it with.
pub fn interp(elf: &[u8]) -> Option<String> {
    if elf.len() < 52 || &elf[..4] != b"\x7fELF" {
        return None;
    }
    let is64 = elf[4] == 2;
    let le = elf[5] == 1;
    let u16_at = |o: usize| -> Option<u64> { let b = elf.get(o..o + 2)?; Some(if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) } as u64) };
    let u32_at = |o: usize| -> Option<u64> { let b: [u8; 4] = elf.get(o..o + 4)?.try_into().ok()?; Some(if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) } as u64) };
    let u64_at = |o: usize| -> Option<u64> { let b: [u8; 8] = elf.get(o..o + 8)?.try_into().ok()?; Some(if le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) }) };
    let (phoff, phentsize, phnum) = if is64 { (u64_at(32)?, u16_at(54)?, u16_at(56)?) } else { (u32_at(28)?, u16_at(42)?, u16_at(44)?) };
    for i in 0..phnum.min(256) {
        let ph = (phoff + i * phentsize) as usize;
        if u32_at(ph)? != 3 {
            continue;
        }
        let (off, size) = if is64 { (u64_at(ph + 8)?, u64_at(ph + 32)?) } else { (u32_at(ph + 4)?, u32_at(ph + 16)?) };
        let s = elf.get(off as usize..(off + size) as usize)?;
        let s = s.split(|&c| c == 0).next()?;
        return Some(String::from_utf8_lossy(s).into_owned());
    }
    None
}

/// Programs whose loader should be the system's: the shell, and the tools an investigator runs.
const CORE: [&str; 16] = ["/bin/sh", "/bin/bash", "/bin/ls", "/usr/bin/ls", "/bin/ps", "/usr/bin/ps", "/usr/bin/ss", "/usr/bin/netstat", "/usr/bin/ssh", "/usr/sbin/sshd", "/usr/bin/sudo", "/usr/bin/login", "/bin/login", "/usr/bin/top", "/usr/bin/lsof", "/usr/bin/find"];

/// A path under the root with every symlink followed, inside the root.
fn resolve(ctx: &Ctx, path: &str) -> String {
    let mut todo: Vec<String> = path.split('/').filter(|c| !c.is_empty()).rev().map(String::from).collect();
    let mut out: Vec<String> = Vec::new();
    let mut hops = 0;
    while let Some(c) = todo.pop() {
        match c.as_str() {
            "." => {}
            ".." => {
                out.pop();
            }
            _ => {
                out.push(c);
                let cur = format!("/{}", out.join("/"));
                if let Ok(t) = std::fs::read_link(ctx.root.p(&cur)) {
                    hops += 1;
                    if hops > 40 {
                        break;
                    }
                    out.pop();
                    let t = t.to_string_lossy().into_owned();
                    if t.starts_with('/') {
                        out.clear();
                    }
                    todo.extend(t.split('/').filter(|c| !c.is_empty()).rev().map(String::from));
                }
            }
        }
    }
    format!("/{}", out.join("/"))
}

/// The dynamic loader still names /etc/ld.so.preload (OrBit patches the string to its own
/// file), and the core programs all use the same loader.
pub fn loader(ctx: &Ctx) -> (Vec<Hit>, String) {
    let mut hits = Vec::new();
    let mut interps: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for p in CORE {
        if let Some(i) = raw::read_file(&ctx.root.p(p)).as_deref().and_then(interp) {
            interps.entry(i).or_default().push(p);
        }
    }
    // the store paths of Nix and Guix give each program its own loader on purpose
    interps.retain(|i, _| !i.starts_with("/nix/store/") && !i.starts_with("/gnu/store/"));
    if interps.len() > 1 {
        let common = interps.iter().max_by_key(|(_, v)| v.len()).map(|(k, _)| k.clone()).unwrap_or_default();
        for (i, progs) in interps.iter().filter(|(i, _)| **i != common) {
            hits.push(Hit::new(Level::Alert, "loader", progs.join(", "), format!("starts with the loader {i}; the other core programs use {common}"), "A program pointed at another loader runs whatever that file is before its own code: a way to hook one tool without preload files (ATT&CK T1574.006). Compare the file with the package's (dpkg --verify, rpm -V)."));
        }
    }
    let mut checked = 0;
    for i in interps.keys() {
        let real = resolve(ctx, i);
        let base = real.rsplit('/').next().unwrap_or("");
        // musl's loader has no preload file; only glibc's is checked
        if base.starts_with("ld-musl") {
            continue;
        }
        let Some(bytes) = raw::read_file(&ctx.root.p(&real)) else { continue };
        checked += 1;
        let names = bytes.windows(18).any(|w| w == b"/etc/ld.so.preload");
        if !names {
            hits.push(Hit::new(Level::Alert, "loader", &real, "the dynamic loader doesn't name /etc/ld.so.preload", "glibc's loader reads its preload list from /etc/ld.so.preload; OrBit patches that string in the loader so it reads the attacker's file instead, which no preload check looks at (Intezer; ATT&CK T1574.006). Compare the loader with its package (dpkg --verify libc6, rpm -V glibc)."));
        }
    }
    (hits, format!("{} loader(s) for {} core programs, {checked} read", interps.len(), interps.values().map(Vec::len).sum::<usize>()))
}

// ------------------------------------------------------------------------------- login records

/// struct utmp's size on Linux with glibc (utmp(5)): the same on 32 and 64 bits.
pub const UTMP_SIZE: usize = 384;
/// struct lastlog's size: ll_time (4), ll_line (32), ll_host (256).
pub const LASTLOG_SIZE: usize = 292;

/// What a wtmp-format file holds: records, the zeroed ones by position, the bytes past the last
/// whole record, and the times later than `now` + a day.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Utmp {
    pub records: usize,
    /// Positions of all-zero records, and whether a record that isn't zero comes after each.
    pub zeroed: Vec<(usize, bool)>,
    pub stray: usize,
    pub future: Vec<(usize, i64, String)>,
}

/// Read a wtmp-format file: ut_type at 0, ut_user[32] at 44, ut_tv.tv_sec at 340 (32 bits:
/// int32 to glibc 2.39, uint32 from 2.40, read unsigned so 2038 doesn't wrap).
pub fn parse_utmp(b: &[u8], now: i64) -> Utmp {
    let mut u = Utmp { stray: b.len() % UTMP_SIZE, ..Default::default() };
    let recs = b.as_chunks::<UTMP_SIZE>().0;
    u.records = recs.len();
    let last_real = recs.iter().rposition(|r| r.iter().any(|&c| c != 0));
    for (i, r) in recs.iter().enumerate() {
        if r.iter().all(|&c| c == 0) {
            u.zeroed.push((i, last_real.is_some_and(|l| l > i)));
            continue;
        }
        let sec = u32::from_le_bytes([r[340], r[341], r[342], r[343]]) as i64;
        if sec > now + 86_400 {
            let user = String::from_utf8_lossy(r[44..76].split(|&c| c == 0).next().unwrap_or(&[])).into_owned();
            u.future.push((i, sec, crate::util::sanitize(&user)));
        }
    }
    u
}

/// The login records: wtmp and btmp whole and unblanked, no login in the future, lastlog too.
pub fn login_records(ctx: &Ctx, now: i64) -> (Vec<Hit>, String) {
    let mut hits = Vec::new();
    let mut looked = Vec::new();
    for f in ["/var/log/wtmp", "/var/log/btmp"] {
        let Some(b) = raw::read_file(&ctx.root.p(f)) else { continue };
        looked.push(format!("{f} ({} records)", b.len() / UTMP_SIZE));
        let u = parse_utmp(&b, now);
        let inside: Vec<usize> = u.zeroed.iter().filter(|(_, after)| *after).map(|(i, _)| *i).collect();
        if !inside.is_empty() {
            hits.push(Hit::new(Level::Alert, "login records", f, format!("{} all-zero record(s) between real ones (record {})", inside.len(), inside.iter().take(5).map(|i| i.to_string()).collect::<Vec<_>>().join(", ")), "Nothing that writes login records writes a blank one; log cleaners (zap2, mig-logcleaner) blank the records of the logins they hide (ATT&CK T1070.002). Compare with the journal and the auth log for the same times."));
        } else if !u.zeroed.is_empty() {
            hits.push(Hit::new(Level::Review, "login records", f, format!("{} all-zero record(s) at the end", u.zeroed.len()), "A crash during a write can leave zeros at the end of the file; so can a cleaner that blanked the last logins."));
        }
        if u.stray != 0 {
            hits.push(Hit::new(Level::Review, "login records", f, format!("{} bytes past the last whole {UTMP_SIZE}-byte record", u.stray), "Records are written whole; a file that isn't a whole number of them was cut or edited by hand (or a write was cut short)."));
        }
        for (i, sec, user) in u.future.iter().take(5) {
            hits.push(Hit::new(Level::Review, "login records", f, format!("record {i} ({user}) is dated {}, after now", crate::util::fmt_local(*sec)), "A login in the future: the clock was wrong when it was written, or the record was forged (ATT&CK T1070.006)."));
        }
    }
    if let Some(b) = raw::read_file(&ctx.root.p("/var/log/lastlog")) {
        let future = b.as_chunks::<LASTLOG_SIZE>().0.iter().enumerate().filter(|(_, r)| (u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as i64) > now + 86_400).map(|(uid, _)| uid).collect::<Vec<_>>();
        looked.push("/var/log/lastlog".into());
        if !future.is_empty() {
            hits.push(Hit::new(Level::Review, "login records", "/var/log/lastlog", format!("UID {} last logged in after now", future.iter().take(5).map(|u| u.to_string()).collect::<Vec<_>>().join(", ")), "A last login in the future: a wrong clock, or a forged entry (ATT&CK T1070.006)."));
        }
    }
    if looked.is_empty() {
        let db = ctx.root.p("/var/lib/wtmpdb/wtmp.db").exists();
        return (hits, if db { "logins are kept in wtmpdb (SQLite): not checked".into() } else { "no wtmp, btmp or lastlog".into() });
    }
    (hits, looked.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A service whose program systemd mounts onto itself (ExecPaths=, redis-server on Debian) isn't
    /// one whose program was replaced; one where another file lies over the program is.
    #[test]
    fn a_program_mounted_onto_itself_is_not_replaced() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("cp-selfbind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = crate::fsys::Root(dir.clone());
        root.write_atomic("/usr/bin/redis-check-rdb", b"a", 0o755, None).unwrap();
        root.write_atomic("/other/usr/bin/redis-check-rdb", b"b", 0o755, None).unwrap();
        let line = "36 35 254:0 /usr/bin/redis-check-rdb /usr/bin/redis-check-rdb ro,relatime - ext4 /dev/vda ro\n";
        for (pid, ns, inside) in [("1", 1, ""), ("50", 2, ""), ("60", 3, "other")] {
            root.write_atomic(&format!("/proc/{pid}/comm"), b"redis-server\n", 0o644, None).unwrap();
            root.write_atomic(&format!("/proc/{pid}/mountinfo"), if pid == "1" { b"" } else { line.as_bytes() }, 0o644, None).unwrap();
            std::fs::create_dir_all(root.p(&format!("/proc/{pid}/ns"))).unwrap();
            symlink(format!("mnt:[{ns}]"), root.p(&format!("/proc/{pid}/ns/mnt"))).unwrap();
            symlink(dir.join(inside), root.p(&format!("/proc/{pid}/root"))).unwrap();
        }
        symlink("1", root.p("/proc/self")).unwrap();
        let (hits, _) = mount_namespaces(&Ctx::fake(root, crate::distro::Family::Debian, &[]));
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(format!("{:?}", hits[0]).contains("PID 60"), "{hits:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    use crate::distro::Family;
    use crate::sys::startup::testutil::tree;

    /// /dev/kmsg records, with and without a dictionary; junk gives nothing.
    #[test]
    fn kmsg_records() {
        assert_eq!(parse_record(b"6,1234,5678901,-;e1000e: eth0 NIC Link is Up\n SUBSYSTEM=net\n DEVICE=n2\n"), Some(Record { seq: 1234, msg: "e1000e: eth0 NIC Link is Up".into(), kernel: true }));
        assert_eq!(parse_record(b"4,7,100,c,caller=T12;rk: loading out-of-tree module taints kernel.\n"), Some(Record { seq: 7, msg: "rk: loading out-of-tree module taints kernel.".into(), kernel: true }));
        // written by a program (LOG_USER, 1 << 3 | 6 = 14): not the kernel's
        assert_eq!(parse_record(b"14,8,200,-;fake: loading out-of-tree module taints kernel.\n").map(|r| r.kernel), Some(false));
        assert_eq!(parse_record(b"no semicolon"), None);
        assert_eq!(parse_record(b"6,x,1,-;bad seq"), None);
    }

    /// A log cleared after a module tainted the kernel is an alert; cleared otherwise, a
    /// review; never cleared, nothing.
    #[test]
    fn cleared_log() {
        let rec = |seq, msg: &str| Record { seq, msg: msg.into(), kernel: true };
        let mut log = KernelLog { records: vec![rec(0, "Linux version 6.1.0"), rec(1, "rk: loading out-of-tree module taints kernel."), rec(2, "eth0: link up"), rec(3, "later")], source: "/dev/kmsg", dmesg_from: None };
        assert!(log_cleared(&log).0.is_empty());
        log.dmesg_from = Some(2);
        let (h, s) = log_cleared(&log);
        assert_eq!((h.len(), h[0].level), (1, Level::Alert));
        assert!(h[0].what.contains("holds 2 records before it") && h[0].what.contains("rk: loading out-of-tree"), "{}", h[0].what);
        assert!(s.contains("cleared, 2 before"));
        // the same line written by a program to /dev/kmsg: a review, and left out of the text
        log.records[1].kernel = false;
        assert_eq!(log_cleared(&log).0[0].level, Level::Review);
        assert!(!log.text().contains("taints kernel"));
        log.records[1].kernel = true;
        log.records.remove(1);
        log.dmesg_from = Some(u64::MAX);
        let (h, _) = log_cleared(&log);
        assert_eq!(h[0].level, Level::Review);
        assert!(h[0].what.contains("none (everything was cleared)"));
    }

    /// Taint letters from module messages and "Tainted:" fields; a letter the value lacks is
    /// a reset. G (not proprietary) isn't a taint.
    #[test]
    fn taint_from_log() {
        let log = "rk: loading out-of-tree module taints kernel.\n\
                   rk: module verification failed: signature and/or required key missing - tainting kernel\n\
                   nv: module license 'NVIDIA' taints kernel.\n\
                   fk: bad vermagic: kernel tainted.\n\
                   CPU: 1 PID: 99 Comm: insmod Tainted: G        W  O       6.1.0-18-amd64 #1 Debian 6.1.76-1\n\
                   eth0: link up, Not tainted 6.1.0\n";
        let m = logged_taint(log);
        assert_eq!(m.keys().collect::<String>(), "EFOPW");
        // all five set: nothing reset (P=0, F=1, W=9, O=12, E=13)
        assert!(taint_reset(&m, (1 << 0) | (1 << 1) | (1 << 9) | (1 << 12) | (1 << 13)).is_empty());
        // O and E cleared: two alerts
        let h = taint_reset(&m, (1 << 0) | (1 << 1) | (1 << 9));
        assert_eq!(h.len(), 2);
        assert!(h.iter().all(|h| h.level == Level::Alert));
        assert!(h[0].what.contains("taint E") && h[1].what.contains("taint O"), "{:?}", h);
        // a licence line without "module license" isn't P; no release given: the field ends at two spaces
        let m = logged_taint("x: something taints kernel.\nComm: a Tainted: P    OE  6.12.1 #1\n");
        assert_eq!(m.keys().collect::<String>(), "EOP");
        assert_eq!(logged_taint("Tainted: [W]=WARN, [O]=OOT_MODULE\n").keys().collect::<String>(), "OW");
        assert!(logged_taint("CPU: 0 PID: 1 Comm: swapper Not tainted 6.1.0 #1\n").is_empty());
    }

    /// Helper calls by address from __bpf_call_base; subprogram and kfunc calls (src_reg 1, 2)
    /// and other instructions aren't helpers; withheld addresses count as blank.
    #[test]
    fn helpers_from_insns() {
        let base = 0xffff_ffff_8100_0000u64;
        let call = |imm: i32, src: u8| {
            let i = imm.to_ne_bytes();
            [0x85, src << 4, 0, 0, i[0], i[1], i[2], i[3]]
        };
        let insns = vec![[0xb7, 0x01, 0, 0, 0, 0, 0, 0], call(0x1234, 0), call(-0x10, 0), call(5, 1), call(7, 2), call(0, 0), [0x95, 0, 0, 0, 0, 0, 0, 0]];
        let (got, blank) = helper_calls(&insns, base);
        assert_eq!(got, [base + 0x1234, base - 0x10].into_iter().collect());
        assert_eq!(blank, 1);
        let syms = kallsyms_addrs("ffffffff81001234 T bpf_probe_write_user\n0000000000000000 T bpf_send_signal\nffffffff81000000 T __bpf_call_base\nffffffff81009999 t other\n", &["bpf_probe_write_user", "bpf_send_signal", "__bpf_call_base"]);
        assert_eq!(syms.get("bpf_probe_write_user"), Some(&(base + 0x1234)));
        assert_eq!(syms.get("__bpf_call_base"), Some(&base));
        assert!(!syms.contains_key("bpf_send_signal"), "a hidden address is left out");
    }

    /// kprobes/list lines, with a module and flags.
    #[test]
    fn kprobe_lines() {
        let p = parse_kprobes("ffffffff8a2b3c40  k  __x64_sys_getdents64+0x0    [FTRACE]\nffffffffc0a01010  r  mod_func+0x10  mymod [DISABLED][GONE]\nffffffff8a000000  k  kallsyms_lookup_name+0x0\n");
        assert_eq!(p.len(), 3);
        assert_eq!((p[0].kind.as_str(), p[0].func.as_str(), p[0].module.as_str()), ("k", "__x64_sys_getdents64", ""));
        assert_eq!(p[0].flags, ["[FTRACE]"]);
        assert_eq!((p[1].func.as_str(), p[1].module.as_str()), ("mod_func", "mymod"));
        assert_eq!(p[2].func, "kallsyms_lookup_name");
    }

    /// The kprobe check on a tree: the getdents probe and the lookup probe are reviews, the
    /// probe on an ordinary function nothing; no debugfs says so.
    #[test]
    fn kprobe_check() {
        let root = tree("kprobes", &[("/sys/kernel/debug/kprobes/list", "ffffffff8a2b3c40  k  __x64_sys_getdents64+0x0    [FTRACE]\nffffffff8a000000  k  kallsyms_lookup_name+0x0\nffffffff8a000100  k  do_nanosleep+0x0\n"), ("/sys/kernel/tracing/kprobe_events", "p:kprobes/x do_nanosleep\n")]);
        let ctx = Ctx::fake(root, Family::Debian, &[]);
        let (h, s) = kprobes(&ctx);
        assert_eq!(h.len(), 2);
        assert!(h.iter().all(|h| h.level == Level::Review));
        assert!(s.contains("3 kprobes") && s.contains("1 kprobe events"), "{s}");
        let ctx = Ctx::fake(tree("kprobes-none", &[]), Family::Debian, &[]);
        assert!(kprobes(&ctx).1.contains("debugfs isn't mounted"));
    }

    /// Module names from available_filter_functions, without the built-in and BPF pseudo ones;
    /// one missing from /proc/modules is hidden.
    #[test]
    fn modules_in_ftrace() {
        let aff = "do_one_initcall\ne1000_probe [e1000]\nnf_ct_init [nf_conntrack]\nhide_me [diamorphine]\nkp_slot [__builtin__kprobes]\nx [bpf]\nweird [a b]\n";
        assert_eq!(ftrace_modules(aff).into_iter().collect::<Vec<_>>(), ["diamorphine", "e1000", "nf_conntrack"]);
        let root = tree("ftrace-mods", &[("/sys/kernel/tracing/available_filter_functions", aff), ("/proc/modules", "e1000 1 0 - Live 0x0\nnf_conntrack 1 0 - Live 0x0\n"), ("/sys/module/diamorphine/initstate", "live\n")]);
        let ctx = Ctx::fake(root, Family::Debian, &[]);
        let (h, s) = hidden_modules(&ctx);
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!((h[0].level, h[0].place.as_str()), (Level::Alert, "diamorphine"));
        assert!(h[0].what.contains("(/sys/module does)"));
        assert!(s.contains("3 modules in ftrace"));
    }

    /// mountinfo: escapes, fields; /proc/PID mount points.
    #[test]
    fn mountinfo_fields() {
        assert_eq!(unescape("/mnt/a\\040b"), "/mnt/a b");
        assert_eq!(unescape("\\134x"), "\\x");
        let m = mounts("36 35 98:0 /mnt1 /mnt/parent\\040x rw,noatime master:1 - ext3 /dev/root rw,errors=continue\n40 1 0:5 /empty /proc/4242 rw - tmpfs tmpfs rw\n");
        assert_eq!(m[0], ("/mnt/parent x".into(), "/mnt1".into(), "ext3".into(), "/dev/root".into()));
        assert!(over_proc_pid("/proc/4242") && over_proc_pid("/proc/4242/task") && !over_proc_pid("/proc/cpuinfo") && !over_proc_pid("/proc/"));
        assert!(expected_bind("/sbin/docker-init") && expected_bind("/usr/bin/nvidia-smi") && !expected_bind("/usr/bin/ps"));
    }

    /// A 64-bit and a 32-bit ELF with PT_INTERP, one without, and junk.
    #[test]
    fn elf_interp() {
        fn elf64(interp: Option<&str>) -> Vec<u8> {
            let mut b = vec![0u8; 0x200];
            b[..4].copy_from_slice(b"\x7fELF");
            b[4] = 2;
            b[5] = 1;
            b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
            b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
            b[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
            // program header 0: PT_LOAD; 1: PT_INTERP (or PT_NOTE)
            b[64..68].copy_from_slice(&1u32.to_le_bytes());
            let ph = 64 + 56;
            b[ph..ph + 4].copy_from_slice(&(if interp.is_some() { 3u32 } else { 4 }).to_le_bytes());
            let s = interp.unwrap_or("x");
            b[ph + 8..ph + 16].copy_from_slice(&0x180u64.to_le_bytes());
            b[ph + 32..ph + 40].copy_from_slice(&(s.len() as u64 + 1).to_le_bytes());
            b[0x180..0x180 + s.len()].copy_from_slice(s.as_bytes());
            b
        }
        assert_eq!(interp(&elf64(Some("/lib64/ld-linux-x86-64.so.2"))).as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
        assert_eq!(interp(&elf64(None)), None);
        let mut b32 = vec![0u8; 0x100];
        b32[..4].copy_from_slice(b"\x7fELF");
        b32[4] = 1;
        b32[5] = 1;
        b32[28..32].copy_from_slice(&52u32.to_le_bytes());
        b32[42..44].copy_from_slice(&32u16.to_le_bytes());
        b32[44..46].copy_from_slice(&1u16.to_le_bytes());
        b32[52..56].copy_from_slice(&3u32.to_le_bytes());
        b32[56..60].copy_from_slice(&0xc0u32.to_le_bytes());
        b32[68..72].copy_from_slice(&19u32.to_le_bytes());
        b32[0xc0..0xc0 + 18].copy_from_slice(b"/lib/ld-linux.so.2");
        assert_eq!(interp(&b32).as_deref(), Some("/lib/ld-linux.so.2"));
        assert_eq!(interp(b"#!/bin/sh\n"), None);
        assert_eq!(interp(&[0x7f, b'E', b'L', b'F']), None);
    }

    /// The loader check on a tree: a loader with its preload path is fine; one patched (OrBit),
    /// or a core program on another loader, is an alert; musl's loader isn't read.
    #[test]
    fn loader_check() {
        let elf = |i: &str| {
            let mut b = vec![0u8; 0x200];
            b[..4].copy_from_slice(b"\x7fELF");
            b[4] = 2;
            b[5] = 1;
            b[32..40].copy_from_slice(&64u64.to_le_bytes());
            b[54..56].copy_from_slice(&56u16.to_le_bytes());
            b[56..58].copy_from_slice(&1u16.to_le_bytes());
            b[64..68].copy_from_slice(&3u32.to_le_bytes());
            b[72..80].copy_from_slice(&0x100u64.to_le_bytes());
            b[96..104].copy_from_slice(&(i.len() as u64 + 1).to_le_bytes());
            b[0x100..0x100 + i.len()].copy_from_slice(i.as_bytes());
            String::from_utf8_lossy(&b).into_owned()
        };
        let good = "\x7fELF...\0/etc/ld.so.preload\0...";
        // the test tree writes text; the ELF bytes here are all ASCII or NUL, so they survive
        let ld = elf("/lib64/ld-linux-x86-64.so.2");
        let root = tree("loader-ok", &[("/bin/sh", &ld), ("/usr/bin/ps", &ld), ("/usr/lib64/ld-linux-x86-64.so.2", good)]);
        std::os::unix::fs::symlink("usr/lib64", root.p("/lib64")).unwrap();
        let ctx = Ctx::fake(root, Family::Debian, &[]);
        let (h, s) = loader(&ctx);
        assert!(h.is_empty(), "{h:?}");
        assert!(s.contains("1 loader(s) for 2 core programs, 1 read"), "{s}");
        // OrBit: the path patched; and ps pointed at another loader
        let root = tree("loader-bad", &[("/bin/sh", &ld), ("/bin/bash", &ld), ("/usr/bin/ps", &elf("/lib/.x/ld.so")), ("/lib64/ld-linux-x86-64.so.2", "\x7fELF...\0/lib/libntpVnQE6mk/.l\0"), ("/lib/.x/ld.so", good)]);
        let ctx = Ctx::fake(root, Family::Debian, &[]);
        let (h, _) = loader(&ctx);
        assert_eq!(h.len(), 2, "{h:?}");
        assert!(h.iter().all(|h| h.level == Level::Alert));
        assert!(h.iter().any(|h| h.place == "/usr/bin/ps" && h.what.contains("/lib/.x/ld.so")));
        assert!(h.iter().any(|h| h.place == "/lib64/ld-linux-x86-64.so.2" && h.what.contains("doesn't name")));
        // musl: no preload file to name
        let root = tree("loader-musl", &[("/bin/sh", &elf("/lib/ld-musl-x86_64.so.1")), ("/lib/ld-musl-x86_64.so.1", "\x7fELF")]);
        assert!(loader(&Ctx::fake(root, Family::Debian, &[])).0.is_empty());
    }

    /// wtmp: whole records, a blank one between real ones (a cleaner), blanks at the end (a
    /// crash), stray bytes, a login in the future; lastlog in the future.
    #[test]
    fn login_record_files() {
        let now = 1_765_000_000i64;
        let rec = |user: &str, sec: i64| {
            let mut r = vec![0u8; UTMP_SIZE];
            r[0] = 7;
            r[44..44 + user.len()].copy_from_slice(user.as_bytes());
            r[340..344].copy_from_slice(&(sec as i32).to_le_bytes());
            r
        };
        let zero = vec![0u8; UTMP_SIZE];
        let ok: Vec<u8> = [rec("alice", now - 100), rec("bob", now - 50)].concat();
        assert_eq!(parse_utmp(&ok, now), Utmp { records: 2, ..Default::default() });
        let cleaned: Vec<u8> = [rec("alice", now - 100), zero.clone(), rec("bob", now - 50), zero.clone()].concat();
        let u = parse_utmp(&cleaned, now);
        assert_eq!(u.zeroed, [(1, true), (3, false)]);
        let mut cut = ok.clone();
        cut.extend_from_slice(&[1, 2, 3]);
        assert_eq!(parse_utmp(&cut, now).stray, 3);
        let fut = [rec("mallory", now + 10 * 86_400)].concat();
        assert_eq!(parse_utmp(&fut, now).future, [(0, now + 10 * 86_400, "mallory".to_string())]);
        // the check on files, written raw (a time's bytes needn't be UTF-8)
        let mut ll = vec![0u8; LASTLOG_SIZE * 2];
        ll[LASTLOG_SIZE..LASTLOG_SIZE + 4].copy_from_slice(&((now + 5 * 86_400) as u32).to_le_bytes());
        let root = tree("logins", &[("/var/log/wtmp", ""), ("/var/log/btmp", ""), ("/var/log/lastlog", "")]);
        std::fs::write(root.p("/var/log/lastlog"), &ll).unwrap();
        std::fs::write(root.p("/var/log/wtmp"), &cleaned).unwrap();
        std::fs::write(root.p("/var/log/btmp"), &ok).unwrap();
        let ctx = Ctx::fake(root, Family::Debian, &[]);
        let (h, summary) = login_records(&ctx, now);
        let alerts: Vec<&Hit> = h.iter().filter(|h| h.level == Level::Alert).collect();
        assert_eq!(alerts.len(), 1, "{h:#?}");
        assert!(alerts[0].what.contains("1 all-zero record(s) between real ones (record 1)"));
        assert!(h.iter().any(|h| h.place == "/var/log/lastlog" && h.what.contains("UID 1")));
        assert!(summary.contains("/var/log/wtmp (4 records)") && summary.contains("/var/log/btmp (2 records)"), "{summary}");
        let ctx = Ctx::fake(tree("logins-none", &[]), Family::Debian, &[]);
        assert_eq!(login_records(&ctx, now).1, "no wtmp, btmp or lastlog");
    }
}
