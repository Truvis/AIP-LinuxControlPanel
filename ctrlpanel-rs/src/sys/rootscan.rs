// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The rootkit scan: cross-views. A kernel rootkit filters what the kernel reports through one
//! path (a directory listing, /proc/net, the list of eBPF programs), and usually not through
//! another, so this asks twice and reports the difference. Each check is grounded in a family
//! seen in the wild, and each finding names its ATT&CK technique.
//!
//! | Check | The two views | Families that would show | Reference |
//! |---|---|---|---|
//! | Hidden processes (deep) | kill(pid, 0) and getpriority() over every PID vs getdents64 on /proc; threads mapped to their process by Tgid; Diamorphine's PF_INVISIBLE (0x01000000) in the flags of one found | Diamorphine, PUMAKIT, KoviD, LinkPro | ATT&CK T1014; unhide(8); proc_pid_task(5); diamorphine.h |
//! | Mounts over /proc/PID | /proc/self/mountinfo | process hiding by bind mount | ATT&CK T1564.013 |
//! | Hidden sockets | /proc/net/{tcp,udp}{,6} (read directly) vs netlink (ss) | Reptile, Syslogk, LinkPro hook tcp4_seq_show | ATT&CK T1014 |
//! | Hidden ports (deep) | bind() on every TCP and UDP port vs /proc/net | the same, and hooks on netlink too | unhide-tcp(8) |
//! | eBPF | bpf(BPF_PROG_GET_NEXT_ID) vs PROG_GET_FD_BY_ID on every ID up to past the highest, and vs the prog_id of every bpf-prog descriptor in /proc/PID/fdinfo; map names; pins in /sys/fs/bpf; the kernel's bpf_probe_write_user warning (up to 6.13) | LinkPro hides its programs from the ID list, not from GET_FD_BY_ID or fdinfo | include/uapi/linux/bpf.h; kernel/trace/bpf_trace.c; Synacktiv; Datadog Security Labs |
//! | Packet filters | `ss -0pb`: the classic BPF filters on packet sockets, and BPFDoor's magic constants | BPFDoor | ATT&CK T1205.002; Trend Micro |
//! | ftrace hooks | /sys/kernel/tracing/enabled_functions (and touched_functions): a callback that may change the instruction pointer ("I") on a system call, directory or /proc function | PUMAKIT, KoviD, Caraxes | Documentation/trace/ftrace.rst |
//! | Package verification (deep) | the files of system tools, core libraries and PAM modules vs dpkg --verify, rpm -V or pacman -Qkk | Skidmap's pam_unix and rm, Ebury's libkeyutils | ATT&CK T1554, T1556.003 |
//! | Known files | stat() of files named in the reports, and whether their directory lists them | Reptile, Symbiote, BPFDoor, Syslogk, Mélofée, PUMAKIT, LinkPro, Skidmap | the reports cited per path |
//! | Directory link counts | st_nlink - 2 vs the subdirectories getdents64 shows (ext4, XFS, tmpfs) | names filtered by filldir hooks | ATT&CK T1564.001 |
//! | Kernel taint | /proc/sys/kernel/tainted, and modules named in the kernel's taint messages | force-loaded and unsigned modules | admin-guide/tainted-kernels.rst; kernel/module/main.c |
//! | Immutable files | FS_IOC_GETFLAGS on persistence files | locked persistence (TeamTNT) | ATT&CK T1222.002; chattr(1) |
//! | Parent kthreadd | /proc/PID/stat: a user process whose parent is PID 2 | PUMAKIT runs commands under kthreadd | Elastic Security Labs |
//!
//! More views are in sys::hiding (the kernel log, taint resets, eBPF helpers, kprobes, hidden
//! modules, mount namespaces, the loader, login records).
//!
//! Limits: a rootkit that hooks both views agrees with itself; one that resets the taint flags
//! and filters the log's taint messages too (Singularity) leaves none. A clean scan is evidence, not proof. Nothing here runs or loads
//! anything a rootkit could be; the bind probe holds each port for a moment and lets it go.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::security::Ctx;
use crate::sys::fds;
use crate::sys::preload::{raw, Hit, Level};

/// What a scan found, and what each check looked at.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    /// The findings, worst first.
    pub hits: Vec<Hit>,
    /// Per check: what it covered, or why it couldn't run.
    pub ran: Vec<Ran>,
}

/// One check's coverage.
#[derive(Clone, Debug, Serialize)]
pub struct Ran {
    /// The check.
    pub check: &'static str,
    /// What it looked at, or why it was skipped.
    pub summary: String,
}

impl Report {
    /// Add a check's hits and coverage.
    fn add(&mut self, check: &'static str, (hits, summary): (Vec<Hit>, String)) {
        self.hits.extend(hits);
        self.ran.push(Ran { check, summary });
    }
}

/// How the summary of a check that couldn't look starts (no ss, no tracefs, not root): it found
/// nothing because it saw nothing, so the audit reports it as unknown, never as a pass.
pub const UNCHECKED: &str = "not checked: ";

/// Nothing found, and why nothing was looked at.
pub(crate) fn unchecked(why: impl std::fmt::Display) -> (Vec<Hit>, String) {
    (Vec::new(), format!("{UNCHECKED}{why}"))
}

/// Where tracefs has `file`: its own mount or the one in debugfs. Err: why it can't be read, or
/// None when tracefs is there without the file, which a kernel built without function tracing
/// doesn't have (and then nothing can hook through it).
pub(crate) fn tracefs(ctx: &Ctx, file: &str) -> Result<(&'static str, String), Option<String>> {
    let bases = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];
    let Some(b) = bases.into_iter().find(|b| ctx.root.p(&format!("{b}/{file}")).exists()) else {
        let mounted = bases.iter().any(|b| ctx.root.p(&format!("{b}/current_tracer")).exists());
        return Err((!mounted).then(|| "tracefs isn't mounted at /sys/kernel/tracing".into()));
    };
    read(ctx, &format!("{b}/{file}")).map(|t| (b, t)).ok_or_else(|| Some(format!("{b}/{file} can't be read")))
}

/// A file read with a direct system call (a preloaded library can't filter it), as text.
fn read(ctx: &Ctx, path: &str) -> Option<String> {
    raw::read_file(&ctx.root.p(path)).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Run a command now: Ctx::cmd keeps the first answer for the whole audit, and a re-check
/// needs a new one (the tests' scripted output still comes from the context).
fn fresh(ctx: &Ctx, argv: &[&str]) -> crate::util::Output {
    if ctx.is_fake() { ctx.cmd(argv) } else { crate::util::run(argv) }
}

/// The numeric names in a directory listing.
fn numbers(names: Vec<String>) -> BTreeSet<u32> {
    names.into_iter().filter_map(|n| n.parse().ok()).collect()
}

/// A process's name, for a finding.
fn comm(ctx: &Ctx, pid: u32) -> String {
    read(ctx, &format!("/proc/{pid}/comm")).map(|s| s.trim().to_string()).unwrap_or_else(|| "?".into())
}

// ------------------------------------------------------------------------------- processes

/// The IDs that answered kill(pid, 0) or getpriority() but aren't in the kernel's /proc listing,
/// as processes: a thread's ID (never listed: proc_pid_task(5)) counts as its process, given by
/// `tgid`, and is fine when that process is listed.
pub fn unlisted(listed: &BTreeSet<u32>, answered: &BTreeSet<u32>, tgid: impl Fn(u32) -> Option<u32>) -> Vec<u32> {
    let mut out = BTreeSet::new();
    for &id in answered.difference(listed) {
        match tgid(id) {
            Some(t) if t != id => {
                if !listed.contains(&t) {
                    out.insert(t);
                }
            }
            _ => {
                out.insert(id);
            }
        }
    }
    out.into_iter().collect()
}

/// The Tgid line of a /proc/ID/status.
pub fn status_tgid(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("Tgid:")).and_then(|v| v.trim().parse().ok())
}

/// This thread's errno.
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Whether `pid` answers kill(pid, 0) and getpriority(), each on its own.
fn answers(pid: u32) -> (bool, bool) {
    // SAFETY: signal 0 checks that the process exists and sends nothing.
    let k = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 || errno() == libc::EPERM;
    // SAFETY: errno belongs to this thread; getpriority only reads. It can return -1 as a real
    // priority, so errno is cleared first and read after.
    let g = unsafe {
        *libc::__errno_location() = 0;
        let p = libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t);
        !(p == -1 && errno() == libc::ESRCH)
    };
    (k, g)
}

/// Every PID up to pid_max probed with two system calls, against the kernel's /proc listing; a
/// candidate counts only if it is still unlisted a moment later. Also the PIDs the two calls
/// disagree on, which only a hooked call explains. About a second on a server.
pub fn hidden_processes(ctx: &Ctx) -> (Vec<Hit>, String) {
    if !ctx.root.is_real() {
        return unchecked("not the running system");
    }
    let max: u32 = read(ctx, "/proc/sys/kernel/pid_max").and_then(|s| s.trim().parse().ok()).unwrap_or(32768).min(4_194_304);
    let list = || raw::list_dir(&ctx.root.p("/proc")).map(numbers);
    let Some(listed) = list() else { return unchecked("/proc couldn't be listed") };
    let (mut answered, mut disagree) = (BTreeSet::new(), Vec::new());
    for pid in 1..=max {
        let (k, g) = answers(pid);
        if k || g {
            answered.insert(pid);
        }
        if k != g {
            disagree.push(pid);
        }
    }
    let tgid = |id: u32| read(ctx, &format!("/proc/{id}/status")).as_deref().and_then(status_tgid);
    let first = unlisted(&listed, &answered, tgid);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let again = list().unwrap_or_default();
    let mut hits = Vec::new();
    for pid in first {
        let (k, g) = answers(pid);
        if (k || g) && !again.contains(&pid) {
            // Diamorphine marks what it hides with its PF_INVISIBLE flag (0x01000000, a value
            // the kernel leaves unused): the flags field of /proc/PID/stat still shows it
            let marked = read(ctx, &format!("/proc/{pid}/stat")).as_deref().and_then(stat_ppid_flags).is_some_and(|(_, f)| f & PF_INVISIBLE != 0);
            let what = if marked { "answers kill(0) and getpriority, but the kernel's /proc listing leaves it out; its flags carry Diamorphine's PF_INVISIBLE (0x01000000)" } else { "answers kill(0) and getpriority, but the kernel's /proc listing leaves it out" };
            hits.push(Hit::new(Level::Alert, "hidden process", format!("PID {pid} {}", comm(ctx, pid)), what, "A kernel hook on getdents hides it (Diamorphine, PUMAKIT, KoviD do this; ATT&CK T1014). /proc/PID can still be opened: look at its exe, cmdline and maps, and capture memory before rebooting."));
        }
    }
    for pid in disagree {
        let (k, g) = answers(pid);
        if k != g {
            hits.push(Hit::new(Level::Alert, "hidden process", format!("PID {pid} {}", comm(ctx, pid)), format!("kill(0) says it {}, getpriority says it {}", if k { "exists" } else { "doesn't" }, if g { "exists" } else { "doesn't" }), "Two system calls disagree about the same process: one of them is hooked (Reptile hooks kill; ATT&CK T1014)."));
        }
    }
    (hits, format!("{max} PIDs probed with kill(0) and getpriority; {} processes and threads answered, {} processes listed", answered.len(), listed.len()))
}

/// Mount points over /proc/PID in a mountinfo (the fifth field).
pub fn proc_mounts(mountinfo: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .filter(|m| m.strip_prefix("/proc/").and_then(|r| r.split('/').next()).is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())))
        .map(crate::util::sanitize)
        .collect()
}

/// A mount over /proc/PID hides that process from ps and top: they find an empty or other
/// directory there.
pub fn proc_mount_hits(ctx: &Ctx) -> (Vec<Hit>, String) {
    let Some(mi) = read(ctx, "/proc/self/mountinfo") else { return unchecked("mountinfo couldn't be read") };
    let hits = proc_mounts(&mi)
        .into_iter()
        .map(|m| Hit::new(Level::Alert, "proc mount", &m, "something is mounted over this process's /proc directory", format!("Tools that read {m} see what was mounted there, not the process: a known way to hide one (ATT&CK T1564.013). `umount {m}` shows it again.")))
        .collect();
    (hits, format!("{} mounts read", mi.lines().count()))
}

// ------------------------------------------------------------------------------- sockets

/// Local ports in /proc/net/tcp or udp text (every state), as (protocol, port).
pub fn proc_ports(proto: &'static str, text: &str) -> BTreeSet<(&'static str, u16)> {
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter_map(|local| local.rsplit_once(':').and_then(|(_, p)| u16::from_str_radix(p, 16).ok()))
        .filter(|p| *p != 0)
        .map(|p| (proto, p))
        .collect()
}

/// Local ports in `ss -tuanH` output (Netid, State, Recv-Q, Send-Q, Local, Peer).
pub fn ss_ports(out: &str) -> BTreeSet<(&'static str, u16)> {
    out.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let proto = match *w.first()? {
                "tcp" => "tcp",
                "udp" => "udp",
                _ => return None,
            };
            let port = w.get(4)?.rsplit_once(':')?.1.parse::<u16>().ok().filter(|p| *p != 0)?;
            Some((proto, port))
        })
        .collect()
}

/// Every local port /proc/net lists, IPv4 and IPv6 together, read directly.
fn proc_all_ports(ctx: &Ctx) -> Option<BTreeSet<(&'static str, u16)>> {
    let mut v = BTreeSet::new();
    for (proto, file) in [("tcp", "tcp"), ("tcp", "tcp6"), ("udp", "udp"), ("udp", "udp6")] {
        if let Some(t) = read(ctx, &format!("/proc/net/{file}")) {
            v.extend(proc_ports(proto, &t));
        }
    }
    (!v.is_empty() || ctx.root.p("/proc/net/tcp").exists()).then_some(v)
}

/// Sockets that netlink (ss) reports and /proc/net doesn't: a hook on tcp4_seq_show and its
/// relatives hides them from netstat and /proc only. Asked twice, so a connection that came or
/// went between the reads isn't counted.
pub fn hidden_sockets(ctx: &Ctx) -> (Vec<Hit>, String) {
    if !ctx.have("ss") {
        return unchecked("ss isn't installed (iproute2)");
    }
    let round = || -> Option<Vec<(&'static str, u16)>> {
        let proc = proc_all_ports(ctx)?;
        let o = fresh(ctx, &["ss", "-tuanH"]);
        let ss = ss_ports(&o.out);
        Some(ss.difference(&proc).copied().collect())
    };
    let (Some(a), Some(b)) = (round(), round()) else { return unchecked("/proc/net couldn't be read") };
    let hits = a
        .into_iter()
        .filter(|x| b.contains(x))
        .map(|(proto, port)| Hit::new(Level::Alert, "hidden socket", format!("{proto} port {port}"), "netlink (ss) reports a socket on it; /proc/net doesn't list it", "A hook on the /proc/net seq_show functions hides it from netstat and /proc (Reptile, Syslogk, LinkPro; ATT&CK T1014). ss -tuanp names the program."))
        .collect();
    (hits, "TCP and UDP sockets: /proc/net (read directly) vs netlink (ss), twice".into())
}

/// Whether `port` is taken for this protocol and family: bind() fails with EADDRINUSE.
fn port_taken(stream: bool, v6: bool, port: u16) -> bool {
    let (dom, ty) = (if v6 { libc::AF_INET6 } else { libc::AF_INET }, if stream { libc::SOCK_STREAM } else { libc::SOCK_DGRAM });
    // SAFETY: a socket this function owns and closes; the address structs are zeroed and filled
    // as bind(2) expects for each family.
    unsafe {
        let fd = libc::socket(dom, ty | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let r = if v6 {
            let one: libc::c_int = 1;
            libc::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &one as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            let mut a: libc::sockaddr_in6 = std::mem::zeroed();
            a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            a.sin6_port = port.to_be();
            libc::bind(fd, &a as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        } else {
            let mut a: libc::sockaddr_in = std::mem::zeroed();
            a.sin_family = libc::AF_INET as libc::sa_family_t;
            a.sin_port = port.to_be();
            libc::bind(fd, &a as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        };
        let taken = r != 0 && errno() == libc::EADDRINUSE;
        libc::close(fd);
        taken
    }
}

/// Whether something accepts a TCP connection on `port` over loopback: a listener /proc/net
/// doesn't show. A socket that is only bound refuses it.
fn answers_tcp(port: u16) -> bool {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)].into_iter().any(|ip| TcpStream::connect_timeout(&SocketAddr::new(ip, port), std::time::Duration::from_millis(300)).is_ok())
}

/// What a port that bind() finds taken and /proc/net doesn't list is, by whether it answers.
/// /proc/net/tcp has only sockets that listen or are connected: one a program bound and did
/// nothing else with (a reserved port, a client about to connect) is missing there on any
/// system (`ss --bound-inactive` lists them, iproute2 and Linux 6.8 on), so it is for review. UDP
/// sockets are listed from bind() on.
fn hidden_port(proto: &str, port: u16, answers: bool) -> Hit {
    let place = format!("{proto} port {port}");
    if proto == "udp" || answers {
        let what = if answers { "it accepts connections; /proc/net lists nothing on it" } else { "bind() says something holds it; /proc/net lists nothing on it" };
        return Hit::new(Level::Alert, "hidden port", place, what, "A socket hidden from /proc/net, and from netlink if ss doesn't show it either: a kernel hook (ATT&CK T1014). lsof -i and ss may be hooked the same way: look from outside (a port scan from another host).");
    }
    Hit::new(Level::Review, "hidden port", place, "a program holds it without listening; /proc/net doesn't list such sockets", "Usually a program that reserved the port or is about to connect from it: `ss --bound-inactive -tnp` names it (iproute2 6.8). A listener a rootkit hides that refuses loopback connections looks the same (ATT&CK T1014).")
}

/// Every TCP and UDP port, IPv4 and IPv6, tried with bind(); a taken port that /proc/net
/// doesn't list, twice, is hidden (what unhide-tcp does), or only bound (see [`hidden_port`]).
/// Each port is held for a moment only.
pub fn hidden_ports(ctx: &Ctx) -> (Vec<Hit>, String) {
    if !ctx.root.is_real() {
        return (Vec::new(), "not the running system".into());
    }
    let Some(known) = proc_all_ports(ctx) else { return unchecked("/proc/net couldn't be read") };
    let mut cand = Vec::new();
    for (stream, proto) in [(true, "tcp"), (false, "udp")] {
        for port in 1..=u16::MAX {
            if !known.contains(&(proto, port)) && (port_taken(stream, false, port) || port_taken(stream, true, port)) {
                cand.push((stream, proto, port));
            }
        }
    }
    let known = proc_all_ports(ctx).unwrap_or_default();
    let hits = cand
        .into_iter()
        .filter(|(stream, proto, port)| !known.contains(&(*proto, *port)) && (port_taken(*stream, false, *port) || port_taken(*stream, true, *port)))
        .map(|(stream, proto, port)| hidden_port(proto, port, stream && answers_tcp(port)))
        .collect();
    (hits, "every TCP and UDP port, IPv4 and IPv6, tried with bind() against /proc/net".into())
}

// ------------------------------------------------------------------------------- eBPF

/// The bpf(2) commands (enum bpf_cmd in include/uapi/linux/bpf.h, kernel 6.12).
pub(crate) mod bpf {
    pub const PROG_GET_NEXT_ID: i64 = 11;
    pub const MAP_GET_NEXT_ID: i64 = 12;
    pub const PROG_GET_FD_BY_ID: i64 = 13;
    pub const MAP_GET_FD_BY_ID: i64 = 14;
    pub const OBJ_GET_INFO_BY_FD: i64 = 15;

    /// bpf(cmd, attr, sizeof attr): the result, or the negative errno.
    pub(crate) fn call(cmd: i64, attr: &mut [u8; 128]) -> i64 {
        // SAFETY: attr is a zeroed bpf_attr-sized buffer the kernel reads (and for the GET
        // commands writes) within its length.
        let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len()) };
        if r < 0 { -(super::errno() as i64) } else { r }
    }

    /// Every ID the kernel lists, from PROG_GET_NEXT_ID or MAP_GET_NEXT_ID: attr.start_id at
    /// offset 0, attr.next_id at 4. Err(errno) when the call itself fails (EPERM without root).
    pub fn ids(cmd: i64) -> Result<Vec<u32>, i64> {
        let (mut v, mut id) = (Vec::new(), 0u32);
        loop {
            let mut a = [0u8; 128];
            a[0..4].copy_from_slice(&id.to_ne_bytes());
            let r = call(cmd, &mut a);
            if r == -(libc::ENOENT as i64) {
                return Ok(v);
            }
            if r < 0 {
                return Err(-r);
            }
            id = u32::from_ne_bytes([a[4], a[5], a[6], a[7]]);
            v.push(id);
            if v.len() > 100_000 {
                return Ok(v);
            }
        }
    }

    /// The info struct of the object with this ID (PROG_GET_FD_BY_ID or MAP_GET_FD_BY_ID, then
    /// OBJ_GET_INFO_BY_FD with attr.info.bpf_fd at 0, info_len at 4 and the buffer at 8).
    pub fn info(get_fd: i64, id: u32) -> Option<[u8; 128]> {
        let mut a = [0u8; 128];
        a[0..4].copy_from_slice(&id.to_ne_bytes());
        let fd = call(get_fd, &mut a);
        if fd < 0 {
            return None;
        }
        let mut info = [0u8; 128];
        let mut b = [0u8; 128];
        b[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
        b[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
        b[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
        let r = call(OBJ_GET_INFO_BY_FD, &mut b);
        // SAFETY: closes the descriptor PROG/MAP_GET_FD_BY_ID returned.
        unsafe { libc::close(fd as i32) };
        (r >= 0).then_some(info)
    }

    /// A program's translated instructions (what the verifier left, as bpftool dumps them), from
    /// OBJ_GET_INFO_BY_FD: struct bpf_prog_info's xlated_prog_len (u32 at 20) is asked for first,
    /// then the instructions with xlated_prog_insns (a pointer at 32). None when the program is
    /// gone or the kernel gives no instructions (no CAP_BPF/CAP_SYS_ADMIN).
    pub fn insns(id: u32) -> Option<Vec<[u8; 8]>> {
        let mut a = [0u8; 128];
        a[0..4].copy_from_slice(&id.to_ne_bytes());
        let fd = call(PROG_GET_FD_BY_ID, &mut a);
        if fd < 0 {
            return None;
        }
        let get = |info: &mut [u8; 128]| -> bool {
            let mut b = [0u8; 128];
            b[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
            b[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
            b[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
            call(OBJ_GET_INFO_BY_FD, &mut b) >= 0
        };
        let mut info = [0u8; 128];
        let len = if get(&mut info) { u32_at(&info, 20) as usize } else { 0 };
        let mut out = None;
        if len > 0 && len % 8 == 0 && len <= 8 << 20 {
            let mut buf = vec![0u8; len];
            let mut info = [0u8; 128];
            info[20..24].copy_from_slice(&(len as u32).to_ne_bytes());
            info[32..40].copy_from_slice(&(buf.as_mut_ptr() as u64).to_ne_bytes());
            // the kernel sets xlated_prog_insns to 0 when it may not show them
            if get(&mut info) && u64::from_ne_bytes(info[32..40].try_into().unwrap_or([0; 8])) != 0 {
                out = Some(buf.as_chunks::<8>().0.to_vec());
            }
        }
        // SAFETY: closes the descriptor PROG_GET_FD_BY_ID returned.
        unsafe { libc::close(fd as i32) };
        out
    }

    /// A NUL-padded name of up to 16 bytes at `off`.
    pub fn name(info: &[u8; 128], off: usize) -> String {
        let n = &info[off..off + 16];
        let end = n.iter().position(|&c| c == 0).unwrap_or(16);
        crate::util::sanitize(&String::from_utf8_lossy(&n[..end]))
    }

    /// A u32 at `off`.
    pub fn u32_at(info: &[u8; 128], off: usize) -> u32 {
        u32::from_ne_bytes([info[off], info[off + 1], info[off + 2], info[off + 3]])
    }
}

/// enum bpf_prog_type's names, by number (include/uapi/linux/bpf.h, kernel 6.12).
pub const PROG_TYPES: [&str; 33] = [
    "unspec", "socket_filter", "kprobe", "sched_cls", "sched_act", "tracepoint", "xdp", "perf_event", "cgroup_skb", "cgroup_sock", "lwt_in", "lwt_out", "lwt_xmit", "sock_ops", "sk_skb", "cgroup_device", "sk_msg", "raw_tracepoint", "cgroup_sock_addr",
    "lwt_seg6local", "lirc_mode2", "sk_reuseport", "flow_dissector", "cgroup_sysctl", "raw_tracepoint_writable", "cgroup_sockopt", "tracing", "struct_ops", "ext", "lsm", "sk_lookup", "syscall", "netfilter",
];

/// The kinds that see or change what the kernel and programs do (kprobes, tracepoints, fentry,
/// LSM hooks), or every packet before the stack does (XDP, tc): what an eBPF rootkit uses.
const WATCHING: [&str; 12] = ["kprobe", "tracepoint", "raw_tracepoint", "raw_tracepoint_writable", "tracing", "lsm", "ext", "perf_event", "xdp", "sched_cls", "netfilter", "sk_lookup"];

/// Map names from LinkPro (Synacktiv's IOC table and code), as the kernel keeps them: at most
/// 15 characters (BPF_OBJ_NAME_LEN is 16 with the NUL, and cilium/ebpf cuts the rest), so
/// pids_to_hide_map is pids_to_hide_ma. Alert names are LinkPro's own; conf_map and rev_port
/// are generic enough to be a review alone.
const BAD_MAPS: [(&str, Level); 6] = [("pids_to_hide_ma", Level::Alert), ("knock_map", Level::Alert), ("main_ebpf_progs", Level::Alert), ("hideEbpfMap", Level::Alert), ("conf_map", Level::Review), ("rev_port", Level::Review)];

/// The ID of a program or map that a process has open, from its fdinfo ("prog_id:" or "map_id:"
/// lines).
pub fn fdinfo_ids(fdinfo: &str, key: &str) -> Option<u32> {
    fdinfo.lines().find_map(|l| l.strip_prefix(key)).and_then(|v| v.trim().parse().ok())
}

/// Every eBPF program held by a process: id -> holders "comm[pid]".
pub fn held_progs(ctx: &Ctx) -> BTreeMap<u32, Vec<String>> {
    held(ctx).0
}

/// A process's name, for another module's finding.
pub fn comm_of(ctx: &Ctx, pid: u32) -> String {
    comm(ctx, pid)
}

/// Every eBPF program and map held by a process: (programs, maps), id -> holders.
fn held(ctx: &Ctx) -> (BTreeMap<u32, Vec<String>>, BTreeMap<u32, Vec<String>>) {
    let (mut progs, mut maps) = (BTreeMap::new(), BTreeMap::new());
    for pid in raw::list_dir(&ctx.root.p("/proc")).map(numbers).unwrap_or_default() {
        // (of its threads' too: one with files of its own can be all that holds a program)
        fds::each(&ctx.root.p("/proc"), pid, |o| {
            let (key, into) = match o.what.to_str() {
                Some("anon_inode:bpf-prog") => ("prog_id:", &mut progs),
                Some("anon_inode:bpf-map") => ("map_id:", &mut maps),
                _ => return,
            };
            let info = std::fs::read(fds::at(&ctx.root.p("/proc"), pid, o.task, &format!("fdinfo/{}", o.fd))).unwrap_or_default();
            if let Some(id) = fdinfo_ids(&String::from_utf8_lossy(&info), key) {
                let (who, v) = (format!("{}[{pid}]", comm(ctx, pid)), into.entry(id).or_insert_with(Vec::new));
                if o.task == 0 || !v.contains(&who) {
                    v.push(who);
                }
            }
        });
    }
    (progs, maps)
}

/// The kernel's warning when a program that may write to user memory loads (bpf_trace.c:
/// "%s[%d] is installing a program with bpf_probe_write_user helper that may corrupt user
/// memory!"). Kernels up to 6.13 print it; commit b28573ebfabe removed it in 6.14, where
/// sys::hiding reads each program's helper calls instead.
pub fn probe_write_lines(dmesg: &str) -> Vec<String> {
    dmesg.lines().filter(|l| l.contains("is installing a program with bpf_probe_write_user helper")).map(|l| crate::util::sanitize(l.trim())).collect()
}

/// What there is to say about a program that is the one Connections loads (sys::connhook), or says so:
/// nothing when it is that and a ctrlpanel holds it. Its name is anybody's to take, so it goes by the
/// kernel's digest of the instructions, and by the file its holder runs (device and inode, not the name).
fn our_own(info: &[u8; 128], id: u32, who: &[String]) -> Option<Hit> {
    let place = format!("program {id} {}", bpf::name(info, 64));
    let holder = if who.is_empty() { "no process".to_string() } else { who.join(", ") };
    if !crate::sys::connhook::is_this(info) {
        return (bpf::name(info, 64) == "ctrlpanel_conns").then(|| Hit::new(Level::Alert, "ebpf", place, format!("has the name of ctrlpanel's own program, but other instructions; held by {holder}"), "ctrlpanel loads a program of this name when Connections looks closer. This one does something else and hides behind the name (ATT&CK T1036.005): bpftool prog dump xlated id shows what."));
    }
    let ours = |w: &String| w.rsplit_once('[').and_then(|(_, p)| p.strip_suffix(']')?.parse().ok()).is_some_and(|pid| crate::sys::suspect::runs_us(&crate::fsys::Root::default(), pid));
    // held by nobody: it ended while this looked, or it is kept by other means than ours
    let kept = if who.is_empty() { bpf::info(bpf::PROG_GET_FD_BY_ID, id).is_some() } else { !who.iter().all(ours) };
    kept.then(|| Hit::new(Level::Review, "ebpf", place, format!("ctrlpanel's own program, held by {holder}, which isn't this ctrlpanel"), "It notes which process makes each socket, and changes nothing. Another copy of ctrlpanel holds it (another version, or one that was updated since), or somebody took the program over."))
}

/// eBPF: programs hidden from the kernel's ID list but held by a process, rootkit map names,
/// pinned objects, the bpf_probe_write_user warning, and the programs that watch or steer
/// (for review: security agents and tracers load these too).
pub fn ebpf(ctx: &Ctx, dmesg: &str) -> (Vec<Hit>, String) {
    let mut hits = Vec::new();
    for l in probe_write_lines(dmesg) {
        hits.push(Hit::new(Level::Alert, "ebpf", "kernel log", &l, "An eBPF program that can overwrite user memory was loaded: eBPF rootkits use bpf_probe_write_user to change what programs read (Elastic Security Labs; ATT&CK T1014)."));
    }
    if !ctx.root.is_real() {
        return (hits, "not the running system".into());
    }
    let progs = match bpf::ids(bpf::PROG_GET_NEXT_ID) {
        Ok(v) => v,
        Err(e) if e == libc::EPERM as i64 => return (hits, format!("{UNCHECKED}listing eBPF programs needs root")),
        // ENOSYS: a kernel built without it has no programs to hide
        Err(e) if e == libc::ENOSYS as i64 => return (hits, "this kernel has no bpf system call".into()),
        Err(e) => return (hits, format!("{UNCHECKED}the bpf system call failed (errno {e})")),
    };
    let maps = bpf::ids(bpf::MAP_GET_NEXT_ID).unwrap_or_default();
    let (held_progs, held_maps) = held(ctx);
    let listed: BTreeSet<u32> = progs.iter().copied().collect();
    // IDs are handed out in order: one the list skips, below the highest or a little past it,
    // that still opens with PROG_GET_FD_BY_ID is hidden from the list (LinkPro's hook makes
    // GET_NEXT_ID say ENOENT; Datadog Security Labs)
    let top = progs.iter().max().copied().unwrap_or(0).saturating_add(512).min(1 << 20);
    for id in (1..=top).filter(|i| !listed.contains(i)) {
        if bpf::info(bpf::PROG_GET_FD_BY_ID, id).is_some() && !bpf::ids(bpf::PROG_GET_NEXT_ID).unwrap_or_default().contains(&id) {
            let who = held_progs.get(&id).map(|w| w.join(", ")).unwrap_or_else(|| "no process".into());
            hits.push(Hit::new(Level::Alert, "ebpf", format!("program {id}"), format!("opens by its ID, missing from the kernel's list of programs; held by {who}"), "A hook on the bpf system call drops the program from BPF_PROG_GET_NEXT_ID (bpftool prog list) while it still exists: LinkPro does this (Synacktiv; Datadog Security Labs; ATT&CK T1014)."));
        }
    }
    // one that isn't listed may have been loaded since: hidden is what is held before and after a list without it
    let odd = |of: &BTreeSet<u32>| held_progs.keys().any(|id| !of.contains(id));
    let again: BTreeSet<u32> = if odd(&listed) { bpf::ids(bpf::PROG_GET_NEXT_ID).unwrap_or_default().into_iter().collect() } else { BTreeSet::new() };
    let still = if odd(&listed) && odd(&again) { held(ctx).0 } else { BTreeMap::new() };
    for (id, who) in &held_progs {
        if !listed.contains(id) && !again.contains(id) && still.contains_key(id) && !hits.iter().any(|h| h.place == format!("program {id}")) {
            hits.push(Hit::new(Level::Alert, "ebpf", format!("program {id}"), format!("held by {}, missing from the kernel's list of programs", who.join(", ")), "A hook on the bpf system call hides the program from bpftool and BPF_PROG_GET_NEXT_ID (LinkPro does this; ATT&CK T1014). Its holder is the loader."));
        }
    }
    let mut watching = 0;
    for id in &progs {
        let Some(info) = bpf::info(bpf::PROG_GET_FD_BY_ID, *id) else { continue };
        // struct bpf_prog_info: type at 0, created_by_uid at 48, name[16] at 64
        let ty = PROG_TYPES.get(bpf::u32_at(&info, 0) as usize).copied().unwrap_or("?");
        hits.extend(our_own(&info, *id, held_progs.get(id).map_or(&[], Vec::as_slice)));
        if WATCHING.contains(&ty) {
            watching += 1;
            let name = bpf::name(&info, 64);
            let who = held_progs.get(id).map(|w| w.join(", ")).unwrap_or_else(|| "no process (attached through a link or pin)".into());
            hits.push(Hit::new(Level::Review, "ebpf", format!("program {id} {name}"), format!("{ty}, loaded by uid {}, held by {who}", bpf::u32_at(&info, 48)), "eBPF of this kind sees (and with some helpers changes) what the kernel and programs do. Security agents (Falco, Tetragon, EDRs), Cilium and bpftrace load these; anything else deserves a look."));
        }
    }
    for id in &maps {
        let Some(info) = bpf::info(bpf::MAP_GET_FD_BY_ID, *id) else { continue };
        // struct bpf_map_info: name[16] at 24
        let name = bpf::name(&info, 24);
        if let Some((_, level)) = BAD_MAPS.iter().find(|(n, _)| *n == name) {
            let who = held_maps.get(id).map(|w| w.join(", ")).unwrap_or_default();
            hits.push(Hit::new(*level, "ebpf", format!("map {id} {name}"), format!("a map with LinkPro's name{}", if who.is_empty() { String::new() } else { format!(", held by {who}") }), "LinkPro keeps the PIDs it hides and its knock list in maps of these names (Synacktiv); its programs can hide, its maps stay listed."));
        }
    }
    let pins = pinned(ctx);
    for p in pins.iter().filter(|p| p.starts_with("/sys/fs/bpf/fire")) {
        hits.push(Hit::new(Level::Alert, "ebpf", p, "pinned where LinkPro pins its tc program", "LinkPro pins tc_egress under /sys/fs/bpf/fire (Synacktiv)."));
    }
    (hits, format!("{} eBPF programs ({watching} that trace or steer), {} maps, {} pinned objects; {} held by processes", progs.len(), maps.len(), pins.len(), held_progs.len()))
}

/// Everything pinned under /sys/fs/bpf, three levels deep.
fn pinned(ctx: &Ctx) -> Vec<String> {
    let mut out = Vec::new();
    let mut dirs = vec![("/sys/fs/bpf".to_string(), 0)];
    while let Some((d, depth)) = dirs.pop() {
        for n in raw::list_dir(&ctx.root.p(&d)).unwrap_or_default().into_iter().filter(|n| n != "." && n != "..") {
            let p = format!("{d}/{n}");
            if ctx.root.p(&p).is_dir() && depth < 3 {
                dirs.push((p.clone(), depth + 1));
            }
            out.push(crate::util::sanitize(&p));
        }
    }
    out
}

// ------------------------------------------------------------------------------- packet filters

/// A classic BPF filter on a packet socket, from `ss -0pb`.
#[derive(Clone, Debug, PartialEq)]
pub struct PacketFilter {
    /// The program holding the socket, and its PID.
    pub holder: String,
    pub pid: u32,
    /// The socket's inode, 0 when ss didn't tell.
    pub inode: u64,
    /// The instructions: code, jt, jf, k.
    pub insns: Vec<(u16, u8, u8, u32)>,
}

/// The (name, PID) pairs of ss's `users:(("name",pid=N,fd=M),("name2",...))`. ss prints a name
/// as the process set it, quotes included, so a process named `x",pid=812,` would pass for PID
/// 812 to a reader that takes the first pid= it sees. The kernel keeps 15 bytes of a name, one
/// less than it takes to forge a whole entry (`",pid=1,fd=1),("`): of the ways to read the list,
/// only the one ss wrote accounts for all of it. Worked out from the end back, an entry at a time:
/// a socket may have a hundred thousand holders.
pub(crate) fn ss_users(line: &str) -> Vec<(String, u32)> {
    let Some(s) = line.find("users:(").map(|i| line[i + 7..].trim_end()) else { return Vec::new() };
    let digits = |t: &str| t.bytes().take(11).take_while(u8::is_ascii_digit).count();
    // the places an entry can start at and be read on from to the list's end: its name, its PID and
    // where the next one starts
    let mut read: BTreeMap<usize, (&str, u32, usize)> = BTreeMap::new();
    for (at, _) in s.rmatch_indices("(\"") {
        let name = &s[at + 2..];
        let entry = name.char_indices().take(16).find_map(|(i, _)| {
            let t = name[i..].strip_prefix("\",pid=")?;
            let (pid, t) = t.split_at(digits(t));
            let t = t.strip_prefix(",fd=")?;
            let fd = Some(digits(t)).filter(|n| *n > 0)?;
            let after = t[fd..].strip_prefix(')')?;
            let next = s.len() - after.len() + 1;
            (after == ")" || (after.starts_with(',') && read.contains_key(&next))).then_some((&name[..i], pid.parse().ok()?, next))
        });
        if let Some(e) = entry {
            read.insert(at, e);
        }
    }
    let mut v = Vec::new();
    let mut at = 0;
    while let Some((name, pid, next)) = read.get(&at) {
        v.push((crate::util::sanitize(name), *pid));
        at = *next;
    }
    v
}

/// `ss -0 -p -b -n -e`: a socket line naming its users (users:(("name",pid=N,fd=M))) and its inode (ino:N), then
/// "bpf filter (N):  0x28 0 0 12, 0x15 0 1 29269, ..." with k in decimal.
pub fn parse_ss_filters(out: &str) -> Vec<PacketFilter> {
    let mut v = Vec::new();
    let (mut holder, mut inode) = ((String::new(), 0u32), 0);
    for l in out.lines() {
        if let Some(rest) = l.trim_start().strip_prefix("bpf filter (") {
            let insns = rest
                .split_once(':')
                .map(|(_, ops)| ops)
                .unwrap_or("")
                .split(',')
                .filter_map(|op| {
                    let w: Vec<&str> = op.split_whitespace().collect();
                    if w.len() != 4 {
                        return None;
                    }
                    Some((u16::from_str_radix(w[0].trim_start_matches("0x"), 16).ok()?, w[1].parse().ok()?, w[2].parse().ok()?, w[3].parse().ok()?))
                })
                .collect();
            v.push(PacketFilter { holder: holder.0.clone(), pid: holder.1, inode, insns });
        } else if l.contains("users:((\"") || !l.starts_with(char::is_whitespace) {
            // (after the names, which can have any text in them)
            let (names, rest) = l.rsplit_once(" ino:").filter(|x| !x.1.contains('"')).unwrap_or((l, ""));
            holder = ss_users(names).into_iter().next().unwrap_or_default();
            inode = rest.split(' ').next().and_then(|i| i.parse().ok()).unwrap_or(0);
        }
    }
    v
}

/// The constants BPFDoor's filters compare packets with (Trend Micro, "Detecting BPFDoor
/// Backdoor Variants Abusing BPF Filters", 2023): 0x7255, 0x5293, 0x39393939.
pub const BPFDOOR_K: [u32; 3] = [0x7255, 0x5293, 0x3939_3939];

/// Packet sockets with filters: BPFDoor's constants are an alert; a filter held by a program
/// that doesn't do this for a living, a review. The panel's own is told by its instructions and by the file
/// its holder runs, not by a name (pktsock::is_ours): the same filter in another program is a review too, and
/// so is another filter in a process of ours.
pub fn packet_filters(ctx: &Ctx) -> (Vec<Hit>, String) {
    if !ctx.have("ss") {
        return unchecked("ss isn't installed (iproute2)");
    }
    let o = ctx.cmd(&["ss", "-0", "-p", "-b", "-n", "-e"]);
    let mut filters = parse_ss_filters(&o.out);
    // ss looks into /proc/PID/fd alone
    if ctx.root.is_real() && filters.iter().any(|f| f.pid == 0 && f.inode != 0) {
        let owners = crate::sys::proc::socket_owners(filters.iter().filter(|f| f.pid == 0).map(|f| f.inode));
        for f in filters.iter_mut().filter(|f| f.pid == 0) {
            if let Some((pid, name)) = owners.get(&f.inode).and_then(|o| o.split_once('/')) {
                (f.holder, f.pid) = (name.to_string(), pid.parse().unwrap_or(0));
            }
        }
    }
    let mut hits = Vec::new();
    for f in &filters {
        let who = if f.holder.is_empty() { "an unknown process".to_string() } else { format!("{}[{}]", f.holder, f.pid) };
        if let Some(k) = f.insns.iter().map(|i| i.3).find(|k| BPFDOOR_K.contains(k)) {
            hits.push(Hit::new(Level::Alert, "packet filter", &who, format!("a packet filter comparing with {k:#x}"), "BPFDoor's filters wake it on packets carrying this value, with no listening port (Trend Micro; ATT&CK T1205.002). Look at the process's exe (often deleted, from /dev/shm) and its parent."));
        } else if !crate::sys::pktsock::is_ours(&f.insns, f.pid) && !crate::sys::suspect::raw_ok(&f.holder) {
            hits.push(Hit::new(Level::Review, "packet filter", &who, format!("a packet socket with a {}-instruction filter", f.insns.len()), "Programs that read raw packets for a living (DHCP clients, capture tools) do this; a backdoor waiting for a magic packet does too (ATT&CK T1205.002)."));
        }
    }
    (hits, format!("{} packet sockets with filters", filters.len()))
}

// ------------------------------------------------------------------------------- ftrace

/// A function with an ftrace callback (enabled_functions, or touched_functions).
#[derive(Clone, Debug, PartialEq)]
pub struct Traced {
    pub func: String,
    /// R (saves registers), I (may change the instruction pointer), D (direct trampoline), O, M.
    pub flags: String,
    /// What the callback is: the text after "->" or the trampoline's owner.
    pub owner: String,
}

/// enabled_functions: "vfs_read (1)  R I  tramp: 0x... (function_trace_call+0x0/0x120) ->owner".
pub fn parse_traced(text: &str) -> Vec<Traced> {
    text.lines()
        .filter_map(|l| {
            let func = l.split_whitespace().next()?.to_string();
            let after = l.split_once(')').map(|(_, r)| r).unwrap_or("");
            let flag_part = after.split("tramp:").next().unwrap_or("").split("direct").next().unwrap_or("");
            let flags: String = flag_part.split_whitespace().filter(|w| w.len() == 1).collect::<Vec<_>>().join("");
            let owner = l.rsplit_once("->").map(|(_, o)| o.trim().to_string()).or_else(|| l.split_once("tramp:").and_then(|(_, r)| r.split_once('(').map(|(_, o)| o.trim_end_matches(')').trim().to_string()))).unwrap_or_default();
            Some(Traced { func: crate::util::sanitize(&func), flags, owner: crate::util::sanitize(&owner) })
        })
        .collect()
}

/// The kernel functions a hiding rootkit hooks: system call entries, directory listing, the
/// /proc and /proc/net show functions, process lookup and file reads.
pub fn sensitive(func: &str) -> bool {
    const PREFIX: [&str; 7] = ["__x64_sys_", "__ia32_sys_", "__arm64_sys_", "__se_sys_", "__do_sys_", "ksys_", "vfs_"];
    const EXACT: [&str; 14] = ["x64_sys_call", "do_syscall_64", "find_task_by_vpid", "find_task_by_pid_ns", "proc_pid_readdir", "proc_root_readdir", "next_tgid", "load_elf_binary", "inet_ioctl", "ip_rcv", "tcp_v4_rcv", "audit_log_start", "commit_creds", "kill_pid_info"];
    PREFIX.iter().any(|p| func.starts_with(p)) || EXACT.contains(&func) || func.contains("filldir") || func.contains("getdents") || func.ends_with("seq_show")
}

/// ftrace callbacks on sensitive functions: one that may change the instruction pointer
/// ("I": the callback can send the call elsewhere) is how ftrace-based rootkits hook; a plain
/// tracer only watches. Live patches change them too (taint K).
pub fn ftrace(ctx: &Ctx) -> (Vec<Hit>, String) {
    let (base, enabled) = match tracefs(ctx, "enabled_functions") {
        Ok((b, t)) => (b, parse_traced(&t)),
        Err(Some(why)) => return unchecked(why),
        Err(None) => return (Vec::new(), "this kernel has no function tracing".into()),
    };
    let touched: Vec<Traced> = parse_traced(&read(ctx, &format!("{base}/touched_functions")).unwrap_or_default()).into_iter().filter(|t| t.flags.contains('M')).collect();
    let livepatch = |t: &Traced| t.owner.contains("klp") || t.owner.contains("livepatch");
    let mut hits = Vec::new();
    for t in enabled.iter().filter(|t| sensitive(&t.func)) {
        if t.flags.contains('I') && !livepatch(t) {
            hits.push(Hit::new(Level::Alert, "ftrace", &t.func, format!("hooked with a callback that may redirect it ({}): {}", t.flags, t.owner), "An ftrace callback with IPMODIFY on this function can make the kernel run other code in its place: the ftrace hooking PUMAKIT, KoviD and Caraxes use (ATT&CK T1014). The owner's [module] names the module."));
        } else {
            hits.push(Hit::new(Level::Review, "ftrace", &t.func, format!("traced{}: {}", if t.flags.is_empty() { String::new() } else { format!(" ({})", t.flags) }, t.owner), if livepatch(t) { "A live patch replaces this function (taint K): expected after a kpatch or livepatch update." } else { "A tracer (perf, trace-cmd, bpftrace, a security agent) is watching it; it can't change the call without the I flag." }));
        }
    }
    for t in touched.iter().filter(|t| sensitive(&t.func) && !enabled.iter().any(|e| e.func == t.func)) {
        hits.push(Hit::new(Level::Review, "ftrace", &t.func, "was hooked with IPMODIFY or a direct trampoline earlier in this boot", "Nothing hooks it now; something did. A rootkit that unloaded, a live patch, or a BPF tool."));
    }
    (hits, format!("{} functions with ftrace callbacks ({base}/enabled_functions)", enabled.len()))
}

// ------------------------------------------------------------------------------- known files

/// Files and directories the public reports name, with who uses them and where it is written.
pub const ARTIFACTS: [(&str, &str, Level); 25] = [
    ("/reptile", "Reptile's home (AhnLab ASEC)", Level::Alert),
    ("/var/lib/fwupdd", "UNC3886's Reptile (Mandiant)", Level::Alert),
    ("/usr/include/certbot.h", "Symbiote's stolen-credentials file (Intezer)", Level::Alert),
    ("/dev/shm/kdmtmpflush", "BPFDoor's copy of itself (Sandfly, Elastic)", Level::Alert),
    ("/var/run/haldrund.pid", "BPFDoor's mutex (Sandfly)", Level::Alert),
    ("/var/run/kdevrund.pid", "BPFDoor's mutex (Elastic)", Level::Alert),
    ("/var/run/xinetd.lock", "BPFDoor's lock (Elastic); xinetd itself writes xinetd.pid", Level::Review),
    ("/proc/syslogk", "Syslogk's control file (Avast)", Level::Alert),
    ("/etc/rc-Zobk0jpi", "Syslogk's payload directory (Avast)", Level::Alert),
    ("/etc/intel_audio", "Mélofée's directory (ExaTrack)", Level::Alert),
    ("/etc/rc.modules", "Mélofée's loader (ExaTrack); old Red Hat systems also read this file", Level::Review),
    ("/usr/share/zov_f", "PUMAKIT's directory (Elastic Security Labs)", Level::Alert),
    ("/lib64/libs.so", "PUMAKIT's preloaded Kitsune library (Elastic Security Labs)", Level::Alert),
    ("/etc/libld.so", "LinkPro's preload fallback (Synacktiv)", Level::Alert),
    ("/sys/fs/bpf/fire", "LinkPro's pinned tc program (Synacktiv)", Level::Alert),
    ("/etc/systemd/system/systemd-resolveld.service", "LinkPro's service (Synacktiv)", Level::Alert),
    ("/usr/bin/kaudited", "Skidmap's miner launcher (Trend Micro)", Level::Alert),
    ("/sys/module/diamorphine", "Diamorphine's module (its source: hidden from /proc/modules, not from sysfs)", Level::Alert),
    ("/usr/lib/.system/.tmp~data.resolveld", "LinkPro's copy of itself (Synacktiv)", Level::Alert),
    ("/root/.tmp~data.ok", "LinkPro's marker (Synacktiv)", Level::Alert),
    ("/lib/libntpVnQE6mk", "OrBit's install folder; the patched loader reads /lib/libntpVnQE6mk/.l (Intezer, Stormshield)", Level::Alert),
    ("/dev/shm/ldx", "OrBit's volatile install folder (Intezer)", Level::Alert),
    ("/var/log/vl_boot.log", "VoidLink's boot loader log (Elastic Security Labs)", Level::Alert),
    ("/sys/fs/bpf/vl_hide_tcp", "VoidLink's pinned eBPF map that hides ports (Elastic Security Labs)", Level::Alert),
    ("/root/kernel5x_new/vl_stealth.ko", "VoidLink's kernel module (Elastic Security Labs)", Level::Alert),
];

/// Files of known families, found with a direct stat; also whether their directory's listing
/// shows them (a filldir hook hides a name from the listing but not from stat).
pub fn known_files(ctx: &Ctx) -> (Vec<Hit>, String) {
    let mut hits = Vec::new();
    for (path, who, level) in ARTIFACTS {
        let p = ctx.root.p(path);
        if !raw::exists(&p) {
            continue;
        }
        let (dir, name) = path.rsplit_once('/').unwrap_or(("/", path));
        let listed = raw::list_dir(&ctx.root.p(if dir.is_empty() { "/" } else { dir })).is_none_or(|v| v.iter().any(|n| n == name));
        let what = if listed { who.to_string() } else { format!("{who}; its directory's listing hides it") };
        hits.push(Hit::new(if listed { level } else { Level::Alert }, "known file", path, what, "A path a public report ties to this family (ATT&CK T1014, T1564.001). Copy it for analysis before removing anything, and look for the process and module that go with it."));
    }
    (hits, format!("{} paths from public reports", ARTIFACTS.len()))
}

/// How many subdirectories a directory's link count says are missing from its listing: on
/// ext4, XFS and tmpfs a directory has 2 + one link per subdirectory (1 means ext4 stopped
/// counting, past 65,000).
pub fn missing_subdirs(nlink: u64, visible: usize) -> Option<u64> {
    (nlink >= 2 && nlink - 2 > visible as u64).then(|| nlink - 2 - visible as u64)
}

/// The directories rootkits drop into, by their link counts.
const LINK_DIRS: [&str; 18] = ["/", "/etc", "/usr", "/usr/lib", "/usr/lib64", "/usr/share", "/usr/include", "/usr/bin", "/usr/sbin", "/var", "/var/lib", "/var/tmp", "/tmp", "/dev/shm", "/root", "/opt", "/run", "/etc/systemd/system"];

/// Directories whose link count says they have more subdirectories than their listing shows.
pub fn dir_links(ctx: &Ctx) -> (Vec<Hit>, String) {
    use std::os::unix::fs::MetadataExt;
    let release = read(ctx, "/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let mut dirs: Vec<String> = LINK_DIRS.iter().map(|s| s.to_string()).collect();
    if !release.is_empty() {
        dirs.push(format!("/lib/modules/{release}"));
        dirs.push(format!("/lib/modules/{release}/kernel/drivers"));
    }
    let count = |d: &str| -> Option<(u64, usize)> {
        let p = ctx.root.p(d);
        let m = std::fs::symlink_metadata(&p).ok().filter(|m| m.is_dir())?;
        if !counts_links(&p) {
            return None;
        }
        let names = raw::list_dir(&p)?;
        let subdirs = names.iter().filter(|n| *n != "." && *n != "..").filter(|n| std::fs::symlink_metadata(p.join(n)).is_ok_and(|m| m.is_dir())).count();
        Some((m.nlink(), subdirs))
    };
    let (mut hits, mut looked) = (Vec::new(), 0);
    for d in &dirs {
        let Some((n, vis)) = count(d) else { continue };
        looked += 1;
        if missing_subdirs(n, vis).is_none() {
            continue;
        }
        // asked again: a directory made or removed in between isn't a finding
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Some(gap) = count(d).and_then(|(n, vis)| missing_subdirs(n, vis)) {
            hits.push(Hit::new(Level::Alert, "hidden entry", d, format!("its link count says {gap} more subdirector{} than its listing shows", if gap == 1 { "y" } else { "ies" }), "A filldir or getdents hook filters names out of listings (PUMAKIT hides zov_ names, Mélofée intel_audio, Reptile its own; ATT&CK T1564.001, T1014). stat a guessed name, or look from a rescue system."));
        }
    }
    (hits, format!("{looked} directories on ext4, XFS or tmpfs"))
}

/// Whether the file system under `p` keeps a directory's link count as 2 + its subdirectories:
/// ext2/3/4 (0xEF53), XFS (0x58465342), tmpfs (0x01021994). Btrfs and overlayfs don't.
fn counts_links(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    // SAFETY: a zeroed statfs the call fills, and a NUL-terminated path.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut s) } != 0 {
        return false;
    }
    matches!(s.f_type as u64, 0xEF53 | 0x5846_5342 | 0x0102_1994)
}

// ------------------------------------------------------------------------------- taint

/// The taint bits: bit, letter, what (Documentation/admin-guide/tainted-kernels.rst).
pub const TAINT: [(u32, char, &str); 19] = [
    (0, 'P', "proprietary module was loaded"),
    (1, 'F', "module was force loaded"),
    (2, 'S', "kernel running on an out of specification system"),
    (3, 'R', "module was force unloaded"),
    (4, 'M', "processor reported a Machine Check Exception"),
    (5, 'B', "bad page referenced or some unexpected page flags"),
    (6, 'U', "taint requested by userspace application"),
    (7, 'D', "kernel died recently (OOPS or BUG)"),
    (8, 'A', "ACPI table overridden by user"),
    (9, 'W', "kernel issued warning"),
    (10, 'C', "staging driver was loaded"),
    (11, 'I', "workaround for bug in platform firmware applied"),
    (12, 'O', "externally-built (out-of-tree) module was loaded"),
    (13, 'E', "unsigned module was loaded"),
    (14, 'L', "soft lockup occurred"),
    (15, 'K', "kernel has been live patched"),
    (16, 'X', "auxiliary taint, defined for and used by distros"),
    (17, 'T', "kernel was built with the struct randomization plugin"),
    (18, 'N', "an in-kernel test has been run"),
];

/// The set bits of a taint value: (letter, what).
pub fn taint_bits(v: u64) -> Vec<(char, &'static str)> {
    TAINT.iter().filter(|(b, _, _)| v & (1 << b) != 0).map(|(_, l, w)| (*l, *w)).collect()
}

/// Modules the kernel named in its taint messages (kernel/module/main.c: "X: loading
/// out-of-tree module taints kernel.", "X: module verification failed: signature and/or
/// required key missing - tainting kernel", "X: module license 'Y' taints kernel.").
pub fn taint_named(dmesg: &str) -> BTreeSet<String> {
    dmesg
        .lines()
        .filter_map(|l| {
            let l = l.split_once("] ").map(|(_, r)| r).unwrap_or(l).trim();
            let (name, rest) = l.split_once(": ")?;
            let tainting = rest.starts_with("loading out-of-tree module taints kernel") || rest.starts_with("module verification failed") || (rest.starts_with("module license") && rest.contains("taints kernel"));
            (tainting && !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')).then(|| name.to_string())
        })
        .collect()
}

/// The taint flags: F (a module forced past its version or signature checks) is an alert; the
/// rest is listed. Modules a taint message named that are loaded no longer, or loaded and
/// missing from /proc/modules, are flagged.
pub fn taint(ctx: &Ctx, dmesg: &str) -> (Vec<Hit>, String) {
    let v: u64 = read(ctx, "/proc/sys/kernel/tainted").and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let bits = taint_bits(v);
    let mut hits = Vec::new();
    for (l, w) in &bits {
        match l {
            'F' => hits.push(Hit::new(Level::Alert, "taint", "kernel", format!("F: {w}"), "modprobe --force or insmod -f loaded a module past its version or signature checks: unusual outside a developer's machine (ATT&CK T1547.006).")),
            'R' | 'U' => hits.push(Hit::new(Level::Review, "taint", "kernel", format!("{l}: {w}"), "Unusual on a server; it stays set until the next boot.")),
            _ => {}
        }
    }
    let loaded: BTreeSet<String> = read(ctx, "/proc/modules").unwrap_or_default().lines().filter_map(|l| l.split_whitespace().next().map(str::to_string)).collect();
    for m in taint_named(dmesg) {
        if loaded.contains(&m) {
            continue;
        }
        let in_sysfs = ctx.root.p(&format!("/sys/module/{m}/initstate")).exists();
        if in_sysfs {
            hits.push(Hit::new(Level::Alert, "taint", &m, "tainted the kernel, is in /sys/module, missing from /proc/modules", "Taken off the module list to hide (Diamorphine, Reptile; ATT&CK T1014)."));
        } else {
            hits.push(Hit::new(Level::Review, "taint", &m, "tainted the kernel earlier in this boot and isn't loaded now", "Unloaded since, or hiding from both lists (KoviD leaves /sys/module too). Ask who loaded it: journalctl -k, the audit log (init_module, finit_module)."));
        }
    }
    // a bit the log shows and the value lacks: cleared by kernel code
    hits.extend(crate::sys::hiding::taint_reset(&crate::sys::hiding::logged_taint(dmesg), v));
    let letters: String = bits.iter().map(|(l, _)| *l).collect();
    (hits, if v == 0 { "the kernel isn't tainted".into() } else { format!("taint {v} ({letters})") })
}

// ------------------------------------------------------------------------------- immutable files

/// FS_IOC_GETFLAGS (_IOR('f', 1, long), include/uapi/linux/fs.h) and two of its flags.
const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
const FS_IMMUTABLE_FL: u32 = 0x10;
const FS_APPEND_FL: u32 = 0x20;

/// A file's inode flags (chattr's), or None where the file system has none.
fn inode_flags(p: &Path) -> Option<u32> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::fd::AsRawFd;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY).open(p).ok()?;
    let mut v: libc::c_long = 0;
    // SAFETY: the ioctl writes the flags (an int, despite the long in its name) into v.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_GETFLAGS as _, &mut v) };
    (r == 0).then_some(v as u32)
}

/// The files that hold persistence and accounts.
pub(crate) fn persistence_files(ctx: &Ctx) -> Vec<String> {
    let mut v: Vec<String> = ["/etc/ld.so.preload", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers-rs", "/etc/crontab", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/hosts", "/etc/resolv.conf", "/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/root/.ssh/authorized_keys", "/root/.bashrc"].iter().map(|s| s.to_string()).collect();
    for d in ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/sudoers.d", "/etc/profile.d", "/var/spool/cron", "/var/spool/cron/crontabs", "/etc/systemd/system"] {
        v.extend(ctx.list(d).into_iter().map(|n| format!("{d}/{n}")).filter(|p| ctx.root.p(p).is_file()));
    }
    for home in crate::sys::preload::homes(&ctx.root) {
        v.push(format!("{home}/.ssh/authorized_keys"));
    }
    v
}

/// Immutable or append-only persistence files: nobody, root included, can change or remove
/// them until the flag is cleared (chattr -i). Attackers lock their cron jobs and keys this way;
/// administrators lock resolv.conf.
pub fn immutable(ctx: &Ctx) -> (Vec<Hit>, String) {
    let files = persistence_files(ctx);
    let mut hits = Vec::new();
    for f in &files {
        let Some(fl) = inode_flags(&ctx.root.p(f)) else { continue };
        let what = match (fl & FS_IMMUTABLE_FL != 0, fl & FS_APPEND_FL != 0) {
            (true, _) => "immutable (chattr +i)",
            (false, true) => "append-only (chattr +a)",
            _ => continue,
        };
        let level = if f == "/etc/resolv.conf" { Level::Info } else { Level::Review };
        hits.push(Hit::new(level, "immutable", f, what, "Nobody can change or delete it until lsattr/chattr -i clears the flag: TeamTNT and miners lock their cron jobs and keys this way (ATT&CK T1222.002); some administrators lock files on purpose."));
    }
    (hits, format!("{} persistence files", files.len()))
}

// ------------------------------------------------------------------------------- processes under kthreadd

/// The PF_KTHREAD flag (include/linux/sched.h).
const PF_KTHREAD: u64 = 0x0020_0000;

/// Diamorphine's PF_INVISIBLE (diamorphine.h): 0x01000000, PF__HOLE__01000000 in the kernel's
/// own list (include/linux/sched.h, 6.12), so no kernel code sets it.
const PF_INVISIBLE: u64 = 0x0100_0000;

/// (ppid, flags) from /proc/PID/stat: fields 4 and 9, counted after the ")" that ends comm.
pub fn stat_ppid_flags(stat: &str) -> Option<(u32, u64)> {
    let w: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((w.get(1)?.parse().ok()?, w.get(6)?.parse().ok()?))
}

/// Helpers the kernel itself starts with kthreadd as their parent (call_usermodehelper): module
/// loading, core dumps, key requests, power-off.
const KERNEL_HELPERS: [&str; 10] = ["modprobe", "kmod", "systemd-coredump", "request-key", "apport", "abrt-hook-ccpp", "poweroff", "reboot", "systemd-sleep", "hotplug"];

/// User processes whose parent is kthreadd (PID 2): the kernel's own helpers are, anything else
/// was started from kernel code (PUMAKIT runs its commands this way).
pub fn kthreadd_children(ctx: &Ctx) -> (Vec<Hit>, String) {
    let mut hits = Vec::new();
    let pids = raw::list_dir(&ctx.root.p("/proc")).map(numbers).unwrap_or_default();
    for pid in &pids {
        let Some((ppid, flags)) = read(ctx, &format!("/proc/{pid}/stat")).as_deref().and_then(stat_ppid_flags) else { continue };
        if ppid != 2 || flags & PF_KTHREAD != 0 {
            continue;
        }
        let exe = std::fs::read_link(ctx.root.p(&format!("/proc/{pid}/exe"))).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let base = exe.rsplit('/').next().unwrap_or("").trim_end_matches(" (deleted)").to_string();
        if KERNEL_HELPERS.contains(&base.as_str()) {
            continue;
        }
        hits.push(Hit::new(Level::Review, "process", format!("PID {pid} {}", comm(ctx, *pid)), format!("a user process whose parent is kthreadd: {exe}"), "Only the kernel starts processes there (module loading, core dumps); PUMAKIT runs its commands this way (Elastic Security Labs). Check kernel.core_pattern and kernel.modprobe for this program."));
    }
    (hits, format!("{} processes", pids.len()))
}

// ------------------------------------------------------------------------------- the scans

/// Signs on running processes (sys::suspect): dressed as a kernel thread, run from memory, a
/// temporary or dotted directory or a deleted file, BPFDoor's disguises, argv[0] naming another
/// file, the loader started directly, packet sockets held by unusual programs.
pub fn process_signs(ctx: &Ctx) -> (Vec<Hit>, String) {
    let raw = crate::sys::suspect::raw_sockets(&ctx.root);
    let pids = raw::list_dir(&ctx.root.p("/proc")).map(numbers).unwrap_or_default();
    let mut hits = Vec::new();
    for pid in &pids {
        for s in crate::sys::suspect::signs(&ctx.root, *pid as i32, &raw) {
            if s.level == Level::Info {
                continue;
            }
            let attack = if s.attack.is_empty() { String::new() } else { format!(" (ATT&CK {})", s.attack) };
            hits.push(Hit::new(s.level, "process", format!("PID {pid} {}", comm(ctx, *pid)), &s.what, format!("A process that hides what it is{attack}: look at /proc/{pid}/exe, its parent and its open files before stopping it.")));
        }
    }
    (hits, format!("{} processes", pids.len()))
}

/// The quick checks: a second or two. Inside a container the kernel-wide ones belong to the
/// host and are left out.
pub fn quick(ctx: &Ctx) -> Report {
    use crate::sys::hiding;
    let mut r = Report::default();
    let klog = hiding::kernel_log(ctx);
    let log = klog.text();
    r.add("Mounts over /proc/PID", proc_mount_hits(ctx));
    r.add("Mount namespaces", hiding::mount_namespaces(ctx));
    r.add("Process signs", process_signs(ctx));
    r.add("Loader", hiding::loader(ctx));
    r.add("Login records", hiding::login_records(ctx, crate::util::now_epoch() as i64));
    r.add("Namespace sockets", crate::sys::footholds::netns_sockets(ctx));
    r.add("io_uring", crate::sys::footholds::io_uring(ctx));
    // the package database: read once (dpkg's lists, one rpm -qa, pacman's files), shared
    use crate::sys::footholds;
    r.add("NSS modules", footholds::nss(ctx));
    r.add("polkit", footholds::polkit(ctx));
    r.add("D-Bus services", footholds::dbus(ctx));
    if !ctx.in_container {
        r.add("Boot chain", footholds::boot_chain(ctx));
    }
    r.add("Unpackaged programs", footholds::unpackaged(ctx));
    r.add("Hooks", footholds::hooks(ctx));
    r.add("Hidden sockets", hidden_sockets(ctx));
    r.add("Packet filters", packet_filters(ctx));
    r.add("Known files", known_files(ctx));
    r.add("Directory link counts", dir_links(ctx));
    r.add("Immutable files", immutable(ctx));
    r.add("Parent kthreadd", kthreadd_children(ctx));
    if ctx.in_container {
        r.ran.push(Ran { check: "Kernel checks", summary: "the kernel log, eBPF, kprobes, ftrace, modules and taint belong to the container host: scan it there".into() });
    } else {
        r.add("Kernel log", hiding::log_cleared(&klog));
        r.add("eBPF", ebpf(ctx, &log));
        r.add("eBPF helpers", hiding::ebpf_helpers(ctx));
        r.add("Kprobes", hiding::kprobes(ctx));
        r.add("ftrace hooks", ftrace(ctx));
        r.add("Hidden modules", hiding::hidden_modules(ctx));
        r.add("Netfilter hooks", crate::sys::footholds::nft_hooks(ctx));
        r.add("Kernel taint", taint(ctx, &log));
    }
    r.hits.sort_by_key(|h| h.level);
    r
}

/// The quick checks and the slow ones: every PID and every port probed, and the system's
/// tools, libraries and PAM modules checked against their packages.
pub fn deep(ctx: &Ctx) -> Report {
    let mut r = quick(ctx);
    r.add("Hidden processes", hidden_processes(ctx));
    r.add("Hidden ports", hidden_ports(ctx));
    r.add("Package verification", crate::sys::pkgverify::verify(ctx));
    r.hits.sort_by_key(|h| h.level);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Threads answer kill(0) but aren't listed: they count as their process. A process whose
    /// leader isn't listed is reported once, by its PID.
    #[test]
    fn unlisted_ids() {
        let listed: BTreeSet<u32> = [1, 50, 100].into();
        // 51 and 52 are threads of 50; 101 a thread of 777 (hidden); 300 a hidden process
        let answered: BTreeSet<u32> = [1, 50, 51, 52, 100, 101, 300, 777].into();
        let tg = |id: u32| match id {
            51 | 52 => Some(50),
            101 | 777 => Some(777),
            300 => Some(300),
            _ => None,
        };
        assert_eq!(unlisted(&listed, &answered, tg), vec![300, 777]);
        assert_eq!(status_tgid("Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\nNgid:\t0\nPid:\t4243\n"), Some(4242));
    }

    /// Mounts over /proc/PID (the bind-mount trick), not /proc itself or its other files.
    #[test]
    fn mounts_over_proc() {
        let mi = "22 1 0:21 / /proc rw,nosuid shared:12 - proc proc rw\n\
                  23 22 0:22 / /proc/sys/fs/binfmt_misc rw - autofs systemd-1 rw\n\
                  99 22 8:1 /tmp/empty /proc/4242 rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
                  100 22 8:1 /x /proc/77/net rw - ext4 /dev/sda1 rw\n";
        assert_eq!(proc_mounts(mi), vec!["/proc/4242", "/proc/77/net"]);
    }

    /// /proc/net/tcp's hex ports, ss's output, and the difference.
    #[test]
    fn socket_views() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18731 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18000 1 0 100 0 0 10 0\n";
        let tcp6 = "  sl  local_address                         remote_address                        st\n   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A\n";
        let mut p = proc_ports("tcp", tcp);
        p.extend(proc_ports("tcp", tcp6));
        assert_eq!(p, [("tcp", 22), ("tcp", 631)].into());
        let ss = "tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*\ntcp   LISTEN 0      4096       127.0.0.1:631       0.0.0.0:*\ntcp   LISTEN 0      5            0.0.0.0:2233      0.0.0.0:*\nudp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*\nudp   UNCONN 0      0               [::]:5353         [::]:*\ntcp   LISTEN 0      128             [::]:22           [::]:*\n";
        let s = ss_ports(ss);
        assert!(s.contains(&("tcp", 2233)) && s.contains(&("udp", 53)) && s.contains(&("udp", 5353)));
        let hidden: Vec<_> = s.difference(&p).copied().filter(|(pr, _)| *pr == "tcp").collect();
        assert_eq!(hidden, vec![("tcp", 2233)], "LinkPro's port 2233 is in ss, not /proc/net/tcp");
    }

    /// Real `ss -0pb` output from Debian 12 (systemd-networkd's DHCP filter, and a test socket
    /// comparing with BPFDoor's 0x7255).
    #[test]
    fn packet_filter_parse() {
        let out = "Netid Recv-Q Send-Q Local Address:Port   Peer Address:PortProcess\n\
p_raw 0      0            [35020]:enp0s2             *     users:((\"systemd-network\",pid=268,fd=17))\n\
\tbpf filter (12):  0x20 0 0 0, 0x15 1 0 25215488, 0x06 0 0 0, 0x28 0 0 4, 0x15 3 0 0, 0x15 2 0 3, 0x15 1 0 14, 0x06 0 0 0, 0x28 0 0 12, 0x15 1 0 35020, 0x06 0 0 0, 0x06 0 0 4294967295,\n\
p_raw 0      0             [2048]:*                  *     users:((\"x ino:7\",pid=1176,fd=3)) ino:38718300 sk:cf4e7f\n\
\tbpf filter (4):  0x28 0 0 12, 0x15 0 1 29269, 0x06 0 0 0, 0x06 0 0 0,\n\
p_raw 0      0             [2048]:*                  *     ino:38724402 sk:cc4de2\n\
\tbpf filter (1):  0x06 0 0 0,\n\
p_raw 0      0             [2048]:*                  *     users:((\"y ino:7\",pid=12,fd=3))\n\
\tbpf filter (1):  0x06 0 0 0,\n\
p_raw 0      0             [2048]:*                  *     \n";
        let f = parse_ss_filters(out);
        assert_eq!(f.iter().map(|f| (f.holder.as_str(), f.pid, f.inode)).collect::<Vec<_>>(), [("systemd-network", 268, 0), ("x ino:7", 1176, 38718300), ("", 0, 38724402), ("y ino:7", 12, 0)]);
        assert_eq!((f[0].holder.as_str(), f[0].pid, f[0].insns.len()), ("systemd-network", 268, 12));
        assert_eq!(f[0].insns[11], (0x06, 0, 0, 4294967295));
        assert_eq!(f[1].insns[1], (0x15, 0, 1, 0x7255));
        assert!(f[1].insns.iter().any(|i| BPFDOOR_K.contains(&i.3)));
        assert!(!f[0].insns.iter().any(|i| BPFDOOR_K.contains(&i.3)), "networkd's filter has none of the constants");
    }

    /// A thread with files of its own holds an eBPF program and an io_uring: neither is said to be nobody's. What the process has as well
    /// counts once.
    #[test]
    fn what_only_a_thread_holds() {
        let root = crate::sys::startup::testutil::tree("rootscan-thread", &[("/proc/400/comm", "quiet\n"), ("/proc/400/task/400/comm", "quiet\n"), ("/proc/400/fdinfo/3", "prog_type:\t2\nprog_id:\t70\n"), ("/proc/400/task/401/fdinfo/3", "prog_type:\t2\nprog_id:\t70\n"), ("/proc/400/task/401/fdinfo/4", "prog_id:\t77\n"), ("/proc/400/task/401/fdinfo/5", "map_id:\t78\n")]);
        for (at, what) in [("fd/3", "anon_inode:bpf-prog"), ("task/401/fd/3", "anon_inode:bpf-prog"), ("task/401/fd/4", "anon_inode:bpf-prog"), ("task/401/fd/5", "anon_inode:bpf-map"), ("task/401/fd/6", "anon_inode:[io_uring]")] {
            let at = root.p(&format!("/proc/400/{at}"));
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(what, at).unwrap();
        }
        let ctx = Ctx::fake(root.clone(), crate::distro::Family::Debian, &[]);
        let (progs, maps) = held(&ctx);
        let by = || vec!["quiet[400]".to_string()];
        assert_eq!((progs, maps), ([(70, by()), (77, by())].into(), [(78, by())].into()));
        let (hits, sum) = crate::sys::footholds::io_uring(&ctx);
        assert!(sum.contains("quiet[400]") && hits[0].what.starts_with("1 io_uring instance(s)"), "{sum}: {hits:?}");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A socket that is only bound is taken, not in /proc/net/tcp and answers nothing: a review. One
    /// that listens answers: hidden, it is an alert. UDP needs only to be taken.
    #[test]
    fn bound_is_not_hidden() {
        // SAFETY: a socket this test owns, bound to a port the kernel picks and closed at the end.
        let (fd, port) = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            let mut a: libc::sockaddr_in = std::mem::zeroed();
            a.sin_family = libc::AF_INET as libc::sa_family_t;
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            assert_eq!(libc::bind(fd, &a as *const _ as *const libc::sockaddr, len), 0);
            assert_eq!(libc::getsockname(fd, &mut a as *mut _ as *mut libc::sockaddr, &mut len), 0);
            (fd, u16::from_be(a.sin_port))
        };
        let listed = proc_ports("tcp", &std::fs::read_to_string("/proc/net/tcp").unwrap_or_default());
        assert!(port_taken(true, false, port) && !listed.contains(&("tcp", port)) && !answers_tcp(port));
        // SAFETY: the same socket.
        unsafe { libc::listen(fd, 1) };
        assert!(answers_tcp(port));
        unsafe { libc::close(fd) };
        assert_eq!(hidden_port("tcp", port, false).level, Level::Review);
        assert_eq!(hidden_port("tcp", port, true).level, Level::Alert);
        assert_eq!(hidden_port("udp", port, false).level, Level::Alert);
    }

    /// Our own filter in a process that runs this very program is no finding. The same filter elsewhere is, and so is another filter in a
    /// process of ours, whatever either calls itself.
    #[test]
    fn our_own_filter() {
        use crate::sys::pktsock::filter;
        let line = |name: &str, pid: u32, insns: &[(u16, u8, u8, u32)]| {
            let ops = insns.iter().map(|(c, t, f, k)| format!("0x{c:02x} {t} {f} {k}")).collect::<Vec<_>>().join(", ");
            format!("p_dgr UNCONN 0 0 *:* * users:((\"{name}\",pid={pid},fd=5))\n\tbpf filter ({}):  {ops}\n", insns.len())
        };
        let me = std::process::id();
        let mut other = filter(true);
        other[0].3 ^= 1;
        let scan = |name: &str, pid, insns: &[_]| {
            let out = line(name, pid, insns);
            let ctx = Ctx::fake(crate::fsys::Root::default(), crate::distro::Family::Debian, &[("ss", 0, ""), ("ss -0 -p -b -n -e", 0, &out)]);
            packet_filters(&ctx).0
        };
        assert!(scan("ctrlpanel-cap", me, &filter(true)).is_empty() && scan("ctrlpanel-cap", me, &filter(false)).is_empty());
        for (name, pid, insns) in [("ctrlpanel-cap", 1, filter(false)), ("ctrlpanel-cap", me, other), ("ctrlpanel", 0, filter(true))] {
            let h = scan(name, pid, &insns);
            assert!(h.len() == 1 && h[0].level == Level::Review, "{name} {pid}: {h:?}");
        }
    }

    /// ss's users list: several holders, and names made to look like the end of an entry.
    #[test]
    fn ss_names_that_forge_a_pid() {
        let u = |s: &str| ss_users(&format!("p_raw 0 0 [2048]:* * users:({s})"));
        assert_eq!(u("(\"dhclient\",pid=700,fd=5),(\"systemd\",pid=1,fd=40)"), [("dhclient".to_string(), 700), ("systemd".to_string(), 1)]);
        for name in ["x\",pid=812,", "\",pid=1,fd=3)", "\",pid=1,fd=3),(", "a),(\"b", "tmux: server", "((\"", ""] {
            assert_eq!(u(&format!("(\"{name}\",pid=999,fd=3)")), [(name.to_string(), 999)], "{name}");
            assert_eq!(u(&format!("(\"ok\",pid=5,fd=1),(\"{name}\",pid=999,fd=3)")).last(), Some(&(name.to_string(), 999)), "{name}");
        }
        assert!(u("(\"cut").is_empty() && ss_users("no users here").is_empty());
        let f = parse_ss_filters("p_raw 0 0 [2048]:* * users:((\"x\",pid=812,\",pid=999,fd=3))\n\tbpf filter (1):  0x15 0 1 29269,\n");
        assert_eq!(f[0].pid, 999);
        // a socket that very many processes hold
        let from = crate::sys::conns::worked();
        let many = u(&(0..200_000).map(|i| format!("(\"a),(\"b\",pid={i},fd=3)")).collect::<Vec<_>>().join(","));
        assert!(many.len() == 200_000 && many[199_999] == ("a),(\"b".to_string(), 199_999), "{:?}", many.last());
        let took = crate::sys::conns::worked() - from;
        assert!(took.as_secs() < 20, "{took:?}");
    }

    /// enabled_functions as Debian 12 prints it, and with an IPMODIFY hook from a module.
    #[test]
    fn ftrace_lines() {
        let t = parse_traced("vfs_read (1)      \ttramp: 0xffffffffc02dd000 (function_trace_call+0x0/0x120) ->function_trace_call+0x0/0x120\n__x64_sys_getdents64 (1) R I \ttramp: 0xffffffffc0400000 (0xffffffffc0400000) ->fh_ftrace_thunk+0x0/0x40 [caraxes]\nschedule (2)   \t ->ftrace_ops_list_func+0x0/0x1a0\n");
        assert_eq!(t[0], Traced { func: "vfs_read".into(), flags: String::new(), owner: "function_trace_call+0x0/0x120".into() });
        assert_eq!((t[1].func.as_str(), t[1].flags.as_str()), ("__x64_sys_getdents64", "RI"));
        assert!(t[1].owner.ends_with("[caraxes]"));
        assert!(sensitive("__x64_sys_getdents64") && sensitive("filldir64") && sensitive("tcp4_seq_show") && sensitive("vfs_read"));
        assert!(!sensitive("schedule") && !sensitive("tcp_sendmsg"));
    }

    /// Taint bits and the modules the kernel's messages name.
    #[test]
    fn taint_decode() {
        let b = taint_bits(4096 + 8192 + 2);
        assert_eq!(b.iter().map(|(l, _)| *l).collect::<String>(), "FOE");
        let log = "[    5.1] vboxdrv: loading out-of-tree module taints kernel.\n[    5.2] vboxdrv: module verification failed: signature and/or required key missing - tainting kernel\n[ 9.0] nvidia: module license 'NVIDIA' taints kernel.\n[ 9.1] Disabling lock debugging due to kernel taint\n[ 12.0] diamorphine: loading out-of-tree module taints kernel.\n";
        assert_eq!(taint_named(log), ["diamorphine", "nvidia", "vboxdrv"].into_iter().map(String::from).collect());
    }

    /// A program with our program's name and other instructions, and one of another name.
    #[test]
    fn our_programs_name_is_no_excuse() {
        let info = |name: &[u8]| {
            let mut i = [0u8; 128];
            i[0] = 9;
            i[64..64 + name.len()].copy_from_slice(name);
            i
        };
        let h = our_own(&info(b"ctrlpanel_conns"), 7, &["ctrlpanel[1]".into()]).unwrap();
        assert!(h.level == Level::Alert && h.what.contains("other instructions; held by ctrlpanel[1]"), "{h:?}");
        assert!(our_own(&info(b"sd_devices"), 8, &[]).is_none());
    }

    /// The kernel's bpf_probe_write_user warning, as bpf_trace.c prints it.
    #[test]
    fn probe_write_warning() {
        let log = "[ 100.5] bash[1234] is installing a program with bpf_probe_write_user helper that may corrupt user memory!\n[ 101.0] other\n";
        assert_eq!(probe_write_lines(log).len(), 1);
        assert_eq!(fdinfo_ids("pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1057\nprog_type:\t8\nprog_jited:\t1\nprog_tag:\tac8ad25d2e8b2d1e\nmemlock:\t4096\nprog_id:\t42\n", "prog_id:"), Some(42));
    }

    /// Link counts: nlink 8 means 6 subdirectories, so a listing showing 5 hides one; and
    /// /proc/PID/stat's ppid and flags, with a comm that has a parenthesis in it.
    #[test]
    fn link_counts() {
        assert_eq!(missing_subdirs(8, 5), Some(1));
        assert_eq!(missing_subdirs(7, 5), None);
        assert_eq!(missing_subdirs(1, 70000), None, "ext4 past 65,000 subdirectories keeps 1");
        assert_eq!(stat_ppid_flags("4242 (sh) S 2 0 0 0 -1 4194560 100 0 0 0"), Some((2, 4194560)));
        assert_eq!(stat_ppid_flags("17 (kworker/0:1 (x)) I 2 0 0 0 -1 69238880 0"), Some((2, 69238880)));
    }

    /// The quick scan of a fake tree: a known file, found and listed.
    #[test]
    fn known_file_in_tree() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-rootscan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("usr/include")).unwrap();
        std::fs::write(dir.join("usr/include/certbot.h"), "").unwrap();
        let ctx = Ctx::fake(crate::fsys::Root(dir.clone()), crate::distro::Family::Debian, &[]);
        let (hits, _) = known_files(&ctx);
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].place.as_str(), hits[0].level), ("/usr/include/certbot.h", Level::Alert));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
