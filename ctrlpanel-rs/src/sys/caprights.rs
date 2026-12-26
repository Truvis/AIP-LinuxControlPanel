// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The process that reads packets gives up every right it has before it has read one byte of them
//! (`give_up`), and the few calls it needs that std has no safe word for. All `unsafe` of the capture
//! process stands here.
//!
//! A packet is written by whoever is on the network. Whoever finds a fault in a decoder must be left
//! with nothing worth having: no root, no capability, no file, no program to start and, above all, no
//! way to send. Leaving root isn't enough for that. An open packet socket sends for whoever holds it
//! (net/packet/af_packet.c asks for CAP_NET_RAW in packet_create only), so a filter in the kernel
//! (seccomp(2)) allows write(2) to the pipe and the capture file, and to nothing else.
//!
//! The filter is a classic BPF program written out by hand, for x86_64 and aarch64:
//! - the calls the loop needs are allowed;
//! - what starts a program, opens a path or a socket, sends, copies a descriptor, signals or traces
//!   another process, mounts, enters a namespace, or uses bpf, perf or io_uring ends the process with
//!   SIGSYS: ours never does it, so something else is at work;
//! - every other call answers ENOSYS, so a C library that tries a newer call first falls back.
//!
//! The order of the steps is part of it: a change of uid turns "dumpable" and the parent-death signal
//! back (kernel/cred.c, commit_creds), so both are set after it.
//!
//! Left out on purpose: Landlock. RHEL 8 hasn't got it, and it adds nothing to a filter that refuses
//! every call that takes a path.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The uid and gid without rights: "nobody" everywhere, and the kernel's own overflow id.
pub const NOBODY: u32 = 65_534;
/// All the memory the process can ever take.
const MEMORY_MAX: u64 = 512 << 20;

/// What the process may keep.
#[derive(Clone, Debug, Default)]
pub struct Keep {
    /// Descriptors that stay open, besides 0, 1 and 2.
    pub open: Vec<RawFd>,
    /// The one of them it may write to, and how large that file may get. With it, 1 and 2 are all it
    /// may write to.
    pub file: Option<(RawFd, u64)>,
    /// Give way to everything else on the machine (nice 10): for a list that runs for hours.
    pub nice: bool,
}

/// What the process still is and has, read back from the kernel.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rights {
    pub uid: u32,
    pub gid: u32,
    /// How many groups besides.
    pub groups: u32,
    /// Capabilities it has or could switch on.
    pub caps: u64,
    /// Capabilities a program it starts could get (it can't start one).
    pub bounding: u64,
    pub no_new_privs: bool,
    pub seccomp: bool,
    /// Uid 65534 doesn't exist in this container, so it stayed the container's own root, without capabilities.
    pub stayed: bool,
    /// Steps that failed and that the others make up for.
    pub notes: Vec<String>,
}

impl Rights {
    /// Is it little enough to read packets with? If not, the sentence to show.
    pub fn enough(&self) -> Result<(), String> {
        let bad = if !self.seccomp {
            "the kernel's filter for system calls (seccomp) isn't in force"
        } else if !self.no_new_privs {
            "it could still gain rights (no_new_privs isn't set)"
        } else if self.caps != 0 {
            "it still has capabilities"
        } else if self.uid == 0 && !self.stayed {
            "it is still root"
        } else {
            return Ok(());
        };
        Err(format!("packets are only read by a process without rights, and {bad}: nothing is read"))
    }

    /// In a few words, for a title or a box.
    pub fn words(&self) -> String {
        if self.stayed {
            return "decoded without capabilities, behind seccomp (this container has no uid 65534, so it keeps the container's uid 0)".into();
        }
        format!("decoded without rights (uid {}, no capability, seccomp)", self.uid)
    }

    /// The same as the kernel tells it about any process, for the parent to compare: from the text of
    /// /proc/PID/status (proc_pid_status(5)). None where a line is missing.
    pub fn from_status(text: &str) -> Option<Rights> {
        let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(':')).map(str::trim);
        // real, effective, saved and file system id: one that is still root's is enough to be root
        let id = |k: &str| {
            let v: Vec<u32> = get(k)?.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            if v.len() == 4 { v.into_iter().min() } else { None }
        };
        let hex = |k: &str| u64::from_str_radix(get(k)?, 16).ok();
        Some(Rights {
            uid: id("Uid")?,
            gid: id("Gid")?,
            groups: get("Groups")?.split_whitespace().count() as u32,
            caps: hex("CapInh")? | hex("CapPrm")? | hex("CapEff")? | hex("CapAmb").unwrap_or(0),
            bounding: hex("CapBnd")?,
            // The line is there since Linux 4.10 (fs/proc/array.c). Without it nothing contradicts what the
            // process said, and a filter in force (the next line) that a process without capabilities put
            // there needed it: kernel/seccomp.c, seccomp_prepare_filter.
            no_new_privs: get("NoNewPrivs").is_none_or(|v| v == "1"),
            seccomp: get("Seccomp") == Some("2"),
            stayed: false,
            notes: vec![],
        })
    }
}

/// The last error, for a step named in plain words.
fn failed(step: &str) -> String {
    refuse(&format!("{step}: {}", io::Error::last_os_error()))
}

fn refuse(why: &str) -> String {
    format!("packets are only read by a process that has given up its rights, and it couldn't: {why}")
}

/// prctl(2) with every argument as wide as the kernel reads it (some of its words refuse a call whose
/// unused arguments aren't 0).
fn prctl(what: libc::c_int, a: u64, b: u64) -> libc::c_int {
    // SAFETY: only used with words that take numbers, no pointers.
    unsafe { libc::prctl(what, a as libc::c_ulong, b as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) }
}

/// struct __user_cap_header_struct and __user_cap_data_struct (linux/capability.h).
#[repr(C)]
struct CapHead {
    version: u32,
    pid: libc::c_int,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}
/// _LINUX_CAPABILITY_VERSION_3: 64 capabilities in two halves.
const CAP_V3: u32 = 0x2008_0522;
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;

/// Every capability this process has or could switch on, as (effective, all three sets).
fn caps() -> Option<(u64, u64)> {
    let mut h = CapHead { version: CAP_V3, pid: 0 };
    let mut d = [CapData::default(); 2];
    // SAFETY: version 3 fills two CapData; both pointers are valid for the call.
    if unsafe { libc::syscall(libc::SYS_capget, &mut h as *mut CapHead, d.as_mut_ptr()) } != 0 {
        return None;
    }
    let wide = |f: fn(&CapData) -> u32| u64::from(f(&d[0])) | (u64::from(f(&d[1])) << 32);
    let eff = wide(|x| x.effective);
    Some((eff, eff | wide(|x| x.permitted) | wide(|x| x.inheritable)))
}

/// What is left in the bounding set.
fn bounding() -> u64 {
    (0..64).filter(|c| prctl(libc::PR_CAPBSET_READ, *c, 0) == 1).fold(0, |m, c| m | (1 << c))
}

/// Give up every right, in this order, and say what is left. Called once, by a process with one
/// thread that owns nothing but what `keep` names: every other descriptor is closed. An error means
/// that nothing may be read: the caller says so and ends.
///
/// Root becomes nobody. Where there is no such uid (a rootless container that has only its own root)
/// that root stays, without capabilities. A user who isn't root (reading a capture file) stays who it
/// is, and in its groups: it has no right to change that, and behind the filter it opens nothing.
pub fn give_up(keep: &Keep) -> Result<Rights, String> {
    let mut notes = Vec::new();
    // capabilities, prctl's words and the filter belong to a thread, not to the process
    if std::fs::read_dir("/proc/self/task").is_ok_and(|d| d.count() != 1) {
        return Err(refuse("it has more than one thread"));
    }

    // std picks the seed of every HashMap at a thread's first one, with getrandom(2), and opens
    // /dev/urandom where the kernel hasn't got that (before Linux 3.17): not possible any more later
    let _ = std::collections::hash_map::RandomState::new();

    // 1. The terminal's signals go to every program of its group: the parent answers Ctrl-C and still
    // wants the summary. A closed pipe and a full file (SIGXFSZ, setrlimit(2)) are errors, not deaths.
    // std's handler for a stack that ran over needs a call the filter refuses; the kernel's own way,
    // to end the process, is right.
    for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU, libc::SIGHUP, libc::SIGPIPE, libc::SIGXFSZ] {
        // SAFETY: SIG_IGN is a valid disposition for these signals.
        unsafe { libc::signal(s, libc::SIG_IGN) };
    }
    for s in [libc::SIGSEGV, libc::SIGBUS, libc::SIGABRT] {
        // SAFETY: SIG_DFL is a valid disposition for these signals.
        unsafe { libc::signal(s, libc::SIG_DFL) };
    }

    // 2. every descriptor that wasn't meant for it
    if let Err(e) = close_others(&keep.open) {
        return Err(refuse(&format!("descriptors that aren't its own stayed open: {e}")));
    }

    // 3. no terminal to type into, and no file of its making for others to read
    // SAFETY: both take no pointers.
    unsafe {
        libc::setsid();
        libc::umask(0o077);
    }

    // 4. short of memory, the machine loses the capture and not its service (proc_pid_oom_score_adj(5));
    // for a list that runs all day also the processor is everybody else's first
    if let Err(e) = std::fs::write("/proc/self/oom_score_adj", "500") {
        notes.push(format!("the kernel wasn't told to end this process first when memory runs out: {e}"));
    }
    if keep.nice {
        // SAFETY: takes no pointers; 0 is this process.
        unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) };
        // where the kernel shares the processor out by session, that counts only within this one, and
        // the session has a nice value of its own (sched(7)); elsewhere the file isn't there
        let _ = std::fs::write("/proc/self/autogroup", "10");
    }

    // 5. limits, soft and hard
    let highest = keep.open.iter().copied().max().unwrap_or(0).max(2) as u64;
    let file = keep.file.map_or(0, |f| f.1);
    for (what, name, n) in [
        (libc::RLIMIT_CORE, "core files", 0),
        (libc::RLIMIT_FSIZE, "the size of its file", file),
        (libc::RLIMIT_NOFILE, "open files", highest + 1),
        (libc::RLIMIT_NPROC, "processes", 0),
        (libc::RLIMIT_AS, "memory", MEMORY_MAX),
    ] {
        // never more than it had: raising the hard limit is a right of its own
        let mut had = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: had is a valid out-parameter.
        let n = if unsafe { libc::getrlimit(what, &mut had) } == 0 { (n as libc::rlim_t).min(had.rlim_max) } else { n as libc::rlim_t };
        let l = libc::rlimit { rlim_cur: n, rlim_max: n };
        // SAFETY: l is a valid rlimit for the call.
        if unsafe { libc::setrlimit(what, &l) } != 0 {
            notes.push(format!("no limit on {name}: {}", io::Error::last_os_error()));
        }
    }

    // 6. nothing it could start would give it rights; the filter needs this too
    if prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0) != 0 {
        return Err(failed("the kernel refused no_new_privs"));
    }

    let (eff, _) = caps().ok_or_else(|| failed("its capabilities can't be read"))?;
    // SAFETY: takes nothing, can't fail.
    let root = unsafe { libc::geteuid() } == 0;
    let mut stayed = false;
    if root || (eff & (1 << CAP_SETUID) != 0 && eff & (1 << CAP_SETGID) != 0) {
        // 7. the bounding set (capabilities(7)); without CAP_SETPCAP it stays, which matters only to a
        // program it would start
        for c in 0..64 {
            if prctl(libc::PR_CAPBSET_DROP, c, 0) != 0 {
                let e = io::Error::last_os_error();
                // EINVAL: the kernel knows no more of them
                if e.raw_os_error() != Some(libc::EINVAL) {
                    notes.push(format!("the bounding set stays as it was: {e}"));
                }
                break;
            }
        }
        // 8. nobody, for good
        stayed = become_nobody()?;
        if stayed {
            notes.push("uid 65534 doesn't exist in this container: the container's own uid 0 is kept, without capabilities".into());
        }
    }

    // 9. another process of the same uid could take the packet socket out of it otherwise
    // (pidfd_getfd(2), ptrace(2)). Before the capabilities go: as long as it has one more than the
    // other, that one is refused anyway (security/commoncap.c, cap_ptrace_access_check). Giving up
    // capabilities doesn't turn this back (kernel/cred.c, commit_creds).
    if prctl(libc::PR_SET_DUMPABLE, 0, 0) != 0 || prctl(libc::PR_GET_DUMPABLE, 0, 0) != 0 {
        return Err(failed("it stays open to other processes (dumpable)"));
    }

    // 10. no capability, also for a program that got some without being root
    let h = CapHead { version: CAP_V3, pid: 0 };
    let d = [CapData::default(); 2];
    // SAFETY: version 3 reads two CapData; both pointers are valid for the call.
    if unsafe { libc::syscall(libc::SYS_capset, &h as *const CapHead, d.as_ptr()) } != 0 {
        return Err(failed("its capabilities stay"));
    }
    match caps() {
        Some((_, 0)) => {}
        _ => return Err(refuse("its capabilities stay")),
    }
    if prctl(libc::PR_GET_DUMPABLE, 0, 0) != 0 {
        return Err(refuse("it is open to other processes again (dumpable)"));
    }

    // 11. it ends with the thread that started it. A parent that had gone before shows as the end of
    // the input.
    if prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as u64, 0) != 0 {
        notes.push(format!("it doesn't end by itself with its parent: {}", io::Error::last_os_error()));
    }

    // read back what can't be read any more behind the filter
    // SAFETY: getgroups with 0 only counts; the others take nothing.
    let (uid, gid, groups) = unsafe { (libc::geteuid(), libc::getegid(), libc::getgroups(0, std::ptr::null_mut()).max(0) as u32) };
    let mut r = Rights { uid, gid, groups, caps: caps().map_or(u64::MAX, |c| c.1), bounding: bounding(), no_new_privs: prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0) == 1, seccomp: false, stayed, notes };

    // 12. the filter, last: from here on nothing of the above is possible
    install(&filter(keep.file.map(|f| f.0), std::process::id())?)?;
    r.seccomp = true;
    r.enough()?;
    Ok(r)
}

/// Step 8: no group, uid and gid 65534 as real, effective and saved id, and no way back. True where
/// that uid doesn't exist (a rootless container that has only its own root): then everything stays.
fn become_nobody() -> Result<bool, String> {
    // SAFETY: a list of no groups is never read.
    let groups = unsafe { libc::setgroups(0, std::ptr::null()) };
    let groups_err = io::Error::last_os_error();
    // SAFETY: these take numbers only.
    let (gid, uid) = unsafe {
        let g = if libc::setresgid(NOBODY, NOBODY, NOBODY) == 0 { None } else { Some(io::Error::last_os_error()) };
        let u = if libc::setresuid(NOBODY, NOBODY, NOBODY) == 0 { None } else { Some(io::Error::last_os_error()) };
        (g, u)
    };
    // setresuid(2): EINVAL is "not valid in this user namespace"
    if uid.as_ref().is_some_and(|e| e.raw_os_error() == Some(libc::EINVAL)) {
        return Ok(true);
    }
    let hint = |e: &io::Error| match e.raw_os_error() {
        Some(libc::EPERM) => format!("{e} (this container or service may not change its user: CAP_SETUID and CAP_SETGID are missing)"),
        _ => e.to_string(),
    };
    if let Some(e) = uid {
        return Err(refuse(&format!("it stays root: {}", hint(&e))));
    }
    if let Some(e) = gid {
        return Err(refuse(&format!("it stays in root's group: {}", hint(&e))));
    }
    if groups != 0 {
        return Err(refuse(&format!("it stays in its groups: {}", hint(&groups_err))));
    }
    let (mut a, mut b, mut c) = (0, 0, 0);
    let (mut x, mut y, mut z) = (0, 0, 0);
    // SAFETY: valid out-parameters; getgroups with 0 only counts; setuid takes a number.
    let gone = unsafe {
        let read = libc::getresuid(&mut a, &mut b, &mut c) == 0 && libc::getresgid(&mut x, &mut y, &mut z) == 0 && libc::getgroups(0, std::ptr::null_mut()) == 0;
        read && [a, b, c, x, y, z] == [NOBODY; 6] && libc::setuid(0) != 0
    };
    if gone { Ok(false) } else { Err(refuse("the way back to root stayed open")) }
}

/// Close every descriptor from 3 on that isn't in `keep`.
fn close_others(keep: &[RawFd]) -> io::Result<()> {
    let mut k: Vec<u32> = keep.iter().filter_map(|f| u32::try_from(*f).ok()).filter(|f| *f > 2).collect();
    k.sort_unstable();
    k.dedup();
    let mut from = 3u32;
    let mut ok = true;
    for next in k.iter().copied().chain([u32::MAX]) {
        // the last range goes up to the largest number itself
        let to = if next == u32::MAX { next } else { next - 1 };
        if from <= to {
            // SAFETY: nothing else in this process uses a descriptor outside `keep` (give_up's condition).
            ok &= unsafe { libc::syscall(libc::SYS_close_range, libc::c_ulong::from(from), libc::c_ulong::from(to), 0 as libc::c_ulong) } == 0;
        }
        from = next.saturating_add(1);
    }
    if ok {
        return Ok(());
    }
    // close_range(2) is there since Linux 5.9, and an older container engine refuses what it doesn't
    // know: by the list, then, read whole before the first is closed
    let open: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")?.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect();
    for fd in open {
        if fd > 2 && !k.contains(&(fd as u32)) {
            // SAFETY: as above. The directory's own descriptor is among them and closed already.
            unsafe { libc::close(fd) };
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- the filter

/// The processor's number for system calls, as linux/audit.h puts it together: the ELF machine (62
/// and 183), 64 bits, little-endian.
#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 62 | 0x8000_0000 | 0x4000_0000;
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
const ARCH: u32 = 183 | 0x8000_0000 | 0x4000_0000;

/// x32 calls come under x86_64's number with this bit set (seccomp(2)); they aren't in any list here.
#[cfg(target_arch = "x86_64")]
const X32: u32 = 0x4000_0000;

/// What the loop needs whatever the arguments: reading, waiting, the clock, memory, and ending. A C
/// library's abort() asks who it is first. The most frequent stand first.
#[cfg(any(target_arch = "x86_64", all(target_arch = "aarch64", target_endian = "little")))]
const FREE: &[libc::c_long] = &[
    libc::SYS_recvfrom,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_read,
    libc::SYS_recvmsg,
    libc::SYS_getsockopt,
    libc::SYS_clock_gettime,
    libc::SYS_madvise,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_brk,
    libc::SYS_getrandom,
    libc::SYS_close,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_restart_syscall,
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_exit,
    libc::SYS_exit_group,
];

/// What ends the process, by what it is for. Everything in neither list answers ENOSYS.
#[cfg(any(target_arch = "x86_64", all(target_arch = "aarch64", target_endian = "little")))]
const DEADLY: &[libc::c_long] = &[
    // starting a program or a process
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_clone,
    libc::SYS_clone3,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_fork,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_vfork,
    // a path, or a file without one
    #[cfg(target_arch = "x86_64")]
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_openat2,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_creat,
    libc::SYS_open_by_handle_at,
    libc::SYS_memfd_create,
    // a socket
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    // sending
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_sendfile,
    libc::SYS_splice,
    libc::SYS_tee,
    libc::SYS_vmsplice,
    // copying a descriptor
    libc::SYS_dup,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_dup2,
    libc::SYS_dup3,
    libc::SYS_pidfd_getfd,
    // other processes
    libc::SYS_kill,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_tgsigqueueinfo,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_send_signal,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    // mounts and namespaces
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsmount,
    libc::SYS_mount_setattr,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_setns,
    libc::SYS_unshare,
    // the kernel's own machinery
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_userfaultfd,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_kexec_load,
];

const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

/// The filter: `file` is the one descriptor besides 1 and 2 that may be written to, `pid` this process.
#[cfg(any(target_arch = "x86_64", all(target_arch = "aarch64", target_endian = "little")))]
fn filter(file: Option<RawFd>, pid: u32) -> Result<Vec<libc::sock_filter>, String> {
    let op = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter { code: code as u16, jt, jf, k };
    // struct seccomp_data (linux/seccomp.h): the call, the processor, where it was called from (8
    // octets), then six arguments of 64 bits. Of an argument the lower half is read: a descriptor, a
    // PID and a signal are 32 bits wide to the kernel too (fs/read_write.c: unsigned int fd), and what
    // stands in the upper half is up to the compiler (a 32-bit argument leaves it undefined).
    let load = |at: u32| op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, at, 0, 0);
    let arg = |n: u32| load(16 + 8 * n);
    let answer = |a: u32| op(libc::BPF_RET | libc::BPF_K, a, 0, 0);
    // "is it this one? go on with the next instruction; else leave out so many"
    let is = |k: u32, else_skip: u8| op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, k, 0, else_skip);
    let has_not = |bits: u32| op(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K, bits, 0, 1);

    let mut p = vec![load(4), op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, ARCH, 1, 0), answer(KILL), load(0)];
    #[cfg(target_arch = "x86_64")]
    p.extend([op(libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K, X32, 0, 1), answer(KILL)]);
    // A block for each call whose arguments count: it always answers, so the number is still loaded
    // for whoever skips it.
    let mut block = |call: libc::c_long, body: Vec<libc::sock_filter>| {
        p.push(is(call as u32, body.len() as u8));
        p.extend(body);
    };
    for &c in FREE.iter().take(4) {
        block(c, vec![answer(ALLOW)]);
    }
    let to = |fds: &[RawFd]| {
        let mut b = vec![arg(0)];
        b.extend(fds.iter().flat_map(|f| [is(*f as u32, 1), answer(ALLOW)]));
        b.push(answer(KILL));
        b
    };
    let written: Vec<RawFd> = [1, 2].into_iter().chain(file).collect();
    block(libc::SYS_write, to(&written));
    // cutting back a record that a full disk left half written
    block(libc::SYS_ftruncate, to(file.as_slice()));
    for &c in &FREE[4..] {
        block(c, vec![answer(ALLOW)]);
    }
    // memory, never such as could be run
    for c in [libc::SYS_mmap, libc::SYS_mprotect] {
        block(c, vec![arg(2), has_not(libc::PROT_EXEC as u32), answer(KILL), answer(ALLOW)]);
    }
    // a lock is waited for and handed on (std, the C library), and that is all: the calls with priority
    // inheritance and those that move waiters have a long list of holes behind them (CVE-2014-3153 and
    // CVE-2021-3347 made root of anyone), and a process with one thread never makes one (linux/futex.h)
    let bits = (libc::FUTEX_PRIVATE_FLAG | libc::FUTEX_CLOCK_REALTIME) as u32;
    let mut b = vec![arg(1), op(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, !bits, 0, 0)];
    b.extend([libc::FUTEX_WAIT, libc::FUTEX_WAKE, libc::FUTEX_WAIT_BITSET, libc::FUTEX_WAKE_BITSET].iter().flat_map(|f| [is(*f as u32, 1), answer(ALLOW)]));
    b.push(answer(libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    block(libc::SYS_futex, b);
    // abort(3) of this process itself, so that running out of memory reads as that
    block(libc::SYS_tgkill, vec![arg(0), is(pid, 3), arg(2), is(libc::SIGABRT as u32, 1), answer(ALLOW), answer(KILL)]);
    // musl's abort() has the older call; the one thread has the number of the process
    block(libc::SYS_tkill, vec![arg(0), is(pid, 3), arg(1), is(libc::SIGABRT as u32, 1), answer(ALLOW), answer(KILL)]);
    for &c in DEADLY {
        block(c, vec![answer(KILL)]);
    }
    p.push(answer(libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    Ok(p)
}

#[cfg(not(any(target_arch = "x86_64", all(target_arch = "aarch64", target_endian = "little"))))]
fn filter(_: Option<RawFd>, _: u32) -> Result<Vec<libc::sock_filter>, String> {
    Err(refuse("there is no filter for system calls for this processor (x86_64 and aarch64 have one)"))
}

/// Put the filter in force, and see that it is.
fn install(p: &[libc::sock_filter]) -> Result<(), String> {
    let len = u16::try_from(p.len()).map_err(|_| refuse("the filter for system calls is too long"))?;
    let prog = libc::sock_fprog { len, filter: p.as_ptr().cast_mut() };
    // SAFETY: prog and the instructions it points to live through the call; the kernel only reads them.
    let r = unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &prog as *const libc::sock_fprog, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    if r != 0 {
        let e = io::Error::last_os_error();
        return Err(refuse(&match e.raw_os_error() {
            Some(libc::EINVAL) => "this kernel has no filter for system calls (CONFIG_SECCOMP_FILTER), and without one a packet socket can send".into(),
            _ => format!("the filter for system calls (seccomp) was refused: {e}"),
        }));
    }
    // getppid(2) can't fail; behind the filter it answers ENOSYS
    // SAFETY: takes nothing.
    if unsafe { libc::syscall(libc::SYS_getppid) } != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
        return Err(refuse("the filter for system calls (seccomp) isn't in force"));
    }
    Ok(())
}

// ---------------------------------------------------------------- starting the process, and its descriptors

/// Start `c` as a process that ends with this thread (prctl(2), PR_SET_PDEATHSIG) and has `pass` under
/// the numbers they have here. They stay close-on-exec in this process, so no other program it starts
/// gets them.
pub fn spawn(c: &mut Command, pass: &[BorrowedFd]) -> io::Result<Child> {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id();
    let fds: Vec<RawFd> = pass.iter().map(|f| f.as_raw_fd()).collect();
    // SAFETY: between fork and exec only prctl, getppid and fcntl run, which don't allocate or lock
    // (signal-safety(7)); the descriptors are borrowed, so they are open until spawn is back.
    unsafe {
        c.pre_exec(move || {
            // giving up root clears this, and give_up asks for it again
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong);
            if libc::getppid() as u32 != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            for &f in &fds {
                if libc::fcntl(f, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    c.spawn()
}

/// Take over the descriptors this process was started with, by number. Once only, and only what came
/// in through exec: std marks everything it opens itself close-on-exec.
pub fn inherited(numbers: &[RawFd]) -> Result<Vec<OwnedFd>, String> {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::SeqCst) {
        return Err("its descriptors were taken already".into());
    }
    let mut seen: Vec<RawFd> = Vec::new();
    for &n in numbers {
        // SAFETY: fcntl with F_GETFD only looks, whatever the number.
        if n < 3 || seen.contains(&n) || unsafe { libc::fcntl(n, libc::F_GETFD) } != 0 {
            return Err(format!("descriptor {n} wasn't handed over"));
        }
        seen.push(n);
    }
    // SAFETY: each is open, came through exec, is named once, and nothing in this process owns it.
    Ok(seen.into_iter().map(|n| unsafe { OwnedFd::from_raw_fd(n) }).collect())
}

/// The name shown for this process in ps and top: started through /proc/self/exe it would be "exe".
pub fn call_it(name: &std::ffi::CStr) {
    // SAFETY: a C string that lives through the call; the kernel copies 15 bytes at most.
    unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
}

/// Reads and writes on this descriptor don't wait any more.
pub fn dont_wait(fd: BorrowedFd) -> io::Result<()> {
    // SAFETY: fcntl on an open descriptor, with numbers.
    unsafe {
        let f = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if f < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, f | libc::O_NONBLOCK) != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

/// A larger pipe, if the kernel lets this user have one (fcntl(2), F_SETPIPE_SZ).
pub fn widen(fd: BorrowedFd, bytes: i32) {
    // SAFETY: fcntl on an open descriptor, with a number.
    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETPIPE_SZ, bytes) };
}

/// A descriptor to wait for: what for (POLLIN, POLLOUT, or 0 for its closing only), and what came.
pub struct Wait<'a> {
    pub fd: BorrowedFd<'a>,
    pub want: i16,
    pub got: i16,
}

/// Wait until one of them is ready or the time is over (None: no limit). An interrupted wait is over.
pub fn poll(w: &mut [Wait], time: Option<Duration>) -> io::Result<()> {
    let mut p: Vec<libc::pollfd> = w.iter().map(|x| libc::pollfd { fd: x.fd.as_raw_fd(), events: x.want, revents: 0 }).collect();
    // rounded up, so that a wait of less than a millisecond isn't a busy loop
    let ms = time.map_or(-1, |t| i32::try_from(t.as_micros().div_ceil(1000)).unwrap_or(i32::MAX));
    // SAFETY: p has the number of entries given.
    if unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, ms) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    for (x, y) in w.iter_mut().zip(&p) {
        x.got = y.revents;
    }
    Ok(())
}

/// A borrowed descriptor read and written as it is, without a buffer (std's stdin and stdout keep one).
pub struct Plain<'a>(pub BorrowedFd<'a>);

impl Read for Plain<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: buf is writable for its length.
        let n = unsafe { libc::read(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }
}

impl Write for Plain<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: buf is readable for its length.
        let n = unsafe { libc::write(self.0.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Write to a pipe whose reader may have gone or closed it, for the panel's side: an error (EPIPE),
/// never the signal. main() leaves SIGPIPE at its default, which ends the whole program, so a process
/// that was taken over and closed its input could end the panel with the next order it is sent.
pub fn write_quietly(fd: BorrowedFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: the sets are filled in before they are read; buf is readable for its length. The signal of
    // a failed write goes to the thread that wrote (pipe(7)), so holding it back here is enough.
    unsafe {
        let (mut pipe, mut old, mut waits): (libc::sigset_t, libc::sigset_t, libc::sigset_t) = std::mem::zeroed();
        libc::sigemptyset(&mut pipe);
        libc::sigaddset(&mut pipe, libc::SIGPIPE);
        libc::sigpending(&mut waits);
        libc::pthread_sigmask(libc::SIG_BLOCK, &pipe, &mut old);
        let r = Plain(fd).write(buf);
        // one that waited before isn't ours to take
        if r.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe) && libc::sigismember(&waits, libc::SIGPIPE) == 0 {
            libc::sigtimedwait(&pipe, std::ptr::null_mut(), &libc::timespec { tv_sec: 0, tv_nsec: 0 });
        }
        libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel's part: run a classic BPF program on one call, and check it as the kernel does before
    /// it takes it (net/core/filter.c, bpf_check_classic: every jump stays inside, the last is an answer).
    fn run(p: &[libc::sock_filter], nr: i64, arch: u32, args: [u64; 6]) -> u32 {
        let mut data = Vec::new();
        data.extend_from_slice(&(nr as u32).to_ne_bytes());
        data.extend_from_slice(&arch.to_ne_bytes());
        data.extend_from_slice(&[0xaa; 8]);
        args.iter().for_each(|a| data.extend_from_slice(&a.to_ne_bytes()));
        let (mut at, mut a) = (0usize, 0u32);
        loop {
            let i = p[at];
            at += 1;
            let jump = |yes: bool| usize::from(if yes { i.jt } else { i.jf });
            match u32::from(i.code) {
                0x20 => a = u32::from_ne_bytes(data[i.k as usize..i.k as usize + 4].try_into().unwrap()),
                0x15 => at += jump(a == i.k),
                0x35 => at += jump(a >= i.k),
                0x45 => at += jump(a & i.k != 0),
                0x54 => a &= i.k,
                0x06 => return i.k,
                c => panic!("an instruction the filter doesn't use: {c:#x}"),
            }
        }
    }

    const REFUSE: u32 = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;

    #[test]
    fn the_filter_allows_what_is_needed_and_nothing_else() {
        let pid = 4321;
        let p = filter(Some(7), pid).unwrap();
        assert!(p.len() < 4096 && p.last().unwrap().code == 0x06, "{}", p.len());
        for (i, x) in p.iter().enumerate() {
            let far = if x.code & 7 == 5 { usize::from(x.jt.max(x.jf)) } else { 0 };
            assert!(i + 1 + far < p.len() || x.code == 0x06, "instruction {i} leaves the program");
        }
        let ask = |nr: i64, args: [u64; 6]| run(&p, nr, ARCH, args);
        let judged = [libc::SYS_write, libc::SYS_ftruncate, libc::SYS_mmap, libc::SYS_mprotect, libc::SYS_tgkill, libc::SYS_tkill, libc::SYS_futex];
        for nr in 0..1_000 {
            let n = nr as libc::c_long;
            if judged.contains(&n) {
                continue;
            }
            let want = match (FREE.contains(&n), DEADLY.contains(&n)) {
                (true, false) => ALLOW,
                (false, true) => KILL,
                (false, false) => REFUSE,
                _ => panic!("{n} is in both lists"),
            };
            assert_eq!(ask(nr, [0; 6]), want, "call {n}");
        }
        for n in [libc::SYS_sendto, libc::SYS_sendmsg, libc::SYS_execve, libc::SYS_clone, libc::SYS_openat, libc::SYS_socket, libc::SYS_ptrace, libc::SYS_kill, libc::SYS_bpf, libc::SYS_io_uring_setup, libc::SYS_dup3, libc::SYS_pidfd_getfd] {
            assert_eq!(ask(n, [0; 6]), KILL, "call {n}");
        }
        // writing: the pipe, the error output, the file; never the packet socket (5), whatever the upper half says
        for (fd, want) in [(1, ALLOW), (2, ALLOW), (7, ALLOW), (0, KILL), (5, KILL), (8, KILL), (0xffff_ffff, KILL), (5 | 1 << 32, KILL), (7 | 1 << 32, ALLOW)] {
            assert_eq!(ask(libc::SYS_write, [fd, 0, 0, 0, 0, 0]), want, "write to {fd:#x}");
        }
        for (fd, want) in [(7, ALLOW), (1, KILL), (5, KILL)] {
            assert_eq!(ask(libc::SYS_ftruncate, [fd, 0, 0, 0, 0, 0]), want, "ftruncate of {fd}");
        }
        for c in [libc::SYS_mmap, libc::SYS_mprotect] {
            assert_eq!((ask(c, [0, 4096, 3, 0, 0, 0]), ask(c, [0, 4096, 7, 0, 0, 0]), ask(c, [0, 4096, 4, 0, 0, 0])), (ALLOW, KILL, KILL));
        }
        for what in 0..16u64 {
            let want = if [0, 1, 9, 10].contains(&what) { ALLOW } else { REFUSE };
            for bits in [0, 128, 256, 384] {
                assert_eq!(ask(libc::SYS_futex, [0, what | bits, 0, 0, 0, 0]), want, "futex {what} with {bits}");
            }
        }
        let me = u64::from(pid);
        assert_eq!(ask(libc::SYS_tgkill, [me, me, 6, 0, 0, 0]), ALLOW);
        assert_eq!((ask(libc::SYS_tgkill, [me, me, 15, 0, 0, 0]), ask(libc::SYS_tgkill, [1, 1, 6, 0, 0, 0])), (KILL, KILL));
        assert_eq!((ask(libc::SYS_tkill, [me, 6, 0, 0, 0, 0]), ask(libc::SYS_tkill, [me, 15, 0, 0, 0, 0]), ask(libc::SYS_tkill, [1, 6, 0, 0, 0, 0])), (ALLOW, KILL, KILL));
        // a call as another processor makes it: i386, arm, and x32 on x86_64
        for other in [3 | 0x4000_0000, 40 | 0x4000_0000, 0] {
            assert_eq!(run(&p, libc::SYS_read, other, [0; 6]), KILL);
        }
        #[cfg(target_arch = "x86_64")]
        for nr in [0x4000_0000 + libc::SYS_read, 0x4000_0000 + 512, 0xffff_ffff] {
            assert_eq!(ask(nr, [0; 6]), KILL, "{nr:#x}");
        }
        // without a file nothing but the pipe is left
        let q = filter(None, pid).unwrap();
        assert_eq!((run(&q, libc::SYS_write, ARCH, [7, 0, 0, 0, 0, 0]), run(&q, libc::SYS_ftruncate, ARCH, [7, 0, 0, 0, 0, 0])), (KILL, KILL));
    }

    /// The numbers the filter rests on, from the kernel's own tables (arch/x86/entry/syscalls/syscall_64.tbl
    /// and scripts/syscall.tbl, v6.18).
    #[test]
    fn the_numbers_are_the_kernels() {
        #[cfg(target_arch = "x86_64")]
        let want = [0, 1, 3, 7, 9, 10, 45, 77, 234, 271, 44, 46, 59, 257, 41, 56, 101, 62, 321, 322];
        #[cfg(target_arch = "aarch64")]
        let want = [63, 64, 57, -1, 222, 226, 207, 46, 131, 73, 206, 211, 221, 56, 198, 220, 117, 129, 280, 281];
        #[cfg(target_arch = "x86_64")]
        let poll = libc::SYS_poll;
        #[cfg(target_arch = "aarch64")]
        let poll = -1;
        use libc::*;
        assert_eq!([SYS_read, SYS_write, SYS_close, poll, SYS_mmap, SYS_mprotect, SYS_recvfrom, SYS_ftruncate, SYS_tgkill, SYS_ppoll, SYS_sendto, SYS_sendmsg, SYS_execve, SYS_openat, SYS_socket, SYS_clone, SYS_ptrace, SYS_kill, SYS_bpf, SYS_execveat], want);
        assert_eq!([SYS_io_uring_setup, SYS_clone3, SYS_close_range, SYS_openat2, SYS_pidfd_getfd], [425, 435, 436, 437, 438]);
    }

    #[test]
    fn what_the_kernel_says_of_a_process_is_compared() {
        let worker = "Name:\tctrlpanel-cap\nUid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\nGroups:\t \nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
        let r = Rights::from_status(worker).unwrap();
        assert_eq!((r.uid, r.gid, r.groups, r.caps, r.bounding, r.no_new_privs, r.seccomp), (65534, 65534, 0, 0, 0, true, true));
        r.enough().unwrap();
        for (from, to, why) in [
            ("Seccomp:\t2", "Seccomp:\t0", "seccomp"),
            ("Seccomp:\t2", "Seccomp:\t1", "seccomp"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0", "no_new_privs"),
            ("CapPrm:\t0000000000000000", "CapPrm:\t0000000000002000", "capabilities"),
            ("CapAmb:\t0000000000000000", "CapAmb:\t0000000000002000", "capabilities"),
            // the saved id alone is a way back
            ("Uid:\t65534\t65534\t65534", "Uid:\t65534\t65534\t0", "root"),
        ] {
            let e = Rights::from_status(&worker.replace(from, to)).unwrap().enough().unwrap_err();
            assert!(e.contains(why), "{to:?}: {e}");
        }
        // a kernel before 4.10 has no such line: that is no reason to refuse every capture there
        Rights::from_status(&worker.replace("NoNewPrivs:\t1\n", "")).unwrap().enough().unwrap();
        assert!(Rights::from_status(&worker.replace("CapBnd", "Cap")).is_none());
        // uid 0 is enough only where there is no other, and the words say so
        let own = Rights { uid: 0, ..r.clone() };
        assert!(own.enough().is_err());
        let own = Rights { stayed: true, ..own };
        assert!(own.enough().is_ok() && own.words().contains("no uid 65534"));
        assert_eq!(r.words(), "decoded without rights (uid 65534, no capability, seccomp)");
    }

    /// Run `f` in a child of its own: its exit code, or the signal that ended it, below zero.
    fn child(f: impl FnOnce() -> i32) -> i32 {
        // SAFETY: the child has one thread, the C library's locks are free in it (malloc takes care of
        // that at a fork), and it leaves by _exit.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                libc::_exit(f());
            }
            let mut st = 0;
            assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
            if libc::WIFSIGNALED(st) { -libc::WTERMSIG(st) } else { libc::WEXITSTATUS(st) }
        }
    }

    /// Give up everything and go on with `then`. 77: it can't be tried here, because an emulator has no
    /// seccomp to give, or a thread of its own.
    fn without_rights(keep: &Keep, then: impl FnOnce() -> i32) -> i32 {
        child(|| match give_up(keep) {
            Ok(_) => then(),
            Err(e) if e.contains("CONFIG_SECCOMP_FILTER") || e.contains("more than one thread") => 77,
            Err(e) => {
                eprintln!("{e}");
                78
            }
        })
    }

    #[test]
    fn rights_are_given_up_for_real_and_a_socket_ends_it() {
        let gone = |then: fn() -> i32| without_rights(&Keep::default(), then);
        let r = gone(|| 0);
        if r == 77 {
            eprintln!("skipped: no seccomp here");
            return;
        }
        assert_eq!(r, 0);
        // SAFETY: plain calls with numbers and static strings.
        let tries: [(&str, fn() -> i32, i32); 5] = [
            ("getppid", || (unsafe { libc::syscall(libc::SYS_getppid) } == -1) as i32, 1),
            ("socket", || unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) }, -libc::SIGSYS),
            ("open", || unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) }, -libc::SIGSYS),
            ("fork", || unsafe { libc::fork() }, -libc::SIGSYS),
            ("abort", || std::process::abort(), -libc::SIGABRT),
        ];
        for (what, f, want) in tries {
            assert_eq!(gone(f), want, "{what}");
        }
    }

    #[test]
    fn an_order_to_a_process_that_closed_its_input_does_not_end_the_panel() {
        use std::os::fd::AsFd;
        let (r, w) = io::pipe().unwrap();
        drop(r);
        let end = child(|| {
            // SAFETY: as main() has it. A second write shows that nothing of the first is left waiting.
            unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
            let broken = || write_quietly(w.as_fd(), b"x").is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe);
            if broken() && broken() { 0 } else { 1 }
        });
        assert_eq!(end, 0);
    }

    /// Let this process's `call` answer with `errno` from here on, as an older kernel or a container may.
    fn answer_with(call: libc::c_long, errno: i32) -> bool {
        let op = |code: u32, k: u32, jf: u8| libc::sock_filter { code: code as u16, jt: 0, jf, k };
        let p = [op(0x20, 0, 0), op(0x15, call as u32, 1), op(0x06, libc::SECCOMP_RET_ERRNO | errno as u32, 0), op(0x06, ALLOW, 0)];
        let prog = libc::sock_fprog { len: 4, filter: p.as_ptr().cast_mut() };
        // SAFETY: the program lives through the call.
        prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0) == 0 && unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2 as libc::c_ulong, &prog as *const libc::sock_fprog) } == 0
    }

    #[test]
    fn it_is_closed_to_others_before_its_capabilities_go() {
        // stopped at the step that gives them up, it has to be closed already
        let r = child(|| {
            if !answer_with(libc::SYS_capset, libc::EPERM) {
                return 77;
            }
            match give_up(&Keep::default()) {
                Err(e) if e.contains("its capabilities stay") => prctl(libc::PR_GET_DUMPABLE, 0, 0),
                Err(e) if e.contains("more than one thread") => 77,
                _ => 78,
            }
        });
        if r == 77 {
            eprintln!("skipped: no seccomp here");
            return;
        }
        assert_eq!(r, 0);
    }

    #[test]
    fn a_hash_map_can_be_made_behind_the_filter_on_a_kernel_without_getrandom() {
        let r = child(|| {
            if !answer_with(libc::SYS_getrandom, libc::ENOSYS) {
                return 77;
            }
            match give_up(&Keep::default()) {
                Ok(_) => std::collections::HashMap::from([(1, 0)])[&1],
                Err(e) if e.contains("more than one thread") => 77,
                Err(_) => 78,
            }
        });
        if r == 77 {
            eprintln!("skipped: no seccomp here");
            return;
        }
        assert_eq!(r, 0);
    }

    #[test]
    fn a_capture_file_that_takes_no_more_ends_with_a_whole_packet() {
        use crate::sys::{decode::Packet, pcapfile::Writer};
        let path = std::env::temp_dir().join(format!("ctrlpanel-caprights-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        // room for the head, two packets of 16 + 20 + 20 bytes, and a part of the third
        let max = 24 + 2 * 56 + 30;
        let fd = file.as_raw_fd();
        let r = without_rights(&Keep { open: vec![fd], file: Some((fd, max)), nice: false }, move || {
            let Ok(mut w) = Writer::from_file(file, 65_535, u64::MAX) else { return 1 };
            let p = Packet { data: vec![7; 20], ..Default::default() };
            for _ in 0..5 {
                if !w.write(&p).unwrap_or(false) {
                    return 2;
                }
            }
            // EFBIG here, as ENOSPC on a full disk; and it takes no more
            let refused = w.flush().is_err_and(|e| e.raw_os_error() == Some(libc::EFBIG));
            if refused && w.full && w.packets == 2 && w.bytes == max - 30 && !w.write(&p).unwrap_or(true) && w.flush().is_ok() { 0 } else { 3 }
        });
        let len = std::fs::metadata(&path).unwrap().len();
        std::fs::remove_file(&path).unwrap();
        if r == 77 {
            eprintln!("skipped: no seccomp here");
            return;
        }
        assert_eq!((r, len), (0, max - 30));
    }

    #[test]
    fn only_what_came_through_exec_is_taken_over() {
        // std opens it close-on-exec, so it can't be one that was handed over
        let own = std::fs::File::open("/dev/null").unwrap();
        assert!(inherited(&[own.as_raw_fd()]).unwrap_err().contains("wasn't handed over"));
        assert!(inherited(&[own.as_raw_fd()]).unwrap_err().contains("taken already"));
    }
}
