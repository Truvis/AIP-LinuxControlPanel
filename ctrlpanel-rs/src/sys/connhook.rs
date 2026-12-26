// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Which process makes each socket, noted by the kernel as it happens: a connection of a millisecond has
//! its process too, long after both are gone. Only on request, and only as root.
//!
//! An eBPF program of 24 instructions runs whenever a process opens an IP socket, anywhere on the machine,
//! and writes process, user, control group, time and name into a table under the socket's cookie. That is
//! the number [`crate::sys::sockdiag`] has too, in its lists and in the message when the socket closes.
//! Sockets a server accepts and those the kernel makes for itself don't pass here.
//!
//! | What | How | Needs |
//! |---|---|---|
//! | a program that is asked about each new socket | BPF_PROG_TYPE_CGROUP_SOCK at the root of cgroup v2 | Linux 5.8, RHEL 8.10; CAP_SYS_ADMIN |
//! | its table: a new entry takes an old one's place | BPF_MAP_TYPE_LRU_HASH | |
//! | nothing stays behind | BPF_LINK_CREATE: it ends with the process that holds it, however that ends | |
//!
//! The kernel makes the socket only if such a program returns 1. This one has a single way out and
//! returns 1 there ([`program`]), and [`Hook::load`] opens a socket to see that it does.
//!
//! What it leaves: the audit log's record that a program was loaded, with its number (keys cp_rootkit_bpf
//! and cpb_rootkit_bpf of our own rules), and that it went. Where no cgroup v2 is mounted (RHEL 8), it is
//! mounted for a moment where only a thread of this process sees it: from then until a restart
//! /proc/PID/cgroup has a line `0::/`, and the audit log can have an unshare and two mounts. There every
//! process is in the same group, so no container is known. RHEL's kernel log notes "eBPF/cgroup" once.
//!
//! Numbers and layouts: include/uapi/linux/bpf.h, for the functions a program calls the list
//! `___BPF_FUNC_MAPPER` in it.

use std::ffi::CStr;
use std::fs::File;
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::sys::rootscan::bpf;

/// enum bpf_cmd.
const MAP_CREATE: i64 = 0;
const MAP_LOOKUP_ELEM: i64 = 1;
const PROG_LOAD: i64 = 5;
const LINK_CREATE: i64 = 28;
const LINK_DETACH: i64 = 34;
/// BPF_MAP_TYPE_LRU_HASH, and BPF_F_RDONLY: this side only reads the table.
const LRU_HASH: u32 = 9;
const READ_ONLY: u32 = 1 << 3;
/// BPF_PROG_TYPE_CGROUP_SOCK, and enum bpf_attach_type's BPF_CGROUP_INET_SOCK_CREATE.
const CGROUP_SOCK: u32 = 9;
const SOCK_CREATE: u32 = 2;
/// The same for connect(2), of TCP and UDP: BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT and
/// _INET6_CONNECT. The same instructions run there and note the process that connects, in place of the one
/// that made the socket: so a socket made long before, or passed on by another process, has the right one.
/// An entry that is written twice stays longer too: the kernel takes those written once away first
/// (bpf_lru_node_set_ref() in htab_lru_map_update_elem()), so sockets that are only opened push none out.
const CONNECT: [(u32, u32); 2] = [(18, 10), (18, 11)];
/// What `bpftool` shows as the program's and the table's name: at most 15 characters. Anyone can take
/// it; [`is_this`] goes by the instructions.
const NAME: &[u8] = b"ctrlpanel_conns";

/// The table's entry: process and thread, group and user, cgroup, time (8 bytes each), name (16).
const ENTRY: u32 = 48;
/// Sockets the table holds at least: 2 MB of memory.
const ENTRIES: u32 = 16_384;

/// The first PID and user namespace (PROC_PID_INIT_INO and PROC_USER_INIT_INO in include/linux/proc_ns.h).
const FIRST_PIDS: u64 = 0xEFFF_FFFC;
const FIRST_USERS: u64 = 0xEFFF_FFFD;
/// CGROUP2_SUPER_MAGIC (include/uapi/linux/magic.h).
const CGROUP2: u32 = 0x6367_7270;
/// Where cgroup v2 is mounted: alone, or beside version 1.
const GROUPS: [&str; 2] = ["/sys/fs/cgroup", "/sys/fs/cgroup/unified"];
/// Where [`mounted`] puts its own: a directory every kernel with control groups has. Not one of those
/// above, because the kernel refuses a file system on top of itself (EBUSY).
const OWN: &CStr = c"/sys/fs";
/// SO_COOKIE (include/uapi/asm-generic/socket.h).
const SO_COOKIE: libc::c_int = 57;

/// Who made a socket.
#[derive(Clone, Debug, PartialEq)]
pub struct Birth {
    /// The process, by its number in the first PID namespace: maybe gone, maybe another by now ([`Birth::fits`]).
    pub pid: u32,
    /// The user it ran as (the real one, by its number on the machine itself).
    pub uid: u32,
    /// The inode of its control group's directory (cgroup v2). None in the root group, which says nothing:
    /// where the machine runs on cgroup v1, every process is there.
    pub cgroup: Option<u64>,
    /// When, in nanoseconds of CLOCK_BOOTTIME: it counts the time the machine slept, as start times do.
    pub boot_ns: u64,
    /// What the thread that made it called itself: up to 15 characters of its own choice, no proof of anything.
    pub comm: String,
    /// It wasn't the process's first thread, so `comm` is the name of a thread ("tokio-runtime-w")
    /// and says little about the program.
    pub thread: bool,
}

impl Birth {
    /// Whether the process that has the PID now can be the one that made the socket, by its start time
    /// (field 22 of /proc/PID/stat): one that got the number later can't.
    pub fn fits(&self, started: u64) -> bool {
        // SAFETY: sysconf(3) takes a number and gives one.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        not_later(started, self.boot_ns, u64::try_from(hz).unwrap_or(100))
    }
}

/// Whether something that started `ticks` after boot was there `ns` after boot. One tick is allowed for
/// the rounding.
fn not_later(ticks: u64, ns: u64, hz: u64) -> bool {
    ticks <= ns / (1_000_000_000 / hz.clamp(1, 1_000_000_000)) + 1
}

// ---------------------------------------------------------------- the program

/// One instruction (struct bpf_insn): code, the two registers in half a byte each, offset, number.
fn ins(code: u8, to: u8, from: u8, at: i16, n: i32) -> [u8; 8] {
    let regs = if cfg!(target_endian = "big") { to << 4 | from } else { from << 4 | to };
    let (at, n) = (at.to_ne_bytes(), n.to_ne_bytes());
    [code, regs, at[0], at[1], n[0], n[1], n[2], n[3]]
}

/// The program: it reads who is calling, writes that into the table, and returns 1. It doesn't look at
/// the socket beyond its cookie, has no branch, and what the table says to the entry changes nothing.
pub fn program(table: i32) -> Vec<[u8; 8]> {
    // r1 to r4 are what a function is called with, r0 is its answer, r10 is the end of 512 bytes of memory
    let call = |f| ins(0x85, 0, 0, 0, f);
    let keep = |at| ins(0x7b, 10, 0, at, 0);
    let copy = |to, from| ins(0xbf, to, from, 0, 0);
    let add = |to, n| ins(0x07, to, 0, 0, n);
    let set = |to, n| ins(0xb7, to, 0, 0, n);
    vec![
        // the key, 8 bytes at -8 (at the start r1 is the socket, which the first function wants)
        call(46), // get_socket_cookie
        keep(-8),
        // the entry, ENTRY bytes at -56
        call(14), // get_current_pid_tgid: the process in the upper half, the thread in the lower
        keep(-56),
        call(15), // get_current_uid_gid: the group in the upper half, the user in the lower
        keep(-48),
        call(80), // get_current_cgroup_id
        keep(-40),
        call(125), // ktime_get_boot_ns
        keep(-32),
        copy(1, 10),
        add(1, -24),
        set(2, 16),
        call(16), // get_current_comm
        // map_update_elem(table, key, entry, 0); the table's descriptor takes two instructions
        ins(0x18, 1, 1, 0, table),
        ins(0, 0, 0, 0, 0),
        copy(2, 10),
        add(2, -8),
        copy(3, 10),
        add(3, -56),
        set(4, 0),
        call(2),
        // yes, the socket may be made
        set(0, 1),
        ins(0x95, 0, 0, 0, 0), // exit
    ]
}

/// Whether a loaded program (struct bpf_prog_info, from [`bpf::info`]) is this one, by the kernel's own
/// digest of its instructions (`tag`, 8 bytes). A program that only took the name has another digest, and
/// one with the same instructions can do no more than this one. Who reads its table is a second question:
/// the process that holds it, whose /proc/PID/exe is this program's file or isn't.
pub fn is_this(info: &[u8; 128]) -> bool {
    use sha2::Digest;
    let code = program(0).concat();
    // bpf_prog_calc_tag() in kernel/bpf/core.c: the first 8 bytes of SHA-1, since Linux 6.18 of SHA-256,
    // over the instructions without the table's descriptor
    [CGROUP_SOCK, CONNECT[0].0].contains(&bpf::u32_at(info, 0)) && [&sha1::Sha1::digest(&code)[..8], &sha2::Sha256::digest(&code)[..8]].contains(&&info[8..16])
}

/// The entry as the table gives it (the rest of the buffer is empty).
fn read_entry(b: &[u8; 128]) -> Birth {
    let n = |at: usize| b[at..].first_chunk().map_or(0, |x| u64::from_ne_bytes(*x));
    // the root group is number 1: the first inode of its file system (__kernfs_new_node() in fs/kernfs/dir.c)
    let (pid, thread) = ((n(0) >> 32) as u32, n(0) as u32);
    Birth { pid, uid: n(8) as u32, cgroup: Some(n(16)).filter(|g| *g > 1), boot_ns: n(24), comm: bpf::name(b, 32), thread: pid != thread }
}

// ---------------------------------------------------------------- loading it

/// The part of the way that failed, for [`why`].
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Table,
    Program,
    Groups,
    Link,
}

/// What went wrong: where, the kernel's error number, and what its check of the program had to say.
type Fail = (Step, i32, String);

/// union bpf_attr with these fields (offset, bytes) and nothing else.
fn attr(fields: &[(usize, &[u8])]) -> [u8; 128] {
    let mut a = [0; 128];
    for (at, b) in fields {
        a[*at..*at + b.len()].copy_from_slice(b);
    }
    a
}

/// A command that makes a descriptor (the kernel gives it close-on-exec).
fn make(cmd: i64, fields: &[(usize, &[u8])]) -> Result<OwnedFd, i32> {
    let r = bpf::call(cmd, &mut attr(fields));
    if r < 0 {
        return Err(-r as i32);
    }
    // SAFETY: r is a new descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(r as i32) })
}

fn errno() -> i32 {
    Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// How many sockets the table holds. Each processor sets up to 128 entries aside for itself
/// (LOCAL_FREE_TARGET in kernel/bpf/bpf_lru_list.c), so it grows with those the machine can have.
fn entries(processors: u32) -> u32 {
    processors.saturating_mul(1024).clamp(ENTRIES, 1 << 20)
}

/// The number of processors in a list such as "0-3,8-11" (/sys/devices/system/cpu/possible).
fn count(list: &str) -> u32 {
    let one = |r: &str| {
        let (a, b) = r.split_once('-').unwrap_or((r, r));
        Some(b.parse::<u32>().ok()?.checked_sub(a.parse().ok()?)?.saturating_add(1))
    };
    list.trim().split(',').filter_map(one).fold(0, u32::saturating_add)
}

/// The table and the program that fills it.
fn table_and_program(entries: u32, code: fn(i32) -> Vec<[u8; 8]>) -> Result<(OwnedFd, OwnedFd), Fail> {
    let n = u32::to_ne_bytes;
    let table = make(MAP_CREATE, &[(0, &n(LRU_HASH)), (4, &n(8)), (8, &n(ENTRY)), (12, &n(entries)), (16, &n(READ_ONLY)), (28, NAME)]).map_err(|e| (Step::Table, e, String::new()))?;
    let program = checked(&table, (CGROUP_SOCK, SOCK_CREATE), code)?;
    Ok((table, program))
}

/// The program for one place (its type, and what it is attached to), through the kernel's check.
fn checked(table: &OwnedFd, place: (u32, u32), code: fn(i32) -> Vec<[u8; 8]>) -> Result<OwnedFd, Fail> {
    let n = u32::to_ne_bytes;
    let code = code(table.as_raw_fd());
    let load = |log: &mut [u8]| {
        // code, licence and log outlive the call; the kernel writes into the log no more than its length
        let at = |p: *const u8| (p as u64).to_ne_bytes();
        let (level, room) = if log.is_empty() { (0, [0; 8]) } else { (1, at(log.as_mut_ptr())) };
        let what: [(usize, &[u8]); 4] = [(0, &n(place.0)), (4, &n(code.len() as u32)), (8, &at(code.as_ptr().cast())), (16, &at(c"MIT".as_ptr().cast()))];
        let how: [(usize, &[u8]); 5] = [(24, &n(level)), (28, &n(log.len() as u32)), (32, &room), (48, NAME), (68, &n(place.1))];
        make(PROG_LOAD, &[&what[..], &how[..]].concat())
    };
    // EAGAIN: a signal came to this thread meanwhile (do_check() in kernel/bpf/verifier.c)
    let mut done = load(&mut []);
    for _ in 0..4 {
        if !matches!(done, Err(libc::EAGAIN)) {
            break;
        }
        done = load(&mut []);
    }
    done.map_err(|e| {
        // once more, with room for the reason: only the message has a use for it
        let mut log = vec![0; 65_536];
        let _ = load(&mut log);
        let end = log.iter().position(|c| *c == 0).unwrap_or(0);
        (Step::Program, e, String::from_utf8_lossy(&log[..end]).into_owned())
    })
}

/// A link, by which a program ends with the process that holds it.
fn linked(program: &OwnedFd, groups: &File, place: u32) -> Result<OwnedFd, Fail> {
    let fd = |f: i32| f.to_ne_bytes();
    make(LINK_CREATE, &[(0, &fd(program.as_raw_fd())), (4, &fd(groups.as_raw_fd())), (8, &place.to_ne_bytes())]).map_err(|e| (Step::Link, e, String::new()))
}

/// The limit on locked memory, lifted until this is dropped. Before Linux 5.11 tables and programs count
/// as such, root's too, and too much of it is refused with EPERM (bpf_charge_memlock() in
/// kernel/bpf/syscall.c); only their making is checked.
struct Room(libc::rlimit);

impl Room {
    fn make() -> Option<Room> {
        let old = locked().filter(|l| l.rlim_cur != libc::RLIM_INFINITY)?;
        limit(libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY }).then_some(Room(old))
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        limit(self.0);
    }
}

fn locked() -> Option<libc::rlimit> {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: l is an rlimit the call fills.
    (unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut l) } == 0).then_some(l)
}

fn limit(to: libc::rlimit) -> bool {
    // SAFETY: to is a valid rlimit for the duration of the call.
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &to) == 0 }
}

/// Whether a directory is the root of cgroup v2, whole: what is attached there is asked for every process.
/// The root of a container's part of it has another inode than 1 (see [`read_entry`]).
fn is_whole(dir: &File) -> bool {
    // SAFETY: statfs is plain data, for which zeroes are a valid value.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: dir is open and s is a statfs the call fills.
    unsafe { libc::fstatfs(dir.as_raw_fd(), &mut s) == 0 && s.f_type as u32 == CGROUP2 && dir.metadata().is_ok_and(|m| m.ino() == 1) }
}

/// The root of cgroup v2, where it is mounted, else [`mounted`].
fn groups() -> Result<File, i32> {
    GROUPS.iter().find_map(|p| File::open(p).ok().filter(is_whole)).map_or_else(mounted, Ok)
}

/// The same from a mount of our own, where cgroup v2 isn't mounted. It is made by a thread that has left
/// the machine's mounts and ends at once, and its mounts with it: nobody else sees it, and it can't be
/// left behind.
///
/// The thread leaves the machine's cgroup namespace too. A mount made in there sets the options of cgroup
/// v2 for the whole machine, and would take systemd's (nsdelegate, memory_recursiveprot) from it
/// (apply_cgroup_root_flags() in kernel/cgroup/cgroup.c). From elsewhere it sets none, and shows the tree from this
/// process's group down: the whole of it where version 2 isn't in use, because then every process is at the root.
fn mounted() -> Result<File, i32> {
    let go = || {
        let none = std::ptr::null();
        let quiet = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        // SAFETY: unshare(2) takes no pointer and moves this thread alone, which does nothing else; the
        // strings are NUL-terminated, and mount(2) takes null for what it doesn't need.
        let done = unsafe {
            libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWCGROUP) == 0
                && libc::mount(c"none".as_ptr(), c"/".as_ptr(), none, libc::MS_REC | libc::MS_PRIVATE, none.cast()) == 0
                && libc::mount(c"cgroup2".as_ptr(), OWN.as_ptr(), c"cgroup2".as_ptr(), quiet, none.cast()) == 0
        };
        if !done {
            return Err(errno());
        }
        let dir = File::open(OWN.to_str().unwrap_or_default()).map_err(|e| e.raw_os_error().unwrap_or(0))?;
        // 0: it is in use after all, and this is a part of it
        if is_whole(&dir) { Ok(dir) } else { Err(0) }
    };
    let t = std::thread::Builder::new().name("ctrlpanel".into()).spawn(go);
    t.map_err(|e| e.raw_os_error().unwrap_or(libc::EAGAIN))?.join().unwrap_or(Err(libc::EIO))
}

/// A new IP socket: it has no address and sends nothing.
fn socket() -> Result<OwnedFd, Error> {
    let open = |family| {
        // SAFETY: socket(2) takes no pointer.
        let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        // SAFETY: not below 0, it is a new descriptor nothing else owns.
        if fd < 0 { Err(Error::last_os_error()) } else { Ok(unsafe { OwnedFd::from_raw_fd(fd) }) }
    };
    open(libc::AF_INET).or_else(|e| open(libc::AF_INET6).map_err(|_| e))
}

/// Whether connect(2) is still allowed. UDP: it sends nothing. Any error but EPERM (loopback is down) says
/// nothing about the program.
fn connects() -> Result<(), Error> {
    let s = socket()?;
    // SAFETY: sockaddr_in is plain data; zeroed is a valid value.
    let mut to: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    (to.sin_family, to.sin_port, to.sin_addr.s_addr) = (libc::AF_INET as _, 9u16.to_be(), u32::from_ne_bytes([127, 0, 0, 1]));
    // SAFETY: to is a sockaddr_in of the size given.
    let r = unsafe { libc::connect(s.as_raw_fd(), (&to as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as _) };
    if r != 0 && errno() == libc::EPERM { Err(Error::from_raw_os_error(libc::EPERM)) } else { Ok(()) }
}

/// The cookie of a new socket of our own, which is closed again. 0 where the kernel won't say.
fn own() -> Result<u64, Error> {
    let s = socket()?;
    let (mut cookie, mut len) = (0u64, 8);
    // SAFETY: cookie has the 8 bytes len says, and both outlive the call.
    unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, SO_COOKIE, (&mut cookie as *mut u64).cast(), &mut len) };
    Ok(cookie)
}

/// The program in place, as long as this lives: when it is dropped, or the process ends in any way, the
/// kernel takes away the program and its table.
pub struct Hook {
    link: OwnedFd,
    /// Kept open although the link would do: so /proc/PID/fdinfo shows everyone who holds it.
    program: OwnedFd,
    /// The same at connect(2): link and program for IPv4 and IPv6, where they could be attached.
    connect: Vec<(OwnedFd, OwnedFd)>,
    table: OwnedFd,
    /// The cookie of a socket of our own, for [`Hook::flooded`].
    mark: AtomicU64,
}

impl Hook {
    /// Load the program and put it in place. The error says in plain words why it can't be, and then
    /// nothing of it is left.
    pub fn load() -> Result<Hook, String> {
        let first = |ns: &str, no: u64| std::fs::metadata(Path::new("/proc/self/ns").join(ns)).map(|m| m.ino() == no);
        match first("pid", FIRST_PIDS) {
            Ok(true) => {}
            Ok(false) => return Err("not from inside a container (a PID namespace): the kernel notes the machine's own process numbers, which are others than here".into()),
            Err(e) => return Err(format!("whether this is a container can't be told: /proc/self/ns/pid: {}", plain(&e))),
        }
        // tried before, so that what forbids it to this process isn't laid at the program's door
        socket().map_err(|e| format!("no IP socket can be opened here, and with one it is tried out: {}", plain(&e)))?;
        let hook = Hook::with(program).map_err(|(step, e, log)| why(step, e, &log, &Facts::read(first("user", FIRST_USERS).unwrap_or(true))))?;
        hook.works()?;
        Ok(hook)
    }

    fn with(code: fn(i32) -> Vec<[u8; 8]>) -> Result<Hook, Fail> {
        let entries = entries(count(&std::fs::read_to_string("/sys/devices/system/cpu/possible").unwrap_or_default()));
        let (table, program) = match table_and_program(entries, code) {
            Err(f) if f.1 == libc::EPERM => match Room::make() {
                Some(_room) => table_and_program(entries, code)?,
                None => return Err(f),
            },
            r => r?,
        };
        // last, because it may take a mount
        let groups = groups().map_err(|e| (Step::Groups, e, String::new()))?;
        let mut hook = Hook::attach(table, program, &groups)?;
        // another program may have connect(2) to itself: then the makers are all there is
        for place in CONNECT {
            let _room = Room::make();
            if let Ok(p) = checked(&hook.table, place, code)
                && let Ok(l) = linked(&p, &groups, place.1)
            {
                hook.connect.push((l, p));
            }
        }
        Ok(hook)
    }

    /// Attach with a link. The older BPF_PROG_ATTACH isn't tried where the kernel has none: what it attaches
    /// stays when the process is gone.
    fn attach(table: OwnedFd, program: OwnedFd, groups: &File) -> Result<Hook, Fail> {
        let link = linked(&program, groups, SOCK_CREATE)?;
        Ok(Hook { link, program, connect: Vec::new(), table, mark: 0.into() })
    }

    /// Open a socket, as any program would, and look it up: it can be opened, and what is noted is right.
    fn works(&self) -> Result<(), String> {
        let cookie = own().map_err(|e| format!("no socket could be opened once it was in place, so it was taken away again: {}", plain(&e)))?;
        self.mark.store(cookie, Relaxed);
        connects().map_err(|e| format!("no socket could connect once it was in place, so it was taken away again: {}", plain(&e)))?;
        // SAFETY: getuid(2) can't fail.
        let me = (std::process::id(), unsafe { libc::getuid() });
        match self.birth(cookie) {
            Some(b) if (b.pid, b.uid) == me => Ok(()),
            _ => Err("it was loaded, but doesn't note who makes a socket on this kernel, so it was taken away again".into()),
        }
    }

    /// Who made the socket with this cookie. None when it was there before the program, was accepted by a
    /// server, or is so long ago that newer ones took its place in the table ([`Hook::flooded`]).
    pub fn birth(&self, cookie: u64) -> Option<Birth> {
        let mut b = [0u8; 128];
        let (key, room) = ((&cookie as *const u64 as u64).to_ne_bytes(), (b.as_mut_ptr() as u64).to_ne_bytes());
        // the kernel reads 8 bytes at the one address and writes ENTRY bytes to the other
        let r = bpf::call(MAP_LOOKUP_ELEM, &mut attr(&[(0, &self.table.as_raw_fd().to_ne_bytes()), (8, &key), (16, &room)]));
        (r >= 0).then(|| read_entry(&b))
    }

    /// Whether so many sockets were opened since the last question (or since the start) that the table was
    /// turned over: then no maker is known of a socket from before that didn't connect. Any user can bring
    /// that about, in 15 to 100 ms: whoever shows the list says so. Asking opens a socket of our own.
    pub fn flooded(&self) -> bool {
        let gone = self.birth(self.mark.load(Relaxed)).is_none();
        if let Ok(c) = own() {
            self.mark.store(c, Relaxed);
        }
        gone
    }

    /// The program's number, as the audit log (BPF record, prog-id) and `bpftool prog` have it: said when it
    /// starts, it lets whoever reads that log tell this load from another. 0 when the kernel won't say.
    pub fn id(&self) -> u32 {
        let mut b = [0u8; 128];
        let room = (b.as_mut_ptr() as u64).to_ne_bytes();
        let r = bpf::call(bpf::OBJ_GET_INFO_BY_FD, &mut attr(&[(0, &self.program.as_raw_fd().to_ne_bytes()), (4, &(b.len() as u32).to_ne_bytes()), (8, &room)]));
        if r < 0 { 0 } else { bpf::u32_at(&b, 4) }
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        // closing the descriptors is enough, unless a child that is just being started has them too
        for link in self.connect.iter().map(|c| &c.0).chain([&self.link]) {
            bpf::call(LINK_DETACH, &mut attr(&[(0, &link.as_raw_fd().to_ne_bytes())]));
        }
    }
}

// ---------------------------------------------------------------- why it can't be

/// An error in words, without Rust's "(os error 1)".
fn plain(e: &Error) -> String {
    crate::util::plain_io(&e.to_string())
}

/// What tells one EPERM from another.
#[derive(Default)]
struct Facts {
    /// CapEff in /proc/self/status.
    caps: u64,
    /// In the machine's own user namespace, where alone root is root to bpf(2).
    first_users: bool,
    /// A seccomp filter is on this process.
    filtered: bool,
    /// The mode of kernel_lockdown(7), empty when it is off.
    lockdown: String,
    /// Locked memory is limited, on a kernel that counts tables as such ([`Room`]).
    tight: bool,
}

impl Facts {
    fn read(first_users: bool) -> Facts {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let field = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).map(str::trim).unwrap_or_default();
        let lockdown = std::fs::read_to_string("/sys/kernel/security/lockdown").unwrap_or_default();
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        Facts {
            caps: u64::from_str_radix(field("CapEff:"), 16).unwrap_or(0),
            first_users,
            filtered: field("Seccomp:") == "2",
            lockdown: mode(&lockdown),
            tight: counts_locked(&release) && locked().is_some_and(|l| l.rlim_cur != libc::RLIM_INFINITY),
        }
    }
}

/// Whether the kernel with this version counts tables as locked memory: 5.10 was the last one. RHEL's of
/// 8.10 says 4.18 and doesn't any more.
fn counts_locked(release: &str) -> bool {
    let mut n = release.split(|c: char| !c.is_ascii_digit()).map(|w| w.parse::<u32>().unwrap_or(u32::MAX));
    (n.next(), n.next()) < (Some(5), Some(11)) && !release.contains(".el8")
}

/// The mode in brackets in "none [integrity] confidentiality"; empty for none.
fn mode(lockdown: &str) -> String {
    let m = lockdown.split_once('[').and_then(|(_, r)| r.split_once(']')).map_or("", |(m, _)| m);
    if m == "none" { String::new() } else { crate::util::sanitize(m) }
}

/// Why the program couldn't be put in place, in plain words.
fn why(step: Step, e: i32, log: &str, f: &Facts) -> String {
    // linux/capability.h: NET_ADMIN 12, SYS_ADMIN 21, PERFMON 38, BPF 39
    let has = |bits: &[u32]| bits.iter().all(|b| f.caps & (1 << b) != 0);
    // the last thing the kernel's check says before its own statistics
    let numbers = ["processed ", "verification time", "stack depth"];
    let verdict = log.lines().map(str::trim).rfind(|l| !l.is_empty() && !numbers.iter().any(|n| l.starts_with(n))).map(crate::util::sanitize);
    let too_old = verdict.as_ref().is_some_and(|v| ["unknown func", "cannot use helper", "cannot call GPL"].iter().any(|h| v.contains(h)));
    match (e, step) {
        (libc::EPERM, _) if !has(&[21]) && (step == Step::Groups || !has(&[12, 38, 39])) => "it needs root (CAP_SYS_ADMIN)".into(),
        (libc::EPERM, _) if !f.first_users => "root in a user namespace isn't enough: the kernel takes eBPF programs from the machine's own root only".into(),
        (libc::EPERM, Step::Link) => "another eBPF program decides about the machine's new sockets, and was attached so that no second one may: bpftool cgroup tree names it".into(),
        (libc::EPERM, _) => {
            let by = [
                (f.tight && step != Step::Groups, "the limit on locked memory (ulimit -l, LimitMEMLOCK= of a service)".to_string()),
                (f.filtered, "a filter on this process's system calls (seccomp, by its service or container)".into()),
                (!f.lockdown.is_empty(), format!("the kernel's lockdown ({}), which comes with Secure Boot", f.lockdown)),
            ];
            let by: Vec<String> = by.into_iter().filter(|b| b.0).map(|b| b.1).collect();
            let by = if by.is_empty() { "a security module (SELinux, AppArmor or an eBPF one): the audit log names it".into() } else { by.join(" or ") };
            format!("it is forbidden here, for root too, by {by}")
        }
        (libc::ENOSYS, _) => "this kernel was built without eBPF (CONFIG_BPF_SYSCALL)".into(),
        (libc::ENOENT | libc::ENODEV, Step::Groups) => "this kernel has no control groups of version 2 (CONFIG_CGROUPS)".into(),
        (0, Step::Groups) => "only a part of the control groups can be reached from here (a cgroup namespace)".into(),
        (_, Step::Program) if too_old => "this kernel doesn't tell such a program who makes the socket: Linux 5.8 and RHEL 8.10 do".into(),
        (_, Step::Program) if verdict.is_some() => format!("the kernel's check of the program refused it: {}", verdict.unwrap_or_default()),
        (libc::EINVAL, Step::Link) => "this kernel can't tie a program to the process that loads it (Linux 5.7 and RHEL 8.10 can), so it could be left behind".into(),
        (libc::EINVAL, _) => "this kernel has no such programs for control groups (CONFIG_CGROUP_BPF)".into(),
        (libc::EACCES, _) => "a security module (SELinux, AppArmor) forbids it: the audit log has the reason".into(),
        (libc::ENOMEM, _) => "there isn't enough memory for its table".into(),
        (libc::E2BIG, Step::Link) => "there are too many eBPF programs in this place already (the kernel allows 64)".into(),
        (libc::E2BIG, _) => "this kernel's eBPF is too old for it: Linux 5.8 or RHEL 8.10 is needed".into(),
        _ => plain(&Error::from_raw_os_error(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Child, Command, Stdio};
    use std::sync::{Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    const EXIT: u8 = 0x95;

    /// Any other end than `return 1` would refuse sockets to the whole machine.
    #[test]
    fn the_program_has_one_way_out_and_says_yes_there() {
        let p = program(7);
        assert_eq!(p.len(), 24);
        let exits: Vec<usize> = (0..p.len()).filter(|i| p[*i][0] == EXIT).collect();
        assert_eq!(exits, [23], "one exit, at the end");
        assert_eq!(p[22], ins(0xb7, 0, 0, 0, 1), "r0 = 1 before it");
        // the classes JMP (5) and JMP32 (6) have the call and the exit, else only branches
        let jumps: Vec<u8> = p.iter().map(|i| i[0]).filter(|c| matches!(c & 7, 5 | 6)).collect();
        assert!(jumps.iter().all(|c| [0x85, EXIT].contains(c)), "no branch goes around it: {jumps:x?}");
        let calls: Vec<i32> = p.iter().filter(|i| i[0] == 0x85).map(|i| i32::from_ne_bytes([i[4], i[5], i[6], i[7]])).collect();
        assert_eq!(calls, [46, 14, 15, 80, 125, 16, 2], "what it asks the kernel, and the write to its table");
        assert_eq!(p.iter().filter(|i| i[0] == 0x18).map(|i| i[4]).collect::<Vec<_>>(), [7], "the table");
        let points: Vec<[u8; 8]> = p.iter().filter(|i| i[0] == 0x07).copied().collect();
        assert_eq!(points, [ins(0x07, 1, 0, 0, -24), ins(0x07, 2, 0, 0, -8), ins(0x07, 3, 0, 0, -56)], "where the name, the key and the entry are");
        // it writes to its own memory only, eight bytes at a time from the key down
        let kept: Vec<i16> = p.iter().filter(|i| i[0] == 0x7b).map(|i| i16::from_ne_bytes([i[2], i[3]])).collect();
        assert_eq!((kept, p.iter().filter(|i| matches!(i[0] & 7, 2 | 3)).count()), (vec![-8, -56, -48, -40, -32], 5));
    }

    fn entry(who: u64, user: u64, group: u64, ns: u64, name: &[u8]) -> [u8; 128] {
        let (who, user, group, ns) = (who.to_ne_bytes(), user.to_ne_bytes(), group.to_ne_bytes(), ns.to_ne_bytes());
        attr(&[(0, &who), (8, &user), (16, &group), (24, &ns), (32, name)])
    }

    #[test]
    fn process_and_user_come_from_the_right_halves() {
        let b = read_entry(&entry(4242 << 32 | 4243, 27 << 32 | 1000, 99, 5, b"cu\x1brl\0rest"));
        assert_eq!(b, Birth { pid: 4242, uid: 1000, cgroup: Some(99), boot_ns: 5, comm: "cu\u{fffd}rl".into(), thread: true });
        let init = read_entry(&entry(1 << 32 | 1, 0, 1, 5, b"init"));
        assert_eq!((init.cgroup, init.thread), (None, false), "the root group says nothing");
    }

    /// A PID used again: the process that has it now started after the socket was made.
    #[test]
    fn a_process_that_started_later_did_not_make_it() {
        // made 12.345 s after boot, 100 ticks a second
        let fits = |ticks| not_later(ticks, 12_345_000_000, 100);
        assert!(fits(0) && fits(1234) && fits(1235));
        assert!(!fits(1236) && !fits(90_000));
        let me = std::fs::read_to_string("/proc/self/stat").unwrap();
        let started: u64 = me.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap().parse().unwrap();
        let now = Birth { pid: 1, uid: 0, cgroup: None, boot_ns: clock(libc::CLOCK_BOOTTIME), comm: String::new(), thread: false };
        assert!(now.fits(started) && !Birth { boot_ns: 0, ..now }.fits(started + 100));
    }

    #[test]
    fn the_table_grows_with_the_processors() {
        assert_eq!((count("0-3\n"), count("0"), count("0-3,8-11"), count("")), (4, 1, 8, 0));
        assert_eq!((count("3-1"), count("0-4294967295,1"), count("x-y,,5")), (0, u32::MAX, 1), "nonsense");
        assert_eq!((entries(0), entries(16), entries(128), entries(u32::MAX)), (16_384, 16_384, 131_072, 1 << 20));
    }

    /// `struct bpf_prog_info` of a program with this kind, digest and name.
    fn info(kind: u32, digest: &[u8], name: &[u8]) -> [u8; 128] {
        attr(&[(0, &kind.to_ne_bytes()), (8, &digest[..8]), (64, name)])
    }

    #[test]
    fn it_is_known_by_its_instructions_and_not_by_its_name() {
        use sha2::Digest;
        let (ours, mut other) = (program(0).concat(), program(0));
        other[22] = ins(0xb7, 0, 0, 0, 0);
        assert!(is_this(&info(9, &sha1::Sha1::digest(&ours), NAME)) && is_this(&info(9, &sha2::Sha256::digest(&ours), b"")));
        assert!(!is_this(&info(9, &sha2::Sha256::digest(other.concat()), NAME)), "one that says no");
        assert!(!is_this(&info(9, &[0; 8], NAME)) && !is_this(&info(8, &sha2::Sha256::digest(&ours), NAME)));
    }

    /// One sentence for each way it can fail, that says what to do or whom to ask.
    #[test]
    fn every_refusal_says_why() {
        let root = || Facts { caps: u64::MAX, first_users: true, ..Facts::default() };
        let say = |step, e, log: &str, f: Facts| why(step, e, log, &f);
        let cases = [
            (say(Step::Table, libc::EPERM, "", Facts { first_users: true, ..Facts::default() }), "needs root"),
            // CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON load it, but don't mount
            (say(Step::Groups, libc::EPERM, "", Facts { caps: 1 << 12 | 1 << 38 | 1 << 39, first_users: true, ..Facts::default() }), "needs root"),
            (say(Step::Table, libc::EPERM, "", Facts { first_users: false, ..root() }), "user namespace"),
            (say(Step::Program, libc::EPERM, "", Facts { lockdown: "integrity".into(), ..root() }), "lockdown (integrity)"),
            (say(Step::Program, libc::EPERM, "", Facts { filtered: true, ..root() }), "seccomp"),
            (say(Step::Table, libc::EPERM, "", Facts { tight: true, ..root() }), "ulimit -l"),
            (say(Step::Program, libc::EPERM, "", root()), "security module"),
            (say(Step::Table, libc::EACCES, "", root()), "security module"),
            (say(Step::Link, libc::EPERM, "", root()), "another eBPF program"),
            (say(Step::Table, libc::ENOSYS, "", root()), "without eBPF"),
            (say(Step::Program, libc::EINVAL, "", root()), "CONFIG_CGROUP_BPF"),
            (say(Step::Program, libc::EINVAL, "0: (85) call 14\nunknown func bpf_get_current_pid_tgid#14\nprocessed 3 insns", root()), "Linux 5.8"),
            (say(Step::Program, libc::EINVAL, "cannot call GPL-restricted function from non-GPL compatible program\n", root()), "Linux 5.8"),
            (say(Step::Program, libc::EACCES, "invalid\x1b stack\nprocessed 3 insns", root()), "refused it: invalid\u{fffd} stack"),
            (say(Step::Link, libc::EINVAL, "", root()), "left behind"),
            (say(Step::Groups, libc::ENODEV, "", root()), "version 2"),
            (say(Step::Groups, libc::ENOENT, "", root()), "version 2"),
            (say(Step::Groups, 0, "", root()), "cgroup namespace"),
            (say(Step::Table, libc::ENOMEM, "", root()), "memory"),
            (say(Step::Table, libc::EMFILE, "", root()), "Too many open files"),
        ];
        for (said, want) in cases {
            assert!(said.contains(want) && !said.contains("os error"), "{want}: {said}");
        }
        assert_eq!(["4.18.0-553.el8_10.x86_64", "4.19.0-27-amd64", "5.10.0-35-amd64", "5.11.1", "10.0", ""].map(counts_locked), [false, true, true, false, false, false]);
        assert_eq!((mode("none [integrity] confidentiality\n"), mode("[none] integrity confidentiality"), mode("")), ("integrity".into(), String::new(), String::new()));
    }

    fn clock(which: libc::clockid_t) -> u64 {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: t is a timespec the call fills.
        assert_eq!(unsafe { libc::clock_gettime(which, &mut t) }, 0);
        t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
    }

    // ---- from here on for real: root, on the machine itself

    /// The program in place, or the reason why this test proves nothing here. A program that the kernel
    /// refuses or that does its work wrongly is no such reason.
    ///
    /// One test at a time: the sockets of each are noted in the tables of all.
    fn real() -> Option<(Hook, MutexGuard<'static, ()>)> {
        static ALONE: Mutex<()> = Mutex::new(());
        let alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
        let no = |e: String| {
            assert!(!e.contains("taken away again") && !e.contains("refused it"), "{e}");
            eprintln!("skipped: {e}");
        };
        Hook::load().map_err(no).ok().map(|h| (h, alone))
    }

    /// This test binary again, as a process of its own that does `what` in [`helper`].
    fn again(what: &str) -> Child {
        helped(what).spawn().unwrap()
    }

    fn helped(what: &str) -> Command {
        let me = concat!(module_path!(), "::helper").split_once("::").unwrap().1;
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", me, "--nocapture"]).env("CONNHOOK_HELPER", what).stdout(Stdio::piped());
        c
    }

    /// Not a test by itself: what [`again`] starts.
    #[test]
    fn helper() {
        match std::env::var("CONNHOOK_HELPER").as_deref() {
            Ok("socket") => println!("\nsaid={}", cookie()),
            Ok("asleep") => {
                let given = |k: &str| std::env::var(k).unwrap().parse::<u64>().unwrap();
                let (boot_ns, now) = (given("CONNHOOK_BORN"), given("CONNHOOK_NOW"));
                let slept = clock(libc::CLOCK_BOOTTIME) > now + 900_000_000_000;
                // it started 500 s into the sleep (100 ticks a second)
                let fits = Birth { pid: 1, uid: 0, cgroup: None, boot_ns, comm: String::new(), thread: false }.fits(now / 10_000_000 + 50_000);
                println!("\nsaid={}", if slept { u64::from(fits) } else { 2 });
            }
            Ok("hold") => {
                let hook = Hook::load().unwrap();
                println!("\nsaid={}", hook.id());
                std::thread::sleep(Duration::from_secs(60));
            }
            _ => {}
        }
    }

    /// The number a helper says.
    fn said(c: &mut Child) -> u64 {
        BufReader::new(c.stdout.as_mut().unwrap()).lines().map_while(Result::ok).find_map(|l| l.strip_prefix("said=").map(|n| n.parse().unwrap())).unwrap()
    }

    /// The cookie of a new socket, which is closed again.
    fn cookie() -> u64 {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut c, mut len) = (0u64, 8);
        // SAFETY: c has the 8 bytes len says, and both outlive the call.
        assert_eq!(unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, SO_COOKIE, (&mut c as *mut u64).cast(), &mut len) }, 0);
        c
    }

    /// Whether a program with this number is loaded; one that goes is given a moment, as the kernel does
    /// that behind the scenes.
    fn goes(id: u32) -> bool {
        let until = Instant::now() + Duration::from_secs(10);
        while bpf::info(bpf::PROG_GET_FD_BY_ID, id).is_some() {
            if Instant::now() > until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    #[test]
    fn a_process_that_has_gone_is_still_known() {
        let Some((hook, _alone)) = real() else { return };
        let before = clock(libc::CLOCK_BOOTTIME);
        let mut c = again("socket");
        let cookie = said(&mut c);
        c.wait().unwrap();
        let b = hook.birth(cookie).unwrap();
        // SAFETY: getuid(2) can't fail.
        assert_eq!((b.pid, b.uid), (c.id(), unsafe { libc::getuid() }));
        assert!((before..clock(libc::CLOCK_BOOTTIME)).contains(&b.boot_ns) && !b.comm.is_empty(), "{b:?}");
        assert_eq!((hook.birth(0), hook.birth(u64::MAX)), (None, None));
        let info = bpf::info(bpf::PROG_GET_FD_BY_ID, hook.id()).unwrap();
        assert!(is_this(&info), "the kernel's digest is the one worked out here: {:x?}", &info[8..16]);
    }

    /// While the machine slept 1000 s, one of its clocks went on: a process that started in that time didn't
    /// make a socket from before. A time namespace has the clocks as they are after such a sleep.
    #[test]
    fn a_process_that_started_while_the_machine_slept_did_not_make_it() {
        use std::os::unix::process::CommandExt;
        let Some((hook, _alone)) = real() else { return };
        let birth = hook.birth(cookie()).unwrap();
        let now = clock(libc::CLOCK_BOOTTIME);
        let mut c = helped("asleep");
        c.env("CONNHOOK_BORN", birth.boot_ns.to_string()).env("CONNHOOK_NOW", now.to_string());
        let sleep = || {
            // SAFETY: unshare(2) with this flag changes the clocks of the program this child becomes, nothing else.
            if unsafe { libc::unshare(libc::CLONE_NEWTIME) } == 0 {
                let _ = std::fs::write("/proc/self/timens_offsets", "boottime 1000 0");
            }
            Ok(())
        };
        // SAFETY: it makes two system calls between fork and exec.
        let mut c = unsafe { c.pre_exec(sleep) }.spawn().unwrap();
        let fits = said(&mut c);
        c.wait().unwrap();
        match fits {
            2 => eprintln!("skipped: no time namespace here"),
            fits => assert_eq!(fits, 0),
        }
    }

    /// The name is a thread's: it says so.
    #[test]
    fn the_name_of_a_thread_is_told_from_the_programs() {
        let Some((hook, _alone)) = real() else { return };
        // a test runs in a thread of its own
        let b = hook.birth(std::thread::Builder::new().name("sshd".into()).spawn(cookie).unwrap().join().unwrap()).unwrap();
        assert_eq!((b.pid, &b.comm[..], b.thread), (std::process::id(), "sshd", true));
    }

    /// A user makes a socket, pushes it out of the table with others, and connects then: it is known, and by
    /// the process that connects, not by the one that made it.
    #[test]
    fn a_socket_from_long_before_is_known_when_it_connects() {
        let Some((hook, _alone)) = real() else { return };
        if hook.connect.is_empty() {
            return eprintln!("skipped: connect(2) is another program's");
        }
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let old = socket().unwrap();
        let n = 2 * entries(count(&std::fs::read_to_string("/sys/devices/system/cpu/possible").unwrap()));
        (0..n).for_each(|_| drop(socket().unwrap()));
        let s = std::net::UdpSocket::from(old);
        let id = |s: &std::net::UdpSocket| {
            let (mut c, mut len) = (0u64, 8);
            // SAFETY: c has the 8 bytes len says, and both outlive the call.
            unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, SO_COOKIE, (&mut c as *mut u64).cast(), &mut len) };
            c
        };
        assert_eq!(hook.birth(id(&s)), None);
        s.connect(server.local_addr().unwrap()).unwrap();
        assert_eq!(hook.birth(id(&s)).map(|b| b.pid), Some(std::process::id()));
    }

    /// Whoever opens more sockets than the table holds pushes everybody else's out: that is noticed.
    #[test]
    fn a_table_turned_over_is_noticed() {
        let Some((hook, _alone)) = real() else { return };
        let mine = cookie();
        assert!(!hook.flooded() && hook.birth(mine).is_some());
        let n = 2 * entries(count(&std::fs::read_to_string("/sys/devices/system/cpu/possible").unwrap()));
        (0..n).for_each(|_| drop(socket().unwrap()));
        assert_eq!((hook.birth(mine), hook.flooded(), hook.flooded()), (None, true, false));
    }

    /// Given up, killed or failed half way: the program is gone each time, and sockets open.
    #[test]
    fn nothing_stays_behind() {
        let Some((hook, _alone)) = real() else { return };
        let id = hook.id();
        assert!(id > 0 && !std::thread::spawn(move || drop(hook)).join().is_err() && goes(id), "given up");
        cookie();

        let mut c = again("hold");
        let id = said(&mut c) as u32;
        assert!(bpf::info(bpf::PROG_GET_FD_BY_ID, id).is_some());
        c.kill().unwrap();
        c.wait().unwrap();
        assert!(goes(id), "killed");
        cookie();

        // the program refused by the kernel's check: it ends without an answer
        let (step, _, log) = Hook::with(|_| vec![ins(EXIT, 0, 0, 0, 0)]).err().unwrap();
        assert!(step == Step::Program && log.contains("R0"), "{step:?} {log}");
        // the link refused: this is no control group
        let (table, program) = table_and_program(ENTRIES, program).unwrap();
        let mut info = [0u8; 128];
        let room = (info.as_mut_ptr() as u64).to_ne_bytes();
        assert!(bpf::call(bpf::OBJ_GET_INFO_BY_FD, &mut attr(&[(0, &program.as_raw_fd().to_ne_bytes()), (4, &128u32.to_ne_bytes()), (8, &room)])) >= 0);
        let failed = Hook::attach(table, program, &File::open("/").unwrap()).err().unwrap();
        assert!(failed.0 == Step::Link && goes(bpf::u32_at(&info, 4)), "{failed:?}");
        cookie();
    }

    /// Where cgroup v2 isn't mounted: a mount of our own, that nobody else sees. Where it is, its options
    /// (the end of the line) stay as systemd set them.
    #[test]
    fn its_own_mount_changes_nothing_for_others() {
        let mounts = || std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let before = mounts();
        // the first cgroup namespace (PROC_CGROUP_INIT_INO): what is mounted for the machine is the whole of it
        if std::fs::metadata("/proc/self/ns/cgroup").is_ok_and(|m| m.ino() == 0xEFFF_FFFB) {
            for at in GROUPS.iter().filter(|at| before.lines().any(|l| l.contains(&format!(" / {at} ")) && l.contains(" - cgroup2 "))) {
                assert!(is_whole(&File::open(at).unwrap()), "{at}");
            }
        }
        match mounted() {
            Ok(dir) => assert!(is_whole(&dir) && !is_whole(&File::open("/").unwrap())),
            Err(e) => eprintln!("not from here: {}", why(Step::Groups, e, "", &Facts::read(true))),
        }
        assert_eq!(mounts(), before);
    }

    /// The limit on locked memory is what it was once the program is loaded.
    #[test]
    fn the_memory_limit_comes_back() {
        let limits = || {
            let mut s = String::new();
            File::open("/proc/self/limits").unwrap().read_to_string(&mut s).unwrap();
            s
        };
        let before = limits();
        let room = Room::make();
        if room.is_none() {
            eprintln!("skipped: the limit can't be lifted here (CAP_SYS_RESOURCE)");
        }
        drop(room);
        assert_eq!(limits(), before);
    }
}
