// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What a process has open, wherever it keeps that: every page that asks which program holds a socket reads it here.
//!
//! | What | Where | Reference |
//! |---|---|---|
//! | the files of a process | /proc/PID/fd, a link for each | proc_pid_fd(5) |
//! | the same once its first thread has ended, which leaves nothing under the process's own number | /proc/PID/task/TID/fd of another thread | proc_pid_task(5) |
//! | of a thread with files of its own | the same, for each thread that doesn't share the process's | unshare(2), CLONE_FILES; kcmp(2) |
//! | sockets that a program has left to an io_uring | /proc/PID/fdinfo/FD of the ring | io_uring_register(2); io_uring/fdinfo.c in Linux 6.14 and later |
//!
//! Reading the first alone, a socket that is only in one of the others looks like one that no process has.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::sys::proc;

/// A file that is open: the thread whose list it is in (0: the process's own), its number there, and what its link names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub task: u32,
    pub fd: u32,
    pub what: PathBuf,
}

/// A socket, where it was found; `ring`: among the files of the io_uring that this descriptor is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Socket {
    pub inode: u64,
    pub task: u32,
    pub fd: u32,
    pub ring: bool,
}

/// What the link of an io_uring's descriptor names.
pub const RING: &str = "anon_inode:[io_uring]";
/// So much is read of the files an io_uring has: some 150,000 of them, a line each.
const RING_MAX: u64 = 4 << 20;

/// Where a file of a process is, or of one of its threads (`task` isn't 0). `proc`: /proc.
pub fn at(proc: &Path, pid: u32, task: u32, file: &str) -> PathBuf {
    proc.join(if task == 0 { format!("{pid}/{file}") } else { format!("{pid}/task/{task}/{file}") })
}

/// Everything a process has open, one after another: it can have a million files, and a thousand threads with as long a list of their
/// own. Nothing of one that can't be looked into.
pub fn each(proc: &Path, pid: u32, mut see: impl FnMut(Open)) {
    let mut list = |task| {
        let mut some = false;
        for e in std::fs::read_dir(at(proc, pid, task, "fd"))?.flatten() {
            let fd = e.file_name().to_str().and_then(|n| n.parse().ok());
            if let Some(o) = fd.and_then(|fd| Some(Open { task, fd, what: std::fs::read_link(e.path()).ok()? })) {
                some = true;
                see(o);
            }
        }
        Ok::<bool, std::io::Error>(some)
    };
    let own = list(0);
    // (of somebody else's process nothing may be read, and of one whose first thread has ended nothing is left there)
    let ended = || proc::text(at(proc, pid, 0, "stat")).ok().and_then(|t| Some(proc::parse_stat(&t)?.1)) == Some('Z');
    if own.is_err() && !ended() {
        return;
    }
    let some = own.unwrap_or(false);
    if threads(proc, pid) > 1 {
        let first = if some { None } else { stand_in(proc, pid) };
        if let Some(t) = first {
            let _ = list(t);
        }
        for t in apart(proc, pid, first.unwrap_or(pid)) {
            let _ = list(t);
        }
    }
}

/// The sockets among them, each once, where it was found first: in the process's own list if it is in there. And its io_urings, which can
/// have more: their threads and numbers ([`in_ring`]).
pub fn sockets_and_rings(proc: &Path, pid: u32) -> (Vec<Socket>, Vec<(u32, u32)>) {
    let (mut out, mut rings, mut known) = (Vec::new(), Vec::new(), HashSet::new());
    each(proc, pid, |o| {
        if let Some(inode) = inode_in(&o.what, "socket:[") {
            if known.insert(inode) {
                out.push(Socket { inode, task: o.task, fd: o.fd, ring: false });
            }
        } else if o.what.as_os_str() == RING {
            rings.push((o.task, o.fd));
        }
    });
    (out, rings)
}

/// All sockets of a process, those that only its io_urings have among them.
pub fn sockets(proc: &Path, pid: u32) -> Vec<Socket> {
    let (mut out, rings) = sockets_and_rings(proc, pid);
    let mut known: HashSet<u64> = out.iter().map(|s| s.inode).collect();
    for (task, fd) in rings {
        let all = in_ring(&at(proc, pid, task, &format!("fdinfo/{fd}")));
        out.extend(all.into_iter().filter(|i| known.insert(*i)).map(|inode| Socket { inode, task, fd, ring: true }));
    }
    out
}

/// How many threads a process has: its directory of them has a link for each, and two more.
pub fn threads(proc: &Path, pid: u32) -> u64 {
    std::fs::metadata(at(proc, pid, 0, "task")).map_or(0, |m| m.nlink().saturating_sub(2))
}

fn tasks(proc: &Path, pid: u32) -> impl Iterator<Item = u32> {
    std::fs::read_dir(at(proc, pid, 0, "task")).into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok())
}

/// A process whose first thread has ended while others run has nothing left under its own number, and looks like a zombie: a program
/// can hide its sockets that way. One of the others, whose files are the process's.
pub fn stand_in(proc: &Path, pid: u32) -> Option<u32> {
    tasks(proc, pid).find(|t| *t != pid && std::fs::read_link(at(proc, pid, *t, "exe")).is_ok())
}

/// The threads that have files of their own, other than those of `first` (the process, or the one that stands in for it). The kernel
/// tells in a microsecond whether two share them (kcmp(2)); where it can't be asked, the number of them tells (since Linux 6.2).
pub fn apart(proc: &Path, pid: u32, first: u32) -> Vec<u32> {
    let many = |t: u32| std::fs::metadata(at(proc, pid, t, "fd")).map_or(0, |m| m.len());
    let alike = |t: u32| (0..5).any(|_| as_many(many(first), many(t), many(first)));
    let same = |t: u32| {
        if proc != Path::new("/proc") {
            return false;
        }
        // SAFETY: kcmp(2) takes numbers only. KCMP_FILES is 2 (linux/kcmp.h); 0: they are the same.
        match unsafe { libc::syscall(libc::SYS_kcmp, first as libc::c_long, t as libc::c_long, 2 as libc::c_long, 0 as libc::c_long, 0 as libc::c_long) } {
            0 => true,
            n if n > 0 => false,
            _ => alike(t),
        }
    };
    tasks(proc, pid).filter(|t| *t != first && !same(*t)).collect()
}

/// Whether a thread has as many files as the first one had just before and just after. In a busy program they come and go all the time: one
/// look at each would say of most of its threads that they have files of their own, and then each of these is read whole.
fn as_many(before: u64, n: u64, after: u64) -> bool {
    (before.min(after)..=before.max(after)).contains(&n)
}

/// The sockets among the files registered with an io_uring, by its /proc/PID/fdinfo/FD. A program can hand a socket to one, close its
/// descriptor and go on using it: then it is in no list of descriptors, and only the ring's own text has it. Since Linux 6.14 with its
/// number, before that as "TCP" or "UDP". (The kernel writes the whole list each time, and has the ring locked for that long.)
pub fn in_ring(fdinfo: &Path) -> Vec<u64> {
    let Ok(f) = std::fs::File::open(fdinfo) else { return Vec::new() };
    // (the names of its files can be any bytes but the end of a line)
    let lines = std::io::BufRead::split(std::io::BufReader::new(std::io::Read::take(f, RING_MAX)), b'\n').map_while(Result::ok);
    let files = lines.skip_while(|l| !l.starts_with(b"UserFiles:")).skip(1).take_while(|l| !l.starts_with(b"UserBufs:"));
    files.filter_map(|l| inode_in(Path::new(std::str::from_utf8(&l).ok()?.split_once(": ")?.1), "socket:[")).collect()
}

/// The inode in the link of a socket or a namespace: `socket:[INODE]`, `net:[INODE]`.
pub fn inode_in(link: &Path, kind: &str) -> Option<u64> {
    link.to_str()?.strip_prefix(kind)?.strip_suffix(']')?.parse().ok()
}

/// Whether a process's own list of files doesn't have a socket, and who of it has it then: for a reader who looks there.
pub fn aside(s: &[Socket]) -> Option<String> {
    let by = s.iter().filter(|s| s.task == 0 && !s.ring).count();
    let first = s.first().filter(|_| by == 0)?;
    Some(match (first.ring, first.task) {
        (true, 0) => format!("only an io_uring of it has it (descriptor {}), not its own list of open files", first.fd),
        (true, t) => format!("only an io_uring of its thread {t} has it (descriptor {}), not its own list of open files", first.fd),
        (false, t) => format!("only its thread {t} has it (descriptor {}), not its own list of open files", first.fd),
    })
}

/// Every process there is.
pub fn pids(proc: &Path) -> Vec<u32> {
    std::fs::read_dir(proc).map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()).unwrap_or_default()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A thread of this process with files of its own, until it is dropped: it listens on a port, and nothing else here has that socket.
    pub struct Aside {
        pub tid: u32,
        pub inode: u64,
        pub port: u16,
        stays: Option<std::sync::mpsc::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }
    impl Aside {
        pub fn new() -> Aside {
            let (ready, is) = std::sync::mpsc::channel();
            let (stays, gone) = std::sync::mpsc::channel::<()>();
            let thread = std::thread::spawn(move || {
                // SAFETY: unshare(2) with CLONE_FILES gives the calling thread a copy of the descriptors; gettid(2) has no arguments.
                let tid = unsafe { if libc::unshare(libc::CLONE_FILES) == 0 { libc::gettid() } else { 0 } };
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let inode = std::fs::metadata(format!("/proc/thread-self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&l))).unwrap().ino();
                ready.send((tid as u32, inode, l.local_addr().unwrap().port())).unwrap();
                let _ = gone.recv();
            });
            let (tid, inode, port) = is.recv().unwrap();
            Aside { tid, inode, port, stays: Some(stays), thread: Some(thread) }
        }
    }
    impl Drop for Aside {
        fn drop(&mut self) {
            self.stays = None;
            let _ = self.thread.take().map(std::thread::JoinHandle::join);
        }
    }

    /// A process's own list, a thread's, an io_uring's in either, and one whose first thread has ended.
    #[test]
    fn everything_a_process_has() {
        let t = std::env::temp_dir().join(format!("ctrlpanel-fds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let file = |at: &str, what: &str| {
            std::fs::create_dir_all(t.join(at).parent().unwrap()).unwrap();
            symlink(what, t.join(at)).unwrap();
        };
        let ring = |at: &str, files: &str| {
            std::fs::create_dir_all(t.join(at).parent().unwrap()).unwrap();
            std::fs::write(t.join(at), format!("pos:\t0\nSQEs:\t0\nUserFiles:\t2\n{files}UserBufs:\t1\n    0: socket:[9]\n")).unwrap();
        };
        for (at, what) in [("400/fd/3", "socket:[1]"), ("400/fd/4", RING), ("400/fd/5", "/var/log/x"), ("400/task/400/fd/3", "socket:[1]"), ("400/task/401/fd/3", "socket:[1]"), ("400/task/401/fd/6", "socket:[3]"), ("400/task/401/fd/7", RING)] {
            file(at, what);
        }
        ring("400/fdinfo/4", "    0: socket:[2]\n    1: /home/u/socket:[8]\n");
        ring("400/task/401/fdinfo/7", "    0: socket:[4]\n");
        // (500: nothing under its own number)
        for (at, what) in [("500/task/501/fd/3", "socket:[5]"), ("500/task/501/exe", "/home/u/quiet")] {
            file(at, what);
        }
        for d in ["500/fd", "500/task/500/fd"] {
            std::fs::create_dir_all(t.join(d)).unwrap();
        }
        let all = |pid| {
            let mut v: Vec<(u64, u32, u32, bool)> = sockets(&t, pid).into_iter().map(|s| (s.inode, s.task, s.fd, s.ring)).collect();
            v.sort_unstable();
            v.dedup_by_key(|x| x.0);
            v
        };
        assert_eq!(all(400), [(1, 0, 3, false), (2, 0, 4, true), (3, 401, 6, false), (4, 401, 7, true)]);
        assert_eq!(sockets(&t, 400).len(), 4, "a thread began with a copy of the process's: those are told of once");
        assert_eq!(all(500), [(5, 501, 3, false)]);
        assert!(all(600).is_empty());
        let says = |pid, inode| aside(&sockets(&t, pid).into_iter().filter(|s| s.inode == inode).collect::<Vec<_>>()).unwrap_or_default();
        assert_eq!(says(400, 1), "");
        assert_eq!([says(400, 2), says(400, 3), says(400, 4)], ["only an io_uring of it has it (descriptor 4), not its own list of open files", "only its thread 401 has it (descriptor 6), not its own list of open files", "only an io_uring of its thread 401 has it (descriptor 7), not its own list of open files"]);
        let _ = std::fs::remove_dir_all(&t);
    }

    /// Where the kernel can't be asked whether two threads share their files (in a container without CAP_SYS_PTRACE), the number of them
    /// tells, also while it goes up and down.
    #[test]
    fn as_many_files_as_the_first() {
        for (before, n, after, same) in [(7, 7, 7, true), (7, 9, 9, true), (12, 9, 7, true), (7, 8, 7, false), (7, 3, 9, false), (0, 5, 0, false)] {
            assert_eq!(as_many(before, n, after), same, "{before} {n} {after}");
        }
    }

    /// A process with very many files, and threads with a list each: what the scan asks of them takes as long as there are files.
    #[test]
    fn many_files_of_many_threads() {
        let cost = |threads: usize| {
            let root = crate::sys::startup::testutil::tree(&format!("fds-many-{threads}"), &[("/proc/400/comm", "busy\n")]);
            let dir = root.p("/proc/400/fd");
            std::fs::create_dir_all(&dir).unwrap();
            (0..2000).for_each(|n| symlink(if n == 7 { RING } else { "socket:[5]" }, dir.join(n.to_string())).unwrap());
            for t in 0..threads {
                std::fs::create_dir_all(root.p(&format!("/proc/400/task/{}", 400 + t))).unwrap();
                symlink(&dir, root.p(&format!("/proc/400/task/{}/fd", 400 + t))).unwrap();
            }
            let ctx = crate::security::Ctx::fake(root.clone(), crate::distro::Family::Debian, &[]);
            let before = crate::sys::conns::worked();
            let (hits, _) = crate::sys::footholds::io_uring(&ctx);
            let cost = crate::sys::conns::worked() - before;
            assert!(hits.len() == 1 && hits[0].what.starts_with("1 io_uring instance(s)"), "{hits:?}");
            let _ = std::fs::remove_dir_all(&root.0);
            cost
        };
        let (few, lots) = (cost(2), cost(20));
        eprintln!("io_uring: {few:?} with 4,000 files, {lots:?} with 40,000");
        assert!(lots < few * 30, "{few:?} with 4,000 files, {lots:?} with 40,000");
    }

    /// For real: the kernel says which threads are apart. Listening names the program, the hunting checks see what it reads with, and the
    /// process's own details have it; /proc/PID/fd doesn't.
    #[test]
    fn a_socket_that_only_a_thread_has() {
        let a = Aside::new();
        let me = std::process::id();
        let found: Vec<Socket> = sockets(Path::new("/proc"), me).into_iter().filter(|s| s.inode == a.inode).collect();
        assert_eq!(found.iter().map(|s| (s.task, s.ring)).collect::<Vec<_>>(), [(a.tid, false)]);
        let who = crate::sys::net::sockets(true).into_iter().find(|l| l.port == a.port && l.proto == "tcp").map(|l| l.process).unwrap();
        assert!(who.starts_with(&format!("{me}/")), "{who}");
        let signs = crate::sys::suspect::signs(&crate::fsys::Root::default(), me as i32, &[(a.inode, "packet")].into());
        let sign = signs.iter().find(|s| s.attack == "T1205.002").map(|s| s.what.as_str()).unwrap_or_default();
        assert!(sign.contains("holds a packet socket") && sign.contains(&format!("only its thread {} has it", a.tid)), "{sign}");
        let d = proc::detail(me as i32, &proc::socket_descriptions());
        assert!(d.sockets.iter().any(|s| s.starts_with(&format!("thread {}, fd ", a.tid)) && s.contains(&format!(":{} ->", a.port))), "{:?}", d.sockets);
    }

    /// A program gives its socket to an io_uring and closes the descriptor. (Since Linux 6.14 the ring's text has its number.)
    #[test]
    fn a_socket_that_only_a_ring_has() {
        use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (port, inode) = (l.local_addr().unwrap().port(), std::fs::metadata(format!("/proc/self/fd/{}", l.as_raw_fd())).unwrap().ino());
        let mut p = [0u32; 30];
        // SAFETY: io_uring_setup(2) fills in struct io_uring_params (120 octets), and gives a new descriptor or an error.
        let ring = unsafe { libc::syscall(libc::SYS_io_uring_setup, 4, p.as_mut_ptr()) } as i32;
        if ring < 0 {
            eprintln!("skipped: no io_uring here ({})", std::io::Error::last_os_error());
            return;
        }
        // SAFETY: a new descriptor that nothing else owns.
        let ring = unsafe { OwnedFd::from_raw_fd(ring) };
        let fd = l.into_raw_fd();
        // SAFETY: IORING_REGISTER_FILES (2) reads one descriptor from fd, which is closed after it and not used again.
        let r = unsafe { libc::syscall(libc::SYS_io_uring_register, ring.as_raw_fd(), 2, &fd as *const i32, 1) };
        // SAFETY: as above.
        unsafe { libc::close(fd) };
        let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", ring.as_raw_fd())).unwrap_or_default();
        if r != 0 || !text.contains("socket:[") {
            eprintln!("skipped: this kernel's rings don't say which sockets they have");
            return;
        }
        let found: Vec<Socket> = sockets(Path::new("/proc"), std::process::id()).into_iter().filter(|s| s.inode == inode).collect();
        assert!(!found.is_empty() && found.iter().all(|s| s.ring && s.fd == ring.as_raw_fd() as u32), "{found:?}");
        let who = crate::sys::net::sockets(true).into_iter().find(|l| l.port == port && l.proto == "tcp").map(|l| l.process).unwrap();
        assert!(who.starts_with(&format!("{}/", std::process::id())), "{who}");
        // the rings are only asked for what nobody else has: a server can have a hundred thousand
        assert!(!proc::socket_owners([]).contains_key(&inode) && proc::socket_owners([inode]).contains_key(&inode));
    }
}
