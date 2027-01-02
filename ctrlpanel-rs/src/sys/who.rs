// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Which program holds a socket, and which container it runs in: from /proc alone, without running
//! `ss`, `lsof` or `ip`.
//!
//! A socket is found among a process's descriptors by its inode (proc_pid_fd(5)). Walking every
//! descriptor of every process is dear on a large server (a fifth of a second for 100,000), so a
//! walk is done only for sockets not seen before, first where they are likely (the processes that held
//! one lately, and the newest), and everywhere at most for a small share of the time.
//!
//! | What | Where | Reference |
//! |---|---|---|
//! | the sockets a process has open | /proc/PID/fd: links to `socket:[INODE]` | proc_pid_fd(5) |
//! | the same, once its first thread has ended, or for a thread with descriptors of its own | /proc/PID/task/TID/fd | proc_pid_task(5), unshare(2) |
//! | sockets that a process has left to an io_uring | /proc/PID/fdinfo/FD | io_uring/fdinfo.c in Linux 6.14 and later |
//! | whether a PID still is that process | its start time, field 22 of /proc/PID/stat | proc_pid_stat(5) |
//! | its network namespace | /proc/PID/ns/net: a link to `net:[INODE]` | namespaces(7) |
//! | its container | /proc/PID/cgroup | cgroups(7), and the engines' sources (see [`container_of`]) |
//! | a namespace's name | the files `ip netns` keeps in /run/netns | ip-netns(8) |
//! | a container's name | `docker ps`, `podman ps`, in a thread of its own | docker container(1), podman-ps(1) |
//! | who made a socket, also when that process has gone | [`crate::sys::connhook`]; its container by its cgroup's number, the inode of the directory | [`Finder::born`] |
//! | whether every process is seen from here | /proc/self/ns/pid: the first PID namespace has a fixed number | include/linux/proc_ns.h, pid_namespaces(7) |

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::sys::connhook::Birth;
use crate::sys::{containers, netegress, proc, sockdiag::Way};
use crate::util::sanitize;

/// How a connection's program is known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum How {
    /// A process has the socket open.
    Holder,
    /// The kernel noted which process made it ([`crate::sys::connhook`]). `Who::program` is "" when that process
    /// was gone before it could be looked into: then `Who::name` is only what it called itself, or a thread of it
    /// ("NAME (thread)").
    Maker,
    /// Nobody saw in time which process took it: the program that listens on the port it came in on.
    Listener,
    /// Nobody looked in time: it was closed before its program could be looked up.
    Gone,
    /// Only root can look into the process that has it: another user's, or one of this user's own that has
    /// changed its user or doesn't want to be looked into.
    NeedsRoot,
    /// Not looked up yet.
    #[default]
    NotYet,
    /// No process has it open. The kernel holds some sockets itself (NFS, iSCSI, WireGuard); a hidden
    /// process looks the same.
    Nobody,
    /// No process that can be looked into from here has it, but not every process can be: `Status::unseen`
    /// has the reason. That is an answer: nothing more comes by waiting.
    Unseen,
}

/// The network namespace a socket is in, and the container that is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// The namespace's inode (/proc/PID/ns/net); 0 when it isn't known.
    pub ns: u64,
    /// docker, podman, containerd, cri-o, lxc, nspawn or kubernetes; "" for this machine itself, and
    /// "namespace" for one no known engine made.
    pub engine: &'static str,
    /// The engine's own ID, whole.
    pub id: String,
    /// The container's name, or the first 12 characters of its ID until that is known; "" for this
    /// machine itself. Whoever can make cgroups can give them any ID and name: one that a user or another
    /// container made has "(user 1000)" or "(in web)" after it.
    pub name: String,
}

/// See [`Place::one_of_several`].
const ONE_OF_SEVERAL: &str = "a container on the card";

impl Place {
    /// Of several containers with a part of a network card the one that sent something in another's name: nothing tells which.
    pub fn one_of_several() -> Place {
        Place { ns: 0, engine: "namespace", id: String::new(), name: ONE_OF_SEVERAL.into() }
    }
    pub fn is_one_of_several(&self) -> bool {
        self.ns == 0 && self.name == ONE_OF_SEVERAL
    }

    /// The start of an ID that stands in the name until an engine has told that container's: its own, or
    /// the one around it. What a user made has none: no engine is asked about it; and what is no container
    /// can only look like it, as a program can have any name.
    pub fn nameless(&self) -> Option<&str> {
        if self.id.is_empty() {
            return None;
        }
        if self.name.len() == 12 && self.id.starts_with(&self.name) && is_id(&self.id) {
            return Some(&self.name);
        }
        let (_, outer) = self.name.strip_suffix(')')?.rsplit_once(" (in ")?;
        (outer.len() == 12 && outer.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(outer)
    }

    /// Whether an ordinary user made it, and so chose what it is called.
    pub fn a_users(&self) -> bool {
        self.name.strip_suffix(')').and_then(|n| n.rsplit_once(" (user ")).is_some_and(|(_, u)| !u.is_empty() && u.bytes().all(|b| b.is_ascii_digit()))
    }
}

/// What the engines say to a place that has the start of an ID for a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Naming {
    /// The place with its name.
    Known(Place),
    /// An engine is being asked now.
    Asked,
    /// One will be, in a moment.
    Waits,
    /// It has its name, or nobody can tell it.
    Not,
}

/// A connection's program.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Who {
    pub pid: Option<u32>,
    /// When that process started (field 22 of /proc/PID/stat): a PID is used again. 0 when not known.
    pub start: u64,
    /// Its short name (/proc/PID/comm), made safe to print.
    pub name: String,
    /// The executable, with the script for an interpreter (see netegress::identify).
    pub program: String,
    /// Its systemd unit; that of a user's systemd with "(user 1000)" after it.
    pub unit: String,
    pub uid: Option<u32>,
    pub place: Place,
    pub how: How,
}

/// A process that holds sockets, and a namespace seen through one of its processes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Space {
    pub place: Place,
    /// A process in it, to enter it by; or the file `ip netns` has for it, when no process is.
    pub way: Way,
    /// Whose it is, when only some can be read: 0 a container's or root's, 1 a service's that runs as another
    /// user, 2 any user's.
    pub rank: u8,
}

/// Processes that held sockets asked for lately, looked into before all others.
const RECENT: usize = 32;
/// The newest processes, looked into next.
const NEWEST: usize = 64;
/// A socket that a walk over every process didn't find is looked for again after this many seconds
/// each, and then no more: another process may have it by then (a server passes a connection on), but
/// one that the kernel holds itself never shows up.
const AGAIN: [u64; 4] = [2, 8, 30, 120];
/// Processes of one namespace that are asked for their container.
const ASKED: usize = 200;
/// Threads of a process that are asked for their names.
const THREADS: usize = 256;
/// Sockets found before that a look checks at least, however little time there is.
const CHECKED: usize = 100;
/// Descriptors that make a process a slow one before it was ever read.
const MANY: u64 = 10_000;
/// Why no process was found for a socket that one may well have ([`How::Unseen`]): it refuses, though this
/// has the right (AppArmor, SELinux and the like can forbid it all the same), or it isn't seen.
const SHUT: &str = "its process can't be looked into from here (that takes CAP_SYS_PTRACE)";
const BARRED: &str = "its process can't be looked into from here, not even with CAP_SYS_PTRACE";
const OUTSIDE: &str = "its process may be outside this PID namespace (container)";
const SHUT_OR_OUTSIDE: &str = "its process can't be looked into from here (that takes CAP_SYS_PTRACE), or is outside this PID namespace (container)";
const BARRED_OR_OUTSIDE: &str = "its process can't be looked into from here, not even with CAP_SYS_PTRACE, or is outside this PID namespace (container)";
#[cfg(test)]
pub const UNSEEN: [&str; 5] = [SHUT, BARRED, OUTSIDE, SHUT_OR_OUTSIDE, BARRED_OR_OUTSIDE];
/// The number of the machine's first PID namespace (PROC_PID_INIT_INO in include/linux/proc_ns.h).
const FIRST_PIDS: u64 = 0xEFFF_FFFC;
/// An engine is asked for names this often at most, sooner for an ID nobody was asked about yet; it is
/// waited for this long at most, and asked for one ID so often; after that only now and then, as it can have been
/// stopped all the while (its containers go on, with live-restore or Podman).
const NAMES_EVERY: Duration = Duration::from_secs(30);
const NAMES_NEW: Duration = Duration::from_secs(3);
const NAMES_WAIT: Duration = Duration::from_secs(10);
const NAMES_TRIES: u8 = 3;
const NAMES_LATER: Duration = Duration::from_secs(600);

/// Time that may be spent on reading: a share of the time that passes, saved up to a limit. What a
/// single process costs isn't known before, so more may be spent than there is; then nothing is done
/// until that is paid off.
struct Budget {
    share: f64,
    /// Seconds, as the next two: the limit, the deepest debt, and what there is.
    most: f64,
    least: f64,
    have: f64,
    at: Duration,
}

impl Budget {
    /// `most`: a higher limit than its own, for now.
    fn earn(&mut self, now: Duration, most: f64) {
        let most = self.most.max(most);
        if self.have < most {
            self.have = (self.have + self.share * now.saturating_sub(self.at).as_secs_f64()).min(most);
        }
        self.at = now;
    }
    fn any(&self) -> bool {
        self.have > 0.0
    }
    fn spend(&mut self, took: Duration) {
        self.have = (self.have - took.as_secs_f64()).max(self.least);
    }
}

/// A process that holds sockets, as it was found.
struct Held {
    who: Who,
    pid: u32,
    /// When that process started (clock ticks after boot): a PID used again has another.
    start: u64,
    /// The container that an engine here can name: its own, or the one around it.
    listed: Option<String>,
    /// A systemd: it holds sockets for the services it starts, and gives way to them.
    systemd: bool,
}

/// A socket that was found: by whom it is held, under which number, and when that was looked at.
struct Found {
    held: Arc<Held>,
    /// The thread whose list of descriptors that is, when it has one of its own; 0: the process's.
    task: u32,
    fd: u32,
    at: Duration,
}

/// The sockets (descriptor, inode) of one process, with its PID and start time.
type Socks = (u32, u64, Vec<(u32, u32)>);

/// A walk over every process, in as many parts as the time allows.
struct Walk {
    /// It has been through the processes, and goes through their threads now.
    deep: bool,
    /// Where to look yet, the next one last.
    left: Vec<u32>,
    /// What was asked for when it began: not found at its end, it is nowhere.
    asked: HashSet<u32>,
    /// The quick ones are in it once more, for sockets that came up since: a slow one's turn is next.
    twice: bool,
}

/// A socket that a whole walk didn't find: how often, and when it is worth another.
struct Missed {
    times: usize,
    /// Every process could be looked into in the last walk.
    all: bool,
    next: Duration,
}

/// What a network namespace was found to be, by one process in it.
struct Seen {
    pid: u32,
    start: u64,
    place: Place,
    listed: Option<String>,
}

/// The names of containers. The engines are asked in a thread of its own: an answer can take seconds.
struct Names {
    known: Arc<Mutex<HashMap<String, (&'static str, String)>>>,
    /// IDs without a name: whom to ask, and how often that was done.
    open: HashMap<String, (&'static str, u8)>,
    /// When each engine was asked last, and how long it took.
    asked: HashMap<&'static str, (Duration, Duration)>,
    /// The engines that are being asked; the thread gives how long each took.
    job: Option<(Vec<&'static str>, std::thread::JoinHandle<Vec<(&'static str, Duration)>>)>,
    /// None: nobody is asked.
    ask: Option<Ask>,
}

/// Asks one engine (docker, podman) for its containers.
type Ask = Arc<dyn Fn(&str) -> Vec<containers::Item> + Send + Sync>;

impl Names {
    /// Put a container's name in place of its ID, once it is known. `listed`: the place's own, or the
    /// one around it.
    fn put(&self, listed: &str, p: &mut Place) {
        if let Some((engine, name)) = self.known.lock().unwrap_or_else(|e| e.into_inner()).get(listed) {
            if listed == p.id {
                (p.engine, p.name) = (engine, name.clone());
            } else {
                p.name = format!("{} (in {name})", short(p.engine, &p.id));
            }
        }
    }

    /// The same for a place that was found long ago, by the start of the ID in its name.
    fn of(&self, p: &Place) -> Naming {
        let Some(start) = p.nameless() else { return Naming::Not };
        let own = p.name.len() == start.len();
        let same = |id: &String| if own { *id == p.id } else { id.starts_with(start) };
        // Who is being asked comes first: an answer that arrives in between is there for the next look
        let asking = |engine| self.job.as_ref().is_some_and(|(engines, j)| engines.contains(engine) && !j.is_finished());
        let (engine, times) = self.open.iter().find(|(id, _)| same(id)).map_or((None, 0), |(_, (e, n))| (Some(e), *n));
        let state = match engine {
            Some(e) if times > 0 && asking(e) => Naming::Asked,
            Some(_) if times == 0 && self.ask.is_some() => Naming::Waits,
            _ => Naming::Not,
        };
        let id = self.known.lock().unwrap_or_else(|e| e.into_inner()).keys().find(|id| same(id)).cloned();
        id.map_or(state, |id| {
            let mut p = p.clone();
            self.put(&id, &mut p);
            Naming::Known(p)
        })
    }

    /// Remember an ID that needs a name.
    fn need(&mut self, id: &str, engine: &'static str) {
        if self.open.contains_key(id) || self.known.lock().unwrap_or_else(|e| e.into_inner()).contains_key(id) {
            return;
        }
        if self.open.len() >= 1000 {
            self.open.clear();
        }
        self.open.insert(id.into(), (engine, 0));
    }

    /// Ask the engines whose containers have no name yet, if it is time.
    fn run(&mut self, now: Duration) {
        if self.job.as_ref().is_some_and(|(_, j)| !j.is_finished()) {
            return;
        }
        for (engine, took) in self.job.take().and_then(|(_, j)| j.join().ok()).unwrap_or_default() {
            self.asked.entry(engine).or_default().1 = took;
        }
        if self.open.is_empty() {
            return;
        }
        {
            let known = self.known.lock().unwrap_or_else(|e| e.into_inner());
            self.open.retain(|id, _| !known.contains_key(id));
        }
        let Some(ask) = self.ask.clone() else { return };
        let mut engines: Vec<&'static str> = Vec::new();
        for (engine, times) in self.open.values_mut() {
            // where containers start all the time, asking takes a thirtieth of the time
            let every = |took: Duration| match *times {
                0 => (took * 30).clamp(NAMES_NEW, NAMES_EVERY),
                1..NAMES_TRIES => NAMES_EVERY,
                _ => NAMES_LATER,
            };
            if self.asked.get(engine).is_some_and(|(at, took)| now < *at + every(*took)) {
                continue;
            }
            *times = times.saturating_add(1);
            if !engines.contains(engine) {
                engines.push(engine);
            }
        }
        if engines.is_empty() {
            return;
        }
        for e in &engines {
            self.asked.insert(e, (now, Duration::ZERO));
        }
        let (known, asked) = (self.known.clone(), engines.clone());
        self.job = std::thread::Builder::new()
            .spawn(move || {
                let mut took = Vec::new();
                for engine in engines {
                    let from = Instant::now();
                    let v = ask(engine);
                    took.push((engine, from.elapsed()));
                    let mut known = known.lock().unwrap_or_else(|e| e.into_inner());
                    // what isn't listed any more has been removed; no answer at all says nothing
                    if !v.is_empty() {
                        known.retain(|_, k| k.0 != engine);
                    }
                    // Docker lists the names it has in other containers too, by the alphabet: "proxy/web,web"
                    known.extend(v.into_iter().map(|i| (i.id, (engine, i.name.split(',').find(|n| !n.contains('/')).unwrap_or("").to_string()))).filter(|(id, (_, n))| !id.is_empty() && !n.is_empty()));
                }
                took
            })
            .ok()
            .map(|j| (asked, j));
    }
}

/// Finds programs; keeps what it found, so that each look costs only what is new.
pub struct Finder {
    proc: PathBuf,
    /// Where `ip netns` keeps its namespaces, and where the cgroups are mounted.
    netns: PathBuf,
    cgroups: PathBuf,
    began: Instant,
    /// This process's own network namespace, and the container that everything here runs in, if any:
    /// read once, they don't change.
    own: u64,
    home: Option<Option<Container>>,
    found: HashMap<u32, Found>,
    missed: HashMap<u32, Missed>,
    /// Processes that sockets were found in, the last one first.
    recent: Vec<u32>,
    /// Seconds it takes to read a process that has very many descriptors.
    slow: HashMap<u32, f64>,
    /// Processes whose first thread has ended while others run, and one of those.
    headless: HashMap<u32, u32>,
    /// Seconds it took to list the processes.
    listing: f64,
    /// This runs as root, and every process of the machine is in this /proc: outside its first PID
    /// namespace those of the others aren't.
    root: bool,
    whole: bool,
    /// It has CAP_SYS_PTRACE.
    ptrace: bool,
    /// The walk under way came to a process it may not look into; and one that is over did.
    denied: Cell<bool>,
    /// The sockets that rings have, by process, thread and descriptor, as they were in this look: each is read once. (The kernel writes
    /// the whole list anew each time, and has the ring locked for that long.)
    rings: RefCell<HashMap<(u32, u32, u32), Vec<u32>>>,
    #[cfg(test)]
    rings_read: Cell<usize>,
    shut: bool,
    /// Processes whose network namespace may not be read, as [`Finder::spaces`] found them.
    refused: usize,
    /// For the likely processes, and for the walk over all.
    near: Budget,
    full: Budget,
    walk: Option<Walk>,
    seen: HashMap<u64, Seen>,
    /// The program that a process was when it made a socket, by its PID: when it started, and since when (in
    /// nanoseconds after boot) it was that program.
    makers: HashMap<u32, (u64, String, u64)>,
    /// The lines of /proc/PID/cgroup by the number of the cgroup, and when they may be read again.
    groups: HashMap<u64, String>,
    groups_again: Duration,
    names: Names,
    /// Walks over every process that came to their end.
    #[cfg(test)]
    walks: usize,
}

impl Finder {
    /// `proc`: /proc (a test gives its own).
    pub fn new(proc: &Path) -> Finder {
        // an invented /proc has invented containers: no engine is asked for them
        let ask: Ask = Arc::new(|e| if crate::util::which(e) { containers::list(e, NAMES_WAIT).unwrap_or_default() } else { Vec::new() });
        Finder {
            proc: proc.to_path_buf(),
            netns: "/run/netns".into(),
            cgroups: "/sys/fs/cgroup".into(),
            began: Instant::now(),
            own: 0,
            home: None,
            found: HashMap::new(),
            missed: HashMap::new(),
            recent: Vec::new(),
            slow: HashMap::new(),
            headless: HashMap::new(),
            listing: 0.0,
            root: crate::util::is_root(),
            ptrace: proc::text("/proc/self/status").ok().and_then(|t| u64::from_str_radix(t.lines().find_map(|l| l.strip_prefix("CapEff:"))?.trim(), 16).ok()).is_some_and(|c| c >> 19 & 1 == 1),
            whole: proc != Path::new("/proc") || std::fs::metadata("/proc/self/ns/pid").is_ok_and(|m| m.ino() == FIRST_PIDS),
            denied: Cell::new(false),
            rings: RefCell::default(),
            #[cfg(test)]
            rings_read: Cell::new(0),
            shut: false,
            refused: 0,
            // 10 ms of each second, 20 at once; 30 ms of each second, 100 at once, and a second to
            // begin with, when every program is still to be found. A busy machine makes everything take
            // long, and one that stood still for a minute has spent nothing: so the likely processes wait
            // 3 seconds at most, the walk 100
            near: Budget { share: 0.01, most: 0.02, least: -0.03, have: 0.02, at: Duration::ZERO },
            full: Budget { share: 0.03, most: 0.1, least: -3.0, have: 1.0, at: Duration::ZERO },
            walk: None,
            seen: HashMap::new(),
            makers: HashMap::new(),
            groups: HashMap::new(),
            groups_again: Duration::ZERO,
            names: Names { known: Default::default(), open: HashMap::new(), asked: HashMap::new(), job: None, ask: (proc == Path::new("/proc")).then_some(ask) },
            #[cfg(test)]
            walks: 0,
        }
    }

    /// Somebody waits for one list, and that is the end of it: most of the time may go into it.
    pub fn hurry(&mut self) {
        (self.full.share, self.full.most, self.full.have) = (0.7, 4.0, 4.0);
    }

    /// The processes to look into first: those the kernel says have made sockets lately.
    pub fn likely(&mut self, pids: &[u32]) {
        for pid in pids.iter().take(RECENT).filter(|p| **p > 1) {
            self.recent.retain(|p| p != pid);
            self.recent.insert(0, *pid);
        }
        self.recent.truncate(2 * RECENT);
    }

    /// Look for the holders of these sockets (inodes). Bounded in time: what it didn't get to is found
    /// by a later call. For one found before, it looks whether that process still has it and still is what
    /// it was, so ask for all of them now and then. A socket that only systemd holds has it as its program
    /// until it is asked for again and the service has it.
    pub fn look(&mut self, inodes: &[u32]) {
        self.look_at(inodes, self.began.elapsed());
    }

    fn look_at(&mut self, inodes: &[u32], now: Duration) {
        self.rings.take();
        // where the list of processes alone takes that long, there has to be time left for looking
        self.near.earn(now, 4.0 * self.listing);
        self.full.earn(now, 4.0 * self.listing);
        let mut want: HashSet<u32> = HashSet::new();
        let mut alive: HashMap<u32, Option<u64>> = HashMap::new();
        let mut before: Vec<(Duration, u32, u32)> = Vec::new();
        for i in inodes.iter().copied().filter(|i| *i != 0) {
            let Some((h, at)) = self.found.get(&i).map(|f| (&f.held, f.at)) else {
                want.insert(i);
                continue;
            };
            // its program has ended, and the socket is still there: somebody else has it
            if *alive.entry(h.pid).or_insert_with(|| self.life(h.pid).map(|l| l.0)) != Some(h.start) {
                self.headless.remove(&h.pid);
                self.found.remove(&i);
                want.insert(i);
            } else {
                before.push((at, h.pid, i));
            }
        }
        self.check(before, &mut want, now);
        // The others are looked for along with these, but aren't worth a walk. A service that systemd holds a
        // socket for can start at any time
        let mut due: HashSet<u32> = want.iter().copied().filter(|i| self.missed.get(i).is_none_or(|m| now >= m.next && (m.times <= AGAIN.len() || self.found.contains_key(i)))).collect();
        if !due.is_empty() {
            self.search(&mut want, &mut due, now);
        }
        self.names.run(now);
    }

    /// Whether the sockets found before (when last looked at, PID, inode) are still held as they were: a
    /// server hands a connection on to the process it starts for it, and a process can become another
    /// program (execve(2)) or another user. As many as half of the time for walks is enough for, those not
    /// looked at for longest first, and none twice in a second.
    fn check(&mut self, mut before: Vec<(Duration, u32, u32)>, want: &mut HashSet<u32>, now: Duration) {
        if before.is_empty() {
            return;
        }
        let (t, most) = (Instant::now(), self.full.have / 2.0);
        before.sort_unstable();
        let mut fresh: HashMap<u32, Option<Arc<Held>>> = HashMap::new();
        for (n, (at, pid, i)) in before.into_iter().enumerate() {
            let Some((start, task, fd)) = self.found.get(&i).map(|f| (f.held.start, f.task, f.fd)) else { continue };
            if now >= at + Duration::from_secs(1) && (n < CHECKED || t.elapsed().as_secs_f64() < most) {
                let held = fresh.entry(pid).or_insert_with(|| self.confirm(pid, start).map(Arc::new)).clone();
                match held.filter(|_| self.holds(pid, task, fd, i)) {
                    Some(held) => self.found.insert(i, Found { held, task, fd, at: now }),
                    None => self.found.remove(&i),
                };
            }
            if self.found.get(&i).is_none_or(|f| f.held.systemd) {
                want.insert(i);
            }
        }
        self.full.spend(t.elapsed());
    }

    /// Go through the processes until nothing that is due is left, or the time is up.
    fn search(&mut self, want: &mut HashSet<u32>, due: &mut HashSet<u32>, now: Duration) {
        let (near, full) = (self.near.have > 2.0 * self.listing, self.full.have > 2.0 * self.listing);
        if !near && !full {
            return;
        }
        let t = Instant::now();
        let all = self.newest_first();
        let there: HashSet<u32> = all.iter().copied().collect();
        self.recent.retain(|p| there.contains(p));
        self.slow.retain(|p, _| there.contains(p));
        self.headless.retain(|p, _| there.contains(p));
        // a machine that stalled for a moment says little about the next time
        self.listing = t.elapsed().as_secs_f64().min(2.0 * self.listing.max(0.005));
        if near { &mut self.near } else { &mut self.full }.spend(t.elapsed());
        // The likely ones aren't looked into again by a walk that begins now: what they refuse counts for it.
        // PID 1 is always there: one that isn't seen says that some are hidden (hidepid= in proc(5))
        if self.walk.is_none() {
            self.denied.set(false);
        }
        if !there.contains(&1) {
            self.denied.set(true);
        }
        let mut done: HashSet<u32> = HashSet::new();
        let likely: Vec<u32> = self.recent.iter().chain(all.iter().take(NEWEST)).copied().filter(|p| *p != 1).collect();
        for pid in likely {
            if due.is_empty() || !near || !self.near.any() {
                break;
            }
            // one that takes longer than there is time for is left to the walk
            if self.heavy(pid).is_some_and(|s| s > self.near.have) || !done.insert(pid) {
                continue;
            }
            let took = self.search_in(pid, false, want, due, now);
            self.near.spend(took);
        }
        while !due.is_empty() && full && self.full.any() {
            // Those with very many descriptors come late, so that they don't hold up all others, and PID 1
            // last: with socket activation systemd holds a socket for the service it starts (ssh.socket for
            // sshd), and the service says more.
            let late = |p: &u32| match (*p, self.slow.contains_key(p)) {
                (1, _) => 3,
                (_, false) => 0,
                (_, true) => 1 + u8::from(!self.recent.contains(p)),
            };
            // of those alike each user has a turn, by how many descriptors the same user's before it have:
            // nobody's processes stand in front of everybody else's
            let in_order = |v: Vec<u32>| {
                let mut before: HashMap<u32, u64> = HashMap::new();
                let mut v: Vec<((u8, u64), u32)> = v
                    .into_iter()
                    .map(|p| {
                        // (its fd directory is root's when it can't be dumped: any program can say so of itself)
                        let user = std::fs::metadata(self.proc.join(p.to_string())).map_or(0, |m| m.uid());
                        let n = self.many(p);
                        let sum = before.entry(user).or_default();
                        *sum += 1 + n;
                        ((late(&p), *sum), p)
                    })
                    .collect();
                v.sort_by_key(|x| x.0);
                v.into_iter().rev().map(|x| x.1).collect::<Vec<u32>>()
            };
            let rest = || all.iter().copied().filter(|p| !done.contains(p));
            match &self.walk {
                None => {
                    let left = in_order(rest().collect());
                    self.walk = Some(Walk { deep: false, left, asked: due.clone(), twice: false });
                }
                // only slow ones are left, and there are sockets that nobody has looked for in the others
                Some(w) if !w.twice && !w.deep && w.left.iter().all(|p| late(p) > 0) && due.iter().any(|i| !w.asked.contains(i)) => {
                    let quick = in_order(rest().filter(|p| late(p) == 0).collect());
                    if let Some(w) = &mut self.walk {
                        w.left.extend(quick);
                        w.twice = true;
                    }
                }
                // no process has them open. But a thread can have descriptors of its own (unshare(2), CLONE_FILES), which are in no list but
                // that one's: a program can hide its sockets that way
                Some(w) if w.left.is_empty() && !w.deep => {
                    let left = in_order(all.iter().copied().filter(|p| self.threads(*p) > 1).collect());
                    done.clear();
                    if let Some(w) = &mut self.walk {
                        (w.left, w.deep) = (left, true);
                    }
                }
                Some(_) => {}
            }
            let Some(w) = self.walk.as_mut() else { break };
            let deep = w.deep;
            if let Some(pid) = w.left.pop() {
                w.twice &= !self.slow.contains_key(&pid);
                // so does one that turns out to have very many only now
                if !deep && !self.slow.contains_key(&pid) && self.heavy(pid).is_some() {
                    if let Some(w) = &mut self.walk {
                        w.left.insert(usize::from(w.left.first() == Some(&1)), pid);
                    }
                    continue;
                }
                if there.contains(&pid) && done.insert(pid) {
                    let took = self.search_in(pid, deep, want, due, now);
                    self.full.spend(took);
                }
                continue;
            }
            #[cfg(test)]
            {
                self.walks += 1;
            }
            self.shut |= self.denied.get();
            // sockets that came up while it was under way have not been looked for everywhere
            for i in self.walk.take().into_iter().flat_map(|w| w.asked).filter(|i| want.contains(i)) {
                let m = self.missed.entry(i).or_insert(Missed { times: 0, all: true, next: now });
                m.all = !self.denied.get();
                m.next = now + Duration::from_secs(AGAIN[m.times.min(AGAIN.len() - 1)]);
                m.times += 1;
                due.remove(&i);
            }
        }
        if due.is_empty() {
            self.walk = None;
        }
    }

    /// How many descriptors a process has open: the directory's size since Linux 6.2 (proc_pid_fd(5)), 0
    /// before that.
    fn many(&self, pid: u32) -> u64 {
        std::fs::metadata(self.at(pid, "fd")).map_or(0, |m| m.len())
    }

    /// Seconds it takes to read a process that has very many descriptors, by their number: anybody can have
    /// processes with hundreds of thousands, and each would be read once before it is known to be slow.
    fn heavy(&mut self, pid: u32) -> Option<f64> {
        if let Some(s) = self.slow.get(&pid) {
            return Some(*s);
        }
        let n = self.many(pid);
        (n > MANY).then(|| *self.slow.entry(pid).or_insert(n as f64 * 2e-6))
    }

    /// Look among one process's descriptors, or (`deep`) among those that single threads of it have; how long it took.
    fn search_in(&mut self, pid: u32, deep: bool, want: &mut HashSet<u32>, due: &mut HashSet<u32>, now: Duration) -> Duration {
        let t = Instant::now();
        self.headless.remove(&pid);
        let mut fds: Vec<(u32, u32)> = self.fds(pid, 0).into_iter().map(|fd| (0, fd)).collect();
        if fds.is_empty() && self.find_head(pid) {
            fds = self.fds(pid, 0).into_iter().map(|fd| (0, fd)).collect();
        }
        if deep {
            fds = self.apart(pid).into_iter().flat_map(|task| self.fds(pid, task).into_iter().map(move |fd| (task, fd))).collect();
        }
        fds.sort_unstable();
        // Its start time is read before its links are: what gets the PID later has another. Only one with
        // something to find is asked for it, so its first find is read twice.
        let mut start = None;
        let mut hits: Vec<(u32, u32)> = Vec::new();
        let mut of_threads: Vec<(u32, u32, u32)> = Vec::new();
        let mut got: HashSet<u32> = HashSet::new();
        let mut left = due.len();
        // a new socket nearly always has one of the highest numbers: from there down, until all are found
        'all: for (task, fd) in fds.into_iter().rev() {
            let these = match self.behind(pid, task, fd) {
                Some(Behind::Socket(i)) => vec![i],
                Some(Behind::Ring) => self.ring(pid, task, fd, &|i| want.contains(&i)),
                None => continue,
            };
            for i in these.into_iter().filter(|i| want.contains(i)) {
                if got.contains(&i) {
                    continue;
                }
                if start.is_none() {
                    start = self.life(pid).map(|l| l.0);
                    self.rings.borrow_mut().remove(&(pid, task, fd));
                    if start.is_none() || !self.holds(pid, task, fd, i) {
                        continue;
                    }
                }
                if task == 0 { hits.push((fd, i)) } else { of_threads.push((task, fd, i)) }
                got.insert(i);
                left -= usize::from(due.contains(&i));
                if left == 0 {
                    break 'all;
                }
            }
        }
        let whole = start.filter(|_| !hits.is_empty()).map(|s| self.first_holders(pid, s, hits)).unwrap_or_default();
        let whole = whole.into_iter().map(|(pid, start, v)| (pid, start, v.into_iter().map(|(fd, i)| (0, fd, i)).collect::<Vec<_>>()));
        let apart = start.filter(|_| !of_threads.is_empty()).map(|s| (pid, s, of_threads));
        for (holder, start, socks) in whole.chain(apart).collect::<Vec<_>>() {
            let Some(held) = self.confirm(holder, start).map(Arc::new) else { continue };
            for (task, fd, i) in socks {
                self.found.insert(i, Found { held: held.clone(), task, fd, at: now });
                // systemd only until the service has it: that one stays asked for
                if !held.systemd {
                    want.remove(&i);
                    due.remove(&i);
                    self.missed.remove(&i);
                }
            }
            if pid != 1 {
                self.recent.retain(|p| *p != pid);
                self.recent.insert(0, pid);
                self.recent.truncate(RECENT);
            }
        }
        if start.is_none() {
            self.headless.remove(&pid);
        }
        let took = t.elapsed();
        if deep {
            return took;
        }
        if took > Duration::from_millis(5) {
            self.slow.insert(pid, took.as_secs_f64());
        } else {
            self.slow.remove(&pid);
        }
        took
    }

    /// A child has its parent's descriptors, under the same numbers: a server's helper program holds
    /// the server's socket too, and says less. So the first of them is taken, up to where a container
    /// begins (its monitor holds sockets for what runs in it) or systemd. Given the sockets (descriptor,
    /// inode) of one process: those of each holder, with its start time.
    fn first_holders(&self, pid: u32, start: u64, socks: Vec<(u32, u32)>) -> Vec<Socks> {
        let mut out = Vec::new();
        let (mut at, mut since, mut socks) = (pid, start, socks);
        for _ in 0..8 {
            let inside = |p| in_cgroup(&self.text(p, "cgroup")).map(|c| c.id);
            let Some((up, start)) = self.life(at).map(|l| l.1).filter(|p| *p > 1 && !self.systemd(*p) && inside(*p) == inside(at)).and_then(|p| Some((p, self.life(p)?.0))) else { break };
            // one link for each socket, or the parent's list where that is the shorter way
            let list: Option<HashMap<u32, u32>> = (socks.len() > 32).then(|| self.fds(up, 0).into_iter().filter_map(|fd| Some((fd, self.socket(up, fd)?))).collect());
            let (theirs, own): (Vec<_>, Vec<_>) = socks.into_iter().partition(|(fd, i)| list.as_ref().map_or_else(|| self.holds(up, 0, *fd, *i), |l| l.get(fd) == Some(i)));
            if !own.is_empty() {
                out.push((at, since, own));
            }
            (at, since, socks) = (up, start, theirs);
            if socks.is_empty() {
                break;
            }
        }
        if !socks.is_empty() {
            out.push((at, since, socks));
        }
        out
    }

    /// Who the process `pid` is, if it still is the one that started at `start`. That is looked at last:
    /// nothing of a process that got the PID meanwhile is taken for its own.
    fn confirm(&mut self, pid: u32, start: u64) -> Option<Held> {
        let uid = std::fs::metadata(self.proc.join(pid.to_string())).ok().map(|m| m.uid());
        // in the directory of a process's threads each has files like a process's
        let id = self.headless.get(&pid).map_or_else(|| netegress::identify(&self.proc, pid), |t| netegress::identify(&self.proc.join(format!("{pid}/task")), *t)).unwrap_or_default();
        let mut name = sanitize(self.text(pid, "comm").trim_end_matches('\n'));
        if name.is_empty() {
            name = self.exe(pid);
        }
        let (place, listed) = self.place(pid);
        let unit = unit_of(&self.text(pid, "cgroup"));
        let systemd = self.systemd(pid);
        (self.life(pid)?.0 == start).then_some(Held { who: Who { pid: Some(pid), start, name, program: id.program, unit, uid, place, how: How::Holder }, pid, start, listed, systemd })
    }

    /// The program that holds a socket, once found. Its container's name can come later than the rest.
    /// Once two walks have not found one, root can say more: [`How::Nobody`] when they came to every process
    /// there is, else [`How::Unseen`]. For anybody else only root could: another user's process has it, or one
    /// of their own that isn't to be looked into (PR_SET_DUMPABLE; a program that changed its user).
    pub fn holder(&self, inode: u32) -> Option<Who> {
        let Some(Found { held: h, .. }) = self.found.get(&inode) else {
            let m = self.missed.get(&inode).filter(|m| m.times > 1)?;
            let how = match self.root {
                true if m.all && self.whole => How::Nobody,
                true => How::Unseen,
                false => How::NeedsRoot,
            };
            return Some(Who { how, ..Default::default() });
        };
        let mut w = h.who.clone();
        if let Some(id) = &h.listed {
            self.names.put(id, &mut w.place);
        }
        Some(w)
    }

    /// Who made a socket, by what the kernel noted at that moment. The process says more, as long as it still is
    /// what made it: not one that got its number since, nor the program that it has become since, as far as that shows
    /// (one that takes the name of another before it becomes that can't be told). Of one that has
    /// gone there is what it called itself, which is no proof: [`Who::program`] is "" then, and "(thread)" stands after
    /// the name of a thread, which says little about the program. Its container is that
    /// of its cgroup, if others are left in there.
    pub fn born(&mut self, b: &Birth) -> Who {
        // (what was known of a process with this number before can have been another one)
        self.headless.remove(&b.pid);
        let life = self.life(b.pid).filter(|l| b.fits(l.0));
        if life.is_some() && self.exe(b.pid).is_empty() {
            self.find_head(b.pid);
        }
        let held = life.and_then(|l| self.confirm(b.pid, l.0)).filter(|h| !h.who.program.is_empty());
        if let Some(h) = held.filter(|h| self.was(b, h)) {
            return Who { uid: Some(b.uid), how: How::Maker, ..h.who };
        }
        let line = b.cgroup.and_then(|id| self.group(id, self.began.elapsed())).unwrap_or_default();
        let place = self.container_in(&line).map_or_else(Place::default, |c| self.contained(0, c).0);
        let name = if b.thread { format!("{} (thread)", sanitize(&b.comm)) } else { sanitize(&b.comm) };
        Who { pid: Some(b.pid), name, unit: unit_of(&line), uid: Some(b.uid), place, how: How::Maker, ..Default::default() }
    }

    /// Whether the process had this program already when it made the socket. A new program (execve(2)) leaves it the PID
    /// and the start time, and begins with a name and a thread of its own: so the name that the kernel noted has to be
    /// that of one of its threads. One that names its threads and ends them is known by a socket it made before.
    fn was(&mut self, b: &Birth, h: &Held) -> bool {
        let before = self.makers.get(&b.pid).filter(|m| m.0 == h.start && m.1 == h.who.program).map(|m| m.2);
        if before.is_some_and(|since| since <= b.boot_ns) {
            return true;
        }
        let same = |t: String| sanitize(t.trim_end_matches('\n')) == b.comm;
        let threads = || std::fs::read_dir(self.proc.join(format!("{}/task", b.pid))).into_iter().flatten().flatten().take(THREADS);
        let fits = same(self.text(b.pid, "comm")) || threads().any(|t| proc::text(t.path().join("comm")).is_ok_and(same));
        if fits {
            if self.makers.len() >= 1000 {
                self.makers.clear();
            }
            self.makers.insert(b.pid, (h.start, h.who.program.clone(), b.boot_ns));
        }
        fits
    }

    /// The line of /proc/PID/cgroup for the cgroup with this number, by the processes that are in it now.
    fn group(&mut self, id: u64, now: Duration) -> Option<String> {
        if !self.groups.contains_key(&id) && now >= self.groups_again {
            let t = Instant::now();
            let root = Some(self.cgroups.join("unified")).filter(|d| d.is_dir()).unwrap_or_else(|| self.cgroups.clone());
            let texts: Vec<String> = self.pids().into_iter().map(|p| self.text(p, "cgroup")).collect();
            let lines: HashSet<&str> = texts.iter().filter_map(|t| t.lines().find(|l| l.starts_with("0::"))).collect();
            self.groups = lines.into_iter().filter_map(|l| Some((std::fs::metadata(root.join(path_of(l).trim_start_matches('/'))).ok()?.ino(), l.to_string()))).collect();
            self.groups_again = now + Duration::from_secs(1).max(t.elapsed() * 30);
        }
        self.groups.get(&id).cloned()
    }

    /// Why there is a [`How::Unseen`]; None while there is no reason for one.
    pub fn unseen(&self) -> Option<&'static str> {
        match (self.whole, self.shut, self.ptrace) {
            _ if !self.root => None,
            (true, false, _) => None,
            (true, true, false) => Some(SHUT),
            (true, true, true) => Some(BARRED),
            (false, false, _) => Some(OUTSIDE),
            (false, true, false) => Some(SHUT_OR_OUTSIDE),
            (false, true, true) => Some(BARRED_OR_OUTSIDE),
        }
    }

    /// Processes that refused to tell their network namespace when [`Finder::spaces`] last asked: there can
    /// be others than those it found.
    pub fn refused(&self) -> usize {
        self.refused
    }

    /// The name for a place that has the start of an ID for one: it can come when its program, and even
    /// the container, have ended.
    pub fn named(&self, p: &Place) -> Naming {
        self.names.of(p)
    }

    /// Forget the sockets that aren't in `alive` any more.
    pub fn keep(&mut self, alive: &HashSet<u32>) {
        self.found.retain(|i, _| alive.contains(i));
        self.missed.retain(|i, _| alive.contains(i));
        if let Some(w) = &mut self.walk {
            w.asked.retain(|i| alive.contains(i));
        }
    }

    /// Every network namespace that processes are in, this machine's own first, with its container.
    pub fn spaces(&mut self) -> Vec<Space> {
        self.spaces_at(self.began.elapsed())
    }

    fn spaces_at(&mut self, now: Duration) -> Vec<Space> {
        let own = self.own();
        let mut by: HashMap<u64, Vec<u32>> = HashMap::new();
        let pids = self.pids();
        // hidden ones can't be counted: PID 1, which is always there, stands for them
        self.refused = usize::from(self.root && !pids.is_empty() && !pids.contains(&1));
        for pid in pids {
            let link = std::fs::read_link(self.at(pid, "ns/net"));
            self.refused += usize::from(self.root && self.is_refused(pid, &link));
            if let Some(ns) = link.ok().and_then(|l| inode_in(&l, "net:[")).filter(|ns| *ns != own) {
                by.entry(ns).or_default().push(pid);
            }
        }
        self.seen.retain(|ns, _| by.contains_key(ns));
        let mut v: Vec<Space> = Vec::new();
        for (ns, pids) in by {
            let Some(s) = self.space(ns, pids) else { continue };
            let (mut place, pid, listed) = (s.place.clone(), s.pid, s.listed.clone());
            if let Some(id) = &listed {
                self.names.put(id, &mut place);
            }
            let others = || std::fs::metadata(self.proc.join(pid.to_string())).is_ok_and(|m| ![0, crate::util::euid()].contains(&m.uid()));
            let rank = if place.a_users() { 2 } else { u8::from(place.engine == "namespace" && others()) };
            v.push(Space { place, way: Way::Process(pid), rank });
        }
        // those that no process is in are kept by a file, and a program can have sockets there all the same
        let mut files: Vec<_> = std::fs::read_dir(&self.netns).into_iter().flatten().flatten().collect();
        files.sort_by_key(|e| e.file_name());
        for e in files {
            let Some(ns) = std::fs::metadata(e.path()).ok().map(|m| m.ino()).filter(|ns| *ns != own && v.iter().all(|s| s.place.ns != *ns)) else { continue };
            if self.proc != Path::new("/proc") || is_namespace(&e.path()) {
                v.push(Space { place: Place { ns, engine: "namespace", id: String::new(), name: sanitize(&e.file_name().to_string_lossy()) }, way: Way::File(e.path()), rank: 0 });
            }
        }
        let rank = |s: &Space| (s.rank, matches!(s.way, Way::File(_)), s.place.engine == "namespace", s.place.name.clone(), s.place.ns);
        v.sort_by_cached_key(rank);
        let me = std::fs::read_link(self.proc.join("self")).ok().and_then(|l| l.to_str()?.parse().ok()).unwrap_or(1);
        v.insert(0, Space { place: Place { ns: own, ..Default::default() }, way: Way::Process(me), rank: 0 });
        self.names.run(now);
        v
    }

    /// How long the containers are there, by their namespaces: as long as their first processes.
    pub fn ages(&self) -> HashMap<u64, Duration> {
        let up = proc::text(self.proc.join("uptime")).ok().and_then(|t| t.split_whitespace().next()?.parse::<f64>().ok());
        let Some(up) = up.and_then(|s| Duration::try_from_secs_f64(s).ok()) else { return HashMap::new() };
        let since = |start: u64| Duration::from_millis(start.saturating_mul(1000) / proc::clk_tck());
        self.seen.iter().filter(|(_, s)| s.place.engine != "namespace").map(|(ns, s)| (*ns, up.saturating_sub(since(s.start)))).collect()
    }

    /// What the namespace `ns` is, by the processes in it.
    fn space(&mut self, ns: u64, mut pids: Vec<u32>) -> Option<&Seen> {
        // A container stays what it is while that process lives (the number alone says nothing: the
        // kernel gives a namespace that has gone's to the next). Anything else is asked again: an
        // engine makes the namespace first and puts the container in its cgroup after that.
        let same = self.seen.get(&ns).is_some_and(|s| s.place.engine != "namespace" && pids.contains(&s.pid) && self.life(s.pid).map(|l| l.0) == Some(s.start));
        if !same {
            self.seen.remove(&ns);
            pids.sort_unstable();
            pids.truncate(ASKED);
            // its oldest process, one of a container before any that somebody sent in from outside; not one
            // that a user only calls a container; and what is in the machine's own is no container's, though
            // one can use it (--network host)
            let host = self.first_ns() == Some(ns);
            let (_, start, pid, found) = pids
                .iter()
                .filter_map(|p| {
                    let c = if host { None } else { self.container(*p) };
                    Some((c.as_ref().is_none_or(|c| c.2.is_some()), self.life(*p)?.0, *p, c))
                })
                .min_by_key(|x| (x.0, x.1, x.2))?;
            let (place, listed) = match found {
                Some(c) => self.contained(ns, c),
                None => (Place { ns, engine: "namespace", id: String::new(), name: self.space_name(ns, pid) }, None),
            };
            self.seen.insert(ns, Seen { pid, start, place, listed });
        }
        self.seen.get(&ns)
    }

    /// A name for a namespace that no known engine made: "host" for the one this machine's first process is
    /// in, when this program was started in another; the one `ip netns` has for it, the service it
    /// was made for (PrivateNetwork=), or the program in it.
    fn space_name(&self, ns: u64, pid: u32) -> String {
        if self.first_ns() == Some(ns) {
            return "host".into();
        }
        let mut named: Vec<String> = std::fs::read_dir(&self.netns).into_iter().flatten().flatten().filter(|e| std::fs::metadata(e.path()).is_ok_and(|m| m.ino() == ns)).map(|e| sanitize(&e.file_name().to_string_lossy())).collect();
        named.sort();
        let user = std::fs::metadata(self.proc.join(pid.to_string())).ok().map(|m| m.uid()).filter(|u| *u != 0 && *u != crate::util::euid());
        // a service's own; or made by a user, in a user namespace, in a cgroup of theirs that has no unit or by
        // a job of cron's
        let room = |pid: u32| std::fs::read_link(self.proc.join(format!("{pid}/ns/user"))).ok();
        let unit = || {
            let u = Some(unit_of(&self.text(pid, "cgroup"))).filter(|u| u.contains(".service"))?;
            Some(match user.filter(|_| !u.ends_with(')') && room(pid) != room(1)) {
                Some(n) => format!("{u} (user {n})"),
                None => u,
            })
        };
        named.into_iter().next().or_else(unit).unwrap_or_else(|| {
            // a user can call a program anything ("web"), and give it any addresses in there
            let name = Some(self.exe(pid)).filter(|e| !e.trim().is_empty()).or_else(|| Some(sanitize(self.text(pid, "comm").trim())).filter(|c| !c.is_empty())).unwrap_or_else(|| ns.to_string());
            user.map_or_else(|| name.clone(), |u| format!("{name} (user {u})"))
        })
    }

    /// Where a process is; and the container there that an engine here can name.
    fn place(&mut self, pid: u32) -> (Place, Option<String>) {
        let ns = self.ns(pid).unwrap_or(0);
        if let Some(c) = self.container(pid) {
            return self.contained(ns, c);
        }
        if ns == 0 || ns == self.own() {
            return (Place { ns, ..Default::default() }, None);
        }
        // it can have been sent there (nsenter, ip netns exec): it is what the namespace is
        if let Some(s) = self.seen.get(&ns).filter(|s| self.life(s.pid).map(|l| l.0) == Some(s.start)) {
            return (s.place.clone(), s.listed.clone());
        }
        (Place { ns, engine: "namespace", id: String::new(), name: self.space_name(ns, pid) }, None)
    }

    /// The place that a container is, by the first characters of its ID until its name is known. Who can
    /// make cgroups gives them any name, another container's too: what a user or a container made is shown
    /// with them.
    fn contained(&mut self, ns: u64, (c, outer, user): (Container, Option<Container>, Option<u32>)) -> (Place, Option<String>) {
        let mut name = short(c.engine, &c.id);
        match (user, &outer) {
            (Some(u), _) => name.push_str(&format!(" (user {u})")),
            (None, Some(o)) => name.push_str(&format!(" (in {})", short(o.engine, &o.id))),
            (None, None) => {}
        }
        // whose name the engine here knows
        let first = outer.as_ref().unwrap_or(&c);
        let listed = first.ask.filter(|_| user.is_none()).map(|engine| {
            self.names.need(&first.id, engine);
            first.id.clone()
        });
        (Place { ns, engine: c.engine, id: c.id, name }, listed)
    }

    /// The container a process is in; None for the one that everything here is in, when this machine is
    /// a container itself. With the container around it, if it is inside another, and the user who made it,
    /// if that isn't root.
    fn container(&mut self, pid: u32) -> Option<(Container, Option<Container>, Option<u32>)> {
        let text = self.text(pid, "cgroup");
        self.container_in(&text)
    }

    /// The same by its /proc/PID/cgroup.
    fn container_in(&mut self, text: &str) -> Option<(Container, Option<Container>, Option<u32>)> {
        if self.home.is_none() {
            self.home = Some(in_cgroup(&self.text(1, "cgroup")));
        }
        let home = self.home.iter().flatten().next();
        let c = in_cgroup(text).filter(|c| home.is_none_or(|h| (h.engine, &h.id) != (c.engine, &c.id)))?;
        // The outermost in here is the one that an engine in here made. The one inside another has an engine
        // of its own, and the cgroup name that was given to it in there
        let outer = c.around.get(home.map_or(0, |h| h.depth)).cloned();
        // whose cgroups that was made among, when that isn't root or this user
        let first = outer.as_ref().unwrap_or(&c).parts.0;
        let parts = &parts_of(path_of(&c.line))[..first];
        let user = parts.iter().skip(home.map_or(0, |h| h.parts.1)).find_map(|p| user_of(p)).or_else(|| self.owner(&c.line, parts)).filter(|u| *u != 0 && *u != crate::util::euid());
        Some((c, outer, user))
    }

    /// Whose the cgroup `parts` in the hierarchy of `line` is: a service that runs as a user can have its
    /// own (Delegate= in systemd.resource-control(5)). None when it can't be looked at.
    fn owner(&self, line: &str, parts: &[&str]) -> Option<u32> {
        let tree = line.split(':').nth(1)?.trim_start_matches("name=");
        [tree, "unified"].iter().find_map(|t| std::fs::metadata(self.cgroups.join(t).join(parts.join("/"))).ok()).map(|m| m.uid())
    }

    /// This process's own network namespace.
    fn own(&mut self) -> u64 {
        if self.own == 0 {
            let link = |d: &str| std::fs::read_link(self.proc.join(d).join("ns/net")).ok().and_then(|l| inode_in(&l, "net:["));
            self.own = link("self").or_else(|| link("1")).unwrap_or(0);
        }
        self.own
    }

    /// Where a process's files are.
    fn at(&self, pid: u32, file: &str) -> PathBuf {
        self.proc.join(self.headless.get(&pid).map_or_else(|| format!("{pid}/{file}"), |t| format!("{pid}/task/{t}/{file}")))
    }

    /// The same of one of its threads, where that isn't 0.
    fn at_task(&self, pid: u32, task: u32, file: &str) -> PathBuf {
        if task == 0 { self.at(pid, file) } else { self.proc.join(format!("{pid}/task/{task}/{file}")) }
    }

    /// How many threads a process has: its directory of them has a link for each, and two more.
    fn threads(&self, pid: u32) -> u64 {
        std::fs::metadata(self.proc.join(format!("{pid}/task"))).map_or(0, |m| m.nlink().saturating_sub(2))
    }

    /// The threads that have descriptors of their own. The kernel tells in a microsecond whether two share them (kcmp(2)); where it
    /// can't be asked, the number of them tells (since Linux 6.2).
    fn apart(&self, pid: u32) -> Vec<u32> {
        let first = self.headless.get(&pid).copied().unwrap_or(pid);
        let many = |t: u32| std::fs::metadata(self.at_task(pid, t, "fd")).map_or(0, |m| m.len());
        let same = |t: u32| {
            if self.proc != Path::new("/proc") {
                return false;
            }
            // SAFETY: kcmp(2) takes numbers only. KCMP_FILES is 2 (linux/kcmp.h); 0: they are the same.
            match unsafe { libc::syscall(libc::SYS_kcmp, first as libc::c_long, t as libc::c_long, 2 as libc::c_long, 0 as libc::c_long, 0 as libc::c_long) } {
                0 => true,
                n if n > 0 => false,
                _ => many(t) == many(first),
            }
        };
        let all = std::fs::read_dir(self.proc.join(format!("{pid}/task"))).into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok());
        all.filter(|t| *t != first && !same(*t)).collect()
    }

    /// A process whose first thread has ended while others run has nothing left under its own number, and
    /// looks like a zombie: a program can hide its sockets that way. Its files are those of another thread
    /// (proc_pid_task(5)). Whether it is one.
    fn find_head(&mut self, pid: u32) -> bool {
        let threads = self.proc.join(format!("{pid}/task"));
        // those with a single one are done with
        if self.threads(pid) <= 1 || self.life(pid).is_none() {
            return false;
        }
        let other = std::fs::read_dir(threads).into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).find(|t| *t != pid && std::fs::read_link(self.proc.join(format!("{pid}/task/{t}/exe"))).is_ok());
        other.is_some_and(|t| self.headless.insert(pid, t).is_none())
    }

    /// Whether a process is systemd: the machine's, one in a container, or a user's.
    fn systemd(&self, pid: u32) -> bool {
        pid == 1 || self.exe(pid).trim_end_matches(" (deleted)") == "systemd"
    }

    /// The network namespace a process is in; None when it can't be read.
    fn ns(&self, pid: u32) -> Option<u64> {
        inode_in(&std::fs::read_link(self.at(pid, "ns/net")).ok()?, "net:[")
    }

    /// The one this machine's first process is in; where that one can't be looked into, the one of the
    /// kernel's own threads, which are in no other.
    fn first_ns(&self) -> Option<u64> {
        self.ns(1).or_else(|| proc::text(self.proc.join("2/stat")).is_ok_and(|t| proc::is_kernel_thread(&t)).then(|| self.ns(2))?)
    }

    /// The descriptors a process has open, or one of its threads (`task`, 0 for none); none when they can't be read.
    fn fds(&self, pid: u32, task: u32) -> Vec<u32> {
        let dir = std::fs::read_dir(self.at_task(pid, task, "fd"));
        if !self.denied.get() && self.is_refused(pid, &dir) {
            self.denied.set(true);
        }
        dir.map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()).unwrap_or_default()
    }

    /// The socket behind a descriptor.
    fn socket(&self, pid: u32, fd: u32) -> Option<u32> {
        if let Some(Behind::Socket(i)) = self.behind(pid, 0, fd) { Some(i) } else { None }
    }

    fn holds(&self, pid: u32, task: u32, fd: u32, inode: u32) -> bool {
        match self.behind(pid, task, fd) {
            Some(Behind::Socket(i)) => i == inode,
            Some(Behind::Ring) => !self.ring(pid, task, fd, &|i| i == inode).is_empty(),
            None => false,
        }
    }

    /// The sockets that are wanted among the files registered with an io_uring. A program can hand a socket to one
    /// (io_uring_register(2)), close its descriptor and go on using it: then it is in no list of descriptors, and only the ring's
    /// own text has it. Since Linux 6.14 with its number (io_uring/fdinfo.c), before that as "TCP" or "UDP".
    fn ring(&self, pid: u32, task: u32, fd: u32, want: &dyn Fn(u32) -> bool) -> Vec<u32> {
        if let Some(v) = self.rings.borrow().get(&(pid, task, fd)) {
            return v.iter().copied().filter(|i| want(*i)).collect();
        }
        #[cfg(test)]
        self.rings_read.set(self.rings_read.get() + 1);
        let Ok(f) = std::fs::File::open(self.at_task(pid, task, &format!("fdinfo/{fd}"))) else { return Vec::new() };
        // (the names of its files can be any bytes but the end of a line)
        let lines = std::io::BufRead::split(std::io::BufReader::new(std::io::Read::take(f, RING_MAX)), b'\n').map_while(Result::ok);
        let files = lines.skip_while(|l| !l.starts_with(b"UserFiles:")).skip(1).take_while(|l| !l.starts_with(b"UserBufs:"));
        let number = |l: Vec<u8>| inode_in(Path::new(std::str::from_utf8(&l).ok()?.split_once(": ")?.1), "socket:[")?.try_into().ok();
        let all: Vec<u32> = files.filter_map(number).collect();
        let some = all.iter().copied().filter(|i| want(*i)).collect();
        let mut rings = self.rings.borrow_mut();
        // (the list of a ring that would be too many is read each time)
        if rings.values().map(Vec::len).sum::<usize>() + all.len() <= RINGS_MAX {
            rings.insert((pid, task, fd), all);
        }
        some
    }

    fn behind(&self, pid: u32, task: u32, fd: u32) -> Option<Behind> {
        let link = std::fs::read_link(self.at_task(pid, task, &format!("fd/{fd}")));
        // root can list them in any case, and needs CAP_SYS_PTRACE for what is behind (proc_pid_fd(5))
        if !self.denied.get() && self.is_refused(pid, &link) {
            self.denied.set(true);
        }
        let link = link.ok()?;
        if link.as_os_str() == "anon_inode:[io_uring]" {
            return Some(Behind::Ring);
        }
        inode_in(&link, "socket:[")?.try_into().ok().map(Behind::Socket)
    }

    /// Whether this about a process may not be read. The kernel says the same of one that has just ended
    /// (proc_pid_readlink() in fs/proc/base.c); and a thread of the kernel's own has no descriptors and is
    /// in no namespace but the first. Where nothing at all may be read (hidepid=1), nobody can tell those.
    fn is_refused<T>(&self, pid: u32, r: &std::io::Result<T>) -> bool {
        let refused = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
        r.as_ref().is_err_and(refused) && proc::text(self.proc.join(format!("{pid}/stat"))).map_or_else(|e| refused(&e), |t| alive(&t).is_some() && !proc::is_kernel_thread(&t))
    }

    /// When a process started, and its parent; None when it has ended, also when its parent hasn't
    /// asked about it yet (a zombie: its only thread has ended).
    fn life(&self, pid: u32) -> Option<(u64, u32)> {
        alive(&proc::text(self.proc.join(format!("{pid}/stat"))).ok()?)
    }

    /// The file name of a process's program, safe to print; "" when it can't be read.
    fn exe(&self, pid: u32) -> String {
        std::fs::read_link(self.at(pid, "exe")).ok().and_then(|l| Some(sanitize(&l.file_name()?.to_string_lossy()))).unwrap_or_default()
    }

    /// One of a process's files; "" when it can't be read.
    fn text(&self, pid: u32, file: &str) -> String {
        proc::text(self.at(pid, file)).unwrap_or_default()
    }

    fn pids(&self) -> Vec<u32> {
        std::fs::read_dir(&self.proc).map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()).unwrap_or_default()
    }

    /// Every process, the one started last first. PIDs start again from the bottom once they reach
    /// their limit: the last one given is the last word of /proc/loadavg (proc_loadavg(5)).
    fn newest_first(&self) -> Vec<u32> {
        let mut v = self.pids();
        let last: u32 = proc::text(self.proc.join("loadavg")).ok().and_then(|t| t.split_whitespace().nth(4)?.parse().ok()).unwrap_or(u32::MAX);
        v.sort_unstable_by_key(|p| last.wrapping_sub(*p));
        v
    }
}

/// What a descriptor stands for: a socket, or an io_uring, which can have some of its own.
enum Behind {
    Socket(u32),
    Ring,
}

/// So much is read of the files an io_uring has: some 150,000 of them, a line each.
const RING_MAX: u64 = 4 << 20;
/// How many sockets of rings are kept for the length of a look.
const RINGS_MAX: usize = 256 << 10;

/// The same by its /proc/PID/stat.
fn alive(stat: &str) -> Option<(u64, u32)> {
    let (_, state, ppid, _, _, threads, start, _) = proc::parse_stat(stat)?;
    (!matches!(state, 'Z' | 'X' | 'x') || threads > 1).then(|| (start, u32::try_from(ppid).unwrap_or(0)))
}

/// The number in a link such as "socket:[12345]" or "net:[4026531840]".
fn inode_in(link: &Path, kind: &str) -> Option<u64> {
    link.to_str()?.strip_prefix(kind)?.strip_suffix(']')?.parse().ok()
}

/// A container by its cgroup.
#[derive(Clone)]
struct Container {
    engine: &'static str,
    id: String,
    /// The engine that can tell its name.
    ask: Option<&'static str>,
    /// Which parts of the path name it: from, and up to.
    parts: (usize, usize),
    /// The containers around it, the outermost first; a pod is not one.
    around: Vec<Container>,
    /// How many those are, and itself if it isn't a pod.
    depth: usize,
    /// Its line of /proc/PID/cgroup.
    line: String,
}

/// The first characters of a container's ID, as the engines show it; LXC and nspawn have names.
fn short(engine: &str, id: &str) -> String {
    if matches!(engine, "lxc" | "nspawn") { id.into() } else { id.chars().take(12).collect() }
}

/// The systemd unit by /proc/PID/cgroup: that of the line that names the container, else the first one.
/// With cgroup v1 some lines name none, and only systemd's own (name=systemd) has a user's units: the
/// others stop at user@UID.service.
pub(crate) fn unit_of(text: &str) -> String {
    let own = text.lines().filter(|l| l.split(':').nth(1) == Some("name=systemd"));
    in_cgroup(text).map_or_else(|| own.chain(text.lines()).map(unit_in).find(|u| !u.is_empty()).unwrap_or_default(), |c| unit_in(&c.line))
}

/// The unit that a line's path is in: as systemd has it (sd_pid_get_unit(3)), the first part that isn't a
/// slice. What is below that has its name from the unit itself, which could take another service's. A
/// user's systemd has units of its own: they are shown with the user. In a container it is the unit in
/// there, else the one that the container is in; its engine's scope says nothing that its place doesn't.
fn unit_in(line: &str) -> String {
    let parts = parts_of(path_of(line));
    let mut to = parts.len();
    let c = in_path(line);
    // what a user's systemd made is that user's, whatever it looks like in there
    let whose = |u: String, before: usize| made_by(&parts[..before]).map_or_else(|| u.clone(), |n| format!("{u} (user {n})"));
    for c in c.iter().chain(c.iter().flat_map(|c| c.around.iter().rev())) {
        if let Some(u) = unit_among(&parts[c.parts.1..to]) {
            return whose(u, c.parts.0);
        }
        to = c.parts.0;
    }
    unit_among(&parts[..to]).unwrap_or_default()
}

/// The user among whose cgroups what follows was made: the outermost but root, as a user can give those below
/// any name, another user's and root's ("user@0.service") too.
fn made_by(parts: &[&str]) -> Option<u32> {
    parts.iter().filter_map(|p| user_of(p)).find(|u| *u != 0)
}

fn unit_among(parts: &[&str]) -> Option<String> {
    let mut units = parts.iter().filter(|p| p.ends_with(".service") || p.ends_with(".scope"));
    let unit = units.next()?;
    Some(sanitize(&match (user_of(unit), units.next()) {
        (Some(u), Some(own)) if *own != "init.scope" => format!("{own} (user {u})"),
        _ => unit.to_string(),
    }))
}

/// The user whose systemd has this unit.
fn user_of(unit: &str) -> Option<u32> {
    unit.strip_prefix("user@")?.strip_suffix(".service")?.parse().ok()
}

/// The path in a line of /proc/PID/cgroup, HIERARCHY:CONTROLLERS:PATH; it can have colons itself, or be all
/// there is. At its end the kernel notes that a cgroup is gone (cgroup-v2.rst).
fn path_of(line: &str) -> &str {
    let path = if line.starts_with('/') { line } else { line.splitn(3, ':').nth(2).unwrap_or("") };
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

fn parts_of(path: &str) -> Vec<&str> {
    path.split('/').filter(|p| !p.is_empty()).collect()
}

/// The container of /proc/PID/cgroup in a few words, for a process's details: "docker 3f2a91c04b7e"; with
/// the user who made it, or the container it is in.
pub fn container_text(cgroup: &str) -> Option<String> {
    let c = in_cgroup(cgroup)?;
    let user = made_by(&parts_of(path_of(&c.line))[..c.parts.0]);
    let by = user.map(|u| format!(" (user {u})")).or_else(|| c.around.first().map(|o| format!(" (in {})", short(o.engine, &o.id)))).unwrap_or_default();
    Some(format!("{} {}{by}", c.engine, short(c.engine, &c.id)))
}

/// Whether a file is a network namespace that is kept there, and not one left behind (nsfs, statfs(2)).
fn is_namespace(p: &Path) -> bool {
    let Ok(p) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else { return false };
    // SAFETY: statfs is plain data, for which zeroes are a value.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: p ends with a zero, and s is a struct of the kind that is written.
    let done = unsafe { libc::statfs(p.as_ptr(), &mut s) } == 0;
    done && s.f_type as i64 == 0x6e73_6673
}

/// The container that a cgroup path or line of /proc/PID/cgroup names, or all its lines together: the
/// engine, and its ID or name. In a container in a container it is the inner one.
///
/// The engines and what they call a container's cgroup, with the systemd and the cgroupfs driver:
///
/// | Engine | Cgroup | Source |
/// |---|---|---|
/// | Docker | `docker-ID.scope`; `docker/ID` | moby daemon/oci_linux.go `withCgroups`, runc systemd `getUnitName` |
/// | Podman | `libpod-ID.scope`; `libpod-ID`; in a quadlet's service `libpod-payload-ID`; without root on RHEL 8 `podman-PID.scope/ID` | podman libpod/container_internal_linux.go `getOCICgroupPath`, pkg/domain/infra/abi/system.go `SetupRootless` |
/// | containerd | `cri-containerd-ID.scope`, `nerdctl-ID.scope`; `NAMESPACE/ID` | containerd pkg/cri `getCgroupsPath`, nerdctl `generateCgroupPath` |
/// | CRI-O | `crio-ID.scope`; `crio-ID` | cri-o internal/config/cgmgr |
/// | Kubernetes | `kubepods-burstable-podUID.slice`; `kubepods/burstable/podUID`, and in it the engine's or `ID` | kubelet pkg/kubelet/cm/cgroup_manager_linux.go |
/// | LXC, Incus | `lxc.payload.NAME`, before 4.0 `lxc.payload/NAME` and `lxc/NAME` (Proxmox VE still) | lxc src/lxc/cgroups/cgroup.h, PVE/LXC.pm |
/// | systemd-nspawn | `machine-NAME.scope/payload`, `systemd-nspawn@NAME.service/payload` | systemd src/machine/machine.c, src/nspawn/nspawn-cgroup.c |
/// | libvirt's LXC | `machine-lxc\x2dN\x2dNAME.scope`; `lxc-N-NAME.libvirt-lxc` | libvirt docs/cgroups.rst |
///
/// An engine's own processes for a container (conmon, lxc.monitor, nspawn's supervisor) are not in it.
#[cfg(test)]
pub fn container_of(cgroup: &str) -> Option<(&'static str, String)> {
    in_cgroup(cgroup).map(|c| (c.engine, c.id))
}

/// [`container_of`], with what else its path says. With cgroup v1 there is a line for each controller,
/// and not every one has to name the container ("0::/" doesn't, once cgroup v2 is mounted beside it): the
/// line that leads the deepest is taken.
fn in_cgroup(text: &str) -> Option<Container> {
    let mut best: Option<Container> = None;
    for l in text.lines() {
        if let Some(c) = in_path(l)
            && best.as_ref().is_none_or(|b| c.depth > b.depth)
        {
            best = Some(c);
        }
    }
    best
}

/// The container that the path of one line leads to.
fn in_path(line: &str) -> Option<Container> {
    let parts = parts_of(path_of(line));
    let mut around: Vec<Container> = Vec::new();
    // in a pod, until a container follows
    let mut pod_in: Option<Container> = None;
    let mut pods = false;
    let mut i = 0;
    while i < parts.len() {
        let (p, next) = (parts[i], parts.get(i + 1).copied());
        let above = if i > 0 { parts[i - 1] } else { "" };
        i += 1;
        let from = i - 1;
        let mut take = |engine: &'static str, id: String, ask: Option<&'static str>, to: usize| {
            pod_in = None;
            around.push(Container { engine, id, ask, parts: (from, to), around: Vec::new(), depth: 0, line: String::new() });
        };
        // With the systemd driver runc makes PREFIX-ID.scope of "SLICE:PREFIX:ID"; without it, the same
        // text is taken for a directory's name
        let scope = p.strip_suffix(".scope").unwrap_or(p);
        let (prefix, id) = scope.rsplit_once(':').map_or_else(|| scope.rsplit_once('-').unwrap_or(("", scope)), |(a, id)| (a.rsplit(':').next().unwrap_or(""), id));
        if is_id(id) {
            match prefix {
                "docker" => take("docker", id.into(), Some("docker"), i),
                "libpod" | "libpod-payload" => take("podman", id.into(), Some("podman"), i),
                "cri-containerd" | "nerdctl" => take("containerd", id.into(), None, i),
                "crio" => take("cri-o", id.into(), None, i),
                "" if above == "docker" => take("docker", id.into(), Some("docker"), i),
                "" if pods => take("kubernetes", id.into(), None, i),
                "" if above.strip_prefix("podman-").and_then(|a| a.strip_suffix(".scope")).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) => take("podman", id.into(), Some("podman"), i),
                // a directory of its own choosing (--cgroup-parent), or containerd's namespace: runs with
                // containerd in either case, and Docker names it if it is one of its own
                "" => take("containerd", id.into(), Some("docker"), i),
                // CRI-O's process for this container, put into the pod's cgroup: not in the pod
                "crio-conmon" => pod_in = None,
                _ => {}
            }
            continue;
        }
        pods |= p.starts_with("kubepods");
        if let Some(uid) = pod(p).filter(|_| pods) {
            pod_in = Some(Container { engine: "kubernetes", id: uid, ask: None, parts: (from, i), around: Vec::new(), depth: 0, line: String::new() });
        } else if let Some(n) = p.strip_prefix("lxc.payload.").filter(|n| !n.is_empty()) {
            take("lxc", sanitize(n), None, i);
        } else if let ("lxc" | "lxc.payload", Some(n)) = (p, next) {
            i += 1;
            take("lxc", sanitize(n), None, i);
        } else if let Some(n) = p.strip_suffix(".libvirt-lxc").filter(|n| !n.is_empty()) {
            take("lxc", sanitize(libvirt(n, "lxc-").unwrap_or(n)), None, i);
        } else if let Some((n, sure)) = machine(p, above) {
            match (next, libvirt(&n, "lxc-")) {
                (Some("supervisor"), _) => {}
                // nspawn puts what it runs there, whatever else the name could mean
                (Some("payload"), _) => take("nspawn", sanitize(&n), None, i),
                (_, Some(n)) => take("lxc", sanitize(n), None, i),
                // a virtual machine's: its programs run on this machine
                _ if !sure || libvirt(&n, "qemu-").is_some() => {}
                _ => take("nspawn", sanitize(&n), None, i),
            }
        }
    }
    let depth = around.len();
    let last = pod_in.or_else(|| around.pop())?;
    Some(Container { around, depth, line: line.into(), ..last })
}

/// An ID as Docker, Podman, containerd and CRI-O make them.
fn is_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The UID of the pod that a cgroup is for: "pod1234-abcd" or "kubepods-besteffort-pod1234_abcd.slice"
/// (a dash would be a level of slices).
fn pod(p: &str) -> Option<String> {
    let uid = match p.strip_suffix(".slice") {
        Some(s) => s.rsplit_once("-pod")?.1,
        None => p.strip_prefix("pod")?,
    };
    (uid.len() >= 32 && uid.len() <= 36 && uid.bytes().all(|b| b.is_ascii_hexdigit() || matches!(b, b'-' | b'_'))).then(|| uid.replace('_', "-"))
}

/// NAME of "machine-NAME.scope" and "systemd-nspawn@NAME.service" (true), or of "NAME.scope" in
/// machine.slice, which nspawn makes without systemd-machined (false: others make them there too).
fn machine(p: &str, above: &str) -> Option<(String, bool)> {
    let (n, sure) = match (p.strip_prefix("machine-").and_then(|n| n.strip_suffix(".scope")), p.strip_prefix("systemd-nspawn@").and_then(|n| n.strip_suffix(".service"))) {
        (Some(n), _) | (_, Some(n)) => (n, true),
        _ => (p.strip_suffix(".scope").filter(|_| above == "machine.slice")?, false),
    };
    (!n.is_empty()).then(|| (unescape(n), sure))
}

/// NAME of libvirt's "DRIVER-NUMBER-NAME".
fn libvirt<'a>(n: &'a str, driver: &str) -> Option<&'a str> {
    let (number, name) = n.strip_prefix(driver)?.split_once('-')?;
    (!name.is_empty() && !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())).then_some(name)
}

/// Undo systemd's escapes in a unit's name: `\x2d` is a dash (systemd.unit(5)).
fn unescape(s: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hex = if b[i..].starts_with(b"\\x") { b.get(i + 2..i + 4).and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()) } else { None };
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 4 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const A: &str = "3f2a91c04b7e3f2a91c04b7e3f2a91c04b7e3f2a91c04b7e3f2a91c04b7e3f2a";
    const B: &str = "b00000000001b00000000001b00000000001b00000000001b00000000001b000";
    const POD: &str = "0f8b9d6e-1c2d-4e5f-8a9b-001122334455";
    /// This machine's own network namespace, as the kernel numbers the first one.
    const HOST: u64 = 4026531840;

    /// An invented /proc, gone when dropped.
    struct Tree(PathBuf);

    impl Tree {
        fn new(tag: &str) -> Tree {
            let d = std::env::temp_dir().join(format!("ctrlpanel-who-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("netns")).unwrap();
            let t = Tree(d);
            t.process(1, 0, 1, "/usr/lib/systemd/systemd", "0::/init.scope\n", HOST);
            std::os::unix::fs::symlink("1", t.0.join("self")).unwrap();
            t
        }
        /// A process: its parent, when it started, its program, cgroups and network namespace.
        fn process(&self, pid: u32, ppid: u32, start: u64, exe: &str, cgroup: &str, ns: u64) {
            let d = self.0.join(pid.to_string());
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("fd")).unwrap();
            std::fs::create_dir_all(d.join("ns")).unwrap();
            if !exe.is_empty() {
                std::os::unix::fs::symlink(exe, d.join("exe")).unwrap();
            }
            std::os::unix::fs::symlink(format!("net:[{ns}]"), d.join("ns/net")).unwrap();
            std::fs::write(d.join("cgroup"), cgroup).unwrap();
            std::fs::write(d.join("cmdline"), format!("{exe}\0")).unwrap();
            std::fs::write(d.join("comm"), format!("{}\n", exe.rsplit('/').next().unwrap())).unwrap();
            self.state(pid, ppid, start, 'S');
        }
        fn state(&self, pid: u32, ppid: u32, start: u64, state: char) {
            std::fs::write(self.0.join(format!("{pid}/stat")), format!("{pid} (x) y) {state} {ppid} 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {start} 0 0 0")).unwrap();
        }
        fn open(&self, pid: u32, fd: u32, inode: u32) {
            let f = self.0.join(format!("{pid}/fd/{fd}"));
            let _ = std::fs::remove_file(&f);
            std::os::unix::fs::symlink(format!("socket:[{inode}]"), f).unwrap();
        }
        fn end(&self, pid: u32) {
            std::fs::remove_dir_all(self.0.join(pid.to_string())).unwrap();
        }
        fn finder(&self) -> Finder {
            Finder { netns: self.0.join("netns"), cgroups: self.0.join("cgroups"), ..Finder::new(&self.0) }
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Do it as somebody who can be refused a file, which root can't.
    fn refusable(f: impl FnOnce() + Send) {
        std::thread::scope(|t| {
            let as_nobody = || {
                if crate::util::is_root() {
                    // SAFETY: setfsuid(2) changes what this thread may do with files, and nothing else.
                    unsafe { libc::setfsuid(65_534) };
                }
                f()
            };
            t.spawn(as_nobody).join().unwrap();
        });
    }
    fn pid(f: &Finder, inode: u32) -> Option<u32> {
        f.holder(inode).and_then(|w| w.pid)
    }

    /// What each engine calls its cgroups. The forms are the ones of the sources that [`container_of`]
    /// names, the numbers are invented.
    #[test]
    fn containers_by_cgroup() {
        let d = POD.replace('-', "_");
        let (web, db) = (("docker", A), ("podman", A));
        for (line, want) in [
            // Docker: moby daemon/oci_linux.go withCgroups, "parent:docker:ID" for systemd, else "/docker/ID"
            (format!("0::/system.slice/docker-{A}.scope"), Some(web)),
            (format!("1:name=systemd:/system.slice/docker-{A}.scope/init.scope"), Some(web)),
            (format!("12:pids:/docker/{A}"), Some(web)),
            (format!("0::/docker/{A}/system.slice/nginx.service"), Some(web)),
            (format!("0::/user.slice/user-1000.slice/user@1000.service/user.slice/docker-{A}.scope"), Some(web)),
            // --cgroup-parent=/ci, which any containerd client can have: Docker is asked for the name
            (format!("4:memory:/ci/{A}"), Some(("containerd", A))),
            // Podman: libpod/container_internal_linux.go getOCICgroupPath; crun puts "container" below it
            (format!("0::/machine.slice/libpod-{A}.scope/container"), Some(db)),
            (format!("0::/machine.slice/machine-libpod_pod_{B}.slice/libpod-{A}.scope"), Some(db)),
            (format!("0::/system.slice/web.service/libpod-payload-{A}"), Some(db)),
            (format!("9:cpu,cpuacct:/libpod_parent/libpod-{A}"), Some(db)),
            // without root, with the cgroupfs driver of RHEL 8: domain/infra/abi/system.go "podman-%d.scope"
            (format!("1:name=systemd:/user.slice/user-1001.slice/user@1001.service/user.slice/podman-12477.scope/{A}"), Some(db)),
            (format!("0::/user.slice/podman-pause-4d5e.scope/{A}"), Some(("containerd", A))),
            (format!("0::/user.slice/podman-.scope/{A}"), Some(("containerd", A))),
            // conmon stays outside: libpod/oci_conmon_linux.go moveConmonToCgroupAndSignal
            (format!("0::/machine.slice/libpod-conmon-{A}.scope"), None),
            // containerd: pkg/cri/sbserver/helpers_linux.go getCgroupsPath, also with the systemd path that a
            // cgroupfs driver took for a directory's name; oci/spec.go "/NAMESPACE/ID"; nerdctl's generateCgroupPath
            (format!("0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{d}.slice/cri-containerd-{A}.scope"), Some(("containerd", A))),
            (format!("11:devices:/system.slice/containerd.service/kubepods-besteffort-pod{d}.slice:cri-containerd:{A}"), Some(("containerd", A))),
            (format!("0::/system.slice/nerdctl-{A}.scope"), Some(("containerd", A))),
            (format!("0::/default/{A}"), Some(("containerd", A))),
            (format!("0::/../cri-containerd-{A}.scope"), Some(("containerd", A))),
            // CRI-O: internal/config/cgmgr, systemd_linux.go and cgroupfs_linux.go
            (format!("0::/kubepods.slice/kubepods-pod{d}.slice/crio-{A}.scope"), Some(("cri-o", A))),
            (format!("3:cpu:/kubepods/pod{POD}/crio-{A}"), Some(("cri-o", A))),
            (format!("0::/kubepods.slice/kubepods-pod{d}.slice/crio-conmon-{A}.scope"), None),
            // Kubernetes: kubelet cm/cgroup_manager_linux.go ToSystemd and ToCgroupfs; by the ID alone the
            // engine isn't known, and by the pod alone the container isn't
            (format!("5:cpuset:/kubepods/burstable/pod{POD}/{A}"), Some(("kubernetes", A))),
            (format!("0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{d}.slice/docker-{A}.scope"), Some(web)),
            (format!("0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{d}.slice"), Some(("kubernetes", POD))),
            (format!("0::/srv/pod{POD}"), None),
            // LXC: cgroups/cgroup.h DEFAULT_PAYLOAD_CGROUP_PREFIX (4.0), PAYLOAD_CGROUP (3.2), lxc.cgroup.pattern
            // "lxc/%n" (3.0); Proxmox VE: PVE/LXC.pm lxc.cgroup.dir.container
            ("0::/lxc.payload.web-1/init.scope".into(), Some(("lxc", "web-1"))),
            ("4:memory:/lxc.payload/web".into(), Some(("lxc", "web"))),
            ("4:memory:/lxc/web".into(), Some(("lxc", "web"))),
            ("0::/lxc/100/ns/system.slice/postfix@-.service".into(), Some(("lxc", "100"))),
            ("0::/lxc.monitor.web".into(), None),
            ("0::/lxc.monitor/100".into(), None),
            // systemd-nspawn: machine.c "machine-NAME.scope" escaped, nspawn-cgroup.c "payload" and "supervisor",
            // systemd-nspawn@.service, nspawn-register.c allocate_scope without systemd-machined
            (r"0::/machine.slice/machine-deb\x2d13.scope/payload/init.scope".into(), Some(("nspawn", "deb-13"))),
            (r"1:name=systemd:/machine.slice/systemd-nspawn@deb\x2d13.service/payload".into(), Some(("nspawn", "deb-13"))),
            ("0::/machine.slice/deb.scope/payload".into(), Some(("nspawn", "deb"))),
            ("0::/machine.slice/systemd-nspawn@deb.service/supervisor".into(), None),
            // libvirt: docs/cgroups.rst. A virtual machine is no container
            (r"0::/machine.slice/machine-lxc\x2d12345\x2ddemo.scope".into(), Some(("lxc", "demo"))),
            ("3:cpu:/machine/lxc-11111-container1.libvirt-lxc".into(), Some(("lxc", "container1"))),
            (r"0::/machine.slice/machine-qemu\x2d1\x2dvm1.scope/libvirt/emulator".into(), None),
            // in one another: the inner one
            (format!("0::/docker/{A}/docker/{B}"), Some(("docker", B))),
            (format!("0::/lxc.payload.ci/system.slice/docker-{A}.scope"), Some(web)),
            (format!("0::/docker/{A}/kubelet/kubepods/burstable/pod{POD}/{B}"), Some(("kubernetes", B))),
            // the kernel's note, and paths that name none
            (format!("0::/system.slice/docker-{A}.scope (deleted)"), Some(web)),
            ("0::/".into(), None),
            ("0::/system.slice/docker.service".into(), None),
            ("0::/system.slice/docker-registry.service".into(), None),
            (format!("0::/user.slice/docker-{}.scope", &A[1..]), None),
            ("0::/user.slice/user-1000.slice/session-3.scope".into(), None),
            (format!("docker/{A}"), None),
        ] {
            assert_eq!(container_of(&line), want.map(|(e, i)| (e, i.to_string())), "{line}");
        }
        assert_eq!(container_of(&format!("/docker/{A}")), Some(("docker", A.to_string())), "a path alone");
        assert_eq!(container_of("0::/lxc.payload.a\x1b[2Jb").unwrap().1, "a\u{fffd}[2Jb", "a name is somebody's text");
    }

    /// Cgroup v1 has a line for each controller. Once cgroup v2 is mounted beside it there is one more,
    /// "0::/", which must not hide what the others say; and the inner container is not named in all.
    #[test]
    fn containers_by_all_lines() {
        let v1 = format!("12:pids:/docker/{A}\n11:freezer:/docker/{A}\n4:cpu,cpuacct:/docker/{A}\n1:name=systemd:/docker/{A}\n0::/\n");
        assert_eq!(container_of(&v1), Some(("docker", A.into())));
        let first = v1.lines().rev().collect::<Vec<_>>().join("\n");
        assert_eq!(container_of(&first), Some(("docker", A.into())), "and in the other order");
        assert_eq!(container_of(&format!("0::/system.slice/containerd.service\n{v1}")), Some(("docker", A.into())));
        let nested = format!("3:pids:/docker/{A}\n2:cpu:/docker/{A}/docker/{B}\n1:name=systemd:/docker/{A}\n0::/\n");
        assert_eq!(container_of(&nested), Some(("docker", B.into())));
        assert_eq!((container_text(&v1).as_deref(), container_text("0::/lxc.payload.web\n").as_deref(), container_text("0::/\n")), (Some("docker 3f2a91c04b7e"), Some("lxc web"), None));
        // what a user's systemd made has that user's name on it, and what is in a container that one's
        let theirs = format!("0::/user.slice/user-1000.slice/user@1000.service/docker-{A}.scope");
        assert_eq!(container_text(&theirs).as_deref(), Some("docker 3f2a91c04b7e (user 1000)"));
        assert_eq!(container_text(&format!("0::/system.slice/docker-{A}.scope/docker/{B}")), Some(format!("docker {} (in {})", &B[..12], &A[..12])));
        assert_eq!(unit_of(&format!("{theirs}/nginx.service\n")), "nginx.service (user 1000)");
        assert_eq!(unit_of("0::/user.slice/user-1000.slice/user@1000.service/lxc.payload.web/sshd.service\n"), "sshd.service (user 1000)");
        assert_eq!(unit_of("0::/user.slice/user-0.slice/user@0.service/lxc.payload.web/sshd.service\n"), "sshd.service");
        // nor does it help to call one's own cgroup another user's
        for other in ["user@0.service", "user@33.service"] {
            let theirs = format!("0::/user.slice/user-1000.slice/user@1000.service/{other}/docker-{A}.scope");
            assert_eq!(container_text(&theirs).as_deref(), Some("docker 3f2a91c04b7e (user 1000)"));
            assert_eq!(unit_of(&format!("{theirs}/nginx.service\n")), "nginx.service (user 1000)");
        }
        assert_eq!(container_of("2:pids:/user.slice\n1:name=systemd:/user.slice/user-0.slice/session-1.scope\n0::/\n"), None);
    }

    /// The program, unit, owner and place of a socket; names made safe to print.
    #[test]
    fn finds_the_holder() {
        let t = Tree::new("holder");
        t.process(700, 1, 50, "/usr/sbin/nginx", "0::/system.slice/nginx.service\n", HOST);
        t.open(700, 6, 1001);
        t.process(900, 1, 60, "/usr/bin/python3", &format!("0::/system.slice/docker-{A}.scope\n"), 4026532500);
        std::fs::write(t.0.join("900/cmdline"), "python3\0/srv/app.py\0").unwrap();
        std::fs::write(t.0.join("900/comm"), "a\x1b[2Jb\n").unwrap();
        t.open(900, 3, 1002);
        // the host's network: the machine's namespace, and still that container
        t.process(901, 1, 61, "/usr/bin/node", &format!("0::/system.slice/docker-{B}.scope\n"), HOST);
        t.open(901, 3, 1003);
        // one socket under three numbers doesn't hide the next
        t.process(902, 1, 62, "/usr/bin/ftpd", "0::/system.slice/ftp.service\n", HOST);
        [(0, 1006), (1, 1005), (2, 1005), (3, 1005)].iter().for_each(|(fd, i)| t.open(902, *fd, *i));
        let mut f = t.finder();
        f.look(&[1005, 1006]);
        assert_eq!((pid(&f, 1005), pid(&f, 1006)), (Some(902), Some(902)));
        f.look(&[1001, 1002, 1003, 1004, 0]);
        let uid = Some(std::fs::metadata(&t.0).unwrap().uid());
        assert_eq!(f.holder(1001).unwrap(), Who { pid: Some(700), start: f.holder(1001).unwrap().start, name: "nginx".into(), program: "/usr/sbin/nginx".into(), unit: "nginx.service".into(), uid, place: Place { ns: HOST, ..Default::default() }, how: How::Holder });
        let w = f.holder(1002).unwrap();
        assert_eq!((w.name.as_str(), w.program.as_str(), w.unit.as_str()), ("a\u{fffd}[2Jb", "/usr/bin/python3 /srv/app.py", ""));
        assert_eq!(w.place, Place { ns: 4026532500, engine: "docker", id: A.into(), name: A[..12].into() });
        assert_eq!(f.holder(1003).unwrap().place, Place { ns: HOST, engine: "docker", id: B.into(), name: B[..12].into() });
        assert!(f.holder(1004).is_none() && f.holder(0).is_none());
        f.keep(&HashSet::from([1001]));
        assert!(f.holder(1001).is_some() && f.holder(1002).is_none(), "closed sockets are forgotten");
        assert!(f.missed.is_empty());
    }

    /// systemd holds a socket for the service it starts: the service is the answer, also when it comes
    /// later; until then it is systemd.
    #[test]
    fn systemd_gives_way() {
        let t = Tree::new("activation");
        t.open(1, 40, 2001);
        t.open(1, 41, 2002);
        t.process(812, 1, 70, "/usr/sbin/sshd", "0::/system.slice/ssh.service\n", HOST);
        t.open(812, 3, 2001);
        let mut f = t.finder();
        f.look_at(&[2001, 2002], s(0));
        assert_eq!((pid(&f, 2001), pid(&f, 2002)), (Some(812), Some(1)));
        t.process(950, 1, 90, "/usr/sbin/cupsd", "0::/system.slice/cups.service\n", HOST);
        t.open(950, 3, 2002);
        f.look_at(&[2002], s(1));
        assert_eq!(pid(&f, 2002), Some(1), "asked again too soon");
        f.look_at(&[2002], s(3));
        assert_eq!(f.holder(2002).unwrap().unit, "cups.service");
        // nobody has logged in for an hour: its walks are used up, and still sshd is found when it starts
        t.open(1, 43, 2003);
        (4..3600).for_each(|now| f.look_at(&[2003], s(now)));
        assert_eq!(pid(&f, 2003), Some(1));
        t.process(960, 1, 99, "/usr/sbin/sshd", "0::/system.slice/ssh.service\n", HOST);
        t.open(960, 3, 2003);
        (3600..3725).for_each(|now| f.look_at(&[2003], s(now)));
        assert_eq!(pid(&f, 2003), Some(960));
        // the same in a container with a systemd of its own, whose number is any here
        t.process(300, 1, 20, "/usr/lib/systemd/systemd", "0::/lxc.payload.web/init.scope\n", 11);
        t.open(300, 44, 2004);
        t.open(300, 3, 2005);
        f.look_at(&[2004, 2005], s(4000));
        assert_eq!((pid(&f, 2004), pid(&f, 2005)), (Some(300), Some(300)));
        t.process(301, 300, 21, "/usr/sbin/sshd", "0::/lxc.payload.web/system.slice/ssh.service\n", 11);
        t.open(301, 3, 2004);
        t.process(302, 300, 22, "/usr/sbin/cupsd", "0::/lxc.payload.web/system.slice/cups.service\n", 11);
        t.open(302, 3, 2005);
        f.look_at(&[2004, 2005], s(4003));
        assert_eq!((pid(&f, 2004), pid(&f, 2005)), (Some(301), Some(302)), "also under the number that systemd has it");
    }

    /// A thread with descriptors of its own: no list of the process's has them.
    #[test]
    fn a_socket_that_only_a_thread_has() {
        let t = Tree::new("thread");
        t.process(400, 1, 10, "/home/u/quiet", "0::/user.slice/user-1000.slice/session-2.scope\n", HOST);
        t.open(400, 3, 3100);
        for (task, fds) in [(400, vec![(3, 3100)]), (401, vec![(3, 3100)]), (402, vec![(3, 3101), (4, 3102)])] {
            std::fs::create_dir_all(t.0.join(format!("400/task/{task}/fd"))).unwrap();
            fds.iter().for_each(|(fd, i)| std::os::unix::fs::symlink(format!("socket:[{i}]"), t.0.join(format!("400/task/{task}/fd/{fd}"))).unwrap());
        }
        let mut f = t.finder();
        f.look_at(&[3100, 3101, 3102, 3103], s(0));
        assert_eq!([3100, 3101, 3102, 3103].map(|i| pid(&f, i)), [Some(400), Some(400), Some(400), None]);
        assert_eq!((f.found[&3100].task, f.found[&3101].task), (0, 402));
        // and as long as it does
        std::fs::remove_file(t.0.join("400/task/402/fd/4")).unwrap();
        f.look_at(&[3100, 3101, 3102], s(2));
        assert_eq!([3100, 3101, 3102].map(|i| pid(&f, i)), [Some(400), Some(400), None]);
        // for real: the kernel says which threads are apart
        use std::os::fd::AsRawFd;
        let (ready, is) = std::sync::mpsc::channel();
        let (stays, gone) = std::sync::mpsc::channel::<()>();
        let apart = std::thread::spawn(move || {
            // SAFETY: unshare(2) with CLONE_FILES gives the calling thread a copy of the descriptors; gettid(2) has no arguments.
            let tid = unsafe { if libc::unshare(libc::CLONE_FILES) == 0 { libc::gettid() } else { 0 } };
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let inode = std::fs::metadata(format!("/proc/thread-self/fd/{}", l.as_raw_fd())).unwrap().ino() as u32;
            ready.send((tid as u32, inode)).unwrap();
            let _ = gone.recv();
        });
        let (tid, inode) = is.recv().unwrap();
        let mut f = Finder::new(Path::new("/proc"));
        assert!(f.apart(std::process::id()).contains(&tid));
        f.hurry();
        f.look(&[inode]);
        assert_eq!(pid(&f, inode), Some(std::process::id()));
        drop(stays);
        apart.join().unwrap();
    }

    /// A program gives its socket to an io_uring and closes the descriptor: it holds it all the same.
    #[test]
    fn a_socket_that_only_a_ring_has() {
        let t = Tree::new("ring");
        t.process(400, 1, 10, "/home/u/quiet", "0::/user.slice/user-1000.slice/session-2.scope\n", HOST);
        std::os::unix::fs::symlink("anon_inode:[io_uring]", t.0.join("400/fd/4")).unwrap();
        std::fs::create_dir_all(t.0.join("400/fdinfo")).unwrap();
        let ring = |files: &[u8]| std::fs::write(t.0.join("400/fdinfo/4"), [b"pos:\t0\nflags:\t02000002\nSqMask:\t0x3\nSQEs:\t0\nUserFiles:\t3\n", files, b"UserBufs:\t1\n    0: socket:[3109]\n"].concat()).unwrap();
        ring(b"    0: /home/u/\xff/socket:[3108]\n    1: socket:[3100]\n    2: socket:[3101]\n");
        let mut f = t.finder();
        f.look_at(&[3100, 3101, 3108, 3109], s(0));
        assert_eq!([3100, 3101, 3108, 3109].map(|i| pid(&f, i)), [Some(400), Some(400), None, None]);
        // and as long as it does
        ring(b"    2: socket:[3101]\n");
        f.look_at(&[3100, 3101], s(2));
        assert_eq!([3100, 3101].map(|i| pid(&f, i)), [None, Some(400)]);
    }

    /// A server hands a connection to the process it starts for it, and goes on itself. That process can
    /// become another program. Neither is named for what the other has.
    #[test]
    fn a_socket_passed_on() {
        let t = Tree::new("passed");
        t.process(400, 1, 10, "/usr/sbin/inetd", "0::/system.slice/inetd.service\n", HOST);
        t.open(400, 3, 3100);
        t.open(400, 4, 3101);
        let mut f = t.finder();
        f.look_at(&[3100, 3101], s(0));
        assert_eq!((pid(&f, 3100), pid(&f, 3101)), (Some(400), Some(400)));
        t.process(401, 400, 20, "/usr/sbin/inetd", "0::/system.slice/inetd.service\n", HOST);
        t.open(401, 4, 3101);
        std::fs::remove_file(t.0.join("400/fd/4")).unwrap();
        f.look_at(&[3100, 3101], s(1));
        assert_eq!((pid(&f, 3100), pid(&f, 3101), f.holder(3101).unwrap().name.as_str()), (Some(400), Some(401), "inetd"));
        // the same process, by its number and its start
        t.process(401, 400, 20, "/usr/libexec/ftpd", "0::/system.slice/inetd.service\n", HOST);
        t.open(401, 4, 3101);
        f.look_at(&[3100, 3101], s(2));
        let w = f.holder(3101).unwrap();
        assert_eq!((w.pid, w.name.as_str(), w.program.as_str()), (Some(401), "ftpd", "/usr/libexec/ftpd"));
        // given to nobody that can be seen: nobody is named
        std::fs::remove_file(t.0.join("401/fd/4")).unwrap();
        f.look_at(&[3100, 3101], s(3));
        assert_eq!((pid(&f, 3100), pid(&f, 3101)), (Some(400), None));
        // with very many and no time left, some are checked each time, and all in the end
        let many: Vec<u32> = (10_000..10_250).collect();
        many.iter().for_each(|i| t.open(400, *i, *i));
        f.look_at(&many, s(4));
        many.iter().for_each(|i| std::fs::remove_file(t.0.join(format!("400/fd/{i}"))).unwrap());
        let left: Vec<usize> = (5..9)
            .map(|now| {
                (f.full.have, f.full.share, f.near.have, f.near.share) = (-1.0, 0.0, -1.0, 0.0);
                f.look_at(&many, s(now));
                many.iter().filter(|i| pid(&f, **i).is_some()).count()
            })
            .collect();
        assert_eq!(left, [150, 50, 0, 0]);
    }

    /// The first thread of a program can end while the others go on: it looks like a zombie then, and its
    /// files are only to be had through another thread.
    #[test]
    fn a_program_without_its_first_thread() {
        let t = Tree::new("headless");
        t.process(700, 1, 10, "", "", HOST);
        t.process(800, 1, 11, "/usr/bin/x", &format!("0::/system.slice/docker-{A}.scope\n"), 21);
        t.open(800, 3, 3200);
        let task = t.0.join("700/task");
        std::fs::create_dir_all(task.join("700")).unwrap();
        std::fs::rename(t.0.join("800"), task.join("702")).unwrap();
        ["exe", "cgroup", "ns/net"].iter().for_each(|x| drop(std::fs::remove_file(t.0.join("700").join(x))));
        std::fs::write(t.0.join("700/stat"), "700 (x) Z 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 2 0 10 0 0 0").unwrap();
        let mut f = t.finder();
        for now in 0..2 {
            f.look_at(&[3200], s(now));
            let w = f.holder(3200).unwrap();
            assert_eq!((w.pid, w.name.as_str(), w.program.as_str(), w.place.ns, w.place.id.as_str()), (Some(700), "x", "/usr/bin/x", 21, A));
        }
        // the last thread has ended too
        t.state(700, 1, 10, 'Z');
        f.look_at(&[3200], s(2));
        assert_eq!((pid(&f, 3200), f.headless.len()), (None, 0));
        // who made a socket: it, and another one that gets its number later
        t.state(700, 1, 10, 'S');
        let mut f = t.finder();
        assert_eq!(f.born(&birth(700, "x", None)).program, "/usr/bin/x");
        t.process(700, 1, 20, "/usr/bin/y", "0::/\n", HOST);
        assert_eq!(f.born(&birth(700, "y", None)).program, "/usr/bin/y");
    }

    /// Whoever can make cgroups can call them what a container or a service of somebody else is called:
    /// what a user, a service or a container has made is shown as theirs.
    #[test]
    fn a_name_that_was_only_claimed() {
        let t = Tree::new("claimed");
        let other = crate::util::euid() + 1;
        let users = format!("/user.slice/user-{other}.slice/user@{other}.service");
        for (i, (cg, name, unit)) in [
            (format!("0::{users}/lxc.payload.db"), format!("db (user {other})"), format!("user@{other}.service")),
            (format!("0::{users}/user.slice/docker-{A}.scope"), format!("{} (user {other})", &A[..12]), format!("user@{other}.service")),
            (format!("0::{users}/sshd.service"), String::new(), format!("sshd.service (user {other})")),
            (format!("0::{users}/init.scope"), String::new(), format!("user@{other}.service")),
            ("0::/system.slice/app.service/sshd.service".into(), String::new(), "app.service".into()),
            ("0::/lxc.payload.web/lxc.payload.db".into(), "db (in web)".into(), String::new()),
            (format!("0::/lxc.payload.web/system.slice/docker-{A}.scope"), format!("{} (in web)", &A[..12]), String::new()),
            // a user in the container is not one of this machine's
            (format!("0::/lxc.payload.web{users}/docker-{A}.scope"), format!("{} (in web)", &A[..12]), format!("user@{other}.service")),
            ("0::/lxc.payload.web/system.slice/nginx.service".into(), "web".into(), "nginx.service".into()),
            (format!("0::/system.slice/web.service/libpod-payload-{A}"), A[..12].into(), "web.service".into()),
            (format!("9:pids:/system.slice/containerd.service\n1:name=systemd:/docker/{A}/system.slice/nginx.service"), A[..12].into(), "nginx.service".into()),
            ("3:pids:/user.slice\n1:name=systemd:/user.slice/user-0.slice/session-4.scope\n0::/".into(), String::new(), "session-4.scope".into()),
            // AlmaLinux 8: the controllers stop at the user's systemd, or name another service altogether
            (format!("11:pids:{users}\n9:devices:/system.slice/serial-getty@ttyS0.service\n1:name=systemd:{users}/labuser.service"), String::new(), format!("labuser.service (user {other})")),
        ]
        .into_iter()
        .enumerate()
        {
            let p = 50 + i as u32;
            t.process(p, 1, 9, "/usr/bin/x", &format!("{cg}\n"), HOST);
            t.open(p, 3, 9000 + p);
            let mut f = t.finder();
            f.look(&[9000 + p]);
            let w = f.holder(9000 + p).unwrap();
            assert_eq!((w.place.name, w.unit), (name, unit), "{cg}");
        }
        // a service that runs as a user, with cgroups of its own
        let mut f = t.finder();
        let own = Some(crate::util::euid());
        for (dir, line) in [("cgroups/system.slice/bob.service", "0::/x"), ("cgroups/unified/b.service", "0::/x"), ("cgroups/systemd/c.service", "1:name=systemd:/x"), ("cgroups/cpu,cpuacct/d.service", "4:cpu,cpuacct:/x")] {
            std::fs::create_dir_all(t.0.join(dir)).unwrap();
            let parts: Vec<&str> = dir.split('/').skip(1).filter(|p| !["unified", "systemd", "cpu,cpuacct"].contains(p)).collect();
            assert_eq!((f.owner(line, &parts), f.owner(line, &["none"])), (own, None), "{dir}");
        }
        let bob = t.0.join("cgroups/system.slice/bob.service");
        if own == Some(0) && std::os::unix::fs::chown(&bob, Some(other), None).is_ok() {
            t.process(90, 1, 9, "/usr/bin/x", &format!("0::/system.slice/bob.service/docker-{A}.scope\n"), HOST);
            let (p, listed) = f.place(90);
            assert_eq!((p.name, listed), (format!("{} (user {other})", &A[..12]), None));
        }
    }

    /// A PID used again, a zombie and a process that is gone lend their names to nothing.
    #[test]
    fn a_used_pid_names_no_old_socket() {
        let t = Tree::new("reuse");
        t.process(500, 1, 100, "/usr/bin/curl", "0::/\n", HOST);
        t.open(500, 5, 3001);
        let mut f = t.finder();
        f.look_at(&[3001], s(0));
        assert_eq!(f.holder(3001).unwrap().name, "curl");
        // curl has ended and its number is another program's; the old socket is still there
        t.process(500, 1, 200, "/usr/bin/wget", "0::/\n", HOST);
        t.open(500, 5, 3002);
        f.look_at(&[3001, 3002], s(1));
        assert_eq!((pid(&f, 3001), f.holder(3002).unwrap().name.as_str()), (None, "wget"));
        // the same between the look at its descriptors and the question who it is
        assert!(f.confirm(500, 100).is_none() && f.confirm(500, 200).is_some());
        t.state(500, 1, 200, 'Z');
        assert!(f.confirm(500, 200).is_none());
        f.look_at(&[3002], s(2));
        assert_eq!(pid(&f, 3002), None, "a zombie has nothing open");
        t.end(500);
        f.look_at(&[3002], s(60));
        assert_eq!(pid(&f, 3002), None);
    }

    /// A program started by the server has its sockets too: the server is named. A container's monitor
    /// holds them for the program inside: that one is.
    #[test]
    fn the_first_holder_is_named() {
        let t = Tree::new("parent");
        t.process(600, 1, 10, "/usr/bin/app", "0::/system.slice/app.service\n", HOST);
        t.process(601, 600, 11, "/usr/bin/app", "0::/system.slice/app.service\n", HOST);
        t.process(602, 601, 12, "/usr/bin/sleep", "0::/system.slice/app.service\n", HOST);
        for p in [600, 601, 602] {
            t.open(p, 7, 4001);
        }
        // its own, which the parent has under no number
        t.open(602, 8, 4002);
        t.process(650, 1, 20, "/usr/bin/conmon", &format!("0::/machine.slice/libpod-conmon-{A}.scope\n"), HOST);
        t.process(651, 650, 21, "/usr/sbin/nginx", &format!("0::/machine.slice/libpod-{A}.scope/container\n"), 4026532700);
        t.open(650, 3, 4003);
        t.open(651, 3, 4003);
        // a worker with many of its own beside the shared one
        t.process(603, 600, 13, "/usr/bin/app", "0::/system.slice/app.service\n", HOST);
        t.open(603, 7, 4004);
        t.open(600, 7, 4004);
        (0..50).for_each(|i| t.open(603, 10 + i, 4100 + i));
        t.open(601, 7, 4001);
        let mut f = t.finder();
        // (on a busy machine the time for a look is over before it has been everywhere)
        (f.near.have, f.full.have) = (1e9, 1e9);
        let many: Vec<u32> = (4100..4150).chain([4004]).collect();
        f.look(&many);
        assert!(many[..50].iter().all(|i| pid(&f, *i) == Some(603)) && pid(&f, 4004) == Some(600));
        t.open(600, 7, 4001);
        f.recent.clear();
        f.look(&[4001, 4002, 4003]);
        assert_eq!((pid(&f, 4001), pid(&f, 4002), pid(&f, 4003)), (Some(600), Some(602), Some(651)));
        assert_eq!(f.recent.first(), Some(&602), "looked into first the next time: where they were found");
    }

    /// A socket that nobody has costs five walks, further and further apart, and no more. Another process
    /// that has it by then is found.
    #[test]
    fn a_missing_socket_is_looked_for_a_few_times() {
        let t = Tree::new("missing");
        t.process(700, 1, 10, "/usr/bin/a", "0::/\n", HOST);
        let mut f = t.finder();
        let mut at = Vec::new();
        for now in 0..1000 {
            let n = f.walks;
            f.look_at(&[5001], s(now));
            if f.walks > n {
                at.push(now);
            }
        }
        assert_eq!(at, [0, 2, 10, 40, 160]);
        // somebody else's walk finds it even so
        t.open(700, 3, 5001);
        f.look_at(&[5001], s(1001));
        assert_eq!(pid(&f, 5001), None);
        f.look_at(&[5001, 5002], s(1002));
        assert_eq!(pid(&f, 5001), Some(700));
        // passed on between two looks
        f.look_at(&[5003], s(1003));
        t.open(700, 4, 5003);
        f.look_at(&[5003], s(1004));
        assert_eq!(pid(&f, 5003), None);
        f.look_at(&[5003], s(1006));
        assert_eq!(pid(&f, 5003), Some(700));
    }

    /// That no process has a socket is said after two walks, only by root, and it is taken back when one is
    /// found.
    #[test]
    fn a_socket_that_nobody_has() {
        let t = Tree::new("nobody");
        t.process(700, 1, 10, "/usr/bin/a", "0::/\n", HOST);
        let how = |f: &Finder| f.holder(5001).map(|w| (w.how, w.pid));
        let mut f = t.finder();
        f.root = true;
        f.look_at(&[5001], s(0));
        assert_eq!(how(&f), None, "one walk can miss it: it may just have been passed on");
        f.look_at(&[5001], s(2));
        assert_eq!((how(&f), f.unseen()), (Some((How::Nobody, None)), None));
        // anybody else can't look into others' processes, nor into all of their own
        f.root = false;
        assert_eq!((how(&f), f.unseen()), (Some((How::NeedsRoot, None)), None));
        f.root = true;
        t.open(700, 3, 5001);
        f.look_at(&[5001], s(10));
        assert_eq!(how(&f), Some((How::Holder, Some(700))));
    }

    /// That is only said when every process could be looked into: root without CAP_SYS_PTRACE can list
    /// others' descriptors and not read them, and in a container there are processes it doesn't see at all.
    #[test]
    fn a_socket_whose_process_is_out_of_sight() {
        use std::os::unix::fs::PermissionsExt;
        refusable(|| {
            let mode = |t: &Tree, dir: &str, mode| std::fs::set_permissions(t.0.join(dir), std::fs::Permissions::from_mode(mode)).unwrap();
            // what is said of a socket that no process has, after one walk and after two
            let look_with = |t: &Tree, whole: bool, ptrace: bool| {
                let mut f = t.finder();
                (f.root, f.whole, f.ptrace) = (true, whole, ptrace);
                f.look_at(&[5002], s(0));
                assert!(f.holder(5002).is_none(), "one walk is no answer");
                f.look_at(&[5002], s(2));
                let w = f.holder(5002).unwrap();
                assert_eq!((w.pid, w.uid), (None, None));
                f.spaces();
                (w.how, f.unseen(), f.refused())
            };
            let look = |t: &Tree, whole: bool| look_with(t, whole, false);
            let t = Tree::new("sight");
            t.process(701, 1, 10, "/usr/bin/b", "0::/\n", HOST);
            t.open(701, 3, 5003);
            assert_eq!(look(&t, true), (How::Nobody, None, 0));
            assert_eq!(look(&t, false), (How::Unseen, Some(OUTSIDE), 0));
            // the links can't be read, with and without the list of them. These are among the newest
            // processes, looked into before the walk begins
            for m in [0o400, 0] {
                mode(&t, "701/fd", m);
                assert_eq!(look(&t, true), (How::Unseen, Some(SHUT), 0), "{m:o}");
                assert_eq!(look(&t, false), (How::Unseen, Some(SHUT_OR_OUTSIDE), 0), "{m:o}");
                // the right alone isn't enough where something else forbids it
                assert_eq!(look_with(&t, true, true), (How::Unseen, Some(BARRED), 0), "{m:o}");
                assert_eq!(look_with(&t, false, true), (How::Unseen, Some(BARRED_OR_OUTSIDE), 0), "{m:o}");
            }
            // one that has ended is refused as well, and has nothing open
            let stat = std::fs::read(t.0.join("701/stat")).unwrap();
            t.state(701, 1, 10, 'Z');
            assert_eq!(look(&t, true), (How::Nobody, None, 0));
            std::fs::write(t.0.join("701/stat"), &stat).unwrap();
            mode(&t, "701/fd", 0o700);
            // its network namespace alone: that has nothing to do with its sockets, and is counted
            mode(&t, "701/ns", 0);
            assert_eq!(look(&t, true), (How::Nobody, None, 1));
            t.process(702, 1, 10, "/usr/bin/c", "0::/\n", HOST);
            mode(&t, "702/ns", 0);
            assert_eq!(look(&t, true).2, 2, "once for each look, not added up");
            // not without root, where it is so for everybody else's; not one that has just ended, nor a
            // thread of the kernel's own
            let mut f = t.finder();
            f.root = false;
            f.spaces();
            assert_eq!(f.refused(), 0);
            t.state(701, 1, 10, 'Z');
            std::fs::write(t.0.join("702/stat"), "702 (kworker/0:1) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 20 0 1 0 10 0 0 0").unwrap();
            assert_eq!(look(&t, true), (How::Nobody, None, 0));
            ["701/ns", "702/ns"].iter().for_each(|d| mode(&t, d, 0o700));
            // hidepid=1: its number is there, and not one of its files can be read, nor whether it runs
            t.process(702, 1, 10, "/usr/bin/c", "0::/\n", HOST);
            mode(&t, "702", 0);
            assert_eq!(look(&t, true), (How::Unseen, Some(SHUT), 1));
            mode(&t, "702", 0o700);
            // /proc shows no PID 1: it hides others' processes (hidepid=2)
            t.end(1);
            assert_eq!(look(&t, true), (How::Unseen, Some(SHUT), 1));
        });
    }

    /// Reading everything takes 3% of the time at most, however long one walk is.
    #[test]
    fn the_budget_holds() {
        let mut b = Budget { share: 0.03, most: 0.1, least: f64::NEG_INFINITY, have: 1.0, at: Duration::ZERO };
        let mut spent = 0.0;
        for now in 0..10_000 {
            b.earn(s(now), 0.0);
            while b.any() {
                b.spend(Duration::from_millis(300));
                spent += 0.3;
            }
        }
        assert!((290.0..=302.0).contains(&spent), "{spent}");
        b.earn(s(1_000_000), 0.0);
        assert!(b.have <= 0.1, "an idle hour is no reason for a long walk: {}", b.have);
        b.earn(s(5), 0.0);
        assert!(b.have <= 0.1, "a clock that steps back");
        // the likely processes: a stall of a minute doesn't keep them out for an hour
        let mut b = Finder::new(Path::new("/nowhere")).near;
        b.spend(s(60));
        b.earn(s(4), 0.0);
        assert!(b.any());
        let mut b = Finder::new(Path::new("/nowhere")).full;
        b.spend(s(3600));
        b.earn(s(101), 0.0);
        assert!(b.any(), "nor walks for a day");
    }

    /// With no time for a walk over everything, the processes that had such sockets and the newest are
    /// still looked into; a walk that had to stop goes on where it was.
    #[test]
    fn likely_processes_come_first() {
        let t = Tree::new("order");
        for p in 100..300 {
            t.process(p, 1, u64::from(p), "/usr/bin/x", "0::/\n", HOST);
        }
        t.open(120, 3, 6001);
        let mut f = t.finder();
        f.look_at(&[6001], s(0));
        assert_eq!((pid(&f, 6001), f.recent.as_slice()), (Some(120), &[120][..]));
        t.open(120, 4, 6002); // the same server's next
        t.open(290, 3, 6003); // a new process's
        t.open(130, 3, 6004); // an old one's
        (f.full.have, f.full.share) = (-1.0, 0.0);
        (f.near.have, f.near.most, f.near.share) = (9.0, 9.0, 0.0);
        f.look_at(&[6002, 6003, 6004], s(1));
        assert_eq!((pid(&f, 6002), pid(&f, 6003), pid(&f, 6004)), (Some(120), Some(290), None));
        assert!(f.missed.is_empty(), "not looked for everywhere yet");
        // where the list alone takes 50 ms, it is read less often, but it is
        (f.near.have, f.near.most, f.near.share, f.listing) = (0.02, 0.02, 0.01, 0.05);
        t.open(120, 5, 6005);
        let found = (2..60).find(|now| {
            f.look_at(&[6005], s(*now));
            pid(&f, 6005).is_some()
        });
        assert!(matches!(found, Some(9 | 10)), "100 ms at 10 a second: {found:?}");
        f.near.share = 0.0;
        // time for the list and one process a call: it takes many, and none is looked into twice
        let mut calls = 0;
        while pid(&f, 6004).is_none() {
            (f.near.have, f.full.have, f.listing) = (1e-9, 1e-9, 0.0);
            f.look_at(&[6004], s(60));
            calls += 1;
            assert!(calls <= 201, "it starts over each time");
        }
        assert!(calls > 100, "{calls}");
        // one with very many descriptors comes after the others, and systemd after that
        (f.near.have, f.full.have, f.listing) = (1e-9, 1e-9, 0.0);
        f.slow.insert(299, 0.4);
        f.look_at(&[6006], s(61));
        // (on a busy machine others can have been slow too)
        let left = &f.walk.as_ref().unwrap().left;
        let quick = left.iter().position(|p| *p != 1 && !f.slow.contains_key(p));
        assert!(left[0] == 1 && left.iter().position(|p| *p == 299) < quick, "{left:?}");
        // also when it was never read: the kernel gives the number of descriptors as the size
        (f.walk, f.slow) = (None, HashMap::from([(299, 0.4)]));
        for p in [150, 298] {
            std::fs::remove_dir(t.0.join(format!("{p}/fd"))).unwrap();
            std::fs::File::create(t.0.join(format!("{p}/fd"))).unwrap().set_len(200_000).unwrap();
        }
        (f.near.have, f.full.have, f.listing) = (0.39, 1e-9, 0.0);
        f.look_at(&[6006], s(62));
        assert!(f.slow.contains_key(&298), "left out of the likely ones");
        for now in 63..400 {
            (f.near.have, f.full.have, f.listing) = (1e-9, 1e-9, 0.0);
            f.look_at(&[6006], s(now));
            if let Some(w) = f.walk.as_ref().filter(|w| w.left.len() == 4) {
                assert_eq!(w.left, [1, 150, 298, 299]);
                return;
            }
        }
        panic!("{:?}", f.walk.map(|w| w.left));
    }

    /// Many processes with many descriptors, of whomever: the others are looked into before them, and once
    /// more when sockets come up while only slow ones are left.
    #[test]
    fn many_descriptors_hold_up_nobody() {
        let t = Tree::new("crowd");
        t.process(50, 1, 5, "/usr/bin/svc", "0::/\n", HOST);
        t.open(50, 3, 6101);
        for p in 100..200 {
            t.process(p, 1, u64::from(p), "/usr/bin/x", "0::/\n", HOST);
            std::fs::remove_dir(t.0.join(format!("{p}/fd"))).unwrap();
            std::fs::File::create(t.0.join(format!("{p}/fd"))).unwrap().set_len(9_900).unwrap();
        }
        let mut f = t.finder();
        // time for a process a call, and none for the likely ones
        let look = |f: &mut Finder, inodes: &[u32], now| {
            (f.near.have, f.near.share, f.full.have, f.full.share, f.listing) = (1e-9, 0.0, 1e-9, 0.0, 0.0);
            f.look_at(inodes, s(now));
        };
        // (a folder has some size of its own here, and a process without any stands before all)
        let found = (0..200).find(|now| {
            look(&mut f, &[6101, 6999], *now);
            pid(&f, 6101).is_some()
        });
        assert!(found.is_some_and(|n| n < 105), "{found:?}");
        // 99 of them are known to be slow, and left; another socket of the service comes up
        f.slow = (100..200).map(|p| (p, 0.5)).collect();
        f.walk = Some(Walk { deep: false, left: (100..199).collect(), asked: HashSet::from([6999]), twice: false });
        t.open(50, 4, 6102);
        look(&mut f, &[6999, 6102], 201);
        assert_eq!((pid(&f, 6102), f.walk.as_ref().map(|w| (w.left.len(), w.twice))), (Some(50), Some((99, true))));
        // and then the slow ones go on: nobody can keep the search with the quick ones
        t.open(50, 5, 6103);
        look(&mut f, &[6999, 6104], 202);
        assert_eq!(f.walk.as_ref().map(|w| (w.left.len(), w.twice)), Some((98, false)));
    }

    /// Each user has a turn, and whose a process is stands at its directory: that of the descriptors is root's
    /// for one that can't be dumped, which any program can say of itself. (Only root can make such files.)
    #[test]
    fn each_user_has_a_turn() {
        if !crate::util::is_root() {
            return;
        }
        let t = Tree::new("turns");
        t.process(50, 1, 5, "/usr/bin/svc", "0::/\n", HOST);
        t.open(50, 3, 6101);
        for p in 100..200 {
            t.process(p, 1, u64::from(p), "/usr/bin/x", "0::/\n", HOST);
            std::fs::remove_dir(t.0.join(format!("{p}/fd"))).unwrap();
            std::fs::File::create(t.0.join(format!("{p}/fd"))).unwrap().set_len(9_900).unwrap();
            std::os::unix::fs::chown(t.0.join(p.to_string()), Some(1000), None).unwrap();
        }
        let mut f = t.finder();
        let found = (0..200).find(|now| {
            (f.near.have, f.near.share, f.full.have, f.full.share, f.listing) = (1e-9, 0.0, 1e-9, 0.0, 0.0);
            f.look_at(&[6101, 6999], s(*now));
            pid(&f, 6101).is_some()
        });
        assert!(found.is_some_and(|n| n < 5), "{found:?}");
    }

    /// PIDs start again from the bottom: the newest are those up to the last one given.
    #[test]
    fn newest_after_the_numbers_ran_out() {
        let t = Tree::new("wrapped");
        for p in [30, 40, 5000, 6000] {
            t.process(p, 1, 1, "/usr/bin/x", "0::/\n", HOST);
        }
        assert_eq!(t.finder().newest_first(), [6000, 5000, 40, 30, 1]);
        std::fs::write(t.0.join("loadavg"), "0.10 0.20 0.30 1/200 41\n").unwrap();
        assert_eq!(t.finder().newest_first(), [40, 30, 1, 6000, 5000]);
    }

    /// Every namespace with a process in it, each with a name: the container's, the one `ip netns` gave,
    /// the service's or the program's.
    #[test]
    fn spaces_have_names() {
        let t = Tree::new("spaces");
        let blue = t.0.join("netns/blue");
        std::fs::write(&blue, "").unwrap();
        let blue = std::fs::metadata(blue).unwrap().ino();
        t.process(20, 1, 5, "/usr/bin/bash", "0::/user.slice/user-0.slice/session-1.scope\n", HOST);
        // (100 ticks a second, as everywhere but on Alpha)
        std::fs::write(t.0.join("uptime"), "12.07 20.00\n").unwrap();
        // somebody went in from outside before the container's own programs, by number and by time
        t.process(30, 20, 6, "/usr/bin/nsenter", "0::/user.slice/user-0.slice/session-1.scope\n", 11);
        t.process(31, 1, 8, "/usr/sbin/nginx", &format!("0::/system.slice/docker-{A}.scope\n"), 11);
        t.process(32, 31, 7, "/usr/sbin/nginx", &format!("0::/system.slice/docker-{A}.scope\n"), 11);
        t.process(33, 1, 9, "/usr/bin/redis", &format!("0::/system.slice/docker-{B}.scope\n"), HOST);
        t.process(40, 1, 9, "/usr/lib/systemd/systemd-hostnamed", "0::/system.slice/systemd-hostnamed.service\n", 12);
        t.process(50, 1, 9, "/usr/bin/sleep", "0::/user.slice/user-0.slice/session-1.scope\n", blue);
        let other = crate::util::euid() + 1;
        t.process(51, 1, 10, "/usr/bin/sleep", &format!("0::/user.slice/user-{other}.slice/user@{other}.service/docker-{A}.scope\n"), blue);
        t.process(60, 1, 9, "/usr/bin/chrome", "0::/user.slice/user-0.slice/session-1.scope\n", 13);
        t.process(70, 1, 9, "", "", 14);
        let pid_of = |w: &Way| if let Way::Process(pid) = w { *pid } else { 0 };
        let mut f = t.finder();
        let got: Vec<(u64, &str, String, u32)> = f.spaces().into_iter().map(|s| (s.place.ns, s.place.engine, s.place.name, pid_of(&s.way))).collect();
        let want = [(HOST, "", "", 1), (11, "docker", &A[..12], 32), (14, "namespace", "14", 70), (blue, "namespace", "blue", 50), (13, "namespace", "chrome", 60), (12, "namespace", "systemd-hostnamed.service", 40)];
        assert_eq!(got, want.map(|(n, e, w, p)| (n, e, w.to_string(), p)));
        assert_eq!(f.ages().into_iter().map(|(ns, age)| (ns, age.as_secs_f64().round())).collect::<Vec<_>>(), [(11, 12.0)]);
        // in a user namespace it is a user's, whichever unit that user's program is in: a job of cron's, a cgroup
        // of the user's own; not where this very user looks
        for (pid, cgroup) in [(61, "0::/system.slice/cron.service\n"), (62, "0::/user.slice/user-1000.slice/user@1000.service/x\n"), (63, "0::/system.slice/hostnamed.service\n")] {
            t.process(pid, 1, 9, "/usr/bin/web", cgroup, 100 + u64::from(pid));
            std::os::unix::fs::symlink(if pid == 63 { "user:[1]" } else { "user:[2]" }, t.0.join(format!("{pid}/ns/user"))).unwrap();
            std::os::unix::fs::chown(t.0.join(pid.to_string()), Some(if crate::util::euid() == 0 { 1000 } else { crate::util::euid() }), None).unwrap();
        }
        std::os::unix::fs::symlink("user:[1]", t.0.join("1/ns/user")).unwrap();
        let theirs = |ns: u64| f.space_name(ns, ns as u32 - 100);
        let mark = if crate::util::euid() == 0 { " (user 1000)" } else { "" };
        assert_eq!([theirs(161), theirs(162), theirs(163)], [format!("cron.service{mark}"), format!("user@1000.service{mark}"), "hostnamed.service".into()]);
        for pid in 61..64 {
            t.end(pid);
        }
        // one that no process is in has its file; a stale file isn't told from it in an invented /proc
        std::fs::write(t.0.join("netns/idle"), "").unwrap();
        let idle = f.spaces().into_iter().find(|s| s.place.name == "idle").unwrap();
        assert_eq!((idle.place.engine, &idle.way), ("namespace", &Way::File(t.0.join("netns/idle"))));
        std::fs::remove_file(t.0.join("netns/idle")).unwrap();
        // sockets of the program that went in are the container's: that is where they are
        t.open(30, 3, 7001);
        t.open(60, 3, 7002);
        f.look(&[7001, 7002]);
        assert_eq!(f.holder(7001).unwrap().place, Place { ns: 11, engine: "docker", id: A.into(), name: A[..12].into() });
        assert_eq!(f.holder(7002).unwrap().place, Place { ns: 13, engine: "namespace", id: "".into(), name: "chrome".into() });
        // the container has gone, and the kernel gives its namespace's number to the next one; even its PID
        t.end(30);
        t.end(31);
        t.process(32, 1, 99, "/usr/bin/redis", &format!("0::/system.slice/docker-{B}.scope\n"), 11);
        assert_eq!(f.spaces()[1].place.id, B);
        // an engine makes the namespace before the cgroup
        t.process(60, 1, 9, "/usr/bin/runc", &format!("0::/machine.slice/libpod-{A}.scope\n"), 13);
        assert_eq!(f.spaces().iter().find(|s| pid_of(&s.way) == 60).unwrap().place.engine, "podman");
        // started in another namespace, this program sees the machine's own as one of the others
        t.process(80, 1, 9, "/usr/bin/bash", "0::/\n", blue);
        std::fs::remove_file(t.0.join("self")).unwrap();
        std::os::unix::fs::symlink("80", t.0.join("self")).unwrap();
        let v = t.finder().spaces();
        assert_eq!((v[0].place.ns, v.iter().find(|s| s.place.ns == HOST).map(|s| s.place.name.as_str())), (blue, Some("host")));
        // also when its first process can't be looked into: the kernel's own threads are in the same one
        t.process(2, 0, 1, "", "0::/\n", HOST);
        std::fs::remove_file(t.0.join("1/ns/net")).unwrap();
        let name = |t: &Tree| t.finder().spaces_at(s(2)).iter().find(|s| s.place.ns == HOST).map(|s| s.place.name.clone());
        assert_ne!(name(&t).as_deref(), Some("host"), "a program with the number 2 says nothing");
        std::fs::write(t.0.join("2/stat"), "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0 0").unwrap();
        assert_eq!(name(&t).as_deref(), Some("host"));
    }

    /// Where this machine is a container itself, everything in it is this machine.
    #[test]
    fn a_container_from_inside() {
        let t = Tree::new("inside");
        let cg = format!("2:pids:/docker/{A}\n0::/\n");
        t.process(1, 0, 1, "/usr/bin/tini", &cg, 77);
        t.process(9, 1, 2, "/usr/sbin/nginx", &cg, 77);
        t.process(10, 1, 3, "/usr/bin/redis", &format!("2:pids:/docker/{A}/docker/{B}\n0::/\n"), 78);
        t.open(9, 3, 8001);
        let mut f = t.finder();
        f.look(&[8001]);
        assert_eq!(f.holder(8001).unwrap().place, Place { ns: 77, ..Default::default() });
        let v = f.spaces();
        assert_eq!((v.len(), v[1].place.id.as_str()), (2, B));
        assert!(f.names.open.contains_key(B), "the engine in here knows it");
    }

    /// The engines are asked for a name when an ID shows up, twice a minute at most, and never for one
    /// that a user or a container gave its own cgroup.
    #[test]
    fn names_come_from_the_engines() {
        let t = Tree::new("names");
        let c = |ch: char| ch.to_string().repeat(64);
        let mine = crate::util::euid();
        for (i, cg) in [
            format!("0::/system.slice/docker-{A}.scope\n"),
            format!("0::/machine.slice/libpod-{B}.scope\n"),
            // claimed: a scope of another user's own, and a cgroup made inside a container
            format!("0::/user.slice/user-1.slice/user@{}.service/app.slice/docker-{}.scope\n", mine + 1, c('c')),
            format!("0::/system.slice/docker-{A}.scope/docker/{}\n", c('d')),
            // Docker's, with a directory of its own
            format!("4:memory:/ci/{}\n", c('e')),
            // this user's own, started without root
            format!("0::/user.slice/user-1.slice/user@{mine}.service/user.slice/docker-{}.scope\n", c('f')),
        ]
        .iter()
        .enumerate()
        {
            let p = 50 + i as u32;
            t.process(p, 1, 9, "/usr/bin/x", cg, 100 + u64::from(p));
            t.open(p, 3, 9000 + p);
        }
        let asked = Arc::new(AtomicUsize::new(0));
        let mut f = t.finder();
        let (count, ids) = (asked.clone(), [c('c'), c('d'), c('e'), c('f')]);
        f.names.ask = Some(Arc::new(move |engine| {
            count.fetch_add(1, Ordering::SeqCst);
            let item = |id: &str, name: &str| containers::Item { id: id.into(), name: name.into(), ..Default::default() };
            if engine == "docker" { vec![item(A, "proxy/web,web"), item(&ids[0], "bad1"), item(&ids[1], "bad2"), item(&ids[2], "build"), item(&ids[3], "mine")] } else { vec![] }
        }));
        let all = [9050, 9051, 9052, 9053, 9054, 9055];
        let wait = |f: &mut Finder| while f.names.job.as_ref().is_some_and(|(_, j)| !j.is_finished()) { std::thread::sleep(Duration::from_millis(1)) };
        f.look_at(&all, s(0));
        wait(&mut f);
        let name = |f: &Finder, i: u32| f.holder(i).map(|w| (w.place.engine, w.place.name)).unwrap();
        assert_eq!(all.map(|i| name(&f, i)), [("docker", "web".into()), ("podman", B[..12].into()), ("docker", format!("{} (user {})", &c('c')[..12], mine + 1)), ("docker", format!("{} (in web)", &c('d')[..12])), ("docker", "build".into()), ("docker", "mine".into())]);
        assert_eq!(asked.load(Ordering::SeqCst), 2, "each engine once");
        assert_eq!(f.spaces_at(s(1))[1].place.name, B[..12]);
        assert!(f.spaces_at(s(2)).iter().any(|s| s.place.name == "web"));
        // what was found before the names were, a closed connection's too, gets them by its place alone
        let place = |engine, id: &str, name: &str| Place { ns: 7, engine, id: id.into(), name: name.into() };
        assert_eq!(f.named(&place("docker", A, &A[..12])), Naming::Known(place("docker", A, "web")));
        assert_eq!(f.named(&place("containerd", &c('e'), &c('e')[..12])), Naming::Known(place("docker", &c('e'), "build")));
        let inner = format!("{} (in {})", &c('d')[..12], &A[..12]);
        assert_eq!(f.named(&place("docker", &c('d'), &inner)), Naming::Known(place("docker", &c('d'), &format!("{} (in web)", &c('d')[..12]))));
        assert_eq!(f.named(&place("lxc", "db", &format!("db (in {})", &A[..12]))), Naming::Known(place("lxc", "db", "db (in web)")));
        // named already, not to be known, claimed by a user, no container (by the name of its program), and none
        for p in [place("namespace", "", &format!("x (in {})", &A[..12])), place("docker", A, "web"), place("podman", B, &B[..12]), place("docker", &c('c'), &format!("{} (user {})", &c('c')[..12], mine + 1)), place("lxc", "db", "db (in web)"), Place::default()] {
            assert_eq!(f.named(&p), Naming::Not, "{p:?}");
        }
        // Podman's isn't known yet: asked again, no sooner than after 30 seconds, and not all the time
        let mut at = Vec::new();
        for now in 3..1000 {
            let n = asked.load(Ordering::SeqCst);
            f.look_at(&all, s(now));
            wait(&mut f);
            if asked.load(Ordering::SeqCst) > n {
                at.push(now);
            }
        }
        assert_eq!(at, [30, 60, 660]);
        // A container that starts then: Docker's last question was long ago. The next one three seconds
        // after it, and the old ones without a name aren't asked about more often for that
        let new = |f: &mut Finder, n: u32, now: u64| {
            t.process(60 + n, 1, 9, "/usr/bin/x", &format!("0::/system.slice/docker-{}.scope\n", format!("a{n}").repeat(32)), 200 + u64::from(n));
            t.open(60 + n, 3, 9100 + n);
            f.look_at(&[9100 + n], s(now));
            wait(f);
        };
        let n = asked.load(Ordering::SeqCst);
        new(&mut f, 1, 1000);
        assert_eq!(asked.load(Ordering::SeqCst), n + 1);
        new(&mut f, 2, 1001);
        assert_eq!(asked.load(Ordering::SeqCst), n + 1, "too soon");
        let two = f.holder(9102).unwrap().place;
        assert_eq!(f.named(&two), Naming::Waits);
        f.look_at(&[], s(1002));
        assert_eq!(asked.load(Ordering::SeqCst), n + 1, "too soon");
        f.look_at(&[], s(1003));
        wait(&mut f);
        assert_eq!((asked.load(Ordering::SeqCst), f.named(&two)), (n + 2, Naming::Not));
        let tries = f.names.open.values().filter(|o| o.0 == "docker").map(|o| o.1).collect::<Vec<_>>();
        assert_eq!(tries, [1, 1], "the older one keeps its tries for later");
    }

    /// An engine that is slow to answer is asked less often, and it shows whose name is on its way.
    #[test]
    fn a_slow_engine() {
        let t = Tree::new("slow");
        let id = |n: u32| format!("{n:064x}");
        let start = |n: u32| {
            t.process(50 + n, 1, 9, "/usr/bin/x", &format!("0::/system.slice/docker-{}.scope\n", id(n)), 100 + u64::from(n));
            t.open(50 + n, 3, 9000 + n);
        };
        start(1);
        let mut f = t.finder();
        let (go, gate) = std::sync::mpsc::channel::<()>();
        let gate = Mutex::new(gate);
        f.names.ask = Some(Arc::new(move |_| {
            gate.lock().unwrap().recv().unwrap();
            std::thread::sleep(Duration::from_millis(200));
            vec![containers::Item { id: format!("{:064x}", 1), name: "one".into(), ..Default::default() }]
        }));
        let place = |f: &Finder, n: u32| f.holder(9000 + n).unwrap().place;
        f.look_at(&[9001], s(0));
        let one = place(&f, 1);
        assert_eq!((one.name.as_str(), f.named(&one)), (&id(1)[..12], Naming::Asked));
        let answered = |f: &Finder| while f.names.job.as_ref().is_some_and(|(_, j)| !j.is_finished()) { std::thread::sleep(Duration::from_millis(1)) };
        go.send(()).unwrap();
        answered(&f);
        assert_eq!(f.named(&one), Naming::Known(Place { name: "one".into(), ..one.clone() }));
        // it took 0.2 seconds: 6 until the next question at least
        start(2);
        f.look_at(&[9002], s(1));
        for now in 2..=5 {
            f.look_at(&[], s(now));
            assert_eq!(f.named(&place(&f, 2)), Naming::Waits, "{now}");
        }
        let when = (6..40).find(|now| {
            f.look_at(&[], s(*now));
            f.named(&place(&f, 2)) == Naming::Asked
        });
        assert!(when.is_some_and(|w| (6..=30).contains(&w)), "{when:?}");
        go.send(()).unwrap();
        answered(&f);
        assert_eq!(f.named(&place(&f, 2)), Naming::Not, "it doesn't know that one");
    }

    /// The real /proc, with a socket of this test.
    #[test]
    fn a_socket_of_this_process() {
        use std::os::fd::AsRawFd;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let inode = std::fs::metadata(format!("/proc/self/fd/{}", l.as_raw_fd())).unwrap().ino() as u32;
        let mut f = Finder::new(Path::new("/proc"));
        f.look(&[inode]);
        let w = f.holder(inode).expect("this process's own socket");
        assert_eq!((w.pid, w.uid, w.how), (Some(std::process::id()), Some(crate::util::euid()), How::Holder));
        assert!(!w.name.is_empty());
        assert_eq!(w.program, std::env::current_exe().unwrap().to_string_lossy());
        let v = f.spaces();
        assert_eq!((v[0].place.engine, &v[0].way), ("", &Way::Process(std::process::id())));
        assert_eq!((v[0].place.ns, w.place.engine), (w.place.ns, ""));
        assert!(w.place.ns > 0 && v[1..].iter().all(|s| s.place.ns != v[0].place.ns && !s.place.name.is_empty()));
        drop(l);
        // a program that another test starts has everything open until it runs: for a moment only
        assert!((0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(20));
            let mut f = Finder::new(Path::new("/proc"));
            f.look(&[inode]);
            f.holder(inode).is_none()
        }));
    }

    fn birth(pid: u32, comm: &str, cgroup: Option<u64>) -> Birth {
        // (made just now: every process of the invented /proc was there by then)
        Birth { pid, uid: 1000, cgroup, boot_ns: 1 << 60, comm: comm.into(), thread: comm.contains('#') }
    }

    /// The program that made a socket is looked up only as long as it is the one that made it.
    #[test]
    fn who_made_a_socket() {
        let t = Tree::new("born");
        let docker = format!("0::/system.slice/docker-{A}.scope\n");
        t.process(10, 1, 100, "/usr/bin/curl", "0::/system.slice/get.service\n", HOST);
        t.process(11, 1, 100, "/usr/sbin/nginx", &docker, 77);
        t.process(12, 1, u64::MAX, "/usr/bin/later", "0::/\n", HOST);
        t.process(16, 1, u64::MAX, "/usr/bin/sh", "0::/\n", HOST);
        t.process(13, 1, 100, "/usr/bin/ssh", "0::/\n", HOST);
        t.process(14, 1, 100, "/usr/lib/firefox/firefox", "0::/\n", HOST);
        std::fs::create_dir_all(t.0.join("14/task/15")).unwrap();
        std::fs::write(t.0.join("14/task/15/comm"), "DNS Resolver #3\n").unwrap();
        let mut f = t.finder();
        let w = f.born(&birth(10, "curl", None));
        assert_eq!((w.how, w.pid, w.name.as_str(), w.program.as_str(), w.unit.as_str(), w.uid, w.place.engine), (How::Maker, Some(10), "curl", "/usr/bin/curl", "get.service", Some(1000), ""));
        let w = f.born(&birth(11, "nginx", None));
        assert_eq!((w.name.as_str(), w.place.engine, w.place.id.as_str(), w.place.ns), ("nginx", "docker", A, 77));
        // a PID used again; a program that ended; one that has become another since: only the name it gave itself
        // (16 has the same name as the one that had its number before)
        for (pid, comm) in [(12, "sh"), (16, "sh"), (99, "gone"), (13, "sh")] {
            let w = f.born(&birth(pid, comm, None));
            assert_eq!((w.how, w.pid, w.name.as_str(), w.program.as_str(), w.start), (How::Maker, Some(pid), comm, "", 0));
        }
        // a thread's own name; and once that thread has ended, by what was seen of the process before
        assert_eq!(f.born(&birth(14, "DNS Resolver #3", None)).program, "/usr/lib/firefox/firefox");
        std::fs::remove_dir_all(t.0.join("14/task")).unwrap();
        let ended = f.born(&birth(14, "DNS Resolver #4", None));
        assert_eq!((ended.name.as_str(), ended.program.as_str()), ("firefox", "/usr/lib/firefox/firefox"));
        // not one from before that
        let before = f.born(&Birth { boot_ns: (1 << 60) - 1, ..birth(14, "DNS Resolver #5", None) });
        assert_eq!((before.name.as_str(), before.program.as_str()), ("DNS Resolver #5 (thread)", ""));
        assert_eq!(f.born(&birth(99, "a\u{1b}b", None)).name, "a\u{fffd}b");
    }

    /// A container is known by the number of its cgroup when the process has gone, as long as another one is in there.
    #[test]
    fn the_container_of_a_process_that_has_gone() {
        let t = Tree::new("group");
        let path = format!("system.slice/docker-{A}.scope");
        t.process(10, 1, 100, "/usr/sbin/nginx", &format!("4:memory:/x\n0::/{path}\n"), 77);
        std::fs::create_dir_all(t.0.join("cgroups").join(&path)).unwrap();
        std::fs::create_dir_all(t.0.join("cgroups/system.slice/cron.service")).unwrap();
        let id = |p: &str| Some(std::fs::metadata(t.0.join("cgroups").join(p)).unwrap().ino());
        let mut f = t.finder();
        let w = f.born(&birth(99, "sh", id(&path)));
        assert_eq!((w.name.as_str(), w.place.engine, w.place.id.as_str(), w.place.name.as_str(), w.program.as_str()), ("sh", "docker", A, &A[..12], ""));
        // nobody is in that one now; a process that comes says which it is, and is looked for once a second at most
        assert_eq!(f.born(&birth(98, "sh", id("system.slice/cron.service"))).unit, "");
        t.process(11, 1, 100, "/usr/sbin/cron", "0::/system.slice/cron.service\n", HOST);
        assert_eq!(f.group(id("system.slice/cron.service").unwrap(), Duration::ZERO), None);
        assert_eq!(f.group(id("system.slice/cron.service").unwrap(), s(100)).as_deref(), Some("0::/system.slice/cron.service"));
        assert_eq!(f.born(&birth(98, "sh", id("system.slice/cron.service"))).unit, "cron.service");
        // beside cgroup v1 they are in a folder of their own
        std::fs::create_dir_all(t.0.join("cgroups/unified").join(&path)).unwrap();
        let mut f = t.finder();
        assert_eq!(f.born(&birth(99, "sh", id(&format!("unified/{path}")))).place.engine, "docker");
    }

    /// The process that the kernel names is looked into before all others.
    #[test]
    fn the_maker_is_looked_into_first() {
        let t = Tree::new("likely");
        for pid in 2..400 {
            t.process(pid, 1, 100, "/usr/bin/x", "0::/\n", HOST);
        }
        t.open(50, 3, 7);
        std::fs::write(t.0.join("loadavg"), "0 0 0 1/2 399\n").unwrap();
        let mut f = t.finder();
        f.full.have = -1.0;
        f.full.share = 0.0;
        f.look_at(&[7], Duration::ZERO);
        assert_eq!(pid(&f, 7), None, "not among the newest, and there is no time for all");
        f.near.have = 1.0;
        f.likely(&[1, 50]);
        f.look_at(&[7], Duration::ZERO);
        assert_eq!(pid(&f, 7), Some(50));
    }

    /// A server whose connections are all in one ring: its list is read once or twice a look, not once for each connection.
    #[test]
    fn a_ring_is_read_once() {
        let t = Tree::new("rings");
        t.process(400, 1, 10, "/home/u/server", "0::/user.slice/user-1000.slice/session-2.scope\n", HOST);
        std::os::unix::fs::symlink("anon_inode:[io_uring]", t.0.join("400/fd/4")).unwrap();
        std::fs::create_dir_all(t.0.join("400/fdinfo")).unwrap();
        let all: Vec<u32> = (5000..5150).collect();
        let files: String = all.iter().enumerate().map(|(n, i)| format!("    {n}: socket:[{i}]\n")).collect();
        std::fs::write(t.0.join("400/fdinfo/4"), format!("SqMask:\t0x3\nUserFiles:\t150\n{files}UserBufs:\t0\n")).unwrap();
        let mut f = t.finder();
        f.look_at(&all, s(0));
        assert!(all.iter().all(|i| pid(&f, *i) == Some(400)));
        for now in 2..5 {
            f.rings_read.set(0);
            f.look_at(&all, s(now));
            assert!(all.iter().all(|i| pid(&f, *i) == Some(400)) && f.rings_read.get() <= 2, "{}", f.rings_read.get());
        }
    }
}
