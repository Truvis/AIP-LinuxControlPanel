// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The live list of connections: what [`crate::sys::sockdiag`] reads from the kernel once a second and
//! its messages about closed sockets, joined into rows that open, move data and close, each with the
//! program [`crate::sys::who`] finds for it. Network › Connections, Network › Traffic and
//! `ctrlpanel net connections` show it.
//!
//! [`Table`] is the bookkeeping, without threads, files or a clock of its own: tests hand it what the
//! kernel would. [`Engine`] feeds it from two threads (one only reads the kernel's messages, so that
//! none is lost while the other walks /proc) and stops by itself when nobody looks any more.
//!
//! What is shown is what the kernel said. What it didn't say is left open, with the reason.
//!
//! When an administrator asks for a closer look ([`Engine::look_closer`], [`crate::sys::closer`]), packets add the
//! protocol, the name and the bytes of UDP, and the kernel notes who makes each socket. What belongs together:
//! 1. A socket is its cookie: in a look, in the message that it closed, and where the kernel notes who made it.
//! 2. A flow of packets belongs to the row with the same ends, in the namespace that has the address. Both ends can be
//!    here: then to two rows.
//! 3. Where addresses are translated (a container's published port, masquerading) the kernel's connection tracking says
//!    which ends the sockets have: asked once for each flow, before a socket with the same ends is taken for its own.
//! 4. A UDP socket that is open for any other end has a row for each one it exchanges packets with.
//! 5. A connection whose port the kernel forgot (a refused one) has it from a flow from the same local port.
//! 6. A flow between others makes no row, nor does what somebody outside tried here without an answer ([`Try`]).
//! 7. The program: who holds the socket, else who made it, else who listens on the port. Nothing is guessed.

use std::cmp::Reverse;
use std::collections::hash_map::{DefaultHasher, Entry};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::sys::closer::{self, By, Ends, Homes, Known, Talk, Talks, Whose};
use crate::sys::connhook::Birth;
use crate::sys::decode::NameBy;
use crate::sys::flow::{self, Flow};
use crate::sys::sockdiag::{Closes, Diag, Sock, TCP, UDP, Way, nsid_of};
use crate::sys::who::{Finder, How, Naming, Place, Space, Who};

/// Connections kept as rows; what comes on top is counted, not shown (see [`Status::left_out`]).
pub const ROWS_MAX: usize = 20_000;
/// Closed connections kept, and for how long.
pub const CLOSED_MAX: usize = 2_000;
pub const CLOSED_FOR: Duration = Duration::from_secs(300);
/// The engine stops this long after the last look at it.
pub const GRACE: Duration = Duration::from_secs(120);

/// A moment, given by the caller: the wall clock in milliseconds since 1970 for what is shown, and a
/// clock that never jumps for rates and ages.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Now {
    pub wall: i64,
    pub mono: Duration,
}

/// Where a connection is in its life.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum State {
    /// SYN-SENT, SYN-RECV: asked for, not answered yet.
    New,
    /// ESTAB; a UDP socket that is connected.
    #[default]
    Open,
    /// UDP that has been silent for half a minute, while packets are read.
    Idle,
    /// FIN-WAIT, CLOSE-WAIT, LAST-ACK, CLOSING: one side is done.
    Ending,
    /// Closed.
    Closed,
    /// Closed without ever having opened: refused, or nobody answered.
    Failed,
}

impl State {
    /// The word in the STATE column and in the filter.
    pub fn word(self) -> &'static str {
        match self {
            State::New => "new",
            State::Open => "open",
            State::Idle => "idle",
            State::Ending => "ending",
            State::Closed => "closed",
            State::Failed => "failed",
        }
    }
    /// Closed or failed.
    pub fn over(self) -> bool {
        matches!(self, State::Closed | State::Failed)
    }
}

/// What is known about a connection's end, and so about its totals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum End {
    /// It is still there.
    #[default]
    Not,
    /// The kernel said so, with the final totals.
    Told,
    /// The program reset it (SO_LINGER 0): the kernel had cleared its counters by then. The totals are
    /// those of the last look; None when there was no look.
    Reset,
    /// It was gone at the next look, without a message: the totals are those of the last look. Also when
    /// its program took the socket off it, to use it for another connection; and UDP of which no packet has come or
    /// gone for a minute ([`Conn::seen`]): its socket can still be open for others.
    Missed,
}

/// One connection.
#[derive(Clone, Debug, PartialEq)]
pub struct Conn {
    /// A number of our own, never used twice while the list runs: the row's key.
    pub id: u64,
    /// [`TCP`] or [`UDP`].
    pub l4: u8,
    pub local: SocketAddr,
    /// Its port is 0 when it isn't known: a program that resets a connection, or that waited for one that
    /// was refused, has the kernel forget the port (and often the local address) before anybody could look.
    /// On any other row (neither [`End::Reset`] nor [`State::Failed`]) it really is port 0.
    pub remote: SocketAddr,
    pub state: State,
    /// The kernel's own word for the state ("SYN-SENT"), the last one seen.
    pub kernel_state: &'static str,
    /// When it was first seen, in wall clock milliseconds; None when it was there before the list
    /// started (its age isn't known).
    pub opened: Option<i64>,
    pub closed: Option<i64>,
    pub end: End,
    /// Whether this machine started it: Some(false) when it came in on a port listened on here; None
    /// when that can't be told.
    pub out: Option<bool>,
    pub who: Who,
    /// Payload bytes; None where the kernel doesn't count (UDP) or the count is lost. The kernel counts
    /// the other end's FIN as one received, so `rx` can be one too many once that end is done. Those of UDP
    /// are counted from packets while these are read, and are at least that many when some were dropped.
    pub rx: Option<u64>,
    pub tx: Option<u64>,
    /// Bytes a second since the look before; None before the second look, for UDP and once closed.
    pub rx_rate: Option<f64>,
    pub tx_rate: Option<f64>,
    pub rtt_us: Option<u32>,
    /// Segments sent again.
    pub resent: Option<u32>,
    /// What its packets said, while the list looks closer ([`Look::packets`]); None: none of them was read.
    pub seen: Option<Arc<Seen>>,
}

/// What the packets of a connection said.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    /// Its protocol, a word of [`crate::sys::proto::APPS`]; "" when nothing recognised it.
    pub app: &'static str,
    /// The bytes said so; else it is only what its port is used for.
    pub sure: bool,
    /// More about the protocol, in words of our own: "1.3 offered", "login in the clear".
    pub note: String,
    /// The site or host, "" for none, and who said so: what the client asked for is a claim, not proof.
    pub name: String,
    pub name_by: Option<NameBy>,
    /// The interface it was counted on, and its VLAN there.
    pub iface: String,
    pub vlan: Option<u16>,
    /// UDP: packets received and sent. 0 for TCP: its large packets aren't read, so there is no count.
    pub packets: [u64; 2],
}

/// What to do besides asking the kernel for its sockets: only when somebody asks for it, as root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Look {
    /// Read packets: protocols, names, the bytes of UDP.
    pub packets: bool,
    /// On this interface only.
    pub iface: Option<String>,
    /// Have the kernel say which process makes each socket (an eBPF program, [`crate::sys::connhook`]).
    pub makers: bool,
}

/// How the closer look is doing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Looking {
    pub look: Look,
    /// Since when (wall clock milliseconds).
    pub since: i64,
    /// Why no packets are read, though they were asked for; and why the kernel doesn't say who makes a socket.
    pub no_packets: Option<String>,
    pub no_makers: Option<String>,
    /// The number of the eBPF program, as the audit log has it.
    pub program: Option<u32>,
    /// When so many sockets were opened that the kernel forgot who made others (wall clock milliseconds): any user can
    /// bring that about, to stay unnamed.
    pub forgot_at: Option<i64>,
    /// Packets the kernel dropped: counts of UDP are "at least" then, and names can be missing.
    pub dropped: u64,
    /// Connections seen in packets that there was no room for.
    pub left_out: u64,
    /// Why the kernel can't be asked which addresses it translates: a container's published port can be a row of its own.
    pub no_tracks: Option<String>,
    /// Who tried ports here without being taken up, those with the most ports first, and how many did besides these.
    pub tries: Vec<Try>,
    pub more_tries: usize,
}

/// An address that asked for connections here which nothing took up: a scan, or somebody knocking on a closed port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Try {
    pub from: IpAddr,
    pub ports: u32,
    pub packets: u64,
    /// Wall clock milliseconds.
    pub first: i64,
    pub last: i64,
}

impl Conn {
    /// Seconds it has lasted; None when it was there before the list started.
    pub fn age(&self, now: i64) -> Option<u64> {
        let from = self.opened?;
        Some((self.closed.unwrap_or(now) - from).max(0) as u64 / 1000)
    }
    /// Whether the port in [`Conn::remote`] is the real one.
    pub fn port_known(&self) -> bool {
        self.remote.port() != 0 || !(self.end == End::Reset || self.state == State::Failed)
    }
    /// The other end as text, with "-" for a port that isn't known.
    pub fn remote_text(&self) -> String {
        let mut s = self.remote.to_string();
        if !self.port_known() {
            s.pop();
            s.push('-');
        }
        s
    }
    /// This end as text, with "-" for an address the kernel forgot before it told (a refused one's).
    pub fn local_text(&self) -> String {
        if self.local.ip().is_unspecified() { format!("-:{}", self.local.port()) } else { self.local.to_string() }
    }
    /// "TCP" or "UDP".
    pub fn proto(&self) -> &'static str {
        if self.l4 == UDP { "UDP" } else { "TCP" }
    }
    /// Both ends are this machine: a loopback address at either end, or the same address at both.
    pub fn local_only(&self) -> bool {
        within(self.local, self.remote)
    }
}

/// Whether both ends are on this machine.
fn within(local: SocketAddr, remote: SocketAddr) -> bool {
    local.ip().is_loopback() || remote.ip().is_loopback() || local.ip() == remote.ip()
}

/// What happened to a connection, for `net connections watch`. Each has one Already or Opened at most,
/// and then one Closed at most.
#[derive(Clone, Debug)]
pub enum Change {
    /// There already when the list started.
    Already(Arc<Conn>),
    /// Seen for the first time. One that was over before a look found it is given as closed here too,
    /// and its Closed comes right after; one that never opened has only its Closed then.
    Opened(Arc<Conn>),
    /// Without an Opened before when nobody can say when it opened: it was there before the list
    /// started, or was left out of it ([`Status::left_out`]).
    Closed(Arc<Conn>),
    /// The kernel dropped messages: some closes, and connections shorter than a look, are missing.
    /// Also when the reader was too slow, and when the list had to begin anew.
    Lost,
}

/// How the list is doing: what the page's title and notes say.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Status {
    /// When the list started (wall clock milliseconds).
    pub since: i64,
    /// Connections there now, before any limit; and closed ones kept.
    pub open: usize,
    pub closed: usize,
    /// Open connections counted but not shown, over [`ROWS_MAX`].
    pub left_out: usize,
    /// When the kernel last dropped messages (wall clock milliseconds).
    pub lost_at: Option<i64>,
    /// Closed sockets are reported: None, or why not (then a close is only seen at the next look).
    pub no_closes: Option<String>,
    /// The kernel can't be asked over netlink: None, or why (the list then comes from /proc/net, without
    /// counters). Also why the last look failed: the rows are those of the look before then.
    pub no_diag: Option<String>,
    /// Other network namespaces read, and those with sockets that were not: they couldn't be entered, or
    /// were too many.
    pub spaces: usize,
    pub spaces_missed: usize,
    /// Other namespaces with sockets in use whose closes the kernel doesn't report (they have no number
    /// here): what opens and closes there between two looks isn't seen.
    pub deaf: usize,
    /// UDP in other namespaces is missing: this kernel's udp_diag isn't there.
    pub no_udp: bool,
    /// An engine is still being asked for the names of containers.
    pub naming: bool,
    /// Processes whose network namespace may not be read: connections of others may be missing.
    pub refused: usize,
    /// Why some processes can't be looked into from here, for rows with [`How::Unseen`].
    pub unseen: Option<&'static str>,
    /// Running without root: other users' programs aren't named.
    pub not_root: bool,
    /// The list looks closer: reads packets, or has the kernel say who makes each socket.
    pub closer: Option<Looking>,
}

/// The list at one moment.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// Goes up with every new list.
    pub seq: u64,
    /// When it was made (wall clock milliseconds).
    pub at: i64,
    /// Newest first; those there before the list started after them, by program; and last those
    /// between this machine's own programs.
    pub rows: Vec<Arc<Conn>>,
    /// UDP sockets held, by PID (they are sockets, not connections; the kernel counts no bytes for them).
    pub udp: HashMap<u32, usize>,
    pub status: Status,
}

/// Connections left out of the rows that are known by their cookie, so that none is taken for a new one.
const LEFT_MAX: usize = 200_000;
/// Cookies of closed sockets remembered, of each kind: those the kernel reported, for [`GONE_FOR`]; and
/// those only found missing, whose message can still come (a program can keep a socket for an hour after
/// the other end reset it: the kernel lists it no more, and reports it when the program closes it).
const GONE_MAX: usize = 100_000;
const GONE_FOR: Duration = Duration::from_secs(600);
/// A shorter time between two looks makes no rate: small differences would read as large ones.
const RATE_MIN: Duration = Duration::from_millis(50);
const RATE_FULL: Duration = Duration::from_millis(900);
/// A change waits this long for the names of its program and container, so that a line about it can say
/// them, and a filter find them.
const NAME_WAIT: Duration = Duration::from_secs(3);
/// Changes kept for [`Table::changes`].
const CHANGES_MAX: usize = 100_000;
/// Looks after which programs already known are asked for again: a socket can be handed to another
/// process, and a container's name is learned later.
const ASK_AGAIN: u64 = 10;
/// The ports the kernel gives to outgoing connections unless told otherwise (ip_local_port_range).
const OWN_PORTS: (u16, u16) = (32_768, 60_999);

/// UDP falls idle after so long without a packet, and is over after so long.
const QUIET: Duration = Duration::from_secs(30);
const SILENT: Duration = Duration::from_secs(60);
/// UDP connections that packets alone show, of those that went out and of the others: at the limit the ones that were
/// silent the longest go.
const SPOKEN_MAX: usize = 5_000;
/// UDP sockets that have closed, remembered for the packets that are told later: the last ones, where more close in that time. (On
/// a machine that has too much to do the process that reads packets can be a quarter of a minute behind: it gives way to others.)
const LATELY_MAX: usize = 10_000;
const SHUT_FOR: Duration = Duration::from_secs(30);
const LATELY_FOR: Duration = Duration::from_secs(10);
/// What packets showed of a connection is kept so long after it closed: for longer than the process that reads them goes on counting where
/// it was when more comes between the same ends ([`flow::RENEWED`]; what it tells is a second late). Else that would all be the next one's.
pub const SPOKEN_FOR: Duration = Duration::from_millis(flow::RENEWED as u64 + 5_000);
/// A look has had time to find a connection that packets showed so long ago.
const SETTLED: Duration = Duration::from_millis(2500);
/// A port that the kernel forgot is looked for in packets this long.
const PORT_WAIT: Duration = Duration::from_secs(5);
/// Between what a packet's time says and what a message's does.
const APART: i64 = 1_000;
/// Sockets whose maker is remembered: rows and doors are fewer, so this many have gone.
const BORN_MAX: usize = 60_000;

/// This machine's own namespace, and the one of a close message whose number says nothing yet.
const OWN: u32 = 0;
const SOMEWHERE: u32 = u32::MAX;
/// In place of a namespace: a closed connection whose socket is used for another, by its row's number.
const BEFORE: u32 = u32::MAX - 1;
/// A socket: the number the table gave its namespace, and the kernel's cookie. A namespace's inode is
/// used again for the next one, and older kernels count cookies in each namespace.
type Key = (u32, u64);

/// ss(8)'s word for a state number.
fn word(state: u8) -> &'static str {
    match state {
        1 => "ESTAB",
        2 => "SYN-SENT",
        3 | 12 => "SYN-RECV",
        4 => "FIN-WAIT-1",
        5 => "FIN-WAIT-2",
        6 => "TIME-WAIT",
        7 => "CLOSE",
        8 => "CLOSE-WAIT",
        9 => "LAST-ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        _ => "?",
    }
}

fn state_of(state: u8) -> State {
    match state {
        2 | 3 | 12 => State::New,
        4 | 5 | 8 | 9 | 11 => State::Ending,
        _ => State::Open,
    }
}

/// A socket others connect to: TCP that listens, UDP without another end.
fn is_door(s: &Sock) -> bool {
    if s.l4 == UDP { s.state != 1 } else { s.state == 10 }
}

/// A socket that is a connection. What the kernel keeps for a while after a close (FIN-WAIT-2 and
/// TIME-WAIT without counters, under another cookie) isn't one. /proc/net has no counters at all: there
/// such an entry has no inode either.
fn is_conn(s: &Sock, by_proc: bool) -> bool {
    // TCP can be connected to port 0: nothing listens there, but a firewall can send it on
    if s.remote.port() == 0 && (s.l4 == UDP || s.remote.ip().is_unspecified()) {
        return false;
    }
    match (s.l4, s.state) {
        (UDP, st) => st == 1,
        (_, 5) => s.tcp.is_some() || (by_proc && s.inode.is_some()),
        (_, st) => matches!(st, 1..=4 | 8 | 9 | 11 | 12),
    }
}

/// Whether a socket has another connection than this one by now. A program can take it off one (connect(2)
/// to AF_UNSPEC, or after one that came to nothing) and use it for the next, and it keeps its cookie. UDP
/// sockets do that all the time: such a one stays one row, as long as nobody counts what it sent to each.
fn another(c: &Conn, s: &Sock) -> bool {
    // what a close message leaves out says nothing
    let (ip, port, own) = (s.remote.ip(), s.remote.port(), s.local.port());
    (s.l4 == TCP || c.seen.is_some()) && ((ip != c.remote.ip() && !ip.is_unspecified()) || (port != c.remote.port() && port != 0) || (own != c.local.port() && own != 0))
}

/// Something that listens.
struct Door {
    l4: u8,
    cookie: u64,
    /// The kernel said that it closed.
    shut: bool,
    addr: SocketAddr,
    inode: Option<u32>,
    who: Who,
    /// The last look it was in.
    look: u64,
}

/// What listens in one namespace, now and at the look before: a listener can take one connection and
/// close at once.
#[derive(Default)]
struct Doors {
    all: HashMap<u64, Door>,
    /// Their cookies, by port and by the address on it.
    ports: Ports,
}

type Ports = HashMap<(u8, u16), HashMap<IpAddr, Vec<u64>>>;

/// A user can have tens of thousands of sockets listen on one port (SO_REUSEPORT): of more than this the
/// program isn't looked for, or each connection that closes there would cost milliseconds.
const SHARED_MAX: usize = 1000;

impl Doors {
    /// True when it is new.
    fn see(&mut self, s: &Sock, place: &Place, look: u64) -> bool {
        let new = || Door { l4: s.l4, cookie: s.cookie, shut: false, addr: s.local, inode: s.inode, who: Who { uid: s.inode.and(s.uid), place: place.clone(), ..Default::default() }, look };
        match self.all.entry(s.cookie) {
            Entry::Occupied(mut e) if e.get().addr == s.local && e.get().l4 == s.l4 => {
                e.get_mut().look = look;
                return false;
            }
            // a UDP socket bound anew
            Entry::Occupied(mut e) => {
                let old = e.insert(new());
                Self::unlist(&mut self.ports, (old.l4, old.addr.port()), |c| *c != s.cookie);
                self.ports.entry((s.l4, s.local.port())).or_default().entry(s.local.ip()).or_default().push(s.cookie);
            }
            Entry::Vacant(e) => {
                e.insert(new());
                self.ports.entry((s.l4, s.local.port())).or_default().entry(s.local.ip()).or_default().push(s.cookie);
            }
        }
        true
    }

    fn unlist(ports: &mut Ports, port: (u8, u16), stays: impl Fn(&u64) -> bool) {
        if let Entry::Occupied(mut e) = ports.entry(port) {
            e.get_mut().retain(|_, v| {
                v.retain(&stays);
                !v.is_empty()
            });
            if e.get().is_empty() {
                e.remove();
            }
        }
    }

    fn age(&mut self, look: u64) {
        let mut less: HashSet<(u8, u16)> = HashSet::new();
        self.all.retain(|_, d| {
            let stays = d.look + 1 >= look;
            if !stays {
                less.insert((d.l4, d.addr.port()));
            }
            stays
        });
        for port in less {
            Self::unlist(&mut self.ports, port, |c| self.all.contains_key(c));
        }
    }

    /// Those a connection to `to` can come in by, those on its very address first. A reset can leave only
    /// the port of `to`.
    fn at(&self, l4: u8, to: SocketAddr) -> impl Iterator<Item = &Door> {
        let (ip, on) = (to.ip(), self.ports.get(&(l4, to.port())));
        let exact = on.and_then(|m| m.get(&ip));
        let wild = [IpAddr::from([0u8; 4]), IpAddr::from([0u8; 16])].into_iter().filter(move |w| !ip.is_unspecified() && (ip.is_ipv4() || w.is_ipv6())).filter_map(move |w| on?.get(&w));
        let any = on.filter(|_| ip.is_unspecified()).into_iter().flatten().filter(move |(own, _)| **own != ip).map(|(_, v)| v);
        exact.into_iter().chain(wild).chain(any).flatten().filter_map(|c| self.all.get(c))
    }

    /// The program that listens where the connection came in; None while it isn't known of all that share
    /// the port, or when they are several.
    fn behind(&self, l4: u8, to: SocketAddr) -> Option<Who> {
        self.agreed(l4, to, true).map(|w| Who { how: if matches!(w.how, How::Holder | How::Maker) { How::Listener } else { w.how }, ..w })
    }

    /// Whose socket it is that has to do with this address (UDP): the only one, or all alike. What comes in (`came`) gets the one on
    /// that very address, if there is one. What goes out can also be from one that is open on all addresses: another user can open such a one
    /// on the same port, where the first one allows it (SO_REUSEADDR).
    fn owner(&self, l4: u8, to: SocketAddr, came: bool) -> Option<Who> {
        let exact = came && self.at(l4, to).next().is_some_and(|d| d.addr.ip() == to.ip());
        let mut v = self.at(l4, to).filter(|d| !d.shut && (!exact || d.addr.ip() == to.ip()));
        match (v.next(), v.next()) {
            (Some(d), None) => Some(d.who.clone()),
            (None, _) => None,
            _ => self.agreed(l4, to, came),
        }
    }

    fn agreed(&self, l4: u8, to: SocketAddr, came: bool) -> Option<Who> {
        let exact = came && self.at(l4, to).next().is_some_and(|d| d.addr.ip() == to.ip());
        let mut found: Option<&Who> = None;
        let mut hidden = None;
        for (n, d) in self.at(l4, to).take_while(|d| !exact || d.addr.ip() == to.ip()).enumerate() {
            if n == SHARED_MAX {
                return None;
            }
            match d.who.how {
                How::Holder | How::Maker => match found {
                    Some(f) if (&f.name, &f.program, f.uid) != (&d.who.name, &d.who.program, d.who.uid) => return None,
                    // one of its processes, always the same
                    Some(f) if f.pid <= d.who.pid => {}
                    _ => found = Some(&d.who),
                },
                How::NeedsRoot | How::Unseen => hidden = Some(&d.who),
                _ => return None,
            }
        }
        match (found, hidden) {
            (Some(_), Some(_)) => None,
            (w, None) | (None, w) => w.cloned(),
        }
    }
}

/// Which side started a connection, by what this end's socket itself says: a program that picks its ports
/// can't change it.
fn proof(s: &Sock) -> Option<bool> {
    if s.l4 == TCP && s.state == 2 { Some(true) } else { s.tcp.and_then(|t| t.out) }
}

/// The same by what listens on the port, or by the port itself, which the kernel takes from a range of its
/// own for one that goes out: a guess, for where there is no [`proof`]. None where both ends have such a
/// port (what listened for it can have gone since, as `nc -l` does), and for a connected UDP socket on a port
/// that another one here is open for all on: any program can have both, and nothing counts who began.
fn direction(doors: Option<&Doors>, ports: (u16, u16), l4: u8, state: u8, odd: bool, local: SocketAddr, remote: SocketAddr) -> Option<bool> {
    match state {
        2 => return Some(true),
        3 | 12 => return Some(false),
        _ => {}
    }
    let doors = doors?;
    if doors.at(l4, local).next().is_some() {
        return (l4 == TCP && !odd).then_some(false);
    }
    // (a reset by its own program clears the other end's port: that can have been any)
    let own = |port| port == 0 || (ports.0..=ports.1).contains(&port);
    let here = remote.ip().is_loopback() || remote.ip() == local.ip();
    ((own(local.port()) && !own(remote.port())) || (here && doors.at(l4, remote).next().is_some())).then_some(true)
}

/// A connection and what is needed to follow it.
struct Row {
    conn: Arc<Conn>,
    /// The kernel's number of its socket; 0 while only packets show it.
    cookie: u64,
    /// It has been told as there or as opened. A UDP socket isn't as long as packets are read and none of it was: a
    /// program connects one only to have its addresses sorted.
    told: bool,
    /// Its inode, also after the program let go of it.
    inode: Option<u32>,
    /// The program closed it and the kernel is still finishing it.
    let_go: bool,
    /// The last look it was in; 0: only its close message is known.
    look: u64,
    /// When and at which counters the last rate was taken.
    base: Option<(Duration, u64, u64)>,
    /// Missing since this look: its close message can still be on the way.
    missing: Option<Now>,
    /// It has been open: it can't have failed.
    opened: bool,
    /// Its own program is found, or never will be.
    named: bool,
    /// Which side started it is proven, not guessed.
    sure: bool,
    /// What the last look said of it without proving it, while it was open.
    seemed: Option<bool>,
}

/// Which side started a connection that is open, as it seems ([`crate::sys::sockdiag::Tcp::seems`]).
fn seeming(s: &Sock) -> Option<bool> {
    s.tcp.filter(|_| matches!(s.state, 1 | 8))?.seems
}

impl Row {
    fn new(id: u64, s: &Sock, place: &Place, opened: Option<i64>, out: Option<bool>, look: u64, now: Now) -> Row {
        let who = Who { uid: s.inode.and(s.uid), place: place.clone(), ..Default::default() };
        let conn = Conn { id, l4: s.l4, local: s.local, remote: s.remote, state: state_of(s.state), kernel_state: word(s.state), opened, closed: None, end: End::Not, out, who, rx: s.tcp.map(|t| t.rx), tx: s.tcp.map(|t| t.tx), rx_rate: None, tx_rate: None, rtt_us: s.tcp.map(|t| t.rtt_us).filter(|t| *t > 0), resent: s.tcp.map(|t| t.resent), seen: None };
        Row { opened: conn.state != State::New, conn: Arc::new(conn), cookie: s.cookie, told: true, inode: s.inode, let_go: false, look, base: s.tcp.map(|t| (now.mono, t.rx, t.tx)), missing: None, named: false, sure: proof(s).is_some(), seemed: seeming(s) }
    }

    /// Which side started it, by this look's or message's `s`: what is proven stands, also against what was
    /// guessed before.
    fn turn(&mut self, s: &Sock, guess: impl FnOnce() -> Option<bool>) {
        if self.sure {
            return;
        }
        // the kernel had read those counters before it saw the socket open again
        let proven = proof(s).or(seeming(s).filter(|l| self.seemed == Some(*l)));
        self.seemed = seeming(s);
        let out = proven.or(s.tcp.and_then(|t| t.seems)).or(self.conn.out).or_else(guess);
        self.sure = proven.is_some();
        self.went(out);
    }

    fn went(&mut self, out: Option<bool>) {
        if out != self.conn.out {
            let c = Arc::make_mut(&mut self.conn);
            c.out = out;
            // what listens on its port has nothing to do with it
            if out == Some(true) && c.who.how == How::Listener {
                c.who = Who { uid: c.who.uid, place: c.who.place.clone(), ..Default::default() };
                self.named = false;
            }
        }
    }

    /// What packets say about it. `now`: None for one that is over, which only gets its last sums.
    fn heard(&mut self, t: &Talk, now: Option<Duration>) {
        // the beginning of a connection says who began, as well as the kernel's counters do
        if !self.sure && t.out.is_some() {
            self.sure = true;
            self.went(t.out);
        }
        let old = &*self.conn;
        let seen = t.seen();
        let same = old.seen.as_deref() == Some(&seen);
        // when it was first looked at is later than its first packet
        let opened = old.opened.map(|o| if t.out.is_some() { o.min(t.first) } else { o });
        let mut state = old.state;
        let (mut bytes, mut rates) = ((old.rx, old.tx), (old.rx_rate, old.tx_rate));
        if old.l4 == UDP {
            let [rx, tx] = t.bytes();
            bytes = (Some(rx), Some(tx));
            rates = t.rate.filter(|_| now.is_some()).map_or((None, None), |[r, w]| (Some(r), Some(w)));
            if let Some(now) = now {
                state = if now.saturating_sub(t.moved) >= QUIET { State::Idle } else { State::Open };
            }
        }
        if !same || (old.rx, old.tx) != bytes || (old.rx_rate, old.tx_rate) != rates || old.state != state || old.opened != opened {
            let c = Arc::make_mut(&mut self.conn);
            if !same {
                c.seen = Some(Arc::new(seen));
            }
            (c.opened, c.state) = (opened, state);
            ((c.rx, c.tx), (c.rx_rate, c.tx_rate)) = (bytes, rates);
        }
    }

    /// The next look at it. The row is only made anew when something about it changed.
    fn see(&mut self, s: &Sock, look: u64, now: Now) {
        // the kernel can list a socket twice while it moves in its table
        if self.look == look {
            return;
        }
        (self.look, self.missing) = (look, None);
        match s.inode {
            Some(_) if self.inode != s.inode => (self.inode, self.let_go, self.named) = (s.inode, false, false),
            Some(_) => self.let_go = false,
            None => self.let_go = self.inode.is_some(),
        }
        let old = &*self.conn;
        let (mut rx, mut tx, mut rx_rate, mut tx_rate) = (old.rx, old.tx, None, None);
        if let Some(t) = s.tcp {
            let (r, w) = (t.rx.max(rx.unwrap_or(0)), t.tx.max(tx.unwrap_or(0)));
            match self.base {
                Some((at, br, bw)) => {
                    let past = now.mono.saturating_sub(at);
                    // looks can come soon after one another: then the rate of the last second stands
                    if past < RATE_FULL && old.rx_rate.is_some() {
                        (rx_rate, tx_rate) = (old.rx_rate, old.tx_rate);
                    } else if past >= RATE_MIN {
                        let rate = |n: u64, o: u64| Some(n.saturating_sub(o) as f64 / past.as_secs_f64());
                        (rx_rate, tx_rate) = (rate(r, br), rate(w, bw));
                        self.base = Some((now.mono, r, w));
                    }
                }
                None => self.base = Some((now.mono, r, w)),
            }
            (rx, tx) = (Some(r), Some(w));
        } else if s.l4 == UDP {
            // packets have those
            (rx_rate, tx_rate) = (old.rx_rate, old.tx_rate);
        }
        // whether it is silent, only packets tell
        let state = if s.l4 == UDP && old.state == State::Idle { State::Idle } else { state_of(s.state) };
        self.opened |= state != State::New;
        let rtt_us = s.tcp.map(|t| t.rtt_us).filter(|t| *t > 0).or(old.rtt_us);
        let resent = s.tcp.map(|t| t.resent).or(old.resent);
        let uid = s.inode.and(s.uid).or(old.who.uid);
        if (old.local, old.remote) != (s.local, s.remote) || old.state != state || old.kernel_state != word(s.state) || (old.rx, old.tx) != (rx, tx) || (old.rx_rate, old.tx_rate) != (rx_rate, tx_rate) || (old.rtt_us, old.resent) != (rtt_us, resent) || old.who.uid != uid {
            let c = Arc::make_mut(&mut self.conn);
            (c.local, c.remote, c.state, c.kernel_state) = (s.local, s.remote, state, word(s.state));
            (c.rx, c.tx, c.rx_rate, c.tx_rate, c.rtt_us, c.resent) = (rx, tx, rx_rate, tx_rate, rtt_us, resent);
            c.who.uid = uid;
        }
    }

    /// A connection that only packets have shown so far has a socket of its own.
    fn taken(mut self, s: &Sock, look: u64) -> Row {
        (self.cookie, self.inode, self.look, self.named) = (s.cookie, s.inode, look, false);
        let c = Arc::make_mut(&mut self.conn);
        (c.kernel_state, c.who.uid) = (word(s.state), s.inode.and(s.uid).or(c.who.uid));
        self
    }

    /// The program of a connection that has no socket of its own: that of the UDP socket which is open for all on its port,
    /// or was a moment ago. `since`: when it was first heard of. `lately`: the sockets that have closed on that port. Whoever sent
    /// what went out can have opened one just before, beside the one that is known there: that is only known once the kernel's list
    /// was read since, and if none has closed.
    fn lend(&mut self, r: Option<&Room>, maker: Option<&Who>, since: Duration, lately: Option<&VecDeque<Shut>>) {
        let c = &*self.conn;
        let place = r.map_or_else(|| c.who.place.clone(), |r| r.place.clone());
        let came = c.out == Some(false);
        let other = || lately.into_iter().flatten().any(|s| s.at.mono >= since && s.remote.port() == 0 && r.is_some_and(|r| r.sid == s.sid || s.sid == SOMEWHERE && r.sid != OWN) && (s.local.ip().is_unspecified() || s.local.ip() == c.local.ip()));
        let owner = r.filter(|r| came || r.last > since && !other()).and_then(|r| r.doors.owner(UDP, c.local, came));
        let known = |w: &Who| !matches!(w.how, How::NotYet | How::Gone);
        let who = match (owner, maker) {
            (Some(w), _) if known(&w) => w,
            (_, Some(m)) => adopt(m.clone(), None, &place),
            _ if self.named => return,
            // the next look finds the socket, if there still is one
            (None, _) if r.is_some_and(|r| r.place.is_one_of_several() || r.last > since && r.doors.at(UDP, c.local).next().is_none()) => Who { place, how: How::Gone, ..Default::default() },
            _ => Who { place, ..Default::default() },
        };
        self.named = known(&who);
        if self.conn.who != who {
            Arc::make_mut(&mut self.conn).who = who;
        }
    }

    fn miss(&mut self, now: Now) {
        self.missing = Some(now);
        self.no_rate();
    }

    /// The last look didn't have it.
    fn no_rate(&mut self) {
        if self.conn.rx_rate.is_some() || self.conn.tx_rate.is_some() {
            let c = Arc::make_mut(&mut self.conn);
            (c.rx_rate, c.tx_rate) = (None, None);
        }
    }

    /// Take over what a close message says. It never lowers or blanks what a look has found: a program
    /// that closes with SO_LINGER 0 has the kernel clear counters and remote port first.
    fn told(&mut self, s: &Sock) {
        let c = Arc::make_mut(&mut self.conn);
        // no port is a sign that it was cleared, unless a look has seen it connected to port 0
        let no_port = s.remote.port() == 0 && (self.look == 0 || c.remote.port() != 0);
        let asked = c.kernel_state == "SYN-SENT";
        c.kernel_state = "CLOSE";
        if s.remote.port() != 0 {
            c.remote = s.remote;
        }
        let Some(t) = s.tcp else {
            c.state = if asked && !self.opened { State::Failed } else { State::Closed };
            // without counters, the totals of a TCP connection are only those of the last look
            c.end = if c.l4 == UDP { End::Told } else { End::Missed };
            return;
        };
        self.opened |= t.rcv_space > 0 || t.rx > 0 || t.tx > 0;
        let (rx, tx) = (c.rx.unwrap_or(0), c.tx.unwrap_or(0));
        let cleared = self.opened && (no_port || t.rx < rx || t.tx < tx);
        c.state = if self.opened { State::Closed } else { State::Failed };
        c.end = if cleared { End::Reset } else { End::Told };
        if !cleared {
            (c.rx, c.tx) = (Some(rx.max(t.rx)), Some(tx.max(t.tx)));
            c.resent = Some(t.resent.max(c.resent.unwrap_or(0)));
            c.rtt_us = Some(t.rtt_us).filter(|r| *r > 0).or(c.rtt_us);
        }
    }

    /// Look its program up. `me`: whose processes can be looked into; None: everybody's (root). `maker`: who made
    /// the socket, where the kernel noted it.
    fn find(&mut self, holder: &dyn Fn(u32) -> Option<Who>, me: Option<u32>, doors: Option<&Doors>, place: &Place, maker: Option<&Born>) {
        let c = &*self.conn;
        let of = |how| Who { uid: c.who.uid, place: place.clone(), how, ..Default::default() };
        let over = c.state.over();
        let came_in = || if c.out == Some(false) { doors.and_then(|d| d.behind(c.l4, c.local)) } else { None };
        let hidden = me.is_some_and(|m| c.who.uid.is_some_and(|u| u != m));
        // that nobody finds a process with one which is closed says nothing about whose it was
        let answer = |w: &Who| w.how != How::NotYet && (w.how == How::Holder || maker.is_none()) && (!matches!(w.how, How::Nobody | How::NeedsRoot) || !(over || self.let_go));
        let who = if let Some(w) = self.inode.and_then(holder).filter(answer) {
            self.named = true;
            adopt(w, c.who.uid, place)
        } else if self.named {
            return;
        } else if let Some(m) = maker.and_then(|b| b.who.as_ref()) {
            // another process can have it by now: that one is still looked for while it is open
            self.named = over || self.let_go;
            adopt(m.clone(), c.who.uid, place)
        } else if over || self.let_go {
            // nobody can find it any more; the listener's name may still come
            match came_in() {
                Some(w) => {
                    self.named = over;
                    w
                }
                None if hidden => of(How::NeedsRoot),
                None => {
                    self.named = over && self.inode.is_none() && c.out == Some(true) && maker.is_none();
                    of(How::Gone)
                }
            }
        } else if self.inode.is_some() {
            of(if hidden { How::NeedsRoot } else { How::NotYet })
        } else if c.out == Some(false) {
            // no program has accepted it yet
            came_in().unwrap_or_else(|| of(How::NotYet))
        } else if c.state == State::Ending && c.kernel_state != "CLOSE-WAIT" {
            of(How::Gone)
        } else {
            // Still no program has accepted it, whoever listens for it (a proxy takes connections meant for
            // other addresses). The kernel's own sockets do have an inode: only the finder can tell those.
            of(How::NotYet)
        };
        if self.conn.who != who {
            Arc::make_mut(&mut self.conn).who = who;
        }
    }
}

/// What the finder found, with what the socket itself says where that is silent.
fn adopt(mut w: Who, uid: Option<u32>, place: &Place) -> Who {
    // whose the socket is, not what its program has become since: that stays the same to its end
    w.uid = uid.or(w.uid);
    // The socket is where it was listed, wherever its program is: systemd hands one of this machine's to a
    // service with a network of its own. A container says more, also one that uses this machine's network
    if matches!(w.place.engine, "" | "namespace") {
        w.place = place.clone();
    } else if w.place.ns == 0 {
        w.place.ns = place.ns;
    }
    w
}

/// One network namespace.
struct Room {
    sid: u32,
    place: Place,
    /// Looks at it so far.
    look: u64,
    /// It was there before the first look at it: how old its connections are isn't known.
    unread: bool,
    /// When the first look had read it, where that finds what was there before.
    first: Option<Duration>,
    /// When the last look began.
    last: Duration,
    rows: HashMap<u64, Row>,
    /// Their cookies by both ends, as of the last look; empty while nobody asks for it.
    ends: HashMap<(u8, SocketAddr, SocketAddr), u64>,
    /// Connections left out, now and at the look before: their cookies in order.
    left: Vec<u64>,
    left_before: Vec<u64>,
    /// How many of them have closed since, and how many more there are than are remembered.
    left_closed: usize,
    left_more: usize,
    doors: Doors,
}

impl Room {
    /// The row of a socket with exactly these ends.
    fn row(&self, l4: u8, local: SocketAddr, remote: SocketAddr) -> Option<&Row> {
        self.rows.get(self.ends.get(&(l4, local, remote))?).filter(|r| (r.conn.local, r.conn.remote) == (local, remote))
    }
    fn index(&mut self) {
        self.ends.clear();
        self.ends.extend(self.rows.iter().map(|(cookie, r)| ((r.conn.l4, r.conn.local, r.conn.remote), *cookie)));
    }
    /// Whether the connection was there and left out.
    fn was_left(&self, cookie: u64) -> bool {
        [&self.left, &self.left_before].iter().any(|v| v.binary_search(&cookie).is_ok())
    }
    fn left_out(&self) -> usize {
        (self.left.len() + self.left_more).saturating_sub(self.left_closed)
    }
}

/// A connection that is over.
struct Over {
    row: Row,
    at: Duration,
    /// The namespace it was in; [`SOMEWHERE`] with the number the message gave.
    sid: u32,
    nsid: Option<i32>,
}

/// Cookies of closed sockets, oldest first, with their local ports.
#[derive(Default)]
struct Memory {
    of: HashMap<Key, u16>,
    order: VecDeque<(Duration, Key)>,
}

impl Memory {
    fn add(&mut self, k: Key, port: u16, at: Duration) {
        if self.of.insert(k, port).is_none() {
            self.order.push_back((at, k));
        }
        while self.order.len() > GONE_MAX {
            self.drop_first();
        }
    }
    fn drop_first(&mut self) {
        if let Some((_, k)) = self.order.pop_front() {
            self.of.remove(&k);
        }
    }
    fn older(&mut self, than: Duration) {
        while self.order.front().is_some_and(|(at, _)| *at < than) {
            self.drop_first();
        }
    }
}

/// A change that waits to be taken, and since when.
struct Event {
    change: Change,
    key: Key,
    at: Duration,
}

/// Who made a socket: as the kernel noted it, and once its process has been looked up.
struct Born {
    birth: Birth,
    who: Option<Who>,
}

/// Asks the kernel who made the socket with this cookie.
pub type Births = Arc<dyn Fn(u64) -> Option<Birth> + Send + Sync>;

/// A UDP socket that has closed. Its other end is one without a port when it was open for any.
struct Shut {
    sid: u32,
    cookie: u64,
    local: SocketAddr,
    remote: SocketAddr,
    at: Now,
    /// Who held it, when that was known.
    who: Option<Who>,
}

impl Shut {
    /// Whether what was said between these ends can have been its.
    fn fits(&self, e: &Ends) -> bool {
        (self.sid == e.sid || self.sid == SOMEWHERE && e.sid != OWN) && self.local.port() == e.port && (self.local.ip().is_unspecified() || self.local.ip() == e.ip) && (self.remote.port() == 0 || self.remote == e.remote)
    }
}

/// How sure it is whose an end of a flow is: its packets have told; they will, in a moment; or only its address says so.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sure {
    Told,
    Soon,
    Guess,
}

/// The bookkeeping. Every method is told the time.
pub struct Table {
    /// What the engine knows and the table doesn't; the counts are filled in for each snapshot.
    pub status: Status,
    /// The ports outgoing connections get, in this machine's own namespace.
    pub ports: (u16, u16),
    /// The user whose processes can be looked into without root.
    me: u32,
    /// The newest time told.
    last: Now,
    /// Whole looks so far (see [`Table::tidy`]).
    rounds: u64,
    next_id: u64,
    next_sid: u32,
    /// This machine's own namespace, then the others by their `sid`; and where each is, by its inode.
    rooms: Vec<Room>,
    at: HashMap<u64, usize>,
    /// Those that have gone lately, and when they were seen last.
    left: Vec<(u32, Duration)>,
    /// What each number is, and the namespaces that have one.
    numbers: HashMap<i32, Place>,
    numbered: HashSet<u64>,
    /// Since when the containers are there, by their namespaces.
    pub begun: HashMap<u64, Duration>,
    closed: HashMap<Key, Over>,
    /// With so many closed ones some are forgotten at once, and not only at the next look.
    full: usize,
    told: Memory,
    missed: Memory,
    events: Option<VecDeque<Event>>,
    /// Where addresses are at home, and whether rows are kept by their ends too: as soon as somebody asks.
    pub homes: Arc<Homes>,
    indexed: bool,
    /// A line waits for the packets of a container whose address isn't known yet.
    homeless: bool,
    /// Asks the kernel who made a socket, while it notes that; and what it said, by cookie. And when its clock of these began, in
    /// wall clock milliseconds.
    pub births: Option<Births>,
    pub boot: i64,
    born: HashMap<u64, Born>,
    /// Of those, the ones that nobody has looked up yet.
    newborn: Vec<u64>,
    /// What packets show, while they are read.
    talks: Option<Talks>,
    /// UDP connections that only packets show, of sockets that are open for any other end.
    spoken: BTreeMap<Ends, Row>,
    /// How many of these came in, and how many went out: counted at each look, and kept since.
    kinds: [usize; 2],
    /// The closed connections that these ends had, the last one at the end.
    late: HashMap<Ends, Vec<Key>>,
    /// UDP sockets that have closed, by port, and the port of each in the order they did; and closed connections whose port the
    /// kernel forgot, by this end's port and the other end's address, with when they did.
    lately: HashMap<u16, VecDeque<Shut>>,
    shut: VecDeque<u16>,
    portless: HashMap<(u16, IpAddr), VecDeque<(i64, Key)>>,
    /// The ends of sockets that closed in another namespace where nobody was known to have that address, and of which no packet was told
    /// yet: in which one, and when.
    brief: HashMap<(u8, SocketAddr, SocketAddr), (u32, Duration)>,
    /// The IDs of containers whose names an engine is asked for, now or in a moment.
    asked: HashSet<String>,
    /// How often the rows of `spoken` were counted.
    #[cfg(test)]
    counted: usize,
}

impl Table {
    /// `keep_changes`: remember each [`Change`] until [`Table::changes`] takes it.
    pub fn new(now: Now, keep_changes: bool) -> Table {
        let mut t = Table { status: Status { since: now.wall, ..Default::default() }, ports: OWN_PORTS, me: crate::util::euid(), last: now, rounds: 0, next_id: 1, next_sid: OWN, rooms: Vec::new(), at: HashMap::new(), left: Vec::new(), numbers: HashMap::new(), numbered: HashSet::new(), begun: HashMap::new(), closed: HashMap::new(), full: 2 * CLOSED_MAX, told: Memory::default(), missed: Memory::default(), events: keep_changes.then(VecDeque::new), homes: Arc::default(), indexed: false, homeless: false, births: None, boot: 0, born: HashMap::new(), newborn: Vec::new(), talks: None, spoken: BTreeMap::new(), kinds: [0; 2], late: HashMap::new(), lately: HashMap::new(), shut: VecDeque::new(), portless: HashMap::new(), brief: HashMap::new(), asked: HashSet::new(), #[cfg(test)] counted: 0 };
        t.room(&Place::default());
        t
    }

    /// The same list begun anew: numbers of rows go on, so that none is used twice.
    fn anew(&self, now: Now) -> Table {
        let mut t = Table { next_id: self.next_id, ports: self.ports, me: self.me, homes: self.homes.clone(), indexed: self.indexed, births: self.births.clone(), boot: self.boot, ..Table::new(now, self.events.is_some()) };
        t.talks = self.talks.as_ref().map(|o| Talks::new(self.homes.clone(), o.whole, o.since));
        t.status.closer = self.status.closer.clone();
        t
    }

    /// Where a namespace is kept, made when it is new.
    fn room(&mut self, place: &Place) -> usize {
        let own = place.engine.is_empty();
        if let Some(i) = if own { (!self.rooms.is_empty()).then_some(0) } else { self.at.get(&place.ns).copied() } {
            if self.rooms[i].place != *place {
                self.rooms[i].place = place.clone();
            }
            return i;
        }
        if !own {
            self.at.insert(place.ns, self.rooms.len());
        }
        self.rooms.push(Room { sid: self.next_sid, place: place.clone(), look: 0, unread: false, first: None, last: Duration::ZERO, rows: HashMap::new(), ends: HashMap::new(), left: Vec::new(), left_before: Vec::new(), left_closed: 0, left_more: 0, doors: Doors::default() });
        self.next_sid += 1;
        self.rooms.len() - 1
    }

    fn by_sid(rooms: &[Room], sid: u32) -> Option<&Room> {
        rooms.binary_search_by_key(&sid, |r| r.sid).ok().map(|i| &rooms[i])
    }

    /// Whether the kernel reports closes in this namespace: it does so for one that has a number here.
    fn heard(&self, i: usize) -> bool {
        let r = &self.rooms[i];
        self.status.no_closes.is_none() && self.status.no_diag.is_none() && (r.sid == OWN || self.numbered.contains(&r.place.ns))
    }

    /// Whether the kernel said that the socket is closed: that is final. One that was only missing can come
    /// back, connected anew. A message from a namespace without a known number is matched by the port as well.
    fn is_gone(told: &Memory, sid: u32, s: &Sock) -> bool {
        told.of.contains_key(&(sid, s.cookie)) || (sid != OWN && told.of.get(&(SOMEWHERE, s.cookie)) == Some(&s.local.port()))
    }

    /// The socket has another connection now: what is closed under its cookie stays as it is.
    fn used_again(&mut self, key: Key) {
        self.missed.of.remove(&key);
        if let Some(o) = self.closed.remove(&key) {
            let new = (BEFORE, o.row.conn.id);
            let late = self.late.get_mut(&Ends::new(o.sid, o.row.conn.l4, o.row.conn.local, o.row.conn.remote));
            late.into_iter().flatten().chain(self.portless.values_mut().flatten().map(|x| &mut x.1)).filter(|k| **k == key).for_each(|k| *k = new);
            self.closed.insert(new, o);
        }
    }

    fn event(&mut self, key: Key, change: Change) {
        let at = self.last.mono;
        let Some(v) = &mut self.events else { return };
        // when nobody takes them the rest is told as lost, once
        let change = if v.len() < CHANGES_MAX { change } else { Change::Lost };
        if !(matches!(change, Change::Lost) && v.back().is_some_and(|e| matches!(e.change, Change::Lost))) {
            v.push_back(Event { change, key, at });
        }
    }

    /// There is a namespace here that couldn't be read: if it can be later, its connections aren't new. What
    /// is known of them stays, but how fast they are isn't known.
    pub fn unread(&mut self, place: &Place) {
        let i = self.room(place);
        self.rooms[i].unread = self.rooms[i].look == 0;
        for row in self.rooms[i].rows.values_mut() {
            row.no_rate();
        }
    }

    /// Everything one network namespace has now. What was there at the last look and is missing here
    /// has closed; where the kernel reports closes, its message gets until the next look to arrive.
    pub fn dump(&mut self, place: &Place, socks: &[Sock], now: Now) {
        self.last = now;
        let i = self.room(place);
        let (heard, by_proc) = (self.heard(i), self.status.no_diag.is_some());
        let r = &mut self.rooms[i];
        let ports = if r.sid == OWN { self.ports } else { OWN_PORTS };
        let already = r.look == 0 && (self.rounds == 0 || r.unread);
        r.look += 1;
        r.last = now.mono;
        r.unread = false;
        if already {
            r.first = Some(now.mono);
        }
        let (sid, look) = (r.sid, r.look);
        let mut made: Vec<u64> = Vec::new();
        for s in socks.iter().filter(|s| is_door(s)) {
            if r.doors.see(s, &r.place, look) {
                made.push(s.cookie);
            }
        }
        r.doors.age(look);
        // while packets are read, who only knocks is counted by them ([`Try`])
        let knocks = |r: &Room, s: &Sock| matches!(s.state, 3 | 12) && s.inode.is_none() && !r.rows.contains_key(&s.cookie);
        let whole = self.talks.as_ref().is_some_and(|t| t.whole);
        let mut new = Vec::new();
        let mut again: HashSet<u64> = HashSet::new();
        for (n, s) in socks.iter().enumerate().filter(|(_, s)| is_conn(s, by_proc)) {
            if whole && knocks(r, s) {
                continue;
            }
            if let Some(row) = r.rows.get_mut(&s.cookie).filter(|row| !another(&row.conn, s)) {
                row.see(s, look, now);
                row.turn(s, || direction(Some(&r.doors), ports, s.l4, s.state, s.tcp.is_some_and(|t| t.odd), s.local, s.remote));
            } else if !Self::is_gone(&self.told, sid, s) {
                if r.rows.contains_key(&s.cookie) || self.missed.of.contains_key(&(sid, s.cookie)) {
                    again.insert(s.cookie);
                }
                new.push((n, proof(s).or(s.tcp.and_then(|t| t.seems)).or_else(|| direction(Some(&r.doors), ports, s.l4, s.state, s.tcp.is_some_and(|t| t.odd), s.local, s.remote))));
            }
        }
        let mut over: Vec<(u64, u64)> = Vec::new();
        for (cookie, row) in r.rows.iter_mut().filter(|(_, row)| row.look != look) {
            if row.missing.is_some() || !heard || again.contains(cookie) {
                over.push((row.conn.id, *cookie));
            } else {
                row.miss(now);
            }
        }
        over.sort_unstable();
        for (_, cookie) in over {
            if let Some(row) = self.rooms[i].rows.remove(&cookie) {
                self.end(i, cookie, row, None, now);
            }
        }
        for cookie in again {
            self.used_again((sid, cookie));
        }
        self.admit(i, socks, new, already, now);
        made.into_iter().for_each(|c| self.note(c));
        if self.indexed {
            self.rooms[i].index();
            self.reunite(i, now);
        }
    }

    /// That was all of it, and this is when: reading very many sockets takes a while.
    fn read(&mut self, place: &Place, now: Now) {
        let i = self.room(place);
        let r = &mut self.rooms[i];
        if r.look == 1 && r.first.is_some() {
            r.first = Some(now.mono);
        }
    }

    /// Make rows of the connections not known yet, as far as [`ROWS_MAX`] goes; the rest is counted. Those
    /// that went out, those that came in and those within this machine have a share of the places each, so
    /// that nobody who opens ten thousands of one kind pushes the others out. Of each kind those that moved
    /// the most stay.
    fn admit(&mut self, i: usize, socks: &[Sock], mut new: Vec<(usize, Option<bool>)>, already: bool, now: Now) {
        let rows: usize = self.rooms.iter().map(|r| r.rows.len()).sum();
        let room = &mut self.rooms[i];
        let full = room.left_more > 0;
        room.left_before = std::mem::take(&mut room.left);
        (room.left_closed, room.left_more) = (0, 0);
        if rows + new.len() > ROWS_MAX {
            // the greatest stay; of equals the row that is there, then the older one
            type Rank = ((u64, bool, Reverse<u64>), usize, u64);
            let mut kinds: [Vec<Rank>; 3] = Default::default();
            let kind = |local: bool, out: Option<bool>| if local { 2 } else { usize::from(out != Some(true)) };
            for (at, r) in self.rooms.iter().enumerate() {
                for (cookie, Row { conn: c, .. }) in &r.rows {
                    kinds[kind(c.local_only(), c.out)].push(((c.rx.unwrap_or(0).saturating_add(c.tx.unwrap_or(0)), true, Reverse(c.id)), at, *cookie));
                }
            }
            for (k, (n, out)) in new.iter().enumerate() {
                let s = &socks[*n];
                kinds[kind(within(s.local, s.remote), *out)].push(((s.tcp.map_or(0, |t| t.rx.saturating_add(t.tx)), false, Reverse(k as u64)), usize::MAX, k as u64));
            }
            // what one kind leaves of its share is the next ones'
            let mut places = [ROWS_MAX / 2, ROWS_MAX / 4, ROWS_MAX / 4];
            (0..3).for_each(|k| places[k] = places[k].min(kinds[k].len()));
            let mut free = ROWS_MAX - places.iter().sum::<usize>();
            for k in 0..3 {
                let more = free.min(kinds[k].len() - places[k]);
                (places[k], free) = (places[k] + more, free - more);
            }
            let mut stays = vec![true; new.len()];
            let mut over: Vec<Rank> = Vec::new();
            for (mut v, n) in kinds.into_iter().zip(places) {
                if n < v.len() {
                    v.select_nth_unstable_by(n, |a, b| b.0.cmp(&a.0));
                    over.extend(v.drain(n..));
                }
            }
            for (_, at, which) in over {
                let (at, cookie) = if at == usize::MAX {
                    stays[which as usize] = false;
                    (i, socks[new[which as usize].0].cookie)
                } else {
                    self.rooms[at].rows.remove(&which);
                    (at, which)
                };
                self.rooms[at].left.push(cookie);
            }
            let mut stays = stays.into_iter();
            new.retain(|_| stays.next() == Some(true));
            let mut space = LEFT_MAX;
            for r in &mut self.rooms {
                r.left.sort_unstable();
                r.left.dedup();
                r.left_more += r.left.len().saturating_sub(space);
                r.left.truncate(space);
                space -= r.left.len();
            }
        }
        let (mut events, mut made) = (Vec::new(), Vec::new());
        let r = &mut self.rooms[i];
        for (n, out) in new {
            let s = &socks[n];
            if let Entry::Vacant(e) = r.rows.entry(s.cookie) {
                let known = already || full || r.left_before.binary_search(&s.cookie).is_ok();
                made.push(s.cookie);
                // packets have shown it before the kernel did
                if s.l4 == UDP
                    && let Some(old) = self.spoken.remove(&Ends::new(r.sid, UDP, s.local, s.remote))
                {
                    let n = &mut self.kinds[usize::from(old.conn.out == Some(true))];
                    *n = n.saturating_sub(1);
                    e.insert(old.taken(s, r.look));
                    continue;
                }
                let mut row = Row::new(self.next_id, s, &r.place, (!known).then_some(now.wall), out, r.look, now);
                self.next_id += 1;
                if s.l4 == UDP && !known && self.talks.as_ref().is_some_and(|t| t.whole) && self.homes.hears(&r.place, s.local.ip()) {
                    row.told = false;
                    Arc::make_mut(&mut row.conn).state = State::Idle;
                    e.insert(row);
                    continue;
                }
                if already {
                    events.push(((r.sid, s.cookie), Change::Already(row.conn.clone())));
                } else if !known {
                    events.push(((r.sid, s.cookie), Change::Opened(row.conn.clone())));
                }
                e.insert(row);
            }
        }
        for (key, change) in events {
            self.event(key, change);
        }
        made.into_iter().for_each(|c| self.note(c));
    }

    /// A connection of the namespace at `i` is over: as the kernel told it, or missing at a look.
    fn end(&mut self, i: usize, cookie: u64, mut row: Row, told: Option<&Sock>, now: Now) {
        let heard = self.heard(i);
        let r = &self.rooms[i];
        let at = if told.is_some() { now } else { row.missing.unwrap_or(now) };
        match told {
            Some(s) => {
                row.told(s);
                row.turn(s, || None);
            }
            None => {
                // one that opened would have been reported, where closes are
                let failed = !row.opened && (row.conn.kernel_state == "SYN-SENT" || (heard && row.conn.kernel_state == "SYN-RECV"));
                let c = Arc::make_mut(&mut row.conn);
                (c.state, c.end) = (if failed { State::Failed } else { State::Closed }, End::Missed);
            }
        }
        // connected, and no packet of it was read: nobody has been told that it opened
        if !row.told {
            let memory = if told.is_some() { &mut self.told } else { &mut self.missed };
            return memory.add((r.sid, cookie), row.conn.local.port(), now.mono);
        }
        let c = Arc::make_mut(&mut row.conn);
        (c.rx_rate, c.tx_rate) = (None, None);
        c.closed = Some(at.wall.max(c.opened.unwrap_or(at.wall)));
        self.over((r.sid, cookie), Over { row, at: now.mono, sid: r.sid, nsid: None }, told.is_some(), false);
    }

    /// Keep a closed connection, and that its cookie is. `new`: nobody has been told that it opened.
    fn over(&mut self, key: Key, mut o: Over, told: bool, new: bool) {
        // what can be said without the finder, which is asked at the next look
        if o.row.conn.who.how == How::NotYet {
            let r = Self::by_sid(&self.rooms, o.sid).filter(|r| r.look > 0);
            let place = o.row.conn.who.place.clone();
            let maker = self.born.get(&o.row.cookie);
            o.row.find(&|_| None, self.status.not_root.then_some(self.me), r.map(|r| &r.doors), &place, maker);
        }
        if key.0 != BEFORE {
            let memory = if told { &mut self.told } else { &mut self.missed };
            memory.add(key, o.row.conn.local.port(), o.at);
        }
        if self.talks.is_some() {
            self.last_words(key, &mut o);
        }
        if new {
            self.event(key, Change::Opened(o.row.conn.clone()));
        }
        self.event(key, Change::Closed(o.row.conn.clone()));
        self.closed.insert(key, o);
        // the message thread can hand over many between two looks
        if self.closed.len() >= self.full {
            self.trim();
        }
    }

    /// The kernel closed a socket, in the namespace with this number (None: this machine's own).
    pub fn close(&mut self, s: &Sock, nsid: Option<i32>, now: Now) {
        // rows made from /proc/net have no cookies to match
        if self.status.no_diag.is_some() {
            return;
        }
        self.last = Now { wall: now.wall, mono: now.mono.max(self.last.mono) };
        let port = s.local.port();
        let known = nsid.and_then(|n| self.numbers.get(&n)).cloned();
        let unknown = nsid.is_some() && known.is_none();
        let i = match known {
            Some(p) => Some(self.room(&p)),
            // no number known yet: a row with this cookie and port says which it is, in a namespace that has
            // no other number (the copies of a container have the same cookies and ports on older kernels)
            None if unknown => self.rooms.iter().position(|r| r.sid != OWN && r.rows.get(&s.cookie).is_some_and(|row| (row.conn.l4, row.conn.local.port()) == (s.l4, port)) && !self.numbered.contains(&r.place.ns)),
            None => Some(0),
        };
        let sid = i.map_or(SOMEWHERE, |i| self.rooms[i].sid);
        let key = (sid, s.cookie);
        if Self::is_gone(&self.told, sid, s) {
            return;
        }
        if unknown {
            self.told.add((SOMEWHERE, s.cookie), port, now.mono);
        }
        if !self.born.contains_key(&s.cookie) {
            self.note(s.cookie);
        }
        if s.l4 == UDP && self.talks.is_some() {
            self.shut(s, sid, now);
        }
        // found missing before: the message has the true totals
        let late = if sid == SOMEWHERE {
            let same = |k: &Key, c: &Conn| k.0 != OWN && k.1 == s.cookie && c.end == End::Missed && c.local.port() == port;
            self.closed.iter().find(|(k, o)| same(k, &o.row.conn)).map(|(k, _)| *k).or_else(|| (self.missed.of.get(&key) == Some(&port)).then_some(key))
        } else {
            self.missed.of.contains_key(&key).then_some(key)
        };
        if let Some(k) = late {
            if !self.closed.get(&k).map_or_else(|| port != 0 && self.missed.of.get(&k) != Some(&port), |o| another(&o.row.conn, s)) {
                if let Some(o) = self.closed.get_mut(&k).filter(|o| o.row.conn.end == End::Missed) {
                    o.row.told(s);
                }
                self.told.add(k, port, now.mono);
                return;
            }
            self.used_again(k);
        }
        if let Some(i) = i {
            // a UDP socket can have been without another end at the look before, and what listened can
            // have been connected since
            if let Some(row) = self.rooms[i].rows.remove(&s.cookie) {
                if !another(&row.conn, s) {
                    return self.end(i, s.cookie, row, Some(s), now);
                }
                self.end(i, s.cookie, row, None, now);
                self.used_again(key);
            } else if self.rooms[i].doors.all.contains_key(&s.cookie) && (s.l4 != TCP || s.remote.ip().is_unspecified()) {
                return;
            }
        }
        self.told.add(key, port, now.mono);
        let left = i.is_some_and(|i| self.rooms[i].was_left(s.cookie));
        if let Some(r) = i.map(|i| &mut self.rooms[i])
            && r.left.binary_search(&s.cookie).is_ok()
        {
            r.left_closed += 1;
        }
        // UDP sockets are connected without sending (getaddrinfo sorts addresses that way), and a TCP
        // socket that never had another end was no connection
        if s.l4 != TCP || s.remote.ip().is_unspecified() {
            return;
        }
        let r = i.map(|i| &self.rooms[i]);
        // new since the last look: only where there was one, or could have been
        let new = !left && r.is_some_and(|r| r.left_more == 0 && if r.look > 0 { r.first.is_none_or(|t| self.last.mono >= t + FIRST) } else { self.rounds > 0 && !r.unread });
        let place = match (r, nsid) {
            (Some(r), _) => r.place.clone(),
            (None, n) => Place { ns: 0, engine: "namespace", id: String::new(), name: n.map(|n| format!("nsid {n}")).unwrap_or_default() },
        };
        let ports = if sid == OWN { self.ports } else { OWN_PORTS };
        let out = proof(s).or_else(|| direction(r.filter(|r| r.look > 0).map(|r| &r.doors), ports, s.l4, 7, false, s.local, s.remote));
        let bare = Sock { tcp: None, uid: None, inode: None, ..s.clone() };
        let mut row = Row::new(self.next_id, &bare, &place, new.then_some(now.wall), out, 0, now);
        row.sure = proof(s).is_some();
        self.next_id += 1;
        row.opened = false;
        row.told(s);
        Arc::make_mut(&mut row.conn).closed = Some(now.wall);
        let new = new && row.opened;
        self.over(key, Over { row, at: now.mono, sid, nsid }, true, new);
    }

    /// The same, with who made the socket, where the kernel had noted that.
    fn close_noted(&mut self, (s, nsid, now, birth): (Sock, Option<i32>, Now, Option<Birth>)) {
        if let Some(b) = birth {
            self.bear(s.cookie, b);
        }
        self.close(&s, nsid, now);
    }

    /// The kernel dropped messages.
    pub fn lost(&mut self, now: Now) {
        self.status.lost_at = Some(now.wall);
        self.event((SOMEWHERE, 0), Change::Lost);
    }

    /// The numbers close messages carry, and which namespace each is.
    pub fn numbers(&mut self, of: HashMap<i32, Place>) {
        self.numbered = of.values().map(|p| p.ns).collect();
        self.numbers = of;
        // Messages that came before their number was known. A number is given again as soon as its namespace has gone: a container
        // that began after the close isn't the one, and one that was there by then is, not the one that had the number before
        let since = self.last.mono.saturating_sub(Duration::from_secs(5));
        let fits = |p: &Place, o: &Over| match self.begun.get(&p.ns) {
            Some(t) => *t <= o.at && (o.sid == SOMEWHERE || o.row.conn.who.place.id != p.id),
            None => o.sid == SOMEWHERE,
        };
        let late: Vec<(Key, Place)> = self.closed.iter().filter(|(_, o)| o.at >= since).filter_map(|(k, o)| Some((*k, self.numbers.get(&o.nsid?).filter(|p| fits(p, o))?.clone()))).collect();
        for (k, place) in late {
            let i = self.room(&place);
            let sid = self.rooms[i].sid;
            if let Some(o) = self.closed.get_mut(&k) {
                o.sid = sid;
                let c = Arc::make_mut(&mut o.row.conn);
                if c.who.place.ns == 0 {
                    c.who.place = place;
                } else {
                    (c.who, o.row.named) = (Who { uid: c.who.uid, place, ..Default::default() }, false);
                }
                // what packets say of it can be known already, or come later
                if self.talks.is_some() {
                    let e = Ends::new(sid, c.l4, c.local, c.remote);
                    keep_late(&mut self.late, e, k);
                    self.join(&e, self.last);
                }
            }
        }
    }

    /// The other namespaces there are now: connections in one that has gone are over.
    pub fn only(&mut self, alive: &[u64], now: Now) {
        self.last = now;
        let alive: HashSet<u64> = alive.iter().copied().collect();
        let stays = |r: &Room| r.sid == OWN || alive.contains(&r.place.ns) || r.place.is_one_of_several();
        let gone: Vec<usize> = (0..self.rooms.len()).filter(|i| !stays(&self.rooms[*i])).collect();
        if gone.is_empty() {
            return;
        }
        for i in gone {
            let mut rows: Vec<(u64, Row)> = self.rooms[i].rows.drain().collect();
            rows.sort_unstable_by_key(|(_, row)| row.conn.id);
            let sid = self.rooms[i].sid;
            let spoken: Vec<Ends> = self.spoken.keys().filter(|e| e.sid == sid).copied().collect();
            spoken.iter().for_each(|e| self.hush(e, now.wall, false, now));
            for (cookie, row) in rows {
                // the kernel can go on closing it for minutes, and its message has a number nobody knows then
                self.missed.add((SOMEWHERE, cookie), row.conn.local.port(), now.mono);
                self.end(i, cookie, row, None, now);
            }
        }
        self.left.retain(|l| now.mono.saturating_sub(l.1) < SHUT_FOR);
        self.left.extend(self.rooms.iter().filter(|r| !stays(r)).map(|r| (r.sid, r.last)));
        self.rooms.retain(stays);
        self.at = self.rooms.iter().enumerate().filter(|(_, r)| r.sid != OWN).map(|(i, r)| (r.place.ns, i)).collect();
    }

    /// The sockets whose program isn't known yet, for [`Finder::look`]; now and then all of them, since
    /// the finder notices only then that a socket has gone over to another process. Not those that can
    /// only be another user's or out of sight: that doesn't change by looking again.
    pub fn unnamed(&self) -> Vec<u32> {
        let (mut v, again) = (Vec::new(), self.rounds.is_multiple_of(ASK_AGAIN));
        // (one of this user's own can be handed on to a program that may be looked into)
        let me = self.status.not_root.then_some(self.me);
        let hopeless = |row: &Row| match row.conn.who.how {
            How::NeedsRoot => row.conn.who.uid != me,
            how => how == How::Unseen,
        };
        for r in &self.rooms {
            v.extend(r.doors.all.values().filter(|d| d.who.how == How::NotYet || again && d.who.how == How::Holder || d.who.how == How::NeedsRoot && d.who.uid == me).filter_map(|d| d.inode));
            v.extend(r.rows.values().filter(|row| (again || !row.named) && !row.let_go && !hopeless(row)).filter_map(|row| row.inode));
        }
        // a socket the kernel lists no more can still be open: its other end reset it
        v.extend(self.closed.values().filter(|o| !o.row.named && o.row.conn.end == End::Missed && !hopeless(&o.row)).filter_map(|o| o.row.inode));
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Every socket the finder has to remember.
    fn inodes(&self) -> HashSet<u32> {
        let live = self.rooms.iter().flat_map(|r| r.doors.all.values().filter_map(|d| d.inode).chain(r.rows.values().filter_map(|row| row.inode)));
        live.chain(self.closed.values().filter(|o| !o.row.named).filter_map(|o| o.row.inode)).collect()
    }

    /// Take over the programs the finder found, and the containers' names.
    pub fn name(&mut self, finder: &Finder, root: bool) {
        self.name_by(&|inode| finder.holder(inode), root);
        self.name_places(&|p| finder.named(p));
    }

    /// An engine tells a container's name some time after its program was found, and later than some of its
    /// connections last: it is put wherever the start of the ID still stands for it.
    fn name_places(&mut self, named: &dyn Fn(&Place) -> Naming) {
        let mut new: HashMap<(String, String), Place> = HashMap::new();
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        self.asked.clear();
        self.status.naming = false;
        let doors = self.rooms.iter().flat_map(|r| r.doors.all.values().map(|d| &d.who.place).chain(r.rows.values().map(|row| &row.conn.who.place)));
        for p in doors.chain(self.closed.values().map(|o| &o.row.conn.who.place)).filter(|p| p.nameless().is_some()) {
            if !seen.insert((&p.id, &p.name)) {
                continue;
            }
            match named(p) {
                Naming::Known(to) => {
                    new.insert((p.id.clone(), p.name.clone()), to);
                }
                Naming::Not => {}
                how => {
                    self.status.naming |= how == Naming::Asked;
                    self.asked.insert(p.id.clone());
                }
            }
        }
        if new.is_empty() {
            return;
        }
        let to = |p: &Place| new.iter().find(|((id, name), _)| (id, name) == (&p.id, &p.name)).map(|(_, n)| Place { ns: p.ns, ..n.clone() });
        for r in &mut self.rooms {
            for d in r.doors.all.values_mut() {
                if let Some(p) = to(&d.who.place) {
                    d.who.place = p;
                }
            }
        }
        for row in self.rooms.iter_mut().flat_map(|r| r.rows.values_mut()).chain(self.closed.values_mut().map(|o| &mut o.row)) {
            if let Some(p) = to(&row.conn.who.place) {
                Arc::make_mut(&mut row.conn).who.place = p;
            }
        }
    }

    fn name_by(&mut self, holder: &dyn Fn(u32) -> Option<Who>, root: bool) {
        self.status.not_root = !root;
        let me = (!root).then_some(self.me);
        let again = self.rounds.is_multiple_of(ASK_AGAIN);
        let born = &self.born;
        let maker = |cookie: u64| born.get(&cookie).and_then(|b| b.who.as_ref());
        for r in &mut self.rooms {
            for d in r.doors.all.values_mut().filter(|d| again || d.who.how != How::Holder) {
                if let Some(w) = d.inode.and_then(holder).filter(|w| w.how != How::NotYet && (w.how == How::Holder || maker(d.cookie).is_none())) {
                    d.who = adopt(w, d.who.uid, &r.place);
                } else if let Some(m) = maker(d.cookie).filter(|_| d.who.how != How::Holder) {
                    d.who = adopt(m.clone(), d.who.uid, &r.place);
                } else if d.who.how != How::Holder {
                    d.who.how = if me.is_some_and(|m| d.who.uid.is_some_and(|u| u != m)) { How::NeedsRoot } else { How::NotYet };
                }
            }
            for row in r.rows.values_mut().filter(|row| again || !row.named) {
                row.find(holder, me, Some(&r.doors), &r.place, born.get(&row.cookie));
            }
        }
        for (e, row) in self.spoken.iter_mut().filter(|(_, row)| again || !row.named) {
            let since = self.talks.as_ref().and_then(|t| t.all.get(e)).map_or(Duration::ZERO, |t| t.since);
            row.lend(Self::by_sid(&self.rooms, e.sid), maker(row.cookie), since, self.lately.get(&e.port));
        }
        let since = self.last.mono.saturating_sub(Duration::from_secs(10));
        // who began one within this machine the other end can say, where its own counters don't (it was reset, or its FIN went with
        // data) and what listened is gone
        let within = |r: &Row| r.conn.l4 == TCP && r.conn.local_only();
        let mut began: HashMap<(u32, SocketAddr, SocketAddr), bool> = HashMap::new();
        if self.closed.values().any(|o| !o.row.named && o.row.conn.out.is_none() && within(&o.row)) {
            let all = self.rooms.iter().flat_map(|r| r.rows.values().map(|row| (r.sid, row))).chain(self.closed.values().map(|o| (o.sid, &o.row)));
            began.extend(all.filter(|(_, r)| r.sure && within(r)).filter_map(|(sid, r)| Some(((sid, r.conn.remote, r.conn.local), !r.conn.out?))));
        }
        for o in self.closed.values_mut().filter(|o| !o.row.named) {
            let r = Self::by_sid(&self.rooms, o.sid).filter(|r| r.look > 0);
            let c = &o.row.conn;
            if c.out.is_none()
                && let Some(r) = r
                && let Some(out) = began.get(&(o.sid, c.local, c.remote)).copied().or_else(|| direction(Some(&r.doors), if r.sid == OWN { self.ports } else { OWN_PORTS }, c.l4, 7, false, c.local, c.remote))
            {
                Arc::make_mut(&mut o.row.conn).out = Some(out);
            }
            let place = o.row.conn.who.place.clone();
            o.row.find(holder, me, r.map(|r| &r.doors), &place, born.get(&o.row.cookie));
            // the finder has been asked; only a listener's name can still come, or which namespace it was in, or who made it
            let asked = born.get(&o.row.cookie).is_some_and(|b| b.who.is_none());
            o.row.named |= !asked && (o.at < since || ((r.is_some() || place.ns != 0) && o.row.conn.out != Some(false)));
        }
    }

    /// Forget closed connections that are too old or too many. It ends a look.
    pub fn tidy(&mut self, now: Now) {
        self.last = now;
        self.rounds += 1;
        self.age_talks(now);
        self.closed.retain(|_, o| now.mono.saturating_sub(o.at) <= CLOSED_FOR);
        self.trim();
        self.told.older(now.mono.saturating_sub(GONE_FOR));
    }

    /// Down to [`CLOSED_MAX`]: connections made from here stay longest, then those whose own program is
    /// known, then those with the listener's name; a flood from outside pushes out only its own kind.
    ///
    /// A line about one that has just closed waits for what packets say of it ([`Table::changes`]): that one stays until
    /// it is told of, unless there are as many as rows at all.
    fn trim(&mut self) {
        self.full = 2 * CLOSED_MAX;
        let Some(many) = self.closed.len().checked_sub(CLOSED_MAX).filter(|n| *n > 0) else { return };
        let untold = self.events.iter().flatten().filter(|e| matches!(&e.change, Change::Closed(c) if c.end != End::Missed)).map(|e| e.key);
        let untold: HashSet<Key> = if self.talks.is_some() && self.closed.len() < ROWS_MAX { untold.collect() } else { HashSet::new() };
        let worth = |c: &Conn| match c.who.how {
            _ if c.local_only() => 0,
            _ if c.out == Some(true) => 4,
            // anybody can send from any address, and gets the program that is there for all
            _ if c.l4 == UDP => 1,
            How::Holder => 3,
            _ if c.who.pid.is_some() => 2,
            _ => 1,
        };
        let mut all: Vec<(u8, Duration, u64, Key)> = self.closed.iter().filter(|(k, _)| !untold.contains(*k)).map(|(k, o)| (worth(&o.row.conn), o.at, o.row.conn.id, *k)).collect();
        if many < all.len() {
            all.select_nth_unstable(many - 1);
            all.truncate(many);
        }
        for (_, _, _, k) in &all {
            self.closed.remove(k);
        }
        self.full = self.full.max(2 * self.closed.len());
    }

    /// The list as it is now.
    pub fn snapshot(&self, seq: u64, now: Now) -> Snapshot {
        let open = || self.rooms.iter().flat_map(|r| r.rows.values()).chain(self.spoken.values());
        let mut rows: Vec<(bool, Option<i64>, u64, &Arc<Conn>)> = open().chain(self.closed.values().map(|o| &o.row)).map(|r| (r.conn.local_only(), r.conn.opened, r.conn.id, &r.conn)).collect();
        rows.sort_unstable_by(|a, b| {
            let within = || match (a.1, b.1) {
                (None, None) => {
                    let by = |c: &Conn| (c.who.name.is_empty(), c.who.pid);
                    by(a.3).0.cmp(&by(b.3).0).then_with(|| a.3.who.name.cmp(&b.3.who.name)).then_with(|| by(a.3).1.cmp(&by(b.3).1)).then(a.2.cmp(&b.2))
                }
                // by their numbers, which stay in order when the clock is set
                _ => a.1.is_none().cmp(&b.1.is_none()).then(b.2.cmp(&a.2)),
            };
            a.0.cmp(&b.0).then_with(within)
        });
        let mut udp: HashMap<u32, usize> = HashMap::new();
        for r in &self.rooms {
            let doors = r.doors.all.values().filter(|d| d.l4 == UDP && d.look == r.look).map(|d| &d.who);
            let held = r.rows.values().filter(|row| row.conn.l4 == UDP).map(|row| &row.conn.who);
            for pid in doors.chain(held).filter(|w| w.how == How::Holder).filter_map(|w| w.pid) {
                *udp.entry(pid).or_default() += 1;
            }
        }
        let left_out: usize = self.rooms.iter().map(Room::left_out).sum();
        // a reason only where there is something to explain
        let unseen = self.status.unseen.filter(|_| rows.iter().any(|r| r.3.who.how == How::Unseen));
        let mut status = Status { open: open().count() + left_out, closed: self.closed.len(), left_out, unseen, ..self.status.clone() };
        if let (Some(c), Some(t)) = (&mut status.closer, &self.talks) {
            (c.dropped, c.left_out, (c.tries, c.more_tries)) = (t.dropped, t.left_out(), t.tries(self.knocks()));
        }
        Snapshot { seq, at: now.wall, rows: rows.into_iter().map(|r| r.3.clone()).collect(), udp, status }
    }

    /// What happened since the last call, in order. A change whose program is still being looked up, or
    /// its container's name, is held back for up to [`NAME_WAIT`], and those after it too.
    pub fn changes(&mut self) -> Vec<Change> {
        let mut out = Vec::new();
        self.homeless = false;
        let Some(events) = &mut self.events else { return out };
        while let Some(e) = events.front_mut() {
            // (one that packets showed first can have got a socket of its own, or have closed)
            let spoken = |c: &Conn| {
                let mut at = self.rooms.iter().map(|r| r.sid).map(|sid| Ends::new(sid, c.l4, c.local, c.remote));
                let closed = |x: Ends| self.late.get(&x)?.last().and_then(|k| Some(&self.closed.get(k)?.row));
                at.find_map(|x| self.spoken.get(&x).or_else(|| Self::by_sid(&self.rooms, x.sid)?.row(x.l4, x.local(), x.remote)).or_else(|| closed(x)).filter(|r| r.conn.id == c.id))
            };
            let row = |c: &Conn| {
                let known = self.closed.get(&e.key).map(|o| &o.row).or_else(|| Self::by_sid(&self.rooms, e.key.0)?.rows.get(&e.key.1)).filter(|r| r.conn.id == c.id);
                known.or_else(|| spoken(c).filter(|_| e.key.0 == BEFORE))
            };
            let (known, over) = (matches!(e.change, Change::Already(_)), matches!(e.change, Change::Closed(_)));
            if let Change::Already(c) | Change::Opened(c) | Change::Closed(c) = &mut e.change
                && let Some(r) = row(c)
            {
                let looking = !r.named && matches!(r.conn.who.how, How::NotYet | How::Gone) || self.asked.contains(&r.conn.who.place.id);
                // its first bytes say what it is and whom it asked for, and its last ones are told within two seconds
                let sure = r.conn.seen.as_ref().is_some_and(|s| s.sure) && !over;
                // its packets aren't known as its own as long as nobody has looked whose its address is
                let (ip, sid) = (r.conn.local.ip(), self.closed.get(&e.key).map_or(e.key.0, |o| o.sid));
                let room = Self::by_sid(&self.rooms, sid).filter(|r| r.sid != OWN && !ip.is_unspecified() && !ip.is_loopback());
                let homeless = r.conn.seen.is_none() && room.is_some_and(|r| !self.homes.looked(&r.place, ip));
                // (of one interface only it isn't known whether anything comes)
                let listening = !known && !sure && self.talks.as_ref().is_some_and(|t| (t.whole || r.conn.seen.is_some()) && (homeless || !t.told_all(e.at + BATCH_REST)));
                if (looking || listening) && self.last.mono.saturating_sub(e.at) < NAME_WAIT {
                    self.homeless = listening && homeless;
                    break;
                }
                if over && r.conn.state.over() {
                    *c = r.conn.clone();
                } else if c.who != r.conn.who || c.out != r.conn.out || c.seen != r.conn.seen {
                    let c = Arc::make_mut(c);
                    (c.who, c.out, c.seen) = (r.conn.who.clone(), r.conn.out, r.conn.seen.clone());
                }
            }
            out.extend(events.pop_front().map(|e| e.change));
        }
        out
    }
}

/// The closer look: what packets show and who made a socket, joined with what the kernel lists.
impl Table {
    /// Ask the kernel who made a socket that is new here, while it notes that. It says who connected it last, as soon as
    /// somebody has: a socket can be made long before, and by another process.
    fn note(&mut self, cookie: u64) {
        if let Some(birth) = self.births.as_ref().filter(|_| cookie != 0).and_then(|ask| ask(cookie)) {
            self.bear(cookie, birth);
        }
    }

    /// The kernel said who made this socket.
    fn bear(&mut self, cookie: u64, birth: Birth) {
        if self.born.get(&cookie).is_none_or(|b| b.birth != birth) && self.born.len() < BORN_MAX {
            self.born.insert(cookie, Born { birth, who: None });
            self.newborn.push(cookie);
        }
    }

    /// Sockets whose maker isn't looked up yet: soon, before it has gone. The table is told by [`Table::makers`].
    pub fn newborn(&mut self) -> Vec<(u64, Birth)> {
        std::mem::take(&mut self.newborn).into_iter().filter_map(|c| Some((c, self.born.get(&c)?.birth.clone()))).collect()
    }

    pub fn makers(&mut self, v: Vec<(u64, Who)>) {
        for (cookie, who) in v {
            if let Some(b) = self.born.get_mut(&cookie) {
                b.who = Some(who);
            }
        }
    }

    /// The processes that made the sockets whose holder is still looked for.
    fn likely(&self) -> Vec<u32> {
        let rows = self.rooms.iter().flat_map(|r| r.rows.values()).filter(|r| !r.named).map(|r| r.cookie);
        let doors = self.rooms.iter().flat_map(|r| r.doors.all.values()).filter(|d| d.who.how != How::Holder).map(|d| d.cookie);
        let mut v: Vec<u32> = rows.chain(doors).filter_map(|c| Some(self.born.get(&c)?.birth.pid)).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Packets are read from now on; `whole`: those of every interface, so that whoever sends is seen sending.
    pub fn listen(&mut self, whole: bool, now: Now) {
        self.talks = Some(Talks::new(self.homes.clone(), whole, now));
        self.index();
    }

    /// They are read no more. What only they have shown is over as far as anybody knows, and how much UDP moves isn't
    /// counted any longer.
    pub fn deafen(&mut self, now: Now) {
        if self.talks.is_none() {
            return;
        }
        self.last.mono = self.last.mono.max(now.mono);
        let spoken: Vec<Ends> = self.spoken.keys().copied().collect();
        for e in spoken {
            let last = self.talks.as_ref().and_then(|t| t.all.get(&e)).map_or(now.wall, |t| t.last);
            self.hush(&e, last, false, now);
        }
        self.talks = None;
        self.late.clear();
        self.lately.clear();
        self.shut.clear();
        self.portless.clear();
        self.brief.clear();
        let mut events = Vec::new();
        for r in &mut self.rooms {
            for (cookie, row) in r.rows.iter_mut().filter(|(_, row)| row.conn.l4 == UDP) {
                let c = Arc::make_mut(&mut row.conn);
                (c.rx, c.tx, c.rx_rate, c.tx_rate, c.state) = (None, None, None, None, State::Open);
                if !std::mem::replace(&mut row.told, true) {
                    events.push(((r.sid, *cookie), Change::Opened(row.conn.clone())));
                }
            }
        }
        for (key, change) in events {
            self.event(key, change);
        }
    }

    /// Keep the rows by their ends too, from now on.
    fn index(&mut self) {
        if !std::mem::replace(&mut self.indexed, true) {
            self.rooms.iter_mut().for_each(Room::index);
        }
    }

    /// Where the addresses are at home now. What was heard of one that nobody knew comes back, to be asked about like new flows.
    pub fn house(&mut self, homes: Arc<Homes>, now: Now) -> Vec<Flow> {
        let before = std::mem::replace(&mut self.homes, homes.clone());
        let new = |ip| before.of(ip).is_empty() && !homes.of(ip).is_empty();
        // A container that took the place of another one has its address, and its first packets were taken for the other's, where
        // they didn't tell themselves. What has a row already is the other's, and what was said before that one was seen last. (UDP
        // goes on to the new one)
        let other = |e: &Ends, t: &Talk| {
            let (r, at) = (Self::by_sid(&self.rooms, e.sid), homes.of(e.ip));
            if !t.guessed || e.sid == OWN || at.is_empty() || r.is_some_and(|r| at.iter().any(|p| p.ns == r.place.ns)) {
                return false;
            }
            let last = r.map(|r| r.last).or_else(|| self.left.iter().find(|l| l.0 == e.sid).map(|l| l.1));
            if t.row == 0 { last.is_some_and(|last| t.since > last) } else { e.l4 == UDP }
        };
        let moved: Vec<(Ends, By)> = self.talks.iter().flat_map(|t| &t.all).filter(|(e, t)| other(e, t)).map(|(e, t)| (*e, t.by())).collect();
        for (e, by) in moved {
            self.hush(&e, now.wall, false, now);
            if let (Some((ends, _)), sure) = self.seat(e.l4, e.local(), e.remote, by, true)
                && let Some(talks) = &mut self.talks
            {
                talks.moved(&e, ends, sure == Sure::Guess, now);
                self.join(&ends, now);
            }
        }
        for (l4, local, remote, mut t) in self.talks.as_ref().map(|t| t.mirrored(now.mono, new)).unwrap_or_default() {
            if let (Some((ends, _)), sure) = self.seat(l4, local, remote, t.by(), true)
                && let Some(talks) = &mut self.talks
            {
                t.guessed = sure == Sure::Guess;
                talks.add(ends, t);
                self.join(&ends, now);
            }
        }
        let again = self.talks.as_mut().map(|t| t.homes(homes, now.mono)).unwrap_or_default();
        self.flows(again, now)
    }

    /// Whether there are new flows between ends that nobody here has, or a socket's address isn't known to be here.
    pub fn strangers(&self, now: Now) -> bool {
        self.homeless || self.talks.as_ref().is_some_and(|t| t.has_strangers(now.mono))
    }

    /// The addresses that sockets in other namespaces have, for one whose own list can't be read; and what number is which namespace.
    pub fn addresses(&self) -> (Vec<(Place, IpAddr)>, HashMap<i32, Place>) {
        let open = self.rooms.iter().flat_map(|r| r.rows.values().map(|row| row.conn.local.ip()).chain(r.doors.all.values().map(|d| d.addr.ip())).map(|ip| (r.sid, ip)));
        // (and had a moment ago: where no process stays in a namespace, a program can be gone before anybody has looked there)
        let over = self.closed.values().filter(|o| self.last.mono.saturating_sub(o.at) < SHUT_FOR).map(|o| (o.sid, o.row.conn.local.ip()));
        let all = open.chain(over).chain(self.lately.values().flatten().map(|s| (s.sid, s.local.ip())));
        let all: HashSet<(u32, IpAddr)> = all.filter(|(sid, ip)| *sid != OWN && !ip.is_unspecified() && !ip.is_loopback()).collect();
        (all.into_iter().filter_map(|(sid, ip)| Some((Self::by_sid(&self.rooms, sid)?.place.clone(), ip))).collect(), self.numbers.clone())
    }

    /// Where a namespace is that has an address.
    fn room_of(&self, p: &Place) -> Option<usize> {
        if p.engine.is_empty() { Some(0) } else { self.at.get(&p.ns).copied() }
    }

    /// The connection as a socket with this end has it, if that end is here; true: there is one with exactly these ends. And how
    /// sure that is. Where the way of the packets doesn't say whose it is, and won't any more (`last`), it is in the namespace that
    /// has the address, and where several have it, in the one that has or just had such a socket, or that waits for one on that port.
    fn seat(&mut self, l4: u8, local: SocketAddr, remote: SocketAddr, by: By, last: bool) -> (Option<(Ends, bool)>, Sure) {
        let homes = self.homes.clone();
        let whose = if let By::Ways([from, to]) = by { homes.whose(local.ip(), from, to) } else { Whose::Open };
        let (place, sure) = match whose {
            Whose::Own => (Some(0), Sure::Told),
            Whose::In(p) => (Some(self.room_of(p).unwrap_or_else(|| self.room(p))), Sure::Told),
            Whose::OneOf => (Some(self.room(&Place::one_of_several())), Sure::Told),
            Whose::Nobody => (None, Sure::Told),
            Whose::Soon | Whose::Open => {
                let (places, whole) = (homes.of(local.ip()), self.talks.as_ref().is_some_and(|t| t.whole));
                let rooms: Vec<usize> = places.iter().filter_map(|p| self.room_of(p)).collect();
                let has = |is: &dyn Fn(&Room) -> bool| rooms.iter().copied().filter(|i| is(&self.rooms[*i])).collect::<Vec<_>>();
                let told = has(&|r| self.talks.as_ref().is_some_and(|t| t.all.contains_key(&Ends::new(r.sid, l4, local, remote))));
                let exact = || has(&|r| r.row(l4, local, remote).is_some() || self.late.contains_key(&Ends::new(r.sid, l4, local, remote))).first().copied();
                let left = |r: &Room| l4 == UDP && self.lately.get(&local.port()).is_some_and(|v| v.iter().any(|s| s.sid == r.sid && s.fits(&Ends::new(r.sid, l4, local, remote))));
                let door = || Some(has(&|r| r.doors.at(l4, local).any(|d| !d.shut) || left(r))).filter(|v| v.len() == 1).map(|v| v[0]);
                let found = told.first().copied().or_else(exact);
                if let (None, Some((sid, _))) = (found, self.brief.get(&(l4, local, remote))) {
                    return (Some((Ends::new(*sid, l4, local, remote), false)), Sure::Guess);
                }
                match places {
                    _ if found.is_some() => (found, Sure::Guess),
                    [] => (None, Sure::Guess),
                    [p, ..] if p.engine.is_empty() => (Some(0), Sure::Guess),
                    // what began behind a translation was seen there first. If not, it was somebody else, with that one's address
                    _ if whole && by == By::Caller => (None, Sure::Guess),
                    _ if whole && whose == Whose::Soon && !last => (None, Sure::Soon),
                    [p] => (Some(self.room_of(p).unwrap_or_else(|| self.room(p))), Sure::Guess),
                    // of two that say they have it, neither is taken for it without a reason
                    _ if whole && !last => (None, Sure::Soon),
                    [p, ..] => (door().or_else(|| (!whole).then(|| self.room_of(p).unwrap_or_else(|| self.room(p)))), Sure::Guess),
                }
            }
        };
        (place.map(|i| (Ends::new(self.rooms[i].sid, l4, local, remote), self.rooms[i].row(l4, local, remote).is_some())), sure)
    }

    /// Where packets have told whose an end is, it is nobody else's: a guess that said so was wrong.
    fn unseat_but(&mut self, one: Option<Ends>, l4: u8, local: SocketAddr, remote: SocketAddr, now: Now) {
        let homes = self.homes.clone();
        for p in homes.of(local.ip()) {
            let Some(e) = self.room_of(p).map(|i| Ends::new(self.rooms[i].sid, l4, local, remote)).filter(|e| Some(*e) != one) else { continue };
            if self.talks.as_ref().is_some_and(|t| t.all.get(&e).is_some_and(|t| t.guessed)) {
                let last = self.talks.as_mut().and_then(|t| t.all.remove(&e)).map_or(now.wall, |t| t.last);
                self.hush(&e, last, false, now);
            }
        }
    }

    /// The packets of a flow took another way than before, or other addresses are at home, or nothing more will come that tells (`last`):
    /// whose its ends are is looked at again.
    fn turn(&mut self, f: &Flow, last: bool, now: Now) {
        let Some(open) = self.talks.as_mut().and_then(|t| t.turned(f, last)) else { return };
        let ways = closer::ways(f);
        for (n, (local, remote)) in [(f.key.a, f.key.b), (f.key.b, f.key.a)].into_iter().enumerate().filter(|(n, _)| open[*n]) {
            let (seat, sure) = self.seat(f.key.l4, local, remote, By::Ways([ways[n], ways[1 - n]]), last);
            let Some(talks) = &mut self.talks else { return };
            let (old, new) = (talks.sides(f.id)[n].map(|s| s.0), seat.map(|s| s.0));
            if old != new && (sure == Sure::Told || old.is_none()) {
                let known = new.is_some_and(|e| talks.all.get(&e).is_some_and(|t| !t.guessed));
                let left = talks.move_to(f, n, new, now.mono);
                if let Some(t) = new.and_then(|e| talks.all.get_mut(&e)) {
                    t.guessed = !known;
                }
                if let Some(e) = left {
                    self.hush(&e, f.last, false, now);
                }
            }
            if sure == Sure::Told {
                if let Some(t) = new.and_then(|e| self.talks.as_mut()?.all.get_mut(&e)) {
                    t.guessed = false;
                }
                self.unseat_but(new, f.key.l4, local, remote, now);
            }
        }
    }

    /// What the process that reads packets tells of flows. Those it gives back are new: the kernel's connection tracking is to be
    /// asked about them, and then they go to [`Table::settle`]. Also where a socket has the same two ends: a container's
    /// packets can leave with the address and port that a program here has, whose own then leave with another port.
    pub fn flows(&mut self, v: Vec<Flow>, now: Now) -> Vec<Flow> {
        self.last.mono = self.last.mono.max(now.mono);
        let mut ask = Vec::new();
        for f in v {
            let Some(talks) = &mut self.talks else { break };
            if f.tried > 0 {
                // (in the name of this machine, or of a container, but not from there: they have nothing to do with it)
                let (from, [a, b]) = (self.homes.of(f.key.a.ip()), closer::ways(&f));
                if match self.homes.whose(f.key.a.ip(), a, b) {
                    Whose::Nobody => from.is_empty(),
                    Whose::In(p) => from.is_empty() || from.iter().any(|x| x.ns == p.ns),
                    _ => true,
                } {
                    talks.tried(&f);
                }
            } else if talks.hear(&f, now.mono).is_some() {
                self.turn(&f, false, now);
                let sides = self.talks.as_ref().map(|t| t.sides(f.id)).unwrap_or_default();
                sides.iter().flatten().for_each(|(e, _)| self.join(e, now));
            } else if !matches!(f.key.l4, TCP | UDP) || f.key.a.port() == 0 && f.key.b.port() == 0 {
                // ICMP and the like have no connections, and of a packet in pieces only the first has ports
            } else if !self.homes.near(&f) && ![(f.key.a, f.key.b), (f.key.b, f.key.a)].iter().any(|(l, r)| self.brief.contains_key(&(f.key.l4, *l, *r))) {
                talks.stranger(&f, now.mono);
            } else {
                ask.push(f);
            }
        }
        ask
    }

    /// A new flow, and what the kernel's connection tracking knows about it. `last`: it has been asked before.
    pub fn settle(&mut self, f: Flow, known: Known, last: bool, now: Now) {
        if self.talks.is_none() {
            return;
        }
        let (mut sides, mut open) = (closer::Sides::default(), true);
        let track = if let Known::Track(t) = &known { Some(t) } else { None };
        let seen = [(f.key.a, f.key.b), (f.key.b, f.key.a)];
        let (ways, mut guessed, mut wait) = (closer::ways(&f), [false; 2], false);
        let real = seen.map(|(local, remote)| track.and_then(|t| closer::beyond(t, local)).unwrap_or((local, remote)));
        let beyond = [0, 1].map(|n| real[n] != seen[n]);
        for n in 0..2 {
            let by = match track {
                Some(t) if real[n].0 != seen[n].0 => if real[n] == t.client() { By::Caller } else { By::Callee },
                _ => By::Ways([ways[n], ways[1 - n]]),
            };
            let (seat, sure) = self.seat(f.key.l4, real[n].0, real[n].1, by, last);
            wait |= sure == Sure::Soon;
            if sure == Sure::Told {
                self.unseat_but(seat.map(|s| s.0), f.key.l4, real[n].0, real[n].1, now);
            }
            guessed[n] = sure == Sure::Guess;
            let Some((e, exact)) = seat else {
                if let Some(talks) = self.talks.as_mut().filter(|_| sure != Sure::Told) {
                    talks.alone(&f, n, real[n]);
                }
                continue;
            };
            open &= !exact;
            sides[n] = Some((e, real[n] == seen[n]));
        }
        let Some(talks) = &mut self.talks else { return };
        if wait && talks.waits.len() < CLOSED_MAX {
            talks.waits.insert(f.id, (now.mono, f.clone()));
        }
        if sides == [None; 2] {
            if !wait {
                talks.stranger(&f, now.mono);
            }
            return;
        }
        if !talks.begin(&f, sides, beyond, now.mono) {
            return;
        }
        // (where so many wait already, one is taken for what it looks like rather than never shown)
        let doubtful = open && !last && matches!(known, Known::Nothing | Known::Blind) && sides.iter().flatten().any(|(e, _)| e.sid == OWN) && talks.doubts.len() < CLOSED_MAX;
        for (n, (e, _)) in sides.iter().enumerate().filter_map(|(n, s)| Some((n, s.as_ref()?))) {
            // (it can be that of an earlier connection between the same ends)
            if let Some(t) = talks.all.get_mut(e).filter(|t| t.has(f.id)) {
                t.doubtful = doubtful && t.row == 0;
                t.guessed = guessed[n] && (t.guessed || t.is_only(f.id));
                // the other end can turn out to be a container's that has just started. (Where nobody can say how that one has it, what was
                // said of another flow stands)
                if track.is_some() {
                    t.across = Some(real[1 - n]).filter(|r| *r != (e.remote, e.local()));
                }
            }
        }
        if doubtful {
            talks.doubts.insert(f.id, (now.mono, f, known == Known::Blind));
        }
        for (e, _) in sides.iter().flatten() {
            self.join(e, now);
        }
    }

    /// The process that reads packets is so far. Gives the flows that nobody has a socket for and that the connection tracking
    /// didn't know a second ago: it is asked once more, as it can be behind the packets.
    pub fn beat(&mut self, b: &crate::sys::capwire::Beat, now: Now) -> Vec<Flow> {
        self.last.mono = self.last.mono.max(now.mono);
        let Some(talks) = &mut self.talks else { return Vec::new() };
        let (moved, waited) = (talks.beat(b, now.mono), talks.waited(now.mono));
        for e in moved {
            self.join(&e, now);
        }
        let mut again = self.doubted(now);
        for f in waited {
            // (one that has no end here so far is asked about once more, like a new one)
            if self.talks.as_ref().is_some_and(|t| t.sides(f.id) == [None; 2]) {
                again.push(f);
                continue;
            }
            self.turn(&f, true, now);
            let sides = self.talks.as_ref().map(|t| t.sides(f.id)).unwrap_or_default();
            sides.iter().flatten().for_each(|(e, _)| self.join(e, now));
        }
        again
    }

    /// Flows without a socket here of which it wasn't known whether their addresses are translated: a second later.
    fn doubted(&mut self, now: Now) -> Vec<Flow> {
        let Some(talks) = &mut self.talks else { return Vec::new() };
        let mut due = Vec::new();
        talks.doubts.retain(|id, d| {
            let stays = now.mono.saturating_sub(d.0) < Duration::from_secs(1);
            if !stays {
                due.push((*id, d.1.clone(), d.2));
            }
            stays
        });
        if due.is_empty() {
            return due.into_iter().map(|d| d.1).collect();
        }
        // a container has the same other end: that is the same connection, seen on the other side of the translation. (Not what it sends in
        // this machine's name: nobody translated that)
        let own = |ip| self.homes.of(ip).first().is_some_and(|p| p.engine.is_empty());
        let theirs: HashSet<(u8, SocketAddr, u16)> = talks.all.keys().filter(|e| e.sid != OWN && !own(e.ip)).flat_map(|e| [(e.l4, e.remote, e.port), (e.l4, e.remote, 0)]).collect();
        let mut again = Vec::new();
        for (id, f, blind) in due {
            let Some(talks) = &mut self.talks else { break };
            let ends: Vec<Ends> = talks.sides(id).iter().flatten().map(|s| s.0).filter(|e| talks.all.get(e).is_some_and(|t| t.has(id))).collect();
            if ends.is_empty() {
                // another connection between these ends has begun since
                continue;
            }
            let has_row = ends.iter().any(|e| talks.all.get(e).is_some_and(|t| t.row != 0));
            let twin = |e: &Ends| talks.all.get(e).is_some_and(|t| e.sid == OWN && t.row == 0 && theirs.contains(&(e.l4, e.remote, if t.out == Some(false) { 0 } else { e.port })));
            let (twins, ends): (Vec<Ends>, Vec<Ends>) = ends.into_iter().partition(twin);
            if ends.is_empty() || !has_row && twins.is_empty() && !blind {
                talks.forget(id);
                if twins.is_empty() {
                    again.push(f);
                }
                continue;
            }
            // (where the other end is here as well, that is the socket the connection began with, or ends at)
            for (side, _) in talks.sides(id).iter().enumerate().filter(|(_, s)| s.is_some_and(|(e, _)| twins.contains(&e))) {
                talks.strip(&f, side, now.mono);
            }
            for e in ends {
                if let Some(t) = self.talks.as_mut().and_then(|t| t.all.get_mut(&e)) {
                    t.doubtful = false;
                }
                self.join(&e, now);
            }
        }
        again
    }

    /// Bring together what packets have shown between these ends, and the row that has them. A UDP connection of a socket
    /// that is open for all gets a row of its own.
    fn join(&mut self, e: &Ends, now: Now) {
        self.recall(e);
        let Some(talks) = &mut self.talks else { return };
        let past = talks.past.get(e).map_or(&[][..], Vec::as_slice);
        let Some(t) = talks.all.get_mut(e) else { return };
        if let Some(row) = self.spoken.get_mut(e) {
            t.row = row.conn.id;
            return row.heard(t, Some(now.mono));
        }
        // (of a container that has gone what is closed stays, and the last packets can be told of after it)
        let mut room = self.rooms.binary_search_by_key(&e.sid, |r| r.sid).ok().and_then(|i| self.rooms.get_mut(i));
        if let Some(r) = room.as_deref_mut()
            && let Some(row) = r.ends.get(&(e.l4, e.local(), e.remote)).and_then(|c| r.rows.get_mut(c)).filter(|row| (row.conn.local, row.conn.remote) == (e.local(), e.remote))
        {
            // (the one before it, whose end nobody has told of yet: the next look or message knows more)
            if past.iter().any(|t| t.row == row.conn.id) {
                return;
            }
            (t.row, t.doubtful, t.closed) = (row.conn.id, false, None);
            row.heard(t, Some(now.mono));
            if !std::mem::replace(&mut row.told, true) {
                let (key, change) = ((r.sid, row.cookie), Change::Opened(row.conn.clone()));
                self.event(key, change);
            }
            return;
        }
        if e.l4 == TCP {
            match over_of(&mut self.closed, &self.late, e, t) {
                Some(row) => {
                    t.row = row.conn.id;
                    row.heard(t, None);
                }
                None if t.row == 0 => self.claim(e, false),
                None => {}
            }
            return;
        }
        let over = self.late.get(e).and_then(|v| self.closed.get_mut(v.last()?)).map(|o| &mut o.row);
        if let Some((at, sums, since)) = t.closed {
            // what was under way when it closed is still its own. (That is told soon: whatever comes later is something new, also
            // where the clock was set back and its packets seem to be older)
            if t.last <= at && now.mono.saturating_sub(since) < LATELY_FOR || t.sums() == sums {
                if let Some(row) = over {
                    row.heard(t, None);
                    t.closed = Some((at, t.sums(), since));
                }
                return;
            }
            // something came later: another connection, unless nothing here has part in it any more
            let open = room.is_some_and(|r| r.doors.at(UDP, e.local()).any(|d| !d.shut));
            if !open && t.sums().0[1] == sums.0[1] {
                return;
            }
            t.begin_again(sums, now.wall);
            self.late.remove(e);
        }
        if t.row == 0 {
            self.speak(e, now);
        }
    }

    /// What packets have shown of earlier connections between these ends, and their rows.
    fn recall(&mut self, e: &Ends) {
        let Some(past) = self.talks.as_mut().and_then(|t| t.past.get_mut(e)) else { return };
        for t in past.iter_mut() {
            if let Some(row) = over_of(&mut self.closed, &self.late, e, t) {
                t.row = row.conn.id;
                row.heard(t, None);
            }
        }
        if past.iter().any(|t| t.row == 0) {
            self.claim(e, true);
        }
    }

    /// A look at one namespace is over: what packets showed before it may have a row there now.
    fn reunite(&mut self, i: usize, now: Now) {
        let loose = self.loose(&self.rooms[i]);
        loose.iter().for_each(|e| self.join(e, now));
    }

    /// What packets showed in a namespace and has no row, if it can have one now. Not what somebody sent here to a port that nobody has
    /// open: there can be tens of thousands of those, in as many names as somebody makes up.
    fn loose(&self, r: &Room) -> Vec<Ends> {
        let mut port = (0, false);
        let all = self.talks.iter().flat_map(|t| t.all.range(Ends::of_room(r.sid))).filter(|(_, t)| t.row == 0);
        let can = move |(e, t): &(&Ends, &Talk)| {
            if e.l4 != UDP || t.out == Some(true) || t.answered || t.closed.is_some() {
                return true;
            }
            // (they come in the order of their ports)
            if port.0 != e.port {
                port = (e.port, r.doors.ports.contains_key(&(UDP, e.port)) || self.lately.contains_key(&e.port));
            }
            port.1 || r.row(UDP, e.local(), e.remote).is_some()
        };
        all.filter(can).map(|x| *x.0).collect()
    }

    /// A row for a UDP connection that has no socket of its own.
    fn speak(&mut self, e: &Ends, now: Now) {
        let Some((t, since)) = self.talks.as_ref().and_then(|t| Some((t.all.get(e)?, t.since))) else { return };
        let Ok(i) = self.rooms.binary_search_by_key(&e.sid, |r| r.sid) else { return };
        let open = self.rooms[i].doors.at(UDP, e.local()).any(|d| !d.shut);
        // (one that had closed before the first packet didn't send it: another program can have had the port just before)
        let shut: Vec<&Shut> = self.lately.get(&e.port).into_iter().flatten().filter(|s| s.fits(e) && s.at.wall >= t.first && (s.remote.port() != 0 || !open)).collect();
        // but a close can be told of late, on a busy machine: of several it was the last one that was made before that packet. Where the
        // kernel didn't note when they were, nobody can say
        let made: Option<Vec<(i64, &Shut)>> = shut.iter().map(|s| self.born.get(&s.cookie).map(|b| (self.boot + (b.birth.boot_ns / 1_000_000) as i64, *s))).collect();
        let last = made.and_then(|v| v.into_iter().filter(|(at, _)| *at <= t.first + 1).max_by_key(|x| x.0)).map(|x| x.1);
        let first = shut.iter().min_by_key(|s| (s.remote.port() == 0, s.at.wall)).copied();
        let (shut, sure) = match first {
            Some(s) if s.remote.port() == 0 && shut.len() > 1 => (last.or(first), last.is_some()),
            _ => (first, true),
        };
        // what somebody sent here, and nothing took it: that is only a try
        if t.doubtful || t.out != Some(true) && !t.answered && !open && shut.is_none() {
            return;
        }
        let shut = shut.map(|s| if sure { (s.cookie, s.at.wall, s.who.clone()) } else { (0, s.at.wall, None) });
        // whether it was there before packets were read, nobody can say. (By both clocks: one can be set back)
        let before = open && t.first < since.wall + APART && t.since < since.mono + LATELY_FOR;
        let s = Sock { l4: UDP, state: 7, local: e.local(), remote: e.remote, cookie: 0, uid: None, inode: None, tcp: None };
        let mut row = Row::new(self.next_id, &s, &self.rooms[i].place, (!before).then_some(t.first), t.out, 0, now);
        self.next_id += 1;
        Arc::make_mut(&mut row.conn).kernel_state = "UNCONN";
        row.heard(t, Some(now.mono));
        if let Some((cookie, _, who)) = &shut {
            row.cookie = *cookie;
            if let Some(w) = who {
                (Arc::make_mut(&mut row.conn).who, row.named) = (w.clone(), true);
            }
        }
        if !row.named {
            row.lend(Some(&self.rooms[i]), self.born.get(&row.cookie).and_then(|b| b.who.as_ref()), t.since, self.lately.get(&e.port));
        }
        let (id, c) = (row.conn.id, row.conn.clone());
        if let Some(t) = self.talks.as_mut().and_then(|t| t.all.get_mut(e)) {
            t.row = id;
        }
        self.crowd(row.conn.out == Some(true), now);
        self.spoken.insert(*e, row);
        self.event((BEFORE, id), if before { Change::Already(c) } else { Change::Opened(c) });
        if let Some((_, at, _)) = shut {
            self.hush(e, at, true, now);
        }
    }

    /// Make room for one more of these: a tenth of them goes at once, those that were silent the longest, and counts as left
    /// out.
    fn crowd(&mut self, out: bool, now: Now) {
        let kind = usize::from(out);
        if self.kinds[kind] < SPOKEN_MAX {
            self.kinds[kind] += 1;
            return;
        }
        #[cfg(test)]
        {
            self.counted += 1;
        }
        let talks = self.talks.as_ref();
        let of = |e: &Ends| talks.and_then(|t| t.all.get(e)).map_or((Duration::ZERO, now.wall), |t| (t.moved, t.last));
        let mut v: Vec<((Duration, i64), Ends)> = self.spoken.iter().filter(|(_, r)| (r.conn.out == Some(true)) == out).map(|(e, _)| (of(e), *e)).collect();
        self.kinds[kind] = v.len();
        if v.len() >= SPOKEN_MAX {
            v.select_nth_unstable(SPOKEN_MAX / 10);
            v[..SPOKEN_MAX / 10].iter().for_each(|((_, last), e)| self.hush(e, *last, false, now));
            if let Some(t) = &mut self.talks {
                t.no_room_for(SPOKEN_MAX as u64 / 10);
            }
        }
        self.kinds[kind] += 1;
    }

    /// A UDP connection without a socket of its own is over: the kernel said that the socket has closed (`told`), or
    /// there was no packet for long.
    fn hush(&mut self, e: &Ends, at: i64, told: bool, now: Now) {
        let Some(mut row) = self.spoken.remove(e) else { return };
        let n = &mut self.kinds[usize::from(row.conn.out == Some(true))];
        *n = n.saturating_sub(1);
        let c = Arc::make_mut(&mut row.conn);
        (c.state, c.end) = (State::Closed, if told { End::Told } else { End::Missed });
        if told {
            c.kernel_state = "CLOSE";
        }
        (c.rx_rate, c.tx_rate) = (None, None);
        c.closed = Some(at.max(c.opened.unwrap_or(at)));
        let key = (BEFORE, c.id);
        self.over(key, Over { row, at: now.mono, sid: e.sid, nsid: None }, told, false);
    }

    /// The kernel closed a UDP socket: what it said to anybody is over, unless another one is open on the same port. What
    /// packets tell of it later still finds who made it.
    fn shut(&mut self, s: &Sock, sid: u32, now: Now) {
        let mut who = None;
        for r in self.rooms.iter_mut().filter(|r| r.sid == sid || sid == SOMEWHERE && r.sid != OWN) {
            if let Some(d) = r.doors.all.get_mut(&s.cookie) {
                (d.shut, who) = (true, Some(&d.who).filter(|w| matches!(w.how, How::Holder | How::Maker)).cloned());
            }
        }
        if s.local.port() == 0 {
            return;
        }
        let one = Shut { sid, cookie: s.cookie, local: s.local, remote: s.remote, at: now, who };
        let mut ends: Vec<Ends> = Vec::new();
        for r in self.rooms.iter().filter(|r| r.sid == sid || sid == SOMEWHERE && r.sid != OWN) {
            let left = |e: &Ends| r.doors.at(UDP, e.local()).any(|d| !d.shut);
            let port = s.local.port();
            if s.remote.port() == 0 {
                ends.extend(self.spoken.range(Ends::of_port(r.sid, UDP, port)).map(|x| *x.0).filter(|e| one.fits(e) && !left(e)));
            } else {
                ends.extend(closer::of_port_to(&self.spoken, r.sid, UDP, port, s.remote.ip(), Some(s.remote.port())).map(|x| *x.0).filter(|e| one.fits(e)));
            }
        }
        for e in ends {
            if let Some(row) = self.spoken.get_mut(&e) {
                row.cookie = s.cookie;
                if let Some(w) = one.who.as_ref().filter(|_| !row.named) {
                    (Arc::make_mut(&mut row.conn).who, row.named) = (w.clone(), true);
                }
            }
            self.hush(&e, now.wall, true, now);
        }
        if self.shut.len() >= LATELY_MAX {
            self.forget_shut();
        }
        self.shut.push_back(s.local.port());
        self.lately.entry(s.local.port()).or_default().push_back(one);
        if s.remote.port() != 0 && sid != OWN && sid != SOMEWHERE {
            let e = Ends::new(sid, UDP, s.local, s.remote);
            self.bring(&e, now);
            self.join(&e, now);
        }
    }

    /// Forget the one that closed the longest ago.
    fn forget_shut(&mut self) {
        if let Some(port) = self.shut.pop_front()
            && let Entry::Occupied(mut of) = self.lately.entry(port)
        {
            of.get_mut().pop_front();
            if of.get().is_empty() {
                of.remove();
            }
        }
    }

    /// Before a connection is kept as closed: what packets said of it, and the port that the kernel may have forgotten.
    fn last_words(&mut self, key: Key, o: &mut Over) {
        let Some(talks) = &mut self.talks else { return };
        let c = &o.row.conn;
        let (id, closed) = (c.id, c.closed.unwrap_or(0));
        let sids: Vec<u32> = if o.sid == SOMEWHERE { self.rooms.iter().map(|r| r.sid).filter(|s| *s != OWN).collect() } else { vec![o.sid] };
        if c.l4 == TCP && !c.port_known() {
            let port = c.local.port();
            let found = sids.iter().filter_map(|sid| talks.last_without_row(*sid, port, c.remote.ip(), closed + APART, |e, t| forgotten(o, e, t))).max_by_key(|x| x.0);
            let Some((_, e)) = found else {
                if self.portless.len() < CLOSED_MAX {
                    let same = self.portless.entry((port, c.remote.ip())).or_default();
                    if same.len() < CLOSED_MAX {
                        same.push_back((closed, key));
                    }
                }
                return;
            };
            remember(&mut o.row, &e);
        }
        let c = &o.row.conn;
        // (which namespace it was in can still turn out: see [`Table::numbers`])
        let mut ends = sids.iter().map(|sid| Ends::new(*sid, c.l4, c.local, c.remote));
        let known = if o.sid == SOMEWHERE { ends.find(|e| talks.all.contains_key(e)) } else { ends.next() };
        let e = known.unwrap_or(Ends::new(SOMEWHERE, c.l4, c.local, c.remote));
        self.bring(&e, Now { wall: closed, mono: o.at });
        let Some(talks) = &mut self.talks else { return };
        keep_late(&mut self.late, e, key);
        // of several between these ends its own, or the first that is nobody's yet
        let mut all: Vec<&mut Talk> = talks.past.get_mut(&e).into_iter().flatten().chain(talks.all.get_mut(&e)).collect();
        let new = o.row.conn.seen.is_none() || e.l4 == UDP;
        let n = all.iter().position(|t| t.row == id).or_else(|| all.iter().position(|t| new && t.row == 0 && t.first <= closed));
        if let Some(t) = n.map(|n| all.swap_remove(n)) {
            t.row = id;
            o.row.heard(t, None);
            if e.l4 == UDP {
                // (the message comes at once, and the last packets can be read a moment later)
                t.closed = Some((closed + if o.row.conn.end == End::Told { APART } else { 0 }, t.sums(), o.at));
            }
        }
    }

    /// A socket closed in another namespace, with exactly these ends. Of a container that is gone within a second nobody ever learns that
    /// its address is there, or even which one it was. But what was heard between these ends was its: said by its own packets, told by the
    /// other side, or taken for that of the one which had the address before. What is told later finds it by [`Table::seat`].
    fn bring(&mut self, e: &Ends, now: Now) {
        let Some(talks) = self.talks.as_mut().filter(|t| e.sid != OWN && !t.all.contains_key(e)) else { return };
        let homes = self.homes.of(e.ip);
        if talks.found(*e, now.mono) || Self::by_sid(&self.rooms, e.sid).is_some_and(|r| homes.iter().any(|p| p.ns == r.place.ns)) {
            return;
        }
        let before = homes.iter().filter_map(|p| self.at.get(&p.ns).and_then(|i| self.rooms.get(*i)));
        let taken = before.map(|r| (Ends { sid: r.sid, ..*e }, r.last)).find(|(o, last)| talks.all.get(o).is_some_and(|t| t.guessed && t.row == 0 && t.since > *last));
        if let Some((o, _)) = taken {
            talks.moved(&o, *e, true, now);
        } else if self.brief.len() < CLOSED_MAX {
            self.brief.insert((e.l4, e.local(), e.remote), (e.sid, now.mono));
        }
    }

    /// A TCP connection that packets show and no row has, or those before it: is it one whose port the kernel forgot?
    fn claim(&mut self, e: &Ends, past: bool) {
        let Some(talks) = &mut self.talks else { return };
        let (before, last) = (talks.past.get_mut(e).filter(|_| past), talks.all.get_mut(e).filter(|_| !past));
        let at = (e.port, e.remote.ip());
        let Some(same) = self.portless.get_mut(&at) else { return };
        for t in before.into_iter().flatten().chain(last) {
            // (rather one that was still there when this one began: the time of a close is that of its message)
            // (they stand in the order they closed: those that had by then aren't looked at, there can be thousands)
            let first = |late: i64| {
                let from = same.partition_point(|x| x.0 + late < t.first);
                (from..same.len()).find(|n| same.get(*n).and_then(|x| self.closed.get(&x.1)).is_some_and(|o| forgotten(o, e, t)))
            };
            let Some((_, key)) = first(0).or_else(|| first(APART)).and_then(|n| same.remove(n)) else { continue };
            if let Some(o) = self.closed.get_mut(&key) {
                remember(&mut o.row, e);
                t.row = o.row.conn.id;
                o.row.heard(t, None);
                keep_late(&mut self.late, *e, key);
            }
        }
        if same.is_empty() {
            self.portless.remove(&at);
        }
    }

    /// A TCP connection that packets showed from its beginning, in a namespace where the kernel reports no closes: no look has
    /// found it, so it is over.
    fn overheard(&mut self, e: &Ends, now: Now) {
        let Some(t) = self.talks.as_mut().and_then(|t| t.all.get_mut(e)) else { return };
        let Some(place) = Self::by_sid(&self.rooms, e.sid).map(|r| r.place.clone()) else { return };
        let s = Sock { l4: TCP, state: 7, local: e.local(), remote: e.remote, cookie: 0, uid: None, inode: None, tcp: None };
        let mut row = Row::new(self.next_id, &s, &place, Some(t.first), t.out, 0, now);
        self.next_id += 1;
        let c = Arc::make_mut(&mut row.conn);
        (c.state, c.end, c.closed) = (State::Closed, End::Missed, Some(t.last.max(t.first)));
        let key = (BEFORE, c.id);
        t.row = c.id;
        self.over(key, Over { row, at: now.mono, sid: e.sid, nsid: None }, false, true);
    }

    /// At the end of a look: what has fallen silent, what still has no row, and what can be forgotten.
    fn age_talks(&mut self, now: Now) {
        if !self.born.is_empty() {
            let doors = self.rooms.iter().flat_map(|r| r.doors.all.keys().chain(r.rows.keys()));
            let others = self.closed.values().map(|o| &o.row.cookie).chain(self.lately.values().flatten().map(|s| &s.cookie)).chain(self.spoken.values().map(|r| &r.cookie));
            let there: HashSet<u64> = doors.chain(others).copied().collect();
            self.born.retain(|c, _| there.contains(c));
        }
        let Some(talks) = &self.talks else { return };
        let quiet = |moved: Duration| now.mono.saturating_sub(moved) >= QUIET;
        for r in &mut self.rooms {
            for row in r.rows.values_mut().filter(|row| row.conn.l4 == UDP) {
                let heard = talks.all.get(&Ends::new(r.sid, UDP, row.conn.local, row.conn.remote));
                // (what goes over another interface than the one that is read may move all the same)
                let can = heard.is_some() || talks.whole && self.homes.hears(&r.place, row.conn.local.ip());
                let idle = !row.told || can && quiet(heard.map_or(talks.since.mono, |t| t.moved));
                let state = if idle { State::Idle } else { State::Open };
                if row.conn.state != state {
                    Arc::make_mut(&mut row.conn).state = state;
                }
            }
        }
        let mut over = Vec::new();
        // (which side began one can turn out later)
        self.kinds = [0; 2];
        for (e, row) in &mut self.spoken {
            self.kinds[usize::from(row.conn.out == Some(true))] += 1;
            let (moved, last) = talks.all.get(e).map_or((Duration::ZERO, now.wall), |t| (t.moved, t.last));
            if now.mono.saturating_sub(moved) >= SILENT {
                over.push((*e, last));
            } else if quiet(moved) && row.conn.state != State::Idle {
                Arc::make_mut(&mut row.conn).state = State::Idle;
            }
        }
        // a socket that was found since; and a connection that nobody will hear of any more
        // (the clock can have been set back since)
        let lost = self.status.lost_at.is_some_and(|t| (now.wall - t).abs() < 10_000);
        // (what somebody sends in another's name is no connection of TCP's: the answers go to that one)
        let deaf: HashSet<u32> = (0..self.rooms.len()).filter(|i| self.rooms[*i].left_out() == 0 && (lost || !self.heard(*i)) && !self.rooms[*i].place.is_one_of_several()).map(|i| self.rooms[i].sid).collect();
        let last = |sid| Self::by_sid(&self.rooms, sid).map_or(Duration::ZERO, |r| r.last);
        let loose = self.rooms.iter().flat_map(|r| self.loose(r)).filter_map(|e| Some((e, talks.all.get(&e).filter(|t| !t.doubtful)?)));
        let (udp, tcp): (Vec<_>, Vec<_>) = loose.filter(|(e, t)| e.l4 == UDP || deaf.contains(&e.sid) && t.out.is_some() && t.answered && now.mono.saturating_sub(t.since) > SETTLED && (t.ended || last(e.sid) > t.since + SETTLED / 2)).map(|x| x.0).partition(|e| e.l4 == UDP);
        over.iter().for_each(|(e, last)| self.hush(e, *last, false, now));
        udp.iter().for_each(|e| self.join(e, now));
        tcp.iter().for_each(|e| self.overheard(e, now));

        while self.shut.front().and_then(|p| self.lately.get(p)?.front()).is_some_and(|s| now.mono.saturating_sub(s.at.mono) >= SHUT_FOR) {
            self.forget_shut();
        }
        self.portless.retain(|_, v| {
            v.retain(|(_, k)| self.closed.get(k).is_some_and(|o| now.mono.saturating_sub(o.at) < PORT_WAIT));
            !v.is_empty()
        });
        self.brief.retain(|_, (_, at)| now.mono.saturating_sub(*at) < LATELY_FOR);
        self.late.retain(|_, v| {
            v.retain(|k| self.closed.contains_key(k));
            !v.is_empty()
        });
        let (rooms, spoken, late) = (&self.rooms, &self.spoken, &self.late);
        if let Some(talks) = &mut self.talks {
            // what has just closed can still be told of, and isn't a new one then
            let row = |e: &Ends| spoken.contains_key(e) || late.contains_key(e) || Self::by_sid(rooms, e.sid).is_some_and(|r| r.row(e.l4, e.local(), e.remote).is_some());
            talks.keep(now.mono, |e, t| now.mono.saturating_sub(t.moved) < if t.row == 0 { SILENT } else { SPOKEN_FOR } || t.row != 0 && row(e));
        }
    }

    /// UDP that somebody outside sent to ports here which no program has open. (What this machine asks itself, and what a
    /// container on it does, has a row at the end that asked.)
    fn knocks(&self) -> Vec<Try> {
        let (mut v, mut doors): (HashMap<IpAddr, Try>, HashSet<(IpAddr, u32, u16)>) = Default::default();
        for (e, t) in self.talks.iter().flat_map(|t| &t.all).filter(|(e, t)| e.l4 == UDP && t.row == 0 && !t.doubtful && t.out != Some(true) && !t.answered) {
            let from = e.remote.ip();
            if !self.homes.of(from).is_empty() {
                continue;
            }
            let x = v.entry(from).or_insert(Try { from, ports: 0, packets: 0, first: t.first, last: t.last });
            (x.ports, x.packets, x.first, x.last) = (x.ports + u32::from(doors.insert((from, e.sid, e.port))), x.packets.saturating_add(t.sums().1[0]), x.first.min(t.first), x.last.max(t.last));
        }
        v.into_values().collect()
    }

    /// The program at this machine's end of a connection between these two, whichever of them that is.
    pub fn program(&mut self, l4: u8, a: SocketAddr, b: SocketAddr) -> Option<Who> {
        self.index();
        [(a, b), (b, a)].into_iter().find_map(|(local, remote)| self.homes.of(local.ip()).iter().filter_map(|p| self.room_of(p)).find_map(|i| self.program_at(i, l4, local, remote)))
    }

    fn program_at(&self, i: usize, l4: u8, local: SocketAddr, remote: SocketAddr) -> Option<Who> {
        let known = |w: &Who| matches!(w.how, How::Holder | How::Maker | How::Listener);
        let r = &self.rooms[i];
        let row = r.row(l4, local, remote);
        if let Some(w) = row.map(|r| &r.conn.who).filter(|w| known(w)) {
            return Some(w.clone());
        }
        let closed = || self.closed.values().filter(|o| o.sid == r.sid && (o.row.conn.l4, o.row.conn.local, o.row.conn.remote) == (l4, local, remote)).max_by_key(|o| o.row.conn.id).map(|o| o.row.conn.who.clone()).filter(known);
        let door = || match l4 {
            UDP => r.doors.owner(UDP, local, row.is_some_and(|r| r.conn.out == Some(false))),
            // what listens on its port has nothing to do with one that went out
            _ if row.is_some_and(|r| r.conn.out == Some(true)) => None,
            _ => r.doors.behind(TCP, local),
        };
        let maker = || self.born.get(&row?.cookie)?.who.clone();
        maker().or_else(|| door().filter(known)).or_else(closed)
    }
}

/// The closed connection that packets show here, among those that these ends had. Both are told in the order they happened: of
/// those of which no packet was told yet it is the first that was there when this one began.
fn over_of<'a>(closed: &'a mut HashMap<Key, Over>, late: &HashMap<Ends, Vec<Key>>, e: &Ends, t: &Talk) -> Option<&'a mut Row> {
    let fits = |c: &Conn| if t.row == 0 { c.seen.is_none() && t.first <= c.closed.unwrap_or(0) } else { t.row == c.id };
    let k = late.get(e)?.iter().find(|k| closed.get(k).is_some_and(|o| fits(&o.row.conn)))?;
    closed.get_mut(k).map(|o| &mut o.row)
}

fn keep_late(late: &mut HashMap<Ends, Vec<Key>>, e: Ends, key: Key) {
    let v = late.entry(e).or_default();
    v.push(key);
    v.drain(..v.len().saturating_sub(closer::PAST + 1));
}

/// Whether a connection that packets show is the one of which the kernel forgot the port.
fn forgotten(o: &Over, e: &Ends, t: &Talk) -> bool {
    let (c, wait) = (&o.row.conn, PORT_WAIT.as_millis() as i64);
    let closed = c.closed.unwrap_or(0);
    t.row == 0 && (o.sid == e.sid || o.sid == SOMEWHERE && e.sid != OWN) && c.local.port() == e.port && c.remote.ip() == e.remote.ip() && (c.local.ip().is_unspecified() || c.local.ip() == e.ip) && t.first <= closed + APART && t.last + wait >= closed
}

fn remember(row: &mut Row, e: &Ends) {
    let c = Arc::make_mut(&mut row.conn);
    (c.local, c.remote) = (e.local(), e.remote);
}

/// What to run.
#[derive(Default)]
pub struct Want {
    /// Stop this long after the last [`Engine::touch`]; None: only when dropped.
    pub grace: Option<Duration>,
    /// Hand on every change; a reader that is too slow loses some and gets one [`Change::Lost`].
    pub changes: Option<SyncSender<Change>>,
    /// Somebody waits for one list: programs are looked for as fast as it goes.
    pub once: bool,
    /// Look closer from the start.
    pub look: Option<Look>,
}

/// Other network namespaces read at most, and those asked at most whether they have sockets at all.
const ROOMS_MAX: usize = 64;
const ROOMS_ASKED: usize = 256;
/// A namespace that couldn't be entered isn't tried again for this long: each try is a setns(2), which
/// audit rules record.
const ENTER_AGAIN: Duration = Duration::from_secs(60);
/// One that no process is in and that is empty is asked again after this long.
const IDLE: Duration = Duration::from_secs(10);
/// More closed sockets a second than this, for [`FLOOD_SECS`] seconds, and their messages are left.
const FLOOD: usize = 5_000;
const FLOOD_SECS: u32 = 3;
/// How long they are left at first; twice as long each time it is no calmer, up to the second.
const FLOOD_PAUSE: (Duration, Duration) = (Duration::from_secs(30), Duration::from_secs(300));
/// Closes kept while the table is in use by the other thread.
const BATCH_MAX: usize = 50_000;
/// So long after a first look a close that is heard can be of a connection that was there before it, and
/// closed while the kernel's list was read.
const FIRST: Duration = Duration::from_millis(100);
/// Between two reads of close messages, so that many are handed over at once. The kernel keeps some
/// 6,000 meanwhile.
const BATCH_REST: Duration = Duration::from_millis(20);
/// Between two looks at least, however much is new.
const SOONEST: Duration = Duration::from_millis(100);
/// Between two looks at most: programs and UDP sockets are only seen by looking.
const PAUSE_MAX: Duration = Duration::from_secs(30);
/// How long a look waits, in all, for a slow reader of changes.
const PATIENCE: Duration = Duration::from_millis(500);

/// A lock is taken over from a thread that panicked: what it guards is made anew or checked by its user.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a panic said.
fn fault(p: Box<dyn std::any::Any + Send>) -> String {
    let what = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
    format!("a fault in the list itself: {}", crate::util::sanitize(&what))
}

/// The processor time this thread has used so far, with the kernel's work for it.
pub(crate) fn worked() -> Duration {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes into the timespec it is given, and leaves it when it fails.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    Duration::new(t.tv_sec.max(0) as u64, t.tv_nsec as u32)
}

/// When the kernel's CLOCK_BOOTTIME began, in wall clock milliseconds.
fn booted() -> i64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes into the timespec it is given, and leaves it when it fails.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    clock(Instant::now()).wall - (t.tv_sec * 1000 + t.tv_nsec / 1_000_000)
}

/// The time to the next look: reading takes a thirtieth of the processor's time at most. The time that
/// passed would say more about a busy machine, or one that stood still, than about what it costs.
fn pause(cost: Duration) -> Duration {
    (cost * 30).clamp(Duration::from_secs(1), PAUSE_MAX)
}

/// Whether too many sockets close for it to pay to be told of each.
#[derive(Default)]
struct Flood {
    /// The second being counted, and what was in it.
    from: Option<Duration>,
    count: usize,
    /// Seconds in a row that were over [`FLOOD`], and calm ones.
    over: u32,
    calm: u32,
    /// The last pause; None when there was none, or it has been calm since.
    paused: Option<Duration>,
}

impl Flood {
    /// `n` more were closed. Some: leave, for this long.
    fn add(&mut self, n: usize, now: Duration) -> Option<Duration> {
        self.count += n;
        let past = now.saturating_sub(*self.from.get_or_insert(now));
        if past < Duration::from_secs(1) {
            return None;
        }
        let over = self.count as f64 / past.as_secs_f64() > FLOOD as f64;
        (self.from, self.count) = (Some(now), 0);
        (self.over, self.calm) = if over { (self.over + 1, 0) } else { (0, self.calm + 1) };
        if self.calm >= 10 {
            self.paused = None;
        }
        // after a pause one second tells
        let enough = if self.paused.is_some() { 1 } else { FLOOD_SECS };
        if self.over < enough {
            return None;
        }
        let pause = self.paused.map_or(FLOOD_PAUSE.0, |p| (p * 2).min(FLOOD_PAUSE.1));
        *self = Flood { paused: Some(pause), ..Default::default() };
        Some(pause)
    }
}

/// Whether /proc/PID/net/sockstat or sockstat6 counts TCP or UDP sockets in use.
fn in_use(sockstat: &str) -> bool {
    sockstat.lines().any(|l| {
        let mut w = l.split_whitespace();
        matches!(w.next(), Some("TCP:" | "UDP:" | "TCP6:" | "UDP6:")) && w.next() == Some("inuse") && w.next().is_some_and(|n| n != "0")
    })
}

/// Whether there are sockets in a namespace; None when it can't be read (its process has gone). Of one that
/// no process is in only the kernel can tell, once it is asked in there.
fn sockets_near(way: &Way) -> Option<bool> {
    let Way::Process(pid) = way else { return Some(true) };
    let read = |f: &str| std::fs::read_to_string(format!("/proc/{pid}/net/{f}"));
    let four = read("sockstat").ok()?;
    // no sockstat6 where IPv6 is off
    Some(in_use(&four) || read("sockstat6").is_ok_and(|t| in_use(&t)))
}

/// How many other namespaces have sockets, among as many as are asked at most: where the kernel can't be
/// asked for them, that is all there is to say.
fn others_used(spaces: &[Space], own: u64, used: &dyn Fn(&Way) -> Option<bool>) -> usize {
    spaces.iter().filter(|s| s.place.ns != own).take(ROOMS_ASKED).filter(|s| matches!(s.way, Way::Process(_)) && used(&s.way) == Some(true)).count()
}

/// The network namespace of a process.
fn ns_of(pid: &str) -> Option<u64> {
    std::fs::metadata(format!("/proc/{pid}/ns/net")).ok().map(|m| m.ino())
}

/// Another network namespace, with what reads it (a [`Diag`]; the tests have their own).
struct Other<D> {
    place: Place,
    way: Way,
    rank: u8,
    diag: Option<D>,
    /// The number close messages from there carry.
    number: Option<i32>,
    /// Nothing was in it, and it isn't asked again before this: there is no file outside that would tell.
    empty: bool,
    rest: Duration,
    /// Not tried again before.
    again: Duration,
}

/// The other namespaces: each entered once, and let go when no process is in it any more.
struct Others<D>(Vec<Other<D>>);

impl<D> Other<D> {
    /// It was empty when it was asked last, and only a file keeps it.
    fn idle(&self) -> bool {
        self.empty && matches!(self.way, Way::File(_))
    }
}

/// What the others are read with.
struct Hands<'a, D> {
    /// Whether there are sockets in it.
    used: &'a mut dyn FnMut(&Way) -> Option<bool>,
    open: &'a mut dyn FnMut(&Place, &Way) -> Result<D, String>,
    /// Read it whole into the table, and say how many there were; without a [`Diag`]: there is nothing in it.
    dump: &'a mut dyn FnMut(&Place, Option<&mut D>) -> Result<usize, String>,
    /// It is there and isn't read.
    unread: &'a mut dyn FnMut(&Place),
}

/// What became of the others in one look.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Round {
    read: usize,
    missed: usize,
    /// Of those read, the ones with sockets in use; and of these, those without a number: the kernel
    /// reports no closes from there.
    used: usize,
    deaf: usize,
}

impl<D> Others<D> {
    /// Keep to the namespaces there are now. Those already open come first, the others in the order found;
    /// but any user's own after all others, as many as they are.
    fn keep(&mut self, spaces: Vec<Space>, own: u64) {
        let mut before: HashMap<u64, Other<D>> = self.0.drain(..).map(|o| (o.place.ns, o)).collect();
        let mut seen = HashSet::from([0, own]);
        for Space { mut place, way, rank } in spaces {
            if !seen.insert(place.ns) {
                continue;
            }
            if place.engine.is_empty() {
                // this machine itself, which this one isn't
                place.engine = "namespace";
            }
            let o = before.remove(&place.ns).unwrap_or(Other { place: Place::default(), way: way.clone(), rank, diag: None, number: None, empty: false, rest: Duration::ZERO, again: Duration::ZERO });
            self.0.push(Other { place, way, rank, ..o });
        }
        self.0.sort_by_key(|o| (o.rank, o.diag.is_none()));
    }

    /// One look at each.
    fn read(&mut self, now: Duration, h: Hands<D>) -> Round {
        let mut all = Round::default();
        let mut open = self.0.iter().filter(|o| o.diag.is_some()).count();
        let used: Vec<Option<bool>> = self.0.iter().enumerate().map(|(n, o)| if o.idle() && now < o.rest { Some(false) } else if n < ROOMS_ASKED { (h.used)(&o.way) } else { Some(true) }).collect();
        // places that a user's namespaces have are given up for others that need one
        let need = self.0.iter().zip(&used).take(ROOMS_ASKED).filter(|(o, used)| o.diag.is_none() && **used == Some(true) && now >= o.again && o.rank == 0).count();
        for o in self.0.iter_mut().rev().filter(|o| o.diag.is_some() && (o.rank > 0 || o.idle())).take((open + need).saturating_sub(ROOMS_MAX)) {
            (o.diag, o.again, o.rest) = (None, now + ENTER_AGAIN, now + ENTER_AGAIN);
            open -= 1;
        }
        // and so many of those found empty now leave theirs to others that wait for one
        let mut short = (open + need).saturating_sub(ROOMS_MAX);
        for (n, (o, used)) in self.0.iter_mut().zip(used).enumerate() {
            // its process has just gone: the next look knows another, or none
            let Some(used) = used else { continue };
            if !used {
                // nothing to ask the kernel; what was there has closed
                if (h.dump)(&o.place, None).is_ok() {
                    all.read += 1;
                }
                continue;
            }
            if o.diag.is_none() && now >= o.again && open < ROOMS_MAX && n < ROOMS_ASKED {
                match (h.open)(&o.place, &o.way) {
                    Ok(d) => {
                        o.diag = Some(d);
                        open += 1;
                    }
                    Err(_) => o.again = now + ENTER_AGAIN,
                }
            }
            let Some(d) = &mut o.diag else {
                (h.unread)(&o.place);
                all.missed += 1;
                continue;
            };
            if let Ok(n) = (h.dump)(&o.place, Some(d)) {
                // one that no process is in is asked to find out whether anything is
                let used = n > 0 || matches!(o.way, Way::Process(_));
                (o.empty, o.rest) = (n == 0, now + IDLE);
                (all.read, all.used) = (all.read + 1, all.used + usize::from(used));
                all.deaf += usize::from(used && o.number.is_none());
                if short > 0 && o.idle() {
                    (o.diag, o.again, o.rest) = (None, now + ENTER_AGAIN, now + ENTER_AGAIN);
                    (open, short) = (open - 1, short - 1);
                }
            } else {
                (h.unread)(&o.place);
                (o.diag, o.again) = (None, now + ENTER_AGAIN);
                open -= 1;
                all.missed += 1;
            }
        }
        all
    }
}

/// The sockets of /proc/net, for a kernel that can't be asked: without counters, and without cookies,
/// for which their addresses and inode stand. Those no process holds are left out: a program that
/// accepts one gives it an inode, and it would be another then.
fn from_proc(v: Vec<crate::sys::proc::Sock>, only_udp: bool) -> Vec<Sock> {
    v.into_iter()
        .filter_map(|p| {
            let l4 = if p.proto.starts_with("udp") { UDP } else { TCP };
            if only_udp && l4 != UDP {
                return None;
            }
            let state = if p.state == "UNCONN" { 7 } else { (1..=11).find(|n| word(*n) == p.state)? };
            let inode = u32::try_from(p.inode).ok().filter(|i| *i > 0)?;
            let (local, remote) = (p.local.parse().ok()?, p.remote.parse().ok()?);
            let mut h = DefaultHasher::new();
            (l4, &p.local, &p.remote, inode).hash(&mut h);
            Some(Sock { l4, state, local, remote, cookie: h.finish(), uid: None, inode: Some(inode), tcp: None })
        })
        .collect()
}

/// What the threads are asked to do.
#[derive(Default)]
struct Orders {
    stop: bool,
    /// Look once more, at once.
    look: bool,
    /// Look again as soon as that isn't too dear: packets show connections whose sockets aren't known yet.
    soon: bool,
}

/// The thread of the closer look, and what tells it to stop.
#[derive(Default)]
struct Closer {
    stop: Option<Arc<AtomicBool>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// The threads' common ground, from a start to its stop.
pub struct Run {
    began: Instant,
    table: Mutex<Table>,
    orders: Mutex<Orders>,
    bell: Condvar,
    /// The list comes from /proc/net: close messages can't be matched.
    by_proc: AtomicBool,
    /// Makes the next look panic; every pause the longest; and each look take longer than a short pause.
    #[cfg(test)]
    trip: AtomicBool,
    #[cfg(test)]
    slow: AtomicBool,
    #[cfg(test)]
    late: AtomicBool,
    /// Closes are reported now, or it is known that they aren't.
    ready: AtomicBool,
    /// Closes of every namespace are reported, not only this one's.
    everywhere: AtomicBool,
    closer: Mutex<Closer>,
    /// The closer look has begun, or never will: what opens before that isn't noted.
    pub near: AtomicBool,
    /// The table's [`Table::births`], for the thread that hears of closes: it asks at once.
    births: Mutex<Option<Births>>,
    /// The other namespaces that processes are in, with one of each, and whether any user can have made it.
    pub spaces: Mutex<Vec<closer::Space>>,
}

impl Run {
    fn new(began: Instant, table: Table) -> Run {
        Run { began, table: Mutex::new(table), orders: Mutex::default(), bell: Condvar::new(), by_proc: AtomicBool::new(false), #[cfg(test)] trip: AtomicBool::new(false), #[cfg(test)] slow: AtomicBool::new(false), #[cfg(test)] late: AtomicBool::new(false), ready: AtomicBool::new(false), everywhere: AtomicBool::new(false), closer: Mutex::default(), near: AtomicBool::new(true), births: Mutex::default(), spaces: Mutex::default() }
    }
    pub fn now(&self) -> Now {
        clock(self.began)
    }
    pub fn table(&self) -> MutexGuard<'_, Table> {
        lock(&self.table)
    }
    /// The kernel notes who makes sockets from now on; None: no longer.
    pub fn births(&self, ask: Option<Births>) {
        // (the last one to let go of it takes the program away: not while anybody waits for the table)
        let before = (std::mem::replace(&mut *lock(&self.births), ask.clone()), std::mem::replace(&mut self.table().births, ask));
        drop(before);
    }
    /// Wait; true when it is time to stop.
    pub fn wait(&self, d: Duration) -> bool {
        self.bell.wait_timeout_while(lock(&self.orders), d, |o| !o.stop).unwrap_or_else(|e| e.into_inner()).0.stop
    }
    /// The same between two looks; it ends early when one is asked for, or (unless that is known: `soon`) is wanted soon.
    fn rest(&self, d: Duration, soon: bool) -> bool {
        self.bell.wait_timeout_while(lock(&self.orders), d, |o| !o.stop && !o.look && (soon || !o.soon)).unwrap_or_else(|e| e.into_inner()).0.stop
    }
    /// Whether a look is wanted soon; `done`: this is it.
    fn hurried(&self, done: bool) -> bool {
        let mut o = lock(&self.orders);
        let soon = o.soon;
        o.soon &= !done;
        soon
    }
    pub fn soon(&self) {
        if !std::mem::replace(&mut lock(&self.orders).soon, true) {
            self.bell.notify_all();
        }
    }
    /// Whether a look was asked for; `done`: this is it.
    fn asked(&self, done: bool) -> bool {
        let mut o = lock(&self.orders);
        let asked = o.look;
        o.look &= !done;
        asked
    }
    pub fn is_off(&self) -> bool {
        lock(&self.orders).stop
    }
    fn stop(&self) {
        lock(&self.orders).stop = true;
        self.bell.notify_all();
    }
    fn look(&self) {
        lock(&self.orders).look = true;
        self.bell.notify_all();
    }

    /// Look closer from now on, or no longer. The one that did until now ends first, without anybody waiting for it here.
    fn closer(self: &Arc<Run>, look: Option<Look>) {
        let mut c = lock(&self.closer);
        if let Some(stop) = c.stop.take() {
            stop.store(true, Relaxed);
        }
        let Some(look) = look.filter(|l| l.packets || l.makers) else {
            self.table().status.closer = None;
            return;
        };
        let mut l = Looking { look: look.clone(), since: self.now().wall, ..Default::default() };
        if !crate::util::is_root() {
            l.no_packets = look.packets.then(|| "reading packets needs root".into());
            l.no_makers = look.makers.then(|| "asking the kernel who makes a socket needs root".into());
            self.table().status.closer = Some(l);
            return;
        }
        self.near.store(false, Relaxed);
        self.table().status.closer = Some(l);
        let (before, run, stop) = (c.thread.take(), self.clone(), Arc::new(AtomicBool::new(false)));
        c.stop = Some(stop.clone());
        let work = move || {
            if let Some(t) = before {
                let _ = t.join();
            }
            closer::watch(&run, &look, &stop);
            run.near.store(true, Relaxed);
        };
        match std::thread::Builder::new().name("conns-closer".into()).spawn(work) {
            Ok(t) => c.thread = Some(t),
            Err(e) => {
                let why = Some(crate::util::plain_io(&e.to_string()));
                if let Some(l) = &mut self.table().status.closer {
                    (l.no_packets, l.no_makers) = (why.clone(), why);
                }
                self.near.store(true, Relaxed);
            }
        }
    }
}

fn clock(began: Instant) -> Now {
    Now { wall: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64), mono: began.elapsed() }
}

/// Whether somebody still looks, and the threads that run while they do.
struct Life {
    touched: Instant,
    run: Option<Arc<Run>>,
    /// The next number for a row, over all runs.
    next_id: u64,
}

struct Inner {
    grace: Option<Duration>,
    changes: Option<SyncSender<Change>>,
    once: bool,
    look: Mutex<Option<Look>>,
    /// The kernel's connection tracking, for [`Engine::program`], and when it was tried last.
    tracks: Mutex<closer::Asker>,
    homes: Mutex<Option<Instant>>,
    survey: Mutex<closer::Survey>,
    life: Mutex<Life>,
    /// The number of the last list, over all runs; and that list, while it is one of this run.
    latest: Mutex<(u64, Option<Arc<Snapshot>>)>,
}

impl Inner {
    /// Hand out a list; its number is one more than the last one's.
    fn publish(&self, make: impl FnOnce(u64, Option<&Snapshot>) -> Snapshot) {
        let (seq, last) = lock(&self.latest).clone();
        let new = Arc::new(make(seq + 1, last.as_deref()));
        *lock(&self.latest) = (seq + 1, Some(new));
    }

    /// The last list again, with what went wrong.
    fn say(&self, why: String) {
        let at = clock(Instant::now()).wall;
        self.publish(|seq, last| {
            let mut s = last.cloned().unwrap_or_default();
            (s.seq, s.at) = (seq, at);
            s.status.no_diag = Some(why);
            if s.status.since == 0 {
                s.status.since = at;
            }
            s
        });
    }

    /// Start the threads, unless they run: true when they were started.
    fn start(self: &Arc<Inner>) -> bool {
        let mut life = lock(&self.life);
        life.touched = Instant::now();
        if life.run.is_some() {
            return false;
        }
        // what the last run found isn't how things are now
        lock(&self.latest).1 = None;
        let began = Instant::now();
        let mut table = Table::new(clock(began), self.changes.is_some());
        table.next_id = life.next_id;
        if let Some(p) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok().and_then(|t| own_ports(&t)) {
            table.ports = p;
        }
        let run = Arc::new(Run::new(began, table));
        // what it was asked for at the beginning; a list that begins anew doesn't look closer by itself
        if let Some(look) = lock(&self.look).take() {
            run.closer(Some(look));
        }
        let thread = |name: &str, f: Box<dyn FnOnce() + Send>| std::thread::Builder::new().name(name.into()).spawn(f);
        let (inner, r) = (self.clone(), run.clone());
        // the one that looks says what is wrong with the other
        match thread("conns", Box::new(move || Looker::new(inner, r).run())) {
            Ok(_) => {
                let r = run.clone();
                if let Err(e) = thread("conns-closes", Box::new(move || listen(&r))) {
                    lock(&run.table).status.no_closes = Some(crate::util::plain_io(&e.to_string()));
                    run.ready.store(true, Relaxed);
                }
                life.run = Some(run);
            }
            // tried again at the next touch
            Err(e) => self.say(crate::util::plain_io(&e.to_string())),
        }
        true
    }

    /// Whether nobody has looked for so long that the threads stop.
    fn idle(&self, run: &Run) -> bool {
        let mut life = lock(&self.life);
        if self.grace.is_none_or(|g| life.touched.elapsed() < g) {
            return false;
        }
        life.next_id = lock(&run.table).next_id;
        life.run = None;
        run.stop();
        true
    }
}

fn own_ports(text: &str) -> Option<(u16, u16)> {
    let mut w = text.split_whitespace().map(|n| n.parse().ok());
    Some((w.next()??, w.next()??))
}

/// The thread that hears of closes: it does nothing else, so that none is lost while the other is busy.
fn listen(run: &Run) {
    let mut flood = Flood::default();
    loop {
        let (why, wait) = match catch_unwind(AssertUnwindSafe(|| hear(run, &mut flood))) {
            Ok(Ok(None)) => return,
            Ok(Ok(Some(d))) => ("more than 5,000 sockets close a second, too many to hear of each".into(), d),
            Ok(Err(e)) => (e, FLOOD_PAUSE.0),
            Err(p) => (fault(p), FLOOD_PAUSE.0),
        };
        if !run.by_proc.load(Relaxed) {
            lock(&run.table).status.no_closes = Some(why);
        }
        run.ready.store(true, Relaxed);
        if run.wait(wait) {
            return;
        }
    }
}

/// Hand on closes until it is time to stop (None) or they are too many (the pause to make).
fn hear(run: &Run, flood: &mut Flood) -> Result<Option<Duration>, String> {
    let root = crate::util::is_root();
    let mut closes = Closes::open(root).or_else(|e| if root { Closes::open(false) } else { Err(e) })?;
    run.everywhere.store(closes.everywhere, Relaxed);
    if !run.by_proc.load(Relaxed) {
        lock(&run.table).status.no_closes = None;
    }
    run.ready.store(true, Relaxed);
    let (mut batch, mut lost) = (Vec::new(), false);
    loop {
        if run.by_proc.load(Relaxed) || run.is_off() {
            return Ok(None);
        }
        let before = batch.len();
        let wait = Duration::from_millis(if before == 0 && !lost { 250 } else { 5 });
        let births = lock(&run.births).clone();
        let mut hear = |s: Sock, nsid| {
            // before others push it out of the kernel's table
            let birth = births.as_ref().and_then(|ask| ask(s.cookie));
            batch.push((s, nsid, run.now(), birth));
        };
        let read = closes.next(wait, &mut hear);
        if let Err(e) = read {
            // what came before it is true, and nobody knows what came after
            let mut t = lock(&run.table);
            batch.drain(..).for_each(|c| t.close_noted(c));
            t.lost(run.now());
            return Err(e);
        }
        lost |= read == Ok(true);
        let new = batch.len() - before;
        if !batch.is_empty() || lost {
            // while the other thread has the table, go on reading
            let table = match run.table.try_lock() {
                Ok(t) => Some(t),
                Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
                Err(TryLockError::WouldBlock) if batch.len() >= BATCH_MAX => Some(lock(&run.table)),
                Err(TryLockError::WouldBlock) => None,
            };
            if let Some(mut t) = table {
                batch.drain(..).for_each(|c| t.close_noted(c));
                if std::mem::take(&mut lost) {
                    t.lost(run.now());
                }
            }
        }
        if let Some(d) = flood.add(new, run.began.elapsed()) {
            let mut t = lock(&run.table);
            batch.drain(..).for_each(|c| t.close_noted(c));
            return Ok(Some(d));
        }
        if new > 0 && run.wait(if births.is_some() { BATCH_REST / 4 } else { BATCH_REST }) {
            return Ok(None);
        }
    }
}

/// Everything in one namespace; without `udp` where the kernel can't list that.
fn ask(d: &mut Diag, socks: &mut Vec<Sock>, udp: bool) -> Result<(), String> {
    socks.clear();
    d.dump(TCP, &mut |s| socks.push(s))?;
    if udp { d.dump(UDP, &mut |s| socks.push(s)) } else { Ok(()) }
}

/// The thread that looks.
struct Looker {
    inner: Arc<Inner>,
    run: Arc<Run>,
    root: bool,
    own: Place,
    finder: Finder,
    diag: Option<Diag>,
    others: Others<Diag>,
    socks: Vec<Sock>,
    /// UDP alone can't be asked for (its own kernel module): it comes from /proc/net.
    udp_by_proc: bool,
    /// Looks that worked, and failures since the last one.
    looks: u64,
    failures: u32,
    /// Changes the reader had no room for.
    lost: bool,
    /// A look was asked for: whoever reads the list is about to go, and no change is kept for later.
    hurry: bool,
    /// The last look gave no list, for the next one's sake.
    put_off: bool,
    /// When the last list was made: looks that packets ask for make none of their own within a second.
    listed: Option<Instant>,
}

impl Looker {
    fn new(inner: Arc<Inner>, run: Arc<Run>) -> Looker {
        let own = Place { ns: ns_of("self").unwrap_or(0), ..Default::default() };
        let mut finder = Finder::new(Path::new("/proc"));
        if inner.once {
            finder.hurry();
        }
        Looker { inner, run, root: crate::util::is_root(), own, finder, diag: None, others: Others(Vec::new()), socks: Vec::new(), udp_by_proc: false, looks: 0, failures: 0, lost: false, hurry: false, put_off: false, listed: None }
    }

    fn run(mut self) {
        // what closes during the first look shall be heard already, and who made what is made then
        while !self.run.ready.load(Relaxed) && self.run.began.elapsed() < Duration::from_millis(300) || !self.run.near.load(Relaxed) && self.run.began.elapsed() < Duration::from_secs(2) {
            if self.run.wait(Duration::from_millis(5)) {
                return;
            }
        }
        loop {
            let (from, before) = (Instant::now(), worked());
            self.hurry |= self.run.asked(true);
            let early = self.run.hurried(true) && self.listed.is_some_and(|t| t.elapsed() < RATE_FULL);
            let done = catch_unwind(AssertUnwindSafe(|| self.look(early))).unwrap_or_else(|p| {
                // whatever it left half done goes
                self.begin_anew();
                Err(fault(p))
            });
            let took = match done {
                Ok(took) => {
                    (self.looks, self.failures) = (self.looks + 1, 0);
                    took
                }
                Err(why) => {
                    self.failures += 1;
                    self.diag = None;
                    self.inner.say(why);
                    worked().saturating_sub(before)
                }
            };
            #[cfg(test)]
            let took = if self.run.slow.load(Relaxed) { PAUSE_MAX } else { took };
            // the second look, which the rates and `net connections` wait for, comes after a second whatever
            // the first one cost; and so do all where somebody waits for just one list
            let next = from + if self.looks == 1 || self.inner.once { Duration::from_secs(1) } else { pause(took) };
            // sooner when packets show something new, for a sixtieth of the time at most
            let sooner = from + (took * 60).clamp(SOONEST, PAUSE_MAX);
            // neither a stop nor a look that is asked for waits for a long pause; and where a look takes longer
            // than the pause (a machine under load), it is still seen that nobody looks any more
            loop {
                let soon = self.run.hurried(false) && self.looks > 1;
                let left = if soon { next.min(sooner) } else { next }.saturating_duration_since(Instant::now());
                if self.run.rest(left.min(Duration::from_secs(1)), soon || self.looks <= 1) || self.inner.idle(&self.run) {
                    return;
                }
                if left.is_zero() || self.run.asked(false) {
                    break;
                }
                self.send(Vec::new());
            }
        }
    }

    fn begin_anew(&mut self) {
        let mut t = lock(&self.run.table);
        let (no_diag, no_closes) = (t.status.no_diag.take(), t.status.no_closes.take());
        *t = t.anew(self.run.now());
        (t.status.no_diag, t.status.no_closes) = (no_diag, no_closes);
        // what was there is told again
        t.event((SOMEWHERE, 0), Change::Lost);
    }

    /// This machine's own namespace, into `socks`.
    fn ask_own(&mut self) -> Result<(), String> {
        if self.run.by_proc.load(Relaxed) {
            self.socks = from_proc(crate::sys::proc::sockets(), false);
            return Ok(());
        }
        if self.diag.is_none() {
            self.diag = Some(Diag::own()?);
        }
        let Some(d) = &mut self.diag else { return Ok(()) };
        self.socks.clear();
        d.dump(TCP, &mut |s| self.socks.push(s))?;
        if !self.udp_by_proc
            && let Err(e) = d.dump(UDP, &mut |s| self.socks.push(s))
        {
            if self.looks > 0 {
                return Err(e);
            }
            self.udp_by_proc = true;
        }
        if self.udp_by_proc {
            self.socks.retain(|s| s.l4 == TCP);
            self.socks.extend(from_proc(crate::sys::proc::sockets(), true));
        }
        Ok(())
    }

    /// One look: what the reading cost, without the search for programs, which has a budget of its own. `early`: there was
    /// a list a moment ago, and this is only for the programs.
    fn look(&mut self, early: bool) -> Result<Duration, String> {
        let before = worked();
        let mut now = self.run.now();
        if let Err(e) = self.ask_own() {
            // at the start the kernel can't be asked at all; later one failure is no reason to begin anew
            if self.looks > 0 && self.failures < 2 {
                return Err(e);
            }
            if self.looks > 0 {
                self.begin_anew();
            }
            self.run.by_proc.store(true, Relaxed);
            {
                let mut t = lock(&self.run.table);
                (t.status.no_closes, t.status.no_diag) = (Some(e.clone()), Some(e));
            }
            self.others.0.clear();
            now = self.run.now();
            self.ask_own()?;
        }
        let mut table = lock(&self.run.table);
        table.boot = booted();
        table.dump(&self.own, &self.socks, now);
        table.read(&self.own, self.run.now());
        #[cfg(test)]
        assert!(!self.run.trip.swap(false, Relaxed), "tripped");
        drop(table);
        #[cfg(test)]
        if self.run.late.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(1100));
        }
        if self.root {
            self.look_elsewhere();
        }
        let mut cost = worked().saturating_sub(before);

        // the walk through /proc can take long: the table is free meanwhile
        let (unnamed, likely) = {
            let t = lock(&self.run.table);
            (t.unnamed(), t.likely())
        };
        self.finder.likely(&likely);
        self.finder.look(&unnamed);

        let before = worked();
        let (changes, alive) = {
            let mut t = lock(&self.run.table);
            let now = self.run.now();
            t.name(&self.finder, self.root);
            (t.status.unseen, t.status.refused) = (self.finder.unseen(), self.finder.refused());
            t.tidy(now);
            // A look asked for while this one was under way comes at once, and its list is the one that is
            // waited for: this one may have read the kernel's before
            self.put_off = !self.put_off && self.run.asked(false);
            if !self.put_off && !(early && !self.hurry) {
                self.inner.publish(|seq, _| t.snapshot(seq, now));
                self.listed = Some(Instant::now());
            }
            if self.hurry {
                t.asked.clear();
            }
            (t.changes(), t.inodes())
        };
        self.finder.keep(&alive);
        cost += worked().saturating_sub(before);
        self.send(changes);
        Ok(cost)
    }

    /// The other namespaces.
    fn look_elsewhere(&mut self) {
        let spaces = self.finder.spaces();
        if self.run.by_proc.load(Relaxed) {
            let missed = others_used(&spaces, self.own.ns, &sockets_near);
            lock(&self.run.table).status.spaces_missed = missed;
            return;
        }
        self.others.keep(spaces, self.own.ns);
        *lock(&self.run.spaces) = self.others.0.iter().filter_map(|o| if let Way::Process(pid) = o.way { Some((o.place.clone(), pid, o.rank > 1)) } else { None }).collect();
        if self.run.everywhere.load(Relaxed) {
            for o in self.others.0.iter_mut().filter(|o| o.number.is_none()) {
                o.number = nsid_of(&o.way);
            }
        }
        let numbers = self.others.0.iter().filter_map(|o| Some((o.number?, o.place.clone()))).collect();
        let (ages, now) = (self.finder.ages(), self.run.now().mono);
        {
            let mut t = lock(&self.run.table);
            t.begun = ages.into_iter().map(|(ns, age)| (ns, now.saturating_sub(age))).collect();
            t.numbers(numbers);
        }
        let (run, socks, udp) = (&self.run, &mut self.socks, !self.udp_by_proc);
        let hands = Hands {
            used: &mut sockets_near,
            // the process may have ended since, and its number may be another's now
            open: &mut |place, way| Diag::enter(way).and_then(|d| if std::fs::metadata(way.path()).is_ok_and(|m| m.ino() == place.ns) { Ok(d) } else { Err("its process has gone".into()) }),
            dump: &mut |place, d| {
                let now = run.now();
                match d {
                    Some(d) => ask(d, socks, udp)?,
                    None => socks.clear(),
                }
                let mut t = lock(&run.table);
                t.dump(place, socks, now);
                t.read(place, run.now());
                Ok(socks.len())
            },
            unread: &mut |place| lock(&run.table).unread(place),
        };
        let all = self.others.read(run.began.elapsed(), hands);
        let alive: Vec<u64> = self.others.0.iter().map(|o| o.place.ns).collect();
        let mut t = lock(&self.run.table);
        (t.status.spaces, t.status.spaces_missed, t.status.no_udp) = (all.read, all.missed, !udp && all.used > 0);
        // where no closes are heard at all, that is said once for everything
        t.status.deaf = match (self.run.ready.load(Relaxed) && t.status.no_closes.is_none(), self.run.everywhere.load(Relaxed)) {
            (true, true) => all.deaf,
            (true, false) => all.used,
            _ => 0,
        };
        t.only(&alive, self.run.now());
    }

    /// Hand on what changed.
    fn send(&mut self, changes: Vec<Change>) {
        let Some(to) = &self.inner.changes else { return };
        // that some are missing is told as soon as there is room, whether anything else happens or not
        if self.lost && to.try_send(Change::Lost).is_ok() {
            self.lost = false;
        }
        let until = Instant::now() + PATIENCE;
        let put = |mut c: Change| loop {
            match to.try_send(c) {
                Ok(()) => return true,
                Err(TrySendError::Full(back)) if Instant::now() < until && !self.run.wait(Duration::from_millis(2)) => c = back,
                Err(_) => return false,
            }
        };
        for c in changes {
            // room again: first that some are missing
            if self.lost && !put(Change::Lost) {
                continue;
            }
            self.lost = !put(c);
        }
    }
}

/// The threads behind the list. Dropping it stops them.
pub struct Engine {
    inner: Arc<Inner>,
}

impl Engine {
    pub fn start(w: Want) -> Engine {
        let life = Life { touched: Instant::now(), run: None, next_id: 1 };
        let inner = Arc::new(Inner { grace: w.grace, changes: w.changes, once: w.once, look: Mutex::new(w.look), tracks: Mutex::default(), homes: Mutex::new(None), survey: Mutex::default(), life: Mutex::new(life), latest: Mutex::new((0, None)) });
        inner.start();
        Engine { inner }
    }

    /// Somebody is looking: go on. True when the list had stopped and begins anew (`Status::since` is new
    /// then): [`Engine::snapshot`] has none until the first look is done, and its number is a new one.
    pub fn touch(&self) -> bool {
        self.inner.start()
    }

    /// Look now, without waiting for the next look's turn: for a watch that ends. The next new list that
    /// [`Engine::snapshot`] gives began after this was called. From then on no change waits for the name of
    /// a container.
    pub fn look_now(&self) {
        if let Some(run) = &lock(&self.inner.life).run {
            run.look();
        }
    }

    /// Look closer, or no longer (None): root only. How it goes stands in [`Status::closer`]. It ends with
    /// the list: when nobody looks for [`GRACE`], and it doesn't begin again by itself then.
    pub fn look_closer(&self, look: Option<Look>) {
        if look.is_some() {
            self.touch();
        }
        let run = lock(&self.inner.life).run.clone();
        if let Some(run) = run {
            run.closer(look);
        }
    }

    /// The program at this machine's end of a connection seen in packets: the holder of its socket, also of
    /// a UDP socket that isn't connected, in any namespace that is read, also behind address translation. Between two
    /// programs of this machine it is that of `a`. None: neither end is here, or it isn't known yet: a new one is within a
    /// second as a rule, so ask again.
    pub fn program(&self, l4: u8, a: SocketAddr, b: SocketAddr) -> Option<Who> {
        let run = lock(&self.inner.life).run.clone()?;
        {
            let mut read = lock(&self.inner.homes);
            if read.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
                *read = Some(Instant::now());
                // (that takes long where there are many containers: nothing is locked meanwhile)
                let spaces = lock(&run.spaces).clone();
                let (more, numbers) = run.table().addresses();
                let homes = Arc::new(lock(&self.inner.survey).homes(&spaces, &more, &numbers));
                // while packets are read for the list, that keeps them
                let mut t = run.table();
                if t.talks.is_none() {
                    t.homes = homes;
                }
            }
        }
        let leaving = run.table().homes.leaving(a, b);
        // before a socket with the same ends is taken for its own: see [`Table::flows`]
        let who = match lock(&self.inner.tracks).ask(l4, a, b, leaving) {
            Known::Track(t) if t.translated() => {
                let (a, b) = (closer::beyond(&t, a), closer::beyond(&t, b));
                let mut table = run.table();
                [a, b].into_iter().flatten().find_map(|(local, remote)| table.program(l4, local, remote))
            }
            _ => run.table().program(l4, a, b),
        };
        if who.is_none() {
            run.soon();
        }
        who
    }

    /// The newest list, unless its number is `seen`.
    pub fn snapshot(&self, seen: u64) -> Option<Arc<Snapshot>> {
        lock(&self.inner.latest).1.clone().filter(|s| s.seq != seen)
    }
}

impl Drop for Engine {
    /// The threads end by themselves: whoever quits doesn't wait for them, but for a moment that the closer look may
    /// write to the system log that it has ended.
    fn drop(&mut self) {
        let Some(run) = lock(&self.inner.life).run.take() else { return };
        run.stop();
        let last = lock(&run.closer).thread.take();
        let until = Instant::now() + closer::GOODBYE;
        while last.as_ref().is_some_and(|t| !t.is_finished()) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// In place of a program's name where no process was found to have the socket open ([`How::Nobody`]).
pub const NO_PROCESS: &str = "no process";

/// One program's connections added up, for Traffic.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Program {
    pub pid: Option<u32>,
    /// "" when it isn't known; [`NO_PROCESS`] for sockets that no process has open.
    pub name: String,
    /// The container it is in, "" for this machine.
    pub place: String,
    /// TCP connections open, and UDP sockets held.
    pub tcp: usize,
    pub udp: usize,
    pub rx_rate: f64,
    pub tx_rate: f64,
    /// Over the life of the connections open now.
    pub rx: u64,
    pub tx: u64,
    /// One of them at least has a count: the kernel has none for UDP, and /proc/net none at all.
    pub counted: bool,
    /// The other end it exchanged the most with, and how many there are.
    pub top_remote: String,
    pub remotes: usize,
}

/// The open connections by program, busiest first (by rate, then by bytes).
pub fn by_program(s: &Snapshot) -> Vec<Program> {
    let mut all: HashMap<(Option<u32>, &str, &str), (Program, HashMap<IpAddr, u64>)> = HashMap::new();
    for c in s.rows.iter().filter(|c| !c.state.over()) {
        let name = if c.who.how == How::Nobody { NO_PROCESS } else { &c.who.name };
        // a process can change its name (sshd becomes sshd-session), and stays one
        let key = if c.who.pid.is_some() { (c.who.pid, "", "") } else { (None, name, c.who.place.name.as_str()) };
        let (p, ends) = all.entry(key).or_insert_with(|| (Program { pid: c.who.pid, name: name.into(), place: c.who.place.name.clone(), ..Default::default() }, HashMap::new()));
        if c.l4 == UDP {
            p.udp += 1;
        } else {
            p.tcp += 1;
        }
        p.counted |= c.rx.is_some() || c.tx.is_some();
        let (rx, tx) = (c.rx.unwrap_or(0), c.tx.unwrap_or(0));
        (p.rx, p.tx) = (p.rx.saturating_add(rx), p.tx.saturating_add(tx));
        p.rx_rate += c.rx_rate.unwrap_or(0.0);
        p.tx_rate += c.tx_rate.unwrap_or(0.0);
        let end = ends.entry(c.remote.ip()).or_default();
        *end = end.saturating_add(rx).saturating_add(tx);
    }
    let mut v: Vec<Program> = all
        .into_values()
        .map(|(mut p, ends)| {
            p.remotes = ends.len();
            // of equals always the same one
            p.top_remote = ends.into_iter().max_by_key(|(ip, n)| (*n, Reverse(*ip))).map(|(ip, _)| ip.to_string()).unwrap_or_default();
            // sockets, not rows: with those that have no other end, and one with many of them once
            p.udp = p.pid.and_then(|pid| s.udp.get(&pid)).copied().unwrap_or(p.udp);
            p
        })
        .collect();
    v.sort_by(|a, b| (b.rx_rate + b.tx_rate).total_cmp(&(a.rx_rate + a.tx_rate)).then(b.rx.saturating_add(b.tx).cmp(&a.rx.saturating_add(a.tx))).then_with(|| (&a.name, a.pid, &a.place).cmp(&(&b.name, b.pid, &b.place))));
    v
}

/// The same list looked at closer.
#[cfg(test)]
pub fn sample_closer() -> Snapshot {
    let mut s = sample();
    let seen = |app, note: &str, name: &str, name_by, packets| Some(Arc::new(Seen { app, sure: true, note: note.into(), name: name.into(), name_by, iface: "eth0".into(), vlan: None, packets }));
    for r in &mut s.rows {
        let c = Arc::make_mut(r);
        c.seen = match c.id {
            2 => seen("tls", "1.3 offered", "www.example.com", Some(NameBy::Tls), [812_000, 40_100]),
            3 => seen("http", "", "shop.example", Some(NameBy::Http), [120, 7_000]),
            7 => seen("ssh", "", "", None, [9, 8]),
            // only its port says so
            9 => Some(Arc::new(Seen { app: "quic", iface: "eth0".into(), vlan: Some(12), packets: [400, 90], ..Default::default() })),
            10 => {
                (c.rx, c.tx, c.rx_rate, c.tx_rate) = (Some(1_204), Some(310), Some(0.0), Some(0.0));
                seen("dns", "A", "nope.example", Some(NameBy::Dns), [8, 8])
            }
            _ => None,
        };
        if c.id == 5 {
            // gone before anybody looked, but the kernel had noted who made the socket
            c.who = Who { pid: Some(5002), name: "sh".into(), uid: Some(1000), how: How::Maker, ..Default::default() };
        }
    }
    let tries = [("203.0.113.77", 4_211, 4_300), ("198.51.100.20", 1, 3)].map(|(from, ports, packets)| Try { from: from.parse().unwrap(), ports, packets, first: s.at - 90_000, last: s.at - 2_000 });
    s.status.closer = Some(Looking { look: Look { packets: true, iface: None, makers: true }, since: s.at - 120_000, program: Some(1111), dropped: 12, tries: tries.into(), ..Default::default() });
    s
}

/// Twelve invented connections that cover what the page and the commands must show, for their tests.
#[cfg(test)]
pub fn sample() -> Snapshot {
    let a = |s: &str| s.parse::<SocketAddr>().unwrap();
    let now = 1_798_250_000_000i64;
    let who = |pid: u32, name: &str, program: &str, unit: &str, how: How| Who { pid: (pid > 0).then_some(pid), start: 0, name: name.into(), program: program.into(), unit: unit.into(), uid: Some(if pid == 4121 { 1000 } else { 0 }), place: Place { ns: 1, ..Default::default() }, how };
    let web = Place { ns: 9, engine: "docker", id: "3f2a91c04b7e".repeat(5) + "3f2a", name: "web".into() };
    let base = Conn { id: 0, l4: TCP, local: a("10.0.0.5:1"), remote: a("10.0.0.9:1"), state: State::Open, kernel_state: "ESTAB", opened: None, closed: None, end: End::Not, out: Some(true), who: Who::default(), rx: Some(0), tx: Some(0), rx_rate: Some(0.0), tx_rate: Some(0.0), rtt_us: Some(1000), resent: Some(0), seen: None };
    let mut v = vec![
        // just asked for
        Conn { local: a("10.0.0.5:54330"), remote: a("198.51.100.77:4444"), state: State::New, kernel_state: "SYN-SENT", opened: Some(now - 1_000), who: who(5001, "python3", "/usr/bin/python3 /tmp/x.py", "session-4.scope", How::Holder), rx_rate: None, tx_rate: None, rtt_us: None, ..base.clone() },
        // a download, moving
        Conn { local: a("10.0.0.5:54321"), remote: a("93.184.216.34:443"), opened: Some(now - 14_000), who: who(4121, "curl", "/usr/bin/curl", "session-4.scope", How::Holder), rx: Some(1_234_567_890), tx: Some(1_830), rx_rate: Some(88_187_310.0), tx_rate: Some(1_258.0), rtt_us: Some(11_200), ..base.clone() },
        // came in, in a container, with segments sent again
        Conn { local: a("172.17.0.2:80"), remote: a("198.51.100.7:51234"), opened: Some(now - 185_000), out: Some(false), who: Who { place: web.clone(), ..who(3300, "nginx", "/usr/sbin/nginx", "", How::Holder) }, rx: Some(20_480), tx: Some(9_961_472), rx_rate: Some(2_150.0), tx_rate: Some(100_352.0), rtt_us: Some(38_000), resent: Some(12), ..base.clone() },
        // closed, the kernel told the totals
        Conn { local: a("10.0.0.5:54300"), remote: a("203.0.113.9:443"), state: State::Closed, kernel_state: "CLOSE", opened: Some(now - 60_000), closed: Some(now - 58_000), end: End::Told, who: who(4100, "wget", "/usr/bin/wget", "session-4.scope", How::Holder), rx: Some(53_555), tx: Some(420), rx_rate: None, tx_rate: None, ..base.clone() },
        // refused, over before anybody looked
        Conn { local: a("10.0.0.5:54299"), remote: a("203.0.113.10:22"), state: State::Failed, kernel_state: "CLOSE", opened: Some(now - 61_000), closed: Some(now - 61_000), end: End::Told, who: who(0, "", "", "", How::Gone), rx_rate: None, tx_rate: None, rtt_us: None, ..base.clone() },
        // reset by its program: totals not known
        Conn { local: a("10.0.0.5:54298"), remote: a("203.0.113.11:8443"), state: State::Closed, kernel_state: "CLOSE", opened: Some(now - 70_000), closed: Some(now - 69_000), end: End::Reset, who: who(0, "", "", "", How::Gone), rx: None, tx: None, rx_rate: None, tx_rate: None, rtt_us: None, resent: None, ..base.clone() },
        // came in and went before anybody looked: the listener's name
        Conn { local: a("10.0.0.5:22"), remote: a("192.0.2.200:40000"), state: State::Closed, kernel_state: "CLOSE", opened: Some(now - 90_000), closed: Some(now - 90_000), end: End::Told, out: Some(false), who: who(812, "sshd", "/usr/sbin/sshd", "ssh.service", How::Listener), rx: Some(21), tx: Some(41), rx_rate: None, tx_rate: None, ..base.clone() },
        // there before the list started
        Conn { local: a("10.0.0.5:22"), remote: a("192.168.1.23:50022"), out: Some(false), who: who(900, "sshd", "/usr/sbin/sshd", "ssh.service", How::Holder), rx: Some(120_000), tx: Some(1_400_000), rx_rate: Some(120.0), tx_rate: Some(1_433.0), rtt_us: Some(600), ..base.clone() },
        // IPv6
        Conn { local: a("[2001:db8:0:1::5]:43210"), remote: a("[2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443"), who: who(1700, "firefox", "/usr/lib/firefox/firefox", "app-firefox.scope", How::Holder), rx: Some(500_000), tx: Some(20_000), rtt_us: Some(22_500), ..base.clone() },
        // UDP: the kernel counts nothing
        Conn { l4: UDP, local: a("10.0.0.5:41000"), remote: a("9.9.9.9:53"), who: who(601, "systemd-resolve", "/usr/lib/systemd/systemd-resolved", "systemd-resolved.service", How::Holder), rx: None, tx: None, rx_rate: None, tx_rate: None, rtt_us: None, resent: None, ..base.clone() },
        // another user's, seen without root; one side is done
        Conn { local: a("10.0.0.5:36000"), remote: a("192.0.2.80:5432"), state: State::Ending, kernel_state: "CLOSE-WAIT", who: Who { uid: Some(33), how: How::NeedsRoot, ..Default::default() }, ..base.clone() },
        // between two programs of this machine
        Conn { local: a("127.0.0.1:9100"), remote: a("127.0.0.1:52000"), out: Some(false), who: who(700, "node_exporter", "/usr/bin/node_exporter", "node_exporter.service", How::Holder), ..base.clone() },
    ];
    for (i, c) in v.iter_mut().enumerate() {
        c.id = i as u64 + 1;
    }
    let status = Status { since: now - 200_000, open: 8, closed: 4, spaces: 1, ..Default::default() };
    Snapshot { seq: 1, at: now, rows: v.into_iter().map(Arc::new).collect(), udp: [(601, 3), (1700, 1)].into(), status }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::sockdiag::Tcp;

    const ESTAB: u8 = 1;
    const SYN_SENT: u8 = 2;
    const SYN_RECV: u8 = 3;
    const FIN_WAIT_2: u8 = 5;
    const CLOSE: u8 = 7;
    const LISTEN: u8 = 10;

    /// So many milliseconds after the start.
    fn at(ms: u64) -> Now {
        Now { wall: 1_798_250_000_000 + ms as i64, mono: Duration::from_millis(ms) }
    }

    fn table() -> Table {
        let mut t = Table::new(at(0), true);
        t.me = 1000;
        t
    }

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn counted(rx: u64, tx: u64) -> Option<Tcp> {
        Some(Tcp { rtt_us: 900, resent: 0, rx, tx, rcv_space: 65_495, out: None, seems: None, odd: false })
    }

    /// A socket in a dump; its inode is its cookie and 1000 more.
    fn sock(cookie: u64, state: u8, local: &str, remote: &str) -> Sock {
        Sock { l4: TCP, state, local: a(local), remote: a(remote), cookie, uid: Some(1000), inode: Some(cookie as u32 + 1000), tcp: counted(0, 0) }
    }

    fn moved(s: &Sock, rx: u64, tx: u64) -> Sock {
        Sock { tcp: counted(rx, tx), ..s.clone() }
    }

    /// The message when it closes, with these last counters.
    fn closing(s: &Sock, rx: u64, tx: u64) -> Sock {
        Sock { state: CLOSE, uid: None, inode: None, tcp: counted(rx, tx), ..s.clone() }
    }

    /// The same after SO_LINGER 0: no counters, no port, no address of its own; or, `opened` false, after
    /// a program waited for a connection that was refused.
    fn cleared(s: &Sock, opened: bool) -> Sock {
        let tcp = Tcp { rcv_space: if opened { 65_495 } else { 0 }, ..Default::default() };
        Sock { state: CLOSE, uid: None, inode: None, tcp: Some(tcp), local: SocketAddr::new(IpAddr::from([0, 0, 0, 0]), s.local.port()), remote: SocketAddr::new(s.remote.ip(), 0), ..s.clone() }
    }

    fn listener(cookie: u64, addr: &str) -> Sock {
        sock(cookie, LISTEN, addr, "0.0.0.0:0")
    }

    fn udp(cookie: u64, state: u8, local: &str, remote: &str) -> Sock {
        Sock { l4: UDP, tcp: None, ..sock(cookie, state, local, remote) }
    }

    fn own() -> Place {
        Place { ns: 1, ..Default::default() }
    }

    fn web(ns: u64) -> Place {
        Place { ns, engine: "docker", id: "3f2a91c04b7e".into(), name: "web".into() }
    }

    fn rows(t: &Table) -> Vec<Arc<Conn>> {
        t.snapshot(1, t.last).rows
    }

    /// The one row there is.
    fn only(t: &Table) -> Arc<Conn> {
        let v = rows(t);
        assert_eq!(v.len(), 1, "{v:#?}");
        v[0].clone()
    }

    /// Programs by inode, as the finder would find them.
    fn found(of: &[(u32, u32, &str)]) -> impl Fn(u32) -> Option<Who> {
        let of: HashMap<u32, Who> = of.iter().map(|(inode, pid, name)| (*inode, Who { pid: Some(*pid), name: name.to_string(), program: format!("/usr/bin/{name}"), how: How::Holder, ..Default::default() })).collect();
        move |i| of.get(&i).cloned()
    }

    fn what(v: &[Change]) -> Vec<(&'static str, u16)> {
        v.iter()
            .map(|c| match c {
                Change::Already(c) => ("already", c.local.port()),
                Change::Opened(c) => ("opened", c.local.port()),
                Change::Closed(c) => ("closed", c.local.port()),
                Change::Lost => ("lost", 0),
            })
            .collect()
    }

    const OUT: &str = "10.0.0.5:54321";
    const FAR: &str = "93.184.216.34:443";

    #[test]
    fn opens_moves_and_closes() {
        let mut t = table();
        let s = sock(1, ESTAB, OUT, FAR);
        t.dump(&own(), &[], at(0));
        t.dump(&own(), std::slice::from_ref(&s), at(1000));
        let c = only(&t);
        assert_eq!((c.state, c.kernel_state, c.opened, c.end, c.rx_rate), (State::Open, "ESTAB", Some(at(1000).wall), End::Not, None));
        assert_eq!((c.out, c.rtt_us, c.resent, c.who.uid, c.who.how), (Some(true), Some(900), Some(0), Some(1000), How::NotYet));
        t.dump(&own(), &[moved(&s, 3000, 50)], at(3000));
        let c = only(&t);
        assert_eq!((c.rx, c.tx, c.rx_rate, c.tx_rate), (Some(3000), Some(50), Some(1500.0), Some(25.0)));
        t.close(&closing(&s, 3101, 60), None, at(3500));
        let c = only(&t);
        assert_eq!((c.state, c.kernel_state, c.closed, c.end), (State::Closed, "CLOSE", Some(at(3500).wall), End::Told));
        assert_eq!((c.rx, c.tx, c.rx_rate, c.tx_rate, c.age(0)), (Some(3101), Some(60), None, None, Some(2)));
        // the message says uid 0 and inode 0, which isn't root's
        assert_eq!(c.who.uid, Some(1000));
        // final: neither a dump that was under way nor the same message again changes it
        t.close(&closing(&s, 9999, 9999), None, at(3600));
        t.dump(&own(), &[moved(&s, 3000, 50)], at(3700));
        assert_eq!(*only(&t), *c);
    }

    #[test]
    fn states_as_the_kernel_says_them() {
        for (n, word, state) in [(1, "ESTAB", State::Open), (2, "SYN-SENT", State::New), (3, "SYN-RECV", State::New), (4, "FIN-WAIT-1", State::Ending), (5, "FIN-WAIT-2", State::Ending), (8, "CLOSE-WAIT", State::Ending), (9, "LAST-ACK", State::Ending), (11, "CLOSING", State::Ending), (12, "SYN-RECV", State::New)] {
            let mut t = table();
            t.dump(&own(), &[sock(1, n, OUT, FAR)], at(0));
            let c = only(&t);
            assert_eq!((c.kernel_state, c.state), (word, state), "{n}");
        }
        // no connections: listening, closed, time-wait, only bound, and numbers that don't exist
        let mut t = table();
        t.dump(&own(), &[sock(1, 6, OUT, FAR), sock(2, 7, OUT, FAR), listener(3, "0.0.0.0:22"), sock(4, 13, OUT, FAR), sock(5, 0, OUT, FAR), sock(6, ESTAB, OUT, "0.0.0.0:0"), udp(7, 7, "0.0.0.0:68", "0.0.0.0:0")], at(0));
        assert!(rows(&t).is_empty());
    }

    #[test]
    fn rates_need_time_and_a_look_before() {
        let mut t = table();
        let s = sock(1, ESTAB, OUT, FAR);
        t.dump(&own(), &[moved(&s, 1000, 0)], at(0));
        assert_eq!(only(&t).rx_rate, None);
        // 40 ms: no rate, and the next one counts from the first look
        t.dump(&own(), &[moved(&s, 1400, 0)], at(40));
        assert_eq!((only(&t).rx, only(&t).rx_rate), (Some(1400), None));
        t.dump(&own(), &[moved(&s, 3000, 0)], at(1000));
        assert_eq!(only(&t).rx_rate, Some(2000.0));
        // the wall clock set back an hour changes nothing
        t.dump(&own(), &[moved(&s, 4000, 0)], Now { wall: at(0).wall - 3_600_000, mono: Duration::from_secs(2) });
        assert_eq!(only(&t).rx_rate, Some(1000.0));
        // listed twice in one dump, while it moves in the kernel's table: once
        t.dump(&own(), &[moved(&s, 5000, 0), moved(&s, 5000, 0)], at(3000));
        assert_eq!(only(&t).rx_rate, Some(1000.0));
        let two = sock(2, ESTAB, "10.0.0.5:54322", FAR);
        t.dump(&own(), &[moved(&s, 5000, 0), two.clone(), two], at(4000));
        assert_eq!(rows(&t).len(), 2);
    }

    #[test]
    fn unchanged_rows_are_shared() {
        let mut t = table();
        let (quiet, busy) = (sock(1, ESTAB, OUT, FAR), sock(2, ESTAB, "10.0.0.5:54322", FAR));
        for ms in [0, 1000, 2000] {
            t.dump(&own(), &[quiet.clone(), moved(&busy, ms, 0)], at(ms));
        }
        let one = t.snapshot(1, at(2000));
        t.dump(&own(), &[quiet, moved(&busy, 3000, 0)], at(3500));
        let two = t.snapshot(2, at(3500));
        let row = |s: &Snapshot, port| s.rows.iter().find(|c| c.local.port() == port).unwrap().clone();
        assert!(Arc::ptr_eq(&row(&one, 54321), &row(&two, 54321)));
        assert!(!Arc::ptr_eq(&row(&one, 54322), &row(&two, 54322)));
        // what was handed out before stays as it was
        assert_eq!((row(&one, 54322).rx, row(&two, 54322).rx), (Some(2000), Some(3000)));
        assert_eq!((one.seq, two.seq, two.at), (1, 2, at(3500).wall));
    }

    /// tw.py: twenty connections closed here first, whose other ends stay open. The kernel reports the
    /// closes, and then lists its remains of them under other cookies for a minute.
    #[test]
    fn closed_connections_dont_come_back() {
        let mut t = table();
        let v: Vec<Sock> = (0..20).map(|n| sock(12_289 + n, ESTAB, &format!("127.0.0.1:{}", 40_000 + n), "127.0.0.1:7000")).collect();
        t.dump(&own(), &v, at(0));
        t.changes();
        for s in &v {
            t.close(&closing(s, 0, 100), None, at(500));
        }
        let remains: Vec<Sock> = v.iter().map(|s| Sock { cookie: s.cookie + 41, state: FIN_WAIT_2, uid: None, inode: None, tcp: None, ..s.clone() }).collect();
        for sec in 1..60 {
            t.dump(&own(), &remains, at(sec * 1000));
            t.name_by(&found(&[]), true);
            t.tidy(at(sec * 1000));
        }
        assert_eq!(rows(&t).len(), 20);
        assert!(rows(&t).iter().all(|c| c.state == State::Closed && c.tx == Some(100)));
        assert_eq!(what(&t.changes()).iter().filter(|c| c.0 != "closed").count(), 20, "the twenty that were there before, and none opened");
        // a real one in that state has counters
        t.dump(&own(), &[sock(99, FIN_WAIT_2, OUT, FAR)], at(60_000));
        assert_eq!(rows(&t)[0].kernel_state, "FIN-WAIT-2");
    }

    #[test]
    fn a_port_that_isnt_known() {
        let c = (*sample().rows[0]).clone();
        let at = |remote: &str, state, end| Conn { remote: remote.parse().unwrap(), state, end, ..c.clone() }.remote_text();
        assert_eq!(at("192.0.2.1:0", State::Closed, End::Reset), "192.0.2.1:-");
        assert_eq!(at("[2001:db8::1]:0", State::Failed, End::Told), "[2001:db8::1]:-");
        assert_eq!(at("192.0.2.1:0", State::Open, End::Not), "192.0.2.1:0", "a firewall can send it on");
        assert_eq!(at("192.0.2.1:80", State::Closed, End::Reset), "192.0.2.1:80");
    }

    #[test]
    fn a_reset_doesnt_hide_what_was_known() {
        let mut t = table();
        let s = sock(1, ESTAB, OUT, FAR);
        t.dump(&own(), &[moved(&s, 700, 1000)], at(0));
        t.close(&cleared(&s, true), None, at(500));
        let c = only(&t);
        assert_eq!((c.state, c.end, c.rx, c.tx, c.remote, c.local), (State::Closed, End::Reset, Some(700), Some(1000), a(FAR), a(OUT)));
        assert_eq!((c.rtt_us, c.resent), (Some(900), Some(0)));
        // nobody had looked: it was open, no more is known
        let mut t = table();
        t.dump(&own(), &[], at(0));
        t.close(&cleared(&s, true), None, at(500));
        let c = only(&t);
        assert_eq!((c.state, c.end, c.rx, c.tx, c.resent), (State::Closed, End::Reset, None, None, None));
        assert_eq!((c.remote.ip(), c.remote.port(), c.local.port()), (a(FAR).ip(), 0, 54321));
        // counters lower than those of the last look are cleared ones too
        let mut t = table();
        t.dump(&own(), &[moved(&s, 700, 1000)], at(0));
        t.close(&closing(&s, 0, 0), None, at(500));
        assert_eq!((only(&t).end, only(&t).rx, only(&t).tx), (End::Reset, Some(700), Some(1000)));
    }

    #[test]
    fn failed_needs_a_proof() {
        let refused = |s: &Sock| Sock { tcp: Some(Tcp::default()), ..closing(s, 0, 0) };
        let s = sock(1, SYN_SENT, OUT, FAR);
        // refused between two looks, with the port or without
        for (message, port) in [(refused(&s), 443), (cleared(&s, false), 0)] {
            let mut t = table();
            t.dump(&own(), &[], at(0));
            t.close(&message, None, at(500));
            let c = only(&t);
            assert_eq!((c.state, c.end, c.rx, c.remote.port()), (State::Failed, End::Told, Some(0), port));
        }
        // asked for at the last look: refused; opened after it; gone without a message; without counters
        for (message, state, end) in [(Some(refused(&s)), State::Failed, End::Told), (Some(closing(&s, 5, 5)), State::Closed, End::Told), (None, State::Failed, End::Missed), (Some(Sock { tcp: None, ..refused(&s) }), State::Failed, End::Missed)] {
            let mut t = table();
            t.dump(&own(), std::slice::from_ref(&s), at(0));
            match message {
                Some(m) => t.close(&m, None, at(500)),
                None => (1..3).for_each(|n| t.dump(&own(), &[], at(n * 1000))),
            }
            assert_eq!((only(&t).state, only(&t).end), (state, end));
        }
        // it was open: no message makes it fail
        for m in [refused(&s), cleared(&s, false), Sock { tcp: None, ..refused(&s) }] {
            let mut t = table();
            t.dump(&own(), &[Sock { state: ESTAB, ..s.clone() }], at(0));
            t.close(&m, None, at(500));
            assert_eq!(only(&t).state, State::Closed);
        }
        // half open and gone: it failed only where a message would have come
        for (heard, state) in [(true, State::Failed), (false, State::Closed)] {
            let mut t = table();
            t.status.no_closes = (!heard).then(|| "not here".into());
            t.dump(&own(), &[Sock { tcp: None, inode: None, ..sock(1, SYN_RECV, "10.0.0.5:22", "192.0.2.7:4000") }], at(0));
            t.dump(&own(), &[], at(1000));
            t.dump(&own(), &[], at(2000));
            assert_eq!(only(&t).state, state);
        }
    }

    #[test]
    fn closes_that_are_no_connections() {
        let mut t = table();
        let (door, mut late) = (listener(1, "0.0.0.0:7000"), listener(2, "0.0.0.0:7001"));
        t.dump(&own(), std::slice::from_ref(&door), at(0));
        // a listener known, one never seen, a socket that was never connected
        t.close(&Sock { state: CLOSE, ..closing(&door, 0, 0) }, None, at(100));
        late.state = CLOSE;
        t.close(&late, None, at(110));
        t.close(&Sock { state: CLOSE, ..sock(3, CLOSE, "0.0.0.0:0", "0.0.0.0:0") }, None, at(120));
        // getaddrinfo: a UDP socket connected, nothing sent
        t.close(&udp(4, CLOSE, OUT, FAR), None, at(130));
        assert!(rows(&t).is_empty());
        t.dump(&own(), &[], at(1000));
        t.dump(&own(), &[], at(2000));
        assert!(rows(&t).is_empty());
        assert!(t.changes().is_empty());
        // and a dump made before those closes doesn't bring the UDP socket back
        t.dump(&own(), &[udp(4, ESTAB, OUT, FAR)], at(3000));
        assert!(rows(&t).is_empty());
    }

    #[test]
    fn udp_sockets() {
        let mut t = table();
        let s = udp(1, ESTAB, "10.0.0.5:41000", "9.9.9.9:53");
        t.dump(&own(), &[s.clone(), udp(2, CLOSE, "0.0.0.0:53", "0.0.0.0:0"), udp(3, ESTAB, "10.0.0.5:53", "192.0.2.9:4999"), udp(4, CLOSE, "0.0.0.0:68", "0.0.0.0:0")], at(0));
        t.name_by(&found(&[(1001, 601, "resolved"), (1002, 601, "resolved"), (1003, 601, "resolved"), (1004, 77, "dhcp")]), true);
        let v = rows(&t);
        assert_eq!(v.iter().map(|c| (c.local.port(), c.out, c.rx, c.rx_rate, c.rtt_us, c.resent)).collect::<Vec<_>>(), [(41000, Some(true), None, None, None, None), (53, None, None, None, None, None)]);
        // sockets held, connected or not
        assert_eq!(t.snapshot(1, at(0)).udp, [(601, 3), (77, 1)].into());
        // connected anew, elsewhere: the same socket, the same row
        t.dump(&own(), &[Sock { remote: a("1.1.1.1:53"), ..s.clone() }], at(1000));
        assert_eq!(rows(&t).iter().map(|c| c.remote.to_string()).collect::<Vec<_>>(), ["1.1.1.1:53", "192.0.2.9:4999"]);
        t.close(&Sock { state: CLOSE, uid: None, inode: None, ..s }, None, at(1500));
        let c = rows(&t)[0].clone();
        assert_eq!((c.state, c.end, c.rx, c.tx), (State::Closed, End::Told, None, None));
        assert_eq!(t.snapshot(1, at(0)).udp, [(601, 1)].into(), "at the last look only the other one was left");
    }

    #[test]
    fn missing_waits_for_its_message() {
        let s = sock(1, ESTAB, OUT, FAR);
        let start = || {
            let mut t = table();
            t.dump(&own(), &[moved(&s, 10, 10)], at(0));
            t.dump(&own(), &[moved(&s, 1010, 10)], at(1000));
            t.dump(&own(), &[], at(2000));
            t
        };
        // gone at one look: still in the list, its rate isn't known
        let mut t = start();
        assert_eq!((only(&t).state, only(&t).rx_rate), (State::Open, None));
        t.close(&closing(&s, 2000, 10), None, at(2100));
        assert_eq!((only(&t).end, only(&t).rx), (End::Told, Some(2000)));
        // no message until the next one: closed when it was first missing
        let mut t = start();
        t.dump(&own(), &[], at(3000));
        let c = only(&t);
        assert_eq!((c.state, c.end, c.rx, c.closed, c.kernel_state), (State::Closed, End::Missed, Some(1010), Some(at(2000).wall), "ESTAB"));
        // back at the next look: the kernel had left it out while it was changing its table
        let mut t = start();
        t.dump(&own(), &[moved(&s, 2010, 10)], at(3000));
        assert_eq!((only(&t).state, only(&t).rx_rate), (State::Open, Some(500.0)));
        // nobody is told of closes: none is waited for
        let mut t = table();
        t.status.no_closes = Some("not here".into());
        t.dump(&own(), std::slice::from_ref(&s), at(0));
        t.dump(&own(), &[], at(1000));
        assert_eq!((only(&t).end, only(&t).closed), (End::Missed, Some(at(1000).wall)));
    }

    /// The other end reset it: the kernel lists it no more, but reports it only when its program closes
    /// the socket, which can be an hour later.
    #[test]
    fn a_message_long_after_the_row_is_closed() {
        let mut t = table();
        let s = sock(1, ESTAB, OUT, FAR);
        t.dump(&own(), &[moved(&s, 500, 10)], at(0));
        t.changes();
        for n in 1..3 {
            t.dump(&own(), &[], at(n * 1000));
        }
        let missed = only(&t);
        t.close(&closing(&s, 900, 10), None, at(5000));
        let c = only(&t);
        assert_eq!((c.id, c.end, c.rx, c.closed), (missed.id, End::Told, Some(900), missed.closed));
        t.name_by(&found(&[]), true);
        assert_eq!(what(&t.changes()), [("already", 54321), ("closed", 54321)], "closed once");
        // the row itself is long forgotten
        let mut t = table();
        t.dump(&own(), std::slice::from_ref(&s), at(0));
        for n in 1..=3600 {
            t.dump(&own(), &[], at(n * 1000));
            t.tidy(at(n * 1000));
        }
        assert!(rows(&t).is_empty());
        t.close(&closing(&s, 900, 10), None, at(3_600_500));
        assert!(rows(&t).is_empty(), "not a new one of no duration");
    }

    #[test]
    fn a_close_before_the_first_look() {
        let mut t = table();
        let (s, short) = (sock(1, ESTAB, OUT, FAR), sock(2, ESTAB, "10.0.0.5:22", "192.0.2.7:4000"));
        t.close(&closing(&s, 5, 5), None, at(10));
        t.close(&closing(&short, 5, 5), None, at(20));
        // it may have been there for days, and nobody knows yet who listens
        assert!(rows(&t).iter().all(|c| c.opened.is_none() && c.age(at(20).wall).is_none() && c.state == State::Closed));
        assert!(rows(&t).iter().all(|c| c.out.is_none()));
        // the first look was under way
        t.dump(&own(), &[s, short.clone(), listener(3, "0.0.0.0:22")], at(5));
        t.name_by(&found(&[(1003, 812, "sshd")]), true);
        assert_eq!(rows(&t).len(), 2);
        assert!(rows(&t).iter().all(|c| c.state == State::Closed));
        let c = rows(&t).iter().find(|c| c.local.port() == 22).unwrap().clone();
        assert_eq!((c.out, c.who.how, c.who.name.as_str()), (Some(false), How::Listener, "sshd"));
        assert_eq!(what(&t.changes()), [("closed", 54321), ("closed", 22)]);
        // after it one that no look saw is new
        t.close(&closing(&Sock { cookie: 9, ..short }, 5, 5), None, at(600));
        let c = rows(&t).iter().find(|c| c.opened.is_some()).unwrap().clone();
        assert_eq!((c.opened, c.closed, c.age(0), c.who.how), (Some(at(600).wall), Some(at(600).wall), Some(0), How::Listener));
    }

    /// A program can listen on the port it connects from, and one that listened can be gone: the counters say
    /// which side connected, and only without them the ports do.
    #[test]
    fn who_connected_is_proven_not_guessed() {
        let says = |s: &Sock, out| Sock { tcp: s.tcp.map(|t| Tcp { out, ..t }), ..s.clone() };
        let mut t = table();
        let door = listener(1, "0.0.0.0:8443");
        let hidden = sock(2, ESTAB, "10.0.0.5:8443", "192.0.2.66:4444");
        let once = sock(3, ESTAB, "10.0.0.5:44444", "192.0.2.9:54748");
        let of = |t: &Table, id: u64| rows(t).into_iter().find(|c| c.id == id).unwrap();
        t.dump(&own(), &[door.clone(), says(&hidden, Some(true)), says(&once, Some(false))], at(0));
        assert_eq!((of(&t, 1).out, of(&t, 2).out), (Some(true), Some(false)));
        // it stays so when a later look can't say
        t.dump(&own(), &[door.clone(), hidden.clone(), once.clone()], at(1000));
        assert_eq!((of(&t, 1).out, of(&t, 2).out), (Some(true), Some(false)));

        // guessed first, as bytes were on their way, and proven later: the listener isn't its program
        let mut t = table();
        t.dump(&own(), &[door.clone(), Sock { inode: None, ..hidden.clone() }, once.clone()], at(0));
        t.name_by(&found(&[(1001, 900, "nginx")]), true);
        assert_eq!((of(&t, 1).out, of(&t, 1).who.how), (Some(false), How::Listener));
        assert_eq!(of(&t, 2).out, None, "both ports are ones the kernel gives: nobody knows");
        t.dump(&own(), &[door.clone(), says(&Sock { inode: None, ..hidden.clone() }, Some(true)), once.clone()], at(1000));
        assert_eq!((of(&t, 1).out, of(&t, 1).who.how, of(&t, 1).who.pid), (Some(true), How::NotYet, None));
        // or only by the message that it closed, with a look before it and without one
        t.close(&says(&closing(&once, 5, 5), Some(true)), None, at(1500));
        assert_eq!(of(&t, 2).out, Some(true));
        t.close(&says(&closing(&Sock { cookie: 9, ..hidden.clone() }, 5, 5), Some(true)), None, at(1500));
        assert_eq!((of(&t, 3).out, of(&t, 3).who.how), (Some(true), How::Gone));

        // without counters: a UDP socket to a service's port isn't a client of what listens on its own
        let mut t = table();
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:5000", "0.0.0.0:0"), udp(2, ESTAB, "10.0.0.5:5000", "192.0.2.53:53"), udp(3, ESTAB, "10.0.0.5:5000", "192.0.2.53:40000")], at(0));
        assert_eq!((of(&t, 1).out, of(&t, 2).out), (None, None));

        // counters that don't fit together prove nothing, and then what listens here is no proof either
        let mut t = table();
        t.dump(&own(), &[door.clone(), Sock { tcp: hidden.tcp.map(|t| Tcp { odd: true, ..t }), ..hidden.clone() }], at(0));
        assert_eq!(of(&t, 1).out, None);
        // reset by its own program between two looks, the port of the other end is cleared
        t.close(&closing(&Sock { cookie: 9, remote: a("192.0.2.9:0"), ..once.clone() }, 0, 0), None, at(500));
        assert_eq!(of(&t, 2).out, None);

        // with bytes on their way it is all but sure: said, and set right by a look that is
        let seems = |s: &Sock, seems| Sock { tcp: s.tcp.map(|t| Tcp { seems, ..t }), ..s.clone() };
        let mut t = table();
        t.dump(&own(), &[door.clone(), seems(&hidden, Some(true))], at(0));
        assert_eq!(of(&t, 1).out, Some(true));
        t.dump(&own(), &[door.clone(), hidden.clone()], at(1000));
        assert_eq!(of(&t, 1).out, Some(true));
        t.dump(&own(), &[door.clone(), says(&hidden, Some(false))], at(2000));
        assert_eq!(of(&t, 1).out, Some(false));

        // an open one can have been closed while the kernel looked at it: that it still is at the next look proves it
        let packets = |t: &mut Table, out| {
            let mut talk = Talk::default();
            talk.out = Some(out);
            t.rooms[0].rows.get_mut(&2).unwrap().heard(&talk, None);
        };
        let mut t = table();
        t.dump(&own(), &[door.clone(), seems(&hidden, Some(true))], at(0));
        packets(&mut t, false);
        assert_eq!(of(&t, 1).out, Some(false), "its first packet says more than one look");
        let mut t = table();
        t.dump(&own(), &[door.clone(), seems(&hidden, Some(true))], at(0));
        t.dump(&own(), &[door, seems(&hidden, Some(true))], at(1000));
        packets(&mut t, false);
        assert_eq!(of(&t, 1).out, Some(true), "and not more than two");
    }

    /// A server that listens for less than a look, and is reset: its counters say nothing, and the other end's do.
    #[test]
    fn the_other_end_says_who_began() {
        let says = |s: Sock, out| Sock { tcp: s.tcp.map(|t| Tcp { out, ..t }), ..s };
        let (near, far) = ("127.0.0.1:52414", "127.0.0.1:47443");
        for (one, other) in [(Some(true), Some(false)), (Some(false), Some(true)), (None, None)] {
            for first in [true, false] {
                let mut t = table();
                t.dump(&own(), &[], at(0));
                t.dump(&web(9), &[], at(0));
                t.tidy(at(0));
                let v = [says(closing(&sock(1, ESTAB, near, far), 455, 343), one), closing(&sock(2, ESTAB, far, near), 343, 512)];
                let order = if first { [0, 1] } else { [1, 0] };
                order.iter().for_each(|n| t.close(&v[*n], None, at(500)));
                // the same two ends in a container are another connection
                t.numbers([(4, web(9))].into());
                t.close(&closing(&sock(3, ESTAB, far, near), 1, 1), Some(4), at(500));
                t.name_by(&found(&[]), true);
                let of = |cookie: u16| rows(&t).iter().filter(|c| (c.local.port() == 52414) == (cookie == 1) && c.who.place.name.is_empty() == (cookie != 3)).map(|c| c.out).collect::<Vec<_>>();
                assert_eq!((of(1), of(2), of(3)), (vec![one], vec![other], vec![None]));
            }
        }
    }

    #[test]
    fn short_ones_have_the_listeners_name() {
        let mut t = table();
        let doors = [listener(1, "0.0.0.0:22"), listener(2, "[::]:443"), listener(3, "127.0.0.1:9100"), listener(4, "10.0.0.5:8080"), listener(5, "0.0.0.0:8080"), listener(6, "0.0.0.0:81"), listener(7, "0.0.0.0:81"), listener(8, "0.0.0.0:82"), listener(9, "0.0.0.0:82")];
        t.dump(&own(), &doors, at(0));
        t.name_by(&found(&[(1001, 812, "sshd"), (1002, 900, "nginx"), (1003, 700, "exporter"), (1004, 41, "app"), (1005, 42, "proxy"), (1006, 50, "one"), (1007, 51, "two"), (1008, 52, "three")]), true);
        let mut close = |cookie: u64, local: &str, remote: &str| {
            t.close(&closing(&sock(cookie, ESTAB, local, remote), 21, 41), None, at(500));
            let c = rows(&t).into_iter().max_by_key(|c| c.id).unwrap();
            (c.out, c.who.how, c.who.pid)
        };
        let far = "192.0.2.200:40000";
        assert_eq!(close(10, "10.0.0.5:22", far), (Some(false), How::Listener, Some(812)));
        assert_eq!(close(11, "10.0.0.5:443", far), (Some(false), How::Listener, Some(900)), "[::] takes IPv4 too");
        assert_eq!(close(12, "[2001:db8::5]:443", "[2001:db8::9]:40000"), (Some(false), How::Listener, Some(900)));
        // the more exact address wins; one on another address isn't it
        assert_eq!(close(13, "10.0.0.5:8080", far), (Some(false), How::Listener, Some(41)));
        assert_eq!(close(14, "10.0.0.6:8080", far), (Some(false), How::Listener, Some(42)));
        assert_eq!(close(15, "10.0.0.5:9100", far), (None, How::Gone, None));
        // IPv4 alone is listened on
        assert_eq!(close(16, "[2001:db8::5]:22", "[2001:db8::9]:40000"), (None, How::Gone, None));
        // two programs share the port: no guess, nor while only one of them is known
        assert_eq!(close(17, "10.0.0.5:81", far), (Some(false), How::Gone, None));
        assert_eq!(close(19, "10.0.0.5:82", far), (Some(false), How::Gone, None));
        // from here, before anybody looked
        assert_eq!(close(18, OUT, FAR), (Some(true), How::Gone, None));
        let c = rows(&t).into_iter().find(|c| c.id == 1).unwrap();
        assert_eq!((c.who.name.as_str(), c.who.program.as_str(), c.end), ("sshd", "/usr/bin/sshd", End::Told));
    }

    /// Somebody opens listeners by the ten thousand on one port, and connections to it: no close costs more
    /// than elsewhere, and neither do the listeners when they go.
    #[test]
    fn very_many_listeners_on_one_port() {
        const N: u64 = 30_000;
        for apart in [false, true] {
            let mut t = table();
            let v: Vec<Sock> = (0..N).map(|n| Sock { local: SocketAddr::from(([127, 1, (n >> 8) as u8 * u8::from(apart), n as u8 * u8::from(apart)], 80)), ..listener(n + 1, "0.0.0.0:80") }).collect();
            t.dump(&own(), &v, at(0));
            t.name_by(&|i| Some(Who { pid: Some(i), name: "x".into(), how: How::Holder, ..Default::default() }), true);
            t.tidy(at(0));
            let from = worked();
            for n in 0..200 {
                // reset: only the port is left
                t.close(&cleared(&sock(N + 1 + n, ESTAB, "127.1.0.0:80", "127.0.0.1:4000"), true), None, at(100));
            }
            assert!(worked() - from < Duration::from_secs(3), "{:?}", worked() - from);
            assert!(rows(&t).iter().all(|c| (c.out, c.who.how) == (Some(false), How::Gone)));
            t.dump(&own(), &[], at(1000));
            let from = worked();
            t.dump(&own(), &[], at(2000));
            assert!(worked() - from < Duration::from_secs(3), "{:?}", worked() - from);
            assert!(t.rooms[0].doors.ports.is_empty() && t.rooms[0].doors.all.is_empty());
        }
    }

    #[test]
    fn who_started_it() {
        let mut t = table();
        let v = [
            listener(1, "0.0.0.0:22"),
            sock(2, ESTAB, "10.0.0.5:22", "192.0.2.7:4000"),
            sock(3, SYN_SENT, "10.0.0.5:22", "192.0.2.8:22"),
            sock(4, SYN_RECV, "10.0.0.5:5000", "192.0.2.8:4001"),
            sock(5, ESTAB, "10.0.0.5:5000", "192.0.2.8:4002"),
            sock(6, ESTAB, "127.0.0.1:600", "127.0.0.1:22"),
            sock(7, ESTAB, OUT, FAR),
        ];
        t.dump(&own(), &v, at(0));
        let out = |t: &Table| {
            let mut v: Vec<_> = rows(t).iter().map(|c| (c.id, c.out)).collect();
            v.sort();
            v.into_iter().map(|x| x.1).collect::<Vec<_>>()
        };
        // 5: no listener, and not a port the kernel gives out; 6: the other end is the listener here
        assert_eq!(out(&t), [Some(false), Some(true), Some(false), None, Some(true), Some(true)]);
        // the listener goes, the connections stay; one appears where nothing was known
        let mut later: Vec<Sock> = v[1..].iter().map(|s| Sock { state: ESTAB, ..s.clone() }).collect();
        later.push(listener(8, "0.0.0.0:5000"));
        for ms in [1000, 2000, 3000] {
            t.dump(&own(), &later, at(ms));
        }
        assert_eq!(out(&t), [Some(false), Some(true), Some(false), Some(false), Some(true), Some(true)]);
        // it took one connection and closed: known from the look before
        let mut t = table();
        t.dump(&own(), &[listener(1, "0.0.0.0:40000")], at(0));
        t.dump(&own(), &[sock(2, ESTAB, "10.0.0.5:40000", "192.0.2.7:50000")], at(1000));
        assert_eq!(only(&t).out, Some(false));
        // this machine gives out other ports
        let mut t = table();
        t.ports = (10_000, 20_000);
        t.dump(&own(), &[sock(1, ESTAB, "10.0.0.5:15000", FAR)], at(0));
        assert_eq!(only(&t).out, Some(true));
        assert_eq!((own_ports("32768\t60999\n"), own_ports("1"), own_ports("a b"), own_ports("1 99999")), (Some((32768, 60999)), None, None, None));
    }

    /// What closes while the first look is under way can have been there for days: it isn't told as new.
    #[test]
    fn closed_during_the_first_look() {
        let mut t = table();
        t.dump(&own(), &[], at(0));
        t.read(&own(), at(200));
        t.dump(&web(9), &[], at(200));
        t.numbers([(3, web(9))].into());
        let s = |n| closing(&sock(n, ESTAB, OUT, FAR), 5, 5);
        t.close(&s(1), None, at(230));
        t.close(&s(2), Some(3), at(240));
        assert_eq!(what(&t.changes()).iter().map(|c| c.0).collect::<Vec<_>>(), ["closed", "closed"]);
        assert!(rows(&t).iter().all(|c| c.opened.is_none()));
        t.close(&s(3), None, at(300));
        assert_eq!(what(&t.changes()).iter().map(|c| c.0).collect::<Vec<_>>(), ["opened", "closed"]);
        // the next looks have nothing to do with that
        t.dump(&own(), &[], at(1000));
        t.read(&own(), at(1100));
        t.close(&s(4), None, at(1100));
        assert_eq!(what(&t.changes()).iter().map(|c| c.0).collect::<Vec<_>>(), ["opened", "closed"]);
    }

    #[test]
    fn a_port_used_again() {
        let mut t = table();
        let first = sock(1, ESTAB, OUT, FAR);
        t.dump(&own(), &[moved(&first, 9000, 0)], at(0));
        t.close(&closing(&first, 9000, 0), None, at(500));
        t.dump(&own(), &[moved(&Sock { cookie: 2, ..first.clone() }, 10, 0)], at(1000));
        let v = rows(&t);
        assert_eq!(v.iter().map(|c| (c.state, c.rx, c.rx_rate)).collect::<Vec<_>>(), [(State::Open, Some(10), None), (State::Closed, Some(9000), None)]);
        assert_ne!(v[0].id, v[1].id);
        // a second message for the first says nothing about the second
        t.close(&closing(&first, 9999, 0), None, at(1100));
        assert_eq!(rows(&t)[0].state, State::Open);
    }

    /// A program can take its socket off one connection and use it for the next: the cookie stays, and
    /// the kernel says nothing until the socket itself is closed.
    #[test]
    fn a_socket_used_again() {
        const HOLE: &str = "192.0.2.66:443";
        let seen = |t: &Table| rows(t).iter().map(|c| (c.local.port(), c.remote.to_string(), c.state, c.end, c.rx)).collect::<Vec<_>>();
        let failed = |port: u16| (port, HOLE.to_string(), State::Failed, End::Missed, Some(0));
        let asked = sock(1, SYN_SENT, "10.0.0.5:40001", HOLE);
        let next = Sock { state: ESTAB, tcp: counted(300, 20), ..sock(1, ESTAB, "10.0.0.5:40002", FAR) };
        // asked for one end, which didn't answer; a while later the same socket has another
        let mut t = table();
        t.dump(&own(), &[], at(0));
        t.tidy(at(0));
        t.dump(&own(), std::slice::from_ref(&asked), at(1000));
        for n in 2..6 {
            t.dump(&own(), &[], at(n * 1000));
            t.tidy(at(n * 1000));
        }
        assert_eq!(seen(&t), [failed(40001)]);
        t.dump(&own(), std::slice::from_ref(&next), at(6000));
        t.name_by(&found(&[(1001, 41, "curl")]), true);
        assert_eq!(seen(&t), [(40002, FAR.to_string(), State::Open, End::Not, Some(300)), failed(40001)]);
        assert_eq!(rows(&t)[0].opened, Some(at(6000).wall));
        // the message is about the second, and the first stays in the list beside it
        t.close(&closing(&next, 900, 20), None, at(6500));
        assert_eq!(seen(&t), [(40002, FAR.to_string(), State::Closed, End::Told, Some(900)), failed(40001)]);
        t.dump(&own(), std::slice::from_ref(&next), at(6600));
        assert_eq!(rows(&t).len(), 2, "now it is final");
        let v = t.changes();
        assert_eq!(what(&v), [("opened", 40001), ("closed", 40001), ("opened", 40002), ("closed", 40002)]);
        let Change::Opened(c) = &v[0] else { panic!("{v:?}") };
        assert_eq!(c.remote, a(HOLE));

        // from one look to the next, or before the message: each has its own end and its own totals
        let first = moved(&sock(1, ESTAB, "10.0.0.5:40001", "10.0.0.9:80"), 5000, 6000);
        let old = (40001, "10.0.0.9:80".to_string(), State::Closed, End::Missed, Some(5000));
        for look in [true, false] {
            let mut t = table();
            t.dump(&own(), &[], at(0));
            t.dump(&own(), std::slice::from_ref(&first), at(1000));
            if look {
                t.dump(&own(), std::slice::from_ref(&next), at(2000));
                assert_eq!(seen(&t), [(40002, FAR.to_string(), State::Open, End::Not, Some(300)), old.clone()]);
                assert_eq!((rows(&t)[0].rx_rate, rows(&t)[0].opened), (None, Some(at(2000).wall)));
            }
            t.close(&closing(&next, 400, 20), None, at(2500));
            assert_eq!(seen(&t), [(40002, FAR.to_string(), State::Closed, End::Told, Some(400)), old.clone()]);
            t.last = at(9000);
            assert_eq!(what(&t.changes()), [("opened", 40001), ("closed", 40001), ("opened", 40002), ("closed", 40002)]);
        }
        // no look saw the second; the first is in the list, or was dropped from it
        for dropped in [false, true] {
            let mut t = table();
            t.dump(&own(), std::slice::from_ref(&asked), at(0));
            t.dump(&own(), &[], at(1000));
            t.dump(&own(), &[], at(2000));
            if dropped {
                t.tidy(at(400_000));
            }
            t.close(&closing(&next, 400, 20), None, at(400_500));
            assert_eq!(seen(&t)[0], (40002, FAR.to_string(), State::Closed, End::Told, Some(400)));
            assert_eq!(seen(&t).get(1), (!dropped).then(|| failed(40001)).as_ref());
        }
        // taken off its connection and closed: that connection's own end
        let mut t = table();
        t.dump(&own(), std::slice::from_ref(&first), at(0));
        t.close(&cleared(&first, true), None, at(500));
        assert_eq!(seen(&t), [(40001, "10.0.0.9:80".to_string(), State::Closed, End::Reset, Some(5000))]);

        // UDP: without another end for some looks, then with one again
        let mut t = table();
        let u = udp(1, ESTAB, "10.0.0.5:41000", "9.9.9.9:53");
        t.dump(&own(), std::slice::from_ref(&u), at(0));
        for n in 1..5 {
            t.dump(&own(), &[udp(1, CLOSE, "10.0.0.5:41000", "0.0.0.0:0")], at(n * 1000));
        }
        t.dump(&own(), &[u], at(5000));
        assert_eq!(rows(&t).iter().map(|c| c.state).collect::<Vec<_>>(), [State::Open, State::Closed]);
    }

    /// A socket that others could connect to at the look before, and that has a connection of its own now.
    #[test]
    fn a_listener_turned_connection() {
        let mut t = table();
        let u = udp(1, ESTAB, "10.0.0.5:5353", "192.0.2.9:5353");
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:5353", "0.0.0.0:0")], at(0));
        t.dump(&own(), std::slice::from_ref(&u), at(1000));
        t.close(&Sock { state: CLOSE, uid: None, inode: None, ..u }, None, at(1500));
        assert_eq!((only(&t).state, only(&t).end), (State::Closed, End::Told));
        let mut t = table();
        t.dump(&own(), &[listener(1, "0.0.0.0:7000")], at(0));
        t.close(&closing(&sock(1, ESTAB, OUT, FAR), 5, 5), None, at(500));
        assert_eq!((only(&t).end, only(&t).remote), (End::Told, a(FAR)));
    }

    /// The other end's firewall can send port 0 on to another one.
    #[test]
    fn connected_to_port_0() {
        let mut t = table();
        let s = moved(&sock(1, ESTAB, OUT, "93.184.216.34:0"), 500, 300);
        t.dump(&own(), std::slice::from_ref(&s), at(0));
        assert_eq!((only(&t).remote, only(&t).state), (s.remote, State::Open));
        t.close(&closing(&s, 700, 300), None, at(500));
        assert_eq!((only(&t).end, only(&t).rx), (End::Told, Some(700)));
        // and reset by its program
        let mut t = table();
        t.dump(&own(), std::slice::from_ref(&s), at(0));
        t.close(&cleared(&s, true), None, at(500));
        assert_eq!((only(&t).end, only(&t).rx), (End::Reset, Some(500)));
        let mut t = table();
        t.dump(&own(), &[Sock { l4: UDP, tcp: None, ..s }], at(0));
        assert!(rows(&t).is_empty(), "UDP can't send to it");
    }

    #[test]
    fn programs() {
        let mut t = table();
        let of = |t: &Table| {
            let c = only(t);
            (c.who.how, c.who.pid, c.who.uid)
        };
        let s = sock(1, ESTAB, OUT, FAR);
        t.dump(&own(), std::slice::from_ref(&s), at(0));
        assert_eq!(t.unnamed(), [1001]);
        t.name_by(&found(&[]), true);
        assert_eq!(of(&t), (How::NotYet, None, Some(1000)));
        t.name_by(&found(&[(1001, 41, "curl")]), true);
        assert_eq!(of(&t), (How::Holder, Some(41), Some(1000)));
        assert_eq!(only(&t).who.place, own());
        t.tidy(at(0));
        assert!(t.unnamed().is_empty());
        // now and then it is asked for again: another process can have it by then
        for n in 1..=ASK_AGAIN {
            t.dump(&own(), std::slice::from_ref(&s), at(n * 1000));
            assert_eq!(t.unnamed().len(), usize::from(n == ASK_AGAIN));
            t.name_by(&found(&[(1001, 42, "child")]), true);
            assert_eq!(of(&t).1, Some(if n == ASK_AGAIN { 42 } else { 41 }));
            t.tidy(at(n * 1000));
        }
        // its program closed it and the kernel finishes: the name stays
        t.dump(&own(), &[Sock { state: 4, uid: Some(0), inode: None, ..s.clone() }], at(20_000));
        t.name_by(&found(&[]), true);
        assert_eq!(of(&t), (How::Holder, Some(42), Some(1000)));

        // another user's, without root; my own
        let mut t = table();
        t.dump(&own(), &[Sock { uid: Some(33), ..s.clone() }], at(0));
        t.name_by(&found(&[]), false);
        assert_eq!(of(&t), (How::NeedsRoot, None, Some(33)));
        assert!(t.unnamed().is_empty());
        assert!(t.snapshot(1, at(0)).status.not_root);
        t.close(&closing(&s, 1, 1), None, at(100));
        assert_eq!(of(&t).0, How::NeedsRoot);
        let mut t = table();
        t.dump(&own(), std::slice::from_ref(&s), at(0));
        t.name_by(&found(&[]), false);
        assert_eq!(of(&t).0, How::NotYet);
        // closed before it was found; found by a walk that was under way
        t.close(&closing(&s, 1, 1), None, at(100));
        assert_eq!(of(&t), (How::Gone, None, Some(1000)));
        t.name_by(&found(&[(1001, 41, "curl")]), false);
        assert_eq!(of(&t).0, How::Holder);
    }

    #[test]
    fn sockets_no_process_has() {
        let bare = |s: Sock| Sock { inode: None, uid: Some(0), ..s };
        // a proxy takes connections meant for others (TPROXY) and is slow to accept: nobody listens on that
        // address, and yet it isn't the kernel's
        let mut t = table();
        let s = sock(1, ESTAB, "10.9.0.1:443", "10.9.0.2:55156");
        for (ms, state) in [(0, ESTAB), (1000, ESTAB), (2000, 8)] {
            t.dump(&own(), &[listener(2, "10.9.0.1:15001"), bare(Sock { state, ..s.clone() })], at(ms));
            t.name_by(&found(&[(1002, 70, "envoy")]), true);
            assert_eq!((only(&t).who.how, only(&t).who.uid), (How::NotYet, None), "0 isn't root here");
        }
        t.dump(&own(), &[listener(2, "10.9.0.1:15001"), s], at(3000));
        t.name_by(&found(&[(1001, 70, "envoy"), (1002, 70, "envoy")]), true);
        assert_eq!((only(&t).who.how, only(&t).who.pid), (How::Holder, Some(70)));
        // the kernel's own (NFS) has an inode, and only the finder can say that no process has it open
        let mut t = table();
        t.dump(&own(), &[sock(1, ESTAB, "10.0.0.5:900", "10.0.0.9:2049")], at(0));
        t.name_by(&|_| Some(Who { how: How::Nobody, ..Default::default() }), true);
        assert_eq!((only(&t).who.how, only(&t).who.place.clone()), (How::Nobody, own()));
        // one that closed before anybody found its program is no such socket; the kernel's own stays one
        for (how, want) in [(How::NotYet, How::Gone), (How::Nobody, How::Nobody)] {
            let mut t = table();
            let s = sock(1, ESTAB, OUT, FAR);
            t.dump(&own(), std::slice::from_ref(&s), at(0));
            t.name_by(&|_| Some(Who { how, ..Default::default() }), true);
            // its program lets go of it, and the kernel lists it no more
            for (ms, v) in [(1000, vec![bare(Sock { state: 4, ..s.clone() })]), (2000, vec![]), (3000, vec![])] {
                t.dump(&own(), &v, at(ms));
                t.name_by(&|_| Some(Who { how: How::Nobody, ..Default::default() }), true);
                assert_eq!(only(&t).who.how, want, "{ms}");
            }
            assert_eq!(only(&t).end, End::Missed);
        }
        // waiting for its program to accept it: the listener's, until it has
        let mut t = table();
        let s = sock(2, ESTAB, "10.0.0.5:22", "192.0.2.7:4000");
        for ms in [0, 1000] {
            t.dump(&own(), &[listener(1, "0.0.0.0:22"), bare(s.clone())], at(ms));
            t.name_by(&found(&[(1001, 812, "sshd")]), true);
            assert_eq!((only(&t).who.how, only(&t).who.pid), (How::Listener, Some(812)));
        }
        t.dump(&own(), &[listener(1, "0.0.0.0:22"), s], at(2000));
        assert_eq!(t.unnamed(), [1001, 1002]);
        t.name_by(&found(&[(1001, 812, "sshd"), (1002, 950, "sshd-session")]), true);
        assert_eq!((only(&t).who.how, only(&t).who.pid, only(&t).who.uid), (How::Holder, Some(950), Some(1000)));
        // first seen when its program had closed it already
        let mut t = table();
        t.dump(&own(), &[bare(sock(1, 4, OUT, FAR))], at(0));
        t.name_by(&found(&[]), true);
        assert_eq!(only(&t).who.how, How::Gone);
    }

    /// A socket whose process can't be looked into from here: an answer, with its user, and nobody goes on
    /// looking.
    #[test]
    fn sockets_out_of_sight() {
        let mut t = table();
        t.status.unseen = Some("why");
        let (own_, door) = (sock(1, ESTAB, OUT, FAR), listener(2, "0.0.0.0:80"));
        let unseen = |inode: u32| (inode != 1003).then(|| Who { how: How::Unseen, ..Default::default() });
        let of = |t: &Table, id: u64| rows(t).iter().find(|c| c.id == id).map(|c| (c.who.how, c.who.uid, c.who.pid)).unwrap();
        let v = [Sock { uid: Some(33), ..own_ }, Sock { uid: Some(33), ..door }];
        t.dump(&own(), &v, at(0));
        t.name_by(&found(&[]), true);
        t.tidy(at(0));
        assert_eq!((t.unnamed(), t.snapshot(1, at(0)).status.unseen), (vec![1001, 1002], None), "nothing to explain yet");
        for n in 1..=2 * ASK_AGAIN {
            t.dump(&own(), &v, at(n * 1000));
            t.name_by(&unseen, true);
            assert_eq!((of(&t, 1), t.unnamed()), ((How::Unseen, Some(33), None), vec![]), "{n}");
            t.tidy(at(n * 1000));
            assert_eq!(t.changes().len(), usize::from(n == 1), "nobody waits for it");
        }
        assert_eq!(t.snapshot(1, at(0)).status.unseen, Some("why"));
        // what came in there and was over at once: its program is out of sight too
        t.close(&closing(&sock(3, ESTAB, "10.0.0.5:80", "192.0.2.7:4000"), 5, 5), None, at(30_000));
        assert_eq!(of(&t, 2), (How::Unseen, Some(33), None));
        assert_eq!(what(&t.changes()), [("opened", 80), ("closed", 80)]);
        // it lets go of that one and has another: looked up anew
        t.dump(&own(), &[Sock { inode: Some(1003), ..v[0].clone() }], at(31_000));
        t.name_by(&unseen, true);
        assert_eq!((of(&t, 1).0, t.unnamed()), (How::NotYet, vec![1003]));
    }

    /// A program can hold a socket of another namespace than its own: systemd hands one to a service that
    /// has a network of its own. The connection is where the kernel listed it, unless its program is in a
    /// container.
    #[test]
    fn a_program_elsewhere() {
        let ns = |ns, name: &str| Place { ns, engine: "namespace", id: String::new(), name: name.into() };
        for (its, listed, want) in [(ns(5, "lab.service"), own(), own()), (own(), ns(5, "blue"), ns(5, "blue")), (ns(5, "x"), web(9), web(9)), (Place { ns: 1, ..web(9) }, own(), Place { ns: 1, ..web(9) }), (web(9), ns(5, "blue"), web(9)), (Place::default(), own(), own())] {
            let mut t = table();
            let v = [sock(1, ESTAB, "10.0.0.5:9100", "10.0.0.5:40000"), listener(2, "0.0.0.0:9100")];
            t.dump(&listed, &v, at(0));
            let who = Who { pid: Some(7), start: 70, how: How::Holder, place: its.clone(), ..Default::default() };
            t.name_by(&|_| Some(who.clone()), true);
            assert_eq!(only(&t).who.place, want, "{its:?} in {listed:?}");
            // the same by its listener, with when that program started
            t.close(&closing(&sock(3, ESTAB, "10.0.0.5:9100", "10.0.0.7:40000"), 5, 5), None, at(100));
            if listed == own() {
                let c = rows(&t).into_iter().find(|c| c.state.over()).unwrap();
                assert_eq!((c.who.how, c.who.pid, c.who.start, c.who.place.clone()), (How::Listener, Some(7), 70, want));
            }
        }
    }

    /// A container's name comes after its program's, and can come after its connections have closed.
    #[test]
    fn a_containers_name_that_comes_later() {
        let id = "3f2a91c04b7e".repeat(5) + "3f2a";
        let bare = Place { ns: 9, engine: "docker", id: id.clone(), name: id[..12].into() };
        let mut t = table();
        t.numbers([(4, bare.clone())].into());
        t.dump(&own(), &[], at(0));
        let (one, two, door) = (sock(1, ESTAB, "172.17.0.2:41000", FAR), sock(2, ESTAB, "172.17.0.2:42000", FAR), listener(3, "0.0.0.0:80"));
        t.dump(&bare, &[], at(0));
        t.tidy(at(0));
        t.dump(&bare, &[one.clone(), two, door], at(1000));
        t.name_by(&found(&[(1001, 41, "curl"), (1002, 41, "curl"), (1003, 30, "nginx")]), true);
        t.close(&closing(&one, 5, 5), Some(4), at(1100));
        let names = |t: &Table| {
            let mut v: Vec<String> = rows(t).iter().map(|c| c.who.place.name.clone()).chain(t.rooms.iter().flat_map(|r| r.doors.all.values().map(|d| d.who.place.name.clone()))).collect();
            v.dedup();
            v
        };
        // it is asked for: a change that has everything else waits for it, so that a filter finds it
        t.name_places(&|_| Naming::Asked);
        assert_eq!((names(&t), t.status.naming, t.changes().len()), (vec![id[..12].to_string()], true, 0));
        t.name_places(&|_| Naming::Waits);
        assert_eq!((t.status.naming, t.changes().len()), (false, 0), "its turn comes");
        let asked = std::cell::Cell::new(0);
        t.name_places(&|p| {
            asked.set(asked.get() + 1);
            Naming::Known(Place { name: "job".into(), ..p.clone() })
        });
        assert_eq!((names(&t), t.status.naming, asked.get()), (vec!["job".to_string()], false, 1), "asked once for all of them");
        let v = t.changes();
        assert_eq!(what(&v), [("opened", 41000), ("opened", 42000), ("closed", 41000)]);
        assert!(v.iter().all(|c| matches!(c, Change::Opened(c) | Change::Closed(c) if c.who.place == Place { name: "job".into(), ..bare.clone() })));
        t.name_places(&|p| panic!("{p:?} has its name"));
        // one that nobody can name holds nothing up, and one that nobody answers for not for long
        t.dump(&bare, &[sock(5, ESTAB, "172.17.0.2:43000", FAR)], at(2000));
        t.name_by(&found(&[(1005, 41, "curl")]), true);
        t.name_places(&|_| Naming::Not);
        assert_eq!((t.status.naming, what(&t.changes())), (false, vec![("opened", 43000)]));
        t.dump(&bare, &[sock(5, ESTAB, "172.17.0.2:43000", FAR), sock(6, ESTAB, "172.17.0.2:44000", FAR)], at(3000));
        t.name_by(&found(&[(1005, 41, "curl"), (1006, 41, "curl")]), true);
        t.name_places(&|_| Naming::Asked);
        assert!(t.changes().is_empty());
        t.tidy(at(3000 + NAME_WAIT.as_millis() as u64));
        assert_eq!(what(&t.changes()), [("closed", 42000), ("opened", 44000)]);
    }

    /// Anybody can make thousands of namespaces, and end them all at once.
    #[test]
    fn many_namespaces_that_go() {
        let mut t = Table::new(at(0), true);
        let place = |n: u64| Place { ns: n, engine: "namespace", id: String::new(), name: format!("n{n}") };
        let s = |n: u64| sock(n, ESTAB, "10.8.0.2:41000", FAR);
        let all: Vec<u64> = (1..=6000).collect();
        // nobody waits for a program's name here
        let take = |t: &mut Table| {
            t.last = Now { mono: t.last.mono + NAME_WAIT, ..t.last };
            t.changes()
        };
        for n in &all {
            t.dump(&place(*n), &[s(*n)], at(0));
        }
        assert_eq!(take(&mut t).len(), 6000);
        let odd: Vec<u64> = all.iter().copied().filter(|n| n % 2 == 1).collect();
        let from = worked();
        t.only(&odd, at(1000));
        assert!(worked() - from < Duration::from_secs(3), "{:?}", worked() - from);
        // in the order they were found, and each of the others is still itself
        let over: Vec<u64> = take(&mut t).iter().map(|c| if let Change::Closed(c) = c { c.who.place.ns } else { 0 }).collect();
        assert_eq!(over, all.iter().copied().filter(|n| n % 2 == 0).collect::<Vec<_>>());
        for n in &odd {
            t.dump(&place(*n), &[s(*n)], at(1000));
        }
        t.dump(&place(2), &[], at(1000));
        assert!(take(&mut t).is_empty());
        assert_eq!((t.rooms.len(), t.rooms[1].place.ns, t.rooms.last().unwrap().place.ns), (3002, 1, 2));
        t.only(&[], at(2000));
        assert_eq!((t.rooms.len(), t.at.len(), take(&mut t).len()), (1, 0, 3000));
    }

    #[test]
    fn a_namespace_that_goes() {
        let mut t = table();
        let v = [listener(2, "0.0.0.0:80"), moved(&sock(1, ESTAB, "172.17.0.2:80", "198.51.100.7:51234"), 5, 5)];
        t.numbers([(4, web(9))].into());
        t.dump(&own(), &[sock(7, ESTAB, OUT, FAR)], at(0));
        t.dump(&web(9), &v, at(0));
        t.only(&[9], at(10));
        assert!(rows(&t).iter().all(|c| !c.state.over()));
        t.only(&[], at(1000));
        let c = rows(&t).into_iter().find(|c| c.state.over()).unwrap();
        assert_eq!((c.end, c.closed, c.rx, c.who.place.name.as_str(), rows(&t).len()), (End::Missed, Some(at(1000).wall), Some(5), "web", 2));
        // another container gets the number of the old namespace, on a kernel that counts cookies in each
        t.dump(&web(9), &v, at(2000));
        let open: Vec<_> = rows(&t).into_iter().filter(|c| !c.state.over()).collect();
        assert_eq!(open.len(), 2);
        assert_eq!(open.iter().find(|c| c.local.port() == 80).unwrap().opened, None, "the first round isn't over: it may have been there");
        assert_eq!(t.snapshot(1, at(2000)).status.open, 2);
        // a short job that was gone with its namespace before its program was found: nobody waits for that
        let mut t = table();
        t.dump(&own(), &[], at(0));
        t.dump(&web(9), &[sock(1, ESTAB, "172.17.0.2:41000", FAR)], at(0));
        t.name_by(&found(&[]), true);
        t.tidy(at(0));
        assert!(t.changes().is_empty());
        t.only(&[], at(1000));
        t.name_by(&found(&[]), true);
        t.tidy(at(1000));
        assert_eq!((only(&t).who.how, what(&t.changes())), (How::Gone, vec![("already", 41000), ("closed", 41000)]));
    }

    #[test]
    fn namespaces_by_number() {
        // the same cookie in two of them, as old kernels count
        let mut t = table();
        let s = sock(1, ESTAB, "172.17.0.2:41000", FAR);
        let db = Place { ns: 8, engine: "podman", id: "b".into(), name: "db".into() };
        t.numbers([(4, web(9)), (5, db.clone())].into());
        for p in [own(), web(9), db.clone()] {
            t.dump(&p, std::slice::from_ref(&s), at(0));
        }
        assert_eq!(rows(&t).len(), 3);
        t.close(&closing(&s, 5, 5), Some(5), at(100));
        let over: Vec<_> = rows(&t).into_iter().filter(|c| c.state.over()).collect();
        assert_eq!((over.len(), over[0].who.place.clone()), (1, db));
        // a second copy of the first, not looked at yet: the message isn't about the first one's
        let other = Sock { local: a("172.17.0.3:41000"), remote: a("192.0.2.9:443"), ..s.clone() };
        t.close(&closing(&other, 1, 1), Some(6), at(150));
        assert_eq!(rows(&t).iter().filter(|c| !c.state.over()).count(), 2);
        // one without a number sends no message: its connections close at the next look
        t.numbers([(5, web(9))].into());
        let quiet = Place { ns: 7, engine: "namespace", id: String::new(), name: "vpn".into() };
        t.dump(&quiet, &[sock(20, ESTAB, "10.8.0.2:41000", FAR)], at(200));
        t.dump(&quiet, &[], at(1200));
        assert_eq!(rows(&t).iter().find(|c| c.who.place == quiet).unwrap().end, End::Missed);
    }

    #[test]
    fn a_message_whose_number_isnt_known_yet() {
        let mut t = table();
        let (s, short) = (sock(1, ESTAB, "172.17.0.2:41000", FAR), sock(2, ESTAB, "172.17.0.2:80", "198.51.100.7:51234"));
        t.dump(&own(), &[], at(0));
        t.dump(&web(9), std::slice::from_ref(&s), at(0));
        // its cookie and port tell which it is
        t.close(&closing(&s, 7, 7), Some(4), at(100));
        assert_eq!((only(&t).end, only(&t).rx, only(&t).who.place.name.as_str()), (End::Told, Some(7), "web"));
        t.close(&closing(&short, 7, 7), Some(4), at(200));
        let new = rows(&t).into_iter().max_by_key(|c| c.id).unwrap();
        assert_eq!((new.who.place.ns, new.who.place.engine, new.who.place.name.as_str(), new.opened, new.out), (0, "namespace", "nsid 4", None, None));
        // a look that was under way doesn't bring it back; then the number is known
        t.numbers([(4, web(9))].into());
        t.dump(&web(9), &[listener(3, "0.0.0.0:80"), short], at(50));
        t.name_by(&found(&[(1003, 33, "nginx")]), true);
        assert_eq!(rows(&t).len(), 2);
        let c = rows(&t).into_iter().max_by_key(|c| c.id).unwrap();
        assert_eq!((c.state, c.who.place.name.as_str(), c.who.how, c.out), (State::Closed, "web", How::Listener, Some(false)));
        // one that was gone before anybody knew it, and the next container has its number: that one began later
        let mut t = table();
        t.dump(&own(), &[], at(0));
        for (cookie, ms) in [(1, 400), (2, 700)] {
            t.close(&closing(&sock(cookie, ESTAB, &format!("172.17.0.2:{}", 80 + cookie), "198.51.100.7:51234"), 7, 7), Some(4), at(ms));
        }
        t.begun = [(9, Duration::from_millis(500))].into();
        t.last = at(1000);
        t.numbers([(4, web(9))].into());
        let places = |t: &Table| rows(t).iter().map(|c| (c.local.port(), c.who.place.name.clone())).collect::<HashMap<_, _>>();
        assert_eq!(places(&t), [(82, "web".into()), (81, "nsid 4".into())].into());
        // and the one after that, which even has the same namespace, as far as its number goes
        for (cookie, ms) in [(3, 1100), (4, 1700)] {
            t.close(&closing(&sock(cookie, ESTAB, &format!("172.17.0.2:{}", 80 + cookie), "198.51.100.7:51234"), 7, 7), Some(4), at(ms));
        }
        t.begun = [(9, Duration::from_millis(1500))].into();
        t.last = at(2000);
        t.numbers([(4, Place { id: "77".into(), name: "next".into(), ..web(9) })].into());
        assert_eq!(places(&t), [(82, "web".into()), (81, "nsid 4".into()), (83, "web".into()), (84, "next".into())].into());
    }

    /// A container with many connections stops, and the kernel goes on closing them for a while: nobody
    /// knows its number any more, and not all of its connections are in the list.
    #[test]
    fn messages_from_a_namespace_that_has_gone() {
        let mut t = table();
        let v: Vec<Sock> = (0..CLOSED_MAX as u64 + 500).map(|n| sock(n + 1, ESTAB, "172.17.0.2:80", &format!("198.51.100.7:{}", 1000 + n))).collect();
        t.numbers([(4, web(9))].into());
        t.dump(&web(9), &v, at(0));
        t.tidy(at(0));
        t.numbers(HashMap::new());
        t.only(&[], at(1000));
        t.tidy(at(1000));
        for s in &v {
            t.close(&closing(s, 5, 5), Some(4), at(2000));
        }
        t.tidy(at(3000));
        assert!(rows(&t).iter().all(|c| c.who.place.name == "web"));
        t.last = at(20_000);
        assert_eq!(what(&t.changes()).iter().filter(|c| c.0 == "closed").count(), v.len());
    }

    #[test]
    fn there_before_or_opened() {
        let mut t = table();
        let s = |n: u64| sock(n, ESTAB, &format!("10.0.0.5:{}", 40_000 + n), FAR);
        let opened = |t: &Table, n: u16| rows(t).iter().find(|c| c.local.port() == 40_000 + n).unwrap().opened;
        t.dump(&own(), &[s(1)], at(0));
        t.dump(&web(9), &[s(2)], at(0));
        t.unread(&Place { name: "late".into(), ..web(8) });
        t.tidy(at(0));
        assert_eq!((opened(&t, 1), opened(&t, 2)), (None, None));
        t.dump(&own(), &[s(1), s(3)], at(1000));
        // a new container; and one that couldn't be read before
        t.dump(&web(7), &[s(4)], at(1000));
        t.dump(&web(8), &[s(5)], at(1000));
        assert_eq!((opened(&t, 3), opened(&t, 4), opened(&t, 5)), (Some(at(1000).wall), Some(at(1000).wall), None));
        t.name_by(&found(&[(1001, 1, "x"), (1002, 1, "x"), (1003, 1, "x"), (1004, 1, "x"), (1005, 1, "x")]), true);
        assert_eq!(what(&t.changes()), [("already", 40_001), ("already", 40_002), ("opened", 40_003), ("opened", 40_004), ("already", 40_005)]);
        t.unread(&web(8));
        t.dump(&web(8), &[moved(&s(5), 1000, 0), s(6)], at(2000));
        assert_eq!(opened(&t, 6), Some(at(2000).wall), "it had been read");
        // not read this time: nobody knows how fast it is now
        let rate = |t: &Table| rows(t).iter().find(|c| c.local.port() == 40_005).unwrap().rx_rate;
        assert_eq!(rate(&t), Some(1000.0));
        t.unread(&web(8));
        assert_eq!(rate(&t), None);
    }

    #[test]
    fn closed_rows_age_and_give_way() {
        let mut t = table();
        t.dump(&own(), &[listener(1, "0.0.0.0:80")], at(0));
        t.name_by(&found(&[(1001, 33, "nginx")]), true);
        t.tidy(at(0));
        let out = |n: u64| sock(n, ESTAB, &format!("10.0.0.5:{}", 40_000 + n), FAR);
        // one goes out and one has a program of its own, before a flood from outside
        t.close(&closing(&out(10), 1, 1), None, at(1));
        let held = sock(11, ESTAB, "10.0.0.5:80", "192.0.2.1:4000");
        t.dump(&own(), &[listener(1, "0.0.0.0:80"), held.clone()], at(2));
        t.name_by(&found(&[(1001, 33, "nginx"), (1011, 34, "worker")]), true);
        t.close(&closing(&held, 1, 1), None, at(3));
        for n in 0..3 * CLOSED_MAX as u64 {
            t.close(&closing(&sock(100 + n, ESTAB, "10.0.0.5:80", &format!("198.51.100.7:{}", 1000 + n)), 1, 1), None, at(4 + n / 100));
            assert!(t.closed.len() < 2 * CLOSED_MAX);
        }
        t.tidy(at(1000));
        let v = rows(&t);
        assert_eq!((v.len(), t.snapshot(1, at(1000)).status.closed), (CLOSED_MAX, CLOSED_MAX));
        assert!(v.iter().any(|c| c.out == Some(true)) && v.iter().any(|c| c.who.pid == Some(34)));
        // of the flood the newest
        assert_eq!(v.iter().filter(|c| c.who.how == How::Listener).map(|c| c.remote.port()).min(), Some(1000 + 2 * CLOSED_MAX as u16 + 2));
        // and none longer than that
        t.tidy(at(1000 + CLOSED_FOR.as_millis() as u64));
        assert!(rows(&t).is_empty());
        let mut t = table();
        t.dump(&own(), &[], at(0));
        t.close(&closing(&out(1), 1, 1), None, at(0));
        t.tidy(at(CLOSED_FOR.as_millis() as u64));
        assert_eq!(rows(&t).len(), 1);
        t.tidy(at(CLOSED_FOR.as_millis() as u64 + 1));
        assert!(rows(&t).is_empty());
    }

    /// `n` connections that came in on port 80, each with its number as the bytes received.
    fn many(from: u64, n: u64) -> Vec<Sock> {
        (from..from + n).map(|c| moved(&Sock { remote: SocketAddr::from(([10, (c >> 16) as u8, (c >> 8) as u8, c as u8], 4000)), ..sock(c, ESTAB, "10.0.0.5:80", "10.0.0.9:1") }, c, 0)).collect()
    }

    /// Idle ones within this machine, or UDP sockets that never sent, can be had by the ten thousand: they
    /// don't push out what somebody does here from another machine.
    #[test]
    fn nobody_is_pushed_out_by_idle_ones() {
        const N: u16 = 11_000;
        let ssh = Sock { local: a("10.0.0.5:22"), ..moved(&sock(1, ESTAB, OUT, "192.0.2.200:40000"), 4000, 3000) };
        let quiet = Sock { cookie: 2, ..sock(2, ESTAB, "10.0.0.5:22", "192.0.2.201:40000") };
        let mut v: Vec<Sock> = (0..N).map(|n| udp(100 + u64::from(n), ESTAB, &format!("127.0.0.1:{}", 40_000 + n), "127.0.0.1:9")).collect();
        v.extend((0..N).map(|n| udp(20_000 + u64::from(n), ESTAB, &format!("10.0.0.5:{}", 40_000 + n), "192.0.2.1:9")));
        v.extend([ssh, quiet, listener(3, "0.0.0.0:22")]);
        let mut t = table();
        t.dump(&own(), &v, at(0));
        let v = rows(&t);
        assert_eq!(v.len(), ROWS_MAX);
        assert_eq!((v.iter().filter(|c| c.local.port() == 22).count(), v.iter().filter(|c| c.local_only()).count()), (2, ROWS_MAX - 2 - usize::from(N)));
        // nor do those that came in, by the ten thousand, push out one that goes out and has no answer yet
        let mut t = table();
        let mut v: Vec<Sock> = many(1000, ROWS_MAX as u64 + 500);
        v.extend([listener(3, "0.0.0.0:80"), sock(4, SYN_SENT, OUT, FAR)]);
        t.dump(&own(), &v, at(0));
        assert!(rows(&t).len() == ROWS_MAX && rows(&t).iter().any(|c| c.state == State::New));
        // nor from the closed ones that are kept
        let mut t = table();
        t.dump(&own(), &[listener(3, "0.0.0.0:22")], at(0));
        t.close(&closing(&sock(1, ESTAB, "10.0.0.5:22", "192.0.2.200:40000"), 9, 9), None, at(5));
        for n in 0..2 * CLOSED_MAX as u64 {
            t.close(&closing(&sock(50_000 + n, ESTAB, "127.0.0.1:40000", &format!("127.0.0.1:{}", 1000 + n)), 1, 1), None, at(10));
        }
        t.tidy(at(20));
        assert!(rows(&t).iter().any(|c| c.local.port() == 22));
    }

    #[test]
    fn over_the_limit() {
        const N: u64 = ROWS_MAX as u64;
        let mut t = table();
        let mut v = many(1000, N + 500);
        v.push(listener(1, "0.0.0.0:80"));
        // the quietest of all, but it goes out
        v.push(moved(&sock(2, ESTAB, OUT, FAR), 0, 1));
        t.dump(&own(), &v, at(0));
        t.name_by(&found(&[]), true);
        t.tidy(at(0));
        let s = t.snapshot(1, at(0));
        assert_eq!((s.rows.len(), s.status.open, s.status.left_out), (ROWS_MAX, ROWS_MAX + 501, 501));
        assert!(s.rows.iter().any(|c| c.out == Some(true)));
        assert_eq!(s.rows.iter().filter(|c| c.out == Some(false)).map(|c| c.rx).min(), Some(Some(1501)), "those that moved the least are left out");
        t.last = at(10_000);
        assert_eq!(what(&t.changes()).iter().filter(|c| c.0 == "already").count(), ROWS_MAX);
        // the same again: the same rows
        t.dump(&own(), &v, at(1000));
        let again = t.snapshot(2, at(1000));
        assert_eq!(again.rows.iter().map(|c| c.id).collect::<Vec<_>>(), s.rows.iter().map(|c| c.id).collect::<Vec<_>>());
        // one left out begins to move: it takes the place of the least, and nobody says it is new
        v[0] = moved(&v[0], 1 << 30, 0);
        t.dump(&own(), &v, at(2000));
        let s = t.snapshot(3, at(2000));
        let c = s.rows.iter().find(|c| c.rx == Some(1 << 30)).unwrap();
        assert_eq!((s.rows.len(), c.opened, c.rx_rate), (ROWS_MAX, None, None));
        t.last = at(20_000);
        assert!(t.changes().is_empty());
        // a really new one over the limit
        v.push(moved(&sock(3, ESTAB, "10.0.0.5:54322", FAR), 1, 1));
        t.dump(&own(), &v, at(3000));
        t.last = at(30_000);
        assert_eq!(what(&t.changes()), [("opened", 54322)]);
        // one that is left out closes: a row at last, of an age nobody knows
        t.close(&closing(&v[3], 1077, 0), None, at(3500));
        let s = t.snapshot(4, at(3500));
        let c = s.rows.iter().find(|c| c.state.over()).unwrap();
        assert_eq!((c.opened, c.rx, s.status.open, s.status.left_out), (None, Some(1077), ROWS_MAX + 501, 501), "{c:?}");
        // most go: everything has a row again
        v.truncate(100);
        t.dump(&own(), &v, at(4000));
        t.dump(&own(), &v, at(5000));
        let s = t.snapshot(5, at(5000));
        assert_eq!((s.status.open, s.status.left_out), (99, 0));
        t.last = at(40_000);
        assert!(what(&t.changes()).iter().all(|c| c.0 == "closed"));
    }

    #[test]
    fn left_out_in_several_namespaces() {
        const N: u64 = ROWS_MAX as u64;
        let mut t = table();
        t.dump(&own(), &many(1_000_000, N), at(0));
        // busier ones in a container push out this machine's
        let v: Vec<Sock> = many(5_000_000, 1000);
        t.dump(&web(9), &v, at(0));
        let s = t.snapshot(1, at(0)).status;
        assert_eq!((s.open, s.left_out, rows(&t).iter().filter(|c| c.who.place.name == "web").count()), (ROWS_MAX + 1000, 1000, 1000));
        t.dump(&own(), &many(1_000_000, N), at(1000));
        t.dump(&web(9), &v, at(1000));
        let s = t.snapshot(1, at(1000)).status;
        assert_eq!((s.open, s.left_out), (ROWS_MAX + 1000, 1000));
        t.only(&[], at(1500));
        t.dump(&own(), &many(1_000_000, N), at(2000));
        let s = t.snapshot(1, at(2000)).status;
        assert_eq!((s.open, s.left_out), (ROWS_MAX, 0));
    }

    /// More than are remembered: they are counted, and none of them is called new.
    #[test]
    fn more_than_are_remembered() {
        let mut t = table();
        let n = (ROWS_MAX + LEFT_MAX + 3000) as u64;
        let mut v = many(1000, n);
        t.dump(&own(), &v, at(0));
        t.tidy(at(0));
        let s = t.snapshot(1, at(0)).status;
        assert_eq!((s.open, s.left_out, t.rooms[0].left.len()), (n as usize, LEFT_MAX + 3000, LEFT_MAX));
        t.last = at(10_000);
        t.changes();
        for s in &mut v {
            s.tcp = counted(5, 5);
        }
        v.reverse();
        t.dump(&own(), &v, at(1000));
        // thousands of those left out close before the next look: of the others it still isn't known which
        // are remembered
        let shown: HashSet<SocketAddr> = rows(&t).iter().map(|c| c.remote).collect();
        let left = t.snapshot(1, at(1000)).status.left_out;
        let (gone, stay): (Vec<Sock>, Vec<Sock>) = v.into_iter().partition(|s| !shown.contains(&s.remote) && s.cookie % 40 == 0);
        // those that aren't remembered, which have the highest cookies, last
        for s in gone.iter().rev() {
            t.close(&closing(s, 5, 5), None, at(1500));
        }
        assert!(gone.len() > 4000 && rows(&t).iter().filter(|c| c.state.over()).all(|c| c.opened.is_none()));
        let now = t.snapshot(1, at(1500)).status.left_out;
        assert!(now < left && now >= left - gone.len());
        let mut v = stay;
        v.truncate(10_000);
        t.dump(&own(), &v, at(2000));
        t.last = at(20_000);
        assert!(!what(&t.changes()).iter().any(|c| c.0 == "opened"));
    }

    #[test]
    fn order_of_the_rows() {
        let mut t = table();
        let v = |mut n: u64| {
            let mut s = |c: u64, local: &str, remote: &str| {
                n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                moved(&sock(c, ESTAB, local, remote), n >> 40, n >> 45)
            };
            vec![s(1, "10.0.0.5:40001", FAR), s(2, "10.0.0.5:40002", FAR), s(3, "10.0.0.5:40003", FAR), s(4, "127.0.0.1:9100", "127.0.0.1:52000"), s(5, "10.0.0.5:40005", FAR), s(6, "10.0.0.5:40006", FAR), s(7, "10.0.0.5:40007", FAR), s(8, "10.0.0.5:52001", "10.0.0.5:5432")]
        };
        let names = found(&[(1001, 9, "ssh"), (1002, 5, "curl"), (1003, 4, "curl"), (1004, 3, "exporter"), (1005, 3, "x"), (1006, 3, "x"), (1007, 3, "x"), (1008, 3, "psql")]);
        t.dump(&own(), &v(1)[..4], at(0));
        t.dump(&own(), &v(2)[..5], at(1000));
        t.dump(&own(), &v(3), at(2000));
        t.name_by(&names, true);
        let ports = |t: &Table| rows(t).iter().map(|c| c.local.port()).collect::<Vec<_>>();
        // newest first; those from before by program; this machine's own last, in the same order
        let want = [40007, 40006, 40005, 40003, 40002, 40001, 52001, 9100];
        assert_eq!(ports(&t), want);
        for n in 3..60 {
            t.dump(&own(), &v(n), at(n * 1000));
            t.name_by(&names, true);
            t.tidy(at(n * 1000));
            assert_eq!(ports(&t), want);
        }
        // one that closes keeps its place
        t.close(&closing(&v(9)[4], 0, 0), None, at(60_000));
        assert_eq!(ports(&t), want);
        // the clock is set back an hour: a new one is still the newest
        let back = |ms: u64| Now { wall: at(ms).wall - 3_600_000, ..at(ms) };
        let mut now = v(4);
        now.remove(4);
        now.push(sock(9, ESTAB, "10.0.0.5:40009", FAR));
        t.dump(&own(), &now, back(61_000));
        assert_eq!(ports(&t)[..3], [40009, 40007, 40006]);
    }

    #[test]
    fn changes_wait_for_a_name() {
        let mut t = table();
        t.dump(&own(), &[], at(0));
        t.tidy(at(0));
        let (one, two) = (sock(1, ESTAB, "10.0.0.5:40001", FAR), sock(2, ESTAB, "10.0.0.5:40002", FAR));
        t.dump(&own(), &[one.clone(), two.clone()], at(1000));
        t.name_by(&found(&[]), true);
        assert!(t.changes().is_empty(), "both are still being looked up");
        // one closes meanwhile; then both are found
        t.close(&closing(&one, 5, 5), None, at(1500));
        t.dump(&own(), std::slice::from_ref(&two), at(2000));
        t.name_by(&found(&[(1001, 41, "curl"), (1002, 42, "wget")]), true);
        let v = t.changes();
        assert_eq!(what(&v), [("opened", 40001), ("opened", 40002), ("closed", 40001)]);
        let Change::Opened(c) = &v[0] else { panic!("{v:?}") };
        assert_eq!((c.state, c.who.name.as_str(), c.closed), (State::Open, "curl", None), "as it opened, with the name found since");
        let Change::Closed(c) = &v[2] else { panic!("{v:?}") };
        assert_eq!((c.state, c.who.name.as_str(), c.rx), (State::Closed, "curl", Some(5)));
        assert!(t.changes().is_empty());
        // nobody finds it: it isn't held back for ever
        t.dump(&own(), &[two.clone(), sock(3, ESTAB, "10.0.0.5:40003", FAR)], at(3000));
        t.name_by(&found(&[(1002, 42, "wget")]), true);
        assert!(t.changes().is_empty());
        t.tidy(at(3000 + NAME_WAIT.as_millis() as u64));
        assert_eq!(what(&t.changes()), [("opened", 40003)]);
        // over before a look: both at once; and one that never opened
        t.close(&closing(&sock(4, ESTAB, "10.0.0.5:40004", FAR), 5, 5), None, at(6500));
        t.close(&Sock { tcp: Some(Tcp::default()), ..closing(&sock(5, ESTAB, "10.0.0.5:40005", FAR), 0, 0) }, None, at(6500));
        // also when there was no room for them in the list
        t.closed.clear();
        let v = t.changes();
        assert_eq!(what(&v), [("opened", 40004), ("closed", 40004), ("closed", 40005)]);
        assert!(v.iter().all(|c| matches!(c, Change::Opened(c) | Change::Closed(c) if c.who.how == How::Gone)));
        // lost messages: said once
        t.lost(at(6600));
        t.lost(at(6700));
        assert_eq!(what(&t.changes()), [("lost", 0)]);
        assert_eq!(t.snapshot(1, at(6700)).status.lost_at, Some(at(6700).wall));
        // nobody asked for changes, or nobody takes them
        let mut t = Table::new(at(0), false);
        t.dump(&own(), &[one], at(0));
        assert!(t.events.is_none() && t.changes().is_empty());
        let mut t = table();
        t.dump(&own(), &[], at(0));
        for n in 0..CHANGES_MAX as u64 {
            t.close(&closing(&sock(n + 1, ESTAB, "10.0.0.5:40004", FAR), 5, 5), None, at(500));
        }
        assert_eq!(t.events.as_ref().map(VecDeque::len), Some(CHANGES_MAX + 1));
        assert!(matches!(t.changes().last(), Some(Change::Lost)));
    }

    /// From /proc/net: no counters, no close messages, FIN-WAIT-2 known by its inode alone.
    #[test]
    fn without_sock_diag() {
        let p = |proto, local: &str, remote: &str, state, inode| crate::sys::proc::Sock { proto, local: local.into(), remote: remote.into(), state, inode, port: 0 };
        let v = || {
            from_proc(
                vec![
                    p("tcp", "0.0.0.0:22", "0.0.0.0:0", "LISTEN", 5),
                    p("tcp", "10.0.0.5:22", "192.0.2.7:4000", "ESTAB", 6),
                    p("tcp6", "[2001:db8::5]:40000", "[2001:db8::9]:443", "FIN-WAIT-2", 7),
                    p("tcp6", "10.0.0.5:41000", "93.184.216.34:443", "SYN-SENT", 8),
                    p("tcp", "10.0.0.5:22", "192.0.2.7:4001", "FIN-WAIT-2", 0),
                    p("tcp", "10.0.0.5:22", "192.0.2.7:4002", "TIME-WAIT", 0),
                    p("tcp", "10.0.0.5:22", "192.0.2.7:4003", "?", 9),
                    p("tcp", "nonsense", "192.0.2.7:4003", "ESTAB", 9),
                    p("tcp", "10.0.0.5:22", "192.0.2.7:4004", "ESTAB", u64::MAX),
                    p("udp", "0.0.0.0:68", "0.0.0.0:0", "UNCONN", 10),
                    p("udp", "10.0.0.5:43000", "9.9.9.9:53", "ESTAB", 11),
                ],
                false,
            )
        };
        let mut t = table();
        t.status.no_diag = Some("no such module".into());
        for ms in [0, 1000] {
            t.dump(&own(), &v(), at(ms));
        }
        t.name_by(&found(&[(6, 812, "sshd"), (10, 9, "dhcp")]), true);
        let mut got: Vec<_> = rows(&t).iter().map(|c| (c.local.port(), c.kernel_state, c.out, c.rx, c.rx_rate, c.resent, c.who.pid)).collect();
        got.sort_unstable_by_key(|x| x.0);
        assert_eq!(got, [(22, "ESTAB", Some(false), None, None, None, Some(812)), (40000, "FIN-WAIT-2", Some(true), None, None, None, None), (41000, "SYN-SENT", Some(true), None, None, None, None), (43000, "ESTAB", Some(true), None, None, None, None)]);
        assert_eq!(t.snapshot(1, at(1000)).udp, [(9, 1)].into());
        // a message has another cookie: it would make a second row
        t.close(&closing(&sock(77, ESTAB, "10.0.0.5:22", "192.0.2.7:4000"), 5, 5), None, at(1500));
        assert_eq!(rows(&t).len(), 4);
        t.dump(&own(), &v()[..2], at(2000));
        assert_eq!(rows(&t).iter().filter(|c| c.end == End::Missed).count(), 3);
        assert_eq!(from_proc(vec![p("tcp", "10.0.0.5:22", "192.0.2.7:4000", "ESTAB", 6), p("udp", "0.0.0.0:68", "0.0.0.0:0", "UNCONN", 10)], true).len(), 1);
    }

    #[test]
    fn what_a_program_does() {
        let v = by_program(&sample());
        let got: Vec<_> = v.iter().map(|p| (p.name.as_str(), p.place.as_str(), p.tcp, p.udp, p.top_remote.as_str(), p.remotes)).collect();
        assert_eq!(
            got,
            [
                ("curl", "", 1, 0, "93.184.216.34", 1),
                ("nginx", "web", 1, 0, "198.51.100.7", 1),
                ("sshd", "", 1, 0, "192.168.1.23", 1),
                ("firefox", "", 1, 1, "2606:2800:21f:cb07:6820:80da:af6b:8b2c", 1),
                ("", "", 1, 0, "192.0.2.80", 1),
                ("node_exporter", "", 1, 0, "127.0.0.1", 1),
                ("python3", "", 1, 0, "198.51.100.77", 1),
                ("systemd-resolve", "", 0, 3, "9.9.9.9", 1),
            ]
        );
        assert_eq!((v[0].rx, v[0].tx, v[0].rx_rate, v[0].tx_rate, v[0].pid), (1_234_567_890, 1_830, 88_187_310.0, 1_258.0, Some(4121)));
        // one process that changed its name between two connections: once, and so are its UDP sockets
        let named = |name: &str, port: u16| {
            let c = sample().rows[8].clone();
            Arc::new(Conn { local: SocketAddr::new(c.local.ip(), port), who: Who { name: name.into(), ..c.who.clone() }, ..(*c).clone() })
        };
        let v = by_program(&Snapshot { rows: vec![named("sshd-session", 1), named("sshd", 2)], udp: [(1700, 4)].into(), ..Default::default() });
        assert_eq!(v.iter().map(|p| (p.name.as_str(), p.tcp, p.udp)).collect::<Vec<_>>(), [("sshd-session", 2, 4)]);
        // several of one program; one the kernel holds
        let base = sample().rows[1].clone();
        let c = |remote: &str, rx: u64, who: &Who| Arc::new(Conn { remote: a(remote), rx: Some(rx), tx: Some(0), who: who.clone(), ..(*base).clone() });
        let kernel = Who { how: How::Nobody, ..Default::default() };
        let s = Snapshot { rows: vec![c("192.0.2.1:1", 10, &base.who), c("192.0.2.2:1", 30, &base.who), c("192.0.2.1:2", 15, &base.who), c("192.0.2.9:2049", u64::MAX, &kernel), c("192.0.2.9:2049", 1, &kernel)], ..Default::default() };
        let v = by_program(&s);
        assert_eq!((v[0].name.as_str(), v[0].tcp, v[0].top_remote.as_str(), v[0].remotes, v[0].rx), ("curl", 3, "192.0.2.2", 2, 55));
        assert_eq!((v[1].name.as_str(), v[1].tcp, v[1].rx), (NO_PROCESS, 2, u64::MAX));
        assert!(by_program(&Snapshot::default()).is_empty());
    }

    #[test]
    fn budget_of_a_look() {
        let ms = Duration::from_millis;
        assert_eq!((pause(ms(0)), pause(ms(33)), pause(ms(100)), pause(ms(1000))), (ms(1000), ms(1000), ms(3000), ms(30_000)));
        assert_eq!(pause(ms(20_000)), ms(30_000), "never longer");
        // a machine that stood still, or is busy with others, costs nothing
        let from = worked();
        std::thread::sleep(ms(300));
        assert!(worked() - from < ms(100));
        let begun = Instant::now();
        while worked() - from < ms(120) {
            assert!(begun.elapsed() < Duration::from_secs(20), "work doesn't count");
        }
    }

    /// Where only udp_diag is missing, the rest is still read (from this process's own namespace here).
    #[test]
    fn tcp_without_udp() {
        let (l, u) = (std::net::TcpListener::bind("127.0.0.1:0").unwrap(), std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        u.connect(u.local_addr().unwrap()).unwrap();
        // no sock_diag here at all
        let Ok(mut d) = Diag::own() else { return };
        for udp in [true, false] {
            let mut v = Vec::new();
            if ask(&mut d, &mut v, udp).is_err() {
                return;
            }
            let there = |l4, a: SocketAddr| v.iter().any(|s| (s.l4, s.local) == (l4, a));
            assert_eq!((there(TCP, l.local_addr().unwrap()), there(UDP, u.local_addr().unwrap())), (true, udp));
        }
    }

    #[test]
    fn a_flood_of_closes() {
        let s = |n: u64| Duration::from_millis(n);
        let mut f = Flood::default();
        // one second over, one calm, then three over in a row
        let mut left = Vec::new();
        for (sec, n) in [0, 60, 40, 60, 60, 60].into_iter().enumerate() {
            for part in 0..100 {
                if let Some(d) = f.add(n * 100 / 100, s(sec as u64 * 1000 + part * 10)) {
                    left.push((sec, d.as_secs()));
                }
            }
        }
        assert_eq!(f.add(0, s(6000)), Some(Duration::from_secs(30)));
        assert!(left.is_empty());
        // back, and no calmer: gone after one second, for twice as long, up to five minutes
        let mut from = 40_000;
        for want in [60, 120, 240, 300, 300] {
            assert_eq!(f.add(1, s(from)), None);
            assert_eq!(f.add(6000, s(from + 1000)).map(|d| d.as_secs()), Some(want));
            from += 400_000;
        }
        // calm for ten seconds: as at the start
        assert_eq!(f.add(1, s(from)), None);
        for n in 1..=10 {
            assert_eq!(f.add(100, s(from + n * 1000)), None);
        }
        assert_eq!((11..=13).map(|n| f.add(6000, s(from + n * 1000)).map(|d| d.as_secs())).collect::<Vec<_>>(), [None, None, Some(30)]);
    }

    #[test]
    fn sockets_in_use() {
        assert!(in_use("sockets: used 290\nTCP: inuse 5 orphan 0 tw 3 alloc 6 mem 1\nUDP: inuse 0 mem 0\n"));
        assert!(in_use("TCP6: inuse 0\nUDP6: inuse 2\n"));
        assert!(!in_use("sockets: used 4\nTCP: inuse 0 orphan 9 tw 3 alloc 6 mem 1\nUDP: inuse 0 mem 0\nRAW: inuse 7\nFRAG: inuse 0 memory 0\n"));
        for t in ["", "TCP:", "TCP: inuse", "TCP:\0", "é: inuse 5"] {
            assert!(!in_use(t));
        }
    }

    /// Entered once, kept while a process is in it, asked only when it has sockets.
    #[test]
    fn other_namespaces() {
        let space = |ns: u64, pid: u32| Space { place: Place { ns, engine: "docker", id: ns.to_string(), name: format!("c{ns}") }, way: Way::Process(pid), rank: 0 };
        let number = |w: &Way| if let Way::Process(pid) = w { *pid } else { 0 };
        let mut o: Others<u64> = Others(Vec::new());
        let mut log: Vec<String> = Vec::new();
        let round = |read, missed, used| Round { read, missed, used, deaf: used };
        let look = |o: &mut Others<u64>, spaces: &[Space], secs: u64, idle: &[u32], log: &mut Vec<String>| {
            o.keep(spaces.to_vec(), 1);
            let l = std::cell::RefCell::new(std::mem::take(log));
            let r = o.read(
                Duration::from_secs(secs),
                Hands {
                    used: &mut |w| (number(w) != 99).then(|| !idle.contains(&number(w))),
                    open: &mut |p, w| {
                        l.borrow_mut().push(format!("enter {}", p.ns));
                        if number(w) == 66 { Err("no".into()) } else { Ok(p.ns) }
                    },
                    dump: &mut |p, d| {
                        l.borrow_mut().push(format!("{} {}", if d.is_some() { "dump" } else { "empty" }, p.ns));
                        if pid_of(p) == 55 { Err("no".into()) } else { Ok(usize::from(p.ns != 77 && p.ns < 77_000)) }
                    },
                    unread: &mut |p| l.borrow_mut().push(format!("unread {}", p.ns)),
                },
            );
            *log = l.into_inner();
            r
        };
        fn pid_of(p: &Place) -> u64 {
            p.ns
        }
        // this machine's own and what has no number aren't among them, and each is there once
        let all = [space(1, 1), space(2, 20), space(3, 30), space(2, 21), space(0, 5)];
        assert_eq!(look(&mut o, &all, 0, &[30], &mut log), round(2, 0, 1));
        assert_eq!(log, ["enter 2", "dump 2", "empty 3"]);
        o.keep(vec![Space { place: Place { ns: 2, ..Default::default() }, way: Way::Process(20), rank: 0 }], 1);
        assert_eq!((o.0[0].place.engine, o.0[0].diag), ("namespace", Some(2)), "never taken for this machine itself");
        log.clear();
        for n in 1..5 {
            assert_eq!(look(&mut o, &all, n, &[30], &mut log), round(2, 0, 1));
        }
        // one with a number is heard; one without sockets has nothing to report
        o.0.iter_mut().filter(|x| x.place.ns == 2).for_each(|x| x.number = Some(4));
        assert_eq!(look(&mut o, &all, 5, &[30], &mut log), Round { deaf: 0, ..round(2, 0, 1) });
        assert_eq!(look(&mut o, &all, 5, &[20, 30], &mut log), round(2, 0, 0));
        assert!(!log.iter().any(|l| l.starts_with("enter")), "{log:?}");
        // the last process has gone: let go
        look(&mut o, &[space(1, 1), space(3, 30)], 5, &[30], &mut log);
        assert_eq!(o.0.iter().map(|x| (x.place.ns, x.diag)).collect::<Vec<_>>(), [(3, None)]);
        // one that can't be entered isn't tried every second; one that fails is let go; one whose process
        // has just ended is left alone
        log.clear();
        let bad = [space(6, 66), space(55, 7), space(9, 99)];
        for n in 10..=70 {
            assert_eq!(look(&mut o, &bad, n, &[], &mut log), round(0, 2, 0));
        }
        let count = |what: &str| log.iter().filter(|l| *l == what).count();
        assert_eq!((count("enter 6"), count("enter 55"), count("dump 55"), count("enter 9"), count("unread 6"), count("unread 55")), (2, 2, 2, 0, 61, 61));
        // no more than the limit, and those already open stay
        let many: Vec<Space> = (100..500).map(|n| space(n, n as u32)).collect();
        assert_eq!(look(&mut o, &many, 100, &[], &mut log), round(ROOMS_MAX, 400 - ROOMS_MAX, ROOMS_MAX));
        let mut other: Vec<Space> = many.clone();
        other.reverse();
        log.clear();
        assert_eq!(look(&mut o, &other, 101, &[], &mut log), round(ROOMS_MAX, 400 - ROOMS_MAX, ROOMS_MAX));
        assert!(!log.iter().any(|l| l.starts_with("enter")));
        // a user has the first of them, as many as they like: others take their places, and keep them
        let theirs = |n: u64| Space { place: Place { ns: n, engine: "namespace", id: String::new(), name: "a0 (user 1000)".into() }, way: Way::Process(n as u32), rank: 1 };
        let mut o: Others<u64> = Others(Vec::new());
        let mut v: Vec<Space> = (1000..1300).map(theirs).collect();
        assert_eq!(look(&mut o, &v, 200, &[], &mut log), round(ROOMS_MAX, 300 - ROOMS_MAX, ROOMS_MAX));
        v.extend([space(2, 20), space(3, 30), space(4, 40)]);
        for n in 201..204 {
            log.clear();
            assert_eq!(look(&mut o, &v, n, &[30], &mut log), round(ROOMS_MAX + 1, 302 - ROOMS_MAX, ROOMS_MAX));
            assert!(log.contains(&"dump 2".into()) && log.contains(&"dump 4".into()) && log.contains(&"empty 3".into()));
            assert_eq!(log.iter().filter(|l| l.starts_with("enter")).count(), if n == 201 { 2 } else { 0 }, "{log:?}");
        }
        // one that only a file keeps is asked in any case, and counts when there is something in it
        let file = |ns| Space { place: Place { ns, engine: "namespace", id: String::new(), name: "blue".into() }, way: Way::File("/run/netns/blue".into()), rank: 0 };
        let mut o: Others<u64> = Others(Vec::new());
        assert_eq!(look(&mut o, &[file(76), file(77)], 0, &[0], &mut log), round(2, 0, 0), "said to be idle");
        assert_eq!(look(&mut o, &[file(76), file(77)], 1, &[], &mut log), round(2, 0, 1));
        // many of those with nothing in them have no place for long, and aren't asked each time
        let mut o: Others<u64> = Others(Vec::new());
        let mut v: Vec<Space> = (0..100).map(|n| Space { place: Place { ns: 77_000 + n, engine: "namespace", id: String::new(), name: format!("q{n:03}") }, way: Way::File(format!("/run/netns/q{n:03}").into()), rank: 0 }).collect();
        assert_eq!(look(&mut o, &v, 0, &[], &mut log), round(100, 0, 0), "all of them, one after the other");
        assert_eq!(o.0.iter().filter(|o| o.diag.is_some()).count(), ROOMS_MAX);
        assert_eq!(look(&mut o, &v, 1, &[], &mut log), round(100, 0, 0));
        log.clear();
        v.push(space(2, 20));
        assert_eq!(look(&mut o, &v, 2, &[], &mut log), round(101, 0, 1));
        assert_eq!(log.iter().filter(|l| !l.starts_with("empty")).collect::<Vec<_>>(), ["enter 2", "dump 2"]);

        // where the kernel can't be asked: those with sockets, of as many as are asked
        let used = |w: &Way| (number(w) != 99).then_some(number(w).is_multiple_of(2));
        assert_eq!(others_used(&all, 1, &used), 2);
        assert_eq!(others_used(&many, 1, &|_| Some(true)), ROOMS_ASKED);
        assert_eq!(others_used(&[space(1, 2), space(9, 99)], 1, &used), 0, "this machine's own isn't another");
    }

    /// The same bits every time.
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
        }
    }

    /// Any sequence of looks and closes, in any order the threads can bring them: one row for a cookie,
    /// no open row for a closed one, no total lower at the close than before, one Closed at most for
    /// each Opened.
    #[test]
    fn any_sequence_holds() {
        for seed in 1..=400u64 {
            let mut r = Rng(seed * 2 + 1);
            let mut t = table();
            t.status.no_closes = (seed % 5 == 0).then(|| "not here".into());
            let places = [own(), web(9), Place { name: "quiet".into(), ..web(8) }];
            t.numbers([(4, web(9))].into());
            // what the kernel has, by namespace; the cookie is in the remote address, to find it in a row
            let mut live: Vec<(usize, Sock)> = Vec::new();
            let mut closed: HashMap<u64, (usize, Sock)> = HashMap::new();
            let mut seen: HashMap<u64, (u64, u64)> = HashMap::new();
            let (mut next, mut ms, mut log) = (1u64, 0u64, Vec::new());
            for _ in 0..80 {
                ms += r.below(1500);
                match r.below(10) {
                    0..=3 => {
                        let remote = SocketAddr::from(([10, 9, (next >> 8) as u8, next as u8], 443));
                        let state = [ESTAB, SYN_SENT, SYN_RECV, 8, LISTEN][r.below(5) as usize];
                        let local = format!("10.0.0.5:{}", 40_000 + r.below(6));
                        let mut s = Sock { remote, ..sock(next, state, &local, FAR) };
                        if r.below(8) == 0 {
                            (s.l4, s.tcp, s.state) = (UDP, None, ESTAB);
                        }
                        if r.below(6) == 0 {
                            s.inode = None;
                        }
                        if s.state == LISTEN {
                            s.remote = a("0.0.0.0:0");
                        }
                        live.push((r.below(3) as usize, s));
                        next += 1;
                    }
                    4 | 5 if !live.is_empty() => {
                        let n = r.below(live.len() as u64) as usize;
                        let s = &mut live[n].1;
                        if let Some(c) = &mut s.tcp {
                            c.rx += r.below(5000);
                            c.tx += r.below(5000);
                        }
                        if [SYN_SENT, SYN_RECV].contains(&s.state) {
                            s.state = ESTAB;
                        }
                    }
                    6 | 7 if !live.is_empty() => {
                        // a close, whose message comes now, late or never, whole or cleared
                        let (p, s) = live.swap_remove(r.below(live.len() as u64) as usize);
                        closed.insert(s.cookie, (p, s.clone()));
                        let message = match r.below(4) {
                            0 => cleared(&s, r.below(2) == 0),
                            1 => Sock { tcp: Some(Tcp::default()), ..closing(&s, 0, 0) },
                            _ => Sock { state: CLOSE, uid: None, inode: None, ..s.clone() },
                        };
                        if r.below(3) > 0 {
                            let nsid = [None, Some(4), Some(5)][p];
                            t.close(&message, nsid, at(ms));
                            if r.below(4) == 0 {
                                t.close(&message, nsid, at(ms));
                            }
                        }
                    }
                    _ => {
                        for (p, place) in places.iter().enumerate() {
                            // a dump that began before some of the closes, and lists the kernel's remains
                            let mut v: Vec<Sock> = live.iter().filter(|x| x.0 == p).map(|x| x.1.clone()).collect();
                            v.extend(closed.values().filter(|x| x.0 == p && r.below(12) == 0 && t.told.of.keys().any(|k| k.1 == x.1.cookie)).map(|x| x.1.clone()));
                            v.extend(closed.values().filter(|x| x.0 == p).map(|x| Sock { cookie: x.1.cookie + 100_000, state: FIN_WAIT_2, inode: None, tcp: None, ..x.1.clone() }));
                            t.dump(place, &v, at(ms));
                        }
                        if r.below(20) == 0 {
                            t.only(&[9], at(ms));
                            live.retain(|x| x.0 != 2);
                        }
                        t.name_by(&found(&[(1001, 7, "one"), (1002, 8, "two")]), seed % 2 == 0);
                        t.tidy(at(ms));
                    }
                }
                let snap = t.snapshot(1, at(ms));
                let mut once = HashSet::new();
                for c in &snap.rows {
                    let IpAddr::V4(ip) = c.remote.ip() else { panic!("{c:?}") };
                    let cookie = u64::from(ip.octets()[2]) << 8 | u64::from(ip.octets()[3]);
                    assert!(once.insert(cookie), "seed {seed}: two rows for {cookie}");
                    let told = t.told.of.keys().any(|k| k.1 == cookie);
                    assert!(c.state.over() || !told, "seed {seed}: {cookie} is open after its close: {c:?}");
                    assert_eq!(c.state.over(), c.closed.is_some());
                    assert_eq!(c.end == End::Not, !c.state.over());
                    let was = seen.entry(cookie).or_default();
                    let now = (c.rx.unwrap_or(0), c.tx.unwrap_or(0));
                    assert!(now.0 >= was.0 && now.1 >= was.1, "seed {seed}: {cookie} went from {was:?} to {now:?}");
                    *was = now;
                    assert!(c.who.how != How::NotYet || !c.state.over(), "seed {seed}: {c:?}");
                }
                assert!(snap.status.open + snap.status.closed == snap.rows.len());
                log.extend(t.changes());
            }
            t.last = at(ms + 60_000);
            log.extend(t.changes());
            let mut lives: HashMap<u64, (usize, usize)> = HashMap::new();
            for c in &log {
                match c {
                    Change::Already(c) | Change::Opened(c) => {
                        let e = lives.entry(c.id).or_default();
                        e.0 += 1;
                        assert_eq!(e.1, 0, "seed {seed}: closed before it opened");
                    }
                    Change::Closed(c) => {
                        assert!(c.state.over());
                        lives.entry(c.id).or_default().1 += 1;
                    }
                    Change::Lost => {}
                }
            }
            assert!(lives.values().all(|(o, c)| *o <= 1 && *c <= 1), "seed {seed}: {lives:?}");
        }
    }

    /// What a program can do with a socket besides closing it: take it off its connection, leave it, use it
    /// for the next one, listen with it, connect UDP and undo it. After a look the open rows are what the
    /// kernel has, no more and no less, and no connection that a look or a message told of goes unmentioned.
    #[test]
    fn nothing_open_is_left_out() {
        struct S {
            place: usize,
            sock: Sock,
            /// 0: taken off its connection, in no dump.
            state: u8,
            /// The kernel has something to say about it when it is closed.
            used: bool,
        }
        for seed in 1..=300u64 {
            let mut r = Rng(seed * 7 + 3);
            let mut t = table();
            t.dump(&own(), &[], at(0));
            t.tidy(at(0));
            let places = [own(), web(9), Place { name: "quiet".into(), ..web(8) }];
            t.numbers([(4, web(9))].into());
            let mut all: Vec<S> = Vec::new();
            // every connection there ever was has a remote address of its own
            let (mut cookie, mut ends, mut ms, mut log) = (0u64, 0u32, 0u64, Vec::new());
            let mut told_of: HashSet<IpAddr> = HashSet::new();
            let mut far = || {
                ends += 1;
                SocketAddr::from(([10, (ends >> 16) as u8, (ends >> 8) as u8, ends as u8], if ends % 9 == 0 { 0 } else { 443 }))
            };
            for _ in 0..120 {
                ms += r.below(700);
                let pick = r.below(all.len().max(1) as u64) as usize;
                match r.below(12) {
                    0..=2 => {
                        cookie += 1;
                        let l4 = if r.below(4) == 0 { UDP } else { TCP };
                        let mut remote = far();
                        if l4 == UDP {
                            remote.set_port(53);
                        }
                        let state = if l4 == UDP { ESTAB } else { [ESTAB, SYN_SENT][r.below(2) as usize] };
                        let sock = Sock { l4, remote, tcp: (l4 == TCP).then(|| counted(0, 0)).flatten(), ..sock(cookie, state, &format!("10.0.0.5:{}", 40_000 + r.below(9)), FAR) };
                        all.push(S { place: r.below(3) as usize, sock, state, used: true });
                    }
                    3 | 4 if !all.is_empty() => {
                        // moves some bytes, once it is open
                        let s = &mut all[pick];
                        if s.state == SYN_SENT {
                            s.state = ESTAB;
                        }
                        if let (Some(c), ESTAB) = (&mut s.sock.tcp, s.state) {
                            (c.rx, c.tx) = (c.rx + r.below(900), c.tx + r.below(900));
                        }
                    }
                    5 | 6 if !all.is_empty() => {
                        // off its connection; or on the next one
                        let s = &mut all[pick];
                        if s.state != 0 {
                            s.state = 0;
                        } else {
                            s.state = ESTAB;
                            s.sock.remote = if s.sock.l4 == UDP { SocketAddr::new(far().ip(), 53) } else { far() };
                            s.sock.local.set_port(40_000 + r.below(9) as u16);
                            s.sock.tcp = s.sock.tcp.and(counted(r.below(900), 0));
                            s.used = true;
                        }
                    }
                    7 if !all.is_empty() => {
                        let s = &mut all[pick];
                        (s.state, s.used) = (if s.sock.l4 == UDP { CLOSE } else { LISTEN }, false);
                    }
                    8 if !all.is_empty() => {
                        let S { place, sock: s, state, used } = all.swap_remove(pick);
                        let message = match state {
                            0 if s.l4 == TCP => cleared(&s, true),
                            LISTEN | CLOSE => Sock { remote: a("0.0.0.0:0"), ..closing(&s, 0, 0) },
                            _ => Sock { state: CLOSE, uid: None, inode: None, ..s.clone() },
                        };
                        t.close(&message, [None, Some(4), Some(5)][place], at(ms));
                        if s.l4 == TCP && used {
                            told_of.insert(s.remote.ip());
                        }
                    }
                    _ => {
                        for (p, place) in places.iter().enumerate() {
                            let shape = |s: &S| match s.state {
                                LISTEN | CLOSE => Sock { state: s.state, remote: a("0.0.0.0:0"), ..s.sock.clone() },
                                st => Sock { state: st, ..s.sock.clone() },
                            };
                            let v: Vec<Sock> = all.iter().filter(|s| s.place == p && s.state != 0).map(shape).collect();
                            t.dump(place, &v, at(ms));
                            let mut want: Vec<_> = v.iter().filter(|s| [ESTAB, SYN_SENT].contains(&s.state)).map(|s| (s.remote, s.local, s.tcp.map(|c| (c.rx, c.tx)))).collect();
                            want.sort();
                            told_of.extend(want.iter().filter(|w| w.2.is_some()).map(|w| w.0.ip()));
                            let r = t.rooms.iter().find(|r| r.place.ns == place.ns && r.look > 0).unwrap();
                            let mut got: Vec<_> = r.rows.values().filter(|row| row.missing.is_none()).map(|row| &row.conn).map(|c| (c.remote, c.local, c.rx.zip(c.tx))).collect();
                            got.sort();
                            assert_eq!(got, want, "seed {seed}, {}", place.name);
                        }
                        t.name_by(&found(&[]), true);
                        t.tidy(at(ms));
                    }
                }
                log.extend(t.changes());
            }
            t.last = at(ms + 60_000);
            log.extend(t.changes());
            let mut lives: HashMap<u64, (IpAddr, Vec<bool>)> = HashMap::new();
            for (c, over) in log.iter().filter_map(|c| match c {
                Change::Already(c) | Change::Opened(c) if c.l4 == TCP => Some((c, false)),
                Change::Closed(c) if c.l4 == TCP => Some((c, true)),
                _ => None,
            }) {
                let e = lives.entry(c.id).or_insert_with(|| (c.remote.ip(), Vec::new()));
                assert_eq!(e.0, c.remote.ip(), "seed {seed}: another end");
                e.1.push(over);
            }
            assert!(lives.values().all(|(_, v)| [&[false][..], &[false, true], &[true]].contains(&&v[..])), "seed {seed}: {lives:?}");
            let named: HashSet<IpAddr> = lives.values().map(|l| l.0).collect();
            let missing: Vec<_> = told_of.difference(&named).collect();
            assert!(missing.is_empty(), "seed {seed}: never mentioned: {missing:?}");
        }
    }

    // ------------------------------------------------------------ the closer look

    const DNS: &str = "9.9.9.9:53";
    const K: &str = "172.17.0.2:80";
    const CLIENT: &str = "198.51.100.7:51234";

    /// A table that reads packets, with an address of its own and one of a container's.
    fn closer_table() -> Table {
        let mut t = table();
        let mut h = Homes::default();
        h.add(&own(), [a(OUT).ip(), a("172.17.0.1:0").ip()]);
        h.add(&web(9), [a(K).ip()]);
        t.homes = Arc::new(h);
        t.dump(&own(), &[], at(0));
        t.dump(&web(9), &[], at(0));
        t.tidy(at(0));
        t.listen(true, at(0));
        t.status.closer = Some(Looking::default());
        t
    }

    /// So many bytes each way: from `a`, from `b`; begun at `first`, told at `last`, both in milliseconds after the start.
    fn flow(id: u64, l4: u8, from: &str, to: &str, payload: [u64; 2], first: u64, last: u64) -> Flow {
        Flow {
            id,
            key: crate::sys::flow::Key { l4, a: a(from), b: a(to) },
            ours: Some(true),
            ifindex: [2, 2],
            out: [false; 2],
            other: [false; 2],
            down: [0; 2],
            vlan: None,
            app: "".into(),
            sure: false,
            note: String::new(),
            name: String::new(),
            name_by: None,
            packets: payload.map(|n| n.div_ceil(1000)),
            payload,
            bytes: payload,
            first: at(first).wall,
            last: at(last).wall,
            answered: payload[1] > 0,
            ended: None,
            tried: 0,
        }
    }

    fn named(f: Flow, app: &'static str, name: &str) -> Flow {
        Flow { app: app.into(), sure: true, name: name.into(), name_by: Some(NameBy::Tls), ..f }
    }

    /// Hand flows over; the connection tracking says `known` of those that fit no socket.
    /// (Looked at after everything that packets tell in these tests, but where there are thousands: that would be most of what is measured.)
    fn in_step(t: &Table) {
        t.talks.iter().filter(|t| t.all.len() < 1000).for_each(|t| _ = t.without_row());
    }

    fn hear(t: &mut Table, v: &[Flow], known: Known, now: Now) {
        for f in t.flows(v.to_vec(), now) {
            t.settle(f, known, false, now);
        }
        in_step(t);
    }

    fn beat(t: &mut Table, now: Now) -> Vec<Flow> {
        let again = t.beat(&crate::sys::capwire::Beat::default(), now);
        in_step(t);
        again
    }

    fn app(c: &Conn) -> (&str, &str) {
        c.seen.as_ref().map_or(("", ""), |s| (s.app, s.name.as_str()))
    }

    /// The kernel noted that these processes made these sockets.
    fn made(t: &mut Table, of: &[(u64, u32, &str)]) {
        let of: HashMap<u64, Birth> = of.iter().map(|(c, pid, comm)| (*c, Birth { pid: *pid, uid: 1000, cgroup: None, boot_ns: 1, comm: comm.to_string(), thread: false })).collect();
        t.births = Some(Arc::new(move |c| of.get(&c).cloned()));
    }

    /// Their processes have gone when they are looked up.
    fn look_up(t: &mut Table) {
        let v = t.newborn().into_iter().map(|(c, b)| (c, Who { pid: Some(b.pid), name: b.comm, uid: Some(b.uid), how: How::Maker, ..Default::default() })).collect();
        t.makers(v);
    }

    #[test]
    fn a_flow_finds_its_row_by_both_ends() {
        let mut t = closer_table();
        let s = sock(1, ESTAB, OUT, FAR);
        // the row first; and the flow first, with the kernel's counters and its own bytes left alone
        t.dump(&own(), &[moved(&s, 10, 20)], at(1000));
        hear(&mut t, &[named(flow(1, TCP, OUT, FAR, [999, 999], 400, 500), "tls", "example.com")], Known::Nothing, at(1100));
        let c = only(&t);
        assert_eq!((app(&c), c.rx, c.tx, c.opened), (("tls", "example.com"), Some(10), Some(20), Some(at(400).wall)));
        assert_eq!(c.seen.as_ref().unwrap().packets, [0, 0], "TCP's large packets aren't read: no count");
        let two = sock(2, ESTAB, "10.0.0.5:40000", "192.0.2.1:22");
        hear(&mut t, &[named(flow(2, TCP, "10.0.0.5:40000", "192.0.2.1:22", [1, 1], 1200, 1250), "ssh", "")], Known::Nothing, at(1300));
        assert_eq!(rows(&t).len(), 1, "the kernel tells of TCP, not the packets");
        t.dump(&own(), &[s.clone(), two.clone()], at(2000));
        assert_eq!(app(&rows(&t)[0]), ("ssh", ""));
        // another remote port, the same local one: not this one
        hear(&mut t, &[named(flow(3, TCP, OUT, "93.184.216.34:80", [1, 1], 2000, 2000), "http", "x")], Known::Nothing, at(2100));
        assert_eq!(app(&rows(&t)[1]), ("tls", "example.com"));
        // over before a look, told before or after it: the close message made the row
        for (n, late) in [(3u64, false), (4, true)] {
            let from = format!("10.0.0.5:4100{n}");
            let f = named(flow(10 + n, TCP, &from, FAR, [5, 5], 2150, 2190), "tls", "short.example");
            let s = closing(&sock(n, ESTAB, &from, FAR), 5, 5);
            if late {
                t.close(&s, None, at(2200));
                hear(&mut t, &[f], Known::Nothing, at(2210));
            } else {
                hear(&mut t, &[f], Known::Nothing, at(2195));
                t.close(&s, None, at(2200));
            }
            let c = rows(&t).iter().find(|c| c.local.port() == a(&from).port()).unwrap().clone();
            assert_eq!((app(&c), c.state, c.age(0)), (("tls", "short.example"), State::Closed, Some(0)));
            assert_eq!(c.opened, Some(at(2150).wall), "its first packet, not the message");
        }
        // the same ends once more: another connection, with a name of its own or none
        t.close(&closing(&s, 10, 20), None, at(3000));
        t.dump(&own(), &[Sock { cookie: 9, ..s.clone() }], at(9000));
        hear(&mut t, &[flow(20, TCP, OUT, FAR, [1, 0], 8000, 8000)], Known::Nothing, at(9100));
        let v: Vec<_> = rows(&t).iter().filter(|c| c.local == a(OUT)).map(|c| (c.state, app(c).1.to_string())).collect();
        assert_eq!(v, [(State::Open, String::new()), (State::Closed, "example.com".into())]);
        // what is still told of the old one doesn't come back into the new one
        hear(&mut t, &[named(flow(1, TCP, OUT, FAR, [999, 999], 400, 2900), "tls", "example.com")], Known::Nothing, at(9200));
        assert_eq!(app(&rows(&t)[0]), ("", ""));
    }

    /// The same two ends again, right after a close: what packets say of the second connection isn't said of the first.
    #[test]
    fn a_name_stays_with_its_connection() {
        for looked in [true, false] {
            let mut t = closer_table();
            let one = sock(1, ESTAB, OUT, FAR);
            if looked {
                t.dump(&own(), &[moved(&one, 10, 20)], at(1000));
            }
            hear(&mut t, &[named(flow(1, TCP, OUT, FAR, [9, 9], 900, 950), "tls", "one.example")], Known::Nothing, at(1010));
            t.close(&closing(&one, 10, 20), None, at(1500));
            hear(&mut t, &[named(flow(2, TCP, OUT, FAR, [9, 9], 1550, 1560), "tls", "two.example")], Known::Nothing, at(1600));
            assert_eq!(app(&only(&t)), ("tls", "one.example"), "looked: {looked}");
            t.close(&closing(&sock(2, ESTAB, OUT, FAR), 5, 5), None, at(1700));
            assert_eq!(rows(&t).iter().map(|c| app(c).1.to_string()).collect::<Vec<_>>(), ["two.example", "one.example"], "looked: {looked}");
        }
    }

    /// The same where both are over before packets are told of, in whichever order that comes: each gets its own, and one of which no
    /// packet was read doesn't get the other's.
    #[test]
    fn two_names_right_after_each_other() {
        let all = || [named(flow(1, TCP, OUT, FAR, [9, 9], 900, 999), "tls", "one.example"), named(flow(2, TCP, OUT, FAR, [9, 9], 1100, 1199), "tls", "two.example")];
        let shut = |t: &mut Table, n: u64, ms| t.close(&closing(&sock(n, ESTAB, OUT, FAR), 5, 5), None, at(ms));
        let names = |t: &Table| rows(t).iter().map(|c| app(c).1.to_string()).collect::<Vec<_>>();
        // who is told of in which order: the packets of one and of two, as soon as they were read or later, and the two closes
        for order in ["12ab", "21ab", "1a2b", "a12b", "a21b", "ab12", "ab21"] {
            let mut t = closer_table();
            for (n, w) in order.chars().enumerate() {
                let now = at(1300 + n as u64);
                match w {
                    '1' | '2' => {
                        let f = &all()[usize::from(w == '2')];
                        // its first packet is told at once, without a name
                        if n % 2 == 0 {
                            hear(&mut t, &[Flow { app: "".into(), sure: false, name: String::new(), name_by: None, ..f.clone() }], Known::Nothing, now);
                        }
                        hear(&mut t, std::slice::from_ref(f), Known::Nothing, now);
                    }
                    // (the kernel's message can be read when the next one has begun)
                    'a' => shut(&mut t, 1, 1000),
                    _ => shut(&mut t, 2, 1200),
                }
            }
            assert_eq!(names(&t), ["two.example", "one.example"], "{order}");
            t.tidy(at(1400));
            beat(&mut t, at(2400));
            beat(&mut t, at(3400));
            t.tidy(at(3500));
            let told: Vec<_> = t.changes().iter().filter_map(|c| if let Change::Closed(c) = c { Some(app(c).1.to_string()) } else { None }).collect();
            assert_eq!(told, ["one.example", "two.example"], "{order}");
            t.tidy(at(30_000));
            assert!(t.talks.as_ref().unwrap().past.is_empty(), "nothing is told of the first any more");
        }
        // refused, or reset by the program: the kernel had forgotten the port
        for order in ["12ab", "1a2b", "a12b", "ab12", "ab21"] {
            let mut t = closer_table();
            for w in order.chars() {
                match w {
                    '1' | '2' => hear(&mut t, &[all()[usize::from(w == '2')].clone()], Known::Nothing, at(1300)),
                    _ => t.close(&cleared(&sock(u64::from(w == 'b') + 1, ESTAB, OUT, FAR), true), None, at(if w == 'a' { 1000 } else { 1200 })),
                }
            }
            assert_eq!(names(&t), ["two.example", "one.example"], "{order}");
            assert!(rows(&t).iter().all(|c| c.remote == a(FAR)) && t.portless.is_empty());
        }
        // the packets of the first were lost
        let mut t = closer_table();
        shut(&mut t, 1, 1000);
        shut(&mut t, 2, 1200);
        hear(&mut t, &all()[1..], Known::Nothing, at(1300));
        assert_eq!(names(&t), ["two.example", ""]);
        // a look has found the first, and its end isn't told yet when the second one speaks
        let mut t = closer_table();
        t.dump(&own(), &[sock(1, ESTAB, OUT, FAR)], at(950));
        hear(&mut t, &all(), Known::Nothing, at(1110));
        assert_eq!(names(&t), ["one.example"]);
        shut(&mut t, 1, 1120);
        t.dump(&own(), &[sock(2, ESTAB, OUT, FAR)], at(1150));
        assert_eq!(names(&t), ["two.example", "one.example"]);
        // many of them cost no more than a few
        let mut t = closer_table();
        for n in 0..1000u64 {
            hear(&mut t, &[named(flow(n + 1, TCP, OUT, FAR, [9, 9], 900 + n, 900 + n), "tls", &format!("n{n}.example"))], Known::Nothing, at(1000 + n));
            shut(&mut t, n + 1, 1000 + n);
        }
        let v = t.talks.as_ref().unwrap();
        assert!(v.past.values().map(Vec::len).sum::<usize>() <= closer::PAST && t.late.values().all(|v| v.len() <= closer::PAST + 1));
        assert!(rows(&t).iter().enumerate().all(|(n, c)| app(c).1 == format!("n{}.example", 999 - n)));
    }

    /// Two programs of this machine, and one of it with a container: one flow, a row at each end.
    #[test]
    fn a_flow_with_both_ends_here() {
        let mut t = closer_table();
        let (near, far) = ("127.0.0.1:40000", "127.0.0.1:5432");
        t.dump(&own(), &[sock(1, ESTAB, near, far), sock(2, ESTAB, far, near), sock(3, ESTAB, "172.17.0.1:41000", K)], at(1000));
        t.dump(&web(9), &[sock(4, ESTAB, K, "172.17.0.1:41000")], at(1000));
        hear(&mut t, &[named(flow(1, TCP, near, far, [5, 5], 900, 900), "postgresql", ""), named(flow(2, TCP, "172.17.0.1:41000", K, [5, 5], 900, 900), "http", "web.example")], Known::Nothing, at(1100));
        let v = rows(&t);
        assert_eq!(v.iter().map(|c| (c.local.port(), app(c).0, c.out)).collect::<Vec<_>>(), [(80, "http", Some(false)), (41000, "http", Some(true)), (5432, "postgresql", Some(false)), (40000, "postgresql", Some(true))]);
        // UDP: what the one sent, the other received
        t.dump(&own(), &[udp(5, ESTAB, "127.0.0.1:50000", "127.0.0.53:53"), udp(6, CLOSE, "127.0.0.53:53", "0.0.0.0:0")], at(2000));
        hear(&mut t, &[flow(3, UDP, "127.0.0.1:50000", "127.0.0.53:53", [30, 90], 1900, 1950)], Known::Nothing, at(2100));
        let udp: Vec<_> = rows(&t).iter().filter(|c| c.l4 == UDP).map(|c| (c.local.port(), c.rx, c.tx, c.out)).collect();
        assert_eq!(udp, [(53, Some(30), Some(90), Some(false)), (50000, Some(90), Some(30), Some(true))]);
    }

    /// Where more connections close than are kept, those that came in go first: what packets say of one that has just closed
    /// is in the line about it all the same.
    #[test]
    fn a_line_waits_for_the_packets_where_many_close() {
        let mut t = closer_table();
        for n in 0..CLOSED_MAX as u64 + 50 {
            t.close(&closing(&sock(1000 + n, ESTAB, &format!("10.0.0.5:{}", 40_000 + n), FAR), 5, 5), None, at(100));
        }
        beat(&mut t, at(2000));
        beat(&mut t, at(3000));
        t.tidy(at(3100));
        t.changes();
        let (from, here) = ("192.0.2.9:50000", "10.0.0.5:443");
        t.dump(&own(), &[sock(1, LISTEN, here, "0.0.0.0:0")], at(3200));
        t.close(&closing(&sock(2, ESTAB, here, from), 500, 900), None, at(5000));
        // the list looks again, and is told of the packets right after that
        t.tidy(at(5010));
        assert!(t.changes().is_empty(), "what it was is still to come");
        hear(&mut t, &[named(Flow { ours: Some(false), ..flow(1, TCP, from, here, [500, 900], 4990, 4999) }, "tls", "shop.example")], Known::Nothing, at(5040));
        beat(&mut t, at(6000));
        beat(&mut t, at(7000));
        t.tidy(at(8100));
        let last = t.changes().into_iter().filter_map(|c| if let Change::Closed(c) = c { Some(c) } else { None }).find(|c| c.remote == a(from)).unwrap();
        assert_eq!((app(&last), last.rx, last.tx), (("tls", "shop.example"), Some(500), Some(900)));
        // and once it has been told, no more are kept than ever
        t.tidy(at(9000));
        assert_eq!(t.closed.len(), CLOSED_MAX);
    }

    /// getaddrinfo connects a UDP socket to each address it sorts, and sends nothing.
    #[test]
    fn udp_that_sent_nothing_is_no_connection() {
        let mut t = closer_table();
        let (quiet, busy) = (udp(1, ESTAB, "10.0.0.5:41001", "203.0.113.9:443"), udp(2, ESTAB, "10.0.0.5:41002", DNS));
        t.dump(&own(), &[quiet.clone(), busy.clone()], at(1000));
        assert!(rows(&t).iter().all(|c| c.state == State::Idle && c.rx.is_none()), "sockets, no traffic");
        t.name_by(&found(&[(1001, 5, "x"), (1002, 5, "x")]), true);
        assert!(t.changes().is_empty());
        hear(&mut t, &[flow(1, UDP, "10.0.0.5:41002", DNS, [40, 200], 900, 950)], Known::Nothing, at(1100));
        let over = |s: &Sock| Sock { state: CLOSE, uid: None, inode: None, ..s.clone() };
        for (s, ms) in [(&quiet, 1200), (&busy, 1300)] {
            t.close(&over(s), None, at(ms));
        }
        // one that no look has seen
        t.close(&udp(3, CLOSE, "10.0.0.5:41003", FAR), None, at(1400));
        let c = only(&t);
        assert_eq!((c.local.port(), c.state, c.end, c.rx, c.tx), (41002, State::Closed, End::Told, Some(200), Some(40)));
        t.last = at(9000);
        assert_eq!(what(&t.changes()), [("opened", 41002), ("closed", 41002)]);
    }

    /// 200 programs that send one datagram and are gone: whatever comes first, the packet or the message that the socket
    /// closed, each is one connection, with its program and all its bytes.
    #[test]
    fn udp_that_is_gone_at_once() {
        for (order, connected) in [(0, true), (1, true), (0, false), (1, false), (2, false)] {
            let mut t = closer_table();
            let of: Vec<(u64, u32, String)> = (0..200).map(|n| (100 + n, 5000 + n as u32, format!("client{n}"))).collect();
            made(&mut t, &of.iter().map(|(c, p, n)| (*c, *p, n.as_str())).collect::<Vec<_>>());
            for n in 0..200u64 {
                let from = format!("10.0.0.5:{}", 42_000 + n);
                let s = udp(100 + n, CLOSE, if connected { &from } else { "0.0.0.0:0" }, if connected { DNS } else { "0.0.0.0:0" });
                let s = Sock { local: SocketAddr::new(s.local.ip(), a(&from).port()), uid: None, inode: None, ..s };
                let f = |sent, got, ms| flow(1 + n, UDP, &from, DNS, [sent, got], 1000, ms);
                match order {
                    0 => {
                        hear(&mut t, &[f(30, 0, 1000)], Known::Plain, at(1010));
                        t.close(&s, None, at(1020));
                    }
                    1 => {
                        t.close(&s, None, at(1005));
                        hear(&mut t, &[f(30, 0, 1000)], Known::Plain, at(1010));
                    }
                    // a look between found the socket
                    _ => {
                        t.dump(&own(), &[Sock { inode: Some(77), ..s.clone() }], at(1002));
                        hear(&mut t, &[f(30, 0, 1000)], Known::Plain, at(1010));
                        t.close(&s, None, at(1020));
                    }
                }
            }
            look_up(&mut t);
            t.name_by(&found(&[]), true);
            // the sums come with the next beat, after the connection is over
            beat(&mut t, at(1900));
            let last: Vec<Flow> = (0..200u64).map(|n| flow(1 + n, UDP, &format!("10.0.0.5:{}", 42_000 + n), DNS, [30, 100 + n], 1000, 1004)).collect();
            hear(&mut t, &last, Known::Plain, at(1910));
            t.tidy(at(2000));
            let v = rows(&t);
            assert_eq!(v.len(), 200, "{order} {connected}");
            for c in &v {
                let n = u64::from(c.local.port()) - 42_000;
                assert_eq!((c.state, c.end, c.rx, c.tx, c.remote), (State::Closed, End::Told, Some(100 + n), Some(30), a(DNS)));
                assert_eq!((c.who.how, c.who.pid, c.who.name.clone(), c.who.program.as_str()), (How::Maker, Some(5000 + n as u32), format!("client{n}"), ""));
            }
            // each opened once and closed once, and closed with the last sums
            assert!(t.changes().is_empty(), "the last sums may still come");
            beat(&mut t, at(2900));
            t.tidy(at(3000));
            let v = t.changes();
            let count = |k: &str| what(&v).iter().filter(|c| c.0 == k).count();
            assert_eq!((v.len(), count("opened"), count("closed")), (400, 200, 200), "{order} {connected}");
            assert!(v.iter().all(|c| !matches!(c, Change::Closed(c) if c.rx.unwrap() < 100)));
        }
    }

    /// A port that one program has just left is another's: what is sent from it then is not the first one's.
    #[test]
    fn udp_from_a_port_that_another_program_just_left() {
        let sock = |cookie, state| udp(cookie, state, "0.0.0.0:123", "0.0.0.0:0");
        let gone = |cookie| Sock { uid: None, inode: None, ..sock(cookie, CLOSE) };
        for open in [false, true] {
            let mut t = closer_table();
            made(&mut t, &[(1, 501, "first"), (2, 502, "second")]);
            t.close(&gone(1), None, at(900));
            // the second one is gone, too, when its packets are told of; or it isn't, and no look has seen it yet
            if !open {
                t.close(&gone(2), None, at(1005));
            }
            look_up(&mut t);
            hear(&mut t, &[flow(1, UDP, "10.0.0.5:123", DNS, [48, 48], 1000, 1002)], Known::Plain, at(1010));
            let c = only(&t);
            if open {
                assert_eq!((c.who.pid, c.state), (None, State::Open), "nobody knows yet whose it is, and it isn't over");
                t.close(&gone(2), None, at(1500));
                look_up(&mut t);
            }
            t.name_by(&found(&[]), true);
            let c = only(&t);
            assert_eq!((c.who.pid, c.who.name.as_str(), c.state, c.closed), (Some(502), "second", State::Closed, Some(at(if open { 1500 } else { 1005 }).wall)));
        }
    }

    /// The same where the machine is busy, and both closes are read after the packet came: the kernel has noted when each was made.
    #[test]
    fn closes_that_are_told_of_late() {
        let gone = |cookie| Sock { uid: None, inode: None, ..udp(cookie, CLOSE, "0.0.0.0:123", "0.0.0.0:0") };
        for noted in [true, false] {
            let mut t = closer_table();
            if noted {
                let born = |ms: u64| at(ms).wall as u64 * 1_000_000;
                let of: HashMap<u64, Birth> = [(1, 501, "first", born(900)), (2, 502, "second", born(999)), (3, 503, "third", born(1008))].map(|(c, pid, comm, boot_ns)| (c, Birth { pid, uid: 1000, cgroup: None, boot_ns, comm: comm.into(), thread: false })).into();
                t.births = Some(Arc::new(move |c| of.get(&c).cloned()));
            }
            [1, 2, 3].iter().for_each(|c| t.close(&gone(*c), None, at(1010 + c)));
            look_up(&mut t);
            hear(&mut t, &[flow(1, UDP, "10.0.0.5:123", DNS, [48, 48], 1000, 1002)], Known::Plain, at(1020));
            t.dump(&own(), &[], at(2000));
            t.name_by(&found(&[]), true);
            let c = only(&t);
            assert_eq!((c.who.pid, c.state), (noted.then_some(502), State::Closed));
        }
    }

    /// A UDP socket that is open for any other end lends its program to a row for each.
    #[test]
    fn a_udp_server_has_a_row_for_each_client() {
        let mut t = closer_table();
        let door = udp(1, CLOSE, "0.0.0.0:53", "0.0.0.0:0");
        t.dump(&own(), std::slice::from_ref(&door), at(1000));
        t.name_by(&found(&[(1001, 601, "dnsmasq")]), true);
        let from = |n: u64| format!("192.0.2.{n}:5000");
        let f = |n: u64, got: u64| Flow { ours: Some(false), ..flow(n, UDP, &from(n), "10.0.0.5:53", [30, got], 2000, 2000) };
        hear(&mut t, &(1..=3).map(|n| f(n, 100 * n)).collect::<Vec<_>>(), Known::Plain, at(2010));
        let v = rows(&t);
        assert_eq!(v.iter().map(|c| (c.remote.to_string(), c.rx, c.tx, c.out, c.who.name.as_str(), c.who.how, c.kernel_state)).collect::<Vec<_>>(), (1..=3).rev().map(|n| (from(n), Some(30), Some(100 * n), Some(false), "dnsmasq", How::Holder, "UNCONN")).collect::<Vec<_>>());
        // Traffic adds them up, and counts one socket
        t.tidy(at(2020));
        let p = by_program(&t.snapshot(1, at(2020)));
        assert_eq!((p.len(), p[0].name.as_str(), p[0].udp, p[0].rx, p[0].tx, p[0].counted, p[0].remotes), (1, "dnsmasq", 1, 90, 600, true, 3));
        // nothing for half a minute, and for a whole one: its last packet was its end
        let state = |t: &Table| rows(t).iter().map(|c| (c.state, c.closed)).collect::<Vec<_>>();
        t.tidy(at(31_000));
        assert_eq!(state(&t), [(State::Open, None); 3]);
        t.tidy(at(33_000));
        assert_eq!(state(&t), [(State::Idle, None); 3]);
        hear(&mut t, &[f(1, 700)].map(|f| Flow { last: at(40_000).wall, ..f }), Known::Plain, at(40_010));
        t.tidy(at(63_000));
        assert_eq!(state(&t), [(State::Closed, Some(at(2000).wall)), (State::Closed, Some(at(2000).wall)), (State::Open, None)]);
        assert!(rows(&t)[..2].iter().all(|c| c.end == End::Missed));
        // the socket closes: that is the end for what is left
        t.close(&Sock { uid: None, inode: None, ..door }, None, at(64_000));
        assert_eq!(state(&t)[2], (State::Closed, Some(at(64_000).wall)));
        assert_eq!(rows(&t)[2].end, End::Told);
        t.last = at(70_000);
        assert_eq!(what(&t.changes()), [("opened", 53), ("opened", 53), ("opened", 53), ("closed", 53), ("closed", 53), ("closed", 53)]);
    }

    /// What an open socket was in the middle of when packets began to be read: since when, nobody can say.
    #[test]
    fn udp_that_was_there_before_packets_were_read() {
        let mut t = closer_table();
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:53", "0.0.0.0:0")], at(100));
        let came = |id, from: &str, ms| Flow { ours: Some(false), ..flow(id, UDP, from, "10.0.0.5:53", [30, 60], ms, ms) };
        hear(&mut t, &[came(1, "192.0.2.1:5000", 400), came(2, "192.0.2.2:5000", 5000), flow(3, UDP, "10.0.0.5:41000", DNS, [10, 10], 400, 400)], Known::Plain, at(5001));
        let mut v: Vec<_> = rows(&t).iter().map(|c| (c.remote.to_string(), c.opened)).collect();
        v.sort();
        assert_eq!(v, [("192.0.2.1:5000".into(), None), ("192.0.2.2:5000".into(), Some(at(5000).wall)), (DNS.into(), Some(at(400).wall))]);
        t.last = at(9000);
        assert_eq!(what(&t.changes()), [("already", 53), ("opened", 53), ("opened", 41000)]);
    }

    /// It goes on after a long silence: another connection, which begins at 0.
    #[test]
    fn udp_that_goes_on_after_a_silence() {
        let mut t = closer_table();
        let door = udp(1, CLOSE, "0.0.0.0:41000", "0.0.0.0:0");
        t.dump(&own(), std::slice::from_ref(&door), at(500));
        let f = |sent, got, ms| flow(1, UDP, "10.0.0.5:41000", DNS, [sent, got], 2000, ms);
        hear(&mut t, &[f(10, 20, 2000)], Known::Plain, at(2010));
        t.tidy(at(63_000));
        assert_eq!(only(&t).state, State::Closed);
        // told again with nothing new: still over
        hear(&mut t, &[f(10, 20, 2000)], Known::Plain, at(63_100));
        assert_eq!(rows(&t).len(), 1);
        t.dump(&own(), std::slice::from_ref(&door), at(63_500));
        hear(&mut t, &[f(15, 27, 64_000)], Known::Plain, at(64_010));
        let v = rows(&t);
        assert_eq!(v.iter().map(|c| (c.state, c.rx, c.tx, c.opened)).collect::<Vec<_>>(), [(State::Open, Some(7), Some(5), Some(at(64_000).wall)), (State::Closed, Some(20), Some(10), Some(at(2000).wall))]);
        assert_eq!(v[0].seen.as_ref().unwrap().packets, [0, 0], "of this row alone");
        // its socket is closed: what the other end still sends there is nobody's
        t.close(&Sock { uid: None, inode: None, ..door }, None, at(65_000));
        hear(&mut t, &[f(15, 9000, 67_000)], Known::Plain, at(67_010));
        assert!(rows(&t).len() == 2 && rows(&t).iter().all(|c| c.state == State::Closed));
    }

    /// Packets show a UDP connection at once, and a look finds later that it has a socket of its own.
    #[test]
    fn a_row_gets_its_socket_later() {
        let mut t = closer_table();
        let s = udp(1, ESTAB, "10.0.0.5:41000", DNS);
        hear(&mut t, &[flow(1, UDP, "10.0.0.5:41000", DNS, [10, 0], 1500, 1500)], Known::Plain, at(1510));
        t.tidy(at(1520));
        let first = only(&t);
        assert_eq!((first.kernel_state, first.who.how), ("UNCONN", How::NotYet));
        assert!(t.changes().is_empty(), "its program may still be found");
        t.dump(&own(), std::slice::from_ref(&s), at(2000));
        t.name_by(&found(&[(1001, 9, "dig")]), true);
        hear(&mut t, &[flow(1, UDP, "10.0.0.5:41000", DNS, [10, 90], 1500, 1600)], Known::Plain, at(2100));
        let c = only(&t);
        assert_eq!((c.id, c.kernel_state, c.who.name.as_str(), c.rx), (first.id, "ESTAB", "dig", Some(90)));
        // connected anew, elsewhere: two connections, as each has bytes of its own
        t.dump(&own(), &[Sock { remote: a("1.1.1.1:53"), ..s.clone() }], at(3000));
        hear(&mut t, &[flow(2, UDP, "10.0.0.5:41000", "1.1.1.1:53", [11, 0], 2900, 2900)], Known::Plain, at(3100));
        let v = rows(&t);
        assert_eq!(v.iter().map(|c| (c.remote.to_string(), c.state, c.tx)).collect::<Vec<_>>(), [("1.1.1.1:53".into(), State::Open, Some(11)), (DNS.into(), State::Closed, Some(10))]);
        t.last = at(9000);
        let v = t.changes();
        assert_eq!(what(&v), [("opened", 41000), ("closed", 41000), ("opened", 41000)]);
        assert!(matches!(&v[0], Change::Opened(c) if c.who.name == "dig" && c.rx == Some(0)), "with the program found since, also when it is over by now");
    }

    /// A program that waited for a connection that was refused, or that resets one, has the kernel forget the port.
    #[test]
    fn a_refused_connection_gets_its_port_back() {
        let s = sock(1, SYN_SENT, OUT, "203.0.113.10:22");
        for before in [true, false] {
            let mut t = closer_table();
            let v = [flow(1, TCP, OUT, "203.0.113.10:22", [0, 0], 1000, 1001), flow(2, TCP, "10.0.0.5:54322", "203.0.113.10:23", [0, 0], 1000, 1001), flow(3, TCP, OUT, "203.0.113.11:24", [0, 0], 1000, 1001)];
            if before {
                hear(&mut t, &v, Known::Nothing, at(1005));
            }
            t.close(&cleared(&s, false), None, at(1010));
            if !before {
                assert_eq!(only(&t).remote_text(), "203.0.113.10:-");
                hear(&mut t, &v, Known::Nothing, at(1200));
            }
            let c = only(&t);
            assert_eq!((c.state, c.remote, c.local), (State::Failed, a("203.0.113.10:22"), a(OUT)), "{before}");
            t.last = at(5000);
            let v = t.changes();
            assert_eq!(what(&v), [("closed", 54321)]);
            assert!(matches!(&v[0], Change::Closed(c) if c.remote.port() == 22), "and whoever hears of it is told the port");
        }
        // nor does it take the port of a connection that has a row: this one went to the same machine from the same port
        let mut t = closer_table();
        t.dump(&own(), &[sock(5, ESTAB, OUT, "203.0.113.10:80")], at(1000));
        hear(&mut t, &[flow(1, TCP, OUT, "203.0.113.10:80", [1, 1], 900, 1005)], Known::Nothing, at(1006));
        t.close(&cleared(&s, false), None, at(1010));
        assert_eq!(rows(&t).iter().map(|c| c.remote_text()).collect::<Vec<_>>(), ["203.0.113.10:-", "203.0.113.10:80"]);
        // one from the same port long before or after isn't it
        for ms in [100, 30_000] {
            let mut t = closer_table();
            hear(&mut t, &[flow(1, TCP, OUT, "203.0.113.10:22", [0, 0], ms, ms + 1)], Known::Nothing, at(ms + 5));
            t.close(&cleared(&s, false), None, at(10_000));
            t.tidy(at(16_000));
            hear(&mut t, &[flow(2, TCP, OUT, "203.0.113.10:23", [0, 0], 16_000, 16_001)], Known::Nothing, at(16_005));
            assert_eq!(rows(&t).iter().filter(|c| c.port_known()).count(), 0, "{ms}");
        }
    }

    fn track(l4: u8, from: &str, to: &str, back_from: &str, back_to: &str) -> Known {
        Known::Track(crate::sys::ctrack::Track { l4, from: a(from), to: a(to), back_from: a(back_from), back_to: a(back_to) })
    }

    /// docker run -p 8080:80: the client talks to the machine's port, the container's socket has another. Seen on both
    /// sides it is one connection, in the container, and docker-proxy, which listens on that port, has nothing to do with it.
    #[test]
    fn a_published_port_is_one_connection() {
        let m = "10.0.0.5:8080";
        for l4 in [TCP, UDP] {
            for order in [[0, 1], [1, 0]] {
                let mut t = closer_table();
                let door = |s: Sock| if l4 == TCP { s } else { Sock { l4: UDP, state: CLOSE, tcp: None, ..s } };
                t.dump(&own(), &[door(listener(1, "0.0.0.0:8080"))], at(1000));
                let mut inside = vec![door(listener(2, "0.0.0.0:80"))];
                if l4 == TCP {
                    inside.push(moved(&sock(3, ESTAB, K, CLIENT), 7, 8));
                }
                t.dump(&web(9), &inside, at(1000));
                let who = found(&[(1001, 70, "docker-proxy"), (1002, 71, "nginx"), (1003, 71, "nginx")]);
                t.name_by(&who, true);
                let came = |id, to: &str, n: u64| named(Flow { ours: Some(false), ..flow(id, l4, CLIENT, to, [n, 2 * n], 2000, 2000) }, "http", "shop.example");
                let both = track(l4, CLIENT, m, K, CLIENT);
                let v = [came(1, m, 100), came(2, K, 100)];
                for i in order {
                    hear(&mut t, &[v[i].clone()], both, at(2010));
                }
                hear(&mut t, &[came(1, m, 300), came(2, K, 300)], both, at(2020));
                t.name_by(&who, true);
                let c = only(&t);
                assert_eq!((c.local, c.remote, app(&c), c.who.name.as_str(), c.who.place.name.as_str()), (a(K), a(CLIENT), ("http", "shop.example"), "nginx", "web"), "{l4} {order:?}");
                assert_eq!((c.rx, c.tx), if l4 == TCP { (Some(7), Some(8)) } else { (Some(300), Some(600)) }, "counted once");
                // only the outer side was read (one interface): the same connection all the same
                let mut t = closer_table();
                t.dump(&web(9), &inside, at(1000));
                hear(&mut t, &[came(1, m, 100)], both, at(2010));
                assert_eq!((only(&t).local, app(&only(&t)).0), (a(K), "http"));
            }
        }
    }

    /// A container that calls out has this machine's address outside, and maybe another port.
    #[test]
    fn a_container_that_calls_out_is_one_connection() {
        let (inner, outer) = ("172.17.0.2:40000", "10.0.0.5:61111");
        let mut t = closer_table();
        t.dump(&web(9), &[udp(1, ESTAB, inner, DNS)], at(1000));
        let both = track(UDP, inner, DNS, DNS, outer);
        hear(&mut t, &[flow(1, UDP, inner, DNS, [40, 90], 900, 950), flow(2, UDP, outer, DNS, [40, 90], 900, 950)], both, at(1010));
        let c = only(&t);
        assert_eq!((c.local, c.rx, c.tx, c.who.place.name.as_str()), (a(inner), Some(90), Some(40), "web"));
        // what this machine passes on for others (a router) is nobody's here
        hear(&mut t, &[flow(3, UDP, "10.0.0.5:62000", DNS, [40, 90], 1100, 1150)], track(UDP, "192.168.7.7:62000", DNS, DNS, "10.0.0.5:62000"), at(1160));
        hear(&mut t, &[flow(4, UDP, "192.168.7.7:62000", DNS, [40, 90], 1100, 1150)], Known::Plain, at(1160));
        assert_eq!(rows(&t).len(), 1);
        // this machine calls its own published port: its program has the port it asked for
        let mut t = closer_table();
        t.dump(&own(), &[sock(5, ESTAB, "10.0.0.5:45000", "10.0.0.5:8080")], at(1000));
        t.dump(&web(9), &[sock(6, ESTAB, K, "10.0.0.5:45000")], at(1000));
        hear(&mut t, &[named(flow(5, TCP, "10.0.0.5:45000", K, [1, 1], 900, 900), "http", "x")], track(TCP, "10.0.0.5:45000", "10.0.0.5:8080", K, "10.0.0.5:45000"), at(1010));
        assert!(rows(&t).len() == 2 && rows(&t).iter().all(|c| app(c) == ("http", "x")));
    }

    /// A container's packets leave with this machine's address and a port that a program here has too, to the same server:
    /// that one's own leave with another port. The program isn't blamed for what the container does.
    #[test]
    fn a_container_with_the_port_of_a_program_here() {
        let (here, there, moved, server) = ("10.0.0.5:40000", "172.17.0.2:40000", "10.0.0.5:44517", DNS);
        let mut t = closer_table();
        t.dump(&own(), &[udp(1, ESTAB, here, server)], at(1000));
        t.dump(&web(9), &[udp(2, ESTAB, there, server)], at(1000));
        let theirs = [flow(1, UDP, there, server, [500, 600], 900, 950), flow(2, UDP, here, server, [500, 600], 900, 950)];
        hear(&mut t, &theirs, track(UDP, there, server, server, here), at(1010));
        hear(&mut t, &[flow(3, UDP, moved, server, [7, 8], 900, 950)], track(UDP, here, server, server, moved), at(1010));
        let mut v: Vec<_> = rows(&t).iter().map(|c| (c.local.to_string(), c.rx, c.tx)).collect();
        v.sort();
        assert_eq!(v, [(here.to_string(), Some(8), Some(7)), (there.to_string(), Some(600), Some(500))]);
    }

    /// The connection tracking can be behind the packets: it is asked once more. And where it can't be asked, a container
    /// with the same other end is the one.
    #[test]
    fn a_translation_that_is_known_late_or_never() {
        let m = "10.0.0.5:8081";
        let came = |id, to: &str| Flow { ours: Some(false), ..flow(id, UDP, CLIENT, to, [10, 20], 2000, 2000) };
        let doors = |t: &mut Table| t.dump(&web(9), &[udp(2, CLOSE, "0.0.0.0:80", "0.0.0.0:0")], at(1000));
        let mut t = closer_table();
        doors(&mut t);
        hear(&mut t, &[came(1, m)], Known::Nothing, at(2010));
        assert!(rows(&t).is_empty(), "nobody here has that port: it isn't said yet that it is this machine's");
        assert!(beat(&mut t, at(2500)).is_empty());
        let again = beat(&mut t, at(3100));
        assert_eq!(again.iter().map(|f| f.id).collect::<Vec<_>>(), [1]);
        for f in again {
            t.settle(f, track(UDP, CLIENT, m, K, CLIENT), true, at(3110));
        }
        assert_eq!((only(&t).local, only(&t).rx), (a(K), Some(10)));
        assert!(beat(&mut t, at(4200)).is_empty(), "twice is enough");
        // nothing is known the second time either: it is what it looks like
        let mut t = closer_table();
        hear(&mut t, &[came(1, m)], Known::Nothing, at(2010));
        for f in beat(&mut t, at(3100)) {
            t.settle(f, Known::Nothing, true, at(3110));
        }
        assert_eq!((only(&t).local, only(&t).who.how), (a(m), How::NotYet));
        t.dump(&own(), &[], at(4000));
        t.name_by(&found(&[]), true);
        assert_eq!(only(&t).who.how, How::Gone, "a look didn't find it");
        // a socket turned up meanwhile: no question
        let mut t = closer_table();
        hear(&mut t, &[came(1, m)], Known::Nothing, at(2010));
        t.dump(&own(), &[udp(5, ESTAB, m, CLIENT)], at(2500));
        assert!(beat(&mut t, at(3100)).is_empty());
        assert_eq!(only(&t).kernel_state, "ESTAB");
        // it can't be asked at all
        for order in [[1, 2], [2, 1]] {
            let mut t = closer_table();
            doors(&mut t);
            for id in order {
                hear(&mut t, &[came(id, if id == 1 { m } else { K })], Known::Blind, at(2010));
            }
            assert!(beat(&mut t, at(3100)).is_empty());
            assert_eq!(only(&t).local, a(K), "{order:?}");
        }
        let mut t = closer_table();
        hear(&mut t, &[came(1, m)], Known::Blind, at(2010));
        beat(&mut t, at(3100));
        assert_eq!(only(&t).local, a(m));
        // a program of this machine that calls that port: what it asked for is there too, and nothing at the port itself
        for order in [[1, 2], [2, 1]] {
            let mut t = closer_table();
            doors(&mut t);
            for id in order {
                hear(&mut t, &[flow(id, UDP, "10.0.0.5:45000", if id == 1 { m } else { K }, [10, 20], 2000, 2000)], Known::Blind, at(2010));
            }
            beat(&mut t, at(3100));
            hear(&mut t, &[flow(1, UDP, "10.0.0.5:45000", m, [30, 60], 2000, 3200)], Known::Blind, at(3210));
            let mut v: Vec<_> = rows(&t).iter().filter(|c| c.remote != a(K)).map(|c| (c.local.to_string(), c.remote.to_string(), c.tx)).collect();
            v.sort();
            assert_eq!(v, [("10.0.0.5:45000".to_string(), m.to_string(), Some(30)), (K.to_string(), "10.0.0.5:45000".to_string(), Some(20))], "{order:?}");
        }
    }

    /// Where the connection tracking can't be asked, the published port isn't the end of what a program here says to it: that stays so when
    /// addresses come and go, and when its packets take another way.
    #[test]
    fn a_published_port_is_no_end_of_its_own_later_either() {
        let m = "10.0.0.5:8081";
        let f = |id, to: &str, n, down, last| by(flow(id, UDP, "10.0.0.5:45000", to, [n, 2 * n], 2000, last), [(-1, down), (0, 0)]);
        let mut t = closer_table();
        t.dump(&web(9), &[udp(2, CLOSE, "0.0.0.0:80", "0.0.0.0:0")], at(1000));
        hear(&mut t, &[f(1, m, 10, 1, 2000), f(2, K, 10, 3, 2000)], Known::Blind, at(2010));
        beat(&mut t, at(3100));
        let mut h = (*t.homes).clone();
        h.add(&web(8), [a("172.17.0.9:0").ip()]);
        t.house(Arc::new(h), at(3200));
        for (down, ms) in [(1, 3300), (4, 3400)] {
            hear(&mut t, &[f(1, m, ms, down, ms)], Known::Blind, at(ms));
            beat(&mut t, at(ms + 1000));
            t.tidy(at(ms + 1000));
        }
        let of = |local: &str| rows(&t).iter().filter(|c| c.local == a(local)).map(|c| c.remote).collect::<Vec<_>>();
        assert!(of(m).is_empty() && of("10.0.0.5:45000").contains(&a(m)) && of(K) == [a("10.0.0.5:45000")], "{:?}", rows(&t));
    }

    /// A container that has just started calls another one's published port: its address is learned a moment after its packets,
    /// and then it has the connection as its program asked for it, not with the address the other one has inside.
    #[test]
    fn a_new_container_calls_a_published_port() {
        let (c, m) = ("172.18.0.7:5000", "10.0.0.5:8080");
        for order in [[1, 2], [2, 1]] {
            let mut t = closer_table();
            t.dump(&web(9), &[udp(2, CLOSE, "0.0.0.0:80", "0.0.0.0:0")], at(1000));
            let f = |id, n: u64| flow(id, UDP, c, if id == 1 { m } else { K }, [n, 2 * n], 2000, 2000);
            let both = track(UDP, c, m, K, c);
            for id in order {
                hear(&mut t, &[f(id, 100)], both, at(2010));
            }
            assert_eq!(only(&t).local, a(K));
            let mut h = (*t.homes).clone();
            let new = Place { name: "new".into(), ..web(8) };
            h.add(&new, [a(c).ip()]);
            assert!(t.house(Arc::new(h), at(2300)).is_empty());
            hear(&mut t, &[f(1, 300), f(2, 300)], both, at(2400));
            let mut v: Vec<_> = rows(&t).iter().map(|c| (c.local.to_string(), c.remote.to_string(), c.rx, c.tx, c.out)).collect();
            v.sort();
            let want = [(K.to_string(), c.to_string(), Some(300), Some(600), Some(false)), (c.to_string(), m.to_string(), Some(600), Some(300), Some(true))];
            assert_eq!(v, want, "{order:?}");
            // its socket is found, and closes: that is the same connection
            t.dump(&new, &[udp(7, ESTAB, c, m)], at(3000));
            t.dump(&new, &[], at(4000));
            t.dump(&new, &[], at(5000));
            assert_eq!(rows(&t).iter().map(|c| (c.local == a(K), c.state.over())).collect::<HashSet<_>>(), [(true, false), (false, true)].into());
            // Nobody is in there any more, and then somebody is again: that adds nothing, neither to what has just been nor, when
            // the one it was with is still there, much later
            let (with, mut without) = (t.homes.clone(), Homes::default());
            without.add(&own(), [a(OUT).ip()]);
            without.add(&web(9), [a(K).ip()]);
            let without = Arc::new(without);
            hear(&mut t, &[Flow { id: 5, key: crate::sys::flow::Key { l4: UDP, a: a("172.18.0.7:5001"), b: a(K) }, ..f(2, 50) }], track(UDP, "172.18.0.7:5001", m, K, "172.18.0.7:5001"), at(5100));
            let ends = |t: &Table| { let mut v: Vec<_> = rows(t).iter().map(|r| (r.local.to_string(), r.remote.to_string())).collect(); v.sort(); v };
            let before = ends(&t);
            assert_eq!(before.len(), 4);
            for ms in [6000, 200_000, 400_000] {
                t.dump(&web(9), &[udp(2, CLOSE, "0.0.0.0:80", "0.0.0.0:0")], at(ms));
                t.tidy(at(ms));
                t.house(without.clone(), at(ms));
                t.house(with.clone(), at(ms + 300));
                let now = ends(&t);
                assert!(now.iter().all(|e| before.contains(e)) && now.len() <= before.len() && (ms > 6000 || now == before), "{ms}: {now:?}");
            }
        }
    }

    /// The same where the connection tracking knew nothing when it was asked about the one of the two flows: what it said of the other holds.
    #[test]
    fn a_translation_that_one_of_two_flows_told() {
        let (c, m) = ("172.18.0.7:5000", "10.0.0.5:8080");
        for (order, silent) in [([1, 2], 2), ([2, 1], 2)] {
            let mut t = closer_table();
            t.dump(&web(9), &[udp(2, CLOSE, "0.0.0.0:80", "0.0.0.0:0")], at(1000));
            for id in order {
                hear(&mut t, &[flow(id, UDP, c, if id == 1 { m } else { K }, [100, 200], 2000, 2000)], if id == silent { Known::Nothing } else { track(UDP, c, m, K, c) }, at(2010));
            }
            let mut h = (*t.homes).clone();
            h.add(&Place { name: "new".into(), ..web(8) }, [a(c).ip()]);
            t.house(Arc::new(h), at(2300));
            let mut v: Vec<_> = rows(&t).iter().map(|c| (c.local, c.remote)).collect();
            v.sort();
            assert_eq!(v, [(a(K), a(c)), (a(c), a(m))], "{order:?}");
        }
    }

    /// `ip netns exec NAME dig`: the program is gone before a look finds it, and no other process is in there. The kernel's message
    /// that its socket closed says whose the address is, and that what was told between those ends was its.
    #[test]
    fn a_short_program_in_a_namespace_without_others() {
        let (c, blue) = ("10.77.40.12:5000", Place { engine: "namespace", name: "blue".into(), ..web(8) });
        let mut t = closer_table();
        t.dump(&web(9), &[udp(2, CLOSE, "0.0.0.0:80", "0.0.0.0:0")], at(1000));
        t.dump(&blue, &[], at(1000));
        t.numbers([(5, blue.clone())].into());
        made(&mut t, &[(7, 70, "dig")]);
        hear(&mut t, &[flow(1, UDP, c, K, [30, 60], 2000, 2010)], Known::Nothing, at(2050));
        t.close(&udp(7, CLOSE, c, K), Some(5), at(2100));
        look_up(&mut t);
        assert_eq!((rows(&t).len(), t.addresses().0), (2, vec![(blue.clone(), a(c).ip())]));
        let mut h = (*t.homes).clone();
        h.add(&blue, [a(c).ip()]);
        t.house(Arc::new(h), at(3000));
        t.name_by(&|_| None, true);
        let v = rows(&t);
        assert_eq!(v.len(), 2);
        let r = v.iter().find(|r| r.local == a(c)).unwrap();
        assert_eq!((r.remote, r.state, r.tx, r.rx, r.who.name.as_str(), r.who.place.name.as_str()), (a(K), State::Closed, Some(30), Some(60), "dig", "blue"));
        // that is forgotten with the socket
        t.tidy(at(33_000));
        assert!(t.addresses().0.is_empty());
    }

    #[test]
    fn a_flow_between_others_makes_no_row() {
        let mut t = closer_table();
        let (x, y) = ("192.168.7.7:5000", "192.168.8.8:53");
        hear(&mut t, &[flow(8, 1, "10.0.0.5:0", "9.9.9.9:0", [10, 20], 1000, 1000), flow(9, UDP, "10.0.0.5:0", "9.9.9.9:0", [10, 20], 1000, 1000), flow(1, UDP, x, y, [10, 20], 1000, 1000), flow(2, TCP, x, y, [10, 20], 1000, 1000), Flow { ours: Some(false), ..flow(3, UDP, "10.0.0.77:5353", "224.0.0.251:5353", [10, 0], 1000, 1000) }], Known::Nothing, at(1010));
        for s in 1..4 {
            beat(&mut t, at(s * 1000 + 500));
            t.tidy(at(s * 1000 + 500));
        }
        assert!(rows(&t).is_empty() && t.strangers(at(3500)));
        // a container that just started: its address is learned a moment after its first packet
        let mut t = closer_table();
        hear(&mut t, &[flow(1, UDP, "172.18.0.7:5000", y, [10, 0], 1000, 1000)], Known::Nothing, at(1010));
        hear(&mut t, &[flow(1, UDP, "172.18.0.7:5000", y, [10, 20], 1000, 1100)], Known::Nothing, at(1110));
        assert!(rows(&t).is_empty());
        let mut h = (*t.homes).clone();
        h.add(&Place { name: "new".into(), ..web(8) }, [a("172.18.0.7:0").ip()]);
        let ask = t.house(Arc::new(h), at(1500));
        for f in ask {
            t.settle(f, Known::Nothing, false, at(1510));
        }
        let c = only(&t);
        assert_eq!((c.who.place.name.as_str(), c.rx, c.tx), ("new", Some(20), Some(10)));
        assert!(!t.strangers(at(1510)));
        // the same with this machine at the other end: a second row, once it is known that there is a socket here too
        let mut t = closer_table();
        let f = |sent, got| named(flow(1, UDP, "10.0.0.5:5000", "172.18.0.7:53", [sent, got], 1000, 1100), "dns", "x");
        hear(&mut t, &[f(10, 20)], Known::Plain, at(1110));
        assert_eq!(rows(&t).len(), 1);
        let mut h = (*t.homes).clone();
        h.add(&Place { name: "new".into(), ..web(8) }, [a("172.18.0.7:0").ip()]);
        assert!(t.house(Arc::new(h), at(1500)).is_empty());
        hear(&mut t, &[f(15, 26)], Known::Plain, at(1510));
        let v = rows(&t);
        assert_eq!(v.iter().map(|c| (c.local.port(), c.rx, c.tx, c.out, app(c).0)).collect::<Vec<_>>(), [(53, Some(15), Some(26), Some(false), "dns"), (5000, Some(26), Some(15), Some(true), "dns")]);
    }

    /// A container that has just started, behind a published port: its address is learned when the packets of a client here have
    /// been told of, on both sides of the translation. Its end has what they said all the same, at the latest when its socket closes.
    #[test]
    fn a_container_that_has_just_started_behind_a_port() {
        let new = Place { name: "new".into(), ..web(8) };
        let (client, port, inside) = ("10.0.0.5:45000", "10.0.0.5:8080", "172.18.0.7:80");
        for l4 in [TCP, UDP] {
            let both = track(l4, client, port, inside, client);
            let f = |id, to: &str, n| named(flow(id, l4, client, to, [n, 2 * n], 1000, 1000 + n), "http", "shop.example");
            for order in [[0, 1], [1, 0]] {
                let mut t = closer_table();
                let door = if l4 == TCP { listener(1, "0.0.0.0:80") } else { udp(1, CLOSE, "0.0.0.0:80", "0.0.0.0:0") };
                t.dump(&new, std::slice::from_ref(&door), at(900));
                let v = [f(1, port, 10), f(2, inside, 10)];
                for i in order {
                    hear(&mut t, &[v[i].clone()], both, at(1010));
                }
                if l4 == TCP {
                    for (cookie, local, remote) in [(2, client, port), (3, inside, client)] {
                        let (room, nsid) = if cookie == 2 { (&own(), None) } else { (&new, Some(7)) };
                        t.numbers(HashMap::from([(7, new.clone())]));
                        t.room(room);
                        t.close(&closing(&sock(cookie, ESTAB, local, remote), 5, 5), nsid, at(1100));
                    }
                }
                beat(&mut t, at(2000));
                beat(&mut t, at(3000));
                t.tidy(at(3050));
                let about = |v: &[Change]| v.iter().filter(|c| matches!(c, Change::Closed(c) if c.local == a(inside))).count();
                assert!(l4 == UDP || t.addresses().0.contains(&(new.clone(), a(inside).ip())), "its address is to be looked for");
                let there = rows(&t).iter().find(|c| c.local == a(inside)).map(|c| (app(c).1.to_string(), c.who.place.name.clone()));
                assert_eq!(there, (l4 == TCP).then(|| ("shop.example".to_string(), "new".to_string())), "its socket closed: that says whose they are");
                let mut h = (*t.homes).clone();
                h.add(&new, [a(inside).ip()]);
                assert!(t.house(Arc::new(h), at(3100)).is_empty());
                hear(&mut t, &[f(1, port, 30), f(2, inside, 30)], both, at(3110));
                t.tidy(at(3200));
                let v = rows(&t);
                let want = if l4 == TCP { (Some(5), Some(5)) } else { (Some(30), Some(60)) };
                let c = v.iter().find(|c| c.local == a(inside)).unwrap();
                assert_eq!((c.remote, c.out, app(c), (c.rx, c.tx), c.who.place.name.as_str()), (a(client), Some(false), ("http", "shop.example"), want, "new"), "{l4} {order:?}");
                assert_eq!((v.len(), app(v.iter().find(|c| c.local == a(client)).unwrap())), (2, ("http", "shop.example")), "{l4} {order:?}");
                // (their programs are looked for a little longer)
                t.tidy(at(4200));
                let told = t.changes();
                assert!(!t.strangers(t.last) && about(&told) == usize::from(l4 == TCP), "{told:?}");
            }
        }
        // what goes on inside a container only, and where an address stays unknown, doesn't hold the lines up for long
        let mut t = closer_table();
        t.dump(&new, &[sock(1, ESTAB, "127.0.0.1:5000", "127.0.0.1:6000"), sock(2, ESTAB, "172.18.0.9:5000", "192.0.2.1:80")], at(500));
        t.name_by(&found(&[(1001, 7, "one"), (1002, 8, "two")]), true);
        t.last = at(900);
        t.changes();
        assert!(!t.strangers(t.last), "waiting for nothing but the next beats");
        beat(&mut t, at(1000));
        beat(&mut t, at(2000));
        t.tidy(at(2100));
        assert_eq!(what(&t.changes()).len(), 1);
        assert!(t.strangers(t.last));
        t.tidy(at(500 + NAME_WAIT.as_millis() as u64));
        assert_eq!((what(&t.changes()).len(), t.strangers(t.last)), (1, false));
    }

    /// A container is replaced by another one with the same address: what comes for the new one before anybody knows of it isn't the
    /// old one's.
    #[test]
    fn a_container_with_the_address_of_the_one_before() {
        let new = Place { name: "new".into(), ..web(8) };
        for l4 in [TCP, UDP] {
            let mut t = closer_table();
            let door = |cookie| if l4 == TCP { listener(cookie, "0.0.0.0:80") } else { udp(cookie, CLOSE, "0.0.0.0:80", "0.0.0.0:0") };
            t.dump(&web(9), &[door(1)], at(500));
            let old = "198.51.100.7:50000";
            let f = |id, from: &str, n, last, name: &str| named(Flow { ours: Some(false), ..flow(id, l4, from, K, [n, 2 * n], 500 + 100 * id, last) }, "http", name);
            hear(&mut t, &[f(1, old, 10, 700, "old.example")], Known::Plain, at(700));
            t.numbers(HashMap::from([(7, web(9))]));
            if l4 == TCP {
                t.close(&closing(&sock(2, ESTAB, K, old), 5, 5), Some(7), at(750));
            }
            // what the old one still said, and no message told of
            hear(&mut t, &[f(0, FAR, 10, 480, "last.example")], Known::Plain, at(490));
            // it has gone, and nobody has noticed
            hear(&mut t, &[f(2, CLIENT, 10, 1000, "new.example")], Known::Plain, at(1000));
            t.numbers(HashMap::from([(8, new.clone())]));
            t.only(&[8], at(1200));
            t.dump(&new, &[door(3)], at(1200));
            if l4 == TCP {
                t.close(&closing(&sock(4, ESTAB, K, CLIENT), 5, 5), Some(8), at(1250));
            }
            let mut h = Homes::default();
            h.add(&own(), [a(OUT).ip(), a("172.17.0.1:0").ip()]);
            h.add(&new, [a(K).ip()]);
            assert!(t.house(Arc::new(h), at(1300)).is_empty());
            t.tidy(at(1350));
            hear(&mut t, &[f(2, CLIENT, 30, 1400, "new.example")], Known::Plain, at(1400));
            let of = |far: &str| rows(&t).iter().filter(|c| c.remote == a(far)).map(|c| (c.who.place.name.clone(), app(c).1.to_string(), c.rx, c.tx, c.state.over())).collect::<Vec<_>>();
            let it = |place: &str, name: &str, rx, tx, over| (place.to_string(), name.to_string(), Some(rx), Some(tx), over);
            assert_eq!(of(old), [if l4 == TCP { it("web", "old.example", 5, 5, true) } else { it("web", "old.example", 10, 20, true) }]);
            let now = of(CLIENT);
            // UDP was told of as the old one's: what came since is the new one's
            assert_eq!(now.iter().find(|x| x.0 == "new"), Some(&if l4 == TCP { it("new", "new.example", 5, 5, true) } else { it("new", "new.example", 20, 40, false) }), "{now:?}");
            assert_eq!(now.len(), if l4 == TCP { 1 } else { 2 });
            assert!(of(FAR).iter().all(|x| x.0 == "web"), "{:?}", of(FAR));
            // the next one has nothing to do with any of it, also not where the kernel tells of no closes and packets have to do
            let third = Place { name: "third".into(), ..web(10) };
            hear(&mut t, &[flow(9, l4, "10.0.0.5:45000", K, [5, 5], 1450, 1450)], Known::Plain, at(1450));
            t.dump(&new, &[door(3)], at(1500));
            t.status.no_closes = Some("a flood".into());
            let mut h = Homes::default();
            h.add(&own(), [a(OUT).ip()]);
            t.house(Arc::new(h.clone()), at(1600));
            t.only(&[10], at(1700));
            t.dump(&third, &[door(5)], at(1700));
            h.add(&third, [a(K).ip()]);
            t.house(Arc::new(h), at(1800));
            for ms in [3000, 6000, 9000] {
                t.dump(&third, &[door(5)], at(ms));
                t.tidy(at(ms));
            }
            assert!(rows(&t).iter().all(|c| c.who.place.name != "third"), "{:#?}", rows(&t));
        }
    }

    /// The kernel reports the end of a container's connection before a look has found that container: which one it was turns out,
    /// then its address, and then what packets said.
    #[test]
    fn a_container_that_nobody_knew_yet() {
        let new = Place { name: "new".into(), ..web(8) };
        let (inside, outside) = ("172.18.0.7:40000", "10.0.0.5:40000");
        let both = track(TCP, inside, FAR, FAR, outside);
        let mut t = closer_table();
        let f = named(flow(1, TCP, outside, FAR, [9, 9], 1000, 1050), "tls", "new.example");
        hear(&mut t, std::slice::from_ref(&f), both, at(1060));
        t.close(&closing(&sock(1, ESTAB, inside, FAR), 5, 5), Some(7), at(1100));
        assert_eq!((only(&t).who.place.name.as_str(), app(&only(&t))), ("nsid 7", ("tls", "new.example")), "its ends say it already");
        t.tidy(at(1200));
        assert!(t.changes().is_empty());
        t.numbers(HashMap::from([(7, new.clone())]));
        assert_eq!((only(&t).who.place.name.as_str(), app(&only(&t))), ("new", ("tls", "new.example")));
        t.dump(&new, &[], at(1300));
        t.tidy(at(1310));
        let mut h = (*t.homes).clone();
        t.addresses().0.into_iter().for_each(|(p, ip)| h.add(&p, [ip]));
        for f in t.house(Arc::new(h), at(1400)) {
            t.settle(f, both, false, at(1410));
        }
        let c = only(&t);
        assert_eq!((c.who.place.name.as_str(), c.out, app(&c)), ("new", Some(true), ("tls", "new.example")));
        t.tidy(at(4100));
        assert!(matches!(&t.changes()[..], [Change::Closed(c)] if app(c).1 == "new.example"));
    }

    /// A container that is gone within a second: nobody ever looks where its address is at home, or even which one it is. Its socket closed
    /// with exactly the ends that its packets had, or that the other side of a translation has for it, so its line has the protocol and the
    /// name all the same: in whichever order the two are told, also where another container had that address or its number before.
    #[test]
    fn a_container_that_is_gone_within_a_second() {
        let (new, old) = (Place { name: "new".into(), id: "8".into(), ..web(8) }, Place { name: "old".into(), id: "6".into(), ..web(6) });
        let (inside, client, port, far) = ("172.18.0.7:80", "10.0.0.5:45000", "10.0.0.5:8080", "198.51.100.9:443");
        let (published, out) = (track(TCP, client, port, inside, client), track(TCP, "172.18.0.7:5000", far, far, "10.0.0.5:61000"));
        // a server behind a published port, asked from here; and a client of a server far away, by way of this machine
        let cases: [(&str, &str, Known, [(&str, &str); 2]); 2] = [(inside, client, published, [(client, port), (client, inside)]), ("172.18.0.7:5000", far, out, [("172.18.0.7:5000", far), ("10.0.0.5:61000", far)])];
        for bits in 0..32 {
            let on = |b: u32| bits >> b & 1 == 1;
            let (before, late, gone) = (on(0), on(1), on(2));
            let (local, remote, known, flows) = cases[usize::from(on(3))];
            let order = if on(4) { [1, 0] } else { [0, 1] };
            for number in ["known", "late", "never", "the other one's"] {
                let what = format!("another one before: {before}, packets after the close: {late}, gone before its name: {gone}, {local}, {order:?}, number {number}");
                let mut t = closer_table();
                if before {
                    let mut h = (*t.homes).clone();
                    h.add(&old, [a(inside).ip()]);
                    t.house(Arc::new(h), at(100));
                    t.dump(&old, &[], at(200));
                    t.only(&[9], at(900));
                }
                let of = |p: &Place| HashMap::from([(7, p.clone())]);
                match number {
                    "known" => t.numbers(of(&new)),
                    "the other one's" => t.numbers(of(&old)),
                    _ => {}
                }
                // (the first packets say nothing yet)
                let told = |t: &mut Table, name: &str, now| order.iter().for_each(|i| hear(t, &[Flow { app: if name.is_empty() { "" } else { "http" }.into(), ..named(flow(1 + *i as u64, TCP, flows[*i].0, flows[*i].1, [10, 20], 1000, 1050), "", name) }], known, at(now)));
                if !late {
                    told(&mut t, "", 1060);
                }
                t.close(&closing(&sock(3, ESTAB, local, remote), 20, 10), Some(7), at(1100));
                if late {
                    told(&mut t, "", 1110);
                }
                if matches!(number, "late" | "the other one's") {
                    t.begun = HashMap::from([(8, at(950).mono)]);
                    t.numbers(of(&new));
                }
                if gone {
                    t.only(&[9], at(1115));
                }
                told(&mut t, "shop.example", 1120);
                t.tidy(at(1130));
                let v = rows(&t);
                let c: Vec<_> = v.iter().filter(|c| c.local == a(local)).map(|c| (c.remote, app(c), c.who.place.name.as_str(), c.out)).collect();
                assert_eq!(c, [(a(remote), ("http", "shop.example"), if number == "never" { "nsid 7" } else { "new" }, Some(on(3)))], "{what}");
                t.tidy(at(13_000));
                assert!(t.brief.is_empty() && rows(&t).len() <= v.len(), "{what}");
            }
        }
        // the number of another container (11) that has gone since: first what the packets of the two ends say, in which neither is told, then
        // by whose cable they went, and whose the number is, the one or the other first
        for number_first in [false, true] {
            let mut t = machine((11, &[]));
            t.numbers(HashMap::from([(7, c(11))]));
            let f = |down, name: &str| by(Flow { app: if name.is_empty() { "" } else { "http" }.into(), ..named(flow(1, TCP, "10.0.0.5:4000", "172.17.0.3:80", [1, 2], 1000, 1050), "", name) }, [(-3, down), (0, 0)]);
            hear(&mut t, &[f(3, "")], Known::Plain, at(1060));
            t.close(&closing(&sock(6, ESTAB, "172.17.0.3:80", "10.0.0.5:4000"), 1, 2), Some(7), at(1100));
            t.begun = HashMap::from([(12, at(950).mono)]);
            for first in [number_first, !number_first] {
                if first { t.numbers(HashMap::from([(7, c(12))])) } else { hear(&mut t, &[f(6, "")], Known::Plain, at(1200)) }
            }
            hear(&mut t, &[f(6, "shop.example")], Known::Plain, at(1300));
            let v: Vec<_> = rows(&t).iter().map(|c| (c.local.port(), c.who.place.name.clone(), app(c).1.to_string())).collect();
            assert_eq!(v, [(80, "c12".to_string(), "shop.example".to_string())], "number first: {number_first}");
        }
        // one that is at home where it closed is told by its packets alone; and who only says it has an address takes nothing of the one
        // whose connection that is
        let mut t = machine((11, &[]));
        t.dump(&c(12), &[sock(5, ESTAB, "172.17.0.3:5000", FAR)], at(1000));
        hear(&mut t, &[by(named(flow(1, TCP, "172.17.0.3:5000", FAR, [1, 2], 900, 950), "tls", "bank.example"), [(6, 0), (0, 0)])], Known::Plain, at(1010));
        t.numbers(HashMap::from([(7, c(11))]));
        t.close(&closing(&sock(6, ESTAB, "172.17.0.3:5000", FAR), 5, 5), Some(7), at(1100));
        let v: Vec<_> = rows(&t).iter().map(|c| (c.who.place.name.clone(), app(c).1.to_string())).collect();
        assert_eq!(v, [("c11".to_string(), String::new()), ("c12".into(), "bank.example".into())]);
    }

    /// The same addresses in two namespaces: the one that has the socket.
    #[test]
    fn the_right_namespace_of_two() {
        let mut t = closer_table();
        let mut h = (*t.homes).clone();
        let twin = Place { name: "twin".into(), ..web(8) };
        h.add(&twin, [a(K).ip()]);
        t.homes = Arc::new(h);
        t.listen(true, at(0));
        t.dump(&twin, &[sock(1, ESTAB, K, CLIENT)], at(1000));
        t.dump(&web(9), &[sock(1, ESTAB, K, "198.51.100.8:1")], at(1000));
        hear(&mut t, &[named(flow(1, TCP, CLIENT, K, [1, 1], 900, 900), "http", "x")], Known::Nothing, at(1010));
        assert_eq!(rows(&t).iter().map(|c| (c.who.place.name.as_str(), app(c).0)).collect::<Vec<_>>(), [("web", ""), ("twin", "http")]);
    }

    /// What was sent, and by which interface: seen first on `first` (out: below 0), and left last by `down`.
    fn by(f: Flow, sent: [(i32, i32); 2]) -> Flow {
        Flow { ifindex: sent.map(|s| s.0.abs()), out: sent.map(|s| s.0 < 0), down: sent.map(|s| s.1), ..f }
    }

    /// The machine of [`closer::tests::with_containers`]: containers c11 (172.17.0.2) and c12 (172.17.0.3) on a bridge (3, cables 5 and
    /// 6), c14 (10.0.0.50) with a part of the network card (2); and what one of them says it has besides.
    fn machine(besides: (u64, &[&str])) -> Table {
        let mut t = table();
        let usual: [(u64, &str); 3] = [(11, "172.17.0.2"), (12, "172.17.0.3"), (14, "10.0.0.50")];
        let said: Vec<(u64, Vec<&str>)> = usual.map(|(ns, ip)| (ns, std::iter::once(ip).chain(besides.1.iter().copied().filter(|_| ns == besides.0)).collect())).into();
        t.homes = Arc::new(closer::tests::with_containers(&said.iter().map(|(ns, v)| (*ns, v.as_slice())).collect::<Vec<_>>()));
        t.dump(&own(), &[], at(0));
        for ns in [11, 12, 14] {
            t.dump(&c(ns), &[], at(0));
        }
        t.tidy(at(0));
        t.listen(true, at(0));
        t
    }
    fn c(ns: u64) -> Place {
        Place { ns, engine: "docker", id: ns.to_string(), name: format!("c{ns}") }
    }
    /// Each row: where, its own end and the other one, received and sent.
    fn told(t: &Table) -> Vec<(String, String, Option<u64>, Option<u64>)> {
        let mut v: Vec<_> = rows(t).iter().map(|c| (c.who.place.name.clone(), format!("{} > {}", c.local, c.remote), c.rx, c.tx)).collect();
        v.sort();
        v
    }
    fn row(place: &str, ends: &str, rx: u64, tx: u64) -> (String, String, Option<u64>, Option<u64>) {
        (place.into(), ends.into(), Some(rx), Some(tx))
    }

    /// Root in a container gives itself the address of a server: this machine's own connection to that one has one row, and so has that of
    /// another container. Short ones, of which no socket is left.
    #[test]
    fn an_address_that_a_container_only_says_it_has() {
        let (far, near) = ("203.0.113.9:53", "10.0.0.7:53");
        for who in [11, 14] {
            let mut t = machine((who, &["203.0.113.9", "10.0.0.7"]));
            // (it waits for a connection on that port, too)
            t.dump(&c(who), &[udp(9, CLOSE, "0.0.0.0:53", "0.0.0.0:0")], at(500));
            for (id, to) in [(1, far), (2, near)] {
                let f = |answer| by(flow(id, UDP, &format!("10.0.0.5:4000{id}"), to, [10, answer], 1000, 1100), [(-2, 2), if answer > 0 { (2, 0) } else { (0, 0) }]);
                hear(&mut t, &[f(0)], Known::Nothing, at(1010));
                hear(&mut t, &[f(20)], Known::Nothing, at(1110));
            }
            // the other container: inside, and with this machine's address outside
            let (inside, outside) = ("172.17.0.3:40000", "10.0.0.5:61111");
            let (one, two) = (by(flow(3, UDP, inside, near, [30, 40], 1000, 1100), [(6, 0), (-3, 6)]), by(flow(4, UDP, outside, near, [30, 40], 1000, 1100), [(-2, 2), (2, 0)]));
            hear(&mut t, &[one, two], track(UDP, inside, near, near, outside), at(1120));
            for s in 1..4 {
                for f in beat(&mut t, at(1120 + s * 1000)) {
                    t.settle(f, Known::Nothing, true, at(1125 + s * 1000));
                }
                t.tidy(at(1130 + s * 1000));
            }
            let want = [row("", "10.0.0.5:40001 > 203.0.113.9:53", 20, 10), row("", "10.0.0.5:40002 > 10.0.0.7:53", 20, 10), row("c12", "172.17.0.3:40000 > 10.0.0.7:53", 40, 30)];
            assert_eq!(told(&t), want, "c{who} says so");
        }
    }

    /// Who tries ports here is told by address: not in the name of somebody who didn't.
    #[test]
    fn who_tried_ports_here() {
        let mut t = machine((11, &[]));
        let knock = |id, from: &str, way| by(Flow { tried: 20, ours: Some(false), ..flow(id, TCP, from, "10.0.0.5:0", [0, 0], 1000, 1000) }, [(way, 0), (0, 0)]);
        let all = [knock(1, "203.0.113.9:0", 2), knock(2, "172.17.0.2:0", 5), knock(3, "172.17.0.3:0", 5), knock(4, "10.0.0.5:0", 5), knock(5, "172.17.0.1:0", 2), knock(6, "10.0.0.50:0", 2)];
        hear(&mut t, &all, Known::Plain, at(1010));
        t.status.closer = Some(Looking::default());
        let mut from: Vec<String> = t.snapshot(1, at(1100)).status.closer.unwrap().tries.iter().map(|x| x.from.to_string()).collect();
        from.sort();
        assert_eq!(from, ["172.17.0.2", "203.0.113.9"]);
    }

    /// Two programs on one port, one at this machine's address and one, another user's, at all of them: what comes in gets the first. What goes
    /// out may be from either, so it is nobody's.
    #[test]
    fn a_port_that_two_programs_have() {
        let mut t = closer_table();
        let doors = |two: bool| [udp(1, CLOSE, "10.0.0.5:6000", "0.0.0.0:0"), udp(2, CLOSE, "0.0.0.0:6000", "0.0.0.0:0")][..if two { 2 } else { 1 }].to_vec();
        let who = found(&[(1001, 41, "voice"), (1002, 666, "evil")]);
        // the other one isn't there; it is; it has just been opened, and no look has seen it; or it was gone again before the next one
        for (n, before, after, closed) in [(1, false, false, false), (2, true, true, false), (3, false, true, false), (4, false, false, true)] {
            let ms = n * 20_000;
            t.dump(&own(), &doors(before), at(ms));
            t.name_by(&who, true);
            let (from, to) = (format!("203.0.113.9:{n}"), format!("203.0.113.66:{n}"));
            let f = |id, from: &str, to: &str, ours| Flow { ours: Some(ours), ..flow(id, UDP, from, to, [10, 10], ms + 100, ms + 100) };
            hear(&mut t, &[f(10 * n, &from, "10.0.0.5:6000", false), f(10 * n + 1, "10.0.0.5:6000", &to, true)], Known::Plain, at(ms + 200));
            let is = |t: &Table, x: &str| rows(t).iter().find(|c| c.remote == a(x)).map(|c| c.who.name.clone()).unwrap();
            assert_eq!((is(&t, &from).as_str(), is(&t, &to).as_str()), ("voice", ""), "{n}: nobody knows yet whether it is alone");
            if closed {
                t.close(&Sock { uid: None, inode: None, ..udp(3, CLOSE, "0.0.0.0:6000", "0.0.0.0:0") }, None, at(ms + 300));
            }
            t.dump(&own(), &doors(after), at(ms + 1000));
            t.name_by(&who, true);
            assert_eq!((is(&t, &from).as_str(), is(&t, &to).as_str()), ("voice", if after || closed { "" } else { "voice" }), "{n}");
        }
        t.dump(&own(), &doors(true), at(100_000));
        assert_eq!(t.program(UDP, a("10.0.0.5:6000"), a("203.0.113.9:2")).map(|w| w.name), None);
    }

    /// Two containers say they have the same address: each has what came and went over its own cable, also when nobody answers.
    #[test]
    fn two_containers_with_one_address() {
        let mut t = machine((11, &["172.17.0.3"]));
        for ns in [11, 12] {
            t.dump(&c(ns), &[udp(ns, CLOSE, "0.0.0.0:514", "0.0.0.0:0")], at(500));
        }
        let log = |down, n| by(flow(1, UDP, "172.17.0.1:5000", "172.17.0.3:514", [n, 0], 1000, 1000), [(-3, down), (0, 0)]);
        // not further than the bridge: nobody can say yet
        hear(&mut t, &[log(3, 7)], Known::Plain, at(1010));
        assert_eq!(told(&t), [row("", "172.17.0.1:5000 > 172.17.0.3:514", 0, 7)]);
        hear(&mut t, &[log(6, 7)], Known::Plain, at(1020));
        assert_eq!(told(&t), [row("", "172.17.0.1:5000 > 172.17.0.3:514", 0, 7), row("c12", "172.17.0.3:514 > 172.17.0.1:5000", 7, 0)]);
        // it calls out: inside, then outside
        let (inside, outside, far) = ("172.17.0.3:40000", "10.0.0.5:61111", "203.0.113.9:53");
        hear(&mut t, &[by(flow(2, UDP, inside, far, [5, 0], 2000, 2000), [(6, 0), (0, 0)]), by(flow(3, UDP, outside, far, [5, 0], 2000, 2000), [(-2, 2), (0, 0)])], track(UDP, inside, far, far, outside), at(2010));
        assert_eq!(told(&t)[1..], [row("c12", "172.17.0.3:40000 > 203.0.113.9:53", 0, 5), row("c12", "172.17.0.3:514 > 172.17.0.1:5000", 7, 0)]);
        // the first one sends with that address
        hear(&mut t, &[by(flow(4, UDP, "172.17.0.3:40001", far, [6, 0], 3000, 3000), [(5, 0), (0, 0)])], Known::Nothing, at(3010));
        assert_eq!(told(&t)[1], row("c11", "172.17.0.3:40001 > 203.0.113.9:53", 0, 6));
        // it moves over to the other cable: what was taken for the one before is over
        hear(&mut t, &[log(5, 9)], Known::Nothing, at(4010));
        let open: Vec<_> = rows(&t).iter().filter(|c| c.local == a("172.17.0.3:514") && !c.state.over()).map(|c| (c.who.place.name.clone(), c.rx)).collect();
        assert_eq!(open, [("c11".to_string(), Some(9))]);
    }

    /// A container sends in the name of this machine, of another container, and of nobody: neither of these is blamed for it. Where nobody
    /// else can have sent it, it is the container's own.
    #[test]
    fn what_a_container_sends_in_another_name() {
        let evil = "203.0.113.66:4444";
        let mut t = machine((11, &[]));
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:123", "0.0.0.0:0")], at(500));
        t.dump(&c(12), &[udp(2, CLOSE, "0.0.0.0:53", "0.0.0.0:0")], at(500));
        for (id, from, outside) in [(1, "10.0.0.5:123", "10.0.0.5:123"), (3, "172.17.0.3:53", "10.0.0.5:61111"), (5, "172.17.9.9:4000", "10.0.0.5:61112")] {
            let sent = |id, from: &str, way| by(Flow { ours: None, ..flow(id, UDP, from, evil, [700, 0], 1000, 1000) }, [way, (0, 0)]);
            hear(&mut t, &[sent(id, from, (5, 0))], track(UDP, from, evil, evil, outside), at(1010));
            // (translated, it leaves with this machine's address, as all do)
            if from != outside {
                hear(&mut t, &[sent(id + 1, outside, (-2, 2))], track(UDP, from, evil, evil, outside), at(1020));
            }
        }
        for s in 1..4 {
            beat(&mut t, at(1000 + s * 1000));
            t.tidy(at(1000 + s * 1000));
        }
        assert_eq!(told(&t), [row("c11", "10.0.0.5:123 > 203.0.113.66:4444", 0, 700), row("c11", "172.17.9.9:4000 > 203.0.113.66:4444", 0, 700)]);
    }

    /// A container with a part of the network card does the same there, on a port that a program here has: its own line where only one has a
    /// part of it, else one without a program, and with the namespace's name that says so. This machine's own connection stays.
    #[test]
    fn what_a_container_on_the_card_sends_in_another_name() {
        for two in [false, true] {
            let mut t = machine((14, &[]));
            if two {
                t.homes = Arc::new(closer::tests::with_two_on_the_card());
                t.listen(true, at(0));
            }
            let who = found(&[(1001, 41, "ntpd"), (1002, 42, "named")]);
            t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:123", "0.0.0.0:0")], at(500));
            t.dump(&c(12), &[udp(2, CLOSE, "0.0.0.0:53", "0.0.0.0:0")], at(500));
            let out = |id, from: &str, to: &str, other: bool| Flow { ours: (!other).then_some(true), other: [other, false], ..by(flow(id, UDP, from, to, [700, 0], 1000, 1000), [(-2, 2), (0, 0)]) };
            let all = [out(1, "10.0.0.5:123", "203.0.113.66:4444", true), out(2, "172.17.0.3:53", "203.0.113.66:4445", true)];
            hear(&mut t, &[out(3, "10.0.0.5:123", "203.0.113.9:123", false)], Known::Plain, at(1010));
            hear(&mut t, &all, Known::Nothing, at(1010));
            t.name_by(&who, true);
            for s in 1..4 {
                beat(&mut t, at(1000 + s * 1000));
                t.only(&[11, 12, 14], at(1000 + s * 1000));
                t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:123", "0.0.0.0:0")], at(1000 + s * 1000));
                t.name_by(&who, true);
                t.tidy(at(1000 + s * 1000));
            }
            let place = if two { Place::one_of_several().name } else { "c14".into() };
            let want = [row("", "10.0.0.5:123 > 203.0.113.9:123", 0, 700), row(&place, "10.0.0.5:123 > 203.0.113.66:4444", 0, 700), row(&place, "172.17.0.3:53 > 203.0.113.66:4445", 0, 700)];
            assert_eq!(told(&t), want, "two: {two}");
            let mut programs: Vec<(String, State)> = rows(&t).iter().map(|c| (c.who.name.clone(), c.state)).collect();
            programs.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(programs, [(String::new(), State::Open), (String::new(), State::Open), ("ntpd".into(), State::Open)]);
            let how: HashSet<&str> = rows(&t).iter().filter(|c| c.who.name.is_empty()).map(|c| if c.who.how == How::Gone { "gone" } else { "looked for" }).collect();
            assert!(!two || how == ["gone"].into(), "nothing more will be known: {how:?}");
        }
        // between the same ends as what this machine sends itself: each has its own line, with its own bytes. And where the link address turns
        // out to be a new one of this machine's (`later`), all of it is in the program's, and the other line is over
        for later in [false, true] {
            let mut t = machine((14, &[]));
            let (who, known) = (found(&[(1001, 41, "ntpd")]), if later { Known::Plain } else { Known::Nothing });
            t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:123", "0.0.0.0:0")], at(500));
            let f = |id, other: bool, sent| Flow { ours: (!other).then_some(true), other: [other, false], ..by(flow(id, UDP, "10.0.0.5:123", "203.0.113.66:4444", [sent, 0], 1000, 1000), [(-2, 2), (0, 0)]) };
            hear(&mut t, &[f(1, true, 9000), f(2, false, 5)], known, at(1010));
            if later {
                hear(&mut t, &[f(1, false, 9000)], known, at(1500));
            }
            for s in 2..5 {
                beat(&mut t, at(s * 1000)).into_iter().for_each(|f| t.settle(f, known, true, at(s * 1000)));
                t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:123", "0.0.0.0:0")], at(s * 1000));
                t.name_by(&who, true);
                t.tidy(at(s * 1000));
            }
            let line = |place: &str, sent| row(place, "10.0.0.5:123 > 203.0.113.66:4444", 0, sent);
            assert_eq!(told(&t), [line("", if later { 9005 } else { 5 }), line("c14", 9000)], "later: {later}");
            assert!(rows(&t).iter().all(|c| (c.state == State::Closed) == (later && c.who.name.is_empty())), "later: {later}");
            assert!(rows(&t).iter().all(|c| c.who.name.is_empty() != c.who.place.engine.is_empty()), "the program is this machine's own line's");
        }
        // what the kernel translated on a bridge has the link address of the container, too: that one is known. And TCP that somebody makes up
        // is no connection
        let mut t = machine((11, &[]));
        let (inside, far) = ("172.17.0.2:5000", "203.0.113.9:443");
        let out = |id, l4, from: &str| Flow { other: [true, false], ended: (l4 == TCP).then_some(crate::sys::flow::Over::Fin), ..by(flow(id, l4, from, far, [10, 20], 1000, 1100), [(-9, 9), (9, 0)]) };
        hear(&mut t, &[by(flow(3, UDP, inside, far, [10, 20], 1000, 1100), [(5, 0), (-3, 5)]), Flow { ours: None, ..out(1, UDP, "10.0.0.5:61000") }], track(UDP, inside, far, far, "10.0.0.5:61000"), at(1110));
        hear(&mut t, &[out(2, TCP, "10.0.0.5:61001")], Known::Nothing, at(1110));
        for s in 2..8 {
            t.tidy(at(s * 1000));
        }
        assert_eq!(told(&t), [row("c11", &format!("{inside} > {far}"), 20, 10)]);
    }

    /// What came by a container's own cable stays that one's, also when its address is another one's now. What was only taken for its by the
    /// address goes there.
    #[test]
    fn packets_say_more_than_an_address_that_has_moved() {
        let mut t = machine((0, &[]));
        let f = |id, from: &str, way, n, last| by(flow(id, UDP, from, FAR, [n, 2 * n], 1000, last), [(way, 0), (0, 0)]);
        // (the second one's interface is so new that nobody knows it)
        hear(&mut t, &[f(1, "172.17.0.2:4001", 5, 10, 1000), f(2, "172.17.0.2:4002", 99, 10, 1000)], Known::Plain, at(1010));
        assert_eq!(told(&t), [row("c11", "172.17.0.2:4001 > 93.184.216.34:443", 20, 10), row("c11", "172.17.0.2:4002 > 93.184.216.34:443", 20, 10)]);
        t.house(Arc::new(closer::tests::with_containers(&[(12, &["172.17.0.2"]), (14, &["10.0.0.50"])])), at(2000));
        hear(&mut t, &[f(2, "172.17.0.2:4002", 99, 30, 2005)], Known::Plain, at(2010));
        let mut open: Vec<_> = rows(&t).iter().filter(|c| !c.state.over()).map(|c| (c.local.port(), c.who.place.name.clone(), c.tx)).collect();
        open.sort();
        assert_eq!(open, [(4001, "c11".to_string(), Some(10)), (4002, "c12".to_string(), Some(20))]);
    }

    /// A line about a container waits for its packets until its address has been looked at. Where that is somebody else's, or nobody looks,
    /// there is nothing more to wait for: root in there could hold up all the others.
    #[test]
    fn an_address_that_was_looked_at_holds_nothing_up() {
        // (or nobody looks at that one's addresses, as any user can have made it, or not at all of them)
        for unlisted in [false, true] {
            let mut t = machine((11, &["203.0.113.9"]));
            t.name_by(&found(&[(1001, 7, "one"), (1002, 8, "two")]), true);
            let s = |cookie, local: &str| sock(cookie, ESTAB, local, "198.51.100.7:80");
            t.dump(&c(11), &[s(1, "203.0.113.9:5000"), s(2, "172.17.0.99:5000")], at(1000));
            t.name_by(&found(&[(1001, 7, "one"), (1002, 8, "two")]), true);
            beat(&mut t, at(1500));
            beat(&mut t, at(2500));
            t.tidy(at(2600));
            // the first one's address was said to be there, and isn't; the second one's nobody has looked at yet
            let ports = |t: &mut Table| what(&t.changes()).into_iter().map(|x| x.1).collect::<Vec<_>>();
            assert_eq!((ports(&mut t), t.strangers(t.last)), (vec![5000], true));
            let homes = closer::tests::with_containers(&[(11, if unlisted { &["172.17.0.2", "203.0.113.9"] } else { &["172.17.0.2", "203.0.113.9", "172.17.0.99"] })]);
            t.house(Arc::new(if unlisted { closer::tests::unlisted(homes, 11) } else { homes }), at(2700));
            assert_eq!((ports(&mut t), t.strangers(t.last)), (vec![5000], false));
        }
    }

    /// UDP that passes no interface of this machine: inside a container, and of one that isn't tied to it. Nobody can wait for its packets.
    #[test]
    fn udp_that_can_not_be_heard() {
        let mut t = machine((11, &[]));
        let island = Place { ns: 77, engine: "podman", id: "77".into(), name: "77 (user 1000)".into() };
        t.dump(&island, &[], at(0));
        let s = |cookie, local: &str| udp(cookie, ESTAB, local, "127.0.0.1:53");
        t.dump(&c(11), &[s(1, "127.0.0.1:4000"), s(2, "172.17.0.2:4001")], at(1000));
        t.dump(&island, &[s(3, "10.0.2.100:4002")], at(1000));
        t.tidy(at(40_000));
        t.last = at(50_000);
        let mut told: Vec<_> = what(&t.changes()).into_iter().map(|x| x.1).collect();
        told.sort();
        assert_eq!(told, [4000, 4002]);
        let state = |port| rows(&t).iter().find(|c| c.local.port() == port).unwrap().state;
        assert_eq!([4000, 4001, 4002].map(state), [State::Open, State::Idle, State::Open]);
    }

    /// Who only knocks makes no rows, however much of it there is.
    #[test]
    fn attempts_from_outside_are_added_up() {
        let mut t = closer_table();
        let knocks = |id, from: &str, ports: u32, packets: u64| Flow { tried: ports, ours: Some(false), packets: [packets, 0], ..flow(id, TCP, from, "10.0.0.5:0", [0, 0], 1000, 2000) };
        // half open ones that the kernel lists; one that is taken up is a connection like any other
        let half = |n: u64| Sock { tcp: None, inode: None, uid: None, ..sock(n, SYN_RECV, "10.0.0.5:22", &format!("203.0.113.77:{n}")) };
        t.dump(&own(), &[half(1), half(2), listener(3, "0.0.0.0:22")], at(1000));
        assert!(rows(&t).is_empty());
        t.dump(&own(), &[half(1), sock(2, ESTAB, "10.0.0.5:22", "203.0.113.77:2")], at(2000));
        assert_eq!(only(&t).opened, Some(at(2000).wall));
        hear(&mut t, &[knocks(1, "203.0.113.77:0", 4000, 4100), knocks(2, "198.51.100.20:0", 1, 3)], Known::Nothing, at(2010));
        hear(&mut t, &[knocks(1, "203.0.113.77:0", 4211, 4300)], Known::Nothing, at(3010));
        let tries = |t: &Table| t.snapshot(1, t.last).status.closer.unwrap().tries;
        assert_eq!(tries(&t).iter().map(|x| (x.from.to_string(), x.ports, x.packets)).collect::<Vec<_>>(), [("203.0.113.77".into(), 4211, 4300), ("198.51.100.20".into(), 1, 3)]);
        // forgotten there and begun again under another number: no fewer ports than before
        hear(&mut t, &[knocks(9, "203.0.113.77:0", 5, 5)], Known::Nothing, at(4010));
        assert_eq!((tries(&t)[0].ports, tries(&t)[0].packets), (4211, 4305));
        // UDP to a port that no program has open; a door that is found later makes it a connection
        let udp_in = |id, port: u16| Flow { ours: Some(false), ..flow(id, UDP, "192.0.2.50:999", &format!("10.0.0.5:{port}"), [4000, 0], 4000, 4000) };
        hear(&mut t, &[udp_in(20, 161), udp_in(21, 514)], Known::Plain, at(4020));
        assert_eq!((rows(&t).len(), tries(&t)[1].from.to_string(), tries(&t)[1].ports), (1, "192.0.2.50".into(), 2));
        t.dump(&own(), &[sock(2, ESTAB, "10.0.0.5:22", "203.0.113.77:2"), udp(30, CLOSE, "0.0.0.0:514", "0.0.0.0:0")], at(5000));
        t.tidy(at(5000));
        assert_eq!((rows(&t)[0].local.port(), rows(&t).len(), tries(&t).iter().find(|x| x.packets == 4).map(|x| x.ports)), (514, 2, Some(1)));
        // the same closed port from many ports of theirs is one; this machine's own question to itself is none
        let asks = |id: u64, from: &str| Flow { ours: Some(false), ..flow(id, UDP, &format!("{from}:{}", 40_000 + id), &if from == "127.0.0.1" { "127.0.0.1:53".into() } else { format!("10.0.0.5:{}", 53) }, [40, 0], 5000, 5000) };
        hear(&mut t, &(40..60).flat_map(|n| [asks(n, "192.0.2.60"), asks(n + 100, "127.0.0.1")]).collect::<Vec<_>>(), Known::Plain, at(5010));
        assert_eq!(tries(&t).iter().filter(|x| ["192.0.2.60", "127.0.0.1"].contains(&x.from.to_string().as_str())).map(|x| (x.from.to_string(), x.ports, x.packets)).collect::<Vec<_>>(), [("192.0.2.60".to_string(), 1, 20)]);
        // ten thousand sources: those that tried the most are kept
        for n in 0..10_000u32 {
            let from = format!("[2001:db8:{:x}:{:x}::1]:0", n >> 8, n & 255);
            hear(&mut t, &[Flow { key: crate::sys::flow::Key { l4: TCP, a: a(&from), b: a("[2001:db8::5]:0") }, ..knocks(100 + u64::from(n), "192.0.2.1:0", 1, 1) }], Known::Nothing, at(6000));
        }
        assert_eq!((tries(&t).len() <= 200, tries(&t)[0].ports), (true, 4211));
    }

    /// In a namespace of which the kernel reports no closes, packets are all there is of a short connection.
    #[test]
    fn a_short_connection_nobody_reports() {
        let mut t = closer_table();
        t.dump(&web(9), &[listener(1, "0.0.0.0:80")], at(500));
        t.name_by(&found(&[(1001, 71, "nginx")]), true);
        let f = |id, from: &str, to: &str, ours| Flow { ours, ended: Some(crate::sys::flow::Over::Fin), ..named(flow(id, TCP, from, to, [5, 5], 1000, 1100), "http", "x") };
        hear(&mut t, &[f(1, CLIENT, K, Some(false)), f(2, "172.17.0.2:33000", FAR, Some(true)), f(3, "172.17.0.2:33001", FAR, None)], Known::Nothing, at(1110));
        // here closes are heard: one that no message told of isn't known to be a connection
        hear(&mut t, &[f(4, "10.0.0.5:33002", FAR, Some(true))], Known::Plain, at(1110));
        for s in 2..5 {
            t.dump(&web(9), &[listener(1, "0.0.0.0:80")], at(s * 1000));
            t.dump(&own(), &[], at(s * 1000));
            t.name_by(&found(&[(1001, 71, "nginx")]), true);
            t.tidy(at(s * 1000));
        }
        let all = rows(&t);
        let mut v: Vec<_> = all.iter().map(|c| (c.local.port(), c.state, c.end, c.rx, c.who.how, app(c).0, c.opened, c.closed)).collect();
        v.sort_unstable_by_key(|x| x.0);
        let (from, to) = (Some(at(1000).wall), Some(at(1100).wall));
        assert_eq!(v, [(80, State::Closed, End::Missed, None, How::Listener, "http", from, to), (33000, State::Closed, End::Missed, None, How::Gone, "http", from, to)]);
        t.last = at(9000);
        assert_eq!(what(&t.changes()).len(), 4);
        // where messages were lost it is taken for one, for ten seconds: also when the clock is set back then
        t.lost(at(20_000));
        for (port, s, back, told) in [(33003, 21, 0, 1), (33004, 40, 3_600_000, 0)] {
            let now = |ms: u64| Now { wall: at(ms).wall - back, ..at(ms) };
            let seen = now(s * 1000);
            hear(&mut t, &[Flow { first: seen.wall, last: seen.wall, ..f(port, &format!("10.0.0.5:{port}"), FAR, Some(true)) }], Known::Plain, seen);
            for n in s..s + 5 {
                t.dump(&own(), &[], now(n * 1000 + 500));
                t.tidy(now(n * 1000 + 500));
            }
            assert_eq!(rows(&t).iter().filter(|c| u64::from(c.local.port()) == port).count(), told, "{port}");
        }
    }

    /// Who made a socket: named also when the process was gone at once; the one that holds it says more; what came in has the
    /// listener's name.
    #[test]
    fn who_made_a_socket() {
        let mut t = table();
        made(&mut t, &[(1, 41, "curl"), (2, 42, "wget"), (3, 43, "sh"), (4, 44, "nc")]);
        t.dump(&own(), &[], at(0));
        t.tidy(at(0));
        let s = |n: u64| sock(n, ESTAB, &format!("10.0.0.5:4000{n}"), FAR);
        // over at once; refused; came in
        t.close(&closing(&s(1), 5, 5), None, at(100));
        t.close(&cleared(&s(2), false), None, at(110));
        t.dump(&own(), &[s(3), listener(9, "0.0.0.0:22")], at(1000));
        t.close(&closing(&sock(8, ESTAB, "10.0.0.5:22", CLIENT), 5, 5), None, at(1100));
        t.name_by(&found(&[(1009, 812, "sshd")]), true);
        assert!(t.changes().is_empty(), "they are being looked up");
        assert_eq!(t.likely(), [43]);
        look_up(&mut t);
        t.name_by(&found(&[(1009, 812, "sshd")]), true);
        let who = |t: &Table, port: u16| rows(t).iter().find(|c| c.local.port() == port).map(|c| (c.who.how, c.who.pid, c.who.name.clone(), c.who.uid)).unwrap();
        assert_eq!(who(&t, 40001), (How::Maker, Some(41), "curl".into(), Some(1000)));
        assert_eq!(who(&t, 40002), (How::Maker, Some(42), "wget".into(), Some(1000)));
        assert_eq!(who(&t, 40003), (How::Maker, Some(43), "sh".into(), Some(1000)));
        assert_eq!(who(&t, 22), (How::Listener, Some(812), "sshd".into(), Some(1000)));
        assert_eq!(what(&t.changes()), [("opened", 40001), ("closed", 40001), ("closed", 40002), ("opened", 40003), ("opened", 22), ("closed", 22)]);
        // it was handed to another process, which is found, and stays; that nobody is found says less than who made it
        t.dump(&own(), &[s(3), s(4)], at(2000));
        look_up(&mut t);
        let nobody = |i| if i == 1004 { Some(Who { how: How::Nobody, ..Default::default() }) } else { found(&[(1003, 50, "ssh")])(i) };
        t.name_by(&nobody, true);
        assert_eq!((who(&t, 40003).0, who(&t, 40003).1), (How::Holder, Some(50)));
        assert_eq!((who(&t, 40004).0, who(&t, 40004).1), (How::Maker, Some(44)));
        // nothing is kept for sockets that are forgotten
        assert_eq!(t.born.len(), 4);
        for n in 3..320 {
            t.dump(&own(), &[], at(n * 1000));
            t.tidy(at(n * 1000));
        }
        assert!(rows(&t).is_empty() && t.born.is_empty());
    }

    #[test]
    fn how_fast_udp_moves() {
        let mut t = closer_table();
        t.dump(&own(), &[udp(1, ESTAB, "10.0.0.5:41000", FAR)], at(500));
        let rate = |t: &Table| (only(t).rx_rate, only(t).tx_rate);
        let tell = |t: &mut Table, sent, got, ms| hear(t, &[flow(1, UDP, "10.0.0.5:41000", FAR, [sent, got], 600, ms)], Known::Nothing, at(ms));
        tell(&mut t, 100, 1000, 700);
        beat(&mut t, at(1000));
        assert_eq!(rate(&t), (None, None), "no second before this one");
        tell(&mut t, 300, 5000, 1010);
        beat(&mut t, at(2000));
        assert_eq!(rate(&t), (Some(4000.0), Some(200.0)));
        // a beat that comes late, for two seconds; then nothing
        tell(&mut t, 300, 9000, 2010);
        beat(&mut t, at(4000));
        assert_eq!(rate(&t), (Some(4000.0), Some(0.0)));
        beat(&mut t, at(5000));
        assert_eq!(rate(&t), (Some(0.0), Some(0.0)));
        // the kernel's own look leaves them alone, and changes nothing where nothing moves
        let before = only(&t);
        t.dump(&own(), &[udp(1, ESTAB, "10.0.0.5:41000", FAR)], at(5500));
        t.tidy(at(5500));
        assert!(Arc::ptr_eq(&before, &only(&t)));
        // no packets are read any more: what is counted isn't known then
        t.deafen(at(6000));
        let c = only(&t);
        assert_eq!((c.rx, c.rx_rate, c.state, c.end), (None, None, State::Open, End::Not));
    }

    /// The looks can come soon after one another when packets show something new: the rates stay those of a second.
    #[test]
    fn rates_of_looks_in_a_row() {
        let mut t = table();
        let s = sock(1, ESTAB, OUT, FAR);
        for (ms, rx, want) in [(0, 0, None), (1000, 1000, Some(1000.0)), (1100, 9000, Some(1000.0)), (1200, 9000, Some(1000.0)), (2000, 11_000, Some(10_000.0))] {
            t.dump(&own(), &[moved(&s, rx, 0)], at(ms));
            assert_eq!((only(&t).rx, only(&t).rx_rate), (Some(rx), want), "{ms}");
        }
    }

    /// Anybody can send from any address: that many clients of a server here don't push out what this machine does.
    #[test]
    fn a_flood_of_udp_has_its_limit() {
        let mut t = closer_table();
        let held = sock(2, ESTAB, "10.0.0.5:22", CLIENT);
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:53", "0.0.0.0:0"), listener(3, "0.0.0.0:22"), held.clone()], at(500));
        t.name_by(&found(&[(1001, 601, "dnsmasq"), (1002, 900, "sshd-session"), (1003, 812, "sshd")]), true);
        t.close(&closing(&held, 1, 1), None, at(600));
        hear(&mut t, &[flow(1, UDP, "10.0.0.5:41000", DNS, [10, 10], 1000, 1000)], Known::Plain, at(1000));
        for s in 0..3u64 {
            let v: Vec<Flow> = (0..5000u64).map(|n| 10 + s * 5000 + n).map(|n| Flow { ours: Some(false), ..flow(n, UDP, &format!("100.{}.{}.{}:9", n >> 16, n >> 8 & 255, n & 255), "10.0.0.5:53", [30, 60], 1000 + s * 1000, 1000 + s * 1000) }).collect();
            let now = Instant::now();
            hear(&mut t, &v, Known::Plain, at(1000 + s * 1000));
            assert!(now.elapsed() < Duration::from_secs(5));
            t.tidy(at(1500 + s * 1000));
        }
        let v = rows(&t);
        assert!(t.spoken.len() <= SPOKEN_MAX + 1 && t.closed.len() <= CLOSED_MAX, "{} {}", t.spoken.len(), t.closed.len());
        assert!(v.iter().any(|c| c.local.port() == 41000 && c.state == State::Open));
        assert!(t.closed.len() == CLOSED_MAX && v.iter().any(|c| c.who.name == "sshd-session"), "nor what somebody did here a moment ago");
        // of the others the newest
        let first = |s: &str| v.iter().any(|c| !c.state.over() && c.remote == a(s));
        assert!(first("100.0.58.161:9") && !first("100.0.0.10:9"));
    }

    /// Packets to a closed port in the names of very many: the list isn't any later for it, and the sum is right.
    #[test]
    fn knocks_in_very_many_names() {
        let mut t = closer_table();
        let many = 30_000u32;
        let v: Vec<Flow> = (0..many).map(|n| Flow { ours: Some(false), ..flow(1 + u64::from(n), UDP, &format!("{}:9", std::net::Ipv4Addr::from(0x6400_0000 + n)), "10.0.0.5:161", [30, 0], 1000, 1000) }).collect();
        hear(&mut t, &v, Known::Plain, at(1000));
        let from = worked();
        let c = t.snapshot(1, at(1100)).status.closer.unwrap();
        let took = worked() - from;
        assert!(took < Duration::from_secs(3), "{took:?}");
        assert_eq!((c.tries.len() + c.more_tries, rows(&t).len()), (many as usize, 0));
        // nobody looks at each of them again with every look; a program that opens that port has them all
        t.tidy(at(1200));
        assert!(t.loose(&t.rooms[0]).is_empty());
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:161", "0.0.0.0:0")], at(2000));
        t.tidy(at(2000));
        assert_eq!((t.snapshot(1, at(2100)).status.closer.unwrap().tries.len(), t.spoken.len() > SPOKEN_MAX / 2), (0, true));
    }

    /// Flows at the ends of connections that were never seen, more than are followed: counted, and said.
    #[test]
    fn more_flows_than_are_followed() {
        let mut t = closer_table();
        let n = 2 * crate::sys::flow::FLOWS as u64;
        let v: Vec<Flow> = (0..n + 50).map(|n| flow(n + 1, TCP, &format!("10.0.0.5:{}", 1 + n % 60_000), &format!("100.{}.{}.{}:9", n >> 16, n >> 8 & 255, n & 255), [0, 0], 1000, 1000)).collect();
        hear(&mut t, &v, Known::Plain, at(1000));
        t.beat(&crate::sys::capwire::Beat { left_out: 7, dropped: 12, ..Default::default() }, at(1100));
        let l = t.snapshot(1, at(1100)).status.closer.unwrap();
        assert_eq!((l.left_out, l.dropped), (57, 12));
        // those without a row are forgotten after a while
        t.tidy(at(70_000));
        assert!(t.talks.as_ref().unwrap().all.is_empty());
    }

    #[test]
    fn packets_are_read_no_more() {
        let mut t = closer_table();
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:41000", "0.0.0.0:0"), udp(2, ESTAB, "10.0.0.5:42000", FAR), sock(3, ESTAB, OUT, FAR)], at(1000));
        hear(&mut t, &[flow(1, UDP, "10.0.0.5:41000", DNS, [1, 1], 1100, 1200), named(flow(2, TCP, OUT, FAR, [1, 1], 1100, 1200), "tls", "x")], Known::Plain, at(1210));
        t.deafen(at(5000));
        let v = rows(&t);
        assert_eq!(v.iter().map(|c| (c.local.port(), c.state, c.closed)).collect::<Vec<_>>(), [(41000, State::Closed, Some(at(1200).wall)), (54321, State::Open, None), (42000, State::Open, None)]);
        assert_eq!(app(&v[1]), ("tls", "x"), "what was known stays");
        t.last = at(9000);
        assert_eq!(what(&t.changes()), [("opened", 54321), ("opened", 41000), ("closed", 41000), ("opened", 42000)]);
        // and the kernel alone goes on
        t.dump(&own(), &[], at(9000));
        t.dump(&own(), &[], at(10_000));
        assert!(rows(&t).iter().all(|c| c.state == State::Closed));
    }

    /// For the page that shows packets: whose they are, by the ends on either of them.
    #[test]
    fn the_program_behind_a_packet() {
        let mut t = closer_table();
        t.dump(&own(), &[sock(1, ESTAB, OUT, FAR), listener(2, "0.0.0.0:22"), udp(3, CLOSE, "0.0.0.0:53", "0.0.0.0:0"), sock(4, ESTAB, "10.0.0.5:22", CLIENT), sock(5, ESTAB, "10.0.0.5:3128", FAR), listener(6, "0.0.0.0:3128"), Sock { l4: UDP, state: CLOSE, tcp: None, ..listener(7, "[::]:5353") }], at(1000));
        t.dump(&web(9), &[udp(8, CLOSE, "0.0.0.0:80", "0.0.0.0:0")], at(1000));
        t.name_by(&found(&[(1001, 41, "curl"), (1002, 812, "sshd"), (1003, 601, "dnsmasq"), (1004, 900, "sshd-session"), (1006, 7, "squid"), (1007, 8, "avahi"), (1008, 71, "nginx")]), true);
        let mut is = |l4, x: &str, y: &str| t.program(l4, a(x), a(y)).map(|w| (w.name, w.how));
        let held = |n: &str| Some((n.to_string(), How::Holder));
        assert_eq!((is(TCP, OUT, FAR), is(TCP, FAR, OUT)), (held("curl"), held("curl")));
        assert_eq!(is(TCP, CLIENT, "10.0.0.5:22"), held("sshd-session"));
        assert_eq!(is(TCP, "192.0.2.1:9", "10.0.0.5:22"), Some(("sshd".into(), How::Listener)), "no socket of its own yet");
        assert_eq!((is(UDP, "192.0.2.1:9", "10.0.0.5:53"), is(UDP, "172.17.0.1:9", K)), (held("dnsmasq"), held("nginx")));
        assert_eq!(is(UDP, "10.0.0.5:5353", "224.0.0.251:5353"), held("avahi"));
        // another machine's server on the same port isn't the one here; one that went out hasn't the listener's name
        assert_eq!((is(UDP, DNS, "10.0.0.5:9999"), is(TCP, "192.0.2.1:22", "10.0.0.5:9999")), (None, None));
        assert_eq!((is(TCP, "10.0.0.5:3128", FAR), is(1, OUT, FAR)), (Some(("squid".into(), How::Listener)), None));
    }

    /// Looks, messages, flows and beats in any order: each connection is told as opened once and as closed once, whichever
    /// source knew it first; no two open rows have the same ends; and all bytes of a UDP connection are in its rows, once.
    #[test]
    fn any_sequence_with_packets_holds() {
        struct U {
            cookie: u64,
            /// Connected to its only other end, or open for any.
            connected: bool,
            port: u16,
            open: bool,
            /// The other ends it has spoken with: the flow's number, and the bytes sent and received.
            ends: Vec<(u16, u64, [u64; 2])>,
        }
        for seed in 1..=300u64 {
            let mut r = Rng(seed * 11 + 5);
            let mut t = closer_table();
            made(&mut t, &(1..200).map(|n| (n, 1000 + n as u32, "maker")).collect::<Vec<_>>());
            let mut all: Vec<U> = Vec::new();
            let (mut ms, mut next, mut log) = (1000u64, 1u64, Vec::new());
            let remote = |n: u16| format!("192.0.2.{}:{}", n % 200 + 1, 1000 + n);
            let mut told: HashMap<u64, Flow> = HashMap::new();
            // what moved since the last beat comes right after the next one
            let tell = |t: &mut Table, told: &mut HashMap<u64, Flow>, all: &[U], ms: u64| {
                beat(t, at(ms));
                for e in all.iter().flat_map(|u| &u.ends) {
                    let f = told.get_mut(&e.1).unwrap();
                    if f.payload != e.2 {
                        (f.payload, f.answered) = (e.2, e.2[1] > 0);
                        hear(t, std::slice::from_ref(f), Known::Plain, at(ms));
                    }
                }
            };
            let mut second = 2000;
            for _ in 0..250 {
                ms += r.below(250);
                if ms >= second {
                    tell(&mut t, &mut told, &all, ms);
                    second += 1000;
                }
                let pick = r.below(all.len().max(1) as u64) as usize;
                match r.below(10) {
                    0 | 1 => {
                        let connected = r.below(2) == 0;
                        all.push(U { cookie: next, connected, port: 40_000 + next as u16, open: true, ends: Vec::new() });
                        next += 1;
                    }
                    // it sends, or gets an answer; the flow is told at once when it is new, else with the next beat
                    2..=4 if !all.is_empty() && all[pick].open => {
                        let u = &mut all[pick];
                        let n = u.ends.len();
                        if n == 0 || !u.connected && r.below(3) == 0 {
                            u.ends.push((n as u16, u64::from(u.port) * 100 + n as u64, [1 + r.below(900), 0]));
                        } else {
                            let e = &mut u.ends[r.below(n as u64) as usize];
                            e.2[r.below(2) as usize] += 1 + r.below(900);
                            told.get_mut(&e.1).unwrap().last = at(ms).wall;
                        }
                        let e = u.ends.last().unwrap();
                        if u.ends.len() > n {
                            let f = flow(e.1, UDP, &format!("10.0.0.5:{}", u.port), &remote(e.0), e.2, ms, ms);
                            hear(&mut t, std::slice::from_ref(&f), Known::Plain, at(ms + 1));
                            told.insert(e.1, f);
                        }
                    }
                    5 if !all.is_empty() && all[pick].open => {
                        let u = &mut all[pick];
                        u.open = false;
                        let (local, far) = (a(&format!("10.0.0.5:{}", u.port)), u.ends.first().map(|e| a(&remote(e.0))));
                        let s = if u.connected { Sock { local, remote: far.unwrap_or(a("192.0.2.250:1")), ..udp(u.cookie, CLOSE, OUT, FAR) } } else { Sock { local, ..udp(u.cookie, CLOSE, "0.0.0.0:1", "0.0.0.0:0") } };
                        t.close(&Sock { uid: None, inode: None, ..s }, None, at(ms));
                    }
                    _ => {
                        let v: Vec<Sock> = all.iter().filter(|u| u.open).map(|u| {
                            let local = a(&format!("10.0.0.5:{}", u.port));
                            if u.connected { Sock { local, remote: a(&remote(0)), ..udp(u.cookie, ESTAB, OUT, FAR) } } else { Sock { local, ..udp(u.cookie, CLOSE, "0.0.0.0:1", "0.0.0.0:0") } }
                        }).collect();
                        t.dump(&own(), &v, at(ms));
                        look_up(&mut t);
                        t.name_by(&found(&[(1001, 7, "one"), (1002, 8, "two")]), true);
                        t.tidy(at(ms));
                    }
                }
                let snap = t.snapshot(1, at(ms));
                let mut once = HashSet::new();
                assert!(snap.rows.iter().filter(|c| !c.state.over()).all(|c| once.insert((c.local, c.remote))), "seed {seed}: two open rows with the same ends");
                assert!(snap.rows.iter().all(|c| c.state.over() == c.closed.is_some() && (c.end == End::Not) != c.state.over()));
                log.extend(t.changes());
            }
            // all is told, and all closes
            tell(&mut t, &mut told, &all, second);
            // (one whose message never came is over at the second look without it)
            for (n, last) in [(70_000, false), (140_000, true)] {
                t.dump(&own(), &[], at(ms + n));
                t.tidy(at(ms + n));
                log.extend(t.changes());
                assert!(!last || rows(&t).iter().all(|c| c.state.over()), "seed {seed}");
            }
            t.last = at(ms + 200_000);
            log.extend(t.changes());
            let (mut opened, mut closed): (HashMap<u64, u32>, HashMap<u64, Arc<Conn>>) = Default::default();
            for c in &log {
                match c {
                    Change::Already(c) | Change::Opened(c) => {
                        assert!(!closed.contains_key(&c.id), "seed {seed}: closed before it opened");
                        *opened.entry(c.id).or_default() += 1;
                    }
                    Change::Closed(c) => assert!(closed.insert(c.id, c.clone()).is_none(), "seed {seed}: closed twice"),
                    Change::Lost => {}
                }
            }
            assert!(opened.values().all(|n| *n == 1) && opened.len() == closed.len(), "seed {seed}: {} opened, {} closed", opened.len(), closed.len());
            let mut sums: HashMap<(SocketAddr, SocketAddr), [u64; 2]> = HashMap::new();
            for c in closed.values() {
                let s = sums.entry((c.local, c.remote)).or_default();
                (s[0], s[1]) = (s[0] + c.tx.unwrap(), s[1] + c.rx.unwrap());
            }
            let want: HashMap<_, _> = all.iter().flat_map(|u| u.ends.iter().map(move |e| ((a(&format!("10.0.0.5:{}", u.port)), a(&remote(e.0))), e.2))).collect();
            assert_eq!(sums, want, "seed {seed}");
        }
    }

    fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
        let from = Instant::now();
        loop {
            if let Some(x) = f() {
                return x;
            }
            assert!(from.elapsed() < Duration::from_secs(20), "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The threads, on this process's own connection over loopback, with whatever this kernel allows.
    #[test]
    fn the_engine_runs_stops_and_starts_again() {
        let e = Engine::start(Want { grace: Some(Duration::from_millis(1500)), changes: None, once: false, look: None });
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let near = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (far, _) = l.accept().unwrap();
        let mine = near.local_addr().unwrap();
        let row = |s: &Snapshot| s.rows.iter().find(|c| c.local == mine).cloned();
        let (s, c) = wait_for("the connection", || {
            e.touch();
            let s = e.snapshot(0)?;
            let c = row(&s)?;
            Some((s, c))
        });
        assert_eq!((c.state, c.remote, c.proto(), c.local_only()), (State::Open, l.local_addr().unwrap(), "TCP", true));
        assert!(e.snapshot(s.seq).is_none_or(|n| n.seq > s.seq));
        drop((near, far));
        wait_for("its end", || {
            e.touch();
            row(&*e.snapshot(0)?).is_none_or(|c| c.state.over()).then_some(())
        });
        // a panic with the table in hand: the list goes on, and says so
        let run = || lock(&e.inner.life).run.clone();
        run().unwrap().trip.store(true, Relaxed);
        let said = wait_for("the fault", || {
            e.touch();
            e.snapshot(0).filter(|s| s.status.no_diag.as_deref().is_some_and(|t| t.contains("tripped")))
        });
        let after = wait_for("a list after it", || {
            e.touch();
            e.snapshot(said.seq).filter(|s| !s.status.no_diag.as_deref().is_some_and(|t| t.contains("tripped")))
        });
        assert!(after.seq > said.seq);
        let last = after.rows.iter().map(|c| c.id).max();
        // nobody looks any more
        wait_for("the stop", || run().is_none().then_some(()));
        let old = e.snapshot(0).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        assert!(e.snapshot(old.seq).is_none());
        assert!(e.touch(), "it begins anew");
        assert!(e.snapshot(0).is_none_or(|s| s.seq > old.seq), "the old list isn't the present one");
        assert!(!e.touch());
        let new = wait_for("the start after it", || e.snapshot(old.seq));
        assert!(new.seq > old.seq && new.status.since > old.status.since);
        assert!(new.rows.iter().map(|c| c.id).min() > last, "no number twice");
        // quitting waits for nothing
        let r = run().unwrap();
        let from = Instant::now();
        drop(e);
        assert!(from.elapsed() < Duration::from_millis(500) && r.is_off());
    }

    /// The threads for real, with as much of the closer look as is allowed here: a UDP client and server of this process, and
    /// a connection by TLS's first message. Without root it says so, and the list goes on.
    #[test]
    fn the_engine_looks_closer() {
        // (on a machine under load nobody may come to look for seconds: how it stops is the last thing here)
        let grace = Duration::from_secs(60);
        let (tx, told) = std::sync::mpsc::sync_channel(CHANGES_MAX);
        let e = Engine::start(Want { grace: Some(grace), changes: Some(tx), ..Default::default() });
        wait_for("the list", || e.snapshot(0));
        e.look_closer(Some(Look { packets: true, iface: None, makers: true }));
        let state = |f: &dyn Fn(&Looking) -> bool| e.snapshot(0).and_then(|s| s.status.closer.clone()).filter(|l| f(l));
        if !crate::util::is_root() {
            let l = wait_for("the reasons", || state(&|_| true));
            assert!(l.no_packets.unwrap().contains("needs root") && l.no_makers.unwrap().contains("needs root"));
            return eprintln!("skipped: reading packets needs root");
        }
        let run = lock(&e.inner.life).run.clone().unwrap();
        wait_for("its start", || run.near.load(Relaxed).then_some(()));
        let l = wait_for("how it goes", || {
            e.touch();
            state(&|_| true)
        });
        if l.no_packets.is_some() || l.no_makers.is_some() {
            return eprintln!("skipped: not here: {l:?}");
        }
        assert!(l.program.is_some_and(|p| p > 0));
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (at, from) = (server.local_addr().unwrap(), client.local_addr().unwrap());
        let mut buf = [0; 100];
        for _ in 0..3 {
            client.send_to(&[7; 50], at).unwrap();
            let (_, from) = server.recv_from(&mut buf).unwrap();
            server.send_to(&[8; 70], from).unwrap();
        }
        let me = Some(std::process::id());
        let c = wait_for("the connection, whole and named", || {
            e.touch();
            let s = e.snapshot(0)?;
            s.rows.iter().find(|c| (c.local, c.remote) == (from, at) && c.rx == Some(210) && c.who.pid == me).cloned()
        });
        assert_eq!((c.tx, c.out, c.who.how, c.state, c.kernel_state), (Some(150), Some(true), How::Holder, State::Open, "UNCONN"));
        let seen = c.seen.clone().unwrap();
        assert_eq!((seen.packets, seen.iface.as_str()), ([3, 3], "lo"));
        assert_eq!(e.program(UDP, from, at).and_then(|w| w.pid), me);
        // the socket is closed: so is the connection, at once
        drop(client);
        // (where much goes on, the list of closed ones has no room for it, but the change is told; and closes can't be heard of
        // where there are too many)
        let end = wait_for("its end", || {
            e.touch();
            let deaf = || e.snapshot(0).is_some_and(|s| s.status.lost_at.is_some() || s.status.no_closes.is_some());
            told.try_iter().find_map(|x| if let Change::Closed(x) = x { (x.id == c.id).then_some(x.end) } else { None }).or_else(|| deaf().then_some(End::Told))
        });
        assert_eq!(end, End::Told);
        // off: nothing of it is left, and the list goes on
        e.look_closer(None);
        wait_for("the end of the closer look", || (run.table().births.is_none() && lock(&run.births).is_none() && run.table().talks.is_none()).then_some(()));
        wait_for("a list without it", || {
            e.touch();
            e.snapshot(0).filter(|s| s.status.closer.is_none())
        });
        // and once more; it ends with the list, when nobody looks
        e.look_closer(Some(Look { packets: true, iface: Some("lo".into()), makers: false }));
        wait_for("its second start", || run.table().talks.is_some().then_some(()));
        lock(&e.inner.life).touched = Instant::now().checked_sub(grace).unwrap();
        wait_for("the stop", || lock(&e.inner.life).run.is_none().then_some(()));
        wait_for("its thread to let go", || (Arc::strong_count(&run) == 1).then_some(()));
        assert!(e.touch());
        assert!(wait_for("the list again", || e.snapshot(0)).status.closer.is_none(), "it doesn't begin again by itself");
    }

    /// Room for one more UDP connection is looked for only when there may be none: where neither kind of them is at its limit,
    /// though both together are over it, nobody counts them all again for each new one.
    #[test]
    fn room_for_one_more_costs_nothing() {
        let mut t = closer_table();
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:53", "0.0.0.0:0"), udp(2, CLOSE, "0.0.0.0:41000", "0.0.0.0:0")], at(500));
        let f = |n: u64, out: bool| {
            let far = format!("100.{}.{}.{}:9", n >> 16, n >> 8 & 255, n & 255);
            if out { flow(n, UDP, "10.0.0.5:41000", &far, [30, 60], 2000, 2000) } else { Flow { ours: Some(false), ..flow(n, UDP, &far, "10.0.0.5:53", [30, 60], 2000, 2000) } }
        };
        let half = SPOKEN_MAX as u64 / 2 + 100;
        let v: Vec<Flow> = (1..=2 * half).map(|n| f(n, n % 2 == 0)).collect();
        hear(&mut t, &v, Known::Plain, at(2000));
        assert_eq!((t.spoken.len(), t.talks.as_ref().unwrap().left_out()), (v.len(), 0));
        let before = t.counted;
        let more: Vec<Flow> = (1..=1000).map(|n| f(100_000 + n, n % 2 == 0)).collect();
        let from = Instant::now();
        hear(&mut t, &more, Known::Plain, at(2100));
        eprintln!("1000 more: {:?}", from.elapsed());
        assert!(t.counted - before <= 4, "counted {} times", t.counted - before);
        // at its limit a kind loses those that were silent the longest, and that is said
        let more: Vec<Flow> = (1..=SPOKEN_MAX as u64).map(|n| f(200_000 + n, false)).collect();
        hear(&mut t, &more, Known::Plain, at(2200));
        let kinds = |out| t.spoken.values().filter(|r| (r.conn.out == Some(true)) == out).count();
        assert!((SPOKEN_MAX * 9 / 10..=SPOKEN_MAX).contains(&kinds(false)) && kinds(true) == half as usize + 500, "{} {}", kinds(false), kinds(true));
        let gone = v.len() + 1000 + SPOKEN_MAX - t.spoken.len();
        assert_eq!(t.snapshot(1, at(2300)).status.closer.unwrap().left_out, gone as u64);
    }

    /// A close costs the same on a port that 200 others are on and on one with 20,000: a program that resets what comes to it, whose
    /// port the kernel forgets, and a UDP server with a socket for each client. Nobody has the table for seconds then. The same when all
    /// of them come from one address, as a load balancer's do, with a row each or without (there is no room for more).
    #[test]
    fn a_close_on_a_crowded_port_costs_no_more() {
        let server = "10.0.0.5:443";
        let cost = |many: u64, balanced: bool, in_rows: bool| {
            let far = |n: u64| if balanced { format!("100.64.0.1:{}", 1024 + n) } else { format!("100.{}.{}.{}:{}", n >> 16, n >> 8 & 255, n & 255, 1024 + n % 50_000) };
            let mut t = closer_table();
            t.dump(&own(), &[listener(900_000, "0.0.0.0:443"), udp(900_001, CLOSE, "0.0.0.0:443", "0.0.0.0:0")], at(1000));
            let of = |l4, n: u64| Flow { ours: Some(false), ..flow(n + if l4 == UDP { 1 << 32 } else { 0 }, l4, &far(n), server, [100, 200], 1000, 1000) };
            hear(&mut t, &(1..=many).flat_map(|n| [of(TCP, n), of(UDP, n.min(SPOKEN_MAX as u64 - 1))]).collect::<Vec<_>>(), Known::Plain, at(1100));
            if in_rows {
                let doors = [listener(900_000, "0.0.0.0:443"), udp(900_001, CLOSE, "0.0.0.0:443", "0.0.0.0:0")];
                t.dump(&own(), &(151..=many).map(|n| sock(n, ESTAB, server, &far(n))).chain(doors).collect::<Vec<_>>(), at(1400));
            }
            let (before, mut of_udp) = (worked(), Duration::ZERO);
            for n in 1..=150 {
                // one whose packets were read, one of which none is known, and then those come
                t.close(&cleared(&sock(n, ESTAB, server, &far(n)), true), None, at(1500));
                t.close(&cleared(&sock(50_000 + n, ESTAB, server, &format!("198.18.0.{n}:9")), true), None, at(1500));
                hear(&mut t, &[Flow { ours: Some(false), ..flow(60_000 + n, TCP, &format!("198.18.0.{n}:900"), server, [1, 2], 1400, 1400) }], Known::Plain, at(1510));
                let before = worked();
                t.close(&udp(70_000 + n, CLOSE, server, &far(n)), None, at(1500));
                of_udp += worked() - before;
            }
            let cost = worked() - before;
            // each has its port again, and none has another one's
            let over: Vec<SocketAddr> = rows(&t).iter().filter(|c| c.l4 == TCP && c.state == State::Closed).map(|c| c.remote).collect();
            assert!(over.iter().all(|r| r.port() > 0) && (over.len(), over.iter().collect::<HashSet<_>>().len()) == (300, 300), "{over:?}");
            assert!(balanced && !in_rows || (1..=150).all(|n| over.contains(&a(&far(n)))), "{over:?}");
            assert!(t.portless.values().all(VecDeque::is_empty));
            [cost, of_udp]
        };
        for (balanced, in_rows) in [(false, false), (true, true), (true, false)] {
            let (few, lots) = (cost(200, balanced, in_rows), cost(19_000, balanced, in_rows));
            let what = format!("450 closes, and UDP's of them: {few:?} beside 200, {lots:?} beside 19,000; from one address: {balanced}, in rows: {in_rows}");
            eprintln!("{what}");
            assert!(few.into_iter().zip(lots).all(|(few, lots)| lots < few * 10), "{what}");
        }
    }

    /// The list of the connections without a row is no longer than there are any, however many come and go: from as many addresses as
    /// somebody makes up, and between the same ends again and again.
    #[test]
    fn the_list_of_those_without_a_row_goes_with_them() {
        let mut t = closer_table();
        t.dump(&own(), &[listener(900_000, "0.0.0.0:443")], at(1000));
        for round in 0..6u64 {
            let now = 2000 + round * 1000;
            let of = |n: u64| Flow { ours: Some(false), ..flow(round * 10_000 + n, TCP, &if n < 50 { format!("198.18.0.1:{}", 5000 + n) } else { format!("100.{}.{}.1:5000", round, n % 200) }, "10.0.0.5:443", [1, 2], now, now) };
            hear(&mut t, &(0..250).map(of).collect::<Vec<_>>(), Known::Plain, at(now + 10));
            // (half of them get one)
            t.dump(&own(), &(0..125).map(|n| sock(round * 1000 + n, ESTAB, "10.0.0.5:443", &of(n).key.a.to_string())).chain([listener(900_000, "0.0.0.0:443")]).collect::<Vec<_>>(), at(now + 20));
            t.tidy(at(now + 30));
            let (there, listed) = t.talks.as_ref().unwrap().without_row();
            assert!(there >= 125 && listed == there, "round {round}: {there} without a row, {listed} listed");
        }
        t.tidy(at(400_000));
        assert_eq!(t.talks.as_ref().unwrap().without_row(), (0, 0));
    }

    /// Thousands of resets from one address wait for their packets, which were never read: a connection that begins after them doesn't go
    /// through them all.
    #[test]
    fn what_waits_for_its_packets_holds_up_nobody() {
        let cost = |many: u64| {
            let mut t = closer_table();
            t.dump(&own(), &[listener(900_000, "0.0.0.0:443")], at(1000));
            let server = "10.0.0.5:443";
            (1..=many).for_each(|n| t.close(&cleared(&sock(n, ESTAB, server, &format!("100.64.0.1:{n}")), true), None, at(1100)));
            assert_eq!(t.portless.values().map(VecDeque::len).sum::<usize>() as u64, many);
            let v: Vec<Flow> = (1..=300).map(|n| Flow { ours: Some(false), ..flow(n, TCP, &format!("100.64.0.1:{}", 20_000 + n), server, [1, 2], 2500, 2500) }).collect();
            let before = worked();
            hear(&mut t, &v, Known::Plain, at(2510));
            worked() - before
        };
        let (few, lots) = (cost(10), cost(CLOSED_MAX as u64 - 10));
        eprintln!("300 connections: {few:?} beside 10, {lots:?} beside {}", CLOSED_MAX - 10);
        assert!(lots < few * 5, "{few:?} beside 10, {lots:?} beside {}", CLOSED_MAX - 10);
    }

    /// A tunnel that has something to say every half a minute, for days: each time its flow has a new number and begins at 0. It is one
    /// connection with all its bytes, and what is kept of it doesn't grow.
    #[test]
    fn a_tunnel_for_days() {
        let mut t = closer_table();
        let door = [udp(1, CLOSE, "0.0.0.0:51820", "0.0.0.0:0")];
        t.dump(&own(), &door, at(100));
        for n in 1..=2000u64 {
            let ms = n * 25_000;
            hear(&mut t, &[named(flow(n, UDP, "10.0.0.5:51820", FAR, [148, 92], ms, ms), "wireguard", "")], Known::Plain, at(ms));
            t.dump(&own(), &door, at(ms + 500));
            t.tidy(at(ms + 500));
        }
        let c = only(&t);
        assert_eq!((c.state, c.rx, c.tx, c.opened, app(&c).0), (State::Open, Some(2000 * 92), Some(2000 * 148), Some(at(25_000).wall), "wireguard"));
        assert!(t.talks.as_ref().unwrap().followed() < 10, "{}", t.talks.as_ref().unwrap().followed());
    }

    /// Very many UDP sockets close before their packets are told of: the last ones still find who made them, and that they are over.
    #[test]
    fn the_last_sockets_that_closed_are_remembered() {
        let mut t = closer_table();
        let n = LATELY_MAX as u64 + 2_000;
        made(&mut t, &[(1, 70, "first"), (n, 71, "last")]);
        let end = |n: u64| format!("10.0.0.5:{}", 10_000 + n);
        for c in 1..=n {
            t.close(&udp(c, CLOSE, &end(c), DNS), None, at(2000));
        }
        look_up(&mut t);
        hear(&mut t, &[1, n].map(|c| flow(c, UDP, &end(c), DNS, [30, 60], 1990, 1995)), Known::Plain, at(2500));
        let of = |t: &Table, c: u64| rows(t).iter().find(|r| r.local == a(&end(c))).map(|r| (r.state, r.who.name.clone(), r.tx));
        assert_eq!(of(&t, n), Some((State::Closed, "last".into(), Some(30))));
        assert_eq!((of(&t, 1).map(|x| x.0), t.shut.len()), (Some(State::Open), LATELY_MAX));
        // and for half a minute only
        t.dump(&own(), &[], at(31_900));
        t.tidy(at(31_900));
        assert_eq!(t.shut.len(), LATELY_MAX);
        t.tidy(at(32_100));
        assert!(t.shut.is_empty() && t.lately.is_empty());
    }

    /// Very many new ones in one second of which the connection tracking knows nothing (it isn't switched on in this namespace): none
    /// waits for ever to be asked about once more.
    #[test]
    fn many_that_nobody_tracks() {
        let mut t = closer_table();
        t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:53", "0.0.0.0:0")], at(500));
        let v: Vec<Flow> = (1..=CLOSED_MAX as u64 + 500).map(|n| Flow { ours: Some(false), ..flow(n, UDP, &format!("100.0.{}.{}:9", n >> 8, n & 255), "10.0.0.5:53", [30, 60], 2000, 2000) }).collect();
        hear(&mut t, &v, Known::Nothing, at(2000));
        for ms in [3100, 4200] {
            for f in beat(&mut t, at(ms)) {
                t.settle(f, Known::Nothing, true, at(ms));
            }
            t.dump(&own(), &[udp(1, CLOSE, "0.0.0.0:53", "0.0.0.0:0")], at(ms + 10));
            t.tidy(at(ms + 10));
        }
        assert_eq!(rows(&t).len(), v.len());
    }

    /// The wall clock set back while packets are read: what opens is still new, and what begins once more between the same ends
    /// is there, not an hour later.
    #[test]
    fn udp_after_the_clock_was_set_back() {
        const BACK: i64 = 3_600_000;
        let late = |ms: u64| Now { wall: at(ms).wall - BACK, ..at(ms) };
        let old = |f: Flow| Flow { first: f.first - BACK, last: f.last - BACK, ..f };
        let mut t = closer_table();
        let doors = [udp(1, CLOSE, "0.0.0.0:53", "0.0.0.0:0"), udp(2, CLOSE, "0.0.0.0:51820", "0.0.0.0:0")];
        t.dump(&own(), &doors, at(100));
        // a tunnel that falls silent, and is over a minute later
        hear(&mut t, &[flow(1, UDP, "10.0.0.5:51820", FAR, [100, 200], 3000, 4000)], Known::Plain, at(4000));
        t.dump(&own(), &doors, at(65_000));
        t.tidy(at(65_000));
        assert_eq!(only(&t).state, State::Closed);
        // the clock is set back, and somebody new comes
        hear(&mut t, &[old(Flow { ours: Some(false), ..flow(2, UDP, "192.0.2.50:999", "10.0.0.5:53", [30, 60], 70_000, 70_000) })], Known::Plain, late(70_000));
        // the tunnel goes on (its flow keeps the latest time it has seen)
        for ms in [80_000, 81_000, 82_000] {
            hear(&mut t, &[flow(1, UDP, "10.0.0.5:51820", FAR, [100 + (ms - 79_000), 200], 3000, 4000)], Known::Plain, late(ms));
            t.dump(&own(), &doors, late(ms + 500));
            t.tidy(late(ms + 500));
        }
        let v = rows(&t);
        let new = v.iter().find(|c| c.local.port() == 53).unwrap();
        assert_eq!((new.opened, new.state), (Some(late(70_000).wall), State::Open), "it wasn't there before");
        let of: Vec<_> = v.iter().filter(|c| c.local.port() == 51820).map(|c| (c.state, c.tx)).collect();
        assert_eq!(of, [(State::Open, Some(3000)), (State::Closed, Some(100))]);
        t.last = late(90_000);
        assert_eq!(what(&t.changes()), [("opened", 51820), ("closed", 51820), ("opened", 53), ("opened", 51820)]);
    }

    /// Asking for the program of a packet reads every namespace's addresses now and then: nobody waits for the table then.
    #[test]
    fn the_table_is_free_while_addresses_are_read() {
        let e = Engine::start(Want { grace: None, ..Default::default() });
        wait_for("the list", || e.snapshot(0));
        let run = lock(&e.inner.life).run.clone().unwrap();
        // a machine with very many containers
        let many: Vec<closer::Space> = (0..3000).map(|n| (web(1000 + n), std::process::id(), false)).collect();
        // (on a busy machine this thread can have to wait for the processor as well: only what takes long each time was held)
        let mut tries = Vec::new();
        while tries.len() < 6 && tries.iter().all(|(reading, held): &(Duration, Duration)| *held >= *reading / 3) {
            let from = Instant::now();
            *lock(&run.spaces) = many.clone();
            let _ = closer::Survey::default().homes(&many, &[], &HashMap::new());
            let reading = from.elapsed();
            *lock(&run.spaces) = many.clone();
            tries.push(std::thread::scope(|s| {
                let asked = s.spawn(|| e.program(UDP, a("127.0.0.1:1"), a("127.0.0.1:2")));
                let mut longest = Duration::ZERO;
                while !asked.is_finished() {
                    let from = Instant::now();
                    drop(run.table());
                    longest = longest.max(from.elapsed());
                    std::thread::sleep(Duration::from_millis(1));
                }
                (reading, longest)
            }));
        }
        eprintln!("how long reading took, and the table was held: {tries:?}");
        assert!(tries.last().is_some_and(|(reading, held)| *held < *reading / 3), "how long reading took, and the table was held: {tries:?}");
    }

    /// An interface that isn't there is a reason, and who makes a socket is noted all the same.
    #[test]
    fn half_of_a_closer_look() {
        let e = Engine::start(Want { look: Some(Look { packets: true, iface: Some("nosuch0".into()), makers: true }), ..Default::default() });
        let l = wait_for("why no packets are read", || e.snapshot(0)?.status.closer.clone().filter(|l| l.no_packets.is_some()));
        let why = l.no_packets.unwrap();
        assert!(why.contains("nosuch0") || why.contains("root"), "{why}");
        assert!(l.program.is_some() || l.no_makers.is_some());
    }

    /// One that was told to stop because another is wanted says nothing of what it couldn't do: that would stand with the other.
    #[test]
    fn a_look_that_is_over_says_nothing_of_the_next() {
        let run = Run::new(Instant::now(), table());
        let says = |stop| {
            run.table().status.closer = Some(Looking::default());
            closer::watch(&run, &Look { packets: true, iface: Some("nosuch0".into()), makers: false }, &AtomicBool::new(stop));
            run.table().status.closer.clone().unwrap().no_packets
        };
        assert!(says(false).is_some());
        assert_eq!(says(true), None);
    }

    /// Looks that take longer than the pause between them don't keep the threads from stopping.
    #[test]
    fn looks_without_a_pause_stop() {
        let e = Engine::start(Want { grace: Some(Duration::from_millis(500)), changes: None, once: false, look: None });
        lock(&e.inner.life).run.clone().unwrap().late.store(true, Relaxed);
        wait_for("the threads to stop", || lock(&e.inner.life).run.is_none().then_some(()));
        // the same for one that is dropped
        let e = Engine::start(Want::default());
        let run = lock(&e.inner.life).run.clone().unwrap();
        run.late.store(true, Relaxed);
        wait_for("a list", || e.snapshot(0));
        drop(e);
        wait_for("the threads to let go", || (Arc::strong_count(&run) == 1).then_some(()));
    }

    /// A look that is asked for comes at once, whatever the pause.
    #[test]
    fn a_look_at_once() {
        let e = Engine::start(Want::default());
        let run = lock(&e.inner.life).run.clone().unwrap();
        run.slow.store(true, Relaxed);
        let mut last = wait_for("two lists", || e.snapshot(0).filter(|s| s.seq > 1));
        // until no more come
        while let Some(s) = (0..15).find_map(|_| {
            std::thread::sleep(Duration::from_millis(100));
            e.snapshot(last.seq)
        }) {
            last = s;
        }
        for _ in 0..3 {
            let (l, from) = (std::net::TcpListener::bind("127.0.0.1:0").unwrap(), Instant::now());
            let near = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            e.look_now();
            let s = wait_for("a list", || e.snapshot(last.seq));
            assert!(from.elapsed() < Duration::from_secs(5), "{:?}", from.elapsed());
            assert!(s.rows.iter().any(|c| c.local == near.local_addr().unwrap()), "read after it was asked for");
            last = s;
        }
        // one that is under way has asked the kernel already: it gives no list, the one after it does
        run.late.store(true, Relaxed);
        e.look_now();
        std::thread::sleep(Duration::from_millis(400));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let near = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        e.look_now();
        let s = wait_for("a list", || e.snapshot(last.seq));
        assert!(s.rows.iter().any(|c| c.local == near.local_addr().unwrap()), "begun before it was asked for");
        last = s;
        std::thread::sleep(Duration::from_millis(1300));
        assert!(e.snapshot(last.seq).is_none(), "one look each time");
    }

    /// A reader that is too slow: what it had no room for is told as lost, once.
    #[test]
    fn a_slow_reader() {
        let (tx, rx) = std::sync::mpsc::sync_channel(3);
        let e = Engine::start(Want { grace: Some(Duration::ZERO), changes: Some(tx), once: false, look: None });
        let mut l = Looker::new(e.inner.clone(), Arc::new(Run::new(Instant::now(), table())));
        wait_for("its own threads to stop", || {
            rx.try_iter().count();
            lock(&e.inner.life).run.is_none().then_some(())
        });
        std::thread::sleep(PATIENCE + Duration::from_millis(100));
        rx.try_iter().count();
        let c = |n| Change::Opened(Arc::new(Conn { local: SocketAddr::from(([10, 0, 0, 1], n)), ..(*sample().rows[0]).clone() }));
        l.send((1..=6).map(c).collect());
        assert!(l.lost);
        assert_eq!(what(&rx.try_iter().collect::<Vec<_>>()), [("opened", 1), ("opened", 2), ("opened", 3)]);
        l.send((7..=8).map(c).collect());
        assert!(!l.lost);
        assert_eq!(what(&rx.try_iter().collect::<Vec<_>>()), [("lost", 0), ("opened", 7), ("opened", 8)]);
        // the same when nothing happens after that, and not before there is room
        l.send((1..=6).map(c).collect());
        l.send(Vec::new());
        assert_eq!((l.lost, rx.try_iter().count()), (true, 3));
        l.send(Vec::new());
        l.send(Vec::new());
        assert_eq!((l.lost, what(&rx.try_iter().collect::<Vec<_>>())), (false, vec![("lost", 0)]));
        // a reader that has gone is no reason to wait
        drop(rx);
        let from = Instant::now();
        l.send((1..=100).map(c).collect());
        assert!(from.elapsed() < PATIENCE);
    }

    /// cargo test --release measure_a_look -- --ignored --nocapture
    #[test]
    #[ignore = "measures the time of a look with 20,000 and 100,000 sockets"]
    fn measure_a_look() {
        for n in [20_000u64, 100_000] {
            let mut t = Table::new(at(0), false);
            let mut v = many(1000, n);
            v.push(listener(1, "0.0.0.0:80"));
            let names = |i: u32| Some(Who { pid: Some(i % 50 + 2), name: format!("nginx{}", i % 50), program: "/usr/sbin/nginx".into(), unit: "nginx.service".into(), uid: Some(33), how: How::Holder, ..Default::default() });
            let mut worst = [Duration::ZERO; 3];
            let mut sum = [Duration::ZERO; 3];
            let mut last = Snapshot::default();
            for sec in 0..21u64 {
                // half of them move
                for s in v.iter_mut().step_by(2) {
                    s.tcp = s.tcp.map(|c| Tcp { rx: c.rx + 1000, ..c });
                }
                let from = Instant::now();
                t.dump(&own(), &v, at(sec * 1000));
                let a = from.elapsed();
                t.name_by(&names, true);
                t.tidy(at(sec * 1000));
                let b = from.elapsed();
                last = t.snapshot(sec, at(sec * 1000));
                let c = from.elapsed();
                for (k, d) in [a, b - a, c - b].into_iter().enumerate() {
                    if sec == 0 {
                        println!("{n} sockets, first look, part {k}: {d:.1?}");
                    } else {
                        worst[k] = worst[k].max(d);
                        sum[k] += d;
                    }
                }
            }
            println!("{n} sockets, {} rows, {} left out: dump {:.1?} (worst {:.1?}), names and tidy {:.1?} (worst {:.1?}), snapshot {:.1?} (worst {:.1?})", last.rows.len(), last.status.left_out, sum[0] / 20, worst[0], sum[1] / 20, worst[1], sum[2] / 20, worst[2]);
            let from = Instant::now();
            for s in v.iter().take(10_000) {
                t.close(&closing(s, 1 << 20, 0), None, at(30_000));
            }
            println!("{n} sockets: 10,000 closes in {:.1?}", from.elapsed());
        }
    }
}
