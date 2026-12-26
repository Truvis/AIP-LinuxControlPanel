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

use std::cmp::Reverse;
use std::collections::hash_map::{DefaultHasher, Entry};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    /// its program took the socket off it, to use it for another connection.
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
    /// the other end's FIN as one received, so `rx` can be one too many once that end is done.
    pub rx: Option<u64>,
    pub tx: Option<u64>,
    /// Bytes a second since the look before; None before the second look, for UDP and once closed.
    pub rx_rate: Option<f64>,
    pub tx_rate: Option<f64>,
    pub rtt_us: Option<u32>,
    /// Segments sent again.
    pub resent: Option<u32>,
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
/// sockets do that all the time: such a one stays one row.
fn another(c: &Conn, s: &Sock) -> bool {
    // what a close message leaves out says nothing
    let (ip, port, own) = (s.remote.ip(), s.remote.port(), s.local.port());
    s.l4 == TCP && ((ip != c.remote.ip() && !ip.is_unspecified()) || (port != c.remote.port() && port != 0) || (own != c.local.port() && own != 0))
}

/// Something that listens.
struct Door {
    l4: u8,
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
    fn see(&mut self, s: &Sock, place: &Place, look: u64) {
        let new = || Door { l4: s.l4, addr: s.local, inode: s.inode, who: Who { uid: s.inode.and(s.uid), place: place.clone(), ..Default::default() }, look };
        match self.all.entry(s.cookie) {
            Entry::Occupied(mut e) if e.get().addr == s.local && e.get().l4 == s.l4 => e.get_mut().look = look,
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
        let exact = self.at(l4, to).next().is_some_and(|d| d.addr.ip() == to.ip());
        let mut found: Option<&Who> = None;
        let mut hidden = None;
        for (n, d) in self.at(l4, to).take_while(|d| !exact || d.addr.ip() == to.ip()).enumerate() {
            if n == SHARED_MAX {
                return None;
            }
            match d.who.how {
                How::Holder => match found {
                    Some(f) if f.name != d.who.name || f.program != d.who.program => return None,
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
            (Some(w), None) => Some(Who { how: How::Listener, ..w.clone() }),
            (None, w) => w.cloned(),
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
}

impl Row {
    fn new(id: u64, s: &Sock, place: &Place, opened: Option<i64>, out: Option<bool>, look: u64, now: Now) -> Row {
        let who = Who { uid: s.inode.and(s.uid), place: place.clone(), ..Default::default() };
        let conn = Conn { id, l4: s.l4, local: s.local, remote: s.remote, state: state_of(s.state), kernel_state: word(s.state), opened, closed: None, end: End::Not, out, who, rx: s.tcp.map(|t| t.rx), tx: s.tcp.map(|t| t.tx), rx_rate: None, tx_rate: None, rtt_us: s.tcp.map(|t| t.rtt_us).filter(|t| *t > 0), resent: s.tcp.map(|t| t.resent) };
        Row { opened: conn.state != State::New, conn: Arc::new(conn), inode: s.inode, let_go: false, look, base: s.tcp.map(|t| (now.mono, t.rx, t.tx)), missing: None, named: false, sure: proof(s).is_some() }
    }

    /// Which side started it, by this look's or message's `s`: what is proven stands, also against what was
    /// guessed before.
    fn turn(&mut self, s: &Sock, guess: impl FnOnce() -> Option<bool>) {
        if self.sure {
            return;
        }
        let proven = proof(s);
        let out = proven.or(s.tcp.and_then(|t| t.seems)).or(self.conn.out).or_else(guess);
        self.sure = proven.is_some();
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
                    if past >= RATE_MIN {
                        let rate = |n: u64, o: u64| Some(n.saturating_sub(o) as f64 / past.as_secs_f64());
                        (rx_rate, tx_rate) = (rate(r, br), rate(w, bw));
                        self.base = Some((now.mono, r, w));
                    }
                }
                None => self.base = Some((now.mono, r, w)),
            }
            (rx, tx) = (Some(r), Some(w));
        }
        let state = state_of(s.state);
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

    /// Look its program up. `me`: whose processes can be looked into; None: everybody's (root).
    fn find(&mut self, holder: &dyn Fn(u32) -> Option<Who>, me: Option<u32>, doors: Option<&Doors>, place: &Place) {
        let c = &*self.conn;
        let of = |how| Who { uid: c.who.uid, place: place.clone(), how, ..Default::default() };
        let over = c.state.over();
        let came_in = || if c.out == Some(false) { doors.and_then(|d| d.behind(c.l4, c.local)) } else { None };
        let hidden = me.is_some_and(|m| c.who.uid.is_some_and(|u| u != m));
        // that nobody finds a process with one which is closed says nothing about whose it was
        let answer = |w: &Who| w.how != How::NotYet && (!matches!(w.how, How::Nobody | How::NeedsRoot) || !(over || self.let_go));
        let who = if let Some(w) = self.inode.and_then(holder).filter(answer) {
            self.named = true;
            adopt(w, c.who.uid, place)
        } else if self.named {
            return;
        } else if over || self.let_go {
            // nobody can find it any more; the listener's name may still come
            match came_in() {
                Some(w) => {
                    self.named = over;
                    w
                }
                None if hidden => of(How::NeedsRoot),
                None => {
                    self.named = over && self.inode.is_none() && c.out == Some(true);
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
    rows: HashMap<u64, Row>,
    /// Connections left out, now and at the look before: their cookies in order.
    left: Vec<u64>,
    left_before: Vec<u64>,
    /// How many of them have closed since, and how many more there are than are remembered.
    left_closed: usize,
    left_more: usize,
    doors: Doors,
}

impl Room {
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
    /// What each number is, and the namespaces that have one.
    numbers: HashMap<i32, Place>,
    numbered: HashSet<u64>,
    closed: HashMap<Key, Over>,
    told: Memory,
    missed: Memory,
    events: Option<VecDeque<Event>>,
    /// The IDs of containers whose names an engine is asked for, now or in a moment.
    asked: HashSet<String>,
}

impl Table {
    /// `keep_changes`: remember each [`Change`] until [`Table::changes`] takes it.
    pub fn new(now: Now, keep_changes: bool) -> Table {
        let mut t = Table { status: Status { since: now.wall, ..Default::default() }, ports: OWN_PORTS, me: crate::util::euid(), last: now, rounds: 0, next_id: 1, next_sid: OWN, rooms: Vec::new(), at: HashMap::new(), numbers: HashMap::new(), numbered: HashSet::new(), closed: HashMap::new(), told: Memory::default(), missed: Memory::default(), events: keep_changes.then(VecDeque::new), asked: HashSet::new() };
        t.room(&Place::default());
        t
    }

    /// The same list begun anew: numbers of rows go on, so that none is used twice.
    fn anew(&self, now: Now) -> Table {
        Table { next_id: self.next_id, ports: self.ports, me: self.me, ..Table::new(now, self.events.is_some()) }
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
        self.rooms.push(Room { sid: self.next_sid, place: place.clone(), look: 0, unread: false, first: None, rows: HashMap::new(), left: Vec::new(), left_before: Vec::new(), left_closed: 0, left_more: 0, doors: Doors::default() });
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
            self.closed.insert((BEFORE, o.row.conn.id), o);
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
        r.unread = false;
        if already {
            r.first = Some(now.mono);
        }
        let (sid, look) = (r.sid, r.look);
        for s in socks.iter().filter(|s| is_door(s)) {
            r.doors.see(s, &r.place, look);
        }
        r.doors.age(look);
        let mut new = Vec::new();
        let mut again: HashSet<u64> = HashSet::new();
        for (n, s) in socks.iter().enumerate().filter(|(_, s)| is_conn(s, by_proc)) {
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
        let mut events = Vec::new();
        let r = &mut self.rooms[i];
        for (n, out) in new {
            let s = &socks[n];
            if let Entry::Vacant(e) = r.rows.entry(s.cookie) {
                let known = already || full || r.left_before.binary_search(&s.cookie).is_ok();
                let row = Row::new(self.next_id, s, &r.place, (!known).then_some(now.wall), out, r.look, now);
                self.next_id += 1;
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
            o.row.find(&|_| None, self.status.not_root.then_some(self.me), r.map(|r| &r.doors), &place);
        }
        let memory = if told { &mut self.told } else { &mut self.missed };
        memory.add(key, o.row.conn.local.port(), o.at);
        if new {
            self.event(key, Change::Opened(o.row.conn.clone()));
        }
        self.event(key, Change::Closed(o.row.conn.clone()));
        self.closed.insert(key, o);
        // the message thread can hand over many between two looks
        if self.closed.len() >= 2 * CLOSED_MAX {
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

    /// The kernel dropped messages.
    pub fn lost(&mut self, now: Now) {
        self.status.lost_at = Some(now.wall);
        self.event((SOMEWHERE, 0), Change::Lost);
    }

    /// The numbers close messages carry, and which namespace each is.
    pub fn numbers(&mut self, of: HashMap<i32, Place>) {
        self.numbered = of.values().map(|p| p.ns).collect();
        self.numbers = of;
        // messages that came before their number was known; a number is given again, so only lately
        let since = self.last.mono.saturating_sub(Duration::from_secs(5));
        let late: Vec<(Key, Place)> = self.closed.iter().filter(|(_, o)| o.sid == SOMEWHERE && o.at >= since).filter_map(|(k, o)| Some((*k, self.numbers.get(&o.nsid?)?.clone()))).collect();
        for (k, place) in late {
            let i = self.room(&place);
            let sid = self.rooms[i].sid;
            if let Some(o) = self.closed.get_mut(&k) {
                o.sid = sid;
                Arc::make_mut(&mut o.row.conn).who.place = place;
            }
        }
    }

    /// The other namespaces there are now: connections in one that has gone are over.
    pub fn only(&mut self, alive: &[u64], now: Now) {
        self.last = now;
        let alive: HashSet<u64> = alive.iter().copied().collect();
        let stays = |r: &Room| r.sid == OWN || alive.contains(&r.place.ns);
        let gone: Vec<usize> = (0..self.rooms.len()).filter(|i| !stays(&self.rooms[*i])).collect();
        if gone.is_empty() {
            return;
        }
        for i in gone {
            let mut rows: Vec<(u64, Row)> = self.rooms[i].rows.drain().collect();
            rows.sort_unstable_by_key(|(_, row)| row.conn.id);
            for (cookie, row) in rows {
                // the kernel can go on closing it for minutes, and its message has a number nobody knows then
                self.missed.add((SOMEWHERE, cookie), row.conn.local.port(), now.mono);
                self.end(i, cookie, row, None, now);
            }
        }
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
        for r in &mut self.rooms {
            for d in r.doors.all.values_mut().filter(|d| again || d.who.how != How::Holder) {
                if let Some(w) = d.inode.and_then(holder).filter(|w| w.how != How::NotYet) {
                    d.who = adopt(w, d.who.uid, &r.place);
                } else if d.who.how != How::Holder {
                    d.who.how = if me.is_some_and(|m| d.who.uid.is_some_and(|u| u != m)) { How::NeedsRoot } else { How::NotYet };
                }
            }
            for row in r.rows.values_mut().filter(|row| again || !row.named) {
                row.find(holder, me, Some(&r.doors), &r.place);
            }
        }
        let since = self.last.mono.saturating_sub(Duration::from_secs(10));
        for o in self.closed.values_mut().filter(|o| !o.row.named) {
            let r = Self::by_sid(&self.rooms, o.sid).filter(|r| r.look > 0);
            let c = &o.row.conn;
            if c.out.is_none()
                && let Some(r) = r
                && let Some(out) = direction(Some(&r.doors), if r.sid == OWN { self.ports } else { OWN_PORTS }, c.l4, 7, false, c.local, c.remote)
            {
                Arc::make_mut(&mut o.row.conn).out = Some(out);
            }
            let place = o.row.conn.who.place.clone();
            o.row.find(holder, me, r.map(|r| &r.doors), &place);
            // the finder has been asked; only a listener's name can still come, or which namespace it was in
            o.row.named |= o.at < since || ((r.is_some() || place.ns != 0) && o.row.conn.out != Some(false));
        }
    }

    /// Forget closed connections that are too old or too many. It ends a look.
    pub fn tidy(&mut self, now: Now) {
        self.last = now;
        self.rounds += 1;
        self.closed.retain(|_, o| now.mono.saturating_sub(o.at) <= CLOSED_FOR);
        self.trim();
        self.told.older(now.mono.saturating_sub(GONE_FOR));
    }

    /// Down to [`CLOSED_MAX`]: connections made from here stay longest, then those whose own program is
    /// known, then those with the listener's name; a flood from outside pushes out only its own kind.
    fn trim(&mut self) {
        let Some(many) = self.closed.len().checked_sub(CLOSED_MAX).filter(|n| *n > 0) else { return };
        let worth = |c: &Conn| match c.who.how {
            _ if c.local_only() => 0,
            _ if c.out == Some(true) => 4,
            How::Holder => 3,
            _ if c.who.pid.is_some() => 2,
            _ => 1,
        };
        let mut all: Vec<(u8, Duration, u64, Key)> = self.closed.iter().map(|(k, o)| (worth(&o.row.conn), o.at, o.row.conn.id, *k)).collect();
        all.select_nth_unstable(many - 1);
        for (_, _, _, k) in &all[..many] {
            self.closed.remove(k);
        }
    }

    /// The list as it is now.
    pub fn snapshot(&self, seq: u64, now: Now) -> Snapshot {
        let open = || self.rooms.iter().flat_map(|r| r.rows.values());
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
        let status = Status { open: open().count() + left_out, closed: self.closed.len(), left_out, unseen, ..self.status.clone() };
        Snapshot { seq, at: now.wall, rows: rows.into_iter().map(|r| r.3.clone()).collect(), udp, status }
    }

    /// What happened since the last call, in order. A change whose program is still being looked up, or
    /// its container's name, is held back for up to [`NAME_WAIT`], and those after it too.
    pub fn changes(&mut self) -> Vec<Change> {
        let mut out = Vec::new();
        let Some(events) = &mut self.events else { return out };
        while let Some(e) = events.front_mut() {
            let row = |id| self.closed.get(&e.key).map(|o| &o.row).or_else(|| Self::by_sid(&self.rooms, e.key.0)?.rows.get(&e.key.1)).filter(|r| r.conn.id == id);
            if let Change::Already(c) | Change::Opened(c) | Change::Closed(c) = &mut e.change
                && let Some(r) = row(c.id)
            {
                let looking = !r.named && matches!(r.conn.who.how, How::NotYet | How::Gone) || self.asked.contains(&r.conn.who.place.id);
                if looking && self.last.mono.saturating_sub(e.at) < NAME_WAIT {
                    break;
                }
                if c.who != r.conn.who || c.out != r.conn.out {
                    let c = Arc::make_mut(c);
                    (c.who, c.out) = (r.conn.who.clone(), r.conn.out);
                }
            }
            out.extend(events.pop_front().map(|e| e.change));
        }
        out
    }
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
fn worked() -> Duration {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes into the timespec it is given, and leaves it when it fails.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    Duration::new(t.tv_sec.max(0) as u64, t.tv_nsec as u32)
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
}

/// The threads' common ground, from a start to its stop.
struct Run {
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
}

impl Run {
    fn new(began: Instant, table: Table) -> Run {
        Run { began, table: Mutex::new(table), orders: Mutex::default(), bell: Condvar::new(), by_proc: AtomicBool::new(false), #[cfg(test)] trip: AtomicBool::new(false), #[cfg(test)] slow: AtomicBool::new(false), #[cfg(test)] late: AtomicBool::new(false), ready: AtomicBool::new(false), everywhere: AtomicBool::new(false) }
    }
    fn now(&self) -> Now {
        clock(self.began)
    }
    /// Wait; true when it is time to stop.
    fn wait(&self, d: Duration) -> bool {
        self.bell.wait_timeout_while(lock(&self.orders), d, |o| !o.stop).unwrap_or_else(|e| e.into_inner()).0.stop
    }
    /// The same between two looks; it ends early when one is asked for.
    fn rest(&self, d: Duration) -> bool {
        self.bell.wait_timeout_while(lock(&self.orders), d, |o| !o.stop && !o.look).unwrap_or_else(|e| e.into_inner()).0.stop
    }
    /// Whether a look was asked for; `done`: this is it.
    fn asked(&self, done: bool) -> bool {
        let mut o = lock(&self.orders);
        let asked = o.look;
        o.look &= !done;
        asked
    }
    fn is_off(&self) -> bool {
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
        let read = closes.next(wait, &mut |s: Sock, nsid| batch.push((s, nsid, run.now())));
        if let Err(e) = read {
            // what came before it is true, and nobody knows what came after
            let mut t = lock(&run.table);
            batch.drain(..).for_each(|(s, nsid, at)| t.close(&s, nsid, at));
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
                for (s, nsid, at) in batch.drain(..) {
                    t.close(&s, nsid, at);
                }
                if std::mem::take(&mut lost) {
                    t.lost(run.now());
                }
            }
        }
        if let Some(d) = flood.add(new, run.began.elapsed()) {
            let mut t = lock(&run.table);
            for (s, nsid, at) in batch.drain(..) {
                t.close(&s, nsid, at);
            }
            return Ok(Some(d));
        }
        if new > 0 && run.wait(BATCH_REST) {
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
}

impl Looker {
    fn new(inner: Arc<Inner>, run: Arc<Run>) -> Looker {
        let own = Place { ns: ns_of("self").unwrap_or(0), ..Default::default() };
        let mut finder = Finder::new(Path::new("/proc"));
        if inner.once {
            finder.hurry();
        }
        Looker { inner, run, root: crate::util::is_root(), own, finder, diag: None, others: Others(Vec::new()), socks: Vec::new(), udp_by_proc: false, looks: 0, failures: 0, lost: false, hurry: false, put_off: false }
    }

    fn run(mut self) {
        // what closes during the first look shall be heard already
        while !self.run.ready.load(Relaxed) && self.run.began.elapsed() < Duration::from_millis(300) {
            if self.run.wait(Duration::from_millis(5)) {
                return;
            }
        }
        loop {
            let (from, before) = (Instant::now(), worked());
            self.hurry |= self.run.asked(true);
            let done = catch_unwind(AssertUnwindSafe(|| self.look())).unwrap_or_else(|p| {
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
            // neither a stop nor a look that is asked for waits for a long pause; and where a look takes longer
            // than the pause (a machine under load), it is still seen that nobody looks any more
            loop {
                let left = next.saturating_duration_since(Instant::now());
                if self.run.rest(left.min(Duration::from_secs(1))) || self.inner.idle(&self.run) {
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

    /// One look: what the reading cost, without the search for programs, which has a budget of its own.
    fn look(&mut self) -> Result<Duration, String> {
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
        let unnamed = lock(&self.run.table).unnamed();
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
            if !self.put_off {
                self.inner.publish(|seq, _| t.snapshot(seq, now));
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
        if self.run.everywhere.load(Relaxed) {
            for o in self.others.0.iter_mut().filter(|o| o.number.is_none()) {
                o.number = nsid_of(&o.way);
            }
        }
        let numbers = self.others.0.iter().filter_map(|o| Some((o.number?, o.place.clone()))).collect();
        lock(&self.run.table).numbers(numbers);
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
        let inner = Arc::new(Inner { grace: w.grace, changes: w.changes, once: w.once, life: Mutex::new(life), latest: Mutex::new((0, None)) });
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

    /// The newest list, unless its number is `seen`.
    pub fn snapshot(&self, seen: u64) -> Option<Arc<Snapshot>> {
        lock(&self.inner.latest).1.clone().filter(|s| s.seq != seen)
    }
}

impl Drop for Engine {
    /// The threads end by themselves: whoever quits doesn't wait for them.
    fn drop(&mut self) {
        if let Some(run) = lock(&self.inner.life).run.take() {
            run.stop();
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
            // with those that have no other end, which aren't in the list
            p.udp = p.udp.max(p.pid.and_then(|pid| s.udp.get(&pid)).copied().unwrap_or(0));
            p
        })
        .collect();
    v.sort_by(|a, b| (b.rx_rate + b.tx_rate).total_cmp(&(a.rx_rate + a.tx_rate)).then(b.rx.saturating_add(b.tx).cmp(&a.rx.saturating_add(a.tx))).then_with(|| (&a.name, a.pid, &a.place).cmp(&(&b.name, b.pid, &b.place))));
    v
}

/// Twelve invented connections that cover what the page and the commands must show, for their tests.
#[cfg(test)]
pub fn sample() -> Snapshot {
    let a = |s: &str| s.parse::<SocketAddr>().unwrap();
    let now = 1_798_250_000_000i64;
    let who = |pid: u32, name: &str, program: &str, unit: &str, how: How| Who { pid: (pid > 0).then_some(pid), start: 0, name: name.into(), program: program.into(), unit: unit.into(), uid: Some(if pid == 4121 { 1000 } else { 0 }), place: Place { ns: 1, ..Default::default() }, how };
    let web = Place { ns: 9, engine: "docker", id: "3f2a91c04b7e".repeat(5) + "3f2a", name: "web".into() };
    let base = Conn { id: 0, l4: TCP, local: a("10.0.0.5:1"), remote: a("10.0.0.9:1"), state: State::Open, kernel_state: "ESTAB", opened: None, closed: None, end: End::Not, out: Some(true), who: Who::default(), rx: Some(0), tx: Some(0), rx_rate: Some(0.0), tx_rate: Some(0.0), rtt_us: Some(1000), resent: Some(0) };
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
        t.dump(&own(), &[door, says(&hidden, Some(false))], at(2000));
        assert_eq!(of(&t, 1).out, Some(false));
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
        let e = Engine::start(Want { grace: Some(Duration::from_millis(1500)), changes: None, once: false });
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

    /// Looks that take longer than the pause between them don't keep the threads from stopping.
    #[test]
    fn looks_without_a_pause_stop() {
        let e = Engine::start(Want { grace: Some(Duration::from_millis(500)), changes: None, once: false });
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
        let e = Engine::start(Want { grace: Some(Duration::ZERO), changes: Some(tx), once: false });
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
