// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Capture: packets off the wire (or out of a pcap or pcapng file), each decoded into a
//! line, and summed up into conversations, hosts, names and protocols.
//!
//! **Nothing here looks at a packet.** The panel, or the command, opens the packet socket or the file as
//! whoever it is, and hands it to a process of its own that has given up every right
//! ([`crate::sys::capworker`]): that one filters, decodes and adds up ([`crate::sys::caplook`]), and may be
//! taken over by a packet without anybody gaining anything. This is the other side ([`Capture`]): it starts
//! that process, believes of what it says only what can be, keeps the sums, and adds what only this side
//! knows, the program behind each connection (from the live list of connections, [`conns::Engine`]) and
//! the names of the interfaces.
//!
//! Also here: the filter's words, which both sides read.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::sys::capwire::{self, FromWorker, Rows, Shown, Why};
use crate::sys::capworker::{self, Feed, Order, Worker};
use crate::sys::conns;
use crate::sys::decode::{Head, NameBy, ip_proto_name};
use crate::sys::flow::{self, Key, Place};
use crate::sys::proto::{self, APPS};
use crate::sys::who::Who;
use crate::sys::{pcapfile, pktsock};

pub use crate::sys::pktsock::SNAP_MAX;

/// Directions, as sll_pkttype gives them (linux/if_packet.h; the same numbers as SLL2's).
pub const DIR_NAMES: [&str; 5] = ["in", "bcast", "mcast", "other", "out"];

// ---------------------------------------------------------------- filters

/// Which end an address or port is matched at.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum End {
    Either,
    Src,
    Dst,
}

/// A filter: tcpdump's simple words, and the application protocols decoded.
#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
    Not(Box<Filter>),
    Host(End, IpAddr),
    Net(End, IpAddr, u8),
    Port(End, u16, u16),
    Proto(String),
}

/// The protocol words a filter knows: those of the network and transport, and every protocol of the one table
/// ([`APPS`]). The form and the error say the same words.
pub static FILTER_PROTOS: LazyLock<Vec<&'static str>> = LazyLock::new(|| ["ip", "ip6", "tcp", "udp", "icmp", "icmp6", "arp"].into_iter().chain(APPS.iter().map(|a| a.word)).collect());

/// Parse a filter: `host A`, `src|dst host A`, `net A/N`, `port N`, `portrange N-M`, `src|dst
/// port N`, a protocol word, combined with `and` (or nothing), `or`, `not` and parentheses
/// (`&&`, `||`, `!` too). Addresses are numbers: nothing is looked up. Empty: no filter.
pub fn parse_filter(s: &str) -> Result<Option<Filter>, String> {
    let spaced = s.replace('(', " ( ").replace(')', " ) ");
    let toks: Vec<String> = spaced
        .split_whitespace()
        .map(|t| match t {
            "&&" => "and".into(),
            "||" => "or".into(),
            "!" => "not".into(),
            t => t.to_ascii_lowercase(),
        })
        .collect();
    if toks.is_empty() {
        return Ok(None);
    }
    if toks.len() > 64 {
        return Err("a filter of 64 words at most".into());
    }
    let mut i = 0;
    let f = or_expr(&toks, &mut i, 0)?;
    if i < toks.len() {
        return Err(format!("{}: not expected here", crate::util::sanitize(&toks[i])));
    }
    Ok(Some(f))
}

fn or_expr(t: &[String], i: &mut usize, depth: usize) -> Result<Filter, String> {
    let mut a = and_expr(t, i, depth)?;
    while t.get(*i).map(String::as_str) == Some("or") {
        *i += 1;
        let b = and_expr(t, i, depth)?;
        a = Filter::Or(Box::new(a), Box::new(b));
    }
    Ok(a)
}

fn and_expr(t: &[String], i: &mut usize, depth: usize) -> Result<Filter, String> {
    let mut a = unary(t, i, depth)?;
    loop {
        match t.get(*i).map(String::as_str) {
            Some("and") => *i += 1,
            // juxtaposition is "and" too: "tcp port 443"
            Some(w) if w != "or" && w != ")" => {}
            _ => break,
        }
        let b = unary(t, i, depth)?;
        a = Filter::And(Box::new(a), Box::new(b));
    }
    Ok(a)
}

fn unary(t: &[String], i: &mut usize, depth: usize) -> Result<Filter, String> {
    if depth > 16 {
        return Err("parentheses nested too deep".into());
    }
    let w = t.get(*i).cloned().ok_or("the filter ends too soon")?;
    *i += 1;
    let next = |i: &mut usize| -> Result<String, String> {
        let v = t.get(*i).cloned().ok_or_else(|| format!("{w} needs a value"))?;
        *i += 1;
        Ok(v)
    };
    match w.as_str() {
        "not" => Ok(Filter::Not(Box::new(unary(t, i, depth + 1)?))),
        "(" => {
            let f = or_expr(t, i, depth + 1)?;
            if t.get(*i).map(String::as_str) != Some(")") {
                return Err("a ( without its )".into());
            }
            *i += 1;
            Ok(f)
        }
        "src" | "dst" => {
            let end = if w == "src" { End::Src } else { End::Dst };
            let mut kind = next(i)?;
            if kind.parse::<IpAddr>().is_ok() {
                *i -= 1;
                kind = "host".into();
            }
            prim(&kind, end, &next(i)?)
        }
        "host" | "net" | "port" | "portrange" => prim(&w, End::Either, &next(i)?),
        p if FILTER_PROTOS.contains(&p) => Ok(Filter::Proto(p.into())),
        other => Err(format!("{}: not a filter word (host, net, port, portrange, src, dst, and, or, not, {})", crate::util::sanitize(other), FILTER_PROTOS.join(", "))),
    }
}

fn prim(kind: &str, end: End, v: &str) -> Result<Filter, String> {
    let bad = || format!("{kind} {}: not valid", crate::util::sanitize(v));
    match kind {
        "host" => v.parse::<IpAddr>().map(|a| Filter::Host(end, a)).map_err(|_| format!("host {}: an IP address (names aren't looked up)", crate::util::sanitize(v))),
        "net" => {
            let (a, n) = v.split_once('/').ok_or_else(bad)?;
            let a: IpAddr = a.parse().map_err(|_| bad())?;
            let n: u8 = n.parse().map_err(|_| bad())?;
            if n > if a.is_ipv4() { 32 } else { 128 } {
                return Err(bad());
            }
            Ok(Filter::Net(end, a, n))
        }
        "port" => v.parse::<u16>().map(|p| Filter::Port(end, p, p)).map_err(|_| bad()),
        "portrange" => {
            let (a, b) = v.split_once('-').ok_or_else(bad)?;
            let (a, b): (u16, u16) = (a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?);
            if a > b {
                return Err(bad());
            }
            Ok(Filter::Port(end, a, b))
        }
        _ => Err(format!("{kind}: src and dst go with host, net or port")),
    }
}

fn in_net(a: IpAddr, net: IpAddr, n: u8) -> bool {
    match (a, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => n == 0 || (u32::from(a) ^ u32::from(b)) >> (32 - u32::from(n)) == 0,
        (IpAddr::V6(a), IpAddr::V6(b)) => n == 0 || (u128::from(a) ^ u128::from(b)) >> (128 - u32::from(n)) == 0,
        _ => false,
    }
}

/// What a filter is held against.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    pub head: Head<'a>,
    pub arp: bool,
    /// The word of its application protocol, "" for none; None: nobody has looked yet.
    pub app: Option<&'a str>,
}

impl Filter {
    /// Does it ask what the bytes of a connection say?
    pub fn asks_for_app(&self) -> bool {
        match self {
            Filter::And(a, b) | Filter::Or(a, b) => a.asks_for_app() || b.asks_for_app(),
            Filter::Not(a) => a.asks_for_app(),
            Filter::Proto(p) => APPS.iter().any(|a| a.word == p),
            Filter::Host(..) | Filter::Net(..) | Filter::Port(..) => false,
        }
    }
}

/// Whether a packet passes a filter; None: that depends on its application protocol, which isn't known.
pub fn judge(f: &Filter, x: &Facts) -> Option<bool> {
    let h = &x.head;
    let ends = |end: End, ok: &dyn Fn(IpAddr) -> bool| match h.src.zip(h.dst) {
        Some((s, t)) => match end {
            End::Either => ok(s) || ok(t),
            End::Src => ok(s),
            End::Dst => ok(t),
        },
        None => false,
    };
    Some(match f {
        Filter::And(a, b) => match (judge(a, x), judge(b, x)) {
            (Some(false), _) | (_, Some(false)) => false,
            (Some(true), Some(true)) => true,
            _ => return None,
        },
        Filter::Or(a, b) => match (judge(a, x), judge(b, x)) {
            (Some(true), _) | (_, Some(true)) => true,
            (Some(false), Some(false)) => false,
            _ => return None,
        },
        Filter::Not(a) => !judge(a, x)?,
        Filter::Host(end, a) => ends(*end, &|x| x == *a),
        Filter::Net(end, a, n) => ends(*end, &|x| in_net(x, *a, *n)),
        Filter::Port(end, lo, hi) => h.ports().is_some_and(|(s, t)| {
            let r = |p: u16| (*lo..=*hi).contains(&p);
            match end {
                End::Either => r(s) || r(t),
                End::Src => r(s),
                End::Dst => r(t),
            }
        }),
        Filter::Proto(p) => {
            // a later piece of a packet says nothing about what is in it
            let l4 = if h.piece { 0 } else { h.l4 };
            match p.as_str() {
                "ip" => h.l3 == 4,
                "ip6" => h.l3 == 6,
                "tcp" => l4 == 6,
                "udp" => l4 == 17,
                "icmp" => l4 == 1,
                "icmp6" => l4 == 58,
                "arp" => x.arp,
                // the three speak the same messages
                "dns" => matches!(x.app?, "dns" | "mdns" | "llmnr"),
                p => x.app? == p,
            }
        }
    })
}

// ---------------------------------------------------------------- summaries

/// A conversation: one protocol between two endpoints, both ways.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Flow {
    pub proto: String,
    /// The endpoint that began, as far as that can be told, and the other.
    pub a: String,
    pub b: String,
    pub packets_ab: u64,
    pub packets_ba: u64,
    pub bytes_ab: u64,
    pub bytes_ba: u64,
    pub first: f64,
    pub last: f64,
    /// The local program, where one was named.
    pub program: String,
    /// The site or host: what a TLS or QUIC client asked for, an HTTP host, a DNS question, or the name an address
    /// was given for by a DNS answer seen before.
    pub name: String,
    /// More about the protocol, in words of our own, and how the name is known.
    #[serde(skip)]
    pub note: String,
    #[serde(skip)]
    pub name_by: Option<NameBy>,
    #[serde(skip)]
    pub key: Option<Key>,
    /// Its program is known, and won't change.
    #[serde(skip)]
    named: bool,
    /// The counts of each number the tracker gave it: one that had to go and went on got a new one, and counted from 0.
    #[serde(skip)]
    parts: Vec<(u64, [u64; 4])>,
}

/// A host: what it sent and received.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Host {
    pub sent: u64,
    pub received: u64,
    pub packets: u64,
}

/// A name seen: how often, when, by whom.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Name {
    pub kind: String,
    pub name: String,
    pub count: u64,
    pub first: f64,
    pub last: f64,
    /// The address that asked (the client end).
    pub client: String,
    pub program: String,
    #[serde(skip)]
    pub key: Option<Key>,
    #[serde(skip)]
    named: bool,
}

/// Everything a capture adds up. The process that reads packets has its limits; these here hold also when it
/// was taken over.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub packets: u64,
    pub bytes: u64,
    /// Per protocol (as the list shows it): packets, bytes.
    pub protos: BTreeMap<String, (u64, u64)>,
    /// By a key of their own, made of the protocol and both ends.
    pub flows: HashMap<String, Flow>,
    pub hosts: HashMap<String, Host>,
    pub names: HashMap<String, Name>,
    /// Flows, hosts and names left out once the limits were reached.
    pub untracked: u64,
    /// Of those, the ones left out on this side.
    left_here: u64,
}

impl Stats {
    /// Conversations with their keys, those with the most bytes first. Of equals always the same one: two readings of a file give the
    /// same text, and no row of a page jumps.
    pub fn busiest_flows(&self) -> Vec<(&String, &Flow)> {
        let mut v: Vec<_> = self.flows.iter().collect();
        v.sort_by(|a, b| (b.1.bytes_ab + b.1.bytes_ba).cmp(&(a.1.bytes_ab + a.1.bytes_ba)).then(a.0.cmp(b.0)));
        v
    }
    /// The same of hosts.
    pub fn busiest_hosts(&self) -> Vec<(&String, &Host)> {
        let mut v: Vec<_> = self.hosts.iter().collect();
        v.sort_by(|a, b| (b.1.sent + b.1.received).cmp(&(a.1.sent + a.1.received)).then(a.0.cmp(b.0)));
        v
    }
    /// Names, those seen most often first.
    pub fn busiest_names(&self) -> Vec<(&String, &Name)> {
        let mut v: Vec<_> = self.names.iter().collect();
        v.sort_by(|a, b| b.1.count.cmp(&a.1.count).then(a.1.name.cmp(&b.1.name)).then(a.0.cmp(b.0)));
        v
    }
}

const FLOWS_MAX: usize = 20_000;
const HOSTS_MAX: usize = 5_000;
const NAMES_MAX: usize = 5_000;
const PROTOS_MAX: usize = 300;

/// A sum that the process sent, for [`Stats::add`].
pub struct Sum(FromWorker);

impl Stats {
    /// Take in a sum. Each has everything counted so far, so it replaces the one before.
    pub fn add(&mut self, s: Sum) {
        match s.0 {
            FromWorker::Flow(f) => self.flow(*f),
            FromWorker::Host(h) => {
                let k = h.ip.to_string();
                if self.hosts.len() < HOSTS_MAX || self.hosts.contains_key(&k) {
                    self.hosts.insert(k, Host { sent: h.sent, received: h.received, packets: h.packets });
                } else {
                    self.left_here += 1;
                }
            }
            FromWorker::Name(n) => {
                let k = format!("{} {}", n.kind, n.name);
                if self.names.len() < NAMES_MAX || self.names.contains_key(&k) {
                    let (program, named) = self.names.remove(&k).map(|n| (n.program, n.named)).unwrap_or_default();
                    self.names.insert(k, Name { named, kind: n.kind, name: n.name, count: n.count, first: n.first as f64 / 1e3, last: n.last as f64 / 1e3, client: n.client.map(|c| c.to_string()).unwrap_or_default(), program, key: n.key });
                } else {
                    self.left_here += 1;
                }
            }
            FromWorker::Proto(p) => {
                if self.protos.len() < PROTOS_MAX || self.protos.contains_key(&p.proto) {
                    self.protos.insert(p.proto, (p.packets, p.bytes));
                } else {
                    self.left_here += 1;
                }
            }
            FromWorker::Beat(b) => self.counts(&b),
            _ => {}
        }
    }

    fn counts(&mut self, b: &capwire::Beat) {
        (self.packets, self.bytes, self.untracked) = (b.passed, b.bytes, b.left_out + self.left_here);
    }

    /// The last counters.
    pub fn over(&mut self, e: &Ended) {
        (self.packets, self.bytes, self.untracked) = (e.passed, e.bytes, e.left_out + self.left_here);
    }

    fn flow(&mut self, f: flow::Flow) {
        let word = match f.key.l4 {
            6 => "TCP".into(),
            17 => "UDP".into(),
            n => ip_proto_name(n),
        };
        // (a header cut short, or a later piece of a packet, has none)
        let ports = matches!(f.key.l4, 6 | 17) && f.key.a.port() | f.key.b.port() != 0;
        let end = |e: SocketAddr| if ports { e.to_string() } else { e.ip().to_string() };
        let (a, b) = (end(f.key.a), end(f.key.b));
        // the same two ends, whoever began
        let key = if f.key.a <= f.key.b { format!("{word} {a} {b}") } else { format!("{word} {b} {a}") };
        if self.flows.len() >= FLOWS_MAX && !self.flows.contains_key(&key) {
            self.make_room();
        }
        let new = Flow { proto: word.clone(), first: f64::MAX, key: Some(f.key), a, b, ..Flow::default() };
        let c = self.flows.entry(key).or_insert(new);
        // named by the application protocol once its bytes say which: "TCP TLS", "UDP DNS"
        if f.sure && !f.app.is_empty() {
            c.proto = format!("{word} {}", proto::label(&f.app));
            c.note = f.note;
        }
        if !f.name.is_empty() {
            (c.name, c.name_by) = (f.name, f.name_by);
        }
        if f.tried > 0 {
            c.b = format!("{} ({} port{} tried)", c.b.split(' ').next().unwrap_or_default(), f.tried, if f.tried == 1 { "" } else { "s" });
        }
        (c.first, c.last) = (c.first.min(f.first as f64 / 1e3), c.last.max(f.last as f64 / 1e3));
        let same_way = c.key.is_none_or(|k| k.a == f.key.a);
        let [ab, ba] = if same_way { [0, 1] } else { [1, 0] };
        let counts = [f.packets[ab], f.packets[ba], f.bytes[ab], f.bytes[ba]];
        match c.parts.iter_mut().find(|p| p.0 == f.id) {
            Some(p) => p.1 = counts,
            None => c.parts.push((f.id, counts)),
        }
        // numbers of long ago aren't told again
        if c.parts.len() > 8 {
            let (x, y) = (c.parts.remove(0), &mut c.parts[0]);
            y.1.iter_mut().zip(x.1).for_each(|(y, x)| *y = y.saturating_add(x));
        }
        let sum = |i: usize| c.parts.iter().fold(0u64, |n, p| n.saturating_add(p.1[i]));
        (c.packets_ab, c.packets_ba, c.bytes_ab, c.bytes_ba) = (sum(0), sum(1), sum(2), sum(3));
    }

    /// Too many conversations: a quarter of them goes, those with the fewest bytes and of these the oldest, so that
    /// a flood of single packets doesn't hide what matters.
    fn make_room(&mut self) {
        let mut all: Vec<(u64, f64, &String)> = self.flows.iter().map(|(k, f)| (f.bytes_ab.saturating_add(f.bytes_ba), f.last, k)).collect();
        let n = all.len() / 4;
        all.select_nth_unstable_by(n, |x, y| x.0.cmp(&y.0).then(x.1.total_cmp(&y.1)));
        let gone: Vec<String> = all[..n].iter().map(|x| x.2.clone()).collect();
        for k in gone {
            self.flows.remove(&k);
        }
        self.left_here += n as u64;
    }
}

// ---------------------------------------------------------------- running a capture

/// What the process that reads packets can't look up itself ([`Place`]): this machine's addresses, and the
/// ports of bonds. Asked for before it starts, and again now and then: an address can come later. `one`:
/// only one interface is listened to.
pub fn place(one: bool) -> Place {
    let links = pktsock::links().unwrap_or_default();
    let here = crate::sys::net::getifaddrs().into_iter().filter_map(|(_, a)| a.split('/').next()?.parse::<IpAddr>().ok());
    let p = Place { here: here.collect(), ports: links.iter().filter(|l| l.repeated()).map(|l| l.index).collect(), ..Default::default() };
    if one { p.alone() } else { p }
}

/// Is this a protocol's word? What the process that reads packets sends besides those is a lie
/// (`capworker::Order::known`).
pub fn known(word: &str) -> bool {
    APPS.iter().any(|a| a.word == word)
}

/// What to capture and for how long.
#[derive(Clone, Debug)]
pub struct Setup {
    /// One interface, or all of them (None).
    pub iface: Option<String>,
    /// As it was typed; [`parse_filter`] says beforehand what is wrong with it.
    pub filter: String,
    /// Stop after this many seconds (0: only when stopped, or at `count`).
    pub seconds: u64,
    /// Stop after this many packets pass the filter (0: no limit).
    pub count: u64,
    /// Bytes kept of each packet.
    pub snap: usize,
    pub promisc: bool,
    /// Write the packets that pass the filter to this new pcap file.
    pub write: Option<PathBuf>,
    /// The file's largest size, in bytes.
    pub size: u64,
    /// Which packets come as rows.
    pub rows: Rows,
    /// Keep the last packets when it has ended, to take them apart ([`Capture::show`]).
    pub stay: bool,
    /// Rows with whole request lines, because somebody asked for it.
    pub whole: bool,
}

impl Default for Setup {
    fn default() -> Setup {
        Setup { iface: None, filter: String::new(), seconds: 30, count: 0, snap: 65_535, promisc: false, write: None, size: 100 << 20, rows: Rows::All, stay: false, whole: false }
    }
}

/// How a capture ended.
#[derive(Clone, Debug, Default)]
pub struct Ended {
    /// Packets read, and those that passed the filter.
    pub read: u64,
    pub passed: u64,
    /// Of those that passed.
    pub bytes: u64,
    /// Packets the kernel dropped (its buffer was full).
    pub dropped: u64,
    /// Conversations, hosts and names there was no room for.
    pub left_out: u64,
    /// The file written, the packets in it, and whether it reached its size limit.
    pub file: Option<(String, u64, bool)>,
    pub why: String,
    /// It didn't end as it should: `why` says what went wrong. What was told until then holds.
    pub failed: bool,
    /// What to know about it: a file that ends too soon, a full disk.
    pub notes: Vec<String>,
    /// How long it ran (live), or the time the packets span (a file).
    pub secs: f64,
}

/// What comes from a capture.
pub enum Got {
    Row(Box<capwire::Row>),
    Shown(Shown),
    /// For [`Stats::add`].
    Sum(Sum),
    /// The last one, unless packets are kept to be shown.
    End(Ended),
}

/// A capture, live or of a file: the process that reads the packets, seen from here. It belongs to the thread
/// that starts it. Dropping it ends it.
pub struct Capture {
    worker: Worker,
    /// Whose connections they are (live only).
    programs: Option<Programs>,
    /// Names of the interfaces (live only).
    ifaces: BTreeMap<i32, String>,
    place: Place,
    placed: Instant,
    /// The file it reads, for what is said of it.
    from: Option<String>,
    /// The file it writes.
    to: Option<String>,
    setup: Setup,
    /// The last counters, for an end that comes without any.
    beat: capwire::Beat,
    started: Instant,
    /// What the system log was told of its start; None: nothing, or its end as well.
    log: Option<String>,
    over: bool,
    /// What came while [`Capture::begun`] waited.
    first: Option<Got>,
}

/// So much of a packet is taken where none is saved: more than any decoder looks at. On loopback, and behind a network
/// card that joins them, a packet of a fast connection has 64 KiB, and copying 3 GB a second makes the reader late.
const LOOKED_AT: usize = 16 << 10;

/// How often this machine's addresses and interfaces are looked at again.
const PLACE_AGAIN: Duration = Duration::from_secs(5);

impl Capture {
    /// Capture packets as they come: needs root. The system log hears of it.
    pub fn live(s: &Setup) -> Result<Capture, String> {
        let socket = pktsock::open(&pktsock::Listen { iface: s.iface.as_deref(), promisc: s.promisc, light: false }).map_err(|e| crate::util::sanitize(&e))?;
        let mut c = Capture::start(s, Feed::Socket(socket), Some(place(s.iface.is_some())), None)?;
        c.programs = Some(Programs::new());
        c.name_interfaces();
        // capturing is sniffing (ATT&CK T1040): the system log says when, where and by whom, so a
        // capture that wasn't meant is there to be found
        let what = format!(
            "packet capture on {}{}{} by uid {}{}",
            s.iface.as_deref().unwrap_or("every interface"),
            if s.promisc { " (promiscuous)" } else { "" },
            s.write.as_ref().map(|p| format!(", saved to {}", p.display())).unwrap_or_default(),
            // SAFETY: getuid has no preconditions.
            unsafe { libc::getuid() },
            // SAFETY: as above.
            match unsafe { libc::getuid() } {
                0 => std::env::var("SUDO_USER").map(|u| format!(" (sudo from {})", crate::util::sanitize(&u))).unwrap_or_default(),
                _ => String::new(),
            }
        );
        syslog(&format!("started: {what}"));
        c.log = Some(what);
        Ok(c)
    }

    /// Read a capture file, as whoever this is: only what it may read.
    pub fn file(path: &std::path::Path, s: &Setup) -> Result<Capture, String> {
        let file = pcapfile::open_file(path).map_err(|e| crate::util::plain_io(&crate::util::sanitize(&e)))?;
        Capture::start(&Setup { iface: None, promisc: false, write: None, seconds: 0, ..s.clone() }, Feed::File(file), None, Some(crate::util::sanitize(&path.display().to_string())))
    }

    fn start(s: &Setup, feed: Feed, place: Option<Place>, from: Option<String>) -> Result<Capture, String> {
        parse_filter(&s.filter)?;
        let save = match &s.write {
            Some(p) => Some((pcapfile::new_file(p).map_err(|e| crate::util::plain_io(&crate::util::sanitize(&e)))?, s.size)),
            None => None,
        };
        let snap = s.snap.clamp(64, if s.write.is_some() { SNAP_MAX } else { LOOKED_AT }) as u32;
        let setup = capwire::Setup { filter: s.filter.clone(), rows: s.rows, count: s.count, seconds: s.seconds, snap, stay: s.stay, capture: true, whole: s.whole };
        let worker = Worker::start(Order { feed, save, nice: false, place: place.clone(), setup, known })?;
        let now = Instant::now();
        Ok(Capture {
            worker,
            programs: None,
            ifaces: BTreeMap::new(),
            place: place.unwrap_or_default(),
            placed: now,
            from,
            to: s.write.as_ref().map(|p| p.display().to_string()),
            setup: s.clone(),
            beat: capwire::Beat::default(),
            started: now,
            log: None,
            over: false,
            first: None,
        })
    }

    /// Wait so long at most until it is known whether it works at all: a file can be no capture file, and only
    /// the process looks into it.
    pub fn begun(&mut self, wait: Duration) -> Result<(), String> {
        match self.next(wait) {
            Ok(Some(Got::End(e))) if e.failed && e.passed == 0 => return Err(e.why),
            Ok(got) => self.first = got,
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// The next thing it says, waiting for it so long at most. After [`Got::End`] only what was asked for with
    /// [`Capture::show`] comes. An error: the process has gone after the end, with what was kept.
    pub fn next(&mut self, wait: Duration) -> Result<Option<Got>, String> {
        if let Some(got) = self.first.take() {
            return Ok(Some(got));
        }
        if !self.over && self.programs.is_some() && self.placed.elapsed() >= PLACE_AGAIN {
            self.placed = Instant::now();
            self.name_interfaces();
            let now = place(self.setup.iface.is_some());
            if now != self.place {
                // an error here comes back from next
                let _ = self.worker.place(&now);
                self.place = now;
            }
        }
        let m = match self.worker.next(wait) {
            Ok(None) => return Ok(None),
            Ok(Some(m)) => m,
            Err(e) if self.over => return Err(e),
            Err(e) => {
                let end = capwire::End { counts: self.beat.clone(), millis: self.started.elapsed().as_millis() as u64, ..Default::default() };
                return Ok(Some(Got::End(self.ended(end, Some(e)))));
            }
        };
        Ok(Some(match m {
            FromWorker::Row(r) => Got::Row(r),
            FromWorker::Shown(s) => Got::Shown(s),
            FromWorker::End(e) => Got::End(self.ended(e, None)),
            m => {
                if let FromWorker::Beat(b) = &m {
                    self.beat = b.clone();
                }
                Got::Sum(Sum(m))
            }
        }))
    }

    /// Has [`Capture::next`] something without waiting?
    pub fn ready(&self) -> bool {
        self.first.is_some() || self.worker.ready()
    }

    /// Packets the kernel has dropped so far.
    pub fn dropped(&self) -> u64 {
        self.beat.dropped
    }

    /// End it: [`Got::End`] comes soon, in any case.
    pub fn stop(&mut self) {
        // an error here comes back from next
        let _ = self.worker.stop();
    }

    /// Ask for packet `n`, taken apart: [`Got::Shown`] brings it.
    pub fn show(&mut self, n: u64, whole: bool) -> Result<(), String> {
        self.worker.show(n, whole)
    }

    /// What the process has given up, in a few words.
    pub fn rights(&self) -> String {
        self.worker.rights().words()
    }

    /// The name of an interface; in a file only its number is known.
    pub fn iface(&self, index: i32) -> String {
        match (&self.from, self.ifaces.get(&index)) {
            (Some(_), _) if index > 0 => format!("if{index}"),
            (Some(_), _) => String::new(),
            (None, Some(n)) => n.clone(),
            (None, None) => index.to_string(),
        }
    }

    /// The program behind a packet, "" when it isn't known. True: it can still become known, a moment later.
    pub fn program(&mut self, r: &capwire::Row) -> (String, bool) {
        let (Some(p), Some((a, b))) = (&mut self.programs, ends(r)) else { return Default::default() };
        // this machine's end first: the one it came to, or the one it left from
        let (here, there) = if r.pkttype <= 2 { (b, a) } else { (a, b) };
        let (name, more) = p.of(r.l4, here, there, self.place.here.contains(&here.ip()));
        (name.to_string(), more)
    }

    /// Fill in the programs that weren't known when a conversation or a name was seen first. It takes so long at
    /// most: there can be thousands of them.
    pub fn name_programs(&mut self, st: &mut Stats, patience: Duration) {
        let Some(p) = &mut self.programs else { return };
        let until = Instant::now() + patience;
        let place = &self.place;
        let mut of = |k: &Key| {
            let from_b = !place.here.contains(&k.a.ip()) && place.here.contains(&k.b.ip());
            let (here, there) = if from_b { (k.b, k.a) } else { (k.a, k.b) };
            let (name, more) = p.of(k.l4, here, there, place.here.contains(&here.ip()));
            (name.to_string(), more)
        };
        let flows = st.flows.values_mut().filter(|f| !f.named).map(|f| (&f.key, &mut f.program, &mut f.named));
        let names = st.names.values_mut().filter(|n| !n.named).map(|n| (&n.key, &mut n.program, &mut n.named));
        for (key, program, named) in flows.chain(names) {
            let Some(k) = key.as_ref().filter(|_| Instant::now() < until) else { continue };
            let (name, more) = of(k);
            if !name.is_empty() {
                (*program, *named) = (name, !more);
            }
        }
    }

    fn name_interfaces(&mut self) {
        // one that went away meanwhile keeps its name: its packets are still in the list
        self.ifaces.extend(pktsock::links().unwrap_or_default().into_iter().map(|l| (l.index, crate::util::sanitize(&l.name))));
    }

    fn ended(&mut self, e: capwire::End, trouble: Option<String>) -> Ended {
        self.over = true;
        let c = &e.counts;
        let mut notes = vec![];
        let failed = trouble.is_some() || e.why == Why::Trouble;
        let why = match (e.why, trouble) {
            (_, Some(t)) => t,
            (Why::Asked, _) => "stopped".into(),
            (Why::Seconds, _) => format!("{} s", self.setup.seconds),
            (Why::Count, _) => format!("{} packets", self.setup.count),
            (Why::EndOfFile, _) => "the end of the file".into(),
            // "the file" is all the process knows of its name
            (Why::Trouble, _) => match (&self.from, e.note.strip_prefix("the file: ")) {
                (Some(f), Some(n)) => format!("{f}: {}", capworker::says(n)),
                _ => capworker::says(&e.note),
            },
        };
        if !e.note.is_empty() && !failed {
            notes.push(capworker::says(&e.note));
        }
        let file = c.file.as_ref().zip(self.to.as_ref()).map(|(f, path)| {
            if !f.trouble.is_empty() {
                notes.push(format!("{path} has only the first {} packet(s): {}", f.packets, capworker::says(&f.trouble)));
            }
            (path.clone(), f.packets, f.full)
        });
        if c.undecodable > 0 {
            notes.push(format!("{} packet(s) a decoder failed on: they are counted and saved, and show no more than that", c.undecodable));
        }
        let secs = if self.from.is_some() { e.last.saturating_sub(e.first).max(0) as f64 / 1e3 } else { e.millis as f64 / 1e3 };
        self.log_end(&format!("ended after {secs:.0} s, {} packet(s) passed{}", c.passed, if failed { format!(" ({why})") } else { String::new() }));
        Ended { read: c.read, passed: c.passed, bytes: c.bytes, dropped: c.dropped, left_out: c.left_out, file, why, failed, notes, secs }
    }

    fn log_end(&mut self, how: &str) {
        if let Some(what) = self.log.take() {
            syslog(&format!("{how}: {what}"));
        }
    }
}

impl Drop for Capture {
    /// Nobody waited for its end (the panel quits): the system log hears of it all the same.
    fn drop(&mut self) {
        self.log_end(&format!("ended after {:.0} s, {} packet(s) passed at the last count", self.started.elapsed().as_secs_f64(), self.beat.passed));
    }
}

/// The two ends of a row's packet, where it has ports.
pub fn ends(r: &capwire::Row) -> Option<(SocketAddr, SocketAddr)> {
    if matches!(r.l4, 6 | 17) { r.src.parse().ok().zip(r.dst.parse().ok()) } else { None }
}

/// The program behind each connection, from the live list of connections: it goes on for as long as the
/// capture does. An answer is kept, also for a connection that is over; one that isn't there yet is asked for
/// again, less and less often: the list looks once a second.
struct Programs {
    engine: conns::Engine,
    /// By the protocol, the end the program is at, and the other one.
    known: HashMap<(u8, SocketAddr, SocketAddr), Asked>,
}

struct Asked {
    program: String,
    sure: bool,
    /// When it is asked for next, and how often it was.
    next: Instant,
    times: usize,
}

impl Asked {
    fn take(&mut self, who: Option<Who>) {
        self.program = who.map(|w| program_of(&w)).unwrap_or_default();
        self.sure = !self.program.is_empty();
    }
}

/// The program at `here`, from a list that knows a connection by both its ends and gives whichever it has. That is the
/// wrong one where the other end is in a container of this machine and the one here isn't known (yet): so a program in
/// another place than this machine itself (`own`: `here` has an address of its own) is only taken when nothing at `there`
/// has it. Behind a published port, or the address a container borrows to go out, that is so.
fn at_this_end(ask: impl Fn(SocketAddr, SocketAddr) -> Option<Who>, here: SocketAddr, there: SocketAddr, own: bool) -> Option<Who> {
    let w = ask(here, there)?;
    if !own || w.place.name.is_empty() {
        return Some(w);
    }
    let nobody = SocketAddr::new(if here.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() }, 0);
    match ask(there, nobody) {
        // asked for alone, the end here is looked for soon
        Some(far) if (far.pid, &far.place) == (w.pid, &w.place) => ask(here, nobody),
        _ => Some(w),
    }
}

/// Milliseconds until a program is asked for again, and after the last of them no more.
const ASK_AGAIN: [u64; 7] = [100, 200, 300, 500, 2_000, 10_000, 45_000];
/// So many of those tries are worth holding a line back for: a good second.
const WORTH_WAITING: usize = 5;
const PROGRAMS_MAX: usize = 50_000;

impl Programs {
    fn new() -> Programs {
        Programs { engine: conns::Engine::start(conns::Want::default()), known: HashMap::new() }
    }

    /// The program at `here` of a connection with `there`; true: it isn't known now, and may be in a moment. `own`: `here` is
    /// an address of this machine itself.
    fn of(&mut self, l4: u8, here: SocketAddr, there: SocketAddr, own: bool) -> (&str, bool) {
        if !matches!(l4, 6 | 17) {
            return ("", false);
        }
        if self.known.len() >= PROGRAMS_MAX {
            self.known.retain(|_, a| a.sure);
            if self.known.len() >= PROGRAMS_MAX / 2 {
                self.known.clear();
            }
        }
        let now = Instant::now();
        // (between two programs of this machine each end has its own)
        let a = self.known.entry((l4, here, there)).or_insert_with(|| Asked { program: String::new(), sure: false, next: now, times: 0 });
        if !a.sure && now >= a.next && a.times <= ASK_AGAIN.len() {
            a.take(at_this_end(|x, y| self.engine.program(l4, x, y), here, there, own));
            a.next = now + Duration::from_millis(ASK_AGAIN.get(a.times).copied().unwrap_or_default());
            a.times += 1;
        }
        (&a.program, !a.sure && a.times < WORTH_WAITING)
    }
}

/// A program as the pages show it: the executable (with the script for an interpreter), and the container it
/// is in. A name that a process gave itself is no proof, and is marked as one.
fn program_of(w: &Who) -> String {
    let name: Cow<str> = match (w.program.is_empty(), w.name.is_empty()) {
        (false, _) => (&w.program).into(),
        (true, false) => format!("\"{}\"", w.name).into(),
        (true, true) => return String::new(),
    };
    crate::util::sanitize(&if w.place.name.is_empty() { name.into_owned() } else { format!("{name} in {}", w.place.name) })
}

/// A line to the system log as ctrlpanel-capture (notice).
pub(crate) fn syslog(msg: &str) {
    let Ok(m) = std::ffi::CString::new(crate::util::sanitize(msg)) else { return };
    // SAFETY: the identifier is a static C string, the format a static "%s" given one string.
    unsafe {
        libc::openlog(c"ctrlpanel-capture".as_ptr(), libc::LOG_PID, libc::LOG_AUTH);
        libc::syslog(libc::LOG_NOTICE, c"%s".as_ptr(), m.as_ptr());
        libc::closelog();
    }
}

/// The time of day of a packet, here: 14:03:07.123456.
pub fn clock(sec: i64, nsec: u32) -> String {
    // SAFETY: tm is plain data, filled by localtime_r from a valid time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t: libc::time_t = sec;
    // SAFETY: both pointers are valid for the call.
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!("{:02}:{:02}:{:02}.{:06}", tm.tm_hour, tm.tm_min, tm.tm_sec, nsec / 1000)
}

/// The direction of a packet, in a word.
pub fn dir(pkttype: u8) -> &'static str {
    DIR_NAMES.get(usize::from(pkttype)).copied().unwrap_or("")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sys::decode::tests::{client_hello, ip4, pkt, tcp};
    use crate::sys::decode::{decode, head, is_arp};
    use std::borrow::Cow;

    /// A capture with a shell in the place of the process that reads packets ([`capworker::tests::fake`]).
    pub(crate) fn fake(script: &str) -> Capture {
        let now = Instant::now();
        Capture { worker: capworker::tests::fake(script), programs: None, ifaces: [(1, "lo".to_string())].into(), place: Place::default(), placed: now, from: None, to: None, setup: Setup { stay: true, ..Setup::default() }, beat: capwire::Beat::default(), started: now, log: None, over: false, first: None }
    }

    /// The process dies in the middle: what it told until then holds, and the end says what became of it. Nothing comes after it
    /// but an error.
    #[test]
    fn a_process_that_dies_ends_the_capture() {
        use crate::sys::capworker::tests::said;
        let beat = |n: u64| serde_json::to_string(&FromWorker::Beat(capwire::Beat { read: n, passed: n, bytes: 60 * n, dropped: 2, ..Default::default() })).unwrap();
        for (last, why) in [("kill -9 $$", "was killed"), ("kill -31 $$", "a packet may have been made to break in"), ("printf 'GET / HTTP/1.1'", "sent what it never sends")] {
            let mut c = fake(&format!("{}{}sleep 0.1; {last}; exec sleep 60", said(&beat(4)), said(&beat(7))));
            let mut st = Stats::default();
            let end = loop {
                match c.next(Duration::from_secs(5)) {
                    Ok(Some(Got::Sum(s))) => st.add(s),
                    Ok(Some(Got::End(e))) => break e,
                    x => panic!("{}", x.is_ok()),
                }
            };
            assert!(end.failed && end.why.contains(why) && (end.passed, end.dropped, st.packets, st.bytes) == (7, 2, 7, 420), "{end:?}");
            assert!(c.next(Duration::ZERO).is_err_and(|e| e.contains(why)));
        }
    }

    /// Its own words are marked as such, and a file has the name it was opened by.
    #[test]
    fn what_the_process_says_is_not_said_by_the_panel() {
        let end = |why, note: &str, trouble: &str| {
            let mut c = fake("exec sleep 60");
            (c.from, c.to) = (Some("/tmp/a.pcap".into()), Some("/tmp/b.pcap".into()));
            let file = capwire::Saved { packets: 3, trouble: trouble.into(), ..Default::default() };
            c.ended(capwire::End { why, note: note.into(), counts: capwire::Beat { file: Some(file), ..Default::default() }, first: 1_000, last: 3_500, ..Default::default() }, None)
        };
        let e = end(Why::Trouble, "the file: not a pcap or pcapng file", "");
        assert!(e.failed && e.why == "/tmp/a.pcap: the process that reads packets says: not a pcap or pcapng file", "{}", e.why);
        let e = end(Why::EndOfFile, "the file ends in the middle of a packet", "No space left on device");
        assert_eq!((e.failed, e.why.as_str(), e.secs, e.file), (false, "the end of the file", 2.5, Some(("/tmp/b.pcap".to_string(), 3, false))));
        assert_eq!(e.notes, ["the process that reads packets says: the file ends in the middle of a packet", "/tmp/b.pcap has only the first 3 packet(s): the process that reads packets says: No space left on device"]);
    }

    /// Equal ones stand in the same order each time, however they came.
    #[test]
    fn the_busiest_first_and_equals_in_order() {
        let sums = |turn: u32| {
            let mut st = Stats::default();
            for n in (0..500u32).map(|n| (n + turn) % 500) {
                let bytes = if n == 77 { 9 } else { 5 };
                st.flows.insert(format!("f{n:03}"), Flow { bytes_ab: bytes, ..Default::default() });
                st.hosts.insert(format!("h{n:03}"), Host { received: bytes, ..Default::default() });
                st.names.insert(format!("n{n:03}"), Name { count: bytes, name: "same".into(), ..Default::default() });
            }
            let own = |v: Vec<&String>| v.into_iter().map(|k| k[1..].parse::<u32>().unwrap()).collect::<Vec<_>>();
            [own(st.busiest_flows().into_iter().map(|x| x.0).collect()), own(st.busiest_hosts().into_iter().map(|x| x.0).collect()), own(st.busiest_names().into_iter().map(|x| x.0).collect())]
        };
        let want: Vec<u32> = [77].into_iter().chain((0..500).filter(|n| *n != 77)).collect();
        for turn in [0, 250] {
            assert!(sums(turn).iter().all(|v| *v == want));
        }
    }

    /// Loopback is there on every machine, and it is this machine.
    #[test]
    fn a_place_has_this_machines_addresses() {
        let p = place(false);
        assert!(p.here.contains(&"127.0.0.1".parse().unwrap()), "{p:?}");
        let lo = pktsock::links().unwrap().into_iter().find(|l| l.loopback()).unwrap();
        assert!(!p.ports.contains(&lo.index));
        assert!(known("tls") && !known("evil") && !known(""));
    }

    #[test]
    fn filters() {
        let p = pkt(0x0800, ip4([10, 0, 0, 2], [93, 184, 216, 34], 6, &tcp(51000, 443, 0x18, &client_hello("example.com"))));
        let d = decode(&p);
        let x = Facts { head: head(&p), arp: is_arp(&p), app: Some(d.app) };
        let f = |s: &str| parse_filter(s).unwrap().unwrap();
        for (s, want) in [
            ("tcp", true),
            ("udp", false),
            ("tcp port 443", true),
            ("tcp and port 443", true),
            ("src port 443", false),
            ("dst port 443", true),
            ("portrange 400-500", true),
            ("host 10.0.0.2", true),
            ("src 10.0.0.2", true),
            ("dst host 10.0.0.2", false),
            ("net 93.184.0.0/16", true),
            ("net 10.0.0.0/8 and not port 22", true),
            ("tls", true),
            ("dns or http", false),
            ("not (dns or http)", true),
            ("! udp && (port 80 || port 443)", true),
            ("ip6", false),
            ("net 0.0.0.0/0", true),
        ] {
            assert_eq!(judge(&f(s), &x), Some(want), "{s}");
        }
        assert_eq!(parse_filter("   ").unwrap(), None);
        for bad in ["host example.com", "port 70000", "net 10.0.0.0/40", "(tcp", "tcp )", "frobnicate", "portrange 9-1", "src", "and"] {
            assert!(parse_filter(bad).is_err(), "{bad}");
        }
        assert!(parse_filter(&"( ".repeat(20)).is_err());
    }

    /// Every protocol of the table is a word of the filter and of its error, and the 15 words there were before mean what
    /// they meant.
    #[test]
    fn the_filter_has_the_words_of_the_table() {
        let p = pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 17, &[0; 20]));
        let passes = |filter: &str, app: &str| judge(&parse_filter(filter).unwrap().unwrap(), &Facts { head: head(&p), arp: false, app: Some(app) }) == Some(true);
        let error = parse_filter("frobnicate").unwrap_err();
        for a in APPS {
            assert!(passes(a.word, a.word) && !passes(a.word, ""), "{}", a.word);
            assert!(error.contains(a.word), "{error}");
        }
        assert!(["dns", "mdns", "llmnr"].iter().all(|w| passes("dns", w)) && !passes("mdns", "dns") && !passes("dns", "tls"));
        for w in ["ip", "ip6", "tcp", "udp", "icmp", "icmp6", "arp", "dns", "tls", "http", "dhcp", "ssh", "quic", "ntp", "mdns", "mysql", "postgresql", "redis", "mqtt", "ftp", "wireguard", "openvpn", "snmp", "stun", "bittorrent", "ssdp", "netbios", "llmnr"] {
            assert!(FILTER_PROTOS.contains(&w), "{w}");
        }
        assert_eq!(FILTER_PROTOS.len(), 28);
    }

    /// Without the protocol the ends decide what they can, and only that.
    #[test]
    fn what_a_filter_says_before_the_bytes_were_read() {
        let p = pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 6, &tcp(5000, 443, 0x18, b"x")));
        let x = Facts { head: head(&p), arp: false, app: None };
        for (s, want) in [("tls", None), ("not tls", None), ("tls and port 80", Some(false)), ("tls and port 443", None), ("tls or port 443", Some(true)), ("tls or port 80", None), ("not (tls or tcp)", Some(false)), ("arp", Some(false))] {
            let f = parse_filter(s).unwrap().unwrap();
            assert_eq!((judge(&f, &x), f.asks_for_app()), (want, s != "arp"), "{s}");
        }
    }

    fn flow(id: u64, a: &str, b: &str, n: u64) -> Sum {
        let key = Key { l4: 6, a: a.parse().unwrap(), b: b.parse().unwrap() };
        Sum(FromWorker::Flow(Box::new(flow::Flow { id, key, ours: Some(true), ifindex: [2, 2], out: [true, false], other: [false; 2], down: [2, 0], vlan: None, app: Cow::Borrowed(""), sure: false, note: String::new(), name: String::new(), name_by: None, packets: [n, 1], payload: [0; 2], bytes: [n * 100, 60], first: 1_000, last: 2_500, answered: true, ended: None, tried: 0 })))
    }

    #[test]
    fn a_conversation_stays_one() {
        let mut st = Stats::default();
        let (a, b) = ("10.0.0.2:51000", "93.184.216.34:443");
        st.add(flow(1, a, b, 3));
        st.add(flow(1, a, b, 5));
        let one = |st: &Stats| st.flows.values().next().map(|f| (f.proto.clone(), f.a.clone(), f.b.clone(), f.packets_ab, f.packets_ba, f.bytes_ab, f.first, f.last)).unwrap();
        assert_eq!((st.flows.len(), one(&st)), (1, ("TCP".into(), a.into(), b.into(), 5, 1, 500, 1.0, 2.5)));
        // pushed out and seen again: a new number, from 0, and here the other end's packet came first
        st.add(flow(2, b, a, 7));
        assert_eq!((st.flows.len(), one(&st).3, one(&st).4, one(&st).5), (1, 6, 8, 560));
        // the old one's last word, later than the new one's first
        st.add(flow(1, a, b, 6));
        assert_eq!(one(&st).3, 7);
        for id in 3..40 {
            st.add(flow(id, a, b, 1));
        }
        assert_eq!((one(&st).3, one(&st).4), (7 + 37, 8 + 37), "nothing is lost when the numbers are many");
        // the word and the name, once they are sure; the port alone gives none
        let Sum(FromWorker::Flow(mut f)) = flow(50, a, b, 1) else { panic!() };
        f.app = "tls".into();
        st.add(Sum(FromWorker::Flow(f.clone())));
        assert_eq!(one(&st).0, "TCP");
        (f.sure, f.name, f.name_by) = (true, "example.com".into(), Some(NameBy::Tls));
        st.add(Sum(FromWorker::Flow(f)));
        assert_eq!((one(&st).0, st.flows.values().next().unwrap().name.as_str()), ("TCP TLS".into(), "example.com"));
    }

    /// A process that was taken over can send what it likes: the tables stay small, and the large conversations in them.
    #[test]
    fn the_sums_have_an_end() {
        let mut st = Stats::default();
        st.add(flow(1, "10.0.0.2:51000", "93.184.216.34:443", 1_000));
        for i in 0..FLOWS_MAX as u64 * 2 {
            st.add(flow(i + 2, &format!("10.{}.{}.{}:9", 1 + (i >> 16), i >> 8 & 255, i & 255), "10.0.0.1:1", 1));
            st.add(Sum(FromWorker::Host(capwire::Host { ip: IpAddr::from((i as u32).to_be_bytes()), sent: 1, received: 1, packets: 1 })));
            st.add(Sum(FromWorker::Name(Box::new(capwire::Name { kind: "dns".into(), name: i.to_string(), ..Default::default() }))));
            st.add(Sum(FromWorker::Proto(capwire::Proto { proto: i.to_string(), packets: 1, bytes: 1 })));
        }
        assert!(st.flows.len() <= FLOWS_MAX && st.hosts.len() == HOSTS_MAX && st.names.len() == NAMES_MAX && st.protos.len() == PROTOS_MAX);
        assert!(st.flows.values().any(|f| f.bytes_ab == 100_000), "the one with the bytes is still there");
        st.add(Sum(FromWorker::Beat(capwire::Beat { left_out: 5, ..Default::default() })));
        assert!(st.untracked > 30_000, "{}", st.untracked);
    }

    /// A program is asked for a few times, then no more; and a self-given name is marked.
    #[test]
    fn programs_are_asked_for_again_but_not_for_ever() {
        let mut p = Programs::new();
        let (a, b): (SocketAddr, SocketAddr) = ("192.0.2.1:9".parse().unwrap(), "192.0.2.2:9".parse().unwrap());
        assert_eq!(p.of(1, a, b, true), ("", false), "without ports there is none");
        assert_eq!(p.of(6, a, b, true), ("", true));
        for _ in 0..20 {
            p.known.values_mut().for_each(|a| a.next = Instant::now());
            p.of(6, a, b, true);
        }
        let k = p.known.values().next().unwrap();
        assert_eq!((p.known.len(), k.times), (1, ASK_AGAIN.len() + 1));
        p.of(6, b, a, true);
        assert_eq!(p.known.len(), 2, "between two programs of this machine each end has its own");
        assert_eq!(p.of(6, a, b, true), ("", false));
        let who = |program: &str, name: &str, place: &str| Who { program: program.into(), name: name.into(), place: crate::sys::who::Place { name: place.into(), ..Default::default() }, ..Default::default() };
        // the list knows the server in a container of this machine, and not the client here: that isn't the client's name. Where
        // the server's address is this machine's own (a published port) it is the one that is meant
        let (web, container) = (|| Some(who("/usr/sbin/nginx", "", "web")), SocketAddr::from(([172, 17, 0, 2], 80)));
        let list = |x: SocketAddr, y: SocketAddr| if x == container || y == container { web() } else { None };
        assert_eq!(at_this_end(list, a, container, true), None);
        assert_eq!(at_this_end(|x, y| if x == a { Some(who("/usr/bin/curl", "", "")) } else { list(x, y) }, a, container, true).map(|w| w.program), Some("/usr/bin/curl".into()));
        assert_eq!(at_this_end(|x, _| if x == a { web() } else { None }, a, b, true), web());
        assert_eq!(at_this_end(list, container, b, false), web());
        let who = |program, name, place| program_of(&who(program, name, place));
        assert_eq!((who("/usr/bin/curl", "curl", ""), who("/usr/sbin/nginx", "nginx", "web"), who("", "sshd", ""), who("", "", "")), ("/usr/bin/curl".into(), "/usr/sbin/nginx in web".into(), "\"sshd\"".into(), String::new()));
    }
}
