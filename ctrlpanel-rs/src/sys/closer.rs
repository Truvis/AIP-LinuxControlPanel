// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The closer look at the list of connections ([`crate::sys::conns`]), while an administrator asks for it.
//!
//! [`watch`] is its thread. It loads the program by which the kernel says who makes each socket
//! ([`crate::sys::connhook`]), opens the packet socket ([`crate::sys::pktsock`]), starts the process that reads it
//! without any rights ([`crate::sys::capworker`]) and hands what that tells to the table. When either fails or ends,
//! the reason stands in the list ([`crate::sys::conns::Looking`]), and nothing is started again by itself.
//!
//! [`Talks`] is the bookkeeping between flows and rows: what two sockets said to each other. A flow is what packets
//! show, on whichever side of an address translation they were seen, so one connection can be two flows, and a flow can
//! have a socket at both ends. Nothing in it asks the system: the tests hand it what the threads would.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use crate::sys::capwire::{Beat, FromWorker, Rows, Setup, Why};
use crate::sys::capworker::{Feed, Order, Worker};
use crate::sys::connhook::Hook;
use crate::sys::conns::{Look, Now, Run, Seen, Try};
use crate::sys::ctrack::{Missing, Track, Tracks};
use crate::sys::flow::{self, Flow};
use crate::sys::sockdiag::{TCP, UDP, Way};
use crate::sys::who::{Finder, Place, Who};
use crate::sys::{netcap, pktsock, proto};
use crate::util::sanitize;

// ---------------------------------------------------------------- where addresses are at home

/// The addresses of this machine and of the other network namespaces on it, and its interfaces.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Homes {
    /// The namespaces that have an address: this machine's own first.
    at: HashMap<IpAddr, Vec<Place>>,
    /// The interfaces' names, safe to print.
    names: HashMap<i32, String>,
    /// The same as the process that reads packets needs it.
    pub place: flow::Place,
}

/// A namespace's list of its addresses is read as far as this: a container has a few.
const ADDRESSES_MAX: usize = 256 << 10;

impl Homes {
    /// `others`: the namespaces besides this one, with a process in each. `more`: addresses that sockets there have.
    pub fn read(others: &[(Place, u32)], more: &[(Place, IpAddr)]) -> Homes {
        let mut h = Homes::default();
        let own = crate::sys::net::getifaddrs().into_iter().filter_map(|(_, a)| a.split('/').next()?.parse().ok());
        h.add(&Place::default(), own);
        for (place, pid) in others {
            let read = |f: &str| {
                let mut text = String::new();
                let file = std::fs::File::open(format!("/proc/{pid}/net/{f}"));
                let _ = file.and_then(|f| std::io::Read::read_to_string(&mut std::io::Read::take(f, ADDRESSES_MAX as u64), &mut text));
                text
            };
            h.add(place, local4(&read("fib_trie")).into_iter().chain(local6(&read("if_inet6"))));
        }
        for (place, ip) in more {
            h.add(place, [*ip]);
        }
        for l in pktsock::links().unwrap_or_default() {
            h.link(&l);
        }
        h
    }

    /// Addresses of one namespace. What only that one can reach is left out for the others.
    pub fn add(&mut self, place: &Place, v: impl IntoIterator<Item = IpAddr>) {
        for ip in v.into_iter().map(|ip| ip.to_canonical()).filter(|ip| !ip.is_unspecified() && (place.engine.is_empty() || !ip.is_loopback())) {
            let at = self.at.entry(ip).or_default();
            if !at.iter().any(|p| p.ns == place.ns && p.engine.is_empty() == place.engine.is_empty()) {
                at.push(place.clone());
            }
            self.place.here.insert(ip);
        }
    }

    pub fn link(&mut self, l: &pktsock::Link) {
        self.names.insert(l.index, sanitize(&l.name));
        // what comes in there was sent on this machine, by a container. (A tap device is a virtual machine's or a
        // tunnel's, whose addresses aren't this machine's)
        if l.kind == "veth" {
            self.place.inner.insert(l.index);
        }
        if l.repeated() {
            self.place.ports.insert(l.index);
        }
    }

    /// Where an address is at home; every loopback address is this machine's own.
    pub fn of(&self, ip: IpAddr) -> &[Place] {
        const OWN: &[Place] = &[Place { ns: 0, engine: "", id: String::new(), name: String::new() }];
        if ip.is_loopback() { OWN } else { self.at.get(&ip).map_or(&[], Vec::as_slice) }
    }

    /// Whether packets from `a` to `b` were seen on their way out: those that this machine sends itself, and those that
    /// came in for a container. What a container sends comes in, on this machine's end of its cable.
    pub fn leaving(&self, a: SocketAddr, b: SocketAddr) -> bool {
        let own = |v: &[Place]| v.iter().any(|p| p.engine.is_empty());
        let (from, to) = (self.of(a.ip()), self.of(b.ip()));
        own(from) || from.is_empty() && !to.is_empty() && !own(to)
    }

    fn name(&self, index: i32) -> &str {
        self.names.get(&index).map_or("", String::as_str)
    }
}

/// The addresses in /proc/PID/net/fib_trie (net/ipv4/fib_trie.c): a line for each, and below it a line that says
/// "/32 host LOCAL".
fn local4(text: &str) -> HashSet<IpAddr> {
    let mut last = None;
    let mut out = HashSet::new();
    for l in text.lines() {
        if let Some((_, a)) = l.split_once("|-- ") {
            last = a.trim().parse::<Ipv4Addr>().ok();
        } else if l.trim() == "/32 host LOCAL" {
            out.extend(last.map(IpAddr::V4));
        }
    }
    out
}

/// The addresses in /proc/PID/net/if_inet6 (net/ipv6/addrconf.c): 32 hex digits at the start of each line.
fn local6(text: &str) -> HashSet<IpAddr> {
    text.lines().filter_map(|l| Some(IpAddr::V6(Ipv6Addr::from(u128::from_str_radix(l.split_whitespace().next().filter(|a| a.len() == 32)?, 16).ok()?)))).collect()
}

// ---------------------------------------------------------------- what two sockets said to each other

/// A connection as one of its sockets has it: the number the table gave its namespace, TCP or UDP, its own end and the
/// other one. In this order all of one port stand together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ends {
    pub sid: u32,
    pub l4: u8,
    pub port: u16,
    pub ip: IpAddr,
    pub remote: SocketAddr,
}

impl Ends {
    pub fn new(sid: u32, l4: u8, local: SocketAddr, remote: SocketAddr) -> Ends {
        Ends { sid, l4, port: local.port(), ip: local.ip(), remote }
    }
    pub fn local(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }
    /// All of a namespace.
    pub fn of_room(sid: u32) -> std::ops::RangeInclusive<Ends> {
        *Ends::of_port(sid, 0, 0).start()..=*Ends::of_port(sid, u8::MAX, u16::MAX).end()
    }
    /// From the first to the last that a port can have in a namespace.
    pub fn of_port(sid: u32, l4: u8, port: u16) -> std::ops::RangeInclusive<Ends> {
        let end = |ip: IpAddr, p| Ends { sid, l4, port, ip, remote: SocketAddr::new(ip, p) };
        end(Ipv4Addr::UNSPECIFIED.into(), 0)..=end(Ipv6Addr::from(u128::MAX).into(), u16::MAX)
    }
}

/// One flow's part in it, seen from the socket: received, then sent.
#[derive(Clone, Debug, Default)]
struct Part {
    id: u64,
    /// The flow has the same ends as the socket: it was seen on this side of any translation.
    own: bool,
    payload: [u64; 2],
    seen: Seen,
}

/// What two sockets said to each other, as far as packets show it.
#[derive(Clone, Debug, Default)]
pub struct Talk {
    parts: Vec<Part>,
    /// The number of its row; 0 for none.
    pub row: u64,
    /// The first and the last packet, in wall clock milliseconds.
    pub first: i64,
    pub last: i64,
    /// When it was told first, and when a packet was told last.
    pub since: Duration,
    pub moved: Duration,
    /// Whether this end began; None: that wasn't seen.
    pub out: Option<bool>,
    pub answered: bool,
    pub ended: bool,
    /// Until when packets belong to its row, once that is over, the sums it has, and since when it is.
    pub closed: Option<(i64, Sums, Duration)>,
    /// It isn't known whether the ends are those of the socket: the kernel's connection tracking said nothing.
    pub doubtful: bool,
    /// Bytes a second, received and sent; None until it is known.
    pub rate: Option<[f64; 2]>,
    /// The sums when the last beat came.
    base: [u64; 2],
    /// What belongs to a row before this one.
    spent: Sums,
}

/// Payload and packets, each received and sent.
pub type Sums = ([u64; 2], [u64; 2]);

/// Flows added up separately for one connection.
const PARTS: usize = 4;

impl Talk {
    /// Whether a later connection between the same ends took its place already: flows are numbered in order.
    fn is_past(&self, f: &Flow, own: bool) -> bool {
        f.key.l4 == TCP && self.parts.iter().any(|p| p.own == own && p.id > f.id)
    }

    /// Take over what is known of a flow now. `side`: the end that this socket is, 0 for `a`.
    fn hear(&mut self, f: &Flow, side: usize, own: bool, homes: &Homes, now: Duration) {
        let (mine, theirs) = (side, 1 - side);
        let index = [f.ifindex[mine], f.ifindex[theirs]].into_iter().find(|i| *i > 0).unwrap_or(0);
        // TCP is counted by the kernel, and its large packets aren't read
        let packets = if f.key.l4 == TCP { [0; 2] } else { [f.packets[theirs], f.packets[mine]] };
        let app = proto::APPS.iter().find(|a| a.word == f.app).map_or("", |a| a.word);
        let seen = Seen { app, sure: f.sure && !app.is_empty(), note: sanitize(&f.note), name: sanitize(&f.name), name_by: f.name_by.filter(|_| !f.name.is_empty()), iface: homes.name(index).to_string(), vlan: f.vlan, packets };
        let part = Part { id: f.id, own, payload: [f.payload[theirs], f.payload[mine]], seen };
        let before = self.sums().0;
        match self.parts.iter_mut().find(|p| p.id == f.id) {
            Some(p) => *p = part,
            None => {
                if self.parts.is_empty() {
                    (self.first, self.since, self.moved) = (f.first, now, now);
                }
                // a flow that had to go and goes on has a new number, and counts from 0
                if self.parts.len() >= PARTS
                    && let Some(i) = self.parts.iter().position(|p| p.own == own)
                {
                    let old = self.parts.remove(i);
                    if let Some(p) = self.parts.iter_mut().find(|p| p.own == own) {
                        for (sum, n) in p.payload.iter_mut().chain(&mut p.seen.packets).zip(old.payload.iter().chain(&old.seen.packets)) {
                            *sum = sum.saturating_add(*n);
                        }
                    }
                }
                if self.parts.len() < PARTS {
                    self.parts.push(part);
                }
            }
        }
        self.first = self.first.min(f.first);
        self.last = self.last.max(f.last);
        self.answered |= f.answered;
        self.ended = f.ended.is_some();
        if f.ours.is_some() {
            self.out = Some(side == 0);
        }
        if self.sums().0 != before {
            self.moved = now;
        }
    }

    /// Whether a new flow is another connection between the same ends: TCP's begins at a time that is seen, and one that
    /// is seen on both sides of a translation is two flows, but only one on each.
    fn is_over(&self, f: &Flow, own: bool) -> bool {
        f.key.l4 == TCP && f.ours.is_some() && self.parts.iter().any(|p| p.own == own && p.id != f.id)
    }

    /// Payload and packets, received and sent: on this side of a translation, else on the other. Not both, they are the same.
    pub fn sums(&self) -> Sums {
        let own = self.parts.iter().any(|p| p.own);
        let mut sum = ([0u64; 2], [0u64; 2]);
        for p in self.parts.iter().filter(|p| p.own == own) {
            for i in 0..2 {
                sum.0[i] = sum.0[i].saturating_add(p.payload[i]);
                sum.1[i] = sum.1[i].saturating_add(p.seen.packets[i]);
            }
        }
        sum
    }

    /// Bytes received and sent that belong to its row.
    pub fn bytes(&self) -> [u64; 2] {
        let (sum, _) = self.sums();
        [0, 1].map(|i| sum[i].saturating_sub(self.spent.0[i]))
    }

    /// Its row is over and had these sums: what came since belongs to another one. (The last packet can't be later than now,
    /// `wall`: then the clock was set back.)
    pub fn begin_again(&mut self, had: Sums, wall: i64) {
        (self.spent, self.row, self.first, self.since, self.closed) = (had, 0, self.last.min(wall), self.moved, None);
    }

    /// What it says, of all its flows the one that knows the most.
    pub fn seen(&self) -> Seen {
        let known = self.parts.iter().max_by_key(|p| (p.seen.sure, !p.seen.app.is_empty(), !p.seen.name.is_empty(), p.own)).map(|p| p.seen.clone());
        let mut s = known.unwrap_or_default();
        if s.name.is_empty()
            && let Some(p) = self.parts.iter().find(|p| !p.seen.name.is_empty())
        {
            (s.name, s.name_by) = (p.seen.name.clone(), p.seen.name_by);
        }
        if let Some(p) = self.parts.iter().find(|p| p.own) {
            (s.iface, s.vlan) = (p.seen.iface.clone(), p.seen.vlan);
        }
        let sum = self.sums().1;
        s.packets = [0, 1].map(|i| sum[i].saturating_sub(self.spent.1[i]));
        s
    }
}

/// A flow, and the sockets at its two ends: a socket's connection, and whether the flow has the same ends as that.
pub type Sides = [Option<(Ends, bool)>; 2];

/// Connections followed at most, and flows whose ends nobody here knows (yet), kept for a moment: a container's
/// addresses are learned some time after its first packet.
const TALKS_MAX: usize = 2 * flow::FLOWS;
const STRANGE_MAX: usize = 1_000;
const STRANGE_FOR: Duration = Duration::from_secs(5);
/// Addresses that tried ports here, kept and shown.
const TRIES_MAX: usize = 2_000;
const TRIES_SHOWN: usize = 200;

/// Everything that packets have shown.
#[derive(Default)]
pub struct Talks {
    pub homes: Arc<Homes>,
    pub all: BTreeMap<Ends, Talk>,
    flows: HashMap<u64, Sides>,
    /// Flows whose ends are nobody's here, and since when.
    strange: VecDeque<(Duration, Flow)>,
    /// Flows of which nobody could say whether their addresses are translated, since when, and whether that was asked twice.
    pub doubts: HashMap<u64, (Duration, Flow, bool)>,
    /// By address, IPv6 by network: the number of the flow that has the sum, and that.
    tries: HashMap<IpAddr, (u64, Try)>,
    /// Since when packets are read; every interface's; and when the last two beats came. What was sent before the one is
    /// told with the other.
    pub since: Now,
    pub whole: bool,
    pub beats: [Duration; 2],
    /// Those that moved in the last second, for their rates.
    moving: Vec<Ends>,
    /// Packets the kernel dropped, and flows there was no room for, there and here.
    pub dropped: u64,
    left_out: [u64; 2],
}

impl Talks {
    pub fn new(homes: Arc<Homes>, whole: bool, since: Now) -> Talks {
        Talks { homes, whole, since, ..Default::default() }
    }

    /// A flow known already. None: it isn't one.
    pub fn hear(&mut self, f: &Flow, now: Duration) -> Option<Sides> {
        let sides = *self.flows.get(&f.id)?;
        if let Some(d) = self.doubts.get_mut(&f.id) {
            d.1 = f.clone();
        }
        self.tell(f, sides, now);
        Some(sides)
    }

    fn tell(&mut self, f: &Flow, sides: Sides, now: Duration) {
        for (side, (ends, own)) in sides.into_iter().enumerate().filter_map(|(n, s)| Some((n, s?))) {
            let t = self.all.entry(ends).or_default();
            if t.is_past(f, own) {
                continue;
            }
            if t.is_over(f, own) {
                *t = Talk::default();
            }
            t.hear(f, side, own, &self.homes, now);
            // (a beat comes every second, unless that process isn't ours any more)
            if self.moving.len() < 4 * TALKS_MAX {
                self.moving.push(ends);
            }
        }
    }

    /// A new flow, once the sockets at its ends are known; false when there is no room for it.
    pub fn begin(&mut self, f: &Flow, sides: Sides, now: Duration) -> bool {
        if sides == [None; 2] {
            return false;
        }
        if self.flows.len() >= TALKS_MAX || self.all.len() >= TALKS_MAX {
            self.left_out[1] += 1;
            return false;
        }
        self.flows.insert(f.id, sides);
        self.tell(f, sides, now);
        true
    }

    /// A flow between two that aren't here, as far as is known now.
    pub fn stranger(&mut self, f: &Flow, now: Duration) {
        // what others send to everybody has no other end that could turn up here
        if f.key.b.ip().is_multicast() || f.key.b.ip() == Ipv4Addr::BROADCAST {
            return;
        }
        if self.strange.len() >= STRANGE_MAX {
            self.strange.pop_front();
        }
        // told again before anybody knew it: the newest sums
        self.strange.retain(|(_, s)| s.id != f.id);
        self.strange.push_back((now, f.clone()));
    }

    pub fn has_strangers(&self) -> bool {
        !self.strange.is_empty()
    }

    /// The other end of a connection turns out to be here too (a container that has just started): the same as its socket
    /// has it. `new`: whether an address is one of those.
    pub fn mirrored(&self, new: impl Fn(IpAddr) -> bool) -> Vec<(Ends, Talk)> {
        let mirror = |t: &Talk| {
            let mut t = Talk { row: 0, out: t.out.map(|o| !o), rate: None, base: [0; 2], spent: Default::default(), closed: None, ..t.clone() };
            for p in &mut t.parts {
                p.payload.reverse();
                p.seen.packets.reverse();
            }
            t
        };
        self.all.iter().filter(|(e, _)| new(e.remote.ip())).map(|(e, t)| (*e, mirror(t))).collect()
    }

    /// Take over such an end, for the flows it is made of.
    pub fn add(&mut self, ends: Ends, t: Talk) {
        for p in &t.parts {
            if let Some(s) = self.flows.get_mut(&p.id).and_then(|s| s.iter_mut().find(|s| s.is_none())) {
                *s = Some((ends, p.own));
            }
        }
        self.all.entry(ends).or_insert(t);
    }

    /// Other addresses are at home now: the flows that may have to do with them, to be looked at once more.
    pub fn homes(&mut self, homes: Arc<Homes>, now: Duration) -> Vec<Flow> {
        self.homes = homes;
        let homes = &self.homes;
        let (mut again, mut stay) = (Vec::new(), VecDeque::new());
        for (at, f) in self.strange.drain(..).filter(|(at, _)| now.saturating_sub(*at) < STRANGE_FOR) {
            if [f.key.a, f.key.b].iter().any(|s| !homes.of(s.ip()).is_empty()) { again.push(f) } else { stay.push_back((at, f)) }
        }
        self.strange = stay;
        again
    }

    /// What one address tried here without being taken up.
    pub fn tried(&mut self, f: &Flow) {
        let from = f.key.a.ip();
        let net = match from {
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) >> 64 << 64)),
            v4 => v4,
        };
        let new = Try { from, ports: f.tried, packets: f.packets[0], first: f.first, last: f.last };
        match self.tries.get_mut(&net) {
            Some((id, t)) if *id == f.id => *t = Try { first: t.first, ..new },
            // the one that adds up had to forget it, and began at 0 again
            Some((id, t)) => (*id, *t) = (f.id, Try { ports: new.ports.max(t.ports), packets: new.packets.saturating_add(t.packets), first: t.first, ..new }),
            None => {
                if self.tries.len() >= TRIES_MAX {
                    // those who tried the least go, a quarter at once
                    let mut v: Vec<(u32, i64, IpAddr)> = self.tries.iter().map(|(ip, (_, t))| (t.ports, t.last, *ip)).collect();
                    v.select_nth_unstable(TRIES_MAX / 4);
                    v[..TRIES_MAX / 4].iter().for_each(|x| _ = self.tries.remove(&x.2));
                }
                self.tries.insert(net, (f.id, new));
            }
        }
    }

    /// Those who tried the most ports first, and how many there are besides; `more`: found by the table itself.
    pub fn tries(&self, more: Vec<Try>) -> (Vec<Try>, usize) {
        let mut v: Vec<Try> = self.tries.values().map(|t| t.1.clone()).collect();
        for t in more {
            match v.iter_mut().find(|x| x.from == t.from) {
                Some(x) => (x.ports, x.packets, x.first, x.last) = (x.ports.saturating_add(t.ports), x.packets.saturating_add(t.packets), x.first.min(t.first), x.last.max(t.last)),
                None => v.push(t),
            }
        }
        v.sort_unstable_by(|a, b| b.ports.cmp(&a.ports).then(b.packets.cmp(&a.packets)).then(a.from.cmp(&b.from)));
        let besides = v.len().saturating_sub(TRIES_SHOWN);
        v.truncate(TRIES_SHOWN);
        (v, besides)
    }

    /// The process that reads packets tells once a second how far it is, and right after it which flows moved since the
    /// beat before: that is a second's worth. Gives the connections whose rate is another now.
    pub fn beat(&mut self, b: &Beat, now: Duration) -> Vec<Ends> {
        (self.dropped, self.left_out[0]) = (b.dropped, b.left_out);
        // what was told since the last one moved in the second before it
        let past = self.beats[1].saturating_sub(self.beats[0]).as_secs_f64().max(0.5);
        let known = self.beats[1] > Duration::ZERO;
        self.beats = [self.beats[1], now];
        let mut changed = std::mem::take(&mut self.moving);
        changed.sort_unstable();
        changed.dedup();
        for e in &changed {
            let Some(t) = self.all.get_mut(e).filter(|_| e.l4 == UDP) else { continue };
            let sum = t.sums().0;
            let new = known.then(|| [0, 1].map(|i| sum[i].saturating_sub(t.base[i]) as f64 / past));
            (t.base, t.rate) = (sum, new);
            // the next beat sets it to 0, if nothing comes until then
            if t.rate.is_none_or(|r| r != [0.0; 2]) {
                self.moving.push(*e);
            }
        }
        changed
    }

    /// Everything told before `at` has been counted: the frames after the last beat are the last ones about it.
    pub fn told_all(&self, at: Duration) -> bool {
        self.beats[0] >= at
    }

    /// Keep only what still has a row, or may get one; and of its flows those that can still be told of: a tunnel that is silent now
    /// and then has a new one each time, for days.
    pub fn keep(&mut self, mut stays: impl FnMut(&Ends, &Talk) -> bool) {
        self.all.retain(|e, t| stays(e, t));
        let all = &self.all;
        self.flows.retain(|id, s| s.iter().flatten().any(|(e, _)| all.get(e).is_some_and(|t| t.parts.iter().any(|p| p.id == *id))));
    }

    /// Forget what was taken for the ends of a flow.
    pub fn forget(&mut self, id: u64) {
        for (e, _) in self.flows.remove(&id).iter().flatten().flatten() {
            self.all.remove(e);
        }
    }
    pub fn sides(&self, id: u64) -> Sides {
        self.flows.get(&id).copied().unwrap_or_default()
    }

    /// How many flows are followed.
    #[cfg(test)]
    pub fn followed(&self) -> usize {
        self.flows.len()
    }
    /// So many had to go before they were over.
    pub fn no_room_for(&mut self, n: u64) {
        self.left_out[1] += n;
    }
    pub fn left_out(&self) -> u64 {
        self.left_out[0].saturating_add(self.left_out[1])
    }
}

/// What the kernel's connection tracking says of a flow.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Known {
    Track(Track),
    /// It tracks none like that: nobody's, or not yet.
    Nothing,
    /// It can't be asked, though there may be translations.
    Blind,
    /// This machine translates no addresses.
    Plain,
}

/// The sockets at the ends of a flow, where addresses are translated: what each end's own program has. `local` is the end
/// as the flow has it.
pub fn beyond(t: &Track, local: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
    if local == t.from || local == t.back_to {
        Some(t.client())
    } else if local == t.to || local == t.back_from {
        Some(t.server())
    } else {
        None
    }
}

// ---------------------------------------------------------------- the thread

/// The kernel's connection tracking, opened when it is needed. Where it isn't there it is looked for again after a minute:
/// a firewall's first translation loads it.
#[derive(Default)]
pub struct Asker {
    tracks: Option<Tracks>,
    missing: Option<(Instant, Missing)>,
}

const TRACKS_AGAIN: Duration = Duration::from_secs(60);

impl Asker {
    /// What it knows of packets that go from `a` to `b`; `leaving`: out of this machine, or over loopback.
    pub fn ask(&mut self, l4: u8, a: SocketAddr, b: SocketAddr, leaving: bool) -> Known {
        if self.tracks.is_none() && self.missing.as_ref().is_none_or(|(at, _)| at.elapsed() > TRACKS_AGAIN) {
            match Tracks::open() {
                Ok(t) => (self.tracks, self.missing) = (Some(t), None),
                Err(e) => self.missing = Some((Instant::now(), e)),
            }
        }
        let Some(t) = &mut self.tracks else {
            return if matches!(self.missing, Some((_, Missing::Tracking))) { Known::Plain } else { Known::Blind };
        };
        match t.find(l4, a, b, leaving) {
            Ok(t) => t.map_or(Known::Nothing, Known::Track),
            Err(e) => {
                (self.tracks, self.missing) = (None, Some((Instant::now(), Missing::Other(e))));
                Known::Blind
            }
        }
    }

    /// Why it can't be asked; None while it can, and where nothing is translated.
    fn trouble(&self) -> Option<String> {
        self.missing.as_ref().filter(|(_, m)| *m != Missing::Tracking).map(|(_, m)| m.to_string())
    }
}

/// How long whoever quits waits for the line in the system log.
pub const GOODBYE: Duration = Duration::from_millis(700);
/// Between two turns: what is new is looked at after this long at most.
const TURN: Duration = Duration::from_millis(50);
/// Flows handed to the table at a time, so that nobody waits long for it.
const HANDFUL: usize = 250;
/// Addresses and interfaces are read again after this long; for flows whose ends nobody knows after the second, and never for more
/// than a fiftieth of the time.
const HOMES_EVERY: Duration = Duration::from_secs(3);
const HOMES_SOON: Duration = Duration::from_millis(300);

/// One closer look, from its start to its end.
struct Watch<'a> {
    run: &'a Run,
    look: &'a Look,
    worker: Option<Worker>,
    hook: Option<Arc<Hook>>,
    /// When it was asked last whether its table still has them.
    counted: Instant,
    asker: Asker,
    finder: Finder,
    spaces: Vec<(Place, u32)>,
    homes: Arc<Homes>,
    /// When those were read, and what that took.
    read: (Instant, Duration),
    began: Instant,
    /// What stands in the system log about its start; "" when nothing was started.
    what: String,
}

/// The thread: it looks closer until it is told to stop, or the list stops.
pub fn watch(run: &Run, look: &Look, stop: &AtomicBool) {
    let mut w = Watch { run, look, worker: None, hook: None, counted: Instant::now(), asker: Asker::default(), finder: Finder::new(std::path::Path::new("/proc")), spaces: Vec::new(), homes: Arc::default(), read: (Instant::now(), Duration::ZERO), began: Instant::now(), what: String::new() };
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        w.begin();
        run.near.store(true, Relaxed);
        w.go_on(stop)
    }));
    let why = done.unwrap_or_else(|_| Some("a fault in the closer look itself".into()));
    w.end(why, stop.load(Relaxed));
}

impl Watch<'_> {
    fn begin(&mut self) {
        // who makes a socket is noted before anything else begins
        if self.look.makers {
            match Hook::load() {
                Ok(h) => {
                    let id = h.id();
                    self.what = format!("eBPF program {id} notes which process makes a socket");
                    let h = Arc::new(h);
                    self.hook = Some(h.clone());
                    self.run.births(Some(Arc::new(move |cookie| h.birth(cookie))));
                    let mut t = self.run.table();
                    if let Some(l) = &mut t.status.closer {
                        l.program = Some(id).filter(|id| *id > 0);
                    }
                }
                Err(e) => self.no_makers(e),
            }
        }
        if self.look.packets {
            match self.read_packets() {
                Ok(()) => {
                    let on = self.look.iface.as_deref().map_or("every interface".into(), sanitize);
                    self.what = format!("packets are read on {on}{}{}", if self.what.is_empty() { "" } else { ", " }, self.what);
                }
                Err(e) => self.no_packets(e),
            }
        }
        if !self.what.is_empty() {
            // reading packets is sniffing (ATT&CK T1040): the system log says when, where and by whom
            let sudo = std::env::var("SUDO_USER").map(|u| format!(" (sudo from {})", sanitize(&u))).unwrap_or_default();
            self.what = format!("closer look at connections: {}, by uid {}{sudo}", self.what, crate::util::euid());
            netcap::syslog(&format!("started: {}", self.what));
        }
    }

    fn read_packets(&mut self) -> Result<(), String> {
        let feed = pktsock::open(&pktsock::Listen { iface: self.look.iface.as_deref(), promisc: false, light: true })?;
        // the thread that looks may not have looked yet
        self.spaces = self.finder.spaces().into_iter().skip(1).filter_map(|s| if let Way::Process(pid) = s.way { Some((s.place, pid)) } else { None }).collect();
        self.homes = self.addresses();
        // TCP's sums come from the kernel: without rows, the process tells a TCP flow only when it has something new to say
        let setup = Setup { rows: Rows::None, snap: 65_535, ..Default::default() };
        let known = |w: &str| proto::APPS.iter().any(|a| a.word == w);
        self.worker = Some(Worker::start(Order { feed: Feed::Socket(feed), save: None, nice: true, place: Some(self.homes.place.clone()), setup, known })?);
        let now = self.run.now();
        let mut t = self.run.table();
        t.homes = self.homes.clone();
        t.listen(self.look.iface.is_none(), now);
        Ok(())
    }

    fn addresses(&mut self) -> Arc<Homes> {
        let from = Instant::now();
        let more = self.run.table().addresses();
        let mut homes = Homes::read(&self.spaces, &more);
        if self.look.iface.is_some() {
            homes.place = homes.place.alone();
        }
        let homes = Arc::new(homes);
        self.read = (Instant::now(), from.elapsed());
        homes
    }

    /// Until it is told to stop (None), or nothing of it is left to do: why.
    fn go_on(&mut self, stop: &AtomicBool) -> Option<String> {
        loop {
            if stop.load(Relaxed) || self.run.is_off() {
                return None;
            }
            if self.worker.is_some() {
                if let Err(e) = self.packets() {
                    // the last packets it told of stay; nobody starts it again
                    self.worker = None;
                    let now = self.run.now();
                    self.run.table().deafen(now);
                    self.no_packets(e.clone());
                    if !self.what.is_empty() {
                        netcap::syslog(&format!("no packets are read any more: {}", sanitize(&e)));
                    }
                }
            } else if self.run.wait(TURN) {
                return None;
            }
            self.makers();
            if self.worker.is_none() && self.hook.is_none() {
                return Some("nothing of it is left".into());
            }
        }
    }

    /// One turn: what the process has told, up to a handful of flows or a beat.
    fn packets(&mut self) -> Result<(), String> {
        let Some(w) = &mut self.worker else { return Ok(()) };
        let (mut flows, mut beat, mut wait) = (Vec::new(), None, TURN);
        while flows.len() < HANDFUL && beat.is_none() {
            match w.next(wait)? {
                Some(FromWorker::Flow(f)) => flows.push(*f),
                Some(FromWorker::Beat(b)) => beat = Some(b),
                Some(FromWorker::End(e)) => return Err(match e.why {
                    Why::Trouble => format!("the process that reads packets says: {}", e.note),
                    _ => "the process that reads packets came to an end by itself".into(),
                }),
                Some(_) => {}
                None => break,
            }
            wait = Duration::ZERO;
        }
        let mut new = false;
        if !flows.is_empty() {
            let now = self.run.now();
            let ask = self.run.table().flows(flows, now);
            new = !ask.is_empty();
            self.settle(ask, false);
        }
        if let Some(b) = beat {
            let now = self.run.now();
            let again = self.run.table().beat(&b, now);
            self.settle(again, true);
            let trouble = self.asker.trouble();
            let mut t = self.run.table();
            if let Some(l) = t.status.closer.as_mut().filter(|l| l.no_tracks != trouble) {
                l.no_tracks = trouble;
            }
        }
        if new {
            // whose they are is best looked up while their programs live
            self.run.soon();
        }
        self.at_home()
    }

    /// Ask the connection tracking about new flows, while the table is free.
    fn settle(&mut self, flows: Vec<Flow>, last: bool) {
        if flows.is_empty() {
            return;
        }
        let known: Vec<(Flow, Known)> = flows.into_iter().map(|f| (self.asker.ask(f.key.l4, f.key.a, f.key.b, self.homes.leaving(f.key.a, f.key.b)), f)).map(|(k, f)| (f, k)).collect();
        let now = self.run.now();
        let mut t = self.run.table();
        for (f, k) in known {
            t.settle(f, k, last, now);
        }
    }

    /// Addresses and interfaces come and go.
    fn at_home(&mut self) -> Result<(), String> {
        let spaces = {
            let s = self.run.spaces.lock().unwrap_or_else(PoisonError::into_inner);
            (*s != self.spaces && !s.is_empty()).then(|| s.clone())
        };
        let soon = spaces.is_some() || self.run.table().strangers();
        if self.read.0.elapsed() < if soon { HOMES_SOON } else { HOMES_EVERY }.max(self.read.1 * 50) {
            return Ok(());
        }
        self.spaces = spaces.unwrap_or_else(|| std::mem::take(&mut self.spaces));
        let homes = self.addresses();
        if homes == self.homes {
            return Ok(());
        }
        if let Some(w) = self.worker.as_mut().filter(|_| homes.place != self.homes.place) {
            w.place(&homes.place)?;
        }
        self.homes = homes.clone();
        let now = self.run.now();
        let ask = self.run.table().house(homes, now);
        self.settle(ask, false);
        Ok(())
    }

    /// Look up who made the sockets the kernel has noted since, while those processes live.
    fn makers(&mut self) {
        if let Some(h) = self.hook.as_ref().filter(|_| self.counted.elapsed() >= Duration::from_secs(1)) {
            self.counted = Instant::now();
            // any user can open so many that others are forgotten
            if h.flooded()
                && let now = self.run.now().wall
                && let Some(l) = &mut self.run.table().status.closer
            {
                l.forgot_at = Some(now);
            }
        }
        let new = self.run.table().newborn();
        if new.is_empty() {
            return;
        }
        // a program that opens many at once is looked up once
        let mut same: HashMap<(u32, u32, Option<u64>, String), Who> = HashMap::new();
        let found: Vec<(u64, Who)> = new
            .into_iter()
            .map(|(cookie, b)| {
                let key = (b.pid, b.uid, b.cgroup, b.comm.clone());
                (cookie, same.entry(key).or_insert_with(|| self.finder.born(&b)).clone())
            })
            .collect();
        self.run.table().makers(found);
    }

    fn no_packets(&self, why: String) {
        if let Some(l) = &mut self.run.table().status.closer {
            l.no_packets = Some(sanitize(&why));
        }
    }
    fn no_makers(&self, why: String) {
        if let Some(l) = &mut self.run.table().status.closer {
            l.no_makers = Some(sanitize(&why));
        }
    }

    /// `why`: it ended by itself. `asked`: somebody ended it, and may have begun another one.
    fn end(mut self, why: Option<String>, asked: bool) {
        if !self.what.is_empty() {
            let by = why.as_ref().map(|w| format!(" ({w})")).unwrap_or_default();
            netcap::syslog(&format!("ended after {} s{by}: {}", self.began.elapsed().as_secs(), self.what));
        }
        let now = self.run.now();
        self.run.births(None);
        {
            let mut t = self.run.table();
            t.deafen(now);
            if let (Some(l), Some(why), false) = (&mut t.status.closer, &why, asked) {
                l.no_packets = l.no_packets.take().or_else(|| self.look.packets.then(|| why.clone()));
                l.no_makers = l.no_makers.take().or_else(|| self.look.makers.then(|| why.clone()));
            }
        }
        // both take a moment, and the table is free
        self.hook = None;
        self.worker = None;
    }
}

/// The test program starts itself as the process that reads packets, as the panel does: then it is that before the tests'
/// own main() would begin, which knows nothing of it.
#[cfg(test)]
mod itself {
    extern "C" fn begin() {
        if std::env::args_os().nth(1).is_some_and(|a| a == crate::sys::capworker::WORD) {
            let code = crate::sys::capworker::main(std::env::args_os().skip(2), &crate::sys::caplook::PARTS);
            std::process::exit(i32::from(code != std::process::ExitCode::SUCCESS));
        }
    }

    // SAFETY: the C library calls each function in this section once before main(), with arguments that this one ignores;
    // std has set up its own part by then (its entry stands before those without a number).
    #[used]
    #[unsafe(link_section = ".init_array")]
    static BEGIN: extern "C" fn() = begin;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::decode::NameBy;
    use crate::sys::flow::{Key, Over};
    use crate::sys::pktsock::Link;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn flow(id: u64, l4: u8, from: &str, to: &str, payload: [u64; 2]) -> Flow {
        Flow { id, key: Key { l4, a: a(from), b: a(to) }, ours: Some(true), ifindex: [2, 3], vlan: None, app: "".into(), sure: false, note: String::new(), name: String::new(), name_by: None, packets: [1, 2], payload, bytes: payload, first: 1000, last: 2000, answered: true, ended: None, tried: 0 }
    }

    fn ends(sid: u32, l4: u8, local: &str, remote: &str) -> Ends {
        Ends::new(sid, l4, a(local), a(remote))
    }

    /// The files of a container's network namespace, as Linux 6.18 writes them, shortened.
    #[test]
    fn addresses_of_a_namespace() {
        let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     +-- 172.17.0.0/16 2 0 2\n        +-- 172.17.0.0/30 2 0 2\n           |-- 172.17.0.0\n              /16 link UNICAST\n           |-- 172.17.0.2\n              /32 host LOCAL\n        |-- 172.17.255.255\n           /32 link BROADCAST\nLocal:\n     +-- 127.0.0.0/8 2 0 2\n           |-- 127.0.0.0\n              /8 host LOCAL\n           |-- 127.0.0.1\n              /32 host LOCAL\n        |-- 172.17.0.2\n           /32 host LOCAL\n";
        assert_eq!(local4(trie), ["127.0.0.1", "172.17.0.2"].map(|a| a.parse().unwrap()).into());
        let six = "00000000000000000000000000000001 01 80 10 80       lo\nfd000000000000000000000000000002 02 40 00 80     eth0\nfe80 02 40 20 80 eth0\n\n";
        assert_eq!(local6(six), ["::1", "fd00::2"].map(|a| a.parse().unwrap()).into());
        for junk in ["", "|-- ", "/32 host LOCAL", "   |-- x\n /32 host LOCAL", "\u{1f642}\n|-- 1.2.3.4"] {
            assert!(local4(junk).is_empty() && local6(junk).is_empty(), "{junk}");
        }
    }

    #[test]
    fn where_addresses_are_at_home() {
        let web = Place { ns: 9, engine: "docker", id: String::new(), name: "web".into() };
        let mut h = Homes::default();
        h.add(&Place::default(), ["10.0.0.5", "127.0.0.1", "::ffff:10.0.0.6", "0.0.0.0"].map(|a| a.parse().unwrap()));
        h.add(&web, ["172.17.0.2", "127.0.0.1", "::1", "10.0.0.5"].map(|a| a.parse().unwrap()));
        h.add(&web, ["172.17.0.2".parse().unwrap()]);
        let names = |ip: &str| h.of(ip.parse().unwrap()).iter().map(|p| p.name.as_str()).collect::<Vec<_>>();
        assert_eq!((names("172.17.0.2"), names("10.0.0.5"), names("10.0.0.6"), names("127.9.9.9"), names("::1")), (vec!["web"], vec!["", "web"], vec![""], vec![""], vec![""]));
        assert!(names("0.0.0.0").is_empty() && names("192.0.2.1").is_empty());
        for (index, name, kind, port_of) in [(1, "lo", "", ""), (2, "eth0", "", "bond"), (5, "veth\u{1b}1", "veth", "bridge"), (6, "tap0", "tun", ""), (7, "bond0", "bond", "")] {
            h.link(&Link { index, name: name.into(), kind: kind.into(), port_of: port_of.into(), ..Default::default() });
        }
        assert_eq!((h.name(5), h.name(8)), ("veth\u{fffd}1", ""));
        assert_eq!((h.place.inner.clone(), h.place.ports.clone()), ([5].into(), [2].into()));
        assert!(h.place.here.contains(&"172.17.0.2".parse().unwrap()));
        // which way packets go: out of this machine, into a container, out of one, and what comes in
        let way = |x: &str, y: &str| h.leaving(a(x), a(y));
        assert_eq!([way("10.0.0.6:1", "192.0.2.1:2"), way("192.0.2.1:2", "172.17.0.2:80"), way("172.17.0.2:1", "192.0.2.1:2"), way("192.0.2.1:2", "10.0.0.6:1"), way("127.0.0.1:1", "127.0.0.1:2")], [true, true, false, false, true]);
        // this machine's own, for real
        assert!(!Homes::read(&[(web, std::process::id())], &[]).of("127.0.0.1".parse().unwrap()).is_empty());
    }

    /// The same bytes on both sides of a translation count once; a flow that had to go and goes on counts on.
    #[test]
    fn sums_of_several_flows() {
        let h = Homes::default();
        let mut t = Talk::default();
        let f = |id, payload| flow(id, UDP, "10.0.0.5:1", "9.9.9.9:53", payload);
        t.hear(&f(1, [10, 20]), 0, false, &h, s(1));
        assert_eq!(t.bytes(), [20, 10], "received, sent; only the other side was seen so far");
        t.hear(&f(2, [11, 21]), 0, true, &h, s(1));
        assert_eq!(t.bytes(), [21, 11]);
        t.hear(&f(1, [100, 200]), 0, false, &h, s(2));
        assert_eq!((t.bytes(), t.moved), ([21, 11], s(1)), "the side of the socket counts");
        for id in 3..40 {
            t.hear(&f(id, [1, 2]), 0, true, &h, s(3));
        }
        assert_eq!((t.bytes(), t.seen().packets), ([21 + 37 * 2, 11 + 37], [2 * 38, 38]));
        assert!(t.parts.len() <= PARTS);
        // from the other end
        let mut o = Talk::default();
        o.hear(&f(1, [10, 20]), 1, true, &h, s(1));
        assert_eq!((o.bytes(), o.out, o.seen().packets), ([10, 20], Some(false), [1, 2]));
        // a row before this one had some of it
        let had = o.sums();
        o.begin_again(had, 9_000);
        o.hear(&f(1, [15, 26]), 1, true, &h, s(9));
        assert_eq!((o.bytes(), o.seen().packets, o.row), ([5, 6], [0, 0], 0));
    }

    #[test]
    fn of_two_flows_the_one_that_knows_more() {
        let mut h = Homes::default();
        h.link(&Link { index: 2, name: "eth0".into(), ..Default::default() });
        h.link(&Link { index: 3, name: "docker0".into(), ..Default::default() });
        let f = |id, app: &'static str, sure, name: &str| Flow { app: app.into(), sure, name: name.into(), name_by: (!name.is_empty()).then_some(NameBy::Dns), ..flow(id, UDP, "10.0.0.5:1", "9.9.9.9:443", [1, 1]) };
        let mut t = Talk::default();
        t.hear(&f(1, "quic", false, ""), 0, true, &h, s(1));
        assert_eq!((t.seen().app, t.seen().sure, t.seen().iface.as_str()), ("quic", false, "eth0"));
        t.hear(&Flow { ifindex: [0, 3], vlan: Some(7), ..f(2, "wireguard", true, "") }, 0, false, &h, s(1));
        t.hear(&f(3, "", false, "example.com"), 0, false, &h, s(1));
        let x = t.seen();
        assert_eq!((x.app, x.sure, x.name.as_str(), x.name_by, x.iface.as_str(), x.vlan), ("wireguard", true, "example.com", Some(NameBy::Dns), "eth0", None));
        // a word that isn't one of ours, and texts with control characters, from a process that was taken over
        t.hear(&Flow { note: "a\u{1b}[2J".into(), ..f(4, "evil", true, "x\u{202e}y") }, 0, true, &h, s(1));
        assert!(proto::APPS.iter().any(|a| a.word == t.seen().app));
        assert!(t.parts.iter().all(|p| !p.seen.note.contains('\u{1b}') && !p.seen.name.contains('\u{202e}')));
    }

    /// The same two ports again: TCP's new connection begins at nothing, whatever is still told of the old one.
    #[test]
    fn a_connection_between_the_same_ends() {
        let mut t = Talks::default();
        let e = ends(0, TCP, "10.0.0.5:1", "192.0.2.1:443");
        let f = |id, name: &str, ended| Flow { app: "tls".into(), sure: true, name: name.into(), ended, ..flow(id, TCP, "10.0.0.5:1", "192.0.2.1:443", [1, 1]) };
        assert!(t.begin(&f(5, "one", Some(Over::Fin)), [Some((e, true)), None], s(1)));
        t.all.get_mut(&e).unwrap().row = 77;
        // the same connection on the other side of a translation is no new one
        assert!(t.begin(&f(6, "", None), [Some((e, false)), None], s(1)));
        assert_eq!((t.all[&e].row, t.all[&e].seen().name.as_str()), (77, "one"));
        assert!(t.begin(&f(9, "two", None), [Some((e, true)), None], s(5)));
        assert_eq!((t.all[&e].row, t.all[&e].seen().name.as_str()), (0, "two"));
        assert!(t.hear(&f(5, "one", Some(Over::Fin)), s(5)).is_some());
        assert_eq!(t.all[&e].seen().name, "two");
        assert_eq!(t.hear(&f(10, "", None), s(5)), None);
        assert_eq!(t.sides(9), [Some((e, true)), None]);
        t.keep(|_, _| false);
        assert!(t.all.is_empty() && t.flows.is_empty());
    }

    /// All connections of one port stand together, whatever their addresses.
    #[test]
    fn the_connections_of_a_port() {
        let all = [("0.0.0.0:53", "0.0.0.0:0"), ("10.0.0.5:53", "192.0.2.1:9"), ("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:53", "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535")];
        let mut m: BTreeMap<Ends, ()> = all.iter().map(|(l, r)| (ends(3, UDP, l, r), ())).collect();
        for (sid, l4, l) in [(3, TCP, "10.0.0.5:53"), (2, UDP, "10.0.0.5:53"), (4, UDP, "10.0.0.5:53"), (3, UDP, "10.0.0.5:52"), (3, UDP, "10.0.0.5:54")] {
            m.insert(ends(sid, l4, l, "192.0.2.1:9"), ());
        }
        assert_eq!((m.range(Ends::of_port(3, UDP, 53)).count(), m.range(Ends::of_room(3)).count()), (3, 6));
        assert_eq!(m.range(Ends::of_port(3, UDP, u16::MAX)).count(), 0);
    }

    /// docker run -p 8080:80, and a container that calls out: which socket is behind each end.
    #[test]
    fn beyond_a_translation() {
        let t = Track { l4: TCP, from: a("198.51.100.7:5"), to: a("10.0.0.5:8080"), back_from: a("172.17.0.2:80"), back_to: a("198.51.100.7:5") };
        assert_eq!(beyond(&t, a("10.0.0.5:8080")), Some((a("172.17.0.2:80"), a("198.51.100.7:5"))));
        assert_eq!(beyond(&t, a("172.17.0.2:80")), Some((a("172.17.0.2:80"), a("198.51.100.7:5"))));
        assert_eq!(beyond(&t, a("198.51.100.7:5")), Some((a("198.51.100.7:5"), a("10.0.0.5:8080"))));
        assert_eq!(beyond(&t, a("10.0.0.5:80")), None);
        let t = Track { l4: UDP, from: a("172.17.0.2:4"), to: a("9.9.9.9:53"), back_from: a("9.9.9.9:53"), back_to: a("10.0.0.5:61111") };
        assert_eq!(beyond(&t, a("10.0.0.5:61111")), Some((a("172.17.0.2:4"), a("9.9.9.9:53"))));
    }

    #[test]
    fn strangers_and_tries_have_limits() {
        let mut t = Talks::default();
        for id in 0..5000 {
            t.stranger(&flow(id, UDP, "192.0.2.1:1", "192.0.2.2:2", [1, 1]), s(1));
        }
        assert_eq!(t.strange.len(), STRANGE_MAX);
        t.stranger(&flow(9999, UDP, "192.0.2.1:5353", "224.0.0.251:5353", [1, 1]), s(1));
        assert!(t.strange.iter().all(|x| x.1.id != 9999));
        // the newest ones come back when their address is known, those of long ago don't
        let mut h = Homes::default();
        h.add(&Place::default(), ["192.0.2.2".parse().unwrap()]);
        assert_eq!(t.homes(Arc::new(h.clone()), s(2)).len(), STRANGE_MAX);
        t.stranger(&flow(1, UDP, "192.0.2.1:1", "192.0.2.2:2", [1, 1]), s(1));
        assert!(t.homes(Arc::new(h), s(60)).is_empty() && !t.has_strangers());
        for n in 0..3 * TRIES_MAX as u32 {
            t.tried(&Flow { tried: 1 + n % 7, ..flow(u64::from(n), TCP, &format!("{}:0", Ipv4Addr::from(0x0a00_0000 + n)), "192.0.2.2:0", [0, 0]) });
        }
        let (shown, besides) = t.tries(Vec::new());
        assert!(t.tries.len() <= TRIES_MAX && shown.len() == TRIES_SHOWN && besides == t.tries.len() - TRIES_SHOWN);
        assert_eq!(shown[0].ports, 7);
    }

    #[test]
    fn a_second_is_told_after_its_beat() {
        let mut t = Talks::default();
        let b = Beat::default();
        assert!(!t.told_all(s(5)));
        t.beat(&b, s(6));
        assert!(!t.told_all(s(5)), "what was sent before this beat comes after it");
        t.beat(&b, s(7));
        assert!(t.told_all(s(5)) && !t.told_all(s(7)));
    }

    /// Without the right to ask, or without connection tracking, each question has an answer all the same.
    #[test]
    fn asking_about_translations() {
        let mut k = Asker::default();
        let known = k.ask(TCP, a("192.0.2.1:1"), a("192.0.2.2:2"), true);
        assert!(matches!(known, Known::Nothing | Known::Blind | Known::Plain), "{known:?}");
        assert_eq!(k.trouble().is_some(), known == Known::Blind);
    }
}
