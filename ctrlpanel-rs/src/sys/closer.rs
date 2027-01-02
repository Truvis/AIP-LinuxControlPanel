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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Bound::{Excluded, Included};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use crate::sys::capwire::{Beat, FromWorker, Rows, Setup, Why};
use crate::sys::capworker::{Feed, Order, Worker};
use crate::sys::connhook::Hook;
use crate::sys::conns::{Look, Looking, Now, Run, SPOKEN_FOR, Seen, Try};
use crate::sys::ctrack::{Missing, Track, Tracks};
use crate::sys::flow::{self, Flow};
use crate::sys::sockdiag::{self, TCP, UDP};
use crate::sys::who::{Finder, Place, Who};
use crate::sys::{netcap, pktsock, proto};
use crate::util::sanitize;

// ---------------------------------------------------------------- where addresses are at home

/// The addresses of this machine and of the other network namespaces on it, and its interfaces.
///
/// Root in a container can give itself any address, this machine's or that of a server somewhere, and so can any user in a
/// namespace of their own. So what a namespace says of itself is a claim, and two things decide that nobody in there can change:
/// - **the way of the packets** ([`Homes::whose`]): what comes in on a container's cable was sent there, what goes down that cable
///   arrives there, and what comes or goes over a network card has its other end outside;
/// - **this machine's own routes**: an address is at home in a namespace where this machine reaches it over that one's interfaces.
///   That tells where packets don't: on the other side of a translation, or before the first answer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Homes {
    /// The namespaces that have an address: this machine's own first, else those where it reaches that address.
    at: HashMap<IpAddr, Vec<Place>>,
    /// Those that say they have it, this machine not among them.
    said: HashMap<IpAddr, Vec<Place>>,
    /// The interfaces' names, safe to print; and of VLANs their number, and the interface each stands on.
    names: HashMap<i32, String>,
    vlans: HashMap<i32, (u16, Option<i32>)>,
    /// The interfaces whose other end is in a namespace: that one first, then those that are joined to it (a container in a container).
    cables: HashMap<i32, Vec<Place>>,
    /// The interfaces that namespaces have a part of (macvlan, ipvlan): what these send leaves there.
    shared: HashMap<i32, Vec<Place>>,
    /// With the link address that each has there.
    parts: Vec<(i32, Option<[u8; 6]>)>,
    /// The same the other way round: the cables and shared interfaces that lead to a namespace.
    lead: HashMap<u64, Vec<i32>>,
    /// The namespaces whose packets pass an interface of this machine: those, and the ones behind them.
    heard: HashSet<u64>,
    /// Those with sockets whose addresses nobody looks at, or not at all of them.
    unlisted: HashSet<u64>,
    /// The interfaces behind which is no namespace of this machine.
    wires: HashSet<i32>,
    /// The bridge that a cable is plugged into, and the networks that this machine has an address in on a bridge.
    plugged: HashMap<i32, i32>,
    nets: HashMap<i32, Vec<(IpAddr, u32)>>,
    /// The same as the process that reads packets needs it.
    pub place: flow::Place,
}

/// A namespace's list of its addresses is read as far as this, and so many of them count: a container has a few. And so many
/// namespaces that no cable leads to are read: root in a container can make any number.
const ADDRESSES_MAX: usize = 256 << 10;
const HOMES_MAX: usize = 1_000;
const LOOSE_MAX: usize = 256;
/// Namespaces entered at a time to see what they are tied to, and how long it takes until one is entered again. A cable that has
/// just been laid can be theirs: they aren't entered before that would be known.
const TIES_MAX: usize = 16;
const TIES_AGAIN: Duration = Duration::from_secs(60);
const TIES_WAIT: Duration = Duration::from_secs(5);

/// Another namespace: a process in it, and whether any user can have made it ([`crate::sys::who::Space::rank`]).
pub type Space = (Place, u32, bool);

/// How packets of one direction passed: the interface they were seen on first and whether they left there, and the last one by which
/// they left (0: none); and whether that was the work of somebody else with a part of that card.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Way {
    pub ifindex: i32,
    pub out: bool,
    pub down: i32,
    pub other: bool,
}

/// What `a` and what `b` sent.
pub fn ways(f: &Flow) -> [Way; 2] {
    [0, 1].map(|i| Way { ifindex: f.ifindex[i], out: f.out[i], down: f.down[i], other: f.other[i] })
}

/// What tells whose an end of a flow is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum By {
    /// The way of what was sent from there, and of what was sent there.
    Ways([Way; 2]),
    /// Only the kernel's connection tracking: where the packets were seen, that end has another address. The one who began, or the one
    /// who answers.
    Caller,
    Callee,
}

/// Who is at one end of a flow, by the way of its packets.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Whose<'a> {
    Own,
    In(&'a Place),
    /// One of the containers with a part of that card, and nothing tells which ([`Place::one_of_several`]).
    OneOf,
    /// Nobody here: another machine, or somebody who uses a false address.
    Nobody,
    /// The packets don't tell so far, on their way over a bridge or between two containers: the next interface will.
    Soon,
    /// They passed none that is known.
    Open,
}

/// What a namespace without a cable from here is tied to, as it was seen when it had these addresses.
struct Tied {
    at: Instant,
    ips: BTreeSet<IpAddr>,
    /// Interfaces of this machine, and other namespaces.
    here: Vec<pktsock::Tie>,
    to: Vec<u64>,
}

/// What a namespace says of itself, and a process in it.
struct Said<'a> {
    place: &'a Place,
    pid: Option<u32>,
    ips: BTreeSet<IpAddr>,
}

/// Finds out where addresses are at home, and keeps what is dear to ask.
#[derive(Default)]
pub struct Survey {
    tied: HashMap<u64, Tied>,
    /// Since when a namespace has an address that nothing explains.
    odd: HashMap<u64, Instant>,
}

impl Survey {
    /// `others`: the namespaces besides this one. `more`: addresses that sockets there have. `numbers`: this namespace's numbers for
    /// them.
    pub fn homes(&mut self, others: &[Space], more: &[(Place, IpAddr)], numbers: &HashMap<i32, Place>) -> Homes {
        let mut h = Homes::default();
        let own = crate::sys::net::getifaddrs();
        let links = pktsock::links().unwrap_or_default();
        for (name, a) in &own {
            let Some((ip, bits)) = a.split_once('/').and_then(|(ip, bits)| Some((ip.parse::<IpAddr>().ok()?, bits.parse().ok()?))) else { continue };
            h.add(&Place::default(), [ip]);
            // (IPv4 addresses can have a label of their own, br0:1)
            if let Some(l) = links.iter().find(|l| l.name == *name || name.split(':').next() == Some(&l.name)) {
                h.nets.entry(l.index).or_default().push((ip, bits));
            }
        }
        let open = |l: &pktsock::Link, numbers: &HashMap<i32, Place>| l.cable() && l.elsewhere.is_some_and(|e| !numbers.contains_key(&e.0));
        let mut numbers = numbers.clone();
        if links.iter().any(|l| open(l, &numbers)) {
            // one that has just been made: the list hasn't looked since
            let known: HashSet<u64> = numbers.values().map(|p| p.ns).collect();
            let new = others.iter().filter(|(p, ..)| !known.contains(&p.ns)).take(LOOSE_MAX);
            numbers.extend(new.filter_map(|(p, pid, _)| Some((sockdiag::nsid_of(&sockdiag::Way::Process(*pid))?, p.clone()))));
        }
        h.links(&links, &numbers);
        // without a cable from here nothing that is sent in there is seen here, unless it is tied to this machine in another way: and
        // one that any user can have made isn't
        let (_, loose): (Vec<_>, Vec<_>) = others.iter().partition(|(p, ..)| h.lead.contains_key(&p.ns));
        let (theirs, loose): (Vec<&Space>, Vec<&Space>) = loose.into_iter().partition(|x| x.2);
        let islands: HashSet<u64> = theirs.into_iter().chain(loose.into_iter().skip(LOOSE_MAX)).map(|x| x.0.ns).collect();
        let mut said: Vec<Said> = Vec::new();
        let mut index = HashMap::new();
        for (place, pid, _) in others.iter().filter(|(p, ..)| !islands.contains(&p.ns)) {
            let read = |f: &str| {
                let mut text = String::new();
                let file = std::fs::File::open(format!("/proc/{pid}/net/{f}"));
                let _ = file.and_then(|f| std::io::Read::read_to_string(&mut std::io::Read::take(f, ADDRESSES_MAX as u64), &mut text));
                text
            };
            index.insert(place.ns, said.len());
            said.push(Said { place, pid: Some(*pid), ips: local4(&read("fib_trie")).into_iter().chain(local6(&read("if_inet6"))).collect() });
        }
        for (place, ip) in more.iter().filter(|(p, _)| !islands.contains(&p.ns)) {
            let i = *index.entry(place.ns).or_insert(said.len());
            match said.get_mut(i) {
                Some(s) => _ = s.ips.insert(*ip),
                None => said.push(Said { place, pid: None, ips: [*ip].into() }),
            }
        }
        h.unlisted = more.iter().map(|(p, _)| p.ns).filter(|ns| islands.contains(ns)).collect();
        h.unlisted.extend(said.iter().filter(|s| s.ips.len() > HOMES_MAX).map(|s| s.place.ns));
        for s in &mut said {
            s.ips = s.ips.iter().map(IpAddr::to_canonical).filter(|ip| !ip.is_unspecified() && !ip.is_loopback()).take(HOMES_MAX).collect();
        }
        let new = links.iter().any(|l| open(l, &numbers));
        self.settle(&mut h, &links, &said, new);
        h.cards(&links);
        h
    }

    /// Which of the addresses that namespaces say they have are at home there. `new`: there is a cable whose other end isn't known yet.
    fn settle(&mut self, h: &mut Homes, links: &[pktsock::Link], said: &[Said], new: bool) {
        let Some(roads) = pktsock::Roads::open() else { return };
        let links: HashMap<i32, &pktsock::Link> = links.iter().map(|l| (l.index, l)).collect();
        let mut known: HashMap<IpAddr, Option<pktsock::Road>> = HashMap::new();
        let all: HashSet<u64> = said.iter().map(|s| s.place.ns).collect();
        self.tied.retain(|ns, _| all.contains(ns));
        self.odd.retain(|ns, _| all.contains(ns));
        let pids: Vec<(u64, u32)> = said.iter().filter(|s| h.lead.contains_key(&s.place.ns)).filter_map(|s| Some((s.place.ns, s.pid?))).collect();
        let mut room = TIES_MAX;
        for s in said {
            let ns = s.place.ns;
            let mut odd = false;
            for ip in &s.ips {
                let road = if h.lead.contains_key(&ns) { *known.entry(*ip).or_insert_with(|| roads.to(*ip)) } else { None };
                // (every interface has a link-local address of its own, and the same ones can be anywhere)
                odd |= !h.claim(s, *ip, road, &links) && (h.of(*ip).is_empty() || !h.lead.contains_key(&ns)) && !matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local());
            }
            // (root in there can take its address away: it has its part of the card all the same)
            let has_part = self.tied.get(&ns).is_some_and(|t| !t.here.is_empty());
            let Some(pid) = s.pid.filter(|_| odd || has_part) else {
                self.odd.remove(&ns);
                continue;
            };
            let waits = self.odd.entry(ns).or_insert_with(Instant::now).elapsed() < TIES_WAIT && new;
            let stale = |t: &Tied| t.at.elapsed() > TIES_AGAIN && (t.ips != s.ips || t.here.is_empty() && t.to.is_empty());
            if room > 0 && !waits && self.tied.get(&ns).is_none_or(stale) {
                room -= 1;
                let t = pktsock::ties(pid, ns, &pids.iter().map(|p| p.1).collect::<Vec<_>>()).unwrap_or_default();
                let to = t.others.iter().filter_map(|n| pids.get(*n)).map(|p| p.0).filter(|to| *to != ns).collect();
                self.tied.insert(ns, Tied { at: Instant::now(), ips: s.ips.clone(), here: t.here, to });
            }
            let Some(t) = self.tied.get(&ns).filter(|t| !t.here.is_empty()) else { continue };
            for i in &t.here {
                h.lead(i.ifindex, s.place, i.cable);
                if !i.cable {
                    h.parts.push((i.ifindex, i.address));
                }
            }
            for ip in &s.ips {
                h.claim(s, *ip, *known.entry(*ip).or_insert_with(|| roads.to(*ip)), &links);
            }
        }
        // one that is joined to a container is behind that one's cable
        for s in said {
            let Some(t) = self.tied.get(&s.place.ns).filter(|t| !t.to.is_empty()) else { continue };
            for v in h.cables.values_mut().filter(|v| v.iter().any(|p| t.to.contains(&p.ns))) {
                put(v, s.place);
                h.heard.insert(s.place.ns);
            }
        }
    }
}

impl Homes {
    /// Addresses that are at home in one namespace. What only that one can reach is left out for the others.
    pub fn add(&mut self, place: &Place, v: impl IntoIterator<Item = IpAddr>) {
        for ip in v.into_iter().map(|ip| ip.to_canonical()).filter(|ip| !ip.is_unspecified() && (place.engine.is_empty() || !ip.is_loopback())) {
            put(self.at.entry(ip).or_default(), place);
            if place.engine.is_empty() {
                self.place.here.insert(ip);
                continue;
            }
            put(self.said.entry(ip).or_default(), place);
            self.heard.insert(place.ns);
            self.place.there.extend(self.lead.get(&place.ns).into_iter().flatten().map(|i| (*i, ip)));
        }
    }

    /// A namespace says it has an address. True: it is at home there, because this machine sends what is meant for it over an interface
    /// that leads there, and not past it to somebody else.
    fn claim(&mut self, s: &Said, ip: IpAddr, road: Option<pktsock::Road>, links: &HashMap<i32, &pktsock::Link>) -> bool {
        put(self.said.entry(ip).or_default(), s.place);
        let (Some(road), Some(mine)) = (road.filter(|r| r.via.is_none_or(|v| s.ips.contains(&v))), self.lead.get(&s.place.ns)) else { return false };
        // that interface itself, the bridge it is plugged into, and what stands on these (a VLAN, this machine's own part of a shared one)
        let on = |i: &i32| mine.iter().any(|m| m == i || links.get(m).is_some_and(|l| l.master == Some(*i)));
        let leads = std::iter::successors(Some(road.ifindex), |i| links.get(i)?.lower).take(5).any(|i| on(&i));
        // a switch of another kind (Open vSwitch, Cilium's) doesn't say what is plugged into it
        let other = links.get(&road.ifindex).is_some_and(|l| l.kind == "openvswitch" || l.cable() && l.elsewhere.is_none());
        if leads || other {
            self.add(s.place, [ip]);
        }
        leads || other
    }

    /// An interface leads to a namespace: it is a cable, or it has a part of it.
    fn lead(&mut self, ifindex: i32, place: &Place, cable: bool) {
        if cable {
            self.place.inner.insert(ifindex);
        }
        let v = if cable { self.cables.entry(ifindex) } else { self.shared.entry(ifindex) };
        put(v.or_default(), place);
        self.heard.insert(place.ns);
        let v = self.lead.entry(place.ns).or_default();
        if !v.contains(&ifindex) {
            v.push(ifindex);
        }
    }

    /// The interfaces there are; `numbers`: which namespace each number is.
    pub fn links(&mut self, all: &[pktsock::Link], numbers: &HashMap<i32, Place>) {
        for l in all {
            self.names.insert(l.index, sanitize(&l.name));
            self.vlans.extend(l.vlan.map(|v| (l.index, (v, l.lower))));
            if l.repeated() {
                self.place.ports.insert(l.index);
            }
            // what comes in there was sent on this machine, by a container. (A tap device is a virtual machine's or a
            // tunnel's, whose addresses aren't this machine's)
            if let Some(p) = l.elsewhere.filter(|_| l.cable()).and_then(|e| numbers.get(&e.0)) {
                self.lead(l.index, p, true);
                self.plugged.extend(l.master.map(|m| (l.index, m)));
            }
        }
        // of a bridge that containers are plugged into, of a cable whose other end isn't known (yet), and of what stands on these nobody
        // can say who is behind it
        let by: HashMap<i32, &pktsock::Link> = all.iter().map(|l| (l.index, l)).collect();
        let plugged: HashSet<i32> = all.iter().filter(|l| l.cable()).filter_map(|l| l.master).collect();
        let plain = |l: &pktsock::Link| !l.cable() && !l.loopback() && !plugged.contains(&l.index) && !matches!(l.kind.as_str(), "openvswitch" | "macvlan" | "macvtap" | "ipvlan" | "ipvtap" | "vrf" | "ifb");
        let all_plain = |l: &pktsock::Link| std::iter::successors(Some(l), |l| by.get(&l.lower?).copied()).take(5).all(plain);
        self.wires.extend(all.iter().filter(|l| all_plain(l)).map(|l| l.index));
    }

    /// By which interfaces others send as well, whose frames bear a link address of their own: a card that containers or virtual machines
    /// (by a macvtap) have a part of, the ports of a bridge that they are plugged into, and what these stand on. And which link addresses this
    /// machine has there: those of all its interfaces that are joined to that one (a VLAN and its card, a bond and its ports, a macvlan
    /// of its own or keepalived's, a bridge), whatever each of them has for one.
    fn cards(&mut self, all: &[pktsock::Link]) {
        let by: HashMap<i32, &pktsock::Link> = all.iter().map(|l| (l.index, l)).collect();
        let plugged = |l: &pktsock::Link| (l.cable() && l.elsewhere.is_some() || l.kind == "tun") && l.master.and_then(|m| by.get(&m)).is_some_and(|m| m.kind == "bridge");
        let bridges: HashSet<i32> = all.iter().filter(|l| plugged(l)).filter_map(|l| l.master).collect();
        let on = |l: &pktsock::Link, v: &HashSet<i32>| l.master.is_some_and(|m| v.contains(&m));
        // (what goes out by a macvtap a virtual machine sends, whose link address it has: drivers/net/macvtap.c)
        let machines = |l: &&pktsock::Link| l.kind == "macvtap";
        let mut open: HashSet<i32> = self.shared.keys().copied().chain(all.iter().filter(|l| machines(l) || on(l, &bridges)).map(|l| l.index)).collect();
        if open.is_empty() {
            return;
        }
        // down to the card, by as many steps as the kernel allows
        for _ in 0..8 {
            let below: Vec<i32> = all.iter().filter(|l| on(l, &open)).map(|l| l.index).chain(open.iter().filter_map(|i| by.get(i)?.lower)).collect();
            open.extend(below);
        }
        // those that are joined are a group, which has the lowest number in it: each leads to a lower one of them
        let mut lower: HashMap<i32, i32> = HashMap::new();
        fn first(lower: &HashMap<i32, i32>, i: i32) -> i32 {
            std::iter::successors(Some(i), |i| lower.get(i).copied()).last().unwrap_or(i)
        }
        for (x, y) in all.iter().flat_map(|l| [l.lower, l.master].into_iter().flatten().map(|to| (l.index, to))) {
            let (x, y) = (first(&lower, x), first(&lower, y));
            if x != y {
                lower.insert(x.max(y), x.min(y));
            }
        }
        // (Open vSwitch writes other link addresses into what passes it)
        let of = |l: &pktsock::Link| first(&lower, l.index);
        let switched: HashSet<i32> = all.iter().filter(|l| l.kind == "openvswitch").map(of).collect();
        self.place.cards = all.iter().filter(|l| open.contains(&l.index) && l.address.is_some()).map(|l| (l.index, of(l))).filter(|x| !switched.contains(&x.1)).collect();
        // (this machine sends nothing from its end of a cable that is plugged into a bridge)
        self.place.macs = all.iter().filter(|l| !plugged(l) && !machines(l) && !l.loopback()).filter_map(|l| Some((of(l), l.address?))).collect();
        // (an ipvlan has this machine's, and so can others: a VLAN of the card's, a macvlan that has the card for itself)
        let same = |(i, mac): &(i32, Option<[u8; 6]>)| mac.is_none_or(|mac| self.place.macs.contains(&(first(&lower, *i), mac)));
        let twins: HashSet<i32> = self.parts.iter().filter(|p| same(p)).map(|p| p.0).collect();
        self.place.shared = self.shared.keys().copied().collect();
        self.place.apart = self.place.cards.iter().map(|c| c.0).filter(|i| self.parts.iter().any(|p| p.0 == *i) && !twins.contains(i)).collect();
    }

    /// Who is at the end of a flow that has this address, by the way of what was sent from there, and of what was sent there.
    pub fn whose(&self, ip: IpAddr, from: Way, to: Way) -> Whose<'_> {
        let own = self.of(ip).first().is_some_and(|p| p.engine.is_empty());
        let said = self.said.get(&ip).map_or(&[][..], Vec::as_slice);
        // the first of these that says it has it
        let one = |v: &[Place]| v.iter().find_map(|p| said.iter().find(|x| x.ns == p.ns));
        // of several with a part of one card, each of which can say so, the way of the packets doesn't tell which
        let only = |v: &[Place]| {
            let mut all = v.iter().filter_map(|p| said.iter().find(|x| x.ns == p.ns));
            all.next().filter(|_| all.next().is_none())
        };
        if from.other {
            // the link address says so: in the name of this machine, of somebody who has no part of that card, or of nobody in that network
            let v = self.shared.get(&from.ifindex).map_or(&[][..], Vec::as_slice);
            let of = self.of(ip);
            let elsewhere = !of.is_empty() && !of.iter().any(|p| v.iter().any(|x| x.ns == p.ns));
            if own || !v.is_empty() && (elsewhere || said.is_empty() && self.is_beside(ip, from.ifindex)) {
                return if let [p] = v { Whose::In(p) } else { Whose::OneOf };
            }
        }
        if from.ifindex > 0 && !from.out {
            if let Some(v) = self.cables.get(&from.ifindex) {
                // in the name of this machine, or of nobody in that network: it was sent there, and not passed on for somebody else
                // (or of one that has more addresses than are read)
                let false_one = || v.first().filter(|p| own || said.is_empty() && (self.unlisted.contains(&p.ns) || self.is_beside(ip, from.ifindex)));
                return one(v).or_else(false_one).map_or(Whose::Nobody, Whose::In);
            }
            if self.wires.contains(&from.ifindex) {
                return Whose::Nobody;
            }
        }
        if own {
            return Whose::Own;
        }
        if from.out
            && (from.other || !self.place.apart.contains(&from.ifindex))
            && let Some(p) = self.shared.get(&from.ifindex).and_then(|v| only(v))
        {
            return Whose::In(p);
        }
        if to.down > 0 {
            if let Some(v) = self.cables.get(&to.down) {
                return one(v).map_or(Whose::Nobody, Whose::In);
            }
            if self.wires.contains(&to.down) {
                return Whose::Nobody;
            }
        }
        if to.ifindex > 0
            && !to.out
            && let Some(p) = self.shared.get(&to.ifindex).and_then(|v| only(v))
        {
            return Whose::In(p);
        }
        if [from.ifindex, to.ifindex].iter().any(|i| self.names.contains_key(i)) { Whose::Soon } else { Whose::Open }
    }

    /// Whether an address is one of the network of the bridge that a cable is plugged into, or of a card.
    fn is_beside(&self, ip: IpAddr, ifindex: i32) -> bool {
        let same = |(net, bits): &(IpAddr, u32)| match (*net, ip) {
            (IpAddr::V4(n), IpAddr::V4(ip)) => (n.to_bits() ^ ip.to_bits()).leading_zeros() >= *bits,
            (IpAddr::V6(n), IpAddr::V6(ip)) => (n.to_bits() ^ ip.to_bits()).leading_zeros() >= *bits,
            _ => false,
        };
        self.nets.get(self.plugged.get(&ifindex).unwrap_or(&ifindex)).is_some_and(|v| v.iter().any(same))
    }

    /// Whether it was looked already whose this address of a namespace's is, and nothing more will be known. It needn't be at home there.
    pub fn looked(&self, place: &Place, ip: IpAddr) -> bool {
        self.unlisted.contains(&place.ns) || self.said.get(&ip.to_canonical()).is_some_and(|v| v.iter().any(|p| p.ns == place.ns))
    }

    /// Whether the packets of a socket can be seen here. Not what a container says to itself, and nothing of one that has no interface from
    /// here (a service's PrivateNetwork=, a rootless container, for which a program of this machine speaks).
    pub fn hears(&self, place: &Place, local: IpAddr) -> bool {
        place.engine.is_empty() || !local.is_loopback() && self.heard.contains(&place.ns)
    }

    /// Whether a flow can have an end here: one of its addresses is at home here, or its packets passed a container's cable.
    pub fn near(&self, f: &Flow) -> bool {
        let [a, b] = ways(f);
        let here = |ip: IpAddr, from, to| !self.of(ip).is_empty() || matches!(self.whose(ip, from, to), Whose::In(_) | Whose::OneOf);
        here(f.key.a.ip(), a, b) || here(f.key.b.ip(), b, a)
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

    /// The number that packets have on the cable below an interface for a VLAN: of one in another that is the outer one's.
    /// The packets themselves don't always tell: what goes out has it on the card only, and before Linux 6.11 not even there
    /// where the card leaves the tag to the kernel (af_packet: Handle outgoing VLAN packets without hardware offloading).
    fn vlan(&self, mut index: i32) -> Option<u16> {
        let mut last = None;
        // (the kernel allows a few in one another: MAX_NEST_DEV in include/linux/netdevice.h is 8)
        for _ in 0..8 {
            let Some((id, lower)) = self.vlans.get(&index) else { break };
            (last, index) = (Some(*id), lower.unwrap_or(0));
        }
        last
    }
}

fn put(v: &mut Vec<Place>, p: &Place) {
    if !v.iter().any(|x| x.ns == p.ns && x.engine.is_empty() == p.engine.is_empty()) {
        v.push(p.clone());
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

/// Those of one port in a namespace whose other end is at `to`, on `there` (None: on any port), whatever this end's own address is. A
/// port that everybody comes to has thousands: the others are stepped over.
pub fn of_port_to<V>(all: &BTreeMap<Ends, V>, sid: u32, l4: u8, port: u16, to: IpAddr, there: Option<u16>) -> impl Iterator<Item = (&Ends, &V)> {
    let (first, last) = Ends::of_port(sid, l4, port).into_inner();
    let mut from = Included(first);
    let own = std::iter::from_fn(move || {
        let ip = all.range((from, Included(last))).next()?.0.ip;
        from = Excluded(Ends { ip, ..last });
        Some(ip)
    });
    let end = move |ip, p| Ends { sid, l4, port, ip, remote: SocketAddr::new(to, p) };
    own.flat_map(move |ip| all.range(end(ip, there.unwrap_or(0))..=end(ip, there.unwrap_or(u16::MAX))))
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
    /// The sums of parts that had to make room: those on the other side of a translation, and on this one.
    past: [Sums; 2],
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
    /// Where addresses are translated between them: the ends as the other socket has them, its own first.
    pub across: Option<(SocketAddr, SocketAddr)>,
    /// Nothing in the way of its packets says that it is this namespace's: only its address, or a socket there.
    pub guessed: bool,
    /// The way of what was sent, and of what was received: on the other side of a translation, and on this one.
    ways: [[Way; 2]; 2],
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

fn add(sum: &mut Sums, n: Sums) {
    for (sum, n) in sum.0.iter_mut().chain(&mut sum.1).zip(n.0.into_iter().chain(n.1)) {
        *sum = sum.saturating_add(n);
    }
}

impl Talk {
    /// Whether this flow is part of it.
    pub fn has(&self, id: u64) -> bool {
        self.parts.iter().any(|p| p.id == id)
    }

    /// What tells whose this end is: the way of its packets on this side of any translation, or that none passed there.
    pub fn by(&self) -> By {
        if self.out == Some(true) && !self.parts.iter().any(|p| p.own) { By::Caller } else { By::Ways(self.ways[1]) }
    }

    /// Whether this flow is all there is of it.
    pub fn is_only(&self, id: u64) -> bool {
        self.parts.iter().all(|p| p.id == id)
    }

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
        let seen = Seen { app, sure: f.sure && !app.is_empty(), note: sanitize(&f.note), name: sanitize(&f.name), name_by: f.name_by.filter(|_| !f.name.is_empty()), iface: homes.name(index).to_string(), vlan: homes.vlan(index).or(f.vlan), packets };
        let part = Part { id: f.id, own, payload: [f.payload[theirs], f.payload[mine]], seen };
        let before = self.sums().0;
        match self.parts.iter_mut().find(|p| p.id == f.id) {
            Some(p) => *p = part,
            None => {
                if self.parts.is_empty() {
                    (self.first, self.since, self.moved) = (f.first, now, now);
                }
                // a flow that had to go and goes on has a new number, and counts from 0
                if self.parts.len() >= PARTS {
                    let old = self.parts.remove(self.parts.iter().position(|p| p.own == own).unwrap_or(0));
                    add(&mut self.past[usize::from(old.own)], (old.payload, old.seen.packets));
                }
                self.parts.push(part);
            }
        }
        let w = ways(f);
        self.ways[usize::from(own)] = [w[mine], w[theirs]];
        self.first = self.first.min(f.first);
        self.last = self.last.max(f.last);
        self.answered |= f.answered;
        self.ended = f.ended.is_some();
        // (of one that uses a false address nobody says that it began: but nothing else was seen so far)
        if f.ours.is_some() || self.out.is_none() && f.key.l4 == UDP && f.ifindex[0] > 0 && f.ifindex[1] == 0 {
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
        let own = self.parts.iter().any(|p| p.own) || self.past[1] != Sums::default();
        let mut sum = self.past[usize::from(own)];
        self.parts.iter().filter(|p| p.own == own).for_each(|p| add(&mut sum, (p.payload, p.seen.packets)));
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

/// The same talk as the socket at its other end has it.
fn mirror(e: &Ends, t: &Talk) -> Talk {
    let across = t.across.map(|_| (e.local(), e.remote));
    let mut m = Talk { row: 0, out: t.out.map(|o| !o), rate: None, base: [0; 2], spent: Default::default(), closed: None, across, ..t.clone() };
    for (payload, packets) in m.parts.iter_mut().map(|p| (&mut p.payload, &mut p.seen.packets)).chain(m.past.iter_mut().map(|s| (&mut s.0, &mut s.1))) {
        payload.reverse();
        packets.reverse();
    }
    m.ways.iter_mut().for_each(|w| w.reverse());
    if across.is_some() {
        // what has the same ends as the one socket is on the other side of the translation for the other
        m.parts.iter_mut().for_each(|p| p.own = !p.own);
        m.ways.reverse();
        m.past.reverse();
    }
    m
}

/// Of these connections between the same ends the one that a flow shows, made when nothing has been told of it: they stand in
/// the order they began, as flows are numbered. None when there are too many.
fn before(past: &mut Vec<Talk>, id: u64, own: bool) -> Option<&mut Talk> {
    // (one that was only seen on the other side of a translation is the same)
    let known = past.iter().position(|t| t.has(id)).or_else(|| past.iter().position(|t| t.parts.iter().all(|p| p.own != own)));
    let at = known.unwrap_or_else(|| past.iter().position(|t| t.parts.iter().any(|p| p.id > id)).unwrap_or(past.len()));
    if known.is_none() {
        if past.len() >= PAST {
            return None;
        }
        past.insert(at, Talk::default());
    }
    past.get_mut(at)
}

/// A flow, and the sockets at its two ends: a socket's connection, and whether the flow has the same ends as that.
pub type Sides = [Option<(Ends, bool)>; 2];

/// The namespace's number, this end's port, the other end's address, when it began; and the rest of its ends: this end's address, and
/// the other end's port.
type Rowless = (u32, u16, IpAddr, i64, IpAddr, u16);

fn rowless(e: &Ends, t: &Talk) -> Option<Rowless> {
    (e.l4 == TCP && t.row == 0).then_some((e.sid, e.port, e.remote.ip(), t.first, e.ip, e.remote.port()))
}

/// A flow that is followed.
#[derive(Clone, Copy, Debug, Default)]
struct Followed {
    sides: Sides,
    /// What the sides were chosen by: the way of its packets, and the state of [`Talks::homes`].
    ways: [Way; 2],
    round: u32,
    /// The socket at that end has other ends than the flow: another flow shows the same on its side of the translation.
    beyond: [bool; 2],
}

/// Connections followed at most, and flows whose ends nobody here knows (yet), kept for a moment: a container's
/// addresses are learned some time after its first packet.
const TALKS_MAX: usize = 2 * flow::FLOWS;
/// Connections between the same ends that are remembered besides the last one, and for how many ends.
pub const PAST: usize = 8;
const PAST_MAX: usize = TALKS_MAX / 8;
const STRANGE_MAX: usize = 1_000;
const STRANGE_FOR: Duration = Duration::from_secs(5);
/// Addresses that tried ports here, kept and shown.
const TRIES_MAX: usize = 2_000;
const TRIES_SHOWN: usize = 200;

/// Everything that packets have shown.
#[derive(Default)]
pub struct Talks {
    pub homes: Arc<Homes>,
    /// How often those were others.
    round: u32,
    pub all: BTreeMap<Ends, Talk>,
    /// TCP's earlier connections between the same ends, the oldest first: packets can be told of when the next one has begun.
    pub past: BTreeMap<Ends, Vec<Talk>>,
    /// TCP connections that had no row when they were told of: by namespace, port and the other end's address, in the order they began.
    rowless: BTreeSet<Rowless>,
    flows: HashMap<u64, Followed>,
    /// Flows whose ends are nobody's here: since when, when they were told last, and as they were then.
    strange: HashMap<u64, (Duration, Duration, Flow)>,
    /// Ends that nobody here is known to have, as their socket would have them, where they may be a container's: by which flow, at which
    /// of its ends, and whether it has the same ends as that ([`Talks::found`]).
    lone: HashMap<(u8, SocketAddr, SocketAddr), (u64, usize, bool)>,
    /// Flows of which nobody could say whether their addresses are translated, since when, and whether that was asked twice.
    pub doubts: HashMap<u64, (Duration, Flow, bool)>,
    /// Flows with an end of which their packets don't say yet whose it is, and since when.
    pub waits: HashMap<u64, (Duration, Flow)>,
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
    /// When it was last looked which flows can still be told of.
    kept: Duration,
}

impl Talks {
    pub fn new(homes: Arc<Homes>, whole: bool, since: Now) -> Talks {
        Talks { homes, whole, since, ..Default::default() }
    }

    /// A flow known already. None: it isn't one.
    pub fn hear(&mut self, f: &Flow, now: Duration) -> Option<Sides> {
        let sides = self.flows.get(&f.id)?.sides;
        if let Some(d) = self.doubts.get_mut(&f.id) {
            d.1 = f.clone();
        }
        if let Some(w) = self.waits.get_mut(&f.id) {
            w.1 = f.clone();
        }
        self.tell(f, sides, now);
        Some(sides)
    }

    fn tell(&mut self, f: &Flow, sides: Sides, now: Duration) {
        for (side, (ends, own)) in sides.into_iter().enumerate().filter_map(|(n, s)| Some((n, s?))) {
            let t = self.all.entry(ends).or_default();
            if t.is_past(f, own) {
                if (self.past.len() < PAST_MAX || self.past.contains_key(&ends))
                    && let Some(t) = before(self.past.entry(ends).or_default(), f.id, own)
                {
                    t.hear(f, side, own, &self.homes, now);
                    self.rowless.extend(rowless(&ends, t));
                }
                continue;
            }
            if t.is_over(f, own) {
                let old = std::mem::take(t);
                if self.past.len() < PAST_MAX || self.past.contains_key(&ends) {
                    let past = self.past.entry(ends).or_default();
                    past.push(old);
                    past.drain(..past.len().saturating_sub(PAST));
                }
            }
            t.hear(f, side, own, &self.homes, now);
            self.rowless.extend(rowless(&ends, t));
            // (a beat comes every second, unless that process isn't ours any more)
            if self.moving.len() < 4 * TALKS_MAX {
                self.moving.push(ends);
            }
        }
    }

    /// Whether the packets of a flow went another way than when its sides were chosen, or other addresses are at home (or `anyway`): then
    /// the sides to look at once more.
    pub fn turned(&mut self, f: &Flow, anyway: bool) -> Option<[bool; 2]> {
        let (ways, round) = (ways(f), self.round);
        let x = self.flows.get_mut(&f.id).filter(|x| anyway || (x.ways, x.round) != (ways, round))?;
        (x.ways, x.round) = (ways, round);
        Some(x.beyond.map(|b| !b))
    }

    /// One end of a flow is somebody else's than was thought, or nobody's. Gives the one it was taken for, when nothing is left there.
    pub fn move_to(&mut self, f: &Flow, side: usize, to: Option<Ends>, now: Duration) -> Option<Ends> {
        let old = std::mem::replace(self.flows.get_mut(&f.id)?.sides.get_mut(side)?, to.map(|e| (e, true)));
        // (the kernel tells of TCP: it is the same connection, whose end it was taken for doesn't matter to its row)
        let row = old.filter(|(e, _)| e.l4 == TCP).and_then(|(e, _)| self.all.get(&e)).filter(|t| t.is_only(f.id)).map_or(0, |t| t.row);
        let left = old.and_then(|(e, _)| {
            let t = self.all.get_mut(&e)?;
            t.parts.retain(|p| p.id != f.id);
            t.parts.is_empty().then_some(e)
        });
        if let Some(e) = left {
            self.all.remove(&e);
        }
        let mut one = [None; 2];
        *one.get_mut(side)? = to.map(|e| (e, true));
        self.tell(f, one, now);
        if let Some(t) = to.and_then(|e| self.all.get_mut(&e)).filter(|t| t.row == 0) {
            t.row = row;
        }
        left
    }

    /// A new flow, once the sockets at its ends are known; false when there is no room for it. `beyond`: the sockets that have
    /// other ends than the flow.
    pub fn begin(&mut self, f: &Flow, sides: Sides, beyond: [bool; 2], now: Duration) -> bool {
        if sides == [None; 2] {
            return false;
        }
        if self.flows.len() >= TALKS_MAX || self.all.len() >= TALKS_MAX {
            self.left_out[1] += 1;
            return false;
        }
        self.flows.insert(f.id, Followed { sides, ways: ways(f), round: self.round, beyond });
        self.tell(f, sides, now);
        true
    }

    /// A flow between two that aren't here, as far as is known now.
    pub fn stranger(&mut self, f: &Flow, now: Duration) {
        // what others send to everybody has no other end that could turn up here
        if f.key.b.ip().is_multicast() || f.key.b.ip() == Ipv4Addr::BROADCAST {
            return;
        }
        // told again before anybody knew it: the newest sums
        if let Some((_, at, old)) = self.strange.get_mut(&f.id) {
            (*at, *old) = (now, f.clone());
            return;
        }
        if self.strange.len() >= STRANGE_MAX {
            // those that were told of the longest ago go, a quarter at once
            let mut v: Vec<(Duration, u64)> = self.strange.iter().map(|(id, s)| (s.1, *id)).collect();
            v.select_nth_unstable(STRANGE_MAX / 4);
            v[..STRANGE_MAX / 4].iter().for_each(|x| _ = self.strange.remove(&x.1));
        }
        self.strange.insert(f.id, (now, now, f.clone()));
        self.alone(f, 0, (f.key.a, f.key.b));
        self.alone(f, 1, (f.key.b, f.key.a));
    }

    /// Nobody here is known to have this end of a flow; `ends`: as its socket would have them.
    pub fn alone(&mut self, f: &Flow, side: usize, ends: (SocketAddr, SocketAddr)) {
        let own = ends == if side == 0 { (f.key.a, f.key.b) } else { (f.key.b, f.key.a) };
        if self.lone.len() < TALKS_MAX {
            self.lone.insert((f.key.l4, ends.0, ends.1), (f.id, side, own));
        }
    }

    /// There was a socket with exactly these ends, which nobody here was known to have: what its packets said, or those that the other
    /// side has. False: nothing was heard of it so far.
    pub fn found(&mut self, e: Ends, now: Duration) -> bool {
        let Some((id, side, own)) = self.lone.remove(&(e.l4, e.local(), e.remote)) else { return false };
        if let Some((_, _, f)) = self.strange.remove(&id) {
            let mut sides = Sides::default();
            if let Some(s) = sides.get_mut(side) {
                *s = Some((e, own));
            }
            return self.begin(&f, sides, [!own && side == 0, !own && side == 1], now);
        }
        let Some(x) = self.flows.get(&id).filter(|x| x.sides.get(side) == Some(&None)) else { return false };
        let other = x.sides.iter().flatten().find_map(|(o, _)| Some((o, self.all.get(o)?)));
        let Some(t) = other.filter(|(o, t)| t.across.unwrap_or((o.remote, o.local())) == (e.local(), e.remote)).map(|(o, t)| mirror(o, t)) else { return false };
        self.add(e, t);
        true
    }

    /// Those that have waited for so long that nothing more will come.
    pub fn waited(&mut self, now: Duration) -> Vec<Flow> {
        self.waits.extract_if(|_, (at, _)| now.saturating_sub(*at) >= Duration::from_secs(1)).map(|(_, (_, f))| f).collect()
    }

    /// Whether there are new ones, whose addresses may be learned soon. What goes on between others for longer (this machine is
    /// their router, or a neighbour calls out to everybody) is no reason to look for those all the time.
    pub fn has_strangers(&self, now: Duration) -> bool {
        self.strange.values().any(|s| now.saturating_sub(s.0) < STRANGE_FOR)
    }

    /// The other end of a connection turns out to be here too (a container that has just started): the same as its socket
    /// has it, with its own end and the other one. `new`: whether an address is one of those. Not one that had its other end
    /// here already, or that is long over: another container can have got the address since.
    pub fn mirrored(&self, now: Duration, new: impl Fn(IpAddr) -> bool) -> Vec<(u8, SocketAddr, SocketAddr, Talk)> {
        let alone = |t: &Talk| t.parts.iter().any(|p| self.flows.get(&p.id).is_some_and(|x| x.sides.contains(&None)));
        let there = |e: &Ends, t: &Talk| now.saturating_sub(t.moved.max(t.since)) < STRANGE_FOR || e.l4 == TCP && !t.ended;
        let ends = self.all.iter().filter(|(e, t)| there(e, t) && alone(t)).map(|(e, t)| (t.across.unwrap_or((e.remote, e.local())), e, t));
        ends.filter(|((local, _), ..)| new(local.ip())).map(|((local, remote), e, t)| (e.l4, local, remote, mirror(e, t))).collect()
    }

    /// An end isn't where it was thought to be, but in the namespace that has its address now: what is said from now on, and what
    /// no row has yet. `guessed`: that is only thought so, too.
    pub fn moved(&mut self, from: &Ends, to: Ends, guessed: bool, now: Now) {
        let Some(mut t) = self.all.remove(from) else { return };
        for p in &t.parts {
            self.flows.get_mut(&p.id).into_iter().flat_map(|x| x.sides.iter_mut().flatten()).filter(|s| s.0 == *from).for_each(|s| s.0 = to);
        }
        t.guessed = guessed;
        if t.row != 0 {
            (t.row, t.closed) = (0, Some((now.wall, t.sums(), now.mono)));
        }
        self.put(to, t);
    }

    fn put(&mut self, ends: Ends, t: Talk) {
        self.rowless.extend(rowless(&ends, &t));
        self.all.entry(ends).or_insert(t);
    }

    /// Of the TCP connections on a port in a namespace with somebody at this address that have no row the last one that began, not after
    /// `until`, and that is `it`. All of a load balancer's come from one address: those that have a row aren't looked at.
    pub fn last_without_row(&mut self, sid: u32, port: u16, to: IpAddr, until: i64, it: impl Fn(&Ends, &Talk) -> bool) -> Option<(i64, Ends)> {
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let (mut stale, mut found) = (Vec::new(), None);
        for x in self.rowless.range((sid, port, to, i64::MIN, any, 0)..(sid, port, to, until.saturating_add(1), any, 0)).rev() {
            let e = Ends { sid, l4: TCP, port, ip: x.4, remote: SocketAddr::new(to, x.5) };
            let Some(t) = self.past.get(&e).into_iter().flatten().chain(self.all.get(&e)).find(|t| rowless(&e, t) == Some(*x)) else {
                // it has one by now, or has gone: it is looked at this once
                stale.push(*x);
                continue;
            };
            if it(&e, t) {
                found = Some((x.3, e));
                break;
            }
        }
        stale.iter().for_each(|x| _ = self.rowless.remove(x));
        found
    }

    /// Take over such an end, for the flows it is made of.
    pub fn add(&mut self, ends: Ends, t: Talk) {
        for p in &t.parts {
            if let Some(s) = self.flows.get_mut(&p.id).and_then(|x| x.sides.iter_mut().find(|s| s.is_none())) {
                *s = Some((ends, p.own));
            }
        }
        self.put(ends, t);
    }

    /// Other addresses are at home now: the flows that may have to do with them, to be looked at once more.
    pub fn homes(&mut self, homes: Arc<Homes>, now: Duration) -> Vec<Flow> {
        self.homes = homes;
        self.round += 1;
        let homes = &self.homes;
        let (mut again, mut stay) = (Vec::new(), HashMap::new());
        for (id, s) in self.strange.drain().filter(|(_, s)| now.saturating_sub(s.1) < STRANGE_FOR) {
            if homes.near(&s.2) { again.push(s.2) } else { _ = stay.insert(id, s) }
        }
        self.strange = stay;
        // in the order they came
        again.sort_unstable_by_key(|f| f.id);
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
        // (there can be tens of thousands of these: as many as somebody makes up)
        let known: HashMap<IpAddr, usize> = v.iter().enumerate().map(|(n, t)| (t.from, n)).collect();
        for t in more {
            match known.get(&t.from).and_then(|n| v.get_mut(*n)) {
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
        self.strange.retain(|_, s| now.saturating_sub(s.1) < STRANGE_FOR);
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
    /// and then has a new one each time, for days. (That takes the longest, and there is no hurry.)
    pub fn keep(&mut self, now: Duration, mut stays: impl FnMut(&Ends, &Talk) -> bool) {
        self.all.retain(|e, t| stays(e, t));
        self.past.retain(|_, v| {
            v.retain(|t| now.saturating_sub(t.moved) <= SPOKEN_FOR);
            !v.is_empty()
        });
        // (most of those that began since have got one)
        let left = self.past.iter().flat_map(|(e, v)| v.iter().map(move |t| (e, t))).chain(&self.all).filter_map(|(e, t)| rowless(e, t));
        self.rowless = left.collect();
        if now.saturating_sub(self.kept) < Duration::from_secs(10) && self.flows.len() < TALKS_MAX / 2 {
            return;
        }
        self.kept = now;
        let (all, past) = (&self.all, &self.past);
        self.flows.retain(|id, x| x.sides.iter().flatten().any(|(e, _)| all.get(e).into_iter().chain(past.get(e).into_iter().flatten()).any(|t| t.has(*id))));
        self.lone.retain(|_, (id, ..)| self.flows.contains_key(id) || self.strange.contains_key(id));
    }

    /// One of a flow's ends is nobody's: its address is only what a translation put there, and the socket behind it has others.
    pub fn strip(&mut self, f: &Flow, side: usize, now: Duration) {
        self.move_to(f, side, None, now);
        if let Some(b) = self.flows.get_mut(&f.id).and_then(|x| x.beyond.get_mut(side)) {
            *b = true;
        }
    }

    /// Forget what was taken for the ends of a flow.
    pub fn forget(&mut self, id: u64) {
        for (e, _) in self.flows.remove(&id).iter().flat_map(|x| x.sides.iter().flatten()) {
            self.all.remove(e);
        }
    }
    pub fn sides(&self, id: u64) -> Sides {
        self.flows.get(&id).map(|x| x.sides).unwrap_or_default()
    }

    /// How many TCP connections without a row there are, and entries in the list of them: each has its own, and some have got one since.
    #[cfg(test)]
    pub fn without_row(&self) -> (usize, usize) {
        let all: BTreeSet<Rowless> = self.past.iter().flat_map(|(e, v)| v.iter().map(move |t| (e, t))).chain(&self.all).filter_map(|(e, t)| rowless(e, t)).collect();
        assert!(all.is_subset(&self.rowless), "a connection without a row isn't in the list of those");
        (all.len(), self.rowless.len())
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
    stop: &'a AtomicBool,
    worker: Option<Worker>,
    hook: Option<Arc<Hook>>,
    /// When it was asked last whether its table still has them.
    counted: Instant,
    asker: Asker,
    finder: Finder,
    spaces: Vec<Space>,
    survey: Survey,
    homes: Arc<Homes>,
    /// When those were read, and what that took.
    read: (Instant, Duration),
    began: Instant,
    /// What stands in the system log about its start; "" when nothing was started.
    what: String,
}

/// The thread: it looks closer until it is told to stop, or the list stops.
pub fn watch(run: &Run, look: &Look, stop: &AtomicBool) {
    let mut w = Watch { run, look, stop, worker: None, hook: None, counted: Instant::now(), asker: Asker::default(), finder: Finder::new(std::path::Path::new("/proc")), spaces: Vec::new(), survey: Survey::default(), homes: Arc::default(), read: (Instant::now(), Duration::ZERO), began: Instant::now(), what: String::new() };
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        w.begin();
        run.near.store(true, Relaxed);
        w.go_on()
    }));
    let why = done.unwrap_or_else(|_| Some("a fault in the closer look itself".into()));
    w.end(why);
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
                    self.say(|l| l.program = Some(id).filter(|id| *id > 0));
                }
                Err(e) => self.say(|l| l.no_makers = Some(sanitize(&e))),
            }
        }
        if self.look.packets {
            match self.read_packets() {
                Ok(()) => {
                    let on = self.look.iface.as_deref().map_or("every interface".into(), sanitize);
                    self.what = format!("packets are read on {on}{}{}", if self.what.is_empty() { "" } else { ", " }, self.what);
                }
                Err(e) => self.say(|l| l.no_packets = Some(sanitize(&e))),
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
        self.spaces = self.finder.spaces().into_iter().skip(1).filter_map(|s| if let sockdiag::Way::Process(pid) = s.way { Some((s.place, pid, s.rank > 1)) } else { None }).collect();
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
        let (more, numbers) = self.run.table().addresses();
        let mut homes = self.survey.homes(&self.spaces, &more, &numbers);
        if self.look.iface.is_some() {
            homes.place = homes.place.alone();
        }
        let homes = Arc::new(homes);
        self.read = (Instant::now(), from.elapsed());
        homes
    }

    /// Until it is told to stop (None), or nothing of it is left to do: why.
    fn go_on(&mut self) -> Option<String> {
        loop {
            if self.stop.load(Relaxed) || self.run.is_off() {
                return None;
            }
            if self.worker.is_some() {
                if let Err(e) = self.packets() {
                    // the last packets it told of stay; nobody starts it again
                    self.worker = None;
                    let now = self.run.now();
                    self.run.table().deafen(now);
                    self.say(|l| l.no_packets = Some(sanitize(&e)));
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
            self.say(|l| l.no_tracks = trouble);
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
        let now = self.run.now();
        let soon = spaces.is_some() || self.run.table().strangers(now);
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
            if h.flooded() {
                let now = self.run.now().wall;
                self.say(|l| l.forgot_at = Some(now));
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

    /// Put down how this look does. Once it was told to stop, what stands there is the next one's: whoever wants that says stop
    /// first, and then takes the table.
    fn say(&self, what: impl FnOnce(&mut Looking)) {
        let mut t = self.run.table();
        if let Some(l) = t.status.closer.as_mut().filter(|_| !self.stop.load(Relaxed)) {
            what(l);
        }
    }

    /// `why`: it ended by itself.
    fn end(mut self, why: Option<String>) {
        if !self.what.is_empty() {
            let by = why.as_ref().map(|w| format!(" ({w})")).unwrap_or_default();
            netcap::syslog(&format!("ended after {} s{by}: {}", self.began.elapsed().as_secs(), self.what));
        }
        let now = self.run.now();
        self.run.births(None);
        self.run.table().deafen(now);
        if let Some(why) = why {
            self.say(|l| {
                l.no_packets = l.no_packets.take().or_else(|| self.look.packets.then(|| why.clone()));
                l.no_makers = l.no_makers.take().or_else(|| self.look.makers.then(|| why.clone()));
            });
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
pub mod tests {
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
        Flow { id, key: Key { l4, a: a(from), b: a(to) }, ours: Some(true), ifindex: [2, 3], out: [true, false], other: [false; 2], down: [2, 0], vlan: None, app: "".into(), sure: false, note: String::new(), name: String::new(), name_by: None, packets: [1, 2], payload, bytes: payload, first: 1000, last: 2000, answered: true, ended: None, tried: 0 }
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
        let l = |index, name: &str, kind: &str, port_of: &str| Link { index, name: name.into(), kind: kind.into(), port_of: port_of.into(), elsewhere: (index == 5).then_some((3, 9)), ..Default::default() };
        h.links(&[l(1, "lo", "", ""), l(2, "eth0", "", "bond"), l(5, "veth\u{1b}1", "veth", "bridge"), l(6, "tap0", "tun", ""), l(7, "bond0", "bond", ""), l(8, "", "veth", "")], &[(3, web.clone())].into());
        assert_eq!((h.name(5), h.name(9)), ("veth\u{fffd}1", ""));
        // VLANs: one on a card, one in it, one whose card is elsewhere, and two that stand on one another by mistake
        let vlans = [(10, 340, Some(2)), (11, 34, Some(10)), (12, 7, None), (13, 1, Some(14)), (14, 2, Some(13))].map(|(index, vlan, lower)| Link { index, kind: "vlan".into(), vlan: Some(vlan), lower, ..Default::default() });
        h.links(&vlans, &HashMap::new());
        assert_eq!([2, 10, 11, 12].map(|i| h.vlan(i)), [None, Some(340), Some(340), Some(7)]);
        assert!(h.vlan(13).is_some());
        assert_eq!((h.place.inner.clone(), h.place.ports.clone()), ([5].into(), [2].into()));
        h.add(&web, ["172.17.0.3".parse().unwrap()]);
        assert!(h.place.there.contains(&(5, "172.17.0.3".parse().unwrap())) && !h.place.here.contains(&"172.17.0.3".parse().unwrap()));
        // which way packets go: out of this machine, into a container, out of one, and what comes in
        let way = |x: &str, y: &str| h.leaving(a(x), a(y));
        assert_eq!([way("10.0.0.6:1", "192.0.2.1:2"), way("192.0.2.1:2", "172.17.0.2:80"), way("172.17.0.2:1", "192.0.2.1:2"), way("192.0.2.1:2", "10.0.0.6:1"), way("127.0.0.1:1", "127.0.0.1:2")], [true, true, false, false, true]);
        // this machine's own, for real
        assert!(!Survey::default().homes(&[(web, std::process::id(), false)], &[], &HashMap::new()).of("127.0.0.1".parse().unwrap()).is_empty());
    }

    fn link(index: i32, kind: &str) -> Link {
        Link { index, name: format!("if{index}"), kind: kind.into(), ..Default::default() }
    }
    fn place(ns: u64) -> Place {
        Place { ns, engine: "docker", id: ns.to_string(), name: format!("c{ns}") }
    }

    /// One of the namespaces has more addresses than are read.
    pub fn unlisted(mut h: Homes, ns: u64) -> Homes {
        h.unlisted.insert(ns);
        h
    }

    /// A machine with a network card (2), a bridge (3) with the cables of containers 11 and 12 (5 and 6), one joined to 12 (13), and one
    /// with a part of the card (14). `said`: addresses that each says it has; the routes are those of such a machine.
    pub fn with_containers(said: &[(u64, &[&str])]) -> Homes {
        let mut h = Homes::default();
        h.add(&Place::default(), ["10.0.0.5", "172.17.0.1"].map(|a| a.parse().unwrap()));
        let cable = |index, to| Link { master: Some(3), elsewhere: Some((to, 2)), ..link(index, "veth") };
        let all = [Link { hatype: 772, ..link(1, "") }, link(2, ""), link(3, "bridge"), cable(5, 0), cable(6, 1), Link { lower: Some(3), ..link(7, "vlan") }, Link { master: Some(3), ..cable(8, 9) }];
        h.links(&all, &[(0, place(11)), (1, place(12))].into());
        h.lead(2, &place(14), false);
        put(h.cables.get_mut(&6).unwrap(), &place(13));
        h.nets = [(2, vec![("10.0.0.5".parse().unwrap(), 24)]), (3, vec![("172.17.0.1".parse().unwrap(), 16)])].into();
        let by = all.iter().map(|l| (l.index, l)).collect();
        for (ns, ips) in said {
            let (place, ips) = (place(*ns), ips.iter().map(|a| a.parse().unwrap()).collect::<BTreeSet<IpAddr>>());
            let s = Said { place: &place, pid: None, ips };
            for ip in &s.ips {
                let road = match ip.to_string().rsplit_once('.').unwrap().0 {
                    "172.17.0" if !h.of(*ip).is_empty() && h.of(*ip)[0].engine.is_empty() => None,
                    "10.0.0" if ip.to_string() == "10.0.0.5" => None,
                    "172.17.0" => Some(pktsock::Road { ifindex: 3, via: None }),
                    "10.0.0" => Some(pktsock::Road { ifindex: 2, via: None }),
                    "10.8.0" => Some(pktsock::Road { ifindex: 3, via: Some("172.17.0.2".parse().unwrap()) }),
                    _ => Some(pktsock::Road { ifindex: 2, via: Some("10.0.0.1".parse().unwrap()) }),
                };
                h.claim(&s, *ip, road, &by);
            }
        }
        h
    }

    /// The same with one more on the card (15).
    pub fn with_two_on_the_card() -> Homes {
        let mut h = with_containers(&[(11, &["172.17.0.2"]), (12, &["172.17.0.3"]), (14, &["10.0.0.50"])]);
        h.lead(2, &place(15), false);
        h
    }

    /// Anybody with the right to can give a namespace any address. At home there is what this machine reaches over an interface of that
    /// one's, and not past it.
    #[test]
    fn an_address_is_at_home_where_it_is_reached() {
        let h = with_containers(&[
            // its own; a server's far away, this machine's, a neighbour's; and what this machine sends to it on purpose
            (11, &["172.17.0.2", "203.0.113.9", "10.0.0.5", "172.17.0.3", "10.0.0.7", "10.8.0.1"]),
            // the routes to the second one's go by way of the first: not the second's
            (12, &["172.17.0.3", "10.8.0.1"]),
            (13, &["10.244.0.5", "172.17.0.2"]),
            // one with a part of the card: its own, and what it says it has as well, in the same network
            (14, &["10.0.0.50", "10.0.0.7", "203.0.113.9", "172.17.0.3"]),
        ]);
        let of = |ip: &str| h.of(ip.parse().unwrap()).iter().map(|p| p.ns).collect::<Vec<_>>();
        assert_eq!(["172.17.0.2", "172.17.0.3", "10.8.0.1", "10.0.0.50", "10.0.0.7"].map(of), [vec![11], vec![11, 12], vec![11], vec![14], vec![14]]);
        assert!(["203.0.113.9", "10.244.0.5"].iter().all(|ip| of(ip).is_empty()));
        assert_eq!((of("10.0.0.5"), h.of("10.0.0.5".parse().unwrap())[0].engine), (vec![0], ""));
        // the one that reads packets is told of those, by interface
        let there = |i: i32| h.place.there.iter().filter(|x| x.0 == i).count();
        assert_eq!((there(5), there(6), there(2), h.place.here.len(), h.place.inner.clone()), (3, 1, 2, 2, [5, 6].into()));
        assert!(!h.place.here.contains(&"203.0.113.9".parse().unwrap()) && !h.place.there.contains(&(5, "10.0.0.5".parse().unwrap())));
        // behind the card are other machines; a bridge with containers on it, a cable whose end isn't known and loopback don't tell
        assert_eq!(h.wires, [2].into());
    }

    /// What goes out by a card that containers have a part of, with a link address that isn't this machine's: no address in the packet makes
    /// it this machine's, or somebody's without a part of that card. Of two containers with one, neither is blamed.
    #[test]
    fn whose_it_is_by_the_link_address() {
        let out = |ifindex| Way { ifindex, out: true, down: ifindex, other: true };
        let mut h = with_containers(&[(11, &["172.17.0.2"]), (12, &["172.17.0.3"]), (14, &["10.0.0.50", "10.0.0.5"])]);
        for two in [false, true] {
            if two {
                h.lead(2, &place(15), false);
            }
            let one = place(14);
            let some = if two { Whose::OneOf } else { Whose::In(&one) };
            // this machine's, a container's without a part of the card, its own, that of nobody in the card's network; one it passes on for
            for (ip, who) in [("10.0.0.5", some), ("172.17.0.1", some), ("172.17.0.3", some), ("10.0.0.50", Whose::In(&one)), ("10.0.0.77", some), ("198.51.100.9", Whose::Nobody)] {
                let to = if who == Whose::Nobody { Way { ifindex: 2, out: true, down: 2, other: false } } else { Way::default() };
                assert_eq!(h.whose(ip.parse().unwrap(), out(2), to), who, "{ip}, two: {two}");
            }
            // somebody on a bridge used the address of one with a part of the card, and this machine handed it on
            let (mut apart, on) = (h.clone(), Way { other: false, ..out(2) });
            assert_eq!(apart.whose("10.0.0.50".parse().unwrap(), on, Way::default()), Whose::In(&one));
            apart.place.apart = [2].into();
            assert_eq!(apart.whose("10.0.0.50".parse().unwrap(), on, Way::default()), Whose::Soon);
            // read on a card below a bridge alone, where nothing tells more
            assert_eq!(h.whose("10.0.0.5".parse().unwrap(), out(9), Way::default()), Whose::OneOf);
            assert_eq!(h.whose("172.17.0.3".parse().unwrap(), out(9), Way::default()), Whose::Open);
        }
    }

    /// Which link addresses are this machine's own where others send as well: also those that its own interfaces there have for
    /// themselves.
    #[test]
    fn link_addresses_of_this_machine() {
        let mac = |n: u8| [2, 0, 0, 0, 0, n];
        let on = |index: i32, kind: &str, lower, master| Link { lower, master, address: Some(mac(index as u8)), ..link(index, kind) };
        let cable = |index, master| Link { elsewhere: Some((0, 2)), ..on(index, "veth", None, master) };
        let all = [
            Link { hatype: 772, ..on(1, "", None, None) },
            // a card with a VLAN, a macvlan of this machine's own and keepalived's (RFC 9568 7.3)
            on(2, "", None, None),
            on(3, "vlan", Some(2), None),
            on(4, "macvlan", Some(2), None),
            Link { address: Some([0, 0, 0x5e, 0, 1, 51]), ..on(5, "macvlan", Some(2), None) },
            // a bond of two cards, with a VLAN that containers have a part of
            on(6, "bond", None, None),
            on(7, "", None, Some(6)),
            on(8, "", None, Some(6)),
            on(9, "vlan", Some(6), None),
            // a bridge with a card, a container and a virtual machine, and a VLAN on it
            on(10, "bridge", None, None),
            on(11, "", None, Some(10)),
            cable(12, Some(10)),
            on(13, "tun", None, Some(10)),
            on(14, "vlan", Some(10), None),
            // Docker's own bridge, a container on a cable of its own, a tunnel, and a switch of another kind
            on(20, "bridge", None, None),
            cable(21, Some(20)),
            cable(22, None),
            Link { address: None, ..on(23, "wireguard", None, None) },
            on(30, "openvswitch", None, None),
            on(31, "", None, Some(30)),
            cable(32, Some(30)),
        ];
        let mut h = Homes::default();
        h.links(&all, &[(0, place(11))].into());
        h.cards(&all);
        let cards = |h: &Homes, group| h.place.cards.iter().filter(|x| x.1 == group).map(|x| x.0).collect::<BTreeSet<i32>>();
        let macs = |h: &Homes, group| h.place.macs.iter().filter(|x| x.0 == group).map(|x| x.1[5]).collect::<BTreeSet<u8>>();
        // (for whoever reads one interface alone, those of the others too)
        assert_eq!(macs(&h, 6), [6, 7, 8, 9].into());
        // the bridge itself only has what this machine sends, or a container with a part of it
        assert_eq!((cards(&h, 10), macs(&h, 10)), ([11, 12, 13].into(), [10, 11, 14].into()));
        assert_eq!((cards(&h, 20), macs(&h, 20), h.place.cards.len()), ([21].into(), [20].into(), 4), "{:?}", h.place.cards);
        for i in [2, 9] {
            h.lead(i, &place(14), false);
        }
        h.cards(&all);
        assert_eq!((cards(&h, 2), macs(&h, 2)), ([2].into(), [2, 3, 4, 51].into()));
        assert_eq!((cards(&h, 6), macs(&h, 6)), ([6, 7, 8, 9].into(), [6, 7, 8, 9].into()));
        assert!(cards(&h, 30).is_empty() && cards(&h, 1).is_empty());
        // each container there has a link address of its own; or one has this machine's, as an ipvlan does
        for (second, apart) in [(Some(mac(99)), vec![2]), (Some(mac(3)), vec![]), (None, vec![])] {
            h.parts = vec![(2, Some(mac(98))), (2, second)];
            h.cards(&all);
            assert_eq!(h.place.apart, apart.into_iter().collect(), "{second:?}");
        }
        // and a container with a part of the bridge
        h.lead(10, &place(15), false);
        h.cards(&all);
        assert_eq!(cards(&h, 10), [10, 11, 12, 13].into());
        // nobody else sends by any of them
        let mut h = Homes::default();
        h.links(&all[..9], &HashMap::new());
        h.cards(&all[..9]);
        assert!(h.place.cards.is_empty() && h.place.macs.is_empty());
        // but for a virtual machine, by a part of its own of that card
        let all: Vec<Link> = all[..9].iter().cloned().chain([on(40, "macvtap", Some(2), None)]).collect();
        h.cards(&all);
        assert_eq!((cards(&h, 2), macs(&h, 2), h.place.cards.len()), ([2, 40].into(), [2, 3, 4, 51].into(), 2));
    }

    /// The way of the packets says whose an end is, whatever address it has.
    #[test]
    fn whose_an_end_is() {
        let h = with_containers(&[(11, &["172.17.0.2", "172.17.0.3", "10.0.0.7", "10.0.0.5"]), (12, &["172.17.0.3"]), (13, &["10.244.0.5"]), (14, &["10.0.0.50", "10.0.0.7"])]);
        let (none, came, left) = (Way::default(), |ifindex| Way { ifindex, ..Way::default() }, |ifindex, down| Way { ifindex, out: true, down, other: false });
        let is = |ip: &str, from, to| match h.whose(ip.parse().unwrap(), from, to) {
            Whose::Own => "own".to_string(),
            Whose::In(p) => p.name.clone(),
            w => format!("{w:?}"),
        };
        for (ip, from, to, who) in [
            // what a container sends comes in on its cable, and what it gets goes down that
            ("172.17.0.3", came(6), none, "c12"),
            ("172.17.0.3", came(5), none, "c11"),
            ("172.17.0.3", none, left(3, 6), "c12"),
            ("172.17.0.3", none, left(3, 5), "c11"),
            // not further than the bridge yet
            ("172.17.0.3", none, left(3, 3), "Soon"),
            ("172.17.0.3", none, came(5), "Soon"),
            // one behind it
            ("10.244.0.5", came(6), none, "c13"),
            // in the name of this machine, or of a server; and somebody it passes packets on for
            ("10.0.0.5", came(5), none, "c11"),
            ("10.0.0.5", came(6), none, "c12"),
            ("203.0.113.9", came(5), none, "Nobody"),
            // of the first container by the second; and of nobody in that network, or in the one beside it
            ("172.17.0.2", came(6), none, "Nobody"),
            ("172.17.3.4", came(6), none, "c12"),
            ("172.18.0.4", came(6), none, "Nobody"),
            // this machine, and who uses its address outside
            ("10.0.0.5", left(2, 2), none, "own"),
            ("10.0.0.5", none, came(2), "own"),
            ("10.0.0.5", came(1), none, "own"),
            ("10.0.0.5", came(2), none, "Nobody"),
            // a machine beside this one: its answers come in by the card, and what it gets leaves there
            ("10.0.0.7", came(2), left(2, 2), "Nobody"),
            ("10.0.0.7", none, left(2, 2), "Nobody"),
            // one with a part of the card sends out there, and gets what comes in there
            ("10.0.0.50", left(2, 2), none, "c14"),
            ("10.0.0.50", none, came(2), "c14"),
            // a cable whose other end isn't known yet, an interface that is new
            ("172.17.0.3", came(8), none, "Soon"),
            ("172.17.0.3", came(99), none, "Open"),
            ("172.17.0.3", none, none, "Open"),
        ] {
            assert_eq!(is(ip, from, to), who, "{ip}: {from:?}, {to:?}");
        }
    }

    #[test]
    fn those_of_a_port_that_go_to_one_address() {
        let e = |local: &str, remote: &str| ends(1, TCP, local, remote);
        let mut all: BTreeMap<Ends, u32> = BTreeMap::new();
        for (n, ip) in ["10.0.0.5", "10.0.0.6", "[::1]", "[2001:db8::1]"].iter().enumerate() {
            for to in 1..40 {
                all.insert(e(&format!("{ip}:443"), &format!("192.0.2.{to}:{}", 1000 * n + to)), n as u32);
                all.insert(e(&format!("{ip}:443"), &format!("[2001:db8::{to:x}]:{}", 1000 * n + to)), n as u32);
            }
        }
        // the neighbours: another namespace, protocol and port
        for (sid, l4, port) in [(0, TCP, 443), (2, TCP, 443), (1, UDP, 443), (1, TCP, 442), (1, TCP, 444)] {
            all.insert(Ends { sid, l4, port, ..e("10.0.0.5:443", "192.0.2.7:7") }, 99);
        }
        all.insert(e("10.0.0.6:443", "192.0.2.7:65535"), 1);
        let found = |to: &str| of_port_to(&all, 1, TCP, 443, to.parse().unwrap(), None).map(|(e, n)| (e.ip.to_string(), e.remote.port(), *n)).collect::<Vec<_>>();
        assert_eq!(found("192.0.2.7"), [("10.0.0.5", 7, 0), ("10.0.0.6", 1007, 1), ("10.0.0.6", 65535, 1), ("::1", 2007, 2), ("2001:db8::1", 3007, 3)].map(|(a, p, n)| (a.to_string(), p, n)));
        assert_eq!(found("2001:db8::27").len(), 4);
        assert!(found("192.0.2.99").is_empty() && of_port_to(&all, 1, TCP, 80, "192.0.2.7".parse().unwrap(), None).next().is_none());
        let exact: Vec<IpAddr> = of_port_to(&all, 1, TCP, 443, "192.0.2.7".parse().unwrap(), Some(1007)).map(|x| x.0.ip).collect();
        assert_eq!(exact, ["10.0.0.6".parse::<IpAddr>().unwrap()]);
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

    /// However many flows there are on either side of a translation: nothing that was counted on the side of the socket is lost.
    #[test]
    fn sums_of_flows_on_both_sides() {
        let h = Homes::default();
        for sides in [[false, false, false, true, true, false, true], [false, false, false, false, true, true, true], [true, false, false, false, false, true, true]] {
            let mut t = Talk::default();
            let mut want = [0u64; 2];
            for (id, own) in (1..).zip(sides) {
                t.hear(&flow(id, UDP, "10.0.0.5:1", "9.9.9.9:53", [100 * id, id]), 0, own, &h, s(id));
                want = [want[0] + if own { id } else { 0 }, want[1] + if own { 100 * id } else { 0 }];
                if want != [0, 0] {
                    assert_eq!(t.bytes(), want, "{sides:?}, up to {id}");
                }
            }
            // the last one goes on
            t.hear(&flow(7, UDP, "10.0.0.5:1", "9.9.9.9:53", [800, 9]), 0, true, &h, s(9));
            assert_eq!((t.bytes(), t.parts.len()), ([want[0] + 2, want[1] + 100], PARTS));
        }
    }

    #[test]
    fn of_two_flows_the_one_that_knows_more() {
        let mut h = Homes::default();
        h.links(&[Link { index: 2, name: "eth0".into(), ..Default::default() }, Link { index: 3, name: "docker0".into(), ..Default::default() }], &HashMap::new());
        let f = |id, app: &'static str, sure, name: &str| Flow { app: app.into(), sure, name: name.into(), name_by: (!name.is_empty()).then_some(NameBy::Dns), ..flow(id, UDP, "10.0.0.5:1", "9.9.9.9:443", [1, 1]) };
        let mut t = Talk::default();
        t.hear(&f(1, "quic", false, ""), 0, true, &h, s(1));
        assert_eq!((t.seen().app, t.seen().sure, t.seen().iface.as_str()), ("quic", false, "eth0"));
        t.hear(&Flow { ifindex: [0, 3], vlan: Some(7), ..f(2, "wireguard", true, "") }, 0, false, &h, s(1));
        t.hear(&f(3, "", false, "example.com"), 0, false, &h, s(1));
        let x = t.seen();
        assert_eq!((x.app, x.sure, x.name.as_str(), x.name_by, x.iface.as_str(), x.vlan), ("wireguard", true, "example.com", Some(NameBy::Dns), "eth0", None));
        // what goes out over a VLAN's interface is in that VLAN, whether any packet says so or not; else it is as the packets say
        h.links(&[Link { index: 4, name: "eth0.30".into(), kind: "vlan".into(), vlan: Some(30), lower: Some(2), ..Default::default() }], &HashMap::new());
        for (ifindex, said, want) in [([4, 0], None, Some(30)), ([4, 2], Some(31), Some(30)), ([2, 4], Some(31), Some(31)), ([2, 0], None, None)] {
            let mut t = Talk::default();
            t.hear(&Flow { ifindex, vlan: said, ..f(1, "", false, "") }, 0, true, &h, s(1));
            assert_eq!(t.seen().vlan, want, "{ifindex:?} {said:?}");
        }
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
        assert!(t.begin(&f(5, "one", Some(Over::Fin)), [Some((e, true)), None], [false; 2], s(1)));
        t.all.get_mut(&e).unwrap().row = 77;
        // the same connection on the other side of a translation is no new one
        assert!(t.begin(&f(6, "", None), [Some((e, false)), None], [false; 2], s(1)));
        assert_eq!((t.all[&e].row, t.all[&e].seen().name.as_str()), (77, "one"));
        assert!(t.begin(&f(9, "two", None), [Some((e, true)), None], [false; 2], s(5)));
        assert_eq!((t.all[&e].row, t.all[&e].seen().name.as_str()), (0, "two"));
        assert!(t.hear(&f(5, "one", Some(Over::Fin)), s(5)).is_some());
        assert_eq!(t.all[&e].seen().name, "two");
        assert_eq!(t.hear(&f(10, "", None), s(5)), None);
        assert_eq!(t.sides(9), [Some((e, true)), None]);
        t.keep(s(60), |_, _| false);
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
        let kept = t.strange.len();
        assert!((STRANGE_MAX * 3 / 4..=STRANGE_MAX).contains(&kept) && t.strange.contains_key(&4999), "{kept}");
        t.stranger(&flow(9999, UDP, "192.0.2.1:5353", "224.0.0.251:5353", [1, 1]), s(1));
        assert!(!t.strange.contains_key(&9999));
        // the newest ones come back when their address is known, those of long ago don't
        let mut h = Homes::default();
        h.add(&Place::default(), ["192.0.2.2".parse().unwrap()]);
        assert_eq!(t.homes(Arc::new(h.clone()), s(2)).len(), kept);
        t.stranger(&flow(1, UDP, "192.0.2.1:1", "192.0.2.2:2", [1, 1]), s(1));
        assert!(t.homes(Arc::new(h), s(60)).is_empty() && !t.has_strangers(s(60)));
        for n in 0..3 * TRIES_MAX as u32 {
            t.tried(&Flow { tried: 1 + n % 7, ..flow(u64::from(n), TCP, &format!("{}:0", Ipv4Addr::from(0x0a00_0000 + n)), "192.0.2.2:0", [0, 0]) });
        }
        let (shown, besides) = t.tries(Vec::new());
        assert!(t.tries.len() <= TRIES_MAX && shown.len() == TRIES_SHOWN && besides == t.tries.len() - TRIES_SHOWN);
        assert_eq!(shown[0].ports, 7);
    }

    /// A router, or a neighbour that calls out to everybody, for days: addresses are looked for soon when that is new, and not all the
    /// time as long as it goes on. What is silent is forgotten, also where no address ever changes.
    #[test]
    fn what_others_say_for_days_is_no_hurry() {
        let mut t = Talks::default();
        let f = |n| flow(7, UDP, "192.168.1.9:137", "192.168.1.255:137", [n, 0]);
        for n in 1..=3600 {
            t.stranger(&f(n), s(n));
            t.beat(&Beat::default(), s(n));
            assert_eq!(t.has_strangers(s(n)), n < 6, "{n}");
        }
        // it is still known, with what was told last
        let mut h = Homes::default();
        h.add(&Place::default(), ["192.168.1.255".parse().unwrap()]);
        assert_eq!(t.homes(Arc::new(h), s(3601)).iter().map(|f| f.payload[0]).collect::<Vec<_>>(), [3600]);
        t.stranger(&f(1), s(3602));
        t.beat(&Beat::default(), s(3603));
        assert_eq!(t.strange.len(), 1);
        t.beat(&Beat::default(), s(3607));
        assert!(t.strange.is_empty());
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

    /// Two containers with a part of the same card: what one of them says it has isn't enough, as the other one says so too.
    #[test]
    fn two_with_a_part_of_one_card() {
        for order in [[14, 15], [15, 14]] {
            let mut h = Homes::default();
            h.add(&Place::default(), ["10.0.0.5".parse().unwrap()]);
            h.links(&[link(2, "")], &HashMap::new());
            let by = HashMap::new();
            order.iter().for_each(|ns| h.lead(2, &place(*ns), false));
            for (ns, ips) in [(14, vec!["10.0.0.50"]), (15, vec!["10.0.0.51", "10.0.0.50"])] {
                let p = place(ns);
                let s = Said { place: &p, pid: None, ips: ips.iter().map(|a| a.parse().unwrap()).collect() };
                for ip in &s.ips {
                    h.claim(&s, *ip, Some(pktsock::Road { ifindex: 2, via: None }), &by);
                }
            }
            let out = Way { ifindex: 2, out: true, down: 2, other: false };
            assert_eq!(h.whose("10.0.0.51".parse().unwrap(), out, Way::default()), Whose::In(&place(15)));
            assert_eq!(h.whose("10.0.0.50".parse().unwrap(), out, Way::default()), Whose::Soon, "{order:?}");
        }
    }

    /// Root in a container with a part of the card takes its address away. It has that part all the same.
    #[test]
    fn a_part_of_the_card_stays_known() {
        let (p, links) = (place(14), [Link { address: Some([2, 0, 0, 0, 0, 2]), ..link(2, "") }]);
        let mut s = Survey::default();
        s.tied.insert(14, Tied { at: Instant::now(), ips: ["10.0.0.50".parse().unwrap()].into(), here: vec![pktsock::Tie { ifindex: 2, cable: false, address: Some([2, 0, 0, 0, 0, 9]) }], to: vec![] });
        for ips in [vec!["10.0.0.50".parse().unwrap()], vec![]] {
            let mut h = Homes::default();
            h.add(&Place::default(), ["10.0.0.5".parse().unwrap()]);
            h.links(&links, &HashMap::new());
            s.settle(&mut h, &links, &[Said { place: &p, pid: Some(1), ips: ips.into_iter().collect() }], false);
            h.cards(&links);
            assert_eq!((h.place.cards.clone(), h.place.apart.clone()), ([(2, 2)].into(), [2].into()));
            assert_eq!(h.whose("10.0.0.5".parse().unwrap(), Way { ifindex: 2, out: true, down: 2, other: true }, Way::default()), Whose::In(&p));
        }
    }

    /// A container on a cable without a bridge, with more addresses than are read: what it sends is its own, also from one that wasn't.
    #[test]
    fn more_addresses_than_are_read() {
        let mut h = Homes::default();
        h.add(&Place::default(), ["10.0.0.5".parse().unwrap()]);
        h.links(&[link(2, ""), Link { elsewhere: Some((0, 2)), ..link(5, "veth") }], &[(0, place(11))].into());
        let came = Way { ifindex: 5, ..Way::default() };
        assert_eq!(h.whose("192.168.77.2".parse().unwrap(), came, Way::default()), Whose::Nobody);
        h.unlisted = [11].into();
        assert_eq!(h.whose("192.168.77.2".parse().unwrap(), came, Way::default()), Whose::In(&place(11)));
    }
}
