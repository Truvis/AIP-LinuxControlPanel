// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Packets added up into flows: who talks to whom, how much each way, in which protocol and to which site.
//!
//! [`Tracker::add`] takes every packet, [`Tracker::changed`] gives what moved since it was asked last. Everything
//! here is made of what strangers send, so there is a limit on all of it, and the limits are made so that a flood
//! from outside can't hide a connection of this machine:
//! - the table has room for [`FLOWS`]. Half of it belongs to the connections this machine began, half to all the
//!   others; what one side doesn't need the other may use. A full table loses, from the side with more than its
//!   half, what has ended, then what nobody answered in time, then what has been silent for the longest time;
//! - UDP has no end that is seen, and its ports are given out again: for the list of connections a flow that was silent for a
//!   while goes on as another one, from 0;
//! - no remote address (IPv6: network of 64 bits) has more than a quarter of the table on either side;
//! - what comes in and isn't taken up here (no answer, a refusal, a handshake left half open) is no flow: it is
//!   added up by source, as "4,211 ports tried";
//! - of the QUIC packets opened a second, and of the ClientHellos put together at a time, half is kept for the
//!   connections this machine began.
//!
//! One packet passes several interfaces: the container's, the bridge, the network card. Each direction of a flow is
//! counted on the first interface it was seen on, and only there. The ports of a bond must be left out ([`Place`]):
//! packets of one connection can take any of them.
//!
//! Nobody is asked what an address is called. Names come from the ClientHello (TLS, QUIC), HTTP's Host, and DNS
//! answers, these only to a question that this machine was seen asking a moment before.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::sys::decode::{Ctx, Head, NameBy, Packet, Seen};
use crate::sys::hello::{self, Hello, Pieces};
use crate::sys::proto;
use crate::sys::quic::{self, Cid, Kind, Long};

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMP6: u8 = 58;
/// linux/if_arp.h, linux/if_packet.h.
const ARPHRD_LOOPBACK: u16 = 772;
const PACKET_HOST: u8 = 0;
const PACKET_OUTGOING: u8 = 4;
/// TCP's flags (RFC 9293 3.1).
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// Flows kept.
pub const FLOWS: usize = 20_000;
/// Of these, for one remote address or network.
const PER_NET: usize = FLOWS / 4;
/// Sources whose attempts are added up.
const SOURCES: usize = 1_000;
/// Flows that had to go before they were told, kept for the next [`Tracker::changed`].
const UNTOLD: usize = 2_000;
/// Flows told at a time.
pub const TOLD: usize = 5_000;
/// Packets with payload that are looked into, each way; an answered attempt is a flow at the latest after `HEARD`.
const LOOKS: u8 = 8;
const HEARD: u64 = 3;
/// Packets a ClientHello may take.
const PARTS: u8 = 128;
/// Milliseconds: until an attempt counts as not taken up, a ClientHello in pieces is given up, a DNS question is
/// too old for an answer; how long an interface must be silent before another one is counted; how old a connection is
/// when the same ports may be used again.
const WAIT: i64 = 10_000;
const SILENT: i64 = 2_000;
const REUSED: i64 = 60_000;
/// Milliseconds after which UDP between the same ports is told as another flow: sooner than anybody who keeps a list forgets one
/// ([`crate::sys::closer`]).
pub const RENEWED: i64 = 10_000;
/// Octets that came in and may not be acknowledged yet.
const RECEIVED: u32 = 1 << 20;
/// ClientHellos being put together, on each side.
const HELLOS: usize = 256;
/// Tries to open a QUIC Initial: for a flow (each with two keys at most), and a second on each side.
const INITIALS: u8 = 8;
const OPENED: i64 = 250;
/// Packets in one datagram.
const JOINED: usize = 16;
/// DNS questions waiting for their answer, names learned from answers, addresses taken from one answer.
const ASKED: usize = 4_096;
const NAMED: usize = 4_096;
const ANSWERS: usize = 16;
/// The longest name and note kept, in octets.
const NAME: usize = 255;
const NOTE: usize = 160;

/// What the one who reads packets can't look up itself, and has to be told: at the start and when it changes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Place {
    /// The addresses of this machine itself. Empty when not known (a capture file): then only the direction the packet was seen
    /// in tells.
    pub here: HashSet<IpAddr>,
    /// The addresses of containers on it, each with the interface it is behind (one of `inner`), or that the container shares with
    /// this machine (macvlan). Root in a container can give itself any address, and send in any name: only those are in here
    /// that this machine reaches there itself ([`crate::sys::closer`]).
    pub there: HashSet<(i32, IpAddr)>,
    /// Interfaces on which what comes in was sent on this machine: the host's ends of containers' veth pairs.
    pub inner: HashSet<i32>,
    /// Ports of a bond or a team: their packets are seen once more on the bond, which has all of them.
    pub ports: HashSet<i32>,
    /// Interfaces by which not only this machine sends: containers have a part of them, or are plugged into the same bridge. Each with
    /// the number of its group, and the link addresses that this machine itself has in that: what goes out there with another one
    /// wasn't sent here, whatever address it bears.
    pub cards: HashSet<(i32, i32)>,
    pub macs: HashSet<(i32, [u8; 6])>,
    /// Those of them that containers have a part of; and where each of these has a link address of its own: what goes out there with this
    /// machine's isn't theirs.
    pub shared: HashSet<i32>,
    pub apart: HashSet<i32>,
}

impl Place {
    /// For one interface alone. It can be a bond's port: nothing on it is seen a second time then. And what this machine sent by another
    /// card into the same network comes by with that one's link address, and wasn't seen before: here all of them are its own.
    pub fn alone(mut self) -> Place {
        self.ports.clear();
        self.cards = self.cards.into_iter().map(|(i, _)| (i, 0)).collect();
        self.macs = self.macs.into_iter().map(|(_, mac)| (0, mac)).collect();
        self
    }
}

/// The two ends: `a` began, as far as that can be told. Without ports (ICMP) those are 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Key {
    pub l4: u8,
    pub a: SocketAddr,
    pub b: SocketAddr,
}

/// How a TCP connection ended: both sides were done, or one broke it off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Over {
    Fin,
    Reset,
}

/// A flow with all that was counted so far. The pairs are: from `a`, from `b`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Flow {
    /// Never used twice. A flow that had to go and goes on gets a new one, and begins at 0 again.
    pub id: u64,
    pub key: Key,
    /// Whether this machine began it: `a` is here (true) or `b` is (false). None: neither is, or it isn't known who began.
    pub ours: Option<bool>,
    /// The interface each direction is counted on; 0: nothing seen yet. And whether it left there, or came in.
    pub ifindex: [i32; 2],
    pub out: [bool; 2],
    /// Whether it was somebody else who sent it out there: its link address is none of this machine's ([`Place::cards`]).
    pub other: [bool; 2],
    /// The last interface by which each direction left; 0: none. What goes to a container leaves by the bridge and then by that
    /// container's cable, what goes to another machine by a network card.
    pub down: [i32; 2],
    pub vlan: Option<u16>,
    /// The protocol, a word of proto::APPS, "" for none; `sure` when its bytes said so and not only its port.
    pub app: Cow<'static, str>,
    pub sure: bool,
    pub note: String,
    /// The site or host, "" for none, and how it is known. In a DNS flow it is the name asked for.
    pub name: String,
    pub name_by: Option<NameBy>,
    pub packets: [u64; 2],
    /// What follows the TCP or UDP header, and the whole from the IP header on, in octets on the wire. TCP's
    /// segments sent again count again.
    pub payload: [u64; 2],
    pub bytes: [u64; 2],
    /// Wall clock milliseconds.
    pub first: i64,
    pub last: i64,
    /// `b` sent something that isn't a refusal.
    pub answered: bool,
    pub ended: Option<Over>,
    /// Not 0: this is no flow, but all that the address `a` tried here without being taken up, and this is how many ports
    /// it tried. `b` is the last address it tried them on; both ports are 0.
    pub tried: u32,
}

/// What there was no room for. A list that isn't complete has to say so.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sums {
    /// Flows in the table now.
    pub flows: usize,
    /// Flows that had to go, and those of them that could not even be told.
    pub pushed_out: u64,
    pub untold: u64,
    /// Sources of attempts that had to go.
    pub sources_lost: u64,
    /// QUIC packets and ClientHellos left unread: too many at a time.
    pub unread: u64,
    /// Later pieces of IP packets whose first piece wasn't seen.
    pub pieces: u64,
}

/// What the tracker knows of the packet that was added last, besides its flow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Last {
    /// It was counted on another interface already, or will be: whoever adds up hosts leaves it out.
    pub repeated: bool,
    /// From the side that began; None: not known.
    pub to_server: Option<bool>,
}

/// A ClientHello that was read, whole or as much of it as came.
#[derive(Clone, Debug, PartialEq)]
pub struct Greeted {
    /// Its flow: the number and the ends, `a` being the client.
    pub flow: u64,
    pub key: Key,
    /// When, in wall clock milliseconds.
    pub at: i64,
    pub hello: Hello,
}

/// Whose flows: which half of the table and of the work they belong to.
const THEIRS: usize = 0;
const OURS: usize = 1;

/// Which goes first when there is no room (within a side).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// From outside, not taken up here so far. It isn't lost: its source's sum has it.
    Attempt,
    Ended,
    Unanswered,
    /// Over UDP from a port here that others come to as well: it can be a late answer to one who was forgotten.
    Shared,
    Open,
}

/// Where and how a packet of one direction was seen.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Path {
    ifindex: i32,
    out: bool,
    /// It was sent on this machine by the one whose address it bears: that can't be forged from outside, and not by a container.
    here: bool,
    /// That is a container with a part of the interface ([`Place::there`]).
    part: bool,
    /// It went out with a link address that isn't this machine's ([`Place::cards`]).
    other: bool,
    /// It did, but it is the answer that a container gives for this machine, behind a published port: it counts as this machine's.
    lent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Greeting {
    None,
    /// Its pieces are in `Tracker::hellos`; who sends them.
    Pieces(usize),
    Read,
}

struct Slot {
    flow: Flow,
    side: usize,
    /// What somebody else sent in this machine's name, by a card that both send by: a flow of its own, beside this machine's own one
    /// between the same ends. (Added to that it would be taken for this machine's; left out nobody would see it.)
    beside: bool,
    /// The link address that it was sent with.
    by: Option<[u8; 6]>,
    /// The interfaces by which each direction left with a link address of this machine's, the last ones: a bridge, its port, a card.
    ways: [[i32; 3]; 2],
    /// UDP from a port here that others come to as well.
    shared: bool,
    net: u128,
    rank: Rank,
    /// Its place in the order, and when it got it.
    stamp: u64,
    stamped: i64,
    /// Who came from outside, while it is an attempt.
    attempt: Option<usize>,
    /// It is known who began.
    proven: bool,
    began: i64,
    path: [Option<Path>; 2],
    /// How much the best of them that was counted is to be believed ([`Path::worth`]).
    best: [u8; 2],
    counted: [i64; 2],
    /// The interfaces where it was last seen going out, and where its VLAN's number is from (0: where it came in).
    below: [i32; 2],
    looked: [u8; 2],
    /// The number of TCP's first SYN; None when the beginning wasn't seen. And that of the SYN-ACK this machine sent.
    syn: Option<u32>,
    accepted: Option<u32>,
    /// The number that this machine expects next from the other end, as it said last.
    expects: Option<u32>,
    /// Sent more than a SYN or RST; sent a FIN; who sent the last RST.
    spoke: [bool; 2],
    fin: [bool; 2],
    reset_by: usize,
    greeting: Greeting,
    initials: u8,
    first_dcid: Option<Cid>,
    /// The label is only the word of the end that is to be believed less.
    hearsay: bool,
    /// How good the name is.
    trust: u8,
    /// DNS questions from here that wait for an answer.
    open: u16,
    told: bool,
    /// Changed since it was told: its counters, more than those.
    moved: bool,
    news: bool,
}

/// A ClientHello in pieces.
struct Greeter {
    slot: u32,
    pieces: Pieces,
    /// The sequence number of its first octet (TCP), the version of its packets (QUIC).
    base: u32,
    version: u32,
    began: i64,
}

/// What one source tried.
struct Tries {
    flow: Flow,
    /// A bit for each port, 256 in a block: UDP's blocks are 256 further on.
    ports: BTreeMap<u16, [u64; 4]>,
    moved: bool,
}

pub struct Tracker {
    place: Place,
    /// The addresses in `place` that are behind some interface, and the group of each of its cards.
    there: HashSet<IpAddr>,
    cards: HashMap<i32, i32>,
    /// Tell a TCP flow also when only its counters moved. The list of connections takes those from the kernel.
    pub tcp_sums: bool,
    /// Add up what comes in and isn't taken up, by source ("4,211 ports tried"). Without it each is a flow like any other: a
    /// capture shows what there was.
    pub sum_tries: bool,
    /// Of the packet added last.
    pub last: Last,
    /// The ClientHellos read since somebody took them; None: nobody wants them.
    pub greeted: Option<Vec<Greeted>>,
    /// This much time has passed, in milliseconds, whatever the wall clock was set to.
    now: i64,
    clock: i64,
    swept: i64,
    next: u64,
    slots: Vec<Option<Slot>>,
    free: Vec<u32>,
    /// By the two ends, and whether it is somebody else's in this machine's name ([`Slot::beside`]).
    index: HashMap<((u8, SocketAddr, SocketAddr), bool), u32>,
    order: [BTreeSet<(Rank, u64, u32)>; 2],
    by_net: BTreeSet<(usize, u128, Rank, u64, u32)>,
    /// A bit for each port on which this machine took a connection from outside, TCP's, then UDP's: what goes out from there was, or may
    /// have been, begun by the other end.
    served: Vec<u64>,
    nets: HashMap<(usize, u128), usize>,
    /// Slots with a flow that wasn't told yet; some may have been given to another one since.
    fresh: Vec<u32>,
    gone: Vec<Flow>,
    /// The slot where `changed` goes on.
    turn: usize,
    sources: Recent<u128, Tries>,
    hellos: [Recent<u64, Greeter>; 2],
    /// What is left to open Initials with, in thousandths.
    budget: [i64; 2],
    refilled: i64,
    asked: Recent<(SocketAddr, SocketAddr, u16, String), i64>,
    /// Questions that others asked, by ID and name: a container's leave with this machine's address, whatever sender it wrote, and a program
    /// here hands them on as they are (docker-proxy, to another server than was asked). They aren't this machine's own for that.
    passed: Recent<(u16, String), i64>,
    /// By address. What a container was told holds for that one alone (its address): any program in there can ask a server that says
    /// what it likes.
    named: Recent<(Option<IpAddr>, IpAddr), String>,
    /// The same for those that nobody knows (yet): others, who ask a server here, can be very many.
    fresh_names: Recent<(Option<IpAddr>, IpAddr), String>,
    /// The last UDP flow between two addresses: the later pieces of a packet have no ports. And how many octets they may
    /// still have: anybody can send such pieces, in any name.
    whole: Vec<Option<(IpAddr, IpAddr, u32, u64, u32)>>,
    sums: Sums,
}

impl Tracker {
    pub fn new(place: Place) -> Tracker {
        Tracker {
            there: place.there.iter().map(|x| x.1).collect(),
            cards: place.cards.iter().copied().collect(),
            place,
            tcp_sums: true,
            sum_tries: true,
            last: Last::default(),
            greeted: None,
            now: 0,
            clock: i64::MIN,
            swept: 0,
            next: 0,
            slots: vec![],
            free: vec![],
            index: HashMap::new(),
            order: [BTreeSet::new(), BTreeSet::new()],
            by_net: BTreeSet::new(),
            served: vec![0; 2048],
            nets: HashMap::new(),
            fresh: vec![],
            gone: vec![],
            turn: 0,
            sources: Recent::new(SOURCES),
            hellos: [Recent::new(HELLOS), Recent::new(HELLOS)],
            budget: [OPENED * 1000; 2],
            refilled: 0,
            asked: Recent::new(ASKED),
            passed: Recent::new(ASKED),
            named: Recent::new(NAMED),
            fresh_names: Recent::new(NAMED / 8),
            whole: vec![None; 64],
            sums: Sums::default(),
        }
    }

    /// What it was told of this machine.
    pub fn at(&self) -> &Place {
        &self.place
    }

    /// The addresses or interfaces have changed.
    pub fn place(&mut self, place: Place) {
        self.there = place.there.iter().map(|x| x.1).collect();
        self.cards = place.cards.iter().copied().collect();
        let new = self.place.macs != place.macs;
        self.place = place;
        // a link address is known here a moment after this machine has it: what was sent with that was its own all the same
        for s in self.slots.iter_mut().flatten().filter(|s| new && s.beside) {
            let f = &mut s.flow;
            for (dir, w) in s.path.iter_mut().enumerate().filter_map(|(n, w)| Some((n, w.as_mut()?))) {
                let own = |mac| self.cards.get(&w.ifindex).is_some_and(|card| self.place.macs.contains(&(*card, mac)));
                if w.other && s.by.is_some_and(own) {
                    (w.other, w.here, f.other[dir], s.best[dir], s.news) = (false, true, false, 2, true);
                    f.ours = s.proven.then_some(dir == 0);
                }
            }
        }
    }

    pub fn sums(&self) -> Sums {
        Sums { flows: self.index.len(), ..self.sums }
    }

    /// Add a packet; the flow it belongs to, whether it was counted here or on another interface. None: it has no
    /// addresses, or it is an attempt that has just been refused.
    pub fn add(&mut self, p: &Packet, h: &Head) -> Option<&Flow> {
        self.last = Last { repeated: self.place.ports.contains(&p.ifindex), to_server: None };
        let (src, dst) = (h.src?, h.dst?);
        if h.l4 == 0 || self.last.repeated {
            return None;
        }
        self.time(wall(p));
        let mut path = self.path(p, src);
        if h.piece {
            return self.piece(p, h, src, dst, path);
        }
        let (from, to) = (SocketAddr::new(src, h.sport), SocketAddr::new(dst, h.dport));
        let ends = ends(h.l4, from, to);
        let mut known = self.index.get(&(ends, false)).copied();
        // where this machine itself reaches that address out there, it is another machine's, and the container only says so
        if let (true, Some(Some(s))) = (path.part, known.and_then(|i| self.slots.get(i as usize))) {
            path.here = s.flow.down[usize::from(s.flow.key.a == from)] != path.ifindex;
        }
        // Who asked this machine has its answer, in whose frame ever. A container that answers for a published port to one beside it does so
        // over their bridge, and the kernel writes this machine's address into that (br_netfilter, net/bridge/br_netfilter_hooks.c). It does
        // so for all of a connection, on the way out to who asked: where this machine has answered itself, or the answer was seen on its way
        // before, or goes by a card that containers have a part of, it is somebody else's
        if let (true, Some(Some(s))) = (path.other && self.is_own(src) && !self.place.shared.contains(&path.ifindex), known.and_then(|i| self.slots.get(i as usize)))
            && s.flow.key.a != from
            && s.path[0].is_some()
            && s.path[1].is_none_or(|w| w.lent)
        {
            (path.other, path.here, path.lent) = (false, true, true);
        }
        // in this machine's name, but by somebody else: that stands beside what this machine sends itself, and so does what is answered to
        // it. Not where it was seen on its way before: on the cable it came in by; or as this machine's own, which went another way and was
        // passed on, by a container or a virtual machine that is its router or by one out there
        let beside = if path.other && self.is_own(src) {
            let s = known.and_then(|i| self.slots.get(i as usize)).and_then(Option::as_ref);
            s.is_none_or(|s| {
                let dir = usize::from(s.flow.key.a != from);
                s.path[dir].is_none_or(|w| w.here && s.ways[dir].contains(&path.ifindex))
            })
        } else {
            known.is_none() && !path.here && !self.cards.is_empty() && self.index.contains_key(&(ends, true))
        };
        if beside {
            known = self.index.get(&(ends, true)).copied();
        }
        if let Some(i) = known {
            if self.forged(i, from, path) {
                // the same number: whoever was told of it hears the truth now
                let before = self.take_out(i)?;
                let i = self.begin(p, h, from, to, path, beside)?;
                let s = self.slot(i)?;
                (s.flow.id, s.told) = (before.flow.id, before.told);
                // it came the same way before: no stranger, a container whose address or interface wasn't known here yet
                let same = before.path[0].is_some_and(|w| (w.ifindex, w.out, w.other) == (path.ifindex, path.out, path.other));
                if same && s.flow.key == before.flow.key {
                    s.path = [Some(path), before.path[1]];
                    (s.counted, s.looked, s.hearsay, s.trust) = (before.counted, before.looked, before.hearsay, before.trust);
                    s.flow = Flow { id: s.flow.id, ours: s.flow.ours, ..before.flow };
                }
                known = Some(i);
            } else if self.again(i, from, h, path) {
                self.remove(i);
                known = None;
            } else if h.l4 == UDP && self.slots.get(i as usize).and_then(Option::as_ref).is_some_and(|s| s.weigh(usize::from(s.flow.key.a != from), path, self.now).is_some()) {
                self.renew(i, wall(p));
            }
        }
        let i = match known {
            Some(i) => i,
            None => self.begin(p, h, from, to, path, beside)?,
        };
        let s = self.slot(i)?;
        let dir = usize::from(s.flow.key.a != from);
        if path.out && path.here && !path.other && !s.ways[dir].contains(&path.ifindex) {
            s.ways[dir].rotate_right(1);
            s.ways[dir][0] = path.ifindex;
        }
        self.last.to_server = s.proven.then_some(dir == 0);
        self.last.repeated = !self.count(i, dir, p, h, path);
        if !self.last.repeated {
            if h.l4 == UDP {
                let id = self.slot(i)?.flow.id;
                *self.whole.get_mut(pair(src, dst))? = Some((src, dst, i, id, u32::from(u16::MAX)));
            }
            self.state(i, dir, h, path);
            if !h.payload.is_empty() {
                self.look(i, dir, h, path);
            }
            self.settle(i);
        }
        Some(&self.slot(i)?.flow)
    }

    /// Flows that were not told yet, as soon as they are there: whoever wants to know their program has to be quick. What had to go comes
    /// before them: it can be the connection before one of these, between the same ends.
    pub fn fresh(&mut self) -> Vec<Flow> {
        let mut out = if self.fresh.is_empty() { vec![] } else { std::mem::take(&mut self.gone) };
        for i in std::mem::take(&mut self.fresh) {
            if let Some(s) = self.slot(i)
                && !s.told
                && s.attempt.is_none()
            {
                (s.told, s.moved, s.news) = (true, false, false);
                out.push(s.flow.clone());
            }
        }
        out
    }

    /// What changed since this was asked last, new ones and those that had to go included: [`TOLD`] flows at most, this machine's
    /// first; the rest has its turn the next time.
    pub fn changed(&mut self) -> Vec<Flow> {
        self.tell(TOLD)
    }

    /// The capture is over: nothing waits any longer, and everything that wasn't told is.
    pub fn finish(&mut self) -> Vec<Flow> {
        self.now = self.now.saturating_add(WAIT);
        self.tell(usize::MAX)
    }

    fn tell(&mut self, max: usize) -> Vec<Flow> {
        self.sweep();
        let mut out = std::mem::take(&mut self.gone);
        let (sums, all) = (self.tcp_sums, self.slots.len());
        for side in [OURS, THEIRS] {
            for n in 0..all {
                let i = (self.turn + n) % all;
                let Some(Some(s)) = self.slots.get_mut(i) else { continue };
                if s.side == side && s.attempt.is_none() && (s.news || s.moved && (sums || s.flow.key.l4 != TCP)) {
                    if out.len() >= max {
                        self.turn = i;
                        break;
                    }
                    (s.told, s.moved, s.news) = (true, false, false);
                    out.push(s.flow.clone());
                }
            }
        }
        for t in self.sources.values() {
            if std::mem::take(&mut t.moved) {
                out.push(t.flow.clone());
            }
        }
        out
    }

    /// It is this late (wall clock milliseconds), though no packet came: without this, what waits would wait for the next one.
    pub fn time(&mut self, t: i64) {
        if self.clock == i64::MIN {
            self.clock = t;
        }
        // the packets' clock can be set back, and packets of two processors come a little out of order: `now` does neither
        let step = t.saturating_sub(self.clock);
        if step > 0 {
            self.now = self.now.saturating_add(step);
        }
        if !(-SILENT..=0).contains(&step) {
            self.clock = t;
        }
        if self.now - self.swept >= 1000 {
            self.sweep();
        }
    }

    fn serves(&self, l4: u8, port: u16) -> bool {
        self.served.get(served(l4, port)).is_some_and(|w| w >> (port & 63) & 1 == 1)
    }

    /// Remember it for `fresh`. When nobody asks for those, there are only so many: `changed` finds them without the list.
    fn newly(&mut self, i: u32) {
        if self.fresh.len() < FLOWS {
            self.fresh.push(i);
        }
    }

    fn slot(&mut self, i: u32) -> Option<&mut Slot> {
        self.slots.get_mut(i as usize)?.as_mut()
    }

    /// What has waited long enough: attempts nobody took up, ClientHellos whose other half never came.
    fn sweep(&mut self) {
        self.swept = self.now;
        while let Some(&(Rank::Attempt, _, i)) = self.order[THEIRS].first() {
            if self.slots.get(i as usize).and_then(Option::as_ref).is_some_and(|s| s.began.saturating_add(WAIT) > self.now) {
                break;
            }
            self.remove(i);
        }
        for side in [THEIRS, OURS] {
            while let Some(id) = self.hellos[side].oldest().filter(|(_, g)| g.began.saturating_add(WAIT) <= self.now).map(|(id, _)| *id) {
                self.give_up(side, id);
            }
        }
    }

    // ------------------------------------------------------------ beginning and end

    /// Where a packet was seen, and who sent it: this machine, when it goes out or runs over loopback and bears an address of its own; a
    /// container, when it comes in on its cable, and that is who it says it is when that address is at home there. Nobody outside can
    /// make a packet that looks like that, and a container none that looks like this machine's or another one's: where it sends by a card
    /// of this machine's, the link address tells them apart. (Only one that writes whole frames can take this machine's for that.)
    fn path(&self, p: &Packet, src: IpAddr) -> Path {
        let (out, lo, inner) = (p.pkttype == PACKET_OUTGOING, p.hatype == ARPHRD_LOOPBACK, self.place.inner.contains(&p.ifindex));
        let (own, there) = (src.is_loopback() || self.place.here.contains(&src), || self.place.there.contains(&(p.ifindex, src)));
        let mac = |card: &i32| <[u8; 6]>::try_from(&p.addr[..]).is_ok_and(|mac| !self.place.macs.contains(&(*card, mac)));
        let other = out && !lo && self.cards.get(&p.ifindex).is_some_and(mac);
        // (what goes down a container's cable isn't that container's, nor is what this machine only hands on)
        let part = out && !lo && !own && !inner && (other || !self.place.apart.contains(&p.ifindex)) && there();
        let here = match () {
            _ if self.place.here.is_empty() => out || lo || inner,
            _ if out || lo => own && !other || part,
            _ => inner && there(),
        };
        Path { ifindex: p.ifindex, out, here, part, other, lent: false }
    }

    fn is_here(&self, ip: IpAddr) -> bool {
        ip.is_loopback() || self.place.here.contains(&ip) || self.there.contains(&ip)
    }

    /// This machine's own. Where its addresses aren't known (a capture file), everybody is.
    fn is_own(&self, ip: IpAddr) -> bool {
        self.place.here.is_empty() || ip.is_loopback() || self.place.here.contains(&ip)
    }

    /// A container, by its address; None for this machine itself and for anybody else.
    fn asker(&self, ip: IpAddr) -> Option<IpAddr> {
        Some(ip).filter(|ip| self.there.contains(ip) && !self.place.here.contains(ip))
    }

    /// Whether all that is known of a flow comes from outside, though it bears an address from here: this is the first packet that this
    /// machine really sent. Who sends such packets beforehand could give the flow a wrong protocol. (The same is seen, once a flow, when a
    /// container's address or interface is told too late: then its packets came the same way before, and count.)
    fn forged(&self, i: u32, from: SocketAddr, path: Path) -> bool {
        let Some(Some(s)) = self.slots.get(i as usize) else { return false };
        !self.place.here.is_empty() && path.here && s.flow.key.a == from && s.path[0].is_some_and(|w| !w.here)
    }

    /// Whether a packet of a known flow is the first of another connection between the same ports.
    fn again(&self, i: u32, from: SocketAddr, h: &Head, path: Path) -> bool {
        let Some(Some(s)) = self.slots.get(i as usize) else { return false };
        // of two containers that say they have the same address, the one whose connection it was
        let own = path.here && s.path.get(usize::from(s.flow.key.a != from)).copied().flatten().is_none_or(|w| !w.here || (w.ifindex, w.out) == (path.ifindex, path.out));
        let silent = self.now - s.counted[0].max(s.counted[1]) > REUSED;
        match h.l4 {
            // another SYN with another number: this machine's own word, or the one before is over. A stranger's SYN in the middle of a
            // connection is ignored by TCP, and here, and so is an RST with a wrong number: for a connection of this machine only its own
            // RST counts. After a SYN that did begin another one, this machine answers with a number of its own. Between others, and in a
            // capture file that doesn't say who sent, a long silence has to do
            TCP if h.flags & (SYN | ACK) == SYN => {
                let here = |w: &Option<Path>| w.is_some_and(|w| w.here);
                let broken = s.side == THEIRS || s.path.get(s.reset_by).is_some_and(here);
                let other = !s.path.iter().any(here) && silent;
                s.syn != Some(h.seq) && (own || other || s.flow.ended == Some(Over::Fin) || s.flow.ended == Some(Over::Reset) && broken)
            }
            TCP => {
                h.flags & (SYN | ACK) == SYN | ACK && own && s.attempt.is_none() && s.accepted.map_or(silent && s.syn.is_none(), |n| n != h.seq)
            }
            // a stranger sent something first, but it is this machine that begins a QUIC connection with it
            UDP => path.here && s.attempt == Some(0) && s.initials == 0 && quic::long_header(h.payload, h.payload_len as usize).is_some_and(|l| l.kind == Kind::Initial),
            _ => false,
        }
    }

    /// UDP from the same ports after a silence: it can be another program that has them now. Whoever keeps a list ([`Self::sum_tries`]) has
    /// forgotten the flow by then, and would take all that was ever counted for what this one sent: so it gets a new number and begins at 0.
    /// What it speaks and who began it stays: it can also be a tunnel that had nothing to say.
    fn renew(&mut self, i: u32, t: i64) {
        let (now, id) = (self.now, self.next + 1);
        if !self.sum_tries {
            return;
        }
        let Some(s) = self.slot(i).filter(|s| now - s.counted[0].max(s.counted[1]) > RENEWED && s.attempt.is_none() && !matches!(s.greeting, Greeting::Pieces(_))) else { return };
        let old = (s.news || s.moved).then(|| s.flow.clone());
        let f = &mut s.flow;
        (f.id, f.packets, f.payload, f.bytes, f.first, f.last) = (id, [0; 2], [0; 2], [0; 2], t, t);
        if matches!(f.app.as_ref(), "dns" | "mdns" | "llmnr") {
            // another question
            (f.name, f.name_by, s.trust) = (String::new(), None, 0);
            f.note.clear();
        }
        (s.looked, s.told, s.moved, s.news) = ([0; 2], false, false, true);
        self.next = id;
        self.newly(i);
        if let Some(f) = old {
            if self.gone.len() < UNTOLD { self.gone.push(f) } else { self.sums.untold += 1 }
        }
    }

    /// A flow's first packet: who began it, and whose it is.
    fn begin(&mut self, p: &Packet, h: &Head, from: SocketAddr, to: SocketAddr, path: Path, beside: bool) -> Option<u32> {
        // a stray refusal, of something that isn't known
        if h.l4 == TCP && h.flags & RST != 0 && self.sum_tries {
            return None;
        }
        // to a port of the well-known ones, or from one: in the middle of a connection, and with UDP, that is only a guess
        let answers = h.sport < 1024 && h.dport >= 1024;
        let (began, proven) = match h.l4 {
            TCP if h.flags & SYN != 0 => (h.flags & ACK == 0, true),
            TCP => (!answers, false),
            UDP => (!answers, !answers),
            _ => (true, true),
        };
        let to_here = if self.place.here.is_empty() { p.pkttype == PACKET_HOST } else { self.is_here(to.ip()) };
        let ours = match (began, path.here) {
            _ if !proven => None,
            (true, true) => Some(true),
            (true, false) => to_here.then_some(false),
            (false, true) => Some(false),
            // an answer to something nobody was seen asking here: that is a stranger's word
            (false, false) => None,
        };
        // what came in, to nobody but this machine; or its answer, when what came in was forgotten already
        let attempt = if !self.sum_tries {
            None
        } else if path.here {
            (h.l4 == TCP && h.flags & SYN != 0 && !began && !to_here).then_some(0)
        } else {
            (matches!(h.l4, TCP | UDP) && p.pkttype == PACKET_HOST && to_here).then_some(usize::from(!began))
        };
        // this machine talks to itself: those need no protection, and there can be many
        // (and an ICMP message can be the answer to what a stranger sent)
        let own = path.here && !to_here && (ours == Some(true) && h.l4 != ICMP && h.l4 != ICMP6 || h.l4 == TCP && !proven && !self.serves(TCP, h.sport));
        let side = if own { OURS } else { THEIRS };
        let key = if began { Key { l4: h.l4, a: from, b: to } } else { Key { l4: h.l4, a: to, b: from } };
        // the other end: of what began here `b`, else the one who came
        let net = net(if attempt == Some(1) || ours == Some(true) { key.b.ip() } else if own { to.ip() } else { key.a.ip() });
        self.room(side, net);
        self.next += 1;
        let t = wall(p);
        let flow = Flow {
            id: self.next,
            key,
            ours,
            ifindex: [0; 2],
            out: [false; 2],
            other: [false; 2],
            down: [0; 2],
            vlan: h.vlan,
            app: "".into(),
            sure: false,
            note: String::new(),
            name: String::new(),
            name_by: None,
            packets: [0; 2],
            payload: [0; 2],
            bytes: [0; 2],
            first: t,
            last: t,
            answered: false,
            ended: None,
            tried: 0,
        };
        let mut s = Slot {
            flow,
            side,
            beside,
            by: None,
            ways: [[0; 3]; 2],
            shared: own && h.l4 == UDP && self.serves(UDP, h.sport),
            net,
            rank: Rank::Open,
            stamp: 0,
            stamped: self.now,
            attempt,
            proven,
            began: self.now,
            path: [None; 2],
            best: [0; 2],
            counted: [self.now; 2],
            below: [0; 2],
            looked: [0; 2],
            syn: (h.l4 == TCP && h.flags & (SYN | ACK) == SYN).then_some(h.seq),
            accepted: None,
            expects: None,
            spoke: [false; 2],
            fin: [false; 2],
            reset_by: 0,
            greeting: Greeting::None,
            initials: 0,
            first_dcid: None,
            hearsay: false,
            trust: 0,
            open: 0,
            told: false,
            moved: false,
            news: true,
        };
        let known = |of: IpAddr, other: IpAddr| self.named.get(&(Some(other), of)).or_else(|| self.fresh_names.get(&(Some(other), of))).or_else(|| if self.asker(other).is_some() { None } else { self.named.get(&(None, of)) }).filter(|_| !self.is_here(of));
        // (one that is taken up in the middle was there before that answer: another program can have asked for another name there)
        if (h.l4 != TCP || proven) && let Some(n) = known(key.b.ip(), key.a.ip()).or_else(|| known(key.a.ip(), key.b.ip())) {
            (s.flow.name, s.flow.name_by, s.trust) = (n.clone(), Some(NameBy::Dns), 1);
        }
        s.rank = s.rank_now();
        let i = match self.free.pop() {
            Some(i) => i,
            None => {
                self.slots.push(None);
                self.slots.len() as u32 - 1
            }
        };
        *self.slots.get_mut(i as usize)? = Some(s);
        self.index.insert((ends(h.l4, from, to), beside), i);
        self.line_up(i);
        self.newly(i);
        Some(i)
    }

    /// Which of these goes for a new one: the first in the line. But whoever asked a moment ago still waits: the answer would begin a flow of
    /// its own, the wrong way round. So before that one goes a flow that has been silent for longer, if there is one.
    fn first(&self, line: impl Fn(Rank) -> Option<(Rank, u32)>) -> Option<u32> {
        let waited = |i: u32| self.slots.get(i as usize).and_then(Option::as_ref).is_some_and(|s| self.now - s.counted[0].max(s.counted[1]) >= WAIT);
        let (rank, i) = line(Rank::Attempt)?;
        if rank == Rank::Unanswered && !waited(i) {
            let older = [Rank::Shared, Rank::Open].into_iter().filter_map(|r| line(r).filter(|x| x.0 == r)).map(|x| x.1).find(|i| waited(*i));
            return older.or(Some(i));
        }
        Some(i)
    }

    /// Make room for one more on this side, from this network.
    fn room(&mut self, side: usize, net: u128) {
        let first = |t: &Tracker| {
            if t.nets.get(&(side, net)).is_some_and(|n| *n >= PER_NET) {
                return t.first(|r| t.by_net.range((side, net, r, 0, 0)..).next().filter(|x| (x.0, x.1) == (side, net)).map(|x| (x.2, x.4)));
            }
            if t.index.len() >= FLOWS {
                let full = if t.order[side].len() >= FLOWS / 2 { side } else { 1 - side };
                return t.first(|r| t.order[full].range((r, 0, 0)..).next().map(|x| (x.0, x.2)));
            }
            None
        };
        if let Some(i) = first(self) {
            self.sums.pushed_out += u64::from(self.slot(i).is_some_and(|s| s.attempt.is_none()));
            self.remove(i);
        }
    }

    /// Take a flow out of the table. What wasn't told is kept for the next time; an attempt goes into its source's sum.
    fn remove(&mut self, i: u32) {
        let Some(s) = self.take_out(i) else { return };
        if let Some(from) = s.attempt {
            return self.tried(&s.flow, from, s.net);
        }
        if s.news || s.moved {
            if self.gone.len() < UNTOLD { self.gone.push(s.flow) } else { self.sums.untold += 1 }
        }
    }

    fn take_out(&mut self, i: u32) -> Option<Slot> {
        self.leave(i);
        let s = self.slots.get_mut(i as usize)?.take()?;
        self.index.remove(&(ends(s.flow.key.l4, s.flow.key.a, s.flow.key.b), s.beside));
        self.free.push(i);
        if matches!(s.greeting, Greeting::Pieces(_)) {
            self.hellos[s.side].take(&s.flow.id);
        }
        Some(s)
    }

    /// An attempt that nobody took up: into the sum of the one who came.
    fn tried(&mut self, f: &Flow, from: usize, net: u128) {
        let (who, on) = if from == 0 { (f.key.a, f.key.b) } else { (f.key.b, f.key.a) };
        let mut t = self.sources.take(&net).unwrap_or_else(|| {
            self.next += 1;
            let (zero, name) = ([0; 2], f.name.clone());
            let flow = Flow { id: self.next, ours: Some(false), app: "".into(), sure: false, note: String::new(), name, packets: zero, payload: zero, bytes: zero, answered: false, ended: None, ..*f };
            Tries { flow, ports: BTreeMap::new(), moved: false }
        });
        t.moved = true;
        let sum = &mut t.flow;
        sum.key = Key { l4: f.key.l4, a: SocketAddr::new(who.ip(), 0), b: SocketAddr::new(on.ip(), 0) };
        sum.last = sum.last.max(f.last);
        (sum.ifindex, sum.out, sum.down, sum.vlan) = (f.ifindex, f.out, f.down, f.vlan);
        if from == 1 {
            sum.ifindex.reverse();
            sum.out.reverse();
            sum.down.reverse();
        }
        for (mine, dir) in [(0, from), (1, 1 - from)] {
            sum.packets[mine] += f.packets[dir];
            sum.payload[mine] += f.payload[dir];
            sum.bytes[mine] += f.bytes[dir];
        }
        let block = t.ports.entry(on.port() >> 8 | u16::from(f.key.l4 == UDP) << 8).or_default();
        let (word, bit) = (&mut block[usize::from(on.port() >> 6 & 3)], 1 << (on.port() & 63));
        sum.tried += u32::from(*word & bit == 0);
        *word |= bit;
        if self.sources.put(net, t).is_some() {
            self.sums.sources_lost += 1;
        }
    }

    // ------------------------------------------------------------ the order in which they go

    /// Put a flow at the end of the line of its rank.
    fn line_up(&mut self, i: u32) {
        self.next += 1;
        let (stamp, now) = (self.next, self.now);
        let Some(s) = self.slot(i) else { return };
        (s.stamp, s.stamped) = (stamp, now);
        let (side, net, rank) = (s.side, s.net, s.rank);
        self.order[side].insert((rank, stamp, i));
        self.by_net.insert((side, net, rank, stamp, i));
        *self.nets.entry((side, net)).or_default() += 1;
    }

    fn leave(&mut self, i: u32) {
        let Some(s) = self.slot(i) else { return };
        let (side, net, rank, stamp) = (s.side, s.net, s.rank, s.stamp);
        self.order[side].remove(&(rank, stamp, i));
        self.by_net.remove(&(side, net, rank, stamp, i));
        if let Some(n) = self.nets.get_mut(&(side, net)) {
            *n -= 1;
            if *n == 0 {
                self.nets.remove(&(side, net));
            }
        }
    }

    /// After a packet: a new rank, or a later place in the line (once a second is often enough). An attempt keeps its
    /// place, so that the oldest one is always the first. One that was refused is over at once.
    fn settle(&mut self, i: u32) {
        let now = self.now;
        let Some(s) = self.slot(i) else { return };
        if s.attempt.is_some() && s.flow.ended.is_some() {
            return self.remove(i);
        }
        let rank = s.rank_now();
        if rank != s.rank || s.attempt.is_none() && now - s.stamped >= 1000 {
            self.leave(i);
            if let Some(s) = self.slot(i) {
                s.rank = rank;
            }
            self.line_up(i);
        }
    }

    // ------------------------------------------------------------ counting

    /// Count a packet on the one interface its direction is counted on. False: this isn't that one.
    fn count(&mut self, i: u32, dir: usize, p: &Packet, h: &Head, path: Path) -> bool {
        let (now, inner) = (self.now, &self.place.inner);
        let Some(Some(s)) = self.slots.get_mut(i as usize) else { return false };
        let weight = s.weigh(dir, path, now);
        let (Some(way), Some(at)) = (s.path.get_mut(dir), s.counted.get_mut(dir)) else { return false };
        let counts = weight.is_some();
        if let Some(best) = weight {
            // seen where nobody else can send it: from now on only that is believed, and what was counted elsewhere was
            // forged, or the same
            if best > s.best[dir] && way.is_some_and(|w| w != path) {
                (s.flow.packets[dir], s.flow.payload[dir], s.flow.bytes[dir], s.looked[dir]) = (0, 0, 0, 0);
            }
            s.best[dir] = s.best[dir].max(best);
        }
        if path.out {
            // a container's cable, below its bridge, says who gets it; of the others the last one the first packet passes
            let d = &mut s.flow.down[dir];
            let below = if counts { *way != Some(path) } else { !inner.contains(d) && s.flow.packets[dir] == 1 };
            if *d != path.ifindex && (*d == 0 || below || inner.contains(&path.ifindex)) {
                (*d, s.news) = (path.ifindex, true);
            }
        }
        let [above, from] = s.below;
        if path.out {
            s.below[0] = path.ifindex;
        }
        if !counts {
            // What goes out has its VLAN's number only on the interface below, where it isn't counted. Of two (802.1ad) the outer
            // one is meant, which what comes in has at first: that is on the last interface. (Of what comes in only what the same one sent
            // tells it, as anybody can write a number there)
            if let (Some(v), true) = (h.vlan, path.out || way.is_some_and(|w| w.here == path.here))
                && (s.flow.vlan.is_none() || from != 0 && path.out && above == from)
            {
                (s.flow.vlan, s.below[1], s.moved) = (Some(v), path.ifindex, true);
            }
            return false;
        }
        *way = Some(path);
        *at = now;
        if path.other {
            s.by = p.addr[..].try_into().ok();
        }
        let f = &mut s.flow;
        (f.ifindex[dir], f.out[dir], f.other[dir]) = (path.ifindex, path.out, path.other);
        f.vlan = f.vlan.or(h.vlan);
        f.packets[dir] += 1;
        f.payload[dir] += u64::from(h.payload_len);
        f.bytes[dir] += u64::from(p.len);
        f.last = f.last.max(wall(p));
        s.moved = true;
        true
    }

    /// A later piece of an IP packet: it has no ports, and follows its first piece as a rule.
    fn piece(&mut self, p: &Packet, h: &Head, src: IpAddr, dst: IpAddr, path: Path) -> Option<&Flow> {
        let last = self.whole.get(pair(src, dst)).copied().flatten().filter(|w| h.l4 == UDP && (w.0, w.1) == (src, dst) && w.4 >= h.payload_len);
        let found = last.and_then(|(_, _, i, id, _)| {
            let s = self.slot(i).filter(|s| s.flow.id == id)?;
            Some((i, usize::from(s.flow.key.a.ip() != src)))
        });
        let Some((i, dir)) = found else {
            self.sums.pieces += 1;
            return None;
        };
        self.last.repeated = !self.count(i, dir, p, h, path);
        if !self.last.repeated
            && let Some(Some(w)) = self.whole.get_mut(pair(src, dst))
        {
            w.4 -= h.payload_len;
        }
        Some(&self.slot(i)?.flow)
    }

    /// Answered, opened, ended.
    fn state(&mut self, i: u32, dir: usize, h: &Head, path: Path) {
        let (syn, fin, rst) = if h.l4 == TCP { (h.flags & SYN != 0, h.flags & FIN != 0, h.flags & RST != 0) } else { (false, false, false) };
        let Some(s) = self.slot(i) else { return };
        if h.l4 == TCP && path.here && h.flags & ACK != 0 && !rst {
            s.expects = Some(h.ack);
        }
        // TCP takes an RST only with the number it expects (RFC 5961 3.2; v6.12 net/ipv4/tcp_input.c, tcp_validate_incoming). What it expects can
        // be a little more than it said, as it doesn't acknowledge each segment at once; to an RST in there that is wrong it answers, and
        // that shows below that the connection goes on. Anything else a stranger made up, and TCP keeps silent
        if rst && !path.here && s.expects.is_some_and(|n| h.seq.wrapping_sub(n).wrapping_add(1) > RECEIVED) {
            return;
        }
        let before = (s.flow.answered, s.flow.ended, s.attempt);
        if rst {
            (s.flow.ended, s.reset_by) = (Some(Over::Reset), dir);
        } else {
            s.flow.answered |= dir == 1;
            s.spoke[dir] |= !syn;
            s.fin[dir] |= fin;
            if s.fin == [true; 2] {
                s.flow.ended = Some(Over::Fin);
            } else if s.flow.ended == Some(Over::Reset) && s.reset_by != dir {
                // the end it was sent to goes on: it was a forged one, and TCP threw it away
                s.flow.ended = None;
            }
        }
        // what a stranger sent from a server's port before this machine asked says nothing about what this machine asks
        if s.attempt == Some(1) && path.here && h.l4 == UDP {
            (s.flow.app, s.flow.sure, s.flow.note, s.looked) = ("".into(), false, String::new(), [0; 2]);
            if s.trust > 1 {
                (s.flow.name, s.flow.name_by, s.trust) = (String::new(), None, 0);
            }
        }
        if syn && path.here && h.flags & ACK != 0 {
            s.accepted = Some(h.seq);
        }
        // taken up: the answer came, and the one who asked went on after it (a handshake left half open doesn't); or it just goes
        // on sending, as a log or a telephone does; or this machine sent more than a SYN-ACK or a refusal, whatever can be read of the
        // other side (its packets can come in pieces, or behind an RST and a SYN that TCP ignores)
        let took = h.l4 == TCP && path.here && !syn && !rst;
        if s.attempt.is_some() && (s.spoke[0] && s.flow.answered || took || h.l4 == UDP && s.flow.packets.iter().any(|n| *n > HEARD)) {
            s.attempt = None;
        }
        let news = before != (s.flow.answered, s.flow.ended, s.attempt);
        s.news |= news;
        let came = before.2 == Some(0) || s.flow.ours == Some(false);
        if news && before.2.is_some() && s.attempt.is_none() {
            self.newly(i);
        }
        // a port here that takes connections
        if (syn && h.flags & ACK != 0 || h.l4 == UDP && came && dir == 1) && path.here
            && let Some(w) = self.served.get_mut(served(h.l4, h.sport))
        {
            *w |= 1 << (h.sport & 63);
        }
        // the beginning wasn't seen, but this machine has a part in it that no stranger can fake. Whoever came to a port that is served here
        // stays where he is: a client can make its beginning look unseen (an RST that TCP ignores, before the handshake ends)
        let served = self.serves(TCP, h.sport);
        let Some(s) = self.slot(i) else { return };
        if s.side == THEIRS && h.l4 == TCP && s.syn.is_none() && s.flow.ours.is_none() && path.here && !rst && !syn && !served {
            let other = if dir == 0 { s.flow.key.b.ip() } else { s.flow.key.a.ip() };
            if !matches!(s.greeting, Greeting::Pieces(_)) && !self.is_here(other) {
                self.leave(i);
                if let Some(s) = self.slot(i) {
                    (s.side, s.net) = (OURS, net(other));
                }
                self.line_up(i);
            }
        }
    }

    // ------------------------------------------------------------ protocol and name

    /// What a packet's payload says. Only the first few of a connection are looked into, but every DNS message to and
    /// from this machine: one socket can ask for many names.
    fn look(&mut self, i: u32, dir: usize, h: &Head, path: Path) {
        // what stands in a SYN-ACK is thrown away by the TCP here (v6.12 net/ipv4/tcp_input.c, tcp_rcv_state_process, TCP_SYN_SENT)
        if h.l4 == TCP && h.flags & (SYN | ACK) == SYN | ACK && !path.here {
            return;
        }
        let Some(s) = self.slot(i) else { return };
        // all of this machine's questions, and as many answers
        let dns = s.flow.app == "dns" && s.flow.ours == Some(true) && (dir == 0 || s.open > 0);
        s.open -= u16::from(dir == 1 && s.open > 0);
        let Some(looked) = s.looked.get_mut(dir) else { return };
        // once TLS or QUIC has begun, the ClientHello is the last thing to be read
        if s.greeting == Greeting::Read || *looked >= LOOKS && !dns && s.greeting != Greeting::Pieces(dir) {
            return;
        }
        *looked = looked.saturating_add(1);
        // whose bytes say what this is: this machine's, or in a connection from elsewhere to elsewhere the client's. What the other end says holds
        // until then: it is free to say anything, as an answer or in a packet that TCP here ignores
        let good = path.here || s.proven && dir == 0 && s.flow.ours != Some(false);
        let to_server = s.proven.then_some(dir == 0);
        let known = match &s.flow.app {
            Cow::Borrowed(w) if s.flow.sure => Some(*w),
            _ => None,
        };
        let long = if h.l4 == UDP { quic::long_header(h.payload, h.payload_len as usize) } else { None };
        let ctx = |known| Ctx { l4: h.l4, sport: h.sport, dport: h.dport, to_server, known };
        if s.hearsay && good {
            let own = if long.is_some() { Some("quic") } else { proto::recognise(h.payload, &ctx(None)).filter(|x| x.sure).map(|x| x.word) };
            if own.is_some() && own != known {
                (s.flow.app, s.flow.sure, s.news) = ("".into(), false, true);
                s.flow.note.clear();
                if s.flow.name_by == Some(NameBy::Dns) && s.trust > 1 {
                    (s.flow.name, s.flow.name_by, s.trust) = (String::new(), None, 0);
                }
            }
            s.hearsay = own.is_none();
        }
        let before = s.flow.sure;
        if let Some(l) = long {
            self.quic(i, dir, h, l);
        } else if h.l4 != TCP || !self.tls(i, dir, h, path) {
            let known = known.filter(|w| self.slot(i).is_some_and(|s| s.flow.app == *w));
            if let Some(seen) = proto::recognise(h.payload, &ctx(known)) {
                self.recognised(i, dir, seen, path);
            }
        }
        if let Some(s) = self.slot(i) {
            s.hearsay |= !before && s.flow.sure && !good;
        }
    }

    fn recognised(&mut self, i: u32, dir: usize, seen: Seen, path: Path) {
        let (now, app) = (self.now, seen.word);
        let Some(s) = self.slot(i) else { return };
        let key = s.flow.key;
        let agreed = s.label(app, seen.sure);
        if agreed && !seen.note.is_empty() {
            s.note(seen.note);
        }
        // the one who was asked doesn't say what it is called. A DNS answer repeats the name asked for: that counts, as the question may have been
        // one that can't be read (padded, or in two segments)
        if dir == 0 || path.here || !s.proven || agreed && app == "dns" && (key.l4 == UDP || key.b.port() == 53) {
            for (by, name) in seen.names {
                s.name(by, name);
            }
        }
        let Some((id, name)) = seen.question else { return };
        let name = name.to_ascii_lowercase();
        let (from, to) = if dir == 0 { (key.a, key.b) } else { (key.b, key.a) };
        if !seen.reply {
            s.open = s.open.saturating_add(u16::from(path.here));
            let (name, own) = (cut(name, NAME), self.is_own(from.ip()));
            // (a container that has just started: nobody has told of its address yet)
            let new = !path.out && !self.is_here(from.ip()) && (!self.tcp_sums || self.place.inner.contains(&path.ifindex));
            // (a capture isn't told of containers, and has one name for all)
            let list = !self.tcp_sums || !self.place.inner.is_empty();
            if !own && list {
                self.passed.put((id, name.clone()), now);
            }
            if new || path.here && (!own || self.passed.get(&(id, name.clone())).is_none_or(|t| now - t > WAIT)) {
                self.asked.put((from, to, id, name), now);
            }
        } else if self.asked.take(&(to, from, id, cut(name.clone(), NAME))).is_some_and(|t| now - t <= WAIT) {
            // named after the question: what stands beside the address was the server's choice
            let asker = Some(to.ip()).filter(|ip| !self.is_own(*ip));
            let new = asker.is_some_and(|ip| !self.there.contains(&ip));
            for (ip, _) in seen.answers.into_iter().take(ANSWERS) {
                if new { &mut self.fresh_names } else { &mut self.named }.put((asker, ip), cut(name.clone(), NAME));
            }
        }
    }

    /// The packets of a datagram that begins with a long header. Only the client's Initials can be opened, and only
    /// they have the name.
    fn quic(&mut self, i: u32, dir: usize, h: &Head, first: Long) {
        let Some(s) = self.slot(i) else { return };
        if !s.label("quic", true) {
            return;
        }
        if s.flow.note.is_empty() {
            s.note(quic_version(first.version).into());
        }
        if dir != 0 {
            return;
        }
        let (mut at, mut next) = (0, Some(first));
        for _ in 0..JOINED {
            let (Some(l), Some(b)) = (next, h.payload.get(at..)) else { return };
            if l.kind == Kind::Initial
                && let Some(plain) = self.open(i, b, &l)
                && let Some(parts) = quic::crypto(&plain)
                && let Some(g) = self.greeter(i, dir, 0)
            {
                g.version = l.version;
                for (offset, data) in parts {
                    g.pieces.put(offset, data);
                }
                let head = g.pieces.head();
                match hello::length(head) {
                    Some(n) if head.len() >= n || head[0] != 1 || n > hello::LONGEST => self.greeted(i),
                    _ => {}
                }
            }
            at += l.end;
            next = h.payload.get(at..).and_then(|b| quic::long_header(b, (h.payload_len as usize).saturating_sub(at)));
        }
    }

    /// Open an Initial: with the connection ID that fitted before, else with its own, which is the first one of all, or the
    /// first one after a Retry (RFC 9001 5.2).
    fn open(&mut self, i: u32, b: &[u8], l: &Long) -> Option<Vec<u8>> {
        let s = self.slot(i)?;
        if s.greeting == Greeting::Read || s.initials >= INITIALS {
            return None;
        }
        s.initials += 1;
        let (side, id, before) = (s.side, s.flow.id, s.first_dcid);
        for dcid in before.into_iter().chain((before != Some(l.dcid)).then_some(l.dcid)) {
            if !self.may_open(side) {
                self.sums.unread += 1;
                return None;
            }
            if let Some(plain) = quic::open_client(b, l, &dcid) {
                let s = self.slot(i)?;
                if s.first_dcid.replace(dcid).is_some_and(|d| d != dcid) && s.greeting == Greeting::Pieces(0) {
                    // after a Retry the client sends all of it again, from the beginning
                    s.greeting = Greeting::None;
                    self.hellos[side].take(&id);
                }
                return Some(plain);
            }
        }
        None
    }

    /// One more try: each side has its own, and this machine's connections may use what the others left.
    fn may_open(&mut self, side: usize) -> bool {
        let passed = self.now - self.refilled;
        self.refilled = self.now;
        for b in &mut self.budget {
            *b = b.saturating_add(passed.saturating_mul(OPENED)).min(OPENED * 1000);
        }
        for from in if side == OURS { &[OURS, THEIRS][..] } else { &[THEIRS] } {
            if self.budget[*from] >= 1000 {
                self.budget[*from] -= 1000;
                return true;
            }
        }
        false
    }

    /// The start of TLS: a ClientHello, alone in its segment or in pieces, wherever in the connection it comes (after
    /// STARTTLS, for one). True when the segment is a part of one.
    fn tls(&mut self, i: u32, dir: usize, h: &Head, path: Path) -> bool {
        let Some(s) = self.slot(i) else { return false };
        let (first, parts) = (s.looked[0] == 1, s.looked[dir]);
        // a SYN takes a number itself, before the data it may bring (RFC 7413)
        let seq = h.seq.wrapping_add(u32::from(h.flags & SYN != 0));
        if s.greeting == Greeting::None {
            // a server has no ClientHello: it would name the connection
            let server = dir == 1 && s.proven && !path.here;
            let base = if server {
                return false;
            } else if hello::begins(h.payload) {
                let m = hello::records(h.payload);
                if hello::length(&m).is_some_and(|n| m.len() >= n) {
                    self.read_hello(i, &m, None);
                    return true;
                }
                seq
            } else if let Some(syn) = s.syn
                && dir == 0
                && first
                && !path.here
                && (1..hello::LONGEST as u32).contains(&seq.wrapping_sub(syn).wrapping_sub(1))
            {
                // the first data to come isn't the connection's first octets: those are late, and this waits for them (what this
                // machine sends is seen in its order)
                syn.wrapping_add(1)
            } else {
                return false;
            };
            if let Some(g) = self.greeter(i, dir, base) {
                g.pieces.put(u64::from(seq.wrapping_sub(base)), h.payload);
            }
            return true;
        }
        if s.greeting != Greeting::Pieces(dir) {
            return false;
        }
        let (side, id) = (s.side, s.flow.id);
        let Some(g) = self.hellos[side].get_mut(&id) else { return false };
        g.pieces.put(u64::from(seq.wrapping_sub(g.base)), h.payload);
        let head = g.pieces.head();
        if !head.is_empty() && !hello::begins(head) {
            // what had waited belongs to something else
            self.hellos[side].take(&id);
            if let Some(s) = self.slot(i) {
                s.greeting = Greeting::None;
            }
            return false;
        }
        let m = hello::records(head);
        if hello::length(&m).is_some_and(|n| m.len() >= n) || head.len() >= hello::LONGEST || parts >= PARTS {
            self.greeted(i);
        }
        true
    }

    /// Where the pieces of this flow's ClientHello are put together. When there are too many at a time, the oldest of the same side
    /// has to do with what it has.
    fn greeter(&mut self, i: u32, from: usize, base: u32) -> Option<&mut Greeter> {
        let now = self.now;
        let s = self.slot(i)?;
        let (side, id) = (s.side, s.flow.id);
        if s.greeting == Greeting::None {
            s.greeting = Greeting::Pieces(from);
            if self.hellos[side].full()
                && let Some(old) = self.hellos[side].oldest().map(|(id, _)| *id)
            {
                self.sums.unread += 1;
                self.give_up(side, old);
            }
            self.hellos[side].put(id, Greeter { slot: i, pieces: Pieces::default(), base, version: 0, began: now });
        }
        self.hellos[side].get_mut(&id)
    }

    /// A ClientHello that will not be whole any more: what is there is read.
    fn give_up(&mut self, side: usize, id: u64) {
        let Some(i) = self.hellos[side].get_mut(&id).map(|g| g.slot) else { return };
        if self.slot(i).is_some_and(|s| s.flow.id == id) { self.greeted(i) } else { drop(self.hellos[side].take(&id)) }
    }

    /// Read what was put together.
    fn greeted(&mut self, i: u32) {
        let Some(s) = self.slot(i) else { return };
        let (side, id, quic) = (s.side, s.flow.id, s.flow.key.l4 == UDP);
        let Some(g) = self.hellos[side].take(&id) else { return };
        let head = g.pieces.head();
        if quic { self.read_hello(i, head, Some(g.version)) } else { self.read_hello(i, &hello::records(head), None) }
    }

    /// Take over what a ClientHello says; `version` is QUIC's.
    fn read_hello(&mut self, i: u32, message: &[u8], version: Option<u32>) {
        let Some(s) = self.slot(i) else { return };
        // nothing readable: what comes next may tell more
        let Some(hello) = hello::read(message) else {
            s.greeting = Greeting::None;
            return;
        };
        s.greeting = Greeting::Read;
        let words = describe(&hello, version);
        if s.label(if version.is_some() { "quic" } else { "tls" }, true) {
            s.flow.note = cut(words, NOTE);
        } else {
            // a protocol that turned to TLS on the way stays what it is
            let before = std::mem::take(&mut s.flow.note);
            s.note([before.as_str(), if before.is_empty() { "" } else { ", " }, "inside TLS, ", &words].concat());
        }
        if let Some(name) = &hello.name {
            s.name(if version.is_some() { NameBy::Quic } else { NameBy::Tls }, name.clone());
        }
        s.news = true;
        let (flow, key, at) = (s.flow.id, s.flow.key, s.flow.last);
        if let Some(g) = &mut self.greeted {
            g.push(Greeted { flow, key, at, hello });
        }
    }
}

impl Path {
    /// How much is to be believed that it came from the one whose address it bears: sent on this machine; or in by the interface
    /// `back` by which this machine reaches that one.
    fn worth(&self, back: i32) -> u8 {
        if self.here { 2 } else { u8::from(!self.out && self.ifindex == back) }
    }
}

impl Slot {
    /// Whether a packet of one direction that was seen there counts (each does on one interface), and how much the way it came is to be
    /// believed.
    fn weigh(&self, dir: usize, path: Path, now: i64) -> Option<u8> {
        let (back, silent) = (self.flow.down.get(1 - dir)?, now - self.counted.get(dir)?);
        let is = path.worth(*back);
        let Some(w) = self.path.get(dir)?.filter(|w| *w != path) else { return Some(is) };
        let was = w.worth(*back);
        // or the interface went down, or the route changed
        (is > was || is == was && silent > SILENT || !w.here && silent > REUSED).then_some(is)
    }

    fn rank_now(&self) -> Rank {
        if self.attempt.is_some() {
            Rank::Attempt
        } else if self.flow.ended.is_some() {
            Rank::Ended
        } else if !self.flow.answered {
            Rank::Unanswered
        } else if self.shared {
            Rank::Shared
        } else {
            Rank::Open
        }
    }

    /// The protocol. What the bytes said stays; what only the port said gives way. False: it is another one.
    fn label(&mut self, app: &'static str, sure: bool) -> bool {
        if self.flow.app == app && (self.flow.sure || !sure) {
            return true;
        }
        if self.flow.sure || !sure && !self.flow.app.is_empty() {
            return false;
        }
        (self.flow.app, self.flow.sure, self.news) = (app.into(), sure, true);
        self.flow.note.clear();
        true
    }

    /// The newest note takes the place of the one before, but a warning about a password in the clear stays.
    fn note(&mut self, mut new: String) {
        const WARNING: &str = "in the clear";
        if !new.contains(WARNING)
            && let Some(w) = self.flow.note.split(", ").find(|w| w.contains(WARNING))
        {
            new = format!("{new}, {w}");
        }
        let new = cut(new, NOTE);
        self.news |= new != self.flow.note;
        self.flow.note = new;
    }

    /// The name: what a ClientHello says is better than HTTP's Host, that is better than a name asked for here, and that
    /// better than the one an address was given for. Of equals the first stays.
    fn name(&mut self, by: NameBy, name: String) {
        let trust = match by {
            NameBy::Tls | NameBy::Quic => 4,
            NameBy::Http => 3,
            NameBy::Dns => 2,
        };
        if trust > self.trust && !name.is_empty() {
            (self.flow.name, self.flow.name_by, self.trust, self.news) = (cut(name, NAME), Some(by), trust, true);
        }
    }
}

fn quic_version(v: u32) -> &'static str {
    if v == quic::V2 { "version 2" } else { "version 1" }
}

/// A ClientHello in a few words. All of it is what the client offers: what was agreed on is encrypted.
fn describe(h: &Hello, version: Option<u32>) -> String {
    let mut s = match version {
        Some(v) => quic_version(v).to_string(),
        None => format!("offers {}", h.version_word()),
    };
    for (n, p) in h.alpn.iter().enumerate() {
        s += if n == 0 && version.is_some() { ", offers " } else { ", " };
        s += p;
    }
    if h.ech {
        s += ", the name may be a front (ECH)";
    }
    if !h.whole {
        s += ", not all of the hello was seen";
    }
    s
}

/// When a packet was seen, in milliseconds.
pub fn wall(p: &Packet) -> i64 {
    p.sec.saturating_mul(1000).saturating_add(i64::from(p.nsec / 1_000_000))
}

/// The two ends in one order, whichever sent.
fn ends(l4: u8, x: SocketAddr, y: SocketAddr) -> (u8, SocketAddr, SocketAddr) {
    if x <= y { (l4, x, y) } else { (l4, y, x) }
}

/// The network a remote end is counted by: an IPv4 address (as ::ffff:a.b.c.d), 64 bits of an IPv6 one.
fn net(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped().to_bits(),
        IpAddr::V6(a) => a.to_bits() >> 64 << 64,
    }
}

/// The place of a port in `Tracker::served`.
fn served(l4: u8, port: u16) -> usize {
    usize::from(port >> 6) + if l4 == UDP { 1024 } else { 0 }
}

/// The place of two addresses in `Tracker::whole`.
fn pair(src: IpAddr, dst: IpAddr) -> usize {
    let last = |ip: IpAddr| match ip {
        IpAddr::V4(a) => usize::from(a.octets()[3]),
        IpAddr::V6(a) => usize::from(a.octets()[15]),
    };
    (last(src) * 7 + last(dst)) % 64
}

/// At most so many octets of a text, whole characters, in no more memory than that takes.
fn cut(mut s: String, max: usize) -> String {
    let end = (0..=max.min(s.len())).rev().find(|n| s.is_char_boundary(*n)).unwrap_or(0);
    s.truncate(end);
    s.shrink_to_fit();
    s
}

/// A map with a limit: the one put in first goes first.
struct Recent<K, V> {
    max: usize,
    next: u64,
    map: HashMap<K, (u64, V)>,
    order: BTreeMap<u64, K>,
}

impl<K: Clone + Eq + Hash, V> Recent<K, V> {
    fn new(max: usize) -> Recent<K, V> {
        Recent { max, next: 0, map: HashMap::new(), order: BTreeMap::new() }
    }
    /// Put it in as the newest; the one that had to go for it.
    fn put(&mut self, k: K, v: V) -> Option<V> {
        self.take(&k);
        let gone = if self.full() { self.order.pop_first().and_then(|(_, k)| self.map.remove(&k)) } else { None };
        self.next += 1;
        self.order.insert(self.next, k.clone());
        self.map.insert(k, (self.next, v));
        gone.map(|g| g.1)
    }
    fn full(&self) -> bool {
        self.map.len() >= self.max
    }
    fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k).map(|x| &x.1)
    }
    fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.map.get_mut(k).map(|x| &mut x.1)
    }
    fn take(&mut self, k: &K) -> Option<V> {
        let (n, v) = self.map.remove(k)?;
        self.order.remove(&n);
        Some(v)
    }
    fn oldest(&self) -> Option<(&K, &V)> {
        let k = self.order.first_key_value()?.1;
        Some((k, self.get(k)?))
    }
    fn values(&mut self) -> impl Iterator<Item = &mut V> {
        self.map.values_mut().map(|x| &mut x.1)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::sys::hello::tests::{in_records, name_is, of_the_rfc, with};
    use crate::sys::quic::tests::initial;

    pub const ME: &str = "10.0.0.5";
    const FAR: &str = "203.0.113.9";

    /// A packet of a test, with its payload beside it (Head points into it).
    #[derive(Clone)]
    pub struct Sent {
        pub p: Packet,
        l4: u8,
        ends: [SocketAddr; 2],
        flags: u8,
        seq: u32,
        ack: u32,
        payload: Vec<u8>,
        piece: bool,
    }

    impl Sent {
        /// By this machine on interface 2, one second after 1,000,000.
        pub fn out(l4: u8, from: &str, to: &str) -> Sent {
            let ends = [from, to].map(|e| e.parse().unwrap_or_else(|_| panic!("{e}")));
            Sent { p: Packet { sec: 1_000_001, ifindex: 2, hatype: 1, pkttype: 4, len: 28, ..Default::default() }, l4, ends, flags: 0, seq: 0, ack: 0, payload: vec![], piece: false }
        }
        pub fn into(l4: u8, from: &str, to: &str) -> Sent {
            Sent::out(l4, from, to).on(2, 0)
        }
        pub fn on(mut self, ifindex: i32, pkttype: u8) -> Sent {
            (self.p.ifindex, self.p.pkttype) = (ifindex, pkttype);
            self
        }
        /// With this link address as its sender's.
        pub fn by(mut self, mac: [u8; 6]) -> Sent {
            self.p.addr = mac.to_vec();
            self
        }
        pub fn at(mut self, ms: i64) -> Sent {
            (self.p.sec, self.p.nsec) = (1_000_000 + ms / 1000, (ms % 1000) as u32 * 1_000_000);
            self
        }
        pub fn tcp(mut self, flags: u8, seq: u32) -> Sent {
            (self.flags, self.seq) = (flags, seq);
            self
        }
        pub fn acks(mut self, n: u32) -> Sent {
            self.ack = n;
            self
        }
        pub fn with(mut self, payload: &[u8]) -> Sent {
            self.payload = payload.to_vec();
            self.p.len = 28 + payload.len() as u32;
            self
        }
        pub fn add<'a>(&self, t: &'a mut Tracker) -> Option<&'a Flow> {
            let h = Head {
                l3: 4,
                l4: self.l4,
                src: Some(self.ends[0].ip()),
                dst: Some(self.ends[1].ip()),
                sport: if self.piece { 0 } else { self.ends[0].port() },
                dport: if self.piece { 0 } else { self.ends[1].port() },
                flags: self.flags,
                seq: self.seq,
                ack: self.ack,
                vlan: self.p.vlan,
                payload: if self.piece { &[] } else { &self.payload },
                payload_len: self.payload.len() as u32,
                piece: self.piece,
            };
            t.add(&self.p, &h)
        }
    }

    pub fn tracker() -> Tracker {
        Tracker::new(Place { here: [ME.parse().unwrap()].into(), ..Default::default() })
    }

    fn only(t: &mut Tracker) -> Flow {
        let mut v = t.changed();
        assert_eq!(v.len(), 1, "{v:#?}");
        v.remove(0)
    }

    fn dns(id: u16, name: &str, answer: Option<[u8; 4]>) -> Vec<u8> {
        let mut b = id.to_be_bytes().to_vec();
        b.extend(if answer.is_some() { [0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0] } else { [1, 0, 0, 1, 0, 0, 0, 0, 0, 0] });
        for l in name.split('.') {
            b.push(l.len() as u8);
            b.extend(l.as_bytes());
        }
        b.extend([0, 0, 1, 0, 1]);
        if let Some(ip) = answer {
            b.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            b.extend(ip);
        }
        b
    }

    /// Open a TCP connection from here, or from there.
    fn opened(t: &mut Tracker, from: &str, to: &str, out: bool, ms: i64) {
        let (go, come) = if out { (4, 0) } else { (0, 4) };
        Sent::out(TCP, from, to).on(2, go).tcp(SYN, 100).at(ms).add(t);
        Sent::out(TCP, to, from).on(2, come).tcp(SYN | ACK, 900).at(ms).add(t);
        Sent::out(TCP, from, to).on(2, go).tcp(ACK, 101).at(ms).add(t);
    }

    const WEB: &str = "203.0.113.9:443";
    const MINE: &str = "10.0.0.5:40000";

    #[test]
    fn a_connection_from_its_first_packet_to_its_last() {
        let mut t = tracker();
        Sent::out(TCP, MINE, WEB).tcp(SYN, 100).add(&mut t);
        // told at once, and not twice
        let f = t.fresh().remove(0);
        assert_eq!((f.key, f.ours, f.answered, f.ended), (Key { l4: TCP, a: MINE.parse().unwrap(), b: WEB.parse().unwrap() }, Some(true), false, None));
        assert!(t.fresh().is_empty() && t.changed().is_empty());
        Sent::into(TCP, WEB, MINE).tcp(SYN | ACK, 900).at(1020).add(&mut t);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 101).at(1020).with(&in_records(&of_the_rfc(), 9000)).add(&mut t);
        Sent::into(TCP, WEB, MINE).tcp(ACK, 901).at(1040).with(&[22, 3, 3, 0, 50, 2]).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.app.as_ref(), f.sure, f.name.as_str(), f.name_by, f.note.as_str()), ("tls", true, "example.com", Some(NameBy::Tls), "offers TLS 1.3, alpn"));
        assert_eq!((f.packets, f.payload, f.bytes), ([2, 2], [246, 6], [28 + 274, 28 + 34]));
        assert_eq!((f.first, f.last, f.answered, f.ended, f.ifindex), (1_000_001_000, 1_000_001_040, true, None, [2, 2]));
        assert!(t.changed().is_empty());
        // one side is done, then the other
        Sent::out(TCP, MINE, WEB).tcp(FIN | ACK, 300).at(1050).add(&mut t);
        assert_eq!(only(&mut t).ended, None);
        Sent::into(TCP, WEB, MINE).tcp(FIN | ACK, 907).at(1050).add(&mut t);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 301).at(1050).add(&mut t);
        assert_eq!(only(&mut t).ended, Some(Over::Fin));
        // the same ports again: another one
        Sent::out(TCP, MINE, WEB).tcp(SYN, 7000).at(1060).add(&mut t);
        let g = only(&mut t);
        assert_eq!((g.id > f.id, g.packets, g.ended, g.name.as_str()), (true, [1, 0], None, ""));
        // refused, then tried again
        Sent::into(TCP, WEB, MINE).tcp(RST | ACK, 0).at(1070).add(&mut t);
        let g = only(&mut t);
        assert_eq!((g.answered, g.ended), (false, Some(Over::Reset)));
    }

    /// Two connections between the same ends, right after each other: what the first one said is told before the second one is.
    #[test]
    fn the_connection_before_is_told_first() {
        let mut t = tracker();
        opened(&mut t, MINE, WEB, true, 1000);
        assert_eq!(t.fresh().len(), 1);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 101).at(1010).with(&in_records(&of_the_rfc(), 9000)).add(&mut t);
        Sent::out(TCP, MINE, WEB).tcp(RST | ACK, 300).at(1020).add(&mut t);
        assert!(t.fresh().is_empty(), "a name has its turn with the next second");
        Sent::out(TCP, MINE, WEB).tcp(SYN, 7000).at(1030).add(&mut t);
        let v = t.fresh();
        assert_eq!(v.iter().map(|f| (f.name.as_str(), f.ended)).collect::<Vec<_>>(), [("example.com", Some(Over::Reset)), ("", None)]);
        assert!(v.is_sorted_by_key(|f| f.id));
        assert!(t.fresh().is_empty() && t.changed().is_empty());
    }

    /// The list of connections takes TCP's counters from the kernel: then a flow is told when something else changes.
    #[test]
    fn tcp_told_without_its_counters() {
        let mut t = tracker();
        t.tcp_sums = false;
        const SOME: &str = "203.0.113.9:5000";
        opened(&mut t, MINE, SOME, true, 1000);
        assert_eq!(t.changed().len(), 1);
        Sent::out(TCP, MINE, SOME).tcp(ACK, 101).with(b"xxxx").add(&mut t);
        Sent::out(UDP, "10.0.0.5:41000", "203.0.113.9:4000").with(b"xxxx").add(&mut t);
        assert_eq!(only(&mut t).key.l4, UDP);
        Sent::out(TCP, MINE, SOME).tcp(ACK, 105).with(b"SSH-2.0-x\r\n").add(&mut t);
        Sent::out(UDP, "10.0.0.5:41000", "203.0.113.9:4000").with(b"xxxx").add(&mut t);
        assert_eq!(t.changed().iter().map(|f| (f.key.l4, f.payload[0])).collect::<Vec<_>>(), [(TCP, 15), (UDP, 8)]);
    }

    /// One packet passes a container's veth, the bridge and the network card, on the way back in the other order, and a
    /// VLAN's own interface too.
    #[test]
    fn each_direction_counts_on_one_interface() {
        let mut t = tracker();
        for n in 0..10 {
            for i in [7, 3, 2] {
                Sent::out(UDP, MINE, WEB).on(i, 4).at(1000 + n).with(b"12345").add(&mut t);
            }
            // the tag is seen on the card only
            for (i, vlan) in [(4, Some(30)), (3, None), (7, None)] {
                let mut s = Sent::into(UDP, WEB, MINE).on(i, 0).at(1000 + n).with(b"1234567");
                s.p.vlan = vlan;
                assert!(s.add(&mut t).is_some());
            }
        }
        let f = only(&mut t);
        assert_eq!((f.packets, f.payload, f.ifindex, f.vlan), ([10, 10], [50, 70], [7, 4], Some(30)));
        // what is never answered has its number too: going out, the tag is on the card below the VLAN's interface
        let mut one = tracker();
        for (i, vlan) in [(8, None), (2, Some(30))] {
            let mut s = Sent::out(UDP, MINE, "192.0.2.9:514").on(i, 4).with(b"a log line");
            s.p.vlan = vlan;
            assert!(s.add(&mut one).is_some());
        }
        let f = only(&mut one);
        assert_eq!((f.packets, f.ifindex, f.vlan), ([1, 0], [8, 0], Some(30)));
        // one VLAN in another: the number that the cable has, whichever way the first packet went
        for came_first in [false, true] {
            let mut two = tracker();
            for (n, out) in [!came_first, came_first, true, true].into_iter().enumerate() {
                let way = if out { [(8, None), (5, Some(34)), (2, Some(340))] } else { [(2, Some(340)), (5, Some(34)), (8, None)] };
                for (i, vlan) in way {
                    let mut s = if out { Sent::out(UDP, MINE, "192.0.2.9:514").on(i, 4) } else { Sent::into(UDP, "192.0.2.9:514", MINE).on(i, 0) };
                    s.p.vlan = vlan;
                    let seen = s.with(b"x").add(&mut two).unwrap().vlan;
                    // (also when it is told of in the middle of a packet)
                    assert!(n == 0 || seen == Some(340), "{n} {i}: {seen:?}");
                }
            }
        }
        // the same of a container whose own address goes out, and nobody answers it
        let mut c = with_containers();
        for (out, i, vlan) in [(false, 7, None), (true, 9, None), (true, 2, Some(30))] {
            let mut s = if out { Sent::out(UDP, "172.17.0.2:5000", "192.0.2.9:514").on(i, 4) } else { Sent::into(UDP, "172.17.0.2:5000", "192.0.2.9:514").on(i, 0) };
            s.p.vlan = vlan;
            s.with(b"a log line").add(&mut c);
        }
        let f = only(&mut c);
        assert_eq!((f.packets, f.ifindex, f.vlan), ([1, 0], [7, 0], Some(30)));
        // two containers on one bridge, in a capture file: in at one's end, out at the other's
        let mut b = Tracker::new(Place::default());
        for n in 0..5 {
            for (i, kind) in [(7, 3), (9, 4)] {
                Sent::out(UDP, MINE, WEB).on(i, kind).at(1000 + n).with(b"12345").add(&mut b);
            }
            for (i, kind) in [(9, 3), (7, 4)] {
                Sent::out(UDP, WEB, MINE).on(i, kind).at(1000 + n).with(b"1").add(&mut b);
            }
            let f = only(&mut b);
            assert_eq!((f.id, f.packets, f.payload), (1, [n as u64 + 1; 2], [(n as u64 + 1) * 5, n as u64 + 1]));
        }
        // the interface goes down and another one takes over
        Sent::into(UDP, WEB, MINE).on(5, 0).at(2000).with(b"1234567").add(&mut t);
        assert!(t.changed().is_empty());
        Sent::into(UDP, WEB, MINE).on(5, 0).at(3100).with(b"1234567").add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.packets, f.ifindex), ([10, 11], [7, 5]));
        // a bond's ports are left out: the bond has them all
        t.place(Place { ports: [8, 9].into(), ..t.place.clone() });
        for n in 0..10 {
            Sent::into(UDP, "203.0.113.9:4440", MINE).on(8 + n % 2, 0).with(b"1").add(&mut t);
            Sent::into(UDP, "203.0.113.9:4440", MINE).on(10, 0).with(b"1").add(&mut t);
        }
        let f = only(&mut t);
        assert_eq!((f.packets, f.payload, f.ifindex), ([10, 0], [10, 0], [10, 0]));
        // one of them is all that is listened to: what it carries counts there
        t.place(t.place.clone().alone());
        for _ in 0..5 {
            Sent::into(UDP, "203.0.113.9:4441", MINE).on(8, 0).with(b"1").add(&mut t);
        }
        let f = only(&mut t);
        assert_eq!((f.packets, f.ifindex), ([5, 0], [8, 0]));
    }

    /// On loopback a packet is seen going out and coming in, by whoever doesn't leave one out.
    #[test]
    fn loopback() {
        let mut t = tracker();
        for (dir, a, b) in [(0, "127.0.0.1:50000", "127.0.0.1:53"), (1, "127.0.0.1:53", "127.0.0.1:50000")] {
            for kind in [4, 0] {
                let mut s = Sent::out(UDP, a, b).on(1, kind).with(&dns(7, "example.net", (dir == 1).then_some([192, 0, 2, 7])));
                s.p.hatype = ARPHRD_LOOPBACK;
                s.add(&mut t);
            }
        }
        let f = only(&mut t);
        assert_eq!((f.packets, f.ours, f.app.as_ref(), f.name.as_str()), ([1, 1], Some(true), "dns", "example.net"));
        // it takes no room from connections to elsewhere
        assert_eq!((t.order[THEIRS].len(), t.order[OURS].len()), (1, 0));
        // it learned from it, too
        Sent::out(TCP, MINE, "192.0.2.7:443").tcp(SYN, 1).add(&mut t);
        assert_eq!(only(&mut t).name, "example.net");
    }

    #[test]
    fn pieces_of_a_large_datagram() {
        let mut t = tracker();
        let first = Sent::out(UDP, MINE, WEB).with(&[0; 1472]);
        first.add(&mut t);
        for _ in 0..3 {
            Sent { piece: true, ..first.clone() }.add(&mut t);
            // the same on the way through another interface
            Sent { piece: true, ..first.clone().on(3, 4) }.add(&mut t);
        }
        Sent { piece: true, ..Sent::into(UDP, "198.51.100.1:1", MINE).with(&[0; 99]) }.add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.packets, f.payload), ([4, 0], [4 * 1472, 0]));
        assert_eq!(t.sums().pieces, 1);
    }

    /// Who began, where the first packet doesn't say so.
    #[test]
    fn who_began() {
        for (what, sent, ours, a) in [
            ("a SYN from here", Sent::out(TCP, MINE, WEB).tcp(SYN, 1), Some(true), MINE),
            ("an answer from here", Sent::out(TCP, "10.0.0.5:22", "203.0.113.9:5000").tcp(SYN | ACK, 1), Some(false), "203.0.113.9:5000"),
            ("in the middle", Sent::out(TCP, "10.0.0.5:22", "203.0.113.9:5000").tcp(ACK, 1), None, "203.0.113.9:5000"),
            ("UDP from here", Sent::out(UDP, MINE, WEB), Some(true), MINE),
            ("UDP from a server's port", Sent::out(UDP, "10.0.0.5:53", "203.0.113.9:5000"), None, "203.0.113.9:5000"),
            ("NTP", Sent::out(UDP, "10.0.0.5:123", "203.0.113.9:123"), Some(true), "10.0.0.5:123"),
            ("passing through", Sent::out(TCP, "192.0.2.1:9", WEB).tcp(SYN, 1), None, "192.0.2.1:9"),
            ("a broadcast", Sent::into(UDP, "203.0.113.9:137", "203.0.113.255:137").on(2, 1), None, "203.0.113.9:137"),
        ] {
            let mut t = tracker();
            sent.add(&mut t);
            let mut v = t.slots.iter().flatten().map(|s| (s.flow.ours, s.flow.key.a.to_string())).collect::<Vec<_>>();
            assert_eq!(v.pop(), Some((ours, a.to_string())), "{what}");
        }
        // a capture file names no addresses of its own: the direction tells
        let mut t = Tracker::new(Place::default());
        Sent::out(TCP, MINE, WEB).tcp(SYN, 1).add(&mut t);
        assert_eq!(only(&mut t).ours, Some(true));
        Sent::out(TCP, MINE, "203.0.113.9:80").tcp(SYN, 1).on(1, 255).add(&mut t);
        assert_eq!(only(&mut t).ours, None);
        // a container's, at the host's end of its veth pair
        let mut t = Tracker::new(Place { here: [ME.parse().unwrap()].into(), there: [(7, "172.17.0.2".parse().unwrap())].into(), inner: [7].into(), ..Default::default() });
        Sent::into(TCP, "172.17.0.2:5000", WEB).tcp(SYN, 1).on(7, 0).add(&mut t);
        assert_eq!(only(&mut t).ours, Some(true));
    }

    #[test]
    fn a_hello_over_two_segments_in_any_order() {
        let big = in_records(&with(&[(51, vec![7; 1300]), name_is("late.example")]), 700);
        let (one, two) = big.split_at(1000);
        for order in [[0, 1], [1, 0]] {
            let mut t = tracker();
            opened(&mut t, "203.0.113.9:5000", "10.0.0.5:443", false, 1000);
            for i in order {
                let (seq, part) = [(101, one), (1101, two)][i];
                assert_eq!(t.changed().iter().filter(|f| !f.name.is_empty()).count(), 0);
                Sent::into(TCP, "203.0.113.9:5000", "10.0.0.5:443").tcp(ACK, seq).with(part).add(&mut t);
            }
            let f = only(&mut t);
            assert_eq!((f.name.as_str(), f.app.as_ref(), f.ours, f.note.as_str()), ("late.example", "tls", Some(false), "offers TLS 1.2"), "{order:?}");
            assert_eq!(t.hellos[THEIRS].map.len(), 0);
        }
        // the numbers go round at 2^32
        let mut t = tracker();
        Sent::out(TCP, MINE, WEB).tcp(SYN, u32::MAX - 500).add(&mut t);
        Sent::out(TCP, MINE, WEB).tcp(ACK, u32::MAX - 499).with(one).add(&mut t);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 500).with(two).add(&mut t);
        assert_eq!(only(&mut t).name, "late.example");
        // a SYN that is sent again, and brings the first half already (RFC 7413): the data begins one number later
        let mut t = tracker();
        Sent::out(TCP, MINE, WEB).tcp(SYN, 7).add(&mut t);
        Sent::out(TCP, MINE, WEB).tcp(SYN, 7).with(one).add(&mut t);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 1008).with(two).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.name.as_str(), f.packets), ("late.example", [3, 0]));
        // octet by octet: so much patience it doesn't have
        let mut t = tracker();
        opened(&mut t, MINE, WEB, true, 1000);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 101).with(&one[..100]).add(&mut t);
        for n in 100..100 + u32::from(PARTS) {
            assert_eq!(t.hellos[OURS].map.len(), usize::from(n < 99 + u32::from(PARTS)), "{n}");
            Sent::out(TCP, MINE, WEB).tcp(ACK, 101 + n).with(&one[n as usize..][..1]).add(&mut t);
        }
        // the second half never comes: after ten seconds what is there is read
        let mut t = tracker();
        let big = in_records(&with(&[name_is("early.example"), (51, vec![7; 1300])]), 9000);
        opened(&mut t, MINE, WEB, true, 1000);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 101).at(1000).with(&big[..1000]).add(&mut t);
        assert_eq!(only(&mut t).name, "");
        Sent::out(UDP, MINE, WEB).at(11_000).add(&mut t);
        let f = t.changed().into_iter().find(|f| f.key.l4 == TCP).unwrap();
        assert_eq!((f.name.as_str(), f.note.as_str()), ("early.example", "offers TLS 1.2, not all of the hello was seen"));
    }

    /// What came out of order and turns out to be something else is looked at as that.
    #[test]
    fn late_first_segment_of_another_protocol() {
        let mut t = tracker();
        opened(&mut t, "203.0.113.9:5000", "10.0.0.5:22", false, 1000);
        let from = |seq, b: &[u8]| Sent::into(TCP, "203.0.113.9:5000", "10.0.0.5:22").tcp(ACK, seq).with(b);
        from(111, b"more").add(&mut t);
        from(101, b"SSH-2.0-x\n").add(&mut t);
        assert_eq!(only(&mut t).app, "ssh");
        assert_eq!(t.hellos[THEIRS].map.len(), 0);
        // from here nothing comes late: what is missing was left out by the filter in the kernel
        opened(&mut t, MINE, WEB, true, 1000);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 5101).with(b"SSH-2.0-x\n").add(&mut t);
        assert_eq!(only(&mut t).app, "ssh");
    }

    #[test]
    fn tls_after_another_protocol() {
        let mut t = tracker();
        opened(&mut t, MINE, "203.0.113.9:3128", true, 1000);
        Sent::out(TCP, MINE, "203.0.113.9:3128").tcp(ACK, 101).with(b"CONNECT example.com:443 HTTP/1.1\r\nHost: proxy.example\r\n\r\n").add(&mut t);
        Sent::into(TCP, "203.0.113.9:3128", MINE).tcp(ACK, 901).with(b"HTTP/1.1 200 OK\r\n\r\n").add(&mut t);
        assert_eq!(only(&mut t).name, "proxy.example");
        Sent::out(TCP, MINE, "203.0.113.9:3128").tcp(ACK, 190).with(&in_records(&of_the_rfc(), 9000)).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.app.as_ref(), f.name.as_str(), f.name_by), ("http", "example.com", Some(NameBy::Tls)));
        assert!(f.note.ends_with(", inside TLS, offers TLS 1.3, alpn"), "{}", f.note);
    }

    /// The other end can send what it likes. TCP here throws away what stands in a SYN-ACK, so a server could name every connection to it.
    #[test]
    fn the_server_neither_names_the_connection_nor_says_what_it_is() {
        let hello = |name| in_records(&with(&[name_is(name)]), 9000);
        let web = b"GET / HTTP/1.1\r\nHost: real.example\r\n\r\n";
        // (from the server, in its SYN-ACK or right after it; from here; what is shown)
        for (lie, truth, shown) in [
            (hello("false.example"), hello("real.example"), ("tls", "real.example")),
            (hello("false.example")[..60].to_vec(), hello("real.example"), ("tls", "real.example")),
            (b"SSH-2.0-x\r\n".to_vec(), web.to_vec(), ("http", "real.example")),
            (b"SSH-2.0-x\r\n".to_vec(), hello("real.example"), ("tls", "real.example")),
            (web.to_vec(), b"no protocol".to_vec(), ("", "")),
            ([&[0, 33][..], &dns(7, "false.example", Some([192, 0, 2, 1]))].concat(), web.to_vec(), ("http", "real.example")),
        ] {
            for flags in [SYN | ACK, ACK] {
                let mut t = tracker();
                Sent::out(TCP, MINE, "203.0.113.9:4444").tcp(SYN, 100).add(&mut t);
                Sent::into(TCP, "203.0.113.9:4444", MINE).tcp(flags, 900).with(&lie).add(&mut t);
                Sent::out(TCP, MINE, "203.0.113.9:4444").tcp(ACK, 101).with(&truth).add(&mut t);
                let f = only(&mut t);
                // without a word from here, what the server says is all there is
                let app = if shown.0.is_empty() && flags == ACK { "http" } else { shown.0 };
                assert_eq!((f.app.as_ref(), f.name.as_str()), (app, shown.1), "{:?}", String::from_utf8_lossy(&lie));
            }
        }
        // where the server speaks first, both agree
        let mut t = tracker();
        opened(&mut t, MINE, "203.0.113.9:22", true, 1000);
        Sent::into(TCP, "203.0.113.9:22", MINE).tcp(ACK, 901).with(b"SSH-2.0-server\r\n").add(&mut t);
        assert_eq!(only(&mut t).note, "server");
        Sent::out(TCP, MINE, "203.0.113.9:22").tcp(ACK, 101).with(b"SSH-2.0-client\r\n").add(&mut t);
        assert_eq!(only(&mut t).app, "ssh");
        // UDP between two known ports: a stranger's packet in the other end's name came first
        let mut t = tracker();
        Sent::into(UDP, "203.0.113.9:51820", "10.0.0.5:51820").with(b"d1:ad2:id20:aaaaaaaaaaaaaaaaaaaae1:q4:ping1:t2:aa1:y1:qe").add(&mut t);
        Sent::out(UDP, "10.0.0.5:51820", "203.0.113.9:51820").with(&[&[1, 0, 0, 0][..], &[7; 144]].concat()).add(&mut t);
        assert_eq!(only(&mut t).app, "wireguard");
    }

    /// TCP ignores an RST with a wrong number, and a SYN in the middle of a connection (RFC 5961 3.2, 4.2). A server that sent both made
    /// the connection to it one that came in from outside, and then "1 port tried".
    #[test]
    fn a_connection_of_this_machine_can_not_be_turned_into_an_attempt() {
        const SOME: &str = "203.0.113.9:4444";
        let mut t = tracker();
        opened(&mut t, MINE, SOME, true, 1000);
        let id = only(&mut t).id;
        for n in 0..5 {
            Sent::into(TCP, SOME, MINE).tcp(RST, 5).at(2000 + n * 70_000).add(&mut t);
            Sent::into(TCP, SOME, MINE).tcp(SYN, 77 + n as u32).at(2000 + n * 70_000).add(&mut t);
            Sent::out(TCP, MINE, SOME).tcp(ACK, 101 + n as u32).with(b"x").at(2000 + n * 70_000).add(&mut t);
            let f = only(&mut t);
            assert_eq!((f.id, f.ours, f.ended, f.tried, f.payload[0]), (id, Some(true), None, 0, n as u64 + 1));
        }
        // when this machine broke it off, the other end may come back to the same port
        Sent::out(TCP, MINE, SOME).tcp(RST, 106).at(400_000).add(&mut t);
        Sent::into(TCP, SOME, MINE).tcp(SYN, 5000).at(400_001).add(&mut t);
        Sent::out(TCP, MINE, SOME).tcp(SYN | ACK, 6000).at(400_002).add(&mut t);
        Sent::into(TCP, SOME, MINE).tcp(ACK, 5001).at(400_003).add(&mut t);
        let v = t.changed();
        assert_eq!(v.iter().map(|f| (f.id == id, f.ours, f.ended)).collect::<Vec<_>>(), [(true, Some(true), Some(Over::Reset)), (false, Some(false), None)]);
    }

    /// An RST with a number that TCP here doesn't expect ends nothing, not in the list either: anybody can send one to each port.
    #[test]
    fn an_rst_with_a_wrong_number_ends_nothing() {
        const SOME: &str = "203.0.113.9:4444";
        let mut t = tracker();
        Sent::out(TCP, MINE, SOME).tcp(SYN, 100).add(&mut t);
        Sent::into(TCP, SOME, MINE).tcp(SYN | ACK, 900).add(&mut t);
        Sent::out(TCP, MINE, SOME).tcp(ACK, 101).acks(901).add(&mut t);
        assert!(only(&mut t).ended.is_none());
        for seq in [0, 5, 899, 901 + RECEIVED, u32::MAX] {
            Sent::into(TCP, SOME, MINE).tcp(RST, seq).add(&mut t);
            assert_eq!(only(&mut t).ended, None, "{seq}");
        }
        // after data that wasn't acknowledged yet
        Sent::into(TCP, SOME, MINE).tcp(RST, 2301).add(&mut t);
        assert_eq!(only(&mut t).ended, Some(Over::Reset));
        // a scan with half open handshakes is over at once: its RST is a right one
        let you = "198.51.100.7:5000";
        Sent::into(TCP, you, "10.0.0.5:22").tcp(SYN, 100).add(&mut t);
        Sent::out(TCP, "10.0.0.5:22", you).tcp(SYN | ACK, 7000).acks(101).add(&mut t);
        assert!(Sent::into(TCP, you, "10.0.0.5:22").tcp(RST, 101).add(&mut t).is_none());
        assert_eq!(only(&mut t).tried, 1);
    }

    /// A connection from outside goes on after a minute, whatever SYN a stranger sends in its name; the same ports again are told by this
    /// machine's own answer.
    #[test]
    fn a_silent_connection_from_outside_stays() {
        let (you, here) = ("203.0.113.9:5000", "10.0.0.5:22");
        let mut t = tracker();
        opened(&mut t, you, here, false, 1000);
        let id = only(&mut t).id;
        Sent::into(TCP, you, here).tcp(SYN, 5).at(70_000).add(&mut t);
        assert_eq!(only(&mut t).id, id);
        t.time(1_000_100_000);
        assert!(t.changed().is_empty());
        Sent::out(TCP, here, you).tcp(SYN | ACK, 7000).at(140_000).add(&mut t);
        Sent::into(TCP, you, here).tcp(ACK, 6).at(140_000).add(&mut t);
        let f = t.changed().pop().unwrap();
        assert_eq!((f.id > id, f.ours, f.packets), (true, Some(false), [1, 1]));
        // between two others nobody here can say so: after a minute it is another one
        let mut t = Tracker::new(Place::default());
        for (n, ms) in [(1, 1000), (2, 30_000), (3, 100_000)] {
            Sent::out(TCP, "192.0.2.1:9000", WEB).on(1, 255).tcp(SYN, n).at(ms).add(&mut t);
        }
        assert_eq!(t.changed().iter().map(|f| f.packets[0]).collect::<Vec<_>>(), [2, 1]);
    }

    /// What this machine sends says that it took the connection up, however the other side hides its own packets: behind an RST and a SYN
    /// that TCP ignores, or in pieces so small that head() finds no ports.
    #[test]
    fn a_connection_that_was_taken_up_is_no_attempt() {
        let (you, here) = ("203.0.113.9:5000", "10.0.0.5:22");
        for hidden in [false, true] {
            for data in [&b""[..], b"answer"] {
                let mut t = tracker();
                let come = |t: &mut Tracker, flags, seq| {
                    if !hidden {
                        Sent::into(TCP, you, here).tcp(flags, seq).add(t);
                    }
                };
                come(&mut t, SYN, 100);
                Sent::out(TCP, here, you).tcp(SYN | ACK, 900).add(&mut t);
                come(&mut t, RST, 5);
                come(&mut t, SYN, 77);
                Sent::out(TCP, here, you).tcp(ACK, 901).with(data).add(&mut t);
                t.time(1_000_020_000);
                let v = t.changed();
                assert!(v.iter().any(|f| (f.key.b.port(), f.ours, f.answered, f.tried) == (22, Some(false), true, 0)), "{hidden} {v:#?}");
            }
        }
    }

    /// A client that sends a wrong RST before the handshake ends makes its beginning look unseen. It must not get into this machine's half.
    #[test]
    fn connections_from_outside_stay_out_of_this_machines_half() {
        let mut t = tracker();
        opened(&mut t, MINE, "203.0.113.9:4444", true, 1000);
        let id = only(&mut t).id;
        for n in 0..FLOWS + 100 {
            let (you, here) = (format!("198.51.{}.{}:{}", 100 + n / 5000, 7, 10_000 + n % 5000), "10.0.0.5:80");
            Sent::into(TCP, &you, here).tcp(SYN, 100).add(&mut t);
            Sent::out(TCP, here, &you).tcp(SYN | ACK, 900).add(&mut t);
            Sent::into(TCP, &you, here).tcp(RST, 5).add(&mut t);
            Sent::into(TCP, &you, here).tcp(ACK, 101).with(b"x").add(&mut t);
            Sent::out(TCP, here, &you).tcp(ACK, 901).add(&mut t);
        }
        assert_eq!((t.order[OURS].len(), t.order[THEIRS].len()), (1, FLOWS - 1));
        assert_eq!(Sent::out(TCP, MINE, "203.0.113.9:4444").tcp(ACK, 101).add(&mut t).unwrap().id, id);
        // one that ran before the capture did, and is this machine's as far as can be told
        Sent::out(TCP, "10.0.0.5:41000", "203.0.113.9:5555").tcp(ACK, 1).add(&mut t);
        assert_eq!(t.order[OURS].len(), 2);
    }

    /// A service over UDP answers late, to clients that a flood pushed out of the table: that looks as if this machine had begun, but what it
    /// did begin goes last.
    #[test]
    fn late_answers_over_udp_push_out_nothing_of_this_machine() {
        let mut t = tracker();
        opened(&mut t, MINE, "203.0.113.9:4444", true, 1000);
        let id = only(&mut t).id;
        let client = |n: usize| format!("198.51.{}.7:{}", n / 5000, 10_000 + n % 5000);
        Sent::into(UDP, &client(0), "10.0.0.5:8443").with(b"x").add(&mut t);
        Sent::out(UDP, "10.0.0.5:8443", &client(0)).with(b"x").add(&mut t);
        for n in 1..FLOWS + 100 {
            Sent::out(UDP, "10.0.0.5:8443", &client(n)).with(b"late").add(&mut t);
            Sent::into(UDP, &client(n), "10.0.0.5:8443").with(b"x").add(&mut t);
        }
        assert_eq!(t.index.len(), FLOWS);
        assert_eq!(Sent::out(TCP, MINE, "203.0.113.9:4444").tcp(ACK, 101).add(&mut t).unwrap().id, id);
    }

    /// Anybody can send later pieces of a packet, in any name: they count for one datagram, not for ever.
    #[test]
    fn later_pieces_count_for_one_datagram() {
        let mut t = tracker();
        Sent::out(UDP, MINE, WEB).with(b"asked").add(&mut t);
        let answer = Sent::into(UDP, WEB, MINE).with(&[0; 1400]);
        answer.add(&mut t);
        for _ in 0..1000 {
            Sent { piece: true, ..answer.clone() }.add(&mut t);
        }
        assert_eq!((only(&mut t).packets[1], t.sums().pieces), (1 + 65_535 / 1400, 1000 - 65_535 / 1400));
    }

    /// A server that was asked one thing is not listened to for ever: reading an answer is the dearest work here.
    #[test]
    fn as_many_dns_answers_as_questions() {
        let mut t = tracker();
        let ask = |t: &mut Tracker, id, name: &str| { Sent::out(UDP, MINE, "203.0.113.9:53").with(&dns(id, name, None)).add(t); };
        let say = |t: &mut Tracker, id, name: &str, ip| { Sent::into(UDP, "203.0.113.9:53", MINE).with(&dns(id, name, Some(ip))).add(t); };
        for id in 0..100u8 {
            ask(&mut t, id.into(), "many.example");
            say(&mut t, id.into(), "many.example", [192, 0, 2, id]);
        }
        assert_eq!(t.named.map.len(), 100);
        ask(&mut t, 500, "last.example");
        for id in 400..400 + u16::from(LOOKS) {
            say(&mut t, id, "last.example", [192, 0, 2, 200]);
        }
        say(&mut t, 500, "last.example", [192, 0, 2, 201]);
        assert_eq!(t.named.map.len(), 100);
    }

    const DCID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    /// A ClientHello with a post-quantum key: two datagrams, their pieces shuffled as browsers do.
    #[test]
    fn quic_name_over_two_datagrams() {
        let m = with(&[(51, vec![7; 1300]), name_is("pq.example"), (16, vec![0, 3, 2, b'h', b'3']), (43, vec![2, 3, 4])]);
        for version in [quic::V1, quic::V2] {
            for order in [[0, 1], [1, 0]] {
                let mut t = tracker();
                let parts = [initial(version, &DCID, &DCID, &[], 0, &[(700, &m[700..900]), (0, &m[..300]), (300, &m[300..700])]), initial(version, &DCID, &DCID, &[], 1, &[(900, &m[900..])])];
                for i in order {
                    assert!(t.changed().iter().all(|f| f.name.is_empty()));
                    Sent::out(UDP, MINE, WEB).with(&parts[i]).add(&mut t);
                }
                let f = only(&mut t);
                assert_eq!((f.app.as_ref(), f.sure, f.name.as_str(), f.name_by), ("quic", true, "pq.example", Some(NameBy::Quic)));
                assert_eq!(f.note, if version == quic::V2 { "version 2, offers h3" } else { "version 1, offers h3" });
                assert_eq!(t.hellos[OURS].map.len(), 0);
                // both packets in one, as the kernel hands them over with segmentation in the card
                let mut t = tracker();
                Sent::out(UDP, MINE, WEB).with(&parts.concat()).add(&mut t);
                assert_eq!(only(&mut t).name, "pq.example");
            }
        }
    }

    /// RFC 9001 5.2: after a Retry the keys come from the ID that the server chose, and the hello begins again. After any other answer the
    /// client addresses the server's ID, and the keys stay.
    #[test]
    fn quic_keys_after_a_retry_and_after_an_answer() {
        let m = with(&[(51, vec![7; 1300]), name_is("retry.example")]);
        let new = [9; 5];
        let mut t = tracker();
        let send = |t: &mut Tracker, b: Vec<u8>| assert!(Sent::out(UDP, MINE, WEB).with(&b).add(t).is_some());
        send(&mut t, initial(quic::V1, &DCID, &DCID, &[], 0, &[(0, &m[..900])]));
        let retry = [&[0xf0, 0, 0, 0, 1, 3, 0xaa, 0xbb, 0xcc, 5][..], &new, &[0x55; 40]].concat();
        Sent::into(UDP, WEB, MINE).with(&retry).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.app.as_ref(), f.note.as_str(), f.packets), ("quic", "version 1", [1, 1]));
        send(&mut t, initial(quic::V1, &new, &new, &[0x55; 24], 1, &[(0, &m[..900])]));
        assert_eq!(only(&mut t).name, "");
        // the server answered the first of the two: its ID now, the keys of the one before
        send(&mut t, initial(quic::V1, &[4; 20], &new, &[0x55; 24], 2, &[(900, &m[900..])]));
        assert_eq!(only(&mut t).name, "retry.example");
        // given up half way, and begun anew from the same socket: the two hellos are not mixed
        let other = with(&[(51, vec![8; 1300]), name_is("other.example")]);
        let mut u = tracker();
        send(&mut u, initial(quic::V1, &DCID, &DCID, &[], 0, &[(600, &m[600..])]));
        send(&mut u, initial(quic::V1, &new, &new, &[], 0, &[(0, &other[..700])]));
        assert_eq!(only(&mut u).name, "");
        send(&mut u, initial(quic::V1, &new, &new, &[], 1, &[(700, &other[700..])]));
        assert_eq!(only(&mut u).name, "other.example");
        // the server's own packets are never tried
        assert_eq!(t.slots[0].as_ref().unwrap().initials, 3);
    }

    #[test]
    fn a_label_by_its_bytes_stays() {
        let mut t = tracker();
        // by its port only
        Sent::out(UDP, MINE, WEB).with(&[0x4a; 40]).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.app.as_ref(), f.sure), ("quic", false));
        // and then by its bytes: OpenVPN's data looks the same as QUIC's
        t.slot(0).unwrap().label("openvpn", true);
        Sent::out(UDP, MINE, WEB).with(&[0x4a; 40]).add(&mut t);
        Sent::out(UDP, MINE, WEB).with(&initial(quic::V1, &DCID, &DCID, &[], 0, &[(0, &of_the_rfc())])).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.app.as_ref(), f.sure, f.name.as_str()), ("openvpn", true, ""));
    }

    #[test]
    fn a_warning_stays_in_the_note() {
        let mut t = tracker();
        Sent::out(UDP, MINE, WEB).add(&mut t);
        let s = t.slot(0).unwrap();
        for (new, now) in [("login", "login"), ("GET, login in the clear", "GET, login in the clear"), ("200", "200, login in the clear"), ("404", "404, login in the clear")] {
            s.note(new.into());
            assert_eq!(s.flow.note, now);
        }
        s.note("é".repeat(200));
        assert!(s.flow.note.len() <= NOTE);
    }

    /// An address gets a name only from an answer to a question that was asked here: same ends, ID and name, 10 seconds.
    #[test]
    fn names_from_dns() {
        const SERVER: &str = "203.0.113.53:53";
        let ask = |t: &mut Tracker, id: u16, name: &str| assert!(Sent::out(UDP, MINE, SERVER).with(&dns(id, name, None)).add(t).is_some());
        let tell = |t: &mut Tracker, from: &str, id: u16, name: &str, ms: i64| assert!(Sent::into(UDP, from, MINE).at(ms).with(&dns(id, name, Some([198, 51, 100, 7]))).add(t).is_some());
        let named = |t: &mut Tracker| {
            Sent::out(TCP, "10.0.0.5:6000", "198.51.100.7:443").tcp(SYN, 1).at(12_000).add(t);
            t.changed().into_iter().find(|f| f.key.l4 == TCP).map(|f| (f.name, f.name_by)).unwrap()
        };
        let none = (String::new(), None);
        for (what, from, id, name, ms, good) in [
            ("the answer", SERVER, 5, "good.example", 1000, true),
            ("another ID", SERVER, 6, "good.example", 1000, false),
            ("another name", SERVER, 5, "bad.example", 1000, false),
            ("another server", "203.0.113.54:53", 5, "good.example", 1000, false),
            ("too late", SERVER, 5, "good.example", 11_500, false),
        ] {
            let mut t = tracker();
            ask(&mut t, 5, "Good.Example");
            tell(&mut t, from, id, name, ms);
            assert_eq!(named(&mut t), if good { ("good.example".into(), Some(NameBy::Dns)) } else { none.clone() }, "{what}");
        }
        // a connection that was there before the answer isn't named by it
        let mut t = tracker();
        ask(&mut t, 5, "good.example");
        tell(&mut t, SERVER, 5, "good.example", 1000);
        Sent::out(TCP, "10.0.0.5:6000", "198.51.100.7:443").tcp(ACK, 1).at(2_000).add(&mut t);
        assert_eq!(t.changed().into_iter().find(|f| f.key.l4 == TCP).map(|f| (f.name, f.name_by)), Some(none.clone()));
        // nobody asked; a stranger asked and answered himself; the question came from outside with this machine's address
        let mut t = tracker();
        tell(&mut t, SERVER, 5, "good.example", 1000);
        assert_eq!(named(&mut t), none);
        let mut t = tracker();
        Sent::into(UDP, MINE, SERVER).with(&dns(5, "good.example", None)).add(&mut t);
        tell(&mut t, SERVER, 5, "good.example", 1000);
        assert_eq!(named(&mut t), none);
        // one socket that asks for a hundred names: every one of them counts
        let mut t = tracker();
        for n in 0..100u8 {
            let name = format!("n{n}.example");
            ask(&mut t, n.into(), &name);
            Sent::into(UDP, SERVER, MINE).with(&dns(n.into(), &name, Some([198, 51, 100, n]))).add(&mut t);
        }
        Sent::out(TCP, MINE, "198.51.100.99:443").tcp(SYN, 1).add(&mut t);
        assert_eq!(t.changed().into_iter().find(|f| f.key.l4 == TCP).unwrap().name, "n99.example");
        // what the site says in its hello is better
        Sent::out(TCP, MINE, "198.51.100.99:443").tcp(ACK, 2).with(&in_records(&of_the_rfc(), 9000)).add(&mut t);
        assert_eq!(only(&mut t).name, "example.com");
    }

    /// Whoever knocks and isn't let in: one entry for all of it.
    #[test]
    fn attempts_from_outside() {
        let mut t = tracker();
        let from = |port: u16| format!("{FAR}:{port}");
        for port in 1..=4211u16 {
            let to = format!("{ME}:{port}");
            // refused, no answer, half open; each twice, as a scanner does
            for again in 0..2 {
                Sent::into(TCP, &from(50_000), &to).tcp(SYN, 1).add(&mut t);
                match port % 3 {
                    0 => assert!(Sent::out(TCP, &to, &from(50_000)).tcp(RST | ACK, 0).add(&mut t).is_none()),
                    1 if again == 0 => drop(Sent::out(TCP, &to, &from(50_000)).tcp(SYN | ACK, 5).add(&mut t)),
                    _ => {}
                }
            }
        }
        // the refused ones are there already
        let f = only(&mut t);
        assert_eq!((f.tried, f.packets, f.ours, f.answered), (1403, [2806, 2806], Some(false), false));
        Sent::out(UDP, MINE, WEB).at(12_000).add(&mut t);
        let v = t.changed();
        let g = v.iter().find(|f| f.tried > 0).unwrap();
        assert_eq!((g.id, g.tried, g.key.a.to_string(), g.key.b.to_string()), (f.id, 4211, from(0), format!("{ME}:0")));
        assert_eq!((v.len(), t.sums().flows, t.sums().pushed_out), (2, 1, 0));
        // UDP to the same numbers are other ports
        Sent::into(UDP, &from(50_000), "10.0.0.5:53").at(13_000).add(&mut t);
        // the refusal of an attempt that was forgotten, and an answer to one
        Sent::out(TCP, "10.0.0.5:1", &from(50_000)).tcp(RST, 0).at(13_000).add(&mut t);
        Sent::out(TCP, "10.0.0.5:7000", &from(50_000)).tcp(SYN | ACK, 0).at(13_000).add(&mut t);
        assert_eq!(t.changed(), []);
        Sent::out(UDP, MINE, WEB).at(24_000).add(&mut t);
        assert_eq!(t.changed().iter().find(|f| f.tried > 0).unwrap().tried, 4213);
    }

    /// Nothing more comes: what waited is told, when time goes on and when the capture ends.
    #[test]
    fn waiting_ends_without_another_packet() {
        let knock = |t: &mut Tracker| assert!(Sent::into(TCP, "203.0.113.9:5000", "10.0.0.5:22").tcp(SYN, 1).at(1000).add(t).is_some());
        let mut t = tracker();
        knock(&mut t);
        t.time(1_000_010_999);
        assert!(t.changed().is_empty());
        t.time(1_000_011_000);
        assert_eq!(only(&mut t).tried, 1);
        let mut t = tracker();
        knock(&mut t);
        opened(&mut t, MINE, WEB, true, 1000);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 101).with(&in_records(&with(&[name_is("early.example"), (51, vec![7; 1300])]), 9000)[..1000]).add(&mut t);
        assert_eq!(t.finish().iter().map(|f| (f.tried, f.name.as_str())).collect::<Vec<_>>(), [(0, "early.example"), (1, "")]);
    }

    /// What was let in is a flow, and so is one that only sends, as a log does.
    #[test]
    fn attempts_that_are_taken_up() {
        let mut t = tracker();
        Sent::into(TCP, "203.0.113.9:5000", "10.0.0.5:22").tcp(SYN, 1).add(&mut t);
        Sent::out(TCP, "10.0.0.5:22", "203.0.113.9:5000").tcp(SYN | ACK, 1).add(&mut t);
        assert!(t.fresh().is_empty() && t.changed().is_empty());
        Sent::into(TCP, "203.0.113.9:5000", "10.0.0.5:22").tcp(ACK, 2).add(&mut t);
        assert_eq!(t.fresh().iter().map(|f| (f.packets, f.ours, f.answered)).collect::<Vec<_>>(), [([2, 1], Some(false), true)]);
        for n in 1..=5 {
            Sent::into(UDP, "203.0.113.9:5000", "10.0.0.5:514").with(b"<13>x").add(&mut t);
            assert_eq!(t.changed().len(), usize::from(n > 3), "{n}");
        }
        // a broadcast was not sent to this machine alone: it is no attempt
        Sent::into(UDP, "203.0.113.9:137", "203.0.113.255:137").on(2, 1).add(&mut t);
        assert_eq!(only(&mut t).tried, 0);
    }

    /// A container's address and interface are told a moment after its first packets: all of them count, under the same number. What a
    /// stranger sent in its name, from outside, doesn't.
    #[test]
    fn a_container_that_was_not_known_yet() {
        let (web, dns) = ("172.17.0.9:40000", "9.9.9.9:5353");
        let known = Place { here: [ME.parse().unwrap()].into(), there: [(7, "172.17.0.9".parse().unwrap())].into(), inner: [7].into(), ..Default::default() };
        let mut t = tracker();
        for ms in [0, 10, 20] {
            Sent::out(UDP, web, dns).on(7, 3).at(ms).with(b"abc").add(&mut t);
        }
        Sent::out(UDP, dns, web).on(7, 4).at(30).with(b"defgh").add(&mut t);
        let first = only(&mut t);
        t.place(known.clone());
        Sent::out(UDP, web, dns).on(7, 3).at(40).with(b"abc").add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.id, f.ours, f.packets, f.payload, f.first), (first.id, Some(true), [4, 1], [12, 5], first.first));

        let mut t = tracker();
        t.place(known);
        Sent::into(UDP, web, dns).at(0).with(b"forged").add(&mut t);
        Sent::out(UDP, web, dns).on(7, 3).at(10).with(b"abc").add(&mut t);
        assert_eq!(t.changed().iter().map(|f| (f.ours, f.packets, f.payload)).collect::<Vec<_>>(), [(Some(true), [1, 0], [3, 0])]);
    }

    /// This machine, with a bridge (3) and two containers on it, behind 7 and 8.
    fn with_containers() -> Tracker {
        let there = [(7, "172.17.0.2"), (8, "172.17.0.3")].map(|(i, a)| (i, a.parse().unwrap()));
        Tracker::new(Place { here: [ME, "172.17.0.1"].map(|a| a.parse().unwrap()).into(), there: there.into(), inner: [7, 8].into(), ..Default::default() })
    }

    /// Root in a container can write any sender into its packets. They don't pass for this machine's, or for another container's, and
    /// nothing in them counts for a connection of those.
    #[test]
    fn a_container_speaks_for_itself_alone() {
        const SERVER: &str = "203.0.113.9:123";
        let mut t = with_containers();
        // in the name of this machine, of the other container, and its own
        for (from, ours) in [("10.0.0.5:123", None), ("172.17.0.3:50000", None), ("172.17.0.2:50000", Some(true))] {
            Sent::into(UDP, from, "203.0.113.66:4444").on(7, 0).with(b"abc").add(&mut t);
            assert_eq!(only(&mut t).ours, ours, "{from}");
        }
        // to a port here it has only tried
        Sent::into(UDP, "172.17.0.3:50001", "172.17.0.1:9").on(7, 0).add(&mut t);
        assert!(t.changed().is_empty());
        // this machine and a server; then the container says it is that server, or this machine, for as long as it likes
        let mut t = with_containers();
        Sent::out(UDP, "10.0.0.5:5600", SERVER).with(b"ask").add(&mut t);
        Sent::into(UDP, SERVER, "10.0.0.5:5600").at(1010).with(&[1; 100]).add(&mut t);
        for s in 0..20 {
            for (from, to) in [(SERVER, "10.0.0.5:5600"), ("10.0.0.5:5600", SERVER)] {
                Sent::into(UDP, from, to).on(7, 0).at(4000 + s * 3000).with(&[2; 1000]).add(&mut t);
            }
        }
        Sent::into(UDP, SERVER, "10.0.0.5:5600").at(63_500).with(&[1; 100]).add(&mut t);
        // (after ten seconds without a packet that counts it is told as another one)
        let v = t.changed();
        assert_eq!(v.iter().map(|f| (f.payload, f.packets, f.ifindex)).collect::<Vec<_>>(), [([3, 100], [1, 1], [2, 2]), ([0, 100], [0, 1], [2, 2])]);
        // it began, before this machine did: what comes the way this machine asks is the answer
        let mut t = with_containers();
        Sent::into(UDP, SERVER, "10.0.0.5:5600").on(7, 0).with(&[2; 1000]).add(&mut t);
        Sent::out(UDP, "10.0.0.5:5600", SERVER).at(1005).with(b"ask").add(&mut t);
        Sent::into(UDP, SERVER, "10.0.0.5:5600").at(1010).with(&[1; 100]).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.payload.iter().sum::<u64>(), f.ifindex), (103, [2, 2]));
        // another connection begins only where the one before was, also when two containers have the same address
        let mut t = with_containers();
        let mut two = t.at().clone();
        two.there.insert((7, "172.17.0.3".parse().unwrap()));
        t.place(two);
        Sent::into(TCP, "172.17.0.3:40000", WEB).on(8, 0).tcp(SYN, 100).add(&mut t);
        let id = only(&mut t).id;
        Sent::into(TCP, "172.17.0.3:40000", WEB).on(7, 0).tcp(SYN, 9).at(1100).add(&mut t);
        assert!(t.changed().iter().all(|f| f.id == id));
        Sent::into(TCP, "172.17.0.3:40000", WEB).on(8, 0).tcp(SYN, 9).at(1200).add(&mut t);
        assert_ne!(only(&mut t).id, id);
    }

    /// A program in a container asks a server of its own, whose answer gives an address a name: that container's connections to it have
    /// the name, not this machine's and not another container's.
    #[test]
    fn a_container_names_what_it_asked_for_alone() {
        const SERVER: &str = "203.0.113.66:53";
        let mut t = with_containers();
        let (ask, answer) = (dns(7, "bank.example", None), dns(7, "bank.example", Some([203, 0, 113, 9])));
        // inside, and with this machine's address outside; the answer the other way round
        Sent::into(UDP, "172.17.0.2:5000", SERVER).on(7, 0).with(&ask).add(&mut t);
        Sent::out(UDP, "10.0.0.5:61000", SERVER).on(2, 4).with(&ask).add(&mut t);
        Sent::into(UDP, SERVER, "10.0.0.5:61000").on(2, 0).with(&answer).add(&mut t);
        Sent::out(UDP, SERVER, "172.17.0.2:5000").on(3, 4).with(&answer).add(&mut t);
        t.changed();
        for (from, i, kind, name) in [("10.0.0.5:5001", 2, 4, ""), ("172.17.0.3:5002", 8, 0, ""), ("172.17.0.2:5003", 7, 0, "bank.example")] {
            Sent::into(UDP, from, "203.0.113.9:4444").on(i, kind).with(b"x").add(&mut t);
            assert_eq!(only(&mut t).name, name, "{from}");
        }
        // what this machine asks itself
        let (ask, answer) = (dns(8, "shop.example", None), dns(8, "shop.example", Some([203, 0, 113, 10])));
        Sent::out(UDP, "10.0.0.5:5010", SERVER).with(&ask).add(&mut t);
        Sent::into(UDP, SERVER, "10.0.0.5:5010").with(&answer).add(&mut t);
        t.changed();
        Sent::out(UDP, "10.0.0.5:5011", "203.0.113.10:4444").with(b"x").add(&mut t);
        assert_eq!(only(&mut t).name, "shop.example");
    }

    /// A container with a part of the network card sends by it in this machine's name: the packet has the container's link address, so it
    /// isn't this machine's, and what was asked for with it names nothing here. This machine has more than one of its own there.
    #[test]
    fn a_container_on_the_card_is_not_this_machine() {
        const SERVER: &str = "203.0.113.66:53";
        let (mine, vmac, theirs) = ([2, 0, 0, 0, 0, 1], [0, 0, 0x5e, 0, 1, 51], [2, 0, 0, 0, 0, 9]);
        let there = [(2, "10.0.0.50".parse().unwrap())];
        let machine = || Tracker::new(Place { here: [ME.parse().unwrap()].into(), there: there.into(), cards: [(2, 2)].into(), macs: [(2, mine), (2, vmac), (3, theirs)].into(), ..Default::default() });
        for (from, mac, ours, other) in [(MINE, mine, Some(true), false), (MINE, vmac, Some(true), false), (MINE, theirs, None, true), ("10.0.0.50:5000", theirs, Some(true), true)] {
            let mut t = machine();
            Sent::out(UDP, from, "203.0.113.66:4444").by(mac).with(b"abc").add(&mut t);
            let f = only(&mut t);
            assert_eq!((f.ours, f.other, f.payload), (ours, [other, false], [3, 0]), "{from} {mac:?}");
        }
        // a question in this machine's name: the answer comes here, and the name isn't its own
        for (mac, name) in [(mine, "bank.example"), (theirs, "")] {
            let mut t = machine();
            Sent::out(UDP, "10.0.0.5:5777", SERVER).by(mac).with(&dns(7, "bank.example", None)).add(&mut t);
            Sent::into(UDP, SERVER, "10.0.0.5:5777").with(&dns(7, "bank.example", Some([203, 0, 113, 9]))).add(&mut t);
            t.changed();
            Sent::out(UDP, MINE, "203.0.113.9:4444").by(mine).with(b"x").add(&mut t);
            assert_eq!(only(&mut t).name, name, "{mac:?}");
        }
        // between the same ends as a connection of this machine's: two flows, whichever was first, and each has what was sent in it
        let sent = |mac, ms, n: usize| Sent::out(UDP, MINE, "203.0.113.66:4444").by(mac).at(ms).with(&vec![1; n]);
        for first in [theirs, mine] {
            let mut t = machine();
            sent(first, 0, if first == mine { 1 } else { 100 }).add(&mut t);
            for (ms, mac, n) in [(10, mine, 5), (20, theirs, 1000), (5000, theirs, 1000), (5010, mine, 6)] {
                sent(mac, ms, n).add(&mut t);
            }
            Sent::into(UDP, "203.0.113.66:4444", MINE).at(5020).with(b"answer").add(&mut t);
            let mut v: Vec<_> = t.changed().into_iter().map(|f| (f.ours, f.other, f.payload)).collect();
            v.sort_by_key(|f| f.1);
            let n = u64::from(first == mine);
            assert_eq!(v, [(Some(true), [false; 2], [11 + n, 6]), (None, [true, false], [2100 - 100 * n, 0])]);
            assert_eq!(t.sums().flows, 2);
        }
        // what is answered to it, where this machine has none
        let mut t = machine();
        sent(theirs, 0, 7).add(&mut t);
        Sent::into(UDP, "203.0.113.66:4444", MINE).at(10).with(b"abc").add(&mut t);
        assert_eq!(only(&mut t).payload, [7, 3]);
        // somebody on a bridge used the container's address, and this machine handed it on with its own link address
        for (apart, ours) in [(false, Some(true)), (true, None)] {
            let mut t = machine();
            t.place(Place { inner: [7].into(), apart: if apart { [2].into() } else { HashSet::new() }, ..t.at().clone() });
            Sent::into(UDP, "10.0.0.50:5000", "203.0.113.66:514").on(7, 0).with(b"abc").add(&mut t);
            Sent::out(UDP, "10.0.0.50:5000", "203.0.113.66:514").by(mine).with(b"abc").add(&mut t);
            let f = only(&mut t);
            assert_eq!((f.ours, f.ifindex[0]), (ours, if apart { 7 } else { 2 }));
        }
        // a link address that this machine has just got, and that is only known here now
        let mut t = machine();
        Sent::out(UDP, MINE, "203.0.113.66:4444").by([9; 6]).with(b"abc").add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.ours, f.other), (None, [true, false]));
        t.place(Place { macs: [(2, mine), (2, [9; 6])].into(), ..t.at().clone() });
        let (id, f) = (f.id, only(&mut t));
        assert_eq!((f.id, f.ours, f.other, f.payload), (id, Some(true), [false; 2], [3, 0]));
        // who asked this machine has the answer of a container behind a published port, in that one's frame
        let mut t = machine();
        Sent::into(UDP, "172.17.0.2:5000", "10.0.0.5:8003").on(7, 0).add(&mut t);
        Sent::out(UDP, "10.0.0.5:8003", "172.17.0.2:5000").by(theirs).with(b"abc").add(&mut t);
        Sent::out(UDP, "10.0.0.5:8003", "172.17.0.2:5000").by(theirs).at(20).with(b"more").add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.key.b, f.other, f.payload), ("10.0.0.5:8003".parse().unwrap(), [false; 2], [0, 7]));
        // that is one only on the way out to who asked. By a card that containers have a part of it is what one of them sends to an accomplice
        // who asked this machine once; and what came over another cable before is what one on the bridge sends to one beside it
        let sums = |t: &mut Tracker| {
            let mut v: Vec<_> = t.changed().into_iter().map(|f| (f.key.a.port(), f.ifindex[1], f.out[1], f.other[1], f.payload[1])).collect();
            v.sort_by_key(|f| (f.3, f.4));
            v
        };
        for (asker, cable, over) in [("203.0.113.66:4999", 2, None), ("172.17.0.2:4999", 7, Some(8))] {
            let mut t = machine();
            t.place(Place { shared: [2].into(), inner: [7, 8].into(), cards: [(2, 2), (7, 9), (8, 9)].into(), macs: [(2, mine), (9, mine)].into(), ..t.at().clone() });
            let forged = |t: &mut Tracker, ms| {
                let p = || Sent::out(UDP, "10.0.0.5:123", asker).by(theirs).at(ms).with(&[1; 1000]);
                over.into_iter().for_each(|i| _ = p().on(i, 0).add(t));
                p().on(cable, 4).add(t);
            };
            Sent::into(UDP, asker, "10.0.0.5:123").on(cable, 0).add(&mut t);
            (0..5).for_each(|n| forged(&mut t, 10 + n));
            // (on the cable it came by it is its sender's already)
            assert_eq!(sums(&mut t), [(4999, over.unwrap_or(cable), false, over.is_none(), 5000)].map(|x| (x.0, x.1, over.is_none(), x.3, x.4)), "{asker}");
            // and this machine's own answer, which goes by the bridge (6), or by the card with its link address
            let own = over.map_or(2, |_| 6);
            for i in BTreeSet::from([own, cable]) {
                Sent::out(UDP, "10.0.0.5:123", asker).on(i, 4).by(mine).at(100).with(b"abc").add(&mut t);
            }
            (0..5).for_each(|n| forged(&mut t, 200 + 3000 * n));
            let theirs = if over.is_some() { 5000 } else { 10_000 };
            assert_eq!(sums(&mut t), [(4999, own, true, false, 3), (4999, cable, true, true, theirs)], "{asker}");
        }
        // what this machine sends by its bridge (6) and a cable (7) to a container that is its router comes by the card in that one's frames: it
        // is the same. So is what goes to another network card and comes back from a router out there, to a container on a bridge (8)
        for (way, back) in [([6, 7], 2), ([2, 2], 8)] {
            let mut t = machine();
            t.place(Place { inner: [7, 8].into(), cards: [(2, 2), (7, 9), (8, 9)].into(), macs: [(2, mine), (9, mine)].into(), ..t.at().clone() });
            for ms in [0, 10, 5000] {
                let p = |i, mac| Sent::out(UDP, MINE, "203.0.113.66:4444").on(i, 4).by(mac).at(ms).with(b"abc");
                p(way[0], mine).add(&mut t);
                if way[1] != way[0] {
                    p(way[1], mine).add(&mut t);
                }
                p(back, theirs).add(&mut t);
            }
            let f = only(&mut t);
            assert_eq!((f.ours, f.other, f.ifindex[0], f.payload), (Some(true), [false; 2], way[0], [9, 0]));
        }
        // the same where one interface is read, the card in that bridge (7): this machine answered by that itself
        let mut t = machine();
        t.place(Place { cards: [(7, 9)].into(), macs: [(9, mine)].into(), ..t.at().clone() }.alone());
        let asker = "203.0.113.66:4999";
        Sent::into(UDP, asker, "10.0.0.5:123").on(7, 0).add(&mut t);
        for (mac, n) in [(mine, 3), (theirs, 1000)] {
            Sent::out(UDP, "10.0.0.5:123", asker).on(7, 4).by(mac).with(&vec![1; n]).add(&mut t);
        }
        assert_eq!(sums(&mut t), [(4999, 7, true, false, 3), (4999, 7, true, true, 1000)]);
        // one interface is read, and what this machine sent by its other card (3) came back there: that has its own link address all the same
        let mut t = machine();
        t.place(t.at().clone().alone());
        Sent::out(UDP, MINE, "203.0.113.66:4444").by(theirs).add(&mut t);
        assert_eq!(only(&mut t).ours, Some(true));
        // an interface whose packets have no link address, and one that others have no part of
        for s in [Sent::out(UDP, MINE, WEB), Sent::out(UDP, MINE, WEB).on(4, 4).by(theirs)] {
            let mut t = machine();
            s.add(&mut t);
            assert_eq!(only(&mut t).ours, Some(true));
        }
    }

    /// A container with a part of the network card says it has the address of a server beside this machine, and sends in its name: that
    /// leaves by the card, and is no answer of the server's. Of its own connections it counts.
    #[test]
    fn a_container_on_the_card_is_no_machine_beside_it() {
        let there = ["10.0.0.50", "10.0.0.7"].map(|a| (2, a.parse().unwrap()));
        let mut t = Tracker::new(Place { here: [ME.parse().unwrap()].into(), there: there.into(), ..Default::default() });
        Sent::out(UDP, "10.0.0.5:5600", "10.0.0.7:514").with(b"ask").add(&mut t);
        Sent::into(UDP, "10.0.0.7:514", "10.0.0.5:5600").at(1010).with(&[1; 100]).add(&mut t);
        for s in 0..10 {
            Sent::out(UDP, "10.0.0.7:514", "10.0.0.5:5600").at(2000 + s * 900).with(&[2; 1000]).add(&mut t);
        }
        Sent::into(UDP, "10.0.0.7:514", "10.0.0.5:5600").at(10_500).with(&[1; 100]).add(&mut t);
        let f = t.changed().into_iter().fold([0, 0], |sum, f| [sum[0] + f.payload[0], sum[1] + f.payload[1]]);
        assert_eq!(f, [3, 200]);
        Sent::out(UDP, "10.0.0.50:5000", "203.0.113.9:53").at(11_000).with(b"own").add(&mut t);
        Sent::into(UDP, "203.0.113.9:53", "10.0.0.50:5000").at(11_010).with(b"answer").add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.ours, f.payload), (Some(true), [3, 6]));
    }

    /// Where packets went: down the cable below the bridge, or out by the card below it. It is told once.
    #[test]
    fn the_last_interface_says_where_they_went() {
        let mut t = with_containers();
        Sent::out(UDP, "172.17.0.1:5000", "172.17.0.2:53").on(3, 4).with(b"a").add(&mut t);
        assert_eq!((t.fresh()[0].down, t.fresh().len()), ([3, 0], 0));
        Sent::out(UDP, "172.17.0.1:5000", "172.17.0.2:53").on(7, 4).with(b"a").add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.ifindex, f.out, f.down, f.payload), ([3, 0], [true, false], [7, 0], [1, 0]));
        Sent::into(UDP, "172.17.0.2:53", "172.17.0.1:5000").on(7, 0).with(b"bc").add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.ifindex, f.out, f.down), ([3, 7], [true, false], [7, 0]));
        // what passes the bridge alone stays where it was; nothing new is told of TCP for it
        let mut t = with_containers();
        t.tcp_sums = false;
        for n in 0..5 {
            for i in [4, 2] {
                Sent::out(TCP, MINE, WEB).on(i, 4).tcp(ACK, 100 + n).with(b"x").at(1000 + i64::from(n)).add(&mut t);
            }
        }
        assert_eq!(only(&mut t).down, [2, 0]);
        Sent::out(TCP, MINE, WEB).on(4, 4).tcp(ACK, 200).with(b"x").at(1100).add(&mut t);
        Sent::out(TCP, MINE, WEB).on(2, 4).tcp(ACK, 200).with(b"x").at(1100).add(&mut t);
        assert!(t.changed().is_empty());
        // the route changes
        Sent::out(TCP, MINE, WEB).on(5, 4).tcp(ACK, 300).with(b"x").at(9000).add(&mut t);
        assert_eq!((only(&mut t).down), [5, 0]);
    }

    /// Refused by a forged packet: TCP goes on, and so does the flow.
    #[test]
    fn a_forged_reset_and_a_forged_syn() {
        let mut t = tracker();
        opened(&mut t, MINE, WEB, true, 1000);
        let id = only(&mut t).id;
        Sent::into(TCP, WEB, MINE).tcp(RST, 77).add(&mut t);
        assert_eq!(only(&mut t).ended, Some(Over::Reset));
        Sent::out(TCP, MINE, WEB).tcp(ACK, 101).with(b"x").add(&mut t);
        Sent::into(TCP, WEB, MINE).tcp(SYN, 5).add(&mut t);
        // with this machine's address, but from outside: not even counted
        Sent::into(TCP, MINE, WEB).tcp(RST, 5).at(9000).add(&mut t);
        Sent::into(TCP, MINE, WEB).tcp(FIN, 5).at(9000).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.id, f.ended, f.packets), (id, None, [3, 3]));
    }

    /// Packets that a stranger sends beforehand, in the hope that the connection made later is taken for something else.
    #[test]
    fn what_strangers_sent_before_says_nothing() {
        let hello = initial(quic::V1, &DCID, &DCID, &[], 0, &[(0, &of_the_rfc())]);
        let query = dns(1, "harmless.example", None);
        for (what, stranger) in [
            ("with this machine's address", Sent::into(UDP, MINE, WEB).with(&query)),
            ("from the server's port", Sent::into(UDP, WEB, MINE).with(&query)),
        ] {
            let mut t = tracker();
            stranger.add(&mut t);
            t.slots[0].as_mut().unwrap().label("dns", true);
            Sent::out(UDP, MINE, WEB).with(&hello).add(&mut t);
            let v = t.changed();
            let f = v.last().unwrap();
            assert_eq!((v.len(), f.id, f.app.as_ref(), f.name.as_str(), f.packets[0]), (1, 1, "quic", "example.com", 1), "{what}");
        }
        // from another port than a server's: that was an attempt, and this is a connection of its own
        let mut t = tracker();
        Sent::into(UDP, "203.0.113.9:5000", MINE).with(b"hi").add(&mut t);
        Sent::out(UDP, MINE, "203.0.113.9:5000").with(&hello).add(&mut t);
        let v = t.changed();
        assert_eq!(v.iter().map(|f| (f.ours, f.tried, f.name.as_str())).collect::<Vec<_>>(), [(Some(true), 0, "example.com"), (Some(false), 1, "")]);
        // a server here answers what it was asked, in QUIC too
        let mut t = tracker();
        Sent::into(UDP, "203.0.113.9:5000", "10.0.0.5:443").with(&hello).add(&mut t);
        Sent::out(UDP, "10.0.0.5:443", "203.0.113.9:5000").with(&hello).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.ours, f.packets, f.name.as_str()), (Some(false), [1, 1], "example.com"));
        // ICMP that this machine sends because of strangers takes no room from its own connections
        let mut t = tracker();
        Sent::out(1, "10.0.0.5:0", "203.0.113.9:0").add(&mut t);
        assert_eq!((t.order[OURS].len(), only(&mut t).ours), (0, Some(true)));
    }

    /// A connection that was there before the capture is protected as soon as this machine takes part in it.
    #[test]
    fn a_connection_from_before() {
        let mut t = tracker();
        Sent::into(TCP, WEB, MINE).tcp(ACK, 5).with(b"x").add(&mut t);
        assert!(t.changed().is_empty(), "anyone can send that");
        Sent::out(TCP, MINE, WEB).tcp(ACK, 5).add(&mut t);
        let f = only(&mut t);
        assert_eq!((f.ours, f.answered, f.key.b.to_string(), f.packets), (None, true, WEB.to_string(), [1, 1]));
        assert_eq!((t.order[OURS].len(), t.order[THEIRS].len()), (1, 0));
        // this machine's word is enough
        Sent::out(TCP, "10.0.0.5:22", "203.0.113.9:5000").tcp(ACK, 1).add(&mut t);
        assert_eq!(t.order[OURS].len(), 2);
    }

    /// Ports are given out again: after a silence it can be another program that has them. The list gets that under a new number, from 0
    /// and with what is asked now; for a capture it is one conversation.
    #[test]
    fn the_same_ports_after_a_silence() {
        for list in [true, false] {
            let mut t = tracker();
            t.sum_tries = list;
            let mut ask = |name: &str, ms| {
                Sent::out(UDP, "10.0.0.5:41000", "9.9.9.9:53").with(&dns(1, name, None)).at(ms).add(&mut t);
                Sent::into(UDP, "9.9.9.9:53", "10.0.0.5:41000").with(&dns(1, name, Some([192, 0, 2, 1]))).at(ms + 20).add(&mut t);
                only(&mut t)
            };
            let (a, b, c) = (ask("one.example", 1000), ask("two.example", 9000), ask("late.example", 400_000));
            assert_eq!((a.id == b.id, b.packets, b.first), (true, [2, 2], a.first));
            if list {
                assert_eq!((c.id == b.id, c.packets, c.first, c.name.as_str()), (false, [1, 1], a.first + 399_000, "late.example"));
                assert_eq!((c.payload, c.bytes[0]), ([30, 46], 58));
            } else {
                assert_eq!((c.id == b.id, c.packets, c.first, c.name.as_str()), (true, [3, 3], a.first, "one.example"));
            }
            assert_eq!((c.ours, c.key, c.app.as_ref(), c.sure, c.answered), (Some(true), a.key, "dns", true, true));
            // a tunnel that is silent now and then stays what it is, whoever speaks first
            let mut t = tracker();
            t.sum_tries = list;
            Sent::out(UDP, "10.0.0.5:40001", "203.0.113.9:4433").with(&initial(quic::V1, &DCID, &DCID, &[], 0, &[(0, &with(&[name_is("quic.example")]))])).at(1000).add(&mut t);
            let a = only(&mut t);
            Sent::into(UDP, "203.0.113.9:4433", "10.0.0.5:40001").with(&[0x40; 40]).at(61_000).add(&mut t);
            let b = only(&mut t);
            assert_eq!((b.ours, b.key, b.app, b.name, b.id == a.id), (Some(true), a.key, a.app, a.name, !list));
            sound(&t);
        }
    }

    /// The table is full of connections from before, for ever, as they end without a word: whoever asks now still has time to be answered. Else
    /// the answer would begin a flow of its own, the wrong way round. Also where one server has as many as one may.
    #[test]
    fn a_question_waits_for_its_answer_in_a_full_table() {
        for one in [false, true] {
            let mut t = tracker();
            let there = if one { PER_NET } else { FLOWS } as u32;
            let to = |n: u32| if one { "203.0.113.9:7001".to_string() } else { format!("{}:7001", address(n)) };
            for n in 0..there {
                let from = format!("{ME}:{}", 10_000 + n);
                Sent::out(UDP, &from, &to(n)).with(b"q").at(1000 + i64::from(n / 100)).add(&mut t);
                Sent::out(UDP, &to(n), &from).on(2, 0).with(b"answer").at(1000 + i64::from(n / 100)).add(&mut t);
            }
            while !t.changed().is_empty() {}
            assert_eq!((t.sums().flows, t.sums().pushed_out), (there as usize, 0));
            let from = |n: u32| format!("{ME}:{}", 40_000 + n);
            for n in 0..50 {
                Sent::out(UDP, &from(n), &to(n)).with(b"q").at(20_000).add(&mut t);
            }
            for n in 0..50 {
                Sent::into(UDP, &to(n), &from(n)).with(b"answer").at(20_030).add(&mut t);
            }
            let v = t.changed();
            assert_eq!((v.len(), t.sums().pushed_out), (50, 50));
            assert!(v.iter().all(|f| (f.ours, f.packets, f.payload, f.key.b.port()) == (Some(true), [1, 1], [1, 6], 7001)), "{:#?}", v[0]);
            sound(&t);
            // nobody answers these: they are the first to go when their time is over
            for n in 100..150 {
                Sent::out(UDP, &from(n), &to(n)).with(b"q").at(21_000).add(&mut t);
            }
            for n in 200..250 {
                Sent::out(UDP, &from(n), &to(n)).with(b"q").at(40_000).add(&mut t);
            }
            assert!((100..150).all(|n| !t.index.contains_key(&(ends(UDP, from(n).parse().unwrap(), to(n).parse().unwrap()), false))));
        }
    }

    fn address(n: u32) -> String {
        std::net::Ipv4Addr::from_bits(0x0b00_0000 + n * 257).to_string()
    }

    /// The index, the orders and the counts agree.
    fn sound(t: &Tracker) {
        let there = t.slots.iter().flatten().count();
        assert!(there <= FLOWS);
        assert_eq!((t.index.len(), t.order[0].len() + t.order[1].len(), t.by_net.len(), t.nets.values().sum::<usize>()), (there, there, there, there));
        assert_eq!(t.free.len() + there, t.slots.len());
        assert!(t.nets.values().all(|n| *n <= PER_NET));
        for (i, s) in t.slots.iter().enumerate().filter_map(|(i, s)| Some((i as u32, s.as_ref()?))) {
            assert!(t.order[s.side].contains(&(s.rank, s.stamp, i)) && t.index.get(&(ends(s.flow.key.l4, s.flow.key.a, s.flow.key.b), s.beside)) == Some(&i));
            assert!(matches!(s.greeting, Greeting::Pieces(_)) == t.hellos[s.side].get(&s.flow.id).is_some());
        }
    }

    /// 70,000 flows from outside, answered and not, from as many addresses: this machine's connections stay, and so does what is
    /// known of them.
    #[test]
    fn a_flood_of_flows_hides_nothing() {
        let mut t = tracker();
        opened(&mut t, MINE, WEB, true, 1000);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 101).with(&in_records(&of_the_rfc(), 9000)).add(&mut t);
        // it only sends, and nobody answers
        Sent::out(UDP, "10.0.0.5:9999", "198.51.100.1:9999").with(b"x").add(&mut t);
        let ids: Vec<u64> = t.changed().iter().map(|f| f.id).collect();
        for n in 0..70_000 {
            let (from, to) = (format!("{}:{}", address(n), 1024 + n % 60_000), format!("{ME}:4500"));
            Sent::into(UDP, &from, &to).with(b"hi").at(1000 + i64::from(n / 35)).add(&mut t);
            if n % 2 == 0 {
                Sent::out(UDP, &to, &from).with(b"hi").at(1000 + i64::from(n / 35)).add(&mut t);
            }
        }
        sound(&t);
        assert_eq!(t.sums().flows, FLOWS);
        assert_eq!((t.sources.map.len(), t.hellos[THEIRS].map.len()), (SOURCES, 0));
        Sent::out(TCP, MINE, WEB).tcp(ACK, 400).with(b"x").at(3100).add(&mut t);
        Sent::out(UDP, "10.0.0.5:9999", "198.51.100.1:9999").with(b"x").at(3100).add(&mut t);
        let v = t.changed();
        let mine: Vec<_> = ids.iter().filter_map(|id| v.iter().find(|f| f.id == *id)).map(|f| (f.name.as_str(), f.packets[0])).collect();
        assert_eq!(mine, [("example.com", 4), ("", 2)]);
        assert_eq!(v.iter().filter(|f| f.tried == 0).count(), TOLD);
        // the others have their turn, each once
        let mut all: Vec<u64> = v.iter().filter(|f| f.tried == 0).map(|f| f.id).collect();
        for _ in 0..4 {
            all.extend(t.changed().iter().map(|f| f.id));
        }
        let told = all.len();
        all.sort();
        all.dedup();
        assert_eq!((all.len(), t.changed().len()), (told, 0));
        assert!(t.sums().pushed_out > 0 && t.sums().untold > 0);
    }

    /// The other way round: this machine opens more than there is room for. Those from outside keep their half.
    #[test]
    fn half_of_the_table_each() {
        let mut t = tracker();
        for n in 0..12_000 {
            opened(&mut t, &format!("{}:5000", address(n)), "10.0.0.5:443", false, 1000);
        }
        for n in 0..30_000 {
            opened(&mut t, MINE, &format!("{}:443", address(n)), true, 1000);
        }
        sound(&t);
        assert_eq!((t.order[THEIRS].len(), t.order[OURS].len()), (FLOWS / 2, FLOWS / 2));
        // within a side: what has ended goes first, then what nobody answered, then the oldest
        let mut t = tracker();
        for (n, how) in [(1, 0), (2, 1), (3, 2), (4, 0)] {
            let far = format!("{}:443", address(n));
            match how {
                0 => opened(&mut t, MINE, &far, true, 1000),
                _ => drop(Sent::out(TCP, MINE, &far).tcp(SYN, 1).add(&mut t)),
            }
            if how == 2 {
                Sent::into(TCP, &far, MINE).tcp(RST, 1).add(&mut t);
            }
        }
        let line = t.order[OURS].iter().map(|x| t.slots[x.2 as usize].as_ref().unwrap().flow.key.b.ip().to_string()).collect::<Vec<_>>();
        assert_eq!(line, [3, 2, 1, 4].map(address));
    }

    /// One remote address, one network of 64 bits: a quarter each, for what it began and for what began here.
    #[test]
    fn a_quarter_for_each_remote() {
        let mut t = tracker();
        opened(&mut t, MINE, "203.0.113.9:443", true, 1000);
        for n in 0..12_000 {
            opened(&mut t, &format!("{FAR}:{}", 1024 + n), "10.0.0.5:443", false, 1000);
        }
        sound(&t);
        assert_eq!((t.order[THEIRS].len(), t.order[OURS].len()), (PER_NET, 1));
        let mut t = Tracker::new(Place { here: ["2001:db8::1".parse().unwrap()].into(), ..Default::default() });
        for n in 0..12_000 {
            opened(&mut t, &format!("[2001:db8:1:2:{n:x}::1]:5000"), "[2001:db8::1]:443", false, 1000);
        }
        sound(&t);
        assert_eq!(t.order[THEIRS].len(), PER_NET);
    }

    /// Forged Initials and halves of ClientHellos, as many as you like: the site this machine calls is named.
    #[test]
    fn a_flood_of_hellos_hides_no_name() {
        let mut t = tracker();
        let m = with(&[(51, vec![7; 1300]), name_is("real.example")]);
        let half = initial(quic::V1, &DCID, &DCID, &[], 0, &[(0, &m[..600])]);
        let begin = in_records(&m, 9000);
        for n in 0..3000 {
            if n == 1500 {
                Sent::out(UDP, MINE, WEB).with(&initial(quic::V1, &DCID, &DCID, &[], 0, &[(0, &m[..900])])).add(&mut t);
                opened(&mut t, MINE, WEB, true, 1000);
                Sent::out(TCP, MINE, WEB).tcp(ACK, 101).with(&begin[..900]).add(&mut t);
            }
            let from = format!("{}:443", address(n));
            Sent::into(UDP, &from, "10.0.0.5:443").with(&half).add(&mut t);
            opened(&mut t, &from, "10.0.0.5:443", false, 1000);
            Sent::into(TCP, &from, "10.0.0.5:443").tcp(ACK, 101).with(&begin[..900]).add(&mut t);
        }
        Sent::out(UDP, MINE, WEB).with(&initial(quic::V1, &DCID, &DCID, &[], 1, &[(900, &m[900..])])).add(&mut t);
        Sent::out(TCP, MINE, WEB).tcp(ACK, 1001).with(&begin[900..]).add(&mut t);
        sound(&t);
        assert_eq!((t.budget[THEIRS], t.budget[OURS]), (0, (OPENED - 2) * 1000));
        assert_eq!(t.hellos[THEIRS].map.len(), HELLOS);
        assert!(t.sums().unread > 3000);
        let v: Vec<_> = t.changed().into_iter().filter(|f| f.ours == Some(true)).map(|f| (f.app, f.name)).collect();
        assert_eq!(v, [("quic".into(), "real.example".to_string()), ("tls".into(), "real.example".to_string())]);
        // a second later there is more to spend, but never more than a second's worth
        Sent::into(UDP, "192.0.2.1:9", "10.0.0.5:443").with(&half).at(2500).add(&mut t);
        assert_eq!(t.budget[THEIRS], 249_000);
    }

    /// The wall clock is set back, or forward, or jumps with every packet: no wait lasts longer for it, and nothing overflows.
    #[test]
    fn a_clock_that_jumps() {
        let mut t = tracker();
        let n = |t: &Tracker| (t.now, t.budget[THEIRS]);
        for (ms, now) in [(10_000, 0), (10_500, 500), (10_400, 500), (10_600, 600), (4000, 600), (5000, 1600), (900_000, 896_600)] {
            Sent::out(UDP, MINE, WEB).at(ms).add(&mut t);
            assert_eq!(n(&t).0, now, "{ms}");
        }
        for sec in [i64::MIN, i64::MAX, 0, i64::MAX, -1, i64::MIN] {
            let mut s = Sent::into(UDP, WEB, "10.0.0.5:9");
            (s.p.sec, s.p.nsec) = (sec, u32::MAX);
            s.with(&initial(quic::V1, &DCID, &DCID, &[], 0, &[(0, b"\x01")])).add(&mut t);
            t.changed();
        }
        sound(&t);
    }

    /// Packets of chance between few ends: every branch, no panic, and the books agree.
    #[test]
    fn whatever_comes() {
        let mut seed = 3u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (seed >> 33) % n
        };
        let m = with(&[(51, vec![7; 1300]), name_is("x.example")]);
        let hellos = [in_records(&m, 200), in_records(&of_the_rfc(), 9000)];
        let mut t = tracker();
        let mut ms = 1000;
        for round in 0..30_000 {
            let port = |n: u64| [22, 53, 443, 5000, 40_000][n as usize];
            let far = if next(4) == 0 { address(next(3000) as u32) } else { FAR.to_string() };
            let (a, b) = (format!("{ME}:{}", port(next(5))), format!("{far}:{}", port(next(5))));
            let l4 = [TCP, TCP, UDP, UDP, 1][next(5) as usize];
            let mut s = if next(2) == 0 { Sent::out(l4, &a, &b) } else { Sent::into(l4, &b, &a) };
            ms += next(200) as i64;
            s = s.at(ms).on(1 + next(3) as i32, next(5) as u8).tcp(next(256) as u8, next(3000) as u32);
            s.piece = next(20) == 0;
            let hello = &hellos[next(2) as usize];
            let from = next(hello.len() as u64) as usize;
            s = match next(6) {
                0 => s.with(&hello[from..]),
                1 => s.with(&hello[..from]),
                2 => s.with(&dns(next(3) as u16, "a.example", (next(2) == 0).then_some([203, 0, 113, 9]))),
                3 => {
                    let (version, own, from) = (if next(2) == 0 { quic::V1 } else { quic::V2 }, &DCID[..next(9) as usize], from.min(m.len() - 1));
                    s.with(&initial(version, own, &DCID, &[], 1, &[(from, &m[from..m.len().min(from + 300)])]))
                }
                4 => s.with(&(0..next(60)).map(|_| next(256) as u8).collect::<Vec<_>>()),
                _ => s,
            };
            s.add(&mut t);
            if round % 3000 == 0 {
                sound(&t);
                t.changed();
                t.fresh();
            }
        }
        sound(&t);
        assert!(t.sums().flows > 1000);
    }

    /// A container names nothing of this machine's in a roundabout way either: by a program here that hands its question on (docker-proxy,
    /// for a published port), with a sender that nobody has, or before its address is known. What it asked names its own connections.
    #[test]
    fn a_container_names_nothing_by_way_of_this_machine() {
        const SERVER: &str = "203.0.113.66:53";
        let (ask, answer) = (dns(7, "bank.example", None), dns(7, "bank.example", Some([203, 0, 113, 9])));
        let named = |t: &mut Tracker, from: &str, i, kind| {
            Sent::into(UDP, from, "203.0.113.9:4444").on(i, kind).with(b"x").add(t);
            only(t).name
        };
        // its own server, behind a port of this machine
        let mut t = with_containers();
        Sent::into(UDP, "172.17.0.2:5000", "172.17.0.1:5354").on(7, 0).with(&ask).add(&mut t);
        Sent::out(UDP, "172.17.0.1:61000", "172.17.0.2:53").on(3, 4).with(&ask).add(&mut t);
        Sent::into(UDP, "172.17.0.2:53", "172.17.0.1:61000").on(7, 0).with(&answer).add(&mut t);
        Sent::out(UDP, "172.17.0.1:5354", "172.17.0.2:5000").on(3, 4).with(&answer).add(&mut t);
        t.changed();
        let got = [named(&mut t, "10.0.0.5:5001", 2, 4), named(&mut t, "172.17.0.3:5002", 8, 0), named(&mut t, "172.17.0.2:5003", 7, 0)];
        assert_eq!(got, ["", "", "bank.example"], "handed on");
        // a sender that nobody has, and one that has just started
        for (from, what) in [("172.17.0.77:5000", "bank.example"), ("172.17.0.9:5000", "bank.example")] {
            let mut t = with_containers();
            Sent::into(UDP, from, SERVER).on(7, 0).with(&ask).add(&mut t);
            Sent::out(UDP, "10.0.0.5:61000", SERVER).on(2, 4).with(&ask).add(&mut t);
            Sent::into(UDP, SERVER, "10.0.0.5:61000").on(2, 0).with(&answer).add(&mut t);
            Sent::out(UDP, SERVER, from).on(3, 4).with(&answer).add(&mut t);
            t.changed();
            assert_eq!(named(&mut t, "10.0.0.5:5001", 2, 4), "", "{from}");
            assert_eq!(named(&mut t, &from.replace(":5000", ":5009"), 7, 0), what, "{from}");
        }
        // what this machine asks itself, and a program here that asks in its own name, count as before
        let mut t = with_containers();
        Sent::out(UDP, "10.0.0.5:5010", SERVER).with(&ask).add(&mut t);
        Sent::into(UDP, SERVER, "10.0.0.5:5010").with(&answer).add(&mut t);
        t.changed();
        assert_eq!(named(&mut t, "10.0.0.5:5001", 2, 4), "bank.example");
    }
}
