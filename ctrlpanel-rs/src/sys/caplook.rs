// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What the process without rights ([`crate::sys::capworker`]) makes of packets: the packet socket as its
//! source, the filter, the decoders and the flows. All of it runs behind a system call filter that ends the
//! process at the first call it doesn't need: no file, no time zone, no name is looked up here, and no
//! thread is started.
//!
//! Two looks share the process, and the setup says which one is wanted: `Flows` for the list of connections,
//! and `Capture` for Network › Capture and `net capture`, which also writes packets out and adds up hosts,
//! names and protocols. Both leave the connections to [`Tracker`].

use std::borrow::{Borrow, Cow};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use crate::sys::capwire::{self, FromWorker, Rows, Setup};
use crate::sys::capworker::{Apart, Got, KEEP_BYTES, Line, Look, Mark, Parts, Source};
use crate::sys::decode::{self, Head, Known, Layer, Packet, Said, decode_with, head, hexdump};
use crate::sys::flow::{self, Flow, Greeted, Key, Place, Tracker};
use crate::sys::netcap::{Facts, Filter, judge, parse_filter};
use crate::sys::{pktsock, proto};

/// Milliseconds since 1970, from the clock that needs no system call.
fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// The two pieces that main() hands to the process.
pub const PARTS: Parts = Parts { live, look };

/// The packet socket: as it was handed over, then with a buffer of the size that the setup asks for.
enum Live {
    Handed(OwnedFd),
    Reading(pktsock::Live),
    Gone,
}

impl Live {
    fn reading(&mut self, snap: usize) -> Option<&mut pktsock::Live> {
        if let Live::Handed(_) = self
            && let Live::Handed(fd) = std::mem::replace(self, Live::Gone)
        {
            *self = Live::Reading(pktsock::Live::new(fd, snap));
        }
        if let Live::Reading(l) = self { Some(l) } else { None }
    }
}

impl Source for Live {
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        match self {
            Live::Handed(fd) => Some(fd.as_fd()),
            Live::Reading(l) => Some(l.as_fd()),
            Live::Gone => None,
        }
    }
    fn next(&mut self, p: &mut Packet) -> Result<Got, String> {
        let l = self.reading(65_535).ok_or("no source of packets")?;
        Ok(if l.read(p, false)? { Got::Packet } else { Got::Nothing })
    }
    fn dropped(&mut self) -> u64 {
        let Live::Reading(l) = self else { return 0 };
        l.update_stats();
        l.drops
    }
    fn snap(&mut self, n: usize) {
        self.reading(if n == 0 { 65_535 } else { n });
    }
}

fn live(fd: OwnedFd) -> Result<Box<dyn Source>, String> {
    Ok(Box::new(Live::Handed(fd)))
}

fn look() -> Box<dyn Look> {
    Box::new(Asked { place: Place::default(), look: None })
}

/// The one of the two below that the setup asks for.
struct Asked {
    place: Place,
    look: Option<Box<dyn Look>>,
}

impl Look for Asked {
    fn begin(&mut self, s: &Setup) -> Result<(), String> {
        let place = std::mem::take(&mut self.place);
        let look: Box<dyn Look> = if s.capture { Box::new(Capture::new(place)) } else { Box::new(Flows { flows: Tracker::new(place) }) };
        self.look.insert(look).begin(s)
    }
    fn place(&mut self, p: Place) {
        match &mut self.look {
            Some(l) => l.place(p),
            None => self.place = p,
        }
    }
    fn packet(&mut self, p: &Packet, row: bool) -> Option<Line> {
        self.look.as_mut()?.packet(p, row)
    }
    fn tick(&mut self) {
        if let Some(l) = &mut self.look {
            l.tick();
        }
    }
    fn fresh(&mut self) -> Vec<FromWorker> {
        self.look.as_mut().map(|l| l.fresh()).unwrap_or_default()
    }
    fn changed(&mut self) -> Vec<FromWorker> {
        self.look.as_mut().map(|l| l.changed()).unwrap_or_default()
    }
    fn finish(&mut self) -> Vec<FromWorker> {
        self.look.as_mut().map(|l| l.finish()).unwrap_or_default()
    }
    fn line(&mut self, p: &Packet, m: &Mark) -> Line {
        self.look.as_mut().map(|l| l.line(p, m)).unwrap_or_default()
    }
    fn show(&mut self, p: &Packet, m: &Mark, whole: bool) -> Apart {
        self.look.as_mut().map(|l| l.show(p, m, whole)).unwrap_or_default()
    }
    fn left_out(&self) -> u64 {
        self.look.as_ref().map_or(0, |l| l.left_out())
    }
}

/// Flows alone, for the list of connections.
struct Flows {
    flows: Tracker,
}

impl Look for Flows {
    fn begin(&mut self, s: &Setup) -> Result<(), String> {
        // the list of connections, which asks for no rows, has TCP's sums from the kernel
        self.flows.tcp_sums = s.rows != Rows::None;
        Ok(())
    }
    fn place(&mut self, p: Place) {
        self.flows.place(p);
    }
    fn packet(&mut self, p: &Packet, _row: bool) -> Option<Line> {
        self.flows.add(p, &head(p));
        Some(Line::default())
    }
    fn tick(&mut self) {
        self.flows.time(now());
    }
    fn fresh(&mut self) -> Vec<FromWorker> {
        self.flows.fresh().into_iter().map(|f| FromWorker::Flow(Box::new(f))).collect()
    }
    fn changed(&mut self) -> Vec<FromWorker> {
        self.flows.changed().into_iter().map(|f| FromWorker::Flow(Box::new(f))).collect()
    }
    fn finish(&mut self) -> Vec<FromWorker> {
        self.flows.finish().into_iter().map(|f| FromWorker::Flow(Box::new(f))).collect()
    }
    fn left_out(&self) -> u64 {
        let s = self.flows.sums();
        s.untold + s.sources_lost + s.unread
    }
}

// ---------------------------------------------------------------- Network › Capture

/// The first layer that is shown: the sender's address on the link, how much of the packet was kept, and its
/// line, whole if that was asked for.
pub const LINK: &str = "Link";

/// Hosts and names added up, and protocols: a file or a stranger can make up any number of the first two, and
/// some of the third.
const HOSTS: usize = 5_000;
const NAMES: usize = 5_000;
const PROTOS: usize = 300;
/// Flows about which a packet said more than the tracker takes for sure.
const MORE: usize = 5_000;

/// Sums by a key, with those that changed since they were told.
struct Sums<K, V> {
    all: HashMap<K, (V, bool)>,
    moved: Vec<K>,
    max: usize,
    /// How often there was no room for a new one.
    lost: u64,
}

impl<K: Clone + Eq + Hash, V> Sums<K, V> {
    fn new(max: usize) -> Sums<K, V> {
        Sums { all: HashMap::new(), moved: vec![], max, lost: 0 }
    }

    /// Change the sum of `k`, which begins with `first`.
    fn add<Q: Hash + Eq + ToOwned<Owned = K> + ?Sized>(&mut self, k: &Q, first: impl FnOnce() -> V, change: impl FnOnce(&mut V))
    where
        K: Borrow<Q>,
    {
        if !self.all.contains_key(k) {
            if self.all.len() >= self.max {
                self.lost += 1;
                return;
            }
            self.all.insert(k.to_owned(), (first(), false));
        }
        let Some((v, moved)) = self.all.get_mut(k) else { return };
        change(v);
        if !std::mem::replace(moved, true) {
            self.moved.push(k.to_owned());
        }
    }

    /// Those that changed since this was asked last.
    fn changed(&mut self, tell: impl Fn(&K, &V) -> FromWorker) -> Vec<FromWorker> {
        let mut out = vec![];
        for k in std::mem::take(&mut self.moved) {
            if let Some((v, moved)) = self.all.get_mut(&k) {
                *moved = false;
                out.push(tell(&k, v));
            }
        }
        out
    }
}

/// Every packet that passes the filter, decoded, and what they add up to.
struct Capture {
    filter: Option<Filter>,
    /// Knows every packet, where the filter asks what a connection speaks: a packet in the middle of it doesn't say so
    /// itself, and those that pass would be too few to tell.
    all: Option<Tracker>,
    /// Those that passed.
    flows: Tracker,
    /// By a flow's number: a protocol by the looser marks of decode.rs, and a name that the tracker doesn't look for (the
    /// host in a DHCP request). A capture shows them; the list of connections is stricter.
    more: HashMap<u64, (&'static str, String)>,
    whole: bool,
    hosts: Sums<IpAddr, capwire::Host>,
    names: Sums<(Cow<'static, str>, String), capwire::Name>,
    protos: Sums<String, (u64, u64)>,
}

/// Every flow is one, also what nobody answered, and the ClientHellos are wanted.
fn tracker(place: Place) -> Tracker {
    let mut t = Tracker::new(place);
    t.sum_tries = false;
    t.greeted = Some(vec![]);
    t
}

/// What is known of a packet once its flow is.
fn mark(t: &mut Tracker, p: &Packet, h: &Head) -> (Option<Flow>, Mark, Vec<Greeted>) {
    let flow = t.add(p, h).cloned();
    let app = flow.as_ref().filter(|f| f.sure).and_then(|f| match &f.app {
        Cow::Borrowed(w) => Some(*w),
        Cow::Owned(_) => None,
    });
    let greeted = t.greeted.as_mut().map(std::mem::take).unwrap_or_default();
    let hello = greeted.iter().find(|g| Some(g.flow) == flow.as_ref().map(|f| f.id)).map(|g| Box::new(g.hello.clone()));
    (flow, Mark { app, to_server: t.last.to_server, hello }, greeted)
}

impl Mark {
    fn known(&self, whole: bool) -> Known<'_> {
        Known { app: self.app, to_server: self.to_server, hello: self.hello.as_deref(), unlock: false, whole }
    }
}

impl Capture {
    fn new(place: Place) -> Capture {
        Capture { filter: None, all: None, flows: tracker(place), more: HashMap::new(), whole: false, hosts: Sums::new(HOSTS), names: Sums::new(NAMES), protos: Sums::new(PROTOS) }
    }

    /// Does the filter let it through?
    fn passes(&mut self, p: &Packet, h: &Head) -> bool {
        let Some(f) = &self.filter else { return true };
        let mut facts = Facts { head: *h, arp: decode::is_arp(p), app: None };
        let by_ends = judge(f, &facts);
        let Some(all) = &mut self.all else { return by_ends == Some(true) };
        // of a connection whose ends don't fit, whichever way it goes, nobody needs to know what it speaks
        let back = Head { src: h.dst, dst: h.src, sport: h.dport, dport: h.sport, ..*h };
        if by_ends == Some(false) && judge(f, &Facts { head: back, ..facts }) == Some(false) {
            return false;
        }
        let (_, m, _) = mark(all, p, h);
        facts.app = Some(said(h, &m).word);
        judge(f, &facts) == Some(true)
    }

    /// A name was seen, asked for by `client`.
    fn name(&mut self, kind: &str, name: &str, client: Option<IpAddr>, key: Option<Key>, at: i64) {
        let first = || capwire::Name { kind: kind.into(), name: name.into(), count: 0, first: at, last: at, client, key };
        let kind = match kind {
            "dns" => Cow::Borrowed("dns"),
            "sni" => Cow::Borrowed("sni"),
            "http" => Cow::Borrowed("http"),
            _ => Cow::Borrowed("dhcp"),
        };
        self.names.add(&(kind, name.to_string()), first, |n| {
            n.count += 1;
            (n.first, n.last) = (n.first.min(at), n.last.max(at));
        });
    }

    /// The names of ClientHellos: also of those that never got whole, once nobody waits for the rest any more.
    fn greeted(&mut self, all: Vec<Greeted>) {
        for g in all {
            if let Some(n) = g.hello.name.filter(|n| !n.is_empty()) {
                self.name("sni", &n, Some(g.key.a.ip()), Some(g.key), g.at);
            }
        }
    }

    /// Flows on their way out.
    fn tell(&self, all: Vec<Flow>) -> Vec<FromWorker> {
        let more = |mut f: Flow| {
            if let Some((word, name)) = self.more.get(&f.id) {
                if !f.sure && !word.is_empty() {
                    (f.app, f.sure) = (Cow::Borrowed(*word), true);
                }
                if f.name.is_empty() {
                    f.name.clone_from(name);
                }
            }
            FromWorker::Flow(Box::new(f))
        };
        all.into_iter().map(more).collect()
    }

    fn sums(&mut self) -> Vec<FromWorker> {
        let mut out = self.hosts.changed(|_, h| FromWorker::Host(h.clone()));
        out.extend(self.names.changed(|_, n| FromWorker::Name(Box::new(n.clone()))));
        out.extend(self.protos.changed(|k, v| FromWorker::Proto(capwire::Proto { proto: k.clone(), packets: v.0, bytes: v.1 })));
        out
    }
}

/// What a packet is, with what is known of it.
fn said(h: &Head, m: &Mark) -> Said {
    let mut s = decode::word(h, &m.known(false));
    if s.word.is_empty() && m.hello.is_some() {
        s.word = if h.l4 == 6 { "tls" } else { "quic" };
    }
    s
}

impl Look for Capture {
    fn begin(&mut self, s: &Setup) -> Result<(), String> {
        self.filter = parse_filter(&s.filter)?;
        self.whole = s.whole;
        if self.filter.as_ref().is_some_and(Filter::asks_for_app) {
            self.all = Some(tracker(self.flows.at().clone()));
        }
        Ok(())
    }

    fn place(&mut self, p: Place) {
        if let Some(a) = &mut self.all {
            a.place(p.clone());
        }
        self.flows.place(p);
    }

    fn packet(&mut self, p: &Packet, row: bool) -> Option<Line> {
        let h = head(p);
        if !self.passes(p, &h) {
            return None;
        }
        let (flow, m, greeted) = mark(&mut self.flows, p, &h);
        let once = !self.flows.last.repeated;
        let s = said(&h, &m);
        // written out only where somebody reads it, or a name is in it that isn't known otherwise
        let ported = h.ports().is_some();
        let d = (row || s.names.is_none() || !ported).then(|| decode_with(p, &m.known(self.whole)));
        let proto = match &d {
            Some(d) => d.proto.as_str(),
            None if !s.word.is_empty() => proto::label(s.word),
            None if h.l4 == 6 => "TCP",
            None => "UDP",
        };
        let len = u64::from(p.len);
        self.protos.add(proto, || (0, 0), |s| (s.0, s.1) = (s.0 + 1, s.1 + len));
        let name = d.as_ref().and_then(|d| d.names.iter().find(|n| n.0 != "sni")).map(|n| &n.1);
        if let Some(f) = &flow
            && (!f.sure && !s.word.is_empty() || f.name.is_empty() && name.is_some())
        {
            if self.more.len() >= MORE {
                self.more.clear();
            }
            let e = self.more.entry(f.id).or_default();
            if !s.word.is_empty() {
                e.0 = s.word;
            }
            if let Some(n) = name.filter(|_| e.1.is_empty()) {
                e.1.clone_from(n);
            }
        }
        // one packet passes several interfaces: a host has sent it once, and asked once
        if once {
            if let (Some(from), Some(to)) = (h.src, h.dst) {
                let sum = |hosts: &mut Sums<IpAddr, capwire::Host>, ip: IpAddr, sent: u64, received: u64| {
                    hosts.add(&ip, || capwire::Host { ip, sent: 0, received: 0, packets: 0 }, |s| (s.sent, s.received, s.packets) = (s.sent + sent, s.received + received, s.packets + 1));
                };
                if from == to {
                    sum(&mut self.hosts, from, len, len);
                } else {
                    sum(&mut self.hosts, from, len, 0);
                    sum(&mut self.hosts, to, 0, len);
                }
            }
            let key = flow.as_ref().map(|f| f.key);
            let client = |reply: bool| if reply { h.dst } else { h.src };
            match (s.names, &d) {
                (Some((names, reply)), _) => names.iter().for_each(|(kind, n)| self.name(kind, n, client(reply), key, flow::wall(p))),
                // a server name counts when the whole ClientHello was read (below), once for each connection
                (None, Some(d)) => d.names.iter().filter(|n| n.0 != "sni").for_each(|(kind, n)| self.name(kind, n, client(d.reply), key, flow::wall(p))),
                (None, None) => {}
            }
        }
        self.greeted(greeted);
        Some(match d {
            Some(d) if row => Line { mark: m, l4: d.l4, proto: d.proto, src: d.src, dst: d.dst, info: d.info, names: d.names },
            _ => Line { mark: m, ..Line::default() },
        })
    }

    fn line(&mut self, p: &Packet, m: &Mark) -> Line {
        let d = decode_with(p, &m.known(self.whole));
        Line { mark: Mark::default(), l4: d.l4, proto: d.proto, src: d.src, dst: d.dst, info: d.info, names: d.names }
    }

    fn tick(&mut self) {
        let t = now();
        self.flows.time(t);
        if let Some(a) = &mut self.all {
            a.time(t);
        }
        let g = self.flows.greeted.as_mut().map(std::mem::take).unwrap_or_default();
        self.greeted(g);
    }

    fn fresh(&mut self) -> Vec<FromWorker> {
        let new = self.flows.fresh();
        self.tell(new)
    }

    fn changed(&mut self) -> Vec<FromWorker> {
        let moved = self.flows.changed();
        let mut all = self.tell(moved);
        all.extend(self.sums());
        all
    }

    fn finish(&mut self) -> Vec<FromWorker> {
        let last = self.flows.finish();
        let g = self.flows.greeted.as_mut().map(std::mem::take).unwrap_or_default();
        self.greeted(g);
        let mut all = self.tell(last);
        all.extend(self.sums());
        all
    }

    fn show(&mut self, p: &Packet, m: &Mark, whole: bool) -> Apart {
        // a packet is opened for the name inside only when somebody looks at it
        let d = decode_with(p, &Known { unlock: true, ..m.known(whole) });
        let h = head(p);
        // behind a TCP or UDP header without payload only the padding of a short frame follows
        let nothing = h.ports().is_some() && h.payload_len == 0;
        let open = if whole || nothing || proto::may_show(d.seen.as_ref()) { p.data.len() } else { d.open };
        // what the row doesn't have: the page puts it where it belongs
        let link = Layer { name: LINK.into(), fields: vec![("from".into(), decode::mac(&p.addr)), ("kept".into(), p.data.len().to_string()), ("line".into(), d.info)] };
        Apart { layers: [vec![link], d.layers].concat(), bytes: hexdump(&p.data[..open.min(p.data.len())], KEEP_BYTES), hidden: p.data.len().saturating_sub(open) as u32, app: d.app }
    }

    fn left_out(&self) -> u64 {
        let s = self.flows.sums();
        s.untold + s.unread + self.hosts.lost + self.names.lost + self.protos.lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::decode::tests::{client_hello, ip4, pkt, sent, tcp, udp};
    use crate::sys::quic::tests::{CLIENT1, hex};

    /// A look as the setup makes it.
    fn asked(filter: &str) -> Asked {
        let mut l = Asked { place: Place::default(), look: None };
        l.place(Place { here: ["10.0.0.2".parse().unwrap()].into(), ..Default::default() });
        l.begin(&Setup { filter: filter.into(), capture: true, ..Default::default() }).unwrap();
        l
    }

    /// The answer to a packet of [`sent`].
    fn back(l4: u8, port: u16, payload: &[u8]) -> Packet {
        let b = if l4 == 6 { tcp(port, 5000, 0x18, payload) } else { udp(port, 5000, payload) };
        Packet { pkttype: 0, ..pkt(0x0800, ip4([10, 0, 0, 1], [10, 0, 0, 2], l4, &b)) }
    }

    /// The last word on each host, name, protocol and flow.
    fn sums(l: &mut dyn Look) -> (Vec<String>, Vec<String>, Vec<String>, Vec<Flow>) {
        let (mut hosts, mut names, mut protos, mut all) = (vec![], vec![], vec![], vec![]);
        for m in l.finish() {
            match m {
                FromWorker::Host(h) => hosts.push(format!("{} {} {} {}", h.ip, h.packets, h.sent, h.received)),
                FromWorker::Name(n) => names.push(format!("{} {} x{} by {}", n.kind, n.name, n.count, n.client.unwrap())),
                FromWorker::Proto(p) => protos.push(format!("{} {}", p.proto, p.packets)),
                FromWorker::Flow(f) => all.push(*f),
                m => panic!("{m:?}"),
            }
        }
        hosts.sort();
        names.sort();
        protos.sort();
        (hosts, names, protos, all)
    }

    /// The setup chooses: for the list of connections only flows come, and nothing is written out.
    #[test]
    fn a_look_for_each() {
        let mut l = Asked { place: Place::default(), look: None };
        assert!(l.packet(&sent(6, 80, b"x"), true).is_none(), "nothing before the setup");
        l.begin(&Setup::default()).unwrap();
        assert!(l.packet(&sent(17, 53, b"x"), true).is_some_and(|l| l.src.is_empty()));
        assert_eq!(l.fresh().len(), 1);
        assert!(l.show(&sent(17, 53, b"x"), &Mark::default(), true).layers.is_empty());
        let mut l = Asked { place: Place::default(), look: None };
        assert!(l.begin(&Setup { capture: true, filter: "frobnicate".into(), ..Default::default() }).unwrap_err().contains("not a filter word"));
    }

    /// Whoever asks for no row gets the same sums, and what is written out later says the same.
    #[test]
    fn a_row_changes_nothing_but_the_row() {
        let query = [&[0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1][..]].concat();
        let arp = pkt(0x0806, [&[0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 10, 0, 0, 2][..], &[0; 6], &[10, 0, 0, 1]].concat());
        let all = [sent(17, 53, &query), sent(6, 443, &client_hello("a.example")), back(6, 443, &[23, 3, 3, 0, 20, 1]), sent(6, 80, b"GET /?q=1 HTTP/1.1\r\nHost: b.example\r\n\r\n"), sent(6, 9, b""), arp, pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 1, &[8, 0, 0, 0, 0, 7, 0, 3]))];
        let run = |row: bool| {
            let mut l = asked("");
            let lines: Vec<String> = all
                .iter()
                .map(|p| {
                    let line = l.packet(p, row).unwrap();
                    assert_eq!(line.proto.is_empty(), !row);
                    let x = if row { line } else { l.line(p, &line.mark) };
                    format!("{} {} {} {} {:?} {}", x.proto, x.src, x.dst, x.info, x.names, x.l4)
                })
                .collect();
            let (h, n, p, f) = sums(&mut l);
            (lines, h, n, p, f.len())
        };
        let x = run(true);
        assert_eq!(x, run(false));
        assert!(x.0[3].contains("GET /?... HTTP/1.1") && x.0[5].starts_with("ARP 02:00:00:00:00:01 broadcast who has 10.0.0.1?"), "{:?}", x.0);
        assert_eq!(x.2, ["dns a.test x1 by 10.0.0.2", "http b.example x1 by 10.0.0.2", "sni a.example x1 by 10.0.0.2"]);
        assert_eq!(x.3, ["ARP 1", "DNS 1", "HTTP 1", "ICMP 1", "TCP 1", "TLS 2"]);
        assert_eq!((x.1.len(), x.4), (2, 5));
        // when a name was seen is told as finely as when a connection was
        let mut l = asked("");
        for (i, p) in all.iter().enumerate() {
            l.packet(&Packet { sec: 1_798_250_000 + i as i64, nsec: 250_900_000, ..p.clone() }, false);
        }
        let mut at: Vec<(String, i64, i64)> = l.finish().into_iter().filter_map(|m| if let FromWorker::Name(n) = m { Some((n.kind.clone(), n.first, n.last)) } else { None }).collect();
        at.sort();
        assert_eq!(at, [("dns", 0), ("http", 3), ("sni", 1)].map(|(kind, i)| (kind.to_string(), 1_798_250_000_250 + i * 1000, 1_798_250_000_250 + i * 1000)));
    }

    /// A ClientHello over two segments, as with a post-quantum key: the second one has the name, and it counts once. One whose second
    /// half never comes is given up, and what was there counts too.
    #[test]
    fn a_name_in_two_segments() {
        let hello = client_hello("two.example");
        let (a, b) = hello.split_at(hello.len() - 9);
        let mut l = asked("");
        let syn = |port| pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 6, &{
            let mut t = tcp(5000, port, 0x02, b"");
            t[7] = 0;
            t
        }));
        let second = |port, a: &[u8], b: &[u8]| {
            let mut t = tcp(5000, port, 0x18, b);
            t[4..8].copy_from_slice(&(1 + a.len() as u32).to_be_bytes());
            pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 6, &t))
        };
        l.packet(&syn(443), true);
        let first = l.packet(&sent(6, 443, a), true).unwrap();
        assert_eq!((first.proto.as_str(), first.info.as_str()), ("TLS", "Client Hello SNI two.example ALPN h2,http/1.1"));
        let p = second(443, a, b);
        let x = l.packet(&p, true).unwrap();
        assert_eq!((x.proto.as_str(), x.info.as_str()), ("TLS", "Client Hello SNI two.example ALPN h2,http/1.1 (TLS 1.3 offered)"));
        assert_eq!(l.line(&p, &x.mark).info, x.info, "also when it is written out later");
        let box_ = l.show(&p, &x.mark, false);
        assert!(box_.layers.iter().any(|l| l.name == "TLS" && l.fields.iter().any(|f| f.1 == "two.example")));
        // half of one, on another port
        l.packet(&syn(8443), true);
        l.packet(&sent(6, 8443, a), true);
        assert_eq!(sums(&mut l).1, ["sni two.example x2 by 10.0.0.2"]);
    }

    /// What only the looser marks tell stands in the conversation too: a DNS question cut short, and who asks for an address.
    #[test]
    fn a_conversation_says_what_its_packets_say() {
        let mut l = asked("");
        let mut odd = vec![0xab, 0xcd, 0x01, 0x40, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'o', b'd', b'd', 0, 0, 1, 0, 1];
        let mut dhcp = vec![0u8; 240];
        (dhcp[0], dhcp[2]) = (1, 6);
        dhcp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        dhcp.extend([53, 1, 1, 12, 4, b'M', b'y', b'P', b'C', 255]);
        odd.push(9);
        l.packet(&sent(17, 53, &odd), false);
        l.packet(&sent(17, 67, &dhcp), false);
        let mut f: Vec<_> = sums(&mut l).3.into_iter().map(|f| (f.app.to_string(), f.sure, f.name)).collect();
        f.sort();
        assert_eq!(f, [("dhcp".into(), true, "MyPC".into()), ("dns".into(), true, "odd".into())]);
    }

    /// One packet on three interfaces: a host sent it once, a name was asked for once. The list has all three, and so have the
    /// protocols: they say what was captured.
    #[test]
    fn a_packet_on_every_interface_counts_once() {
        let mut l = asked("");
        let p = sent(6, 80, b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n");
        for ifindex in [2, 3, 4] {
            assert!(l.packet(&Packet { ifindex, ..p.clone() }, false).is_some());
        }
        let (hosts, names, protos, f) = sums(&mut l);
        let len = p.len;
        assert_eq!((hosts, names, protos), (vec![format!("10.0.0.1 1 0 {len}"), format!("10.0.0.2 1 {len} 0")], vec!["http a.example x1 by 10.0.0.2".to_string()], vec!["HTTP 3".to_string()]));
        assert_eq!((f.len(), f[0].packets), (1, [1, 0]));
    }

    /// What nobody answered is a conversation too, with its port: nothing is added up by source here.
    #[test]
    fn a_port_that_was_only_tried_is_listed() {
        let mut l = asked("");
        for port in [22, 23, 24] {
            l.packet(&Packet { pkttype: 0, ..pkt(0x0800, ip4([192, 0, 2, 7], [10, 0, 0, 2], 6, &tcp(4000, port, 0x02, b""))) }, false);
            l.packet(&pkt(0x0800, ip4([10, 0, 0, 2], [192, 0, 2, 7], 6, &tcp(port, 4000, 0x14, b""))), false);
        }
        let f = sums(&mut l).3;
        assert_eq!(f.len(), 3);
        assert!(f.iter().all(|f| f.tried == 0 && f.packets == [1, 1] && f.key.b.port() < 25), "{f:?}");
    }

    /// A filter by protocol follows the connection: later packets of QUIC say nothing themselves, and the packets that don't
    /// pass count nowhere.
    #[test]
    fn a_filter_knows_the_connection() {
        let short = [&[0x40][..], &[7; 40]].concat();
        let mut l = asked("quic");
        assert!(l.packet(&sent(17, 443, &short), true).is_none(), "one octet proves nothing");
        let first = l.packet(&sent(17, 9_000, &hex(CLIENT1)), true).unwrap();
        assert_eq!((first.proto.as_str(), first.info.as_str(), first.names), ("QUIC", "Initial v1, DCID 8 bytes, Client Hello SNI example.com ALPN alpn (TLS 1.3 offered)", vec![("sni".to_string(), "example.com".to_string())]));
        assert!(l.packet(&back(17, 9_000, &short), true).is_some_and(|x| x.info == "1-RTT (short header)"));
        assert!(l.packet(&sent(6, 22, b"SSH-2.0-x\r\n"), true).is_none());
        let (_, names, protos, f) = sums(&mut l);
        assert_eq!((names, protos, f.len()), (vec!["sni example.com x1 by 10.0.0.2".to_string()], vec!["QUIC 2".to_string()], 1));
        // by the ends alone nobody has to follow anything
        let mut l = asked("port 9000 and udp");
        assert!(l.packet(&sent(17, 9_000, &short), true).is_some() && l.packet(&sent(6, 9_000, b""), true).is_none());
        // one direction of a connection that the other one names
        let mut l = asked("src port 9000 and quic");
        assert!(l.packet(&sent(17, 9_000, &hex(CLIENT1)), true).is_none());
        assert!(l.packet(&back(17, 9_000, &short), true).is_some());
    }

    /// The box shows headers, and a payload only where nothing in it can be a secret; with `whole` everything.
    #[test]
    fn a_box_hides_what_can_be_a_secret() {
        let mut l = asked("");
        let mut show = |p: &Packet, whole| {
            let m = l.packet(p, false).unwrap().mark;
            let a = l.show(p, &m, whole);
            (format!("{:?}{}", a.layers, a.bytes.iter().map(|b| b.get(55..).unwrap_or("")).collect::<String>()), a.hidden, a.app)
        };
        let login = b"POST /login?next=CANARY1 HTTP/1.1\r\nHost: a.example\r\n\r\npassword=CANARY2";
        let p = sent(6, 80, login);
        let (text, hidden, app) = show(&p, false);
        assert!(!text.contains("CANARY") && text.contains("POST /login?... HTTP/1.1") && (hidden as usize, app) == (login.len(), "http"), "{text}");
        let (text, hidden, _) = show(&p, true);
        assert!(text.contains("POST /login?next=CANARY1 HTTP/1.1") && text.contains("password=CANARY2") && hidden == 0, "{text}");
        // the second segment of it has no mark at all; on port 443 it would pass for TLS by its port
        for port in [80, 443] {
            let (text, hidden, _) = show(&sent(6, port, b"user=a&password=CANARY"), false);
            assert!(!text.contains("CANARY") && hidden == 22, "{port}: {text}");
        }
        assert!(show(&sent(6, 443, &client_hello("a.example")), false).0.contains("a.example"));
        assert_eq!(show(&sent(6, 443, &client_hello("a.example")), false).1, 0);
        // an echo's payload, OSPF's password; and padding behind a bare acknowledgement hides nothing
        assert_eq!(show(&pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 1, b"\x08\0\0\0\0\x07\0\x03CANARY")), false).1, 6);
        assert_eq!(show(&pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 89, b"CANARY")), false).1, 6);
        assert_eq!(show(&pkt(0x0800, [ip4([10, 0, 0, 2], [10, 0, 0, 1], 6, &tcp(1, 2, 0x10, b"")), vec![0; 6]].concat()), false).1, 0);
    }

    /// Logins, tokens and queries of many protocols, cut at every length and split into two segments at every place, on their own port
    /// and on ports that suggest something harmless: nothing of a secret is in a row, a name, a flow or a box.
    #[test]
    fn no_secret_leaves_in_any_piece() {
        let hex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
        let secrets: [(u8, u16, Vec<u8>); 8] = [
            (6, 80, b"GET /a?token=CANARY&x=1 HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic CANARY\r\nCookie: s=CANARY\r\n\r\nCANARY".to_vec()),
            (6, 8080, b"POST http://u:CANARY@a.example/x#CANARY HTTP/1.1\r\nReferer: /?CANARY\r\n\r\npassword=CANARY".to_vec()),
            (6, 80, b"HTTP/1.1 302 Found\r\nSet-Cookie: CANARY\r\nLocation: https://u:CANARY@a.example/cb?code=CANARY\r\n\r\nCANARY".to_vec()),
            (6, 6379, b"*2\r\n$4\r\nAUTH\r\n$6\r\nCANARY\r\n".to_vec()),
            (6, 21, b"PASS CANARY\r\n".to_vec()),
            (6, 110, b"USER me\r\nPASS CANARY\r\n".to_vec()),
            // MQTT with "CANARY" for its password, SNMP with it for its community
            (6, 1883, hex("101a00044d51545404c2003c0001610003626f62000643414e415259")),
            (17, 161, hex("3029020101040643414e415259a01c020401020304020100020100300e300c06082b060102010101000500")),
        ];
        let mut looked = 0;
        for (l4, port, b) in &secrets {
            for port in [*port, 443, 22, 53, 9] {
                for cut in 0..=b.len() {
                    let mut l = asked("");
                    let mut told = vec![];
                    // the first part, as far as a capture that cuts packets has it; and both parts, one after the other
                    for part in [&b[..cut], &b[cut..]] {
                        let p = sent(*l4, port, part);
                        let line = l.packet(&p, true).unwrap();
                        let a = l.show(&p, &line.mark, false);
                        told.push(format!("{line:?} {:?} {}", a.layers, a.bytes.iter().filter_map(|b| b.get(55..)).collect::<String>()));
                    }
                    told.push(format!("{:?}", sums(&mut l)));
                    // whole, or what is left of it
                    let leaks = told.iter().find(|t| ["CANARY", "CANAR", "ANARY"].iter().any(|c| t.contains(c)));
                    assert!(leaks.is_none(), "port {port}, cut at {cut}: {leaks:?}");
                    looked += 1;
                }
            }
        }
        assert!(looked > 2_000);
    }

    /// A file can have any number of addresses and names, and of types nobody knows.
    #[test]
    fn the_sums_have_an_end() {
        let mut l = asked("");
        for i in 0..70_000u32 {
            let [a, b, c, d] = i.to_be_bytes();
            l.packet(&pkt(0x0800, ip4([10, 0, 0, 2], [a | 1, b, c, d], 1, &[8, 0])), false);
            l.packet(&pkt(i as u16, vec![]), false);
            if i % 8 == 0 {
                l.packet(&sent(6, 80, format!("GET / HTTP/1.1\r\nHost: {i}.example\r\n\r\n").as_bytes()), false);
            }
        }
        let left = l.left_out();
        let (hosts, names, protos, _) = sums(&mut l);
        assert_eq!((hosts.len(), names.len(), protos.len()), (HOSTS, NAMES, PROTOS));
        assert!(left > 65_000, "{left}");
    }
}
