// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What the panel and the process that reads packets (capworker.rs) say to each other, over two pipes.
//!
//! A frame is its length (u32, little-endian, 65,536 at most) and that many bytes of JSON. The one
//! that reads packets has read what strangers sent, so the other end believes nothing it says: a frame
//! that is too long, isn't JSON, has a word or a field nobody knows, a text with a control character or
//! past its limit, or a time before 1970, is no frame, and ends that process.
//!
//! Every limit stands once, in `parts`. The side that sends goes through it to make its frame fit
//! (`encode`), the side that receives goes through the same list to refuse what doesn't (`take`). So
//! our own process can't trip over it by an honest long name, and one that was taken over gains
//! nothing by leaving the first half out.

use std::borrow::Cow;
use std::io::{self, Read};
use std::net::IpAddr;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::sys::caprights::Rights;
use crate::sys::decode::Layer;
use crate::sys::flow::{Flow, Key, Place};

/// The largest frame, without its length.
pub const FRAME_MAX: usize = 65_536;
/// Limits of texts, in bytes: a protocol word; a name (a DNS name is 253 at most); the same where every odd
/// octet is written as \\xHH, as in the names a tunnel through DNS asks for; an endpoint; a sentence of our
/// own; the line of a packet; a filter as it was typed.
const WORD: usize = 32;
const NAME: usize = 255;
const NAME_WRITTEN: usize = 1_000;
const END: usize = 80;
const NOTE: usize = 400;
const LINE: usize = 1_000;
pub const FILTER: usize = 8_192;
/// Addresses and interfaces in one `Place`: more of them take several frames.
pub const PLACE_MAX: usize = 300;
/// The last second of the year 9999: past it a date has no form.
const TIME_MAX: i64 = 253_402_300_799;
/// Two of them, or the packets of every flow, still add up in 64 bits.
const COUNT_MAX: u64 = 1 << 48;

// ---------------------------------------------------------------- to the process that reads packets

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ToWorker {
    /// What to do: once, and nothing is read before it.
    Setup(Setup),
    /// The addresses and interfaces of this machine, before the setup and whenever they change. True:
    /// more of it follows.
    Place(Box<Place>, bool),
    /// Take a kept packet apart, by its number. True: somebody asked to see all of it, also what can be a
    /// secret (the bytes of its payload, the whole address of a request).
    Show(u64, bool),
    /// End the capture. The process ends too, unless `Setup::stay` keeps it: then when the pipe closes.
    Stop,
}

/// Which packets come as rows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum Rows {
    /// Every one: reading waits until they are taken. For a command that prints them, and for every
    /// file whose packets are printed: it doesn't run away.
    All,
    /// Every one of the first so many, then none.
    First(u64),
    /// For a list that shows the last ones: 2,000 a second at most while packets come, the newest first
    /// served. What was left out follows when there is time, and at the end, as long as the packet is one
    /// of the last [`crate::sys::capworker::KEEP_PACKETS`]. The others are counted.
    Newest,
    #[default]
    None,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    /// The filter as it was typed, "" for none.
    pub filter: String,
    pub rows: Rows,
    /// Stop after so many packets passed the filter, or so many seconds (0: no limit).
    pub count: u64,
    pub seconds: u64,
    /// Bytes kept of each packet, for the head of the capture file.
    pub snap: u32,
    /// Keep the last packets, and stay when the capture has ended, to take them apart (`Show`).
    pub stay: bool,
    /// For Network › Capture: every packet decoded, with the sums of hosts, names and protocols. Without
    /// it only flows are told, as the list of connections needs them.
    pub capture: bool,
    /// Rows with whole request lines, also what follows the `?`: somebody asked for it.
    pub whole: bool,
}

// ---------------------------------------------------------------- from it

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FromWorker {
    /// The first frame: its rights are given up.
    Hello(Rights),
    /// It can't do it, in a sentence. The last frame.
    Failed(String),
    Row(Box<Row>),
    /// With everything counted so far: it replaces what was told of the same id before.
    Flow(Box<Flow>),
    Host(Host),
    Name(Box<Name>),
    Proto(Proto),
    Shown(Shown),
    /// Once a second: it is alive, and how far it is.
    Beat(Beat),
    /// The capture is over.
    End(End),
}

/// A packet as a line.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// Its number among those that passed the filter, from 1.
    pub n: u64,
    pub sec: i64,
    pub nsec: u32,
    pub ifindex: i32,
    pub pkttype: u8,
    pub vlan: Option<u16>,
    pub len: u32,
    /// The IP protocol, when it can be read (6 TCP, 17 UDP): whose ends `src` and `dst` are.
    pub l4: u8,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub info: String,
    /// Kind and name, as Decoded has them.
    pub names: Vec<(String, String)>,
}

/// The sums of the Capture page.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub ip: IpAddr,
    pub sent: u64,
    pub received: u64,
    pub packets: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Name {
    pub kind: String,
    pub name: String,
    pub count: u64,
    /// Wall clock milliseconds.
    pub first: i64,
    pub last: i64,
    pub client: Option<IpAddr>,
    /// The connection it was seen in first, to find the program by.
    pub key: Option<Key>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proto {
    pub proto: String,
    pub packets: u64,
    pub bytes: u64,
}

/// A packet taken apart. Without layers and bytes: it isn't kept any more.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shown {
    pub n: u64,
    pub layers: Vec<Layer>,
    pub bytes: Vec<String>,
    /// Octets of it that `bytes` leaves out, because they can be a secret.
    pub hidden: u32,
    /// Whose octets they are, as far as that is sure: a word of proto::APPS, or "".
    pub app: Cow<'static, str>,
}

impl Shown {
    /// Leave out the fields that don't fit in one frame with the others: its limits alone would allow
    /// more than that.
    pub fn fit_one_frame(&mut self) {
        // JSON doubles a quote and a backslash; the lines of bytes take the rest
        let mut left = 40_000usize;
        let mut takes = |n: usize| {
            let fits = 2 * n + 8 <= left;
            if fits {
                left -= 2 * n + 8;
            }
            fits
        };
        self.layers.retain(|l| takes(l.name.len().min(NAME)));
        for l in &mut self.layers {
            l.fields.retain(|(k, v)| takes(k.len().min(NAME) + v.len().min(LINE)));
        }
        self.bytes.truncate(128);
    }
}

/// The counters. Each is the sum since the start.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Beat {
    pub read: u64,
    /// Those that passed the filter, and their bytes on the wire.
    pub passed: u64,
    pub bytes: u64,
    /// Packets the kernel dropped, its buffer being full.
    pub dropped: u64,
    /// Rows left out because nobody took them fast enough.
    pub rows_lost: u64,
    /// Packets a decoder failed on.
    pub undecodable: u64,
    /// Flows, hosts and names there was no room for.
    pub left_out: u64,
    pub file: Option<Saved>,
}

/// The capture file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Saved {
    pub packets: u64,
    pub bytes: u64,
    /// It reached its size and takes no more.
    pub full: bool,
    /// Why writing stopped otherwise (a full disk), "" if it didn't.
    pub trouble: String,
}

/// Why a capture ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Why {
    #[default]
    Asked,
    Seconds,
    Count,
    EndOfFile,
    /// `End::note` says it.
    Trouble,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct End {
    pub why: Why,
    /// What went wrong, or what to know about the file that was read; "" for nothing.
    pub note: String,
    pub counts: Beat,
    /// How long it ran.
    pub millis: u64,
    /// The time of the first and the last packet read, in milliseconds since 1970; 0 without one.
    pub first: i64,
    pub last: i64,
}

// ---------------------------------------------------------------- the limits, once

/// Something in a frame that has a limit.
pub enum Part<'a> {
    Text(&'a mut String, usize),
    /// A word of our own tables as it is sent, a text like any other as it arrives.
    Word(&'a mut Cow<'static, str>, usize),
    /// Since 1970.
    Seconds(&'a mut i64),
    Millis(&'a mut i64),
    Nanos(&'a mut u32),
    Count(&'a mut u64),
    /// Of an interface; 0 is none.
    Index(&'a mut i32),
    Vlan(&'a mut Option<u16>),
    /// How many entries, and how many there may be.
    List(&'a mut dyn Shorten, usize),
}

pub trait Shorten {
    fn count(&self) -> usize;
    fn shorten(&mut self, n: usize);
}

impl<T> Shorten for Vec<T> {
    fn count(&self) -> usize {
        self.len()
    }
    fn shorten(&mut self, n: usize) {
        self.truncate(n);
    }
}

/// Characters a terminal could obey, or that turn the direction of a text (the same as
/// crate::util::sanitize replaces).
fn unfit(c: char) -> bool {
    c.is_control() || matches!(c as u32, 0x202a..=0x202e | 0x2066..=0x2069)
}

/// A text made fit: no such character, and cut with "..." where it is too long.
fn fit(s: &mut String, max: usize) {
    if s.chars().any(unfit) {
        *s = s.chars().map(|c| if unfit(c) { '\u{fffd}' } else { c }).collect();
    }
    if s.len() > max {
        let mut at = max.saturating_sub(3);
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
        s.push_str("...");
    }
}

impl Part<'_> {
    fn make_fit(self) {
        match self {
            Part::Text(s, max) => fit(s, max),
            Part::Word(Cow::Borrowed(_), _) => {}
            Part::Word(Cow::Owned(s), max) => fit(s, max),
            Part::Seconds(t) => *t = (*t).clamp(0, TIME_MAX),
            Part::Millis(t) => *t = (*t).clamp(0, TIME_MAX * 1_000),
            Part::Nanos(n) => *n = (*n).min(999_999_999),
            Part::Count(n) => *n = (*n).min(COUNT_MAX),
            Part::Index(i) => *i = (*i).max(0),
            Part::Vlan(v) => *v = v.map(|x| x & 0x0fff),
            Part::List(l, max) => l.shorten(max),
        }
    }

    fn fits(&self) -> bool {
        match self {
            Part::Text(s, max) => s.len() <= *max && !s.chars().any(unfit),
            Part::Word(s, max) => s.len() <= *max && !s.chars().any(unfit),
            Part::Seconds(t) => (0..=TIME_MAX).contains(*t),
            Part::Millis(t) => (0..=TIME_MAX * 1_000).contains(*t),
            Part::Nanos(n) => **n <= 999_999_999,
            Part::Count(n) => **n <= COUNT_MAX,
            Part::Index(i) => **i >= 0,
            Part::Vlan(v) => v.is_none_or(|x| x <= 0x0fff),
            Part::List(l, max) => l.count() <= *max,
        }
    }
}

/// A frame: every part of it that has a limit, with a word for the message. Lists come before what is
/// in them.
pub trait Frame: Serialize + DeserializeOwned {
    fn parts(&mut self, each: &mut dyn FnMut(&'static str, Part));
}

impl Frame for ToWorker {
    fn parts(&mut self, each: &mut dyn FnMut(&'static str, Part)) {
        match self {
            ToWorker::Setup(s) => each("filter", Part::Text(&mut s.filter, FILTER)),
            ToWorker::Show(n, _) => each("count", Part::Count(n)),
            // the panel's own, made in pieces of the right size (`Worker::place`)
            ToWorker::Place(..) | ToWorker::Stop => {}
        }
    }
}

impl Beat {
    fn parts(&mut self, each: &mut dyn FnMut(&'static str, Part)) {
        for n in [&mut self.read, &mut self.passed, &mut self.bytes, &mut self.dropped, &mut self.rows_lost, &mut self.undecodable, &mut self.left_out] {
            each("count", Part::Count(n));
        }
        if let Some(f) = &mut self.file {
            each("count", Part::Count(&mut f.packets));
            each("count", Part::Count(&mut f.bytes));
            each("note", Part::Text(&mut f.trouble, NOTE));
        }
    }
}

impl Frame for FromWorker {
    fn parts(&mut self, each: &mut dyn FnMut(&'static str, Part)) {
        match self {
            FromWorker::Hello(r) => {
                each("notes", Part::List(&mut r.notes, 16));
                r.notes.iter_mut().for_each(|n| each("note", Part::Text(n, NOTE)));
            }
            FromWorker::Failed(s) => each("note", Part::Text(s, NOTE)),
            FromWorker::Row(r) => {
                each("count", Part::Count(&mut r.n));
                each("time", Part::Seconds(&mut r.sec));
                each("time", Part::Nanos(&mut r.nsec));
                each("interface", Part::Index(&mut r.ifindex));
                each("VLAN", Part::Vlan(&mut r.vlan));
                each("protocol", Part::Text(&mut r.proto, WORD));
                each("end", Part::Text(&mut r.src, END));
                each("end", Part::Text(&mut r.dst, END));
                each("line", Part::Text(&mut r.info, LINE));
                each("names", Part::List(&mut r.names, 16));
                for (kind, name) in &mut r.names {
                    each("kind of name", Part::Text(kind, WORD));
                    each("name", Part::Text(name, NAME_WRITTEN));
                }
            }
            FromWorker::Flow(f) => {
                for i in f.ifindex.iter_mut().chain(&mut f.down) {
                    each("interface", Part::Index(i));
                }
                each("VLAN", Part::Vlan(&mut f.vlan));
                each("protocol", Part::Word(&mut f.app, WORD));
                each("note", Part::Text(&mut f.note, NOTE));
                each("name", Part::Text(&mut f.name, NAME));
                for n in f.packets.iter_mut().chain(&mut f.payload).chain(&mut f.bytes) {
                    each("count", Part::Count(n));
                }
                each("time", Part::Millis(&mut f.first));
                each("time", Part::Millis(&mut f.last));
            }
            FromWorker::Host(h) => {
                for n in [&mut h.sent, &mut h.received, &mut h.packets] {
                    each("count", Part::Count(n));
                }
            }
            FromWorker::Name(n) => {
                each("kind of name", Part::Text(&mut n.kind, WORD));
                each("name", Part::Text(&mut n.name, NAME_WRITTEN));
                each("count", Part::Count(&mut n.count));
                each("time", Part::Millis(&mut n.first));
                each("time", Part::Millis(&mut n.last));
            }
            FromWorker::Proto(p) => {
                each("protocol", Part::Text(&mut p.proto, WORD));
                each("count", Part::Count(&mut p.packets));
                each("count", Part::Count(&mut p.bytes));
            }
            FromWorker::Shown(s) => {
                each("count", Part::Count(&mut s.n));
                each("layers", Part::List(&mut s.layers, 24));
                for l in &mut s.layers {
                    each("layer", Part::Text(&mut l.name, NAME));
                    each("fields", Part::List(&mut l.fields, 100));
                    for (k, v) in &mut l.fields {
                        each("field", Part::Text(k, NAME));
                        each("field", Part::Text(v, LINE));
                    }
                }
                each("lines", Part::List(&mut s.bytes, 128));
                s.bytes.iter_mut().for_each(|l| each("line", Part::Text(l, END)));
                each("protocol", Part::Word(&mut s.app, WORD));
            }
            FromWorker::Beat(b) => b.parts(each),
            FromWorker::End(e) => {
                each("note", Part::Text(&mut e.note, NOTE));
                each("count", Part::Count(&mut e.millis));
                each("time", Part::Millis(&mut e.first));
                each("time", Part::Millis(&mut e.last));
                e.counts.parts(each);
            }
        }
    }
}

/// Add a frame to `out`, made to fit the limits. False if it is still too long as a whole (a packet
/// of very many fields): nothing is added then.
pub fn encode<T: Frame>(m: &mut T, out: &mut Vec<u8>) -> bool {
    m.parts(&mut |_, p| p.make_fit());
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    let n = match serde_json::to_writer(&mut *out, m) {
        Ok(()) => out.len() - at - 4,
        Err(_) => usize::MAX,
    };
    if n > FRAME_MAX {
        out.truncate(at);
        return false;
    }
    out[at..at + 4].copy_from_slice(&(n as u32).to_le_bytes());
    true
}

/// The bytes received that aren't a whole frame yet. Its size is fixed: nothing the other end claims
/// makes it grow.
pub struct Inbox {
    buf: Vec<u8>,
    at: usize,
    end: usize,
}

impl Default for Inbox {
    fn default() -> Inbox {
        // a whole frame, and room for a full pipe (64 KiB) behind it
        Inbox { buf: vec![0; 2 * (FRAME_MAX + 4)], at: 0, end: 0 }
    }
}

impl Inbox {
    /// One read(2) of what is there: call it when poll says so, and `take` every frame before the next.
    /// Ok(0): the other end has closed its side.
    pub fn fill(&mut self, r: &mut impl Read) -> io::Result<usize> {
        if self.buf.len() - self.end < FRAME_MAX {
            self.buf.copy_within(self.at..self.end, 0);
            (self.at, self.end) = (0, self.end - self.at);
        }
        if self.end == self.buf.len() {
            return Err(io::Error::other("frames wait to be taken"));
        }
        let n = r.read(&mut self.buf[self.end..])?;
        self.end += n;
        Ok(n)
    }

    /// Would `take` have an answer, a frame or an error?
    pub fn has_frame(&self) -> bool {
        self.buf[self.at..self.end].split_first_chunk::<4>().is_some_and(|(len, rest)| {
            let len = u32::from_le_bytes(*len) as usize;
            len == 0 || len > FRAME_MAX || rest.len() >= len
        })
    }

    /// The next whole frame; None: there is none yet. After an error nothing more can be read: where
    /// the next frame begins isn't known, and whoever wrote it isn't ours.
    pub fn take<T: Frame>(&mut self) -> Result<Option<T>, String> {
        let waiting = &self.buf[self.at..self.end];
        let Some((len, rest)) = waiting.split_first_chunk::<4>() else { return Ok(None) };
        let len = u32::from_le_bytes(*len) as usize;
        if len == 0 || len > FRAME_MAX {
            return Err(format!("a frame of {len} bytes"));
        }
        let Some(body) = rest.get(..len) else { return Ok(None) };
        // the message of an unknown word quotes it: what it quotes is cleaned like any other text
        let mut m: T = serde_json::from_slice(body).map_err(|e| {
            let mut s = e.to_string();
            fit(&mut s, 160);
            format!("a frame that can't be read ({s})")
        })?;
        let mut bad = None;
        m.parts(&mut |what, p| {
            if bad.is_none() && !p.fits() {
                bad = Some(what);
            }
        });
        if let Some(what) = bad {
            return Err(format!("a frame with an impossible {what}"));
        }
        self.at += 4 + len;
        Ok(Some(m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::decode::NameBy;
    use crate::sys::flow::Over;
    use serde_json::Value;

    fn row() -> Row {
        Row { n: 7, sec: 1_700_000_000, nsec: 5, ifindex: 2, pkttype: 4, vlan: Some(12), len: 60, l4: 6, proto: "TLS".into(), src: "10.0.0.1:5".into(), dst: "[2001:db8::1]:443".into(), info: "ClientHello".into(), names: vec![("sni".into(), "example.com".into())] }
    }

    fn flow() -> Flow {
        let key = Key { l4: 6, a: "10.0.0.1:5".parse().unwrap(), b: "10.0.0.2:443".parse().unwrap() };
        Flow { id: 3, key, ours: Some(true), ifindex: [2, 3], out: [true, false], other: [false, true], down: [2, 4], vlan: Some(5), app: "tls".into(), sure: true, note: "1.3".into(), name: "example.com".into(), name_by: Some(NameBy::Tls), packets: [1, 2], payload: [3, 4], bytes: [5, 6], first: 1, last: 2, answered: true, ended: Some(Over::Reset), tried: 0 }
    }

    /// One of each, with everything in it that can be there.
    fn frames() -> Vec<FromWorker> {
        let beat = Beat { read: 9, passed: 8, bytes: 7, dropped: 1, rows_lost: 2, undecodable: 3, left_out: 4, file: Some(Saved { packets: 1, bytes: 2, full: true, trouble: "No space left on device".into() }) };
        vec![
            FromWorker::Hello(Rights { uid: 65534, gid: 65534, no_new_privs: true, seccomp: true, notes: vec!["a note".into()], ..Default::default() }),
            FromWorker::Failed("why".into()),
            FromWorker::Row(Box::new(row())),
            FromWorker::Flow(Box::new(flow())),
            FromWorker::Host(Host { ip: "2001:db8::1".parse().unwrap(), sent: 1, received: 2, packets: 3 }),
            FromWorker::Name(Box::new(Name { kind: "dns".into(), name: "example.com".into(), count: 1, first: 1, last: 2, client: Some("10.0.0.1".parse().unwrap()), key: Some(flow().key) })),
            FromWorker::Proto(Proto { proto: "TLS".into(), packets: 1, bytes: 2 }),
            FromWorker::Shown(Shown { n: 1, layers: vec![Layer { name: "IPv4".into(), fields: vec![("ttl".into(), "64".into())] }], bytes: vec!["0000  45".into()], hidden: 7, app: "http".into() }),
            FromWorker::Beat(beat.clone()),
            FromWorker::End(End { why: Why::Count, note: "n".into(), counts: beat, millis: 5, first: 6, last: 7 }),
        ]
    }

    fn read<T: Frame>(b: &[u8]) -> Result<Option<T>, String> {
        let mut i = Inbox::default();
        let mut b = b;
        while !b.is_empty() {
            i.fill(&mut b).unwrap();
        }
        i.take()
    }

    fn frame(json: &str) -> Vec<u8> {
        [&(json.len() as u32).to_le_bytes(), json.as_bytes()].concat()
    }

    #[test]
    fn every_frame_arrives_as_it_was_sent_and_not_before_it_is_whole() {
        for f in frames() {
            let mut b = Vec::new();
            assert!(encode(&mut f.clone(), &mut b));
            assert_eq!(read::<FromWorker>(&b).unwrap().unwrap(), f);
            for n in 0..b.len() {
                assert!(read::<FromWorker>(&b[..n]).unwrap().is_none(), "{n} of {}", b.len());
            }
        }
        let mut all = Vec::new();
        let place = Place { here: ["10.0.0.1".parse().unwrap()].into(), there: [(4, "172.17.0.2".parse().unwrap())].into(), inner: [4].into(), cards: [(2, 2)].into(), macs: [(2, [2, 0, 0, 0, 0, 1])].into(), shared: [2].into(), apart: [2].into(), ..Default::default() };
        for m in [ToWorker::Place(Box::new(place.clone()), true), ToWorker::Setup(Setup { filter: "port 53".into(), rows: Rows::First(7), count: 1, seconds: 2, snap: 3, stay: true, capture: true, whole: true }), ToWorker::Show(9, true), ToWorker::Stop] {
            assert!(encode(&mut m.clone(), &mut all));
        }
        // four in one read, taken one by one
        let mut i = Inbox::default();
        i.fill(&mut &all[..]).unwrap();
        assert_eq!(i.take(), Ok(Some(ToWorker::Place(Box::new(place), true))));
        assert!(matches!(i.take(), Ok(Some(ToWorker::Setup(s))) if s.filter == "port 53" && s.rows == Rows::First(7)));
        assert_eq!((i.take(), i.take(), i.take::<ToWorker>()), (Ok(Some(ToWorker::Show(9, true))), Ok(Some(ToWorker::Stop)), Ok(None)));
    }

    /// Root in a container can give it thousands of addresses: as many as go into one order, each as long as they get, fit a frame. An order
    /// that doesn't would end the reading.
    #[test]
    fn the_largest_place_fits_a_frame() {
        let ip = |n: usize| IpAddr::from((u128::MAX - n as u128).to_be_bytes());
        let many = |n: usize| i32::MAX - n as i32;
        let place = Place { here: (0..PLACE_MAX).map(ip).collect(), there: (0..PLACE_MAX).map(|n| (many(n), ip(n))).collect(), inner: (0..PLACE_MAX).map(many).collect(), ports: (0..PLACE_MAX).map(many).collect(), cards: (0..PLACE_MAX).map(|n| (many(n), many(n))).collect(), macs: (0..PLACE_MAX).map(|n| (many(n), [255 - (n >> 8) as u8, 255, 255, 255, 255, 255 - n as u8])).collect(), shared: (0..PLACE_MAX).map(many).collect(), apart: (0..PLACE_MAX).map(many).collect() };
        let mut b = Vec::new();
        assert!(encode(&mut ToWorker::Place(Box::new(place), true), &mut b) && b.len() > FRAME_MAX / 2, "{}", b.len());
    }

    /// Change the texts and the numbers of a frame one by one, wherever they stand.
    fn each_leaf(v: &Value, path: &str, f: &mut dyn FnMut(&str, &Value, &dyn Fn(Value) -> Value)) {
        fn put(root: &Value, path: &str, new: Value) -> Value {
            let mut r = root.clone();
            *r.pointer_mut(path).unwrap() = new;
            r
        }
        fn walk(root: &Value, v: &Value, path: String, f: &mut dyn FnMut(&str, &Value, &dyn Fn(Value) -> Value)) {
            match v {
                Value::Array(a) => a.iter().enumerate().for_each(|(i, x)| walk(root, x, format!("{path}/{i}"), f)),
                Value::Object(o) => o.iter().for_each(|(k, x)| walk(root, x, format!("{path}/{k}"), f)),
                leaf => f(&path, leaf, &|new| put(root, &path, new)),
            }
        }
        walk(v, v, path.into(), f);
    }

    #[test]
    fn every_text_and_number_of_every_frame_has_a_limit() {
        // wide on purpose: numbers that are only shown, and as wide as their type
        let free = ["/Flow/id", "/Hello/uid", "/Hello/gid", "/Hello/groups", "/Hello/caps", "/Hello/bounding", "/Row/len", "/Row/pkttype", "/Row/l4", "/Flow/key/l4", "/Flow/tried", "/Name/key/l4", "/Shown/hidden"];
        let (mut texts, mut numbers) = (0, 0);
        for f in frames() {
            let v = serde_json::to_value(&f).unwrap();
            assert!(read::<FromWorker>(&frame(&v.to_string())).is_ok());
            each_leaf(&v, "", &mut |path, leaf, with| {
                let refused = |new: Value| {
                    let r = read::<FromWorker>(&frame(&with(new.clone()).to_string()));
                    let e = r.expect_err(&format!("{path} may be {:.60}", new.to_string()));
                    assert!(e.len() < 300 && !e.chars().any(unfit), "{e:?}");
                };
                match leaf {
                    Value::String(_) => {
                        texts += 1;
                        for bad in ["\u{1b}[31m".to_string(), "a\u{202e}b".into(), "a\nb".into(), "\u{9b}2J".into(), "x".repeat(1_001)] {
                            refused(bad.into());
                        }
                    }
                    Value::Number(_) if !free.contains(&path) => {
                        numbers += 1;
                        refused(u64::MAX.into());
                        refused((-1).into());
                        refused(1.5.into());
                    }
                    _ => {}
                }
            });
        }
        assert!(texts >= 20 && numbers >= 30, "{texts} {numbers}");
    }

    #[test]
    fn what_our_own_side_sends_always_fits() {
        let long = "\u{1b}é".repeat(5_000);
        let mut r = row();
        (r.info, r.proto, r.sec, r.nsec, r.ifindex, r.vlan) = (long.clone(), "\u{7}".into(), -5, u32::MAX, -1, Some(0xffff));
        r.names = vec![(long.clone(), long.clone()); 1_000];
        let mut f = flow();
        (f.name, f.app, f.bytes, f.last) = (long.clone(), long.clone().into(), [u64::MAX; 2], i64::MAX);
        for m in [FromWorker::Row(Box::new(r)), FromWorker::Flow(Box::new(f)), FromWorker::Failed(long.clone())] {
            let mut b = Vec::new();
            assert!(encode(&mut m.clone(), &mut b));
            match read::<FromWorker>(&b).unwrap().unwrap() {
                FromWorker::Row(r) => {
                    assert!(r.info.len() <= LINE && r.info.starts_with("\u{fffd}é") && r.info.ends_with("...") && r.names.len() == 16);
                    assert_eq!((r.sec, r.nsec, r.ifindex, r.vlan, r.proto.as_str()), (0, 999_999_999, 0, Some(0x0fff), "\u{fffd}"));
                }
                FromWorker::Flow(f) => assert_eq!((f.last, f.bytes, f.app.len() <= WORD), (TIME_MAX * 1_000, [COUNT_MAX; 2], true)),
                FromWorker::Failed(s) => assert!(s.len() <= NOTE),
                _ => unreachable!(),
            }
        }
        // as a whole too long: nothing of it is sent
        let big = Shown { n: 1, layers: vec![Layer { name: "x".into(), fields: vec![("\\".repeat(200), "\"".repeat(900)); 100] }; 24], ..Default::default() };
        let mut b = vec![1, 2, 3];
        assert!(!encode(&mut FromWorker::Shown(big.clone()), &mut b));
        assert_eq!(b, [1, 2, 3]);
        let mut big = Shown { bytes: vec!["\\".repeat(200); 500], ..big };
        big.fit_one_frame();
        assert!(encode(&mut FromWorker::Shown(big), &mut b));
    }

    #[test]
    fn what_is_no_frame_is_refused_and_costs_nothing() {
        for len in [0u32, 65_537, 0x7fff_ffff, u32::MAX] {
            assert!(read::<FromWorker>(&len.to_le_bytes()).unwrap_err().contains("a frame of"), "{len}");
        }
        for bad in [
            "x",
            "{}",
            "null",
            "\"Beat\"",
            "{\"Run\":\"/bin/sh\"}",
            "{\"Failed\":\"a\"}x",
            "{\"Failed\":\"a\",\"Failed\":\"b\"}",
            "{\"Failed\":[\"a\"]}",
            "{\"Proto\":{\"proto\":\"x\",\"packets\":1}}",
            "{\"Proto\":{\"proto\":\"x\",\"packets\":1,\"bytes\":1,\"more\":1}}",
            "{\"Proto\":{\"proto\":\"x\",\"packets\":1,\"packets\":1,\"bytes\":1}}",
            "{\"Host\":{\"ip\":\"example.com\",\"sent\":1,\"received\":1,\"packets\":1}}",
            "{\"Failed\":\"\\ud800\"}",
        ] {
            assert!(read::<FromWorker>(&frame(bad)).is_err(), "{bad}");
        }
        assert!(read::<FromWorker>(&frame(&"[".repeat(FRAME_MAX))).is_err());
        assert!(read::<FromWorker>(&[&4u32.to_le_bytes()[..], b"\xff\xfe\xfd\xfc"].concat()).is_err());
        // only the panel gives orders
        assert!(read::<ToWorker>(&frame("{\"Hello\":{}}")).is_err() && read::<ToWorker>(&frame("{\"Setup\":{\"filter\":\"\",\"rows\":\"Many\",\"count\":0,\"seconds\":0,\"snap\":0,\"stay\":false,\"capture\":false,\"whole\":false}}")).is_err());
        // a frame that never ends, a byte at a time: the buffer stays as it is
        let mut i = Inbox::default();
        let size = i.buf.len();
        i.fill(&mut &(FRAME_MAX as u32).to_le_bytes()[..]).unwrap();
        for _ in 0..FRAME_MAX - 1 {
            i.fill(&mut &b" "[..]).unwrap();
            assert_eq!(i.take::<FromWorker>(), Ok(None));
        }
        assert_eq!((i.buf.len(), i.end - i.at), (size, FRAME_MAX + 3));
    }

    /// Bytes changed, cut and doubled at random: an error or a frame within the limits, never a panic.
    #[test]
    fn random_bytes_do_no_harm() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let good: Vec<Vec<u8>> = frames()
            .into_iter()
            .map(|mut f| {
                let mut b = Vec::new();
                encode(&mut f, &mut b);
                b
            })
            .collect();
        let mut taken = 0;
        for _ in 0..20_000 {
            let mut b = good[rnd(good.len())].clone();
            for _ in 0..1 + rnd(3) {
                let at = 4 + rnd(b.len() - 4);
                match rnd(3) {
                    0 => b[at] = rnd(256) as u8,
                    1 => drop(b.remove(at)),
                    _ => b.insert(at, b[at]),
                }
            }
            let n = (b.len() - 4) as u32;
            b[..4].copy_from_slice(&n.to_le_bytes());
            if let Ok(Some(mut f)) = read::<FromWorker>(&b) {
                taken += 1;
                f.parts(&mut |what, p| assert!(p.fits(), "{what}"));
            }
        }
        assert!(taken > 100, "{taken}");
    }
}
