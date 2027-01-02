// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The process that reads packets, and the side of the panel that starts it, listens and ends it.
//!
//! The panel (root) opens the packet socket or the file to read, and the file to save to. It starts
//! this same program again through /proc/self/exe (which works also when the file was replaced or
//! deleted) as `capture-worker socket=5 save=6:104857600`, with those descriptors, two pipes and an
//! empty environment. The process gives up its rights (caprights.rs), says so (Hello), is told what to
//! do (Setup), and only then looks at the first packet. What it finds it sends as frames (capwire.rs).
//!
//! In the process (`main`, `Work`): the source is emptied first, 512 packets at a time, then the pipes
//! are seen to. Nothing waits for a reader that doesn't read: rows of packets are left out and counted,
//! a flow is told again with its newest numbers once the last ones have left. Only `Rows::All` and
//! `Rows::First` wait. For `Rows::Newest` a packet is only filtered, added up and kept as it comes; its line
//! is written when it is told, so that a flood costs no more than what somebody can look at.
//!
//! In the panel (`Worker`): start and `next` belong to one thread, because the process ends with the
//! thread that started it (prctl(2), PR_SET_PDEATHSIG); the type can't be sent to another. Every frame
//! is checked, and the first one that can't be ours ends the process, as does a silence of half a minute.
//!
//! Decoding is the coordinator's part (`Look`); nothing in there may open a file, look up a name or the
//! time zone, or start a thread: the filter ends the process for it.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use crate::sys::caprights::{self, Keep, Plain, Rights, Wait};
use crate::sys::capwire::{encode, Beat, End, FromWorker, Inbox, Row, Rows, Saved, Setup, Shown, ToWorker, Why, FILTER, PLACE_MAX};
use crate::sys::decode::{Layer, Packet, LINKTYPE_ETHERNET, LINKTYPE_IPV4, LINKTYPE_IPV6, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2, LINKTYPE_LOOP, LINKTYPE_NULL, LINKTYPE_RAW};
use crate::sys::flow::Place;
use crate::sys::hello::Hello;
use crate::sys::pcapfile;

/// The word that makes this program the process that reads packets: its first argument.
pub const WORD: &str = "capture-worker";
/// Packets kept to be told and taken apart, and how much of each.
pub const KEEP_PACKETS: usize = 5_000;
pub const KEEP_BYTES: usize = 2_048;
/// Rows of packets a second, for `Rows::Newest`, and at a time.
const ROWS_A_SECOND: u32 = 2_000;
const ROWS_AT_ONCE: u32 = 300;
/// How long they wait for more of them: when packets go on coming, and when none waits.
const ROWS_REST: Duration = Duration::from_millis(150);
const ROWS_CALM: Duration = Duration::from_millis(20);
/// Packets read before the pipes are looked at again.
const TURN: usize = 512;
/// Bytes that may wait for the reader: rows only up to the first, everything else up to the second.
const ROWS_WAIT: usize = 64 << 10;
const ALL_WAIT: usize = 256 << 10;
/// The panel's patience: for the first frame, for any frame, and for the end once it was asked for.
const HELLO: Duration = Duration::from_secs(5);
/// (Nobody starts it again, and a list can look closer for days: a virtual machine whose host is overloaded can have one of its
/// processors stand still for more than ten seconds while the others run.)
const SILENCE: Duration = Duration::from_secs(30);
const ENDING: Duration = Duration::from_secs(2);
/// All the time `next` gives it to come to an end once it was asked to, whatever it still sends.
const ENDED: Duration = Duration::from_secs(10);
/// Frames it may still send after it was asked to stop: a full pipe, and every flow, host and name.
const LATE: u32 = 200_000;
const SECOND: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------- what the coordinator fills in

/// What came from a source.
pub enum Got {
    /// The one that was handed over is filled in.
    Packet,
    /// None waits now.
    Nothing,
    /// There will be none any more (the end of a file); the text is what to know about it, "" for nothing.
    Over(String),
}

/// Where packets come from. Made before the rights are given up, so it may look at the interfaces and
/// set the socket up then; it reads no packet before `next`, and holds no other descriptor.
pub trait Source {
    /// To wait for; None: there is no need to wait (a file).
    fn fd(&self) -> Option<BorrowedFd<'_>>;
    /// The next packet into `p`, whose memory is used again, without waiting for one: recvmsg or
    /// recvfrom with MSG_DONTWAIT, or read.
    fn next(&mut self, p: &mut Packet) -> Result<Got, String>;
    /// How many the kernel has dropped so far.
    fn dropped(&mut self) -> u64 {
        0
    }
    /// So many octets of each packet are wanted (`Setup::snap`): told before the first `next`.
    fn snap(&mut self, _: usize) {}
}

/// What was known of a packet as it came, and is needed to write it out later.
#[derive(Clone, Debug, Default)]
pub struct Mark {
    /// Its connection's protocol, when that is sure.
    pub app: Option<&'static str>,
    pub to_server: Option<bool>,
    /// The ClientHello that was whole with it.
    pub hello: Option<Box<Hello>>,
}

/// The text of a row: the rest is in the packet.
#[derive(Clone, Debug, Default)]
pub struct Line {
    pub mark: Mark,
    pub l4: u8,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub info: String,
    pub names: Vec<(String, String)>,
}

/// A packet taken apart: its layers, lines of its bytes, and how many of those are left out because they
/// can be a secret, in which protocol.
#[derive(Clone, Debug, Default)]
pub struct Apart {
    pub layers: Vec<Layer>,
    pub bytes: Vec<String>,
    pub hidden: u32,
    pub app: &'static str,
}

/// What is made of the packets: filter, decoders, flows. Texts needn't be cleaned or cut here,
/// capwire does it. A panic in here is caught, and the packet counted as undecodable.
pub trait Look {
    /// The setup, before the first packet: the filter is read here. An error ends it, with its text.
    fn begin(&mut self, s: &Setup) -> Result<(), String>;
    /// The addresses and interfaces of this machine: before `begin`, and when they change.
    fn place(&mut self, _: Place) {}
    /// A packet. None: the filter leaves it out. Its line only if `row` asks for one (else an empty one with
    /// its mark).
    fn packet(&mut self, p: &Packet, row: bool) -> Option<Line>;
    /// The line of a kept packet.
    fn line(&mut self, _: &Packet, m: &Mark) -> Line {
        Line { mark: m.clone(), ..Line::default() }
    }
    /// A second has passed, with packets or without: not called for a file, whose clock is its packets'.
    fn tick(&mut self) {}
    /// Flows seen for the first time since this was asked last: they are told at once.
    fn fresh(&mut self) -> Vec<FromWorker>;
    /// Flows and sums that changed since this was asked last: once a second at most, and only when
    /// everything told before has left.
    fn changed(&mut self) -> Vec<FromWorker>;
    /// The capture is over: everything that wasn't told yet, however much it is.
    fn finish(&mut self) -> Vec<FromWorker> {
        self.changed()
    }
    /// A kept packet, taken apart; `whole`: also what can be a secret.
    fn show(&mut self, _: &Packet, _: &Mark, _whole: bool) -> Apart {
        Apart::default()
    }
    /// Flows, hosts and names there was no room for so far.
    fn left_out(&self) -> u64 {
        0
    }
}

/// The two pieces that main() hands over.
pub struct Parts {
    /// A source from the packet socket.
    pub live: fn(OwnedFd) -> Result<Box<dyn Source>, String>,
    pub look: fn() -> Box<dyn Look>,
}

// ---------------------------------------------------------------- the process

/// How it was called.
#[derive(Debug, Default, PartialEq)]
struct Given {
    source: RawFd,
    live: bool,
    save: Option<(RawFd, u64)>,
    nice: bool,
}

/// `socket=N` or `file=N`, then `save=N:BYTES` and `nice`, in any order, each once.
fn given(args: &[String]) -> Option<Given> {
    let mut g = Given::default();
    for a in args {
        match a.split_once('=') {
            Some((k @ ("socket" | "file"), n)) if g.source == 0 => (g.source, g.live) = (n.parse().ok()?, k == "socket"),
            Some(("save", v)) if g.save.is_none() => {
                let (n, max) = v.split_once(':')?;
                g.save = Some((n.parse().ok()?, max.parse().ok()?));
            }
            None if a == "nice" && !g.nice => g.nice = true,
            _ => return None,
        }
    }
    (g.source > 2).then_some(g)
}

/// The process that reads packets: main() calls this first of all when its first argument is `WORD`,
/// with the arguments after it.
pub fn main(args: impl Iterator<Item = OsString>, parts: &Parts) -> ExitCode {
    let args: Option<Vec<String>> = args.map(|a| a.into_string().ok()).collect();
    let Some(g) = args.as_deref().and_then(given) else {
        eprintln!("{WORD} is started by ctrlpanel itself, to read packets without rights");
        return ExitCode::from(2);
    };
    // what a decoder trips over is counted, not printed: nobody reads this process's error output
    std::panic::set_hook(Box::new(|_| {}));
    caprights::call_it(c"ctrlpanel-cap");
    let (input, output) = (std::io::stdin(), std::io::stdout());
    match prepare(&g, parts).and_then(|(rights, src, look, save)| {
        let mut w = Work::new(src, look, save, input.as_fd(), output.as_fd());
        w.tell(FromWorker::Hello(rights));
        w.run()
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // the pipe is empty or nearly so at this point: this small frame fits
            let mut b = Vec::new();
            encode(&mut FromWorker::Failed(e), &mut b);
            let _ = Plain(output.as_fd()).write_all(&b);
            ExitCode::from(1)
        }
    }
}

type Ready = (Rights, Box<dyn Source>, Box<dyn Look>, Option<(File, u64)>);

/// Take what was handed over, and give up the rights. Not a byte of a packet or of the file to read is
/// looked at in here.
fn prepare(g: &Given, parts: &Parts) -> Result<Ready, String> {
    let numbers: Vec<RawFd> = [g.source].into_iter().chain(g.save.map(|s| s.0)).collect();
    let mut fds = caprights::inherited(&numbers)?.into_iter();
    let first = fds.next().ok_or("no source of packets")?;
    let save = fds.next().zip(g.save).map(|(fd, s)| (File::from(fd), s.1));
    let src: Box<dyn Source> = if g.live { (parts.live)(first)? } else { Box::new(FromFile { file: Some(File::from(first)), reader: None }) };
    let look = (parts.look)();
    caprights::dont_wait(std::io::stdout().as_fd()).map_err(|e| format!("the pipe to the panel: {e}"))?;
    let rights = caprights::give_up(&Keep { open: numbers, file: g.save, nice: g.nice })?;
    Ok((rights, src, look, save))
}

/// The packets of a capture file. Also its head is read only behind the filter: anyone may have
/// written it.
struct FromFile {
    file: Option<File>,
    reader: Option<pcapfile::Reader>,
}

impl Source for FromFile {
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }

    fn next(&mut self, p: &mut Packet) -> Result<Got, String> {
        if let Some(f) = self.file.take() {
            self.reader = Some(pcapfile::Reader::from_file(f, "the file")?);
        }
        let Some(r) = &mut self.reader else { return Ok(Got::Over(String::new())) };
        if let Some(n) = r.next_packet() {
            *p = n;
            return Ok(Got::Packet);
        }
        let known = [LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LOOP, LINKTYPE_LINUX_SLL, LINKTYPE_IPV4, LINKTYPE_IPV6, LINKTYPE_LINUX_SLL2];
        // a file can claim any number of them
        let unknown: Vec<String> = r.links.iter().filter(|l| !known.contains(l)).take(8).map(|l| l.to_string()).collect();
        Ok(Got::Over(match (r.note.take(), unknown.is_empty()) {
            (Some(n), _) => n,
            (None, false) => format!("link type {} isn't decoded: those packets show as their bytes only", unknown.join(", ")),
            _ => String::new(),
        }))
    }
}

/// Frames on their way out, as bytes: written as far as the pipe takes them.
#[derive(Default)]
struct Out {
    buf: Vec<u8>,
    at: usize,
}

impl Out {
    fn waiting(&self) -> usize {
        self.buf.len() - self.at
    }

    /// Write what the pipe takes now; false: whoever read it has gone.
    fn flush(&mut self, w: &mut impl Write) -> bool {
        while self.waiting() > 0 {
            match w.write(&self.buf[self.at..]) {
                Ok(0) => return false,
                Ok(n) => self.at += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return false,
            }
        }
        if self.waiting() == 0 {
            self.buf.clear();
            self.at = 0;
        } else if self.at >= ALL_WAIT {
            self.buf.drain(..self.at);
            self.at = 0;
        }
        true
    }
}

#[derive(PartialEq)]
enum Stage {
    /// No setup yet.
    Waiting,
    Reading,
    /// The last flows and sums leave, then End.
    Ending,
    Over,
}

struct Work<'a> {
    src: Option<Box<dyn Source>>,
    look: Box<dyn Look>,
    save: Option<(File, u64)>,
    pcap: Option<pcapfile::Writer>,
    input: BorrowedFd<'a>,
    output: BorrowedFd<'a>,
    inbox: Inbox,
    out: Out,
    /// Frames to send once there is room, the next first.
    told: VecDeque<FromWorker>,
    setup: Setup,
    /// The pieces of a `Place` that isn't whole yet.
    place: Place,
    stage: Stage,
    end: End,
    kept: VecDeque<Kept>,
    /// How many of those have no row yet (`Rows::Newest`), and when some were told last.
    untold: usize,
    rows_at: Instant,
    /// Rows that may be told now, in thousandths.
    may: u32,
    counts: Beat,
    /// Milliseconds of the first and the last packet read.
    span: Option<(i64, i64)>,
    started: Instant,
    second: Instant,
}

/// One of the last packets.
struct Kept {
    n: u64,
    p: Packet,
    mark: Mark,
    /// Its row was told, or nobody wants rows.
    told: bool,
}

const FAILED: &str = "a decoder failed on this packet";

fn row_of(n: u64, p: &Packet, line: Line) -> Box<Row> {
    let Line { mark: _, l4, proto, src, dst, info, names } = line;
    Box::new(Row { n, sec: p.sec, nsec: p.nsec, ifindex: p.ifindex, pkttype: p.pkttype, vlan: p.vlan, len: p.len, l4, proto, src, dst, info, names })
}

/// What a decoder gives, or None when it panicked.
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

impl<'a> Work<'a> {
    fn new(src: Box<dyn Source>, look: Box<dyn Look>, save: Option<(File, u64)>, input: BorrowedFd<'a>, output: BorrowedFd<'a>) -> Work<'a> {
        let now = Instant::now();
        Work {
            src: Some(src),
            look,
            save,
            pcap: None,
            input,
            output,
            inbox: Inbox::default(),
            out: Out::default(),
            told: VecDeque::new(),
            setup: Setup::default(),
            place: Place::default(),
            stage: Stage::Waiting,
            end: End::default(),
            kept: VecDeque::new(),
            untold: 0,
            rows_at: now,
            may: ROWS_AT_ONCE * 1_000,
            counts: Beat::default(),
            span: None,
            started: now,
            second: now,
        }
    }

    fn tell(&mut self, m: FromWorker) {
        self.told.push_back(m);
    }

    /// Every row is wanted, and the reader is behind: nothing more is read until it has caught up.
    fn held(&self) -> bool {
        self.each_row() && self.out.waiting() >= ALL_WAIT / 2
    }

    /// The next packet's row is told at once, whatever that takes.
    fn each_row(&self) -> bool {
        match self.setup.rows {
            Rows::All => true,
            Rows::First(n) => self.counts.passed < n,
            Rows::Newest | Rows::None => false,
        }
    }

    /// Until it is told to end, or nobody listens any more.
    fn run(&mut self) -> Result<(), String> {
        let mut input = false;
        loop {
            if input && !self.commands()? {
                // the panel has closed its end, or has gone: what was captured is still written
                self.settle();
                return Ok(());
            }
            let mut idle = true;
            if self.stage == Stage::Reading {
                idle = self.read();
                self.newest_rows(idle);
                self.each_second();
            }
            if !self.send() {
                self.settle();
                return Ok(());
            }
            if !self.setup.stay && self.stage == Stage::Over && self.told.is_empty() && self.out.waiting() == 0 {
                return Ok(());
            }
            // what is on the disk when somebody kills this process: everything read before it slept
            if idle && self.stage == Stage::Reading {
                self.write_file();
            }
            input = self.wait(idle)?;
        }
    }

    /// Sleep until there is something to do; true: there is something on the input.
    fn wait(&self, idle: bool) -> Result<bool, String> {
        let reading = self.stage == Stage::Reading;
        let held = self.held();
        let time = match () {
            () if reading && !held && !idle => Some(Duration::ZERO),
            () if reading => {
                let now = Instant::now();
                // rows that wait are told before the second is over
                let rows = if self.untold > 0 && self.out.waiting() == 0 { ROWS_CALM } else { SECOND };
                Some(self.second.saturating_duration_since(now).min(rows))
            }
            () => None,
        };
        let mut w = vec![Wait { fd: self.input, want: libc::POLLIN, got: 0 }, Wait { fd: self.output, want: if self.out.waiting() > 0 { libc::POLLOUT } else { 0 }, got: 0 }];
        if let Some(fd) = self.src.as_ref().and_then(|s| s.fd())
            && reading
            && !held
        {
            w.push(Wait { fd, want: libc::POLLIN, got: 0 });
        }
        caprights::poll(&mut w, time).map_err(|e| format!("waiting: {e}"))?;
        // a reader that has gone shows on the output first: then the input is at its end too, or the
        // next write says it
        Ok(w[0].got != 0 || w[1].got & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
    }

    /// Take what the panel says; false: it has closed the pipe.
    fn commands(&mut self) -> Result<bool, String> {
        // called when there is something, or the end: this read doesn't wait then
        let mut w = [Wait { fd: self.input, want: libc::POLLIN, got: 0 }];
        caprights::poll(&mut w, Some(Duration::ZERO)).map_err(|e| format!("waiting: {e}"))?;
        if w[0].got == 0 {
            // it was the output: nobody reads any more
            return Ok(false);
        }
        match self.inbox.fill(&mut Plain(self.input)) {
            Ok(0) => return Ok(false),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => return Ok(true),
            Err(_) => return Ok(false),
        }
        while let Some(m) = self.inbox.take::<ToWorker>()? {
            match m {
                ToWorker::Setup(s) if self.stage == Stage::Waiting => {
                    guarded(|| self.look.begin(&s)).unwrap_or(Err("the filter can't be read".into()))?;
                    if let Some(src) = &mut self.src {
                        src.snap(s.snap as usize);
                    }
                    if let Some((f, max)) = self.save.take() {
                        self.counts.file = Some(Saved::default());
                        match pcapfile::Writer::from_file(f, s.snap, max) {
                            Ok(w) => self.pcap = Some(w),
                            Err(e) => self.file_trouble(&e),
                        }
                    }
                    self.setup = s;
                    self.stage = Stage::Reading;
                    self.started = Instant::now();
                    self.second = self.started + SECOND;
                }
                ToWorker::Setup(_) => return Err("a second setup".into()),
                ToWorker::Place(p, more) => {
                    self.place.here.extend(p.here);
                    self.place.there.extend(p.there);
                    self.place.inner.extend(p.inner);
                    self.place.ports.extend(p.ports);
                    self.place.cards.extend(p.cards);
                    self.place.macs.extend(p.macs);
                    self.place.shared.extend(p.shared);
                    self.place.apart.extend(p.apart);
                    if !more {
                        let p = std::mem::take(&mut self.place);
                        guarded(|| self.look.place(p));
                    }
                }
                ToWorker::Show(n, whole) => {
                    let s = self.show(n, whole);
                    self.told.push_front(s);
                }
                ToWorker::Stop if self.stage == Stage::Waiting => return Ok(false),
                // one that has ended by itself meanwhile stays ended, and stays
                ToWorker::Stop => self.over(Why::Asked, String::new()),
            }
        }
        Ok(true)
    }

    /// Empty the source, one turn. True: nothing more waits there.
    fn read(&mut self) -> bool {
        if self.setup.seconds > 0 && self.started.elapsed().as_secs() >= self.setup.seconds {
            self.over(Why::Seconds, String::new());
            return true;
        }
        let mut p = Packet::default();
        for _ in 0..TURN {
            if self.held() {
                break;
            }
            let Some(src) = &mut self.src else { return true };
            match src.next(&mut p) {
                Ok(Got::Packet) => self.packet(&p),
                Ok(Got::Nothing) => return true,
                Ok(Got::Over(note)) => {
                    self.over(Why::EndOfFile, note);
                    return true;
                }
                Err(e) => {
                    self.over(Why::Trouble, e);
                    return true;
                }
            }
            if self.setup.count > 0 && self.counts.passed >= self.setup.count {
                self.over(Why::Count, String::new());
                return true;
            }
        }
        false
    }

    fn packet(&mut self, p: &Packet) {
        self.counts.read += 1;
        // a file may say anything about its time
        let t = p.sec.saturating_mul(1_000).saturating_add(i64::from(p.nsec / 1_000_000));
        self.span = Some(self.span.map_or((t, t), |(a, b)| (a.min(t), b.max(t))));
        let row = self.each_row();
        let line = match guarded(|| self.look.packet(p, row)) {
            Some(None) => return,
            Some(Some(l)) => l,
            None => {
                // it is there, and saved, even if nobody can say what it is
                self.counts.undecodable += 1;
                Line { info: FAILED.into(), ..Default::default() }
            }
        };
        self.counts.passed += 1;
        self.counts.bytes += u64::from(p.len);
        let n = self.counts.passed;
        if let Some(w) = &mut self.pcap
            && let Err(e) = w.write(p)
        {
            self.file_trouble(&e);
        }
        let newest = self.setup.rows == Rows::Newest;
        let mark = if row { self.row(n, p, line) } else { line.mark };
        if self.setup.stay || newest {
            // the memory of the one that has to go is used again
            let mut k = if self.kept.len() >= KEEP_PACKETS { self.kept.pop_front() } else { None }.unwrap_or_else(|| Kept { n, p: Packet::default(), mark: Mark::default(), told: true });
            if !k.told {
                self.untold -= 1;
                self.counts.rows_lost += 1;
            }
            (k.n, k.mark, k.told) = (n, mark, !newest);
            self.untold += usize::from(newest);
            let (mut addr, mut data) = (std::mem::take(&mut k.p.addr), std::mem::take(&mut k.p.data));
            addr.clear();
            addr.extend_from_slice(&p.addr);
            data.clear();
            data.extend_from_slice(&p.data[..p.data.len().min(KEEP_BYTES)]);
            k.p = Packet { sec: p.sec, nsec: p.nsec, ifindex: p.ifindex, hatype: p.hatype, pkttype: p.pkttype, proto: p.proto, addr, data, len: p.len, vlan: p.vlan };
            self.kept.push_back(k);
        }
    }

    /// Tell a row; the mark comes back.
    fn row(&mut self, n: u64, p: &Packet, line: Line) -> Mark {
        encode(&mut FromWorker::Row(row_of(n, p, line.clone())), &mut self.out.buf);
        line.mark
    }

    /// `Rows::Newest`: the rows of kept packets that weren't told yet, the last ones first served.
    fn newest_rows(&mut self, idle: bool) {
        let since = self.rows_at.elapsed();
        if self.stage != Stage::Reading || self.untold == 0 || since < if idle { ROWS_CALM } else { ROWS_REST } || self.out.waiting() >= ROWS_WAIT {
            return;
        }
        self.rows_at = Instant::now();
        self.may = (since.as_millis().min(1_000) as u32 * ROWS_A_SECOND).saturating_add(self.may).min(ROWS_AT_ONCE * 1_000);
        let rows = self.rows_of_kept((self.may / 1_000) as usize);
        self.may -= rows.len() as u32 * 1_000;
        for mut r in rows {
            encode(&mut r, &mut self.out.buf);
        }
    }

    /// So many of them at most, in the order they came.
    fn rows_of_kept(&mut self, max: usize) -> Vec<FromWorker> {
        let mut rows = vec![];
        for k in self.kept.iter_mut().rev() {
            if self.untold == 0 || rows.len() >= max {
                break;
            }
            if !k.told {
                k.told = true;
                self.untold -= 1;
                let line = guarded(|| self.look.line(&k.p, &k.mark)).unwrap_or_else(|| Line { info: FAILED.into(), ..Default::default() });
                rows.push(FromWorker::Row(row_of(k.n, &k.p, line)));
            }
        }
        rows.reverse();
        rows
    }

    /// Once a second: what changed, a beat, and the file.
    fn each_second(&mut self) {
        let now = Instant::now();
        if self.stage != Stage::Reading || now < self.second {
            return;
        }
        self.second = now + SECOND;
        self.write_file();
        self.look_around();
        if self.src.as_ref().is_some_and(|s| s.fd().is_some()) {
            guarded(|| self.look.tick());
        }
        if self.told.is_empty() && self.out.waiting() < ROWS_WAIT {
            self.told.extend(guarded(|| self.look.changed()).unwrap_or_default());
        }
        if self.out.waiting() < ALL_WAIT {
            encode(&mut FromWorker::Beat(self.counts.clone()), &mut self.out.buf);
        }
    }

    /// The counters others keep.
    fn look_around(&mut self) {
        if let Some(s) = &mut self.src {
            self.counts.dropped = s.dropped();
        }
        self.counts.left_out = guarded(|| self.look.left_out()).unwrap_or_default();
    }

    /// Hand the pipe what it takes; false: nobody reads any more.
    fn send(&mut self) -> bool {
        // a new flow is told before anything that waits: the panel has to find its program while that
        // lives. A few at a time, so a scan with a slow reader doesn't pile up here.
        if self.stage == Stage::Reading && self.told.len() < 1_000 {
            for m in guarded(|| self.look.fresh()).unwrap_or_default().into_iter().rev() {
                self.told.push_front(m);
            }
        }
        loop {
            while self.out.waiting() < ALL_WAIT {
                let Some(mut m) = self.told.pop_front() else { break };
                encode(&mut m, &mut self.out.buf);
            }
            if self.stage == Stage::Ending && self.told.is_empty() {
                self.stage = Stage::Over;
                self.told.push_back(FromWorker::End(self.end.clone()));
                continue;
            }
            let before = self.out.waiting();
            if !self.out.flush(&mut Plain(self.output)) {
                return false;
            }
            // go on as long as the pipe takes everything
            if self.out.waiting() > 0 || self.told.is_empty() || before == 0 {
                return true;
            }
        }
    }

    /// The capture ends: the socket goes at once (and promiscuous mode with it), the last numbers leave.
    fn over(&mut self, why: Why, note: String) {
        if self.stage != Stage::Reading {
            return;
        }
        self.look_around();
        self.src = None;
        self.settle();
        let rows = self.rows_of_kept(KEEP_PACKETS);
        self.told.extend(rows);
        for m in guarded(|| self.look.fresh()).unwrap_or_default().into_iter().chain(guarded(|| self.look.finish()).unwrap_or_default()) {
            self.told.push_back(m);
        }
        let (first, last) = self.span.unwrap_or_default();
        self.end = End { why, note, counts: self.counts.clone(), millis: self.started.elapsed().as_millis() as u64, first, last };
        self.stage = Stage::Ending;
    }

    fn show(&mut self, n: u64, whole: bool) -> FromWorker {
        // numbers follow each other without a gap
        let at = self.kept.front().and_then(|f| n.checked_sub(f.n)).and_then(|i| usize::try_from(i).ok());
        let mut s = Shown { n, ..Default::default() };
        if let Some(k) = at.and_then(|i| self.kept.get(i)) {
            let a = guarded(|| self.look.show(&k.p, &k.mark, whole)).unwrap_or_else(|| Apart { layers: vec![Layer { name: FAILED.into(), fields: vec![] }], ..Default::default() });
            (s.layers, s.bytes, s.hidden, s.app) = (a.layers, a.bytes, a.hidden, a.app.into());
        }
        s.fit_one_frame();
        FromWorker::Shown(s)
    }

    /// Write the packets that wait to the file.
    fn write_file(&mut self) {
        if let Some(w) = &mut self.pcap
            && let Err(e) = w.flush()
        {
            self.file_trouble(&e);
        }
        self.count_file();
    }

    fn count_file(&mut self) {
        if let (Some(w), Some(f)) = (&self.pcap, &mut self.counts.file) {
            (f.packets, f.bytes, f.full) = (w.packets, w.bytes, w.full && f.trouble.is_empty());
        }
    }

    fn file_trouble(&mut self, e: &std::io::Error) {
        if let Some(f) = &mut self.counts.file
            && f.trouble.is_empty()
        {
            f.trouble = e.to_string();
        }
        self.count_file();
    }

    /// The file as it will stay, closed.
    fn settle(&mut self) {
        self.write_file();
        self.pcap = None;
    }
}

// ---------------------------------------------------------------- the panel's side

/// A sentence that comes from the process: it has read what strangers sent, so nobody may take it for the
/// panel's own.
pub fn says(what: &str) -> String {
    format!("the process that reads packets says: {what}")
}

/// What the process reads.
pub enum Feed {
    /// A packet socket, bound and set up.
    Socket(OwnedFd),
    /// A capture file, open for reading; nothing was read from it.
    File(File),
}

/// What it is started with.
pub struct Order {
    pub feed: Feed,
    /// A new, empty file for the packets, and how large it may get.
    pub save: Option<(File, u64)>,
    /// Give way to everything else on the machine.
    pub nice: bool,
    /// The addresses and interfaces of this machine, if the flows need them.
    pub place: Option<Place>,
    pub setup: Setup,
    /// Is this a protocol's word (proto::APPS)? Another one in a flow is a lie.
    pub known: fn(&str) -> bool,
}

/// The process that reads packets, seen from the panel. Dropping it ends it.
pub struct Worker {
    child: Child,
    to: Option<ChildStdin>,
    from: ChildStdout,
    inbox: Inbox,
    rights: Rights,
    known: fn(&str) -> bool,
    /// How long nothing came although it was waited for.
    silent: Duration,
    looked: Instant,
    /// Packets asked for and not answered yet.
    asked: Vec<u64>,
    stopping: bool,
    /// How long `next` has taken since then.
    ending: Duration,
    /// Frames since it was asked to stop: it has a limited number of them left to say.
    late: u32,
    over: bool,
    /// Why it was ended, for whoever asks again.
    gone: Option<String>,
    /// Bound to the thread that starts it: the process ends with that thread.
    _here: PhantomData<*const ()>,
}

impl Worker {
    /// Start it, see that it has given up its rights, and tell it what to do. The descriptors of the
    /// order are this process's no more when this is back: a capture ends with the one that reads.
    pub fn start(order: Order) -> Result<Worker, String> {
        let mut c = Command::new("/proc/self/exe");
        c.arg0("ctrlpanel").arg(WORD);
        let fd = match &order.feed {
            Feed::Socket(s) => {
                c.arg(format!("socket={}", s.as_raw_fd()));
                s.as_fd()
            }
            Feed::File(f) => {
                c.arg(format!("file={}", f.as_raw_fd()));
                f.as_fd()
            }
        };
        let mut pass = vec![fd];
        if let Some((f, max)) = &order.save {
            c.arg(format!("save={}:{max}", f.as_raw_fd()));
            pass.push(f.as_fd());
        }
        if order.nice {
            c.arg("nice");
        }
        Worker::begin(c, &pass, order.place.as_ref(), &order.setup, order.known)
    }

    fn begin(mut c: Command, pass: &[BorrowedFd], place: Option<&Place>, setup: &Setup, known: fn(&str) -> bool) -> Result<Worker, String> {
        // the frame would be made to fit, and half a filter is another filter
        if setup.filter.len() > FILTER {
            return Err(format!("the filter is longer than {FILTER} characters"));
        }
        c.env_clear().current_dir("/").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = caprights::spawn(&mut c, pass).map_err(|e| format!("the process that reads packets can't be started: {e}"))?;
        let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else { return Err("the process that reads packets has no pipes".into()) };
        caprights::widen(from.as_fd(), 1 << 20);
        let mut w = Worker { child, to: Some(to), from, inbox: Inbox::default(), rights: Rights::default(), known, silent: Duration::ZERO, looked: Instant::now(), asked: vec![], stopping: false, ending: Duration::ZERO, late: 0, over: false, gone: None, _here: PhantomData };
        w.rights = w.hello()?;
        // a frame of the size of a pipe may have to wait until it is read
        if let Some(t) = &w.to {
            let _ = caprights::dont_wait(t.as_fd());
        }
        if let Some(p) = place {
            w.place(p)?;
        }
        w.say(&mut ToWorker::Setup(setup.clone()))?;
        Ok(w)
    }

    /// The first frame, and what the kernel says about the process that sent it.
    fn hello(&mut self) -> Result<Rights, String> {
        let until = Instant::now() + HELLO;
        let r = loop {
            match self.inbox.take::<FromWorker>() {
                Ok(Some(FromWorker::Hello(r))) => break r,
                Ok(Some(FromWorker::Failed(e))) => return Err(self.finish(says(&e))),
                Ok(Some(_)) => return Err(self.finish("the process that reads packets didn't begin by giving up its rights, and was ended".into())),
                Ok(None) => {}
                Err(e) => return Err(self.lied(&e)),
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(self.finish("the process that reads packets didn't answer within 5 seconds, and was ended".into()));
            }
            self.fill(left)?;
        };
        r.enough().map_err(|e| self.finish(e))?;
        // the same from the kernel, where /proc shows it (hidepid hides it from an ordinary user)
        if let Some(k) = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).ok().as_deref().and_then(Rights::from_status) {
            Rights { stayed: r.stayed, ..k }.enough().map_err(|e| self.finish(e))?;
        }
        Ok(r)
    }

    /// What it has given up, for the title.
    pub fn rights(&self) -> &Rights {
        &self.rights
    }

    /// To wait for together with other things. One read takes many frames, so ask `ready` first: what
    /// was read already doesn't make this readable again (after `End` nothing may ever do).
    #[cfg(test)]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.from.as_fd()
    }

    /// Has `next` something without waiting?
    pub fn ready(&self) -> bool {
        self.gone.is_some() || self.inbox.has_frame()
    }

    /// The next frame, waiting for it so long at most. An error is the end: the process has gone, or was
    /// ended because of what it sent or because it was silent for half a minute.
    pub fn next(&mut self, wait: Duration) -> Result<Option<FromWorker>, String> {
        let from = Instant::now();
        let r = self.frame(wait);
        // One that was taken over could go on for days with a frame every second and a half: only this
        // side's own time counts, so a caller that was away, or a machine that slept, costs it nothing.
        if self.stopping && r.is_ok() {
            self.ending += from.elapsed().min(wait + SECOND);
            if self.ending >= ENDED {
                return Err(self.finish(format!("the process that reads packets didn't come to an end within {} seconds, and was ended", ENDED.as_secs())));
            }
        }
        r
    }

    fn frame(&mut self, wait: Duration) -> Result<Option<FromWorker>, String> {
        if let Some(e) = &self.gone {
            return Err(e.clone());
        }
        let until = Instant::now() + wait;
        loop {
            match self.inbox.take::<FromWorker>() {
                Ok(Some(m)) => {
                    self.silent = Duration::ZERO;
                    if let FromWorker::Failed(e) = m {
                        return Err(self.finish(says(&e)));
                    }
                    return match self.believe(&m) {
                        Ok(()) => Ok(Some(m)),
                        Err(e) => Err(self.lied(e)),
                    };
                }
                Ok(None) => {}
                Err(e) => return Err(self.lied(&e)),
            }
            // in pieces, so that a machine that slept, or a caller that was away, isn't taken for a
            // process that hangs: each look counts for a second at most
            let left = until.saturating_duration_since(Instant::now());
            if self.fill(left.min(SECOND))? {
                continue;
            }
            let now = Instant::now();
            self.silent += now.duration_since(self.looked).min(SECOND);
            self.looked = now;
            // after the end it has nothing to say, unless it was asked
            let patience = if self.stopping { ENDING } else { SILENCE };
            if self.silent >= patience && (!self.over || !self.asked.is_empty()) {
                return Err(self.finish(format!("the process that reads packets was silent for {} seconds and was ended", patience.as_secs())));
            }
            if now >= until {
                return Ok(None);
            }
        }
    }

    /// Wait for bytes; false: none came. The end of the pipe is an error, with what became of the process.
    fn fill(&mut self, wait: Duration) -> Result<bool, String> {
        let mut w = [Wait { fd: self.from.as_fd(), want: libc::POLLIN, got: 0 }];
        caprights::poll(&mut w, Some(wait)).map_err(|e| format!("waiting: {e}"))?;
        if w[0].got == 0 {
            return Ok(false);
        }
        self.looked = Instant::now();
        match self.inbox.fill(&mut self.from) {
            Ok(0) => {
                let how = self.how_it_ended();
                Err(self.finish(how))
            }
            Ok(_) => Ok(true),
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => Ok(false),
            Err(e) => Err(self.finish(format!("the pipe from the process that reads packets: {e}"))),
        }
    }

    /// Is it something our own process would say now? The limits of each frame were checked as it was
    /// read; how many flows, hosts and names are kept is up to the tables that take them.
    fn believe(&mut self, m: &FromWorker) -> Result<(), &'static str> {
        self.late += u32::from(self.stopping);
        match m {
            _ if self.late > LATE => Err("it doesn't come to an end"),
            FromWorker::Hello(_) => Err("it greeted twice"),
            FromWorker::Shown(s) if !s.app.is_empty() && !(self.known)(&s.app) => Err("a protocol nobody knows"),
            FromWorker::Shown(s) => match self.asked.iter().position(|n| *n == s.n) {
                Some(i) => {
                    self.asked.remove(i);
                    Ok(())
                }
                None => Err("it showed a packet nobody asked for"),
            },
            _ if self.over => Err("it went on after the end"),
            FromWorker::Flow(f) if f.key.l4 == 0 || f.key.a.is_ipv4() != f.key.b.is_ipv4() => Err("a flow between nothing and nowhere"),
            FromWorker::Flow(f) if !f.app.is_empty() && !(self.known)(&f.app) => Err("a protocol nobody knows"),
            FromWorker::End(_) => {
                self.over = true;
                self.stopping = false;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Ask for a kept packet, taken apart: `Shown` brings it. Sixteen may be on their way. `whole`: also what
    /// can be a secret, because somebody asked to see it.
    pub fn show(&mut self, n: u64, whole: bool) -> Result<(), String> {
        if self.asked.len() >= 16 {
            return Err("the packets asked for before are still being taken apart".into());
        }
        self.asked.push(n);
        self.say(&mut ToWorker::Show(n, whole))
    }

    /// Tell it the addresses and interfaces of this machine, when they have changed.
    pub fn place(&mut self, p: &Place) -> Result<(), String> {
        let (here, there): (Vec<_>, Vec<_>) = (p.here.iter().copied().collect(), p.there.iter().copied().collect());
        let (inner, ports): (Vec<_>, Vec<_>) = (p.inner.iter().copied().collect(), p.ports.iter().copied().collect());
        let (cards, macs): (Vec<_>, Vec<_>) = (p.cards.iter().copied().collect(), p.macs.iter().copied().collect());
        let (shared, apart): (Vec<_>, Vec<_>) = (p.shared.iter().copied().collect(), p.apart.iter().copied().collect());
        // in pieces that fit a frame: a node of a cluster can have thousands of addresses
        let most = [here.len(), there.len(), inner.len(), ports.len(), cards.len(), macs.len(), shared.len(), apart.len()].into_iter().max().unwrap_or(0);
        let n = most.div_ceil(PLACE_MAX).max(1);
        for i in 0..n {
            fn piece<T: Copy + Eq + std::hash::Hash>(v: &[T], i: usize) -> std::collections::HashSet<T> {
                v.iter().skip(i * PLACE_MAX).take(PLACE_MAX).copied().collect()
            }
            let p = Place { here: piece(&here, i), there: piece(&there, i), inner: piece(&inner, i), ports: piece(&ports, i), cards: piece(&cards, i), macs: piece(&macs, i), shared: piece(&shared, i), apart: piece(&apart, i) };
            self.say(&mut ToWorker::Place(Box::new(p), i + 1 < n))?;
        }
        Ok(())
    }

    /// End the capture: go on with `next` until `End` (two seconds of silence, then it is ended by force).
    pub fn stop(&mut self) -> Result<(), String> {
        if self.over || self.stopping {
            return Ok(());
        }
        self.stopping = true;
        (self.silent, self.ending) = (Duration::ZERO, Duration::ZERO);
        self.say(&mut ToWorker::Stop)
    }

    fn say(&mut self, m: &mut ToWorker) -> Result<(), String> {
        let mut b = Vec::new();
        if !encode(m, &mut b) {
            return Err("too long an order for the process that reads packets".into());
        }
        let until = Instant::now() + ENDING;
        let mut at = 0;
        while at < b.len() {
            let Some(t) = &mut self.to else { return Err("the process that reads packets has ended".into()) };
            // not t.write: that would end the panel with SIGPIPE where the other end is closed
            match caprights::write_quietly(t.as_fd(), &b[at..]) {
                Ok(n) => at += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < until => {
                    let _ = caprights::poll(&mut [Wait { fd: t.as_fd(), want: libc::POLLOUT, got: 0 }], Some(Duration::from_millis(100)));
                }
                // it has gone: `next` says how, after what it still sent
                Err(e) if e.kind() == ErrorKind::BrokenPipe => return Ok(()),
                Err(_) => return Err(self.finish("the process that reads packets takes no orders any more, and was ended".into())),
            }
        }
        Ok(())
    }

    /// What became of it, once its pipe is closed.
    fn how_it_ended(&mut self) -> String {
        self.to = None;
        self.wait(SECOND);
        let Ok(Some(s)) = self.child.try_wait() else { return "the process that reads packets closed its pipe, and was ended".into() };
        match s.signal() {
            Some(libc::SIGSYS) => "the process that reads packets tried something it may not do, and the kernel ended it: a packet may have been made to break in (the system's audit log has the call, type SECCOMP)".into(),
            Some(libc::SIGABRT) => "the process that reads packets ran out of the 512 MiB it may take".into(),
            Some(libc::SIGKILL | libc::SIGTERM) => "the process that reads packets was killed (short of memory, or by hand)".into(),
            Some(n) => format!("the process that reads packets crashed (signal {n})"),
            // no greeting yet: /proc/self/exe is the loader then, which knows nothing of all this
            None if !self.rights.seccomp => format!("the process that reads packets didn't begin (exit code {}): ctrlpanel has to be started as a program of its own, not through a dynamic loader (ld.so)", s.code().unwrap_or(-1)),
            None if self.over => "the process that reads packets has ended".into(),
            None => format!("the process that reads packets ended by itself (exit code {})", s.code().unwrap_or(-1)),
        }
    }

    /// A frame that can't come from our own program.
    fn lied(&mut self, what: &str) -> String {
        self.finish(format!("the process that reads packets sent what it never sends ({what}), and was ended: a packet may have been made to break in"))
    }

    /// Wait until it has gone, so long at most.
    fn wait(&mut self, time: Duration) -> bool {
        let until = Instant::now() + time;
        loop {
            match self.child.try_wait() {
                Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(2)),
                Ok(None) => return false,
                _ => return true,
            }
        }
    }

    /// End it for good, and remember why.
    fn finish(&mut self, mut why: String) -> String {
        self.to = None;
        // root without CAP_KILL (a service with few rights) may not end a process of another user
        if let Err(e) = self.child.kill() {
            why.push_str(&format!(". It can't be ended from here ({e}; CAP_KILL is missing): process {} may still be there", self.child.id()));
        }
        // one that hangs in a disk that doesn't answer dies when that comes back: nobody waits here for it
        self.wait(SECOND);
        self.gone = Some(why.clone());
        why
    }
}

impl Drop for Worker {
    /// Closing its input is the friendly way: it writes the last packets to the file and goes. Half a
    /// second, then the other way.
    fn drop(&mut self) {
        self.to = None;
        if !self.wait(Duration::from_millis(500)) {
            let _ = self.child.kill();
            self.wait(SECOND);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sys::flow::{Flow, Key, Over};
    use std::io::{pipe, PipeReader, PipeWriter, Read};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    /// So many packets, then nothing (or the end of the file).
    struct Fake {
        left: Arc<AtomicU32>,
        ends: bool,
        /// Never readable: its writer stays open beside it.
        quiet: (PipeReader, PipeWriter),
    }

    impl Source for Fake {
        fn fd(&self) -> Option<BorrowedFd<'_>> {
            (!self.ends).then(|| self.quiet.0.as_fd())
        }
        fn next(&mut self, p: &mut Packet) -> Result<Got, String> {
            let left = self.left.load(Ordering::Relaxed);
            if left == 0 {
                return Ok(if self.ends { Got::Over("the end".into()) } else { Got::Nothing });
            }
            self.left.store(left - 1, Ordering::Relaxed);
            *p = Packet { sec: 5, len: left - 1, data: vec![7; 3_000], ..Default::default() };
            Ok(Got::Packet)
        }
        fn dropped(&mut self) -> u64 {
            3
        }
    }

    /// One flow that counts every packet; every fifth packet trips the decoder; `odd` filters.
    #[derive(Default)]
    struct Count {
        n: u64,
        odd: bool,
        told: bool,
    }

    impl Look for Count {
        fn begin(&mut self, s: &Setup) -> Result<(), String> {
            self.odd = s.filter == "odd";
            if s.filter == "bad" { Err("bad: not a word it knows".into()) } else { Ok(()) }
        }
        fn packet(&mut self, _: &Packet, _: bool) -> Option<Line> {
            self.n += 1;
            assert!(self.odd || self.n != 5, "a decoder's fault");
            if self.odd && self.n.is_multiple_of(2) { None } else { Some(Line { mark: Mark { app: Some("tls"), ..Default::default() }, info: "x".repeat(200), ..Default::default() }) }
        }
        fn fresh(&mut self) -> Vec<FromWorker> {
            if std::mem::replace(&mut self.told, true) { vec![] } else { self.changed() }
        }
        fn changed(&mut self) -> Vec<FromWorker> {
            let any = "10.0.0.1:1".parse().unwrap();
            vec![FromWorker::Flow(Box::new(Flow { id: 1, key: Key { l4: 17, a: any, b: any }, ours: None, ifindex: [0; 2], out: [false; 2], other: [false; 2], down: [0; 2], vlan: None, app: "".into(), sure: false, note: String::new(), name: String::new(), name_by: None, packets: [self.n, 0], payload: [0; 2], bytes: [0; 2], first: 0, last: 0, answered: false, ended: Some(Over::Fin), tried: 0 }))]
        }
        fn line(&mut self, p: &Packet, m: &Mark) -> Line {
            Line { info: format!("late {}", p.len), l4: u8::from(m.app.is_some()), ..Default::default() }
        }
        fn show(&mut self, p: &Packet, m: &Mark, whole: bool) -> Apart {
            // for the longest packets more than a frame holds
            let many = if p.len == 0 { 90 } else { 1 };
            assert_eq!(m.app, Some("tls"));
            Apart { layers: vec![Layer { name: p.data.len().to_string(), fields: vec![("\\".repeat(200), "\\".repeat(900)); many] }; 20], hidden: if whole { 0 } else { 9 }, ..Default::default() }
        }
    }

    /// The process without its giving up of rights, on a thread, and the two ends of its pipes.
    struct Run {
        to: PipeWriter,
        from: PipeReader,
        inbox: Inbox,
        thread: std::thread::JoinHandle<Result<(), String>>,
        /// Packets it hasn't read yet.
        left: Arc<AtomicU32>,
    }

    fn run(left: u32, ends: bool, setup: Setup) -> Run {
        let ((r1, to), (from, w2)) = (pipe().unwrap(), pipe().unwrap());
        let rest = Arc::new(AtomicU32::new(left));
        let left = rest.clone();
        let thread = std::thread::spawn(move || {
            caprights::dont_wait(w2.as_fd()).unwrap();
            Work::new(Box::new(Fake { left, ends, quiet: pipe().unwrap() }), Box::<Count>::default(), None, r1.as_fd(), w2.as_fd()).run()
        });
        let mut r = Run { to, from, inbox: Inbox::default(), thread, left: rest };
        r.say(ToWorker::Setup(setup));
        r
    }

    impl Run {
        fn say(&mut self, mut m: ToWorker) {
            let mut b = Vec::new();
            assert!(encode(&mut m, &mut b));
            self.to.write_all(&b).unwrap();
        }
        fn next(&mut self) -> Option<FromWorker> {
            loop {
                if let Some(m) = self.inbox.take().unwrap() {
                    return Some(m);
                }
                if self.inbox.fill(&mut self.from).unwrap() == 0 {
                    return None;
                }
            }
        }
        /// Everything up to End: rows by number, what the last flow counted, and End.
        fn all(&mut self) -> (Vec<u64>, u64, End) {
            let (mut rows, mut flow) = (vec![], 0);
            loop {
                match self.next().unwrap() {
                    FromWorker::Row(r) => rows.push(r.n),
                    FromWorker::Flow(f) => flow = f.packets[0],
                    FromWorker::End(e) => return (rows, flow, e),
                    _ => {}
                }
            }
        }
    }

    /// Nobody reads for a second, and the pipe (64 KiB) is full long before: it goes on and stays alive. Whoever reads then gets
    /// the totals and the last packets, all of them.
    #[test]
    fn a_reader_that_does_not_read_loses_old_rows_and_no_totals() {
        let mut r = run(30_000, false, Setup { rows: Rows::Newest, ..Default::default() });
        std::thread::sleep(Duration::from_millis(1_300));
        // (longer on a busy machine)
        while r.left.load(Ordering::Relaxed) > 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
        r.say(ToWorker::Stop);
        let (mut rows, flow, e) = r.all();
        assert_eq!((e.why, e.counts.read, e.counts.passed, e.counts.undecodable, e.counts.dropped, flow), (Why::Asked, 30_000, 30_000, 1, 3, 30_000));
        let told = rows.len();
        rows.sort_unstable();
        rows.dedup();
        assert!(rows.len() == told && rows.ends_with(&(25_001..=30_000).collect::<Vec<u64>>()), "each once, and the last 5,000 are there: {told}");
        assert_eq!(e.counts.rows_lost + told as u64, 30_000);
        assert!(r.next().is_none() && r.thread.join().unwrap().is_ok(), "it goes after the end");
    }

    /// The newest rows while packets come, no more than somebody can read; the others follow once it is calm.
    #[test]
    fn the_newest_rows_come_first() {
        let mut r = run(3_000, false, Setup { rows: Rows::Newest, ..Default::default() });
        let (from, mut rows) = (Instant::now(), vec![]);
        while rows.len() < 3_000 {
            if let Some(FromWorker::Row(x)) = r.next() {
                assert_eq!((x.info, x.l4), (format!("late {}", x.len), u8::from(x.n != 5)), "written when it is told, with what was known then");
                rows.push((from.elapsed(), x.n));
            }
        }
        assert_eq!(rows[..300].iter().map(|x| x.1).collect::<Vec<_>>(), (2_701..=3_000).collect::<Vec<_>>());
        let last = rows[2_999].0;
        assert!((Duration::from_millis(1_000)..Duration::from_secs(4)).contains(&last), "2,000 a second: {last:?}");
        r.say(ToWorker::Stop);
        assert_eq!(r.all().2.counts.rows_lost, 0);
    }

    #[test]
    fn the_first_rows_and_no_more() {
        let mut r = run(9_000, true, Setup { rows: Rows::First(70), ..Default::default() });
        let (rows, flow, e) = r.all();
        assert_eq!((rows, flow, e.counts.passed, e.counts.rows_lost), ((1..=70).collect(), 9_000, 9_000, 0));
    }

    #[test]
    fn a_reader_that_takes_every_row_gets_every_row() {
        let mut r = run(20_000, true, Setup { rows: Rows::All, ..Default::default() });
        std::thread::sleep(Duration::from_millis(100));
        let (rows, flow, e) = r.all();
        assert_eq!((rows, flow), ((1..=20_000).collect(), 20_000));
        assert_eq!((e.why, e.note.as_str(), e.counts.rows_lost, e.first, e.last, e.counts.bytes), (Why::EndOfFile, "the end", 0, 5_000, 5_000, 19_999 * 10_000));
    }

    #[test]
    fn it_stops_at_its_limits_and_when_nobody_is_there() {
        let mut r = run(1_000, false, Setup { count: 10, filter: "odd".into(), rows: Rows::All, ..Default::default() });
        let (rows, _, e) = r.all();
        assert_eq!((rows.len(), e.why, e.counts.read, e.counts.passed), (10, Why::Count, 19, 10));
        let mut r = run(0, false, Setup { seconds: 1, ..Default::default() });
        let (_, _, e) = r.all();
        assert!(e.why == Why::Seconds && (1_000..1_500).contains(&e.millis), "{e:?}");
        // the panel closes its end, or only the pipe it reads from
        let r = run(0, false, Setup::default());
        drop(r.to);
        r.thread.join().unwrap().unwrap();
        let r = run(0, false, Setup::default());
        drop(r.from);
        r.thread.join().unwrap().unwrap();
        // a filter it can't read is said, and nothing begins
        let r = run(5, false, Setup { filter: "bad".into(), ..Default::default() });
        assert!(r.thread.join().unwrap().unwrap_err().contains("not a word it knows"));
    }

    #[test]
    fn the_last_packets_are_kept_and_shown_after_the_end() {
        let mut r = run(6_000, true, Setup { rows: Rows::None, stay: true, ..Default::default() });
        let (rows, _, e) = r.all();
        assert_eq!((rows.len(), e.counts.passed, e.counts.rows_lost), (0, 6_000, 0));
        let mut show = |n| {
            r.say(ToWorker::Show(n, n == 5_999));
            match r.next() {
                Some(FromWorker::Shown(s)) if s.n == n && (n != 5_999 || s.hidden == 0) && (n != 1_001 || s.hidden == 9) => (s.layers.len(), s.layers.first().map_or("", |l| &l.name).to_string()),
                x => panic!("{x:?}"),
            }
        };
        // 2 KiB of the 3,000 bytes; the first thousand packets are gone, and so is what never was
        assert_eq!((show(1_001), show(5_999)), ((20, "2048".into()), (20, "2048".into())));
        assert_eq!((show(1_000), show(0), show(6_001)), ((0, String::new()), (0, String::new()), (0, String::new())));
        // more than a frame holds: as many fields as fit
        assert_eq!(show(6_000), (20, "2048".into()));
        drop(r.to);
        r.thread.join().unwrap().unwrap();
    }

    #[test]
    fn only_its_own_words_start_it() {
        let g = |s: &str| given(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        assert_eq!(g("socket=5"), Some(Given { source: 5, live: true, save: None, nice: false }));
        assert_eq!(g("nice save=6:1000 file=7"), Some(Given { source: 7, live: false, save: Some((6, 1000)), nice: true }));
        for bad in ["", "nice", "socket=2", "socket=-1", "socket=x", "socket=5 file=6", "socket=5 save=6", "socket=5 save=6:-1", "socket=5 more", "socket=5 nice nice", "socket=5 save=6:1 save=7:1", "--help"] {
            assert_eq!(g(bad), None, "{bad}");
        }
    }

    /// A shell in the place of the process, after the greeting.
    pub(crate) fn fake(script: &str) -> Worker {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = caprights::spawn(&mut c, &[]).unwrap();
        let (to, from) = (child.stdin.take(), child.stdout.take().unwrap());
        Worker { child, to, from, inbox: Inbox::default(), rights: Rights::default(), known: |s| matches!(s, "tls" | "http"), silent: Duration::ZERO, looked: Instant::now(), asked: vec![], stopping: false, ending: Duration::ZERO, late: 0, over: false, gone: None, _here: PhantomData }
    }

    /// printf for the frame.
    pub(crate) fn said(json: &str) -> String {
        let n = (json.len() as u32).to_le_bytes();
        format!("printf '\\{:03o}\\{:03o}\\{:03o}\\{:03o}%s' '{json}'; ", n[0], n[1], n[2], n[3])
    }

    #[test]
    fn a_process_that_lies_or_hangs_or_dies_is_ended_and_the_reason_said() {
        let flow = r#"{"Flow":{"id":1,"key":{"l4":6,"a":"1.2.3.4:1","b":"1.2.3.4:2"},"ours":null,"ifindex":[1,1],"out":[false,false],"other":[false,false],"down":[0,0],"vlan":null,"app":"tls","sure":true,"note":"","name":"","name_by":null,"packets":[1,1],"payload":[1,1],"bytes":[1,1],"first":1,"last":1,"answered":true,"ended":null,"tried":0}}"#;
        let end = r#"{"End":{"why":"Count","note":"","counts":{"read":0,"passed":0,"bytes":0,"dropped":0,"rows_lost":0,"undecodable":0,"left_out":0,"file":null},"millis":0,"first":0,"last":0}}"#;
        let hello = r#"{"Hello":{"uid":65534,"gid":65534,"groups":0,"caps":0,"bounding":0,"no_new_privs":true,"seccomp":true,"stayed":false,"notes":[]}}"#;
        for (script, good, why) in [
            (said(flow) + &said(&flow.replace("tls", "evil")), 1, "a protocol nobody knows"),
            (said(&flow.replace("1.2.3.4:2", "[::1]:2")), 0, "between nothing and nowhere"),
            (said(&flow.replace("\"l4\":6", "\"l4\":0")), 0, "between nothing and nowhere"),
            (said(end) + &said(flow), 1, "after the end"),
            (said(r#"{"Shown":{"n":4,"layers":[],"bytes":[],"hidden":0,"app":""}}"#), 0, "nobody asked for"),
            (said(hello), 0, "greeted twice"),
            (said(r#"{"Shown":{"n":4,"layers":[],"bytes":[],"hidden":0,"app":"evil"}}"#), 0, "a protocol nobody knows"),
            (said("{\"Failed\":\"no filter here\"}"), 0, "the process that reads packets says: no filter here"),
            ("printf '\\377\\377\\377\\377'; ".into(), 0, "4294967295 bytes"),
            ("exit 3; ".into(), 0, "didn't begin (exit code 3)"),
            ("kill -31 $$; ".into(), 0, "tried something it may not do"),
            ("kill -9 $$; ".into(), 0, "was killed"),
        ] {
            let mut w = fake(&format!("{script}exec sleep 60"));
            let mut n = 0;
            let e = loop {
                match w.next(Duration::from_secs(5)) {
                    Ok(Some(_)) => n += 1,
                    Ok(None) => panic!("{why}: nothing came"),
                    Err(e) => break e,
                }
            };
            assert!(e.contains(why) && n == good, "{why}: {n}, {e}");
            // it is gone, and the answer stays the same
            assert_eq!((w.child.try_wait().unwrap().is_some(), w.next(Duration::ZERO)), (true, Err(e)));
        }
        // silence counts where it is waited for, a second at most for each look
        let mut w = fake("exec sleep 60");
        w.silent = SILENCE - Duration::from_millis(1_500);
        w.looked = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        assert_eq!(w.next(Duration::ZERO), Ok(None), "away for five seconds isn't five seconds of silence");
        assert!(w.next(Duration::from_secs(5)).unwrap_err().contains("silent for 30 seconds"));
        // frames without end after it was asked to stop: a few seconds, not as long as it likes
        let beat = said(r#"{"Beat":{"read":0,"passed":0,"bytes":0,"dropped":0,"rows_lost":0,"undecodable":0,"left_out":0,"file":null}}"#);
        let mut w = fake(&format!("while :; do {beat}sleep 0.2; done"));
        w.stop().unwrap();
        w.ending = ENDED - Duration::from_secs(1);
        let (from, mut n) = (Instant::now(), 0);
        let e = loop {
            match w.next(Duration::from_millis(100)) {
                Err(e) => break e,
                _ if from.elapsed() > Duration::from_secs(5) => panic!("it goes on and on"),
                Ok(m) => n += u32::from(m.is_some()),
            }
        };
        assert!(e.contains("didn't come to an end") && n > 1, "{n}: {e}");
        // an answer is good once
        let shown = said(r#"{"Shown":{"n":4,"layers":[],"bytes":[],"hidden":0,"app":""}}"#);
        let mut w = fake(&format!("{shown}{shown}exec sleep 60"));
        w.show(4, false).unwrap();
        assert!(matches!(w.next(Duration::from_secs(5)), Ok(Some(FromWorker::Shown(_)))));
        assert!(w.next(Duration::from_secs(5)).unwrap_err().contains("nobody asked for"));
        // two frames in one read: the pipe is empty then, and only `ready` tells of the second
        let mut w = fake(&format!("{{ {shown}{beat}}} | cat; exec sleep 60"));
        w.asked = vec![4];
        std::thread::sleep(Duration::from_millis(300));
        assert!(!w.ready() && matches!(w.next(Duration::from_secs(5)), Ok(Some(FromWorker::Shown(_)))));
        let mut p = [Wait { fd: w.fd(), want: libc::POLLIN, got: 0 }];
        caprights::poll(&mut p, Some(Duration::from_millis(50))).unwrap();
        assert_eq!((p[0].got, w.ready()), (0, true));
        assert!(matches!(w.next(Duration::ZERO), Ok(Some(FromWorker::Beat(_)))) && !w.ready());
        // after the end it may be silent, unless a packet was asked for
        let mut w = fake("exec sleep 60");
        (w.over, w.silent) = (true, SILENCE);
        assert_eq!(w.next(Duration::from_millis(50)), Ok(None));
        w.show(4, false).unwrap();
        assert!(w.next(Duration::from_millis(50)).unwrap_err().contains("silent"));
    }

    #[test]
    fn a_program_that_only_says_it_gave_up_its_rights_is_not_believed() {
        let hello = r#"{"Hello":{"uid":65534,"gid":65534,"groups":0,"caps":0,"bounding":0,"no_new_privs":true,"seccomp":true,"stayed":false,"notes":[]}}"#;
        let long = Setup { filter: "a".repeat(FILTER + 1), ..Default::default() };
        assert!(Worker::begin(Command::new("/bin/true"), &[], None, &long, |_| true).err().unwrap().contains("the filter is longer"));
        for (script, why) in [(said(hello), "seccomp"), (said(&hello.replace("\"caps\":0", "\"caps\":8192")), "capabilities"), (said("\"Stop\""), "never sends"), (said("{\"Failed\":\"it stays root\"}"), "it stays root")] {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", &format!("{script}exec sleep 60")]);
            let e = Worker::begin(c, &[], None, &Setup::default(), |_| true).err().unwrap();
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn a_capture_file_is_read_to_its_end_and_a_bad_one_named() {
        let path = std::env::temp_dir().join(format!("ctrlpanel-capworker-{}", std::process::id()));
        // the head of a pcap file, link type 147 (for private use), one packet
        let mut b = [0xa1b2_c3d4u32.to_ne_bytes().to_vec(), vec![0; 16], 147u32.to_ne_bytes().to_vec()].concat();
        for n in [1u32, 2, 4, 4] {
            b.extend(n.to_ne_bytes());
        }
        b.extend([1, 2, 3, 4]);
        std::fs::write(&path, &b).unwrap();
        let mut s = FromFile { file: Some(pcapfile::open_file(&path).unwrap()), reader: None };
        let mut p = Packet::default();
        assert!(matches!(s.next(&mut p), Ok(Got::Packet)) && p.sec == 1);
        assert!(matches!(s.next(&mut p), Ok(Got::Over(n)) if n.contains("link type 147")));
        std::fs::write(&path, "hello world").unwrap();
        let mut s = FromFile { file: Some(pcapfile::open_file(&path).unwrap()), reader: None };
        assert!(s.next(&mut p).err().unwrap().contains("not a pcap"));
        std::fs::remove_file(&path).unwrap();
        let mut x = Vec::new();
        assert_eq!(Plain(std::fs::File::open("/dev/null").unwrap().as_fd()).read_to_end(&mut x).unwrap(), 0);
    }
}
