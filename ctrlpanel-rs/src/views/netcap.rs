// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Capture: packets live (sys::netcap) or from a pcap or pcapng file, as a list, and
//! summed up as conversations, names, hosts and protocols. A capture has a thread of its own, which
//! listens to the process that reads the packets; the newest ROWS_MAX packets are in the list, the sums
//! cover them all.
//!
//! That process keeps those last packets (their first 2 KiB) and takes one apart when its box is opened, for
//! as long as the capture is on the page: nothing here ever looks at a packet's bytes. What of them can be a
//! secret isn't in the box; `a` asks for it.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, channel, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use crate::app::{Act, Field, Shared};
use crate::sys::capwire::{self, Rows, Shown};
use crate::sys::capworker::KEEP_PACKETS as ROWS_MAX;
use crate::sys::decode::NameBy;
use crate::sys::{caplook, netcap as nc, proto};
use crate::ui::*;
use crate::util::fmt_bytes;

/// What the tab shows: [ and ] step through them.
pub const PAGES: [&str; 5] = ["Packets", "Conversations", "Names", "Hosts", "Protocols"];
const PACKETS: usize = 0;
const FLOWS: usize = 1;
const NAMES: usize = 2;
const HOSTS: usize = 3;
const PROTOCOLS: usize = 4;
/// Where the tab saves captures: root's, 0700 (they can hold passwords sent in the clear).
pub const CAPTURE_DIR: &str = "/var/lib/ctrlpanel-net/captures";

/// What a capture's thread runs: it starts the process, and says whether that worked.
type Start = Box<dyn FnOnce() -> Result<nc::Capture, String> + Send>;

/// A packet in the list.
#[derive(Clone)]
struct Row {
    r: capwire::Row,
    iface: String,
    program: String,
}

/// A packet's box is wanted: its number, with everything in it, and where the answer goes.
struct Ask {
    n: u64,
    whole: bool,
    to: SyncSender<Result<Shown, String>>,
}

/// A capture or a file being read, shared with its thread.
#[derive(Default)]
struct Session {
    /// The last packets, by number; under a flood some are missing, and come when there is time.
    rows: VecDeque<Row>,
    /// When the first packet came.
    first: Option<f64>,
    stats: nc::Stats,
    /// Packets passed so far.
    n: u64,
    running: bool,
    /// How it ended, once it did.
    end: Option<nc::Ended>,
    dropped: u64,
    /// What the process that reads the packets has given up.
    rights: String,
    /// Why no box can be opened any more: that process is gone.
    gone: String,
    /// Bumped at every change: the tab rebuilds its table only then.
    seq: u64,
}

/// A session is taken over from a thread that panicked: what is in it is only shown.
fn lock(s: &Mutex<Session>) -> MutexGuard<'_, Session> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

impl Session {
    fn row(&mut self, r: Row) {
        let t = r.r.sec as f64 + f64::from(r.r.nsec) / 1e9;
        self.first = Some(self.first.map_or(t, |f| f.min(t)));
        self.n = self.n.max(r.r.n);
        // nearly always the last one
        let at = self.rows.partition_point(|x| x.r.n < r.r.n);
        if self.rows.get(at).is_none_or(|x| x.r.n != r.r.n) {
            self.rows.insert(at, r);
        }
        if self.rows.len() > ROWS_MAX {
            self.rows.pop_front();
        }
    }
}

pub struct Cap {
    page: usize,
    table: TableView,
    sess: Arc<Mutex<Session>>,
    stop: Arc<AtomicBool>,
    /// To the thread of the capture that is shown. When it goes, so does that thread, and its process.
    asks: Option<std::sync::mpsc::Sender<Ask>>,
    thread: Option<std::thread::JoinHandle<()>>,
    seen: u64,
    /// What was asked for, shown in the title: "eth0, tcp port 443" or a file's name.
    source: String,
    /// The last start form's values, offered again.
    last: Vec<String>,
    /// GeoIP labels for the conversations and hosts.
    labels: crate::sys::geo::Labels,
}

impl Default for Cap {
    fn default() -> Cap {
        Cap { page: 0, table: TableView::default(), sess: Arc::default(), stop: Arc::new(AtomicBool::new(false)), asks: None, thread: None, seen: u64::MAX, source: String::new(), last: vec!["any".into(), String::new(), "60".into(), "no".into(), "no".into()], labels: Default::default() }
    }
}

impl Drop for Cap {
    /// The panel quits: a capture that runs ends first, so that its file is whole and the system log hears of its
    /// end. Nobody waits long for one that hangs.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.asks = None;
        if let Some(t) = self.thread.take() {
            let until = Instant::now() + Duration::from_millis(1_500);
            while !t.is_finished() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

/// Whatever becomes of a capture's thread, the page doesn't wait for it for ever.
struct Goodbye(Arc<Mutex<Session>>);

impl Drop for Goodbye {
    fn drop(&mut self) {
        let mut s = lock(&self.0);
        if s.running {
            let why = "a fault in the panel itself, which listens to the process that reads packets".to_string();
            (s.running, s.gone, s.seq) = (false, why.clone(), s.seq + 1);
            s.end = Some(nc::Ended { why, failed: true, passed: s.n, ..Default::default() });
        }
    }
}

/// A capture's thread: it takes in what the process sends until that has ended, and then answers for as long
/// as somebody can ask. Whatever becomes of the process, this says so and goes on to its end.
fn follow(mut cap: nc::Capture, sess: &Mutex<Session>, stop: &AtomicBool, asks: &Receiver<Ask>) {
    let mut waiting: VecDeque<Ask> = VecDeque::new();
    let (mut shown, mut named) = (Instant::now(), Instant::now());
    let mut changed = false;
    loop {
        if stop.load(Ordering::Relaxed) {
            cap.stop();
        }
        loop {
            match asks.try_recv() {
                Ok(a) => ask(&mut cap, a, &mut waiting),
                Err(TryRecvError::Empty) => break,
                // cleared, or another one took its place
                Err(TryRecvError::Disconnected) => {
                    cap.stop();
                    break;
                }
            }
        }
        let mut got = cap.next(Duration::from_millis(50));
        let mut s = lock(sess);
        // as many as are there, so that the page doesn't wait for this thread a thousand times
        for _ in 0..2_000 {
            match got {
                Ok(Some(nc::Got::Row(r))) => {
                    let (program, _) = cap.program(&r);
                    s.row(Row { iface: cap.iface(r.ifindex), program, r: *r });
                }
                Ok(Some(nc::Got::Sum(x))) => {
                    s.stats.add(x);
                    s.n = s.n.max(s.stats.packets);
                }
                Ok(Some(nc::Got::Shown(x))) => answer(x, &mut waiting),
                Ok(Some(nc::Got::End(e))) => {
                    s.stats.over(&e);
                    cap.name_programs(&mut s.stats, Duration::from_millis(200));
                    (s.n, s.dropped) = (s.n.max(e.passed), e.dropped);
                    if e.failed {
                        s.gone = e.why.clone();
                    }
                    s.end = Some(e);
                    s.running = false;
                    s.seq += 1;
                    drop(s);
                    return after(cap, sess, asks, waiting);
                }
                Ok(None) => break,
                // End came before, and that is the only way out of here: this can't be
                Err(_) => return,
            }
            changed = true;
            if !cap.ready() {
                break;
            }
            got = cap.next(Duration::ZERO);
        }
        s.dropped = s.dropped.max(cap.dropped());
        // a program can become known after the packet: the list of sockets is a second old
        if named.elapsed() >= Duration::from_secs(1) {
            named = Instant::now();
            cap.name_programs(&mut s.stats, Duration::from_millis(50));
            for r in &mut s.rows {
                let (program, _) = cap.program(&r.r);
                if !program.is_empty() {
                    r.program = program;
                }
            }
            changed = true;
        }
        if changed && shown.elapsed() >= Duration::from_millis(150) {
            (shown, changed) = (Instant::now(), false);
            s.seq += 1;
        }
    }
}

/// The capture has ended: packets are still taken apart, until the page has another capture or none.
fn after(mut cap: nc::Capture, sess: &Mutex<Session>, asks: &Receiver<Ask>, mut waiting: VecDeque<Ask>) {
    let mut gone = lock(sess).gone.clone();
    if !gone.is_empty() {
        waiting.drain(..).for_each(|a| drop(a.to.try_send(Err(gone.clone()))));
    }
    loop {
        // while an answer is on its way, soon; else only to see whether the process is still there
        match asks.recv_timeout(if waiting.is_empty() { Duration::from_secs(1) } else { Duration::ZERO }) {
            Ok(a) if !gone.is_empty() => drop(a.to.try_send(Err(gone.clone()))),
            Ok(a) => ask(&mut cap, a, &mut waiting),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if !gone.is_empty() {
            continue;
        }
        match cap.next(if waiting.is_empty() { Duration::ZERO } else { Duration::from_millis(50) }) {
            Ok(Some(nc::Got::Shown(x))) => answer(x, &mut waiting),
            Ok(_) => {}
            Err(e) => {
                lock(sess).gone.clone_from(&e);
                for a in waiting.drain(..) {
                    let _ = a.to.try_send(Err(e.clone()));
                }
                gone = e;
            }
        }
    }
}

fn ask(cap: &mut nc::Capture, a: Ask, waiting: &mut VecDeque<Ask>) {
    match cap.show(a.n, a.whole) {
        Ok(()) => waiting.push_back(a),
        Err(e) => drop(a.to.try_send(Err(e))),
    }
}

/// They come in the order they were asked for.
fn answer(x: Shown, waiting: &mut VecDeque<Ask>) {
    if let Some(i) = waiting.iter().position(|a| a.n == x.n)
        && let Some(a) = waiting.remove(i)
    {
        let _ = a.to.try_send(Ok(x));
    }
}

/// The columns of a page, and their widths.
fn columns(page: usize) -> (&'static [&'static str], Vec<Constraint>) {
    use Constraint::{Length, Min};
    match page {
        PACKETS => (&["NO.", "TIME", "IFACE", "DIR", "PROTO", "SOURCE", "DESTINATION", "LEN", "INFO", "PROGRAM"], vec![Length(7), Length(9), Length(9), Length(5), Length(7), Length(24), Length(24), Length(6), Min(30), Length(24)]),
        FLOWS => (&["PROTO", "A", "B", "WHERE", "PACKETS", "A → B", "B → A", "SECONDS", "NAME", "PROGRAM"], vec![Length(10), Length(26), Length(26), Length(24), Length(8), Length(10), Length(10), Length(8), Min(20), Length(24)]),
        NAMES => (&["KIND", "NAME", "TIMES", "ASKED BY", "PROGRAM", "FIRST"], vec![Length(5), Min(30), Length(6), Length(26), Length(24), Length(9)]),
        HOSTS => (&["HOST", "WHERE", "SENT", "RECEIVED", "PACKETS"], vec![Length(40), Min(30), Length(12), Length(12), Length(10)]),
        _ => (&["PROTOCOL", "PACKETS", "BYTES", "SHARE"], vec![Min(16), Length(10), Length(12), Length(8)]),
    }
}

/// The title in `room` columns, and what it has no room for. First goes what stands elsewhere too: the other pages
/// (the key bar), what is captured (the form offers it again), the page's name (the button says it). That it runs
/// or how it ended stays to the last. `why`: why it stopped; `more`: what was lost, and where it was saved.
#[allow(clippy::too_many_arguments)]
fn title(room: usize, page: &str, source: &str, n: u64, listed: &str, state: &str, why: &str, more: &[String]) -> (String, String) {
    let others = PAGES.iter().filter(|p| **p != page).copied().collect::<Vec<_>>().join(", ");
    let count = format!("{n} packet{}", if n == 1 { "" } else { "s" });
    let ends = if why.is_empty() { state.to_string() } else { format!("{state}: {why}") };
    let join = |parts: &[&str]| parts.iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join(" · ");
    let listed_count = if listed.is_empty() { count.clone() } else { format!("{count}, {listed}") };
    let more = more.join(" · ");
    let full = join(&[page, source, &listed_count, &ends, &more]);
    let (rest, all) = (join(&[why, &more]), join(&[why, listed, &more]));
    let tries = [
        (format!("{full}  ([ ]: {others})"), ""),
        (full, ""),
        (join(&[page, &listed_count, &ends, &more]), ""),
        (join(&[page, source, &listed_count, &ends]), more.as_str()),
        (join(&[page, &listed_count, &ends]), &more),
        (join(&[page, source, &listed_count, state]), &rest),
        (join(&[page, &listed_count, state]), &rest),
        (join(&[page, &count, state]), &all),
        (join(&[&count, state]), &all),
        (state.into(), &all),
    ];
    let last = tries.len() - 1;
    let at = tries.iter().position(|t| t.0.chars().count() <= room).unwrap_or(last);
    (tries[at].0.clone(), tries[at].1.to_string())
}

impl Cap {
    pub fn set_page(&mut self, p: usize) {
        self.page = p.min(PAGES.len() - 1);
        self.table = TableView::default();
        self.seen = u64::MAX;
        self.poll();
    }

    pub fn running(&self) -> bool {
        lock(&self.sess).running
    }

    /// Start a capture (or a file's reading) on its own thread. What was on the page stays until it is known that this
    /// one works: then the last one's results are cleared, and it is stopped if it still runs, promiscuous mode and all.
    fn begin(&mut self, source: String, start: Start) -> Result<(), String> {
        let stop = Arc::new(AtomicBool::new(false));
        let sess = Arc::new(Mutex::new(Session { running: true, seq: 1, ..Default::default() }));
        let (asks, asked) = channel();
        let (tell, told) = channel();
        let thread = std::thread::spawn({
            let (sess, stop) = (sess.clone(), stop.clone());
            move || {
                let _goodbye = Goodbye(sess.clone());
                match start() {
                    Ok(cap) => {
                        lock(&sess).rights = cap.rights();
                        let _ = tell.send(Ok(()));
                        follow(cap, &sess, &stop, &asked);
                    }
                    Err(e) => {
                        let mut s = lock(&sess);
                        (s.running, s.gone, s.seq) = (false, e.clone(), s.seq + 1);
                        s.end = Some(nc::Ended { why: e.clone(), failed: true, ..Default::default() });
                        let _ = tell.send(Err(e));
                    }
                }
            }
        });
        // it takes two milliseconds. What takes longer is said in the title, when it is known
        if let Ok(r) = told.recv_timeout(Duration::from_millis(500)) {
            r?;
        }
        self.stop.store(true, Ordering::Relaxed);
        (self.stop, self.sess, self.asks, self.thread) = (stop, sess, Some(asks), Some(thread));
        self.source = source;
        self.seen = u64::MAX;
        self.table = TableView::default();
        Ok(())
    }

    /// Start capturing (the start form's answers).
    fn start(&mut self, iface: &str, filter: &str, seconds: &str, promisc: bool, save: bool) -> Result<Act, String> {
        nc::parse_filter(filter)?;
        let seconds: u64 = seconds.trim().parse().ok().filter(|n| *n <= 86_400).ok_or("Seconds: a number from 0 (until stopped) to 86400")?;
        let iface = if iface == "any" { None } else { Some(iface.to_string()) };
        if promisc && iface.is_none() {
            return Err("promiscuous mode needs one interface".into());
        }
        if save && crate::util::dry_run() {
            return Err("a dry run saves no file: untick the file to capture without one".into());
        }
        let write = if save { Some(capture_file(iface.as_deref().unwrap_or("any"))?) } else { None };
        let src = format!("{}{}{}", iface.as_deref().unwrap_or("every interface"), if filter.trim().is_empty() { String::new() } else { format!(", {}", filter.trim()) }, if seconds > 0 { format!(", {seconds} s") } else { String::new() });
        let setup = nc::Setup { iface, filter: filter.trim().into(), seconds, promisc, write: write.clone(), rows: Rows::Newest, stay: true, ..Default::default() };
        self.begin(src, Box::new(move || nc::Capture::live(&setup)))?;
        Ok(Act::work(match write {
            Some(p) => format!("capturing; the packets go to {} too (0600)", p.display()),
            None => "capturing: s stops".into(),
        }))
    }

    /// Read a capture file.
    fn open(&mut self, path: &str, filter: &str) -> Result<Act, String> {
        if path.trim().is_empty() {
            return Err("File: the path of a pcap or pcapng file".into());
        }
        nc::parse_filter(filter)?;
        let path = std::path::PathBuf::from(path.trim());
        let source = format!("{}{}", path.display(), if filter.trim().is_empty() { String::new() } else { format!(", {}", filter.trim()) });
        let setup = nc::Setup { filter: filter.trim().into(), rows: Rows::Newest, stay: true, ..Default::default() };
        let capturing = self.running();
        self.begin(
            source,
            Box::new(move || {
                let mut c = nc::Capture::file(&path, &setup)?;
                // whether it is a capture file at all, only the process can say
                c.begun(Duration::from_millis(400))?;
                Ok(c)
            }),
        )?;
        Ok(if capturing { Act::info("the capture is stopped, to read the file") } else { Act::None })
    }

    /// Take in what the capture added. Asked as the tab is drawn, not on every pass of the panel's
    /// loop: rebuilding thousands of rows a dozen times a second cost as much with the tab hidden.
    fn poll(&mut self) {
        let seq = lock(&self.sess).seq;
        if seq != self.seen {
            self.seen = seq;
            self.rebuild();
        }
    }

    fn rebuild(&mut self) {
        let s = lock(&self.sess);
        // the newest row stays selected while packets come, unless another was picked
        let follow = s.running && (self.table.selected().is_none() || self.table.state.selected() == Some(self.table.len().saturating_sub(1)));
        let t0 = s.first.unwrap_or_default();
        let rows: Vec<TRow> = match self.page {
            PACKETS => s
                .rows
                .iter()
                .map(|Row { r, iface, program }| {
                    let t = r.sec as f64 + f64::from(r.nsec) / 1e9 - t0;
                    let c = match r.proto.as_str() {
                        "DNS" | "mDNS" | "LLMNR" => CYAN,
                        "TLS" | "QUIC" | "SSH" | "WireGuard" => GREEN,
                        "HTTP" => YELLOW,
                        "ARP" | "ICMP" | "ICMPv6" | "DHCP" => PURPLE,
                        _ => FG,
                    };
                    TRow::new(r.n.to_string(), vec![r.n.to_string(), format!("{t:.3}"), iface.clone(), nc::dir(r.pkttype).to_string(), r.proto.clone(), r.src.clone(), r.dst.clone(), r.len.to_string(), r.info.clone(), program.clone()])
                        .color(4, c)
                        .color(9, MUTED)
                })
                .collect(),
            FLOWS => {
                let labels = &mut self.labels;
                s.stats
                    .busiest_flows()
                    .into_iter()
                    .map(|(k, f)| {
                        TRow::new(k.clone(), vec![f.proto.clone(), f.a.clone(), f.b.clone(), labels.far(&[&f.b, &f.a]), (f.packets_ab + f.packets_ba).to_string(), fmt_bytes(f.bytes_ab), fmt_bytes(f.bytes_ba), format!("{:.1}", f.last - f.first), f.name.clone(), f.program.clone()]).color(3, MUTED).color(8, CYAN).color(9, MUTED)
                    })
                    .collect()
            }
            NAMES => {
                s.stats.busiest_names().into_iter().map(|(k, n)| TRow::new(k.clone(), vec![n.kind.clone(), n.name.clone(), n.count.to_string(), n.client.clone(), n.program.clone(), nc::clock(n.first as i64, 0)[..8].to_string()]).color(1, CYAN).color(4, MUTED)).collect()
            }
            HOSTS => {
                let labels = &mut self.labels;
                s.stats.busiest_hosts().into_iter().map(|(k, h)| TRow::new(k.clone(), vec![k.clone(), labels.of(k), fmt_bytes(h.sent), fmt_bytes(h.received), h.packets.to_string()]).color(1, MUTED)).collect()
            }
            _ => {
                let total = s.stats.bytes.max(1) as f64;
                let mut v: Vec<(&String, &(u64, u64))> = s.stats.protos.iter().collect();
                v.sort_by_key(|p| std::cmp::Reverse(p.1.1));
                v.into_iter().map(|(k, (n, b))| TRow::new(k.clone(), vec![k.clone(), n.to_string(), fmt_bytes(*b), format!("{:.1}%", *b as f64 * 100.0 / total)])).collect()
            }
        };
        drop(s);
        self.table.set_rows(rows);
        if follow && self.page == PACKETS {
            self.table.select_last();
        }
    }

    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        self.poll();
        let (running, n, listed, end, dropped, untracked) = {
            let s = lock(&self.sess);
            (s.running, s.n, s.rows.len() as u64, s.end.clone(), s.dropped, s.stats.untracked)
        };
        if n == 0 && !running && end.is_none() {
            placeholder(
                f,
                area,
                "Capture",
                "Capture packets on an interface (s: start), or open a pcap or pcapng file (o). Each packet is decoded into a line (DNS names, TLS server names, HTTP hosts, DHCP, ARP, ICMP...), with the local program behind it; [ and ] show the conversations, names, hosts and protocols. Capturing needs root; a process without any rights decodes the packets, and the system log notes the capture. One saved here is root's alone (0600).",
                MUTED,
            );
            return;
        }
        let (state, why) = match &end {
            _ if running => (format!("{} capturing", spinner()), ""),
            Some(e) if e.failed => ("stopped".into(), e.why.as_str()),
            Some(e) => (format!("done ({})", e.why), ""),
            None => (String::new(), ""),
        };
        let listed = match n {
            _ if self.page != PACKETS => String::new(),
            n if n > ROWS_MAX as u64 && !running => format!("the last {ROWS_MAX} listed"),
            // they come faster than anybody could read them: the list has the newest, with gaps until it is calmer
            n if n > listed + 100 => format!("{listed} of the last {ROWS_MAX} listed so far"),
            _ => String::new(),
        };
        let more: Vec<String> = [
            (dropped > 0).then(|| format!("the kernel dropped {dropped}")),
            end.as_ref().map(|e| e.notes.join(" · ")).filter(|n| !n.is_empty()),
            (untracked > 0).then(|| format!("{untracked} past the limits not summed")),
            end.as_ref().and_then(|e| e.file.as_ref()).map(|(p, k, full)| format!("{k} saved to {p}{}", if *full { " (size limit reached)" } else { "" })),
        ]
        .into_iter()
        .flatten()
        .collect();
        let (head, widths) = columns(self.page);
        // the corners and the title's own spaces; then what the table adds: how many rows, and which columns
        let (shown, of) = self.table.counts();
        let rows = if self.table.filter.is_empty() { format!(" · {of}") } else { format!(" · {shown} of {of}") };
        let all: usize = widths.iter().map(|w| 1 + usize::from(match w { Constraint::Length(n) | Constraint::Min(n) => *n, _ => 0 })).sum();
        let scrolled = if self.table.hscroll > 0 { 15 } else if wide() || all + 2 > usize::from(area.width) { 11 } else { 0 };
        let room = usize::from(area.width).saturating_sub(4 + rows.chars().count() + scrolled);
        let (title, left) = title(room, PAGES[self.page], &self.source, n, &listed, &state, why, &more);
        // what the title has no room for stands nowhere else
        let mut area = area;
        if !left.is_empty() {
            // where it was saved is no reason to worry; the rest is
            let lost = !why.is_empty() || dropped + untracked > 0 || end.as_ref().is_some_and(|e| !e.notes.is_empty());
            let lines: Vec<Line> = crate::app::wrap_words(&crate::util::sanitize(&left), area.width.saturating_sub(2) as usize).into_iter().map(|l| Line::from(Span::styled(format!(" {l}"), fg(if lost { YELLOW } else { FG })))).collect();
            let [note, rest] = Layout::vertical([Constraint::Length(lines.len() as u16), Constraint::Min(5)]).areas(area);
            f.render_widget(Paragraph::new(lines), note);
            area = rest;
        }
        self.table.render(f, area, &title, head, &widths, true);
    }

    fn start_form(&self, sh: &Shared) -> Act {
        if !sh.is_root {
            return Act::warn("capturing packets needs root (CAP_NET_RAW): restart the panel with sudo; o opens a capture file as anyone");
        }
        let mut ifs: Vec<String> = vec!["any".into()];
        ifs.extend(crate::sys::pktsock::links().unwrap_or_default().into_iter().map(|l| l.name));
        let opts: Vec<&str> = ifs.iter().map(String::as_str).collect();
        let cur = if ifs.contains(&self.last[0]) { self.last[0].as_str() } else { "any" };
        Act::Form {
            title: " Capture packets ".into(),
            tag: "cap-start",
            fields: vec![
                Field::choice("Interface", cur, &opts, "any: every interface (each packet says which)"),
                Field::new("Filter", self.last[1].clone(), &format!("empty for all; host A, net A/N, port N, portrange N-M, src/dst, and, or, not, ( ); {}", nc::FILTER_PROTOS.join(" "))),
                Field::new("Seconds", self.last[2].clone(), "0: until s stops it"),
                Field::check("Promiscuous", self.last[3] == "yes", "also other hosts' packets on a shared segment (one interface only)"),
                Field::check("Save to a file", self.last[4] == "yes", &format!("a pcap file in {CAPTURE_DIR}, root's (0600), 100 MB at most: Wireshark and tcpdump -r read it")),
            ],
        }
    }

    pub fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        match k.code {
            KeyCode::Char('s') if self.running() => {
                self.stop.store(true, Ordering::Relaxed);
                Act::info("stopping")
            }
            KeyCode::Char('s') => self.start_form(sh),
            KeyCode::Char('o') => Act::Form {
                title: " Open a capture file ".into(),
                tag: "cap-open",
                fields: vec![Field::new("File", "", "a pcap or pcapng file (Wireshark's, tcpdump's, this panel's)"), Field::new("Filter", "", "empty for all")],
            },
            KeyCode::Char('c') if self.running() => Act::info("it is still capturing: s stops that, and then c clears the page"),
            KeyCode::Char('c') => {
                // its thread ends with the last one who could ask, and with it the process that kept the packets
                (self.asks, self.thread, self.sess) = (None, None, Arc::default());
                (self.table, self.source, self.seen) = (TableView::default(), String::new(), u64::MAX);
                Act::None
            }
            KeyCode::Char('[') | KeyCode::Char(']') => {
                let n = PAGES.len();
                self.set_page(if k.code == KeyCode::Char(']') { (self.page + 1) % n } else { (self.page + n - 1) % n });
                Act::None
            }
            KeyCode::Enter => self.detail(false),
            // from the packet's box, or at once
            KeyCode::Char('a') if self.page == PACKETS => self.detail(true),
            KeyCode::Char('w') => self.whois(),
            _ => Act::None,
        }
    }

    /// WHOIS for the selected row: a conversation's far end, a host, a packet's far end, a name.
    fn whois(&self) -> Act {
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::info("select a row first") };
        let s = lock(&self.sess);
        let far = |ends: &[&str]| -> Option<String> {
            let ips: Vec<std::net::IpAddr> = ends.iter().filter_map(|e| crate::sys::geo::addr_in(e)).collect();
            ips.iter().find(|ip| crate::sys::geo::special(**ip).is_none()).or(ips.first()).map(|ip| ip.to_string())
        };
        let q = match self.page {
            PACKETS => s.rows.iter().find(|r| r.r.n.to_string() == key).and_then(|r| far(&[&r.r.dst, &r.r.src])),
            FLOWS => s.stats.flows.get(&key).and_then(|f| far(&[&f.b, &f.a])),
            NAMES => s.stats.names.get(&key).map(|n| n.name.clone()),
            HOSTS => Some(key),
            _ => None,
        };
        drop(s);
        match q {
            Some(q) => crate::views::whois(&q),
            None => Act::info("this row has no address or name to look up"),
        }
    }

    /// The selected row's box; `whole`: with all the bytes of a packet, also those that can be a secret.
    fn detail(&self, whole: bool) -> Act {
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
        let s = lock(&self.sess);
        match self.page {
            PACKETS => {
                let Some(r) = s.rows.iter().find(|r| r.r.n.to_string() == key).cloned() else { return Act::None };
                let (rights, asks) = (s.rights.clone(), self.asks.clone());
                drop(s);
                Act::Lookup {
                    title: format!("Packet {}", r.r.n),
                    note: "the process that read it takes it apart; nothing changes",
                    job: Box::new(move || {
                        let shown = apart(asks, r.r.n, whole);
                        Ok((format!("Packet {}", r.r.n), packet_lines(&r, shown, whole, &rights)))
                    }),
                }
            }
            FLOWS => {
                let Some(f) = s.stats.flows.get(&key) else { return Act::None };
                let mut lines = vec![
                    kv("Protocol", f.proto.clone(), FG),
                    kv("From", f.a.clone(), FG),
                    kv("To", f.b.clone(), FG),
                    kv("Sent", format!("{} packet(s), {}", f.packets_ab, fmt_bytes(f.bytes_ab)), FG),
                    kv("Answered", format!("{} packet(s), {}", f.packets_ba, fmt_bytes(f.bytes_ba)), FG),
                    kv("Between", format!("{} and {} ({:.1} s)", nc::clock(f.first as i64, ((f.first.fract()) * 1e9) as u32), nc::clock(f.last as i64, ((f.last.fract()) * 1e9) as u32), f.last - f.first), FG),
                ];
                // what isn't known has no line
                let name = if f.name.is_empty() { String::new() } else { format!("{} ({})", f.name, name_by(f.name_by)) };
                lines.extend([("Name", name, CYAN), ("Says", f.note.clone(), FG), ("Program", f.program.clone(), CYAN)].into_iter().filter(|x| !x.1.is_empty()).map(|(k, v, c)| kv(k, v, c)));
                lines.extend([
                    kv("Where", format!("{}: {}  ·  {}: {}", f.a, or_q(crate::sys::geo::label_of(&f.a)), f.b, or_q(crate::sys::geo::label_of(&f.b))), FG),
                    kv("WHOIS", "w asks the registry about the far end", MUTED),
                ]);
                Act::Detail("Conversation".into(), lines)
            }
            NAMES => {
                let Some(n) = s.stats.names.get(&key) else { return Act::None };
                let what = match n.kind.as_str() {
                    "dns" => "a DNS query (and its answers)",
                    "sni" => "the server name a TLS or QUIC client asked for (ClientHello)",
                    "http" => "an HTTP request's Host",
                    _ => "a DHCP client's host name",
                };
                Act::Detail(
                    "Name".into(),
                    vec![kv("Name", n.name.clone(), CYAN), kv("Seen as", what.to_string(), FG), kv("Times", n.count.to_string(), FG), kv("Asked by", n.client.clone(), FG), kv("Program", n.program.clone(), FG), kv("First and last", format!("{} and {}", &nc::clock(n.first as i64, 0)[..8], &nc::clock(n.last as i64, 0)[..8]), FG)],
                )
            }
            _ => Act::None,
        }
    }

    pub fn form(&mut self, tag: &str, v: Vec<String>) -> Result<Act, String> {
        let get = |i: usize| v.get(i).cloned().unwrap_or_default();
        match tag {
            "cap-start" => {
                self.last = (0..5).map(get).collect();
                self.start(&get(0), &get(1), &get(2), get(3) == "yes", get(4) == "yes")
            }
            "cap-open" => self.open(&get(0), &get(1)),
            _ => Ok(Act::None),
        }
    }

    pub fn chips(&self) -> Vec<Chip> {
        let running = self.running();
        let mut v = vec![
            Chip::button(if running { "■ Stop (s)" } else { "▶ Capture… (s)" }, KeyCode::Char('s')),
            Chip::button("📂 Open a file… (o)", KeyCode::Char('o')),
            Chip::button("◀ ([)", KeyCode::Char('[')),
            Chip::button(format!("Showing: {}", PAGES[self.page]), KeyCode::Char(']')),
            Chip::button("(]) ▶", KeyCode::Char(']')),
            Chip::button("ⓘ Details (Enter)", KeyCode::Enter),
            Chip::button("🔎 WHOIS (w)", KeyCode::Char('w')),
            Chip::button("🌐 GeoIP… (G)", KeyCode::Char('G')),
            Chip::button("✕ Clear (c)", KeyCode::Char('c')),
        ];
        v.retain(|c| self.does(c.key, running));
        v
    }

    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        let running = self.running();
        let mut v = vec![("s", if running { "stop the capture" } else { "capture packets" }), ("o", "open a file"), ("[ ]", "packets, conversations, names, hosts, protocols"), ("Enter", "details"), ("a", "show all bytes"), ("w", "WHOIS"), ("G", "GeoIP databases"), ("c", "clear")];
        v.retain(|(k, _)| self.does(KeyCode::Char(k.chars().next().unwrap_or(' ')), running));
        v
    }

    /// Whether a key has something to do on the page shown: only packets have bytes, a protocol has no address to
    /// look up, and a capture is stopped before it is cleared.
    fn does(&self, k: KeyCode, running: bool) -> bool {
        match k {
            KeyCode::Char('a') => self.page == PACKETS,
            KeyCode::Char('w') => self.page != PROTOCOLS,
            KeyCode::Char('c') => !running,
            _ => true,
        }
    }

    pub fn note(&self, root: bool) -> String {
        if root { String::new() } else { "capturing needs root; opening a capture file doesn't".into() }
    }

    pub fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }
}

/// Ask the capture's thread for a packet, taken apart.
fn apart(asks: Option<std::sync::mpsc::Sender<Ask>>, n: u64, whole: bool) -> Result<Shown, String> {
    let gone = || "the capture was cleared meanwhile".to_string();
    let (to, answer) = sync_channel(1);
    asks.ok_or_else(gone)?.send(Ask { n, whole, to }).map_err(|_| gone())?;
    // (a process that hangs is ended after half a minute without a word: nobody waits so long for a box)
    match answer.recv_timeout(Duration::from_secs(12)) {
        Ok(r) => r,
        Err(RecvTimeoutError::Timeout) => Err("the process that reads packets didn't answer".into()),
        Err(RecvTimeoutError::Disconnected) => Err(gone()),
    }
}

/// A packet's box: what the list knows of it, and what the process that keeps it says is in it. Without the
/// second the first is still there, with the reason.
fn packet_lines(r: &Row, shown: Result<Shown, String>, whole: bool, rights: &str) -> Vec<Line<'static>> {
    let Row { r, iface, program } = r;
    let mut shown = shown.map(|mut s| {
        let link = if s.layers.first().is_some_and(|l| l.name == caplook::LINK) { s.layers.remove(0).fields } else { vec![] };
        (s, link)
    });
    let link = |k: &str| shown.as_ref().ok().and_then(|(_, l)| l.iter().find(|f| f.0 == k)).map(|f| f.1.clone()).unwrap_or_default();
    let (from, kept) = (link("from"), link("kept").parse().unwrap_or(r.len));
    let info = Some(link("line")).filter(|l| whole && !l.is_empty()).unwrap_or_else(|| r.info.clone());
    let mut lines = vec![
        kv("When", format!("{} ({}.{:09})", nc::clock(r.sec, r.nsec), r.sec, r.nsec), FG),
        kv("Interface", format!("{iface} {}{}{}", nc::dir(r.pkttype), r.vlan.map(|v| format!(", VLAN {v}")).unwrap_or_default(), if from.is_empty() { String::new() } else { format!(", from {from}") }), FG),
        kv("Length", format!("{} bytes on the wire{}", r.len, if r.len > kept { format!(", the first {kept} kept") } else { String::new() }), FG),
        kv("Summary", format!("{} {} → {}  {info}", r.proto, r.src, r.dst), FG),
    ];
    if !program.is_empty() {
        lines.push(kv("Program", program.clone(), CYAN));
    }
    let ip = |e: &str| crate::sys::geo::addr_in(e);
    if let (Some(a), Some(b)) = (ip(&r.src), ip(&r.dst)) {
        let g = crate::sys::geo::shared();
        let (pa, pb) = (g.lookup(a).label(), g.lookup(b).label());
        if !pa.is_empty() || !pb.is_empty() {
            lines.push(kv("Where", format!("{a}: {}  ·  {b}: {}", or_q(pa), or_q(pb)), FG));
        }
    }
    let warn = |t: String| Line::from(Span::styled(t, fg(YELLOW)));
    match &mut shown {
        Err(e) => lines.extend([Line::from(""), warn(format!("What is in it can't be shown: {e}."))]),
        Ok((s, _)) if s.layers.is_empty() && s.bytes.is_empty() => lines.extend([Line::from(""), warn(format!("What is in it isn't there any more: only the last {ROWS_MAX} packets are kept."))]),
        Ok((s, _)) => {
            for l in &s.layers {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(l.name.clone(), fg(CYAN))));
                lines.extend(l.fields.iter().filter(|f| !f.1.is_empty()).map(|(k, v)| kv(k, v.clone(), FG)));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Bytes (from the network layer)", fg(MUTED))));
            lines.extend(s.bytes.iter().map(|l| Line::from(Span::styled(l.clone(), fg(FG)))));
            if s.hidden > 0 {
                lines.push(warn(format!("{} byte(s) more aren't shown: {}. a shows all.", s.hidden, why_hidden(&s.app))));
            } else if whole {
                lines.push(warn("All of it is shown, as asked for: a password or a token can be in it.".into()));
            }
        }
    }
    if !rights.is_empty() {
        lines.extend([Line::from(""), Line::from(Span::styled(format!("This packet was {rights}."), fg(MUTED)))]);
    }
    lines
}

/// Why the bytes of a payload are left out of a packet's box.
fn why_hidden(app: &str) -> String {
    match proto::APPS.iter().find(|a| a.word == app) {
        Some(a) if a.word == "http" => "HTTP can hold passwords and tokens, also in an address after its ?".into(),
        Some(a) if a.payload_ok => format!("they look like {}, but not for certain, so a password could be in them", a.label),
        Some(a) => format!("{} can hold passwords, keys or what somebody asked for", a.label),
        None => "what they are wasn't recognised, so a password could be in them".into(),
    }
}

/// How a conversation's name is known.
fn name_by(by: Option<NameBy>) -> &'static str {
    match by {
        Some(NameBy::Tls) => "asked for by the TLS client",
        Some(NameBy::Quic) => "asked for by the QUIC client",
        Some(NameBy::Http) => "from the HTTP request",
        Some(NameBy::Dns) => "from DNS",
        None => "",
    }
}

/// A label, or "?" when there is none.
fn or_q(l: String) -> String {
    if l.is_empty() { "?".into() } else { l }
}

/// A new file name for a capture in CAPTURE_DIR, the directory made root's and 0700 first.
fn capture_file(iface: &str) -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = std::path::Path::new(CAPTURE_DIR);
    if !dir.exists() {
        crate::sys::netmon::state_subdir("captures", 0o700)?;
    }
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{CAPTURE_DIR}: {e}"))?;
    if !m.is_dir() || m.uid() != 0 {
        return Err(format!("{CAPTURE_DIR} isn't a directory of root's: captures aren't saved there"));
    }
    if m.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{CAPTURE_DIR}: {e}"))?;
    }
    // SAFETY: tm is plain data, filled by localtime_r from a valid time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t: libc::time_t = crate::util::now_epoch() as i64;
    // SAFETY: both pointers are valid for the call.
    unsafe { libc::localtime_r(&t, &mut tm) };
    let name: String = iface.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    Ok(dir.join(format!("capture-{name}-{:04}{:02}{:02}-{:02}{:02}{:02}.pcap", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::capwire::{Beat, FromWorker};
    use crate::sys::capworker::tests::said;
    use crate::sys::decode::Layer;
    use crate::sys::netcap::tests::fake;

    fn row(n: u64) -> capwire::Row {
        capwire::Row { n, sec: 1_700_000_000 + n as i64, ifindex: 1, len: 60, l4: 6, proto: "HTTP".into(), src: "127.0.0.1:5000".into(), dst: "127.0.0.1:80".into(), info: "GET /?... HTTP/1.1".into(), ..Default::default() }
    }

    fn panel() -> Shared {
        Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None }
    }

    fn tells(m: FromWorker) -> String {
        said(&serde_json::to_string(&m).unwrap())
    }

    fn wait(what: &str, mut until: impl FnMut() -> bool) {
        let from = Instant::now();
        while !until() {
            assert!(from.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn text(lines: &[Line]) -> String {
        lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>() + "\n").collect()
    }

    /// The page as it is drawn.
    fn page(c: &mut Cap) -> String {
        page_of(c, 230)
    }

    fn page_of(c: &mut Cap, width: u16) -> String {
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, 12)).unwrap();
        t.draw(|f| c.draw(f, f.area())).unwrap();
        t.backend().buffer().content().iter().map(|c| c.symbol()).collect()
    }

    /// What the selected row's box says.
    fn opened(c: &Cap, whole: bool) -> String {
        let Act::Lookup { job, .. } = c.detail(whole) else { panic!("no box") };
        text(&job().unwrap().1)
    }

    /// Another one stops the capture that runs: its flag is the only way to. One that can't begin leaves it running.
    #[test]
    fn another_capture_stops_the_one_before() {
        let mut c = Cap::default();
        let begin = |c: &mut Cap, script: String| c.begin("lo".into(), Box::new(move || Ok(fake(&script))));
        begin(&mut c, "exec sleep 60".into()).unwrap();
        let (first, stop) = (c.thread.take().unwrap(), c.stop.clone());
        assert!(c.running() && c.begin("x".into(), Box::new(|| Err("not a capture file".into()))).is_err_and(|e| e == "not a capture file"));
        assert!(c.open("/nonexistent.pcap", "").is_err() && c.open("/dev/null", "frobnicate").is_err());
        assert!(c.running() && !stop.load(Ordering::Relaxed) && c.source == "lo");
        begin(&mut c, "exec sleep 60".into()).unwrap();
        assert!(stop.load(Ordering::Relaxed) && !c.stop.load(Ordering::Relaxed) && c.running());
        // (the shell doesn't know Stop: it is ended after two seconds of silence)
        wait("the first one's thread ends", || first.is_finished());
    }

    /// The process that reads the packets is killed: the page keeps what it had and says why no more comes, and a packet's box says
    /// what is known of it here.
    #[test]
    fn a_process_that_dies_is_said() {
        let mut c = Cap::default();
        let script = tells(FromWorker::Row(Box::new(row(1)))) + &tells(FromWorker::Beat(Beat { read: 1, passed: 1, bytes: 60, ..Default::default() }));
        c.begin("lo".into(), Box::new(move || Ok(fake(&format!("{script}sleep 0.2; kill -9 $$"))))).unwrap();
        wait("it ends", || !c.running());
        let shown = page(&mut c);
        assert!(shown.contains("stopped: the process that reads packets was killed") && shown.contains("GET /?... HTTP/1.1"), "{shown}");
        assert_eq!(shown.matches("was killed").count(), 1, "{shown}");
        // the panes of terminals with 80, 100 and 120 columns: the whole reason as well
        for width in [57, 77, 94] {
            let shown = page_of(&mut c, width).split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(shown.starts_with("the process that reads packets was killed (short of memory, or by hand) ╭ Packets"), "{width}: {shown}");
        }
        c.table.select_last();
        let b = opened(&c, false);
        assert!(b.contains("HTTP 127.0.0.1:5000 → 127.0.0.1:80  GET /?... HTTP/1.1") && b.contains("can't be shown: the process that reads packets was killed"), "{b}");
        // cleared: nobody is asked any more
        c.key(KeyCode::Char('c').into(), &panel());
        assert!(page(&mut c).contains("Capture packets on an interface") && c.asks.is_none());
    }

    /// On the narrowest terminal, too, the title says whether packets still come, and what it has no room for
    /// stands above the list. The key says what it does now.
    #[test]
    fn a_narrow_title_says_how_it_goes() {
        let more = ["the kernel dropped 12".to_string(), "445 saved to /var/lib/ctrlpanel-net/captures/capture-any-20270101-171750.pcap".into()];
        let of = |room, state: &str, why: &str, more: &[String]| title(room, "Packets", "every interface, host 10.80.0.1, 5 s", 445, "", state, why, more);
        assert_eq!(of(200, "done (5 s)", "", &[]).0, "Packets · every interface, host 10.80.0.1, 5 s · 445 packets · done (5 s)  ([ ]: Conversations, Names, Hosts, Protocols)");
        assert_eq!(of(80, "done (5 s)", "", &[]).0, "Packets · every interface, host 10.80.0.1, 5 s · 445 packets · done (5 s)");
        // 80 columns leave 35, and fewer once the list has thousands of rows
        for (room, head) in [(40, "Packets · 445 packets · ◆ capturing"), (30, "445 packets · ◆ capturing"), (12, "◆ capturing")] {
            assert_eq!(of(room, "◆ capturing", "", &[]), (head.into(), String::new()));
            assert_eq!(of(room, "◆ capturing", "", &more), (head.into(), more.join(" · ")));
        }
        assert_eq!(of(100, "stopped", "it was killed", &more), ("Packets · every interface, host 10.80.0.1, 5 s · 445 packets · stopped: it was killed".into(), more.join(" · ")));
        assert_eq!(of(40, "stopped", "it was killed", &more[..1]), ("Packets · 445 packets · stopped".into(), "it was killed · the kernel dropped 12".into()));
        assert_eq!(title(30, "Packets", "lo", 9_000, "the last 5000 listed", "done (stopped)", "", &[]), ("9000 packets · done (stopped)".into(), "the last 5000 listed".into()));

        let mut c = Cap::default();
        let says = |c: &Cap| c.hints()[0].1;
        assert_eq!(says(&c), "capture packets");
        let script = (1..=3).map(|n| tells(FromWorker::Row(Box::new(row(n))))).collect::<String>() + &tells(FromWorker::Beat(Beat { read: 3, passed: 3, bytes: 180, ..Default::default() }));
        c.begin("every interface, tcp port 80 or udp port 53, 60 s".into(), Box::new(move || Ok(fake(&format!("{script}exec sleep 60"))))).unwrap();
        wait("its packets come", || page_of(&mut c, 57).contains("3 packets"));
        for width in [57, 77, 97, 127, 200] {
            assert!(page_of(&mut c, width).contains(" 3 packets · ") && page_of(&mut c, width).contains(" capturing "), "{width}: {}", page_of(&mut c, width));
        }
        assert_eq!(says(&c), "stop the capture");
        // c waits for the end, and says so
        assert!(!c.hints().iter().any(|h| h.0 == "c") && !c.chips().iter().any(|x| x.key == KeyCode::Char('c')));
        assert!(matches!(c.key(KeyCode::Char('c').into(), &panel()), Act::Status(s, _) if s.contains("s stops that")) && c.running());
        assert!(c.open("/nonexistent.pcap", "").is_err_and(|e| e.ends_with("No such file or directory")));
    }

    /// A fault of our own in the thread that listens: the page says so and goes on.
    #[test]
    fn a_fault_in_the_thread_is_said() {
        let mut c = Cap::default();
        c.begin("lo".into(), Box::new(|| panic!("as a test"))).unwrap();
        wait("it ends", || !c.running());
        assert!(page(&mut c).contains("stopped: a fault in the panel itself"));
    }

    /// The process takes a packet apart after the end, and the wish to see everything reaches it.
    #[test]
    fn a_box_asks_the_process() {
        let mut c = Cap::default();
        let end = capwire::End { counts: Beat { read: 1, passed: 1, ..Default::default() }, ..Default::default() };
        let shown = |hidden, bytes: &str| Shown { n: 1, layers: vec![Layer { name: caplook::LINK.into(), fields: vec![("from".into(), "02:00:00:00:00:01".into()), ("kept".into(), "40".into()), ("line".into(), "GET /?q=1 HTTP/1.1".into())] }, Layer { name: "IPv4".into(), fields: vec![("TTL".into(), "64".into())] }], bytes: vec![bytes.into()], hidden, app: "http".into() };
        // it answers when the order has come: 4 octets of length, then the words
        let order = |whole: bool| 4 + serde_json::to_string(&capwire::ToWorker::Show(1, whole)).unwrap().len();
        let script = [
            tells(FromWorker::Row(Box::new(row(1)))),
            tells(FromWorker::End(end)),
            format!("head -c {} > /dev/null; ", order(false)),
            tells(FromWorker::Shown(shown(77, "0000  45"))),
            format!("head -c {} > /dev/null; ", order(true)),
            tells(FromWorker::Shown(shown(0, "0010  password=x"))),
            "exec sleep 60".into(),
        ]
        .concat();
        c.begin("a.pcap".into(), Box::new(move || Ok(fake(&script)))).unwrap();
        wait("it ends", || !c.running());
        page(&mut c);
        c.table.select_last();
        let b = opened(&c, false);
        assert!(b.contains("lo in, from 02:00:00:00:00:01") && b.contains("60 bytes on the wire, the first 40 kept") && b.contains("IPv4") && !b.contains("Link") && b.contains("GET /?... HTTP/1.1") && !b.contains("q=1"), "{b}");
        assert!(b.contains("77 byte(s) more aren't shown: HTTP can hold passwords and tokens, also in an address after its ?. a shows all."), "{b}");
        let b = opened(&c, true);
        assert!(b.contains("password=x") && b.contains("GET /?q=1 HTTP/1.1") && b.contains("All of it is shown, as asked for") && !b.contains("aren't shown"), "{b}");
        // the key stands in the list, so in the box as well, and only where there are packets
        assert!(c.hints().iter().any(|h| h.0 == "a") && matches!(c.key(KeyCode::Char('a').into(), &panel()), Act::Lookup { .. }));
        c.set_page(FLOWS);
        assert!(!c.hints().iter().any(|h| h.0 == "a") && matches!(c.key(KeyCode::Char('a').into(), &panel()), Act::None));
        // a protocol's row has nothing to look up
        let offered = |c: &Cap, k: char| (c.hints().iter().any(|h| h.0 == k.to_string()), c.chips().iter().any(|x| x.key == KeyCode::Char(k)));
        assert_eq!((offered(&c, 'w'), offered(&c, 'c')), ((true, true), (true, true)));
        c.set_page(PROTOCOLS);
        assert_eq!(offered(&c, 'w'), (false, false));
    }

    /// A conversation's box has no line without a value.
    #[test]
    fn a_conversation_says_only_what_is_known() {
        let mut c = Cap::default();
        for (key, name, note) in [("1", "", ""), ("2", "example.com", "offers h2")] {
            let mut f = nc::Flow::default();
            (f.proto, f.a, f.b, f.name, f.note) = ("TCP".into(), format!("127.0.0.1:{key}"), "127.0.0.1:80".into(), name.into(), note.into());
            lock(&c.sess).stats.flows.insert(key.into(), f);
        }
        c.set_page(FLOWS);
        let mut says = |key: &str| {
            c.table.select_key(key);
            let Act::Detail(_, lines) = c.detail(false) else { panic!("no box") };
            text(&lines)
        };
        let (bare, full) = (says("1"), says("2"));
        assert!(["Name", "Says", "Program"].iter().all(|k| !bare.lines().any(|l| l.trim_start().starts_with(k))) && bare.contains("Where"), "{bare}");
        assert!(full.contains("example.com") && full.contains("offers h2"), "{full}");
    }

    #[test]
    fn why_bytes_are_hidden() {
        for (app, says) in [("", "wasn't recognised"), ("mysql", "MySQL can hold passwords"), ("tls", "look like TLS, but not for certain")] {
            assert!(why_hidden(app).contains(says), "{app}: {}", why_hidden(app));
        }
        let r = Row { r: row(1), iface: "lo".into(), program: String::new() };
        assert!(text(&packet_lines(&r, Ok(Shown::default()), false, "")).contains("only the last 5000 packets are kept"));
    }

    /// Rows come with gaps under a flood, and those that were left out come later: the list is in order, each packet once.
    #[test]
    fn rows_find_their_place() {
        let mut s = Session::default();
        for n in [5, 6, 9, 2, 7, 7, 1] {
            s.row(Row { r: row(n), iface: String::new(), program: String::new() });
        }
        assert_eq!((s.rows.iter().map(|r| r.r.n).collect::<Vec<_>>(), s.n, s.first), (vec![1, 2, 5, 6, 7, 9], 9, Some(1_700_000_001.0)));
        for n in 10..6_000 {
            s.row(Row { r: row(n), iface: String::new(), program: String::new() });
        }
        // one from before the oldest that is there has no place any more
        s.row(Row { r: row(3), iface: String::new(), program: String::new() });
        assert_eq!((s.rows.len(), s.rows[0].r.n), (ROWS_MAX, 1_000));
    }
}
