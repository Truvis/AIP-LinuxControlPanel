// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Capture: packets live (sys::netcap) or from a pcap or pcapng file, as a list, and
//! summed up as conversations, names, hosts and protocols. A capture runs on its own thread and
//! hands what it decoded over in batches; the newest ROWS_MAX packets are kept for the list
//! (their first KEEP bytes, for the detail), the sums cover them all.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};
use ratatui::Frame;

use crate::app::{Act, Field, Shared};
use crate::sys::netcap::{self as nc, Packet};
use crate::ui::*;
use crate::util::fmt_bytes;

/// What the tab shows: [ and ] step through them.
pub const PAGES: [&str; 5] = ["Packets", "Conversations", "Names", "Hosts", "Protocols"];
const PACKETS: usize = 0;
const FLOWS: usize = 1;
const NAMES: usize = 2;
const HOSTS: usize = 3;
/// Packets kept for the list.
const ROWS_MAX: usize = 5_000;
/// Bytes of each packet kept for the detail view.
const KEEP: usize = 2_048;
/// Where the tab saves captures: root's, 0700 (they can hold passwords sent in the clear).
pub const CAPTURE_DIR: &str = "/var/lib/ctrlpanel-net/captures";

/// The work of a capture or a file's reading, on its own thread.
type Job = Box<dyn FnOnce(&Mutex<Session>, &AtomicBool) + Send>;

/// A packet in the list.
struct Row {
    n: u64,
    iface: String,
    proto: String,
    src: String,
    dst: String,
    info: String,
    program: String,
    pkt: Packet,
}

/// A capture or a file being read, shared with its thread.
#[derive(Default)]
struct Session {
    rows: VecDeque<Row>,
    stats: nc::Stats,
    /// Packets passed so far (the list's numbers).
    n: u64,
    running: bool,
    /// How it ended, once it did.
    end: Option<Result<nc::Ended, String>>,
    note: Option<String>,
    dropped: u64,
    /// Bumped at every change: the tab rebuilds its table only then.
    seq: u64,
}

pub struct Cap {
    page: usize,
    table: TableView,
    sess: Arc<Mutex<Session>>,
    stop: Arc<AtomicBool>,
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
        Cap { page: 0, table: TableView::default(), sess: Arc::default(), stop: Arc::new(AtomicBool::new(false)), seen: u64::MAX, source: String::new(), last: vec!["any".into(), String::new(), "60".into(), "no".into(), "no".into()], labels: Default::default() }
    }
}

/// Hand a batch to the session.
fn flush(sess: &Mutex<Session>, batch: &mut Vec<(Packet, nc::Decoded, String)>, ifs: &std::collections::BTreeMap<i32, (String, u16)>, file: bool) {
    if batch.is_empty() {
        return;
    }
    let Ok(mut s) = sess.lock() else { return };
    for (mut p, d, prog) in batch.drain(..) {
        s.stats.add(&p, &d, &prog);
        s.n += 1;
        p.data.truncate(KEEP);
        let iface = if file { if p.ifindex > 0 { format!("if{}", p.ifindex) } else { String::new() } } else { ifs.get(&p.ifindex).map(|x| crate::util::sanitize(&x.0)).unwrap_or_else(|| p.ifindex.to_string()) };
        let n = s.n;
        s.rows.push_back(Row { n, iface, proto: d.proto, src: d.src, dst: d.dst, info: d.info, program: prog, pkt: p });
        if s.rows.len() > ROWS_MAX {
            s.rows.pop_front();
        }
    }
    s.seq += 1;
}

impl Cap {
    pub fn set_page(&mut self, p: usize) {
        self.page = p.min(PAGES.len() - 1);
        self.table = TableView::default();
        self.seen = u64::MAX;
        self.poll();
    }

    pub fn running(&self) -> bool {
        self.sess.lock().map(|s| s.running).unwrap_or(false)
    }

    /// Start a capture (or a file's reading) on its own thread, the last one's results cleared. One
    /// still running is stopped: with its flag gone nothing could stop it any more, and one without
    /// an end would go on, promiscuous mode and all, until the panel quits.
    fn begin(&mut self, source: String, job: Job) {
        self.stop.store(true, Ordering::Relaxed);
        self.stop = Arc::new(AtomicBool::new(false));
        self.sess = Arc::new(Mutex::new(Session { running: true, seq: 1, ..Default::default() }));
        self.source = source;
        self.seen = u64::MAX;
        self.table = TableView::default();
        let (sess, stop) = (self.sess.clone(), self.stop.clone());
        std::thread::spawn(move || {
            job(&sess, &stop);
            if let Ok(mut s) = sess.lock() {
                s.running = false;
                s.seq += 1;
            }
        });
    }

    /// Start capturing (the start form's answers).
    fn start(&mut self, iface: &str, filter: &str, seconds: &str, promisc: bool, save: bool) -> Result<Act, String> {
        let filter_parsed = nc::parse_filter(filter)?;
        let seconds: u64 = seconds.trim().parse().ok().filter(|n| *n <= 86_400).ok_or("Seconds: a number from 0 (until stopped) to 86400")?;
        let iface = if iface == "any" { None } else { Some(iface.to_string()) };
        if promisc && iface.is_none() {
            return Err("promiscuous mode needs one interface".into());
        }
        if save && crate::util::dry_run() {
            return Err("a dry run saves no file: untick the file to capture without one".into());
        }
        let write = if save { Some(capture_file(iface.as_deref().unwrap_or("any"))?) } else { None };
        let setup = nc::Setup { iface: iface.clone(), filter: filter_parsed, seconds, count: 0, snap: 65_535, promisc, write: write.clone(), size: 100 << 20 };
        let src = format!("{}{}{}", iface.as_deref().unwrap_or("every interface"), if filter.trim().is_empty() { String::new() } else { format!(", {}", filter.trim()) }, if seconds > 0 { format!(", {seconds} s") } else { String::new() });
        self.begin(
            src,
            Box::new(move |sess, stop| {
                let ifs = nc::interfaces();
                let mut batch = Vec::new();
                let mut last = std::time::Instant::now();
                let r = nc::run_live(
                    &setup,
                    stop,
                    &mut |p, d, prog| {
                        batch.push((p.clone(), d.clone(), prog.to_string()));
                        if batch.len() >= 512 || last.elapsed().as_millis() >= 150 {
                            flush(sess, &mut batch, &ifs, false);
                            last = std::time::Instant::now();
                        }
                    },
                    &mut |drops| {
                        if let Ok(mut s) = sess.lock() {
                            s.dropped = drops;
                            s.seq += 1;
                        }
                    },
                );
                flush(sess, &mut batch, &ifs, false);
                if let Ok(mut s) = sess.lock() {
                    if let Ok(e) = &r {
                        s.dropped = e.dropped;
                    }
                    s.end = Some(r);
                }
            }),
        );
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
        let f = nc::parse_filter(filter)?;
        let path = std::path::PathBuf::from(path.trim());
        // opened here first, so a wrong path is said at once
        crate::sys::pcapfile::Reader::open(&path)?;
        let name = path.display().to_string();
        let capturing = self.running();
        self.begin(
            format!("{name}{}", if filter.trim().is_empty() { String::new() } else { format!(", {}", filter.trim()) }),
            Box::new(move |sess, stop| {
                let ifs = std::collections::BTreeMap::new();
                let mut batch = Vec::new();
                let r = nc::run_file(&path, f.as_ref(), 0, stop, &mut |p, d, prog| {
                    batch.push((p.clone(), d.clone(), prog.to_string()));
                    if batch.len() >= 2048 {
                        flush(sess, &mut batch, &ifs, true);
                    }
                });
                flush(sess, &mut batch, &ifs, true);
                if let Ok(mut s) = sess.lock() {
                    match r {
                        Ok((e, note)) => {
                            s.note = note;
                            s.end = Some(Ok(e));
                        }
                        Err(e) => s.end = Some(Err(e)),
                    }
                }
            }),
        );
        Ok(if capturing { Act::info("the capture is stopped, to read the file") } else { Act::None })
    }

    /// Take in what the capture added. Asked as the tab is drawn, not on every pass of the panel's
    /// loop: rebuilding thousands of rows a dozen times a second cost as much with the tab hidden.
    fn poll(&mut self) {
        let seq = self.sess.lock().map(|s| s.seq).unwrap_or(0);
        if seq != self.seen {
            self.seen = seq;
            self.rebuild();
        }
    }

    fn rebuild(&mut self) {
        let Ok(s) = self.sess.lock() else { return };
        // the newest row stays selected while packets come, unless another was picked
        let follow = s.running && (self.table.selected().is_none() || self.table.state.selected() == Some(self.table.len().saturating_sub(1)));
        let t0 = s.stats.first;
        let rows: Vec<TRow> = match self.page {
            PACKETS => s
                .rows
                .iter()
                .map(|r| {
                    let t = r.pkt.sec as f64 + f64::from(r.pkt.nsec) / 1e9 - t0;
                    let c = match r.proto.as_str() {
                        "DNS" | "mDNS" | "LLMNR" => CYAN,
                        "TLS" | "QUIC" | "SSH" => GREEN,
                        "HTTP" => YELLOW,
                        "ARP" | "ICMP" | "ICMPv6" | "DHCP" => PURPLE,
                        _ => FG,
                    };
                    TRow::new(r.n.to_string(), vec![r.n.to_string(), format!("{t:.3}"), r.iface.clone(), nc::dir(r.pkt.pkttype).to_string(), r.proto.clone(), r.src.clone(), r.dst.clone(), r.pkt.len.to_string(), r.info.clone(), r.program.clone()])
                        .color(4, c)
                        .color(9, MUTED)
                })
                .collect(),
            FLOWS => {
                let mut v: Vec<(&String, &nc::Flow)> = s.stats.flows.iter().collect();
                v.sort_by_key(|f| std::cmp::Reverse(f.1.bytes_ab + f.1.bytes_ba));
                let labels = &mut self.labels;
                v.into_iter()
                    .map(|(k, f)| {
                        TRow::new(k.clone(), vec![f.proto.clone(), f.a.clone(), f.b.clone(), labels.far(&[&f.b, &f.a]), (f.packets_ab + f.packets_ba).to_string(), fmt_bytes(f.bytes_ab), fmt_bytes(f.bytes_ba), format!("{:.1}", f.last - f.first), f.name.clone(), f.program.clone()]).color(3, MUTED).color(8, CYAN).color(9, MUTED)
                    })
                    .collect()
            }
            NAMES => {
                let mut v: Vec<(&String, &nc::Name)> = s.stats.names.iter().collect();
                v.sort_by(|a, b| b.1.count.cmp(&a.1.count).then(a.1.name.cmp(&b.1.name)));
                v.into_iter().map(|(k, n)| TRow::new(k.clone(), vec![n.kind.clone(), n.name.clone(), n.count.to_string(), n.client.clone(), n.program.clone(), nc::clock(n.first as i64, 0)[..8].to_string()]).color(1, CYAN).color(4, MUTED)).collect()
            }
            HOSTS => {
                let mut v: Vec<(&String, &nc::Host)> = s.stats.hosts.iter().collect();
                v.sort_by_key(|h| std::cmp::Reverse(h.1.sent + h.1.received));
                let labels = &mut self.labels;
                v.into_iter().map(|(k, h)| TRow::new(k.clone(), vec![k.clone(), labels.of(k), fmt_bytes(h.sent), fmt_bytes(h.received), h.packets.to_string()]).color(1, MUTED)).collect()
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
        let (running, n, end, note, dropped, untracked) = match self.sess.lock() {
            Ok(s) => (s.running, s.n, s.end.clone(), s.note.clone(), s.dropped, s.stats.untracked),
            Err(_) => return,
        };
        if n == 0 && !running && end.is_none() {
            placeholder(
                f,
                area,
                "Capture",
                "Capture packets on an interface (s: start), or open a pcap or pcapng file (o). Each packet is decoded into a line (DNS names, TLS server names, HTTP hosts, DHCP, ARP, ICMP...), with the local program behind it; [ and ] show the conversations, names, hosts and protocols. Capturing needs root; a capture saved here is root's alone (0600).",
                MUTED,
            );
            return;
        }
        let state = if running {
            format!("{} capturing", spinner())
        } else {
            match &end {
                Some(Ok(e)) => format!("done ({})", e.why),
                Some(Err(e)) => format!("stopped: {e}"),
                None => String::new(),
            }
        };
        let extra = [
            (dropped > 0).then(|| format!("the kernel dropped {dropped}")),
            note,
            (untracked > 0).then(|| format!("{untracked} past the limits not summed")),
            match &end {
                Some(Ok(nc::Ended { file: Some((p, k, full)), .. })) => Some(format!("{k} saved to {p}{}", if *full { " (size limit reached)" } else { "" })),
                _ => None,
            },
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        let title = format!("{} · {} · {n} packet(s){} · {state}{}  ([ ]: {})", PAGES[self.page], self.source, if n as usize > ROWS_MAX && self.page == PACKETS { format!(", the last {ROWS_MAX} listed") } else { String::new() }, if extra.is_empty() { String::new() } else { format!(" · {extra}") }, PAGES.iter().enumerate().filter(|(i, _)| *i != self.page).map(|x| *x.1).collect::<Vec<_>>().join(", "));
        match self.page {
            PACKETS => self.table.render(f, area, &title, &["NO.", "TIME", "IFACE", "DIR", "PROTO", "SOURCE", "DESTINATION", "LEN", "INFO", "PROGRAM"], &[Constraint::Length(7), Constraint::Length(9), Constraint::Length(9), Constraint::Length(5), Constraint::Length(7), Constraint::Length(24), Constraint::Length(24), Constraint::Length(6), Constraint::Min(30), Constraint::Length(24)], true),
            FLOWS => self.table.render(f, area, &title, &["PROTO", "A", "B", "WHERE", "PACKETS", "A → B", "B → A", "SECONDS", "NAME", "PROGRAM"], &[Constraint::Length(10), Constraint::Length(26), Constraint::Length(26), Constraint::Length(24), Constraint::Length(8), Constraint::Length(10), Constraint::Length(10), Constraint::Length(8), Constraint::Min(20), Constraint::Length(24)], true),
            NAMES => self.table.render(f, area, &title, &["KIND", "NAME", "TIMES", "ASKED BY", "PROGRAM", "FIRST"], &[Constraint::Length(5), Constraint::Min(30), Constraint::Length(6), Constraint::Length(26), Constraint::Length(24), Constraint::Length(9)], true),
            HOSTS => self.table.render(f, area, &title, &["HOST", "WHERE", "SENT", "RECEIVED", "PACKETS"], &[Constraint::Length(40), Constraint::Min(30), Constraint::Length(12), Constraint::Length(12), Constraint::Length(10)], true),
            _ => self.table.render(f, area, &title, &["PROTOCOL", "PACKETS", "BYTES", "SHARE"], &[Constraint::Min(16), Constraint::Length(10), Constraint::Length(12), Constraint::Length(8)], true),
        }
    }

    fn start_form(&self, sh: &Shared) -> Act {
        if !sh.is_root {
            return Act::warn("capturing packets needs root (CAP_NET_RAW): restart the panel with sudo; o opens a capture file as anyone");
        }
        let mut ifs: Vec<String> = vec!["any".into()];
        ifs.extend(nc::interfaces().into_values().map(|x| x.0));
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
            KeyCode::Char('c') if !self.running() => {
                *self = Cap { last: std::mem::take(&mut self.last), page: self.page, labels: std::mem::take(&mut self.labels), ..Default::default() };
                Act::None
            }
            KeyCode::Char('[') | KeyCode::Char(']') => {
                let n = PAGES.len();
                self.set_page(if k.code == KeyCode::Char(']') { (self.page + 1) % n } else { (self.page + n - 1) % n });
                Act::None
            }
            KeyCode::Enter => self.detail(),
            KeyCode::Char('w') => self.whois(),
            _ => Act::None,
        }
    }

    /// WHOIS for the selected row: a conversation's far end, a host, a packet's far end, a name.
    fn whois(&self) -> Act {
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::info("select a row first") };
        let Ok(s) = self.sess.lock() else { return Act::None };
        let far = |ends: &[&str]| -> Option<String> {
            let ips: Vec<std::net::IpAddr> = ends.iter().filter_map(|e| crate::sys::geo::addr_in(e)).collect();
            ips.iter().find(|ip| crate::sys::geo::special(**ip).is_none()).or(ips.first()).map(|ip| ip.to_string())
        };
        let q = match self.page {
            PACKETS => s.rows.iter().find(|r| r.n.to_string() == key).and_then(|r| far(&[&r.dst, &r.src])),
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

    fn detail(&self) -> Act {
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
        let Ok(s) = self.sess.lock() else { return Act::None };
        match self.page {
            PACKETS => {
                let Some(r) = s.rows.iter().find(|r| r.n.to_string() == key) else { return Act::None };
                let p = &r.pkt;
                let d = nc::decode(p);
                let mut lines = vec![
                    kv("When", format!("{} ({}.{:09})", nc::clock(p.sec, p.nsec), p.sec, p.nsec), FG),
                    kv("Interface", format!("{} {}{}", r.iface, nc::dir(p.pkttype), if p.addr.is_empty() { String::new() } else { format!(", from {}", nc::mac(&p.addr)) }), FG),
                    kv("Length", format!("{} bytes on the wire{}", p.len, if (p.len as usize) > p.data.len() { format!(", the first {} kept", p.data.len()) } else { String::new() }), FG),
                    kv("Summary", format!("{} {} → {}  {}", d.proto, d.src, d.dst, d.info), FG),
                ];
                if !r.program.is_empty() {
                    lines.push(kv("Program", r.program.clone(), CYAN));
                }
                if let Some((a, b)) = d.ip {
                    let g = crate::sys::geo::shared();
                    let (pa, pb) = (g.lookup(a).label(), g.lookup(b).label());
                    if !pa.is_empty() || !pb.is_empty() {
                        lines.push(kv("Where", format!("{a}: {}  ·  {b}: {}", if pa.is_empty() { "?" } else { &pa }, if pb.is_empty() { "?" } else { &pb }), FG));
                    }
                }
                for l in &d.layers {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(l.name.clone(), fg(CYAN))));
                    for (k, v) in &l.fields {
                        if !v.is_empty() {
                            lines.push(kv(k, v.clone(), FG));
                        }
                    }
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled("Bytes (from the network layer)", fg(MUTED))));
                lines.extend(nc::hexdump(&p.data, KEEP).into_iter().map(|l| Line::from(Span::styled(l, fg(FG)))));
                Act::Detail(format!("Packet {}", r.n), lines)
            }
            FLOWS => {
                let Some(f) = s.stats.flows.get(&key) else { return Act::None };
                let lines = vec![
                    kv("Protocol", f.proto.clone(), FG),
                    kv("From", f.a.clone(), FG),
                    kv("To", f.b.clone(), FG),
                    kv("Sent", format!("{} packet(s), {}", f.packets_ab, fmt_bytes(f.bytes_ab)), FG),
                    kv("Answered", format!("{} packet(s), {}", f.packets_ba, fmt_bytes(f.bytes_ba)), FG),
                    kv("Between", format!("{} and {} ({:.1} s)", nc::clock(f.first as i64, ((f.first.fract()) * 1e9) as u32), nc::clock(f.last as i64, ((f.last.fract()) * 1e9) as u32), f.last - f.first), FG),
                    kv("Name", f.name.clone(), CYAN),
                    kv("Program", f.program.clone(), CYAN),
                    kv("Where", format!("{}: {}  ·  {}: {}", f.a, or_q(crate::sys::geo::label_of(&f.a)), f.b, or_q(crate::sys::geo::label_of(&f.b))), FG),
                    kv("WHOIS", "w asks the registry about the far end", MUTED),
                ];
                Act::Detail("Conversation".into(), lines)
            }
            NAMES => {
                let Some(n) = s.stats.names.get(&key) else { return Act::None };
                let what = match n.kind.as_str() {
                    "dns" => "a DNS query (and its answers)",
                    "sni" => "the server name a TLS client asked for (ClientHello)",
                    "http" => "an HTTP request's Host",
                    _ => "a DHCP client's host name",
                };
                Act::Detail(
                    "Name".into(),
                    vec![kv("Name", n.name.clone(), CYAN), kv("Seen as", what.to_string(), FG), kv("Times", n.count.to_string(), FG), kv("Asked by", n.client.clone(), FG), kv("Program", n.program.clone(), FG), kv("First and last", format!("{} and {}", nc::clock(n.first as i64, 0), nc::clock(n.last as i64, 0)), FG)],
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
        vec![
            Chip::button(if running { "■ Stop (s)" } else { "▶ Capture… (s)" }, KeyCode::Char('s')),
            Chip::button("📂 Open a file… (o)", KeyCode::Char('o')),
            Chip::button("◀ ([)", KeyCode::Char('[')),
            Chip::button(format!("Showing: {}", PAGES[self.page]), KeyCode::Char(']')),
            Chip::button("(]) ▶", KeyCode::Char(']')),
            Chip::button("ⓘ Details (Enter)", KeyCode::Enter),
            Chip::button("🔎 WHOIS (w)", KeyCode::Char('w')),
            Chip::button("🌐 GeoIP… (G)", KeyCode::Char('G')),
            Chip::button("✕ Clear (c)", KeyCode::Char('c')),
        ]
    }

    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("s", "capture / stop"), ("o", "open a file"), ("[ ]", "packets, conversations, names, hosts, protocols"), ("Enter", "details"), ("w", "WHOIS"), ("G", "GeoIP databases"), ("c", "clear")]
    }

    pub fn note(&self, root: bool) -> String {
        if root { String::new() } else { "capturing needs root; opening a capture file doesn't".into() }
    }

    pub fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }
}

/// A new file name for a capture in CAPTURE_DIR, the directory made root's and 0700 first.
/// A label, or "?" when there is none.
fn or_q(l: String) -> String {
    if l.is_empty() { "?".into() } else { l }
}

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

    /// Opening a file while a capture runs stops the capture: its flag is the only way to.
    #[test]
    fn opening_a_file_stops_the_capture() {
        let mut c = Cap::default();
        let (tx, rx) = std::sync::mpsc::channel();
        c.begin(
            "every interface".into(),
            Box::new(move |_, stop| {
                let t = std::time::Instant::now();
                while !stop.load(Ordering::Relaxed) && t.elapsed().as_secs() < 10 {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                let _ = tx.send(stop.load(Ordering::Relaxed));
            }),
        );
        let running = c.stop.clone();
        // a file that can't be read leaves it running
        assert!(c.open("/nonexistent.pcap", "").is_err() && !running.load(Ordering::Relaxed));
        let f = std::env::temp_dir().join(format!("cp-open-{}.pcap", std::process::id()));
        std::fs::write(&f, [&0xa1b2_c3d4u32.to_ne_bytes()[..], &[0; 16], &1u32.to_ne_bytes()].concat()).unwrap();
        assert!(matches!(c.open(&f.to_string_lossy(), "").unwrap(), Act::Status(..)));
        assert!(rx.recv().unwrap(), "stopped, not left to run out");
        assert!(!c.stop.load(Ordering::Relaxed), "the file's own reading goes on");
        while c.running() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = std::fs::remove_file(&f);
    }
}
