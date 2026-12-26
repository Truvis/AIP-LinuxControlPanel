// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Diagnose and the pages under it: Diagnose (the layered checks), Speed test, Path,
//! Compare, LAN test, Live rates, TCP health and History. The Network section hands its draw,
//! keys, chips and forms to [`Diag`] whenever one of these tabs is shown. Every test runs on a
//! background thread; the ones that send data elsewhere (the speed test) start from a form that
//! says how much and to whom.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};
use ratatui::Frame;

use crate::app::{Act, Field, Loader, Shared};
use crate::sys::netdiag::{self as nd, Check, Entry, Hop, Link, Quick, St, TcpInfo};
use crate::sys::speedtest::{self as sp, LanResult, SpeedResult};
use crate::ui::*;
use crate::util::ellipsize;

/// The pages, in the order of their tabs (Network's SUBS from DIAG on).
pub const PAGES: [&str; 8] = ["Diagnose", "Speed test", "Path", "Compare", "LAN test", "Live rates", "TCP health", "History"];
const DIAGNOSE: usize = 0;
const SPEED: usize = 1;
const PATH: usize = 2;
const COMPARE: usize = 3;
const LAN: usize = 4;
const LIVE: usize = 5;
const TCP: usize = 6;
const HISTORY: usize = 7;

/// What the diagnose thread sends: each check as it finishes, then the end.
enum DiagMsg {
    One(Check),
    Done,
}

/// What the speed test thread sends.
enum SpeedMsg {
    Ev(sp::Event),
    Done(Box<SpeedResult>),
}

/// The Diagnose pages' state.
#[derive(Default)]
pub struct Diag {
    page: usize,
    /// The interface picked ("" = the default route's).
    iface: String,
    /// The name looked up and the host reached ("" = cloudflare.com).
    target: String,
    /// The interfaces, for the picker and the titles; read when first shown and on i.
    links: Vec<Link>,
    /// The interfaces, read in the background on the first visit (`ip` takes a tenth of a second)
    links_loader: Loader<Vec<Link>>,
    table: TableView,
    text: TextPane,
    // Diagnose
    checks: Vec<Check>,
    checks_for: String,
    diag_rx: Option<Receiver<DiagMsg>>,
    diag_started: Option<Instant>,
    // Speed test
    speed: Option<SpeedResult>,
    speed_rx: Option<Receiver<SpeedMsg>>,
    speed_cancel: Arc<AtomicBool>,
    phase: String,
    live_down: VecDeque<f64>,
    live_up: VecDeque<f64>,
    live_lat: VecDeque<f64>,
    speed_last: (String, String, String),
    /// Hide the address and location (screenshots, screen sharing).
    private: bool,
    // Path
    path: Option<Result<(String, Vec<Hop>), String>>,
    path_for: String,
    /// The interface it is traced out of, as the page names it, and its name: another one can be
    /// picked before the answer comes.
    path_from: (String, String),
    path_loader: Loader<Result<(String, Vec<Hop>), String>>,
    // Compare
    compare: Option<Vec<Quick>>,
    compare_loader: Loader<Vec<Quick>>,
    // LAN test
    lan: Option<Result<LanResult, String>>,
    lan_loader: Loader<Result<LanResult, String>>,
    lan_cancel: Arc<AtomicBool>,
    lan_last: (String, String, String, String, String, String),
    // Live rates: the last counters and per interface the last 60 rates (Mb/s, both ways)
    live_prev: Option<(Instant, BTreeMap<String, [u64; 6]>)>,
    live_hist: BTreeMap<String, VecDeque<f64>>,
    live_rows: Vec<(String, f64, f64, f64, u64, u64)>,
    // TCP health
    tcp: Vec<TcpInfo>,
    tcp_loader: Loader<Vec<TcpInfo>>,
    // History
    hist: Vec<Entry>,
    ticks: u32,
}

/// A sparkline of the values (newest last), `w` wide, scaled to the largest.
fn spark(v: &VecDeque<f64>, w: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = v.iter().cloned().fold(0.0, f64::max);
    let skip = v.len().saturating_sub(w);
    v.iter().skip(skip).map(|x| if max <= 0.0 { BARS[0] } else { BARS[((x / max) * 7.0).round().clamp(0.0, 7.0) as usize] }).collect()
}

/// A status's colour.
fn st_color(s: St) -> ratatui::style::Color {
    match s {
        St::Ok => GREEN,
        St::Warn => YELLOW,
        St::Fail => RED,
        St::Info => CYAN,
        St::Skip => MUTED,
    }
}

fn push(q: &mut VecDeque<f64>, x: f64, n: usize) {
    q.push_back(x);
    while q.len() > n {
        q.pop_front();
    }
}

impl Drop for Diag {
    /// The panel is closing: what the tests run is stopped, and waited for, a second at most. The
    /// threads that would do it end with the panel, and iperf3 waiting for a test would go on
    /// listening on the network without it.
    fn drop(&mut self) {
        self.lan_cancel.store(true, Ordering::Relaxed);
        self.speed_cancel.store(true, Ordering::Relaxed);
        let until = Instant::now() + std::time::Duration::from_secs(1);
        while (self.lan_loader.busy() || self.speed_rx.is_some()) && Instant::now() < until {
            let _ = self.lan_loader.poll();
            if self.speed_rx.as_ref().is_some_and(|rx| matches!(rx.try_recv(), Ok(SpeedMsg::Done(_)) | Err(std::sync::mpsc::TryRecvError::Disconnected))) {
                self.speed_rx = None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

impl Diag {
    /// The interface tests go out of: the one picked, else the default route's.
    fn iface(&self) -> String {
        if self.iface.is_empty() { nd::default_iface(&self.links).unwrap_or_default() } else { self.iface.clone() }
    }

    fn target(&self) -> String {
        if self.target.is_empty() { nd::DEFAULT_TARGET.into() } else { self.target.clone() }
    }

    /// "eth0 (Ethernet, 192.168.1.23)" for titles.
    fn iface_label(&self) -> String {
        let i = self.iface();
        if i.is_empty() && self.links_loader.busy() {
            return "… reading the interfaces".into();
        }
        if i.is_empty() {
            return "no interface with a default route (i: pick one)".into();
        }
        let auto = if self.iface.is_empty() { ", the default route's" } else { "" };
        match self.links.iter().find(|l| l.name == i) {
            Some(l) => format!("{i} ({}{}{auto})", l.kind, l.global4().or(l.global6()).map(|a| format!(", {}", a.ip)).unwrap_or_default()),
            None => format!("{i}{auto}"),
        }
    }

    /// Trace the path to the target out of the interface with `run`, in the background.
    fn trace(&mut self, run: impl FnOnce(&str, Option<&str>) -> Result<(String, Vec<Hop>), String> + Send + 'static) {
        let (t, i) = (self.target(), self.iface());
        self.path_for = t.clone();
        self.path_from = (self.iface_label(), i.clone());
        self.path = None;
        self.path_loader.start(move || run(&t, Some(i.as_str()).filter(|i| !i.is_empty())));
    }

    /// The path's title: where to, out of what, and what found it.
    fn path_title(&self) -> String {
        match &self.path {
            // tracepath takes no interface: its path is the routing table's
            Some(Ok((tool, _))) if tool == nd::TRACEPATH => format!("Path to {} as routed ({tool})", self.path_for),
            Some(Ok((tool, _))) => format!("Path to {} out of {} ({tool}): loss at one hop only is usually that router ignoring probes; loss that carries on to the end is real", self.path_for, self.path_from.0),
            _ => format!("Path to {} out of {} {}", self.path_for, self.path_from.0, spinner()),
        }
    }

    /// The finished path as a line of the history.
    fn path_entry(&self) -> Option<Entry> {
        let Some(Ok((tool, hops))) = &self.path else { return None };
        let worst = hops.iter().filter_map(|h| h.loss).fold(0.0, f64::max);
        let iface = if tool == nd::TRACEPATH { String::new() } else { self.path_from.1.clone() };
        Some(Entry { when: crate::util::now_epoch(), kind: "path".into(), iface, summary: format!("{} hops to {} ({tool}), worst loss {worst:.0}%", hops.len(), self.path_for), ..Default::default() })
    }

    /// Show page `p`: load what it needs.
    pub fn set_page(&mut self, p: usize) {
        self.page = p.min(PAGES.len() - 1);
        self.table = TableView::default();
        self.text = TextPane::default();
        if self.links.is_empty() && !self.links_loader.busy() {
            self.links_loader.start(nd::links);
        }
        match self.page {
            HISTORY => self.hist = nd::history(),
            TCP if !self.tcp_loader.busy() => self.tcp_loader.start(nd::tcp_info),
            LIVE => self.sample_live(),
            _ => {}
        }
        self.rebuild();
    }

    /// Whether something is being read or tested.
    pub fn busy(&self) -> bool {
        self.diag_rx.is_some() || self.speed_rx.is_some() || self.path_loader.busy() || self.compare_loader.busy() || self.lan_loader.busy() || self.tcp_loader.busy()
    }

    /// Pick up finished background work.
    pub fn poll(&mut self) {
        let mut changed = false;
        if let Some(rx) = &self.diag_rx {
            loop {
                match rx.try_recv() {
                    Ok(DiagMsg::One(c)) => {
                        self.checks.push(c);
                        changed = true;
                    }
                    Ok(DiagMsg::Done) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.diag_rx = None;
                        changed = true;
                        let _ = nd::record(&Entry { when: crate::util::now_epoch(), kind: "diagnose".into(), iface: self.checks_for.clone(), summary: nd::verdict(&self.checks), ..Default::default() });
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        if let Some(rx) = &self.speed_rx {
            loop {
                match rx.try_recv() {
                    Ok(SpeedMsg::Ev(sp::Event::Phase(p))) => self.phase = p,
                    Ok(SpeedMsg::Ev(sp::Event::Latency { ms, .. })) => push(&mut self.live_lat, ms, 60),
                    Ok(SpeedMsg::Ev(sp::Event::Rate { up, mbps })) => push(if up { &mut self.live_up } else { &mut self.live_down }, mbps, 60),
                    Ok(SpeedMsg::Done(r)) => {
                        let r = *r;
                        let _ = nd::record(&Entry { when: r.when, kind: "speed".into(), iface: r.iface.clone(), summary: r.record_line(), down: r.down_mbps, up: r.up_mbps, idle_ms: r.idle.as_ref().map(|l| l.median), loaded_ms: [&r.loaded_down, &r.loaded_up].iter().filter_map(|l| l.as_ref().map(|l| l.median)).reduce(f64::max) });
                        self.speed = Some(r);
                        self.speed_rx = None;
                        self.phase.clear();
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.speed_rx = None;
                        self.phase = "the test stopped unexpectedly".into();
                        break;
                    }
                    Err(_) => break,
                }
            }
            changed = true;
        }
        if let Some(p) = self.path_loader.poll() {
            self.path = Some(p);
            if let Some(e) = self.path_entry() {
                let _ = nd::record(&e);
            }
            changed = true;
        }
        if let Some(c) = self.compare_loader.poll() {
            self.compare = Some(c);
            changed = true;
        }
        if let Some(l) = self.lan_loader.poll() {
            if let Ok(r) = &l {
                let _ = nd::record(&Entry { when: r.when, kind: "lan".into(), iface: r.iface.clone(), summary: format!("{} {:.1} Mb/s received{}", r.host, r.received_mbps, r.retransmits.map(|x| format!(", {x} retransmits")).unwrap_or_default()), down: Some(r.received_mbps), ..Default::default() });
            }
            self.lan = Some(l);
            changed = true;
        }
        if let Some(t) = self.tcp_loader.poll() {
            self.tcp = t;
            changed = true;
        }
        if let Some(l) = self.links_loader.poll() {
            if self.links.is_empty() {
                self.links = l;
            }
            changed = true;
        }
        if changed {
            self.rebuild();
        }
    }

    /// Once a second: live rates; TCP health every 3 s; the spinner.
    pub fn tick(&mut self) {
        self.ticks += 1;
        match self.page {
            LIVE => {
                self.sample_live();
                self.rebuild();
            }
            TCP if self.ticks.is_multiple_of(3) && !self.tcp_loader.busy() => self.tcp_loader.start(nd::tcp_info),
            DIAGNOSE | SPEED if self.diag_rx.is_some() || self.speed_rx.is_some() => self.rebuild(),
            _ => {}
        }
    }

    /// Read the counters and work out the rates since the last reading.
    fn sample_live(&mut self) {
        let now = (Instant::now(), nd::counters());
        if let Some((t, prev)) = &self.live_prev {
            let secs = now.0.duration_since(*t).as_secs_f64().max(0.001);
            self.live_rows.clear();
            for (name, c) in &now.1 {
                let Some(p) = prev.get(name) else { continue };
                let d = |i: usize| c[i].saturating_sub(p[i]);
                let (rx, tx) = (d(0) as f64 * 8.0 / secs / 1e6, d(1) as f64 * 8.0 / secs / 1e6);
                let pps = (d(4) + d(5)) as f64 / secs;
                self.live_rows.push((name.clone(), rx, tx, pps, d(2), d(3)));
                push(self.live_hist.entry(name.clone()).or_default(), rx + tx, 60);
            }
        }
        self.live_prev = Some(now);
    }

    /// Rebuild the table or the text of the page shown.
    fn rebuild(&mut self) {
        match self.page {
            DIAGNOSE => {
                let mut rows: Vec<TRow> = self
                    .checks
                    .iter()
                    .enumerate()
                    .map(|(i, c)| TRow::new(i.to_string(), vec![c.st.mark().into(), c.layer.clone(), ellipsize(&c.result, 76), c.next.map(|n| format!("→ {}", n.label)).unwrap_or_default()]).color(0, st_color(c.st)).color(2, if c.st == St::Skip { MUTED } else { FG }).color(3, ACCENT).search(c.evidence.join(" ")))
                    .collect();
                if self.diag_rx.is_some() {
                    rows.push(TRow::new("running", vec![spinner().into(), "…".into(), format!("checking ({:.0} s)", self.diag_started.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0)), String::new()]).color(2, MUTED));
                }
                self.table.set_rows(rows);
            }
            PATH => {
                let rows = match &self.path {
                    Some(Ok((_, hops))) => hops
                        .iter()
                        .map(|h| {
                            let f = |x: Option<f64>| x.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into());
                            let loss = h.loss.map(|l| format!("{l:.0}%")).unwrap_or_else(|| "-".into());
                            // loss that carries on to the last hop is real; loss at one hop only is
                            // usually that router not answering probes
                            let c = match h.loss {
                                Some(l) if l >= 100.0 => MUTED,
                                Some(l) if l > 0.0 => YELLOW,
                                _ => FG,
                            };
                            TRow::new(h.n.to_string(), vec![h.n.to_string(), h.host.clone(), loss, h.sent.map(|s| s.to_string()).unwrap_or_else(|| "-".into()), f(h.avg_ms), f(h.best_ms), f(h.worst_ms), h.pmtu.map(|p| p.to_string()).unwrap_or_default()]).color(2, c)
                        })
                        .collect(),
                    _ => vec![],
                };
                self.table.set_rows(rows);
            }
            COMPARE => {
                let rows = self
                    .compare
                    .iter()
                    .flatten()
                    .map(|q| {
                        let c = if q.verdict == "works" { GREEN } else if q.verdict.starts_with("local") || q.verdict.contains("blocked") { YELLOW } else { RED };
                        let e = |x: &str| ellipsize(x, 24);
                        TRow::new(q.iface.clone(), vec![q.iface.clone(), q.kind.clone(), q.addr.clone(), e(&q.link), e(&q.gateway), e(&q.dns), e(&q.v4), e(&q.v6), e(&q.web), q.verdict.clone()]).color(9, c)
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            LIVE => {
                let rows = self
                    .live_rows
                    .iter()
                    .map(|(n, rx, tx, pps, e, d)| {
                        let h = self.live_hist.get(n).cloned().unwrap_or_default();
                        TRow::new(n.clone(), vec![n.clone(), format!("{rx:.2}"), format!("{tx:.2}"), format!("{pps:.0}"), e.to_string(), d.to_string(), spark(&h, 40)]).color(4, if *e > 0 { RED } else { FG }).color(5, if *d > 0 { YELLOW } else { FG }).color(6, CYAN)
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            TCP => {
                let rows = self
                    .tcp
                    .iter()
                    .map(|t| {
                        let rtt = t.rtt_ms.map(|r| format!("{r:.1}")).unwrap_or_else(|| "-".into());
                        TRow::new(format!("{}>{}", t.local, t.peer), vec![t.peer.clone(), t.local.clone(), rtt, t.rttvar_ms.map(|r| format!("{r:.1}")).unwrap_or_else(|| "-".into()), t.retrans.to_string(), t.cwnd.map(|c| c.to_string()).unwrap_or_else(|| "-".into()), t.cc.clone(), t.delivery.clone()])
                            .color(2, if t.rtt_ms.is_some_and(|r| r > 200.0) { YELLOW } else { FG })
                            .color(4, if t.retrans > 0 { YELLOW } else { FG })
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            HISTORY => {
                let f = |x: Option<f64>| x.map(|v| format!("{v:.1}")).unwrap_or_default();
                let rows = self.hist.iter().rev().enumerate().map(|(i, e)| TRow::new(i.to_string(), vec![crate::util::fmt_local(e.when as i64), e.kind.clone(), e.iface.clone(), f(e.down), f(e.up), f(e.idle_ms), f(e.loaded_ms), ellipsize(&e.summary, 110)])).collect();
                self.table.set_rows(rows);
            }
            SPEED => self.text.set(self.speed_lines()),
            LAN => self.text.set(self.lan_lines()),
            _ => {}
        }
    }

    /// The Speed test page.
    fn speed_lines(&self) -> Vec<Line<'static>> {
        let mut v = Vec::new();
        let running = self.speed_rx.is_some();
        let (_, server, size) = &self.speed_last;
        let size = sp::Size::parse(size).unwrap_or(sp::Size::Normal);
        v.push(kv("Interface", self.iface_label(), FG));
        v.push(kv("Server", if server.is_empty() { "speed.cloudflare.com (s: change)".into() } else { server.clone() }, FG));
        v.push(kv("Data", size.note(), MUTED));
        v.push(Line::from(""));
        if running {
            v.push(kv("Now", format!("{} {}", spinner(), self.phase), YELLOW));
        }
        let show_live = running || self.speed.is_none();
        if show_live && !self.live_down.is_empty() {
            v.push(kv("Download", format!("{}  {:.1} Mb/s", spark(&self.live_down, 40), self.live_down.back().copied().unwrap_or(0.0)), CYAN));
        }
        if show_live && !self.live_up.is_empty() {
            v.push(kv("Upload", format!("{}  {:.1} Mb/s", spark(&self.live_up, 40), self.live_up.back().copied().unwrap_or(0.0)), CYAN));
        }
        if show_live && !self.live_lat.is_empty() {
            v.push(kv("Latency", format!("{}  {:.0} ms", spark(&self.live_lat, 40), self.live_lat.back().copied().unwrap_or(0.0)), CYAN));
        }
        if let Some(r) = &self.speed {
            let f = |x: Option<f64>| x.map(|m| format!("{m:.1} Mb/s")).unwrap_or_else(|| "-".into());
            v.push(kv("Download", f(r.down_mbps), GREEN));
            v.push(kv("Upload", f(r.up_mbps), GREEN));
            if let Some(i) = &r.idle {
                v.push(kv("Latency", format!("{:.1} ms at rest (min {:.1}, max {:.1}, jitter {:.1}, {} samples)", i.median, i.min, i.max, i.jitter, i.n), FG));
            }
            for (k, l) in [("Loaded ↓", &r.loaded_down), ("Loaded ↑", &r.loaded_up)] {
                if let Some(l) = l {
                    v.push(kv(k, format!("{:.0} ms while {} ({:.0} round trips a minute)", l.median, if k.ends_with('↓') { "downloading" } else { "uploading" }, l.rpm()), FG));
                }
            }
            if let Some(b) = r.bloat() {
                let (c, w) = if b > 100.0 { (RED, "a lot: calls and games stutter while anything downloads") } else if b > 30.0 { (YELLOW, "noticeable under load") } else { (GREEN, "little") };
                v.push(kv("Bufferbloat", format!("+{b:.0} ms under load: {w}"), c));
            }
            v.push(kv("Loss", r.loss.map(|l| format!("{l:.1}% of 20 pings")).unwrap_or_else(|| "not measured".into()), if r.loss.is_some_and(|l| l > 0.0) { YELLOW } else { FG }));
            v.push(kv("Moved", format!("{} down, {} up, {} connections at once", crate::util::fmt_bytes(r.bytes_down), crate::util::fmt_bytes(r.bytes_up), r.streams), MUTED));
            if !r.colo.is_empty() {
                let who = if self.private { "hidden (p shows)".to_string() } else { format!("{}{}{}, seen as {}", r.colo, if r.city.is_empty() { String::new() } else { format!(" near {}", r.city) }, if r.asn.is_empty() { String::new() } else { format!(", AS{}", r.asn) }, if r.client_ip.is_empty() { "?".into() } else { r.client_ip.clone() }) };
                v.push(kv("Cloudflare", who, MUTED));
            }
            for n in &r.notes {
                v.push(kv("Note", n.clone(), YELLOW));
            }
        } else if !running {
            v.push(Line::from(Span::styled("r runs the test: latency at rest, download and upload over several connections, latency while each runs (bufferbloat), loss.", fg(MUTED))));
            v.push(Line::from(Span::styled("It sends data to the server named above; nothing runs until you start it.", fg(MUTED))));
        }
        v
    }

    /// The LAN test page.
    fn lan_lines(&self) -> Vec<Line<'static>> {
        let mut v = vec![kv("Interface", self.iface_label(), FG)];
        let addrs: Vec<String> = self.links.iter().filter(|l| l.offered() && l.up()).filter_map(|l| l.global4().map(|a| format!("{} ({})", a.ip, l.name))).collect();
        v.push(kv("This machine", if addrs.is_empty() { "no IPv4 address".into() } else { addrs.join(", ") }, MUTED));
        v.push(Line::from(""));
        if self.lan_loader.busy() {
            let (mode, host, port, ..) = &self.lan_last;
            v.push(kv("Now", if mode == "server" { format!("{} waiting for one test on port {port}: on the other machine run  iperf3 -c THIS-ADDRESS -p {port}  (x stops)", spinner()) } else { format!("{} testing with {host}:{port}", spinner()) }, YELLOW));
        }
        match &self.lan {
            Some(Ok(r)) => {
                v.push(kv("With", r.host.clone(), FG));
                v.push(kv("Sent", format!("{:.1} Mb/s", r.sent_mbps), GREEN));
                v.push(kv("Received", format!("{:.1} Mb/s", r.received_mbps), GREEN));
                v.push(kv("Direction", if r.reverse { "the other machine sent".into() } else { "this machine sent".to_string() }, FG));
                if let Some(x) = r.retransmits {
                    v.push(kv("Retransmits", format!("{x}{}", if x > 0 { " (TCP resent lost segments: loss or a full queue on the way)" } else { "" }), if x > 0 { YELLOW } else { FG }));
                }
                v.push(kv("Test", format!("{:.0} s, {} connections", r.secs, r.streams), MUTED));
                for n in &r.notes {
                    v.push(kv("Note", n.clone(), YELLOW));
                }
            }
            Some(Err(e)) => v.push(kv("Error", e.clone(), RED)),
            None if !self.lan_loader.busy() => {
                v.push(Line::from(Span::styled("r runs iperf3 to another machine (it runs  iperf3 -s ), or waits for one test from another machine.", fg(MUTED))));
                v.push(Line::from(Span::styled("It tells the local network apart from the internet: a slow LAN test means the problem is inside.", fg(MUTED))));
            }
            None => {}
        }
        v
    }

    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let iface = self.iface_label();
        match self.page {
            DIAGNOSE => {
                if self.checks.is_empty() && self.diag_rx.is_none() {
                    placeholder(f, area, "Diagnose", &format!("r checks {iface} layer by layer, from the link to the internet, and stops nowhere: the first failure is the verdict.  i: interface  t: what to look up ({})", self.target()), MUTED);
                    return;
                }
                let v = nd::verdict(&self.checks);
                let title = format!("Diagnose {} · {}{}", self.checks_for, if self.diag_rx.is_some() { "running".into() } else { v }, "  (Enter: evidence · g: go to the fix)");
                self.table.render(f, area, &title, &["", "LAYER", "RESULT", "NEXT"], &[Constraint::Length(2), Constraint::Length(16), Constraint::Min(30), Constraint::Length(26)], true);
            }
            PATH => match &self.path {
                None if !self.path_loader.busy() => placeholder(f, area, "Path", &format!("r traces the path to a host out of {iface}: loss and latency per hop (mtr), or the hops and path MTU (tracepath)"), MUTED),
                Some(Err(e)) if !self.path_loader.busy() => placeholder(f, area, "Path", e, RED),
                _ => {
                    let title = self.path_title();
                    self.table.render(f, area, &title, &["HOP", "HOST", "LOSS", "SENT", "AVG MS", "BEST", "WORST", "PMTU"], &[Constraint::Length(4), Constraint::Min(20), Constraint::Length(6), Constraint::Length(5), Constraint::Length(8), Constraint::Length(7), Constraint::Length(7), Constraint::Length(6)], true);
                }
            },
            COMPARE => {
                if self.compare.is_none() && !self.compare_loader.busy() {
                    placeholder(f, area, "Compare", "r runs the quick checks on every interface that is up and has an address, side by side (Wi-Fi against Ethernet against a VPN)", MUTED);
                    return;
                }
                let title = if self.compare_loader.busy() { format!("Compare {}", spinner()) } else { "Compare: the quick checks on every interface (Enter: pick it for the other pages)".into() };
                self.table.render(f, area, &title, &["IFACE", "KIND", "ADDRESS", "LINK", "GATEWAY", "DNS", "IPV4", "IPV6", "WEB", "VERDICT"], &[Constraint::Length(12), Constraint::Length(10), Constraint::Length(16), Constraint::Length(20), Constraint::Length(20), Constraint::Length(16), Constraint::Length(12), Constraint::Length(12), Constraint::Length(14), Constraint::Min(14)], true);
            }
            LIVE => self.table.render(f, area, "Live rates: every interface, each second (errors and drops since the last second)", &["IFACE", "↓ Mb/s", "↑ Mb/s", "PKT/S", "ERRORS", "DROPS", "LAST 60 S"], &[Constraint::Length(14), Constraint::Length(9), Constraint::Length(9), Constraint::Length(8), Constraint::Length(7), Constraint::Length(6), Constraint::Min(20)], true),
            TCP => {
                let title = format!("TCP health: established connections, kernel's view (ss -ti){}", if self.tcp_loader.busy() && self.tcp.is_empty() { format!(" {}", spinner()) } else { String::new() });
                self.table.render(f, area, &title, &["PEER", "LOCAL", "RTT MS", "RTTVAR", "RETRANS", "CWND", "CC", "DELIVERY"], &[Constraint::Min(22), Constraint::Length(22), Constraint::Length(8), Constraint::Length(7), Constraint::Length(8), Constraint::Length(6), Constraint::Length(6), Constraint::Length(12)], true);
            }
            HISTORY => {
                if self.hist.is_empty() {
                    placeholder(f, area, "History", "no runs yet: Diagnose, Speed test, Path and LAN test add one each time they finish", MUTED);
                    return;
                }
                self.table.render(f, area, &format!("History: {} runs, newest first (kept in {})", self.hist.len(), nd::history_path().map(|p| p.display().to_string()).unwrap_or_default()), &["WHEN", "KIND", "IFACE", "DOWN", "UP", "IDLE MS", "LOADED MS", "SUMMARY"], &[Constraint::Length(17), Constraint::Length(9), Constraint::Length(10), Constraint::Length(8), Constraint::Length(8), Constraint::Length(8), Constraint::Length(9), Constraint::Min(20)], true);
            }
            SPEED => self.text.render(f, area, "Speed test", true),
            LAN => self.text.render(f, area, "LAN test (iperf3)", true),
            _ => {}
        }
    }

    /// The interface picker form.
    fn pick_form(&self) -> Act {
        let mut opts: Vec<String> = vec!["auto: the default route's".into()];
        opts.extend(self.links.iter().filter(|l| l.offered()).map(Link::label));
        let cur = if self.iface.is_empty() { opts[0].clone() } else { opts.iter().find(|o| o.split_whitespace().next() == Some(self.iface.as_str())).cloned().unwrap_or_else(|| opts[0].clone()) };
        let refs: Vec<&str> = opts.iter().map(String::as_str).collect();
        Act::Form { title: " Interface to test ".into(), tag: "nd-iface", fields: vec![Field::choice("Interface", &cur, &refs, "tests go out of this interface; auto follows the default route")] }
    }

    /// The form that starts a speed test: it says what is sent where.
    fn speed_form(&self) -> Act {
        let (_, server, size) = &self.speed_last;
        Act::Form {
            title: " Speed test ".into(),
            tag: "nd-speed",
            fields: vec![
                Field::new("Server", if server.is_empty() { "cloudflare".to_string() } else { server.clone() }, "cloudflare (speed.cloudflare.com, the nearest Cloudflare location), or your own LibreSpeed server's URL"),
                Field::choice("Data", if size.is_empty() { "normal" } else { size }, &["small", "normal", "large"], "small: up to 25 MB down, 10 up · normal: 50 and 20 · large: 100 and 25 (on a metered connection, small)"),
                Field::choice("Connections", "4", &["1", "2", "4", "8"], "several connections at once fill a fast link that one can't (RFC 6349)"),
            ],
        }
    }

    pub fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        let _ = sh;
        match (self.page, k.code) {
            (_, KeyCode::Char('i')) if self.page != HISTORY => {
                self.links = nd::links();
                self.pick_form()
            }
            (DIAGNOSE | PATH, KeyCode::Char('t')) => Act::Input { title: "What to test", prompt: "Name to look up and host to reach (empty: cloudflare.com): ".into(), initial: self.target.clone(), tag: "nd-target" },
            (DIAGNOSE, KeyCode::Char('r')) => self.run_diagnose(),
            (DIAGNOSE, KeyCode::Enter) if self.checks.is_empty() && self.diag_rx.is_none() => self.run_diagnose(),
            (DIAGNOSE, KeyCode::Enter) => {
                let Some(c) = self.table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| self.checks.get(i)) else { return Act::None };
                let mut lines = vec![kv("Result", c.result.clone(), st_color(c.st))];
                if !c.why.is_empty() {
                    lines.push(kv("Why", c.why.clone(), FG));
                }
                if let Some(n) = c.next {
                    lines.push(kv("Next", format!("{} (g from the list)", n.label), ACCENT));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled("Evidence", fg(MUTED))));
                lines.extend(c.evidence.iter().map(|e| Line::from(Span::styled(format!("  {e}"), fg(FG)))));
                Act::Detail(format!("{}: {}", c.layer, c.st.mark()), lines)
            }
            (DIAGNOSE, KeyCode::Char('g')) => match self.table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| self.checks.get(i)).and_then(|c| c.next) {
                Some(n) => Act::Open(n.section, n.tab),
                None => Act::info("nothing to go to for this row"),
            },
            (SPEED, KeyCode::Char('r') | KeyCode::Enter) if self.speed_rx.is_none() => self.speed_form(),
            (SPEED, KeyCode::Char('s')) if self.speed_rx.is_none() => self.speed_form(),
            (SPEED, KeyCode::Char('x')) if self.speed_rx.is_some() => {
                self.speed_cancel.store(true, Ordering::Relaxed);
                self.phase = "stopping…".into();
                Act::work("stopping the speed test")
            }
            (SPEED, KeyCode::Char('x')) => Act::info("no speed test is running"),
            (SPEED, KeyCode::Char('p')) => {
                self.private = !self.private;
                self.rebuild();
                Act::None
            }
            (PATH, KeyCode::Char('r') | KeyCode::Enter) if !self.path_loader.busy() => {
                self.trace(|t, i| nd::path(t, i, 10));
                self.rebuild();
                Act::work("tracing the path (about 20 seconds with mtr)")
            }
            (COMPARE, KeyCode::Char('r')) if !self.compare_loader.busy() => {
                let t = self.target();
                self.compare_loader.start(move || nd::compare(&t));
                Act::work("checking every interface")
            }
            (COMPARE, KeyCode::Enter) => match self.table.selected().map(|r| r.key.clone()) {
                Some(n) => {
                    self.iface = n.clone();
                    Act::info(format!("{n} picked: the other pages test it now"))
                }
                None if !self.compare_loader.busy() => {
                    let t = self.target();
                    self.compare_loader.start(move || nd::compare(&t));
                    Act::work("checking every interface")
                }
                None => Act::None,
            },
            (LAN, KeyCode::Char('r') | KeyCode::Enter) if !self.lan_loader.busy() => {
                let (mode, host, port, secs, streams, dir) = &self.lan_last;
                Act::Form {
                    title: " LAN test (iperf3) ".into(),
                    tag: "nd-lan",
                    fields: vec![
                        Field::choice("Mode", if mode.is_empty() { "client" } else { mode }, &["client", "server"], "client: test with another machine running  iperf3 -s ; server: wait here for one test from another machine"),
                        Field::new("Other machine", host.clone(), "its name or address (client only)"),
                        Field::new("Port", if port.is_empty() { "5201".to_string() } else { port.clone() }, "iperf3's port; a server here needs it open in the firewall"),
                        Field::new("Seconds", if secs.is_empty() { "10".to_string() } else { secs.clone() }, "how long the client sends (1 to 60)"),
                        Field::choice("Connections", if streams.is_empty() { "4" } else { streams }, &["1", "2", "4", "8"], "parallel TCP connections"),
                        Field::choice("Direction", if dir.is_empty() { "this machine sends" } else { dir }, &["this machine sends", "the other machine sends"], "the other way round is iperf3's -R"),
                    ],
                }
            }
            (LAN, KeyCode::Char('x')) if self.lan_loader.busy() => {
                self.lan_cancel.store(true, Ordering::Relaxed);
                Act::work("stopping the LAN test")
            }
            (LAN, KeyCode::Char('x')) => Act::info("no LAN test is running"),
            (TCP, KeyCode::Char('r')) => {
                if !self.tcp_loader.busy() {
                    self.tcp_loader.start(nd::tcp_info);
                }
                Act::work("reading again")
            }
            (HISTORY, KeyCode::Enter) => {
                let Some(e) = self.table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| self.hist.iter().rev().nth(i)) else { return Act::None };
                let lines = vec![kv("When", crate::util::fmt_local(e.when as i64), FG), kv("Kind", e.kind.clone(), FG), kv("Interface", e.iface.clone(), FG), kv("Result", e.summary.clone(), FG)];
                Act::Detail("A past run".into(), lines)
            }
            (SPEED | LAN, _) => {
                self.text.nav(k.code);
                Act::None
            }
            // ↑ ↓ PgUp PgDn Home End move through the table
            _ => {
                self.table.nav(k.code);
                Act::None
            }
        }
    }

    /// Start the layered checks.
    fn run_diagnose(&mut self) -> Act {
        if self.diag_rx.is_some() {
            return Act::info("the checks are running");
        }
        self.links = nd::links();
        let i = self.iface();
        if i.is_empty() {
            return Act::warn("no interface has a default route: pick one with i");
        }
        self.checks.clear();
        self.checks_for = i.clone();
        let (tx, rx) = channel();
        let o = nd::Opts { iface: i, target: self.target() };
        std::thread::spawn(move || {
            let tx2 = tx.clone();
            nd::diagnose(&o, &mut |c| {
                let _ = tx2.send(DiagMsg::One(c.clone()));
            });
            let _ = tx.send(DiagMsg::Done);
        });
        self.diag_rx = Some(rx);
        self.diag_started = Some(Instant::now());
        self.rebuild();
        Act::work("running the checks")
    }

    pub fn input(&mut self, tag: &str, value: String) -> Act {
        if tag == "nd-target" {
            if !value.is_empty() && !crate::sys::diag::valid_host(&value) {
                return Act::warn("a host name or address, nothing else");
            }
            self.target = value;
            return Act::info(format!("checks look up and reach {}", self.target()));
        }
        Act::None
    }

    pub fn form(&mut self, tag: &str, v: Vec<String>) -> Result<Act, String> {
        let get = |i: usize| v.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
        match tag {
            "nd-iface" => {
                let pick = get(0);
                self.iface = if pick.starts_with("auto") { String::new() } else { pick.split_whitespace().next().unwrap_or("").to_string() };
                if !self.iface.is_empty() && !nd::valid_iface(&self.iface) {
                    self.iface.clear();
                    return Err("not an interface".into());
                }
                self.rebuild();
                Ok(Act::info(format!("tests go out of {}", self.iface_label())))
            }
            "nd-speed" => {
                let server = sp::Server::parse(&get(0))?;
                let size = sp::Size::parse(&get(1)).ok_or("small, normal or large")?;
                let streams: u32 = get(2).parse().map_err(|_| "1, 2, 4 or 8 connections")?;
                self.speed_last = (String::new(), if server == sp::Server::Cloudflare { String::new() } else { server.label() }, size.word().into());
                self.speed_cancel = Arc::new(AtomicBool::new(false));
                let o = sp::Opts { iface: if self.iface.is_empty() { None } else { Some(self.iface.clone()) }, server, size, streams: streams.clamp(1, 8), cancel: self.speed_cancel.clone() };
                let (tx, rx) = channel();
                let (etx, erx) = channel::<sp::Event>();
                // forward the events into the page's own channel, then the result
                let tx2 = tx.clone();
                std::thread::spawn(move || {
                    for e in erx {
                        if tx2.send(SpeedMsg::Ev(e)).is_err() {
                            break;
                        }
                    }
                });
                std::thread::spawn(move || {
                    let r = sp::run(&o, Some(etx));
                    let _ = tx.send(SpeedMsg::Done(Box::new(r)));
                });
                self.speed_rx = Some(rx);
                self.speed = None;
                self.live_down.clear();
                self.live_up.clear();
                self.live_lat.clear();
                self.phase = "starting".into();
                self.rebuild();
                Ok(Act::None)
            }
            "nd-lan" => {
                let (mode, host, port, secs, streams, dir) = (get(0), get(1), get(2), get(3), get(4), get(5));
                let server = mode == "server";
                if !server && !sp::valid_host(&host) {
                    return Err("name the other machine (a host name or address)".into());
                }
                let p: u16 = port.parse().ok().filter(|p| *p > 0).ok_or("a port from 1 to 65535")?;
                let s: u32 = secs.parse().ok().filter(|s| (1..=60).contains(s)).ok_or("1 to 60 seconds")?;
                let n: u32 = streams.parse().unwrap_or(4);
                self.lan_last = (mode.clone(), host.clone(), port.clone(), secs.clone(), streams.clone(), dir.clone());
                self.lan_cancel = Arc::new(AtomicBool::new(false));
                let o = sp::LanOpts { host: if server { String::new() } else { host }, port: p, iface: if self.iface.is_empty() { None } else { Some(self.iface.clone()) }, secs: s, streams: n.clamp(1, 8), reverse: dir.starts_with("the other"), cancel: self.lan_cancel.clone() };
                self.lan = None;
                self.lan_loader.start(move || sp::lan(&o));
                self.rebuild();
                Ok(Act::None)
            }
            _ => Ok(Act::None),
        }
    }

    pub fn chips(&self) -> Vec<Chip> {
        let pick = Chip::button(format!("⇄ Interface: {} (i)", if self.iface.is_empty() { format!("auto ({})", self.iface()) } else { self.iface.clone() }), KeyCode::Char('i'));
        match self.page {
            DIAGNOSE => vec![pick, Chip::button(if self.diag_rx.is_some() { "… Running".to_string() } else { "▶ Run checks (r)".into() }, KeyCode::Char('r')), Chip::button(format!("⌕ Target: {} (t)", self.target()), KeyCode::Char('t')), Chip::button("→ Go to fix (g)", KeyCode::Char('g'))],
            SPEED if self.speed_rx.is_some() => vec![pick, Chip::button("■ Stop (x)", KeyCode::Char('x')), Chip::new("Hide address (p)", KeyCode::Char('p'), self.private)],
            SPEED => vec![pick, Chip::button("▶ Run speed test… (r)", KeyCode::Char('r')), Chip::new("Hide address (p)", KeyCode::Char('p'), self.private)],
            PATH => vec![pick, Chip::button("▶ Trace (r)", KeyCode::Char('r')), Chip::button(format!("⌕ Target: {} (t)", self.target()), KeyCode::Char('t'))],
            COMPARE => vec![Chip::button("▶ Compare all (r)", KeyCode::Char('r'))],
            LAN if self.lan_loader.busy() => vec![pick, Chip::button("■ Stop (x)", KeyCode::Char('x'))],
            LAN => vec![pick, Chip::button("▶ LAN test… (r)", KeyCode::Char('r'))],
            TCP => vec![Chip::button("↻ Read again (r)", KeyCode::Char('r'))],
            _ => vec![],
        }
    }

    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.page {
            DIAGNOSE => vec![("r", "run the checks"), ("i", "interface"), ("t", "target"), ("Enter", "evidence"), ("g", "go to the fix")],
            SPEED => vec![("r", "run (a form first)"), ("x", "stop"), ("i", "interface"), ("p", "hide address")],
            PATH => vec![("r", "trace"), ("t", "target"), ("i", "interface")],
            COMPARE => vec![("r", "compare all"), ("Enter", "pick that interface")],
            LAN => vec![("r", "run (a form first)"), ("x", "stop"), ("i", "interface")],
            TCP => vec![("r", "read again")],
            HISTORY => vec![("Enter", "details")],
            _ => vec![],
        }
    }

    pub fn note(&self, root: bool) -> String {
        match self.page {
            DIAGNOSE | SPEED | PATH | LAN if !root => "as a user: binding to an interface needs Linux 5.7 or later, ping needs ping_group_range".into(),
            TCP if !root => "other users' connections need root".into(),
            SPEED => "sends test data to the server you choose; never runs by itself".into(),
            _ => String::new(),
        }
    }

    pub fn table(&mut self) -> Option<&mut TableView> {
        if matches!(self.page, SPEED | LAN) { None } else { Some(&mut self.table) }
    }

    /// The page's text, for Copy, where it isn't a table.
    pub fn page_text(&self) -> Option<String> {
        if !matches!(self.page, SPEED | LAN) {
            return None;
        }
        let lines = if self.page == SPEED { self.speed_lines() } else { self.lan_lines() };
        Some(lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>()).collect::<Vec<_>>().join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// x with no test running says so.
    #[test]
    fn stopping_nothing_says_so() {
        let sh = Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
        for page in [SPEED, LAN] {
            let mut v = Diag::default();
            v.page = page;
            assert!(matches!(v.key(KeyEvent::from(KeyCode::Char('x')), &sh), Act::Status(..)));
        }
    }

    #[test]
    fn sparkline_scales_to_the_largest() {
        let v: VecDeque<f64> = [0.0, 5.0, 10.0].into_iter().collect();
        assert_eq!(spark(&v, 10), "▁▅█");
        let z: VecDeque<f64> = [0.0, 0.0].into_iter().collect();
        assert_eq!(spark(&z, 10), "▁▁");
        let long: VecDeque<f64> = (0..100).map(f64::from).collect();
        assert_eq!(spark(&long, 40).chars().count(), 40);
    }

    /// Quitting stops what is running and waits for it: an iperf3 server outlived the panel,
    /// listening until somebody ran a test.
    #[test]
    fn leaving_stops_the_tests_first() {
        let mut d = Diag::default();
        let stopped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let job = |cancel: &Arc<AtomicBool>| {
            let (cancel, stopped) = (cancel.clone(), stopped.clone());
            move || {
                while !cancel.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                // killing and reaping it takes a moment
                std::thread::sleep(std::time::Duration::from_millis(150));
                stopped.fetch_add(1, Ordering::Relaxed);
            }
        };
        let (lan, speed) = (job(&d.lan_cancel), job(&d.speed_cancel));
        d.lan_loader.start(move || {
            lan();
            Err("cancelled".into())
        });
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            speed();
            let _ = tx.send(SpeedMsg::Done(Box::default()));
        });
        d.speed_rx = Some(rx);
        drop(d);
        assert_eq!(stopped.load(Ordering::Relaxed), 2);
    }

    /// The path keeps the interface it was traced out of, whichever is picked meanwhile; tracepath
    /// can't be given one, so its path isn't said to leave by any.
    #[test]
    fn a_path_names_the_interface_it_was_traced_out_of() {
        let hop = Hop { n: 1, host: "192.0.2.1".into(), ..Default::default() };
        let mut d = Diag::default();
        for (tool, title, iface) in [("mtr", "Path to cloudflare.com out of eth0 (mtr)", "eth0"), (nd::TRACEPATH, "Path to cloudflare.com as routed (tracepath", "")] {
            d.iface = "eth0".into();
            let h = hop.clone();
            d.trace(move |target, i| {
                assert_eq!((target, i), ("cloudflare.com", Some("eth0")));
                Ok((tool.to_string(), vec![h]))
            });
            d.iface = "br7".into();
            assert!(d.path_title().starts_with("Path to cloudflare.com out of eth0 "), "{}", d.path_title());
            while d.path.is_none() {
                std::thread::sleep(std::time::Duration::from_millis(5));
                d.path = d.path_loader.poll();
            }
            assert!(d.path_title().starts_with(title), "{}", d.path_title());
            assert_eq!(d.path_entry().map(|e| (e.kind, e.iface)), Some(("path".to_string(), iface.to_string())));
        }
    }

    /// The rates are megabits, and the headers say so: "MB/S" read as megabytes.
    #[test]
    fn live_rates_are_labelled_in_megabits() {
        let mut d = Diag::default();
        d.page = LIVE;
        d.live_rows = vec![("eth0".into(), 84.0, 1.0, 10.0, 0, 0)];
        d.rebuild();
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 8)).unwrap();
        t.draw(|f| d.draw(f, f.area())).unwrap();
        let text: String = t.backend().buffer().content.iter().map(|c| c.symbol()).collect();
        assert!(text.contains("↓ Mb/s") && text.contains("↑ Mb/s") && !text.contains("MB/S"), "{text}");
    }

    #[test]
    fn interfaces_load_in_the_background() {
        let mut d = Diag::default();
        d.set_page(DIAGNOSE);
        // the page is there at once, saying it is reading; the list arrives on a poll
        assert!(d.links_loader.busy() || !d.links.is_empty());
        let t = Instant::now();
        while d.links_loader.busy() && t.elapsed() < std::time::Duration::from_secs(20) {
            d.poll();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!d.links_loader.busy());
    }

    #[test]
    fn pages_draw_and_take_keys_without_data() {
        let mut d = Diag::default();
        for p in 0..PAGES.len() {
            d.page = p;
            d.rebuild();
            let _ = d.chips();
            let _ = d.hints();
            let _ = d.note(false);
            let _ = d.page_text();
        }
        // the interface form maps a label back to its name
        d.links = vec![Link { name: "eth0".into(), kind: "Ethernet".into(), state: "UP".into(), ..Default::default() }];
        let a = d.form("nd-iface", vec!["eth0  Ethernet  no address".into()]).unwrap();
        assert!(matches!(a, Act::Status(..)));
        assert_eq!(d.iface, "eth0");
        assert!(d.form("nd-iface", vec!["auto: the default route's".into()]).is_ok());
        assert!(d.iface.is_empty());
        assert!(d.form("nd-speed", vec!["ftp://x".into(), "normal".into(), "4".into()]).is_err());
        assert!(d.form("nd-lan", vec!["client".into(), "".into(), "5201".into(), "10".into(), "4".into(), "this machine sends".into()]).is_err());
        assert!(d.form("nd-lan", vec!["client".into(), "host".into(), "0".into(), "10".into(), "4".into(), "this machine sends".into()]).is_err());
        assert!(matches!(d.input("nd-target", "bad host;rm".into()), Act::Status(..)));
        assert!(d.target.is_empty());
    }
}
