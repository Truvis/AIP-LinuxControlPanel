// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Diagnose › Speed test and LAN test.
//!
//! The speed test runs curl, out of the chosen interface, against Cloudflare's speed endpoints
//! (`/__down?bytes=N`, `/__up`, the ones Cloudflare's own speed test library uses) or a
//! LibreSpeed server of your own. It measures, in order:
//! - latency at rest: requests on one kept-alive connection, time to first byte less the time
//!   the server reports spending (Server-Timing), the baseline RFC 6349 §3.2 asks for first;
//! - download and upload over several connections at once (one connection is capped by its
//!   window: throughput = window × 8 / RTT, RFC 6349 §3.3.1), sized from a first transfer so
//!   each direction runs for some seconds, within a data budget;
//! - latency while each direction is loaded: how much the queues add (bufferbloat), shown also
//!   as round trips per minute, the responsiveness measure of the IETF draft
//!   draft-ietf-ippm-responsiveness;
//! - packet loss, with ping, where ping is allowed.
//!
//! The LAN test runs iperf3 between this machine and another (client), or waits for one test
//! from another machine (server, `iperf3 -s -1`).

use serde::{Deserialize, Serialize};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use crate::util::{bin_path, sanitize, which};

/// Where the test runs against.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Server {
    /// speed.cloudflare.com (anycast: the nearest Cloudflare location answers).
    Cloudflare,
    /// A LibreSpeed server: its base URL (https://speed.example.org, the folder that holds
    /// backend/).
    LibreSpeed(String),
}

impl Server {
    /// From a word: "cloudflare", or a LibreSpeed server's https:// or http:// URL.
    pub fn parse(s: &str) -> Result<Server, String> {
        let s = s.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("cloudflare") {
            return Ok(Server::Cloudflare);
        }
        let ok = (s.starts_with("https://") || s.starts_with("http://")) && s.len() < 300 && s.chars().all(|c| c.is_ascii_graphic()) && !s.contains(['"', '\'', '\\', '`', '{', '}', '|', '<', '>', ' ']);
        if !ok {
            return Err("give `cloudflare` or a LibreSpeed server's URL (https://speed.example.org)".into());
        }
        Ok(Server::LibreSpeed(s.trim_end_matches('/').to_string()))
    }

    pub fn label(&self) -> String {
        match self {
            Server::Cloudflare => "speed.cloudflare.com".into(),
            Server::LibreSpeed(u) => sanitize(u),
        }
    }

    fn down(&self, bytes: u64) -> String {
        match self {
            Server::Cloudflare => format!("https://speed.cloudflare.com/__down?bytes={bytes}"),
            // garbage.php sends ckSize chunks of 1 MiB; it takes 4 to 1024 (LibreSpeed's doc.md)
            Server::LibreSpeed(u) => format!("{u}/backend/garbage.php?ckSize={}", bytes.div_ceil(1 << 20).clamp(4, 1024)),
        }
    }

    fn up(&self) -> String {
        match self {
            Server::Cloudflare => "https://speed.cloudflare.com/__up".into(),
            Server::LibreSpeed(u) => format!("{u}/backend/empty.php"),
        }
    }

    fn ping(&self) -> String {
        match self {
            Server::Cloudflare => "https://speed.cloudflare.com/__down?bytes=0".into(),
            Server::LibreSpeed(u) => format!("{u}/backend/empty.php"),
        }
    }
}

/// How much data the test may use: blip's three budgets (download and upload in MB).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Size {
    Small,
    Normal,
    Large,
}

impl Size {
    pub fn parse(s: &str) -> Option<Size> {
        match s {
            "small" => Some(Size::Small),
            "normal" | "default" | "" => Some(Size::Normal),
            "large" => Some(Size::Large),
            _ => None,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Size::Small => "small",
            Size::Normal => "normal",
            Size::Large => "large",
        }
    }

    /// The most the download and the upload may move, in bytes.
    pub fn budget(self) -> (u64, u64) {
        let mb = 1_000_000;
        match self {
            Size::Small => (25 * mb, 10 * mb),
            Size::Normal => (50 * mb, 20 * mb),
            Size::Large => (100 * mb, 25 * mb),
        }
    }

    /// The data the test uses at most, in words.
    pub fn note(self) -> String {
        let (d, u) = self.budget();
        format!("up to {} MB down and {} MB up", d / 1_000_000, u / 1_000_000)
    }
}

/// What the test runs with.
#[derive(Clone, Debug)]
pub struct Opts {
    /// The interface to send out of; None: as routed.
    pub iface: Option<String>,
    pub server: Server,
    pub size: Size,
    /// Parallel connections for the transfers.
    pub streams: u32,
    /// Set to stop the test.
    pub cancel: Arc<AtomicBool>,
}

/// Progress, for a live display.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// What the test is doing now.
    Phase(String),
    /// A latency sample in ms; `loaded` when a transfer was running.
    Latency { ms: f64, loaded: bool },
    /// The interface's rate in Mb/s over the last half second.
    Rate { up: bool, mbps: f64 },
}

/// Latency figures in ms.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Lat {
    pub n: usize,
    pub min: f64,
    pub median: f64,
    pub max: f64,
    /// The mean difference between consecutive samples.
    pub jitter: f64,
}

impl Lat {
    pub fn of(v: &[f64]) -> Option<Lat> {
        if v.is_empty() {
            return None;
        }
        let mut s = v.to_vec();
        s.sort_by(|a, b| a.total_cmp(b));
        let median = if s.len() % 2 == 1 { s[s.len() / 2] } else { (s[s.len() / 2 - 1] + s[s.len() / 2]) / 2.0 };
        let jitter = if v.len() > 1 { v.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (v.len() - 1) as f64 } else { 0.0 };
        Some(Lat { n: v.len(), min: s[0], median, max: s[s.len() - 1], jitter })
    }

    /// Round trips per minute at the median (the responsiveness draft's unit).
    pub fn rpm(&self) -> f64 {
        if self.median > 0.0 { 60_000.0 / self.median } else { 0.0 }
    }
}

/// A speed test's results.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SpeedResult {
    pub when: u64,
    pub iface: String,
    pub server: String,
    /// Cloudflare's location (IATA code), its view of the network (ASN, country, city).
    pub colo: String,
    pub asn: String,
    pub country: String,
    pub city: String,
    /// The address the server saw: kept out of the history.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_ip: String,
    pub idle: Option<Lat>,
    pub down_mbps: Option<f64>,
    pub up_mbps: Option<f64>,
    pub loaded_down: Option<Lat>,
    pub loaded_up: Option<Lat>,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub loss: Option<f64>,
    pub streams: u32,
    pub notes: Vec<String>,
}

impl SpeedResult {
    /// How much latency rose under load, in ms (the larger of the two directions).
    pub fn bloat(&self) -> Option<f64> {
        let idle = self.idle.as_ref()?.median;
        // never below zero: a loaded sample can come out a little faster than the quiet ones
        [&self.loaded_down, &self.loaded_up].iter().filter_map(|l| l.as_ref().map(|l| (l.median - idle).max(0.0))).reduce(f64::max)
    }

    /// One line: the numbers people compare.
    /// The history's line: the figures, or why there are none (a run that measured nothing
    /// says so, instead of a row of dashes).
    pub fn record_line(&self) -> String {
        if self.down_mbps.is_none() && self.up_mbps.is_none() && self.idle.is_none() {
            format!("no test: {}", self.notes.last().map(String::as_str).unwrap_or("nothing measured"))
        } else {
            self.summary()
        }
    }

    pub fn summary(&self) -> String {
        let f = |x: Option<f64>| x.map(|m| format!("{m:.1}")).unwrap_or_else(|| "-".into());
        format!(
            "down {} Mb/s, up {} Mb/s, latency {} ms ({} ms loaded), loss {}",
            f(self.down_mbps),
            f(self.up_mbps),
            self.idle.as_ref().map(|l| format!("{:.1}", l.median)).unwrap_or_else(|| "-".into()),
            [&self.loaded_down, &self.loaded_up].iter().filter_map(|l| l.as_ref().map(|l| l.median)).reduce(f64::max).map(|m| format!("{m:.0}")).unwrap_or_else(|| "-".into()),
            self.loss.map(|l| format!("{l:.1}%")).unwrap_or_else(|| "-".into())
        )
    }
}

/// curl's common arguments: quiet, timeouts, the interface.
fn curl_args(bind: &Option<String>, max_time: u64) -> Vec<String> {
    // -q first: no ~/.curlrc, which could change the output parsed here or where curl writes
    let mut a: Vec<String> = vec![bin_path("curl"), "-q".into(), "-sS".into(), "--connect-timeout".into(), "6".into(), "--max-time".into(), max_time.to_string()];
    if let Some(b) = bind {
        a.extend(["--interface".into(), b.clone()]);
    }
    a
}

/// What `--interface` should name: the interface when this user may bind to it, else its first
/// address (which picks the source address, but not the route: the note says so).
fn binding(iface: &Option<String>, url: &str, notes: &mut Vec<String>) -> Option<String> {
    let i = iface.as_ref()?;
    if crate::sys::netdiag::local_proxy(url) {
        notes.push(format!("through a proxy on this machine: not bound to {i} (the proxy's own route decides)"));
        return None;
    }
    // SAFETY: a plain socket, closed right after the test.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    let ok = fd >= 0 && crate::sys::netdiag::bind_dev(fd, i).is_ok();
    if fd >= 0 {
        // SAFETY: ours, open.
        unsafe { libc::close(fd) };
    }
    if ok {
        return Some(i.clone());
    }
    let l = crate::sys::netdiag::links().into_iter().find(|l| &l.name == i)?;
    let a = l.global4().or(l.global6())?.ip.clone();
    notes.push(format!("bound to {i}'s address {a} only: this user can't bind to the interface on this kernel, so the route decides where it leaves"));
    Some(a)
}

/// Kill and reap children when dropped (a cancelled or panicking test leaves none behind).
struct Kids(Vec<Child>);
impl Drop for Kids {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// One latency batch: `n` requests on one connection; per request the time to first byte less
/// the server's own time; also the response headers (for Cloudflare's view of the client).
/// One request to the server before the test: one that doesn't answer fails it in seconds, with
/// curl's reason, not after twenty connection timeouts (each URL of a batch has its own).
fn reach(srv: &Server, bind: &Option<String>) -> Result<(), String> {
    let mut a = curl_args(bind, 10);
    a.extend(["-o".into(), "/dev/null".into(), "-w".into(), "%{http_code}".into(), srv.ping()]);
    let o = Command::new(&a[0]).args(&a[1..]).env("LC_ALL", "C").stdin(Stdio::null()).output().map_err(|e| format!("curl didn't start: {e}"))?;
    match String::from_utf8_lossy(&o.stdout).trim().parse::<u16>().unwrap_or(0) {
        200..=399 => Ok(()),
        0 => Err(sanitize(String::from_utf8_lossy(&o.stderr).lines().next().unwrap_or("no answer").trim_start_matches("curl: "))),
        code => Err(format!("it answered {code}")),
    }
}

fn latency_batch(srv: &Server, bind: &Option<String>, n: usize) -> (Vec<f64>, String) {
    let mut a = curl_args(bind, 15);
    a.extend(["-D".into(), "-".into(), "-w".into(), "LAT %{time_pretransfer} %{time_starttransfer} %{http_code}\n".into()]);
    for _ in 0..n {
        a.extend(["-o".into(), "/dev/null".into(), srv.ping()]);
    }
    let out = Command::new(&a[0]).args(&a[1..]).env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null()).output();
    let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    (parse_latency(&text), text)
}

/// Latencies from [`latency_batch`]'s output: each response's headers, then its "LAT pre start
/// code" line (curl reads a -w that starts with @ from a file, so the marker can't); the server's own time (the first `dur=` in Server-Timing) is taken off.
pub fn parse_latency(text: &str) -> Vec<f64> {
    let mut v = Vec::new();
    let mut server_ms = 0.0;
    for l in text.lines() {
        let low = l.to_ascii_lowercase();
        if low.starts_with("server-timing:") && !low.contains("cfl4") {
            server_ms = low.split("dur=").nth(1).and_then(|d| d.split([',', ';', ' ']).next()).and_then(|d| d.trim().parse().ok()).unwrap_or(0.0);
        }
        if let Some(r) = l.strip_prefix("LAT ") {
            let w: Vec<&str> = r.split_whitespace().collect();
            let (pre, start, code) = (w.first().and_then(|x| x.parse::<f64>().ok()), w.get(1).and_then(|x| x.parse::<f64>().ok()), w.get(2).and_then(|x| x.parse::<u16>().ok()));
            if let (Some(p), Some(s), Some(c)) = (pre, start, code)
                && (200..400).contains(&c)
            {
                v.push(((s - p) * 1000.0 - server_ms).max(0.1));
            }
            server_ms = 0.0;
        }
    }
    v
}

/// A header's value from a header dump.
fn header(text: &str, name: &str) -> String {
    text.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| sanitize(v.trim()))).unwrap_or_default()
}

/// A transfer's figures from curl's -w line: bytes, when data started and when it ended (s).
fn transfer_line(line: &str) -> Option<(u64, f64, f64, u16)> {
    let w: Vec<&str> = line.split_whitespace().collect();
    Some((w.first()?.parse::<f64>().ok()? as u64, w.get(1)?.parse().ok()?, w.get(2)?.parse().ok()?, w.get(3)?.parse().ok()?))
}

/// Throughput in Mb/s over the time data moved, from each stream's (bytes, start, end), with
/// start and end measured from the same moment.
pub fn aggregate(streams: &[(u64, f64, f64)]) -> Option<f64> {
    let bytes: u64 = streams.iter().map(|s| s.0).sum();
    let start = streams.iter().map(|s| s.1).fold(f64::MAX, f64::min);
    let end = streams.iter().map(|s| s.2).fold(0.0, f64::max);
    (bytes > 0 && end > start).then(|| bytes as f64 * 8.0 / (end - start) / 1e6)
}

/// A file of `n` zero bytes to upload (sparse: it takes no disk), private to this user.
struct Zeros(std::path::PathBuf);
impl Zeros {
    fn new(n: u64) -> Result<Zeros, String> {
        use std::os::unix::fs::OpenOptionsExt;
        // an unpredictable name, created only if new, never through a link
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let p = std::env::temp_dir().join(format!("ctrlpanel-upload-{}-{nanos:x}", std::process::id()));
        let f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&p).map_err(|e| format!("can't make the upload file: {e}"))?;
        f.set_len(n).map_err(|e| e.to_string())?;
        Ok(Zeros(p))
    }
}
impl Drop for Zeros {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// One round of `streams` parallel transfers of `each` bytes: the per-stream (bytes, start,
/// end) in seconds from the round's start, and an error if none worked.
fn round(srv: &Server, bind: &Option<String>, up: bool, streams: u32, each: u64, cancel: &AtomicBool) -> Result<Vec<(u64, f64, f64)>, String> {
    let zeros = if up { Some(Zeros::new(each)?) } else { None };
    let t0 = Instant::now();
    let mut kids = Kids(Vec::new());
    let mut spawned = Vec::new();
    for _ in 0..streams {
        let mut a = curl_args(bind, 40);
        a.extend(["-o".into(), "/dev/null".into(), "-w".into()]);
        if up {
            // upload: data moves from when the request starts until the response
            a.extend(["%{size_upload} %{time_pretransfer} %{time_total} %{http_code}\n".into(), "-X".into(), "POST".into(), "-H".into(), "Content-Type: application/octet-stream".into(), "-T".into(), zeros.as_ref().map(|z| z.0.to_string_lossy().into_owned()).unwrap_or_default(), srv.up()]);
        } else {
            a.extend(["%{size_download} %{time_starttransfer} %{time_total} %{http_code}\n".into(), srv.down(each)]);
        }
        match Command::new(&a[0]).args(&a[1..]).env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
            Ok(c) => {
                spawned.push(t0.elapsed().as_secs_f64());
                kids.0.push(c);
            }
            Err(e) => return Err(format!("curl didn't start: {e}")),
        }
    }
    // wait, watching for a cancel
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        if kids.0.iter_mut().all(|c| matches!(c.try_wait(), Ok(Some(_)))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut res = Vec::new();
    let mut err = String::new();
    for (c, off) in kids.0.iter_mut().zip(&spawned) {
        let mut out = String::new();
        let mut e = String::new();
        use std::io::Read;
        if let Some(mut s) = c.stdout.take() {
            let _ = s.read_to_string(&mut out);
        }
        if let Some(mut s) = c.stderr.take() {
            let _ = s.read_to_string(&mut e);
        }
        match transfer_line(out.lines().last().unwrap_or("")) {
            Some((b, s, t, code)) if (200..300).contains(&code) && b > 0 => res.push((b, off + s, off + t)),
            Some((_, _, _, code)) if code >= 300 => err = format!("the server answered {code}"),
            _ => err = sanitize(e.lines().next().unwrap_or("no answer").trim_start_matches("curl: ")),
        }
    }
    if res.is_empty() { Err(if err.is_empty() { "no transfer finished".into() } else { err }) } else { Ok(res) }
}

/// The interface's byte counter (rx or tx).
fn bytes_of(iface: &str, up: bool) -> u64 {
    crate::util::read_trim(&format!("/sys/class/net/{iface}/statistics/{}_bytes", if up { "tx" } else { "rx" })).parse().unwrap_or(0)
}

/// How long a round of parallel transfers runs before its latency probes count as loaded.
const STEADY_MS: u64 = 750;

/// One direction: a first transfer to size the rounds, then rounds of parallel transfers until
/// one lasts long enough or the budget is spent; meanwhile latency under load and the
/// interface's rate. Returns the Mb/s, the bytes moved and the loaded latencies.
#[allow(clippy::too_many_arguments)] // one direction of one test: each is its own input
fn direction(srv: &Server, bind: &Option<String>, rate_if: &Option<String>, up: bool, budget: u64, streams: u32, ev: &Option<Sender<Event>>, cancel: &Arc<AtomicBool>) -> (Result<f64, String>, u64, Vec<f64>) {
    let send = |e: Event| {
        if let Some(t) = ev {
            let _ = t.send(e);
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    // when the round running now started (ms since t0, plus 1), 0 between rounds
    let t0 = Instant::now();
    let live = Arc::new(AtomicU64::new(0));
    // latency under load, on its own connection. A probe counts once a round of parallel
    // transfers has run STEADY_MS and is still running: not the sizing transfer, the ramp-up at
    // a round's start or the gap between rounds, where the queue isn't full yet and the median
    // would understate the bloat. Every probe if no round ran long enough for one.
    let lat = {
        let (srv, bind, stop, ev, live) = (srv.clone(), bind.clone(), stop.clone(), ev.clone(), live.clone());
        std::thread::spawn(move || {
            let (mut steady, mut all) = (Vec::new(), Vec::new());
            std::thread::sleep(Duration::from_millis(400));
            while !stop.load(Ordering::Relaxed) {
                let (at, begun) = (live.load(Ordering::Relaxed), t0.elapsed().as_millis() as u64);
                let (s, _) = latency_batch(&srv, &bind, 4);
                for x in &s {
                    if let Some(t) = &ev {
                        let _ = t.send(Event::Latency { ms: *x, loaded: true });
                    }
                }
                if at != 0 && begun + 1 >= at + STEADY_MS && live.load(Ordering::Relaxed) == at {
                    steady.extend(&s);
                }
                all.extend(s);
                std::thread::sleep(Duration::from_millis(150));
            }
            if steady.is_empty() { all } else { steady }
        })
    };
    // the interface's rate, twice a second
    let rates = rate_if.clone().map(|i| {
        let (stop, ev) = (stop.clone(), ev.clone());
        std::thread::spawn(move || {
            let mut last = (Instant::now(), bytes_of(&i, up));
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                let now = (Instant::now(), bytes_of(&i, up));
                let mbps = now.1.saturating_sub(last.1) as f64 * 8.0 / now.0.duration_since(last.0).as_secs_f64() / 1e6;
                if let Some(t) = &ev {
                    let _ = t.send(Event::Rate { up, mbps });
                }
                last = now;
            }
        })
    });
    let mut moved = 0u64;
    let mut best: Result<f64, String>;
    let first = 2_000_000u64.min(budget);
    send(Event::Phase(format!("{}: sizing with one {} MB transfer", if up { "upload" } else { "download" }, first / 1_000_000)));
    match round(srv, bind, up, 1, first, cancel) {
        Ok(r) => {
            moved += r.iter().map(|x| x.0).sum::<u64>();
            let mbps = aggregate(&r).unwrap_or(1.0);
            // each stream gets enough for about six seconds at the first transfer's rate
            // (parallel streams usually go faster than one), within the budget
            let mut each = ((mbps * 1e6 / 8.0 * 6.0) as u64 / u64::from(streams)).clamp(1_000_000, budget / u64::from(streams));
            best = Ok(mbps);
            for n in 0..3 {
                if cancel.load(Ordering::Relaxed) || moved + each * u64::from(streams) > budget + first {
                    break;
                }
                send(Event::Phase(format!("{}: {streams} connections × {:.1} MB (round {})", if up { "upload" } else { "download" }, each as f64 / 1e6, n + 1)));
                live.store(t0.elapsed().as_millis() as u64 + 1, Ordering::Relaxed);
                let res = round(srv, bind, up, streams, each, cancel);
                live.store(0, Ordering::Relaxed);
                match res {
                    Ok(r) => {
                        moved += r.iter().map(|x| x.0).sum::<u64>();
                        let secs = r.iter().map(|x| x.2).fold(0.0, f64::max) - r.iter().map(|x| x.1).fold(f64::MAX, f64::min);
                        if let Some(m) = aggregate(&r) {
                            best = Ok(best.as_ref().map(|b| b.max(m)).unwrap_or(m));
                        }
                        // long enough to be a fair measurement
                        if secs >= 4.0 {
                            break;
                        }
                        each = (each * 4).min((budget.saturating_sub(moved)) / u64::from(streams));
                        if each < 1_000_000 {
                            break;
                        }
                    }
                    Err(e) => {
                        if best.is_err() {
                            best = Err(e);
                        }
                        break;
                    }
                }
            }
        }
        Err(e) => best = Err(e),
    }
    stop.store(true, Ordering::Relaxed);
    let loaded = lat.join().unwrap_or_default();
    if let Some(r) = rates {
        let _ = r.join();
    }
    (best, moved, loaded)
}

/// Run the speed test.
pub fn run(o: &Opts, ev: Option<Sender<Event>>) -> SpeedResult {
    let send = |e: Event| {
        if let Some(t) = &ev {
            let _ = t.send(e);
        }
    };
    let mut r = SpeedResult { when: crate::util::now_epoch(), server: o.server.label(), streams: o.streams, ..Default::default() };
    if !which("curl") {
        r.notes.push("curl isn't installed: the speed test needs it".into());
        return r;
    }
    let all = crate::sys::netdiag::links();
    let rate_if = o.iface.clone().or_else(|| crate::sys::netdiag::default_iface(&all));
    r.iface = rate_if.clone().unwrap_or_else(|| "as routed".into());
    let bind = binding(&o.iface, &o.server.up(), &mut r.notes);
    let px = crate::sys::netdiag::proxies();
    if !px.is_empty() {
        r.notes.push(format!("through a proxy ({}): the figures are for the path to and through it", px.join(", ")));
    }
    send(Event::Phase(format!("reaching {}", o.server.label())));
    if let Err(e) = reach(&o.server, &bind) {
        r.notes.push(format!("{} didn't answer: {e}", o.server.label()));
        return r;
    }
    // 1. latency at rest
    send(Event::Phase("latency at rest: 20 requests on one connection".into()));
    let (idle, headers) = latency_batch(&o.server, &bind, 20);
    // the first request on a connection pays for nothing else (the handshakes come before the
    // pretransfer mark), but the server may be warming up: drop it
    let idle: Vec<f64> = idle.into_iter().skip(1).collect();
    for x in &idle {
        send(Event::Latency { ms: *x, loaded: false });
    }
    r.idle = Lat::of(&idle);
    r.colo = header(&headers, "cf-meta-colo");
    r.asn = header(&headers, "cf-meta-asn");
    r.country = header(&headers, "cf-meta-country");
    r.city = header(&headers, "cf-meta-city");
    r.client_ip = header(&headers, "cf-meta-ip");
    if r.idle.is_none() {
        r.notes.push(format!("{} didn't answer: no test", o.server.label()));
        return r;
    }
    let (bd, bu) = o.size.budget();
    // 2. and 3. download and upload, each with its loaded latency
    if !o.cancel.load(Ordering::Relaxed) {
        let (m, b, l) = direction(&o.server, &bind, &rate_if, false, bd, o.streams, &ev, &o.cancel);
        match m {
            Ok(m) => r.down_mbps = Some(m),
            Err(e) => r.notes.push(format!("download: {e}")),
        }
        r.bytes_down = b;
        r.loaded_down = Lat::of(&l);
    }
    if !o.cancel.load(Ordering::Relaxed) {
        let (m, b, l) = direction(&o.server, &bind, &rate_if, true, bu, o.streams, &ev, &o.cancel);
        match m {
            Ok(m) => r.up_mbps = Some(m),
            Err(e) => r.notes.push(format!("upload: {e}")),
        }
        r.bytes_up = b;
        r.loaded_up = Lat::of(&l);
    }
    // 4. loss, with ping
    if !o.cancel.load(Ordering::Relaxed) {
        send(Event::Phase("packet loss: 20 pings".into()));
        let p = crate::sys::netdiag::ping(crate::sys::netdiag::PROBES_V4[0], o.iface.as_deref(), 20, None, false);
        if p.error.is_empty() {
            r.loss = p.loss();
        } else {
            r.notes.push(format!("loss not measured: {}", p.error));
        }
    }
    if o.cancel.load(Ordering::Relaxed) {
        r.notes.push("cancelled".into());
    }
    r
}

// --------------------------------------------------------------------------------- LAN test

/// What the LAN test runs with.
#[derive(Clone, Debug)]
pub struct LanOpts {
    /// The other machine (client), or empty to wait for one (server).
    pub host: String,
    pub port: u16,
    pub iface: Option<String>,
    pub secs: u32,
    pub streams: u32,
    /// The other machine sends (download to here) instead of this one.
    pub reverse: bool,
    pub cancel: Arc<AtomicBool>,
}

/// An iperf3 test's results.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LanResult {
    pub when: u64,
    pub host: String,
    pub iface: String,
    /// Mb/s the sender sent and the receiver received.
    pub sent_mbps: f64,
    pub received_mbps: f64,
    /// TCP retransmissions on the sending side (when this machine sent).
    pub retransmits: Option<u64>,
    pub secs: f64,
    pub streams: u32,
    pub reverse: bool,
    pub notes: Vec<String>,
}

/// iperf3's `-J` output: the totals, or iperf3's own error.
pub fn parse_iperf(text: &str) -> Result<LanResult, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "iperf3 gave no JSON".to_string())?;
    if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
        return Err(sanitize(e));
    }
    let end = v.get("end").ok_or("iperf3 reported no totals")?;
    let g = |k: &str, f: &str| end.get(k).and_then(|x| x.get(f)).and_then(|x| x.as_f64());
    let start = v.get("start").and_then(|s| s.get("test_start"));
    Ok(LanResult {
        sent_mbps: g("sum_sent", "bits_per_second").unwrap_or(0.0) / 1e6,
        received_mbps: g("sum_received", "bits_per_second").unwrap_or(0.0) / 1e6,
        retransmits: end.get("sum_sent").and_then(|x| x.get("retransmits")).and_then(|x| x.as_u64()),
        secs: g("sum_received", "seconds").or(g("sum_sent", "seconds")).unwrap_or(0.0),
        streams: start.and_then(|s| s.get("num_streams")).and_then(|x| x.as_u64()).unwrap_or(1) as u32,
        reverse: start.and_then(|s| s.get("reverse")).and_then(|x| x.as_u64()).unwrap_or(0) == 1,
        ..Default::default()
    })
}

/// Run iperf3 as a client to `o.host`, or as a one-test server when the host is empty; the
/// server stops on a cancel.
pub fn lan(o: &LanOpts) -> Result<LanResult, String> {
    if !which("iperf3") {
        return Err("iperf3 isn't installed (iperf3); the other machine needs it too".into());
    }
    let server = o.host.is_empty();
    let mut a: Vec<String> = Vec::new();
    let mut notes = Vec::new();
    // A server listens for anyone on the network while it waits: as root it runs as nobody (a
    // port above 1024 and binding to an interface need nothing more on Linux 5.7 and later), so
    // a flaw in iperf3 can't be used against root.
    if server && crate::util::is_root() && which("setpriv") {
        a.extend([bin_path("setpriv"), "--reuid=65534".into(), "--regid=65534".into(), "--clear-groups".into(), "--".into()]);
        notes.push("the server ran as nobody".into());
    }
    a.extend([bin_path("iperf3"), "-J".into(), "-p".into(), o.port.to_string()]);
    if server {
        a.extend(["-s".into(), "-1".into()]);
    } else {
        a.extend(["-c".into(), o.host.clone(), "-t".into(), o.secs.to_string(), "-P".into(), o.streams.to_string()]);
        if o.reverse {
            a.push("-R".into());
        }
    }
    if let Some(i) = &o.iface {
        a.extend(["--bind-dev".into(), i.clone()]);
    }
    let attempt = |a: &[String]| -> Result<String, String> {
        let mut c = Kids(vec![Command::new(&a[0]).args(&a[1..]).env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("iperf3 didn't start: {e}"))?]);
        // read both pipes while it runs: a long test's JSON is more than a pipe holds, and
        // iperf3 would wait on the write forever
        let drain = |p: Option<Box<dyn std::io::Read + Send>>| {
            std::thread::spawn(move || {
                let mut s = String::new();
                if let Some(p) = p {
                    let _ = p.take(16 << 20).read_to_string(&mut s);
                }
                s
            })
        };
        use std::io::Read;
        let out_t = drain(c.0[0].stdout.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>));
        let err_t = drain(c.0[0].stderr.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>));
        let limit = Instant::now() + Duration::from_secs(if server { 3600 } else { u64::from(o.secs) + 30 });
        loop {
            if o.cancel.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            if Instant::now() > limit {
                return Err("iperf3 didn't finish in time".into());
            }
            if let Ok(Some(_)) = c.0[0].try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let out = out_t.join().unwrap_or_default();
        let err = err_t.join().unwrap_or_default();
        Ok(if out.trim().is_empty() { err } else { out })
    };
    let mut out = attempt(&a)?;
    // iperf3 before 3.12 has no --bind-dev, and a kernel before 5.7 lets only root bind: once
    // more without it, saying so
    let bind_failed = out.contains("unrecognized option") || out.contains("bind-dev") || (out.contains("bind") && out.contains("device"));
    if o.iface.is_some() && bind_failed && (!out.trim_start().starts_with('{') || out.contains("\"error\"")) {
        let i = a.iter().position(|x| x == "--bind-dev").unwrap_or(a.len());
        a.drain(i..(i + 2).min(a.len()));
        notes.push("couldn't bind iperf3 to the interface (iperf3 3.12 or later, and Linux 5.7 or later as a user): the route decides".into());
        out = attempt(&a)?;
    }
    let mut r = parse_iperf(&out)?;
    r.when = crate::util::now_epoch();
    r.host = if server { "(waited for a client)".into() } else { sanitize(&o.host) };
    r.iface = o.iface.clone().unwrap_or_else(|| "as routed".into());
    r.notes = notes;
    Ok(r)
}

/// A host name or address for iperf3 (no options, no spaces).
pub fn valid_host(h: &str) -> bool {
    crate::sys::diag::valid_host(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_and_sizes() {
        assert_eq!(Server::parse("cloudflare").unwrap(), Server::Cloudflare);
        assert_eq!(Server::parse("").unwrap(), Server::Cloudflare);
        assert_eq!(Server::parse("https://speed.example.org/").unwrap(), Server::LibreSpeed("https://speed.example.org".into()));
        for bad in ["ftp://x", "https://a b", "https://x\"y", "https://x`id`", "file:///etc/passwd", "-o/tmp/x"] {
            assert!(Server::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Server::Cloudflare.down(1234), "https://speed.cloudflare.com/__down?bytes=1234");
        assert_eq!(Server::LibreSpeed("https://s".into()).down(30 << 20), "https://s/backend/garbage.php?ckSize=30");
        assert_eq!(Server::LibreSpeed("https://s".into()).down(1), "https://s/backend/garbage.php?ckSize=4");
        assert_eq!(Size::parse("large"), Some(Size::Large));
        assert_eq!(Size::parse("huge"), None);
        assert_eq!(Size::Normal.budget(), (50_000_000, 20_000_000));
    }

    #[test]
    fn a_run_that_measured_nothing_says_why() {
        let mut r = SpeedResult { notes: vec!["curl isn't installed: the speed test needs it".into()], ..Default::default() };
        assert_eq!(r.record_line(), "no test: curl isn't installed: the speed test needs it");
        r.down_mbps = Some(42.0);
        assert!(r.record_line().starts_with("down 42.0 Mb/s"));
    }

    #[test]
    fn latency_from_curl_output() {
        // two responses: Server-Timing's first dur (3 ms) comes off; cfL4 lines are ignored
        let t = "HTTP/2 200\r\nserver-timing: cfL4;desc=\"?proto=TCP&rtt=10779\"\r\nServer-Timing: cfSpeedEdge;dur=3, cfSpeedWorker;dur=14\r\n\r\nLAT 0.120 0.135 200\nHTTP/2 200\r\nServer-Timing: cfSpeedEdge;dur=2\r\n\r\nLAT 0.000 0.014 200\nHTTP/2 500\r\n\r\nLAT 0.000 0.050 500\n";
        let v = parse_latency(t);
        assert_eq!(v.len(), 2, "the 500 doesn't count");
        assert!((v[0] - 12.0).abs() < 1e-6 && (v[1] - 12.0).abs() < 1e-6, "{v:?}");
        // a server without Server-Timing (LibreSpeed)
        assert_eq!(parse_latency("HTTP/1.1 200 OK\r\n\r\nLAT 0.010 0.030 200\n").len(), 1);
    }

    #[test]
    fn statistics() {
        let l = Lat::of(&[10.0, 12.0, 11.0, 30.0]).unwrap();
        assert_eq!((l.n, l.min, l.median, l.max), (4, 10.0, 11.5, 30.0));
        assert!((l.jitter - (2.0 + 1.0 + 19.0) / 3.0).abs() < 1e-9);
        assert!((l.rpm() - 60000.0 / 11.5).abs() < 1e-9);
        assert!(Lat::of(&[]).is_none());
        // 4 streams of 10 MB, data moving from 0.1 s to 2.1 s: 160 Mb/s
        let m = aggregate(&[(10_000_000, 0.1, 2.0), (10_000_000, 0.2, 2.1), (10_000_000, 0.1, 1.9), (10_000_000, 0.15, 2.05)]).unwrap();
        assert!((m - 160.0).abs() < 1e-6, "{m}");
        assert_eq!(aggregate(&[]), None);
        let r = SpeedResult { idle: Lat::of(&[10.0]), loaded_down: Lat::of(&[60.0]), loaded_up: Lat::of(&[25.0]), down_mbps: Some(93.4), ..Default::default() };
        assert_eq!(r.bloat(), Some(50.0));
        assert!(r.summary().starts_with("down 93.4 Mb/s, up - Mb/s, latency 10.0 ms (60 ms loaded)"), "{}", r.summary());
        assert_eq!(transfer_line("10000000 0.05 1.20 200"), Some((10_000_000, 0.05, 1.2, 200)));
        assert_eq!(transfer_line("garbage"), None);
    }

    #[test]
    fn iperf3_json() {
        let ok = r#"{"start":{"test_start":{"protocol":"TCP","num_streams":4,"reverse":1}},"end":{"sum_sent":{"seconds":10.0,"bits_per_second":941000000.0,"retransmits":12},"sum_received":{"seconds":10.0,"bits_per_second":939000000.0}}}"#;
        let r = parse_iperf(ok).unwrap();
        assert_eq!((r.sent_mbps, r.received_mbps, r.retransmits, r.streams, r.reverse), (941.0, 939.0, Some(12), 4, true));
        assert_eq!(parse_iperf(r#"{"start":{},"end":{},"error":"unable to connect to server: Connection refused"}"#).unwrap_err(), "unable to connect to server: Connection refused");
        assert!(parse_iperf("iperf3: error").is_err());
    }

    /// The whole test against a local stand-in for Cloudflare's endpoints isn't possible
    /// without a TLS server; the e2e lab (tests/e2e/e2e-netdiag.sh) runs it against one.
    #[test]
    fn zeros_file_is_private_and_sparse() {
        use std::os::unix::fs::MetadataExt;
        let z = Zeros::new(50_000_000).unwrap();
        let m = std::fs::metadata(&z.0).unwrap();
        assert_eq!((m.len(), m.mode() & 0o777), (50_000_000, 0o600));
        assert!(m.blocks() < 1000, "sparse");
        let p = z.0.clone();
        drop(z);
        assert!(!p.exists());
    }
}
