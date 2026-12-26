// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network monitoring: each interface's traffic minute by minute, kept for days, and alert
//! rules checked at every sample, whether the panel is open or not.
//!
//! `ctrlpanel net sample` takes one sample. A systemd timer runs it every minute
//! (`OnCalendar=minutely`, `*-*-* *:*:00`, with `AccuracySec=1s`: the default accuracy is a
//! minute, which lets systemd move each run anywhere in that minute, systemd.timer(5)); where
//! systemd isn't running, a line in /etc/cron.d does. The service runs with StateDirectory=,
//! so systemd makes DATA_DIR and leaves it writable under ProtectSystem=strict.
//!
//! A sample reads /sys/class/net/IFACE: the statistics counters (sysfs-class-net-statistics),
//! carrier, carrier_changes, flags and speed (sysfs-class-net), and appends one row per
//! interface to the day's file (its UTC date) in DATA_DIR: what moved since the last sample.
//! The kernel documents no width or wrap for the statistics: a counter lower than last time was
//! reset (the interface was made again, or the machine restarted), and what it counts now is
//! what moved since. The first sample of an interface only sets its baseline.
//!
//! Rules (RULES, one per line) are checked at every sample. An alert is written to the journal
//! (syslog identifier ctrlpanel-netmon, priority warning) once when it starts and once (notice)
//! when it ends, never again while it holds, and to DATA_DIR/alerts.log for the panel. Probes
//! that send traffic (gateway, dns, internet) run only where a rule asks for them.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::engine::{owned, Plan, Step};
use crate::sys::netegress::{self, New, What};
use crate::security::Ctx;
use crate::util::sanitize;

/// Where the samples, the state and the alert log are kept (world-readable: the same counters
/// are in /sys for anyone).
pub const DATA_DIR: &str = "/var/lib/ctrlpanel-net";
/// The rules and settings.
pub const RULES: &str = "/etc/ctrlpanel/net-alerts.conf";
/// The service the timer starts.
pub const SERVICE: &str = "/etc/systemd/system/ctrlpanel-netmon.service";
/// The timer.
pub const TIMER: &str = "/etc/systemd/system/ctrlpanel-netmon.timer";
/// The timer's unit name.
pub const TIMER_UNIT: &str = "ctrlpanel-netmon.timer";
/// The cron line, where systemd isn't running.
pub const CRON: &str = "/etc/cron.d/ctrlpanel-netmon";
/// Days kept unless the rules say otherwise.
pub const DEFAULT_KEEP: u32 = 30;
/// Interfaces not recorded unless the rules say otherwise: loopback, and the per-container and
/// per-VM ends (Docker and Podman veths, Calico, LXC, libvirt's vnet, tap, Proxmox's firewall
/// links), which come and go and would fill the files.
pub const DEFAULT_IGNORE: [&str; 9] = ["lo", "veth*", "cali*", "lxc*", "vnet*", "tap*", "fwpr*", "fwln*", "fwbr*"];
/// The ranges offered, with their length in seconds.
pub const RANGES: [(&str, i64); 5] = [("1 h", 3_600), ("6 h", 21_600), ("24 h", 86_400), ("7 d", 604_800), ("30 d", 2_592_000)];
/// A row covering more than this many seconds (the machine was off or asleep) has an average,
/// but no peak and no rate for the rules.
pub const GAP_SECS: u32 = 300;
/// Alert log lines kept (trimmed to this when it doubles).
const EVENTS_MAX: usize = 1000;

/// The rules file the panel writes when monitoring is turned on and there is none.
pub const DEFAULT_RULES: &str = "# ctrlpanel network alerts: checked at every sample (each minute while monitoring is on).
# One rule per line; # starts a comment. IFACE is an interface name, or * for each one recorded.
#   rate IFACE rx|tx|any above MBPS [for MIN]     traffic above a rate in Mb/s, or above N% of the link's speed
#   errors IFACE above N [for MIN]                receive and send errors per minute
#   drops IFACE above N [for MIN]                 dropped packets per minute
#   down IFACE [for MIN]                          no carrier while the interface is up (a cable, the other end)
#   flap IFACE above N in MIN                     the link went down or up more than N times in MIN minutes
#   gateway loss above PCT [for MIN]              loss to the default gateway (3 pings a minute)
#   dns NAME [for MIN]                            NAME doesn't resolve
#   internet [for MIN]                            no TCP connection to 1.1.1.1 or 8.8.8.8 (port 443)
#   egress new-program [after DAYS]               a program connects out for the first time
#   egress new-port PROGRAM|* [after DAYS]        a program connects out on a port it never used
#   egress new-dest PROGRAM [after DAYS]          a program connects to an address it never did
#   (egress: once the profile has learned for DAYS, 7 when left out; PROGRAM: a path, a file
#   name or a systemd unit)
# MIN: for how many samples in a row (minutes) before it alerts; 1 when left out.
# Alerts go to the journal (journalctl -t ctrlpanel-netmon) when they start and when they end.
keep 30
ignore lo veth* cali* lxc* vnet* tap* fwpr* fwln* fwbr*
down * for 1
flap * above 3 in 60
errors * above 10 for 3
rate * any above 90% for 5
egress new-program after 14
";

// ------------------------------------------------------------------------------- counters

/// An interface's counters (or what moved between two samples).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub rx: u64,
    pub tx: u64,
    pub rxp: u64,
    pub txp: u64,
    pub rxe: u64,
    pub txe: u64,
    pub rxd: u64,
    pub txd: u64,
    /// carrier_changes: every change from up to down or back.
    pub flaps: u64,
}

impl Counters {
    /// What moved from `prev` to `self`, counter by counter. One that went down was reset (the
    /// interface was made again, the machine restarted): all it counts now moved since.
    pub fn since(&self, prev: &Counters) -> Counters {
        let d = |a: u64, b: u64| if a >= b { a - b } else { a };
        Counters {
            rx: d(self.rx, prev.rx),
            tx: d(self.tx, prev.tx),
            rxp: d(self.rxp, prev.rxp),
            txp: d(self.txp, prev.txp),
            rxe: d(self.rxe, prev.rxe),
            txe: d(self.txe, prev.txe),
            rxd: d(self.rxd, prev.rxd),
            txd: d(self.txd, prev.txd),
            flaps: d(self.flaps, prev.flaps),
        }
    }
}

/// The link, as the sample found it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkState {
    #[default]
    Unknown,
    /// Up, with a carrier.
    Up,
    /// Up (administratively) but no carrier: a cable out, the other end down.
    NoCarrier,
    /// Set down on purpose (`ip link set ... down`).
    AdminDown,
}

impl LinkState {
    fn code(self) -> &'static str {
        match self {
            LinkState::Up => "u",
            LinkState::NoCarrier => "n",
            LinkState::AdminDown => "d",
            LinkState::Unknown => "?",
        }
    }
    fn from_code(s: &str) -> LinkState {
        match s {
            "u" => LinkState::Up,
            "n" => LinkState::NoCarrier,
            "d" => LinkState::AdminDown,
            _ => LinkState::Unknown,
        }
    }
    /// For people.
    pub fn label(self) -> &'static str {
        match self {
            LinkState::Up => "up",
            LinkState::NoCarrier => "no carrier",
            LinkState::AdminDown => "set down",
            LinkState::Unknown => "unknown",
        }
    }
}

/// One interface read from /sys.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IfRead {
    pub name: String,
    pub c: Counters,
    pub state: LinkState,
    /// The link speed in Mb/s, where the driver reports one (mostly Ethernet).
    pub speed: Option<u64>,
}

/// `*` anywhere in `pat` matches any run of characters.
pub fn glob_match(pat: &str, s: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(sp) = star {
            pi = sp + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// A name the files can hold: printable ASCII, no comma (the separator), at most 15 bytes (the
/// kernel's limit). Others are left out.
pub fn recordable(name: &str) -> bool {
    !name.is_empty() && name.len() <= 15 && name.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

/// The interfaces under `sys` (/sys/class/net) not matched by `ignore`, by name.
fn iface_names(sys: &Path, ignore: &[String]) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(sys).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !ignore.iter().any(|p| glob_match(p, n))).collect();
    v.sort();
    v
}

/// What each interface under `sys` not matched by `ignore` says now, by name.
pub fn read_ifaces(sys: &Path, ignore: &[String]) -> Vec<IfRead> {
    iface_names(sys, ignore)
        .into_iter()
        .filter(|n| recordable(n))
        .map(|name| {
            let d = sys.join(&name);
            let num = |f: &str| std::fs::read_to_string(d.join(f)).ok().and_then(|s| s.trim().parse::<u64>().ok());
            let stat = |f: &str| num(&format!("statistics/{f}")).unwrap_or(0);
            let c = Counters {
                rx: stat("rx_bytes"),
                tx: stat("tx_bytes"),
                rxp: stat("rx_packets"),
                txp: stat("tx_packets"),
                rxe: stat("rx_errors"),
                txe: stat("tx_errors"),
                rxd: stat("rx_dropped"),
                txd: stat("tx_dropped"),
                flaps: num("carrier_changes").unwrap_or(0),
            };
            // IFF_UP (0x1) in flags: set up; carrier can't be read on a link that is down
            let flags = std::fs::read_to_string(d.join("flags")).ok().and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok());
            let state = match (flags.map(|f| f & 1 != 0), num("carrier")) {
                (Some(false), _) => LinkState::AdminDown,
                (Some(true), Some(1)) => LinkState::Up,
                (Some(true), Some(0)) => LinkState::NoCarrier,
                _ => LinkState::Unknown,
            };
            // -1 (or u32::MAX) when the driver doesn't know
            let speed = std::fs::read_to_string(d.join("speed")).ok().and_then(|s| s.trim().parse::<i64>().ok()).filter(|s| *s > 0 && *s < 4_000_000).map(|s| s as u64);
            IfRead { name, c, state, speed }
        })
        .collect()
}

// ------------------------------------------------------------------------------------ rows

/// What moved on one interface between two samples.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Row {
    /// When the sample was taken (seconds since 1970).
    pub t: i64,
    pub iface: String,
    /// Seconds since the sample before.
    pub secs: u32,
    pub d: Counters,
    pub state: LinkState,
    pub speed: Option<u64>,
}

impl Row {
    /// Receive and send rates in Mb/s.
    pub fn mbps(&self) -> (f64, f64) {
        let s = f64::from(self.secs.max(1));
        (self.d.rx as f64 * 8.0 / s / 1e6, self.d.tx as f64 * 8.0 / s / 1e6)
    }
    /// Per minute, for a count over this row.
    fn per_min(&self, n: u64) -> f64 {
        n as f64 * 60.0 / f64::from(self.secs.max(1))
    }
    /// The row as a line of its day's file.
    pub fn line(&self) -> String {
        let c = &self.d;
        format!("{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n", self.t, self.iface, self.secs, c.rx, c.tx, c.rxp, c.txp, c.rxe, c.txe, c.rxd, c.txd, c.flaps, self.state.code(), self.speed.map(|s| s.to_string()).unwrap_or_default())
    }
}

/// A line of a day's file; None for one that isn't (cut short, edited).
pub fn parse_row(line: &str) -> Option<Row> {
    let f: Vec<&str> = line.trim_end().split(',').collect();
    if f.len() != 14 || !recordable(f[1]) {
        return None;
    }
    let n = |i: usize| f[i].parse::<u64>().ok();
    Some(Row {
        t: f[0].parse().ok()?,
        iface: f[1].to_string(),
        secs: f[2].parse().ok().filter(|s| *s > 0)?,
        d: Counters { rx: n(3)?, tx: n(4)?, rxp: n(5)?, txp: n(6)?, rxe: n(7)?, txe: n(8)?, rxd: n(9)?, txd: n(10)?, flaps: n(11)? },
        state: LinkState::from_code(f[12]),
        speed: f[13].parse().ok(),
    })
}

/// The UTC date of an epoch, as YYYY-MM-DD (the day files' names).
pub fn utc_date(t: i64) -> String {
    // days since 1970-01-01 to a civil date (Howard Hinnant's days_from_civil, inverted)
    let z = t.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The day files in `dir`, oldest first: (date, path, size).
pub fn day_files(dir: &Path) -> Vec<(String, PathBuf, u64)> {
    let mut v: Vec<(String, PathBuf, u64)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let date = name.strip_suffix(".csv")?.to_string();
                    let ok = date.len() == 10 && date.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
                    let meta = e.metadata().ok().filter(|m| m.is_file())?;
                    ok.then(|| (date, e.path(), meta.len()))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The rows from `from` to `to` (seconds since 1970).
#[cfg(test)]
pub fn load(dir: &Path, from: i64, to: i64) -> Vec<Row> {
    let (first, last) = (utc_date(from), utc_date(to));
    let mut rows = Vec::new();
    for (date, path, _) in day_files(dir) {
        if date < first || date > last {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        rows.extend(text.lines().filter_map(parse_row).filter(|r| r.t > from && r.t <= to));
    }
    rows
}

/// One interface over a range.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Usage {
    pub iface: String,
    /// Seconds the rows cover.
    pub secs: u64,
    pub rx: u64,
    pub tx: u64,
    /// Average Mb/s over the time covered.
    pub rx_avg: f64,
    pub tx_avg: f64,
    /// The busiest sample (a minute), and when.
    pub rx_peak: f64,
    pub rx_peak_at: i64,
    pub tx_peak: f64,
    pub tx_peak_at: i64,
    pub errors: u64,
    pub drops: u64,
    /// Minutes with no carrier while up.
    pub down_mins: u64,
    pub flaps: u64,
    pub speed: Option<u64>,
    /// Average Mb/s per part of the range, oldest first; -1 where nothing was recorded.
    pub rx_series: Vec<f64>,
    pub tx_series: Vec<f64>,
    /// Bytes received and sent by local day.
    pub days: Vec<(String, u64, u64)>,
    /// The newest row.
    pub last: i64,
}

/// Each interface's usage from `from` to `to`, its series in `buckets` parts.
#[cfg(test)]
pub fn usage(rows: &[Row], from: i64, to: i64, buckets: usize) -> Vec<Usage> {
    let mut acc = Acc::new(from, to, buckets);
    for r in rows {
        acc.add(r);
    }
    acc.finish()
}

/// [`usage`] straight from the day files in `dir`, a row at a time: a month of samples is never
/// held in memory at once.
pub fn usage_from(dir: &Path, from: i64, to: i64, buckets: usize) -> Vec<Usage> {
    use std::io::BufRead;
    let (first, last) = (utc_date(from), utc_date(to));
    let mut acc = Acc::new(from, to, buckets);
    for (date, path, _) in day_files(dir) {
        if date < first || date > last {
            continue;
        }
        let Ok(f) = std::fs::File::open(&path) else { continue };
        for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
            if let Some(r) = parse_row(&line).filter(|r| r.t > from && r.t <= to) {
                acc.add(&r);
            }
        }
    }
    acc.finish()
}

/// One interface being added up: its totals, the buckets (bytes in, out, seconds) and the days
/// (bytes in, out).
type IfAcc = (Usage, Vec<(u64, u64, u64)>, BTreeMap<String, (u64, u64)>);

/// Usage being added up, per interface.
struct Acc {
    from: i64,
    span: i64,
    buckets: usize,
    by: BTreeMap<String, IfAcc>,
    /// The local day of the last hour looked up: rows come in order, an hour at a time.
    hour: (i64, String),
}

impl Acc {
    fn new(from: i64, to: i64, buckets: usize) -> Acc {
        Acc { from, span: (to - from).max(1), buckets: buckets.max(1), by: BTreeMap::new(), hour: (i64::MIN, String::new()) }
    }

    fn add(&mut self, r: &Row) {
        let buckets = self.buckets;
        let h = r.t.div_euclid(3600);
        if self.hour.0 != h {
            self.hour = (h, crate::util::fmt_local(r.t).get(..10).unwrap_or("").to_string());
        }
        let e = self.by.entry(r.iface.clone()).or_insert_with(|| (Usage { iface: r.iface.clone(), ..Default::default() }, vec![(0, 0, 0); buckets], BTreeMap::new()));
        let u = &mut e.0;
        u.secs += u64::from(r.secs);
        u.rx += r.d.rx;
        u.tx += r.d.tx;
        u.errors += r.d.rxe + r.d.txe;
        u.drops += r.d.rxd + r.d.txd;
        u.flaps += r.d.flaps;
        if r.state == LinkState::NoCarrier {
            u.down_mins += u64::from(r.secs) / 60;
        }
        if r.speed.is_some() {
            u.speed = r.speed;
        }
        if r.secs <= GAP_SECS {
            let (rx, tx) = r.mbps();
            if rx > u.rx_peak {
                (u.rx_peak, u.rx_peak_at) = (rx, r.t);
            }
            if tx > u.tx_peak {
                (u.tx_peak, u.tx_peak_at) = (tx, r.t);
            }
        }
        u.last = u.last.max(r.t);
        let i = (((r.t - self.from).clamp(0, self.span - 1)) as u128 * buckets as u128 / self.span as u128) as usize;
        let b = &mut e.1[i.min(buckets - 1)];
        b.0 += r.d.rx;
        b.1 += r.d.tx;
        b.2 += u64::from(r.secs);
        if !e.2.contains_key(&self.hour.1) {
            e.2.insert(self.hour.1.clone(), (0, 0));
        }
        if let Some(d) = e.2.get_mut(&self.hour.1) {
            d.0 += r.d.rx;
            d.1 += r.d.tx;
        }
    }

    fn finish(self) -> Vec<Usage> {
        self.by
            .into_values()
            .map(|(mut u, b, days)| {
                let s = u.secs.max(1) as f64;
                u.rx_avg = u.rx as f64 * 8.0 / s / 1e6;
                u.tx_avg = u.tx as f64 * 8.0 / s / 1e6;
                let rate = |bytes: u64, secs: u64| if secs == 0 { -1.0 } else { bytes as f64 * 8.0 / secs as f64 / 1e6 };
                u.rx_series = b.iter().map(|x| rate(x.0, x.2)).collect();
                u.tx_series = b.iter().map(|x| rate(x.1, x.2)).collect();
                u.days = days.into_iter().map(|(d, (rx, tx))| (d, rx, tx)).collect();
                u
            })
            .collect()
    }
}

/// A sparkline of a series: one block per value, scaled to the largest; a space where nothing
/// was recorded (-1).
pub fn spark(series: &[f64]) -> String {
    const B: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = series.iter().cloned().fold(0.0, f64::max);
    series
        .iter()
        .map(|v| match *v {
            v if v < 0.0 => ' ',
            _ if max <= 0.0 => B[0],
            v => B[((v / max) * 7.0).round().clamp(0.0, 7.0) as usize],
        })
        .collect()
}

/// A range's length from its name: 1h, 6h, 24h (or 1d), 7d, 30d.
pub fn range_secs(word: &str) -> Option<i64> {
    match word {
        "1h" => Some(3_600),
        "6h" => Some(21_600),
        "24h" | "1d" => Some(86_400),
        "7d" => Some(604_800),
        "30d" => Some(2_592_000),
        _ => None,
    }
}

// ----------------------------------------------------------------------------------- rules

/// Which way the traffic goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Dir {
    Rx,
    Tx,
    Any,
}

/// What a rule watches.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub enum Kind {
    /// A rate above `limit` Mb/s, or above `limit` percent of the link's speed.
    Rate { dir: Dir, limit: f64, pct: bool },
    /// Errors per minute.
    Errors(f64),
    /// Drops per minute.
    Drops(f64),
    /// No carrier while up.
    Down,
    /// More than `count` carrier changes in `within` minutes.
    Flap { count: u64, within: u32 },
    /// Loss to the default gateway above this percent.
    Gateway(f64),
    /// The name doesn't resolve.
    Dns(String),
    /// No TCP connection out.
    Internet,
    /// Something new in the egress profile: a program connecting out for the first time, on a
    /// new port, or to a new peer; `program` names which (`*` for any), once the profile has
    /// learned for `after` days.
    Egress { what: What, program: String, after: u32 },
}

impl Kind {
    /// The word a rule starts with.
    pub fn word(&self) -> &'static str {
        match self {
            Kind::Rate { .. } => "rate",
            Kind::Errors(_) => "errors",
            Kind::Drops(_) => "drops",
            Kind::Down => "down",
            Kind::Flap { .. } => "flap",
            Kind::Gateway(_) => "gateway",
            Kind::Dns(_) => "dns",
            Kind::Internet => "internet",
            Kind::Egress { .. } => "egress",
        }
    }
    /// Whether it is checked per interface (the others are one probe per sample).
    pub fn per_iface(&self) -> bool {
        matches!(self, Kind::Rate { .. } | Kind::Errors(_) | Kind::Drops(_) | Kind::Down | Kind::Flap { .. })
    }
}

/// A rule from the rules file.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Rule {
    /// Its line in the file (1-based).
    pub line: usize,
    /// As written, words single-spaced: also the alert's name.
    pub text: String,
    pub kind: Kind,
    /// The interface, `*` for each, empty for the probes.
    pub iface: String,
    /// Samples in a row before it alerts.
    pub mins: u32,
}

impl Rule {
    /// The rule in words.
    pub fn describe(&self) -> String {
        let on = if self.iface == "*" { "any interface".to_string() } else { self.iface.clone() };
        let held = if self.mins > 1 { format!(" for {} min", self.mins) } else { String::new() };
        match &self.kind {
            Kind::Rate { dir, limit, pct } => {
                let way = match dir {
                    Dir::Rx => "receives",
                    Dir::Tx => "sends",
                    Dir::Any => "receives or sends",
                };
                let lim = if *pct { format!("{limit}% of its link speed") } else { format!("{limit} Mb/s") };
                format!("{on} {way} above {lim}{held}")
            }
            Kind::Errors(n) => format!("{on}: more than {n} errors a minute{held}"),
            Kind::Drops(n) => format!("{on}: more than {n} dropped packets a minute{held}"),
            Kind::Down => format!("{on} loses its carrier while up{held}"),
            Kind::Flap { count, within } => format!("{on}: the link goes up or down more than {count} times in {within} min"),
            Kind::Gateway(p) => format!("loss to the default gateway above {p}%{held}"),
            Kind::Dns(n) => format!("{n} doesn't resolve{held}"),
            Kind::Internet => format!("no TCP connection to 1.1.1.1 or 8.8.8.8{held}"),
            Kind::Egress { what, program, after } => {
                let who = if program == "*" { "any program".to_string() } else { program.clone() };
                let learn = if *after > 0 { format!(" (once it has learned for {after} day{})", if *after == 1 { "" } else { "s" }) } else { String::new() };
                match what {
                    What::Program => format!("a program connects out for the first time{learn}"),
                    What::Port => format!("{who} connects out on a port it never used{learn}"),
                    What::Dest => format!("{who} connects to an address it never did{learn}"),
                }
            }
        }
    }
}

/// The settings in the rules file.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Settings {
    /// Days of samples kept.
    pub keep: u32,
    /// Name patterns not recorded.
    pub ignore: Vec<String>,
    /// A directory each sample also writes ctrlpanel_net.prom to (node_exporter's textfile
    /// collector).
    pub textfile: Option<String>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { keep: DEFAULT_KEEP, ignore: DEFAULT_IGNORE.iter().map(|s| s.to_string()).collect(), textfile: None }
    }
}

/// The rules file, read.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Config {
    pub rules: Vec<Rule>,
    pub settings: Settings,
    /// Lines that aren't a rule or a setting: (line, why).
    pub errors: Vec<(usize, String)>,
}

fn num(w: Option<&&str>, what: &str, lo: f64, hi: f64) -> Result<f64, String> {
    w.and_then(|s| s.parse::<f64>().ok()).filter(|n| n.is_finite() && (lo..=hi).contains(n)).ok_or_else(|| format!("{what}: a number from {lo} to {hi}"))
}

fn iface_word(w: Option<&&str>) -> Result<String, String> {
    match w {
        Some(&"*") => Ok("*".into()),
        Some(w) if recordable(w) && !w.starts_with('-') && !w.contains('/') => Ok(w.to_string()),
        _ => Err("an interface name, or * for each one".into()),
    }
}

/// A rule's words (without the line number): its kind, interface and minutes.
pub fn parse_rule(line: &str) -> Result<(Kind, String, u32), String> {
    let w: Vec<&str> = line.split_whitespace().collect();
    if w.first() == Some(&"egress") {
        return parse_egress(&w);
    }
    // "... for MIN" at the end, for every kind but flap
    let (body, mins) = match w.len() {
        n if n >= 2 && w[n - 2] == "for" => (&w[..n - 2], num(w.last(), "for: minutes", 1.0, 1440.0)? as u32),
        _ => (&w[..], 1),
    };
    let above = |i: usize| -> Result<(), String> { if body.get(i) == Some(&"above") { Ok(()) } else { Err(format!("`above` after {}", body.get(..i).map(|x| x.join(" ")).unwrap_or_default())) } };
    let end = |n: usize| -> Result<(), String> { if body.len() == n { Ok(()) } else { Err(format!("unexpected words: {}", body.get(n..).map(|x| x.join(" ")).unwrap_or_default())) } };
    match body.first().copied() {
        Some("rate") => {
            let iface = iface_word(body.get(1))?;
            let dir = match body.get(2).copied() {
                Some("rx") => Dir::Rx,
                Some("tx") => Dir::Tx,
                Some("any") => Dir::Any,
                _ => return Err("rate IFACE rx|tx|any above MBPS: which way".into()),
            };
            above(3)?;
            let raw = body.get(4).copied().unwrap_or("");
            let (pct, n) = match raw.strip_suffix('%') {
                Some(p) => (true, num(Some(&p), "above: a share of the link's speed", 1.0, 100.0)?),
                None => (false, num(Some(&raw), "above: Mb/s", 0.001, 10_000_000.0)?),
            };
            end(5)?;
            Ok((Kind::Rate { dir, limit: n, pct }, iface, mins))
        }
        Some(k @ ("errors" | "drops")) => {
            let iface = iface_word(body.get(1))?;
            above(2)?;
            let n = num(body.get(3), "above: a count per minute", 0.0, 1e12)?;
            end(4)?;
            Ok((if k == "errors" { Kind::Errors(n) } else { Kind::Drops(n) }, iface, mins))
        }
        Some("down") => {
            let iface = iface_word(body.get(1))?;
            end(2)?;
            Ok((Kind::Down, iface, mins))
        }
        Some("flap") => {
            if mins != 1 || w.contains(&"for") {
                return Err("flap IFACE above N in MIN: `in` gives the minutes, not `for`".into());
            }
            let iface = iface_word(body.get(1))?;
            above(2)?;
            let count = num(body.get(3), "above: a number of changes", 0.0, 100_000.0)? as u64;
            if body.get(4) != Some(&"in") {
                return Err("flap IFACE above N in MIN".into());
            }
            let within = num(body.get(5), "in: minutes", 1.0, 1440.0)? as u32;
            end(6)?;
            Ok((Kind::Flap { count, within }, iface, 1))
        }
        Some("gateway") => {
            if body.get(1) != Some(&"loss") {
                return Err("gateway loss above PCT".into());
            }
            above(2)?;
            let p = num(body.get(3), "above: a percentage", 0.0, 99.0)?;
            end(4)?;
            Ok((Kind::Gateway(p), String::new(), mins))
        }
        Some("dns") => {
            let name = body.get(1).copied().unwrap_or("");
            if !crate::sys::diag::valid_host(name) {
                return Err("dns NAME: a host name to look up".into());
            }
            end(2)?;
            Ok((Kind::Dns(name.to_string()), String::new(), mins))
        }
        Some("internet") => {
            end(1)?;
            Ok((Kind::Internet, String::new(), mins))
        }
        Some(other) => Err(format!("{}: not a rule (rate, errors, drops, down, flap, gateway, dns, internet, egress)", sanitize(other))),
        None => Err("empty".into()),
    }
}

/// `egress new-program [after DAYS]`, `egress new-port PROGRAM|* [after DAYS]`,
/// `egress new-dest PROGRAM [after DAYS]`.
fn parse_egress(w: &[&str]) -> Result<(Kind, String, u32), String> {
    let usage = "egress new-program [after DAYS], egress new-port PROGRAM|* [after DAYS], egress new-dest PROGRAM [after DAYS]";
    let (what, rest) = match w.get(1).copied() {
        Some("new-program") => (What::Program, &w[2..]),
        Some("new-port") => (What::Port, &w[2..]),
        Some("new-dest") => (What::Dest, &w[2..]),
        _ => return Err(usage.into()),
    };
    let (program, rest) = match (&what, rest.first()) {
        (What::Program, _) => ("*".to_string(), rest),
        (_, Some(p)) if *p != "after" => {
            if !valid_program(p) {
                return Err("PROGRAM: a path, a file name or a unit, no spaces (* for any)".into());
            }
            (p.to_string(), &rest[1..])
        }
        _ => return Err(usage.into()),
    };
    if what == What::Dest && program == "*" {
        return Err("new-dest needs a program: for every program it would alert on each new address of each CDN".into());
    }
    let after = match rest {
        [] => 7,
        ["after", d] => num(Some(d), "after: days of learning", 0.0, 365.0)? as u32,
        _ => return Err(usage.into()),
    };
    Ok((Kind::Egress { what, program, after }, String::new(), 1))
}

/// A rule's PROGRAM: `*`, or one word of printable characters.
fn valid_program(p: &str) -> bool {
    p == "*" || (!p.is_empty() && p.len() <= 200 && !p.starts_with('-') && p.bytes().all(|b| b.is_ascii_graphic() && b != b'#' && b != b','))
}

/// A directory the sampler may write to: absolute, plain characters, no `..`.
pub fn valid_dir(d: &str) -> bool {
    d.starts_with('/') && d.len() > 1 && d.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b)) && !d.split('/').any(|c| c == "..")
}

/// Read the rules file.
pub fn parse_config(text: &str) -> Config {
    let mut c = Config::default();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        match w[0] {
            "keep" => match w.get(1).and_then(|n| n.parse::<u32>().ok()).filter(|n| (1..=3650).contains(n)) {
                Some(n) if w.len() == 2 => c.settings.keep = n,
                _ => c.errors.push((i + 1, "keep DAYS: a number from 1 to 3650".into())),
            },
            "textfile" => match w.get(1) {
                Some(d) if w.len() == 2 && valid_dir(d) => c.settings.textfile = Some(d.to_string()),
                _ => c.errors.push((i + 1, "textfile DIR: an absolute directory (node_exporter's --collector.textfile.directory)".into())),
            },
            "ignore" => {
                if w[1..].iter().all(|p| p.bytes().all(|b| b.is_ascii_graphic() && b != b',')) {
                    c.settings.ignore = w[1..].iter().map(|s| s.to_string()).collect();
                } else {
                    c.errors.push((i + 1, "ignore PATTERN...: interface names, * for any characters".into()));
                }
            }
            _ => match parse_rule(line) {
                Ok((kind, iface, mins)) => c.rules.push(Rule { line: i + 1, text: w.join(" "), kind, iface, mins }),
                Err(e) => c.errors.push((i + 1, e)),
            },
        }
    }
    c
}

// ---------------------------------------------------------------------------------- alerts

/// An alert's state, kept between samples.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// The rule's text.
    pub rule: String,
    /// The interface (empty for the probes).
    pub iface: String,
    /// Samples in a row the condition held.
    pub streak: u32,
    pub firing: bool,
    /// When it started firing.
    pub since: i64,
    /// What the last check found.
    pub value: String,
    /// When it was last checked.
    pub checked: i64,
}

/// An alert starting or ending.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub t: i64,
    /// "alert" or "clear".
    pub kind: String,
    pub rule: String,
    pub iface: String,
    pub msg: String,
}

/// What a check found.
#[derive(Clone, Debug, PartialEq)]
pub enum Cond {
    /// The condition holds, with what was measured.
    Yes(String),
    No(String),
    /// Couldn't tell this time (a gap, no speed, no gateway): the streak stays as it was.
    Unknown(String),
}

/// Kept between samples: each interface's counters, the alerts, recent carrier changes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// When the last sample was taken.
    pub t: i64,
    pub last: BTreeMap<String, Counters>,
    pub alerts: BTreeMap<String, Alert>,
    /// Per interface, (when, carrier changes) for the last day: the flap rules.
    pub flaps: BTreeMap<String, Vec<(i64, u64)>>,
    /// Alerts started and ended since monitoring began (the metrics' counters).
    #[serde(default)]
    pub started_total: u64,
    #[serde(default)]
    pub ended_total: u64,
    /// The egress profile in numbers, for whoever may read this file (the profile itself is
    /// root's: who talks to whom).
    #[serde(default)]
    pub egress: EgressSummary,
}

impl State {
    /// The clock went back to `now`: the last sample's time is ahead of it (taken before NTP set a
    /// wrong clock right, say). Nothing can be measured against that sample, and what it dated in
    /// the future would count as recent until the clock got there.
    fn rewind(&mut self, now: i64) {
        self.t = 0;
        for v in self.flaps.values_mut() {
            v.retain(|(t, _)| *t <= now);
        }
        for a in self.alerts.values_mut() {
            a.since = a.since.min(now);
            a.checked = a.checked.min(now);
        }
    }
}

/// The egress profile without its destinations.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EgressSummary {
    /// Since when it has learned.
    pub started: i64,
    /// Program to (unit, destinations known, connections out in the last sample).
    pub programs: BTreeMap<String, (String, u32, u32)>,
    /// Connections out in the last sample that had no process to name.
    pub unnamed: u32,
}

impl EgressSummary {
    /// The summary of a profile.
    pub fn of(e: &netegress::Egress) -> EgressSummary {
        EgressSummary { started: e.started, unnamed: e.unnamed, programs: e.programs.iter().map(|(k, p)| (k.clone(), (p.unit.clone(), p.dests.len() as u32, p.now))).collect() }
    }
}

/// What a sample found new in the egress profile, for the egress rules.
pub struct Egressed<'a> {
    pub news: &'a [New],
    /// When the profile started learning.
    pub started: i64,
}

/// At most this many alerts per egress rule per sample (then one that counts the rest).
const EGRESS_BURST: usize = 5;

/// One per-interface check.
fn check_row(k: &Kind, r: &Row, flaps_recent: u64) -> Cond {
    let gap = r.secs > GAP_SECS;
    match k {
        Kind::Rate { dir, limit, pct } => {
            if gap {
                return Cond::Unknown(format!("{} s since the sample before", r.secs));
            }
            let lim = if *pct {
                match r.speed {
                    Some(s) => s as f64 * limit / 100.0,
                    None => return Cond::Unknown("the link's speed isn't known".into()),
                }
            } else {
                *limit
            };
            let (rx, tx) = r.mbps();
            let (v, what) = match dir {
                Dir::Rx => (rx, "receiving"),
                Dir::Tx => (tx, "sending"),
                Dir::Any if rx >= tx => (rx, "receiving"),
                Dir::Any => (tx, "sending"),
            };
            let text = format!("{what} {} Mb/s (limit {})", fmt_rate(v), fmt_rate(lim));
            if v > lim { Cond::Yes(text) } else { Cond::No(text) }
        }
        Kind::Errors(n) | Kind::Drops(n) => {
            let (c, what) = if matches!(k, Kind::Errors(_)) { (r.d.rxe + r.d.txe, "errors") } else { (r.d.rxd + r.d.txd, "drops") };
            let v = r.per_min(c);
            let text = format!("{v:.0} {what} a minute (limit {n})");
            if v > *n { Cond::Yes(text) } else { Cond::No(text) }
        }
        Kind::Down => match r.state {
            LinkState::NoCarrier => Cond::Yes("no carrier".into()),
            LinkState::Unknown => Cond::Unknown("state unknown".into()),
            s => Cond::No(s.label().into()),
        },
        Kind::Flap { count, within } => {
            let text = format!("{flaps_recent} changes in {within} min (limit {count})");
            if flaps_recent > *count { Cond::Yes(text) } else { Cond::No(text) }
        }
        _ => Cond::Unknown(String::new()),
    }
}

/// Mb/s with sensible precision.
pub fn fmt_rate(v: f64) -> String {
    if v >= 100.0 {
        format!("{v:.0}")
    } else if v >= 1.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.3}")
    }
}

/// Check every rule against this sample's rows; `probe` runs the probes (gateway, dns,
/// internet). Returns the alerts that started or ended.
pub fn evaluate(cfg: &Config, rows: &[Row], st: &mut State, now: i64, probe: &mut dyn FnMut(&Kind) -> Cond, eg: Option<&Egressed>) -> Vec<Event> {
    let mut events = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for rule in &cfg.rules {
        if let Kind::Egress { what, program, after } = &rule.kind {
            // one-off: each new thing alerts once, and the profile has learned it by the next sample
            let key = format!("{}|", rule.text);
            seen.push(key.clone());
            let learned = i64::from(*after) * 86_400;
            let hits: Vec<&New> = eg
                .map(|g| {
                    g.news
                        .iter()
                        .filter(|n| &n.what == what && netegress::matches(program, &n.program, &n.unit) && now - if *what == What::Program { g.started } else { n.program_first } >= learned)
                        .collect()
                })
                .unwrap_or_default();
            let a = st.alerts.entry(key).or_insert_with(|| Alert { rule: rule.text.clone(), ..Default::default() });
            a.checked = now;
            let learning = eg.map(|g| now - g.started < learned).unwrap_or(true);
            if hits.is_empty() {
                if a.value.is_empty() || a.value.starts_with("learning") {
                    a.value = if learning { format!("learning until {}", crate::util::fmt_local(eg.map(|g| g.started).unwrap_or(now) + learned)) } else { "nothing new".into() };
                }
                continue;
            }
            for n in hits.iter().take(EGRESS_BURST) {
                let unit = if n.unit.is_empty() { String::new() } else { format!(" ({})", n.unit) };
                let says = match n.what {
                    What::Program => "connects out for the first time",
                    What::Port => "connects out on a new port",
                    What::Dest => "connects to a new address",
                };
                events.push(Event { t: now, kind: "alert".into(), rule: rule.text.clone(), iface: String::new(), msg: format!("{}{unit} {says}: {}", n.program, n.dest) });
            }
            if hits.len() > EGRESS_BURST {
                events.push(Event { t: now, kind: "alert".into(), rule: rule.text.clone(), iface: String::new(), msg: format!("and {} more new connection(s) out this minute ({})", hits.len() - EGRESS_BURST, rule.text) });
            }
            a.streak = a.streak.saturating_add(hits.len() as u32);
            a.since = now;
            a.value = events.last().map(|e| e.msg.clone()).unwrap_or_default();
            continue;
        }
        let mut checks: Vec<(String, Cond)> = Vec::new();
        if rule.kind.per_iface() {
            let mine: Vec<&Row> = rows.iter().filter(|r| rule.iface == "*" || r.iface == rule.iface).collect();
            if mine.is_empty() && rule.iface != "*" {
                // a named interface that is gone: down for a down rule, unknown for the rest
                let c = if rule.kind == Kind::Down && !st.last.contains_key(&rule.iface) { Cond::Yes("no such interface".into()) } else { Cond::Unknown("not sampled".into()) };
                checks.push((rule.iface.clone(), c));
            }
            for r in mine {
                let recent = match &rule.kind {
                    Kind::Flap { within, .. } => st.flaps.get(&r.iface).map(|v| v.iter().filter(|(t, _)| *t > now - i64::from(*within) * 60).map(|(_, n)| n).sum()).unwrap_or(0),
                    _ => 0,
                };
                checks.push((r.iface.clone(), check_row(&rule.kind, r, recent)));
            }
        } else {
            checks.push((String::new(), probe(&rule.kind)));
        }
        for (iface, cond) in checks {
            let key = format!("{}|{iface}", rule.text);
            seen.push(key.clone());
            let a = st.alerts.entry(key).or_insert_with(|| Alert { rule: rule.text.clone(), iface: iface.clone(), ..Default::default() });
            a.checked = now;
            let who = if iface.is_empty() { String::new() } else { format!("{iface}: ") };
            match cond {
                Cond::Yes(v) => {
                    a.streak = a.streak.saturating_add(1);
                    a.value = v.clone();
                    if !a.firing && a.streak >= rule.mins.max(1) {
                        a.firing = true;
                        a.since = now;
                        events.push(Event { t: now, kind: "alert".into(), rule: rule.text.clone(), iface: iface.clone(), msg: format!("{who}{v} ({})", rule.describe()) });
                    }
                }
                Cond::No(v) => {
                    if a.firing {
                        let mins = (now - a.since).max(0) / 60;
                        events.push(Event { t: now, kind: "clear".into(), rule: rule.text.clone(), iface: iface.clone(), msg: format!("{who}ended after {mins} min: {v} ({})", rule.describe()) });
                    }
                    a.firing = false;
                    a.streak = 0;
                    a.value = v;
                }
                Cond::Unknown(v) => a.value = if v.is_empty() { a.value.clone() } else { format!("not checked: {v}") },
            }
        }
    }
    // alerts whose rule is gone, or whose interface hasn't been seen for 10 minutes
    let texts: Vec<&str> = cfg.rules.iter().map(|r| r.text.as_str()).collect();
    let gone: Vec<String> = st.alerts.iter().filter(|(k, a)| !seen.contains(k) && (!texts.contains(&a.rule.as_str()) || now - a.checked > 600)).map(|(k, _)| k.clone()).collect();
    for k in gone {
        if let Some(a) = st.alerts.remove(&k)
            && a.firing
        {
            let why = if texts.contains(&a.rule.as_str()) { "the interface is gone" } else { "the rule was removed" };
            events.push(Event { t: now, kind: "clear".into(), rule: a.rule.clone(), iface: a.iface.clone(), msg: format!("{}ended: {why}", if a.iface.is_empty() { String::new() } else { format!("{}: ", a.iface) }) });
        }
    }
    events
}

// ---------------------------------------------------------------------------------- sample

/// What one sample did.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    pub t: i64,
    pub rows: Vec<Row>,
    pub events: Vec<Event>,
    pub rules: usize,
    /// The interfaces read: name, link state and speed.
    pub read: Vec<(String, LinkState, Option<u64>)>,
    /// Programs in the egress profile, and what was new in it this sample.
    pub egress_programs: usize,
    pub egress_new: usize,
    pub notes: Vec<String>,
    /// Day files removed (older than kept).
    pub pruned: Vec<String>,
}

/// Where a sample reads and writes: the real paths, or a temporary tree in the tests.
pub struct Paths {
    pub sys: PathBuf,
    pub data: PathBuf,
    pub rules: PathBuf,
    /// /proc, to name the processes holding connections.
    pub proc: PathBuf,
    /// `ss -tuanpH`'s output to use instead of running it (the tests).
    pub ss: Option<String>,
}

impl Paths {
    /// The system's.
    pub fn system() -> Paths {
        Paths { sys: "/sys/class/net".into(), data: DATA_DIR.into(), rules: RULES.into(), proc: "/proc".into(), ss: None }
    }
}

/// A directory of the panel's in DATA_DIR (captures, GeoIP databases, the RDAP cache), made with
/// `mode` when missing, DATA_DIR itself 0755 first: made in one go, the parent would take the
/// child's mode, and a 0700 DATA_DIR keeps everyone else from the monitor's history.
pub fn state_subdir(name: &str, mode: u32) -> Result<std::path::PathBuf, String> {
    ensure_dir(Path::new(DATA_DIR))?;
    let d = Path::new(DATA_DIR).join(name);
    if std::fs::symlink_metadata(&d).is_err() {
        std::fs::DirBuilder::new().mode(mode).create(&d).map_err(|e| format!("can't make {}: {e}", d.display()))?;
    }
    Ok(d)
}

/// The data directory as it must be to write into it as root: a real directory (not a link),
/// root's, writable by no one else. Made (0755) when missing.
fn ensure_dir(dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Err(_) => std::fs::DirBuilder::new().mode(0o755).create(dir).map_err(|e| format!("can't make {}: {e}", dir.display())),
        Ok(m) if !m.is_dir() => Err(format!("{} isn't a directory", dir.display())),
        Ok(m) if m.uid() != 0 || m.mode() & 0o022 != 0 => Err(format!("{} belongs to someone else or others can write to it: not used", dir.display())),
        Ok(_) => Ok(()),
    }
}

/// Open a file in the data directory to add to it (never through a link).
fn append(path: &Path, text: &str) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new().append(true).create(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Replace a file in the data directory (a new file renamed over it).
fn replace(path: &Path, text: &str) -> Result<(), String> {
    replace_mode(path, text, 0o644)
}

/// [`replace`] with the new file's mode.
fn replace_mode(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    let tmp = path.with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// Write node_exporter's textfile: a new file in `dir` (never through a link), renamed over
/// ctrlpanel_net.prom, so a scrape never reads half of one.
pub fn write_textfile(dir: &Path, text: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(format!("{}: not a directory", dir.display())),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let tmp = dir.join(format!(".ctrlpanel_net.prom.{}.{nanos:x}", std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let r = f.write_all(text.as_bytes()).map_err(|e| e.to_string()).and_then(|_| std::fs::rename(&tmp, dir.join("ctrlpanel_net.prom")).map_err(|e| e.to_string()));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// The state kept between samples.
pub fn load_state(data: &Path) -> State {
    std::fs::read_to_string(data.join("state.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// The rules file's text, if it is root's and no one else can write to it: the sampler runs as
/// root and the file decides which hosts it probes and how long data is kept.
pub fn trusted_rules(path: &Path) -> Result<Option<String>, String> {
    match std::fs::symlink_metadata(path) {
        Err(_) => Ok(None),
        Ok(m) if !m.is_file() => Err(format!("{} isn't a plain file: ignored", path.display())),
        Ok(m) if m.uid() != 0 || m.mode() & 0o022 != 0 => Err(format!("{} belongs to someone else or others can write to it: ignored", path.display())),
        Ok(_) => std::fs::read_to_string(path).map(Some).map_err(|e| format!("{}: {e}", path.display())),
    }
}

/// Write to the journal (or syslog): identifier ctrlpanel-netmon.
fn journal(warning: bool, msg: &str) {
    let Ok(m) = std::ffi::CString::new(sanitize(msg)) else { return };
    // SAFETY: the identifier is a static C string, the format a static "%s" given one string.
    unsafe {
        libc::openlog(c"ctrlpanel-netmon".as_ptr(), libc::LOG_PID, libc::LOG_DAEMON);
        libc::syslog(if warning { libc::LOG_WARNING } else { libc::LOG_NOTICE }, c"%s".as_ptr(), m.as_ptr());
        libc::closelog();
    }
}

/// The system's probes for the rules that send traffic.
pub fn system_probe(k: &Kind) -> Cond {
    use crate::sys::netdiag::{self as nd, ResolveTimeout};
    match k {
        Kind::Gateway(limit) => {
            let routes = nd::parse_proc_route(&crate::util::read("/proc/net/route"));
            let Some(r) = routes.iter().filter(|r| !r.gateway.is_empty()).min_by_key(|r| r.metric) else { return Cond::Unknown("no default gateway".into()) };
            let p = nd::ping(&r.gateway, Some(&r.dev), 3, None, false);
            if !p.error.is_empty() {
                return Cond::Unknown(p.error);
            }
            let loss = p.loss().unwrap_or(100.0);
            let text = format!("{loss:.0}% loss to {} on {}", r.gateway, r.dev);
            if loss > *limit { Cond::Yes(text) } else { Cond::No(text) }
        }
        Kind::Dns(name) => match (name.as_str(), 443u16).to_socket_addrs_timeout(Duration::from_secs(5)) {
            Ok(a) => Cond::No(format!("{name} resolves ({})", a.first().cloned().unwrap_or_default())),
            Err(e) => Cond::Yes(format!("{name} doesn't resolve: {e}")),
        },
        Kind::Internet => {
            for p in nd::PROBES_V4 {
                let addr = std::net::SocketAddr::new(p.parse().unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)), 443);
                if let Ok(ms) = nd::tcp_probe(addr, None, Duration::from_secs(3)) {
                    return Cond::No(format!("{addr} in {ms:.0} ms"));
                }
            }
            Cond::Yes("no TCP connection to 1.1.1.1 or 8.8.8.8 (port 443)".into())
        }
        _ => Cond::Unknown(String::new()),
    }
}

/// Take one sample at `now`: read the interfaces, write the rows, check the rules. With
/// `write` false nothing is written or sent to the journal (a dry run).
pub fn sample_at(p: &Paths, now: i64, write: bool, probe: &mut dyn FnMut(&Kind) -> Cond) -> Result<Report, String> {
    let mut rep = Report { t: now, ..Default::default() };
    if write {
        ensure_dir(&p.data)?;
    }
    // one sample at a time: a timer run and a manual one at the same moment. The other takes
    // milliseconds as a rule, so it is waited for a little.
    let _lock = if write {
        let f = std::fs::OpenOptions::new().write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(p.data.join(".lock")).map_err(|e| format!("lock: {e}"))?;
        use std::os::fd::AsRawFd;
        // SAFETY: f is an open file.
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if std::time::Instant::now() >= until {
                return Err("another sample is running".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Some(f)
    } else {
        None
    };
    let cfg = match trusted_rules(&p.rules) {
        Ok(t) => parse_config(&t.unwrap_or_default()),
        Err(e) => {
            rep.notes.push(e);
            Config::default()
        }
    };
    for (l, e) in &cfg.errors {
        rep.notes.push(format!("rules line {l}: {e}"));
    }
    rep.rules = cfg.rules.len();
    let mut st = load_state(&p.data);
    let reads = read_ifaces(&p.sys, &cfg.settings.ignore);
    // one that isn't watched, traffic, carrier or alerts, is worth a line
    let odd: Vec<String> = iface_names(&p.sys, &cfg.settings.ignore).iter().filter(|n| !recordable(n)).map(|n| sanitize(n)).collect();
    if !odd.is_empty() {
        rep.notes.push(format!("not recorded, their names can't be kept in the files: {}", odd.join(" ")));
    }
    rep.read = reads.iter().map(|r| (r.name.clone(), r.state, r.speed)).collect();
    let secs = now - st.t;
    if st.t > 0 && secs == 0 {
        return Err("a sample was taken this second already".into());
    }
    if st.t > 0 && secs < 0 {
        rep.notes.push(format!("the clock went back {}: the figures start again at the next sample", crate::util::fmt_duration(secs.unsigned_abs())));
        st.rewind(now);
    } else if st.t == 0 {
        rep.notes.push("first sample: the figures start at the next one".into());
    }
    for r in &reads {
        if let Some(prev) = st.last.get(&r.name).filter(|_| st.t > 0) {
            rep.rows.push(Row { t: now, iface: r.name.clone(), secs: secs.min(i64::from(u32::MAX)) as u32, d: r.c.since(prev), state: r.state, speed: r.speed });
        }
    }
    st.last = reads.iter().map(|r| (r.name.clone(), r.c)).collect();
    st.t = now;
    for r in &rep.rows {
        let v = st.flaps.entry(r.iface.clone()).or_default();
        if r.d.flaps > 0 {
            v.push((now, r.d.flaps));
        }
        v.retain(|(t, _)| *t > now - 86_400);
    }
    st.flaps.retain(|k, v| st.last.contains_key(k) && !v.is_empty());
    // the egress profile: who connects out, from one `ss`
    let mut eg = netegress::load(&p.data);
    let ss_text = match &p.ss {
        Some(t) => t.clone(),
        None if crate::util::which("ss") => crate::util::run_timeout(&["ss", "-tuanpH"], Duration::from_secs(10)).out,
        None => {
            rep.notes.push("ss isn't installed (iproute2): no egress profile".into());
            String::new()
        }
    };
    let (conns, unnamed) = netegress::capture(&ss_text, &p.proc);
    if eg.named == 0 {
        // the last alert of a profile of 0.6.6 can hold a program's text too
        st.alerts.iter_mut().filter(|(k, _)| k.starts_with("egress ")).for_each(|(_, a)| a.value.clear());
    }
    let news = netegress::observe(&mut eg, &conns, unnamed, now);
    netegress::prune(&mut eg, now, cfg.settings.keep);
    st.egress = EgressSummary::of(&eg);
    rep.egress_programs = eg.programs.len();
    rep.egress_new = news.len();
    rep.events = evaluate(&cfg, &rep.rows, &mut st, now, probe, Some(&Egressed { news: &news, started: eg.started }));
    st.started_total += rep.events.iter().filter(|e| e.kind == "alert").count() as u64;
    st.ended_total += rep.events.iter().filter(|e| e.kind == "clear").count() as u64;
    if !write {
        return Ok(rep);
    }
    if !rep.rows.is_empty() {
        append(&p.data.join(format!("{}.csv", utc_date(now))), &rep.rows.iter().map(Row::line).collect::<String>())?;
    }
    if !rep.events.is_empty() {
        let log = p.data.join("alerts.log");
        append(&log, &rep.events.iter().filter_map(|e| serde_json::to_string(e).ok()).map(|s| s + "\n").collect::<String>())?;
        if let Ok(text) = std::fs::read_to_string(&log) {
            let lines: Vec<&str> = text.lines().collect();
            if lines.len() > EVENTS_MAX * 2 {
                replace(&log, &(lines[lines.len() - EVENTS_MAX..].join("\n") + "\n"))?;
            }
        }
        for e in &rep.events {
            journal(e.kind == "alert", &format!("{} {}", if e.kind == "alert" { "ALERT" } else { "CLEAR" }, e.msg));
        }
    }
    replace(&p.data.join("state.json"), &serde_json::to_string(&st).map_err(|e| e.to_string())?)?;
    // who talks to whom: root's alone
    replace_mode(&p.data.join("egress.json"), &serde_json::to_string(&eg).map_err(|e| e.to_string())?, 0o600)?;
    if let Some(dir) = &cfg.settings.textfile
        && let Err(e) = write_textfile(Path::new(dir), &crate::sys::netmetrics::render(&p.sys, &p.data, &cfg.settings.ignore))
    {
        rep.notes.push(format!("textfile: {e}"));
    }
    // days older than kept: by name, so a clock set back never removes today's
    let oldest = utc_date(now - i64::from(cfg.settings.keep) * 86_400);
    for (date, path, _) in day_files(&p.data) {
        if date < oldest && std::fs::remove_file(&path).is_ok() {
            rep.pruned.push(date);
        }
    }
    Ok(rep)
}

/// One sample of this system, now.
pub fn sample(write: bool) -> Result<Report, String> {
    if write && !crate::util::is_root() {
        return Err("a sample writes to /var/lib/ctrlpanel-net: it needs root (--dry-run to see it)".into());
    }
    sample_at(&Paths::system(), crate::util::now_epoch() as i64, write, &mut system_probe)
}

/// The recent alert events, oldest first.
pub fn events(data: &Path) -> Vec<Event> {
    std::fs::read_to_string(data.join("alerts.log"))
        .map(|t| t.lines().filter_map(|l| serde_json::from_str::<Event>(l).ok()).map(|mut e| {
            e.msg = sanitize(&e.msg);
            e.rule = sanitize(&e.rule);
            e.iface = sanitize(&e.iface);
            e
        }).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------- status

/// Whether monitoring runs, and what it has.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    /// systemd is PID 1 here.
    pub systemd: bool,
    /// What runs the samples: "timer", "cron", or empty (off).
    pub via: String,
    /// The timer is enabled (or the cron line is there).
    pub enabled: bool,
    /// The timer is running (or cron is installed).
    pub active: bool,
    /// When the last sample was taken.
    pub last: Option<i64>,
    /// Days stored, and their size.
    pub days: usize,
    pub bytes: u64,
    pub first_day: String,
    /// The rules file exists.
    pub rules_file: bool,
    /// Why it isn't used, if it isn't.
    pub rules_problem: String,
    pub config: Config,
    /// The alerts' state, by rule and interface.
    pub alerts: Vec<Alert>,
    /// The last events, oldest first.
    pub events: Vec<Event>,
    /// Interfaces in the last sample.
    pub ifaces: Vec<String>,
    /// The egress profile in numbers (from the shared state).
    pub egress: EgressSummary,
    /// The Prometheus endpoint.
    pub endpoint: crate::sys::netmetrics::Endpoint,
}

impl Status {
    /// Alerts firing now.
    pub fn firing(&self) -> Vec<&Alert> {
        self.alerts.iter().filter(|a| a.firing).collect()
    }
    /// One line for the header.
    pub fn summary(&self) -> String {
        let on = match (self.via.as_str(), self.enabled && self.active) {
            ("", _) => "Monitoring is off".to_string(),
            (via, true) => format!("Monitoring is on ({via}, every minute)"),
            (via, false) => format!("Monitoring is set up ({via}) but not running"),
        };
        let last = self.last.map(|t| format!("; last sample {}", ago(crate::util::now_epoch() as i64 - t))).unwrap_or_default();
        let kept = if self.days > 0 { format!("; {} day(s) stored ({}), kept {}", self.days, crate::util::fmt_bytes(self.bytes), self.config.settings.keep) } else { String::new() };
        format!("{on}{last}{kept}")
    }
}

/// "12 s ago", "5 min ago", "3 h ago", "2 days ago".
pub fn ago(secs: i64) -> String {
    match secs.max(0) {
        s if s < 90 => format!("{s} s ago"),
        s if s < 5_400 => format!("{} min ago", s / 60),
        s if s < 172_800 => format!("{} h ago", s / 3_600),
        s => format!("{} days ago", s / 86_400),
    }
}

/// Read the state of monitoring.
pub fn status(ctx: &Ctx) -> Status {
    let mut st = Status { systemd: ctx.exists("/run/systemd/system"), ..Default::default() };
    let data = ctx.root.p(DATA_DIR);
    if ctx.exists(TIMER) {
        st.via = "timer".into();
        if st.systemd {
            st.enabled = ctx.cmd(&["systemctl", "is-enabled", TIMER_UNIT]).out.trim() == "enabled";
            st.active = ctx.cmd(&["systemctl", "is-active", TIMER_UNIT]).out.trim() == "active";
        }
    } else if ctx.exists(CRON) {
        st.via = "cron".into();
        st.enabled = true;
        st.active = ["cron", "crond", "cronie"].iter().any(|b| ctx.have(b));
    }
    match trusted_rules(&ctx.root.p(RULES)) {
        Ok(Some(t)) => {
            st.rules_file = true;
            st.config = parse_config(&t);
        }
        Ok(None) => st.config = Config::default(),
        Err(e) => {
            st.rules_file = true;
            st.rules_problem = e;
        }
    }
    let days = day_files(&data);
    st.days = days.len();
    st.bytes = days.iter().map(|d| d.2).sum();
    st.first_day = days.first().map(|d| d.0.clone()).unwrap_or_default();
    let state = load_state(&data);
    st.last = (state.t > 0).then_some(state.t);
    st.ifaces = state.last.keys().cloned().collect();
    st.egress = state.egress.clone();
    st.endpoint = crate::sys::netmetrics::endpoint(ctx);
    st.alerts = state.alerts.into_values().map(|mut a| {
        a.value = sanitize(&a.value);
        a
    }).collect();
    let ev = events(&data);
    st.events = ev[ev.len().saturating_sub(200)..].to_vec();
    st
}

// ----------------------------------------------------------------------------------- plans

/// This binary's path, if the timer may run it as root every minute: it and every directory
/// above it belong to root and no one else can write to them, and the path needs no quoting in a
/// unit file or a cron line.
pub fn trusted_exe() -> Result<String, String> {
    let exe = std::env::current_exe().and_then(std::fs::canonicalize).map_err(|e| format!("can't find this program's path: {e}"))?;
    trusted_path(&exe)
}

/// [`trusted_exe`]'s test of a path.
pub fn trusted_path(exe: &Path) -> Result<String, String> {
    let s = exe.to_string_lossy().into_owned();
    if !s.starts_with('/') || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b)) {
        return Err(format!("{}: a path with spaces or other characters a unit file would need quoted", sanitize(&s)));
    }
    let mut p = Some(exe);
    while let Some(x) = p {
        let m = std::fs::metadata(x).map_err(|e| format!("{}: {e}", x.display()))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!(
                "the panel runs from {s}, and {} {}: the timer would run it as root every minute. Install it where only root can change it first (the package, or install -m 755 ctrlpanel /usr/local/bin/)",
                x.display(),
                if m.uid() != 0 { "belongs to another user" } else { "others can write to" }
            ));
        }
        p = x.parent();
    }
    Ok(s)
}

/// The service the timer starts: one sample, at low priority, with the file system read-only
/// but for its own directory (and node_exporter's textfile directory, when set), and no more
/// than it uses: root's ownership of that directory; CAP_NET_RAW for ping (the gateway rule);
/// CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH for `ss -p` to name other users' processes (it reads
/// their /proc/PID/fd), with ptrace itself refused by the syscall filter (@debug); the sockets
/// it opens (UNIX for the journal, INET and INET6 for the probes, NETLINK for ss and
/// getaddrinfo). Every directive is in systemd 239 (RHEL 8), the oldest systemd the panel is
/// tested on.
pub fn service_text(exe: &str, textfile: Option<&str>) -> String {
    let rw = textfile.map(|d| format!("ReadWritePaths=-{d}\n")).unwrap_or_default();
    format!(
        "# written by ctrlpanel: a sample of every interface and the alert rules ({RULES})
[Unit]
Description=ctrlpanel network monitor: one sample and the alert rules
Documentation=man:ctrlpanel(1)
ConditionFileIsExecutable={exe}

[Service]
Type=oneshot
ExecStart={exe} net sample
Nice=10
IOSchedulingClass=idle
StateDirectory=ctrlpanel-net
StateDirectoryMode=0755
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictRealtime=yes
LockPersonality=yes
PrivateDevices=yes
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @raw-io @reboot @swap
CapabilityBoundingSet=CAP_NET_RAW CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
{rw}"
    )
}

/// The timer: at second 0 of every minute, within a second.
pub const TIMER_TEXT: &str = "# written by ctrlpanel
[Unit]
Description=ctrlpanel network monitor, every minute

[Timer]
OnCalendar=minutely
AccuracySec=1s

[Install]
WantedBy=timers.target
";

/// Turn monitoring on: the rules file (if there is none), the data directory, and the timer (or
/// the cron line).
pub fn on_plan(ctx: &Ctx, st: &Status) -> Result<Plan, String> {
    let exe = trusted_exe()?;
    if !st.via.is_empty() && st.enabled && st.active {
        // on: only the service to bring up to date (a newer panel's sandbox, a textfile directory)
        let want = service_text(&exe, st.config.settings.textfile.as_deref());
        if st.via != "timer" || ctx.file(SERVICE).as_deref() == Some(want.as_str()) {
            return Err("monitoring is on already".into());
        }
        let mut plan = Plan::new("Update the network monitor's service (this version's sandbox and paths)", "netmon");
        plan.steps.push(Step::Write { path: SERVICE.into(), content: want, mode: 0o644 });
        plan.after.push(owned(&["systemctl", "daemon-reload"]));
        plan.notes.push("from the next sample".into());
        return Ok(plan);
    }
    let mut plan = Plan::new("Monitor the network: a sample of every interface each minute, and the alert rules", "netmon");
    if !ctx.exists("/etc/ctrlpanel") {
        plan.steps.push(Step::Mkdir { path: "/etc/ctrlpanel".into(), mode: 0o755 });
    }
    if !ctx.exists(RULES) {
        plan.steps.push(Step::Write { path: RULES.into(), content: DEFAULT_RULES.into(), mode: 0o644 });
    }
    if !ctx.exists(DATA_DIR) {
        plan.steps.push(Step::Mkdir { path: DATA_DIR.into(), mode: 0o755 });
    }
    if st.systemd {
        plan.steps.push(Step::Write { path: SERVICE.into(), content: service_text(&exe, st.config.settings.textfile.as_deref()), mode: 0o644 });
        plan.steps.push(Step::Write { path: TIMER.into(), content: TIMER_TEXT.into(), mode: 0o644 });
        plan.steps.push(Step::Run { argv: owned(&["systemctl", "daemon-reload"]), undo: None });
        plan.steps.push(crate::sys::systemd::start_step(TIMER_UNIT, crate::sys::systemd::Now { enabled: st.enabled, active: st.active }));
        plan.after.push(owned(&["systemctl", "daemon-reload"]));
    } else {
        if !ctx.exists("/etc/cron.d") || !["cron", "crond", "cronie"].iter().any(|b| ctx.have(b)) {
            return Err("systemd isn't running here and there is no cron (/etc/cron.d and a cron daemon) to run the samples".into());
        }
        plan.steps.push(Step::Write { path: CRON.into(), content: format!("# written by ctrlpanel: a sample of every interface each minute, and the alert rules\n* * * * * root [ -x {exe} ] && {exe} net sample >/dev/null 2>&1\n"), mode: 0o644 });
    }
    let n = st.ifaces.len().max(read_ifaces(&ctx.root.p("/sys/class/net"), &st.config.settings.ignore).len()).max(1) as u64;
    plan.notes.push(format!("each minute, {exe} net sample reads /sys/class/net and adds a line per interface to {DATA_DIR} (about {} a day for {n} interface(s), kept {} days)", crate::util::fmt_bytes(n * 1440 * 75), st.config.settings.keep));
    plan.notes.push(format!("alerts go to the journal (journalctl -t ctrlpanel-netmon) when they start and when they end; the rules are in {RULES}"));
    plan.notes.push("the first figures come one minute after the first sample".into());
    Ok(plan)
}

/// Turn monitoring off; the samples and the rules stay.
pub fn off_plan(st: &Status) -> Result<Plan, String> {
    let mut plan = Plan::new("Stop monitoring the network (the samples and the rules stay)", "netmon");
    match st.via.as_str() {
        "timer" => {
            if st.systemd && (st.enabled || st.active) {
                plan.steps.push(crate::sys::systemd::stop_step(TIMER_UNIT, crate::sys::systemd::Now { enabled: st.enabled, active: st.active }));
            }
            plan.steps.push(Step::Remove { path: TIMER.into() });
            plan.steps.push(Step::Remove { path: SERVICE.into() });
            if st.systemd {
                plan.after.push(owned(&["systemctl", "daemon-reload"]));
            }
        }
        "cron" => plan.steps.push(Step::Remove { path: CRON.into() }),
        _ => return Err("monitoring is off".into()),
    }
    plan.notes.push(format!("{} day(s) stay in {DATA_DIR}, and the rules in {RULES}", st.days));
    Ok(plan)
}

/// Add, change or remove a rule: `line` is the rule's line to change or remove (None to add),
/// `new` its new text (None to remove).
pub fn rule_plan(ctx: &Ctx, line: Option<usize>, new: Option<&str>) -> Result<Plan, String> {
    let text = ctx.file(RULES).unwrap_or_else(|| DEFAULT_RULES.lines().filter(|l| l.starts_with('#')).collect::<Vec<_>>().join("\n") + "\n");
    let new = match new {
        Some(n) => {
            let n = n.split_whitespace().collect::<Vec<_>>().join(" ");
            parse_rule(&n)?;
            Some(n)
        }
        None => None,
    };
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let title = match (line, &new) {
        (None, Some(n)) => {
            if parse_config(&text).rules.iter().any(|r| &r.text == n) {
                return Err("that rule is there already".into());
            }
            lines.push(n.clone());
            format!("Add the network alert rule `{n}`")
        }
        (Some(l), _) => {
            // any line can be changed or removed, one that doesn't parse (a typo) too
            let old = lines.get(l.wrapping_sub(1)).cloned().ok_or("no such line in the rules")?;
            match &new {
                Some(n) => {
                    lines[l - 1] = n.clone();
                    format!("Change the network alert rule `{}` to `{n}`", old.trim())
                }
                None => {
                    lines.remove(l - 1);
                    format!("Remove the network alert rule `{}`", old.trim())
                }
            }
        }
        (None, None) => return Err("nothing to change".into()),
    };
    let mut plan = Plan::new(title, "netmon");
    if !ctx.exists("/etc/ctrlpanel") {
        plan.steps.push(Step::Mkdir { path: "/etc/ctrlpanel".into(), mode: 0o755 });
    }
    plan.steps.push(Step::Write { path: RULES.into(), content: lines.join("\n") + "\n", mode: 0o644 });
    plan.notes.push("checked from the next sample (each minute while monitoring is on)".into());
    if let Some((_, iface, _)) = new.as_deref().and_then(|n| parse_rule(n).ok()) {
        plan.notes.extend(crate::sys::manage::iface_note(ctx, &iface));
    }
    Ok(plan)
}

/// Keep `days` days of samples (the `keep` line).
pub fn keep_plan(ctx: &Ctx, days: u32) -> Result<Plan, String> {
    if !(1..=3650).contains(&days) {
        return Err("keep: a number of days from 1 to 3650".into());
    }
    let text = ctx.file(RULES).unwrap_or_else(|| DEFAULT_RULES.into());
    let mut found = false;
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            if l.split_whitespace().next() == Some("keep") && !found {
                found = true;
                format!("keep {days}")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(format!("keep {days}"));
    }
    let mut plan = Plan::new(format!("Keep {days} days of network samples"), "netmon");
    if !ctx.exists("/etc/ctrlpanel") {
        plan.steps.push(Step::Mkdir { path: "/etc/ctrlpanel".into(), mode: 0o755 });
    }
    plan.steps.push(Step::Write { path: RULES.into(), content: lines.join("\n") + "\n", mode: 0o644 });
    plan.notes.push(format!("older days go at the next sample (about {} a day per interface)", crate::util::fmt_bytes(1440 * 75)));
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[allow(clippy::too_many_arguments)] // one fake interface, every file of it
    fn iface(sys: &Path, name: &str, rx: u64, tx: u64, flags: &str, carrier: Option<&str>, flaps: u64, speed: &str) {
        let d = sys.join(name).join("statistics");
        std::fs::create_dir_all(&d).unwrap();
        for (k, v) in [("rx_bytes", rx), ("tx_bytes", tx), ("rx_packets", rx / 1000), ("tx_packets", tx / 1000), ("rx_errors", 0), ("tx_errors", 0), ("rx_dropped", 0), ("tx_dropped", 0)] {
            std::fs::write(d.join(k), format!("{v}\n")).unwrap();
        }
        std::fs::write(sys.join(name).join("flags"), format!("{flags}\n")).unwrap();
        if let Some(c) = carrier {
            std::fs::write(sys.join(name).join("carrier"), format!("{c}\n")).unwrap();
        }
        std::fs::write(sys.join(name).join("carrier_changes"), format!("{flaps}\n")).unwrap();
        std::fs::write(sys.join(name).join("speed"), format!("{speed}\n")).unwrap();
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ctrlpanel-netmon-{tag}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn counters_reset_and_globs() {
        let a = Counters { rx: 100, tx: 50, flaps: 2, ..Default::default() };
        let b = Counters { rx: 400, tx: 10, flaps: 3, ..Default::default() };
        // tx went down: reset, so the 10 it counts moved since
        assert_eq!(b.since(&a), Counters { rx: 300, tx: 10, flaps: 1, ..Default::default() });
        assert!(glob_match("veth*", "veth1a2b") && glob_match("*", "eth0") && glob_match("lo", "lo") && glob_match("f*r*", "fwpr100p0"));
        assert!(!glob_match("veth*", "eth0") && !glob_match("lo", "lo0") && !glob_match("tap*", "xtap"));
        assert!(recordable("eth0") && recordable("br-1a2b.10") && !recordable("a,b") && !recordable("") && !recordable("averyveryverylongname"));
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(1_798_000_000), "2026-12-23");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
        assert_eq!(utc_date(-86_400), "1969-12-31");
    }

    #[test]
    fn sparks_and_ranges() {
        assert_eq!(spark(&[0.0, 5.0, 10.0, -1.0]), "▁▅█ ");
        assert_eq!(spark(&[0.0, 0.0]), "▁▁");
        assert_eq!(spark(&[-1.0, -1.0]), "  ");
        assert_eq!((range_secs("7d"), range_secs("24h"), range_secs("2h")), (Some(604_800), Some(86_400), None));
    }

    #[test]
    fn rows_round_trip() {
        let r = Row { t: 1_798_000_000, iface: "eth0".into(), secs: 60, d: Counters { rx: 7_500_000, tx: 750_000, rxp: 5000, txp: 900, rxe: 1, txe: 2, rxd: 3, txd: 4, flaps: 1 }, state: LinkState::NoCarrier, speed: Some(1000) };
        assert_eq!(parse_row(&r.line()), Some(r.clone()));
        assert_eq!(r.mbps(), (1.0, 0.1));
        let none = Row { speed: None, state: LinkState::Up, ..r.clone() };
        assert_eq!(parse_row(&none.line()), Some(none));
        for bad in ["", "1,eth0", "x,eth0,60,1,1,1,1,1,1,1,1,1,u,", "1,eth0,0,1,1,1,1,1,1,1,1,1,u,", "1,a b,60,1,1,1,1,1,1,1,1,1,u,", "1,eth0,60,-1,1,1,1,1,1,1,1,1,u,"] {
            assert_eq!(parse_row(bad), None, "{bad}");
        }
    }

    #[test]
    fn rules_parse_and_refuse() {
        let ok = |s: &str| parse_rule(s).unwrap();
        assert_eq!(ok("rate eth0 rx above 900 for 5"), (Kind::Rate { dir: Dir::Rx, limit: 900.0, pct: false }, "eth0".into(), 5));
        assert_eq!(ok("rate * any above 90%"), (Kind::Rate { dir: Dir::Any, limit: 90.0, pct: true }, "*".into(), 1));
        assert_eq!(ok("errors * above 10 for 3"), (Kind::Errors(10.0), "*".into(), 3));
        assert_eq!(ok("drops wlan0 above 0"), (Kind::Drops(0.0), "wlan0".into(), 1));
        assert_eq!(ok("down eth1 for 2"), (Kind::Down, "eth1".into(), 2));
        assert_eq!(ok("flap * above 3 in 60"), (Kind::Flap { count: 3, within: 60 }, "*".into(), 1));
        assert_eq!(ok("gateway loss above 20 for 3"), (Kind::Gateway(20.0), String::new(), 3));
        assert_eq!(ok("dns example.org for 2"), (Kind::Dns("example.org".into()), String::new(), 2));
        assert_eq!(ok("internet"), (Kind::Internet, String::new(), 1));
        for bad in ["rate eth0 up above 9", "rate eth0 rx 900", "rate eth0 rx above 0%", "rate eth0 rx above 101%", "rate eth0 rx above x", "errors * above", "down", "down -x", "down a/b", "flap * above 3 for 5", "flap * above 3 in 0", "gateway above 5", "gateway loss above 100", "dns -oProxy", "dns a;b", "internet now", "rate eth0 rx above 9 for 0", "rate eth0 rx above 9 for 99999", "bogus", "rate eth0 rx above NaN", "rate eth0 rx above inf"] {
            assert!(parse_rule(bad).is_err(), "{bad}");
        }
        let c = parse_config(DEFAULT_RULES);
        assert!(c.errors.is_empty(), "{:?}", c.errors);
        assert_eq!(c.rules.len(), 5);
        assert_eq!(c.settings, Settings::default());
        let c = parse_config("keep 7\nignore lo docker*\nrate eth0 tx above 50 # note\nnonsense here\nkeep 0\n");
        assert_eq!((c.settings.keep, c.settings.ignore.clone(), c.rules.len()), (7, vec!["lo".to_string(), "docker*".into()], 1));
        assert_eq!(c.rules[0].text, "rate eth0 tx above 50");
        assert_eq!(c.errors.iter().map(|e| e.0).collect::<Vec<_>>(), vec![4, 5]);
    }

    #[test]
    fn alerts_fire_once_hold_and_clear() {
        let cfg = parse_config("rate eth0 rx above 10 for 3\ndown * for 1\ninternet for 2\n");
        let mut st = State::default();
        let row = |t: i64, mb: u64, state: LinkState| Row { t, iface: "eth0".into(), secs: 60, d: Counters { rx: mb * 1_000_000 / 8 * 60, ..Default::default() }, state, speed: None };
        let mut net = Cond::No("ok".into());
        let mut probe = |_: &Kind| net.clone();
        let mut all = Vec::new();
        // 20 Mb/s for 2 minutes: not yet
        for t in [60, 120] {
            all.extend(evaluate(&cfg, &[row(t, 20, LinkState::Up)], &mut st, t, &mut probe, None));
        }
        assert!(all.is_empty());
        // the third: it fires, once
        all.extend(evaluate(&cfg, &[row(180, 20, LinkState::Up)], &mut st, 180, &mut probe, None));
        all.extend(evaluate(&cfg, &[row(240, 25, LinkState::Up)], &mut st, 240, &mut probe, None));
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!((all[0].kind.as_str(), all[0].iface.as_str()), ("alert", "eth0"));
        assert!(all[0].msg.contains("receiving 20.0 Mb/s (limit 10.0)"), "{}", all[0].msg);
        // a gap row doesn't clear it or count
        let mut gap = row(900, 1, LinkState::Up);
        gap.secs = 600;
        assert!(evaluate(&cfg, &[gap], &mut st, 900, &mut probe, None).is_empty());
        // back under: cleared, with how long
        let ev = evaluate(&cfg, &[row(960, 1, LinkState::Up)], &mut st, 960, &mut probe, None);
        assert_eq!(ev.len(), 1);
        assert!(ev[0].kind == "clear" && ev[0].msg.contains("after 13 min"), "{:?}", ev[0]);
        // no carrier: down fires at once; set down on purpose: it clears, no new alert
        let ev = evaluate(&cfg, &[row(1020, 0, LinkState::NoCarrier)], &mut st, 1020, &mut probe, None);
        assert_eq!(ev.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), vec!["alert"]);
        let ev = evaluate(&cfg, &[row(1080, 0, LinkState::AdminDown)], &mut st, 1080, &mut probe, None);
        assert_eq!(ev.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), vec!["clear"]);
        // the internet probe: two failures in a row
        net = Cond::Yes("no TCP".into());
        let mut probe = |_: &Kind| net.clone();
        assert!(evaluate(&cfg, &[row(1140, 0, LinkState::Up)], &mut st, 1140, &mut probe, None).is_empty());
        let ev = evaluate(&cfg, &[row(1200, 0, LinkState::Up)], &mut st, 1200, &mut probe, None);
        assert_eq!((ev.len(), ev[0].iface.as_str()), (1, ""));
        // the rule removed while firing: cleared, saying so
        let fewer = parse_config("rate eth0 rx above 10 for 3\n");
        let ev = evaluate(&fewer, &[row(1260, 0, LinkState::Up)], &mut st, 1260, &mut probe, None);
        assert!(ev.iter().any(|e| e.kind == "clear" && e.msg.contains("rule was removed")), "{ev:?}");
    }

    #[test]
    fn egress_rules_learn_then_alert_once_per_new_thing() {
        let cfg = parse_config("egress new-program after 7\negress new-port nginx after 0\negress new-dest /usr/sbin/nginx after 0\n");
        assert!(cfg.errors.is_empty(), "{:?}", cfg.errors);
        for bad in ["egress new-dest *", "egress new-port", "egress new-program after 400", "egress new-thing", "egress new-program nginx"] {
            assert!(!parse_config(bad).errors.is_empty(), "{bad}");
        }
        let mut st = State::default();
        let mut probe = |_: &Kind| Cond::Unknown(String::new());
        let day = 86_400;
        let new = |what: What, program: &str, unit: &str, dest: &str, first: i64| New { what, program: program.into(), unit: unit.into(), dest: dest.into(), program_first: first };
        // a day into learning: a new program is quiet, and the rule says until when
        let news = vec![new(What::Program, "/usr/bin/openssl", "", "tcp 192.0.2.9:8080", day)];
        let ev = evaluate(&cfg, &[], &mut st, day, &mut probe, Some(&Egressed { news: &news, started: 0 }));
        assert!(ev.is_empty(), "{ev:?}");
        assert!(st.alerts["egress new-program after 7|"].value.starts_with("learning until"));
        // nginx (by its unit's name) on a new port and to a new address: one alert per rule
        let news = vec![new(What::Port, "/usr/sbin/nginx", "nginx.service", "tcp 198.51.100.7:14433", 2 * day), new(What::Dest, "/usr/sbin/nginx", "nginx.service", "tcp 198.51.100.7:14433", 2 * day)];
        let ev = evaluate(&cfg, &[], &mut st, 3 * day, &mut probe, Some(&Egressed { news: &news, started: 0 }));
        assert_eq!(ev.iter().map(|e| (e.rule.as_str(), e.msg.as_str())).collect::<Vec<_>>(), vec![
            ("egress new-port nginx after 0", "/usr/sbin/nginx (nginx.service) connects out on a new port: tcp 198.51.100.7:14433"),
            ("egress new-dest /usr/sbin/nginx after 0", "/usr/sbin/nginx (nginx.service) connects to a new address: tcp 198.51.100.7:14433"),
        ]);
        // learned: 7 new programs at once, 5 alerts and one that counts the rest; never a clear
        let news: Vec<New> = (0..7).map(|i| new(What::Program, &format!("/tmp/p{i}"), "", "tcp 192.0.2.1:443", 8 * day)).collect();
        let ev = evaluate(&cfg, &[], &mut st, 8 * day, &mut probe, Some(&Egressed { news: &news, started: 0 }));
        assert_eq!(ev.len(), 6, "{ev:?}");
        assert!(ev[5].msg.starts_with("and 2 more new connection(s) out"), "{}", ev[5].msg);
        let a = &st.alerts["egress new-program after 7|"];
        assert_eq!((a.streak, a.since, a.firing), (7, 8 * day, false));
        // the next sample with nothing new: no events, the last one stays shown
        let ev = evaluate(&cfg, &[], &mut st, 8 * day + 60, &mut probe, Some(&Egressed { news: &[], started: 0 }));
        assert!(ev.is_empty() && st.alerts["egress new-program after 7|"].value.starts_with("and 2 more"));
        // a rule removed: its entry goes without a clear event
        let fewer = parse_config("egress new-port nginx after 0\n");
        let ev = evaluate(&fewer, &[], &mut st, 9 * day, &mut probe, Some(&Egressed { news: &[], started: 0 }));
        assert!(ev.is_empty(), "{ev:?}");
        assert!(!st.alerts.contains_key("egress new-program after 7|"));
    }

    #[test]
    fn percent_of_speed_and_flaps() {
        let cfg = parse_config("rate * tx above 50%\nflap * above 2 in 10\n");
        let mut st = State::default();
        let mut probe = |_: &Kind| Cond::Unknown(String::new());
        let r = |t: i64, speed: Option<u64>, flaps: u64| Row { t, iface: "eth0".into(), secs: 60, d: Counters { tx: 600 * 1_000_000 / 8 * 60, flaps, ..Default::default() }, state: LinkState::Up, speed };
        // 600 Mb/s on a 1000 Mb/s link: above 50%
        let ev = evaluate(&cfg, &[r(60, Some(1000), 0)], &mut st, 60, &mut probe, None);
        assert_eq!(ev.len(), 1);
        // no speed known: not checked, still firing (unknown changes nothing)
        assert!(evaluate(&cfg, &[r(120, None, 0)], &mut st, 120, &mut probe, None).is_empty());
        assert!(st.alerts.values().any(|a| a.firing && a.value.contains("not checked")));
        // flaps come from the state's ring, filled by the sampler
        st.flaps.insert("eth0".into(), vec![(150, 2), (170, 1)]);
        let ev = evaluate(&cfg, &[r(180, Some(10_000), 1)], &mut st, 180, &mut probe, None);
        assert!(ev.iter().any(|e| e.kind == "alert" && e.msg.contains("3 changes in 10 min")), "{ev:?}");
    }

    /// Two samples at the same moment, the timer's and one by hand: the second waits for the first, and
    /// gives up on one that takes long.
    #[test]
    fn a_sample_waits_for_another() {
        use std::os::fd::AsRawFd;
        if !crate::util::is_root() {
            return; // a data directory that isn't root's is refused
        }
        let root = tmp("lock");
        let (sys, data) = (root.join("sys"), root.join("data"));
        iface(&sys, "eth0", 1, 1, "0x1003", Some("1"), 1, "1000");
        std::fs::create_dir_all(&data).unwrap();
        let p = Paths { sys, data: data.clone(), rules: root.join("rules.conf"), proc: root.join("proc"), ss: Some(String::new()) };
        let hold = |ms: u64| {
            let f = std::fs::File::create(data.join(".lock")).unwrap();
            // SAFETY: f is an open file.
            assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) }, 0);
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(ms));
                drop(f);
            })
        };
        let mut probe = |_: &Kind| Cond::Unknown(String::new());
        let t = hold(300);
        let r = sample_at(&p, 1_798_000_000, true, &mut probe);
        assert!(r.is_ok(), "{:?}", r.err());
        t.join().unwrap();
        let t = hold(3500);
        assert_eq!(sample_at(&p, 1_798_000_060, true, &mut probe).unwrap_err(), "another sample is running");
        t.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sample_writes_rows_state_and_prunes() {
        let root = tmp("sample");
        let sys = root.join("sys");
        let data = root.join("data");
        let rules = root.join("rules.conf");
        std::fs::write(&rules, "keep 2\nignore lo veth*\nrate eth0 rx above 1 for 1\n").unwrap();
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o644)).unwrap();
        iface(&sys, "eth0", 1_000_000, 500, "0x1003", Some("1"), 1, "1000");
        iface(&sys, "lo", 5, 5, "0x9", None, 0, "-1");
        iface(&sys, "veth9", 5, 5, "0x1003", Some("1"), 0, "10000");
        iface(&sys, "eth1", 0, 0, "0x1002", None, 0, "-1");
        let p = Paths { sys: sys.clone(), data: data.clone(), rules: rules.clone(), proc: root.join("proc"), ss: Some(String::new()) };
        let mut probe = |_: &Kind| Cond::Unknown(String::new());
        // an old day file to prune (keep 2)
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("2020-01-01.csv"), "").unwrap();
        let t0 = 1_798_000_000;
        let owned_by_root = crate::util::is_root();
        let r1 = sample_at(&p, t0, true, &mut probe);
        if !owned_by_root {
            // as a user the temporary directory isn't root's: refused, as it must be
            assert!(r1.unwrap_err().contains("someone else"));
            return;
        }
        let r1 = r1.unwrap();
        assert!(r1.rows.is_empty() && r1.notes.iter().any(|n| n.contains("first sample")));
        assert!(!r1.notes.iter().any(|n| n.contains("not recorded")), "{:?}", r1.notes);
        assert_eq!(r1.pruned, vec!["2020-01-01".to_string()]);
        // an interface the files can't name isn't watched, and the sample says so
        iface(&sys, "a,b", 5, 5, "0x1003", Some("1"), 0, "-1");
        iface(&sys, "c\x1b[2J", 5, 5, "0x1003", Some("1"), 0, "-1");
        let odd = sample_at(&p, t0 + 30, false, &mut probe).unwrap();
        assert!(odd.notes.iter().any(|n| n == "not recorded, their names can't be kept in the files: a,b c\u{FFFD}[2J"), "{:?}", odd.notes);
        // a minute later eth0 received 7.5 MB (1 Mb/s): rows for eth0 and eth1, not lo or veth9
        iface(&sys, "eth0", 8_500_000, 500, "0x1003", Some("0"), 2, "1000");
        let r2 = sample_at(&p, t0 + 60, true, &mut probe).unwrap();
        assert_eq!(r2.rows.iter().map(|r| r.iface.as_str()).collect::<Vec<_>>(), vec!["eth0", "eth1"]);
        assert_eq!((r2.rows[0].d.rx, r2.rows[0].state, r2.rows[0].d.flaps, r2.rows[1].state), (7_500_000, LinkState::NoCarrier, 1, LinkState::AdminDown));
        // 1.0 Mb/s isn't above 1: no alert
        assert!(r2.events.is_empty());
        let rows = load(&data, t0, t0 + 120);
        assert_eq!(rows, r2.rows);
        // the same second again: refused, nothing written
        assert!(sample_at(&p, t0 + 60, true, &mut probe).is_err());
        // the counter reset (eth0 made again): what it counts now is what moved
        iface(&sys, "eth0", 4_000_000, 0, "0x1003", Some("1"), 0, "1000");
        let r3 = sample_at(&p, t0 + 120, true, &mut probe).unwrap();
        assert_eq!(r3.rows[0].d.rx, 4_000_000);
        assert_eq!(r3.events.len(), 0);
        // a busier minute fires, into the log
        iface(&sys, "eth0", 4_000_000 + 30_000_000, 0, "0x1003", Some("1"), 0, "1000");
        let r4 = sample_at(&p, t0 + 180, true, &mut probe).unwrap();
        assert_eq!(r4.events.len(), 1);
        assert_eq!(events(&data).len(), 1);
        // the clock was two hours ahead for that one and is set right: sampling goes on, from a new
        // baseline, instead of waiting for the time to come round again
        let ahead = data.join("state.json");
        let kept = std::fs::read_to_string(&ahead).unwrap();
        let mut st = load_state(&data);
        st.t += 7200;
        st.flaps.insert("eth0".into(), vec![(t0 + 7300, 9)]);
        st.alerts.values_mut().for_each(|a| (a.since, a.checked) = (a.since + 7200, a.checked + 7200));
        std::fs::write(&ahead, serde_json::to_string(&st).unwrap()).unwrap();
        let back = sample_at(&p, t0 + 190, true, &mut probe).unwrap();
        assert!(back.rows.is_empty() && back.notes.iter().any(|n| n.contains("the clock went back 1h 59m")), "{:?}", back.notes);
        let st = load_state(&data);
        assert_eq!((st.t, st.flaps.len()), (t0 + 190, 0));
        assert!(st.alerts.values().all(|a| a.since <= t0 + 190 && a.checked <= t0 + 190), "{:?}", st.alerts);
        iface(&sys, "eth0", 4_000_000 + 30_000_000 + 1000, 0, "0x1003", Some("1"), 0, "1000");
        let next = sample_at(&p, t0 + 200, false, &mut probe).unwrap();
        assert_eq!((next.rows[0].d.rx, next.rows[0].secs), (1000, 10));
        std::fs::write(&ahead, kept).unwrap();
        // the usage over the three minutes
        let u = usage(&load(&data, t0, t0 + 180), t0, t0 + 180, 3);
        let streamed = usage_from(&data, t0, t0 + 180, 3);
        assert_eq!(serde_json::to_string(&u).unwrap(), serde_json::to_string(&streamed).unwrap());
        let e0 = u.iter().find(|u| u.iface == "eth0").unwrap();
        assert_eq!((e0.rx, e0.secs, e0.flaps), (41_500_000, 180, 1));
        assert!((e0.rx_peak - 4.0).abs() < 0.01 && e0.rx_peak_at == t0 + 180, "{e0:?}");
        assert_eq!(e0.rx_series.len(), 3);
        // a rules file others can write to is ignored
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o666)).unwrap();
        let r5 = sample_at(&p, t0 + 240, false, &mut probe).unwrap();
        assert!(r5.notes.iter().any(|n| n.contains("others can write")) && r5.rules == 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plans_and_paths() {
        assert!(trusted_path(Path::new("/tmp")).is_err());
        assert!(trusted_path(Path::new("/usr/bin/with space")).is_err());
        assert!(trusted_path(Path::new("/usr/bin/a%b")).is_err());
        if crate::util::is_root() && Path::new("/usr/bin/env").exists() {
            assert!(trusted_path(&std::fs::canonicalize("/usr/bin/env").unwrap()).is_ok());
        }
        assert!(service_text("/usr/bin/ctrlpanel", None).contains("ExecStart=/usr/bin/ctrlpanel net sample\n"));
        // skipped, not failed every minute, once the program is removed
        assert!(service_text("/usr/bin/ctrlpanel", None).contains("\nConditionFileIsExecutable=/usr/bin/ctrlpanel\n"));
        assert!(service_text("/usr/bin/ctrlpanel", Some("/var/lib/node_exporter")).contains("\nReadWritePaths=-/var/lib/node_exporter\n"));
        assert!(TIMER_TEXT.contains("OnCalendar=minutely\nAccuracySec=1s\n"));
        let ctx = Ctx::fake(crate::fsys::Root(tmp("plans")), crate::distro::Family::Debian, &[]);
        let p = rule_plan(&ctx, None, Some("down   eth0  for 2")).unwrap();
        let Step::Write { content, .. } = p.steps.last().unwrap() else { panic!() };
        assert!(content.ends_with("down eth0 for 2\n") && content.starts_with("# ctrlpanel network alerts"));
        assert!(rule_plan(&ctx, None, Some("down")).is_err());
        assert!(keep_plan(&ctx, 0).is_err());
        let Step::Write { content, .. } = keep_plan(&ctx, 7).unwrap().steps.last().unwrap().clone() else { panic!() };
        assert!(content.contains("\nkeep 7\n") && !content.contains("keep 30"));
        assert!(off_plan(&Status::default()).is_err());
    }
}
