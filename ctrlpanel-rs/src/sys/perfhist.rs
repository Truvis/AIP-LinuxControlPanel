// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Performance history: what sysstat (sar) recorded, day by day, and whether it is recording.
//!
//! sysstat's collector (sadc, run by sa1) appends a sample to a daily file every 10 minutes;
//! sa2 removes the files older than HISTORY days once a day. What each distribution ships
//! (read from the packages: Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04, AlmaLinux 8, 9 and
//! 10, Fedora 44, Arch):
//!
//! | | configuration | data | kept | collecting after install |
//! |---|---|---|---|---|
//! | Debian, Ubuntu | /etc/sysstat/sysstat | /var/log/sysstat | 7 days | no: ENABLED="false" in /etc/default/sysstat, and the postinst disables the units to match (Ubuntu 26.04: true, checked by the units' ExecCondition) |
//! | RHEL family, Fedora | /etc/sysconfig/sysstat | /var/log/sa | 28 days | yes (preset enable) |
//! | Arch | /etc/conf.d/sysstat | /var/log/sa | 7 days | no (enable sysstat.service) |
//!
//! systemd runs it everywhere: sysstat.service (enabled into multi-user.target, `sa1 --boot`,
//! which writes the restart record) pulls in sysstat-collect.timer (`OnCalendar=*:00/10`,
//! `sa1 1 1`), sysstat-summary.timer (sa2, daily) and, from 12.7, sysstat-rotate.timer: the
//! timers are `WantedBy=sysstat.service`, so they start at boot only while it is enabled.
//! Debian's postinst re-applies ENABLED to the three units at every upgrade
//! (manage_systemd_services), and its config script reads ENABLED back from the file, so the
//! line is what to change.
//!
//! The days are read with `sadf -d -U FILE -- ACTIVITIES`: one block per activity, each with a
//! "# hostname;interval;timestamp;..." header, fields separated by semicolons, times in seconds
//! since the epoch; a reboot is a `LINUX-RESTART (N CPU)` record (sadf(1); the same in 11.7, 12.5,
//! 12.6 and 12.7). Columns are found by name: they differ between versions (-r's kbmemused
//! includes the cache before 12, -B's last columns, -d's svctm and dkB/s). `-p` gives disks
//! their names on 11.7 (dev253-0 otherwise). Files are saDD, or saYYYYMMDD once HISTORY is over
//! 28 (sadc -D); sa2 compresses those older than COMPRESSAFTER days with ZIP.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;
use crate::sys::troubleshoot::Sev;

/// The configuration file: Debian's, then the RHEL family's, then Arch's.
pub const CONFS: [&str; 3] = ["/etc/sysstat/sysstat", "/etc/sysconfig/sysstat", "/etc/conf.d/sysstat"];
/// Debian's on/off switch for the units and the cron job.
pub const DEBIAN_DEFAULT: &str = "/etc/default/sysstat";
/// The panel's drop-in for the sampling interval.
pub const DROPIN: &str = "/etc/systemd/system/sysstat-collect.timer.d/ctrlpanel.conf";
/// The intervals offered, in minutes (they divide an hour, so samples land on the same minutes
/// every hour).
pub const INTERVALS: [u32; 8] = [1, 2, 5, 10, 15, 20, 30, 60];
/// What the panel reads from each day.
pub const ACTIVITIES: [&str; 10] = ["-u", "-r", "-S", "-q", "-B", "-W", "-d", "-p", "-n", "DEV,EDEV"];
/// The units: the boot record and the timers it pulls in (rotate from 12.7).
pub const UNITS: [&str; 4] = ["sysstat.service", "sysstat-collect.timer", "sysstat-summary.timer", "sysstat-rotate.timer"];
/// Where packages put unit files.
const UNIT_DIRS: [&str; 2] = ["/usr/lib/systemd/system", "/lib/systemd/system"];

/// A sysstat unit, as systemd sees it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Unit {
    /// Its name.
    pub name: String,
    /// The package ships it.
    pub present: bool,
    /// `systemctl is-enabled` says enabled.
    pub enabled: bool,
    /// `systemctl is-active` says active.
    pub active: bool,
}

/// A day sysstat recorded.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Day {
    /// The file.
    pub path: String,
    /// Its date, YYYY-MM-DD (local).
    pub date: String,
    /// Its size in bytes.
    pub size: u64,
    /// The compression sa2 applied (xz, gz, bz2, zst...), when it did.
    pub zip: Option<String>,
    /// When it was last written (seconds since 1970).
    pub mtime: i64,
}

/// Whether sysstat records, how, and what it has.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    /// sadf is installed.
    pub installed: bool,
    /// "12.7.9".
    pub version: String,
    /// The configuration file in use, empty when there is none.
    pub conf: String,
    /// Where the days are (SA_DIR).
    pub dir: String,
    /// How many days sa2 keeps (HISTORY), 0 when unknown.
    pub history: u32,
    /// After how many days sa2 compresses a file (COMPRESSAFTER), 0 when unknown.
    pub compress_after: u32,
    /// ENABLED= in /etc/default/sysstat (Debian family), when the file is there.
    pub gate: Option<bool>,
    /// The collecting unit checks ENABLED itself (ExecCondition, Ubuntu 26.04).
    pub gated_units: bool,
    /// systemd runs this machine.
    pub systemd: bool,
    /// The units.
    pub units: Vec<Unit>,
    /// Minutes between samples, 0 when unknown.
    pub interval: u32,
    /// The panel's interval drop-in is there.
    pub dropin: bool,
    /// Samples are being taken.
    pub collecting: bool,
    /// They will be after a reboot too.
    pub at_boot: bool,
    /// Why not, or what to know.
    pub notes: Vec<String>,
    /// The days recorded, newest first.
    pub days: Vec<Day>,
}

impl Status {
    /// A unit by name.
    pub fn unit(&self, name: &str) -> Option<&Unit> {
        self.units.iter().find(|u| u.name == name && u.present)
    }

    /// One line: what records, how often, for how long, where.
    pub fn summary(&self) -> String {
        if !self.installed {
            return "sysstat isn't installed: no performance history is kept".into();
        }
        let state = if self.collecting { format!("recording every {} min", if self.interval > 0 { self.interval.to_string() } else { "?".into() }) } else { "not recording".into() };
        let keep = if self.history > 0 { format!(", kept {} days", self.history) } else { String::new() };
        format!("sysstat {} {state}{keep} in {} ({} day{} there)", self.version, self.dir, self.days.len(), if self.days.len() == 1 { "" } else { "s" })
    }
}

/// One sample: the averages sadc recorded over the interval that ended at `t`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Sample {
    /// When it was taken (seconds since 1970).
    pub t: i64,
    /// The seconds it covers.
    pub interval: u32,
    /// CPU busy %, all CPUs (100 - %idle).
    pub cpu: Option<f64>,
    /// % of CPU time waiting for I/O.
    pub iowait: Option<f64>,
    /// % of CPU time the hypervisor took.
    pub steal: Option<f64>,
    /// Memory in use %, from what is available (kbavail): the same meaning in every version.
    pub mem: Option<f64>,
    /// % of swap in use.
    pub swap: Option<f64>,
    /// Load average over 1 minute.
    pub load: Option<f64>,
    /// Tasks waiting to run.
    pub runq: Option<f64>,
    /// Tasks blocked on I/O.
    pub blocked: Option<f64>,
    /// Major page faults per second (pages read back from disk).
    pub majflt: Option<f64>,
    /// Pages swapped out per second.
    pub swapout: Option<f64>,
    /// The busiest disk's %util.
    pub disk: Option<f64>,
    /// Which disk that was.
    pub disk_dev: String,
    /// Its average wait per request, ms.
    pub disk_await: Option<f64>,
    /// Its average queue.
    pub disk_queue: Option<f64>,
    /// kB/s received, all interfaces but lo.
    pub net_rx: Option<f64>,
    /// kB/s sent.
    pub net_tx: Option<f64>,
    /// Errors and drops per second.
    pub net_err: Option<f64>,
}

/// A day's samples.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Series {
    /// The day, YYYY-MM-DD.
    pub date: String,
    /// The file read.
    pub path: String,
    /// The samples, oldest first.
    pub samples: Vec<Sample>,
    /// When the machine started (restart records).
    pub restarts: Vec<i64>,
    /// CPUs, from the last restart record (0 when there was none that day).
    pub cpus: u32,
}

/// A metric charted and colored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    Cpu,
    Iowait,
    Mem,
    Swap,
    Load,
    Disk,
    Net,
    NetErr,
    SwapOut,
}

impl Metric {
    /// Its value in a sample.
    pub fn of(self, s: &Sample) -> Option<f64> {
        match self {
            Metric::Cpu => s.cpu,
            Metric::Iowait => s.iowait,
            Metric::Mem => s.mem,
            Metric::Swap => s.swap,
            Metric::Load => s.load,
            Metric::Disk => s.disk,
            Metric::Net => match (s.net_rx, s.net_tx) {
                (None, None) => None,
                (a, b) => Some(a.unwrap_or(0.0) + b.unwrap_or(0.0)),
            },
            Metric::NetErr => s.net_err,
            Metric::SwapOut => s.swapout,
        }
    }

    /// The row label.
    pub fn label(self) -> &'static str {
        match self {
            Metric::Cpu => "CPU busy",
            Metric::Iowait => "I/O wait",
            Metric::Mem => "Memory",
            Metric::Swap => "Swap",
            Metric::Load => "Load",
            Metric::Disk => "Disk busy",
            Metric::Net => "Network",
            Metric::NetErr => "Net errors",
            Metric::SwapOut => "Swapping",
        }
    }

    /// A value, with its unit.
    pub fn fmt(self, v: f64) -> String {
        match self {
            Metric::Load => format!("{v:.2}"),
            Metric::Net => fmt_kbs(v),
            Metric::NetErr | Metric::SwapOut => format!("{v:.1}/s"),
            _ => format!("{v:.0}%"),
        }
    }

    /// How bad a value is, with the Troubleshoot section's thresholds (the USE grid's: CPU over
    /// 90% busy, a run queue over the CPU count, a disk over 60% busy, any swapping or interface
    /// error) and a few for what only history has (memory nearly all in use, 20% I/O wait).
    pub fn sev(self, v: f64, cpus: u32) -> Option<Sev> {
        let cpus = f64::from(cpus.max(1));
        match self {
            Metric::Cpu => (v > 90.0).then_some(Sev::Warn),
            Metric::Iowait => (v > 20.0).then_some(Sev::Warn),
            Metric::Mem => {
                if v > 95.0 {
                    Some(Sev::Critical)
                } else {
                    (v > 85.0).then_some(Sev::Warn)
                }
            }
            // swap in use is no trouble by itself: swapping (SwapOut) is
            Metric::Swap => None,
            Metric::Load => {
                if v > 2.0 * cpus {
                    Some(Sev::Critical)
                } else {
                    (v > cpus).then_some(Sev::Warn)
                }
            }
            Metric::Disk => {
                if v > 90.0 {
                    Some(Sev::Critical)
                } else {
                    (v > 60.0).then_some(Sev::Warn)
                }
            }
            Metric::Net => None,
            Metric::NetErr | Metric::SwapOut => (v > 0.0).then_some(Sev::Warn),
        }
    }
}

/// kB/s, scaled.
pub fn fmt_kbs(v: f64) -> String {
    if v >= 1024.0 * 1024.0 {
        format!("{:.1} GB/s", v / 1024.0 / 1024.0)
    } else if v >= 1024.0 {
        format!("{:.1} MB/s", v / 1024.0)
    } else if v >= 10.0 || v == 0.0 {
        format!("{v:.0} kB/s")
    } else {
        format!("{v:.1} kB/s")
    }
}

/// The highest value of a metric that day, and when.
pub fn peak(samples: &[Sample], m: Metric) -> Option<(f64, i64)> {
    samples.iter().filter_map(|s| m.of(s).map(|v| (v, s.t))).fold(None, |best, (v, t)| match best {
        Some((b, _)) if b >= v => best,
        _ => Some((v, t)),
    })
}

/// KEY=VALUE lines (shell syntax, quotes removed); comments and blank lines skipped.
pub fn kv(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            let v = v.split(" #").next().unwrap_or(v).trim();
            let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))).unwrap_or(v);
            Some((k.trim().to_string(), v.to_string()))
        })
        .collect()
}

/// The text with KEY set to VALUE: every line that sets it (not commented) replaced, since the
/// file is sourced and the last one wins; else appended.
pub fn set_kv(text: &str, key: &str, value: &str) -> String {
    let mut done = false;
    let mut out: Vec<String> = text
        .lines()
        .map(|l| {
            let t = l.trim_start();
            if !t.starts_with('#') && t.split_once('=').is_some_and(|(k, _)| k.trim() == key) {
                done = true;
                format!("{key}={value}")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !done {
        out.push(format!("{key}={value}"));
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// Minutes between the runs a timer's calendar spec gives: `*:00/10` and systemd's normalized
/// `*-*-* *:00/10:00` are 10; `hourly` and `*:00` are 60; 0 when it can't tell.
pub fn calendar_step(spec: &str) -> u32 {
    let spec = spec.trim();
    if spec == "hourly" {
        return 60;
    }
    let time = spec.split_whitespace().last().unwrap_or("");
    let parts: Vec<&str> = time.split(':').collect();
    if parts.len() < 2 {
        return 0;
    }
    let (hour, minute) = (parts[0], parts[1]);
    if let Some((_, step)) = minute.split_once('/') {
        return step.parse().unwrap_or(0);
    }
    if hour == "*" && minute.parse::<u32>().is_ok() {
        return 60;
    }
    0
}

/// The minutes from `systemctl show -p TimersCalendar`: "{ OnCalendar=*-*-* *:00/10:00 ;
/// next_elapse=... }" (the smallest when there are several).
pub fn timers_calendar(show: &str) -> u32 {
    show.split("OnCalendar=").skip(1).map(|s| calendar_step(s.split(';').next().unwrap_or(""))).filter(|m| *m > 0).min().unwrap_or(0)
}

/// The step of a cron schedule's minute field ("5-55/10"), 0 when there is none.
fn cron_step(line: &str) -> u32 {
    line.split_whitespace().next().and_then(|m| m.split_once('/')).and_then(|(_, s)| s.parse().ok()).unwrap_or(0)
}

/// What sysstat is doing here.
pub fn status(ctx: &Ctx) -> Status {
    let mut st = Status { installed: ctx.have("sadf"), ..Default::default() };
    st.version = ctx.cmd(&["sadf", "-V"]).out.lines().chain(ctx.cmd(&["sadf", "-V"]).err.lines()).find_map(|l| l.strip_prefix("sysstat version ").map(|v| v.trim().to_string())).unwrap_or_default();
    st.conf = CONFS.iter().find(|p| ctx.exists(p)).map(|p| p.to_string()).unwrap_or_default();
    let vars = if st.conf.is_empty() { HashMap::new() } else { kv(&ctx.file(&st.conf).unwrap_or_default()) };
    st.dir = vars.get("SA_DIR").cloned().filter(|d| !d.is_empty()).unwrap_or_else(|| if ctx.exists("/var/log/sysstat") { "/var/log/sysstat".into() } else { "/var/log/sa".into() });
    st.history = vars.get("HISTORY").and_then(|v| v.parse().ok()).unwrap_or(0);
    st.compress_after = vars.get("COMPRESSAFTER").and_then(|v| v.parse().ok()).unwrap_or(0);
    st.gate = ctx.file(DEBIAN_DEFAULT).map(|t| kv(&t).get("ENABLED").is_some_and(|v| v == "true"));
    st.systemd = ctx.exists("/run/systemd/system");
    let unit_text = |name: &str| UNIT_DIRS.iter().find_map(|d| ctx.file(&format!("{d}/{name}")));
    st.gated_units = unit_text("sysstat-collect.service").is_some_and(|t| t.contains("ExecCondition") && t.contains(DEBIAN_DEFAULT));
    st.dropin = ctx.exists(DROPIN);
    for name in UNITS {
        let present = unit_text(name).is_some();
        let (enabled, active) = if present && st.systemd {
            (ctx.cmd(&["systemctl", "is-enabled", name]).out.trim() == "enabled", ctx.cmd(&["systemctl", "is-active", name]).out.trim() == "active")
        } else {
            (false, false)
        };
        st.units.push(Unit { name: name.into(), present, enabled, active });
    }
    st.days = days(ctx, &st.dir);
    if !st.installed {
        st.notes.push("sysstat isn't installed".into());
        return st;
    }
    let collect = st.unit("sysstat-collect.timer").cloned().unwrap_or_default();
    let service = st.unit("sysstat.service").cloned().unwrap_or_default();
    let gate_stops = st.gate == Some(false);
    if st.systemd && collect.present {
        st.interval = timers_calendar(&ctx.cmd(&["systemctl", "show", "-p", "TimersCalendar", "sysstat-collect.timer"]).out);
        st.collecting = collect.active && !(gate_stops && st.gated_units);
        st.at_boot = service.enabled && collect.enabled && !gate_stops;
        if !collect.active {
            st.notes.push("sysstat-collect.timer isn't running: no samples are taken".into());
        } else if gate_stops && st.gated_units {
            st.notes.push(format!("ENABLED=\"false\" in {DEBIAN_DEFAULT}: the collecting unit skips every run"));
        }
        if !service.enabled {
            st.notes.push("sysstat.service isn't enabled: the timers don't start at boot".into());
        } else if !collect.enabled {
            st.notes.push("sysstat-collect.timer isn't enabled: it doesn't start at boot".into());
        }
        if gate_stops && !st.gated_units && collect.enabled {
            st.notes.push(format!("ENABLED=\"false\" in {DEBIAN_DEFAULT}: the package turns the timers off again at its next upgrade"));
        }
    } else {
        // without systemd: Debian's cron job (debian-sa1 checks ENABLED)
        let cron = ctx.file("/etc/cron.d/sysstat").unwrap_or_default();
        let line = cron.lines().find(|l| l.contains("sa1 1 1")).unwrap_or("");
        st.interval = cron_step(line);
        st.collecting = !line.is_empty() && st.gate == Some(true);
        st.at_boot = st.collecting;
        if line.is_empty() {
            st.notes.push("no systemd timer and no cron job run the collector here".into());
        } else if !st.collecting {
            st.notes.push(format!("the cron job is off: ENABLED=\"false\" in {DEBIAN_DEFAULT}"));
        }
    }
    st
}

/// A day file's name: saDD or saYYYYMMDD, maybe compressed. (digits, compression)
fn day_name(name: &str) -> Option<(&str, Option<&str>)> {
    let rest = name.strip_prefix("sa")?;
    let (digits, zip) = match rest.split_once('.') {
        Some((d, z)) => (d, Some(z)),
        None => (rest, None),
    };
    if !(digits.len() == 2 || digits.len() == 8) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if zip.is_some_and(|z| !matches!(z, "xz" | "gz" | "bz2" | "zst" | "lz" | "lzo" | "Z")) {
        return None;
    }
    Some((digits, zip))
}

/// The local (year, month, day) of a time.
fn local_date(epoch: i64) -> Option<(i32, u32, u32)> {
    let t = epoch as libc::time_t;
    // SAFETY: localtime_r writes into the provided tm; both pointers are valid.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return None;
    }
    Some((tm.tm_year + 1900, (tm.tm_mon + 1) as u32, tm.tm_mday as u32))
}

/// Local midnight at the start of a YYYY-MM-DD date (mktime(3)), as seconds since 1970.
pub fn local_midnight(date: &str) -> Option<i64> {
    let mut it = date.splitn(3, '-').map(|p| p.parse::<i32>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    // SAFETY: mktime reads and normalizes the tm it is given; it is fully initialized here.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = y - 1900;
    tm.tm_mon = m - 1;
    tm.tm_mday = d;
    tm.tm_isdst = -1;
    let t = unsafe { libc::mktime(&mut tm) };
    (t != -1).then_some(t as i64)
}

/// A saDD file's date: the last day numbered DD on or before the day it was last written (sa1
/// writes a day's last record just after midnight, into the day that ended).
pub fn dd_date(dd: u32, mtime: i64) -> Option<String> {
    (0..=31).find_map(|back| {
        let (y, m, d) = local_date(mtime - back * 86_400)?;
        (d == dd).then(|| format!("{y:04}-{m:02}-{d:02}"))
    })
}

/// The days recorded in `dir`, newest first; one file per date, the one written last (sadf(1):
/// "whichever of saDD and saYYYYMMDD is most recent"; both are there for a day when HISTORY
/// went over 28 or back under it that day).
pub fn days(ctx: &Ctx, dir: &str) -> Vec<Day> {
    let mut by_date: BTreeMap<String, Day> = BTreeMap::new();
    for name in ctx.list(dir) {
        let Some((digits, zip)) = day_name(&name) else { continue };
        let path = format!("{}/{name}", dir.trim_end_matches('/'));
        let meta = std::fs::metadata(ctx.root.p(&path)).ok();
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mtime = meta.as_ref().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0);
        let date = if digits.len() == 8 {
            format!("{}-{}-{}", &digits[..4], &digits[4..6], &digits[6..])
        } else {
            match dd_date(digits.parse().unwrap_or(0), mtime) {
                Some(d) => d,
                None => continue,
            }
        };
        let day = Day { path, date: date.clone(), size, zip: zip.map(String::from), mtime };
        if by_date.get(&date).is_none_or(|old| day.mtime > old.mtime) {
            by_date.insert(date, day);
        }
    }
    by_date.into_values().rev().collect()
}

/// The program that decompresses a file sa2 compressed.
fn unzipper(zip: &str) -> Option<&'static str> {
    match zip {
        "xz" | "lz" => Some("xz"),
        "gz" | "Z" => Some("gzip"),
        "bz2" => Some("bzip2"),
        "zst" => Some("zstd"),
        "lzo" => Some("lzop"),
        _ => None,
    }
}

/// A private directory for a decompressed day (mkdtemp(3): mode 0700, a new name).
fn private_dir() -> Option<std::path::PathBuf> {
    let template = std::env::temp_dir().join("ctrlpanel-sar-XXXXXX");
    let mut bytes = template.to_string_lossy().into_owned().into_bytes();
    bytes.push(0);
    // SAFETY: bytes is a NUL-terminated buffer mkdtemp rewrites in place.
    let p = unsafe { libc::mkdtemp(bytes.as_mut_ptr() as *mut libc::c_char) };
    if p.is_null() {
        return None;
    }
    bytes.pop();
    Some(std::path::PathBuf::from(String::from_utf8(bytes).ok()?))
}

/// The arguments for reading a day: `sadf -d -U FILE -- -u -r -S -q -B -W -d -p -n DEV,EDEV`.
pub fn sadf_argv(file: &str) -> Vec<String> {
    let mut v = owned(&["sadf", "-d", "-U", file, "--"]);
    v.extend(ACTIVITIES.iter().map(|a| a.to_string()));
    v
}

/// A day's samples.
pub fn load(ctx: &Ctx, day: &Day) -> Result<Series, String> {
    let mut tmp = None;
    let file = match &day.zip {
        None => day.path.clone(),
        Some(z) => {
            let tool = unzipper(z).ok_or_else(|| format!("{}: can't read .{z} files", day.path))?;
            if !ctx.have(tool) {
                return Err(format!("{} is compressed with {tool}, which isn't installed", day.path));
            }
            let dir = private_dir().ok_or("no temporary directory to decompress into")?;
            let out = dir.join("sa").to_string_lossy().into_owned();
            let o = ctx.cmd(&["sh", "-c", "\"$1\" -dc -- \"$2\" > \"$3\"", "sh", tool, &day.path, &out]);
            tmp = Some(dir);
            if !o.ok() {
                cleanup(&tmp);
                return Err(format!("decompressing {}: {}", day.path, o.reason()));
            }
            out
        }
    };
    let argv = sadf_argv(&file);
    let o = ctx.cmd(&argv.iter().map(String::as_str).collect::<Vec<_>>());
    cleanup(&tmp);
    if !o.ok() && o.out.trim().is_empty() {
        return Err(format!("sadf couldn't read {}: {}", day.path, o.reason()));
    }
    let total = ctx.file("/proc/meminfo").and_then(|m| m.lines().find_map(|l| l.strip_prefix("MemTotal:").and_then(|v| v.split_whitespace().next()?.parse::<f64>().ok())));
    let mut s = parse(&o.out, total);
    s.date = day.date.clone();
    s.path = day.path.clone();
    Ok(s)
}

/// Remove the temporary directory.
fn cleanup(dir: &Option<std::path::PathBuf>) {
    if let Some(d) = dir {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// Parse `sadf -d -U` output. `mem_total_kb` (MemTotal) is the fallback when a sample's
/// %memused is 0 and the total can't be worked out from it.
pub fn parse(text: &str, mem_total_kb: Option<f64>) -> Series {
    let mut by_t: BTreeMap<i64, Sample> = BTreeMap::new();
    let mut series = Series::default();
    let mut head: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("# ") {
            head = h.split(';').map(String::from).collect();
            continue;
        }
        let f: Vec<&str> = line.split(';').collect();
        if f.len() < 4 {
            continue;
        }
        let Ok(t) = f[2].parse::<i64>() else { continue };
        if f[3].starts_with("LINUX-RESTART") {
            series.restarts.push(t);
            if let Some(n) = f[3].split('(').nth(1).and_then(|x| x.split_whitespace().next()).and_then(|n| n.parse().ok()) {
                series.cpus = n;
            }
            continue;
        }
        let Ok(interval) = f[1].parse::<u32>() else { continue };
        let col = |name: &str| head.iter().position(|h| h == name).and_then(|i| f.get(i)).and_then(|v| v.parse::<f64>().ok());
        let s = by_t.entry(t).or_insert_with(|| Sample { t, interval, ..Default::default() });
        match head.get(3).map(String::as_str) {
            Some("CPU") => {
                if f[3] == "-1" || f[3] == "all" {
                    s.cpu = col("%idle").map(|i| (100.0 - i).max(0.0));
                    s.iowait = col("%iowait");
                    s.steal = col("%steal");
                }
            }
            Some("DEV") => {
                let dev = f[3];
                if dev.starts_with("loop") || dev.starts_with("ram") {
                    continue;
                }
                if let Some(u) = col("%util")
                    && s.disk.is_none_or(|b| u > b)
                {
                    s.disk = Some(u);
                    s.disk_dev = dev.to_string();
                    s.disk_await = col("await");
                    s.disk_queue = col("aqu-sz").or_else(|| col("avgqu-sz"));
                }
            }
            Some("IFACE") => {
                if f[3] == "lo" {
                    continue;
                }
                if let (Some(rx), Some(tx)) = (col("rxkB/s"), col("txkB/s")) {
                    s.net_rx = Some(s.net_rx.unwrap_or(0.0) + rx);
                    s.net_tx = Some(s.net_tx.unwrap_or(0.0) + tx);
                }
                if head.iter().any(|h| h == "rxerr/s") {
                    let e: f64 = ["rxerr/s", "txerr/s", "rxdrop/s", "txdrop/s"].iter().filter_map(|c| col(c)).sum();
                    s.net_err = Some(s.net_err.unwrap_or(0.0) + e);
                }
            }
            _ => {
                if let (Some(avail), Some(used), Some(pct)) = (col("kbavail"), col("kbmemused"), col("%memused")) {
                    // kbmemused counts the cache before sysstat 12 and not after; %memused is it
                    // over the total either way, so the total comes from the two
                    let total = if pct > 0.0 { Some(used * 100.0 / pct) } else { mem_total_kb };
                    s.mem = total.filter(|t| *t > 0.0).map(|t| (100.0 * (1.0 - avail / t)).clamp(0.0, 100.0));
                }
                if let Some(v) = col("%swpused") {
                    s.swap = Some(v);
                }
                if let Some(v) = col("ldavg-1") {
                    s.load = Some(v);
                    s.runq = col("runq-sz");
                    s.blocked = col("blocked");
                }
                if let Some(v) = col("majflt/s") {
                    s.majflt = Some(v);
                }
                if let Some(v) = col("pswpout/s") {
                    s.swapout = Some(v);
                }
            }
        }
    }
    series.samples = by_t.into_values().collect();
    series
}

/// The units the timers pull in, in the order they are switched.
fn timers(st: &Status) -> Vec<&Unit> {
    st.units.iter().filter(|u| u.present && u.name.ends_with(".timer")).collect()
}

/// Turn recording on: ENABLED="true" where Debian's switch is, sysstat.service enabled (the
/// timers at boot; not started now, which would write a restart record into today's file), the
/// timers enabled and started.
pub fn enable_plan(ctx: &Ctx, st: &Status) -> Result<Plan, String> {
    if !st.installed {
        return Err("sysstat isn't installed: install it first (i here, or Settings › Recommended tools)".into());
    }
    let kept = if st.history > 0 { format!(", kept {} days", st.history) } else { String::new() };
    let mut plan = Plan::new(format!("Record performance history (sysstat, every {} min{kept}, in {})", if st.interval > 0 { st.interval } else { 10 }, st.dir), "perfhist");
    if let Some(text) = ctx.file(DEBIAN_DEFAULT)
        && st.gate != Some(true)
    {
        plan.steps.push(Step::Write { path: DEBIAN_DEFAULT.into(), content: set_kv(&text, "ENABLED", "\"true\""), mode: 0o644 });
    }
    if st.systemd {
        if let Some(u) = st.unit("sysstat.service")
            && !u.enabled
        {
            plan.steps.push(Step::run_undo(&["systemctl", "enable", "sysstat.service"], &["systemctl", "disable", "sysstat.service"]));
        }
        for u in timers(st) {
            if !u.enabled {
                plan.steps.push(Step::run_undo(&["systemctl", "enable", "--now", &u.name], &["systemctl", "disable", "--now", &u.name]));
            } else if !u.active {
                plan.steps.push(Step::run_undo(&["systemctl", "start", &u.name], &["systemctl", "stop", &u.name]));
            }
        }
        if st.unit("sysstat-collect.timer").is_none() {
            return Err("this sysstat has no sysstat-collect.timer: its collector runs from cron (/etc/cron.d/sysstat)".into());
        }
    } else if !ctx.exists("/etc/cron.d/sysstat") {
        return Err("no systemd here, and no cron job for sysstat (/etc/cron.d/sysstat)".into());
    }
    if plan.steps.is_empty() {
        return Err("recording already".into());
    }
    plan.notes.push(format!("the first sample is written at the next {}-minute mark, the first values ({}) one interval after it", if st.interval > 0 { st.interval } else { 10 }, "sar compares two samples"));
    Ok(plan)
}

/// Turn recording off; the days recorded stay.
pub fn disable_plan(ctx: &Ctx, st: &Status) -> Result<Plan, String> {
    let mut plan = Plan::new("Stop recording performance history (sysstat); the days recorded stay", "perfhist");
    if st.systemd {
        for u in timers(st) {
            if u.enabled {
                plan.steps.push(Step::run_undo(&["systemctl", "disable", "--now", &u.name], &["systemctl", "enable", "--now", &u.name]));
            } else if u.active {
                plan.steps.push(Step::run_undo(&["systemctl", "stop", &u.name], &["systemctl", "start", &u.name]));
            }
        }
        if let Some(u) = st.unit("sysstat.service")
            && u.enabled
        {
            plan.steps.push(Step::run_undo(&["systemctl", "disable", "sysstat.service"], &["systemctl", "enable", "sysstat.service"]));
        }
    }
    if let Some(text) = ctx.file(DEBIAN_DEFAULT)
        && st.gate == Some(true)
    {
        plan.steps.push(Step::Write { path: DEBIAN_DEFAULT.into(), content: set_kv(&text, "ENABLED", "\"false\""), mode: 0o644 });
    }
    if plan.steps.is_empty() {
        return Err("not recording".into());
    }
    plan.notes.push(format!("{} day(s) stay in {}: nothing removes them while recording is off", st.days.len(), st.dir));
    Ok(plan)
}

/// A sample every `minutes`: a drop-in for sysstat-collect.timer (removed again for sysstat's
/// own 10).
pub fn interval_plan(st: &Status, minutes: u32) -> Result<Plan, String> {
    if !INTERVALS.contains(&minutes) {
        return Err(format!("Every: one of {} minutes", INTERVALS.map(|m| m.to_string()).join(", ")));
    }
    if !st.installed {
        return Err("sysstat isn't installed".into());
    }
    if !st.systemd || st.unit("sysstat-collect.timer").is_none() {
        return Err("the collector doesn't run from a systemd timer here: change its schedule in /etc/cron.d/sysstat".into());
    }
    if minutes == st.interval {
        return Err(format!("every {minutes} minutes already"));
    }
    let mut plan = Plan::new(format!("Record performance history every {minutes} minutes (now every {})", if st.interval > 0 { st.interval.to_string() } else { "?".into() }), "perfhist");
    if minutes == 10 && st.dropin {
        plan.steps.push(Step::Remove { path: DROPIN.into() });
    } else {
        let spec = if minutes == 60 { "*:00".to_string() } else { format!("*:00/{minutes}") };
        plan.steps.push(Step::Mkdir { path: DROPIN.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default(), mode: 0o755 });
        plan.steps.push(Step::Write { path: DROPIN.into(), content: format!("# written by ctrlpanel: a sample every {minutes} minutes (sysstat's own timer: every 10)\n[Timer]\nOnCalendar=\nOnCalendar={spec}\n"), mode: 0o644 });
    }
    plan.after.push(owned(&["systemctl", "daemon-reload"]));
    plan.after.push(owned(&["systemctl", "try-restart", "sysstat-collect.timer"]));
    if st.interval > 0 && minutes < st.interval {
        plan.notes.push(format!("{}× the samples: each day's file grows about that much", st.interval / minutes.max(1)));
    }
    Ok(plan)
}

/// Keep `days` days: HISTORY= in the configuration file (sa2 removes older files once a day).
pub fn keep_plan(ctx: &Ctx, st: &Status, days: u32) -> Result<Plan, String> {
    if !(1..=3650).contains(&days) {
        return Err("Keep: a number of days from 1 to 3650".into());
    }
    if st.conf.is_empty() {
        return Err(format!("no sysstat configuration file ({})", CONFS.join(", ")));
    }
    if days == st.history {
        return Err(format!("{days} days kept already"));
    }
    let text = ctx.file(&st.conf).unwrap_or_default();
    let mut plan = Plan::new(format!("Keep {days} days of performance history (now {})", st.history), "perfhist").step(Step::Write { path: st.conf.clone(), content: set_kv(&text, "HISTORY", &days.to_string()), mode: 0o644 });
    if days > 28 && st.history <= 28 {
        plan.notes.push("over 28 days sysstat names its files saYYYYMMDD instead of saDD (sadc -D), from the next sample; the panel reads both".into());
    }
    if st.compress_after > 0 && days > st.compress_after {
        plan.notes.push(format!("days older than {} are compressed (COMPRESSAFTER); the panel decompresses them to read them", st.compress_after));
    }
    if days < st.history {
        plan.notes.push(format!("the days older than {days} are removed at sa2's next daily run, and an undo doesn't bring them back"));
    }
    if let Some(d) = st.days.iter().find(|d| d.zip.is_none()) {
        plan.notes.push(format!("about {} on disk at {} a day", crate::util::fmt_bytes(d.size * u64::from(days)), crate::util::fmt_bytes(d.size)));
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::fsys::Root;

    fn fixture(v: &str) -> String {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sar").join(format!("sadf-{v}.txt"))).unwrap()
    }

    /// The same samples come out of each version's columns: 11.7's kbmemused counts the cache,
    /// 12's doesn't, and memory in use comes out the same way from both.
    #[test]
    fn parses_each_version() {
        for v in ["11.7.3", "12.6.1", "12.7.9"] {
            let s = parse(&fixture(v), None);
            assert_eq!(s.restarts.len(), 1, "{v}: the boot record");
            assert_eq!(s.cpus, 4, "{v}");
            assert_eq!(s.samples.len(), 3, "{v}: one before the restart, two after (the first after it has nothing to compare with)");
            for x in &s.samples {
                assert!(x.cpu.is_some_and(|c| (0.0..=100.0).contains(&c)), "{v} cpu {x:?}");
                assert!(x.mem.is_some_and(|m| m > 1.0 && m < 100.0), "{v} mem {x:?}");
                assert!(x.load.is_some() && x.runq.is_some() && x.blocked.is_some(), "{v} queue {x:?}");
                assert!(x.swap.is_some() && x.majflt.is_some() && x.swapout.is_some(), "{v} {x:?}");
                assert!(x.disk.is_some() && !x.disk_dev.starts_with("dev") && !x.disk_dev.is_empty(), "{v}: a named disk (-p) {x:?}");
                assert!(x.net_rx.is_some() && x.net_err.is_some(), "{v} net {x:?}");
            }
            assert!(s.samples.windows(2).all(|w| w[0].t < w[1].t), "{v}: in time order");
            assert!(s.samples.iter().all(|x| x.t != s.restarts[0]), "{v}: the restart isn't a sample");
        }
    }

    /// Memory in use from what is available: 12.x's kbmemused leaves the cache out, so its
    /// %memused alone would read lower than 11.7's for the same machine.
    #[test]
    fn memory_from_available() {
        let text = "# hostname;interval;timestamp;kbmemfree;kbavail;kbmemused;%memused;kbbuffers;kbcached\nh;600;1000;1000;6000;2000;20.00;0;0\n";
        let s = parse(text, None);
        // total = 2000 * 100 / 20 = 10000; 6000 available: 40% in use
        assert_eq!(s.samples[0].mem.map(|m| m.round()), Some(40.0));
        let zero = "# hostname;interval;timestamp;kbmemfree;kbavail;kbmemused;%memused\nh;600;1000;9000;9000;0;0.00\n";
        assert_eq!(parse(zero, Some(10000.0)).samples[0].mem.map(|m| m.round()), Some(10.0), "MemTotal when %memused is 0");
    }

    /// Disks: the busiest one that isn't a loop or RAM disk; networks: all but lo, summed.
    #[test]
    fn busiest_disk_and_all_interfaces() {
        let text = "# hostname;interval;timestamp;DEV;tps;rkB/s;wkB/s;areq-sz;aqu-sz;await;%util\nh;600;1000;loop0;1;0;0;0;9;9;99.00\nh;600;1000;sda;1;0;0;0;0.5;4.0;30.00\nh;600;1000;nvme0n1;1;0;0;0;1.5;2.0;70.00\n# hostname;interval;timestamp;IFACE;rxpck/s;txpck/s;rxkB/s;txkB/s\nh;600;1000;lo;0;0;500;500\nh;600;1000;eth0;0;0;10;5\nh;600;1000;eth1;0;0;1;2\n";
        let s = &parse(text, None).samples[0];
        assert_eq!((s.disk, s.disk_dev.as_str(), s.disk_queue), (Some(70.0), "nvme0n1", Some(1.5)));
        assert_eq!((s.net_rx, s.net_tx), (Some(11.0), Some(7.0)));
    }

    #[test]
    fn calendars() {
        assert_eq!(calendar_step("*:00/10"), 10);
        assert_eq!(calendar_step("*-*-* *:00/5:00"), 5);
        assert_eq!(calendar_step("*:00"), 60);
        assert_eq!(calendar_step("hourly"), 60);
        assert_eq!(calendar_step("Mon *-*-* 10:00"), 0);
        assert_eq!(timers_calendar("TimersCalendar={ OnCalendar=*-*-* *:00/10:00 ; next_elapse=Thu 2026-12-11 12:20:00 UTC }\n"), 10);
        assert_eq!(timers_calendar(""), 0);
        assert_eq!(cron_step("5-55/10 * * * * root command -v debian-sa1 > /dev/null && debian-sa1 1 1"), 10);
    }

    #[test]
    fn config_lines() {
        let t = "# comment\nHISTORY=7\nCOMPRESSAFTER=10\nSADC_OPTIONS=\"-S DISK\"\n#ENABLED=\"true\"\n";
        let v = kv(t);
        assert_eq!((v["HISTORY"].as_str(), v["SADC_OPTIONS"].as_str()), ("7", "-S DISK"));
        assert!(!v.contains_key("ENABLED"));
        assert_eq!(set_kv(t, "HISTORY", "28"), "# comment\nHISTORY=28\nCOMPRESSAFTER=10\nSADC_OPTIONS=\"-S DISK\"\n#ENABLED=\"true\"\n");
        assert!(set_kv(t, "ENABLED", "\"true\"").ends_with("#ENABLED=\"true\"\nENABLED=\"true\"\n"), "a commented line stays; the setting is added");
        assert_eq!(set_kv("HISTORY=7\nX=1\nHISTORY=10\n", "HISTORY", "28"), "HISTORY=28\nX=1\nHISTORY=28\n", "every assignment: the last one is the one that counts");
    }

    /// saDD's date from when it was last written; saYYYYMMDD from its name; other files skipped.
    #[test]
    fn day_files() {
        assert_eq!(day_name("sa11"), Some(("11", None)));
        assert_eq!(day_name("sa20261211.xz"), Some(("20261211", Some("xz"))));
        assert_eq!(day_name("sar11"), None, "sa2's text reports");
        assert_eq!(day_name("sa1"), None);
        assert_eq!(day_name("sa11.tmp"), None);
        // written at 12:00 on the 11th (local): the 11th; at 00:00:30 on the 12th (the last
        // record of the 11th): still the 11th
        let noon = local_epoch(2026, 12, 11, 12, 0, 0);
        assert_eq!(dd_date(11, noon).as_deref(), Some("2026-12-11"));
        assert_eq!(dd_date(11, local_epoch(2026, 12, 12, 0, 0, 30)).as_deref(), Some("2026-12-11"));
        assert_eq!(dd_date(30, noon).as_deref(), Some("2026-11-30"), "the last 30th before");
        assert_eq!(local_midnight("2026-12-11"), Some(local_epoch(2026, 12, 11, 0, 0, 0)));
        assert_eq!(local_midnight("not a date"), None);
        // both names for one day: the one written last is the one read
        let r = root(&[("/var/log/sa/sa11", "dd"), ("/var/log/sa/sa20261211", "yyyymmdd")]);
        let at = |p: &str, t: i64| std::fs::File::options().write(true).open(r.p(p)).unwrap().set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(t as u64)).unwrap();
        at("/var/log/sa/sa11", noon + 600);
        at("/var/log/sa/sa20261211", noon);
        let ctx = Ctx::fake(r.clone(), Family::Rhel, &[]);
        let d = days(&ctx, "/var/log/sa");
        assert_eq!((d.len(), d[0].path.as_str()), (1, "/var/log/sa/sa11"), "{d:?}");
        at("/var/log/sa/sa20261211", noon + 1200);
        assert_eq!(days(&ctx, "/var/log/sa")[0].path, "/var/log/sa/sa20261211");
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// A local time as seconds since 1970 (mktime(3)).
    fn local_epoch(y: i32, mo: i32, d: i32, h: i32, mi: i32, s: i32) -> i64 {
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        tm.tm_year = y - 1900;
        tm.tm_mon = mo - 1;
        tm.tm_mday = d;
        tm.tm_hour = h;
        tm.tm_min = mi;
        tm.tm_sec = s;
        tm.tm_isdst = -1;
        unsafe { libc::mktime(&mut tm) as i64 }
    }

    fn root(files: &[(&str, &str)]) -> Root {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-ph-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst))));
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    const DEB_UNITS: [(&str, &str); 4] = [
        ("/usr/lib/systemd/system/sysstat.service", "[Service]\nExecStart=/usr/libexec/sysstat/sa1 --boot\n"),
        ("/usr/lib/systemd/system/sysstat-collect.timer", "[Timer]\nOnCalendar=*:00/10\n"),
        ("/usr/lib/systemd/system/sysstat-summary.timer", "[Timer]\nOnCalendar=00:07:00\n"),
        ("/usr/lib/systemd/system/sysstat-collect.service", "[Service]\nExecStart=/usr/libexec/sysstat/sa1 1 1\n"),
    ];

    /// Debian after install: the units off (the postinst matched them to ENABLED="false").
    /// Turning it on writes ENABLED and enables the service without starting it; off undoes it.
    #[test]
    fn debian_on_and_off() {
        let mut files: Vec<(&str, &str)> = DEB_UNITS.to_vec();
        files.extend([("/etc/sysstat/sysstat", "HISTORY=7\nCOMPRESSAFTER=10\nSA_DIR=/var/log/sysstat\n"), ("/etc/default/sysstat", "# Should sadc collect system activity informations?\nENABLED=\"false\"\n"), ("/run/systemd/system/.keep", ""), ("/var/log/sysstat/.keep", "")]);
        let r = root(&files);
        let cmds = [
            ("sadf -V", 0, "sysstat version 12.6.1\n(C) Sebastien Godard (sysstat <at> orange.fr)\n"),
            ("systemctl is-enabled sysstat.service", 1, "disabled\n"),
            ("systemctl is-active sysstat.service", 3, "inactive\n"),
            ("systemctl is-enabled sysstat-collect.timer", 1, "disabled\n"),
            ("systemctl is-active sysstat-collect.timer", 3, "inactive\n"),
            ("systemctl is-enabled sysstat-summary.timer", 1, "disabled\n"),
            ("systemctl is-active sysstat-summary.timer", 3, "inactive\n"),
            ("systemctl show -p TimersCalendar sysstat-collect.timer", 0, "TimersCalendar={ OnCalendar=*-*-* *:00/10:00 ; next_elapse=n/a }\n"),
        ];
        let ctx = Ctx::fake(r.clone(), Family::Debian, &cmds);
        let st = status(&ctx);
        assert!(st.installed && !st.collecting && !st.at_boot, "{st:?}");
        assert_eq!((st.version.as_str(), st.history, st.dir.as_str(), st.gate, st.interval), ("12.6.1", 7, "/var/log/sysstat", Some(false), 10));
        assert!(st.unit("sysstat-rotate.timer").is_none(), "12.6 has no rotate timer");
        let p = enable_plan(&ctx, &st).unwrap();
        let runs: Vec<String> = p.steps.iter().filter_map(|s| match s { Step::Run { argv, .. } => Some(argv.join(" ")), _ => None }).collect();
        assert_eq!(runs, ["systemctl enable sysstat.service", "systemctl enable --now sysstat-collect.timer", "systemctl enable --now sysstat-summary.timer"], "the service isn't started: that would write a restart record");
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == DEBIAN_DEFAULT && content.contains("ENABLED=\"true\"") && content.starts_with("# Should"))));
        assert!(disable_plan(&ctx, &st).unwrap_err().contains("not recording"));
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// The RHEL family after install: recording; interval and keep change the files the panel
    /// owns, and refuse what is so already.
    #[test]
    fn rhel_interval_and_keep() {
        let r = root(&[
            ("/usr/lib/systemd/system/sysstat.service", ""),
            ("/usr/lib/systemd/system/sysstat-collect.timer", ""),
            ("/usr/lib/systemd/system/sysstat-summary.timer", ""),
            ("/usr/lib/systemd/system/sysstat-rotate.timer", ""),
            ("/etc/sysconfig/sysstat", "# How long to keep log files (in days).\nHISTORY=28\nCOMPRESSAFTER=31\nSA_DIR=/var/log/sa\n"),
            ("/run/systemd/system/.keep", ""),
            ("/var/log/sa/sa11", "x"),
            ("/var/log/sa/sar11", "x"),
        ]);
        let mut cmds: Vec<(String, i32, String)> = vec![("sadf -V".into(), 0, "sysstat version 12.7.9\n".into()), ("systemctl show -p TimersCalendar sysstat-collect.timer".into(), 0, "TimersCalendar={ OnCalendar=*-*-* *:00/10:00 ; next_elapse=Thu 2026-12-11 12:20:00 UTC }\n".into())];
        for u in UNITS {
            cmds.push((format!("systemctl is-enabled {u}"), 0, "enabled\n".into()));
            cmds.push((format!("systemctl is-active {u}"), 0, "active\n".into()));
        }
        let cmds: Vec<(&str, i32, &str)> = cmds.iter().map(|(a, b, c)| (a.as_str(), *b, c.as_str())).collect();
        let ctx = Ctx::fake(r.clone(), Family::Rhel, &cmds);
        let st = status(&ctx);
        assert!(st.collecting && st.at_boot && st.notes.is_empty(), "{st:?}");
        assert_eq!(st.days.len(), 1, "sar11 is a report, not a day");
        assert!(enable_plan(&ctx, &st).unwrap_err().contains("already"));
        let p = interval_plan(&st, 5).unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == DROPIN && content.contains("OnCalendar=\nOnCalendar=*:00/5\n"))), "the empty OnCalendar= resets the package's");
        assert!(p.after.iter().any(|a| a.join(" ") == "systemctl try-restart sysstat-collect.timer"));
        assert!(interval_plan(&st, 10).unwrap_err().contains("already"));
        assert!(interval_plan(&st, 7).is_err(), "7 doesn't divide an hour");
        assert!(interval_plan(&Status { dropin: true, interval: 5, ..st.clone() }, 10).unwrap().steps.iter().any(|s| matches!(s, Step::Remove { path } if path == DROPIN)), "back to 10: the drop-in goes");
        let k = keep_plan(&ctx, &st, 90).unwrap();
        assert!(k.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == "/etc/sysconfig/sysstat" && content.contains("\nHISTORY=90\n") && content.starts_with("# How long"))));
        assert!(k.notes.iter().any(|n| n.contains("saYYYYMMDD")) && k.notes.iter().any(|n| n.contains("compressed")));
        assert!(keep_plan(&ctx, &st, 28).unwrap_err().contains("already"));
        assert!(keep_plan(&ctx, &st, 0).is_err());
        let off = disable_plan(&ctx, &st).unwrap();
        assert_eq!(off.steps.len(), 4, "three timers and the service");
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// Ubuntu 26.04: the units are on, but ENABLED="false" makes the collecting unit skip.
    #[test]
    fn gated_units_skip() {
        let mut files: Vec<(&str, &str)> = DEB_UNITS.to_vec();
        files.retain(|(p, _)| !p.ends_with("collect.service"));
        files.extend([("/usr/lib/systemd/system/sysstat-collect.service", "[Service]\nExecCondition=sh -c 'ENABLED=false; [ -r /etc/default/sysstat ] && . /etc/default/sysstat; test \"$${ENABLED}\" = \"true\"'\n"), ("/etc/default/sysstat", "ENABLED=\"false\"\n"), ("/etc/sysstat/sysstat", "HISTORY=7\n"), ("/run/systemd/system/.keep", "")]);
        let r = root(&files);
        let mut cmds: Vec<(String, i32, String)> = vec![("sadf -V".into(), 0, "sysstat version 12.7.7\n".into())];
        for u in UNITS {
            cmds.push((format!("systemctl is-enabled {u}"), 0, "enabled\n".into()));
            cmds.push((format!("systemctl is-active {u}"), 0, "active\n".into()));
        }
        let cmds: Vec<(&str, i32, &str)> = cmds.iter().map(|(a, b, c)| (a.as_str(), *b, c.as_str())).collect();
        let ctx = Ctx::fake(r.clone(), Family::Debian, &cmds);
        let st = status(&ctx);
        assert!(st.gated_units && !st.collecting, "{st:?}");
        let p = enable_plan(&ctx, &st).unwrap();
        assert_eq!(p.steps.len(), 1, "only the switch: {:?}", p.steps);
        let _ = std::fs::remove_dir_all(&r.0);
    }

    #[test]
    fn thresholds() {
        assert_eq!(Metric::Load.sev(9.0, 4), Some(Sev::Critical));
        assert_eq!(Metric::Load.sev(5.0, 4), Some(Sev::Warn));
        assert_eq!(Metric::Load.sev(3.0, 4), None);
        assert_eq!(Metric::Disk.sev(61.0, 4), Some(Sev::Warn));
        assert_eq!(Metric::Mem.sev(96.0, 4), Some(Sev::Critical));
        let s = parse(&fixture("12.7.9"), None);
        let (v, t) = peak(&s.samples, Metric::Cpu).unwrap();
        assert!(s.samples.iter().all(|x| x.cpu.unwrap() <= v) && s.samples.iter().any(|x| x.t == t));
    }
}
