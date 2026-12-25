// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Overview: host facts, CPU, memory, network throughput, pressure, disk usage, temperatures
//! and drive health, pending updates, failed logins, recent changes and recent errors, with
//! quick settings for host name, time zone and NTP. The summary lines and the change list are
//! clickable: each opens the section (and tab) it summarizes.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, Paragraph, Sparkline};

use crate::app::{Act, Field, Level, Loader, Shared, View};
use crate::engine::{Plan, Record, Step};
use crate::sys::hw::{self, Heat, Temp};
use crate::sys::smart::{self, Drive};
use crate::sys::packages::{self, Change};
use crate::views::{PACKAGES, SECURITY, SERVICES, USERS};
use crate::sys::proc::{self, CpuTimes, Mem};
use crate::sys::{storage, systemd};
use crate::ui::*;
use crate::util::{fmt_bytes, fmt_duration, read_trim, run, sanitize};

/// Bytes received and sent per interface, as last read.
type Counters = HashMap<String, (u64, u64)>;

/// The slower facts, loaded in the background: host name, platform, time settings, failed
/// units and this boot's errors.
struct Info {
    /// The kernel's host name (/proc/sys/kernel/hostname).
    hostname: String,
    /// systemd-detect-virt's answer: none on bare metal, empty when it isn't available.
    virt: String,
    /// Time zone and NTP state from timedatectl.
    time: systemd::TimeSettings,
    /// The locale and the console keymap (localectl), for the form that sets them.
    locale: (String, String),
    /// Units in the failed state, or why they couldn't be read.
    failed: Result<Vec<String>, String>,
    /// The last 40 journal entries of this boot at priority err or worse, or why there are none to see.
    problems: Result<Vec<systemd::Entry>, String>,
    /// Failed SSH authentication lines in the last 24 hours (None: the journal can't be read).
    logins: Option<usize>,
    /// The newest package changes from the package manager's log.
    pkg_changes: Vec<Change>,
    /// Who is logged in now, and what runs on each terminal.
    sessions: Vec<crate::sys::users::Session>,
    /// The newest logins (last), newest first.
    recent_logins: Vec<String>,
    /// A reboot or power off that is scheduled: what, and when (epoch seconds).
    scheduled: Option<(String, u64)>,
    /// Software RAID arrays: name, level, health, whether it needs attention.
    raid: Vec<(String, String, String, bool)>,
    /// Whether this load read the costlier facts too (logins, package changes, last, locale): every 5
    /// minutes and on a visit; in between they are kept from the load before.
    heavy: bool,
}

/// The slowest facts, loaded on the first visit and every 30 minutes: SMART (smartctl opens
/// every drive). Pending updates come from the Packages section, which counts them at start.
struct Slow {
    /// SMART health per drive.
    smart: Vec<Drive>,
    /// What would read more sensors here (hw::hints).
    hints: Vec<String>,
    /// The packages of the recommended tools that are missing.
    missing: Vec<&'static str>,
}

/// The Dashboard section: live CPU, memory, pressure and network figures sampled every second,
/// with up to four minutes of history for the graphs.
#[derive(Default)]
pub struct Dashboard {
    /// The previous CPU counters (all CPUs, and per core): usage is the difference between samples.
    prev: Option<(CpuTimes, Vec<CpuTimes>)>,
    /// Overall CPU busy percentage over the last second.
    cpu: f64,
    /// Busy percentage per core.
    cores: Vec<f64>,
    /// CPU history for the graph, one sample a second.
    cpu_hist: VecDeque<u64>,
    /// The latest /proc/meminfo figures.
    mem: Mem,
    /// Load averages over 1, 5 and 15 minutes, and running/total scheduling entities.
    load: (f64, f64, f64, String),
    /// Pressure stall information per resource (cpu, memory, io).
    psi: Vec<(String, f64, f64, Option<f64>)>,
    /// When the interface counters were last read, and their values then.
    net_prev: Option<(Instant, Counters)>,
    /// Receive rate history in bytes per second.
    rx_hist: VecDeque<u64>,
    /// Send rate history in bytes per second.
    tx_hist: VecDeque<u64>,
    /// Current receive rate, all interfaces together.
    rx: u64,
    /// Current send rate, all interfaces together.
    tx: u64,
    /// Mounted file systems with a size, refreshed every 10 seconds.
    disks: Vec<storage::Mount>,
    /// Reads them in the background: hundreds of mounts, or one whose server doesn't answer, take
    /// their time.
    disks_loader: Loader<Vec<storage::Mount>>,
    /// Samples taken so far: paces the mounts and temperatures.
    ticks: u64,
    /// Seconds ticked so far: paces the reloads (sample() doesn't touch it, so a visit's own
    /// sample can't push a reload past the second it is due).
    secs: u64,
    /// When the last sample was taken: a visit within the same second doesn't take another.
    sampled: Option<Instant>,
    /// The slower facts, once loaded.
    info: Option<Info>,
    /// Loads `Info` on a background thread.
    loader: Loader<Info>,
    /// The slowest facts, once loaded.
    slow: Option<Slow>,
    /// Loads `Slow` on a background thread.
    slow_loader: Loader<Slow>,
    /// Every temperature: the sysfs sensors, the command ones and SMART's, merged.
    temps: Vec<Temp>,
    /// The sysfs sensors (hwmon, thermal zones, batteries), read every 5 seconds; None until the
    /// first reading is in.
    sysfs: Option<Vec<Temp>>,
    /// GPUs (nvidia-smi) and the BMC (ipmitool), read every minute in the background.
    cmd_temps: Vec<Temp>,
    cmd_loader: Loader<Vec<Temp>>,
    /// ctrlpanel's newest recorded changes.
    changes: Vec<Record>,
    /// Disk counters at the last sample, to turn into rates.
    disk_prev: Option<(Instant, HashMap<String, crate::sys::diskio::DiskCounters>)>,
    /// Read and write rates of all disks together (bytes per second), for the graphs.
    rd_hist: VecDeque<u64>,
    wr_hist: VecDeque<u64>,
    /// Each disk's read and write rates (bytes per second) and how busy it was (percent).
    disk_rates: Vec<(String, u64, u64, f64)>,
    /// /proc/stat activity at the last sample: context switches and processes created.
    act_prev: Option<(Instant, u64, u64)>,
    /// Context switches and new processes per second; running and blocked now.
    activity: (u64, u64, u64, u64),
    /// The memory gauge as drawn, easing toward the real figure.
    mem_shown: f64,
    /// What needs a reboot or a service restart, read every 5 minutes and after a change.
    needs: Option<crate::sys::power::Needs>,
    /// Reads `needs` on a background thread (it reads every process's maps).
    needs_loader: Loader<crate::sys::power::Needs>,
}

/// The newest `w` samples, padded on the left so the graph grows from the right edge.
fn tail(h: &VecDeque<u64>, w: usize) -> Vec<u64> {
    let mut v: Vec<u64> = h.iter().rev().take(w).rev().copied().collect();
    if v.len() < w {
        let mut pad = vec![0; w - v.len()];
        pad.extend(v);
        v = pad;
    }
    v
}

/// Add a sample, keeping the newest 240 (four minutes at one a second).
fn push(h: &mut VecDeque<u64>, v: u64) {
    h.push_back(v);
    while h.len() > 240 {
        h.pop_front();
    }
}

impl Dashboard {
    /// Take one sample of every live figure. Rates need two samples, so the first call only sets
    /// the baseline.
    fn sample(&mut self) {
        self.sampled = Some(Instant::now());
        let (all, cores) = proc::cpu_times();
        if let Some((pa, pc)) = &self.prev {
            self.cpu = proc::cpu_pct(*pa, all);
            self.cores = cores.iter().zip(pc).map(|(n, p)| proc::cpu_pct(*p, *n)).collect();
            push(&mut self.cpu_hist, self.cpu.round() as u64);
        }
        self.prev = Some((all, cores));
        self.mem = proc::meminfo();
        self.load = proc::loadavg();
        self.psi = proc::pressure();
        let now = Instant::now();
        // each byte once: the network cards', not the bridges', bonds' and VLANs' on them again
        let counters = crate::meters::physical(crate::sys::net::counters());
        if let Some((t, prev)) = &self.net_prev {
            // counters only grow, but an interface that went away and came back starts over:
            // saturating_sub turns that into 0 instead of a huge number
            let dt = now.duration_since(*t).as_secs_f64().max(0.001);
            let (mut rx, mut tx) = (0u64, 0u64);
            for (name, (r, x)) in &counters {
                if let Some((pr, px)) = prev.get(name) {
                    rx += r.saturating_sub(*pr);
                    tx += x.saturating_sub(*px);
                }
            }
            self.rx = (rx as f64 / dt) as u64;
            self.tx = (tx as f64 / dt) as u64;
            push(&mut self.rx_hist, self.rx);
            push(&mut self.tx_hist, self.tx);
        }
        self.net_prev = Some((now, counters));
        // disks: bytes per second and the share of the interval each had I/O in flight
        let disks = crate::sys::diskio::read();
        if let Some((t, prev)) = &self.disk_prev {
            let dt = now.duration_since(*t).as_secs_f64().max(0.001);
            let mut rates: Vec<(String, u64, u64, f64)> = disks
                .iter()
                .filter_map(|(n, c)| {
                    let p = prev.get(n)?;
                    Some((n.clone(), (c.read.saturating_sub(p.read) as f64 / dt) as u64, (c.written.saturating_sub(p.written) as f64 / dt) as u64, (c.busy_ms.saturating_sub(p.busy_ms) as f64 / (dt * 1000.0) * 100.0).min(100.0)))
                })
                .collect();
            rates.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then(a.0.cmp(&b.0)));
            // the totals count each byte once, as the header's do; the list below has every device
            let own = crate::meters::bottom(&disks);
            push(&mut self.rd_hist, rates.iter().filter(|r| own.contains_key(&r.0)).map(|r| r.1).sum());
            push(&mut self.wr_hist, rates.iter().filter(|r| own.contains_key(&r.0)).map(|r| r.2).sum());
            self.disk_rates = rates;
        }
        self.disk_prev = Some((now, disks));
        let (ctxt, forks, running, blocked) = crate::sys::diskio::activity();
        if let Some((t, pc, pf)) = self.act_prev {
            let dt = now.duration_since(t).as_secs_f64().max(0.001);
            self.activity = ((ctxt.saturating_sub(pc) as f64 / dt) as u64, (forks.saturating_sub(pf) as f64 / dt) as u64, running, blocked);
        }
        self.act_prev = Some((now, ctxt, forks));
        if self.ticks.is_multiple_of(10) && !self.disks_loader.busy() {
            // one that doesn't answer has no size and drops out of the list
            self.disks_loader.start(|| storage::mounts(false).into_iter().filter(|m| m.size > 0).collect());
        }
        self.sysfs = hw::temps_now();
        self.merge_temps();
        if self.ticks.is_multiple_of(60) && !self.cmd_loader.busy() {
            self.cmd_loader.start(|| hw::command_temps(&crate::fsys::Root::default()));
        }
        self.ticks += 1;
    }

    /// Load the slower facts in the background: every 30 seconds, with the costlier ones
    /// (`heavy`: the whole package log, a day of sshd's journal, last) every 5 minutes and on
    /// a visit.
    fn reload(&mut self, fam: crate::distro::Family, heavy: bool) {
        if self.slow.is_none() && !self.slow_loader.busy() {
            self.slow_loader.start(move || {
                let root = crate::fsys::Root::default();
                Slow { smart: smart::scan(), hints: if crate::util::container_kind().is_none() { hw::hints(&root, &hw::temps(&root)) } else { Vec::new() }, missing: crate::sys::recommend::missing(fam) }
            });
        }
        self.loader.start(move || Info {
            hostname: read_trim("/proc/sys/kernel/hostname"),
            virt: crate::util::virt(),
            time: systemd::time_settings(),
            failed: failed_units(&run(&["systemctl", "list-units", "--failed", "--plain", "--no-legend", "--no-pager"])),
            problems: systemd::journal(&systemd::JournalQuery { lines: 40, priority: Some(3), unit: None, kernel: false, since: None, boot: true, ..Default::default() }),
            locale: if heavy { crate::sys::locale::current() } else { Default::default() },
            logins: if heavy { crate::sys::users::failed_logins().ok().map(|v| v.iter().map(|f| f.count).sum()) } else { None },
            pkg_changes: if heavy { packages::recent_changes(fam, 20) } else { Vec::new() },
            sessions: crate::sys::users::sessions(),
            // last's own lines, without the reboot pseudo-user and the closing "wtmp begins" line
            recent_logins: if heavy { crate::sys::users::last_logins().into_iter().filter(|l| !l.starts_with("reboot") && !l.contains("wtmp begins") && !l.trim().is_empty()).take(20).collect() } else { Vec::new() },
            scheduled: crate::sys::power::scheduled(),
            // no arrays in /proc/mdstat: nothing to read (mdraid::read also walks every process)
            raid: if std::fs::read_to_string("/proc/mdstat").is_ok_and(|m| m.lines().any(|l| l.starts_with("md"))) { crate::sys::mdraid::read(&crate::security::Ctx::system(fam)).arrays.into_iter().map(|a| (a.name.clone(), a.level.clone(), a.health(), a.trouble())).collect() } else { Vec::new() },
            heavy,
        });
        if (self.needs.is_none() || self.secs.is_multiple_of(300)) && !self.needs_loader.fresh() {
            self.needs_loader.start(move || crate::sys::power::needs(fam));
        }
    }
}

impl Dashboard {
    /// The sysfs sensors with the command ones and the drives SMART read that have no sensor.
    fn merge_temps(&mut self) {
        let sysfs = self.sysfs.as_deref().unwrap_or(&[]);
        let mut t = sysfs.to_vec();
        t.extend(self.cmd_temps.iter().cloned());
        if let Some(s) = &self.slow {
            t.extend(hw::smart_temps(&s.smart, sysfs));
        }
        hw::sort(&mut t);
        self.temps = t;
    }

    /// Temperatures, hottest relative to their limits first, and SMART verdicts.
    fn draw_temps(&self, f: &mut Frame, area: Rect) {
        let mut lines: Vec<Line> = Vec::new();
        let smart_bad = self.slow.as_ref().map_or(0, |s| s.smart.iter().filter(|d| d.level() == smart::Level::Failing).count());
        for d in self.slow.iter().flat_map(|s| &s.smart) {
            let (v, c) = match d.level() {
                _ if d.asleep => ("asleep", DIM),
                smart::Level::Failing => ("SMART FAILING", RED),
                smart::Level::Warn => ("SMART warn", YELLOW),
                _ if d.passed == Some(true) => ("SMART ok", GREEN),
                _ => ("SMART n/a", DIM),
            };
            let t = d.celsius.map(|t| format!("  {t:.0}°C")).unwrap_or_default();
            lines.push(Line::from(vec![Span::styled(format!("{:<14}", d.dev.trim_start_matches("/dev/")), fg(FG)), Span::styled(v, fg(c)), Span::styled(format!("{t}  {}", d.model), fg(MUTED))]));
        }
        // software RAID: a degraded array next to the drives (Storage › RAID has the rest)
        let raid: &[(String, String, String, bool)] = self.info.as_ref().map_or(&[], |i| &i.raid);
        for (name, level, health, trouble) in raid {
            let c = if *trouble { RED } else if health == "ok" { GREEN } else { YELLOW };
            lines.push(Line::from(vec![Span::styled(format!("{name:<14}"), fg(FG)), Span::styled(format!("{level} "), fg(MUTED)), Span::styled(health.clone(), fg(c))]));
        }
        let raid_bad = raid.iter().filter(|r| r.3).count();
        // the reading (8) and the next limit (up to " warm ~100", 10) always fit; the labels keep
        // their length (up to 18), so sensors that differ at the end stay apart; the bar gets
        // what is left, and goes before a label is cut
        let inner = area.width.saturating_sub(2) as usize;
        let longest = self.temps.iter().map(|t| t.label.chars().count()).max().unwrap_or(0).min(18);
        let lw = longest.min(inner.saturating_sub(8 + 10)).max(8);
        let w = match inner.saturating_sub(lw + 1 + 8 + 10) {
            n if n < 3 => 0,
            n => n.min(20),
        };
        for t in &self.temps {
            let h = t.level();
            let c = heat_colour(h);
            // the reading reversed at critical, so it stands out from hot
            let figure = if h == Heat::Critical { Style::default().fg(BG).bg(RED).add_modifier(ratatui::style::Modifier::BOLD) } else { bold(c) };
            // what comes next: the next limit (~ where it is ctrlpanel's rule of thumb)
            let next = match t.next() {
                _ if h == Heat::Critical => " CRITICAL".to_string(),
                Some(l) => format!(" {} {}{:.0}", short(l.level), if l.assumed { "~" } else { "" }, l.celsius),
                None => format!(" {}", h.label()),
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{:<lw$} ", crate::util::ellipsize(&t.label, lw)), fg(FG)),
                Span::styled(format!("{:>5.1}°C", t.celsius), figure),
                Span::raw(" "),
                Span::styled(if w >= 3 { bar(t.celsius / t.scale(), w) } else { String::new() }, fg(c)),
                Span::styled(next, fg(if h >= Heat::Hot { c } else { DIM })),
            ]));
        }
        if lines.is_empty() && self.sysfs.is_none() {
            lines.push(Line::from(Span::styled(format!("{} reading the sensors…", spinner()), fg(MUTED))));
        } else if lines.is_empty() {
            lines.push(Line::from(Span::styled("No sensors (normal in a VM).", fg(MUTED))));
            lines.push(Line::from(Span::styled("On hardware: load the sensor", fg(DIM))));
            lines.push(Line::from(Span::styled("driver (SATA: modprobe", fg(DIM))));
            lines.push(Line::from(Span::styled("drivetemp) or install", fg(DIM))));
            lines.push(Line::from(Span::styled("smartmontools.", fg(DIM))));
        }
        let title = match (smart_bad, raid_bad) {
            (0, 0) => "Temperatures and drives".to_string(),
            (s, 0) => format!("Temperatures · {s} drive(s) FAILING"),
            (0, r) => format!("Temperatures · {r} RAID array(s) DEGRADED"),
            (s, r) => format!("{s} drive(s) FAILING · {r} RAID array(s) DEGRADED"),
        };
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(RED);
        f.render_widget(Paragraph::new(lines).block(block(&title, false)), area);
        hit(area, Hit::Key(KeyCode::Char('c')));
        // a drive's line opens Storage › Disk health
        let drives = self.slow.as_ref().map_or(0, |s| s.smart.len()) as u16;
        if drives > 0 {
            hit(Rect { x: area.x + 1, y: area.y + 1, width: area.width.saturating_sub(2), height: drives.min(area.height.saturating_sub(2)) }, Hit::Open(crate::views::STORAGE, crate::views::DISK_HEALTH));
        }
    }

    /// Who is logged in now: user, terminal, where from, idle time, and what runs in the
    /// foreground on that terminal. A click opens Users at Recent logins.
    fn draw_sessions(&self, f: &mut Frame, area: Rect) {
        let inner = area.inner(ratatui::layout::Margin { vertical: 1, horizontal: 1 });
        hit(inner, Hit::Open(USERS, crate::views::users::RECENT));
        let lines: Vec<Line> = match &self.info {
            Some(i) if i.sessions.is_empty() => vec![Line::from(Span::styled("nobody is logged in on a terminal", fg(MUTED)))],
            Some(i) => i
                .sessions
                .iter()
                .take(inner.height as usize)
                .map(|x| {
                    let idle = match x.idle.as_str() {
                        "." => "active".to_string(),
                        "old" => "idle 1d+".to_string(),
                        t => format!("idle {t}"),
                    };
                    let from = if x.from.is_empty() { "local".to_string() } else { x.from.clone() };
                    Line::from(vec![
                        Span::styled(format!("{:<9}", crate::util::ellipsize(&x.user, 9)), bold(if x.user == "root" { YELLOW } else { FG })),
                        Span::styled(format!("{:<7}", x.line), fg(DIM)),
                        Span::styled(format!("{:<16}", crate::util::ellipsize(&from, 15)), fg(CYAN)),
                        Span::styled(format!("{:<10}", idle), fg(if x.idle == "." { GREEN } else { MUTED })),
                        Span::styled(crate::util::ellipsize(if x.doing.is_empty() { "-" } else { &x.doing }, 40), fg(FG)),
                    ])
                })
                .collect(),
            None => vec![],
        };
        let n = self.info.as_ref().map_or(0, |i| i.sessions.len());
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(CYAN);
        f.render_widget(Paragraph::new(lines).block(block(&format!("Logged in now · {n}"), false)), area);
    }

    /// The newest logins from the login records, newest first. A click opens Users.
    fn draw_logins(&self, f: &mut Frame, area: Rect) {
        let inner = area.inner(ratatui::layout::Margin { vertical: 1, horizontal: 1 });
        hit(inner, Hit::Open(USERS, crate::views::users::RECENT));
        let lines: Vec<Line> = match &self.info {
            Some(i) if i.recent_logins.is_empty() => vec![Line::from(Span::styled("no login history", fg(MUTED)))],
            Some(i) => i
                .recent_logins
                .iter()
                .take(inner.height as usize)
                .map(|l| {
                    // still-open sessions stand out
                    let open = l.contains("still logged in");
                    Line::from(Span::styled(l.split_whitespace().collect::<Vec<_>>().join(" "), fg(if open { GREEN } else { FG })))
                })
                .collect(),
            None => vec![],
        };
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(GREEN);
        f.render_widget(Paragraph::new(lines).block(block("Recent logins", false)), area);
    }

    /// ctrlpanel's own changes and the package manager's, newest first; a click on one opens
    /// the change history or the installed packages.
    fn draw_changes(&self, f: &mut Frame, area: Rect) {
        // (time, who, what, colour, where a click goes)
        let mut items: Vec<(String, String, String, Color, Hit)> = Vec::new();
        for r in &self.changes {
            let state = if r.rolled_back.is_some() { " (rolled back)" } else { "" };
            items.push((r.time.replacen('T', " ", 1).get(..16).unwrap_or(&r.time).to_string(), "ctrlpanel".into(), format!("{}{state}", r.title), if state.is_empty() { FG } else { DIM }, Hit::Open(SECURITY, 1)));
        }
        for c in self.info.iter().flat_map(|i| &i.pkg_changes) {
            let col = if c.action.starts_with("remove") || c.action.starts_with("erase") || c.action == "purge" { YELLOW } else { FG };
            items.push((c.time.clone(), "package".into(), format!("{} {} {}", c.action, c.name, c.version), col, Hit::Open(PACKAGES, 1)));
        }
        items.sort_by(|a, b| b.0.cmp(&a.0));
        let inner = area.inner(ratatui::layout::Margin { vertical: 1, horizontal: 1 });
        let lines: Vec<Line> = items
            .into_iter()
            .take(inner.height as usize)
            .enumerate()
            .map(|(n, (t, who, what, c, h))| {
                hit(Rect { x: inner.x, y: inner.y + n as u16, width: inner.width, height: 1 }, h);
                Line::from(vec![Span::styled(format!("{} ", t.get(5..).unwrap_or(&t)), fg(DIM)), Span::styled(format!("{who:<10}"), fg(if who == "ctrlpanel" { ACCENT } else { MUTED })), Span::styled(what, fg(c))])
            })
            .collect();
        let lines = if lines.is_empty() { vec![Line::from(Span::styled("no changes recorded yet", fg(MUTED)))] } else { lines };
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(PURPLE);
        f.render_widget(Paragraph::new(lines).block(block("Recent changes (click one for details)", false)), area);
    }
}

impl Dashboard {
    /// The power form: reboot or power off, now, in some minutes or at a time, with a message;
    /// or cancel what is scheduled.
    fn power_form(&self) -> Act {
        let why = self.needs.as_ref().and_then(|n| n.reboot.clone()).map(|w| format!("needed: {w}")).unwrap_or_else(|| "no reboot is needed now".into());
        let scheduled = self.info.as_ref().and_then(|i| i.scheduled.clone());
        let mut actions = vec!["reboot", "power off"];
        if scheduled.is_some() {
            actions.push("cancel scheduled");
        }
        let fields = vec![
            Field::choice("Action", "reboot", &actions, &match &scheduled {
                Some((k, at)) => format!("{k} scheduled for {}; {why}", crate::util::fmt_local(*at as i64)),
                None => why,
            }),
            Field::choice("When", "in 5 minutes", &["now", "in 5 minutes", "in 15 minutes", "in 1 hour", "at a time"], "scheduled: logged-in users are warned, and it can be cancelled until then"),
            Field { show_if: Some((1, "at a time".into())), ..Field::new("Time", "02:00", "HH:MM, 24-hour, local time: the next time it comes round") },
            Field::new("Message", "", "shown to logged-in users (optional)"),
        ];
        Act::Form { title: "Reboot or power off".into(), fields, tag: "power" }
    }
}

impl View for Dashboard {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Dashboard"
    }

    /// Take a sample right away (unless one was taken this second) and load the slower facts
    /// in the background.
    fn activate(&mut self, sh: &Shared) {
        if self.sampled.is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(500)) {
            self.sample();
        }
        self.reload(sh.distro.family, true);
    }

    /// Pick up the slower facts, and share the failed-unit count with the sidebar.    /// Pick up the slower facts, and share the failed-unit count with the sidebar.
    fn poll(&mut self, sh: &Shared) {
        if let Some(mut i) = self.loader.poll() {
            sh.summary.borrow_mut().failed_units = i.failed.as_ref().ok().map(Vec::len);
            // a light load keeps the costlier facts of the load before
            if let (false, Some(old)) = (i.heavy, self.info.take()) {
                (i.logins, i.pkg_changes, i.recent_logins, i.locale) = (old.logins, old.pkg_changes, old.recent_logins, old.locale);
                i.heavy = old.heavy;
            }
            self.info = Some(i);
            // ctrlpanel's own change history: readable without root only if it is shared
            if sh.engine().history_access().is_ok() {
                let mut h = sh.engine().history();
                h.truncate(20);
                self.changes = h;
            }
        }
        if let Some(s) = self.slow_loader.poll() {
            self.slow = Some(s);
            self.merge_temps();
        }
        if let Some(d) = self.disks_loader.poll() {
            self.disks = d;
        }
        if let Some(t) = self.cmd_loader.poll() {
            self.cmd_temps = t;
            self.merge_temps();
        }
        if let Some(n) = self.needs_loader.poll() {
            self.needs = Some(n);
        }
    }

    /// A change finished (a restart, an update): look again at what needs a restart.
    fn applied(&mut self, sh: &Shared) {
        self.needs = None;
        self.activate(sh);
    }

    /// Sample every second; reload the slower facts every 30 seconds (the costlier ones every
    /// 5 minutes), what needs a restart every 5 minutes, and SMART every 30 minutes.
    fn tick(&mut self, sh: &Shared) {
        self.sample();
        self.secs += 1;
        if self.secs.is_multiple_of(1800) {
            self.slow = None;
        }
        if self.secs.is_multiple_of(30) && !self.loader.busy() {
            self.reload(sh.distro.family, self.secs.is_multiple_of(300));
        }
    }

    /// System facts and the hardening score, CPU, memory with swap and pressure, network graphs,
    /// disks, and this boot's errors.
    fn draw(&mut self, f: &mut Frame, area: Rect, sh: &Shared) {
        let [top, mid, bottom] = Layout::vertical([Constraint::Length(12), Constraint::Length(8), Constraint::Min(8)]).areas(area);
        let [sys, cpu] = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(top);
        let [mem, net, dio] = Layout::horizontal([Constraint::Percentage(34), Constraint::Percentage(33), Constraint::Percentage(33)]).areas(mid);

        // system facts
        let s = sh.summary.borrow();
        let mut lines = vec![];
        let i = self.info.as_ref();
        lines.push(kv("Host", i.map(|i| i.hostname.clone()).unwrap_or_default(), FG));
        lines.push(kv("OS", format!("{} ({})", sh.distro.name, sh.distro.family.label()), FG));
        // the kernel, and whether a reboot or a restart is due (a click, or r, deals with it)
        let mut kl = vec![Span::styled(format!("{:<14}", "Kernel"), fg(MUTED)), Span::styled(read_trim("/proc/sys/kernel/osrelease"), fg(FG))];
        if let Some((kind, at)) = i.and_then(|i| i.scheduled.clone()) {
            kl.push(Span::styled(format!("  {kind} at {}", crate::util::fmt_local(at as i64).get(11..).unwrap_or("")), fg(PURPLE)));
        } else if let Some(n) = &self.needs {
            if n.reboot.is_some() {
                kl.push(Span::styled("  reboot required", fg(YELLOW)));
            } else if !n.services.is_empty() {
                kl.push(Span::styled(format!("  {} service{} need a restart", n.services.len(), if n.services.len() == 1 { "" } else { "s" }), fg(YELLOW)));
            }
        }
        hit(Rect { x: sys.x + 1, y: sys.y + 1 + lines.len() as u16, width: sys.width.saturating_sub(2), height: 1 }, Hit::Key(KeyCode::Char('r')));
        lines.push(Line::from(kl));
        lines.push(kv("Uptime", format!("{}   load {:.2} {:.2} {:.2}", fmt_duration(proc::uptime_secs()), self.load.0, self.load.1, self.load.2), FG));
        if let Some(i) = i {
            lines.push(kv("Platform", match i.virt.as_str() { "none" => "bare metal".into(), "" => "unknown (systemd-detect-virt isn't available)".into(), v => v.to_string() }, FG));
            let ntp = if i.time.synced == "yes" { ("synchronized", GREEN) } else if i.time.ntp == "yes" { ("NTP on, not synced yet", YELLOW) } else { ("NTP off", RED) };
            lines.push(Line::from(vec![Span::styled(format!("{:<14}", "Time"), fg(MUTED)), Span::styled(format!("{}  ", i.time.timezone), fg(FG)), Span::styled(ntp.0, fg(ntp.1))]));
            let failed = failed_line(&i.failed);
            // a click on the line opens Services
            hit(Rect { x: sys.x + 1, y: sys.y + 1 + lines.len() as u16, width: sys.width.saturating_sub(2), height: 1 }, Hit::Section(SERVICES));
            lines.push(kv("Failed units", failed.0, failed.1));
        } else {
            lines.push(Line::from(Span::styled(format!("{} loading…", spinner()), fg(DIM))));
        }
        let (score, sc) = match s.score {
            Some(v) => (format!("{v}%  ({} failing; see Security)", s.failing), if v >= 80 { GREEN } else if v >= 60 { YELLOW } else { RED }),
            None => ("not audited yet (press 0, or click)".into(), DIM),
        };
        // a click on the line opens Security
        hit(Rect { x: sys.x + 1, y: sys.y + 1 + lines.len() as u16, width: sys.width.saturating_sub(2), height: 1 }, Hit::Section(SECURITY));
        lines.push(kv("Hardening", score, sc));
        // pending updates; a click opens Packages
        let (up, uc) = match s.updates {
            Some((0, _)) => ("none pending".to_string(), GREEN),
            Some((n, 0)) => (format!("{n} pending"), YELLOW),
            Some((n, sec)) => (format!("{n} pending, {sec} security"), RED),
            None => (format!("{} checking…", spinner()), DIM),
        };
        hit(Rect { x: sys.x + 1, y: sys.y + 1 + lines.len() as u16, width: sys.width.saturating_sub(2), height: 1 }, Hit::Open(PACKAGES, 0));
        lines.push(kv("Updates", up, uc));
        // failed SSH logins in the last day; a click opens Users at Failed logins
        let (fl, fc) = match i.map(|i| i.logins) {
            Some(Some(0)) => ("none in 24 h".to_string(), GREEN),
            Some(Some(n)) => (format!("{n} failure lines in 24 h"), if n > 50 { RED } else { YELLOW }),
            Some(None) => ("the journal can't be read".to_string(), DIM),
            None => (String::new(), DIM),
        };
        hit(Rect { x: sys.x + 1, y: sys.y + 1 + lines.len() as u16, width: sys.width.saturating_sub(2), height: 1 }, Hit::Open(USERS, crate::views::users::FAILED));
        lines.push(kv("SSH failures", fl, fc));
        // recommended tools that would let the panel show more; a click opens the list to install them
        if let Some(sl) = self.slow.as_ref().filter(|sl| !sl.missing.is_empty()) {
            hit(Rect { x: sys.x + 1, y: sys.y + 1 + lines.len() as u16, width: sys.width.saturating_sub(2), height: 1 }, Hit::Open(PACKAGES, crate::views::packages::RECOMMENDED));
            lines.push(kv("Tools", format!("{} recommended missing ({}): click to install", sl.missing.len(), sl.missing.join(", ")), YELLOW));
        }
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(ACCENT);
        f.render_widget(Paragraph::new(lines).block(block("System", false)), sys);

        // cpu
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(CYAN);
        let b = block(&format!("CPU {:.0}%  ({} cores)", self.cpu, self.cores.len()), false);
        hit(cpu, Hit::Open(crate::views::PROCESSES, 0));
        let inner = b.inner(cpu);
        f.render_widget(b, cpu);
        let [spark, act, cores] = Layout::vertical([Constraint::Length(4), Constraint::Length(1), Constraint::Min(1)]).areas(inner);
        let data = tail(&self.cpu_hist, spark.width as usize);
        // activity: context switches and new processes per second, the run queue, and tasks
        // waiting on I/O (a rising blocked count points at the disks, not the CPU)
        let (cs, forks, run, blocked) = self.activity;
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("switches/s ", fg(DIM)),
                Span::styled(format!("{cs}  "), fg(FG)),
                Span::styled("new procs/s ", fg(DIM)),
                Span::styled(format!("{forks}  "), fg(FG)),
                Span::styled("running ", fg(DIM)),
                Span::styled(format!("{run}  "), fg(FG)),
                Span::styled("blocked on I/O ", fg(DIM)),
                Span::styled(blocked.to_string(), fg(if blocked > 0 { YELLOW } else { FG })),
            ])),
            act,
        );
        f.render_widget(Sparkline::default().data(&data).max(100).style(fg(ACCENT)), spark);
        let per: Vec<Span> = self
            .cores
            .iter()
            .enumerate()
            .flat_map(|(n, p)| [Span::styled(format!("{n:>2} "), fg(DIM)), Span::styled(bar(p / 100.0, 6), fg(pct_color(*p))), Span::raw("  ")])
            .collect();
        f.render_widget(Paragraph::new(Line::from(per)).wrap(ratatui::widgets::Wrap { trim: false }), cores);

        // memory
        // used is what isn't available: MemAvailable estimates what can be had without swapping,
        // which counts reclaimable cache as free (proc_meminfo(5))
        let used = self.mem.total.saturating_sub(self.mem.available);
        let target = if self.mem.total > 0 { used as f64 / self.mem.total as f64 } else { 0.0 };
        // the gauge eases to a new value rather than jump (in percent, so the easing has a scale)
        self.mem_shown = ease(self.mem_shown * 100.0, target * 100.0) / 100.0;
        let ratio = self.mem_shown.clamp(0.0, 1.0);
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(GREEN);
        let b = block("Memory", false);
        hit(mem, Hit::Open(crate::views::PROCESSES, 0));
        let inner = b.inner(mem);
        f.render_widget(b, mem);
        let [g1, l1, g2, l2] = Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Length(1), Constraint::Length(2)]).areas(inner);
        f.render_widget(Gauge::default().ratio(ratio).gauge_style(Style::new().fg(pct_color(ratio * 100.0)).bg(PANEL)).label(format!("{} / {}", fmt_bytes(used), fmt_bytes(self.mem.total))), g1);
        f.render_widget(Paragraph::new(Span::styled(format!("available {}   cache {}   dirty {}", fmt_bytes(self.mem.available), fmt_bytes(self.mem.cached), fmt_bytes(self.mem.dirty)), fg(MUTED))), l1);
        let swap_used = self.mem.swap_total.saturating_sub(self.mem.swap_free);
        let sr = if self.mem.swap_total > 0 { swap_used as f64 / self.mem.swap_total as f64 } else { 0.0 };
        f.render_widget(Gauge::default().ratio(sr).gauge_style(Style::new().fg(PURPLE).bg(PANEL)).label(if self.mem.swap_total > 0 { format!("swap {} / {}", fmt_bytes(swap_used), fmt_bytes(self.mem.swap_total)) } else { "no swap".into() }), g2);
        let psi: Vec<Span> = self
            .psi
            .iter()
            .flat_map(|(r, s10, _, _)| [Span::styled(format!("{} ", if r == "memory" { "mem" } else { r }), fg(MUTED)), Span::styled(format!("{s10:.1}%  "), fg(if *s10 > 10.0 { RED } else if *s10 > 1.0 { YELLOW } else { GREEN }))])
            .collect();
        let mut psi_line = vec![Span::styled("stall (PSI, 10s)  ", fg(DIM))];
        psi_line.extend(psi);
        f.render_widget(Paragraph::new(Line::from(psi_line)), l2);

        // network
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(PURPLE);
        let b = block(&format!("Network  ↓ {}/s  ↑ {}/s", fmt_bytes(self.rx), fmt_bytes(self.tx)), false);
        hit(net, Hit::Open(crate::views::NETWORK, crate::views::NET_LIVE));
        let inner = b.inner(net);
        f.render_widget(b, net);
        let [r1, r2] = Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(inner);
        let w = r1.width as usize;
        let rx = tail(&self.rx_hist, w);
        let tx = tail(&self.tx_hist, w);
        f.render_widget(Sparkline::default().data(&rx).style(fg(GREEN)), r1);
        f.render_widget(Sparkline::default().data(&tx).style(fg(PURPLE)), r2);

        // disk I/O: all disks together as two graphs, then the busiest disks one per line
        set_section(YELLOW);
        let rd = self.rd_hist.back().copied().unwrap_or(0);
        let wr = self.wr_hist.back().copied().unwrap_or(0);
        let b = block(&format!("Disk I/O  read {}/s  write {}/s  (click: by process)", fmt_bytes(rd), fmt_bytes(wr)), false);
        let inner = b.inner(dio);
        f.render_widget(b, dio);
        // a click anywhere on the panel opens Processes at Disk I/O: who is reading and writing
        hit(dio, Hit::Open(crate::views::PROCESSES, crate::views::processes::DISK_IO));
        let per_disk = (inner.height as usize).saturating_sub(2).min(self.disk_rates.len());
        let [g1, g2, list] = Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Min(0)]).areas(inner);
        let w = g1.width as usize;
        f.render_widget(Sparkline::default().data(tail(&self.rd_hist, w)).style(fg(CYAN)), g1);
        f.render_widget(Sparkline::default().data(tail(&self.wr_hist, w)).style(fg(YELLOW)), g2);
        let lines: Vec<Line> = self
            .disk_rates
            .iter()
            .take(per_disk)
            .map(|(n, r, wr, util)| {
                Line::from(vec![
                    Span::styled(format!("{:<9}", crate::util::ellipsize(n, 8)), fg(FG)),
                    Span::styled(format!("r {:>9}/s ", fmt_bytes(*r)), fg(CYAN)),
                    Span::styled(format!("w {:>9}/s ", fmt_bytes(*wr)), fg(YELLOW)),
                    Span::styled(format!("busy {util:>3.0}%"), fg(pct_color(*util))),
                ])
            })
            .collect();
        f.render_widget(Paragraph::new(lines), list);

        // Below, two rows of three: disks, temperatures, who is logged in; recent changes, recent
        // logins, recent errors.
        let [upper, lower] = Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(bottom);
        let [bottom, heat, who] = Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(28), Constraint::Percentage(32)]).areas(upper);
        let [recent, logins, problems] = Layout::horizontal([Constraint::Percentage(36), Constraint::Percentage(30), Constraint::Percentage(34)]).areas(lower);
        self.draw_temps(f, heat);
        self.draw_changes(f, recent);
        self.draw_sessions(f, who);
        self.draw_logins(f, logins);
        let errs: Vec<Line> = self.info.as_ref().map_or(Vec::new(), |i| error_lines(&i.problems, problems.height.saturating_sub(2) as usize));
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(RED);
        f.render_widget(Paragraph::new(errs).block(block("Recent errors (journal, this boot)", false)), problems);
        hit(problems, Hit::Open(crate::views::LOGS, crate::views::LOG_JOURNAL));
        // the bar takes what the panel has left after the name, the percentage and the free space
        let bw = (bottom.width as usize).saturating_sub(2 + 18 + 7 + 15).clamp(4, 24);
        let lines: Vec<Line> = self
            .disks
            .iter()
            .take(bottom.height.saturating_sub(2) as usize)
            .map(|m| {
                let p = if m.size > 0 { 100.0 * m.used as f64 / m.size as f64 } else { 0.0 };
                Line::from(vec![
                    Span::styled(format!("{:<18}", crate::util::ellipsize(&m.target, 17)), fg(FG)),
                    Span::styled(bar(p / 100.0, bw), fg(pct_color(p))),
                    Span::styled(format!(" {p:>3.0}%  {} free", fmt_bytes(m.avail)), fg(MUTED)),
                ])
            })
            .collect();
        // each panel in its own colour, so the dashboard reads at a glance
        set_section(YELLOW);
        f.render_widget(Paragraph::new(lines).block(block("Disks", false)), bottom);
        hit(bottom, Hit::Open(crate::views::STORAGE, 0));
    }

    /// h and t ask for a new host name or time zone; n turns NTP on or off.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        match k.code {
            KeyCode::Char('h') => Act::Input { title: "Host name", prompt: "New host name (letters, digits, hyphens; dots separate labels)".into(), initial: read_trim("/proc/sys/kernel/hostname"), tag: "hostname" },
            KeyCode::Char('t') => Act::Input {
                title: "Time zone", prompt: "Time zone, for example Europe/Berlin or America/Chicago".into(),
                initial: self.info.as_ref().map(|i| i.time.timezone.clone()).unwrap_or_default(),
                tag: "timezone",
            },
            KeyCode::Char('n') => {
                let on = self.info.as_ref().is_some_and(|i| i.time.ntp == "yes");
                Act::plan(systemd::ntp_plan(&systemd::time_settings(), !on))
            }
            KeyCode::Char('b') => self.power_form(),
            // who is using the disks: Processes at Disk I/O
            KeyCode::Char('d') => Act::Open(crate::views::PROCESSES, crate::views::processes::DISK_IO),
            KeyCode::Char('l') => {
                let (lang, keymap) = self.info.as_ref().map(|i| i.locale.clone()).unwrap_or_default();
                Act::Form {
                    title: " Language and keyboard ".into(),
                    tag: "locale",
                    fields: vec![Field::new("Locale", lang, "such as en_US.UTF-8, de_DE.UTF-8 (localectl list-locales)"), Field::new("Keymap", keymap, "the console keyboard: us, de, fr, uk... (localectl list-keymaps)")],
                }
            }
            KeyCode::Char('s') => Act::read("Time synchronization", || Ok(("Time synchronization".into(), crate::views::plain(&crate::sys::locale::timesync(), FG)))),
            KeyCode::Char('c') => Act::Detail("Temperatures and their limits".into(), temps_detail(&self.temps, self.slow.as_ref().map_or(&[][..], |s| &s.hints))),
            KeyCode::Char('r') => {
                let Some(n) = &self.needs else { return Act::Status("still checking what needs a restart".into(), Level::Info) };
                if !n.services.is_empty() {
                    return Act::Confirm(crate::sys::power::restart_plan(&n.services));
                }
                if let Some(why) = &n.reboot {
                    return Act::Status(format!("a reboot is needed ({why}): b schedules one"), Level::Warn);
                }
                if let Some((kind, at)) = self.info.as_ref().and_then(|i| i.scheduled.clone()) {
                    return Act::Status(format!("{kind} scheduled for {}: b cancels it", crate::util::fmt_local(at as i64)), Level::Info);
                }
                let s = if n.sessions > 0 { format!("no service needs a restart ({} process{} in login sessions run replaced files: log in again)", n.sessions, if n.sessions == 1 { "" } else { "es" }) } else { "nothing needs a reboot or a restart".into() };
                Act::Status(s, Level::Ok)
            }
            _ => Act::None,
        }
    }

    /// The power form's values.
    fn form(&mut self, tag: &str, v: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        use crate::sys::power::{self, When};
        if tag == "locale" {
            let get = |i: usize| v.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
            let (lang, keymap) = (get(0), get(1));
            return Ok(Act::Prepare { title: "Set the system language and keyboard".into(), job: Box::new(move || crate::sys::locale::plan(&crate::sys::locale::current(), &lang, &keymap)) });
        }
        if tag != "power" {
            return Ok(Act::None);
        }
        let get = |i: usize| v.get(i).cloned().unwrap_or_default();
        if get(0) == "cancel scheduled" {
            return Ok(Act::Confirm(Plan::new("Cancel the scheduled shutdown", "power").step(Step::run(&["shutdown", "-c"]))));
        }
        let when = match get(1).as_str() {
            "now" => When::Now,
            "in 5 minutes" => When::In(5),
            "in 15 minutes" => When::In(15),
            "in 1 hour" => When::In(60),
            _ => {
                let (h, m) = power::parse_clock(&get(2)).ok_or("the time is HH:MM, such as 02:30")?;
                When::At(h, m)
            }
        };
        let now = crate::util::fmt_local(crate::util::now_epoch() as i64);
        let local = power::parse_clock(now.get(11..16).unwrap_or("00:00")).unwrap_or((0, 0));
        let sessions = self.info.as_ref().map_or(0, |i| i.sessions.len());
        let remote = crate::sys::sshkeys::ssh_connection().is_some();
        Ok(Act::Confirm(power::plan(get(0) == "reboot", &when, &get(3), local, sessions, remote)))
    }

    /// Check the host name or time zone typed, and offer the change (the undo sets the old one).
    fn input(&mut self, tag: &str, value: String, _sh: &Shared) -> Act {
        match tag {
            "hostname" => Act::plan(systemd::hostname_plan(&read_trim("/proc/sys/kernel/hostname"), &value)),
            "timezone" => {
                let old = self.info.as_ref().map(|i| i.time.timezone.clone()).unwrap_or_else(|| "UTC".into());
                Act::plan(systemd::timezone_plan(&old, &value, &systemd::timezones()))
            }
            _ => Act::None,
        }
    }

    /// The keys of this section.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("h", "host name"), ("t", "time zone"), ("n", "NTP on/off"), ("s", "time sync"), ("c", "temperatures, limits"), ("l", "language, keyboard"), ("d", "disk I/O by process"), ("b", "reboot / power off"), ("r", "restart what needs it")]
    }
}

/// The units in the failed state, from `systemctl list-units --failed`.
fn failed_units(o: &crate::util::Output) -> Result<Vec<String>, String> {
    if !o.ok() {
        return Err(o.reason());
    }
    Ok(o.out.lines().filter_map(|l| l.split_whitespace().next()).map(sanitize).collect())
}

/// The failed units for the System panel, with their colour.
fn failed_line(failed: &Result<Vec<String>, String>) -> (String, ratatui::style::Color) {
    match failed {
        Err(e) => (format!("couldn't be read: {e}"), YELLOW),
        Ok(v) if v.is_empty() => ("none".to_string(), GREEN),
        Ok(v) => (format!("{}: {}", v.len(), v.join(", ")), RED),
    }
}

/// The newest `n` of this boot's errors, newest first.
fn error_lines(problems: &Result<Vec<systemd::Entry>, String>, n: usize) -> Vec<Line<'static>> {
    match problems {
        Err(e) => vec![Line::from(Span::styled(format!("couldn't be read: {e}"), fg(YELLOW)))],
        Ok(v) if v.is_empty() => vec![Line::from(Span::styled("no errors logged since boot", fg(GREEN)))],
        Ok(v) => v
            .iter()
            .rev()
            .take(n)
            .map(|e| {
                Line::from(vec![
                    Span::styled(format!("{} ", e.time.get(11..16).unwrap_or("")), fg(DIM)),
                    Span::styled(format!("{}: ", if e.ident.is_empty() { &e.unit } else { &e.ident }), fg(MUTED)),
                    Span::styled(e.message.clone(), fg(if e.priority <= 2 { RED } else { YELLOW })),
                ])
            })
            .collect(),
    }
}

/// A heat level's colour: green, yellow, red; critical is red too, shown reversed.
fn heat_colour(h: Heat) -> Color {
    match h {
        Heat::Good => GREEN,
        Heat::Warm => YELLOW,
        Heat::Hot | Heat::Critical => RED,
    }
}

/// A level's short word for the panel.
fn short(h: Heat) -> &'static str {
    match h {
        Heat::Good => "ok",
        Heat::Warm => "warm",
        Heat::Hot => "hot",
        Heat::Critical => "crit",
    }
}

/// Every sensor with its level, each limit and where the number comes from.
fn temps_detail(temps: &[Temp], hints: &[String]) -> Vec<Line<'static>> {
    let mut out = vec![
        Line::from(Span::styled("Each sensor is judged against the limits its own hardware gives. Warm: close to hot. Hot: the hardware throttles here, or its maker says it is too hot. Critical: it shuts down here, or the kernel shuts the machine down.", fg(MUTED))),
        Line::from(Span::styled("A ~ marks ctrlpanel's rule of thumb, used where the hardware gives no number.", fg(MUTED))),
        Line::from(""),
    ];
    if temps.is_empty() {
        out.push(Line::from(Span::styled("No temperature sensors here (normal in a VM or container). On hardware, load the sensor driver: coretemp or k10temp for the CPU, drivetemp for SATA drives (modprobe drivetemp); NVMe drives report on their own.", fg(MUTED))));
    }
    for h in hints {
        out.push(Line::from(Span::styled(format!("▸ {h}"), fg(YELLOW))));
    }
    if !hints.is_empty() {
        out.push(Line::from(""));
    }
    for t in temps {
        let h = t.level();
        let mut head = vec![Span::styled(t.label.clone(), bold(FG)), Span::styled(format!("  {:.1} °C  ", t.celsius), bold(heat_colour(h))), Span::styled(h.label().to_string(), bold(heat_colour(h)))];
        let mut from = vec![t.driver.clone()];
        if let Some(z) = &t.zone {
            from.push(z.clone());
        }
        head.push(Span::styled(format!("   {}", from.join(", ")), fg(DIM)));
        if let Some(hi) = t.highest {
            head.push(Span::styled(format!("   highest it remembers: {hi:.0} °C"), fg(DIM)));
        }
        out.push(Line::from(head));
        for l in &t.limits {
            let on = t.celsius >= l.celsius;
            out.push(Line::from(vec![
                Span::styled(format!("    {:<9}", l.level.label()), fg(heat_colour(l.level))),
                Span::styled(format!("{}{:>4.0} °C  ", if l.assumed { "~" } else { " " }, l.celsius), if on { bold(heat_colour(l.level)) } else { fg(FG) }),
                Span::styled(l.source.clone(), fg(if l.assumed { DIM } else { MUTED })),
            ]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What couldn't be read isn't an all-clear: with systemctl and journalctl failing, the Dashboard had
    /// "none" and "no errors logged since boot" in green.
    #[test]
    fn unread_is_not_none() {
        let no = |out: &str| crate::util::Output { code: 1, out: out.into(), err: "Failed to list units: Connection timed out".into() };
        let ok = |out: &str| crate::util::Output { code: 0, out: out.into(), err: String::new() };
        let (t, c) = failed_line(&failed_units(&no("")));
        assert!(t.contains("couldn't be read") && t.contains("timed out") && c == YELLOW, "{t}");
        assert_eq!(failed_line(&failed_units(&ok(""))), ("none".to_string(), GREEN));
        assert_eq!(failed_line(&failed_units(&ok("a.service loaded failed failed A\nb.mount loaded failed failed B\n"))), ("2: a.service, b.mount".to_string(), RED));
        let text = |l: Vec<Line>| l.iter().map(|l| l.spans.iter().map(|s| s.content.to_string()).collect::<String>()).collect::<Vec<_>>().join("|");
        assert!(text(error_lines(&Err("the system journal needs root".into()), 5)).contains("couldn't be read: the system journal needs root"));
        assert_eq!(text(error_lines(&Ok(vec![]), 5)), "no errors logged since boot");
    }

    /// A click on a box opens the section behind it, as the guide says: half of them did nothing.
    #[test]
    fn every_box_opens_its_section() {
        use ratatui::{Terminal, backend::TestBackend};
        let sh = Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
        let mut d = Dashboard::default();
        let mut t = Terminal::new(TestBackend::new(160, 50)).unwrap();
        crate::ui::clear_hits();
        t.draw(|f| d.draw(f, f.area(), &sh)).unwrap();
        let b = t.backend().buffer();
        let rows: Vec<String> = (0..50).map(|y| (0..160).map(|x| b[(x, y)].symbol().chars().next().unwrap_or(' ')).collect()).collect();
        for (title, section, page) in [("CPU ", "Processes", "List"), ("Memory", "Processes", "List"), ("Network ", "Network", "Live rates"), ("Disk I/O ", "Processes", "Disk I/O"), ("Disks", "Storage", "Mounts"), ("Logged in now", "Users", "Recent logins"), ("Recent logins", "Users", "Recent logins"), ("Recent errors", "Logs", "Journal")] {
            let (y, x) = rows.iter().enumerate().find_map(|(y, r)| r.find(title).map(|i| (y, r[..i].chars().count()))).unwrap_or_else(|| panic!("{title}: {}", rows.join("\n")));
            let Some(Hit::Open(s, p)) = crate::ui::hit_at(x as u16 + 4, y as u16 + 3) else { panic!("a click on {title} does nothing") };
            let v = &crate::views::all(&sh)[s];
            assert_eq!((v.name(), v.tabs()[p]), (section, page), "{title}");
        }
        assert!(matches!(crate::ui::hit_at(rows.iter().find_map(|r| r.find("Temperatures").map(|i| r[..i].chars().count())).unwrap() as u16, 21), Some(Hit::Key(KeyCode::Char('c')))));
    }

    /// chronyc can take seconds (it asks DNS for each source's name): read in the background, not on the
    /// screen's own thread, which stood still for as long.
    #[test]
    fn time_sync_is_read_in_the_background() {
        let sh = Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
        let mut d = Dashboard::default();
        assert!(matches!(d.key(KeyEvent::from(KeyCode::Char('s')), &sh), Act::Lookup { .. }));
        assert!(matches!(d.form("locale", vec!["de_DE.UTF-8".into(), String::new()], &sh), Ok(Act::Prepare { .. })));
    }
}
