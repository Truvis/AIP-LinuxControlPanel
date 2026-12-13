// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The live meters in the header: CPU, memory, swap, load, disk and network rates, and the
//! hottest sensor, sampled once a second from the same sources as the Dashboard (/proc/stat,
//! /proc/meminfo, /proc/loadavg, /proc/diskstats, /proc/net/dev, hwmon). Rates need two
//! samples, so the first second shows only the levels.

use std::collections::HashMap;
use std::time::Instant;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Span;

use crate::sys::{diskio, hw, net, proc};
use crate::ui::*;

/// The last sample and what the meters show.
#[derive(Default)]
pub struct Meters {
    /// When it was taken, to keep to one sample a second.
    at: Option<Instant>,
    cpu_prev: Option<proc::CpuTimes>,
    disk_prev: Option<HashMap<String, (u64, u64)>>,
    net_prev: Option<HashMap<String, (u64, u64)>>,
    /// Samples taken, for the slower temperature reading.
    n: u64,
    /// CPU busy, percent of all cores.
    pub cpu: Option<f64>,
    /// Memory in use (total less available), percent.
    pub mem: f64,
    /// Swap in use, percent; None without swap.
    pub swap: Option<f64>,
    /// The one-minute load, and the number of CPUs it is measured against.
    pub load: f64,
    pub cpus: usize,
    /// Disk bytes read and written per second, all whole disks.
    pub disk: Option<(u64, u64)>,
    /// Network bytes received and sent per second, physical interfaces.
    pub net: Option<(u64, u64)>,
    /// The hottest sensor: its label, degrees and level.
    pub temp: Option<(String, f64, hw::Heat)>,
}

/// The interfaces whose traffic counts: the ones with a device under them (network cards), so a
/// bridge, a bond or a veth doesn't count the same bytes again; all but lo where none has one
/// (a container's veth).
fn physical(counters: HashMap<String, (u64, u64)>) -> HashMap<String, (u64, u64)> {
    let has_device = |n: &str| std::path::Path::new(&format!("/sys/class/net/{n}/device")).exists();
    if counters.keys().any(|n| has_device(n)) { counters.into_iter().filter(|(n, _)| has_device(n)).collect() } else { counters }
}

/// The disks whose I/O counts: the bottom layer, so a device mapper or md device built on a disk
/// (LVM, LUKS, RAID) doesn't count the same bytes as the disk under it.
fn bottom(disks: &HashMap<String, diskio::DiskCounters>) -> HashMap<String, (u64, u64)> {
    let stacked = |n: &str| std::fs::read_dir(format!("/sys/block/{n}/slaves")).map(|mut d| d.next().is_some()).unwrap_or(false);
    disks.iter().filter(|(k, _)| !stacked(k)).map(|(k, c)| (k.clone(), (c.read, c.written))).collect()
}

/// The growth of a set of counters over `dt` seconds, per second; a counter that started over
/// (an interface that came back) counts as no growth.
fn rate<K: std::hash::Hash + Eq>(now: &HashMap<K, (u64, u64)>, prev: &HashMap<K, (u64, u64)>, dt: f64) -> (u64, u64) {
    let (mut a, mut b) = (0u64, 0u64);
    for (k, (x, y)) in now {
        if let Some((px, py)) = prev.get(k) {
            a += x.saturating_sub(*px);
            b += y.saturating_sub(*py);
        }
    }
    ((a as f64 / dt) as u64, (b as f64 / dt) as u64)
}

impl Meters {
    /// Take a sample if a second has passed since the last; true when one was taken.
    pub fn sample(&mut self) -> bool {
        let now = Instant::now();
        let dt = match self.at {
            // the shell's one-second tick can come a few milliseconds early
            Some(t) if now.duration_since(t).as_millis() < 900 => return false,
            Some(t) => now.duration_since(t).as_secs_f64().max(0.001),
            None => 0.0,
        };
        let (all, cores) = proc::cpu_times();
        if let Some(p) = self.cpu_prev {
            self.cpu = Some(proc::cpu_pct(p, all));
        }
        self.cpu_prev = Some(all);
        self.cpus = cores.len().max(1);
        let m = proc::meminfo();
        if m.total > 0 {
            self.mem = (m.total.saturating_sub(m.available)) as f64 * 100.0 / m.total as f64;
        }
        self.swap = (m.swap_total > 0).then(|| (m.swap_total.saturating_sub(m.swap_free)) as f64 * 100.0 / m.swap_total as f64);
        self.load = proc::loadavg().0;
        let disks = bottom(&diskio::read());
        if let (Some(p), true) = (&self.disk_prev, dt > 0.0) {
            self.disk = Some(rate(&disks, p, dt));
        }
        self.disk_prev = Some(disks);
        let nets = physical(net::counters());
        if let (Some(p), true) = (&self.net_prev, dt > 0.0) {
            self.net = Some(rate(&nets, p, dt));
        }
        self.net_prev = Some(nets);
        // sensors are slower to read: every fifth second
        if self.n.is_multiple_of(5) {
            self.temp = hw::temps(&crate::fsys::Root::default()).into_iter().max_by(|a, b| a.celsius.total_cmp(&b.celsius)).map(|t| (t.label.clone(), t.celsius, t.level()));
        }
        self.n += 1;
        self.at = Some(now);
        true
    }
}

/// A rate in bytes per second, short: 0, 820B, 12K, 3.4M, 1.2G.
pub fn short_rate(b: u64) -> String {
    let f = b as f64;
    match b {
        0 => "0".into(),
        _ if f < 1024.0 => format!("{b}B"),
        _ if f < 1024.0 * 1024.0 => format!("{:.0}K", f / 1024.0),
        _ if f < 1024.0 * 1024.0 * 1024.0 => format!("{:.1}M", f / 1024.0 / 1024.0),
        _ => format!("{:.1}G", f / 1024.0 / 1024.0 / 1024.0),
    }
}

/// A small bar of `w` cells for a percentage, in eighths: ▏▎▍▌▋▊▉█.
pub fn bar(pct: f64, w: usize) -> String {
    const EIGHTHS: [char; 9] = [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];
    let filled = (pct.clamp(0.0, 100.0) / 100.0 * (w * 8) as f64).round() as usize;
    (0..w).map(|i| EIGHTHS[filled.saturating_sub(i * 8).min(8)]).collect()
}

/// One meter: what it shows, short and in full, and where a click on it goes.
struct Part {
    /// With a bar where it has one.
    full: Vec<Span<'static>>,
    /// Without the bar.
    short: Vec<Span<'static>>,
    /// The section and tab that break it down.
    to: (usize, usize),
}

/// The meters as parts, left to right.
fn parts(m: &Meters) -> Vec<Part> {
    let label = |t: &str| Span::styled(format!("{t} "), fg(MUTED));
    let track = |pct: f64, w: usize| Span::styled(bar(pct, w), Style::new().fg(pct_color(pct)).bg(BG));
    let value = |t: String, c| Span::styled(t, bold(c));
    // a space before the number keeps a full bar from running into 100%
    let pctv = |p: f64| value(format!(" {p:>3.0}%"), if p >= 75.0 { pct_color(p) } else { FG });
    let procs = (crate::views::PROCESSES, 0);
    let mut v = Vec::new();
    match m.cpu {
        Some(c) => v.push(Part { full: vec![label("CPU"), track(c, 5), pctv(c)], short: vec![label("CPU"), pctv(c)], to: procs }),
        None => v.push(Part { full: vec![label("CPU"), value("  …".into(), MUTED)], short: vec![label("CPU"), value("…".into(), MUTED)], to: procs }),
    }
    v.push(Part { full: vec![label("MEM"), track(m.mem, 5), pctv(m.mem)], short: vec![label("MEM"), pctv(m.mem)], to: procs });
    if let Some(s) = m.swap {
        v.push(Part { full: vec![label("SWAP"), pctv(s)], short: vec![label("SWP"), pctv(s)], to: procs });
    }
    // the load against the CPUs: a full machine has a load of one per CPU
    let lp = m.load * 100.0 / m.cpus.max(1) as f64;
    let lc = if lp >= 75.0 { pct_color(lp) } else { FG };
    let load = vec![label("LOAD"), value(format!("{:.2}", m.load), lc), Span::styled(format!("/{}", m.cpus.max(1)), fg(DIM))];
    v.push(Part { short: load.clone(), full: load, to: (crate::views::TROUBLESHOOT, crate::views::TROUBLE_NOW) });
    let io = |a: Option<(u64, u64)>, l: &str, r: &str, w: &str| match a {
        Some((x, y)) => vec![label(l), Span::styled(r.to_string(), fg(DIM)), value(short_rate(x), FG), Span::styled(format!(" {w}"), fg(DIM)), value(short_rate(y), FG)],
        None => vec![label(l), value("…".into(), MUTED)],
    };
    let disk = io(m.disk, "DISK", "r ", "w ");
    v.push(Part { short: disk.clone(), full: disk, to: (crate::views::PROCESSES, crate::views::processes::DISK_IO) });
    let netp = io(m.net, "NET", "↓", "↑");
    v.push(Part { short: netp.clone(), full: netp, to: (crate::views::NETWORK, crate::views::NET_TRAFFIC) });
    if let Some((_, c, heat)) = &m.temp {
        let col = match heat {
            hw::Heat::Good => FG,
            hw::Heat::Warm => YELLOW,
            _ => RED,
        };
        let t = vec![label("TEMP"), value(format!("{c:.0}°C"), col)];
        v.push(Part { short: t.clone(), full: t, to: (0, 0) });
    }
    v
}

/// Draw the meters on one row; each opens where it is broken down when clicked. Short of room,
/// the bars go first, then the meters at the right end.
pub fn draw(f: &mut Frame, area: Rect, m: &Meters) {
    let ps = parts(m);
    let gap = 3usize;
    let width = |full: bool| ps.iter().map(|p| (if full { &p.full } else { &p.short }).iter().map(Span::width).sum::<usize>() + gap).sum::<usize>();
    let full = width(true) <= area.width as usize;
    let mut out: Vec<(Span<'static>, Option<Hit>)> = Vec::new();
    let mut used = 0usize;
    for p in ps {
        let spans = if full { p.full } else { p.short };
        let w: usize = spans.iter().map(Span::width).sum();
        if used + w > area.width as usize {
            break;
        }
        used += w + gap;
        let h = Some(Hit::Open(p.to.0, p.to.1));
        out.extend(spans.into_iter().map(|s| (s, h.clone())));
        out.push((Span::raw(" ".repeat(gap)), None));
    }
    clickable_line(f, area, out, Style::new().bg(PANEL));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rates, bars and levels.
    #[test]
    fn shows() {
        let prev: HashMap<&str, (u64, u64)> = [("eth0", (1000, 500)), ("eth1", (10, 10))].into();
        let now: HashMap<&str, (u64, u64)> = [("eth0", (3048, 1524)), ("eth1", (5, 10)), ("new0", (99, 99))].into();
        // eth1 started over: no growth; new0 has no earlier sample
        assert_eq!(rate(&now, &prev, 2.0), (1024, 512));
        assert_eq!((short_rate(0), short_rate(800), short_rate(12 * 1024), short_rate(3_565_158)), ("0".into(), "800B".into(), "12K".into(), "3.4M".into()));
        assert_eq!(bar(50.0, 4), "██  ");
        assert_eq!(bar(100.0, 2), "██");
        assert_eq!(bar(0.0, 2), "  ");
        assert_eq!(bar(6.25, 2), "▏ ");
        // a real sample: levels at once, rates from the second
        let mut m = Meters::default();
        assert!(m.sample());
        assert!(m.cpu.is_none() && m.mem > 0.0 && m.cpus >= 1);
        assert!(!m.sample(), "one sample a second");
        // every meter goes somewhere real, and the first second has no rates yet
        let ps = parts(&m);
        assert!(ps.iter().all(|p| p.to.0 <= crate::views::SETTINGS && !p.full.is_empty() && !p.short.is_empty()));
        let text = |p: &Part| p.full.iter().map(|s| s.content.to_string()).collect::<String>();
        assert!(text(&ps[0]).starts_with("CPU") && text(&ps[0]).contains('…'));
        m.cpu = Some(42.0);
        m.disk = Some((2048, 3_565_158));
        m.net = Some((0, 500));
        let all: Vec<String> = parts(&m).iter().map(text).collect();
        assert!(all.iter().any(|t| t == "DISK r 2K w 3.4M"), "{all:?}");
        assert!(all.iter().any(|t| t == "NET ↓0 ↑500B"), "{all:?}");
        assert!(all.iter().any(|t| t.starts_with("CPU ") && t.ends_with(" 42%")), "{all:?}");
        m.cpu = Some(100.0);
        assert!(text(&parts(&m)[0]).ends_with("█████  100%") || text(&parts(&m)[0]).ends_with("█ 100%"), "{:?}", text(&parts(&m)[0]));
    }
}
