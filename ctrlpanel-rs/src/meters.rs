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
pub fn physical(counters: HashMap<String, (u64, u64)>) -> HashMap<String, (u64, u64)> {
    physical_of(counters, &|n| std::path::Path::new(&format!("/sys/class/net/{n}/device")).exists())
}

/// [`physical`], with `has_device` for /sys/class/net/NAME/device.
fn physical_of(counters: HashMap<String, (u64, u64)>, has_device: &dyn Fn(&str) -> bool) -> HashMap<String, (u64, u64)> {
    if counters.keys().any(|n| has_device(n)) { counters.into_iter().filter(|(n, _)| has_device(n)).collect() } else { counters }
}

/// The disks whose I/O counts: the bottom layer, so a device mapper or md device built on a disk
/// (LVM, LUKS, RAID) doesn't count the same bytes as the disk under it.
pub fn bottom(disks: &HashMap<String, diskio::DiskCounters>) -> HashMap<String, (u64, u64)> {
    let stacked = |n: &str| std::fs::read_dir(format!("/sys/block/{n}/slaves")).map(|mut d| d.next().is_some()).unwrap_or(false);
    disks.iter().filter(|(k, _)| own_io(k, &stacked)).map(|(k, c)| (k.clone(), (c.read, c.written))).collect()
}

/// Whether a device's I/O is its own: not a loop device's (its file is on another disk), nor that of
/// disks made of memory (zram's swap, ram).
fn own_io(name: &str, stacked: &dyn Fn(&str) -> bool) -> bool {
    !["loop", "zram", "ram"].iter().any(|p| name.starts_with(p)) && !stacked(name)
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
        // sensors are slower to read: every fifth second, on a thread (see temps_now)
        self.temp = hw::temps_now().into_iter().flatten().max_by(|a, b| a.celsius.total_cmp(&b.celsius)).map(|t| (t.label.clone(), t.celsius, t.level()));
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

/// The meters as parts, left to right. Each label has a colour of its own; a value is in the
/// level's colour once it is high; the numbers are padded to a fixed width, so a meter doesn't
/// move as its value changes; a bar's empty part is a visible track.
fn parts(m: &Meters, bar_w: usize) -> Vec<Part> {
    let label = |t: &str, c| Span::styled(format!("{t} "), bold(c));
    let track = |pct: f64, w: usize| Span::styled(bar(pct, w), Style::new().fg(pct_color(pct)).bg(BORDER));
    let value = |t: String, c| Span::styled(t, bold(c));
    // a space before the number keeps a full bar from running into 100%
    let pctv = |p: f64| value(format!(" {p:>3.0}%"), if p >= 75.0 { pct_color(p) } else { FG });
    let procs = (crate::views::PROCESSES, 0);
    let mut v = Vec::new();
    match m.cpu {
        Some(c) => v.push(Part { full: vec![label("CPU", CYAN), track(c, bar_w), pctv(c)], short: vec![label("CPU", CYAN), pctv(c)], to: procs }),
        None => v.push(Part { full: vec![label("CPU", CYAN), track(0.0, bar_w), value("    …".into(), MUTED)], short: vec![label("CPU", CYAN), value("   …".into(), MUTED)], to: procs }),
    }
    v.push(Part { full: vec![label("MEM", PURPLE), track(m.mem, bar_w), pctv(m.mem)], short: vec![label("MEM", PURPLE), pctv(m.mem)], to: procs });
    if let Some(s) = m.swap {
        v.push(Part { full: vec![label("SWAP", PURPLE), pctv(s)], short: vec![label("SWP", PURPLE), pctv(s)], to: procs });
    }
    // the load against the CPUs: a full machine has a load of one per CPU
    let lp = m.load * 100.0 / m.cpus.max(1) as f64;
    let lc = if lp >= 75.0 { pct_color(lp) } else { FG };
    let load = vec![label("LOAD", YELLOW), value(format!("{:>5.2}", m.load), lc), Span::styled(format!("/{}", m.cpus.max(1)), fg(MUTED))];
    v.push(Part { short: load.clone(), full: load, to: (crate::views::TROUBLESHOOT, crate::views::TROUBLE_NOW) });
    // rates right-aligned in 5 columns: "12.3M" at most below a terabyte a second
    let io = |a: Option<(u64, u64)>, l: &str, c, r: &str, w: &str| match a {
        Some((x, y)) => vec![label(l, c), Span::styled(r.to_string(), fg(MUTED)), value(format!("{:>5}", short_rate(x)), FG), Span::styled(format!(" {w}"), fg(MUTED)), value(format!("{:>5}", short_rate(y)), FG)],
        None => vec![label(l, c), Span::styled(r.to_string(), fg(MUTED)), value("    …".into(), MUTED), Span::styled(format!(" {w}"), fg(MUTED)), value("    …".into(), MUTED)],
    };
    let disk = io(m.disk, "DISK", GREEN, "r ", "w ");
    v.push(Part { short: disk.clone(), full: disk, to: (crate::views::PROCESSES, crate::views::processes::DISK_IO) });
    let netp = io(m.net, "NET", ACCENT, "↓", "↑");
    v.push(Part { short: netp.clone(), full: netp, to: (crate::views::NETWORK, crate::views::NET_TRAFFIC) });
    if let Some((_, c, heat)) = &m.temp {
        let col = match heat {
            hw::Heat::Good => FG,
            hw::Heat::Warm => YELLOW,
            _ => RED,
        };
        let t = vec![label("TEMP", RED), value(format!("{c:>3.0}°C"), col)];
        v.push(Part { short: t.clone(), full: t, to: (0, 0) });
    }
    v
}

/// The narrowest the meters fit in: every one in full with the smallest gap, or None when they
/// need their short forms.
pub fn min_width(m: &Meters) -> usize {
    let ps = parts(m, BAR);
    ps.iter().map(|p| p.full.iter().map(Span::width).sum::<usize>()).sum::<usize>() + MIN_GAP * ps.len().saturating_sub(1)
}

/// The smallest gap between two meters.
const MIN_GAP: usize = 3;
/// The CPU and memory bars: this wide at least, wider (up to BAR_MAX) where the row has the
/// room, rather than wide gaps.
const BAR: usize = 6;
const BAR_MAX: usize = 10;
/// The widest a gap grows to before the bars take the room.
const GAP_MAX: usize = 6;

/// The meters on one row, spread evenly across it (the same gap between each two, the first at
/// the left edge and the last at the right one); each opens where it is broken down when
/// clicked. Short of room, the bars go first, then the meters at the right end.
pub fn draw(f: &mut Frame, area: Rect, m: &Meters) {
    let w = area.width as usize;
    // room past the smallest gaps: the gaps grow to GAP_MAX, then the two bars take the rest
    let n = parts(m, BAR).len();
    let spare = w.saturating_sub(min_width(m));
    let bar_w = (BAR + spare.saturating_sub(n.saturating_sub(1) * (GAP_MAX - MIN_GAP)) / 2).min(BAR_MAX);
    let ps = parts(m, bar_w);
    let width = |full: bool| ps.iter().map(|p| (if full { &p.full } else { &p.short }).iter().map(Span::width).sum::<usize>()).sum::<usize>();
    let full = width(true) + MIN_GAP * ps.len().saturating_sub(1) <= w;
    let sizes: Vec<usize> = ps.iter().map(|p| (if full { &p.full } else { &p.short }).iter().map(Span::width).sum()).collect();
    // as many as fit with the smallest gap, then the room left shared out between them
    let mut n = 0usize;
    let mut used = 0usize;
    for s in &sizes {
        let need = used + s + if n > 0 { MIN_GAP } else { 0 };
        if need > w {
            break;
        }
        used = need;
        n += 1;
    }
    let gaps = n.saturating_sub(1);
    let spare = w.saturating_sub(used);
    let mut out: Vec<(Span<'static>, Option<Hit>)> = Vec::new();
    for (i, p) in ps.into_iter().take(n).enumerate() {
        if i > 0 {
            // the spare columns spread over the gaps, the first ones a column wider when it doesn't divide
            let extra = spare / gaps + usize::from(i <= spare % gaps);
            out.push((Span::raw(" ".repeat(MIN_GAP + extra)), None));
        }
        let h = Some(Hit::Open(p.to.0, p.to.1));
        out.extend((if full { p.full } else { p.short }).into_iter().map(|s| (s, h.clone())));
    }
    clickable_line(f, area, out, Style::new().bg(PANEL));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Traffic and I/O are counted where they happen: not again for the bridge, bond or VLAN on a network
    /// card, or for the volume, array or loop file on a disk, and not for swap compressed in memory.
    #[test]
    fn counted_once() {
        let c = |names: &[&str]| -> HashMap<String, (u64, u64)> { names.iter().map(|n| (n.to_string(), (1, 1))).collect() };
        let keys = |m: HashMap<String, (u64, u64)>| { let mut v: Vec<String> = m.into_keys().collect(); v.sort(); v };
        assert_eq!(keys(physical_of(c(&["eth0", "eth1", "bond0", "bond0.5", "docker0", "veth1"]), &|n| n.starts_with("eth"))), ["eth0", "eth1"]);
        assert_eq!(keys(physical_of(c(&["eth0"]), &|_| false)), ["eth0"], "a container's veth");
        assert!(["sda", "nvme0n1", "vda", "nbd0"].iter().all(|n| own_io(n, &|_| false)));
        assert!(!own_io("dm-0", &|n| n == "dm-0") && !own_io("md0", &|n| n == "md0"));
        assert!(!own_io("loop3", &|_| false) && !own_io("zram0", &|_| false) && !own_io("ram0", &|_| false));
    }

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
        let ps = parts(&m, BAR);
        assert!(ps.iter().all(|p| p.to.0 <= crate::views::SETTINGS && !p.full.is_empty() && !p.short.is_empty()));
        let text = |p: &Part| p.full.iter().map(|s| s.content.to_string()).collect::<String>();
        assert!(text(&ps[0]).starts_with("CPU") && text(&ps[0]).contains('…'));
        m.cpu = Some(42.0);
        m.disk = Some((2048, 3_565_158));
        m.net = Some((0, 500));
        let all: Vec<String> = parts(&m, BAR).iter().map(text).collect();
        assert!(all.iter().any(|t| t == "DISK r    2K w  3.4M"), "{all:?}");
        assert!(all.iter().any(|t| t == "NET ↓    0 ↑ 500B"), "{all:?}");
        assert!(all.iter().any(|t| t.starts_with("CPU ") && t.ends_with(" 42%")), "{all:?}");
        m.cpu = Some(100.0);
        assert!(text(&parts(&m, BAR)[0]).ends_with("██████ 100%"), "{:?}", text(&parts(&m, BAR)[0]));
    }
}
