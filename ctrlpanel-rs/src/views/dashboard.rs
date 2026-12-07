//! Overview: host facts, CPU, memory, network throughput, pressure and disk usage, with
//! quick settings for host name, time zone and NTP.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, Paragraph, Sparkline};

use crate::app::{Act, Level, Loader, Shared, View};
use crate::engine::{Plan, Step};
use crate::sys::proc::{self, CpuTimes, Mem};
use crate::sys::{storage, systemd};
use crate::ui::*;
use crate::util::{fmt_bytes, fmt_duration, read_trim, run, sanitize};

/// Bytes received and sent per interface, as last read.
type Counters = HashMap<String, (u64, u64)>;

/// The slower facts, loaded in the background: host name, platform, time settings, failed
/// units and this boot's errors.
#[derive(Default)]
struct Info {
    /// The kernel's host name (/proc/sys/kernel/hostname).
    hostname: String,
    /// systemd-detect-virt's answer: none on bare metal, empty when it isn't available.
    virt: String,
    /// Time zone and NTP state from timedatectl.
    time: systemd::TimeSettings,
    /// Units in the failed state.
    failed: Vec<String>,
    /// The last 40 journal entries of this boot at priority err or worse.
    problems: Vec<systemd::Entry>,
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
    /// Seconds sampled so far: paces the slower refreshes.
    ticks: u64,
    /// The slower facts, once loaded.
    info: Option<Info>,
    /// Loads `Info` on a background thread.
    loader: Loader<Info>,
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
        let counters = crate::sys::net::counters();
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
        if self.ticks.is_multiple_of(10) {
            self.disks = storage::mounts(false).into_iter().filter(|m| m.size > 0).collect();
        }
        self.ticks += 1;
    }
}

impl View for Dashboard {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Dashboard"
    }

    /// Take a sample right away and load the slower facts in the background.
    fn activate(&mut self, _sh: &Shared) {
        self.sample();
        self.loader.start(|| Info {
            hostname: read_trim("/proc/sys/kernel/hostname"),
            virt: crate::util::virt(),
            time: systemd::time_settings(),
            failed: run(&["systemctl", "list-units", "--failed", "--plain", "--no-legend", "--no-pager"]).out.lines().filter_map(|l| l.split_whitespace().next()).map(sanitize).collect(),
            problems: systemd::journal(&systemd::JournalQuery { lines: 40, priority: Some(3), unit: None, kernel: false, since: None, boot: true }).unwrap_or_default(),
        });
    }

    /// Pick up the slower facts, and share the failed-unit count with the sidebar.
    fn poll(&mut self, sh: &Shared) {
        if let Some(i) = self.loader.poll() {
            sh.summary.borrow_mut().failed_units = Some(i.failed.len());
            self.info = Some(i);
        }
    }

    /// Sample every second; reload the slower facts every 30 seconds.
    fn tick(&mut self, _sh: &Shared) {
        self.sample();
        if self.ticks.is_multiple_of(30) && !self.loader.busy() {
            self.activate(_sh);
        }
    }

    /// System facts and the hardening score, CPU, memory with swap and pressure, network graphs,
    /// disks, and this boot's errors.
    fn draw(&mut self, f: &mut Frame, area: Rect, sh: &Shared) {
        let [top, mid, bottom] = Layout::vertical([Constraint::Length(10), Constraint::Length(8), Constraint::Min(4)]).areas(area);
        let [sys, cpu] = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(top);
        let [mem, net] = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(mid);

        // system facts
        let s = sh.summary.borrow();
        let mut lines = vec![];
        let i = self.info.as_ref();
        lines.push(kv("Host", i.map(|i| i.hostname.clone()).unwrap_or_default(), FG));
        lines.push(kv("OS", format!("{} ({})", sh.distro.name, sh.distro.family.label()), FG));
        lines.push(kv("Kernel", read_trim("/proc/sys/kernel/osrelease"), FG));
        lines.push(kv("Uptime", format!("{}   load {:.2} {:.2} {:.2}", fmt_duration(proc::uptime_secs()), self.load.0, self.load.1, self.load.2), FG));
        if let Some(i) = i {
            lines.push(kv("Platform", match i.virt.as_str() { "none" => "bare metal".into(), "" => "unknown (systemd-detect-virt isn't available)".into(), v => v.to_string() }, FG));
            let ntp = if i.time.synced == "yes" { ("synchronized", GREEN) } else if i.time.ntp == "yes" { ("NTP on, not synced yet", YELLOW) } else { ("NTP off", RED) };
            lines.push(Line::from(vec![Span::styled(format!("{:<14}", "Time"), fg(MUTED)), Span::styled(format!("{}  ", i.time.timezone), fg(FG)), Span::styled(ntp.0, fg(ntp.1))]));
            let failed = if i.failed.is_empty() { ("none".to_string(), GREEN) } else { (format!("{}: {}", i.failed.len(), i.failed.join(", ")), RED) };
            // a click on the line opens Services
            hit(Rect { x: sys.x + 1, y: sys.y + 1 + lines.len() as u16, width: sys.width.saturating_sub(2), height: 1 }, Hit::Section(crate::views::SERVICES));
            lines.push(kv("Failed units", failed.0, failed.1));
        } else {
            lines.push(Line::from(Span::styled(format!("{} loading…", spinner()), fg(DIM))));
        }
        let (score, sc) = match s.score {
            Some(v) => (format!("{v}%  ({} failing; see Security)", s.failing), if v >= 80 { GREEN } else if v >= 60 { YELLOW } else { RED }),
            None => ("not audited yet (press 0, or click)".into(), DIM),
        };
        // a click on the line opens Security
        hit(Rect { x: sys.x + 1, y: sys.y + 1 + lines.len() as u16, width: sys.width.saturating_sub(2), height: 1 }, Hit::Section(crate::views::SECURITY));
        lines.push(kv("Hardening", score, sc));
        f.render_widget(Paragraph::new(lines).block(block("System", false)), sys);

        // cpu
        let b = block(&format!("CPU {:.0}%  ({} cores)", self.cpu, self.cores.len()), false);
        let inner = b.inner(cpu);
        f.render_widget(b, cpu);
        let [spark, cores] = Layout::vertical([Constraint::Length(4), Constraint::Min(1)]).areas(inner);
        let data = tail(&self.cpu_hist, spark.width as usize);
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
        let ratio = if self.mem.total > 0 { used as f64 / self.mem.total as f64 } else { 0.0 };
        let b = block("Memory", false);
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
        let b = block(&format!("Network  ↓ {}/s  ↑ {}/s", fmt_bytes(self.rx), fmt_bytes(self.tx)), false);
        let inner = b.inner(net);
        f.render_widget(b, net);
        let [r1, r2] = Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(inner);
        let w = r1.width as usize;
        let rx = tail(&self.rx_hist, w);
        let tx = tail(&self.tx_hist, w);
        f.render_widget(Sparkline::default().data(&rx).style(fg(GREEN)), r1);
        f.render_widget(Sparkline::default().data(&tx).style(fg(PURPLE)), r2);

        // disks, and recent errors from the journal
        let [bottom, problems] = Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).areas(bottom);
        let errs: Vec<Line> = match &self.info {
            Some(i) if i.problems.is_empty() => vec![Line::from(Span::styled("no errors logged since boot", fg(GREEN)))],
            Some(i) => i
                .problems
                .iter()
                .rev()
                .take(problems.height.saturating_sub(2) as usize)
                .map(|e| {
                    Line::from(vec![
                        Span::styled(format!("{} ", e.time.get(11..16).unwrap_or("")), fg(DIM)),
                        Span::styled(format!("{}: ", if e.ident.is_empty() { &e.unit } else { &e.ident }), fg(MUTED)),
                        Span::styled(e.message.clone(), fg(if e.priority <= 2 { RED } else { YELLOW })),
                    ])
                })
                .collect(),
            None => vec![],
        };
        f.render_widget(Paragraph::new(errs).block(block("Recent errors (journal, this boot)", false)), problems);
        let lines: Vec<Line> = self
            .disks
            .iter()
            .take(bottom.height.saturating_sub(2) as usize)
            .map(|m| {
                let p = if m.size > 0 { 100.0 * m.used as f64 / m.size as f64 } else { 0.0 };
                Line::from(vec![
                    Span::styled(format!("{:<22}", crate::util::ellipsize(&m.target, 22)), fg(FG)),
                    Span::styled(format!("{:<6}", m.fstype), fg(DIM)),
                    Span::styled(bar(p / 100.0, 24), fg(pct_color(p))),
                    Span::styled(format!(" {p:>3.0}%  {} free of {}", fmt_bytes(m.avail), fmt_bytes(m.size)), fg(MUTED)),
                ])
            })
            .collect();
        f.render_widget(Paragraph::new(lines).block(block("Disks", false)), bottom);
    }

    /// h and t ask for a new host name or time zone; n turns NTP on or off.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        match k.code {
            KeyCode::Char('h') => Act::Input { prompt: "New host name (letters, digits, hyphens; dots separate labels)".into(), initial: read_trim("/proc/sys/kernel/hostname"), tag: "hostname" },
            KeyCode::Char('t') => Act::Input {
                prompt: "Time zone, for example Europe/Berlin or America/Chicago".into(),
                initial: self.info.as_ref().map(|i| i.time.timezone.clone()).unwrap_or_default(),
                tag: "timezone",
            },
            KeyCode::Char('n') => {
                let on = self.info.as_ref().is_some_and(|i| i.time.ntp == "yes");
                let (to, back) = if on { ("false", "true") } else { ("true", "false") };
                Act::Confirm(Plan::new(format!("Turn NTP time synchronization {}", if on { "off" } else { "on" }), "dashboard").step(Step::run_undo(&["timedatectl", "set-ntp", to], &["timedatectl", "set-ntp", back])))
            }
            _ => Act::None,
        }
    }

    /// Check the host name or time zone typed, and offer the change (the undo sets the old one).
    fn input(&mut self, tag: &str, value: String, _sh: &Shared) -> Act {
        match tag {
            "hostname" => {
                if !systemd::valid_hostname(&value) {
                    return Act::Status(format!("\"{value}\" isn't a valid host name"), Level::Warn);
                }
                let old = read_trim("/proc/sys/kernel/hostname");
                Act::Confirm(
                    Plan::new(format!("Set the host name to {value}"), "dashboard")
                        .step(Step::run_undo(&["hostnamectl", "set-hostname", &value], &["hostnamectl", "set-hostname", &old]))
                        .note("update /etc/hosts if other software resolves the old name"),
                )
            }
            "timezone" => {
                if !systemd::timezones().contains(&value) {
                    return Act::Status(format!("unknown time zone \"{value}\" (timedatectl list-timezones shows them all)"), Level::Warn);
                }
                let old = self.info.as_ref().map(|i| i.time.timezone.clone()).unwrap_or_else(|| "UTC".into());
                Act::Confirm(Plan::new(format!("Set the time zone to {value}"), "dashboard").step(Step::run_undo(&["timedatectl", "set-timezone", &value], &["timedatectl", "set-timezone", &old])))
            }
            _ => Act::None,
        }
    }

    /// The keys of this section.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("h", "host name"), ("t", "time zone"), ("n", "NTP on/off")]
    }
}
