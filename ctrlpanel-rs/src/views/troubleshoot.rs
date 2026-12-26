// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Troubleshoot: what is wrong right now, worst first, with why it matters and where to look
//! next (Enter goes there); the USE grid (utilization, saturation, errors per resource) from
//! a few seconds of sampling; and History, what sysstat recorded earlier, day by day. The checks
//! are sys::troubleshoot's, the history sys::perfhist's.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Color;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{Act, Field, Loader, Shared, View};
use crate::security::Ctx;
use crate::sys::perfhist::{self, Metric, Series, Status};
use crate::sys::troubleshoot::{self, Report, Sev};
use crate::ui::*;

/// The tabs.
const TABS: [&str; 3] = ["Health", "Right now (USE)", "History"];
/// The History tab.
const HISTORY: usize = 2;

/// How long a run samples the counters, in seconds.
const SAMPLE: f64 = 3.0;

/// The metrics charted on History, top to bottom.
const CHART: [Metric; 5] = [Metric::Cpu, Metric::Mem, Metric::Load, Metric::Disk, Metric::Net];

/// What History loads: the status, and the day asked for (None when there is none to read).
type HistLoad = (Status, Option<Result<Series, String>>);

/// The Troubleshoot section.
#[derive(Default)]
pub struct Troubleshoot {
    /// The tab shown.
    sub: usize,
    /// The last run.
    report: Option<Report>,
    /// Runs the checks in the background.
    loader: Loader<Report>,
    /// The findings, the grid, or the day's samples.
    table: TableView,
    /// sysstat's state, as last read.
    hist: Option<Status>,
    /// The day shown, as last read.
    series: Option<Result<Series, String>>,
    /// The date asked for (None: the newest).
    day: Option<String>,
    /// Reads the status and a day in the background.
    hist_loader: Loader<HistLoad>,
}

/// A severity's cell and color.
fn sev_cell(s: Option<Sev>) -> (String, Color) {
    match s {
        Some(Sev::Critical) => ("CRITICAL".into(), RED),
        Some(Sev::Warn) => ("warn".into(), YELLOW),
        Some(Sev::Info) => ("info".into(), CYAN),
        None => (String::new(), GREEN),
    }
}

/// A time's local "HH:MM".
fn hhmm(t: i64) -> String {
    crate::util::fmt_local(t).get(11..).unwrap_or("").to_string()
}

/// A metric's cell: the value, colored by how bad it is.
fn cell(m: Metric, v: Option<f64>, cpus: u32) -> (String, Color) {
    match v {
        None => ("-".into(), DIM),
        Some(v) => (m.fmt(v), m.sev(v, cpus).map_or(FG, |s| sev_cell(Some(s)).1)),
    }
}

/// One chart row: the metric over the day, one column per slice of it (a sample fills the
/// slices its interval covers; the worst value wins a slice), "·" where nothing was recorded.
fn spark(s: &Series, m: Metric, start: i64, width: usize, cpus: u32) -> Vec<Span<'static>> {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let mut cols: Vec<Option<f64>> = vec![None; width];
    let pos = |t: i64| -> usize { (((t - start) as f64 / 86_400.0) * width as f64).floor().clamp(0.0, width as f64 - 1.0) as usize };
    for x in &s.samples {
        let Some(v) = m.of(x) else { continue };
        for c in &mut cols[pos(x.t - i64::from(x.interval.max(1)) + 1)..=pos(x.t)] {
            *c = Some(c.map_or(v, |o: f64| o.max(v)));
        }
    }
    let top = match m {
        Metric::Load => perfhist::peak(&s.samples, m).map_or(1.0, |p| p.0).max(f64::from(cpus.max(1))),
        Metric::Net => perfhist::peak(&s.samples, m).map_or(1.0, |p| p.0).max(1.0),
        _ => 100.0,
    };
    cols.into_iter()
        .map(|c| match c {
            None => Span::styled("·", fg(DIM)),
            Some(v) => {
                let level = ((v / top) * 8.0).ceil().clamp(1.0, 8.0) as usize;
                Span::styled(BARS[level - 1].to_string(), fg(m.sev(v, cpus).map_or(ACCENT, |s| sev_cell(Some(s)).1)))
            }
        })
        .collect()
}

impl Troubleshoot {
    /// Fill the table for the tab shown.
    fn rebuild(&mut self) {
        if self.sub == HISTORY {
            self.rebuild_history();
            return;
        }
        let Some(r) = &self.report else { return };
        let rows = if self.sub == 0 {
            r.findings
                .iter()
                .enumerate()
                .map(|(i, x)| {
                    let (lv, c) = sev_cell(Some(x.sev));
                    TRow::new(i.to_string(), vec![lv, x.resource.to_string(), x.what.clone(), x.next.label.to_string()]).color(0, c).color(2, if x.sev == Sev::Info { FG } else { c }).search(x.why.clone())
                })
                .collect()
        } else {
            r.grid
                .iter()
                .enumerate()
                .map(|(i, g)| {
                    let mut row = TRow::new(i.to_string(), vec![g.resource.to_string(), g.utilization.0.clone(), g.saturation.0.clone(), g.errors.0.clone()]);
                    for (col, cell) in [(1, &g.utilization), (2, &g.saturation), (3, &g.errors)] {
                        row = row.color(col, sev_cell(cell.1).1);
                    }
                    row
                })
                .collect()
        };
        self.table.set_rows(rows);
    }

    /// The day's samples as rows, with a row where the machine started.
    fn rebuild_history(&mut self) {
        let Some(Ok(s)) = &self.series else {
            self.table.set_rows(Vec::new());
            return;
        };
        let cpus = cpus_of(s);
        let mut rows: Vec<(i64, TRow)> = s
            .samples
            .iter()
            .map(|x| {
                let cols = [
                    cell(Metric::Cpu, x.cpu, cpus),
                    cell(Metric::Iowait, x.iowait, cpus),
                    cell(Metric::Mem, x.mem, cpus),
                    cell(Metric::Swap, x.swap, cpus),
                    cell(Metric::SwapOut, x.swapout, cpus),
                    cell(Metric::Load, x.load, cpus),
                    (x.blocked.map_or("-".into(), |b| format!("{b:.0}")), if x.blocked.is_some_and(|b| b >= 1.0) { YELLOW } else { FG }),
                    match x.disk {
                        Some(d) => (format!("{} {}", x.disk_dev, Metric::Disk.fmt(d)), Metric::Disk.sev(d, cpus).map_or(FG, |v| sev_cell(Some(v)).1)),
                        None => ("-".into(), DIM),
                    },
                    cell(Metric::Net, Metric::Net.of(x), cpus),
                    cell(Metric::NetErr, x.net_err, cpus),
                ];
                let mut cells = vec![hhmm(x.t)];
                cells.extend(cols.iter().map(|c| c.0.clone()));
                let mut row = TRow::new(x.t.to_string(), cells);
                for (i, c) in cols.iter().enumerate() {
                    row = row.color(i + 1, c.1);
                }
                (x.t, row)
            })
            .collect();
        for t in &s.restarts {
            let mut cells = vec![hhmm(*t), "started".into()];
            cells.resize(11, String::new());
            rows.push((*t, TRow::new(format!("r{t}"), cells).color(0, YELLOW).color(1, YELLOW)));
        }
        rows.sort_by_key(|r| r.0);
        self.table.set_rows(rows.into_iter().map(|r| r.1).collect());
    }

    /// Run the checks again.
    fn run(&mut self, sh: &Shared) {
        if !self.loader.fresh() {
            let family = sh.distro.family;
            self.loader.start(move || troubleshoot::run(&Ctx::system(family), SAMPLE));
        }
    }

    /// Read sysstat's state and the day asked for.
    fn load_history(&mut self, sh: &Shared) {
        if self.hist_loader.fresh() {
            return;
        }
        let family = sh.distro.family;
        let want = self.day.clone();
        self.hist_loader.start(move || {
            let ctx = Ctx::system(family);
            let st = perfhist::status(&ctx);
            let day = match &want {
                Some(d) => st.days.iter().find(|x| &x.date == d).or(st.days.first()),
                None => st.days.first(),
            };
            let series = day.map(|d| perfhist::load(&ctx, d));
            (st, series)
        });
    }

    /// Step to an older (+1) or newer (-1) day.
    fn step_day(&mut self, by: isize, sh: &Shared) -> Act {
        let Some(st) = &self.hist else { return Act::None };
        let shown = match &self.series {
            Some(Ok(s)) => s.date.clone(),
            _ => self.day.clone().unwrap_or_default(),
        };
        let i = st.days.iter().position(|d| d.date == shown).unwrap_or(0) as isize + by;
        match usize::try_from(i).ok().and_then(|i| st.days.get(i)).map(|d| d.date.clone()) {
            Some(date) => {
                self.day = Some(date.clone());
                self.load_history(sh);
                Act::work(format!("reading {date}…"))
            }
            None => Act::info(if by > 0 { "no older day recorded" } else { "no newer day recorded" }),
        }
    }

    /// The History pane.
    fn draw_history(&mut self, f: &mut Frame, area: Rect) {
        let busy = if self.hist_loader.busy() { format!(" · {} reading", spinner()) } else { String::new() };
        let Some(st) = &self.hist else {
            placeholder(f, area, "History", &format!("{} reading sysstat's records…", spinner()), MUTED);
            return;
        };
        if !st.installed {
            placeholder(f, area, "History", "sysstat isn't installed, so no performance history is kept: nothing can show what the machine was doing before now.  i: install it (then e turns recording on)", YELLOW);
            return;
        }
        let Some(series) = &self.series else {
            let mut msg = format!("{}{busy}.  No day recorded yet.", st.summary());
            if !st.collecting {
                msg.push_str("  e: turn recording on");
            } else {
                msg.push_str(&format!("  The first values come one interval after the first sample (every {} min).", st.interval));
            }
            for n in &st.notes {
                msg.push_str(&format!("  · {n}"));
            }
            placeholder(f, area, "History", &msg, if st.collecting { MUTED } else { YELLOW });
            return;
        };
        let s = match series {
            Ok(s) => s,
            Err(e) => {
                placeholder(f, area, "History", &format!("{e}{busy}  ([ ]: another day)"), RED);
                return;
            }
        };
        // the state line, the five charts and the hours, in a border
        let [top, rest] = Layout::vertical([Constraint::Length(9), Constraint::Min(5)]).areas(area);
        let cpus = cpus_of(s);
        let inner_w = top.width.saturating_sub(2) as usize;
        let label_w = 11;
        let peak_w = 24;
        let width = inner_w.saturating_sub(label_w + peak_w).max(10);
        let start = perfhist::local_midnight(&s.date).unwrap_or_else(|| s.samples.first().map_or(0, |x| x.t));
        let mut lines: Vec<Line> = Vec::new();
        let state = if st.collecting { (format!("recording every {} min", st.interval), GREEN) } else { ("not recording (e turns it on)".to_string(), YELLOW) };
        let mut head = vec![Span::styled(state.0, fg(state.1)), Span::styled(format!(" · kept {} days in {} · sysstat {}", st.history, st.dir, st.version), fg(MUTED))];
        if let Some(n) = st.notes.first() {
            head.push(Span::styled(format!(" · {n}"), fg(YELLOW)));
        }
        lines.push(Line::from(head));
        for m in CHART {
            let mut spans = vec![Span::styled(format!("{:<w$}", m.label(), w = label_w), fg(MUTED))];
            spans.extend(spark(s, m, start, width, cpus));
            let peak = perfhist::peak(&s.samples, m);
            let p = match peak {
                None => "  no data".to_string(),
                Some((v, _)) if v <= 0.0 => "  none all day".to_string(),
                Some((v, t)) => format!("  peak {} at {}", m.fmt(v), hhmm(t)),
            };
            let pc = peak.and_then(|(v, _)| m.sev(v, cpus)).map_or(MUTED, |v| sev_cell(Some(v)).1);
            spans.push(Span::styled(p, fg(pc)));
            lines.push(Line::from(spans));
        }
        // hours under the chart; ↻ where the machine started
        let mut axis: Vec<(char, Color)> = vec![(' ', DIM); width];
        for h in (0..24).step_by(3) {
            let x = h * width / 24;
            for (k, ch) in format!("{h:02}").chars().enumerate() {
                if x + k < width {
                    axis[x + k] = (ch, DIM);
                }
            }
        }
        for t in &s.restarts {
            let x = ((((t - start) as f64) / 86_400.0) * width as f64).floor().clamp(0.0, width as f64 - 1.0) as usize;
            axis[x] = ('↻', YELLOW);
        }
        let mut spans = vec![Span::raw(" ".repeat(label_w))];
        spans.extend(axis.into_iter().map(|(c, col)| Span::styled(c.to_string(), fg(col))));
        if !s.restarts.is_empty() {
            spans.push(Span::styled(format!("  ↻ started {}", s.restarts.iter().map(|t| hhmm(*t)).collect::<Vec<_>>().join(", ")), fg(YELLOW)));
        }
        lines.push(Line::from(spans));
        let pos = st.days.iter().position(|d| d.date == s.date).map_or(String::new(), |i| format!(" (day {} of {})", i + 1, st.days.len()));
        let title = format!("History: {}{pos}{busy}", s.date);
        f.render_widget(Paragraph::new(lines).block(block(&title, false)), top);
        let t = format!("{} samples, oldest first ([ older · ] newer · e on/off · n every · d days kept · Enter: details)", s.samples.len());
        self.table.render(
            f,
            rest,
            &t,
            &["TIME", "CPU", "I/O WAIT", "MEMORY", "SWAP", "SWAP OUT", "LOAD", "BLOCKED", "BUSIEST DISK", "NETWORK", "NET ERRORS"],
            &[Constraint::Length(6), Constraint::Length(8), Constraint::Length(9), Constraint::Length(8), Constraint::Length(6), Constraint::Length(9), Constraint::Length(6), Constraint::Length(8), Constraint::Min(16), Constraint::Length(11), Constraint::Length(11)],
            true,
        );
    }

    /// The sample under the cursor, in full.
    fn sample_detail(&self) -> Act {
        let Some(Ok(s)) = &self.series else { return Act::None };
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
        if let Some(t) = key.strip_prefix('r').and_then(|t| t.parse::<i64>().ok()) {
            return Act::Detail(format!("Started at {}", hhmm(t)), vec![Line::from(format!("sysstat's boot record (sa1 --boot): the machine started at {}, with {} CPUs. The first values after it come one interval later: sar compares two samples.", crate::util::fmt_local(t), s.cpus))]);
        }
        let Some(x) = key.parse::<i64>().ok().and_then(|t| s.samples.iter().find(|x| x.t == t)) else { return Act::None };
        let cpus = cpus_of(s);
        let line = |k: &str, m: Metric, v: Option<f64>| {
            let (txt, c) = cell(m, v, cpus);
            kv(k, txt, c)
        };
        let opt = |v: Option<f64>, unit: &str| v.map_or("-".into(), |v| format!("{v:.1}{unit}"));
        let mins = x.interval / 60;
        let over = if mins > 0 { format!("the {mins} minutes before") } else { format!("the {} seconds before", x.interval) };
        Act::Detail(
            format!("{} {} ({over})", s.date, hhmm(x.t)),
            vec![
                line("CPU busy", Metric::Cpu, x.cpu),
                line("I/O wait", Metric::Iowait, x.iowait),
                kv("Steal", opt(x.steal, "%"), if x.steal.is_some_and(|v| v > 10.0) { YELLOW } else { FG }),
                line("Memory used", Metric::Mem, x.mem),
                line("Swap used", Metric::Swap, x.swap),
                line("Swapping out", Metric::SwapOut, x.swapout),
                kv("Major faults", opt(x.majflt, "/s"), FG),
                line("Load (1 min)", Metric::Load, x.load),
                kv("Run queue", opt(x.runq, ""), if x.runq.is_some_and(|r| r > f64::from(cpus)) { YELLOW } else { FG }),
                kv("Blocked", opt(x.blocked, ""), FG),
                line("Busiest disk", Metric::Disk, x.disk),
                kv("  which", if x.disk_dev.is_empty() { "-".into() } else { x.disk_dev.clone() }, FG),
                kv("  wait", opt(x.disk_await, " ms"), FG),
                kv("  queue", opt(x.disk_queue, ""), if x.disk_queue.is_some_and(|q| q > 1.0) { YELLOW } else { FG }),
                kv("Received", x.net_rx.map_or("-".into(), perfhist::fmt_kbs), FG),
                kv("Sent", x.net_tx.map_or("-".into(), perfhist::fmt_kbs), FG),
                line("Net errors", Metric::NetErr, x.net_err),
                Line::from(""),
                Line::from(Span::styled(format!("Colors: Troubleshoot's USE thresholds, the load against {cpus} CPUs."), fg(MUTED))),
            ],
        )
    }

    /// History's keys.
    fn history_key(&mut self, k: KeyCode, sh: &Shared) -> Act {
        let ctx = Ctx::system(sh.distro.family);
        let Some(st) = self.hist.clone() else { return Act::None };
        match k {
            KeyCode::Char('[') => self.step_day(1, sh),
            KeyCode::Char(']') => self.step_day(-1, sh),
            KeyCode::Char('i') if !st.installed => Act::plan(crate::sys::recommend::install_plan(sh.distro.family, &["sysstat"])),
            KeyCode::Char('i') | KeyCode::Enter => self.sample_detail(),
            // by what happens now: the RHEL family's timers are enabled at install but not started
            KeyCode::Char('e') if st.collecting => Act::plan(perfhist::disable_plan(&ctx, &st)),
            KeyCode::Char('e') => Act::plan(perfhist::enable_plan(&ctx, &st)),
            KeyCode::Char('n') => {
                let choices: Vec<String> = perfhist::INTERVALS.iter().map(|m| m.to_string()).collect();
                let refs: Vec<&str> = choices.iter().map(String::as_str).collect();
                let now = if st.interval > 0 { st.interval } else { 10 }.to_string();
                Act::Form { title: " Record a sample every ".into(), tag: "ph-every", fields: vec![Field::choice("Minutes", &now, &refs, "minutes between samples (sysstat's own: 10); fewer minutes, bigger files")] }
            }
            // d, not k: the table takes k (up, as in vi)
            KeyCode::Char('d') => Act::Form { title: " Keep performance history ".into(), tag: "ph-keep", fields: vec![Field::new("Days", if st.history > 0 { st.history.to_string() } else { "28".into() }, "days sysstat keeps (HISTORY); older days are removed once a day")] },
            KeyCode::Char('r') => {
                self.load_history(sh);
                Act::work("reading again")
            }
            _ => Act::None,
        }
    }
}

/// CPUs for the load thresholds: the day's restart record, else this machine's now.
fn cpus_of(s: &Series) -> u32 {
    if s.cpus > 0 { s.cpus } else { std::thread::available_parallelism().map_or(1, |n| n.get() as u32) }
}

impl View for Troubleshoot {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Troubleshoot"
    }

    fn busy(&self) -> bool {
        self.loader.busy() || self.hist_loader.busy()
    }

    /// Run the checks when the section opens (and on R); read History when it is shown.
    fn activate(&mut self, sh: &Shared) {
        if self.sub == HISTORY {
            self.load_history(sh);
        } else {
            self.run(sh);
        }
    }

    /// Take in a run, or a day.
    fn poll(&mut self, _sh: &Shared) {
        if let Some(r) = self.loader.poll() {
            self.report = Some(r);
            self.rebuild();
        }
        if let Some((st, series)) = self.hist_loader.poll() {
            self.hist = Some(st);
            self.series = series;
            if self.sub == HISTORY {
                self.rebuild();
            }
        }
    }

    /// The findings, the grid, or the history.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        if self.sub == HISTORY {
            self.draw_history(f, area);
            return;
        }
        let Some(r) = &self.report else {
            placeholder(f, area, "Troubleshoot", &format!("{} checking errors, then saturation, then utilization ({SAMPLE:.0} s of sampling)…", spinner()), MUTED);
            return;
        };
        let running = if self.loader.busy() { format!(" · {} checking again", spinner()) } else { String::new() };
        if self.sub == 0 {
            if r.findings.is_empty() {
                placeholder(f, area, "Troubleshoot", &format!("nothing wrong found ({:.0} s sampled){running} · r: check again", r.sampled), GREEN);
                return;
            }
            let crit = r.findings.iter().filter(|x| x.sev == Sev::Critical).count();
            let warn = r.findings.iter().filter(|x| x.sev == Sev::Warn).count();
            let t = format!("{crit} critical, {warn} warnings, worst first (Enter: go there · i: why · r: check again){running}");
            self.table.render(f, area, &t, &["", "RESOURCE", "WHAT", "LOOK NEXT"], &[Constraint::Length(9), Constraint::Length(12), Constraint::Min(40), Constraint::Length(28)], true);
        } else {
            let t = format!("Utilization, saturation and errors over {:.1} s (Brendan Gregg's USE method){running}", r.sampled);
            self.table.render(f, area, &t, &["RESOURCE", "UTILIZATION", "SATURATION", "ERRORS"], &[Constraint::Length(10), Constraint::Length(30), Constraint::Min(30), Constraint::Length(30)], true);
        }
    }

    /// Enter goes where the finding points; i explains it; r runs the checks again. History:
    /// [ and ] step through the days, e turns recording on or off, n and d set how often and
    /// how long.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        if self.sub == HISTORY {
            return self.history_key(k.code, sh);
        }
        let pick = || -> Option<troubleshoot::Finding> {
            let i: usize = self.table.selected()?.key.parse().ok()?;
            self.report.as_ref()?.findings.get(i).cloned()
        };
        match k.code {
            KeyCode::Char('r') => {
                self.run(sh);
                Act::work(format!("checking again ({SAMPLE:.0} s of sampling)"))
            }
            KeyCode::Enter if self.sub == 0 => match pick() {
                Some(x) => Act::Open(x.next.section, x.next.tab),
                None => Act::None,
            },
            KeyCode::Char('i') if self.sub == 0 => match pick() {
                Some(x) => {
                    let (lv, c) = sev_cell(Some(x.sev));
                    Act::Detail(x.resource.to_string(), vec![kv("Level", lv, c), kv("What", x.what.clone(), FG), kv("Look next", x.next.label, CYAN), Line::from(""), Line::from(x.why.clone())])
                }
                None => Act::None,
            },
            _ => Act::None,
        }
    }

    /// The forms: how often, how long.
    fn form(&mut self, tag: &str, values: Vec<String>, sh: &Shared) -> Result<Act, String> {
        let Some(st) = &self.hist else { return Ok(Act::None) };
        let v = values.first().map(|s| s.trim()).unwrap_or("");
        match tag {
            "ph-every" => perfhist::interval_plan(st, v.parse().map_err(|_| "Minutes: a number".to_string())?).map(Act::Confirm),
            "ph-keep" => perfhist::keep_plan(&Ctx::system(sh.distro.family), st, v.parse().map_err(|_| "Days: a number of days".to_string())?).map(Act::Confirm),
            _ => Ok(Act::None),
        }
    }

    /// The keys.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            0 => vec![("Enter", "go there"), ("i", "why"), ("r", "read again")],
            HISTORY => match &self.hist {
                Some(st) if !st.installed => vec![("i", "install sysstat")],
                Some(st) => vec![("[ ]", "older / newer day"), ("Enter", "details"), ("e", if st.collecting { "stop recording" } else { "start recording" }), ("n", "every N min"), ("d", "keep N days"), ("r", "read again")],
                None => vec![],
            },
            _ => vec![("r", "read again")],
        }
    }

    /// The tabs.
    fn tabs(&self) -> &'static [&'static str] {
        &TABS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.sub
    }

    /// Show a tab.
    fn set_tab(&mut self, i: usize, sh: &Shared) -> Act {
        self.sub = i;
        self.table = TableView::default();
        if i == HISTORY {
            self.load_history(sh);
        } else if self.report.is_none() {
            self.run(sh);
        }
        self.rebuild();
        Act::None
    }

    /// What couldn't be checked here, or sysstat's state.
    fn tab_note(&self, _sh: &Shared) -> String {
        if self.sub == HISTORY {
            return self.hist.as_ref().map(|s| s.summary()).unwrap_or_default();
        }
        self.report.as_ref().map(|r| r.skipped.join("; ")).unwrap_or_default()
    }

    /// The table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }

    /// How many critical findings, after the sidebar label.
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        let r = self.report.as_ref()?;
        let crit = r.findings.iter().filter(|x| x.sev == Sev::Critical).count();
        let warn = r.findings.iter().filter(|x| x.sev == Sev::Warn).count();
        if crit > 0 {
            Some((format!("{crit}!"), RED))
        } else if warn > 0 {
            Some((warn.to_string(), YELLOW))
        } else {
            None
        }
    }
}
