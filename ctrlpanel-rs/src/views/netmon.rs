// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Usage and Alerts: the network monitor's history and its alert rules
//! (sys::netmon). The Network section hands its draw, keys, chips and forms to [`Mon`] whenever
//! one of these tabs is shown. Everything is read on a background thread: the samples, the
//! rules and whether monitoring runs.

use std::path::Path;

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};
use ratatui::Frame;

use crate::app::{Act, Field, Loader, Shared};
use crate::security::Ctx;
use crate::sys::netmon::{self as nm, Kind, Rule, Status, Usage};
use crate::ui::*;
use crate::util::{fmt_bytes, fmt_local};

/// The pages, in the order of their tabs (Network's SUBS from MON on).
pub const PAGES: [&str; 2] = ["Usage", "Alerts"];
const USAGE: usize = 0;
const ALERTS: usize = 1;
/// The rule kinds the form offers.
const KINDS: [&str; 8] = ["rate", "errors", "drops", "down", "flap", "gateway", "dns", "internet"];
/// Points in a usage chart.
const POINTS: usize = 48;

/// The Usage and Alerts pages' state.
pub struct Mon {
    page: usize,
    /// Which of nm::RANGES Usage shows.
    range: usize,
    table: TableView,
    st: Option<Status>,
    st_loader: Loader<Status>,
    usage: Option<Vec<Usage>>,
    /// The range the usage shown was read for.
    usage_range: usize,
    usage_loader: Loader<(usize, Vec<Usage>)>,
    /// The rule's line being edited by the form (None: a new one).
    editing: Option<usize>,
    /// The newest sample when the usage shown was read: it is read again only after a new one.
    usage_seen: Option<i64>,
    ticks: u64,
}

impl Default for Mon {
    fn default() -> Mon {
        Mon { page: 0, range: 2, table: TableView::default(), st: None, st_loader: Loader::default(), usage: None, usage_range: 2, usage_loader: Loader::default(), editing: None, usage_seen: None, ticks: 0 }
    }
}

/// A rate with its unit.
fn mbps(v: f64) -> String {
    format!("{} Mb/s", nm::fmt_rate(v))
}

impl Mon {
    /// Read the status in the background; once it is in, the usage too where a sample came since
    /// the usage shown was read (or `usage` asks for it now).
    fn load(&mut self, sh: &Shared, usage: bool) {
        let fam = sh.distro.family;
        if !self.st_loader.busy() {
            self.st_loader.start(move || nm::status(&Ctx::system(fam)));
        }
        if usage {
            self.load_usage();
        }
    }

    /// Read the usage of the range picked, in the background.
    fn load_usage(&mut self) {
        if self.page != USAGE || self.usage_loader.busy() {
            return;
        }
        self.usage_seen = self.st.as_ref().and_then(|s| s.last);
        let (range, secs) = (self.range, nm::RANGES[self.range].1);
        self.usage_loader.start(move || {
            let now = crate::util::now_epoch() as i64;
            (range, nm::usage_from(Path::new(nm::DATA_DIR), now - secs, now, POINTS))
        });
    }

    /// Show page `p`.
    pub fn set_page(&mut self, p: usize, sh: &Shared) {
        self.page = p.min(PAGES.len() - 1);
        self.table = TableView::default();
        self.load(sh, true);
        self.rebuild();
    }

    /// Pick up what the background reads found.
    pub fn poll(&mut self) {
        let mut changed = false;
        if let Some(s) = self.st_loader.poll() {
            let newer = s.last.is_some() && s.last != self.usage_seen;
            self.st = Some(s);
            changed = true;
            if newer {
                self.load_usage();
            }
        }
        if let Some((r, u)) = self.usage_loader.poll() {
            self.usage = Some(u);
            self.usage_range = r;
            changed = true;
        }
        if changed {
            self.rebuild();
        }
    }

    /// Look for a new sample every 20 seconds while shown (one comes each minute); the usage is
    /// read again only when there is one.
    pub fn tick(&mut self, sh: &Shared) {
        self.ticks += 1;
        if self.ticks.is_multiple_of(20) {
            self.load(sh, false);
        }
    }

    fn rules(&self) -> &[Rule] {
        self.st.as_ref().map(|s| s.config.rules.as_slice()).unwrap_or(&[])
    }

    fn rebuild(&mut self) {
        match self.page {
            USAGE => {
                let rows = self
                    .usage
                    .iter()
                    .flatten()
                    .map(|u| {
                        let sum: Vec<f64> = u.rx_series.iter().zip(&u.tx_series).map(|(a, b)| if *a < 0.0 { -1.0 } else { a + b }).collect();
                        let down = if u.down_mins > 0 { format!("{} min", u.down_mins) } else { "-".into() };
                        TRow::new(
                            u.iface.clone(),
                            vec![u.iface.clone(), nm::fmt_rate(u.rx_avg), nm::fmt_rate(u.tx_avg), nm::fmt_rate(u.rx_peak), nm::fmt_rate(u.tx_peak), fmt_bytes(u.rx), fmt_bytes(u.tx), u.errors.to_string(), u.drops.to_string(), down, nm::spark(&sum)],
                        )
                        .color(7, if u.errors > 0 { RED } else { FG })
                        .color(8, if u.drops > 0 { YELLOW } else { FG })
                        .color(9, if u.down_mins > 0 { RED } else { FG })
                        .color(10, CYAN)
                    })
                    .collect();
                self.table.set_rows(rows);
            }
            ALERTS => {
                let Some(st) = &self.st else {
                    self.table.set_rows(vec![]);
                    return;
                };
                let mut rows: Vec<TRow> = st
                    .config
                    .rules
                    .iter()
                    .enumerate()
                    .map(|(i, r)| {
                        let mine: Vec<&nm::Alert> = st.alerts.iter().filter(|a| a.rule == r.text).collect();
                        let firing: Vec<&nm::Alert> = mine.iter().filter(|a| a.firing).copied().collect();
                        let (mark, state, c) = if !firing.is_empty() {
                            ("●", format!("ALERT{}", if r.kind.per_iface() { format!(" on {}", firing.iter().map(|a| a.iface.as_str()).collect::<Vec<_>>().join(", ")) } else { String::new() }), RED)
                        } else if mine.is_empty() {
                            ("·", "not checked yet".into(), MUTED)
                        } else if mine.iter().any(|a| a.streak > 0) {
                            ("…", format!("holding {} of {} min", mine.iter().map(|a| a.streak).max().unwrap_or(0), r.mins), YELLOW)
                        } else {
                            ("✓", "ok".into(), GREEN)
                        };
                        let now = firing.first().or(mine.first()).map(|a| a.value.clone()).unwrap_or_default();
                        let since = firing.iter().map(|a| a.since).min().map(fmt_local).unwrap_or_default();
                        TRow::new(i.to_string(), vec![mark.into(), state, r.text.clone(), r.describe(), crate::util::ellipsize(&now, 60), since]).color(0, c).color(1, c).color(4, MUTED)
                    })
                    .collect();
                rows.extend(st.config.errors.iter().map(|(l, e)| TRow::new(format!("err{l}"), vec!["!".into(), format!("line {l}"), String::new(), e.clone(), String::new(), String::new()]).color(0, RED).color(1, RED).color(3, RED)));
                self.table.set_rows(rows);
            }
            _ => {}
        }
    }

    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let summary = self.st.as_ref().map(Status::summary).unwrap_or_default();
        match self.page {
            USAGE => {
                let range = nm::RANGES[self.usage_range].0;
                match &self.usage {
                    None => placeholder(f, area, "Usage", &format!("{} reading the samples", spinner()), MUTED),
                    Some(u) if u.is_empty() => {
                        let why = match &self.st {
                            Some(s) if s.via.is_empty() && s.days == 0 => "Monitoring is off: m turns it on. A sample of every interface each minute (what was received and sent, errors, drops, the carrier), kept 30 days, and the alert rules (Alerts) checked at every sample, whether the panel is open or not.".to_string(),
                            Some(s) if s.days == 0 => format!("{summary}. The first figures come a minute after the first sample."),
                            Some(_) => format!("No samples in the last {range}: [ and ] pick another range. {summary}."),
                            None => format!("{} reading", spinner()),
                        };
                        placeholder(f, area, "Usage", &why, MUTED);
                    }
                    Some(_) => {
                        let busy = if self.usage_loader.busy() { format!(" {}", spinner()) } else { String::new() };
                        let title = format!("Usage, the last {range}{busy} · peaks are the busiest minute · {summary}  ([ ]: range · Enter: details)");
                        self.table.render(
                            f,
                            area,
                            &title,
                            &["IFACE", "↓ AVG", "↑ AVG", "↓ PEAK", "↑ PEAK", "↓ TOTAL", "↑ TOTAL", "ERRORS", "DROPS", "NO LINK", "MB/S OVER THE RANGE"],
                            &[Constraint::Length(15), Constraint::Length(8), Constraint::Length(8), Constraint::Length(8), Constraint::Length(8), Constraint::Length(10), Constraint::Length(10), Constraint::Length(7), Constraint::Length(7), Constraint::Length(8), Constraint::Min(20)],
                            true,
                        );
                    }
                }
            }
            ALERTS => match &self.st {
                None => placeholder(f, area, "Alerts", &format!("{} reading the rules", spinner()), MUTED),
                Some(s) if !s.rules_problem.is_empty() => placeholder(f, area, "Alerts", &format!("{}. Fix its owner or mode (root's, 0644) and the rules are read again.", s.rules_problem), RED),
                Some(s) if s.config.rules.is_empty() && s.config.errors.is_empty() => placeholder(f, area, "Alerts", &format!("{summary}. No alert rules: a adds one; turning monitoring on (m) writes the defaults (no carrier, a flapping link, errors, a link above 90% of its speed) to {}.", nm::RULES), MUTED),
                Some(s) => {
                    let firing = s.firing().len();
                    let title = format!("Alerts · {summary} · {}  (Enter: details · l: alert log)", if firing > 0 { format!("{firing} alerting") } else { "none alerting".into() });
                    self.table.render(f, area, &title, &["", "STATE", "RULE", "MEANING", "LAST CHECK", "SINCE"], &[Constraint::Length(2), Constraint::Length(22), Constraint::Length(32), Constraint::Min(30), Constraint::Length(36), Constraint::Length(17)], true);
                }
            },
            _ => {}
        }
    }

    /// The selected rule, if a rule row is selected.
    fn selected_rule(&self) -> Option<Rule> {
        let i = self.table.selected()?.key.parse::<usize>().ok()?;
        self.rules().get(i).cloned()
    }

    /// The form for a new rule, or to change `r`.
    fn rule_form(&mut self, r: Option<&Rule>) -> Act {
        self.editing = r.map(|r| r.line);
        let mut ifaces: Vec<String> = vec!["*".into()];
        ifaces.extend(self.st.as_ref().map(|s| s.ifaces.clone()).unwrap_or_default());
        if let Some(r) = r
            && !r.iface.is_empty()
            && !ifaces.contains(&r.iface)
        {
            ifaces.push(r.iface.clone());
        }
        let refs: Vec<&str> = ifaces.iter().map(String::as_str).collect();
        let (kind, iface, dir, above, mins, name) = match r {
            Some(r) => {
                let (dir, above, mins, name) = match &r.kind {
                    Kind::Rate { dir, limit, pct } => (format!("{dir:?}").to_lowercase(), format!("{limit}{}", if *pct { "%" } else { "" }), r.mins, String::new()),
                    Kind::Errors(n) | Kind::Drops(n) | Kind::Gateway(n) => ("any".into(), n.to_string(), r.mins, String::new()),
                    Kind::Flap { count, within } => ("any".into(), count.to_string(), *within, String::new()),
                    Kind::Dns(n) => ("any".into(), String::new(), r.mins, n.clone()),
                    Kind::Down | Kind::Internet => ("any".into(), String::new(), r.mins, String::new()),
                };
                (r.kind.word().to_string(), if r.iface.is_empty() { "*".to_string() } else { r.iface.clone() }, dir, above, mins, name)
            }
            None => ("rate".into(), "*".into(), "any".into(), "90%".into(), 5, String::new()),
        };
        Act::Form {
            title: if r.is_some() { " Change the alert rule ".into() } else { " New alert rule ".into() },
            tag: "nm-rule",
            fields: vec![
                Field::choice("Alert when", &kind, &KINDS, "rate: traffic above a rate · errors, drops: per minute · down: no carrier while up · flap: the link goes up and down · gateway: loss to the default gateway · dns: a name doesn't resolve · internet: no TCP connection out"),
                Field::choice("Interface", &iface, &refs, "* checks each interface recorded; not used by gateway, dns and internet"),
                Field::choice("Direction", &dir, &["any", "rx", "tx"], "rx: received, tx: sent, any: either").when(0, "rate"),
                Field::new("Above", above, "rate: Mb/s, or N% of the link's speed · errors, drops: a count per minute · flap: changes · gateway: loss in %"),
                Field::new("Minutes", mins.to_string(), "how many samples (minutes) in a row before it alerts; for flap, the window the changes are counted in"),
                Field::new("Name", name, "the name to look up").when(0, "dns"),
            ],
        }
    }

    pub fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        let ctx = || Ctx::system(sh.distro.family);
        match (self.page, k.code) {
            (_, KeyCode::Char('m')) => {
                let c = ctx();
                let st = nm::status(&c);
                if st.via.is_empty() || !(st.enabled && st.active) { Act::plan(nm::on_plan(&c, &st)) } else { Act::plan(nm::off_plan(&st)) }
            }
            (_, KeyCode::Char('r')) => {
                self.load(sh, true);
                Act::info("reading the samples and rules again")
            }
            (USAGE, KeyCode::Char('[') | KeyCode::Char(']')) => {
                let n = nm::RANGES.len();
                self.range = if k.code == KeyCode::Char(']') { (self.range + 1) % n } else { (self.range + n - 1) % n };
                if self.usage_loader.busy() {
                    // the next read takes the new range
                    self.usage_loader = Loader::default();
                }
                self.load(sh, true);
                Act::info(format!("the last {}", nm::RANGES[self.range].0))
            }
            (USAGE, KeyCode::Enter) => {
                let Some(u) = self.table.selected().and_then(|r| self.usage.iter().flatten().find(|u| u.iface == r.key)).cloned() else { return Act::None };
                Act::Detail(format!("{} over the last {}", u.iface, nm::RANGES[self.usage_range].0), usage_lines(&u))
            }
            (ALERTS, KeyCode::Char('a')) => self.rule_form(None),
            (ALERTS, KeyCode::Char('e')) => match self.selected_rule() {
                Some(r) => self.rule_form(Some(&r)),
                None => Act::info("select a rule to change (a line with an error: E edits the file)"),
            },
            (ALERTS, KeyCode::Char('x') | KeyCode::Delete) => match self.selected_rule() {
                Some(r) => Act::plan(nm::rule_plan(&ctx(), Some(r.line), None)),
                None => match self.table.selected().and_then(|r| r.key.strip_prefix("err").and_then(|l| l.parse::<usize>().ok())) {
                    Some(line) => Act::plan(nm::rule_plan(&ctx(), Some(line), None)),
                    None => Act::None,
                },
            },
            (ALERTS, KeyCode::Char('E')) => {
                let c = ctx();
                Act::Edit { path: nm::RULES.into(), initial: if c.exists(nm::RULES) { None } else { Some(nm::DEFAULT_RULES.into()) } }
            }
            (ALERTS, KeyCode::Char('l')) => {
                let ev = self.st.as_ref().map(|s| s.events.clone()).unwrap_or_default();
                let mut lines: Vec<Line<'static>> = if ev.is_empty() { vec![Line::from(Span::styled("No alerts yet.", fg(MUTED)))] } else { vec![] };
                lines.extend(ev.iter().rev().map(|e| {
                    Line::from(vec![Span::styled(format!("{}  ", fmt_local(e.t)), fg(MUTED)), Span::styled(if e.kind == "alert" { "ALERT  " } else { "CLEAR  " }, fg(if e.kind == "alert" { RED } else { GREEN })), Span::styled(e.msg.clone(), fg(FG))])
                }));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(format!("Also in the journal: journalctl -t ctrlpanel-netmon. Kept in {}/alerts.log.", nm::DATA_DIR), fg(MUTED))));
                Act::Detail("Alert log, newest first".into(), lines)
            }
            (ALERTS, KeyCode::Enter) => {
                let Some(r) = self.selected_rule() else { return Act::None };
                let st = self.st.as_ref();
                let mut lines = vec![kv("Rule", r.text.clone(), FG), kv("Means", r.describe(), FG), kv("Line", format!("{} of {}", r.line, nm::RULES), MUTED), Line::from("")];
                for a in st.map(|s| s.alerts.iter().filter(|a| a.rule == r.text).collect::<Vec<_>>()).unwrap_or_default() {
                    let who = if a.iface.is_empty() { "now".to_string() } else { a.iface.clone() };
                    let state = if a.firing { format!("ALERT since {}", fmt_local(a.since)) } else if a.streak > 0 { format!("holding {} of {} min", a.streak, r.mins) } else { "ok".into() };
                    lines.push(kv(&who, format!("{state}: {} (checked {})", a.value, fmt_local(a.checked)), if a.firing { RED } else { FG }));
                }
                let ev: Vec<&nm::Event> = st.map(|s| s.events.iter().rev().filter(|e| e.rule == r.text).take(20).collect()).unwrap_or_default();
                if !ev.is_empty() {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled("Recent", fg(MUTED))));
                    lines.extend(ev.iter().map(|e| Line::from(Span::styled(format!("  {}  {} {}", fmt_local(e.t), if e.kind == "alert" { "ALERT" } else { "CLEAR" }, e.msg), fg(if e.kind == "alert" { RED } else { FG })))));
                }
                Act::Detail(format!("Alert rule {}", r.line), lines)
            }
            _ => Act::None,
        }
    }

    /// The rule form, sent.
    pub fn form(&mut self, tag: &str, v: Vec<String>, sh: &Shared) -> Result<Act, String> {
        if tag != "nm-rule" {
            return Ok(Act::None);
        }
        let get = |i: usize| v.get(i).map(|s| s.trim()).unwrap_or("");
        let text = rule_text(get(0), get(1), get(2), get(3), get(4), get(5))?;
        Ok(Act::plan(nm::rule_plan(&Ctx::system(sh.distro.family), self.editing.take(), Some(&text))))
    }

    pub fn chips(&self) -> Vec<Chip> {
        let on = self.st.as_ref().is_some_and(|s| !s.via.is_empty() && s.enabled && s.active);
        let toggle = Chip::button(if on { "■ Stop monitoring… (m)".to_string() } else { "▶ Monitor the network… (m)".to_string() }, KeyCode::Char('m'));
        match self.page {
            USAGE => vec![
                Chip::button("◀ Shorter ([)", KeyCode::Char('[')),
                Chip::button(format!("Range: the last {}", nm::RANGES[self.range].0), KeyCode::Char(']')),
                Chip::button("Longer (]) ▶", KeyCode::Char(']')),
                Chip::button("ⓘ Details (Enter)", KeyCode::Enter),
                toggle,
            ],
            _ => vec![
                Chip::button("+ Add rule… (a)", KeyCode::Char('a')),
                Chip::button("✎ Change rule… (e)", KeyCode::Char('e')),
                Chip::button("✕ Remove rule (x)", KeyCode::Char('x')),
                Chip::button("☰ Alert log (l)", KeyCode::Char('l')),
                Chip::button("✎ Rules file (E)", KeyCode::Char('E')),
                toggle,
            ],
        }
    }

    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.page {
            USAGE => vec![("[ ]", "range"), ("Enter", "details"), ("m", "monitoring on/off"), ("r", "read again")],
            _ => vec![("a", "add rule"), ("e", "change"), ("x", "remove"), ("Enter", "details"), ("l", "alert log"), ("E", "edit the rules file"), ("m", "monitoring on/off")],
        }
    }

    pub fn note(&self, root: bool) -> String {
        if root { String::new() } else { "turning monitoring on or off and changing the rules need root".into() }
    }

    pub fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }
}

/// A rule's text from the form's fields: kind, interface, direction, above, minutes, name.
pub fn rule_text(kind: &str, iface: &str, dir: &str, above: &str, mins: &str, name: &str) -> Result<String, String> {
    let mins = if mins.is_empty() { "1" } else { mins };
    let need = |what: &str, v: &str| if v.is_empty() { Err(format!("{what}: give a value")) } else { Ok(()) };
    let text = match kind {
        "rate" => {
            need("Above", above)?;
            format!("rate {iface} {dir} above {above} for {mins}")
        }
        "errors" | "drops" => {
            need("Above", above)?;
            format!("{kind} {iface} above {above} for {mins}")
        }
        "down" => format!("down {iface} for {mins}"),
        "flap" => {
            need("Above", above)?;
            format!("flap {iface} above {above} in {mins}")
        }
        "gateway" => {
            need("Above", above)?;
            format!("gateway loss above {} for {mins}", above.trim_end_matches('%'))
        }
        "dns" => {
            need("Name", name)?;
            format!("dns {name} for {mins}")
        }
        "internet" => format!("internet for {mins}"),
        _ => return Err("Alert when: one of the kinds offered".into()),
    };
    nm::parse_rule(&text)?;
    Ok(text)
}

/// The detail popup of one interface's usage.
fn usage_lines(u: &Usage) -> Vec<Line<'static>> {
    let max = |s: &[f64]| s.iter().cloned().fold(0.0, f64::max);
    let peak = |v: f64, t: i64| if t > 0 { format!("{} at {}", mbps(v), fmt_local(t)) } else { "-".into() };
    let mut lines = vec![
        kv("Received", format!("{} · average {} · busiest minute {}", fmt_bytes(u.rx), mbps(u.rx_avg), peak(u.rx_peak, u.rx_peak_at)), FG),
        kv("Sent", format!("{} · average {} · busiest minute {}", fmt_bytes(u.tx), mbps(u.tx_avg), peak(u.tx_peak, u.tx_peak_at)), FG),
        kv("Link speed", u.speed.map(|s| format!("{s} Mb/s")).unwrap_or_else(|| "not reported by the driver".into()), MUTED),
        kv("Errors, drops", format!("{} errors, {} dropped packets", u.errors, u.drops), if u.errors > 0 { RED } else { FG }),
        kv("No carrier", if u.down_mins > 0 { format!("{} min while up", u.down_mins) } else { "never while up".into() }, if u.down_mins > 0 { RED } else { FG }),
        kv("Link changes", u.flaps.to_string(), if u.flaps > 0 { YELLOW } else { FG }),
        kv("Covered", format!("{} h {} min of samples, the newest at {}", u.secs / 3600, u.secs % 3600 / 60, fmt_local(u.last)), MUTED),
        Line::from(""),
        Line::from(vec![Span::styled("↓ ", fg(CYAN)), Span::styled(nm::spark(&u.rx_series), fg(CYAN)), Span::styled(format!("  up to {}", mbps(max(&u.rx_series))), fg(MUTED))]),
        Line::from(vec![Span::styled("↑ ", fg(ACCENT)), Span::styled(nm::spark(&u.tx_series), fg(ACCENT)), Span::styled(format!("  up to {}", mbps(max(&u.tx_series))), fg(MUTED))]),
        Line::from(Span::styled("  oldest on the left; a gap where nothing was recorded", fg(MUTED))),
    ];
    if u.days.len() > 1 {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(format!("  {:<12} {:>12} {:>12}", "DAY", "RECEIVED", "SENT"), fg(MUTED))));
        lines.extend(u.days.iter().rev().map(|(d, rx, tx)| Line::from(Span::styled(format!("  {d:<12} {:>12} {:>12}", fmt_bytes(*rx), fmt_bytes(*tx)), fg(FG)))));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_fields_make_rules() {
        assert_eq!(rule_text("rate", "eth0", "rx", "900", "5", "").unwrap(), "rate eth0 rx above 900 for 5");
        assert_eq!(rule_text("rate", "*", "any", "90%", "", "").unwrap(), "rate * any above 90% for 1");
        assert_eq!(rule_text("flap", "*", "any", "3", "60", "").unwrap(), "flap * above 3 in 60");
        assert_eq!(rule_text("gateway", "*", "any", "20%", "3", "").unwrap(), "gateway loss above 20 for 3");
        assert_eq!(rule_text("dns", "*", "any", "", "2", "example.org").unwrap(), "dns example.org for 2");
        assert_eq!(rule_text("internet", "*", "any", "", "", "").unwrap(), "internet for 1");
        assert!(rule_text("rate", "eth0", "rx", "", "5", "").is_err());
        assert!(rule_text("dns", "*", "any", "", "1", "bad;name").is_err());
        assert!(rule_text("errors", "*", "any", "x", "1", "").is_err());
        assert!(rule_text("nope", "*", "any", "1", "1", "").is_err());
    }

    #[test]
    fn pages_draw_without_data() {
        let mut m = Mon::default();
        for p in 0..PAGES.len() {
            m.page = p;
            m.rebuild();
            let _ = m.chips();
            let _ = m.hints();
        }
        m.st = Some(Status { config: nm::parse_config(nm::DEFAULT_RULES), ..Default::default() });
        m.page = ALERTS;
        m.rebuild();
        assert_eq!(m.table.len(), 4);
        let u = Usage { iface: "eth0".into(), rx: 1_000_000, rx_series: vec![-1.0, 1.0, 2.0], tx_series: vec![-1.0, 0.5, 0.0], days: vec![("2026-12-20".into(), 1, 2), ("2026-12-21".into(), 3, 4)], ..Default::default() };
        assert!(usage_lines(&u).len() > 10);
    }
}
