// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! An app's Activity tab (sys::appstats): its headline figures with their recent history,
//! what they mean against its limits (each with the rule and where it comes from), and its
//! lists (sessions, servers, the queue, top paths) with the actions that fit each. Read every
//! two seconds while shown, in the background.

use std::collections::{BTreeMap, VecDeque};

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Sparkline, Wrap};

use crate::app::{Act, Field, Loader};
use crate::sys::appstats::{self, Level, Sample, Session};
use crate::sys::apps::App;
use crate::ui::*;

/// The keys for each app's actions: (key, action).
fn keys(app_id: &str) -> &'static [(&'static str, &'static str)] {
    match app_id {
        // j, k, g and G move in the table, l and L change lists, s sets up, p logs in; the
        // harsher action of a pair is the capital, and one-way ones are X
        "mariadb" => &[("x", "kill-query"), ("X", "kill")],
        "postgresql" => &[("x", "cancel"), ("X", "terminate")],
        "haproxy" => &[("d", "drain"), ("m", "maint"), ("u", "ready")],
        "postfix" => &[("f", "flush"), ("n", "deliver"), ("h", "hold"), ("H", "release"), ("X", "delete")],
        "exim" => &[("f", "flush"), ("n", "deliver"), ("h", "freeze"), ("H", "thaw"), ("X", "delete")],
        "unbound" | "named" => &[("F", "flush-cache")],
        "fail2ban" => &[("u", "unban")],
        "dovecot" => &[("X", "kick")],
        "varnish" => &[("m", "sick"), ("u", "auto"), ("F", "flush-cache")],
        "samba" => &[("X", "kick"), ("C", "close-share")],
        "cups" => &[("h", "hold"), ("H", "release"), ("X", "cancel"), ("d", "stop"), ("u", "start")],
        "rabbitmq" => &[("X", "purge")],
        _ => &[],
    }
}

/// The Activity tab of one app.
#[derive(Default)]
pub struct Activity {
    /// What is kept between reads; away while a read runs.
    session: Option<Session>,
    /// The last read.
    sample: Option<Sample>,
    /// Sparkline history, copied from the session after each read.
    history: BTreeMap<String, VecDeque<f64>>,
    loader: Loader<(Session, Sample)>,
    /// Which list is shown.
    list: usize,
    pub table: TableView,
    /// A login typed in the form, waiting for the session to come back from a read.
    pending_login: Option<(String, String)>,
    /// A change was applied while a read ran: what was found is looked for again.
    pending_forget: bool,
}

fn colour(l: Level) -> ratatui::style::Color {
    match l {
        Level::Crit => RED,
        Level::Warn => YELLOW,
        Level::Note => CYAN,
        Level::Ok => GREEN,
    }
}

impl Activity {
    /// Read the app again in the background, unless a read is running.
    pub fn refresh(&mut self, app: &App) {
        if self.loader.busy() {
            return;
        }
        let mut s = self.session.take().unwrap_or_default();
        if std::mem::take(&mut self.pending_forget) {
            s.found.clear();
            s.found_at = 0.0;
        }
        if let Some(l) = self.pending_login.take() {
            s.login = Some(l);
            s.found.remove("mysql-login");
            s.found.remove("pg-login");
        }
        let a = app.clone();
        self.loader.start(move || {
            let x = appstats::read(&a, &mut s);
            (s, x)
        });
    }

    /// A change was applied (a status page added, a session killed): look for the app's
    /// status page, socket and login again on the next read.
    pub fn forget(&mut self) {
        match self.session.as_mut() {
            Some(s) => {
                s.found.clear();
                s.found_at = 0.0;
            }
            None => self.pending_forget = true,
        }
    }

    /// Take in a finished read.
    pub fn poll(&mut self) -> bool {
        let Some((s, x)) = self.loader.poll() else { return false };
        self.history = s.history.clone();
        self.session = Some(s);
        self.sample = Some(x);
        self.rebuild();
        true
    }

    /// The lists that have rows (empty ones are left out of the chips).
    fn lists(&self) -> Vec<&appstats::List> {
        self.sample.as_ref().map(|x| x.lists.iter().filter(|l| !l.rows.is_empty()).collect()).unwrap_or_default()
    }

    fn rebuild(&mut self) {
        let lists = self.lists();
        let i = self.list.min(lists.len().saturating_sub(1));
        let rows = lists
            .get(i)
            .map(|l| {
                l.rows
                    .iter()
                    .map(|r| {
                        let mut t = TRow::new(r.key.clone(), r.cells.clone());
                        if r.level > Level::Ok {
                            t = t.color(0, colour(r.level));
                        }
                        t
                    })
                    .collect()
            })
            .unwrap_or_default();
        self.list = i;
        self.table.set_rows(rows);
    }

    /// Tiles, insights, the list chips and the list.
    pub fn draw(&mut self, f: &mut Frame, area: Rect, app: &App) {
        let Some(x) = &self.sample else {
            placeholder(f, area, &format!("{}: activity", app.title), &format!("{} reading {}…", spinner(), app.title), MUTED);
            return;
        };
        // the tiles: four a row, three lines each
        let per_row = 4usize;
        let n = x.signals.len();
        let tile_rows = n.div_ceil(per_row) as u16;
        let notes: Vec<Line> = {
            let mut v: Vec<Line> = Vec::new();
            for i in x.insights.iter().filter(|i| i.level > Level::Ok) {
                v.push(Line::from(vec![Span::styled(format!(" {:<5} ", i.level.label()), bold(colour(i.level))), Span::styled(i.what.clone(), fg(FG))]));
                v.push(Line::from(Span::styled(format!("       {}  ({})", i.why, i.rule), fg(DIM))));
            }
            let ok = x.insights.iter().filter(|i| i.level == Level::Ok).count();
            if ok > 0 {
                v.push(Line::from(vec![Span::styled(" ok    ", bold(GREEN)), Span::styled(x.insights.iter().filter(|i| i.level == Level::Ok).map(|i| i.what.clone()).collect::<Vec<_>>().join(" · "), fg(MUTED))]));
            }
            for e in &x.errors {
                v.push(Line::from(Span::styled(format!(" !     {e}"), fg(YELLOW))));
            }
            for o in &x.offers {
                v.push(Line::from(Span::styled(format!(" +     {} (s: set it up; {})", o.what, o.cost), fg(CYAN))));
            }
            v
        };
        let note_h = (notes.len() as u16 + 2).min(area.height / 3).max(3);
        let [head, tiles, ins, chips, list] = Layout::vertical([Constraint::Length(1), Constraint::Length(tile_rows * 3), Constraint::Length(note_h), Constraint::Length(1), Constraint::Min(4)]).areas(area);
        let busy = if self.loader.busy() { format!(" {}", spinner()) } else { String::new() };
        f.render_widget(Paragraph::new(Line::from(vec![Span::styled(format!(" {}{busy}  ", app.title), bold(ACCENT)), Span::styled(format!("read from: {}", x.sources.join("; ")), fg(DIM))])), head);
        let rows = Layout::vertical(vec![Constraint::Length(3); tile_rows as usize]).split(tiles);
        for (ri, r) in rows.iter().enumerate() {
            let cols = Layout::horizontal(vec![Constraint::Ratio(1, per_row as u32); per_row]).split(*r);
            for (ci, c) in cols.iter().enumerate() {
                let Some(s) = x.signals.get(ri * per_row + ci) else { continue };
                let c = Rect { width: c.width.saturating_sub(1), ..*c };
                let color = if s.level > Level::Ok { colour(s.level) } else { FG };
                f.render_widget(Paragraph::new(vec![Line::from(Span::styled(format!(" {}", s.label), fg(MUTED))), Line::from(Span::styled(format!(" {}", crate::util::ellipsize(&s.text, c.width.saturating_sub(1) as usize)), bold(color)))]), Rect { height: 2, ..c });
                let h = self.history.get(&s.key);
                let w = c.width.saturating_sub(1) as usize;
                let data: Vec<u64> = h.map(|h| h.iter().rev().take(w).rev().map(|v| (v.max(0.0) * 100.0) as u64).collect()).unwrap_or_default();
                f.render_widget(Sparkline::default().data(&data).style(fg(if s.level > Level::Ok { color } else { ACCENT })), Rect { x: c.x + 1, y: c.y + 2, width: c.width.saturating_sub(1), height: 1 });
            }
        }
        f.render_widget(Paragraph::new(notes).wrap(Wrap { trim: false }).block(block("What it means", false)), ins);
        // the chips: one per list with rows
        let lists = self.lists();
        let mut spans = vec![Span::styled(" l ", fg(DIM))];
        for (i, l) in lists.iter().enumerate() {
            let st = if i == self.list { ratatui::style::Style::new().fg(BG).bg(ACCENT) } else { fg(MUTED) };
            spans.push(Span::styled(format!(" {} ({}) ", l.title, l.rows.len()), st));
            spans.push(Span::raw(" "));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), chips);
        let shown = lists.get(self.list).map(|l| {
            let widths: Vec<Constraint> = (0..l.cols.len()).map(|i| if i + 1 == l.cols.len() { Constraint::Min(12) } else { Constraint::Length(l.rows.iter().map(|r| r.cells.get(i).map_or(0, |c| c.chars().count())).chain([l.cols[i].len()]).max().unwrap_or(4).clamp(4, 28) as u16) }).collect();
            (l.title.clone(), l.cols.clone(), widths)
        });
        if let Some((title, cols, widths)) = shown {
            let cols: Vec<&str> = cols.iter().map(String::as_str).collect();
            self.table.render(f, list, &title, &cols, &widths, true);
        } else {
            placeholder(f, list, "Lists", "nothing to list right now", DIM);
        }
    }

    /// l and L switch the list; Enter shows a row; the app's own keys act on the row; s sets
    /// up what is offered; p takes a login.
    pub fn key(&mut self, k: KeyEvent, app: &App) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        let n = self.lists().len();
        match k.code {
            KeyCode::Char('l') if n > 0 => {
                self.list = (self.list + 1) % n;
                self.table = TableView::default();
                self.rebuild();
                return Act::None;
            }
            KeyCode::Char('L') if n > 0 => {
                self.list = (self.list + n - 1) % n;
                self.table = TableView::default();
                self.rebuild();
                return Act::None;
            }
            KeyCode::Enter => {
                let lists = self.lists();
                let (Some(l), Some(r)) = (lists.get(self.list), self.table.selected()) else { return Act::None };
                let Some(row) = l.rows.iter().find(|x| x.key == r.key) else { return Act::None };
                let lines = l.cols.iter().zip(&row.cells).map(|(c, v)| kv(c, v.clone(), FG)).collect();
                return Act::Detail(format!("{}: {}", app.title, l.title), lines);
            }
            KeyCode::Char('s') => {
                let Some(o) = self.sample.as_ref().and_then(|x| x.offers.iter().find(|o| o.id != "login")) else { return Act::info("nothing to set up here") };
                let empty = Session::default();
                return Act::plan(appstats::offer_plan(app, &o.id, self.session.as_ref().unwrap_or(&empty)));
            }
            KeyCode::Char('p') if matches!(app.id.as_str(), "mariadb" | "postgresql" | "redis") => {
                return Act::Form {
                    title: format!(" Log in to {} ", app.title),
                    tag: "login",
                    fields: vec![Field::new("User", if app.id == "postgresql" { "postgres" } else if app.id == "redis" { "default" } else { "" }, "a user with monitoring rights (MariaDB: PROCESS; PostgreSQL: pg_monitor)"), Field::secret("Password", "kept in memory for this session only; never written to disk or to the change history")],
                };
            }
            _ => {}
        }
        let KeyCode::Char(c) = k.code else { return Act::None };
        let Some((_, act)) = keys(&app.id).iter().find(|(kc, _)| kc.chars().eq([c])) else { return Act::None };
        // actions on a row need one selected, in the list they act on (flush and flush-cache
        // need none)
        let list = appstats::actions(&app.id).iter().find(|(a, _, _)| a == act).map_or("", |(_, l, _)| *l);
        if !list.is_empty() {
            let shown = self.lists().get(self.list).map(|l| (l.id.clone(), l.title.clone()));
            if shown.as_ref().is_none_or(|(id, _)| id != list) {
                let title = self.sample.as_ref().and_then(|x| x.lists.iter().find(|l| l.id == list)).map_or(list.to_string(), |l| l.title.clone());
                return Act::info(format!("{act} works on {title}: l switches lists"));
            }
        }
        let key = self.table.selected().map(|r| r.key.clone()).unwrap_or_default();
        if !list.is_empty() && key.is_empty() {
            return Act::info("select a row first");
        }
        let empty = Session::default();
        Act::plan(appstats::action_plan(app, act, &key, self.session.as_ref().unwrap_or(&empty)))
    }

    /// The login form's values: kept for the next read.
    pub fn form(&mut self, v: &[String], app: &App) -> Act {
        let user = v.first().cloned().unwrap_or_default();
        let pass = v.get(1).cloned().unwrap_or_default();
        if pass.is_empty() && app.id != "redis" {
            return Act::warn("a password is needed");
        }
        match self.session.as_mut() {
            Some(s) => {
                s.login = Some((user, pass));
                s.found.remove("mysql-login");
                s.found.remove("pg-login");
            }
            None => self.pending_login = Some((user, pass)),
        }
        self.refresh(app);
        Act::info("logging in with it (kept in memory for this session)")
    }

    /// The keys for the bar.
    pub fn hints(&self, app_id: &str) -> Vec<(&'static str, &'static str)> {
        let mut v: Vec<(&'static str, &'static str)> = vec![("l", "next list"), ("Enter", "details")];
        for (k, a) in keys(app_id) {
            let what = appstats::actions(app_id).iter().find(|(n, _, _)| n == a).map_or(*a, |(_, _, w)| *w);
            v.push((k, what));
        }
        if self.sample.as_ref().is_some_and(|x| x.offers.iter().any(|o| o.id != "login")) {
            v.push(("s", "set up what is offered"));
        }
        if matches!(app_id, "mariadb" | "postgresql" | "redis") {
            v.push(("p", "log in"));
        }
        v
    }
}
