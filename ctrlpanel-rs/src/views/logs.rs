//! The systemd journal: filter by priority, unit, kernel messages and boot; follow live.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Color;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{Act, Loader, Shared, View};
use crate::sys::systemd::{self, Entry, JournalQuery};
use crate::ui::*;

/// The priority filters p cycles through: a syslog level and everything more severe
/// (journalctl -p: 3 err, 4 warning, 5 notice, 6 info), or no filter.
const PRIOS: [(Option<u8>, &str); 5] = [(None, "all"), (Some(3), "errors"), (Some(4), "warnings+"), (Some(5), "notice+"), (Some(6), "info+")];
/// The most entries kept while following; the oldest go first.
const MAX: usize = 5000;

/// The Logs section: the journal with its filters, optionally followed live.
#[derive(Default)]
pub struct Logs {
    /// The journal table.
    table: TableView,
    /// The entries shown, oldest first.
    entries: Vec<Entry>,
    /// Loads the last 800 matching entries in the background.
    loader: Loader<Result<Vec<Entry>, String>>,
    /// The priority filter (an index into PRIOS).
    prio: usize,
    /// Only this unit's entries.
    unit: Option<String>,
    /// Only kernel messages.
    kernel: bool,
    /// Every boot the journal keeps, not only this one.
    all_boots: bool,
    /// While following: the `journalctl -f` child and the channel its reader thread sends entries
    /// on.
    follow: Option<(Child, Receiver<Entry>)>,
    /// Why the journal can't be read, shown instead of the table.
    err: Option<String>,
}

impl Drop for Logs {
    /// Kill a running follower, so `journalctl -f` doesn't outlive the panel.
    fn drop(&mut self) {
        self.stop_follow();
    }
}

/// A syslog priority's short name and color.
fn prio_label(p: u8) -> (&'static str, Color) {
    match p {
        0 => ("emerg", RED),
        1 => ("alert", RED),
        2 => ("crit", RED),
        3 => ("err", RED),
        4 => ("warn", YELLOW),
        5 => ("notice", CYAN),
        6 => ("info", FG),
        _ => ("debug", DIM),
    }
}

impl Logs {
    /// The journal query for the current filters.
    fn query(&self, lines: usize) -> JournalQuery {
        JournalQuery { lines, priority: PRIOS[self.prio].0, unit: self.unit.clone(), kernel: self.kernel, since: None, boot: !self.all_boots }
    }

    /// Load the latest 800 matching entries in the background.
    fn load(&mut self) {
        self.err = None;
        let q = self.query(800);
        self.loader.start(move || systemd::journal(&q));
    }

    /// Stop following: kill the child and reap it. Its output then ends, and so does the reader
    /// thread.
    fn stop_follow(&mut self) {
        if let Some((mut child, _)) = self.follow.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Start `journalctl -f` with the current filters, its JSON lines parsed on a thread of their
    /// own and handed over through a channel. The environment matches what run() sets: no colors,
    /// no pager, one locale.
    fn start_follow(&mut self) {
        let argv = systemd::journal_argv(&self.query(0), true);
        let spawned = Command::new(&argv[0]).args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).env("SYSTEMD_COLORS", "0").env("LC_ALL", "C.UTF-8").env("SYSTEMD_PAGER", "").spawn();
        match spawned {
            Ok(mut child) => {
                let Some(out) = child.stdout.take() else { return };
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    for line in BufReader::new(out).lines().map_while(Result::ok) {
                        // a failed send means the panel stopped listening: end the thread
                        if let Some(e) = systemd::parse_entry(&line)
                            && tx.send(e).is_err()
                        {
                            break;
                        }
                    }
                });
                self.follow = Some((child, rx));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.err = Some("journalctl: command not found (no systemd journal here)".into()),
            Err(e) => self.err = Some(format!("journalctl: {e}")),
        }
    }

    /// Refill the table; stay at the newest entry when it was selected or while following.
    fn rebuild(&mut self) {
        let at_end = self.table.state.selected().is_none_or(|s| s + 1 >= self.table.len());
        let rows = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let (pl, pc) = prio_label(e.priority);
                let src = if e.ident.is_empty() { e.unit.clone() } else { e.ident.clone() };
                TRow::new(i.to_string(), vec![e.time.get(5..).unwrap_or(&e.time).trim_end_matches('Z').to_string(), pl.to_string(), crate::util::ellipsize(&src, 22), e.message.clone()])
                    .color(1, pc)
                    .color(3, if e.priority <= 3 { RED } else if e.priority == 4 { YELLOW } else { FG })
                    .color(0, DIM)
                    .search(e.unit.clone())
            })
            .collect();
        self.table.set_rows(rows);
        if at_end || self.follow.is_some() {
            self.table.select_last();
        }
    }
}

impl View for Logs {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Logs"
    }

    /// Load the journal with the current filters.
    fn activate(&mut self, _sh: &Shared) {
        self.load();
    }

    /// Take in a finished load, and any entries the follower sent since the last frame.
    fn poll(&mut self, _sh: &Shared) {
        if let Some(r) = self.loader.poll() {
            match r {
                Ok(v) => {
                    self.entries = v;
                    self.table.state.select(None);
                    self.rebuild();
                }
                Err(e) => self.err = Some(e),
            }
        }
        let mut got = false;
        if let Some((_, rx)) = &self.follow {
            while let Ok(e) = rx.try_recv() {
                self.entries.push(e);
                got = true;
            }
        }
        if got {
            if self.entries.len() > MAX {
                let cut = self.entries.len() - MAX;
                self.entries.drain(..cut);
            }
            self.rebuild();
        }
    }

    /// The filter bar and the journal table, or why the journal can't be read.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let [bar, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(area);
        let mut spans = vec![
            Span::styled(" priority ", fg(MUTED)),
            Span::styled(PRIOS[self.prio].1, bold(ACCENT)),
            Span::styled("   unit ", fg(MUTED)),
            Span::styled(self.unit.clone().unwrap_or_else(|| "any".into()), bold(ACCENT)),
            Span::styled("   source ", fg(MUTED)),
            Span::styled(if self.kernel { "kernel only" } else { "everything" }, bold(ACCENT)),
            Span::styled("   range ", fg(MUTED)),
            Span::styled(if self.all_boots { "all boots" } else { "this boot" }, bold(ACCENT)),
        ];
        if self.follow.is_some() {
            spans.push(Span::styled(format!("   {} following", spinner()), bold(GREEN)));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), bar);
        if let Some(e) = &self.err {
            placeholder(f, body, "Journal", e, RED);
            return;
        }
        let title = if self.loader.busy() { format!("Journal {}", spinner()) } else { "Journal".into() };
        self.table.render(f, body, &title, &["TIME", "PRIO", "SOURCE", "MESSAGE"], &[Constraint::Length(15), Constraint::Length(6), Constraint::Length(22), Constraint::Min(20)], true);
    }

    /// f follows, p cycles the priority, K kernel only, b all boots, u one unit, Enter the full
    /// entry.
    fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        match k.code {
            KeyCode::Char('f') => {
                if self.follow.is_some() {
                    self.stop_follow();
                    Act::info("stopped following")
                } else {
                    self.start_follow();
                    self.table.select_last();
                    Act::info("following new journal entries (f stops)")
                }
            }
            KeyCode::Char('p') => {
                self.prio = (self.prio + 1) % PRIOS.len();
                self.reload_all();
                Act::None
            }
            KeyCode::Char('K') => {
                self.kernel = !self.kernel;
                self.reload_all();
                Act::None
            }
            KeyCode::Char('b') => {
                self.all_boots = !self.all_boots;
                self.reload_all();
                Act::None
            }
            KeyCode::Char('u') => Act::Input { prompt: "Show one unit (e.g. ssh.service); empty for all".into(), initial: self.unit.clone().unwrap_or_default(), tag: "unit" },
            KeyCode::Enter => {
                let Some(i) = self.table.selected().and_then(|r| r.key.parse::<usize>().ok()) else { return Act::None };
                let Some(e) = self.entries.get(i) else { return Act::None };
                let (pl, pc) = prio_label(e.priority);
                let mut lines = vec![kv("Time", e.time.clone(), FG), kv("Priority", pl, pc), kv("Identifier", e.ident.clone(), FG), kv("PID", e.pid.clone(), FG), kv("Unit", e.unit.clone(), FG), Line::from("")];
                lines.extend(e.message.lines().map(|l| Line::from(Span::styled(l.to_string(), fg(FG)))));
                Act::Detail("Journal entry".into(), lines)
            }
            _ => Act::None,
        }
    }

    /// Set the unit filter; a bare name means NAME.service.
    fn input(&mut self, tag: &str, value: String, _sh: &Shared) -> Act {
        if tag == "unit" {
            if !value.is_empty() && !systemd::valid_unit(&value) && !systemd::valid_unit(&format!("{value}.service")) {
                return Act::warn(format!("\"{value}\" isn't a unit name"));
            }
            self.unit = (!value.is_empty()).then(|| if value.contains('.') { value } else { format!("{value}.service") });
            self.reload_all();
        }
        Act::None
    }

    /// Another section sent the person here: filter on its unit.
    fn goto(&mut self, arg: Option<String>, _sh: &Shared) {
        self.unit = arg;
        self.reload_all();
    }

    /// The keys of this section.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("Enter", "full entry"), ("f", "follow"), ("p", "priority"), ("u", "unit"), ("K", "kernel"), ("b", "boots")]
    }

    /// The journal table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }
}

impl Logs {
    /// Reload with new filters, restarting the follower with them if it was running.
    fn reload_all(&mut self) {
        let following = self.follow.is_some();
        self.stop_follow();
        self.load();
        if following {
            self.start_follow();
        }
    }
}
