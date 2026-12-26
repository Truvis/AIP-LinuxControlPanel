// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Logs > Journal: the journal itself, queried: by unit, program, priority, boot, time and
//! text, newest first, with every field of an entry on Enter. Presets answer the common
//! questions in one key: errors this boot, errors in the previous boot, the kernel's messages.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;

use crate::app::{Act, Field, Loader};
use crate::sys::logging;
use crate::sys::systemd::{self, Entry, JournalQuery};
use crate::ui::*;

/// The priorities offered, by name, most severe last that counts (journalctl -p 0..N).
const PRIOS: [&str; 6] = ["any", "err", "warning", "notice", "info", "debug"];
/// Which boot.
const BOOTS: [&str; 3] = ["this boot", "previous boot", "all boots"];

/// The Journal tab.
pub struct Journal {
    /// The query being shown.
    q: JournalQuery,
    /// The entries, newest first.
    entries: Vec<Entry>,
    /// Why the last query failed.
    error: Option<String>,
    /// Runs the query in the background.
    loader: Loader<Result<Vec<Entry>, String>>,
    /// The table.
    pub table: TableView,
}

impl Default for Journal {
    /// The newest 500 entries of this boot.
    fn default() -> Journal {
        Journal { q: JournalQuery { lines: 500, boot: true, ..Default::default() }, entries: Vec::new(), error: None, loader: Loader::default(), table: TableView::default() }
    }
}

/// A priority's color.
fn prio_color(p: u8) -> Color {
    match p {
        0..=3 => RED,
        4 => YELLOW,
        5 => CYAN,
        6 => FG,
        _ => DIM,
    }
}

impl Journal {
    /// Run the query, in the background.
    pub fn load(&mut self) {
        if self.loader.busy() {
            return;
        }
        let q = self.q.clone();
        self.loader.start(move || systemd::journal(&q));
    }

    /// Whether something is being read or tested.
    pub fn busy(&self) -> bool {
        self.loader.busy()
    }

    /// Take in the answer.
    pub fn poll(&mut self) {
        if let Some(r) = self.loader.poll() {
            match r {
                Ok(mut v) => {
                    v.reverse();
                    self.entries = v;
                    self.error = None;
                }
                Err(e) => {
                    self.entries.clear();
                    self.error = Some(e);
                }
            }
            self.rebuild();
        }
    }

    /// Refill the table.
    fn rebuild(&mut self) {
        let mut rows: Vec<TRow> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let who = if e.unit.is_empty() || e.unit.trim_end_matches(".service") == e.ident { e.ident.clone() } else { format!("{} ({})", e.ident, e.unit) };
                TRow::new(i.to_string(), vec![e.time.get(5..19).unwrap_or(&e.time).replace('T', " "), logging::priority_name(e.priority).to_string(), who, e.message.clone()]).color(1, prio_color(e.priority)).color(3, prio_color(e.priority))
            })
            .collect();
        if let Some(e) = &self.error {
            rows = vec![TRow::new("err", vec![String::new(), String::new(), "journalctl".into(), e.clone()]).color(3, YELLOW)];
        } else if rows.is_empty() && !self.loader.busy() {
            rows = vec![TRow::new("none", vec![String::new(), String::new(), String::new(), "no entries match (f changes the filters)".into()]).color(3, DIM)];
        }
        self.table.set_rows(rows);
    }

    /// The query in words, for the title.
    fn describe(&self) -> String {
        let q = &self.q;
        let mut v = Vec::new();
        v.push(match (q.boot_back, q.boot) {
            (Some(1), _) => "previous boot".to_string(),
            (Some(n), _) => format!("{n} boots ago"),
            (None, true) => "this boot".to_string(),
            (None, false) => "all boots".to_string(),
        });
        if let Some(p) = q.priority {
            v.push(format!("{} or worse", logging::priority_name(p)));
        }
        if q.kernel {
            v.push("kernel".into());
        }
        for (what, x) in [("unit", &q.unit), ("program", &q.ident), ("since", &q.since), ("until", &q.until), ("text", &q.grep)] {
            if let Some(x) = x {
                v.push(format!("{what} {x}"));
            }
        }
        v.join(", ")
    }

    /// The table.
    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let busy = if self.loader.busy() { format!(" {}", spinner()) } else { String::new() };
        let title = format!("Journal: {}, newest first (Enter: every field · f: filters){busy}", self.describe());
        self.table.render(f, area, &title, &["TIME (UTC)", "PRIORITY", "FROM", "MESSAGE"], &[Constraint::Length(15), Constraint::Length(8), Constraint::Length(26), Constraint::Min(30)], true);
    }

    /// The presets: (label, key, whether it is the query shown).
    pub fn chips(&self) -> Vec<Chip> {
        let q = &self.q;
        let plain = q.unit.is_none() && q.ident.is_none() && q.grep.is_none() && q.since.is_none() && q.until.is_none();
        vec![
            Chip::new("Errors, this boot", KeyCode::Char('e'), plain && q.boot && q.boot_back.is_none() && q.priority == Some(3) && !q.kernel),
            Chip::new("Errors, previous boot", KeyCode::Char('p'), plain && q.boot_back == Some(1) && q.priority == Some(3)),
            Chip::new("Kernel", KeyCode::Char('K'), q.kernel),
            Chip::new("Everything", KeyCode::Char('a'), plain && q.boot && q.boot_back.is_none() && q.priority.is_none() && !q.kernel),
        ]
    }

    /// Set the query and run it.
    fn set(&mut self, q: JournalQuery) -> Act {
        self.q = q;
        self.load();
        // the table may look the same (nothing matches either way): say what is being read
        Act::work(format!("journal: reading {}", self.describe()))
    }

    /// Enter: every field of the entry; f: the filters; e, p, K, a: the presets; r: again.
    pub fn key(&mut self, k: KeyEvent) -> Act {
        let base = JournalQuery { lines: self.q.lines, ..Default::default() };
        // the presets before the table's keys (k would move up a row)
        match k.code {
            KeyCode::Char('e') => return self.set(JournalQuery { boot: true, priority: Some(3), ..base }),
            KeyCode::Char('p') => return self.set(JournalQuery { boot_back: Some(1), priority: Some(3), ..base }),
            KeyCode::Char('K') => return self.set(JournalQuery { boot: true, kernel: true, ..base }),
            KeyCode::Char('a') => return self.set(JournalQuery { boot: true, ..base }),
            _ => {}
        }
        if self.table.nav(k.code) {
            return Act::None;
        }
        match k.code {
            KeyCode::Enter => {
                let Some(e) = self.table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| self.entries.get(i)) else { return Act::None };
                if e.cursor.is_empty() {
                    return Act::warn("this journalctl gives no cursor for the entry");
                }
                let e = e.clone();
                Act::read("Reading the entry", move || {
                    let fields = systemd::entry_fields(&e.cursor)?;
                    let w = fields.iter().map(|(k, _)| k.len()).max().unwrap_or(10).min(28) + 2;
                    let lines = fields.into_iter().map(|(k, v)| kvw(&k, v, w, if k == "MESSAGE" { prio_color(e.priority) } else { FG })).collect();
                    Ok((format!("{} {}", e.time, e.ident), lines))
                })
            }
            KeyCode::Char('r') => {
                self.load();
                Act::work(format!("journal: reading {} again", self.describe()))
            }
            KeyCode::Char('f') => {
                let q = &self.q;
                let boot = match (q.boot_back, q.boot) {
                    (Some(_), _) => "previous boot",
                    (None, true) => "this boot",
                    _ => "all boots",
                };
                let prio = q.priority.map_or("any", logging::priority_name);
                let s = |x: &Option<String>| x.clone().unwrap_or_default();
                Act::Form {
                    title: " Journal filters ".into(),
                    tag: "journal",
                    fields: vec![
                        Field::choice("Boot", boot, &BOOTS, "journalctl --list-boots lists them"),
                        Field::choice("Priority", if PRIOS.contains(&prio) { prio } else { "any" }, &PRIOS, "this priority and anything more severe"),
                        Field::new("Unit", s(&q.unit), "a unit, such as nginx.service or ssh (a glob works: sshd*)"),
                        Field::new("Program", s(&q.ident), "the name a program logs under (SYSLOG_IDENTIFIER), such as sudo or kernel"),
                        Field::new("Since", s(&q.since), "such as \"1 hour ago\", today, yesterday, 2026-12-08 09:00"),
                        Field::new("Until", s(&q.until), "the same forms"),
                        Field::new("Text", s(&q.grep), "a pattern the message must match (lower case: any case)"),
                        Field::check("Kernel only", q.kernel, "the kernel's own messages (dmesg)"),
                        Field::new("Entries", q.lines.to_string(), "how many of the newest to show"),
                    ],
                }
            }
            _ => Act::None,
        }
    }

    /// The filters form's values.
    pub fn form(&mut self, v: &[String]) -> Result<Act, String> {
        let get = |i: usize| v.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
        let opt = |i: usize| Some(get(i)).filter(|s| !s.is_empty());
        let lines: usize = get(8).parse().map_err(|_| "Entries: a number")?;
        if lines == 0 || lines > 100_000 {
            return Err("Entries: 1 to 100000".into());
        }
        for (what, x) in [("Unit", opt(2)), ("Program", opt(3))] {
            if x.as_deref().is_some_and(|x| x.starts_with('-') || x.contains(char::is_whitespace)) {
                return Err(format!("{what}: one name, without spaces"));
            }
        }
        let prio = PRIOS.iter().position(|p| *p == get(1)).filter(|i| *i > 0).map(|i| [3u8, 4, 5, 6, 7][i - 1]);
        let q = JournalQuery {
            lines,
            priority: prio,
            unit: opt(2),
            ident: opt(3),
            since: opt(4),
            until: opt(5),
            grep: opt(6),
            kernel: get(7) == "yes",
            boot: get(0) == "this boot",
            boot_back: (get(0) == "previous boot").then_some(1),
        };
        Ok(self.set(q))
    }

    /// The keys.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("Enter", "every field"), ("f", "filters"), ("e", "errors this boot"), ("p", "errors previous boot"), ("K", "kernel"), ("a", "everything"), ("r", "read again")]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The form turns into journalctl's arguments.
    #[test]
    fn form_to_arguments() {
        let mut j = Journal::default();
        let v: Vec<String> = ["previous boot", "warning", "nginx.service", "", "1 hour ago", "", "timed out", "no", "200"].iter().map(|s| s.to_string()).collect();
        // the loader would run journalctl: check the query, not the run
        let _ = j.form(&v);
        let a = systemd::journal_argv(&j.q, false);
        for want in ["--lines=200", "--priority=0..4", "--unit=nginx.service", "--boot=-1", "--since=1 hour ago", "--grep=timed out"] {
            assert!(a.iter().any(|x| x == want), "{want} missing from {a:?}");
        }
        assert!(!a.iter().any(|x| x == "--boot"));
        assert!(j.form(&["this boot", "any", "a b", "", "", "", "", "no", "10"].iter().map(|s| s.to_string()).collect::<Vec<_>>()).is_err());
        // a real journalctl JSON line, with its cursor
        let line = r#"{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1765200000000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","_PID":"812","MESSAGE":"error: kex_exchange_identification","_SYSTEMD_UNIT":"ssh.service"}"#;
        let e = systemd::parse_entry(line).unwrap();
        assert_eq!((e.cursor.as_str(), e.priority, e.ident.as_str()), ("s=abc;i=1", 3, "sshd"));
    }
}
