//! Theme and the small widgets every view shares: a filterable, sortable table that keeps
//! its selection across refreshes, a scrollable text pane, and drawing helpers.
//!
//! Every pane is drawn with an explicit background and foreground ([`BG`], [`FG`]), so the
//! panel looks the same whatever colours the terminal itself uses.

use ratatui::Frame;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table, TableState, Wrap};

// The palette, as 24-bit colours (best in a terminal with truecolor support):
// Tokyo Night
/// Normal text.
pub const FG: Color = Color::Rgb(0xc0, 0xca, 0xf5);
/// The least important text: context lines, "n/a", empty states.
pub const DIM: Color = Color::Rgb(0x56, 0x5f, 0x89);
/// Labels, table headers and unfocused titles.
pub const MUTED: Color = Color::Rgb(0x73, 0x7a, 0xa2);
/// Focus: the focused pane's border and title, the scrollbar thumb.
pub const ACCENT: Color = Color::Rgb(0x7a, 0xa2, 0xf7);
/// Section headings.
pub const PURPLE: Color = Color::Rgb(0xbb, 0x9a, 0xf7);
/// Commands and informational values.
pub const CYAN: Color = Color::Rgb(0x7d, 0xcf, 0xff);
/// Good: passing checks, added lines, low usage.
pub const GREEN: Color = Color::Rgb(0x9e, 0xce, 0x6a);
/// Bad: failures, removed lines, usage of 90% or more.
pub const RED: Color = Color::Rgb(0xf7, 0x76, 0x8e);
/// Caution: warnings, usage of 75% or more.
pub const YELLOW: Color = Color::Rgb(0xe0, 0xaf, 0x68);
/// The background behind everything.
pub const BG: Color = Color::Rgb(0x1a, 0x1b, 0x26);
/// Bars: the header and footer lines, and the unfilled part of a gauge.
pub const PANEL: Color = Color::Rgb(0x24, 0x28, 0x3b);
/// The selected table row.
pub const SEL: Color = Color::Rgb(0x2e, 0x3c, 0x64);
/// Unfocused borders and the scrollbar track.
pub const BORDER: Color = Color::Rgb(0x3b, 0x42, 0x61);

/// A style with only a foreground colour.
pub fn fg(c: Color) -> Style {
    Style::new().fg(c)
}

/// A bold style in colour `c`.
pub fn bold(c: Color) -> Style {
    Style::new().fg(c).add_modifier(Modifier::BOLD)
}

/// The rounded, bordered pane every view draws in. The focused pane has the accent colour on
/// its border and title, so it is clear which pane the keys go to.
pub fn block(title: &str, focused: bool) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(fg(if focused { ACCENT } else { BORDER }))
        .title(Span::styled(format!(" {title} "), bold(if focused { ACCENT } else { MUTED })))
        .style(Style::new().bg(BG).fg(FG))
}

/// A "key   value" line with the key padded to 14 columns, for detail panes.
pub fn kv(k: &str, v: impl Into<String>, vc: Color) -> Line<'static> {
    kvw(k, v, 14, vc)
}

/// Key padded to `w` columns, always followed by at least one space.
pub fn kvw(k: &str, v: impl Into<String>, w: usize, vc: Color) -> Line<'static> {
    let pad = w.saturating_sub(1);
    Line::from(vec![Span::styled(format!("{k:<pad$} "), fg(MUTED)), Span::styled(v.into(), fg(vc))])
}

/// A section heading inside a text pane.
pub fn heading(t: &str) -> Line<'static> {
    Line::from(Span::styled(t.to_string(), bold(PURPLE)))
}

/// The colour for a usage percentage: red from 90%, yellow from 75%, green below.
pub fn pct_color(p: f64) -> Color {
    if p >= 90.0 {
        RED
    } else if p >= 75.0 {
        YELLOW
    } else {
        GREEN
    }
}

/// A text bar such as `██████░░░░` for table cells.
pub fn bar(ratio: f64, width: usize) -> String {
    let r = ratio.clamp(0.0, 1.0);
    let full = (r * width as f64).round() as usize;
    format!("{}{}", "█".repeat(full), "░".repeat(width.saturating_sub(full)))
}

/// A braille spinner frame that advances every 100 ms of wall-clock time, so every caller
/// shows the same frame without keeping any state.
pub fn spinner() -> &'static str {
    const F: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    F[(ms / 100 % 10) as usize]
}

/// A pane that only shows a message (loading, an error, nothing found).
pub fn placeholder(f: &mut Frame, area: Rect, title: &str, msg: &str, color: Color) {
    let p = Paragraph::new(Line::from(Span::styled(msg.to_string(), fg(color)))).wrap(Wrap { trim: false }).block(block(title, true));
    f.render_widget(p, area);
}

// ------------------------------------------------------------------------------- table

/// One table row.
#[derive(Clone, Debug, Default)]
pub struct TRow {
    /// A stable identity (a unit name, a PID, a path) that the selection follows across refreshes
    /// and filtering; it isn't shown.
    pub key: String,
    /// The text of each column.
    pub cells: Vec<String>,
    /// A colour per cell, by column; a missing entry or None means the default.
    pub colors: Vec<Option<Color>>,
    /// A style for the whole row, under the per-cell colours.
    pub style: Style,
    /// Extra text searched by the filter but not shown.
    pub search: String,
}

impl TRow {
    /// A row with a key and its cells, in the default colours.
    pub fn new(key: impl Into<String>, cells: Vec<String>) -> TRow {
        TRow { key: key.into(), cells, ..Default::default() }
    }

    /// Colour one cell (builder style); the colour list grows as needed.
    pub fn color(mut self, col: usize, c: Color) -> TRow {
        if self.colors.len() <= col {
            self.colors.resize(col + 1, None);
        }
        self.colors[col] = Some(c);
        self
    }

    /// Set text that the filter matches but the table doesn't show (builder style).
    pub fn search(mut self, s: impl Into<String>) -> TRow {
        self.search = s.into();
        self
    }
}

/// A table with a live text filter and a selection that follows a row's key, so a refresh
/// every few seconds doesn't make the cursor jump to another row.
#[derive(Default)]
pub struct TableView {
    /// All rows, whether they pass the filter or not.
    pub rows: Vec<TRow>,
    /// The filter text. A row is shown when any cell, or its hidden search text, contains it,
    /// ignoring case.
    pub filter: String,
    /// ratatui's table state: the selected position among the visible rows, and the scroll offset.
    pub state: TableState,
    /// Indexes into `rows` of the rows that pass the filter, in order.
    visible: Vec<usize>,
    /// How many rows fitted on screen at the last render, for PgUp and PgDn.
    pub height: usize,
}

impl TableView {
    /// Replace the rows, keeping the selection on the same key when it still exists.
    pub fn set_rows(&mut self, rows: Vec<TRow>) {
        let key = self.selected().map(|r| r.key.clone());
        self.rows = rows;
        self.refilter();
        let idx = key.and_then(|k| self.visible.iter().position(|&i| self.rows[i].key == k));
        // Nothing visible: no selection. The same key is visible: select it again. Its row is gone:
        // keep the position, or move to the last row if the list got shorter.
        self.state.select(match (idx, self.visible.is_empty()) {
            (_, true) => None,
            (Some(i), _) => Some(i),
            (None, _) => Some(self.state.selected().unwrap_or(0).min(self.visible.len() - 1)),
        });
    }

    /// Recompute the visible rows from the filter, keeping the selection in range.
    pub fn refilter(&mut self) {
        let f = self.filter.to_lowercase();
        self.visible = (0..self.rows.len())
            .filter(|&i| f.is_empty() || self.rows[i].cells.iter().chain(std::iter::once(&self.rows[i].search)).any(|c| c.to_lowercase().contains(&f)))
            .collect();
        if self.visible.is_empty() {
            self.state.select(None);
        } else if self.state.selected().is_none_or(|s| s >= self.visible.len()) {
            self.state.select(Some(0));
        }
    }

    /// Change the filter text, keeping the selected row selected if it still passes.
    pub fn set_filter(&mut self, f: String) {
        let key = self.selected().map(|r| r.key.clone());
        self.filter = f;
        self.refilter();
        if let Some(k) = key {
            self.select_key(&k);
        }
    }

    /// The selected row, if any row is visible.
    pub fn selected(&self) -> Option<&TRow> {
        self.state.selected().and_then(|s| self.visible.get(s)).map(|&i| &self.rows[i])
    }

    /// How many rows pass the filter.
    pub fn len(&self) -> usize {
        self.visible.len()
    }

    /// Select the last visible row.
    pub fn select_last(&mut self) {
        if !self.visible.is_empty() {
            self.state.select(Some(self.visible.len() - 1));
        }
    }

    /// Select the row with this key if it is visible; otherwise leave the selection alone.
    pub fn select_key(&mut self, key: &str) {
        if let Some(p) = self.visible.iter().position(|&i| self.rows[i].key == key) {
            self.state.select(Some(p));
        }
    }

    /// Move the selection by `d` rows, stopping at either end.
    pub fn move_by(&mut self, d: isize) {
        if self.visible.is_empty() {
            return;
        }
        let cur = self.state.selected().unwrap_or(0) as isize;
        let n = self.visible.len() as isize;
        self.state.select(Some((cur + d).clamp(0, n - 1) as usize));
    }

    /// Up/Down/j/k/PgUp/PgDn/Home/End. Returns true if the key was used.
    pub fn nav(&mut self, code: KeyCode) -> bool {
        let page = self.height.max(1) as isize;
        match code {
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::PageDown => self.move_by(page),
            KeyCode::PageUp => self.move_by(-page),
            KeyCode::Home | KeyCode::Char('g') => self.state.select((!self.visible.is_empty()).then_some(0)),
            KeyCode::End | KeyCode::Char('G') => self.select_last(),
            _ => return false,
        }
        true
    }

    /// Draw the table, with the row count (or the filter and "shown/total") in the title and a
    /// scrollbar when the rows don't fit.
    pub fn render(&mut self, f: &mut Frame, area: Rect, title: &str, header: &[&str], widths: &[Constraint], focused: bool) {
        let mut t = title.to_string();
        if !self.filter.is_empty() {
            t.push_str(&format!(" · filter \"{}\" {}/{}", self.filter, self.visible.len(), self.rows.len()));
        } else {
            t.push_str(&format!(" · {}", self.rows.len()));
        }
        // The area minus its two borders and the header row.
        self.height = area.height.saturating_sub(3) as usize;
        let rows: Vec<Row> = self
            .visible
            .iter()
            .map(|&i| {
                let r = &self.rows[i];
                Row::new(r.cells.iter().enumerate().map(|(c, text)| {
                    let cell = Cell::from(text.clone());
                    match r.colors.get(c).copied().flatten() {
                        Some(col) => cell.style(fg(col)),
                        None => cell,
                    }
                }))
                .style(r.style)
            })
            .collect();
        let table = Table::new(rows, widths.to_vec())
            .header(Row::new(header.iter().map(|h| Cell::from(h.to_string()))).style(bold(MUTED)))
            .block(block(&t, focused))
            .column_spacing(1)
            .row_highlight_style(Style::new().bg(SEL).add_modifier(Modifier::BOLD))
            .highlight_symbol("▌");
        f.render_stateful_widget(table, area, &mut self.state);
        // The scrollbar goes on the right border, between the top and bottom corners.
        if self.visible.len() > self.height && area.height > 3 {
            let mut sb = ScrollbarState::new(self.visible.len()).position(self.state.selected().unwrap_or(0));
            f.render_stateful_widget(
                Scrollbar::new(ScrollbarOrientation::VerticalRight).thumb_style(fg(ACCENT)).track_style(fg(BORDER)),
                area.inner(ratatui::layout::Margin { vertical: 1, horizontal: 0 }),
                &mut sb,
            );
        }
    }
}

// ------------------------------------------------------------------------------- text pane

/// A scrollable pane of styled lines (details, logs, previews), wrapped to the pane's width.
#[derive(Default)]
pub struct TextPane {
    /// The content.
    pub lines: Vec<Line<'static>>,
    /// How many lines are scrolled past. ratatui applies this offset after wrapping, while the
    /// limits below count unwrapped lines, so a pane whose lines wrap can stop short of its end.
    pub scroll: u16,
    /// The pane's inner height at the last render, for PgUp and PgDn.
    pub height: u16,
}

impl TextPane {
    /// Replace the content, keeping the scroll position when it is still in range.
    pub fn set(&mut self, lines: Vec<Line<'static>>) {
        self.lines = lines;
        let max = self.lines.len().saturating_sub(1) as u16;
        self.scroll = self.scroll.min(max);
    }

    /// Up/Down/j/k/PgUp/PgDn/Home/End. Returns true if the key was used.
    pub fn nav(&mut self, code: KeyCode) -> bool {
        let page = self.height.max(1);
        let max = self.lines.len().saturating_sub(1) as u16;
        match code {
            KeyCode::Down | KeyCode::Char('j') => self.scroll = (self.scroll + 1).min(max),
            KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::PageDown => self.scroll = (self.scroll + page).min(max),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(page),
            KeyCode::Home | KeyCode::Char('g') => self.scroll = 0,
            KeyCode::End | KeyCode::Char('G') => self.scroll = max.saturating_sub(page.saturating_sub(1)),
            _ => return false,
        }
        true
    }

    /// Draw the pane at its scroll position.
    pub fn render(&mut self, f: &mut Frame, area: Rect, title: &str, focused: bool) {
        self.height = area.height.saturating_sub(2);
        let p = Paragraph::new(Text::from(self.lines.clone())).block(block(title, focused)).wrap(Wrap { trim: false }).scroll((self.scroll, 0));
        f.render_widget(p, area);
    }
}

/// Status of a check or result as a short colored label.
pub fn status_style(s: crate::security::Status) -> (String, Color) {
    use crate::security::Status::*;
    let c = match s {
        Pass => GREEN,
        Fail => RED,
        Warn => YELLOW,
        Error => PURPLE,
        Info => CYAN,
        Na => DIM,
    };
    (s.label().to_string(), c)
}
