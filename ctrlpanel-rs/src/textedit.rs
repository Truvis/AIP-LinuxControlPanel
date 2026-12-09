// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The inline editor's text buffer: lines, a cursor, and the view's scroll position, with the
//! keys of a plain editor (arrows, Home/End, PgUp/PgDn, Ctrl-Home/End, typing, Enter with the
//! line's indentation, Backspace, Delete, Tab), a selection (Shift with the movement keys, a
//! mouse drag, Ctrl-A), and undo; copy, cut and paste go through the panel, which owns the
//! clipboard. The panel draws it in a popup; saving hands the text to the view that asked, which
//! previews the change like any other.

use ratatui::crossterm::event::{KeyCode, KeyModifiers};

/// Columns a tab advances to (the next multiple of this).
const TAB: usize = 4;

/// A text being edited.
#[derive(Clone, Debug)]
pub struct TextEdit {
    /// The lines, without their newlines.
    pub lines: Vec<String>,
    /// The cursor: line, and character within it.
    pub row: usize,
    /// The cursor's character within its line (a character index, not a visual column).
    pub col: usize,
    /// The first line and the first (visual) column shown.
    pub top: usize,
    /// The first visual column shown (tabs expanded).
    pub left: usize,
    /// The text area's size at the last draw.
    pub height: usize,
    /// The text area's width at the last draw, in columns.
    pub width: usize,
    /// The visual column Up and Down try to keep.
    want: usize,
    /// The text as it was, to tell whether it changed.
    original: String,
    /// The text ended with a newline (kept on save).
    trailing_nl: bool,
    /// Where a selection started (line, character); it runs to the cursor.
    pub anchor: Option<(usize, usize)>,
    /// Earlier states, for Ctrl-Z: the lines and the cursor.
    history: Vec<(Vec<String>, usize, usize)>,
    /// The last change was typing on this line: more typing joins the same undo step.
    typing: Option<usize>,
}

/// How many undo steps are kept.
const UNDO: usize = 200;

/// The visual column of character `col` in `line`, tabs expanded.
pub fn visual(line: &str, col: usize) -> usize {
    let mut v = 0;
    for c in line.chars().take(col) {
        v = if c == '\t' { (v / TAB + 1) * TAB } else { v + 1 };
    }
    v
}

/// The character index in `line` nearest visual column `vx` (not past it).
fn from_visual(line: &str, vx: usize) -> usize {
    let mut v = 0;
    for (i, c) in line.chars().enumerate() {
        let next = if c == '\t' { (v / TAB + 1) * TAB } else { v + 1 };
        if next > vx {
            return i;
        }
        v = next;
    }
    line.chars().count()
}

/// `line` with tabs expanded to spaces (for drawing).
pub fn expand(line: &str) -> String {
    let mut out = String::new();
    for c in line.chars() {
        if c == '\t' {
            let n = TAB - out.chars().count() % TAB;
            out.extend(std::iter::repeat_n(' ', n));
        } else if c.is_control() {
            // other control characters show as a visible mark, one column each
            out.push('·');
        } else {
            out.push(c);
        }
    }
    out
}

/// Byte offset of character `col` in `s`.
fn byte_at(s: &str, col: usize) -> usize {
    s.char_indices().nth(col).map_or(s.len(), |(i, _)| i)
}

impl TextEdit {
    /// An editor on `text`, the cursor at its start (a carriage return before a newline is
    /// dropped).
    pub fn new(text: &str) -> TextEdit {
        let trailing_nl = text.ends_with('\n');
        let body = text.strip_suffix('\n').unwrap_or(text);
        let lines: Vec<String> = if text.is_empty() { vec![String::new()] } else { body.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l).to_string()).collect() };
        let mut t = TextEdit { lines, row: 0, col: 0, top: 0, left: 0, height: 20, width: 80, want: 0, original: String::new(), trailing_nl: trailing_nl || text.is_empty(), anchor: None, history: Vec::new(), typing: None };
        // what it is as read: a new, empty file gets a newline, which is no change of its own
        t.original = t.text();
        t
    }

    /// The text now, with the trailing newline it had (a new file gets one).
    pub fn text(&self) -> String {
        let mut t = self.lines.join("\n");
        if self.trailing_nl {
            t.push('\n');
        }
        t
    }

    /// Whether the text differs from what it was.
    pub fn changed(&self) -> bool {
        self.text() != self.original
    }

    /// The length of line `row`, in characters.
    fn len(&self, row: usize) -> usize {
        self.lines[row].chars().count()
    }

    /// Keep the cursor in view (after a key, or when the area changed size).
    pub fn follow(&mut self) {
        let h = self.height.max(1);
        if self.row < self.top {
            self.top = self.row;
        } else if self.row >= self.top + h {
            self.top = self.row + 1 - h;
        }
        let vx = visual(&self.lines[self.row], self.col);
        let w = self.width.max(2);
        // one column is kept free right of the cursor, so it shows when it is at the end of a line
        if vx < self.left {
            self.left = vx;
        } else if vx >= self.left + w - 1 {
            self.left = vx + 2 - w;
        }
    }

    /// Move the cursor `by` lines (stopping at the first and last), to the visual column in
    /// `want`.
    fn up_down(&mut self, by: isize) {
        let r = (self.row as isize + by).clamp(0, self.lines.len() as isize - 1) as usize;
        self.row = r;
        self.col = from_visual(&self.lines[r], self.want);
    }

    /// Put the cursor at a place in the text area (a click): `x`, `y` from its top left.
    pub fn click(&mut self, x: usize, y: usize) {
        self.row = (self.top + y).min(self.lines.len() - 1);
        self.col = from_visual(&self.lines[self.row], self.left + x);
        self.want = visual(&self.lines[self.row], self.col);
    }

    /// Scroll the view by three lines (the mouse wheel), the cursor staying in view.
    pub fn scroll(&mut self, down: bool) {
        let max = self.lines.len().saturating_sub(1);
        self.top = if down { (self.top + 3).min(max) } else { self.top.saturating_sub(3) };
        let h = self.height.max(1);
        if self.row < self.top {
            self.row = self.top;
        } else if self.row >= self.top + h {
            self.row = self.top + h - 1;
        }
        self.row = self.row.min(max);
        self.col = from_visual(&self.lines[self.row], self.want);
    }

    /// The selection, start before end; None when nothing is selected.
    pub fn selection(&self) -> Option<((usize, usize), (usize, usize))> {
        let a = self.anchor?;
        let b = (self.row, self.col);
        if a == b {
            return None;
        }
        Some(if a < b { (a, b) } else { (b, a) })
    }

    /// The selected text, or the cursor's whole line (with its newline) when nothing is selected,
    /// as editors copy.
    pub fn copy_text(&self) -> String {
        match self.selection() {
            Some(((r1, c1), (r2, c2))) => {
                if r1 == r2 {
                    return self.lines[r1].chars().skip(c1).take(c2 - c1).collect();
                }
                let mut s: String = self.lines[r1].chars().skip(c1).collect();
                for l in &self.lines[r1 + 1..r2] {
                    s.push('\n');
                    s.push_str(l);
                }
                s.push('\n');
                s.extend(self.lines[r2].chars().take(c2));
                s
            }
            None => format!("{}\n", self.lines[self.row]),
        }
    }

    /// Remember the text before a change, for undo.
    fn save(&mut self) {
        self.history.push((self.lines.clone(), self.row, self.col));
        if self.history.len() > UNDO {
            self.history.remove(0);
        }
    }

    /// Take out the selected text; true if there was a selection.
    fn delete_selection(&mut self) -> bool {
        let Some(((r1, c1), (r2, c2))) = self.selection() else {
            self.anchor = None;
            return false;
        };
        let head: String = self.lines[r1].chars().take(c1).collect();
        let tail: String = self.lines[r2].chars().skip(c2).collect();
        self.lines.splice(r1..=r2, [format!("{head}{tail}")]);
        (self.row, self.col) = (r1, c1);
        self.anchor = None;
        true
    }

    /// Cut: the selection (or the cursor's line) out, returned for the clipboard.
    pub fn cut(&mut self) -> String {
        let t = self.copy_text();
        self.save();
        self.typing = None;
        if !self.delete_selection() {
            // no selection: the whole line goes, as editors cut
            if self.lines.len() > 1 {
                self.lines.remove(self.row);
                self.row = self.row.min(self.lines.len() - 1);
            } else {
                self.lines[0].clear();
            }
            self.col = 0;
        }
        self.want = visual(&self.lines[self.row], self.col);
        self.follow();
        t
    }

    /// Paste `text` at the cursor, over the selection; one undo step.
    pub fn paste(&mut self, text: &str) {
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        if text.is_empty() {
            return;
        }
        self.save();
        self.typing = None;
        self.delete_selection();
        let line = &self.lines[self.row];
        let at = byte_at(line, self.col);
        let (head, tail) = (line[..at].to_string(), line[at..].to_string());
        let mut parts: Vec<String> = text.split('\n').map(str::to_string).collect();
        let last_len = parts.last().map_or(0, |l| l.chars().count());
        let n = parts.len();
        parts[0] = format!("{head}{}", parts[0]);
        if let Some(l) = parts.last_mut() {
            l.push_str(&tail);
        }
        self.lines.splice(self.row..=self.row, parts);
        self.row += n - 1;
        self.col = if n == 1 { head.chars().count() + last_len } else { last_len };
        self.want = visual(&self.lines[self.row], self.col);
        self.follow();
    }

    /// Select everything.
    pub fn select_all(&mut self) {
        self.anchor = Some((0, 0));
        self.row = self.lines.len() - 1;
        self.col = self.len(self.row);
        self.follow();
    }

    /// Back to before the last change; false when there is none.
    pub fn undo(&mut self) -> bool {
        let Some((lines, row, col)) = self.history.pop() else { return false };
        self.lines = lines;
        (self.row, self.col) = (row, col);
        self.anchor = None;
        self.typing = None;
        self.want = visual(&self.lines[self.row], self.col);
        self.follow();
        true
    }

    /// A mouse drag to `x`, `y` in the text area: the selection runs from where the button went
    /// down to here.
    pub fn drag(&mut self, x: usize, y: usize) {
        if self.anchor.is_none() {
            self.anchor = Some((self.row, self.col));
        }
        let a = self.anchor;
        self.click(x, y);
        self.anchor = a;
    }

    /// Handle an editing key; false when it isn't one (the caller's keys: Ctrl-S, Esc, F2).
    /// Shift with a movement key selects; typing, Enter, Tab, Backspace and Delete replace the
    /// selection.
    pub fn key(&mut self, code: KeyCode, mods: KeyModifiers) -> bool {
        let ctrl = mods.contains(KeyModifiers::CONTROL);
        let moving = matches!(code, KeyCode::Left | KeyCode::Right | KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown | KeyCode::Home | KeyCode::End);
        if moving {
            if mods.contains(KeyModifiers::SHIFT) {
                if self.anchor.is_none() {
                    self.anchor = Some((self.row, self.col));
                }
            } else {
                self.anchor = None;
            }
            self.typing = None;
        } else {
            let text_key = matches!(code, KeyCode::Enter | KeyCode::Backspace | KeyCode::Delete | KeyCode::Tab) || matches!(code, KeyCode::Char(c) if !ctrl && !mods.contains(KeyModifiers::ALT) && !c.is_control());
            if !text_key {
                return false;
            }
            // typing on one line is one undo step; anything else is a step of its own
            let typed = matches!(code, KeyCode::Char(_));
            if !(typed && self.typing == Some(self.row) && self.anchor.is_none()) {
                self.save();
            }
            self.typing = if typed { Some(self.row) } else { None };
            // a selection is replaced by what is typed, or simply removed
            if self.delete_selection() && matches!(code, KeyCode::Backspace | KeyCode::Delete) {
                self.want = visual(&self.lines[self.row], self.col);
                self.follow();
                return true;
            }
        }
        let mut keep_want = false;
        match code {
            KeyCode::Left => {
                if self.col > 0 {
                    self.col -= 1;
                } else if self.row > 0 {
                    self.row -= 1;
                    self.col = self.len(self.row);
                }
            }
            KeyCode::Right => {
                if self.col < self.len(self.row) {
                    self.col += 1;
                } else if self.row + 1 < self.lines.len() {
                    self.row += 1;
                    self.col = 0;
                }
            }
            KeyCode::Up => {
                self.up_down(-1);
                keep_want = true;
            }
            KeyCode::Down => {
                self.up_down(1);
                keep_want = true;
            }
            KeyCode::PageUp => {
                self.up_down(-(self.height.max(2) as isize - 1));
                keep_want = true;
            }
            KeyCode::PageDown => {
                self.up_down(self.height.max(2) as isize - 1);
                keep_want = true;
            }
            KeyCode::Home if ctrl => (self.row, self.col) = (0, 0),
            KeyCode::End if ctrl => {
                self.row = self.lines.len() - 1;
                self.col = self.len(self.row);
            }
            KeyCode::Home => {
                // first to the indentation's end, then to the line's start
                let indent = self.lines[self.row].chars().take_while(|c| c.is_whitespace()).count();
                self.col = if self.col == indent { 0 } else { indent };
            }
            KeyCode::End => self.col = self.len(self.row),
            KeyCode::Enter => {
                let line = &self.lines[self.row];
                let at = byte_at(line, self.col);
                let indent: String = line.chars().take_while(|c| *c == ' ' || *c == '\t').collect();
                let rest = format!("{indent}{}", &line[at..]);
                self.lines[self.row].truncate(at);
                self.lines.insert(self.row + 1, rest);
                self.row += 1;
                self.col = indent.chars().count();
            }
            KeyCode::Backspace => {
                if self.col > 0 {
                    let line = &mut self.lines[self.row];
                    let at = byte_at(line, self.col - 1);
                    line.remove(at);
                    self.col -= 1;
                } else if self.row > 0 {
                    let line = self.lines.remove(self.row);
                    self.row -= 1;
                    self.col = self.len(self.row);
                    self.lines[self.row].push_str(&line);
                }
            }
            KeyCode::Delete => {
                if self.col < self.len(self.row) {
                    let line = &mut self.lines[self.row];
                    let at = byte_at(line, self.col);
                    line.remove(at);
                } else if self.row + 1 < self.lines.len() {
                    let next = self.lines.remove(self.row + 1);
                    self.lines[self.row].push_str(&next);
                }
            }
            KeyCode::Tab => self.insert('\t'),
            // typing: printable characters (Ctrl and Alt combinations are not text)
            KeyCode::Char(c) if !ctrl && !mods.contains(KeyModifiers::ALT) && !c.is_control() => self.insert(c),
            _ => return false,
        }
        if !keep_want {
            self.want = visual(&self.lines[self.row], self.col);
        }
        self.follow();
        true
    }

    /// Insert `c` at the cursor and move past it (the key handler records the undo step).
    fn insert(&mut self, c: char) {
        let line = &mut self.lines[self.row];
        let at = byte_at(line, self.col);
        line.insert(at, c);
        self.col += 1;
    }

    /// Where the cursor is, in words, for the editor's footer.
    pub fn position(&self) -> String {
        format!("line {} of {}, column {}", self.row + 1, self.lines.len(), visual(&self.lines[self.row], self.col) + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(t: &mut TextEdit, ks: &[KeyCode]) {
        for k in ks {
            t.key(*k, KeyModifiers::NONE);
        }
    }

    fn typed(t: &mut TextEdit, s: &str) {
        for c in s.chars() {
            t.key(if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) }, KeyModifiers::NONE);
        }
    }

    #[test]
    fn edits_and_round_trips() {
        let mut t = TextEdit::new("a = 1\n  b = 2\n");
        assert_eq!(t.lines, ["a = 1", "  b = 2"]);
        assert!(!t.changed());
        // to the end of line 2, a new line keeps its indentation
        keys(&mut t, &[KeyCode::Down, KeyCode::End]);
        typed(&mut t, "\nc = 3");
        assert_eq!(t.text(), "a = 1\n  b = 2\n  c = 3\n");
        assert!(t.changed());
        // Backspace at a line's start joins it to the one before
        keys(&mut t, &[KeyCode::Home, KeyCode::Home, KeyCode::Backspace]);
        assert_eq!(t.lines, ["a = 1", "  b = 2  c = 3"]);
        // Delete at a line's end joins the next one; Ctrl-Home goes to the top
        t.key(KeyCode::Home, KeyModifiers::CONTROL);
        keys(&mut t, &[KeyCode::End, KeyCode::Delete]);
        assert_eq!(t.lines, ["a = 1  b = 2  c = 3"]);
        // back to the original: not changed
        let mut u = TextEdit::new("x\n");
        typed(&mut u, "y");
        keys(&mut u, &[KeyCode::Backspace]);
        assert!(!u.changed());
        // a file without a final newline keeps it that way; a new one gets one
        assert_eq!(TextEdit::new("no newline").text(), "no newline");
        assert_eq!(TextEdit::new("").text(), "\n");
        // CRLF lines are read as lines
        assert_eq!(TextEdit::new("a\r\nb\r\n").lines, ["a", "b"]);
    }

    /// Selecting with Shift, copy, cut, paste over a selection, and undo.
    #[test]
    fn selection_clipboard_and_undo() {
        let mut t = TextEdit::new("alpha beta\ngamma\n");
        // Shift-Right five times selects "alpha"
        for _ in 0..5 {
            t.key(KeyCode::Right, KeyModifiers::SHIFT);
        }
        assert_eq!(t.copy_text(), "alpha");
        // typing replaces it
        typed(&mut t, "A");
        assert_eq!(t.lines[0], "A beta");
        // nothing selected: copy and cut take the whole line
        assert_eq!(t.copy_text(), "A beta\n");
        // a selection across lines, cut
        t.key(KeyCode::End, KeyModifiers::NONE);
        t.key(KeyCode::Down, KeyModifiers::SHIFT);
        assert_eq!(t.cut(), "\ngamma");
        assert_eq!(t.lines, ["A beta"]);
        // paste back, multi-line, at the cursor
        t.paste("\ngamma\ndelta");
        assert_eq!(t.lines, ["A beta", "gamma", "delta"]);
        assert_eq!((t.row, t.col), (2, 5));
        // undo: the paste, the cut, then the typing in one step
        assert!(t.undo());
        assert_eq!(t.lines, ["A beta"]);
        assert!(t.undo());
        assert_eq!(t.lines, ["A beta", "gamma"]);
        assert!(t.undo());
        assert_eq!(t.lines, ["alpha beta", "gamma"]);
        assert!(!t.undo());
        // select all, Delete empties it
        t.select_all();
        t.key(KeyCode::Delete, KeyModifiers::NONE);
        assert_eq!(t.lines, [""]);
        // Windows line ends in a paste become lines
        t.paste("a\r\nb");
        assert_eq!(t.lines, ["a", "b"]);
    }

    #[test]
    fn tabs_unicode_and_cursor_columns() {
        let mut t = TextEdit::new("\tx = é\n");
        assert_eq!(expand(&t.lines[0]), "    x = é");
        keys(&mut t, &[KeyCode::End]);
        assert_eq!((t.col, visual(&t.lines[0], t.col)), (6, 9));
        // typing after a multi-byte character, and deleting it
        typed(&mut t, "ü");
        keys(&mut t, &[KeyCode::Left, KeyCode::Backspace]);
        assert_eq!(t.lines[0], "\tx = ü");
        // Up and Down keep the visual column where they can
        let mut u = TextEdit::new("abcdef\nab\nabcdef\n");
        keys(&mut u, &[KeyCode::End, KeyCode::Down]);
        assert_eq!(u.col, 2);
        keys(&mut u, &[KeyCode::Down]);
        assert_eq!(u.col, 6);
        // Ctrl and Alt letters are not typed
        assert!(!u.key(KeyCode::Char('s'), KeyModifiers::CONTROL));
        assert_eq!(u.lines[2], "abcdef");
        // clicks land on the nearest character, tabs counted as their width
        let mut c = TextEdit::new("\tab\nxyz\n");
        c.click(5, 0);
        assert_eq!((c.row, c.col), (0, 2));
        c.click(9, 5);
        assert_eq!((c.row, c.col), (1, 3));
    }

    #[test]
    fn view_follows_the_cursor() {
        let text: String = (0..100).map(|i| format!("line {i}\n")).collect();
        let mut t = TextEdit::new(&text);
        t.height = 10;
        t.width = 20;
        keys(&mut t, &[KeyCode::PageDown, KeyCode::PageDown]);
        assert_eq!(t.row, 18);
        assert!(t.top <= t.row && t.row < t.top + 10);
        t.key(KeyCode::End, KeyModifiers::CONTROL);
        assert_eq!((t.row, t.top), (99, 90));
        t.scroll(false);
        assert!(t.row < t.top + 10 && t.top == 87);
        // a long line scrolls sideways
        let mut w = TextEdit::new(&"x".repeat(50));
        w.width = 20;
        w.key(KeyCode::End, KeyModifiers::NONE);
        assert!(w.left > 0 && visual(&w.lines[0], w.col) < w.left + 20);
    }
}
