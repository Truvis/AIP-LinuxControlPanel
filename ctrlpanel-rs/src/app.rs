// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The TUI shell: header, section sidebar, status line and key hints; dialogs for previews,
//! input, details and help; and changes applied in a background thread so the screen stays
//! live during long package operations.
//!
//! Each pass of the event loop: leave if SIGTERM or SIGHUP arrived or the terminal went away; add the
//! apps discovery found; let every view pick up the results of its background work; advance
//! the dialogs that change on their own; tick once a second; draw; wait up to 80 ms for a key
//! or mouse event; then run a queued editor session. Views never block the loop: slow work runs
//! on threads ([`Loader`]) and is picked up in [`View::poll`].

use std::cell::RefCell;
use std::io::{self, stdout};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{self, DisableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind};
use ratatui::crossterm::execute;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Wrap};
use ratatui::{DefaultTerminal, Frame};

use crate::distro::Distro;
use crate::engine::{Engine, Keep, Pk, Plan, PreviewLine, Record, Step, Undo};
use crate::fsys::Root;
use crate::sys::links::Link;
use crate::ui::*;
use crate::util::{fmt_duration, run, sanitize};

// ------------------------------------------------------------------------------- shared state

/// Figures that one view finds out and another shows: the dashboard's summary panel reads
/// what Security, Packages and Services found.
#[derive(Default)]
pub struct Summary {
    /// The security score, once the audit has run.
    pub score: Option<u32>,
    /// How many audit checks fail.
    pub failing: usize,
    /// Pending updates as (all, security), once counted.
    pub updates: Option<(usize, usize)>,
    /// Failed systemd units, once listed.
    pub failed_units: Option<usize>,
}

/// What every view can read: the system, whether changes can be made, and the shared
/// figures. Views run on the UI thread only, so a `RefCell` is enough for the figures.
pub struct Shared {
    /// The running distribution.
    pub distro: Distro,
    /// Running as root; without it the panel is read-only.
    pub is_root: bool,
    /// `--dry-run`: previews work, nothing is applied.
    pub dry_run: bool,
    /// The figures views share.
    pub summary: RefCell<Summary>,
    /// A message for the status line when the panel opens (why a restart with sudo didn't
    /// happen).
    pub notice: Option<String>,
}

impl Shared {
    /// An engine for the real system that honours `--dry-run`.
    pub fn engine(&self) -> Engine {
        Engine::new(Root::default(), self.dry_run)
    }
}

/// How a status message is coloured.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Plain information.
    Info,
    /// Work that goes on in the section ("reading again"): it leaves the status line when that is done
    /// ([`View::busy`]).
    Work,
    /// Something finished well (green).
    Ok,
    /// Read this (yellow).
    Warn,
    /// Something failed (red).
    Err,
}

impl Level {
    /// The status line colour for this level.
    fn color(self) -> Color {
        match self {
            Level::Info | Level::Work => FG,
            Level::Ok => GREEN,
            Level::Warn => YELLOW,
            Level::Err => RED,
        }
    }
}

/// What a view asks the shell to do after a key press.
pub enum Act {
    /// Nothing to do.
    None,
    /// Show a message on the status line.
    Status(String, Level),
    /// Preview a plan, and apply it if the person confirms.
    Confirm(Plan),
    /// Work out a plan on a background thread (it reads many files or runs commands), showing
    /// that it is being prepared; then preview it as [`Act::Confirm`] does, or show the error.
    Prepare {
        /// What is being prepared, shown while it runs.
        title: String,
        /// Builds the plan, on the background thread.
        job: Box<dyn FnOnce() -> Result<Plan, String> + Send>,
    },
    /// Show what rolling a change back does, and do it if the person confirms.
    Rollback(Record),
    /// Show a titled, scrollable text pane.
    Detail(String, Vec<Line<'static>>),
    /// Open another section (by its place in the section list) at one of its tabs.
    Open(usize, usize),
    /// Open the process popup for a PID (views::procpop): the same window, and the same
    /// buttons, from every section that lists processes.
    Process(i32),
    /// One of the process popup's actions on a process (export, priority, a signal), from the
    /// popup or from a process row's key; the panel does it, whatever section asked.
    ProcAction(crate::views::procpop::ProcRef, KeyCode),
    /// Work that only writes the panel's own output (a report): run on a background thread with a
    /// progress dialog; what it returns goes to the status line. Esc stops it, and what it wrote goes
    /// (see [`crate::progress`]).
    Background {
        /// What is running, shown while it does.
        title: String,
        /// What it writes and where, under the title.
        note: String,
        /// The work: a message for the status line, or why it failed.
        job: Box<dyn FnOnce() -> Result<String, String> + Send>,
    },
    /// Read something that can be slow (a registry's answer over the network, a unit's entries in
    /// a big journal) on a background thread with a progress dialog, then show what it found as
    /// [`Act::Detail`] (or why not on the status line). [`Act::read`] makes one for this machine.
    Lookup {
        /// What is being read, shown while it is.
        title: String,
        /// Where from, and that nothing changes, under the title.
        note: &'static str,
        /// The work: the popup's title and lines, or why it failed.
        job: LookupJob,
    },
    /// Ask for one line of text; the answer goes to [`View::input`] with `tag`.
    Input {
        /// The box's title: what is being set or asked for, in a few words.
        title: &'static str,
        /// The question, shown before the answer.
        prompt: String,
        /// The answer to start from.
        initial: String,
        /// Tells the view which question the answer is for.
        tag: &'static str,
    },
    /// A form of labelled fields; the values go to [`View::form`] in order.
    Form {
        /// The form's title.
        title: String,
        /// Its fields, in order.
        fields: Vec<Field>,
        /// Tells the view which form the values come from.
        tag: &'static str,
    },
    /// Copy text to the clipboard (the panel's, and the terminal's through OSC 52): public
    /// keys and fingerprints, never a secret.
    Copy(String),
    /// Open one of the shell's own forms or a file (the Settings section's rows).
    Panel(Panel),
    /// Open a file in the user's editor; `initial` is the content for a new file (None: the
    /// file as it is). The result goes to [`View::edited`].
    Edit {
        /// The file's absolute path.
        path: String,
        /// The content for a new file; None opens the file as it is.
        initial: Option<String>,
    },
}

/// What the Settings section asks the shell to open: the forms the shell answers itself, and
/// files shown formatted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Panel {
    /// Change one of the panel's settings (by its row key in Settings): a toggle flips at once,
    /// a choice opens a small form with only that setting.
    Setting(&'static str),
    /// The Report form, with this report ("full" or a report::SECTIONS id) chosen.
    Report(String),
    /// Export a system profile.
    ProfileExport,
    /// Load a system profile.
    ProfileLoad,
    /// Show a file (Markdown formatted).
    File(String),
}

/// One line of a form: a label, the value being edited, and a hint shown for it.
#[derive(Clone)]
pub struct Field {
    /// Shown before the value, right-aligned with the other labels.
    pub label: String,
    /// The text being edited; it starts as the current value, if there is one.
    pub value: String,
    /// Shown under the form while this field has the focus.
    pub hint: String,
    /// The values it can take, drawn as options to click (← → or space step through them);
    /// empty for free text. yes and no alone draw as a checkbox.
    pub choices: Vec<String>,
    /// Shown only while field `.0` holds the value `.1`; hidden, it is submitted empty.
    pub show_if: Option<(usize, String)>,
    /// A password: drawn as dots, never copied with Ctrl-C.
    pub secret: bool,
    /// Takes several lines (a pasted private key): a paste keeps its line breaks, and the field
    /// draws as a count of what was pasted.
    pub multiline: bool,
}

/// The header's host name, kernel release and uptime, read at most once a second: the header
/// is drawn up to four times a second, and twice a frame to fit its width.
fn header_facts() -> (String, String, u64) {
    type Facts = (std::time::Instant, String, String, u64);
    static LAST: std::sync::Mutex<Option<Facts>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, h, k, u)) = last.as_ref()
        && at.elapsed() < Duration::from_secs(1)
    {
        return (h.clone(), k.clone(), *u);
    }
    let f = (crate::util::read_trim("/proc/sys/kernel/hostname"), crate::util::read_trim("/proc/sys/kernel/osrelease"), crate::sys::proc::uptime_secs());
    *last = Some((Instant::now(), f.0.clone(), f.1.clone(), f.2));
    f
}

/// A form hint as lines of at most `w` columns: its own line breaks kept, words wrapped, a
/// line that starts with spaces continued under its text. Such a line can have columns (a value, two
/// spaces or more, what it means): the first keeps its place, and the last is continued under itself.
fn wrap_hint(hint: &str, w: usize) -> Vec<String> {
    let w = w.max(10);
    let mut out = Vec::new();
    for para in hint.split('\n') {
        let indent = para.chars().take_while(|c| *c == ' ').count().min(w / 2);
        let (head, text) = match para.trim_end().rfind("  ") {
            Some(i) if indent > 0 && i >= indent && para[..i + 2].chars().count() <= w / 2 => para.split_at(i + 2),
            _ => ("", para),
        };
        let columns = !head.is_empty();
        let indent = if columns { head.chars().count() } else { indent };
        let mut cur = if columns { head.to_string() } else { " ".repeat(indent) };
        let mut empty = true;
        for word in text.split_whitespace() {
            let n = word.chars().count();
            if !empty && cur.chars().count() + 1 + n > w {
                out.push(std::mem::replace(&mut cur, " ".repeat(if columns { indent } else { indent + 2 })));
                empty = true;
            }
            if !empty {
                cur.push(' ');
            }
            cur.push_str(&crate::util::ellipsize(word, w.saturating_sub(indent + 2)));
            empty = false;
        }
        out.push(cur);
    }
    out
}

impl Field {
    /// A text field with its label, starting value and hint.
    pub fn new(label: &str, value: impl Into<String>, hint: &str) -> Field {
        Field { label: label.into(), value: value.into(), hint: hint.into(), choices: Vec::new(), show_if: None, secret: false, multiline: false }
    }

    /// A secret that is pasted rather than typed, line breaks and all (a private key): drawn as
    /// how many lines came in, never copied with Ctrl-C.
    pub fn pasted(label: &str, hint: &str) -> Field {
        Field { multiline: true, ..Field::secret(label, hint) }
    }

    /// A password field: what is typed shows as dots and stays out of the clipboard.
    pub fn secret(label: &str, hint: &str) -> Field {
        Field { secret: true, ..Field::new(label, "", hint) }
    }

    /// A field that takes one of `choices` (the value starts as given, or the first choice).
    /// Up to six draw as options to click; more draw as a drop-down list (see `is_dropdown`).
    /// None, or more than 64, make a text field whose hint lists them.
    pub fn choice(label: &str, value: &str, choices: &[&str], hint: &str) -> Field {
        if choices.is_empty() || choices.len() > 64 {
            return Field::new(label, value, &format!("{hint}: {}", choices.join(" ")));
        }
        // the value as it is stays chosen, also one off the list (a distribution's own level of a
        // setting, say): never a silent switch to the first choice, which Enter would then apply
        let mut all: Vec<String> = choices.iter().map(|c| c.to_string()).collect();
        if !value.is_empty() && !choices.contains(&value) {
            all.push(value.to_string());
        }
        let value = if value.is_empty() { choices.first().copied().unwrap_or("") } else { value };
        Field { choices: all, ..Field::new(label, value, hint) }
    }

    /// A yes or no field, drawn as a checkbox.
    pub fn check(label: &str, on: bool, hint: &str) -> Field {
        Field::choice(label, if on { "yes" } else { "no" }, &["yes", "no"], hint)
    }

    /// Show this field only while field `field` holds `value`.
    pub fn when(mut self, field: usize, value: &str) -> Field {
        self.show_if = Some((field, value.to_string()));
        self
    }

    /// A checkbox rather than a list of options.
    fn is_check(&self) -> bool {
        self.choices == ["yes", "no"]
    }

    /// Too many choices for a row of options: drawn as a box that opens a list (a click, space
    /// or Alt+Down), whose arrows, Enter and Esc work as in any drop-down.
    pub fn is_dropdown(&self) -> bool {
        self.choices.len() > 6
    }
}

/// A field for debugging output, its value left out when it is a secret (a password, a key).
impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = if self.secret { format!("<secret, {} bytes>", self.value.len()) } else { self.value.clone() };
        f.debug_struct("Field").field("label", &self.label).field("value", &value).field("choices", &self.choices).field("show_if", &self.show_if).finish()
    }
}

/// The most a multi-line field ([`Field::pasted`]) takes: a private key file is a few KiB.
const MULTILINE_MAX: usize = 64 << 10;

/// Whether a form's field `i` is shown, given the values of the fields it depends on.
fn shown(fields: &[Field], i: usize) -> bool {
    fields[i].show_if.as_ref().is_none_or(|(j, v)| fields.get(*j).is_some_and(|f| f.value == *v))
}

impl Act {
    /// An informational status message.
    pub fn info(s: impl Into<String>) -> Act {
        Act::Status(s.into(), Level::Info)
    }
    /// A status message about work the section has just begun (see [`Level::Work`]).
    pub fn work(s: impl Into<String>) -> Act {
        Act::Status(s.into(), Level::Work)
    }
    /// A warning status message.
    pub fn warn(s: impl Into<String>) -> Act {
        Act::Status(s.into(), Level::Warn)
    }
    /// Run commands or read files on a background thread, then show the popup they make: for a key
    /// whose answer can take seconds (journalctl on a big journal, one command per jail), which
    /// would hold up the screen.
    pub fn read(title: impl Into<String>, job: impl FnOnce() -> Result<(String, Vec<Line<'static>>), String> + Send + 'static) -> Act {
        Act::Lookup { title: title.into(), note: "reading the system; nothing changes", job: Box::new(job) }
    }
    /// Write a file into the folder `dir` on a background thread; the job's answer names it.
    pub fn write(title: impl Into<String>, dir: &str, job: impl FnOnce() -> Result<String, String> + Send + 'static) -> Act {
        Act::Background { title: title.into(), note: format!("writing a file into {dir}; Esc stops it and takes the file away"), job: Box::new(job) }
    }
    /// Preview a plan, or say why there is none (the builder's error).
    pub fn plan(r: Result<Plan, String>) -> Act {
        match r {
            Ok(p) => Act::Confirm(p),
            Err(e) => Act::warn(e),
        }
    }
}

thread_local! {
    /// How many changes to the system have finished. A [`Loader`] notes it when it starts: what it
    /// read before a change may already be wrong.
    static CHANGES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Runs a closure on a thread; poll() hands over the result once.
pub struct Loader<T> {
    /// The channel the result arrives on; None when idle or once the result was taken.
    rx: Option<Receiver<T>>,
    /// CHANGES when it started.
    since: u64,
}

impl<T> Default for Loader<T> {
    fn default() -> Self {
        Loader { rx: None, since: 0 }
    }
}

impl<T: Send + 'static> Loader<T> {
    /// Run `f` on a new thread. Starting again replaces the channel, so a result still on its
    /// way from an earlier start is dropped.
    pub fn start<F: FnOnce() -> T + Send + 'static>(&mut self, f: F) {
        let (tx, rx) = channel();
        thread::spawn(move || {
            let _ = tx.send(f());
        });
        self.rx = Some(rx);
        self.since = CHANGES.get();
    }

    /// Whether a result is still to come.
    pub fn busy(&self) -> bool {
        self.rx.is_some()
    }

    /// Whether a result is still to come that was asked for after the last change. The question
    /// before loading again: one from before it (an audit still running when a fix was applied)
    /// would show the old state as the new one, so that run is dropped and another started.
    pub fn fresh(&self) -> bool {
        self.busy() && self.since == CHANGES.get()
    }

    /// The result, the first time it is there. None while the closure runs, and for good after
    /// one that panicked (its thread dropped the sender).
    pub fn poll(&mut self) -> Option<T> {
        let r = self.rx.as_ref()?.try_recv();
        match r {
            Ok(v) => {
                self.rx = None;
                Some(v)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.rx = None;
                None
            }
        }
    }
}

/// A change to the system finished: what is being read now doesn't count as [`Loader::fresh`].
pub(crate) fn note_change() {
    CHANGES.set(CHANGES.get() + 1);
}

/// A section of the panel. The shell calls `activate` on the first visit (and on R), `poll`
/// every frame, `tick` once a second while the view is shown (the dashboard always, so its
/// graphs keep their history), `draw` every frame while shown, and `key` for each key press;
/// the [`Act`] returned says what the shell should do next. Slow work runs on threads
/// ([`Loader`]), so none of these calls blocks.
pub trait View {
    /// The section's name, for the sidebar, the help heading and status messages.
    fn name(&self) -> &'static str;
    /// The sidebar label: the name, or for a discovered app its title.
    fn label(&self) -> String {
        self.name().to_string()
    }
    /// First visit, or R: (re)load data.
    fn activate(&mut self, sh: &Shared);
    /// Called every frame: pick up finished background work.
    fn poll(&mut self, sh: &Shared);
    /// Whether work that an [`Act::work`] of this section announced is under way.
    fn busy(&self) -> bool {
        false
    }
    /// Once a second while visible.
    fn tick(&mut self, _sh: &Shared) {}
    /// Draw the view into `area`.
    fn draw(&mut self, f: &mut Frame, area: Rect, sh: &Shared);
    /// A key press that no dialog, filter or global key took.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act;
    /// The view's keys, for the hint bar and the help dialog.
    fn hints(&self) -> Vec<(&'static str, &'static str)>;
    /// The table that the filter box filters and a click on a header sorts, if any.
    fn table(&mut self) -> Option<&mut TableView> {
        None
    }
    /// The page's text where it isn't a table (a text pane, every line, scrolled out of view
    /// too): what Copy's "the whole page" takes.
    fn page_text(&mut self) -> Option<String> {
        None
    }
    /// The section's tabs, drawn above it by the shell: clicked, or ← and → (v too).
    fn tabs(&self) -> &'static [&'static str] {
        &[]
    }
    /// The tab shown.
    fn tab(&self) -> usize {
        0
    }
    /// How deep tab `i` sits in the sidebar tree: 0 under the section, 1 under the tab of depth
    /// 0 before it (Security › Controls › auditd).
    fn tab_depth(&self, _i: usize) -> u8 {
        0
    }
    /// Show tab `i` (in range): reset what belongs to the old one and load what the new one
    /// needs. What it returns is handled like a key's [`Act`] (a message when it can't).
    fn set_tab(&mut self, _i: usize, _sh: &Shared) -> Act {
        Act::None
    }
    /// A short note after the tabs (what the section reads its data from, a warning).
    fn tab_note(&self, _sh: &Shared) -> String {
        String::new()
    }
    /// On/off toggles for the toolbar; a click sends the chip's key to [`View::key`].
    fn chips(&self) -> Vec<Chip> {
        Vec::new()
    }
    /// The answer to an [`Act::Input`] prompt, trimmed.
    fn input(&mut self, _tag: &str, _value: String, _sh: &Shared) -> Act {
        Act::None
    }
    /// Whether a form has a file behind it, which its Edit file button (F2) opens instead.
    fn form_file(&self, _tag: &str) -> bool {
        false
    }
    /// The form's Edit file button: what to do instead of the form (usually an [`Act::Edit`]).
    fn form_edit(&mut self, _tag: &str, _sh: &Shared) -> Act {
        Act::None
    }
    /// A form was submitted; an error keeps it open with the message.
    fn form(&mut self, _tag: &str, _values: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        Ok(Act::None)
    }
    /// A change started from this view finished (applied, failed or rolled back).
    fn applied(&mut self, sh: &Shared) {
        self.activate(sh);
    }
    /// The filter, the sort or the selection changed outside [`View::key`] (typing in the filter
    /// box, a click on a row or a header).
    fn on_filter(&mut self) {}
    /// Typing in the filter box ended and its text stays (Enter, a click elsewhere): what is wrong with
    /// it, for the status line, where the view reads it by rules of its own.
    fn filter_done(&mut self) -> Option<String> {
        None
    }
    /// A box's button, when the row the box is about (its key) has left the table: what it does all the
    /// same, for a view that still knows what the row stood for.
    fn gone(&mut self, _k: KeyEvent, _key: &str, _sh: &Shared) -> Option<Act> {
        None
    }
    /// A short coloured marker after the sidebar label (a count of failures, say).
    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        None
    }
    /// The editor closed on a file this view asked to edit: `existed` tells a new file from a
    /// changed one. Usually returns the plan that writes it.
    fn edited(&mut self, _path: &str, _content: String, _existed: bool, _sh: &Shared) -> Act {
        Act::None
    }
}

/// Mouse reporting for what the panel uses, clicks, drags and the wheel: button events (xterm
/// mode 1000) and motion while a button is held (1002), in the SGR format (1006). crossterm's EnableMouseCapture also turns on drag (1002) and
/// every-motion (1003) reporting, which the panel ignores; if the session drops before the
/// panel can turn reporting off (an SSH disconnect), the terminal window keeps reporting, and a
/// shell started in it then prints a sequence for every mouse movement. With buttons only, it
/// prints one only for a click or a scroll. DisableMouseCapture still turns every mode off.
struct MouseClicks;

impl ratatui::crossterm::Command for MouseClicks {
    fn write_ansi(&self, f: &mut impl std::fmt::Write) -> std::fmt::Result {
        // 1002 adds motion while a button is held (dragging a scrollbar); plain mouse moves are
        // still not reported
        // and bracketed paste (2004): a terminal paste arrives as one event, not as keystrokes
        f.write_str("\x1b[?1000h\x1b[?1002h\x1b[?1006h\x1b[?2004h")
    }

    #[cfg(windows)]
    fn execute_winapi(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Hand the terminal to another program (the editor) and take it back.
fn suspend<T>(t: &mut DefaultTerminal, f: impl FnOnce() -> T) -> io::Result<T> {
    use ratatui::crossterm::cursor::Show;
    use ratatui::crossterm::terminal::{disable_raw_mode, enable_raw_mode, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen};
    // Undo what the TUI set up (mouse capture, the alternate screen, the hidden cursor, raw
    // mode), so the editor gets an ordinary terminal; afterwards set it all up again.
    execute!(stdout(), DisableMouseCapture, ratatui::crossterm::event::DisableBracketedPaste, LeaveAlternateScreen, Show)?;
    disable_raw_mode()?;
    let r = f();
    enable_raw_mode()?;
    execute!(stdout(), EnterAlternateScreen, MouseClicks, Clear(ClearType::All))?;
    // Terminal::clear() would ask the terminal where the cursor is, and some terminals (and
    // terminal emulators in tests) never answer: an empty frame instead makes ratatui's idea of
    // the screen blank, so the next frame is drawn in full.
    t.draw(|_| {})?;
    Ok(r)
}

/// The tag of the Settings form, which the App answers itself.
/// The forms that change one setting each (Settings, Enter on its row).
const THEME_TAG: &str = "setting-theme";
const START_TAG: &str = "setting-start";
const SSH_TAG: &str = "setting-ssh";
const SYMBOLS_TAG: &str = "setting-symbols";
/// The Copy form (y): what to copy, and where.
const COPY_TAG: &str = "copy";
const COPY_ROW: &str = "the selected row";
const COPY_TSV: &str = "the whole table (tab-separated)";
const COPY_MD: &str = "the whole table (Markdown)";
const COPY_PAGE: &str = "the whole page";
const COPY_SCREEN: &str = "what is on the screen";
const COPY_MOUSE: &str = "select it with the mouse instead";
const COPY_TO: [&str; 3] = ["the clipboard", "a file", "both"];
/// The Symbols setting's choices, as the form shows them (see `crate::glyphs`).
const SYMBOL_CHOICES: [&str; 4] = ["auto", "unicode", "console", "ascii"];
/// Whether a form is one of the settings' (its button saves rather than previews).
fn is_setting(tag: &str) -> bool {
    tag.starts_with("setting-")
}

/// Settings' choices for opening the panel on SSH logins.
const AUTOSTART_MODES: [&str; 3] = ["off", "everyone", "these users and groups"];
/// The tag of the Report form, which the App answers itself.
const REPORT_TAG: &str = "report";

/// The tag of the Export profile form, which the App answers itself.
const PROFILE_EXPORT_TAG: &str = "profile-export";
/// The tag of the Load profile form, which the App answers itself.
const PROFILE_LOAD_TAG: &str = "profile-load";

/// What background work brings back: a plan to preview, or a message.
/// What [`Act::Lookup`] runs: the popup's title and lines, or why there are none.
pub type LookupJob = Box<dyn FnOnce() -> Result<(String, Vec<Line<'static>>), String> + Send>;

enum Ready {
    /// A plan, previewed next.
    Plan(Plan),
    /// Done; this goes to the status line.
    Done(String),
    /// Found: shown as a popup.
    Show(String, Vec<Line<'static>>),
}

/// The About heading and its lines (version, copyright, website, GitHub, issues), shared by the
/// About dialog and the end of the help.
fn about_lines() -> Vec<Line<'static>> {
    let mut v = vec![heading("About")];
    for (k, d) in crate::ABOUT {
        v.push(Line::from(vec![Span::styled(format!("  {k:<20}"), bold(ACCENT)), Span::styled(d.to_string(), fg(FG))]));
    }
    v
}

/// `s` broken into lines of at most `width` characters at spaces (a longer word gets a line of
/// its own).
pub(crate) fn wrap_words(s: &str, width: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in s.split_whitespace() {
        match out.last_mut() {
            Some(l) if l.chars().count() + 1 + w.chars().count() <= width => {
                l.push(' ');
                l.push_str(w);
            }
            _ => out.push(w.to_string()),
        }
    }
    out
}

/// Whether a refusal says it needs root ("needs root", "run ctrlpanel with sudo", "as root").
pub fn says_root_needed(s: &str) -> bool {
    let t = s.to_ascii_lowercase();
    ["need root", "needs root", "with sudo", "as root", "root needed", "root only", "root's only"].iter().any(|w| t.contains(w))
}

/// The program that can run the panel as root for this person: sudo, else doas; None when
/// neither is installed.
pub fn root_helper() -> Option<&'static str> {
    // asked on every frame while Root needed is open: looked up once
    static HELPER: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    *HELPER.get_or_init(|| ["sudo", "doas"].into_iter().find(|p| crate::util::which(p)))
}

/// Whether this session has a terminal of its own (/dev/tty), where sudo or doas can ask for a
/// password. `su -c`, `setsid` and services start programs without one.
pub fn has_tty() -> bool {
    static TTY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TTY.get_or_init(|| std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").is_ok())
}

/// What needs root, for its box: a short reason ("Making changes"), or a whole refusal from the section,
/// which says it already.
fn root_reason(what: &str) -> String {
    if what.contains(':') || what.contains('(') || what.len() > 40 || says_root_needed(what) { what.to_string() } else { format!("{what} needs root.") }
}

/// The "Root needed" box: what needs it, and either the restart offer or how to get root.
fn draw_need_root(f: &mut Frame, area: Rect, what: &str) {
    let helper = root_helper();
    let mut text: Vec<Line> = wrap_words(&root_reason(what), 76).into_iter().map(|l| Line::from(Span::styled(l, fg(FG)))).collect();
    text.push(Line::from(Span::styled("The panel is read-only for this account.", fg(MUTED))));
    text.push(Line::from(""));
    let buttons: Vec<(&str, KeyCode, Color)> = match helper {
        Some(h) => {
            if has_tty() {
                text.push(Line::from(Span::styled(format!("y restarts the panel as root with {h}, which asks for your password here."), fg(FG))));
                text.push(Line::from(Span::styled("If it refuses (no password, not allowed), you come back read-only.", fg(MUTED))));
            } else {
                // su -c, setsid, a service: no terminal for the password prompt
                text.push(Line::from(Span::styled(format!("This session has no terminal of its own (started by su -c, setsid or a service), so {h} can't ask for a password: y works only if {h} needs none here."), fg(FG))));
                text.push(Line::from(Span::styled(format!("Otherwise log in over SSH, or run {h} ctrlpanel from a login shell."), fg(MUTED))));
            }
            vec![("y  Restart as root", KeyCode::Char('y'), ACCENT), ("n  Stay read-only", KeyCode::Char('n'), MUTED)]
        }
        None => {
            text.push(Line::from(Span::styled("Neither sudo nor doas is installed: log in as root (su -), then run ctrlpanel.", fg(FG))));
            vec![("OK", KeyCode::Enter, ACCENT)]
        }
    };
    text_popup(f, columns(area, 82), "Root needed", YELLOW, &text, &mut 0, &buttons);
}

/// The Settings section's About page: the mark when there is room (`room` lines), the product,
/// its version and one line on what it is; the copyright and license; the website, contact and
/// GitHub; then where the panel keeps what it writes. `width` centres the blocks of links.
pub(crate) fn about_page(width: usize, room: usize) -> Vec<Line<'static>> {
    let links = [("Website", env!("CARGO_PKG_HOMEPAGE")), ("Contact", crate::CONTACT), ("GitHub", env!("CARGO_PKG_REPOSITORY"))];
    let settings = config_dir().map(|d| d.join("config").display().to_string()).unwrap_or_else(|| "not kept (no HOME)".into());
    let kept = [("Settings", settings), ("Changes", "/var/lib/ctrlpanel/changes".to_string()), ("Reports", crate::report::default_dir()), ("Profiles", crate::sysprofile::DIR.to_string())];
    // the links are a left-aligned block, centred as a whole
    let link_w = links.iter().map(|(_, v)| v.chars().count()).chain(kept.iter().map(|(_, v)| v.chars().count())).max().unwrap_or(0) + 10;
    let pad = " ".repeat(width.saturating_sub(link_w) / 2);
    let mut text = vec![
        Line::from(Span::styled(format!("◆ {}", crate::PRODUCT), bold(ACCENT))).centered(),
        Line::from(Span::styled(concat!("ctrlpanel  version ", env!("CARGO_PKG_VERSION")), fg(FG))).centered(),
        Line::from(Span::styled("A Linux control panel for the terminal", fg(MUTED))).centered(),
        Line::from(""),
        Line::from(Span::styled(format!("Copyright © 2026 {}", crate::COMPANY), bold(FG))).centered(),
        Line::from(Span::styled("Released under the MIT License", fg(MUTED))).centered(),
        Line::from(""),
    ];
    for (k, v) in links {
        text.push(Line::from(vec![Span::raw(pad.clone()), Span::styled(format!("{k:<10}"), fg(MUTED)), Span::styled(v, fg(CYAN))]));
    }
    text.push(Line::from(""));
    text.push(Line::from(Span::styled("Where the panel keeps what it writes", bold(FG))).centered());
    for (k, v) in kept {
        text.push(Line::from(vec![Span::raw(pad.clone()), Span::styled(format!("{k:<10}"), fg(MUTED)), Span::styled(v, fg(FG))]));
    }
    text.extend([Line::from(""), Line::from(Span::styled("A click on a link shows ways to open it", fg(DIM))).centered()]);
    // the mark on top, when there is room for it as well
    let mark = crate::logo::lines();
    if room > text.len() + mark.len() {
        let mut with = mark.into_iter().map(Line::centered).collect::<Vec<_>>();
        with.push(Line::from(""));
        with.append(&mut text);
        text = with;
    }
    text
}

// ------------------------------------------------------------------------------- dialogs

/// The dialog on top of the screen, if any. It takes every key while it is open.
enum Dialog {
    /// Not root, and something needs it: y restarts the panel with sudo (or doas); without either,
    /// it says how to get root instead.
    NeedRoot {
        /// What needs root, as "make changes".
        what: String,
    },
    /// A plan's preview, worked out once when the dialog opens; y applies it.
    Confirm {
        /// The plan to apply.
        plan: Plan,
        /// Its preview, worked out when the dialog opened.
        lines: Vec<PreviewLine>,
        /// Lines scrolled down.
        scroll: u16,
    },
    /// What rolling a change back does (see `undo_lines`); y does it.
    Rollback {
        /// The change to roll back.
        rec: Record,
        /// What the rollback does, one action a line (see `undo_lines`).
        lines: Vec<String>,
        /// Lines scrolled down.
        scroll: u16,
    },
    /// A change being applied or rolled back on a background thread: `rx` brings the result,
    /// `keep` is the plan's lockout guard, `verb` is "Applying" or "Rolling back".
    Busy {
        /// The change's title.
        title: String,
        /// When it started, for the seconds shown.
        since: Instant,
        /// Brings the change record once it is done, or the error.
        rx: Receiver<Result<Record, String>>,
        /// The plan's lockout guard: once applied, the countdown starts.
        keep: Option<Keep>,
        /// "Applying" or "Rolling back".
        verb: &'static str,
        /// Services to offer a restart for once it is applied (the plan's `restart`).
        restart: Vec<String>,
        /// The command that needs the terminal, run once it is applied (the plan's `then_run`).
        then_run: Vec<String>,
    },
    /// A plan being worked out on a background thread (see [`Act::Prepare`]); Esc gives up on it.
    Preparing {
        /// What is being prepared.
        title: String,
        /// When it started, for the seconds shown.
        since: Instant,
        /// Brings the plan (or, for background work, its message), or why there is none.
        rx: Receiver<Result<Ready, String>>,
        /// What the dialog says under the title.
        note: String,
    },
    /// The countdown after a guarded change: k keeps it, r rolls it back, and so does the
    /// deadline passing. `unit` is the timer that would undo it if this session dropped.
    Keep {
        /// The change just applied.
        rec: Record,
        /// The timer that undoes it if this session drops; empty without systemd.
        unit: String,
        /// When it is rolled back unless kept.
        deadline: Instant,
    },
    /// A titled, scrollable text pane.
    /// `links` are the files and documents its text refers to, listed under it (`sel` picked with
    /// Tab, Enter opens it on top, Esc comes back); `file` is the file it shows, when it shows one (e
    /// edits it).
    Detail {
        /// The title (the path, when it shows a file).
        title: String,
        /// The text, scrollable.
        pane: TextPane,
        /// The selected row's actions as buttons: a label, and the key the view takes for it.
        actions: Vec<(String, KeyCode)>,
        /// The files its text refers to, then the documents.
        links: Vec<Link>,
        /// The link picked with Tab, if any.
        sel: Option<usize>,
        /// The file it shows, when it shows one.
        file: Option<String>,
        /// The process it shows, when it is the process popup: its buttons are the panel's.
        proc: Option<crate::views::procpop::ProcRef>,
    },
    /// A file being edited in the panel: Ctrl-S hands the text to the view that asked (which
    /// previews the change), F2 opens it in the external editor, Esc closes (twice when changed).
    Editor {
        /// The file being edited.
        path: String,
        /// The text and the cursor.
        text: crate::textedit::TextEdit,
        /// Whether the file was there (false: saving creates it).
        existed: bool,
        /// Esc was pressed once with unsaved changes: another Esc closes without saving.
        warned: bool,
    },
    /// A one-line prompt; Enter hands the value to the view that asked, with `tag`.
    Input {
        /// The box's title.
        title: &'static str,
        /// The question.
        prompt: String,
        /// The answer so far.
        value: String,
        /// Tells the view which question the answer is for.
        tag: &'static str,
    },
    /// Labelled fields: `focus` is the field being edited, `error` the view's last objection.
    /// `edit`: the view has a file behind the form, which F2 (or the Edit file button) opens.
    Form {
        /// The form's title.
        title: String,
        /// The fields, with their values so far.
        fields: Vec<Field>,
        /// The index of the field being edited.
        focus: usize,
        /// Tells the view which form the values come from.
        tag: &'static str,
        /// The view's last objection to the values (empty: none).
        error: String,
        /// The view has a file behind the form, which F2 opens.
        edit: bool,
    },
    /// A reference: its whole address, and what can be done with it (see [`crate::refs`]).
    Link {
        /// The address, on a documentation site.
        url: String,
        /// What it is ("manual page sshd_config(5)").
        note: String,
    },
}

/// Two clicks on a row within this are a double click. (A test draws the screen between them, which can take a second on a busy
/// machine.)
const DOUBLE_CLICK: Duration = Duration::from_millis(if cfg!(test) { 30_000 } else { 500 });

/// The running TUI: the views, the dialog on top, and the status line.
pub struct App {
    /// What every view can read.
    sh: Shared,
    /// The fixed sections, then the discovered apps.
    views: Vec<Box<dyn View>>,
    /// The view on screen.
    cur: usize,
    /// Per view: data loaded and still fresh. A finished change clears it for the other views,
    /// so they reload when shown next.
    activated: Vec<bool>,
    /// The open dialog.
    dialog: Option<Dialog>,
    /// The view that opened the dialog: its answer, and the news that a change finished, go back
    /// to that view even if another one is shown by then.
    origin: usize,
    /// The status message, its level and when it was set (it dims after 12 seconds).
    status: Option<(String, Level, Instant)>,
    /// What the status line was given about a filter that can't be read.
    filter_said: Option<String>,
    /// How many status messages were set (shown only with CTRLPANEL_STATUS_SEQ, for the tests).
    status_seq: u64,
    /// Typing edits the current table's filter.
    filtering: bool,
    /// Where the tab underline is drawn now (x, width) and for which section: it slides to the
    /// current tab.
    tab_line: std::cell::Cell<(f64, f64, usize)>,
    /// The terminal is below the size the panel needs: only its "enlarge" message is shown, so
    /// keys and clicks must not act on what can't be seen (q still quits).
    too_small: std::cell::Cell<bool>,
    /// The sidebar has the keyboard (↑ ↓ change the section); otherwise the section does. It has it
    /// when the panel starts, so the arrows move through the sections at once.
    side_focus: bool,
    /// The sidebar's cursor is on one of the current section's sub-sections (its current tab)
    /// rather than on the section's own row: ↑ ↓ walk the tree, sub-sections included.
    side_on_sub: bool,
    /// The open drop-down list of a form field: the field and the highlighted choice.
    dropdown: Option<(usize, usize)>,
    /// The open form's first row on screen, when its fields don't all fit.
    form_top: usize,
    /// The form is scrolled to the field being edited (any key or click in it); false once the wheel, a page
    /// key or the scrollbar looked elsewhere.
    form_follow: bool,
    /// The rows of fields the form showed when it was last drawn, for PgUp and PgDn.
    form_page: usize,
    /// The process the process popup's "any signal" question or priority form is about, with its
    /// settings when the form opened (the form's values are compared with them).
    proc_target: Option<(crate::views::procpop::ProcRef, Option<crate::sys::sched::Sched>)>,
    /// The terminal panel's shell, kept running while the panel is hidden.
    term: Option<crate::term::Term>,
    /// The terminal panel is shown.
    term_open: bool,
    /// The terminal panel has the keyboard.
    term_focus: bool,
    /// Where the terminal's screen was last drawn (for the mouse wheel).
    term_area: std::cell::Cell<Rect>,
    /// The current section's note, for the toolbar (the tabs used to carry it).
    toolbar_note: String,
    /// The scrollbar being dragged (its track), from a press on it until the button is let go.
    dragging: Option<Rect>,
    /// Where the inline editor's text was drawn, for placing the cursor on a click.
    editor_area: std::cell::Cell<Rect>,
    /// When the open dialog appeared, for the fading backdrop.
    dialog_since: std::cell::Cell<Option<Instant>>,
    /// The last click on a table row (the table, the line on the screen, the row's key, when), to tell a
    /// double click.
    last_click: Option<(usize, u16, String, Instant)>,
    /// First sidebar row shown when the sections don't fit.
    side_offset: usize,
    /// Leave the event loop.
    quit: bool,
    /// The fixed sections; discovered apps follow them.
    fixed: usize,
    /// App discovery, started in the background at start-up.
    apps: Loader<Vec<crate::sys::apps::App>>,
    /// (view, path, content, existed): an edit to run once the terminal can be handed over.
    pending_edit: Option<(usize, String, String, bool)>,
    /// The popups under the one shown, opened one from another (a file from the list of files a
    /// popup refers to): Esc goes back to the last.
    back: Vec<Dialog>,
    /// A command that needs the terminal (passwd), run between frames, and the change it belongs to: see
    /// [`Plan::then_run`].
    pending_cmd: Option<(Vec<String>, String)>,
    /// What was last copied or cut in the panel (Ctrl-V pastes it; the terminal's clipboard
    /// gets it too, through OSC 52).
    clipboard: String,
    /// "What is on the screen" was chosen in Copy: the next frame's view area is copied (to the
    /// clipboard, to a file).
    copy_screen: Option<(bool, bool)>,
    /// The mouse is the terminal's (Copy, "select it with the mouse"): the next key takes it back.
    mouse_off: bool,
    /// Where the section was last drawn.
    view_area: Rect,
    /// The documentation addresses the last frame shows, for the terminal's own hyperlinks.
    addresses: Vec<crate::refs::Shown>,
    /// The settings while the theme follows the time of day (Settings: Auto).
    auto_theme: Option<Config>,
    /// The person asked to restart the panel as root: run_tui says so once it has left.
    restart_sudo: bool,
    /// The key the section on screen was given last: a box it opens doesn't offer that key again.
    asked: KeyCode,
    /// What the section opens now is about the selected row (its actions belong in the box); not what
    /// came of a form or a question.
    about_row: bool,
    /// The key of the row the section's key was pressed on: the boxes it opens are about that one, wherever
    /// a list that moves by itself has it by now. None: no box, or one that is about no row.
    about_key: Option<String>,
    /// The selected row as text when the Copy form opened: what "the selected row" there means.
    copy_row: Option<String>,
    /// An Act from a box is being handled: a box it opens goes on top of that one (see `back`).
    nesting: bool,
    /// The header's live meters, sampled once a second.
    meters: crate::meters::Meters,
}

/// SIGTERM (kill, a session ending), SIGHUP (the terminal or the SSH session went away) and SIGINT (kill -INT:
/// in raw mode Ctrl-C is a key) ask the panel to leave the way q does: the terminal is restored, a change being applied finishes first, and
/// a file being written is taken away.
static TERMINATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The handler of all three: it only stores to an atomic, which is async-signal-safe.
extern "C" fn on_term(_: libc::c_int) {
    TERMINATE.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Let [`on_term`] handle SIGTERM, SIGHUP and SIGINT.
fn leave_on_signals() {
    for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        // SAFETY: sigaction with initialized structs; the handler only stores to an atomic.
        unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            // Only a signal with its default action: if whoever started the panel ignores it (nohup) or
            // handles it, that stays as it is.
            if libc::sigaction(sig, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_DFL {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = on_term as extern "C" fn(libc::c_int) as libc::sighandler_t;
                sa.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(sig, &sa, std::ptr::null_mut());
            }
        }
    }
}

/// Whether the terminal the panel draws on is gone: one that hung up isn't a terminal any more.
fn terminal_gone() -> bool {
    // SAFETY: isatty on a standard descriptor.
    unsafe { libc::isatty(libc::STDOUT_FILENO) != 1 }
}

/// End the program where its terminal is gone, with the status a shell gives a hang-up (129). There is
/// nothing to restore then and nobody to tell: ratatui would print to the dead terminal that it can't be
/// restored, which panics, and again in the panic's own clean-up, which aborts with a core dump.
fn end_if_gone() {
    if terminal_gone() {
        std::process::exit(128 + libc::SIGHUP);
    }
}

/// Run the panel until the person quits, the terminal goes away or SIGTERM arrives.
/// `ratatui::run` sets the terminal up (raw mode, alternate screen) and restores it on the way
/// out, after a panic too; mouse capture is added here.
/// Ok(true): the person asked to restart it as root, which the caller does once the terminal is
/// back to normal.
pub fn run_tui(sh: Shared) -> io::Result<bool> {
    // (sudo, which was asked to start the panel again, may have ended because the terminal went away)
    end_if_gone();
    leave_on_signals();
    // ratatui's restore doesn't turn mouse capture off; without this, a panic would leave the
    // terminal typing escape sequences for every mouse movement.
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(stdout(), DisableMouseCapture, ratatui::crossterm::event::DisableBracketedPaste);
        prev(info);
    }));
    ratatui::run(|terminal| {
        // A thread in the background that panics ends alone, and its section says so: the terminal stays
        // the panel's. (ratatui's own hook, set by now, gives the terminal back whichever thread it was.)
        let (panel, prev) = (std::thread::current().id(), std::panic::take_hook());
        std::panic::set_hook(Box::new(move |info| {
            if std::thread::current().id() == panel {
                prev(info);
            }
        }));
        let mut app = App::new(sh);
        let r = execute!(stdout(), MouseClicks).and_then(|()| app.main_loop(terminal));
        let _ = execute!(stdout(), DisableMouseCapture, ratatui::crossterm::event::DisableBracketedPaste);
        let restart = app.restart_sudo;
        // what the sections and the terminal panel started ends with them
        drop(app);
        end_if_gone();
        r.map(|()| restart)
    })
}

impl App {
    /// The fixed views, with app discovery started in the background.
    pub fn new(sh: Shared) -> App {
        let views = crate::views::all(&sh);
        let n = views.len();
        let mut apps = Loader::default();
        // Discovery works from systemd units and takes a moment, so it runs on a thread and the
        // apps join the sidebar when it is done. Without systemctl there are no units to work from.
        if crate::util::which("systemctl") {
            let fam = sh.distro.family;
            apps.start(move || crate::sys::apps::discover(&crate::security::Ctx::system(fam)));
        }
        App { sh, views, cur: 0, activated: vec![false; n], dialog: None, origin: 0, status: None, filter_said: None, status_seq: 0, filtering: false, last_click: None, dialog_since: std::cell::Cell::new(None), tab_line: std::cell::Cell::new((0.0, 0.0, usize::MAX)), too_small: std::cell::Cell::new(false), editor_area: std::cell::Cell::new(Rect::default()), dragging: None, toolbar_note: String::new(), side_focus: true, side_on_sub: false, dropdown: None, form_top: 0, form_follow: true, form_page: 0, proc_target: None, term: None, term_open: false, term_focus: false, term_area: std::cell::Cell::new(Rect::default()), side_offset: 0, quit: false, fixed: n, apps, pending_edit: None, back: Vec::new(), pending_cmd: None, clipboard: String::new(), copy_screen: None, mouse_off: false, view_area: Rect::default(), addresses: Vec::new(), auto_theme: None, restart_sudo: false, asked: KeyCode::Null, about_row: true, about_key: None, copy_row: None, nesting: false, meters: Default::default() }
    }

    /// The event loop, then, however it ended, a wait for a change in flight.
    fn main_loop(&mut self, t: &mut DefaultTerminal) -> io::Result<()> {
        let r = self.event_loop(t);
        self.finish_busy();
        r
    }

    /// The files and references the open box lists.
    fn dialog_links(&self) -> &[Link] {
        match &self.dialog {
            Some(Dialog::Detail { links, .. }) => links,
            _ => &[],
        }
    }

    /// Leaving because the terminal went away (an SSH session dropped) or SIGTERM arrived: let
    /// a change that is being applied or rolled back finish, so it is complete and recorded, and a
    /// file that is being written be taken away.
    fn finish_busy(&mut self) {
        if let Some(Dialog::Busy { rx, .. }) = &self.dialog {
            let _ = rx.recv();
        }
        crate::progress::leave();
    }

    /// Draw and handle events until the person quits. A terminal that went away returns an
    /// error; ratatui still restores what it can, and `main_loop` lets a running change finish.
    fn event_loop(&mut self, t: &mut DefaultTerminal) -> io::Result<()> {
        // The saved settings; CTRLPANEL_THEME, CTRLPANEL_MOTION and CTRLPANEL_SYMBOLS win over them.
        let cfg = Config::load();
        let env_theme = std::env::var("CTRLPANEL_THEME").ok().and_then(|n| theme_named(&n));
        // Auto follows the clock (unless CTRLPANEL_THEME names one)
        self.auto_theme = if env_theme.is_none() && cfg.auto { Some(cfg.clone()) } else { None };
        let pick = env_theme.or_else(|| theme_named(if cfg.auto { theme_for(&cfg, local_minutes()) } else { &cfg.theme }));
        if let Some(i) = pick {
            set_theme(i);
        }
        if std::env::var_os("CTRLPANEL_MOTION").is_none() {
            set_motion(cfg.motion);
        }
        set_wide(cfg.wide);
        crate::glyphs::set_tier(crate::glyphs::from_env(&cfg.symbols).0);
        // Start on the chosen section (the Dashboard unless Settings says otherwise) with one
        // start-up message: read-only, a change that was cut off, or the dry run (set last, so it
        // wins).
        self.switch(cfg.start_index().min(self.views.len() - 1));
        // The package check and the hardening audit start now, in the background, so their
        // figures (the Dashboard's, the sidebar badges) are there without visiting them first.
        for i in [crate::views::PACKAGES, crate::views::SECURITY] {
            if i < self.views.len() && !self.activated[i] {
                self.activated[i] = true;
                self.views[i].activate(&self.sh);
            }
        }
        if let Some(n) = self.sh.notice.clone() {
            self.set_status(n, Level::Warn);
        } else if !self.sh.is_root {
            self.set_status("read-only: some details and every change need root (click read-only, top right, to restart with sudo)", Level::Warn);
        } else if let Some(r) = self.sh.engine().history().into_iter().find(|r| r.interrupted.is_some() && r.undoable()) {
            self.set_status(format!("a change was cut off part-way: {} (Security > history: u rolls it back)", r.title), Level::Warn);
        }
        if self.sh.dry_run {
            self.set_status("dry run: previews work, nothing is changed", Level::Warn);
        }
        // In the past, so the first pass ticks at once.
        let mut last_tick = Instant::now() - Duration::from_secs(5);
        // Drawing every pass costs CPU for nothing when nothing changed: a frame is drawn at once
        // after input, a tick or while something moves, and otherwise four times a second (enough
        // for spinners, countdowns and results that arrive in the background).
        let mut last_draw = Instant::now() - Duration::from_secs(1);
        let mut dirty = true;
        // the terminal's own hyperlinks, written over the addresses each frame shows
        let hyperlinks = crate::refs::hyperlinks();
        let mut overlay = crate::refs::Overlay::default();
        while !self.quit {
            // SIGTERM, SIGHUP, SIGINT: leave as q does; `main_loop` then lets a change in flight finish.
            if TERMINATE.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(());
            }
            // A terminal that hung up reads as end-of-file forever (the panel may run under nohup,
            // which ignores the signal): leave.
            if terminal_gone() {
                return Err(io::Error::other("the terminal went away"));
            }
            // Discovered apps become sections after the fixed ones.
            if let Some(found) = self.apps.poll() {
                for a in found {
                    self.views.push(Box::new(crate::views::AppView::new(a)));
                    self.activated.push(false);
                }
            }
            // Every view, shown or not, picks up the results of its background work.
            for v in &mut self.views {
                v.poll(&self.sh);
            }
            self.work_done();
            // A change reported back, or a confirmation countdown ran out.
            self.poll_dialog();
            // Once a second: the dashboard always (its graphs keep their history while hidden), and the
            // view on screen.
            if last_tick.elapsed() >= Duration::from_secs(1) {
                // Auto theme: switch when the time of day crosses day or night start
                if let Some(c) = &self.auto_theme
                    && let Some(i) = theme_named(theme_for(c, local_minutes()))
                    && i != theme()
                {
                    set_theme(i);
                }
                last_tick = Instant::now();
                self.meters.sample();
                self.views[0].tick(&self.sh);
                if self.cur != 0 {
                    self.views[self.cur].tick(&self.sh);
                }
                dirty = true;
            }
            // the terminal panel's shell wrote something
            let mut behind = false;
            if let Some(t) = &mut self.term {
                let was = t.exited;
                if t.pump() {
                    dirty = self.term_open || dirty;
                }
                if t.exited && !was {
                    crate::term::journal("terminal panel: the shell ended");
                }
                behind = t.behind;
            }
            // while its output comes faster than it can be shown, 30 frames a second are plenty: the
            // time goes to taking it in
            if (dirty && !(behind && last_draw.elapsed() < Duration::from_millis(33))) || moving() || last_draw.elapsed() >= Duration::from_millis(250) {
                let mut over = String::new();
                t.draw(|f| {
                    self.draw(f);
                    crate::glyphs::apply(f.buffer_mut());
                    if hyperlinks {
                        over = overlay.frame(f.buffer_mut(), &self.addresses);
                    }
                })?;
                if !over.is_empty() {
                    use std::io::Write;
                    let mut o = stdout();
                    o.write_all(over.as_bytes())?;
                    o.flush()?;
                }
                last_draw = Instant::now();
                dirty = false;
            }
            // Wait at most 80 ms for input, so spinners and countdowns keep moving; 16 ms while
            // something slides or fades, so it moves smoothly and arrives quickly; not at all while
            // the terminal panel has more output waiting.
            if event::poll(Duration::from_millis(if behind { 0 } else if moving() { 16 } else { 80 }))? {
                dirty = true;
                match event::read()? {
                    // Presses only: a terminal with keyboard enhancement turned on also reports releases and
                    // repeats.
                    Event::Key(k) if k.kind == KeyEventKind::Press => self.on_key(k),
                    Event::Paste(text) => self.on_paste(text),
                    Event::Mouse(m) => match m.kind {
                        // Shift turns the wheel sideways, as in most terminals and browsers
                        MouseEventKind::ScrollDown if m.modifiers.contains(KeyModifiers::SHIFT) => self.hscroll(true),
                        MouseEventKind::ScrollUp if m.modifiers.contains(KeyModifiers::SHIFT) => self.hscroll(false),
                        MouseEventKind::ScrollRight => self.hscroll(true),
                        MouseEventKind::ScrollLeft => self.hscroll(false),
                        // over the terminal panel, the wheel scrolls its history
                        MouseEventKind::ScrollDown | MouseEventKind::ScrollUp if self.in_term(m.column, m.row) => {
                            if let Some(t) = &mut self.term {
                                t.scroll(if m.kind == MouseEventKind::ScrollUp { 3 } else { -3 });
                            }
                        }
                        MouseEventKind::ScrollDown => self.scroll(true),
                        MouseEventKind::ScrollUp => self.scroll(false),
                        // Whatever was drawn under the pointer says what a click does (ui::hit).
                        MouseEventKind::Down(MouseButton::Left) => self.click(m.column, m.row),
                        // dragging a scrollbar's thumb; letting go ends it
                        MouseEventKind::Drag(MouseButton::Left) => {
                            // a drag in the editor's text selects
                            let a = self.editor_area.get();
                            if self.dragging.is_none()
                                && let Some(Dialog::Editor { text, .. }) = &mut self.dialog
                                && m.column >= a.x
                                && m.row >= a.y
                            {
                                text.drag(m.column.saturating_sub(a.x) as usize, (m.row.saturating_sub(a.y) as usize).min(a.height.saturating_sub(1) as usize));
                            }
                            if let Some(track) = self.dragging {
                                self.bar_to(track, m.column, m.row);
                            }
                        }
                        MouseEventKind::Up(MouseButton::Left) => self.dragging = None,
                        _ => {}
                    },
                    _ => {}
                }
            }
            // The editor runs here, between frames: it needs the terminal itself, which only this loop
            // holds.
            // a command that needs the terminal (passwd): the panel steps aside while it runs
            if let Some((argv, id)) = self.pending_cmd.take() {
                let r = suspend(t, || {
                    println!("ctrlpanel: running {} (the panel comes back when it ends)\n", argv.join(" "));
                    std::process::Command::new(&argv[0]).args(&argv[1..]).status()
                })?;
                Engine::new(Root::default(), false).terminal_done(&id);
                match r {
                    Ok(s) if s.success() => self.set_status(format!("{}: done", argv.join(" ")), Level::Ok),
                    Ok(s) => self.set_status(format!("{} ended with {s}: nothing changed (the saved copy is in the history)", argv.join(" ")), Level::Warn),
                    Err(e) => self.set_status(format!("{}: {e}", argv[0]), Level::Err),
                }
                self.changed();
            }
            if let Some((v, path, initial, existed)) = self.pending_edit.take() {
                let r = suspend(t, || crate::editor::edit(&path, &initial))?;
                match r {
                    Ok(Some(new)) => {
                        let a = self.views[v].edited(&path, new, existed, &self.sh);
                        self.handle(a);
                    }
                    Ok(None) => self.set_status(format!("{path}: no changes"), Level::Info),
                    Err(e) => self.set_status(e, Level::Warn),
                }
            }
        }
        Ok(())
    }

    /// One of the process popup's actions on `r`: export it, its priority form, the "any signal"
    /// question, or a signal; the same from the popup and from a process row in any section.
    fn proc_action(&mut self, r: crate::views::procpop::ProcRef, code: KeyCode) {
        use crate::views::procpop;
        let KeyCode::Char(c) = code else { return };
        match c {
            'E' => self.handle(crate::views::ptree::export(r.pid, Some(r.start))),
            's' => {
                self.origin = self.cur;
                let prompt = format!("Signal to send to process {} (a name such as USR1 or TERM, or a number)", r.pid);
                self.proc_target = Some((r, None));
                self.dialog = Some(Dialog::Input { title: "Send a signal", prompt, value: String::new(), tag: procpop::SIGNAL_TAG });
            }
            'p' => match crate::sys::sched::read(r.pid) {
                Ok(s) => {
                    let a = procpop::control_form(&r, &s);
                    self.proc_target = Some((r, Some(s)));
                    self.handle(a);
                }
                Err(e) => self.set_status(e, Level::Warn),
            },
            c => {
                if let Some((sig, name)) = procpop::signal_of(c) {
                    self.handle(Act::plan(crate::sys::proc::signal_plan(r.pid, &r.comm, r.start, sig, name)));
                }
            }
        }
    }

    /// One step through the sidebar tree, opening what it lands on, as in a file manager's tree:
    /// ↓ from a section goes to its first sub-section, through the others, then on to the next
    /// section; ↑ goes back the same way, the exact reverse (from a section to the last
    /// sub-section of the one above it, up through its sub-sections, then its own row). A
    /// sub-section reached this way is shown at once.
    fn side_step(&mut self, down: bool) {
        let subs = if self.cur < self.fixed { self.views[self.cur].tabs().len() } else { 0 };
        let t = self.views[self.cur].tab();
        let open_tab = |app: &mut App, t: usize| {
            app.side_on_sub = true;
            let a = app.views[app.cur].set_tab(t, &app.sh);
            app.handle(a);
        };
        if subs > 1 {
            match (down, self.side_on_sub) {
                (true, false) => return open_tab(self, 0),
                (true, true) if t + 1 < subs => return open_tab(self, t + 1),
                (false, true) if t > 0 => return open_tab(self, t - 1),
                (false, true) => {
                    self.side_on_sub = false;
                    return;
                }
                _ => {}
            }
        }
        let secs: Vec<usize> = self.side_rows().into_iter().filter_map(|r| if let Side::Section(i) = r { Some(i) } else { None }).collect();
        let Some(pos) = secs.iter().position(|&i| i == self.cur) else { return };
        let next = if down { (pos + 1).min(secs.len().saturating_sub(1)) } else { pos.saturating_sub(1) };
        if next != pos {
            self.switch(secs[next]);
            // going up, the row above a section is the last sub-section of the one before it
            let n = if self.cur < self.fixed { self.views[self.cur].tabs().len() } else { 0 };
            if !down && n > 1 {
                open_tab(self, n - 1);
            }
        }
    }

    /// Sidebar rows: the sections, the current one's sub-sections under it, and the line that
    /// starts the apps.
    fn side_rows(&self) -> Vec<Side> {
        let mut v = Vec::new();
        for i in 0..self.fixed {
            v.push(Side::Section(i));
            // the current section's sub-sections, under it
            if i == self.cur {
                let n = self.views[i].tabs().len();
                v.extend((0..n).filter(|_| n > 1).map(|t| Side::Sub(i, t)));
            }
        }
        if self.views.len() > self.fixed {
            v.push(Side::Apps);
            v.extend((self.fixed..self.views.len()).map(Side::Section));
        }
        v
    }

    /// Show view `i`, loading its data on the first visit (or the first since a change made it
    /// stale). Leaving a view ends filtering.
    fn switch(&mut self, i: usize) {
        self.filter_done(false);
        self.cur = i;
        self.side_on_sub = false;
        if !self.activated[i] {
            self.activated[i] = true;
            self.views[i].activate(&self.sh);
        }
    }

    /// Typing in the filter ends, and what was typed stays: the section reads the whole of it. `say`: what is
    /// wrong with it goes to the status line.
    fn filter_done(&mut self, say: bool) {
        if !std::mem::take(&mut self.filtering) {
            return;
        }
        self.views[self.cur].on_filter();
        self.filter_is_right();
        if let Some(e) = self.views[self.cur].filter_done().filter(|_| say) {
            self.set_status(e, Level::Warn);
            self.filter_said = self.status.as_ref().map(|s| s.0.clone());
        }
    }

    /// What was wrong with the filter before leaves the status line, if it still stands there.
    fn filter_is_right(&mut self) {
        if let Some(said) = self.filter_said.take()
            && self.status.as_ref().is_some_and(|s| s.0 == said)
        {
            self.status = None;
        }
    }

    /// The key of the selected row, where the table's rows have one.
    fn row_key(&mut self) -> Option<String> {
        self.views[self.cur].table().and_then(|t| t.selected()).map(|r| r.key.clone()).filter(|k| !k.is_empty())
    }

    /// Select the row the open boxes are about, which a list that moves by itself has moved or dropped since:
    /// false when it isn't in the table any more.
    fn back_to_row(&mut self) -> bool {
        let Some(key) = &self.about_key else { return true };
        self.views[self.cur].table().is_none_or(|t| t.follow(key))
    }

    /// Set the status message. It is sanitized, as it can quote file content or command output.
    fn set_status(&mut self, s: impl Into<String>, l: Level) {
        // an I/O error's Display ends in Rust's " (os error N)", which says nothing to a person
        let mut s = crate::util::plain_io(&sanitize(&s.into()));
        // For the UI tests (CTRLPANEL_STATUS_SEQ set): number each message, so the same message
        // twice still shows as a new one.
        if std::env::var_os("CTRLPANEL_STATUS_SEQ").is_some() {
            self.status_seq += 1;
            s = format!("#{} {s}", self.status_seq);
        }
        self.status = Some((s, l, Instant::now()));
    }

    /// Take a message about work off the status line once its section has done it; it stays long enough to
    /// be read when that was at once.
    fn work_done(&mut self) {
        if let Some((_, Level::Work, at)) = &self.status
            && at.elapsed() > Duration::from_millis(700)
            && !self.views[self.cur].busy()
        {
            self.status = None;
        }
    }

    /// The mouse wheel: three lines in a scrollable dialog, or three Up or Down presses for the
    /// view.
    fn scroll(&mut self, down: bool) {
        self.last_click = None;
        let code = if down { KeyCode::Down } else { KeyCode::Up };
        match &mut self.dialog {
            Some(Dialog::Detail { pane, .. }) => {
                for _ in 0..3 {
                    pane.nav(code);
                }
            }
            Some(Dialog::Confirm { scroll, .. } | Dialog::Rollback { scroll, .. }) => *scroll = if down { scroll.saturating_add(3) } else { scroll.saturating_sub(3) },
            Some(Dialog::Editor { text, .. }) => text.scroll(down),
            // an open drop-down list: the wheel moves through its choices; else the form scrolls
            Some(Dialog::Form { fields, .. }) => {
                if let Some((fi, hl)) = self.dropdown.as_mut() {
                    let m = fields.get(*fi).map_or(0, |f| f.choices.len());
                    if m > 0 {
                        *hl = if down { (*hl + 1).min(m - 1) } else { hl.saturating_sub(1) };
                    }
                } else {
                    self.form_scroll(down, 3);
                }
            }
            Some(_) => {}
            None => {
                for _ in 0..3 {
                    let a = self.views[self.cur].key(KeyEvent::new(code, KeyModifiers::NONE), &self.sh);
                    self.handle(a);
                }
            }
        }
    }

    /// Scroll the open form by `n` rows, away from the field being edited if that is where they go
    /// (drawing it keeps it within the form).
    fn form_scroll(&mut self, down: bool, n: usize) {
        self.form_top = if down { self.form_top.saturating_add(n) } else { self.form_top.saturating_sub(n) };
        self.form_follow = false;
    }

    /// A sideways wheel turn: the view's table scrolls its columns.
    fn hscroll(&mut self, right: bool) {
        if self.dialog.is_none()
            && let Some(t) = self.views[self.cur].table()
        {
            t.hstep(right);
        }
    }

    /// Copy `text`: to the panel's clipboard, and to the terminal's (and so the desktop's) with
    /// the OSC 52 sequence, which most terminals take, over SSH too (tmux: set-clipboard on).
    fn copy(&mut self, text: String) {
        if text.is_empty() {
            return;
        }
        use std::io::Write;
        let _ = write!(stdout(), "\x1b]52;c;{}\x07", base64_padded(text.as_bytes()));
        let _ = stdout().flush();
        let n = text.chars().count();
        self.clipboard = text;
        self.set_status(format!("copied {n} character{} (Ctrl-V pastes it here; elsewhere it is on the clipboard where the terminal allows it)", if n == 1 { "" } else { "s" }), Level::Info);
    }

    /// Text pasted into the terminal (bracketed paste): where something is being typed, it goes
    /// in there, in one piece.
    fn on_paste(&mut self, text: String) {
        if self.term_open && self.term_focus && self.dialog.is_none() {
            if let Some(t) = &mut self.term {
                t.paste(&text);
            }
            return;
        }
        match &mut self.dialog {
            Some(Dialog::Editor { text: t, .. }) => t.paste(&text),
            Some(Dialog::Input { value, .. }) => {
                // one line, no control characters, at most 200 bytes, as typing allows
                for c in text.chars().take_while(|c| *c != '\n' && *c != '\r').filter(|c| !c.is_control()) {
                    if value.len() >= 200 {
                        break;
                    }
                    value.push(c);
                }
            }
            Some(Dialog::Form { fields, focus, .. }) => {
                if let Some(f) = fields.get_mut(*focus)
                    && f.choices.is_empty()
                {
                    if f.multiline {
                        // a key file: its lines kept (CR dropped), at most 64 KiB
                        for c in text.chars().filter(|c| *c == '\n' || !c.is_control()) {
                            if f.value.len() >= MULTILINE_MAX {
                                break;
                            }
                            f.value.push(c);
                        }
                    } else {
                        f.value.extend(text.chars().take_while(|c| *c != '\n' && *c != '\r').filter(|c| !c.is_control()));
                    }
                }
            }
            None if self.filtering => {
                if let Some(t) = self.views[self.cur].table() {
                    let mut f = t.filter.clone();
                    f.extend(text.chars().take_while(|c| *c != '\n').filter(|c| !c.is_control()));
                    t.set_filter(f);
                }
                self.views[self.cur].on_filter();
            }
            _ => {}
        }
    }

    /// Carry out what a view asked for.
    fn handle(&mut self, a: Act) {
        // not from a box: whatever opens now starts a stack of its own
        if !self.nesting {
            self.back.clear();
        }
        match a {
            Act::None => {}
            Act::Panel(p) => match p {
                Panel::Setting(key) => self.open_setting(key),
                Panel::Report(section) => self.open_report(&section),
                Panel::ProfileExport => self.open_profile_export(),
                Panel::ProfileLoad => self.open_profile_load(),
                Panel::File(path) => match file_detail(&path) {
                    Ok(d) => {
                        self.origin = self.cur;
                        self.dialog = Some(d);
                    }
                    Err(e) => self.set_status(e, Level::Warn),
                },
            },
            Act::Copy(text) => self.copy(text),
            Act::Prepare { title, job } => self.wait_for(title, "working out the preview; nothing changes until you confirm it".into(), move || job().map(Ready::Plan)),
            Act::Background { title, note, job } => self.wait_for(title, note, move || job().map(Ready::Done)),
            Act::Lookup { title, note, job } => self.wait_for(title, note.into(), move || job().map(|(t, l)| Ready::Show(t, l))),
            // a refusal that says root is needed, in a panel without it: the offer to restart as root
            Act::Status(s, Level::Warn) if !self.sh.is_root && says_root_needed(&s) => self.need_root(&s),
            Act::Status(s, l) => self.set_status(s, l),
            Act::Open(i, t) if i < self.views.len() => {
                self.side_focus = false;
                // another page, whose rows have nothing to do with the row the key was pressed on
                self.about_key = None;
                self.switch(i);
                if t < self.views[i].tabs().len() {
                    let a = self.views[i].set_tab(t, &self.sh);
                    self.handle(a);
                }
            }
            Act::Open(..) => {}
            Act::Process(pid) => match crate::views::procpop::build(pid) {
                Ok((title, lines, r)) => {
                    self.origin = self.cur;
                    let mut d = detail(title, lines, crate::views::procpop::buttons(), None);
                    if let Dialog::Detail { proc, .. } = &mut d {
                        *proc = Some(r);
                    }
                    self.dialog = Some(d);
                }
                Err(e) => self.set_status(e, Level::Warn),
            },
            Act::ProcAction(r, code) => self.proc_action(r, code),
            // Root only. The snapshot records the files the plan touches, so apply refuses if one of
            // them changes between this preview and the y. `origin` remembers who asked.
            Act::Confirm(mut plan) => {
                if !self.sh.is_root {
                    self.need_root("Making changes");
                    return;
                }
                let engine = self.sh.engine();
                engine.snapshot(&mut plan);
                let lines = engine.preview(&plan);
                self.origin = self.cur;
                // what the line at the bottom says of an earlier one ("cancelled: nothing was changed")
                // isn't about this one, nor about the change waiting to be kept after it
                self.status = None;
                self.dialog = Some(Dialog::Confirm { plan, lines, scroll: 0 });
            }
            Act::Rollback(rec) => {
                if !self.sh.is_root {
                    self.need_root("Rolling a change back");
                    return;
                }
                let lines = undo_lines(&self.sh.engine(), &rec);
                self.origin = self.cur;
                self.dialog = Some(Dialog::Rollback { rec, lines, scroll: 0 });
            }
            Act::Detail(title, lines) => {
                // (looked up in the background, it can come after the list has moved)
                self.back_to_row();
                let actions = self.row_actions();
                self.dialog = Some(detail(title, lines, actions, None));
            }
            Act::Input { title, prompt, initial, tag } => {
                self.origin = self.cur;
                self.dialog = Some(Dialog::Input { title, prompt, value: initial, tag });
            }
            Act::Form { title, fields, tag } => {
                self.origin = self.cur;
                let edit = self.views[self.cur].form_file(tag);
                self.dropdown = None;
                self.dialog = Some(Dialog::Form { title, fields, focus: 0, tag, error: String::new(), edit });
            }
            // The file is read here, as root, before the terminal is handed over; the editor only ever
            // sees a copy (see editor.rs). `existed` tells the view whether it is creating the file.
            Act::Edit { path, initial } => {
                if !self.sh.is_root {
                    self.need_root("Editing system files");
                    return;
                }
                let root = Root::default();
                let (content, existed) = match initial {
                    Some(c) => (c, root.exists(&path)),
                    None => match root.read(&path) {
                        Ok(b) => match String::from_utf8(b) {
                            Ok(t) => (t, true),
                            Err(_) => return self.set_status(format!("{path} isn't UTF-8 text; ctrlpanel edits text files only"), Level::Warn),
                        },
                        // not there yet: edit it as a new file (saving creates it, after its preview)
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            self.set_status(format!("{path} doesn't exist yet: saving creates it"), Level::Info);
                            (String::new(), false)
                        }
                        Err(e) => return self.set_status(format!("{path} can't be read: {e}"), Level::Warn),
                    },
                };
                // Edited here, in a popup; F2 there hands it to the external editor instead.
                if content.len() > 16 << 20 {
                    return self.set_status(format!("{path} is larger than 16 MiB; edit it with another tool"), Level::Warn);
                }
                self.origin = self.cur;
                self.dialog = Some(Dialog::Editor { path, text: crate::textedit::TextEdit::new(&content), existed, warned: false });
            }
        }
    }

    /// Run `job` on a background thread, with a progress box up until its answer is there. Most
    /// answer at once: those are waited for a moment, so that no box flashes by first.
    fn wait_for(&mut self, title: String, note: String, job: impl FnOnce() -> Result<Ready, String> + Send + 'static) {
        self.origin = self.cur;
        let (tx, rx) = channel();
        let n = crate::progress::begin();
        thread::spawn(move || {
            crate::progress::enter(n);
            let _ = tx.send(crate::progress::finish(job()));
        });
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(r) => self.answer(r),
            // still at it, or gone: poll_dialog says so
            Err(_) => self.dialog = Some(Dialog::Preparing { title, since: Instant::now(), rx, note }),
        }
    }

    /// Background work is done. What it opens goes on top of the box it was asked from, which comes
    /// back, with what was typed in it, when it didn't work: the reason is on the status line.
    fn answer(&mut self, r: Result<Ready, String>) {
        let failed = r.is_err();
        if matches!(r, Ok(Ready::Done(_))) {
            self.back.clear();
        }
        self.nesting = !self.back.is_empty();
        self.ready(r);
        self.nesting = false;
        if failed && self.dialog.is_none() {
            self.dialog = self.back.pop();
        }
    }

    /// What background work brought back: a preview, a popup or a message.
    fn ready(&mut self, r: Result<Ready, String>) {
        match r {
            Ok(Ready::Plan(p)) => self.handle(Act::Confirm(p)),
            Ok(Ready::Done(m)) => self.set_status(m, Level::Ok),
            Ok(Ready::Show(t, l)) => self.handle(Act::Detail(t, l)),
            Err(e) => self.handle(Act::plan(Err(e))),
        }
    }

    /// Apply a plan on a background thread, with the Busy dialog up until it reports back.
    fn start_apply(&mut self, plan: Plan) {
        let (tx, rx) = channel();
        let engine = self.sh.engine();
        let title = plan.title.clone();
        let keep = plan.keep.clone();
        let restart = plan.restart.clone();
        let then_run = plan.then_run.clone();
        thread::spawn(move || {
            let _ = tx.send(engine.apply(&plan));
        });
        self.dialog = Some(Dialog::Busy { title, since: Instant::now(), rx, keep, verb: "Applying", restart, then_run });
    }

    /// Roll a change back on a background thread. `stop_unit` is the lockout guard's timer (when
    /// rolling back from the confirmation dialog or after its countdown): it is stopped once the
    /// rollback has run, so it stays armed until then.
    fn start_rollback(&mut self, rec: Record, stop_unit: Option<String>) {
        let (tx, rx) = channel();
        let engine = self.sh.engine();
        let title = rec.title.clone();
        thread::spawn(move || {
            if let Some(u) = &stop_unit {
                crate::sys::keep::wait_out(u);
            }
            let r = engine.rollback(&rec.id);
            if let Some(u) = stop_unit.filter(|u| !u.is_empty()) {
                let _ = run(&["systemctl", "stop", &u]);
            }
            let _ = tx.send(r);
        });
        self.dialog = Some(Dialog::Busy { title, since: Instant::now(), rx, keep: None, verb: "Rolling back", restart: Vec::new(), then_run: Vec::new() });
    }

    /// Advance the dialogs that change by themselves: a background change reporting back, and a
    /// confirmation countdown running out.
    fn poll_dialog(&mut self) {
        // A plan being prepared: its preview (or why not) when it is ready.
        if let Some(Dialog::Preparing { rx, .. }) = &self.dialog {
            let got = match rx.try_recv() {
                Ok(r) => Some(r),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Err("preparing the preview stopped unexpectedly".into())),
            };
            if let Some(r) = got {
                self.dialog = None;
                self.answer(r);
            }
            return;
        }
        // Some(new dialog) when it changes; Some(None) closes it, which means a change finished.
        let mut next: Option<Option<Dialog>> = None;
        // services that read the file just written: offered a restart once the dialog closes
        let mut offer: Vec<String> = Vec::new();
        match &mut self.dialog {
            Some(Dialog::Busy { rx, keep, verb, title, restart, then_run, .. }) => match rx.try_recv() {
                Ok(Ok(rec)) => {
                    // A guarded change that was really applied goes on to the confirmation countdown;
                    // a dry run or a rollback just reports.
                    if let (Some(k), false) = (keep.clone(), rec.id == "dry-run" || *verb == "Rolling back") {
                        if !crate::sys::keep::rearm(&k.unit) {
                            self.start_rollback(rec, Some(k.unit));
                            self.set_status(format!("the change took longer than its {} s: the safety timer has undone it", k.secs), Level::Warn);
                            return;
                        }
                        next = Some(Some(Dialog::Keep { rec, unit: k.unit, deadline: Instant::now() + Duration::from_secs(k.secs) }));
                    } else {
                        let msg = if rec.id == "dry-run" {
                            format!("dry run: {title} was not applied")
                        } else if *verb == "Rolling back" {
                            format!("rolled back: {title}")
                        } else {
                            format!("done: {title}  (change {}; undo it from Security > history)", rec.id)
                        };
                        // done, with what it went ahead despite (a package source that didn't refresh)
                        if rec.warnings.is_empty() {
                            self.status = Some((msg, Level::Ok, Instant::now()));
                        } else {
                            self.status = Some((sanitize(&format!("{msg}. ⚠ {}", rec.warnings.join(" ⚠ "))), Level::Warn, Instant::now()));
                        }
                        if *verb == "Applying" {
                            offer = std::mem::take(restart);
                            // a command that needs the terminal runs next, between frames
                            if !then_run.is_empty() && rec.id != "dry-run" {
                                self.pending_cmd = Some((std::mem::take(then_run), rec.id.clone()));
                            }
                        }
                        next = Some(None);
                    }
                }
                Ok(Err(e)) => {
                    self.status = Some((sanitize(&format!("{verb} failed: {e}")), Level::Err, Instant::now()));
                    next = Some(None);
                }
                Err(TryRecvError::Empty) => {}
                // The thread ended without sending anything: it panicked.
                Err(TryRecvError::Disconnected) => {
                    self.status = Some(("the background task stopped unexpectedly".into(), Level::Err, Instant::now()));
                    next = Some(None);
                }
            },
            // Not confirmed in time: roll back, as if r had been pressed.
            Some(Dialog::Keep { rec, unit, deadline }) if Instant::now() >= *deadline => {
                let (rec, unit) = (rec.clone(), unit.clone());
                self.start_rollback(rec, Some(unit));
                self.set_status("not confirmed in time: rolling the change back", Level::Warn);
                return;
            }
            _ => {}
        }
        if let Some(d) = next {
            let finished = d.is_none();
            self.dialog = d;
            if finished {
                self.changed();
            }
        }
        if !offer.is_empty() {
            self.offer_restart(offer);
        }
    }

    /// After a file a running service reads was saved: preview restarting it. Its own change, so
    /// n keeps the edit and leaves the service as it is (it reads the file at its next start).
    fn offer_restart(&mut self, units: Vec<String>) {
        let names = units.join(", ");
        let mut plan = Plan::new(format!("Restart {names}"), "restart");
        for u in &units {
            plan.steps.push(Step::run(&["systemctl", "restart", u]));
        }
        plan.notes.push(format!("the file you saved is read by {names}, which {} running with the old settings: restart now so the change takes effect (n keeps the edit; it applies at the next restart)", if units.len() == 1 { "is" } else { "are" }));
        if units.iter().any(|u| u.starts_with("ssh")) {
            plan.notes.push("this is the SSH server: open sessions usually survive a restart, but check a new login works".into());
        }
        let origin = self.origin;
        self.handle(Act::Confirm(plan));
        self.origin = origin;
    }

    /// A change finished (applied, kept, failed or rolled back). The view it started from reloads
    /// now; every other view reloads the next time it is shown, because the change can show there
    /// too: the firewall fix on Network's Firewall tab, a fix that disables a unit in Services.
    fn changed(&mut self) {
        note_change();
        self.views[self.origin].applied(&self.sh);
        for (i, seen) in self.activated.iter_mut().enumerate() {
            if i != self.origin {
                *seen = false;
            }
        }
    }

    // --------------------------------------------------------------------------- keys

    /// A key press. Ctrl-C quits; otherwise the open dialog, the filter, the section keys or the
    /// global keys take it, and anything else goes to the view.
    fn on_key(&mut self, k: KeyEvent) {
        self.last_click = None;
        // the mouse was handed to the terminal (Copy): any key takes it back, and does nothing else
        if self.mouse_off {
            let _ = execute!(stdout(), MouseClicks);
            self.mouse_off = false;
            return self.set_status("the mouse is the panel's again", Level::Info);
        }
        // The terminal panel, while it has the keyboard, gets every key (Ctrl-C included) but F12,
        // which hides it, and Ctrl-], which gives the keyboard back to the panel.
        if self.term_open && self.term_focus && self.dialog.is_none() {
            let rows = self.term_area.get().height as i32;
            match k.code {
                KeyCode::F(12) => self.toggle_terminal(),
                // Ctrl-] is byte 0x1d, which crossterm reports as Ctrl+5
                KeyCode::Char(']' | '5') if k.modifiers.contains(KeyModifiers::CONTROL) => self.term_focus = false,
                KeyCode::PageUp if k.modifiers.contains(KeyModifiers::SHIFT) => {
                    if let Some(t) = &mut self.term {
                        t.scroll(rows / 2);
                    }
                }
                KeyCode::PageDown if k.modifiers.contains(KeyModifiers::SHIFT) => {
                    if let Some(t) = &mut self.term {
                        t.scroll(-rows / 2);
                    }
                }
                // the shell ended: Enter starts a new one
                KeyCode::Enter if self.term.as_ref().is_some_and(|t| t.exited) => {
                    self.term = None;
                    self.start_terminal();
                }
                _ => {
                    if let Some(t) = self.term.as_mut().filter(|t| !t.exited) {
                        let app = t.parser.screen().application_cursor();
                        let b = crate::term::key_bytes(k, app);
                        if !b.is_empty() {
                            // typing returns to the bottom of the history
                            t.parser.screen_mut().set_scrollback(0);
                            t.write(&b);
                        }
                    }
                }
            }
            return;
        }
        // F12 shows (and gives the keyboard to) or hides the terminal panel
        if k.code == KeyCode::F(12) && self.dialog.is_none() {
            self.toggle_terminal();
            return;
        }
        // In raw mode Ctrl-C is a key press, not SIGINT. It doesn't quit while a change runs or
        // waits for confirmation: the panel has to see that through.
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            // where text is being typed, Ctrl-C copies (as everywhere else) instead of quitting
            let typed = match &self.dialog {
                Some(Dialog::Editor { text, .. }) => Some(text.copy_text()),
                Some(Dialog::Input { value, .. }) => Some(value.clone()),
                Some(Dialog::Form { fields, focus, .. }) => Some(fields.get(*focus).filter(|f| !f.secret).map(|f| f.value.clone()).unwrap_or_default()),
                None if self.filtering => self.views[self.cur].table().map(|t| t.filter.clone()),
                _ => None,
            };
            if let Some(t) = typed {
                self.copy(t);
                return;
            }
            if !matches!(self.dialog, Some(Dialog::Busy { .. } | Dialog::Keep { .. })) {
                self.quit = true;
            }
            return;
        }
        // Too small to draw: nothing is on screen to act on, so only q (quit) counts; a change
        // that is running or waiting to be kept is seen through first.
        if self.too_small.get() {
            if k.code == KeyCode::Char('q') && k.modifiers.is_empty() && !matches!(self.dialog, Some(Dialog::Busy { .. } | Dialog::Keep { .. })) {
                self.quit = true;
            }
            return;
        }
        // Ctrl and Alt with a character are no key of the panel's: without this, Ctrl-Y would
        // confirm a change and Ctrl-Q (or Ctrl-S, which raw mode passes through) act as q and s.
        // The exceptions: Ctrl-U clears the text being typed in a form or a question, as in a shell; Ctrl-W
        // closes every box; in the editor, Ctrl-S saves and Ctrl-X, V, A and Z cut, paste, select
        // all and undo.
        let clear = (k.code == KeyCode::Char('u') && k.modifiers == KeyModifiers::CONTROL && matches!(self.dialog, Some(Dialog::Form { .. } | Dialog::Input { .. })))
            // Ctrl-W: close every box at once
            || (k.code == KeyCode::Char('w') && k.modifiers == KeyModifiers::CONTROL && self.dialog.is_some())
            || (matches!(k.code, KeyCode::Char('s' | 'S' | 'x' | 'v' | 'a' | 'z')) && k.modifiers.contains(KeyModifiers::CONTROL) && matches!(self.dialog, Some(Dialog::Editor { .. })));
        if matches!(k.code, KeyCode::Char(_)) && k.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) && !clear {
            return;
        }
        if self.dialog.is_some() {
            self.dialog_key(k);
            return;
        }
        self.about_key = None;
        // While filtering, characters edit the filter and other keys still move the selection.
        if self.filtering {
            if let Some(t) = self.views[self.cur].table() {
                match k.code {
                    KeyCode::Esc => {
                        t.set_filter(String::new());
                        self.filtering = false;
                    }
                    KeyCode::Enter => return self.filter_done(true),
                    KeyCode::Backspace => {
                        let mut f = t.filter.clone();
                        f.pop();
                        t.set_filter(f);
                    }
                    KeyCode::Char(c) => {
                        let f = format!("{}{c}", t.filter);
                        t.set_filter(f);
                    }
                    code => {
                        t.nav(code);
                    }
                }
                self.views[self.cur].on_filter();
                if !self.filtering {
                    self.filter_is_right();
                }
            } else {
                self.filtering = false;
            }
            return;
        }
        // 1-9, 0, -, =, +, *, ! and @ jump to the fixed sections; apps are
        // reached with Tab or a click.
        let idx = match k.code {
            KeyCode::Char(c @ '1'..='9') => Some(c as usize - '1' as usize),
            KeyCode::Char('0') => Some(9),
            KeyCode::Char('-') => Some(10),
            KeyCode::Char('=') => Some(11),
            KeyCode::Char('+') => Some(crate::views::TUNING),
            KeyCode::Char('*') => Some(crate::views::CONTAINERS),
            KeyCode::Char('!') => Some(crate::views::TROUBLESHOOT),
            KeyCode::Char('@') => Some(crate::views::INVESTIGATE),
            _ => None,
        };
        // a section's key takes the keyboard into it, so ↑ ↓ then move in its list (a click in
        // the sidebar keeps the keyboard there)
        if let Some(i) = idx
            && i < self.views.len()
        {
            self.switch(i);
            self.side_focus = false;
            return;
        }
        // The sidebar has the keys while it has the focus (as it does when the panel starts): ↑ ↓
        // change the section, → or Enter go into the content.
        let tabs = self.views[self.cur].tabs().len();
        if self.side_focus {
            match k.code {
                KeyCode::Up | KeyCode::Down | KeyCode::Char('k' | 'j') => {
                    self.side_step(matches!(k.code, KeyCode::Down | KeyCode::Char('j')));
                    return;
                }
                KeyCode::Right | KeyCode::Enter => {
                    self.side_focus = false;
                    return;
                }
                KeyCode::Left => return,
                // any other key is the section's: the focus goes back to it and the key acts
                // there (h edits /etc/hosts in Network, l sets the language on the Dashboard)
                _ => self.side_focus = false,
            }
        }
        // In the content, ← goes back to the sidebar; in an app's section, whose tabs are on top,
        // ← and → step through them first (← on the first tab goes to the sidebar). v still steps
        // through any section's tabs; < and > through the sort columns of its table.
        let top_tabs = tabs > 1 && self.cur >= self.fixed;
        // a table wider than its pane: ← and → scroll its columns first
        if matches!(k.code, KeyCode::Left | KeyCode::Right)
            && let Some(t) = self.views[self.cur].table()
            && t.hstep(k.code == KeyCode::Right)
        {
            return;
        }
        if k.code == KeyCode::Left && !(top_tabs && self.views[self.cur].tab() > 0) {
            self.side_focus = true;
            // the cursor on the sub-section shown, so ↑ ↓ step on from it (Controls ↓ auditd)
            self.side_on_sub = self.cur < self.fixed && tabs > 1;
            return;
        }
        if k.code == KeyCode::Right && !top_tabs {
            return;
        }
        match k.code {
            KeyCode::Left | KeyCode::Right | KeyCode::Char('v') if tabs > 1 => {
                let t = self.views[self.cur].tab();
                let next = if k.code == KeyCode::Left { (t + tabs - 1) % tabs } else { (t + 1) % tabs };
                let a = self.views[self.cur].set_tab(next, &self.sh);
                self.handle(a);
                return;
            }
            KeyCode::Char(c @ ('<' | '>')) => {
                if let Some(t) = self.views[self.cur].table() {
                    t.sort_step(c == '>');
                    self.views[self.cur].on_filter();
                }
                return;
            }
            _ => {}
        }
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Tab => self.switch((self.cur + 1) % self.views.len()),
            KeyCode::BackTab => self.switch((self.cur + self.views.len() - 1) % self.views.len()),
            KeyCode::Char('?') => {
                self.asked = KeyCode::Null;
                let (title, lines) = self.help();
                self.dialog = Some(detail(title, lines, Vec::new(), None));
            }
            KeyCode::Char('A') => self.open_settings_tab(crate::views::settings::ABOUT),
            // the page read again: by the section's own key for it, else as if it were opened anew
            // (R does that itself: no section has that key)
            KeyCode::F(5) => {
                let own = self.views[self.cur].hints().iter().find(|(_, d)| *d == "read again").and_then(|(k, _)| hint_key(k)).filter(|c| *c != KeyCode::Char('R'));
                if let Some(code) = own {
                    let a = self.views[self.cur].key(KeyEvent::new(code, KeyModifiers::NONE), &self.sh);
                    self.handle(a);
                } else {
                    self.views[self.cur].activate(&self.sh);
                    self.activated[self.cur] = true;
                    let level = if self.views[self.cur].busy() { Level::Work } else { Level::Info };
                    self.set_status("reading again", level);
                }
            }
            // every column in full, or fitted to the screen; remembered like the theme
            KeyCode::Char('W') => self.toggle_wide(),
            KeyCode::Char('y') => self.open_copy(),
            KeyCode::Char(',') => self.open_settings_tab(0),
            KeyCode::Char('T') => {
                set_theme(theme() + 1);
                let name = THEMES[theme()].0;
                // a theme picked by hand ends Auto
                self.auto_theme = None;
                let cfg = Config { theme: name.into(), auto: false, ..Config::load() };
                match cfg.save() {
                    Ok(p) => self.set_status(format!("theme: {name} (T for the next; saved in {p})"), Level::Info),
                    Err(e) => self.set_status(format!("theme: {name} (not saved: {e})"), Level::Warn),
                }
            }
            KeyCode::Char('/') => {
                if self.views[self.cur].table().is_some() {
                    self.filtering = true;
                } else {
                    self.set_status("nothing to filter here", Level::Info);
                }
            }
            KeyCode::Char('R') => {
                self.views[self.cur].activate(&self.sh);
                self.set_status(format!("refreshing {}", self.views[self.cur].name()), Level::Info);
            }
            // Esc first hides the row's action bar, then clears an active filter; otherwise the
            // view gets it.
            KeyCode::Esc => {
                if let Some(t) = self.views[self.cur].table()
                    && !t.filter.is_empty()
                {
                    t.set_filter(String::new());
                    self.views[self.cur].on_filter();
                    self.filter_is_right();
                } else {
                    let a = self.views[self.cur].key(k, &self.sh);
                    self.handle(a);
                }
            }
            // Anything else goes to the view.
            _ => {
                self.asked = k.code;
                self.about_row = true;
                let (a, row, idle) = view_key(self.views[self.cur].as_mut(), k, &self.sh);
                self.about_key = self.row_key();
                if let Some(why) = idle {
                    self.set_status(why, Level::Info);
                }
                // Enter (or a double click) on a row the view has nothing of its own to open for: a
                // popup with the row's columns and every action for it
                // (a message alone, "nothing to free" say, is shown as well)
                if k.code == KeyCode::Enter && matches!(a, Act::None | Act::Status(..)) && row {
                    self.handle(a);
                    self.open_row_popup();
                    return;
                }
                self.handle(a);
            }
        }
    }

    /// A key while a dialog is open. The dialog is taken out and put back, unless the key closes
    /// it.
    fn dialog_key(&mut self, k: KeyEvent) {
        // Ctrl-W: close every box at once
        if k.code == KeyCode::Char('w') && k.modifiers.contains(KeyModifiers::CONTROL) {
            return self.close_all();
        }
        self.dialog_key_top(k);
        // the top box closed: cancelled, the one under it comes back; done, they all close
        if self.dialog.is_none() && !self.back.is_empty() {
            if matches!(k.code, KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('q') | KeyCode::Backspace) {
                self.dialog = self.back.pop();
            } else {
                self.back.clear();
            }
        }
    }

    /// Close every box at once (Ctrl-W, the ✕ of a box, a click beside one that only shows something):
    /// not while a change runs or the lockout guard waits, nor with unsaved text in the editor. A job
    /// that is waited for is given up, as Esc does.
    fn close_all(&mut self) {
        match &self.dialog {
            Some(Dialog::Busy { .. } | Dialog::Keep { .. }) => return,
            Some(Dialog::Editor { path, text, .. }) if text.changed() => {
                let s = format!("{path} has unsaved changes: Ctrl-S saves them, Esc twice closes without saving");
                return self.set_status(s, Level::Warn);
            }
            Some(Dialog::Preparing { title, .. }) => {
                let title = title.clone();
                if !self.give_up(&title) {
                    return;
                }
            }
            _ => self.set_status("closed", Level::Info),
        }
        self.dialog = None;
        self.back.clear();
        self.dropdown = None;
    }

    /// Nobody waits for the job `title` any more: it stops, and takes away what it wrote. False when it
    /// is past stopping, which its answer, a moment later, says more about.
    fn give_up(&mut self, title: &str) -> bool {
        let stopped = crate::progress::cancel();
        if stopped {
            self.set_status(format!("cancelled: {title}"), Level::Info);
        } else {
            self.set_status(format!("{title}: too late to stop it, it is being completed"), Level::Warn);
        }
        stopped
    }

    /// Handle an Act that came from box `from`: `from` stays under whatever box it opens.
    fn handle_from(&mut self, from: Dialog, a: Act) {
        self.back.push(from);
        self.nesting = true;
        self.handle(a);
        self.nesting = false;
    }

    /// A key for the box on top.
    fn dialog_key_top(&mut self, k: KeyEvent) {
        let Some(d) = self.dialog.take() else { return };
        match d {
            Dialog::Confirm { plan, lines, mut scroll } => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.back.clear();
                    self.start_apply(plan);
                }
                KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') => self.set_status("cancelled: nothing was changed", Level::Info),
                code => {
                    scroll = scroll_code(scroll, code);
                    self.dialog = Some(Dialog::Confirm { plan, lines, scroll });
                }
            },
            Dialog::Rollback { rec, lines, mut scroll } => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.back.clear();
                    self.start_rollback(rec, None);
                }
                KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') => self.set_status("cancelled", Level::Info),
                code => {
                    scroll = scroll_code(scroll, code);
                    self.dialog = Some(Dialog::Rollback { rec, lines, scroll });
                }
            },
            // Nothing to do while a change runs.
            d @ Dialog::Busy { .. } => self.dialog = Some(d),
            // Nothing has changed yet: Esc gives up (the thread's result is dropped).
            Dialog::Preparing { title, since, rx, note } => {
                let gone = matches!(k.code, KeyCode::Esc | KeyCode::Char('q')) && self.give_up(&title);
                if !gone {
                    self.dialog = Some(Dialog::Preparing { title, since, rx, note });
                }
            }
            Dialog::Keep { rec, unit, deadline } => match k.code {
                // Keep it: stop the revert timer, then note the confirmation in the history. If the timer
                // won't stop it could still undo the change, so the person is told how to stop it.
                KeyCode::Char('k') | KeyCode::Char('y') | KeyCode::Char('K') => {
                    use crate::sys::keep;
                    let cancelled = keep::cancel(&unit);
                    if cancelled == Err(keep::NotKept::Undone) {
                        // undone, whatever was pressed: the history says so, and what the timer left goes too
                        self.start_rollback(rec, Some(unit));
                        return self.set_status(keep::TOO_LATE, Level::Warn);
                    }
                    let noted = self.sh.engine().confirm(&rec.id);
                    if let Err(keep::NotKept::StillArmed(why)) = cancelled {
                        self.set_status(format!("kept, but stopping {unit} failed: {why} (stop it with systemctl stop {unit})"), Level::Warn);
                    } else if let Err(e) = noted {
                        self.set_status(format!("kept: {} (the automatic revert is cancelled), but the history doesn't say so: {e}", rec.title), Level::Warn);
                    } else {
                        self.set_status(format!("kept: {} (the automatic revert is cancelled)", rec.title), Level::Ok);
                    }
                    self.changed();
                }
                KeyCode::Char('r') | KeyCode::Char('n') | KeyCode::Esc => self.start_rollback(rec, Some(unit)),
                _ => self.dialog = Some(Dialog::Keep { rec, unit, deadline }),
            },
            Dialog::Detail { title, mut pane, actions, links, mut sel, file, proc } => match k.code {
                // Tab and Shift-Tab pick a file it refers to; Enter opens it on top of this one
                KeyCode::Tab | KeyCode::BackTab if !links.is_empty() => {
                    let n = links.len();
                    sel = Some(match (sel, k.code == KeyCode::Tab) {
                        (None, true) => 0,
                        (None, false) => n - 1,
                        (Some(i), true) => (i + 1) % n,
                        (Some(i), false) => (i + n - 1) % n,
                    });
                    self.dialog = Some(Dialog::Detail { title, pane, actions, links, sel, file, proc });
                }
                KeyCode::Enter if sel.is_some_and(|i| i < links.len()) => {
                    let Link { path, note } = links[sel.unwrap_or(0)].clone();
                    match if path.starts_with("https://") { Ok(Dialog::Link { url: path, note }) } else { file_detail(&path) } {
                        Ok(d) => {
                            self.back.push(Dialog::Detail { title, pane, actions, links, sel, file, proc });
                            self.dialog = Some(d);
                        }
                        Err(e) => {
                            self.set_status(e, Level::Warn);
                            self.dialog = Some(Dialog::Detail { title, pane, actions, links, sel, file, proc });
                        }
                    }
                }
                // a file it shows: edit it, coming back here if the editor closes unsaved
                KeyCode::Char('e') if file.is_some() => {
                    let path = file.clone().unwrap_or_default();
                    self.back.push(Dialog::Detail { title, pane, actions, links, sel, file, proc });
                    let back = std::mem::take(&mut self.back);
                    self.handle(Act::Edit { path, initial: None });
                    if matches!(self.dialog, Some(Dialog::Editor { .. })) {
                        self.back = back;
                    } else if self.dialog.is_none() {
                        // the editor didn't open (read-only, not text): stay where we were
                        self.back = back;
                        self.dialog = self.back.pop();
                    }
                }
                // back to the popup this one was opened from
                KeyCode::Esc | KeyCode::Backspace if !self.back.is_empty() => self.dialog = self.back.pop(),
                KeyCode::Esc | KeyCode::Char('q') => self.back.clear(),
                KeyCode::Enter if !actions.iter().any(|(_, c)| *c == KeyCode::Enter) => self.back.clear(),
                // the process popup's buttons are the panel's own: the same from any section
                code if proc.is_some() && crate::views::procpop::is_action(code) => {
                    let r = proc.clone();
                    self.back.push(Dialog::Detail { title, pane, actions, links, sel, file, proc });
                    self.nesting = true;
                    if let Some(r) = r {
                        self.proc_action(r, code);
                    }
                    self.nesting = false;
                }
                // one of the row's actions: the popup closes and the view does it, on the same row
                code if actions.iter().any(|(_, c)| *c == code) => {
                    let k = KeyEvent::new(code, KeyModifiers::NONE);
                    // what it opens doesn't offer it again
                    self.asked = code;
                    let a = if self.back_to_row() {
                        let a = self.views[self.cur].key(k, &self.sh);
                        self.about_key = self.row_key();
                        Some(a)
                    } else {
                        // never on the row that stands there now
                        self.about_key.as_deref().and_then(|key| self.views[self.cur].gone(k, key, &self.sh))
                    };
                    let this = Dialog::Detail { title, pane, actions, links, sel, file, proc };
                    match a {
                        Some(a) => self.handle_from(this, a),
                        None => {
                            self.set_status("what this box is about isn't in the list any more", Level::Warn);
                            self.dialog = Some(this);
                        }
                    }
                }
                code => {
                    pane.nav(code);
                    self.dialog = Some(Dialog::Detail { title, pane, actions, links, sel, file, proc });
                }
            },
            Dialog::Editor { path, mut text, existed, warned } => {
                let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
                // the clipboard keys and undo
                if ctrl && matches!(k.code, KeyCode::Char('x' | 'v' | 'a' | 'z')) {
                    match k.code {
                        KeyCode::Char('x') => {
                            let t = text.cut();
                            self.copy(t);
                        }
                        KeyCode::Char('v') => {
                            if self.clipboard.is_empty() {
                                self.set_status("nothing copied in the panel yet: paste from elsewhere with your terminal's paste (Ctrl-Shift-V, Shift-Insert or right-click)", Level::Info);
                            } else {
                                let c = self.clipboard.clone();
                                text.paste(&c);
                            }
                        }
                        KeyCode::Char('a') => text.select_all(),
                        _ => {
                            if !text.undo() {
                                self.set_status("nothing to undo", Level::Info);
                            }
                        }
                    }
                    self.dialog = Some(Dialog::Editor { path, text, existed, warned: false });
                    return;
                }
                match k.code {
                    // save: the view previews the change (a check, a reload, a rollback)
                    KeyCode::Char('s' | 'S') if ctrl => self.editor_save(path, text, existed, warned),
                    KeyCode::F(3) => self.editor_save(path, text, existed, warned),
                    // the external editor, with the text as it is now
                    KeyCode::F(2) => {
                        if crate::editor::editor_argv().is_none() {
                            self.set_status("no external editor found: set EDITOR (or install nano or vi)", Level::Warn);
                            self.dialog = Some(Dialog::Editor { path, text, existed, warned });
                            return;
                        }
                        self.pending_edit = Some((self.origin, path, text.text(), existed));
                    }
                    KeyCode::Esc if text.changed() && !warned => {
                        self.set_status("unsaved changes: Esc again closes without saving, Ctrl-S saves", Level::Warn);
                        self.dialog = Some(Dialog::Editor { path, text, existed, warned: true });
                    }
                    KeyCode::Esc => {
                        self.set_status(format!("{path}: closed, nothing changed"), Level::Info);
                        // opened from a file's popup: back to it
                        self.dialog = self.back.pop();
                    }
                    code => {
                        let changed = text.key(code, k.modifiers);
                        let warned = warned && !changed;
                        self.dialog = Some(Dialog::Editor { path, text, existed, warned });
                    }
                }
            }
            Dialog::NeedRoot { what } => match (k.code, root_helper()) {
                (KeyCode::Char('y') | KeyCode::Enter, Some(_)) => {
                    self.restart_sudo = true;
                    self.quit = true;
                }
                (KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q'), _) | (KeyCode::Enter, None) => self.set_status("read-only: nothing was changed", Level::Info),
                _ => self.dialog = Some(Dialog::NeedRoot { what }),
            },
            Dialog::Link { url, note } => match k.code {
                KeyCode::Char('o') if crate::refs::has_browser() => match crate::refs::browser(&url) {
                    Ok(()) => {
                        self.set_status(format!("opening {url} in your browser"), Level::Ok);
                        self.dialog = self.back.pop();
                    }
                    Err(e) => {
                        self.set_status(e, Level::Warn);
                        self.dialog = Some(Dialog::Link { url, note });
                    }
                },
                KeyCode::Char('y') => {
                    self.copy(url.clone());
                    self.dialog = Some(Dialog::Link { url, note });
                }
                KeyCode::Char('r') | KeyCode::Enter if crate::refs::can_read() => {
                    let u = url.clone();
                    let a = Act::Lookup { title: format!("Reading {url}"), note: "fetched over HTTPS from the documentation site; nothing changes here", job: Box::new(move || crate::refs::read_here(&u)) };
                    self.handle_from(Dialog::Link { url, note }, a);
                }
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => {}
                _ => self.dialog = Some(Dialog::Link { url, note }),
            },
            Dialog::Input { title, prompt, mut value, tag } => match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter if tag == crate::views::procpop::SIGNAL_TAG => {
                    if let Some((r, _)) = self.proc_target.take() {
                        let a = match crate::sys::sched::parse_signal(&value) {
                            Some((name, n)) => Act::plan(crate::sys::proc::signal_plan(r.pid, &r.comm, r.start, n, &name)),
                            None => Act::warn(format!("\"{}\" isn't a signal: a name such as TERM, USR1, STOP, or a number from 1 to 64", value.trim())),
                        };
                        self.handle(a);
                    }
                }
                KeyCode::Enter => {
                    // what it leads to is about what was typed, not about the selected row
                    self.about_row = false;
                    let a = self.views[self.origin].input(tag, value.trim().to_string(), &self.sh);
                    self.handle(a);
                }
                KeyCode::Backspace => {
                    value.pop();
                    self.dialog = Some(Dialog::Input { title, prompt, value, tag });
                }
                KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => self.dialog = Some(Dialog::Input { title, prompt, value: String::new(), tag }),
                // At most 200 bytes; control characters never get in.
                KeyCode::Char(c) if !c.is_control() && value.len() < 200 => {
                    value.push(c);
                    self.dialog = Some(Dialog::Input { title, prompt, value, tag });
                }
                _ => self.dialog = Some(Dialog::Input { title, prompt, value, tag }),
            },
            Dialog::Form { title, mut fields, mut focus, tag, mut error, edit } => {
                // an open drop-down list has the keys: move, choose, close
                if let Some((fi, mut hl)) = self.dropdown {
                    let m = fields.get(fi).map_or(0, |f| f.choices.len());
                    if m == 0 {
                        self.dropdown = None;
                    } else {
                        let mut open = true;
                        match k.code {
                            KeyCode::Up => hl = (hl + m - 1) % m,
                            KeyCode::Down => hl = (hl + 1) % m,
                            KeyCode::PageUp => hl = hl.saturating_sub(8),
                            KeyCode::PageDown => hl = (hl + 8).min(m - 1),
                            KeyCode::Home => hl = 0,
                            KeyCode::End => hl = m - 1,
                            KeyCode::Enter | KeyCode::Char(' ') => {
                                fields[fi].value = fields[fi].choices[hl].clone();
                                open = false;
                            }
                            KeyCode::Esc | KeyCode::Tab | KeyCode::BackTab => open = false,
                            // a letter jumps to the next choice starting with it
                            KeyCode::Char(c) => {
                                let c = c.to_ascii_lowercase();
                                if let Some(j) = (1..=m).map(|d| (hl + d) % m).find(|&j| fields[fi].choices[j].to_ascii_lowercase().starts_with(c)) {
                                    hl = j;
                                }
                            }
                            _ => {}
                        }
                        self.dropdown = open.then_some((fi, hl));
                        self.dialog = Some(Dialog::Form { title, fields, focus, tag, error, edit });
                        return;
                    }
                }
                let n = fields.len().max(1);
                // the next shown field after (or before) the focus
                let step = |fields: &[Field], from: usize, fwd: bool| {
                    let mut i = from;
                    for _ in 0..n {
                        i = if fwd { (i + 1) % n } else { (i + n - 1) % n };
                        if shown(fields, i) {
                            return i;
                        }
                    }
                    from
                };
                let choice = fields.get(focus).is_some_and(|f| !f.choices.is_empty());
                self.form_follow = true;
                match k.code {
                    KeyCode::PageDown | KeyCode::PageUp => self.form_scroll(k.code == KeyCode::PageDown, self.form_page.saturating_sub(1).max(1)),
                    KeyCode::Esc => return,
                    KeyCode::F(2) if edit => {
                        let a = self.views[self.origin].form_edit(tag, &self.sh);
                        self.handle(a);
                        return;
                    }
                    // A key pasted where the terminal doesn't bracket pastes arrives as keys: until its
                    // END line, Enter is one of its line breaks, not the end of the form.
                    KeyCode::Enter if fields.get(focus).is_some_and(|f| f.multiline && f.value.contains("-----BEGIN") && !f.value.contains("-----END") && f.value.len() < MULTILINE_MAX) => {
                        fields[focus].value.push('\n');
                    }
                    // The trimmed values go to the view that asked, which returns what to do next, or
                    // an error that keeps the form open. A hidden field counts as empty.
                    KeyCode::Enter => {
                        let values: Vec<String> = (0..fields.len()).map(|i| if shown(&fields, i) { fields[i].value.trim().to_string() } else { String::new() }).collect();
                        if tag == crate::views::procpop::CONTROL_TAG {
                            let r = match &self.proc_target {
                                Some((r, Some(cur))) => crate::views::procpop::control_plan(r, cur, &values),
                                _ => Err("the process is no longer known: open it again".into()),
                            };
                            match r {
                                Ok(plan) => {
                                    self.proc_target = None;
                                    self.handle_from(Dialog::Form { title, fields, focus, tag, error: String::new(), edit }, Act::Confirm(plan));
                                    return;
                                }
                                Err(e) => error = e,
                            }
                        } else if tag == PROFILE_EXPORT_TAG {
                            let name = values.first().cloned().unwrap_or_default();
                            let areas: Vec<&'static str> = crate::sysprofile::AREAS.iter().enumerate().filter(|(i, _)| values.get(i + 1).is_some_and(|v| v == "yes")).map(|(_, a)| a.0).collect();
                            let fam = self.sh.distro.family;
                            let a = Act::Prepare {
                                title: format!("Exporting system profile {name}"),
                                job: Box::new(move || {
                                    let ctx = crate::security::Ctx::system(fam);
                                    let p = crate::sysprofile::export(&ctx, fam, &name, &areas)?;
                                    crate::sysprofile::export_plan(&p, &format!("{}/{name}.json", crate::sysprofile::DIR))
                                }),
                            };
                            self.handle_from(Dialog::Form { title, fields, focus, tag, error: String::new(), edit }, a);
                            return;
                        }
                        if tag == PROFILE_LOAD_TAG {
                            let path = values.first().cloned().unwrap_or_default();
                            let firewall = values.get(1).is_some_and(|v| v.starts_with("firewall"));
                            let fam = self.sh.distro.family;
                            let a = Act::Prepare {
                                title: format!("Loading {path}"),
                                job: Box::new(move || {
                                    let ctx = crate::security::Ctx::system(fam);
                                    let p = crate::sysprofile::read(&path)?;
                                    if firewall { crate::sysprofile::firewall_plan(&ctx, &p) } else { crate::sysprofile::load_plan(&ctx, fam, &p) }
                                }),
                            };
                            self.handle_from(Dialog::Form { title, fields, focus, tag, error: String::new(), edit }, a);
                            return;
                        }
                        if tag == REPORT_TAG {
                            let section = values.first().map(|v| v.split(':').next().unwrap_or("full").trim().to_string()).unwrap_or_else(|| "full".into());
                            let dir = values.get(1).cloned().filter(|d| d.starts_with('/')).unwrap_or_else(crate::report::default_dir);
                            let d = self.sh.distro.clone();
                            let into = dir.clone();
                            let a = Act::write(format!("Writing the {section} report"), &into, move || {
                                let md = crate::report::build(&d, &section)?;
                                crate::report::save(&dir, &section, &md).map(|p| format!("report saved: {p} (Markdown; diagrams in Mermaid)"))
                            });
                            self.handle_from(Dialog::Form { title, fields, focus, tag, error: String::new(), edit }, a);
                            return;
                        }
                        if is_setting(tag) {
                            match self.save_setting(tag, &values) {
                                Some(Act::Status(e, Level::Warn | Level::Err)) if self.sh.is_root || !says_root_needed(&e) => error = e,
                                Some(a) => return self.handle(a),
                                None => return,
                            }
                        } else if tag == COPY_TAG {
                            self.do_copy(values.first().map_or("", String::as_str), values.get(1).map_or(COPY_TO[0], String::as_str));
                            return;
                        } else if tag != crate::views::procpop::CONTROL_TAG {
                            // the process form's own error stays; any other form goes to its view
                            self.about_row = false;
                            match self.views[self.origin].form(tag, values, &self.sh) {
                                // a refusal, whichever way the view says it: the form stays, and says why
                                Ok(Act::Status(e, Level::Warn | Level::Err)) if self.sh.is_root || !says_root_needed(&e) => error = e,
                                Ok(a) => {
                                    self.handle_from(Dialog::Form { title, fields, focus, tag, error: String::new(), edit }, a);
                                    return;
                                }
                                Err(e) => error = e,
                            }
                        }
                    }
                    // a drop-down: space or Alt+Down opens its list at the current value
                    KeyCode::Char(' ') | KeyCode::Down if choice && fields[focus].is_dropdown() && (k.code == KeyCode::Char(' ') || k.modifiers.contains(KeyModifiers::ALT)) => {
                        let f = &fields[focus];
                        self.dropdown = Some((focus, f.choices.iter().position(|c| *c == f.value).unwrap_or(0)));
                    }
                    KeyCode::Tab | KeyCode::Down => focus = step(&fields, focus, true),
                    KeyCode::BackTab | KeyCode::Up => focus = step(&fields, focus, false),
                    // options: ← → step through them, space too (a checkbox flips)
                    KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if choice => {
                        let f = &mut fields[focus];
                        let at = f.choices.iter().position(|c| *c == f.value).unwrap_or(0);
                        let m = f.choices.len();
                        let next = if k.code == KeyCode::Left { (at + m - 1) % m } else { (at + 1) % m };
                        f.value = f.choices[next].clone();
                    }
                    _ if choice => {}
                    KeyCode::Backspace => {
                        if let Some(f) = fields.get_mut(focus) {
                            f.value.pop();
                        }
                    }
                    KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                        if let Some(f) = fields.get_mut(focus) {
                            f.value.clear();
                        }
                    }
                    // At most 300 bytes a field (a pasted key: 64 KiB).
                    KeyCode::Char(c) if !c.is_control() => {
                        if let Some(f) = fields.get_mut(focus).filter(|f| f.value.len() < if f.multiline { MULTILINE_MAX } else { 300 }) {
                            f.value.push(c);
                        }
                    }
                    _ => {}
                }
                self.dialog = Some(Dialog::Form { title, fields, focus, tag, error, edit });
            }
        }
    }

    /// The help box: the guide to the page on screen (what it shows, why it matters, what to do with it,
    /// where to read more: docs/GUIDE.md), its keys, then the keys that work everywhere. Its title and
    /// lines.
    fn help(&self) -> (String, Vec<Line<'static>>) {
        let v = &self.views[self.cur];
        let tab = v.tabs().get(v.tab()).copied().unwrap_or("");
        // an app's section: the guide to that tab of every app
        let section = if self.cur < self.fixed { v.name() } else { "Apps" };
        let title = if tab.is_empty() { format!("Help: {}", v.label()) } else { format!("Help: {} › {tab}", v.label()) };
        let mut out = crate::guide::lines(section, tab);
        if !out.is_empty() {
            out.push(Line::from(""));
        }
        // a key column, and the text beside it wrapped under itself
        let row = |k: &str, d: &str| kvs(k, d.to_string());
        out.push(heading("Keys on this page"));
        let hints = v.hints();
        for (l, k) in hints.iter().flat_map(|(k, d)| pair_up(k, d)).map(|(k, d)| (d, k)) {
            out.push(row(&k, &l));
        }
        // the section's buttons its keys don't list (the key bar shows them the same way)
        let listed: Vec<KeyCode> = hints.iter().flat_map(|(k, _)| hint_keys(k)).collect();
        for c in v.chips().into_iter().filter(|c| !listed.contains(&c.key)) {
            out.push(row(&key_name(c.key), &chip_text(&c.label)));
        }
        out.push(Line::from(""));
        out.push(heading("Keys everywhere"));
        for (k, d) in [
            ("↑ ↓ PgUp PgDn", "move (also j k, Home, End, the mouse wheel); a click selects a row"),
            ("Enter", "open the selected row, or do the main thing with it (a double click does the same); its box has a button for each action"),
            ("i", "the row's details, where Enter does something else"),
            ("← →", "to the sidebar, into the section; sideways in a wide table; in an app's section, its tabs"),
            ("Tab, Shift-Tab", "next, previous section; in a box: the next file or reference it names"),
            ("1-9 0 - = + * ! @ ,", "a section by its key in the sidebar"),
            ("v", "the section's next page"),
            ("/", "filter the list: every word must start a word in the row; Esc clears"),
            ("< >", "sort by the previous, next column (or click its header)"),
            ("F5", "read the page again"),
            ("W", "columns in full, or fitted to the screen"),
            ("y", "copy the row, the table, the page or the screen; or hand the mouse to the terminal to select with"),
            ("F12", "a terminal in the panel"),
            ("T", "the next colour theme (all of them: Settings)"),
            (",", "Settings: theme, symbols, animations, reports, About (also A)"),
            ("Esc", "close the box on top, one at a time; Ctrl-W closes all"),
            ("q, Ctrl-C", "quit"),
        ] {
            out.push(row(k, d));
        }
        out.push(Line::from(""));
        out.push(heading("The mouse"));
        for l in [
            "Everything that can be pressed can be clicked: sections, pages, rows, column headers, toggles, the keys at the bottom, buttons, scrollbars, and the meters at the top (each opens what it measures).",
            "A file named in the status line opens; a click elsewhere on the line copies it.",
            "An underlined address is a reference: a click shows ways to open it. Shift+drag selects text in most terminals.",
        ] {
            out.push(Line::from(vec![Span::styled("  • ", fg(ACCENT)), Span::styled(l, fg(FG))]));
        }
        out.push(Line::from(""));
        out.push(heading("Changes"));
        for l in [
            "Every change opens a preview first: the exact commands, and a diff for every file. Nothing has happened yet.",
            "y applies it, n cancels. The files are backed up, and the change is recorded in /var/lib/ctrlpanel/changes and the journal (tag ctrlpanel).",
            "It can be rolled back later: Security › Change history, or `ctrlpanel rollback`. What can't be undone says so in its preview.",
            "A change that could cut you off (network, firewall, SSH) is undone by itself unless you confirm within 180 seconds that you can still connect.",
        ] {
            out.push(Line::from(vec![Span::styled("  • ", fg(ACCENT)), Span::styled(l, fg(FG))]));
        }
        out.push(Line::from(""));
        out.extend(about_lines());
        (title, out)
    }

    /// A left click at column `x`, row `y`: whatever the frame on screen registered there.
    fn click(&mut self, x: u16, y: u16) {
        // only two clicks right after one another make a double click
        let first = self.last_click.take();
        let Some(h) = hit_at(x, y) else { return };
        let cur = self.cur;
        if self.dialog.is_none() {
            self.about_key = None;
        }
        // a click on the terminal gives it the keyboard; anywhere else, back to the panel
        self.term_focus = matches!(h, Hit::Terminal);
        if matches!(h, Hit::Field(_) | Hit::Choice(..) | Hit::Dropdown(_)) {
            self.form_follow = true;
        }
        match h {
            Hit::Terminal => {}
            Hit::Bar { track, .. } => {
                self.dragging = Some(track);
                self.bar_to(track, x, y);
            }
            Hit::EditorText => {
                let a = self.editor_area.get();
                if let Some(Dialog::Editor { text, .. }) = &mut self.dialog {
                    text.click(x.saturating_sub(a.x) as usize, y.saturating_sub(a.y) as usize);
                    // where a drag would start a selection from
                    text.anchor = Some((text.row, text.col));
                }
            }
            // a button or a hint is an action, never text for the filter: typing in the filter ends
            // (keeping what was typed) before the key goes through
            Hit::Key(code) => {
                if self.dialog.is_none() && self.filtering {
                    (self.asked, self.about_row) = (KeyCode::Null, true);
                    let for_row = code == KeyCode::Enter || self.row_actions().iter().any(|(_, c)| *c == code);
                    let row = self.row_key().filter(|_| for_row);
                    self.filter_done(code != KeyCode::Esc);
                    // the whole text can leave out the row the button was offered for: another one gets nothing
                    if let Some(key) = row
                        && !self.views[cur].table().is_none_or(|t| t.follow(&key))
                    {
                        return self.set_status("the row this was for doesn't pass the filter", Level::Warn);
                    }
                }
                self.on_key(KeyEvent::new(code, KeyModifiers::NONE))
            }
            Hit::Section(i) if self.dialog.is_none() && i < self.views.len() => {
                self.side_focus = true;
                self.switch(i);
            }
            Hit::Open(i, t) if self.dialog.is_none() && i < self.views.len() => {
                self.side_focus = true;
                self.switch(i);
                self.side_on_sub = true;
                if t < self.views[i].tabs().len() {
                    let a = self.views[i].set_tab(t, &self.sh);
                    self.handle(a);
                }
            }
            Hit::Tab(i) if self.dialog.is_none() && i < self.views[cur].tabs().len() => {
                self.filter_done(false);
                let a = self.views[cur].set_tab(i, &self.sh);
                self.handle(a);
            }
            // a row: select it; a second click on it within half a second opens it, as Enter does. A list
            // that moves by itself may have moved the row meanwhile: it is the one of the first click.
            Hit::Row(id, pos) if self.dialog.is_none() => {
                self.side_focus = false;
                let Some(t) = self.views[cur].table().filter(|t| t.id() == id) else { return };
                t.click_row(pos);
                let now = Instant::now();
                let double = first.is_some_and(|(table, line, key, at)| (table, line) == (id, y) && now.duration_since(at) < DOUBLE_CLICK && t.follow(&key));
                self.last_click = t.selected().filter(|_| !double).map(|r| (id, y, r.key.clone(), now));
                self.filter_done(true);
                self.views[cur].on_filter();
                if double {
                    self.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                }
            }
            Hit::Header(id, col) if self.dialog.is_none() => {
                if let Some(t) = self.views[cur].table()
                    && t.id() == id
                {
                    t.sort_by(col);
                    self.views[cur].on_filter();
                }
            }
            Hit::Filter if self.dialog.is_none() && self.views[cur].table().is_some() => self.filtering = true,
            Hit::About if self.dialog.is_none() => self.open_settings_tab(crate::views::settings::ABOUT),
            Hit::ReadOnly if self.dialog.is_none() => self.need_root("Changing anything"),
            // a file the status line names: open it, a report formatted
            Hit::File(path) if self.dialog.is_none() => match file_detail(&path) {
                Ok(d) => self.dialog = Some(d),
                Err(e) => self.set_status(e, Level::Warn),
            },
            // the rest of the status line: copy the message, which stays (its paths still open)
            Hit::CopyStatus => {
                if let Some((s, l, _)) = self.status.clone() {
                    let s = s.strip_prefix("copied: ").unwrap_or(&s).to_string();
                    self.copy(s.clone());
                    self.set_status(format!("copied: {s}"), l);
                }
            }
            Hit::Field(i) => {
                if let Some(Dialog::Form { fields, focus, .. }) = &mut self.dialog
                    && i < fields.len()
                {
                    *focus = i;
                    self.dropdown = None;
                }
            }
            Hit::Dropdown(i) => {
                if let Some(Dialog::Form { fields, focus, .. }) = &mut self.dialog
                    && let Some(f) = fields.get(i)
                {
                    *focus = i;
                    // a second click on the box closes the list
                    self.dropdown = if self.dropdown.is_some_and(|(fi, _)| fi == i) { None } else { Some((i, f.choices.iter().position(|c| *c == f.value).unwrap_or(0))) };
                }
            }
            Hit::Choice(i, c) => {
                if let Some(Dialog::Form { fields, focus, .. }) = &mut self.dialog
                    && let Some(f) = fields.get_mut(i)
                    && let Some(v) = f.choices.get(c)
                {
                    *focus = i;
                    self.dropdown = None;
                    // a checkbox flips wherever it is clicked
                    f.value = if f.is_check() { if f.value == "yes" { "no".into() } else { "yes".into() } } else { v.clone() };
                }
            }
            Hit::Close => self.close_all(),
            // a documentation address: the box with the ways to open it, over the one it is in
            Hit::Url(url) => {
                let d = Dialog::Link { url, note: String::new() };
                match self.dialog.take() {
                    Some(under @ (Dialog::Detail { .. } | Dialog::Confirm { .. } | Dialog::Rollback { .. } | Dialog::Form { .. })) => {
                        self.dropdown = None;
                        self.back.push(under);
                    }
                    Some(other) => {
                        self.dialog = Some(other);
                        return;
                    }
                    None => self.back.clear(),
                }
                self.dialog = Some(d);
            }
            // a file in a popup's list: open it, as Tab to it and Enter would
            Hit::Link(i) => {
                if let Some(Dialog::Detail { sel, .. }) = &mut self.dialog {
                    *sel = Some(i);
                }
                self.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            }
            _ => {}
        }
    }

    /// Move what the scrollbar in `track` scrolls to the place at row `y` on it: a table selects
    /// that row; a text pane or dialog scrolls by as many lines (as the arrow keys would).
    fn bar_to(&mut self, track: Rect, x: u16, y: u16) {
        // the scrollbar as drawn last: where it is now and how long its content is
        let Some(Hit::Bar { pos, total, table, across, .. }) = hit_at(track.x, track.y) else { return };
        if total == 0 || track.height == 0 {
            return;
        }
        // a horizontal bar: the place across it, the columns of its table
        if across {
            // the place on the track as a position from 0 to total - 1, rounded to the nearest
            let rel = x.clamp(track.x, track.x + track.width - 1) - track.x;
            let target = if track.width <= 1 { 0 } else { (rel as usize * (total - 1) + (track.width as usize - 1) / 2) / (track.width as usize - 1) };
            if let Some(t) = self.views[self.cur].table()
                && Some(t.id()) == table
            {
                t.hscroll = target.min(t.hmax);
            }
            return;
        }
        // the same down the track
        let rel = y.clamp(track.y, track.y + track.height - 1) - track.y;
        let target = if track.height <= 1 { 0 } else { (rel as usize * (total - 1) + (track.height as usize - 1) / 2) / (track.height as usize - 1) };
        match table {
            Some(id) => {
                if let Some(t) = self.views[self.cur].table()
                    && t.id() == id
                {
                    t.select_pos(target);
                    self.views[self.cur].on_filter();
                }
            }
            None => match &mut self.dialog {
                Some(Dialog::Detail { pane, .. }) => pane.scroll_to(target),
                Some(Dialog::Confirm { scroll, .. } | Dialog::Rollback { scroll, .. }) => *scroll = target as u16,
                Some(Dialog::Form { .. }) => {
                    self.form_top = target;
                    self.form_follow = false;
                }
                Some(_) => {}
                // a view's text pane: the arrow keys, as many as the distance
                None => {
                    let (code, n) = if target > pos { (KeyCode::Down, target - pos) } else { (KeyCode::Up, pos - target) };
                    for _ in 0..n.min(10_000) {
                        let a = self.views[self.cur].key(KeyEvent::new(code, KeyModifiers::NONE), &self.sh);
                        self.handle(a);
                    }
                }
            },
        }
    }

    /// Save from the inline editor: unchanged text just says so (the editor stays open);
    /// otherwise the view that asked previews the change.
    fn editor_save(&mut self, path: String, text: crate::textedit::TextEdit, existed: bool, warned: bool) {
        if !text.changed() {
            self.set_status(format!("{path}: no changes to save"), Level::Info);
            self.dialog = Some(Dialog::Editor { path, text, existed, warned });
            return;
        }
        let content = text.text();
        let a = match self.views[self.origin].edited(&path, content.clone(), existed, &self.sh) {
            // a file opened from a popup's list that the view has no plan for: the general one
            // (written, checked where a checker is known, reloaded, a restart offered)
            Act::None => Act::Confirm(crate::sys::confedit::plan(&path, &content, existed)),
            a => a,
        };
        // refused (not valid, not to be written): the text stays open to be put right
        let refused = matches!(a, Act::Status(_, Level::Warn | Level::Err));
        self.handle(a);
        if refused && self.dialog.is_none() {
            self.dialog = Some(Dialog::Editor { path, text, existed, warned: false });
        }
    }

    /// The selected row's actions: the view's keys (Enter, which opened it, and Esc left out),
    /// as button labels and the keys they send. Empty with no row selected.
    fn row_actions(&mut self) -> Vec<(String, KeyCode)> {
        let hints = self.views[self.cur].hints();
        if !self.about_row || !self.views[self.cur].table().is_some_and(|t| t.selected().is_some()) {
            return Vec::new();
        }
        // the box is about the row: what acts on the page (its toggles, a new one, read again) stays in
        // the key bar, and the key that opened the box isn't offered in it
        let toggles: Vec<KeyCode> = self.views[self.cur].chips().iter().filter(|c| !c.button).map(|c| c.key).collect();
        let asked = self.asked;
        let all = hint_actions(&hints);
        let words = |l: &str| l.split_once("  ").map_or(String::new(), |(_, t)| t.to_string());
        // nor is a box about the row that a key of the page opened
        if asked != KeyCode::Enter && all.iter().any(|(l, c)| *c == asked && page_action(&words(l))) {
            return Vec::new();
        }
        // (several keys on one cap show the page's lists: "l L m f s")
        all.into_iter().filter(|(l, _)| !l.split("  ").next().is_some_and(|k| k.contains(' '))).filter(|(l, c)| *c != KeyCode::Esc && *c != asked && !toggles.contains(c) && !page_action(&words(l)) && !(*c == KeyCode::Enter && asked == KeyCode::Enter)).collect()
    }

    /// The popup for a row its view opens nothing for: each column's header and value, and the
    /// row's actions as buttons.
    fn open_row_popup(&mut self) {
        let Some(t) = self.views[self.cur].table() else { return };
        let Some(row) = t.selected() else { return };
        let headers = t.headers.clone();
        let w = headers.iter().map(|h| h.chars().count()).max().unwrap_or(8).clamp(8, 22) + 2;
        let mut lines = Vec::new();
        for (i, cell) in row.cells.iter().enumerate() {
            let h = headers.get(i).cloned().unwrap_or_default();
            if cell.trim().is_empty() {
                continue;
            }
            // a column without a header holds a mark or a state
            let h = if h.trim().is_empty() { "State".to_string() } else { sentence(&h.trim().to_lowercase()) };
            lines.push(kvw(&h, cell.clone(), w, FG));
        }
        let title = t.row_name().unwrap_or_else(|| row.key.clone());
        let actions = self.row_actions();
        self.back.clear();
        self.dialog = Some(detail(crate::util::ellipsize(&title, 60), lines, actions, None));
    }

    /// Show the Settings section at tab `t` (Settings, Report or About).
    fn open_settings_tab(&mut self, t: usize) {
        let i = crate::views::SETTINGS;
        if i >= self.views.len() {
            return;
        }
        self.switch(i);
        self.side_on_sub = true;
        self.side_focus = false;
        let a = self.views[i].set_tab(t, &self.sh);
        self.handle(a);
    }

    /// Not root: say what needs it and offer the restart as root.
    fn need_root(&mut self, what: &str) {
        self.origin = self.cur;
        self.dialog = Some(Dialog::NeedRoot { what: what.into() });
    }

    /// Every column in full, or fitted to the screen (W, or Settings › Wide columns); remembered.
    fn toggle_wide(&mut self) {
        set_wide(!wide());
        let cfg = Config { wide: wide(), ..Config::load() };
        let what = if wide() { "columns at full width: → ← scroll sideways (W to fit the screen)" } else { "columns fitted to the screen (W for full width)" };
        match cfg.save() {
            Ok(_) => self.set_status(what, Level::Info),
            Err(e) => self.set_status(format!("{what} (not saved: {e})"), Level::Warn),
        }
    }

    /// Copy (y): what this section has to copy (its selected row, its table, its page, the
    /// screen), and where to (the clipboard through OSC 52, a file, both); or hand the mouse to
    /// the terminal to select with it.
    fn open_copy(&mut self) {
        let mut what: Vec<&str> = Vec::new();
        // the row as it is now: the list goes on under the form
        self.copy_row = self.views[self.cur].table().and_then(|t| t.row_text());
        if let Some(t) = self.views[self.cur].table()
            && !t.rows.is_empty()
        {
            if t.selected().is_some() {
                what.push(COPY_ROW);
            }
            what.extend([COPY_TSV, COPY_MD]);
        }
        if self.views[self.cur].page_text().is_some() {
            what.push(COPY_PAGE);
        }
        what.extend([COPY_SCREEN, COPY_MOUSE]);
        let fields = vec![
            Field::choice("Copy", what[0], &what, "a table's rows as you see them (filtered, sorted); a page's every line; or the screen as drawn"),
            Field::choice("To", COPY_TO[0], &COPY_TO, "the clipboard through the terminal (OSC 52: most terminals, SSH too; tmux needs set-clipboard on), or a file (0600) when it can't"),
        ];
        self.origin = self.cur;
        self.dropdown = None;
        self.dialog = Some(Dialog::Form { title: format!("Copy from {}", self.views[self.cur].label()), fields, focus: 0, tag: COPY_TAG, error: String::new(), edit: false });
    }

    /// Copy what was chosen: now, or for the screen at the next frame.
    fn do_copy(&mut self, what: &str, to: &str) {
        let (clip, file) = (to != COPY_TO[1], to != COPY_TO[0]);
        let text = match what {
            COPY_MOUSE => {
                // the panel stops reading the mouse until a key: the terminal's own selection works
                let _ = execute!(stdout(), DisableMouseCapture);
                self.mouse_off = true;
                return self.set_status("the mouse is the terminal's now: drag to select, copy as the terminal does (often Ctrl+Shift+C); any key gives it back", Level::Info);
            }
            COPY_SCREEN => {
                self.copy_screen = Some((clip, file));
                return;
            }
            COPY_ROW => self.copy_row.take(),
            COPY_TSV => self.views[self.cur].table().map(|t| t.text(false)),
            COPY_MD => self.views[self.cur].table().map(|t| t.text(true)),
            COPY_PAGE => self.views[self.cur].page_text(),
            _ => None,
        };
        match text {
            Some(t) if !t.trim().is_empty() => self.deliver(t, clip, file),
            _ => self.set_status("nothing to copy here", Level::Info),
        }
    }

    /// Hand copied text over: to the clipboard, to a new file in the reports folder, or both
    /// (the status names the file; a click on it opens it).
    fn deliver(&mut self, text: String, clip: bool, file: bool) {
        let mut said = Vec::new();
        if file {
            let section: String = self.views[self.cur].label().chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
            match crate::report::save_as(&crate::report::default_dir(), &format!("copy-{section}"), "txt", &text) {
                Ok(p) => said.push(format!("saved to {p}")),
                Err(e) => said.push(format!("not saved: {e}")),
            }
        }
        if clip {
            let lines = text.lines().count();
            self.copy(text);
            said.insert(0, format!("copied {lines} line{} to the clipboard (where the terminal allows it; Ctrl-V pastes it here)", if lines == 1 { "" } else { "s" }));
        }
        self.set_status(said.join("; "), Level::Info);
    }

    /// Change one setting (Settings, Enter on its row): a toggle flips at once and is saved; a
    /// choice opens a form with that setting alone (the theme's with its Auto times); the tools
    /// go straight to their install preview.
    fn open_setting(&mut self, key: &str) {
        let c = Config::load();
        let form = |title: &str, fields: Vec<Field>, tag: &'static str| Dialog::Form { title: title.into(), fields, focus: 0, tag, error: String::new(), edit: false };
        let dialog = match key {
            "motion" => {
                set_motion(!motion());
                let what = format!("animations {}", if motion() { "on" } else { "off" });
                match (Config { motion: motion(), ..c }).save() {
                    Ok(_) => self.set_status(format!("{what} (saved)"), Level::Ok),
                    Err(e) => self.set_status(format!("{what} (not saved: {e})"), Level::Warn),
                }
                return;
            }
            "wide" => return self.toggle_wide(),
            "tools" => {
                let missing = crate::sys::recommend::missing(self.sh.distro.family);
                if missing.is_empty() {
                    return self.set_status("every recommended tool is installed", Level::Ok);
                }
                return self.handle(Act::plan(crate::sys::recommend::install_plan(self.sh.distro.family, &missing)));
            }
            "theme" => {
                let themes: Vec<&str> = THEMES.iter().map(|t| t.0).collect();
                let mut choices = themes.clone();
                choices.push(AUTO_THEME);
                let clock = |m: u32| format!("{:02}:{:02}", m / 60, m % 60);
                let auto_only = |f: Field| Field { show_if: Some((0, AUTO_THEME.into())), ..f };
                form(
                    "Colour theme",
                    vec![
                        Field::choice("Colour theme", if c.auto { AUTO_THEME } else { THEMES[theme()].0 }, &choices, "the colours of every screen (T also cycles them); Auto switches by the time of day"),
                        auto_only(Field::choice("Daytime theme", &c.day_theme, &themes, "used from day start")),
                        auto_only(Field::choice("Night theme", &c.night_theme, &themes, "used from night start")),
                        auto_only(Field::new("Day starts", clock(c.day_start), "HH:MM, local time")),
                        auto_only(Field::new("Night starts", clock(c.night_start), "HH:MM, local time")),
                    ],
                    THEME_TAG,
                )
            }
            "symbols" => {
                let (now, from) = crate::glyphs::from_env(&c.symbols);
                let hint = format!("auto: from TERM and the locale (now {}, from {from}); console: what the Linux text console's fonts hold (square corners, whole-cell bars); ascii: plain ASCII", now.name());
                form("Symbols", vec![Field::choice("Symbols", &c.symbols, &SYMBOL_CHOICES, &hint)], SYMBOLS_TAG)
            }
            "start" => {
                let starts: Vec<&str> = START_AT.iter().map(|t| t.0).collect();
                form("Open at", vec![Field::choice("Open at", &c.start, &starts, "the section shown when the panel starts")], START_TAG)
            }
            "ssh" => {
                let auto = crate::sys::autostart::status(&crate::security::Ctx::system(self.sh.distro.family)).who;
                let (mode, names) = match &auto {
                    None => (AUTOSTART_MODES[0], String::new()),
                    Some(w) if w.all => (AUTOSTART_MODES[1], String::new()),
                    Some(w) => (AUTOSTART_MODES[2], w.describe()),
                };
                let hint = if self.sh.is_root { "open the panel when someone logs in over SSH (interactive logins only; quitting leaves the shell)" } else { "open the panel when someone logs in over SSH: changing it needs root" };
                form(
                    "Open on SSH login",
                    vec![
                        Field::choice("Open on SSH login", mode, &AUTOSTART_MODES, hint),
                        Field { show_if: Some((0, AUTOSTART_MODES[2].into())), ..Field::new("Users and groups", names, "user names and @group names, such as alice bob @wheel") },
                    ],
                    SSH_TAG,
                )
            }
            _ => return,
        };
        self.origin = self.cur;
        self.dropdown = None;
        self.dialog = Some(dialog);
    }

    /// A setting's form answered: save it (one field on top of the saved settings, so the
    /// others keep their values) and say so; the SSH login change is a plan to preview.
    fn save_setting(&mut self, tag: &str, values: &[String]) -> Option<Act> {
        let get = |i: usize| values.get(i).cloned().unwrap_or_default();
        let mut c = Config::load();
        let what = match tag {
            THEME_TAG => {
                // the Auto fields parse as the settings file has them
                let parsed = Config::parse(&format!("theme={}\nday_theme={}\nnight_theme={}\nday_start={}\nnight_start={}", get(0), get(1), get(2), get(3), get(4)));
                c = Config { theme: parsed.theme, auto: parsed.auto, day_theme: parsed.day_theme, night_theme: parsed.night_theme, day_start: parsed.day_start, night_start: parsed.night_start, ..c };
                if c.auto {
                    // the theme Auto picks now is the one shown; the clock moves it on
                    c.theme = theme_for(&c, local_minutes()).to_string();
                    self.auto_theme = Some(c.clone());
                } else {
                    self.auto_theme = None;
                }
                if let Some(i) = theme_named(&c.theme) {
                    set_theme(i);
                }
                if c.auto { format!("theme auto: {} by day from {:02}:{:02}, {} by night from {:02}:{:02}", c.day_theme, c.day_start / 60, c.day_start % 60, c.night_theme, c.night_start / 60, c.night_start % 60) } else { format!("theme {}", c.theme) }
            }
            START_TAG => {
                c.start = Config::parse(&format!("start={}", get(0))).start;
                format!("opens at {}", c.start)
            }
            SSH_TAG => return self.autostart_change(&get(0), &get(1)),
            SYMBOLS_TAG => {
                c.symbols = crate::glyphs::Tier::parse(&get(0)).map_or("auto", |t| t.name()).to_string();
                let (t, from) = crate::glyphs::from_env(&c.symbols);
                crate::glyphs::set_tier(t);
                format!("symbols {} ({}, from {from})", c.symbols, t.name())
            }
            _ => return None,
        };
        match c.save() {
            Ok(p) => self.set_status(format!("{what} (saved in {p})"), Level::Ok),
            Err(e) => self.set_status(format!("{what}, not saved: {e}"), Level::Warn),
        }
        None
    }

    /// Whether a point is on the terminal panel's screen.
    fn in_term(&self, x: u16, y: u16) -> bool {
        let a = self.term_area.get();
        self.term_open && x >= a.x && x < a.x + a.width && y >= a.y && y < a.y + a.height
    }

    /// Show the terminal panel (starting its shell when there is none) and give it the keyboard,
    /// or hide it; a hidden panel's shell keeps running. Off in --dry-run, where nothing may
    /// change the system.
    fn toggle_terminal(&mut self) {
        if self.term_open {
            self.term_open = false;
            self.term_focus = false;
            return;
        }
        if self.sh.dry_run {
            self.set_status("the terminal is off in --dry-run: commands typed there would change the system".to_string(), Level::Warn);
            return;
        }
        if self.term.as_ref().is_none_or(|t| t.exited) {
            self.term = None;
            self.start_terminal();
            if self.term.is_none() {
                return;
            }
        }
        self.term_open = true;
        self.term_focus = true;
    }

    /// Start the shell, and say so in the journal (who, which shell): commands there run outside
    /// the change engine, so the audit trail at least shows that a shell was used.
    fn start_terminal(&mut self) {
        let a = self.term_area.get();
        let (rows, cols) = if a.width > 0 { (a.height, a.width) } else { (12, 100) };
        match crate::term::Term::spawn(rows, cols) {
            Ok(t) => {
                let who = std::env::var("SUDO_USER").or_else(|_| std::env::var("USER")).unwrap_or_else(|_| "?".into());
                crate::term::journal(&format!("terminal panel: shell started (uid {}, user {who}); commands there aren't recorded as changes", unsafe { libc::getuid() }));
                self.term = Some(t);
            }
            Err(e) => self.set_status(format!("the terminal couldn't start: {e}"), Level::Warn),
        }
    }

    /// Export a system profile: its name and the areas to put in it.
    fn open_profile_export(&mut self) {
        let host: String = crate::util::read("/proc/sys/kernel/hostname").trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        let mut fields = vec![Field::new("Name", host, &format!("letters, digits, - and _; saved as {}/NAME.json", crate::sysprofile::DIR))];
        for (id, what) in crate::sysprofile::AREAS {
            fields.push(Field::check(&format!("Include {id}"), true, what));
        }
        self.origin = self.cur;
        self.dropdown = None;
        self.dialog = Some(Dialog::Form { title: "Export a system profile".into(), fields, focus: 0, tag: PROFILE_EXPORT_TAG, error: String::new(), edit: false });
    }

    /// Load a system profile: which file, and what of it.
    fn open_profile_load(&mut self) {
        let (saved, none): (Vec<String>, String) = match crate::sysprofile::list(crate::sysprofile::DIR) {
            Ok(l) => (l.into_iter().map(|(p, _)| p).collect(), format!("none saved in {} yet", crate::sysprofile::DIR)),
            Err(e) => (Vec::new(), e),
        };
        let file = if saved.is_empty() {
            Field::new("Profile file", "", &format!("the path of a profile (.json); {none}"))
        } else {
            let refs: Vec<&str> = saved.iter().map(String::as_str).collect();
            Field::choice("Profile file", refs[0], &refs, &format!("saved in {}; another file: ctrlpanel profile load FILE", crate::sysprofile::DIR))
        };
        let fields = vec![
            file,
            Field::choice("Load", "settings, checks, modules, holds, limits", &["settings, checks, modules, holds, limits", "firewall rules"], "firewall rules load as their own change, which waits to be kept"),
        ];
        self.origin = self.cur;
        self.dropdown = None;
        self.dialog = Some(Dialog::Form { title: "Load a system profile".into(), fields, focus: 0, tag: PROFILE_LOAD_TAG, error: String::new(), edit: false });
    }

    /// The Report form: which section (or the full report, `section` chosen to start with) and
    /// where to save it.
    fn open_report(&mut self, section: &str) {
        let mut choices: Vec<String> = vec!["full: every section".into()];
        choices.extend(crate::report::SECTIONS.iter().map(|(id, t)| format!("{id}: {t}")));
        let refs: Vec<&str> = choices.iter().map(String::as_str).collect();
        let first = refs.iter().copied().find(|c| c.split(':').next() == Some(section)).unwrap_or(refs[0]);
        let fields = vec![
            Field::choice("Report", first, &refs, "a Markdown snapshot: tables, usage bars, and the firewall's traffic path as a Mermaid diagram"),
            Field::new("Save in", crate::report::default_dir(), "a folder; the file is named after the section, the host and the time, mode 0600"),
        ];
        self.origin = self.cur;
        self.dropdown = None;
        self.dialog = Some(Dialog::Form { title: "Report".into(), fields, focus: 0, tag: REPORT_TAG, error: String::new(), edit: false });
    }

    /// Apply and save what the Settings form holds.
    /// The plan that brings opening on SSH logins to what Settings now says, if that differs
    /// from how it is.
    fn autostart_change(&self, mode: &str, names: &str) -> Option<Act> {
        use crate::sys::autostart;
        let ctx = crate::security::Ctx::system(self.sh.distro.family);
        let now = autostart::status(&ctx).who;
        let want = match mode {
            m if m == AUTOSTART_MODES[0] => None,
            m if m == AUTOSTART_MODES[1] => Some(Ok(autostart::Who { all: true, ..Default::default() })),
            m if m == AUTOSTART_MODES[2] => Some(autostart::parse_who(names)),
            _ => return None,
        };
        match (want, &now) {
            (None, None) => None,
            (None, Some(_)) => Some(Act::plan(autostart::off_plan(&ctx))),
            (Some(Err(e)), _) => Some(Act::warn(format!("Open on SSH login: {e}"))),
            (Some(Ok(w)), Some(n)) if &w == n => None,
            (Some(Ok(w)), _) => Some(Act::plan(autostart::on_plan(&ctx, &w))),
        }
    }

    // --------------------------------------------------------------------------- drawing

    /// Draw one frame: header, sidebar, the current view, status and key hints, then the dialog.
    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        f.render_widget(Block::new().style(Style::new().bg(BG).fg(FG)), area);
        // Below this size the layout doesn't fit: say so rather than draw a broken screen. (`fit`
        // relies on the 17 rows too.)
        // Clicks act only on what this frame draws: none when the panel doesn't fit.
        clear_hits();
        crate::refs::new_frame();
        self.addresses.clear();
        self.too_small.set(area.width < 60 || area.height < 17);
        if area.width < 60 || area.height < 17 {
            f.render_widget(Paragraph::new("ctrlpanel needs at least 60x17; enlarge the terminal (q quits)").style(fg(YELLOW)).wrap(Wrap { trim: true }), area);
            return;
        }
        // Everything drawn below registers what a click on it does, and takes the colour of the
        // section on screen.
        clear_hits();
        set_section(section_color(self.cur));
        // Rows: the header (a padded bar), the body, the status line, the key hints (padded too).
        // The body is a 22-column sidebar, a one-column gutter and the view.
        // The status line is a bordered box when the terminal has the rows for it.
        let sh_rows = if area.height >= 24 { 3 } else { 1 };
        // The key bar: one row of keys, padded; two when they don't fit on one, three where the
        // terminal has the rows for it (bar_plan says what it does with keys that still don't fit).
        let main_keys = self.dialog.is_none() && !(self.term_open && self.term_focus);
        let (bar_name, bar_keys) = bar_plan(self.bar_items(), area.width, if area.height >= 30 { 3 } else { 2 }, main_keys);
        let bar_lines = bar_keys.len().max(1) as u16;
        let [header, mut body, status, hints] = Layout::vertical([Constraint::Length(3), Constraint::Min(5), Constraint::Length(sh_rows), Constraint::Length(bar_lines + 2)]).areas(area);
        // the terminal panel, when shown, takes the lower two fifths of the body
        if self.term_open && body.height >= 14 {
            let th = (body.height * 2 / 5).max(8);
            let [top, panel] = Layout::vertical([Constraint::Min(6), Constraint::Length(th)]).areas(body);
            body = top;
            self.draw_terminal(f, panel);
        }
        let [side, _, mut main] = Layout::horizontal([Constraint::Length(side_width(area.width)), Constraint::Length(1), Constraint::Min(30)]).areas(body);
        f.render_widget(Block::new().style(Style::new().bg(PANEL)), header);
        // the mark at the top left, the header's full height; a click on it opens About
        let mark = Rect { x: header.x + 2, y: header.y, width: (crate::logo::MINI_W as u16).min(header.width.saturating_sub(2)), height: header.height.min(3) };
        f.render_widget(Paragraph::new(crate::logo::mini()), mark);
        hit(mark, Hit::About);
        let after = mark.x + mark.width + 1 - header.x;
        // the host and the live meters beside the mark (see draw_header)
        let row = |y: u16| Rect { x: header.x + after + 1, y: header.y + y, width: header.width.saturating_sub(after + 2), height: 1 };
        self.draw_header(f, [row(0), row(1), row(2)]);
        self.draw_sidebar(f, side);
        // The section's tabs, then the toolbar of its table, then the section itself.
        // (The built-in sections list their sub-sections in the sidebar tree; an app's section
        // keeps its tabs on top.)
        if !self.views[self.cur].tabs().is_empty() && self.cur >= self.fixed {
            let [t, rest] = Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).areas(main);
            self.draw_tabs(f, t);
            main = rest;
        }
        // The toolbar holds the filter, the on/off toggles and the sort; actions are in the key bar.
        let mut chips: Vec<Chip> = self.views[self.cur].chips().into_iter().filter(|c| !c.button).collect();
        // A sub-section's pages (auditd's rules, files, samples) get the "Show" bar an app's tabs
        // have, above the filter, so every set of tabs looks and works the same; a short window
        // keeps them in the toolbar's row instead.
        if chips.iter().any(|c| c.tab > 0) && main.height >= 14 {
            let (pages, rest): (Vec<Chip>, Vec<Chip>) = chips.into_iter().partition(|c| c.tab > 0);
            chips = rest;
            let tabs: Vec<(String, bool, Hit, u8)> = pages.iter().map(|c| (c.label.clone(), c.on, Hit::Key(c.key), c.tab)).collect();
            let [t, rest] = Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).areas(main);
            let how = if tabs.iter().any(|(l, ..)| l.ends_with(')')) { "the key in brackets, or click a tab" } else { "click a tab" };
            self.draw_show_bar(f, t, &tabs, how, "");
            main = rest;
        }
        // the section's note (what needs root, counts...), shown beside its tabs before
        let note = if self.cur < self.fixed { self.views[self.cur].tab_note(&self.sh) } else { String::new() };
        if !note.is_empty() && self.views[self.cur].table().is_none() && chips.is_empty() {
            let [t, rest] = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(main);
            f.render_widget(Paragraph::new(Span::styled(format!(" {note}"), fg(YELLOW))), t);
            main = rest;
        }
        self.toolbar_note = note;
        if self.views[self.cur].table().is_some() || !chips.is_empty() {
            // with room, a blank row under the tabs, then the bar in a frame of its own (three
            // rows, as the band and its gap took before; four when a section's pages get a row
            // of tabs over the filter); a short window gets it on one row
            let rows = if chips.iter().any(|c| c.tab > 0) && self.views[self.cur].table().is_some() { 4 } else { 3 };
            if main.height >= 22 {
                let [_, t, rest] = Layout::vertical([Constraint::Length(1), Constraint::Length(rows), Constraint::Min(3)]).areas(main);
                self.draw_toolbar(f, t, chips);
                main = rest;
            } else {
                let [t, rest] = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(main);
                self.draw_toolbar(f, t, chips);
                main = rest;
            }
        }
        self.views[self.cur].draw(f, main, &self.sh);
        self.view_area = main;
        if let Some((clip, file)) = self.copy_screen.take() {
            let b = f.buffer_mut();
            let mut text = String::new();
            for y in main.y..main.y + main.height {
                let line: String = (main.x..main.x + main.width).map(|x| b[(x, y)].symbol().to_string()).collect();
                text.push_str(line.trim_end());
                text.push('\n');
            }
            self.deliver(text, clip, file);
        }
        self.draw_status(f, status);
        // A dialog takes every click: one that only shows something closes on a click beside it,
        // one that waits for an answer ignores it.
        if let Some(d) = &self.dialog {
            // The view behind fades toward the background, over a fifth of a second (at once with
            // motion off): the theme first, so the fade is of the colours on screen.
            let since = self.dialog_since.get().unwrap_or_else(Instant::now);
            self.dialog_since.set(Some(since));
            let t = if motion() { (since.elapsed().as_secs_f64() / 0.1).min(1.0) } else { 1.0 };
            if t < 1.0 {
                set_moving();
            }
            recolor(f.buffer_mut());
            fade(f.buffer_mut(), 0.55 * t);
            clear_hits();
            // above the key bar, which is drawn over whatever reaches it
            let boxes = Rect { height: area.height.saturating_sub(hints.height), ..area };
            let depth = self.back.len().min(4);
            if self.back.is_empty() {
                let shows = matches!(d, Dialog::Detail { .. } | Dialog::Link { .. });
                hit(area, if shows { Hit::Close } else { Hit::Inert });
            } else {
                // the boxes underneath, each a step down and to the right of the one before and
                // faded back, then the top one; their buttons aren't clickable, and a click beside
                // the top box goes back to the one under it
                let lower = std::mem::take(&mut self.back);
                let top = self.dialog.take();
                let dropdown = self.dropdown.take();
                let scrolled = (self.form_top, self.form_follow);
                self.form_follow = true;
                let mut kept = Vec::with_capacity(lower.len());
                for (i, d) in lower.into_iter().enumerate() {
                    self.dialog = Some(d);
                    self.draw_dialog(f, stack_area(boxes, i));
                    if let Some(d) = self.dialog.take() {
                        kept.push(d);
                    }
                    fade(f.buffer_mut(), 0.45);
                }
                self.back = kept;
                self.dialog = top;
                self.dropdown = dropdown;
                (self.form_top, self.form_follow) = scrolled;
                clear_hits();
                hit(area, Hit::Key(KeyCode::Esc));
            }
            STACKED.with(|s| s.set(depth > 0));
            self.draw_dialog(f, stack_area(boxes, depth));
            STACKED.with(|s| s.set(false));
        }
        if self.dialog.is_none() {
            self.dialog_since.set(None);
        }
        self.draw_hints(f, hints, bar_name, bar_keys);
        // the documentation addresses on screen: a click opens one (see refs)
        // (found now: with the symbols of a plain terminal a scrollbar's arrow is a letter)
        self.addresses = crate::refs::on_screen(f.buffer_mut(), self.dialog_links());
        for (x, y, w, url) in self.addresses.clone() {
            // one behind a box, or in the terminal panel, stays text
            if matches!(hit_at(x, y), Some(Hit::Close | Hit::Terminal | Hit::EditorText)) || matches!(hit_at(x, y), Some(Hit::Key(KeyCode::Esc))) {
                continue;
            }
            for i in 0..w {
                f.buffer_mut()[(x + i, y)].modifier.insert(Modifier::UNDERLINED);
            }
            hit(Rect { x, y, width: w, height: 1 }, Hit::Url(url));
        }
        // the colour theme, over everything drawn (the faded backdrop has its colours already),
        // then the decorated themes' background and bars
        recolor(f.buffer_mut());
        decorate(f.buffer_mut());
    }

    /// The selected row's action bar: just under the row (above it near the bottom), the row's
    /// The section's tabs, three rows: filled tab boxes two rows tall (the current one bright
    /// and bold, marked ▸; a click anywhere on a box opens it), then a rule with a heavy
    /// underline below the current tab. ← → step through them.
    fn draw_tabs(&self, f: &mut Frame, area: Rect) {
        let v = &self.views[self.cur];
        let cur = v.tab();
        let tabs: Vec<(String, bool, Hit, u8)> = v.tabs().iter().enumerate().map(|(i, n)| (n.to_string(), i == cur, Hit::Tab(i), 1)).collect();
        self.draw_show_bar(f, area, &tabs, "← → or click a tab", &v.tab_note(&self.sh));
    }

    /// A row of tabs in a "Show" frame: an app's tabs, and the pages of a section's sub-section
    /// (auditd's rules, files and samples), drawn alike. The shown tab is filled in the section's
    /// colour with its underline on the frame's lower edge; each is (name, shown, what a click
    /// does, its set: sets are parted by a bar).
    fn draw_show_bar(&self, f: &mut Frame, area: Rect, tabs: &[(String, bool, Hit, u8)], hint: &str, note: &str) {
        let block = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(ACCENT)).title(Span::styled(" Show ", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))).style(Style::new().bg(PANEL));
        let inner = block.inner(area);
        f.render_widget(block, area);
        let strip = Rect { height: 1, ..inner };
        let mut parts = vec![(Span::raw(" "), None)];
        // where the current tab sits, for the underline (from the frame's left edge)
        let (mut x, mut under, mut set) = (2usize, (0usize, 0usize), 0u8);
        for (n, on, h, s) in tabs {
            if set != 0 && *s != set {
                parts.push((Span::styled("│ ", Style::new().fg(DIM).bg(PANEL)), None));
                x += 2;
            }
            set = *s;
            let (text, style) = if *on {
                (format!(" ▸ {n}  "), Style::new().fg(BG).bg(section()).add_modifier(Modifier::BOLD))
            } else {
                (format!("   {n}  "), Style::new().fg(FG).bg(SEL))
            };
            let w = text.chars().count();
            if *on {
                under = (x, w);
            }
            parts.push((Span::styled(text, style), Some(h.clone())));
            parts.push((Span::raw(" "), None));
            x += w + 1;
        }
        parts.push((Span::styled(format!(" {hint} "), Style::new().fg(MUTED).bg(PANEL)), None));
        if !note.is_empty() {
            parts.push((Span::styled(format!("  {note}"), Style::new().fg(YELLOW).bg(PANEL)), None));
        }
        clickable_line(f, strip, parts, Style::new().bg(PANEL));
        if area.height < 3 {
            return;
        }
        // the underline slides from where it was to the current tab (a new section starts it in place)
        let w = area.width.saturating_sub(2) as usize;
        let (px, pw, sec) = self.tab_line.get();
        let (nx, nw) = if sec == self.cur { (ease(px, under.0 as f64), ease(pw, under.1 as f64)) } else { (under.0 as f64, under.1 as f64) };
        self.tab_line.set((nx, nw, self.cur));
        let (ux, uw) = ((nx.round() as usize).saturating_sub(1).min(w), nw.round() as usize);
        let uw = uw.min(w.saturating_sub(ux));
        let edge = Rect { x: area.x + 1 + ux as u16, y: area.y + area.height - 1, width: uw as u16, height: 1 };
        f.render_widget(Paragraph::new(Span::styled("━".repeat(uw), Style::new().fg(section()).bg(PANEL))), edge);
    }

    /// The toolbar over a section's table: the filter box (click or /), how many rows match, the
    /// section's toggles, and the sort (click a column header, or < and >).
    fn draw_toolbar(&mut self, f: &mut Frame, area: Rect, chips: Vec<Chip>) {
        // a section's pages are tabs on a row of their own; the rest are toggles beside the filter
        let (tabs, chips): (Vec<Chip>, Vec<Chip>) = chips.into_iter().partition(|c| c.tab > 0);
        let filtering = self.filtering;
        let info = self.views[self.cur].table().map(|t| (t.filter.clone(), t.counts().0, t.counts().1, t.sort_label()));
        // a key as the key bar draws it, a label, a value in a box of its own
        let cap = |k: &str, h: Option<Hit>| (Span::styled(format!(" {k} "), Style::new().fg(BG).bg(ACCENT).add_modifier(Modifier::BOLD)), h);
        let label = |t: &str, h: Option<Hit>| (Span::styled(format!("{t} "), Style::new().fg(FG).bg(PANEL).add_modifier(Modifier::BOLD)), h);
        let value = |t: String, h: Option<Hit>| (Span::styled(format!(" {t} "), Style::new().fg(FG).bg(BG).add_modifier(Modifier::BOLD)), h);
        let quiet = |t: &str, h: Option<Hit>| (Span::styled(t.to_string(), Style::new().fg(MUTED).bg(PANEL)), h);
        let sep = || (Span::styled(" │ ", Style::new().fg(DIM).bg(PANEL)), None);
        // the parts, then the same without the explanations when the row is too narrow for them
        let build = |explain: bool| -> Vec<(Span<'static>, Option<Hit>)> {
            let mut parts: Vec<(Span<'static>, Option<Hit>)> = vec![(Span::raw(" "), None)];
            if let Some((filter, shown, total, sort)) = &info {
                parts.push(label("Filter", Some(Hit::Filter)));
                let text = if filtering {
                    format!("{filter}█")
                } else if filter.is_empty() {
                    "type to filter…".to_string()
                } else {
                    filter.clone()
                };
                let pad = 18usize.saturating_sub(text.chars().count());
                let style = if filtering {
                    Style::new().fg(FG).bg(SEL).add_modifier(Modifier::BOLD)
                } else if filter.is_empty() {
                    Style::new().fg(MUTED).bg(BG)
                } else {
                    Style::new().fg(ACCENT).bg(BG).add_modifier(Modifier::BOLD)
                };
                parts.push((Span::styled(format!(" {text}{} ", " ".repeat(pad)), style), Some(Hit::Filter)));
                parts.push((Span::raw(" "), None));
                if filter.is_empty() || filtering {
                    parts.push(cap("/", Some(Hit::Filter)));
                } else {
                    parts.push((Span::styled(format!(" {shown} of {total} "), Style::new().fg(ACCENT).bg(PANEL).add_modifier(Modifier::BOLD)), None));
                    parts.push(cap("Esc", Some(Hit::Key(KeyCode::Esc))));
                    if explain {
                        parts.push(quiet(" clear", Some(Hit::Key(KeyCode::Esc))));
                    }
                }
                for c in &chips {
                    parts.push(sep());
                    if let KeyCode::Char(k) = c.key {
                        parts.push(cap(&k.to_string(), Some(Hit::Key(c.key))));
                        parts.push((Span::raw(" "), None));
                    }
                    parts.push(chip_span(c));
                }
                parts.push(sep());
                parts.push(label("Sort", Some(Hit::Key(KeyCode::Char('>')))));
                parts.push(value(sort.clone(), Some(Hit::Key(KeyCode::Char('>')))));
                parts.push((Span::raw(" "), None));
                parts.push(cap("<", Some(Hit::Key(KeyCode::Char('<')))));
                parts.push(cap(">", Some(Hit::Key(KeyCode::Char('>')))));
                if explain {
                    parts.push(quiet(" or click a column", None));
                }
                parts.push(sep());
                parts.push(label("Columns", Some(Hit::Key(KeyCode::Char('W')))));
                parts.push(value(if wide() { "full width".into() } else { "fit".into() }, Some(Hit::Key(KeyCode::Char('W')))));
                parts.push((Span::raw(" "), None));
                parts.push(cap("W", Some(Hit::Key(KeyCode::Char('W')))));
                if !self.toolbar_note.is_empty() {
                    parts.push((Span::styled(format!("   {}", self.toolbar_note), Style::new().fg(YELLOW).bg(PANEL)), None));
                }
            } else {
                for c in &chips {
                    if let KeyCode::Char(k) = c.key {
                        parts.push(cap(&k.to_string(), Some(Hit::Key(c.key))));
                        parts.push((Span::raw(" "), None));
                    }
                    parts.push(chip_span(c));
                    parts.push((Span::raw("  "), None));
                }
            }
            parts
        };
        // the pages: "Show", then each set of tabs, the one shown filled in the section's colour
        let tab_parts = |keys: bool| -> Vec<(Span<'static>, Option<Hit>)> {
            let mut parts: Vec<(Span<'static>, Option<Hit>)> = vec![(Span::raw(" "), None), label("Show  ", None)];
            let mut set = 0;
            for c in &tabs {
                if set != 0 && c.tab != set {
                    parts.push(sep());
                }
                set = c.tab;
                parts.extend(tab_spans(c, keys));
                parts.push((Span::styled(" ", Style::new().bg(PANEL)), None));
            }
            parts
        };
        // the tabs with their keys when they fit, else their names alone
        let tabs_fit = |w: u16| {
            let full = tab_parts(true);
            if full.iter().map(|(s, _)| s.width()).sum::<usize>() <= w as usize { full } else { tab_parts(false) }
        };
        // framed when there is room: the frame and its title say what the row is for
        let (tab_row, row) = if area.height >= 3 {
            let title = if info.is_some() { " Find and arrange " } else { " Show " };
            let block = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(ACCENT)).title(Span::styled(title, Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))).style(Style::new().bg(PANEL));
            let inner = block.inner(area);
            f.render_widget(block, area);
            if !tabs.is_empty() && info.is_some() && inner.height >= 2 {
                (Some(Rect { height: 1, ..inner }), Rect { y: inner.y + 1, height: 1, ..inner })
            } else {
                (None, Rect { height: 1, ..inner })
            }
        } else {
            (None, area)
        };
        let full = build(true);
        let width: usize = full.iter().map(|(s, _)| s.width()).sum();
        let mut parts = if width > row.width as usize { build(false) } else { full };
        // the note comes last: what doesn't fit of it goes at a word, and shows that it does
        if info.is_some() && !self.toolbar_note.is_empty() && let Some((note, _)) = parts.pop() {
            let room = (row.width as usize).saturating_sub(parts.iter().map(|(s, _)| s.width()).sum::<usize>() + 3);
            let text = toolbar_note(&self.toolbar_note, room);
            if !text.is_empty() {
                parts.push((Span::styled(format!("   {text}"), note.style), None));
            }
        }
        match tab_row {
            Some(t) => clickable_line(f, t, tabs_fit(t.width), Style::new().bg(PANEL)),
            // one row: the tabs first, the filter after them
            None if !tabs.is_empty() => {
                let mut v = tabs_fit(row.width);
                if info.is_some() || !chips.is_empty() {
                    v.push(sep());
                    v.extend(parts.into_iter().skip(1));
                }
                parts = v;
            }
            None => {}
        }
        clickable_line(f, row, parts, Style::new().bg(PANEL));
    }

    /// The top bar: name, host, distribution (with a note when its family is less tested), kernel
    /// and uptime on the left; About, the dry-run and root markers and the local time on the right.
    /// The header's two ends: on the left the panel's name, then the host, the distribution,
    /// the kernel and the uptime with the same separator between each; on the right DRY RUN,
    /// root or read-only, and the clock. `room` is the width the left end may take: short of it,
    /// the family's test note goes first.
    fn header_ends(&self, room: usize) -> (Vec<Span<'static>>, Vec<Span<'static>>) {
        let (host, kernel, up) = header_facts();
        let up = fmt_duration(up);
        let fam = self.sh.distro.family;
        // the segments after the name, the first to go last when short of room: the host, the
        // distribution, the uptime, the kernel
        // (sethostname(2) accepts any bytes, escape sequences included, so the name is sanitized)
        let mut segs: Vec<(u8, Span<'static>)> = vec![
            (3, Span::styled(sanitize(&host), bold(FG))),
            (2, Span::styled(self.sh.distro.name.clone(), fg(ACCENT))),
            (0, Span::styled(kernel, fg(MUTED))),
            (1, Span::styled(format!("up {up}"), fg(MUTED))),
        ];
        let build = |segs: &[(u8, Span<'static>)]| {
            let mut v = vec![Span::styled(" ctrlpanel ", Style::new().fg(BG).bg(ACCENT).add_modifier(Modifier::BOLD))];
            for (i, (_, s)) in segs.iter().enumerate() {
                v.push(Span::styled(if i == 0 { "  " } else { "  ·  " }, fg(DIM)));
                v.push(s.clone());
            }
            v
        };
        let width = |v: &[Span]| v.iter().map(Span::width).sum::<usize>();
        while width(&build(&segs)) > room && segs.len() > 1 {
            let lowest = segs.iter().enumerate().min_by_key(|(_, (rank, _))| *rank).map_or(0, |(i, _)| i);
            segs.remove(lowest);
        }
        let mut left = build(&segs);
        if let Some(note) = fam.test_note() {
            let n = Span::styled(format!("  ({}: {note})", fam.label()), fg(YELLOW));
            if width(&left) + n.width() <= room {
                left.push(n);
            }
        }
        let right = vec![
            if self.sh.dry_run { Span::styled(" DRY RUN ", Style::new().fg(BG).bg(YELLOW).add_modifier(Modifier::BOLD)) } else { Span::raw("") },
            Span::raw(if self.sh.dry_run { " " } else { "" }),
            if self.sh.is_root { Span::styled(" root ", Style::new().fg(BG).bg(RED).add_modifier(Modifier::BOLD)) } else { Span::styled(" read-only ", Style::new().fg(BG).bg(MUTED)) },
            Span::styled(format!("  {} ", local_time()), bold(FG)),
        ];
        (left, right)
    }

    /// The header beside the mark: on one row when the host, the meters and the markers fit
    /// side by side (the meters spread over the room between), else the host on the first row
    /// and the meters spread over the whole second one.
    fn draw_header(&self, f: &mut Frame, rows: [Rect; 3]) {
        let width = |v: &[Span]| v.iter().map(Span::width).sum::<usize>();
        let full = rows[1].width as usize;
        // the left end gets what the right one leaves, less a gap of two
        let (_, right) = self.header_ends(full);
        let room = full.saturating_sub(right.iter().map(Span::width).sum::<usize>() + 2);
        let (left, right) = self.header_ends(room);
        let (lw, rw) = (width(&left), width(&right));
        let meters = crate::meters::min_width(&self.meters);
        let one_line = lw + 4 + meters + 4 + rw <= full;
        let (id_row, meter_row) = if one_line { (rows[1], rows[1]) } else { (rows[0], rows[1]) };
        let r = Rect { x: id_row.x + id_row.width.saturating_sub(rw as u16), width: (rw as u16).min(id_row.width), ..id_row };
        f.render_widget(Paragraph::new(Line::from(left)).style(Style::new().bg(PANEL)), Rect { width: (lw as u16).min(id_row.width), ..id_row });
        f.render_widget(Paragraph::new(Line::from(right)).style(Style::new().bg(PANEL)), r);
        if !self.sh.is_root {
            // after the DRY RUN label when there is one
            let x = if self.sh.dry_run { 10 } else { 0 };
            hit(Rect { x: r.x + x, y: r.y, width: 11u16.min(r.width.saturating_sub(x)), height: 1 }, Hit::ReadOnly);
        }
        let m = if one_line {
            // between the two ends, four columns from each
            let x = meter_row.x + lw as u16 + 4;
            Rect { x, width: (meter_row.width as usize).saturating_sub(lw + rw + 8) as u16, ..meter_row }
        } else {
            meter_row
        };
        crate::meters::draw(f, m, &self.meters);
    }

    /// The terminal panel: a bordered screen of the shell, lit when it has the keyboard.
    fn draw_terminal(&mut self, f: &mut Frame, area: Rect) {
        let on = self.term_focus && self.dialog.is_none();
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "sh".into());
        let title = format!(" Terminal ({shell}) · runs outside the change engine: not previewed or recorded · {} ", if on { "Ctrl-] back to the panel · F12 hides" } else { "click to type · F12 hides" });
        let b = Block::bordered().border_type(BorderType::Rounded).border_style(fg(if on { ACCENT } else { BORDER })).title(Span::styled(title, if on { bold(ACCENT) } else { fg(MUTED) })).style(Style::new().bg(BG));
        let inner = b.inner(area);
        f.render_widget(b, area);
        self.term_area.set(inner);
        hit(inner, Hit::Terminal);
        let Some(t) = &mut self.term else { return };
        t.resize(inner.height, inner.width);
        let cursor = t.render(f.buffer_mut(), inner, FG, BG);
        if t.exited {
            let y = inner.y + inner.height.saturating_sub(1);
            f.render_widget(Paragraph::new(Span::styled(" the shell ended: Enter starts a new one, F12 hides ", Style::new().fg(BG).bg(YELLOW))), Rect { y, height: 1, ..inner });
        } else if t.parser.screen().scrollback() > 0 {
            let s = format!(" history: {} lines up (Shift+PgDn, or type, to return) ", t.parser.screen().scrollback());
            f.render_widget(Paragraph::new(Span::styled(s, Style::new().fg(BG).bg(MUTED))), Rect { height: 1, ..inner });
        }
        if on && let Some((x, y)) = cursor {
            f.set_cursor_position((x, y));
        }
    }

    /// The section list with each one's key and badge, scrolled to keep the current section in
    /// view; the discovered apps follow an "Apps" separator.
    fn draw_sidebar(&mut self, f: &mut Frame, area: Rect) {
        const KEYS: [&str; 17] = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "-", "=", "+", "*", "!", "@", ","];
        let w = area.width.saturating_sub(2) as usize;
        let rows = self.side_rows();
        let height = area.height.saturating_sub(2) as usize;
        // keep the current section (and its current sub-section) in view
        let cur_tab = self.views[self.cur].tab();
        let pos = rows.iter().position(|r| *r == Side::Sub(self.cur, cur_tab)).or_else(|| rows.iter().position(|r| *r == Side::Section(self.cur))).unwrap_or(0);
        if pos < self.side_offset {
            self.side_offset = pos.saturating_sub(1);
        } else if height > 0 && pos >= self.side_offset + height {
            self.side_offset = pos + 1 - height;
        }
        self.side_offset = self.side_offset.min(rows.len().saturating_sub(height));
        for (j, r) in rows.iter().skip(self.side_offset).take(height).enumerate() {
            let at = Rect { x: area.x + 1, y: area.y + 1 + j as u16, width: area.width.saturating_sub(2), height: 1 };
            match r {
                Side::Section(i) => hit(at, Hit::Section(*i)),
                Side::Sub(i, t) => hit(at, Hit::Open(*i, *t)),
                Side::Apps => {}
            }
        }
        let shown: Vec<&Side> = rows.iter().skip(self.side_offset).take(height).collect();
        let lines: Vec<Line> = shown
            .iter()
            .map(|r| match **r {
                Side::Apps => {
                    let label = " Apps ";
                    Line::from(Span::styled(format!("{label}{}", "─".repeat(w.saturating_sub(label.len()))), fg(DIM)))
                }
                // a sub-section: a tree branch, the current one marked and in the section's colour
                Side::Sub(i, t) => {
                    let name = self.views[i].tabs().get(t).copied().unwrap_or("");
                    let on = t == cur_tab;
                    let sc = section_color(i);
                    let branch = tree_branch(self.views[i].as_ref(), t);
                    let label = crate::util::ellipsize(name, w.saturating_sub(branch.chars().count() + 2));
                    let text = format!("{}{label}", if on { "▸ " } else { "" });
                    let pad = w.saturating_sub(branch.chars().count() + text.chars().count());
                    // the sidebar's cursor on it: filled, as a selected section is
                    let cursor = on && self.side_on_sub && self.side_focus;
                    let style = if cursor {
                        Style::new().bg(sc).fg(BG).add_modifier(Modifier::BOLD)
                    } else if on {
                        Style::new().fg(sc).bg(SEL).add_modifier(Modifier::BOLD)
                    } else {
                        fg(MUTED)
                    };
                    Line::from(vec![Span::styled(branch, fg(sc)), Span::styled(format!("{text}{}", " ".repeat(pad)), style)])
                }
                Side::Section(i) => {
                    let v = &self.views[i];
                    let sel = i == self.cur;
                    // the current section filled with its colour (outlined in it while the cursor is on
                    // one of its sub-sections); the others with their key in it
                    let sc = section_color(i);
                    let base = if sel && self.side_on_sub && self.side_focus {
                        Style::new().fg(sc).bg(SEL).add_modifier(Modifier::BOLD)
                    } else if sel {
                        Style::new().bg(sc).fg(BG).add_modifier(Modifier::BOLD)
                    } else {
                        Style::new().fg(FG)
                    };
                    let badge = v.badge(&self.sh);
                    let bw = badge.as_ref().map_or(0, |(b, _)| b.chars().count() + 1);
                    // The label's room: the width minus the key column and the badge. A longer label is cut,
                    // with an ellipsis as its last character.
                    let room = w.saturating_sub(4 + bw);
                    let full = v.label();
                    let label: String = if full.chars().count() > room && room > 1 { full.chars().take(room - 1).chain(['…']).collect() } else { full.chars().take(room).collect() };
                    let key = format!(" {} ", KEYS.get(i).unwrap_or(&" "));
                    let name = format!("{key}{label}");
                    let mut spans = vec![Span::styled(key, if sel { base } else { bold(sc) }), Span::styled(label.clone(), base)];
                    let pad = w.saturating_sub(name.chars().count() + bw);
                    spans.push(Span::styled(" ".repeat(pad), base));
                    if let Some((b, c)) = badge {
                        spans.push(Span::styled(format!("{b} "), if sel { base.fg(c) } else { Style::new().fg(c) }));
                    }
                    Line::from(spans)
                }
            })
            .collect();
        // When the list scrolls, the title says where the current section is.
        let title = if rows.len() > height { format!("Sections {}/{}", self.cur + 1, self.views.len()) } else { "Sections".to_string() };
        f.render_widget(Paragraph::new(lines).block(block(&title, self.side_focus && self.dialog.is_none())), area);
    }

    /// The status line: help while filtering, else the last message, dimmed after 12 seconds.
    fn draw_status(&self, f: &mut Frame, area: Rect) {
        if let Some((s, ..)) = &self.status {
            crate::refs::drawn(s);
        }
        // The box's colour: the filter's, the message's level, or dim with nothing to say.
        let (edge, fresh) = if self.filtering {
            (ACCENT, false)
        } else {
            match &self.status {
                Some((_, l, t)) if t.elapsed() <= Duration::from_secs(12) => (if matches!(l, Level::Info | Level::Work) { ACCENT } else { l.color() }, t.elapsed() < Duration::from_millis(700)),
                _ => (DIM, false),
            }
        };
        let line = if self.filtering {
            Line::from(vec![Span::styled(" filter: ", bold(ACCENT)), Span::styled("type to narrow the list, Enter keeps it, Esc clears", fg(MUTED))])
        } else {
            match &self.status {
                // A new message flashes for a moment (so the same message again still shows that a key
                // did something), then reads normally, and dims after 12 seconds.
                Some((s, l, t)) => {
                    let age = t.elapsed();
                    let style = if age < Duration::from_millis(700) {
                        Style::new().fg(BG).bg(l.color()).add_modifier(Modifier::BOLD)
                    } else if age > Duration::from_secs(12) {
                        fg(DIM)
                    } else {
                        fg(l.color())
                    };
                    // the files it names are underlined: a click opens one
                    let mut spans = vec![Span::styled(" ", style)];
                    let mut at = 0;
                    for (a, b, _) in status_paths(s) {
                        spans.push(Span::styled(s[at..a].to_string(), style));
                        spans.push(Span::styled(s[a..b].to_string(), style.add_modifier(Modifier::UNDERLINED)));
                        at = b;
                    }
                    spans.push(Span::styled(format!("{} ", &s[at..]), style));
                    Line::from(spans)
                }
                None => Line::from(Span::styled(" ready ", fg(DIM))),
            }
        };
        if area.height < 3 {
            f.render_widget(Paragraph::new(line).style(Style::new().bg(BG)), area);
            return;
        }
        // A rounded box in the message's colour, thick while the message is new, with the
        // message inside.
        let block = Block::bordered()
            .border_type(if fresh { BorderType::Thick } else { BorderType::Rounded })
            .border_style(fg(edge))
            .title(Span::styled(" status ", if edge == DIM { fg(DIM) } else { Style::new().fg(BG).bg(edge).add_modifier(Modifier::BOLD) }))
            .style(Style::new().bg(BG));
        let inner = block.inner(area);
        f.render_widget(block, area);
        f.render_widget(Paragraph::new(line).style(Style::new().bg(BG)), inner);
        // a click on the message copies it; on a file it names, opens that (drawn last, wins)
        if let Some((s, _, _)) = &self.status
            && !self.filtering
            && inner.height > 0
        {
            hit(Rect { height: 1, ..inner }, Hit::CopyStatus);
            for (a, b, path) in status_paths(s) {
                let x = inner.x + 1 + Span::raw(&s[..a]).width() as u16;
                let w = (Span::raw(&s[a..b]).width() as u16).min((inner.x + inner.width).saturating_sub(x));
                if w > 0 {
                    hit(Rect { x, y: inner.y, width: w, height: 1 }, Hit::File(path));
                }
            }
        }
    }

    /// The bottom bar: the keys that work right now (the dialog's, or the view's and the global
    /// What the key bar shows: with a dialog open, its keys; otherwise the selected row's name
    /// (when the section has a table) and every action of the section: its keys, and any toolbar
    /// button whose key the keys don't list, then help and quit.
    fn bar_items(&mut self) -> Vec<BarItem> {
        let mut hints: Vec<(&str, &str)> = match &self.dialog {
            Some(Dialog::Confirm { .. }) => vec![("y", "apply"), ("n/Esc", if self.back.is_empty() { "cancel" } else { "back" }), ("↑↓ PgUp PgDn", "scroll")],
            Some(Dialog::Rollback { .. }) => vec![("y", "roll back"), ("n/Esc", if self.back.is_empty() { "cancel" } else { "back" }), ("↑↓ PgUp PgDn", "scroll")],
            Some(Dialog::Busy { .. }) => vec![("", "working… please wait")],
            Some(Dialog::Preparing { .. }) => vec![("Esc", "cancel")],
            Some(Dialog::Editor { .. }) => vec![("Ctrl-S", "save and preview"), ("Shift+arrows", "select"), ("Ctrl-C/X/V", "copy, cut, paste"), ("Ctrl-Z", "undo"), ("F2", "external editor"), ("Esc", "close")],
            Some(Dialog::Keep { .. }) => vec![("k", "keep the change"), ("r", "roll back now")],
            Some(Dialog::Input { .. }) => vec![("Enter", "ok"), ("Ctrl-U", "clear"), ("Esc", if self.back.is_empty() { "cancel" } else { "back" })],
            Some(Dialog::Form { edit, tag, .. }) => {
                let mut h = vec![("Tab ↑↓", "field"), ("← → space", "choose"), ("Ctrl-U", "clear"), ("Enter", form_verb(tag))];
                if *edit {
                    h.push(("F2", "edit the file"));
                }
                h.push(("Esc", if self.back.is_empty() { "cancel" } else { "back" }));
                h
            }
            Some(Dialog::NeedRoot { .. }) => if root_helper().is_some() { vec![("y", "restart as root"), ("n/Esc", "stay read-only")] } else { vec![("Enter/Esc", "ok")] },
            Some(Dialog::Detail { links, file, .. }) => {
                let mut h = vec![("↑↓", "scroll")];
                if !links.is_empty() {
                    h.push(("Tab", "pick a file or reference"));
                    h.push(("Enter", "open it"));
                }
                if file.is_some() {
                    h.push(("e", "edit"));
                }
                h.push(("Esc", if self.back.is_empty() { "close" } else { "back" }));
                h
            }
            Some(Dialog::Link { .. }) => {
                let mut h = vec![("y", "copy the address"), ("Esc", if self.back.is_empty() { "close" } else { "back" })];
                if crate::refs::can_read() {
                    h.insert(0, ("r", "read it here"));
                }
                if crate::refs::has_browser() {
                    h.insert(0, ("o", "open in the browser"));
                }
                h
            }
            // the terminal has the keyboard: only its own keys
            None if self.term_open && self.term_focus => vec![("Ctrl-]", "back to the panel"), ("F12", "hide the terminal"), ("Shift+PgUp/PgDn", "scroll back")],
            // the sidebar's keys, then the section's actions (their keys work either way; Enter goes
            // into the section)
            None if self.side_focus => {
                let mut h = vec![("↑↓", "sections and sub-sections"), ("→/Enter", "into the section")];
                h.extend(self.views[self.cur].hints().into_iter().filter(|(k, _)| !k.starts_with("Enter")));
                h
            }
            None => {
                let mut h = self.views[self.cur].hints();
                h.insert(0, ("←", "sidebar"));
                h
            }
        };
        // boxes on top of boxes: Esc goes back one, Ctrl-W closes them all
        if self.dialog.is_some() && !self.back.is_empty() {
            hints.push(("Ctrl-W", "close all"));
        }
        let mut items = Vec::new();
        let term_keys = self.term_open && self.term_focus;
        if self.dialog.is_none()
            && !term_keys
            && let Some(name) = self.views[self.cur].table().and_then(|t| t.row_name())
        {
            items.push(BarItem::Selected(crate::util::ellipsize(&name, 28)));
        }
        let mut keys: Vec<KeyCode> = Vec::new();
        for (k, d) in hints {
            for (cap, text) in pair_up(k, d) {
                let code = hint_key(&cap);
                keys.extend(hint_keys(&cap));
                items.push(BarItem::Key { cap, text, code, quiet: false });
            }
        }
        if self.dialog.is_none() && !term_keys {
            // the section's buttons that its keys don't already list
            for c in self.views[self.cur].chips().into_iter().filter(|c| c.button && !keys.contains(&c.key)) {
                items.push(BarItem::Key { cap: key_name(c.key), text: chip_text(&c.label), code: Some(c.key), quiet: false });
            }
            items.push(BarItem::Key { cap: "y".into(), text: "copy".into(), code: Some(KeyCode::Char('y')), quiet: true });
            items.push(BarItem::Key { cap: "F12".into(), text: "terminal".into(), code: Some(KeyCode::F(12)), quiet: true });
            items.push(BarItem::Key { cap: "?".into(), text: "help".into(), code: Some(KeyCode::Char('?')), quiet: true });
            items.push(BarItem::Key { cap: "q".into(), text: "quit".into(), code: Some(KeyCode::Char('q')), quiet: true });
        }
        items
    }

    /// The key bar: the selected row's name, then each key as a filled key cap and what it does
    /// (help and quit quieter), in the rows bar_plan laid out, padded. Each key is clickable.
    fn draw_hints(&self, f: &mut Frame, area: Rect, name: Option<String>, rows: Vec<Vec<BarItem>>) {
        // framed like the filter bar, so the keys read as a bar of their own; the frame takes the
        // padding the band had, so the keys keep their places
        let framed = area.height >= 3;
        if framed {
            let block = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(ACCENT)).title(Span::styled(" Keys ", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))).style(Style::new().bg(PANEL));
            f.render_widget(block, area);
        } else {
            f.render_widget(Block::new().style(Style::new().bg(PANEL)), area);
        }
        let inner = Rect { x: area.x + 1, y: area.y + u16::from(framed), width: area.width.saturating_sub(2), height: area.height.saturating_sub(2 * u16::from(framed)) };
        // The selected row's name sits at the right end, so the keys keep their places whether or
        // not a row is selected (a click aimed at a key can't land on another one, quit included).
        if let Some(n) = name {
            let t = format!("▸ {n} ");
            let w = (t.chars().count() as u16).min(inner.width / 3);
            f.render_widget(Paragraph::new(Span::styled(t, Style::new().fg(section()).bg(PANEL).add_modifier(Modifier::BOLD))), Rect { x: inner.x + inner.width - w, y: inner.y, width: w, height: 1 });
        }
        for (i, row) in rows.iter().enumerate().take(inner.height as usize) {
            let mut parts = vec![(Span::raw(" "), None)];
            for it in row {
                parts.extend(it.spans());
            }
            clickable_line(f, Rect { y: inner.y + i as u16, height: 1, ..inner }, parts, Style::new().bg(PANEL));
        }
    }

    /// Draw the open dialog, centred over a cleared area; the large ones shrink to their content.
    fn draw_dialog(&mut self, f: &mut Frame, area: Rect) {
        // most of the screen, and in a small terminal all of it
        let part = |of: u16, percent: u32, all: u16| ((u32::from(of) * percent / 100) as u16).max(of.min(all));
        let big = area.centered(Constraint::Length(part(area.width.saturating_sub(2), 88, 76)), Constraint::Length(part(area.height, 84, 20)));
        match &mut self.dialog {
            Some(Dialog::Confirm { plan, lines, scroll }) => {
                let mut text: Vec<Line> = vec![Line::from(Span::styled(plan.title.clone(), bold(FG))), Line::from("")];
                text.extend(lines.iter().map(|l| {
                    let c = match l.kind {
                        Pk::Add => GREEN,
                        Pk::Del => RED,
                        Pk::Cmd => CYAN,
                        // what may lock everybody out
                        Pk::Warn if l.text.starts_with("! CHECK FIRST") => RED,
                        Pk::Warn => YELLOW,
                        Pk::Ctx => DIM,
                        Pk::Info => FG,
                    };
                    Line::from(Span::styled(l.text.clone(), fg(c)))
                }));
                text_popup(f, big, "Preview: nothing has changed yet", ACCENT, &text, scroll, &[("y  Apply", KeyCode::Char('y'), GREEN), ("n  Cancel", KeyCode::Char('n'), MUTED)]);
            }
            Some(Dialog::Rollback { rec, lines, scroll }) => {
                let mut text = vec![Line::from(Span::styled(format!("Roll back: {}", rec.title), bold(FG))), Line::from(Span::styled(format!("change {} applied {} by {}", rec.id, rec.time, rec.actor), fg(MUTED))), Line::from("")];
                text.extend(lines.iter().map(|l| Line::from(Span::styled(l.clone(), fg(if l.starts_with('!') { YELLOW } else { CYAN })))));
                text_popup(f, big, "Roll back a change", YELLOW, &text, scroll, &[("y  Roll back", KeyCode::Char('y'), YELLOW), ("n  Cancel", KeyCode::Char('n'), MUTED)]);
            }
            Some(Dialog::Busy { title, since, verb, .. }) => {
                let text = vec![
                    Line::from(Span::styled(format!("{} {verb}: {title}", spinner()), bold(FG))),
                    Line::from(""),
                    Line::from(Span::styled(format!("running for {}s; package operations can take a few minutes", since.elapsed().as_secs()), fg(MUTED))),
                ];
                text_popup(f, columns(area, 76), "Working", ACCENT, &text, &mut 0, &[]);
            }
            Some(Dialog::Preparing { title, since, note, .. }) => {
                let text = vec![
                    Line::from(Span::styled(format!("{} {title}", spinner()), bold(FG))),
                    Line::from(""),
                    Line::from(Span::styled(format!("{note} ({}s)", since.elapsed().as_secs()), fg(MUTED))),
                    Line::from(Span::styled(sentence(&crate::progress::text()), fg(CYAN))),
                ];
                text_popup(f, columns(area, 76), "Working", ACCENT, &text, &mut 0, &[("Esc  Cancel", KeyCode::Esc, MUTED)]);
            }
            Some(Dialog::Keep { rec, deadline, unit }) => {
                let left = deadline.saturating_duration_since(Instant::now()).as_secs();
                let text = vec![
                    Line::from(Span::styled(format!("Applied: {}", rec.title), bold(FG))),
                    Line::from(""),
                    Line::from(Span::styled("Check that you can still connect: open a NEW ssh session now.", fg(YELLOW))),
                    Line::from(Span::styled(if unit.is_empty() { format!("If nothing is confirmed it is rolled back in {left}s. Without systemd, nothing undoes it if this session drops.") } else { format!("If nothing is confirmed it is rolled back in {left}s. If this session drops, {unit} undoes it on its own.") }, fg(FG))),
                ];
                text_popup(f, columns(area, 84), &format!("Confirm within {left}s"), YELLOW, &text, &mut 0, &[("k  Keep it", KeyCode::Char('k'), GREEN), ("r  Roll back now", KeyCode::Char('r'), RED)]);
            }
            Some(Dialog::Detail { title, pane, actions, links, sel, file, proc: _ }) => {
                // the row's actions first (Edit among them), then Back and Close
                let mut buttons: Vec<(&str, KeyCode, Color)> = actions.iter().map(|(l, c)| (l.as_str(), *c, CYAN)).collect();
                if file.is_some() && self.sh.is_root {
                    buttons.push(("e  Edit", KeyCode::Char('e'), CYAN));
                }
                if self.back.is_empty() {
                    buttons.push(("Esc  Close", KeyCode::Esc, MUTED));
                } else {
                    buttons.push(("Esc  Back", KeyCode::Esc, CYAN));
                    buttons.push(("q  Close all", KeyCode::Char('q'), MUTED));
                }
                // the list of files under the text: a heading and up to six rows
                let list_h = if links.is_empty() { 0 } else { links.len().min(6) as u16 + 2 };
                let rows = pane.lines.iter().map(|l| wrap_line(l, text_width(big)).len()).sum::<usize>() + list_h as usize;
                // nested: where it was opened from, as a trail in the title
                let trail = if self.back.is_empty() { title.clone() } else { format!("{}  ‹ {} back", title, self.back.len()) };
                let body = popup(f, fit_rows(big, rows, &buttons), &trail, ACCENT, rows, &buttons);
                if list_h > 0 && body.height > list_h + 2 {
                    let [text, list] = Layout::vertical([Constraint::Min(1), Constraint::Length(list_h)]).areas(body);
                    pane.render_bare(f, text);
                    draw_links(f, list, links, *sel);
                } else {
                    pane.render_bare(f, body);
                }
            }
            Some(Dialog::Link { url, note }) => draw_link(f, area, url, note),
            Some(Dialog::NeedRoot { what }) => draw_need_root(f, area, what),
            Some(Dialog::Editor { path, text, warned, .. }) => {
                let changed = text.changed();
                let title = format!("Edit {path}{}", if changed { "  (changed)" } else { "" });
                // as large as the screen allows, stopping above the status box so its messages stay
                // in view
                let w = (area.width as u32 * 9 / 10) as u16;
                let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + 1, width: w, height: area.height.saturating_sub(4).max(12.min(area.height.saturating_sub(1))) };
                let body = popup(f, r, &title, CYAN, usize::MAX, &[("Ctrl-S / F3  Save and preview", KeyCode::F(3), GREEN), ("F2  External editor", KeyCode::F(2), CYAN), ("Esc  Close", KeyCode::Esc, MUTED)]);
                // the text with line numbers, then a footer line: where the cursor is, how to save
                let [txt, foot] = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(body);
                let gutter = (text.lines.len().to_string().len() as u16 + 2).max(5);
                let [nums, _, view] = Layout::horizontal([Constraint::Length(gutter), Constraint::Length(1), Constraint::Min(1)]).areas(txt);
                text.height = view.height as usize;
                text.width = view.width as usize;
                text.follow();
                let mut num_lines = Vec::new();
                let mut text_lines = Vec::new();
                for i in text.top..(text.top + view.height as usize).min(text.lines.len()) {
                    num_lines.push(Line::from(Span::styled(format!("{:>w$} ", i + 1, w = gutter as usize - 1), fg(if i == text.row { ACCENT } else { DIM }))));
                    let shown: String = crate::textedit::expand(&text.lines[i]).chars().skip(text.left).take(view.width as usize).collect();
                    let style = if i == text.row { Style::new().fg(FG).bg(SEL) } else { Style::new().fg(FG) };
                    let padded = format!("{shown:<w$}", w = view.width as usize);
                    // the selected part of this line, in visual columns on screen
                    let sel = text.selection().and_then(|((r1, c1), (r2, c2))| {
                        if i < r1 || i > r2 {
                            return None;
                        }
                        let line = &text.lines[i];
                        let a = if i == r1 { crate::textedit::visual(line, c1) } else { 0 };
                        // a whole line's selection shows its line end too
                        let b = if i == r2 { crate::textedit::visual(line, c2) } else { crate::textedit::visual(line, line.chars().count()) + 1 };
                        Some((a.saturating_sub(text.left), b.saturating_sub(text.left)))
                    });
                    match sel {
                        Some((a, b)) if b > a => {
                            let chars: Vec<char> = padded.chars().collect();
                            let a = a.min(chars.len());
                            let b = b.min(chars.len());
                            text_lines.push(Line::from(vec![
                                Span::styled(chars[..a].iter().collect::<String>(), style),
                                Span::styled(chars[a..b].iter().collect::<String>(), Style::new().fg(BG).bg(ACCENT)),
                                Span::styled(chars[b..].iter().collect::<String>(), style),
                            ]));
                        }
                        _ => text_lines.push(Line::from(Span::styled(padded, style))),
                    }
                }
                f.render_widget(Paragraph::new(num_lines), nums);
                f.render_widget(Paragraph::new(text_lines).style(Style::new().bg(BG)), view);
                f.render_widget(Block::new().style(Style::new().bg(BG)), Rect { y: view.y + (text.lines.len().saturating_sub(text.top) as u16).min(view.height), height: view.height.saturating_sub((text.lines.len().saturating_sub(text.top) as u16).min(view.height)), ..view });
                hit(view, Hit::EditorText);
                self.editor_area.set(view);
                // the terminal's own cursor at the edit position
                let vx = crate::textedit::visual(&text.lines[text.row], text.col).saturating_sub(text.left) as u16;
                let vy = (text.row - text.top) as u16;
                if vx < view.width && vy < view.height {
                    f.set_cursor_position((view.x + vx, view.y + vy));
                }
                let note = if *warned { Span::styled("unsaved changes: Esc again closes without saving", bold(YELLOW)) } else { Span::styled("Ctrl-S saves (checked, previewed, reversible) · Ctrl-C/X/V copy, cut, paste · Ctrl-Z undoes · F2 opens your $EDITOR", fg(DIM)) };
                f.render_widget(Paragraph::new(Line::from(vec![Span::styled(format!("{}   ", text.position()), fg(MUTED)), note])), foot);
            }
            Some(Dialog::Form { title, fields, focus, error, edit, tag }) => {
                // Each field a label above an input box (a dark well, lit when it has the focus);
                // options as pills, a yes/no field as a checkbox; the focused field's hint right
                // under its box. Hidden fields leave no space.
                let w = box_width(area, title);
                let box_w = (w as usize).saturating_sub(10);
                let rows: Vec<usize> = (0..fields.len()).filter(|&i| shown(fields, i)).collect();
                let mut text: Vec<Line> = Vec::new();
                // (field, row of its label, the options' columns on its box row)
                let mut layout: Vec<FieldLayout> = Vec::new();
                // the rows of the field being edited: its label, the option chosen (a field with
                // options), the end of its box and of its hint
                let mut lit = (0, 0, 0, 0);
                for &i in &rows {
                    let f = &fields[i];
                    let on = i == *focus;
                    let label_y = text.len() as u16;
                    text.push(Line::from(Span::styled(f.label.clone(), if on { bold(ACCENT) } else { fg(MUTED) })));
                    let mut cols = Vec::new();
                    if f.is_check() {
                        let yes = f.value == "yes";
                        let t = format!("  [{}] {}  ", if yes { "x" } else { " " }, if yes { "yes" } else { "no" });
                        cols.push((1u16, 0u16, t.chars().count() as u16));
                        text.push(Line::from(Span::styled(t, if on { Style::new().fg(FG).bg(SEL).add_modifier(Modifier::BOLD) } else { Style::new().fg(FG).bg(BG) })));
                    } else if f.is_dropdown() {
                        // a drop-down: the value in a box with ▾; the list opens under it
                        let v = crate::util::ellipsize(&f.value, box_w.saturating_sub(5));
                        let pad = box_w.saturating_sub(v.chars().count() + 4);
                        cols.push((1u16, 0u16, box_w as u16));
                        let st = if on { Style::new().fg(FG).bg(SEL).add_modifier(Modifier::BOLD) } else { Style::new().fg(FG).bg(BG) };
                        text.push(Line::from(vec![Span::styled(format!(" {v}{}", " ".repeat(pad)), st), Span::styled(" ▾ ", Style::new().fg(if on { ACCENT } else { MUTED }).bg(if on { SEL } else { BG }))]));
                    } else if !f.choices.is_empty() {
                        // the options as pills, wrapping onto more rows when they don't fit
                        let mut spans = Vec::new();
                        let (mut x, mut dy) = (0u16, 1u16);
                        for c in &f.choices {
                            let t = format!("  {c}  ");
                            let n = t.chars().count() as u16;
                            if x > 0 && (x + n) as usize > box_w {
                                text.push(Line::from(std::mem::take(&mut spans)));
                                text.push(Line::from(""));
                                x = 0;
                                dy += 2;
                            }
                            cols.push((dy, x, n));
                            let style = if *c == f.value { Style::new().fg(BG).bg(if on { ACCENT } else { MUTED }).add_modifier(Modifier::BOLD) } else { Style::new().fg(FG).bg(BG) };
                            spans.push(Span::styled(t, style));
                            spans.push(Span::raw(" "));
                            x += n + 1;
                        }
                        text.push(Line::from(spans));
                    } else {
                        // the value, the cursor, and the rest of the box filled
                        let shown_v: String = {
                            let v = if f.multiline {
                                // what came in, counted: a key's text isn't shown, not even as dots
                                let lines = f.value.trim_end().lines().count();
                                if f.value.is_empty() { String::new() } else { format!("•••• {lines} line{} pasted, {} characters (Ctrl-U clears)", if lines == 1 { "" } else { "s" }, f.value.trim_end().chars().count()) }
                            } else if f.secret {
                                "•".repeat(f.value.chars().count())
                            } else {
                                f.value.clone()
                            };
                            let n = v.chars().count();
                            if n + 2 > box_w { v.chars().skip(n + 2 - box_w).collect() } else { v }
                        };
                        let used = shown_v.chars().count() + 1 + usize::from(on);
                        let mut spans = vec![Span::styled(format!(" {shown_v}"), if on { Style::new().fg(FG).bg(SEL).add_modifier(Modifier::BOLD) } else { Style::new().fg(FG).bg(BG) })];
                        if on {
                            spans.push(Span::styled("▏", Style::new().fg(ACCENT).bg(SEL)));
                        }
                        spans.push(Span::styled(" ".repeat(box_w.saturating_sub(used)), Style::new().bg(if on { SEL } else { BG })));
                        text.push(Line::from(spans));
                    }
                    let box_end = text.len();
                    if on && !f.hint.is_empty() {
                        // the whole hint, wrapped to the box (its own line breaks kept), up to 30 lines
                        let lines = wrap_hint(&f.hint, box_w);
                        let n = lines.len();
                        for (j, l) in lines.into_iter().enumerate().take(30) {
                            let l = if j == 29 && n > 30 { crate::util::ellipsize(&format!("{l} …"), box_w) } else { l };
                            text.push(Line::from(Span::styled(l, fg(DIM))));
                        }
                    }
                    if on {
                        let chosen = f.choices.iter().position(|c| *c == f.value).and_then(|c| cols.get(c)).map_or(1, |c| c.0);
                        lit = (label_y as usize, (label_y + chosen) as usize, box_end, text.len());
                    }
                    text.push(Line::from(""));
                    layout.push((i, label_y, cols));
                }
                // the whole reason, wrapped: cut to one line it lost the part that says what to do
                let mut reason = if error.is_empty() { Vec::new() } else { wrap_hint(error, box_w) };
                // Settings saves at once; everything else is previewed before it changes anything.
                let enter = button_text("Enter", form_verb(tag));
                let mut buttons = vec![(enter.as_str(), KeyCode::Enter, ACCENT)];
                if *edit {
                    buttons.push(("F2  Edit file", KeyCode::F(2), CYAN));
                }
                buttons.push(("Esc  Cancel", KeyCode::Esc, MUTED));
                let rows = text.len() + reason.len();
                let body = popup(f, fit_rows(columns(area, w), rows, &buttons), title.trim(), ACCENT, rows, &buttons);
                // The reason stays in view under the fields, whatever they are scrolled to; it leaves
                // them the rows of the box being typed in.
                let room = (body.height as usize).saturating_sub((lit.2 - lit.0).min(3)).max(1);
                if reason.len() > room {
                    reason.truncate(room);
                    if let Some(l) = reason.last_mut() {
                        *l = format!("{} …", crate::util::ellipsize(l, box_w.saturating_sub(2)));
                    }
                }
                let [body, foot] = Layout::vertical([Constraint::Min(0), Constraint::Length(reason.len() as u16)]).areas(body);
                f.render_widget(Paragraph::new(reason.into_iter().map(|l| Line::from(Span::styled(l, bold(RED)))).collect::<Vec<_>>()), foot);
                // Fields that don't fit scroll: the one being edited is in view, with its hint where
                // there is room, until the wheel or a page key looks elsewhere.
                let h = body.height as usize;
                let over = text.len().saturating_sub(h);
                if self.form_follow {
                    let (from, chosen, box_end, hint_end) = lit;
                    let end = if hint_end - from <= h { hint_end } else { box_end.min(from + h).max(chosen + 1) };
                    let least = end.saturating_sub(h);
                    self.form_top = self.form_top.clamp(least, from.max(least));
                }
                self.form_top = self.form_top.min(over);
                self.form_page = h;
                let top = self.form_top;
                if over > 0 {
                    text_bar(f, Rect { x: body.x + body.width, width: 1, ..body }, top, over + 1);
                }
                f.render_widget(Paragraph::new(text.into_iter().skip(top).take(h).collect::<Vec<_>>()), body);
                // a click on a field's label or box focuses it; on an option, chooses it
                let mut anchor: Option<(usize, u16)> = None;
                let on_screen = |row: u16| (top..top + h).contains(&(row as usize)).then(|| body.y + row - top as u16);
                for (i, label_y, cols) in layout {
                    for y in [label_y, label_y + 1].into_iter().filter_map(on_screen) {
                        hit(Rect { x: body.x, y, width: body.width, height: 1 }, Hit::Field(i));
                    }
                    let dd = fields[i].is_dropdown();
                    for (c, (dy, x, n)) in cols.iter().enumerate() {
                        if let Some(y) = on_screen(label_y + dy) {
                            hit(Rect { x: body.x + x, y, width: *n, height: 1 }, if dd { Hit::Dropdown(i) } else { Hit::Choice(i, c) });
                        }
                    }
                    // the open list is drawn after every field, so its rows take the clicks
                    if self.dropdown.is_some_and(|(fi, _)| fi == i) {
                        anchor = on_screen(label_y).map(|y| (i, y));
                    }
                }
                // the open list, under its box (above it when there is no room below)
                if let (Some((i, y)), Some((_, hl))) = (anchor, self.dropdown) {
                    let f2 = &fields[i];
                    let m = f2.choices.len();
                    let bx = Rect { x: body.x, y: y + 1, width: (box_w as u16).min(body.width), height: 1 };
                    // every choice where the screen has the room (under the box, or above it),
                    // else as many as fit with a scrollbar and how many more each way
                    // the key bar stays in sight: the list ends where the section's area does
                    let bottom = if self.view_area.height > 0 { (self.view_area.y + self.view_area.height).min(area.y + area.height) } else { area.y + area.height };
                    let below = bottom.saturating_sub(bx.y + 1);
                    let above = bx.y.saturating_sub(area.y);
                    let rows_n = (m as u16).min(below.max(above).saturating_sub(2).max(3));
                    let h = rows_n + 2;
                    let ly = if below >= h || below >= above { bx.y + 1 } else { bx.y.saturating_sub(h) };
                    let lr = Rect { x: bx.x, y: ly, width: bx.width, height: h.min(bottom.max(bx.y).saturating_sub(ly)) };
                    let rows_n = rows_n.min(lr.height.saturating_sub(2)).max(1);
                    let top = hl.saturating_sub(rows_n as usize - 1).min(m.saturating_sub(rows_n as usize));
                    f.render_widget(Clear, lr);
                    let b = Block::bordered().border_type(BorderType::Rounded).border_style(fg(ACCENT)).style(Style::new().bg(PANEL).fg(FG));
                    let inner = b.inner(lr);
                    f.render_widget(b, lr);
                    let lines: Vec<Line> = (top..(top + rows_n as usize).min(m))
                        .map(|j| {
                            let c = &f2.choices[j];
                            let mark = if *c == f2.value { "✓ " } else { "  " };
                            let st = if j == hl { Style::new().fg(BG).bg(ACCENT).add_modifier(Modifier::BOLD) } else { Style::new().fg(FG).bg(PANEL) };
                            Line::from(Span::styled(format!("{mark}{c:<w$}", w = inner.width.saturating_sub(2) as usize), st))
                        })
                        .collect();
                    for (row, j) in (top..(top + rows_n as usize).min(m)).enumerate() {
                        hit(Rect { x: inner.x, y: inner.y + row as u16, width: inner.width, height: 1 }, Hit::Choice(i, j));
                    }
                    f.render_widget(Paragraph::new(lines), inner);
                    if m > rows_n as usize {
                        // the scrollbar in the list's right edge, and what is out of sight each way
                        let track = Rect { x: lr.x + lr.width.saturating_sub(1), y: lr.y + 1, width: 1, height: lr.height.saturating_sub(2) };
                        let mut sb = ScrollbarState::new(m.saturating_sub(rows_n as usize) + 1).position(top);
                        f.render_stateful_widget(Scrollbar::new(ScrollbarOrientation::VerticalRight).thumb_symbol("█").thumb_style(fg(ACCENT)).track_symbol(Some("│")).track_style(fg(BORDER)).begin_symbol(None).end_symbol(None), track, &mut sb);
                        let after = m - (top + rows_n as usize).min(m);
                        let edge = |t: String, y: u16, right: bool| {
                            let n = t.chars().count() as u16;
                            let x = if right { lr.x + lr.width.saturating_sub(n + 2) } else { lr.x + 2 };
                            (Paragraph::new(Span::styled(t, Style::new().fg(ACCENT).bg(PANEL))), Rect { x, y, width: n.min(lr.width.saturating_sub(4)), height: 1 })
                        };
                        if top > 0 {
                            let (p, r) = edge(format!(" ▲ {top} more "), lr.y, false);
                            f.render_widget(p, r);
                        }
                        if after > 0 {
                            let (p, r) = edge(format!(" ▼ {after} more "), lr.y + lr.height - 1, false);
                            f.render_widget(p, r);
                        }
                        let (p, r) = edge(format!(" {}/{m} ", hl + 1), lr.y + lr.height - 1, true);
                        f.render_widget(p.style(fg(MUTED)), r);
                    }
                }
            }
            Some(Dialog::Input { title, prompt, value, .. }) => {
                // the question, then the answer in a lit input box
                let w = 72.min(area.width.saturating_sub(4)).max(36);
                let box_w = (w as usize).saturating_sub(10);
                let n = value.chars().count();
                let shown_v: String = if n + 2 > box_w { value.chars().skip(n + 2 - box_w).collect() } else { value.clone() };
                let mut q: Vec<Line> = Vec::new();
                // the prompt, wrapped by hand to the box width so the box stays put
                let mut cur = String::new();
                for word in prompt.split_whitespace() {
                    if cur.chars().count() + word.chars().count() + 1 > box_w {
                        q.push(Line::from(Span::styled(cur.clone(), bold(FG))));
                        cur.clear();
                    }
                    if !cur.is_empty() {
                        cur.push(' ');
                    }
                    cur.push_str(word);
                }
                q.push(Line::from(Span::styled(cur, bold(FG))));
                q.push(Line::from(""));
                let used = shown_v.chars().count() + 2;
                q.push(Line::from(vec![
                    Span::styled(format!(" {shown_v}"), Style::new().fg(FG).bg(SEL).add_modifier(Modifier::BOLD)),
                    Span::styled("▏", Style::new().fg(ACCENT).bg(SEL)),
                    Span::styled(" ".repeat(box_w.saturating_sub(used)), Style::new().bg(SEL)),
                ]));
                // the answer is last: in view however long the question is
                let mut end = u16::MAX;
                text_popup(f, columns(area, w), title, ACCENT, &q, &mut end, &[("Enter  OK", KeyCode::Enter, ACCENT), ("Esc  Cancel", KeyCode::Esc, MUTED)]);
            }
            None => {}
        }
    }
}

/// Every popup's frame, the one style all windows share: a rounded border in `color`; a title
/// band in that colour (three rows, the title bold and inset, when there is room); the text
/// inset three columns from the sides with a blank row above and below; and a row of padded
/// buttons, centred, each sending its key when clicked. Where that leaves too little of the `want`
/// rows of text, the blank rows go, then the band's height ([`Room`]); the buttons always stay.
/// Returns the text's area, for the caller to draw it there.
fn popup(f: &mut Frame, r: Rect, title: &str, color: Color, want: usize, buttons: &[(&str, KeyCode, Color)]) -> Rect {
    f.render_widget(Clear, r);
    let b = Block::bordered().border_type(BorderType::Rounded).border_style(fg(color)).style(Style::new().bg(PANEL).fg(FG));
    let inner = b.inner(r);
    f.render_widget(b, r);
    hit(r, Hit::Inert);
    let rows = button_rows(buttons, inner.width);
    let room = Room::ALL.into_iter().find(|m| (inner.height as usize).saturating_sub(m.frame(rows.len()) as usize) >= want.min(ROOM_FOR_TEXT)).unwrap_or(Room::DENSE);
    let [band, _, body, foot] = Layout::vertical([Constraint::Length(room.band), Constraint::Length(room.gap), Constraint::Min(1), Constraint::Length(room.foot(rows.len()))]).areas(inner);
    // the title band: a gradient from the popup's colour through purple into the panel, worked
    // out in the theme's own colours
    let (c0, c1, c2) = (themed(color), themed(PURPLE), themed(PANEL));
    let w = band.width.max(1) as f64;
    for i in 0..band.width {
        let t = i as f64 / w;
        let c = if t < 0.55 { blend(c0, c1, t / 0.55 * 0.7) } else { blend(blend(c0, c1, 0.7), c2, (t - 0.55) / 0.45 * 0.85) };
        // two rows tall to the eye: a half-block row, the title's row, a half-block row
        let halves: &[(u16, Option<&str>)] = if band.height < 3 { &[(0, None)] } else { &[(0, Some("▄")), (1, None), (2, Some("▀"))] };
        for (y, half) in halves.iter().map(|(dy, half)| (band.y + dy, *half)) {
            if y >= band.y + band.height {
                continue;
            }
            if let Some(cell) = f.buffer_mut().cell_mut((band.x + i, y)) {
                match half {
                    Some(h) => {
                        cell.set_symbol(h);
                        cell.set_fg(c);
                    }
                    None => {
                        cell.set_bg(c);
                    }
                }
            }
        }
    }
    let ty = band.y + band.height / 2;
    let stacked = STACKED.with(|s| s.get());
    // on top of other boxes: Back (to the one under it) and Close all, at the band's right end,
    // in the longest labels that leave the title whole (the title wins: it says what the box is)
    let title = title.trim();
    let nav = stacked.then(|| nav_labels(band.width, title.chars().count() as u16));
    let nav_w = nav.map_or(0, |(b, c)| nav_width(b, c));
    let t = crate::util::ellipsize(title, band.width.saturating_sub(8 + nav_w) as usize);
    f.render_widget(Paragraph::new(Line::from(Span::styled(format!("   ◆  {t}"), Style::new().fg(BG).add_modifier(Modifier::BOLD)))), Rect { y: ty, height: 1, ..band });
    if let Some((back, close)) = nav
        && band.width > nav_w + 10
    {
        let x = band.x + band.width - nav_w;
        let parts = vec![
            (Span::styled(back, Style::new().fg(BG).bg(ACCENT).add_modifier(Modifier::BOLD)), Some(Hit::Key(KeyCode::Esc))),
            (Span::raw("  "), None),
            (Span::styled(close, Style::new().fg(BG).bg(MUTED).add_modifier(Modifier::BOLD)), Some(Hit::Close)),
        ];
        clickable_line(f, Rect { x, y: ty, width: nav_w, height: 1 }, parts, Style::new());
    }
    // the text, inset
    let body = Rect { x: body.x + 3, width: body.width.saturating_sub(6), ..body };
    // the buttons, padded, each row centred
    for (ri, row_idx) in rows.iter().enumerate() {
        let y = foot.y + room.pad + room.step * ri as u16;
        if y >= foot.y + foot.height {
            break;
        }
        let row = Rect { y, height: 1, ..foot };
        let total: usize = row_idx.iter().map(|&i| button_label(buttons[i].0).chars().count()).sum::<usize>() + 2 * row_idx.len().saturating_sub(1);
        let x = row.x + (row.width.saturating_sub(total as u16)) / 2;
        let mut parts = Vec::new();
        for (j, &i) in row_idx.iter().enumerate() {
            let (l, key, c) = buttons[i];
            if j > 0 {
                parts.push((Span::raw("  "), None));
            }
            // on top of another box, cancelling goes back to it
            let l = if stacked && matches!(key, KeyCode::Esc | KeyCode::Char('n')) { l.replace("Cancel", "Back").replace("Close", "Back") } else { l.to_string() };
            parts.push((Span::styled(button_label(&l), Style::new().fg(BG).bg(c).add_modifier(Modifier::BOLD)), Some(Hit::Key(key))));
        }
        clickable_line(f, Rect { x, width: row.width.saturating_sub(x - row.x), ..row }, parts, Style::new());
    }
    body
}

/// A popup that says something: `text` wrapped to the width of `r`, in a box as tall as it needs
/// within `r`, centred there. What doesn't fit scrolls: `scroll` rows are above the box, never more
/// than there are, and a scrollbar shows where that is.
fn text_popup(f: &mut Frame, r: Rect, title: &str, color: Color, text: &[Line], scroll: &mut u16, buttons: &[(&str, KeyCode, Color)]) {
    let lines = text;
    let text: Vec<Line> = text.iter().flat_map(|l| wrap_line(l, text_width(r))).collect();
    let body = popup(f, fit_rows(r, text.len(), buttons), title, color, text.len(), buttons);
    let over = text.len().saturating_sub(body.height as usize);
    *scroll = (*scroll).min(over as u16);
    if over > 0 {
        text_bar(f, Rect { x: body.x + body.width, width: 1, ..body }, *scroll as usize, over + 1);
    }
    f.render_widget(Paragraph::new(text.into_iter().skip(*scroll as usize).take(body.height as usize).collect::<Vec<_>>()), body);
    note_addresses(lines, body, *scroll as usize);
}

/// The columns of text in a popup `r`: its borders and its text's inset taken off.
fn text_width(r: Rect) -> usize {
    r.width.saturating_sub(8).max(1) as usize
}

/// How a popup's rows are shared out: the title band, the blank row under it, the blank rows
/// around the buttons, and from one row of buttons to the next.
#[derive(Clone, Copy)]
struct Room {
    /// The title band.
    band: u16,
    /// The blank row under it.
    gap: u16,
    /// The blank rows over and under the buttons.
    pad: u16,
    /// From one row of buttons to the next.
    step: u16,
}

/// The rows of text a popup makes room for by closing up, when it has that many: more isn't worth
/// the look of it, as the text scrolls.
const ROOM_FOR_TEXT: usize = 10;

impl Room {
    /// Nothing but what is said, for the smallest terminals.
    const DENSE: Room = Room { band: 1, gap: 0, pad: 0, step: 1 };
    /// The roomiest first.
    const ALL: [Room; 3] = [Room { band: 3, gap: 1, pad: 1, step: 2 }, Room { band: 3, gap: 0, pad: 0, step: 2 }, Room::DENSE];

    /// The rows `n` rows of buttons take.
    fn foot(self, n: usize) -> u16 {
        if n == 0 { self.pad } else { (n as u16 - 1) * self.step + 1 + 2 * self.pad }
    }

    /// The rows inside the borders that aren't text, with `n` rows of buttons.
    fn frame(self, n: usize) -> u16 {
        self.band + self.gap + self.foot(n)
    }
}

/// A button's label with its padding.
fn button_label(l: &str) -> String {
    format!("   {l}   ")
}

/// A popup's buttons in rows that fit `width` columns (inside its borders), as indexes.
fn button_rows(buttons: &[(&str, KeyCode, Color)], width: u16) -> Vec<Vec<usize>> {
    let mut rows: Vec<Vec<usize>> = Vec::new();
    let mut used = 0usize;
    for (i, (l, _, _)) in buttons.iter().enumerate() {
        let w = button_label(l).chars().count() + 2;
        if rows.is_empty() || used + w > width.saturating_sub(4) as usize {
            rows.push(Vec::new());
            used = 0;
        }
        rows.last_mut().unwrap().push(i);
        used += w;
    }
    rows
}

/// The Back and Close all buttons of a box on top of others, longest first.
const NAV_LABELS: [(&str, &str); 3] = [(" ‹ Back  Esc ", " ✕ Close all  Ctrl-W "), (" ‹ Back ", " ✕ Close all "), (" ‹ ", " ✕ ")];

/// The columns the Back and Close all buttons take, with the gap between them and a margin.
fn nav_width(back: &str, close: &str) -> u16 {
    (back.chars().count() + 2 + close.chars().count() + 2) as u16
}

/// The longest Back and Close all labels that leave a title of `title_w` characters whole in a
/// title band `band_w` wide (the title takes "   ◆  " and two columns after it); the shortest
/// when none does.
fn nav_labels(band_w: u16, title_w: u16) -> (&'static str, &'static str) {
    NAV_LABELS.into_iter().find(|(b, c)| 8 + title_w + nav_width(b, c) <= band_w).unwrap_or(NAV_LABELS[2])
}

/// The middle `w` columns of `area` (less a column each side), its full height: where a box that
/// wide goes.
fn columns(area: Rect, w: u16) -> Rect {
    area.centered_horizontally(Constraint::Length(w.min(area.width.saturating_sub(2))))
}

/// A form's or question's width in `area`: 72 columns, wider on top of other boxes when its
/// title and the full Back and Close all buttons need it (the frame's borders included).
fn box_width(area: Rect, title: &str) -> u16 {
    let (b, c) = NAV_LABELS[0];
    let want = if STACKED.with(|s| s.get()) { (2 + 8 + title.trim().chars().count() as u16 + nav_width(b, c)).max(72) } else { 72 };
    want.min(area.width.saturating_sub(4)).max(36)
}

/// Standard base64 with padding (RFC 4648), for OSC 52.
fn base64_padded(data: &[u8]) -> String {
    let mut s = crate::sys::sshkeys::b64_encode(data);
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    s
}

/// A popup's area within `r` for `rows` rows of text and its buttons with room around them:
/// centred, at least 12 rows, at most `r`.
fn fit_rows(r: Rect, rows: usize, buttons: &[(&str, KeyCode, Color)]) -> Rect {
    let frame = 2 + Room::ALL[0].frame(button_rows(buttons, r.width.saturating_sub(2)).len());
    let h = u16::try_from(rows).unwrap_or(u16::MAX).saturating_add(frame).clamp(12.min(r.height), r.height);
    Rect { y: r.y + (r.height - h) / 2, height: h, ..r }
}

/// The files a popup's text refers to, under it: a heading, then a row per file (the picked
/// one highlighted, the rows scrolled to keep it in view), each clickable.
fn draw_links(f: &mut Frame, area: Rect, links: &[Link], sel: Option<usize>) {
    let rows = area.height.saturating_sub(2) as usize;
    let first = sel.map_or(0, |s| s.saturating_sub(rows.saturating_sub(1)));
    let head = Line::from(vec![
        Span::styled(links_title(links), bold(ACCENT)),
        Span::styled("   Tab picks one, Enter or a click opens it, Esc comes back", fg(MUTED)),
    ]);
    f.render_widget(Paragraph::new(head), Rect { y: area.y + 1, height: 1, ..area });
    for (n, (i, l)) in links.iter().enumerate().skip(first).take(rows).enumerate() {
        let row = Rect { y: area.y + 2 + n as u16, height: 1, ..area };
        let picked = sel == Some(i);
        let style = if picked { Style::new().fg(BG).bg(ACCENT).add_modifier(Modifier::BOLD) } else { fg(CYAN) };
        let path_w = (area.width as usize).saturating_sub(l.note.chars().count() + 6).max(10);
        let line = Line::from(vec![Span::styled(if picked { " ▸ " } else { "   " }, style), Span::styled(crate::util::ellipsize(&l.path, path_w), style), Span::styled(format!("  {}", l.note), fg(DIM))]);
        f.render_widget(Paragraph::new(line), row);
        hit(row, Hit::Link(i));
    }
}

/// Lines of "key   value" pairs with the values in one column: the keys of a run of such lines are
/// padded to the longest among them (never beyond 28 columns), whoever wrote them with what width.
pub(crate) fn aligned(mut lines: Vec<Line<'static>>) -> Vec<Line<'static>> {
    let key = |l: &Line| l.spans.first().filter(|s| l.spans.len() > 1 && s.style == fg(MUTED) && s.content.ends_with(' ') && !s.content.starts_with(' ')).map(|s| s.content.trim_end().chars().count()).filter(|n| (1..=26).contains(n));
    let mut i = 0;
    while i < lines.len() {
        let n = lines[i..].iter().take_while(|l| key(l).is_some()).count();
        let w = lines[i..i + n].iter().filter_map(key).max().unwrap_or(0).max(10) + 2;
        for l in &mut lines[i..i + n] {
            let t = l.spans[0].content.trim_end().to_string();
            l.spans[0].content = format!("{t:<w$}").into();
        }
        i += n.max(1);
    }
    lines
}

/// `s` as a sentence: its first letter a capital. Descriptions are written to follow a colon in a
/// table; in a box they stand alone.
pub(crate) fn sentence(s: &str) -> String {
    // a name that starts the text keeps its spelling (vm.swappiness, sshd)
    let first = s.split([' ', ',', ':']).next().unwrap_or("");
    if first.contains(['.', '_', '/', '(', '=', '-', '`']) || first.chars().skip(1).any(|c| c.is_uppercase() || c.is_ascii_digit()) {
        return s.to_string();
    }
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

/// A Detail popup for `lines`, with the files they refer to listed under them. `file` is the
/// file it shows, if any: relative includes start from its directory.
fn detail(title: String, lines: Vec<Line<'static>>, actions: Vec<(String, KeyCode)>, file: Option<String>) -> Dialog {
    let text: String = lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>() + "\n").collect();
    // a title that is a path is the file shown: its directory is where relative includes start
    // (and not what happened to one: "/tmp/x created")
    let own = file.clone().or_else(|| (title.starts_with('/') && (!title.contains(' ') || std::path::Path::new(&title).exists())).then(|| title.clone()));
    let base = own.as_deref().and_then(|p| p.rsplit_once('/')).map(|(d, _)| if d.is_empty() { "/".to_string() } else { d.to_string() });
    let mut links = crate::sys::links::find(&text, base.as_deref(), own.as_deref());
    links.extend(crate::refs::find(&text, own.is_none()));
    let mut pane = TextPane::default();
    pane.set(aligned(lines));
    Dialog::Detail { title, pane, actions, links, sel: None, file, proc: None }
}

/// The heading over a box's list: files, references, or both.
fn links_title(links: &[Link]) -> String {
    let refs = links.iter().filter(|l| l.path.starts_with("https://")).count();
    match (links.len() - refs, refs) {
        (n, 0) => format!("Files it refers to ({n})"),
        (0, n) => format!("References ({n})"),
        (a, b) => format!("Files it refers to ({a}) and references ({b})"),
    }
}

/// The box of a reference: the whole address, and the ways to read it.
fn draw_link(f: &mut Frame, area: Rect, url: &str, note: &str) {
    let (browser, here) = (crate::refs::has_browser(), crate::refs::can_read());
    let mut text = vec![Line::from(Span::styled(url.to_string(), Style::new().fg(CYAN).add_modifier(Modifier::UNDERLINED)))];
    if !note.is_empty() {
        text.push(Line::from(Span::styled(note.to_string(), fg(MUTED))));
    }
    text.push(Line::from(""));
    if browser {
        text.push(Line::from(Span::styled("o opens it in the browser of your desktop session, as you, not as root.", fg(FG))));
    }
    if crate::refs::hyperlinks() {
        text.push(Line::from(Span::styled("Most terminals open the address above on their own: Ctrl+click it (Cmd+click on a Mac; some want Shift as well).", fg(FG))));
    }
    if here {
        text.push(Line::from(Span::styled("r reads the page here, as text. This machine fetches it (HTTPS, documentation sites only).", fg(FG))));
    }
    text.push(Line::from(Span::styled("y copies the address, to paste it into a browser anywhere.", fg(FG))));
    let mut buttons = vec![("y  Copy address", KeyCode::Char('y'), CYAN), ("Esc  Close", KeyCode::Esc, MUTED)];
    if here {
        buttons.insert(0, ("r  Read it here", KeyCode::Char('r'), ACCENT));
    }
    if browser {
        buttons.insert(0, ("o  Open in browser", KeyCode::Char('o'), GREEN));
    }
    text_popup(f, columns(area, 92), "Reference", ACCENT, &text, &mut 0, &buttons);
}

/// The files a status message names: (byte start, byte end, path) of each word that is the
/// path of a file there now (punctuation around it left out).
fn status_paths(s: &str) -> Vec<(usize, usize, String)> {
    let mut v = Vec::new();
    let mut i = 0;
    for word in s.split(' ') {
        let lead = word.len() - word.trim_start_matches(['(', '"', '\'', '`']).len();
        let core = word[lead..].trim_end_matches([')', ',', ';', ':', '.', '"', '\'', '`']);
        if core.len() > 1 && core.starts_with('/') && std::path::Path::new(core).is_file() {
            v.push((i + lead, i + lead + core.len(), core.to_string()));
        }
        i += word.len() + 1;
    }
    v
}

/// A popup showing a file: its size, mode, owner and age, then its text with line numbers,
/// and the files it refers to in turn. Markdown is shown formatted.
fn file_detail(path: &str) -> Result<Dialog, String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(2 << 20)]).into_owned();
    let owner = crate::sys::proc::user_names().get(&m.uid()).cloned().unwrap_or_else(|| m.uid().to_string());
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{}  ", crate::util::fmt_bytes(m.len())), fg(FG)),
        Span::styled(format!("mode {:04o}  owner {owner}  modified {}", m.mode() & 0o7777, crate::util::fmt_local(m.mtime())), fg(MUTED)),
    ])];
    if bytes.len() > 2 << 20 {
        lines.push(Line::from(Span::styled("only the first 2 MiB is shown", fg(YELLOW))));
    }
    lines.push(Line::from(""));
    if path.to_ascii_lowercase().ends_with(".md") || path.to_ascii_lowercase().ends_with(".markdown") {
        lines[0].spans.push(Span::styled("  Markdown, formatted (e opens the text in the editor)", fg(DIM)));
        lines.extend(crate::md::render(&text));
        let base = path.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/".to_string() } else { d.to_string() });
        let mut links = crate::sys::links::find(&text, base.as_deref(), Some(path));
        links.extend(crate::refs::find(&text, true));
        let mut pane = TextPane::default();
        pane.set(lines);
        return Ok(Dialog::Detail { title: path.to_string(), pane, actions: Vec::new(), links, sel: None, file: Some(path.to_string()), proc: None });
    }
    let all: Vec<&str> = text.lines().collect();
    let w = all.len().to_string().len();
    for (i, l) in all.iter().take(20_000).enumerate() {
        lines.push(Line::from(vec![Span::styled(format!("{:>w$} │ ", i + 1), fg(DIM)), Span::styled(crate::util::sanitize(l), fg(FG))]));
    }
    if all.len() > 20_000 {
        lines.push(Line::from(Span::styled(format!("… {} more lines", all.len() - 20_000), fg(MUTED))));
    }
    // the links come from the file's own text (the numbered lines would read as paths too)
    let base = path.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/".to_string() } else { d.to_string() });
    let mut links = crate::sys::links::find(&text, base.as_deref(), Some(path));
    links.extend(crate::refs::find(&text, false));
    let mut pane = TextPane::default();
    pane.set(lines);
    Ok(Dialog::Detail { title: path.to_string(), pane, actions: Vec::new(), links, sel: None, file: Some(path.to_string()), proc: None })
}

/// A sidebar row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// A section (its index).
    Section(usize),
    /// A sub-section (tab `.1`) of the current section `.0`.
    Sub(usize, usize),
    /// The line that starts the discovered apps.
    Apps,
}

/// One thing in the key bar.
enum BarItem {
    /// The selected row's name.
    Selected(String),
    /// A key cap and what it does; `quiet` for help and quit.
    Key {
        /// The key cap ("Enter", "F5"); empty for none.
        cap: String,
        /// What the key does.
        text: String,
        /// The key a click on it sends; None when it can't be clicked.
        code: Option<KeyCode>,
        /// Drawn muted (help and quit).
        quiet: bool,
    },
}

impl BarItem {
    /// The item's spans, each with the click it answers to, if any.
    fn spans(&self) -> Vec<(Span<'static>, Option<Hit>)> {
        match self {
            BarItem::Selected(n) => vec![(Span::styled(format!("▸ {n}"), Style::new().fg(section()).bg(PANEL).add_modifier(Modifier::BOLD)), None), (Span::raw("     "), None)],
            BarItem::Key { cap, text, code, quiet } => {
                let h = code.map(Hit::Key);
                let cap_style = if *quiet { Style::new().fg(BG).bg(MUTED).add_modifier(Modifier::BOLD) } else { Style::new().fg(BG).bg(ACCENT).add_modifier(Modifier::BOLD) };
                let mut v = Vec::new();
                // keys that share a cap ("w l") are clicked each on its own, with the space before it
                let each: Vec<&str> = cap.split(' ').collect();
                if each.len() > 1 && each.iter().all(|k| k.chars().count() == 1) {
                    for (i, k) in each.iter().enumerate() {
                        let end = if i + 1 == each.len() { " " } else { "" };
                        v.push((Span::styled(format!(" {k}{end}"), cap_style), hint_key(k).map(Hit::Key)));
                    }
                } else if !cap.is_empty() {
                    v.push((Span::styled(format!(" {cap} "), cap_style), h.clone()));
                }
                v.push((Span::styled(format!(" {text}   "), if *quiet { fg(MUTED) } else { fg(FG) }), h));
                v
            }
        }
    }

    /// Its width in columns.
    fn width(&self) -> usize {
        self.spans().iter().map(|(s, _)| s.width()).sum()
    }
}

/// Where each row starts, for items `widths` wide after a leading space: the first row `first`
/// columns, the others `full`. An item wider than its row has the row to itself.
fn row_starts(widths: &[usize], first: usize, full: usize) -> Vec<usize> {
    let mut starts = vec![0];
    let mut used = 1;
    for (i, w) in widths.iter().enumerate() {
        let room = if starts.len() == 1 { first } else { full };
        if used + w > room && starts.last() != Some(&i) {
            starts.push(i);
            used = 1;
        }
        used += w;
    }
    starts
}

/// The key bar laid out for a bar `width` columns wide (its frame included): the selected row's
/// name, and the keys in rows. On a section (`main`) the name sits at the right end of the first
/// row, which keeps a third of its width for it whether or not a row is selected (the keys keep
/// their places, and a click can't land on another one); the rows after it have the full width.
/// There it takes at most `max` rows: where the keys still don't fit, the quiet ones (copy,
/// terminal, help, quit) give way first, then the section's own from the end, and the last row
/// ends with "?  more keys" (the help lists every key), so none is cut off without saying so. A
/// box's keys (a form, the editor, a preview) take the rows they need: ? would be typed there,
/// and Esc, which is last, must stay.
fn bar_plan(items: Vec<BarItem>, width: u16, max: usize, main: bool) -> (Option<String>, Vec<Vec<BarItem>>) {
    let mut name = None;
    let mut keys = Vec::new();
    for it in items {
        match it {
            BarItem::Selected(n) => name = name.or(Some(n)),
            k => keys.push(k),
        }
    }
    let inner = width.saturating_sub(2);
    let full = inner.saturating_sub(2) as usize;
    let first = if main { inner.saturating_sub(2 + inner / 3) as usize } else { full };
    let max = max.max(1);
    let fits = |ks: &[BarItem]| row_starts(&ks.iter().map(BarItem::width).collect::<Vec<_>>(), first, full).len() <= max;
    if main && !fits(&keys) {
        keys.retain(|k| !matches!(k, BarItem::Key { quiet: true, .. }));
        keys.push(BarItem::Key { cap: "?".into(), text: "more keys".into(), code: Some(KeyCode::Char('?')), quiet: false });
        while keys.len() > 1 && !fits(&keys) {
            keys.remove(keys.len() - 2);
        }
    }
    let starts = row_starts(&keys.iter().map(BarItem::width).collect::<Vec<_>>(), first, full);
    let mut rest = keys.into_iter();
    let rows = starts.iter().enumerate().map(|(i, s)| rest.by_ref().take(starts.get(i + 1).map_or(usize::MAX, |e| e - s)).collect()).collect();
    (name, rows)
}

/// What a button does, for the key bar and the help: "⇄ TCP buffers… (b)" is "tcp buffers…".
fn chip_text(label: &str) -> String {
    label.rsplit_once(" (").map_or(label, |(l, _)| l).trim_start_matches(|ch: char| !ch.is_alphanumeric()).trim().to_lowercase()
}

/// A key's name as the key bar shows it.
fn key_name(k: KeyCode) -> String {
    match k {
        KeyCode::Char(' ') => "Space".into(),
        KeyCode::Char(c) => c.to_string(),
        KeyCode::Enter => "Enter".into(),
        KeyCode::Esc => "Esc".into(),
        KeyCode::Backspace => "Backspace".into(),
        KeyCode::Tab => "Tab".into(),
        KeyCode::F(n) => format!("F{n}"),
        other => format!("{other:?}"),
    }
}

/// A view's hints as buttons: "e" "edit file" becomes ("edit file", e); "s/x/r" "start/stop/
/// restart" becomes three. Hints without a key the panel can send are left out.
fn hint_actions(hints: &[(&'static str, &'static str)]) -> Vec<(String, KeyCode)> {
    let mut out = Vec::new();
    for (k, d) in hints {
        for (k, d) in pair_up(k, d) {
            if let Some(code) = hint_key(&k) {
                out.push((button_text(&k, &d), code));
            }
        }
    }
    out
}

/// What Enter does with a form: a preview, or where nothing is changed and there is nothing to preview,
/// the thing itself.
fn form_verb(tag: &str) -> &'static str {
    match tag {
        t if is_setting(t) => "save",
        COPY_TAG => "copy",
        REPORT_TAG | "export" | "pair-export" => "write",
        "journal" | "window" => "show",
        "nd-speed" | "nd-lan" | "tool" => "run",
        "nd-iface" => "use it",
        "cap-start" => "capture",
        "cx-look" => "start",
        "cap-open" => "open",
        "ldap-lookup" => "look up",
        // it downloads the databases or deletes them, as chosen
        "geo-db" => "go ahead",
        "login" => "log in",
        "loginfile" => "open in the editor",
        // a second form comes first
        "fw-set" | "nd-iscsi" => "next",
        "sweep" => "search",
        "collect" => "collect",
        _ => "preview",
    }
}

/// A help row: the keys in a column of their own, what they do beside it.
fn kvs(k: &str, d: String) -> Line<'static> {
    Line::from(vec![Span::styled(format!("  {k:<20} "), bold(ACCENT)), Span::styled(d, fg(FG))])
}

/// "s/x/r" and "start/stop/restart" as three pairs; anything else as the one it is.
fn pair_up(k: &str, d: &str) -> Vec<(String, String)> {
    let (ks, ds): (Vec<&str>, Vec<&str>) = (k.split('/').collect(), d.split('/').collect());
    if ks.len() > 1 && ks.len() == ds.len() { ks.into_iter().zip(ds).map(|(a, b)| (a.to_string(), b.to_string())).collect() } else { vec![(k.to_string(), d.to_string())] }
}

/// A button's text, the same in every box: the key, two spaces, what it does with a capital.
pub(crate) fn button_text(key: &str, what: &str) -> String {
    let mut c = what.chars();
    let what: String = c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default();
    format!("{key}  {what}")
}

/// Whether what a key does is about the page rather than the selected row: make a new one, find, read
/// again. A row's box leaves those out.
fn page_action(what: &str) -> bool {
    const STARTS: &[&str] = &[
        "new ", "add a ", "add rule", "add module", "add the ", "read again", "find", "install a ", "install all", "import", "details", "everything about", "export over", "share with", "mount a ", "connect an ", "log in to an ", "tcp buffers", "join ", "look a ", "send to a ", "upload the ", "all", "run a tool", "undo last",
        // every package, not the one the box is about
        "upgrade all", "full upgrade", "update all", "remove unused", "refresh the package lists", "finish an interrupted",
        // the page's own settings, and what it measures or watches as a whole
        "filters", "test message", "geoip", "rule set", "by interface", "masquerade", "ip forwarding", "what is left", "run the checks", "compare all", "who tried ports", "target", "monitoring", "prometheus", "alert log", "open a file", "deep scan", "what was checked", "next group", "start recording", "stop recording", "every n", "keep ", "apply all", "save current", "fail2ban bans",
    ];
    const WHOLE: &[&str] = &["new", "add", "interface", "window", "export", "capture packets", "stop the capture", "clear"];
    let w = what.to_lowercase();
    WHOLE.contains(&w.as_str()) || STARTS.iter().any(|s| w.starts_with(s))
}

/// Where a form field was drawn: its index, the row of its label, and each option's row (from
/// the label's), column and width (for clicks).
type FieldLayout = (usize, u16, Vec<(u16, u16, u16)>);

/// The folder for the panel's own settings: $XDG_CONFIG_HOME/ctrlpanel, or ~/.config/ctrlpanel.
/// As root, root's own (its home from /etc/passwd): under sudo or su, HOME and XDG_CONFIG_HOME
/// can still be the user's, and root writing there would follow a link the user planted (to
/// /etc/shadow, say) when it saves the settings.
pub(crate) fn config_dir() -> Option<std::path::PathBuf> {
    if crate::util::is_root() {
        let home = crate::util::read("/etc/passwd").lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() > 5 && f[2] == "0").then(|| f[5].to_string())
        });
        let home = home.filter(|h| h.starts_with('/')).unwrap_or_else(|| "/root".into());
        return Some(std::path::PathBuf::from(home).join(".config").join("ctrlpanel"));
    }
    let base = std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from).filter(|p| p.is_absolute()).or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))?;
    Some(base.join("ctrlpanel"))
}

/// The sections Settings offers to open at.
const START_AT: [(&str, usize); 5] = [("Dashboard", 0), ("Processes", 1), ("Services", crate::views::SERVICES), ("Network", 5), ("Security", crate::views::SECURITY)];

/// The panel's defaults, kept in `config` (key=value lines) in the config folder. Earlier
/// versions kept only the theme, in `theme`: that is still read when there is no `config`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Config {
    /// The colour theme's name (one of THEMES).
    pub(crate) theme: String,
    /// Whether animations play.
    pub(crate) motion: bool,
    /// The section opened at start (a name in START_AT).
    pub(crate) start: String,
    /// The theme follows the time of day: `day_theme` from `day_start`, `night_theme` from
    /// `night_start` (local time, minutes after midnight).
    pub(crate) auto: bool,
    /// The daytime theme's name, for `auto`.
    pub(crate) day_theme: String,
    /// The night theme's name, for `auto`.
    pub(crate) night_theme: String,
    /// When day starts, in minutes after midnight (07:00 is 420).
    pub(crate) day_start: u32,
    /// When night starts, in minutes after midnight (19:00 is 1140).
    pub(crate) night_start: u32,
    /// Tables show every column in full (W).
    pub(crate) wide: bool,
    /// The symbols drawn: "auto" (from TERM and the locale), "unicode", "console" or "ascii"
    /// (see `crate::glyphs`).
    pub(crate) symbols: String,
}

/// The theme choice that follows the time of day.
const AUTO_THEME: &str = "Auto (time of day)";

impl Default for Config {
    fn default() -> Config {
        Config { theme: THEMES[0].0.into(), motion: true, start: START_AT[0].0.into(), auto: false, day_theme: "Day".into(), night_theme: THEMES[0].0.into(), day_start: 7 * 60, night_start: 19 * 60, wide: false, symbols: "auto".into() }
    }
}

/// "HH:MM" as minutes after midnight.
fn clock_minutes(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// The theme for minute `now` of the day: the day theme between day and night start (a day
/// that wraps past midnight works too), else the night theme.
fn theme_for(c: &Config, now: u32) -> &str {
    let day = if c.day_start <= c.night_start { now >= c.day_start && now < c.night_start } else { now >= c.day_start || now < c.night_start };
    if day { &c.day_theme } else { &c.night_theme }
}

/// The local time as minutes after midnight.
fn local_minutes() -> u32 {
    let t = crate::util::fmt_local(crate::util::now_epoch() as i64);
    t.get(11..16).and_then(clock_minutes).unwrap_or(12 * 60)
}

impl Config {
    /// Read `key=value` lines; unknown keys and bad values are skipped (the default stays).
    fn parse(text: &str) -> Config {
        let mut c = Config::default();
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "theme" => {
                    if v.eq_ignore_ascii_case("auto") || v == AUTO_THEME {
                        c.auto = true;
                    } else if let Some(i) = theme_named(v) {
                        c.theme = THEMES[i].0.into();
                        c.auto = false;
                    }
                }
                "day_theme" | "night_theme" => {
                    if let Some(i) = theme_named(v) {
                        let n = THEMES[i].0.to_string();
                        if k.trim() == "day_theme" { c.day_theme = n } else { c.night_theme = n }
                    }
                }
                "day_start" | "night_start" => {
                    if let Some(m) = clock_minutes(v) {
                        if k.trim() == "day_start" { c.day_start = m } else { c.night_start = m }
                    }
                }
                "wide_columns" => match v.to_ascii_lowercase().as_str() {
                    "on" | "yes" | "true" | "1" => c.wide = true,
                    "off" | "no" | "false" | "0" => c.wide = false,
                    _ => {}
                },
                "symbols" => c.symbols = crate::glyphs::Tier::parse(v).map_or("auto", |t| t.name()).to_string(),
                "motion" | "animations" => match v.to_ascii_lowercase().as_str() {
                    "on" | "yes" | "true" | "1" => c.motion = true,
                    "off" | "no" | "false" | "0" => c.motion = false,
                    _ => {}
                },
                "start" => {
                    if let Some((n, _)) = START_AT.iter().find(|(n, _)| n.eq_ignore_ascii_case(v)) {
                        c.start = (*n).into();
                    }
                }
                _ => {}
            }
        }
        c
    }

    /// The settings as the text of the `config` file.
    fn render(&self) -> String {
        format!(
            "# ctrlpanel settings (Settings: , key). Environment variables win: CTRLPANEL_THEME, CTRLPANEL_MOTION, CTRLPANEL_SYMBOLS.\ntheme={}\nmotion={}\nstart={}\nday_theme={}\nnight_theme={}\nday_start={:02}:{:02}\nnight_start={:02}:{:02}\nwide_columns={}\nsymbols={}\n",
            if self.auto { "auto" } else { &self.theme },
            if self.motion { "on" } else { "off" },
            self.start,
            self.day_theme,
            self.night_theme,
            self.day_start / 60,
            self.day_start % 60,
            self.night_start / 60,
            self.night_start % 60,
            if self.wide { "on" } else { "off" },
            self.symbols
        )
    }

    /// The saved settings: `config`, else the old `theme` file, else the defaults.
    pub(crate) fn load() -> Config {
        let Some(d) = config_dir() else { return Config::default() };
        if let Ok(t) = std::fs::read_to_string(d.join("config")) {
            return Config::parse(&t);
        }
        match std::fs::read_to_string(d.join("theme")) {
            Ok(t) => Config::parse(&format!("theme={}", t.trim())),
            Err(_) => Config::default(),
        }
    }

    /// Write the settings; the path written, or why not.
    fn save(&self) -> Result<String, String> {
        if crate::util::dry_run() {
            return Err("--dry-run".into());
        }
        let d = config_dir().ok_or("no HOME")?;
        std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        let p = d.join("config");
        std::fs::write(&p, self.render()).map_err(|e| e.to_string())?;
        Ok(p.display().to_string())
    }

    /// The section to open at.
    fn start_index(&self) -> usize {
        START_AT.iter().find(|(n, _)| *n == self.start).map(|(_, i)| *i).unwrap_or(0)
    }
}

/// A toolbar toggle (● and highlighted when on, ○ when off) or button; a click sends its key.
/// A page's tab: its key, then its name ("auditd (D)" drops the "(D)" the key already says).
/// The page shown is filled in the section's colour and marked ▸; the others sit on the darker
/// selection shade, like the tabs of an app's section.
/// With `keys` off (a row too narrow for them), only the names: the key bar still says them.
fn tab_spans(c: &Chip, keys: bool) -> Vec<(Span<'static>, Option<Hit>)> {
    let key = match c.key {
        KeyCode::Char(k) => k.to_string(),
        KeyCode::Enter => "Enter".into(),
        _ => String::new(),
    };
    let name = c.label.strip_suffix(&format!(" ({key})")).unwrap_or(&c.label).to_string();
    let hit = Some(Hit::Key(c.key));
    let mut v = Vec::new();
    if c.on {
        let s = Style::new().fg(BG).bg(section()).add_modifier(Modifier::BOLD);
        if keys {
            v.push((Span::styled(format!(" {key} "), s), hit.clone()));
        }
        v.push((Span::styled(format!("{}▸ {name} ", if keys { "" } else { " " }), s), hit));
    } else {
        if keys {
            v.push((Span::styled(format!(" {key} "), Style::new().fg(ACCENT).bg(SEL).add_modifier(Modifier::BOLD)), hit.clone()));
        }
        v.push((Span::styled(format!(" {name} "), Style::new().fg(FG).bg(SEL)), hit));
    }
    v
}

fn chip_span(c: &Chip) -> (Span<'static>, Option<Hit>) {
    if c.button {
        return (Span::styled(format!("  {}  ", c.label), Style::new().fg(BG).bg(CYAN).add_modifier(Modifier::BOLD)), Some(Hit::Key(c.key)));
    }
    let style = if c.on { Style::new().fg(BG).bg(ACCENT).add_modifier(Modifier::BOLD) } else { Style::new().fg(FG).bg(PANEL) };
    (Span::styled(format!("  {} {}  ", if c.on { "●" } else { "○" }, c.label), style), Some(Hit::Key(c.key)))
}

thread_local! {
    /// The box being drawn is on top of others: its frame offers Back and Close all.
    static STACKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// How wide the sidebar is: on a wide screen, room for the longest page name.
fn side_width(screen: u16) -> u16 {
    if screen >= 120 { 25 } else { 22 }
}

/// A page's note in the `room` the toolbar leaves it: whole, or as many of its words as fit, and nothing where
/// that would be a word or two.
fn toolbar_note(note: &str, room: usize) -> String {
    if note.chars().count() > room && room < 12 { String::new() } else { crate::views::short_text(note, room) }
}

/// The tree branch drawn before a section's tab `t` in the sidebar: "  ├ " or "  └ " (the last
/// of its level), and a level deeper "  │ ├ " under a tab with more after it, "    ├ " under the
/// last one.
fn tree_branch(v: &dyn View, t: usize) -> String {
    let n = v.tabs().len();
    let d = v.tab_depth(t);
    // the last of its siblings: no tab of its depth follows before one of a lower depth
    let last_at = |t: usize, d: u8| (t + 1..n).map(|u| v.tab_depth(u)).take_while(|&x| x >= d).all(|x| x != d);
    let mut s = String::from("  ");
    if d > 0 {
        // the parent: the nearest tab of depth 0 before it
        let parent = (0..t).rev().find(|&u| v.tab_depth(u) == 0).unwrap_or(0);
        s.push_str(if last_at(parent, 0) { "  " } else { "│ " });
    }
    s.push_str(if last_at(t, d) { "└ " } else { "├ " });
    s
}

/// Where the box `depth` boxes up the stack is drawn: a step down and to the right for each box
/// under it, so their titles and left edges show. The steps stop where the box would get less room
/// than one has in the smallest terminal.
fn stack_area(area: Rect, depth: usize) -> Rect {
    let d = depth.min(4) as u16;
    let (dx, dy) = ((4 * d).min(area.width.saturating_sub(60)), (2 * d).min(area.height.saturating_sub(13)));
    Rect { x: area.x + dx, y: area.y + dy, width: area.width - dx, height: area.height - dy }
}

/// A key for section `v`: what it does, whether a row was selected, and what to say when an action the
/// section advertises did nothing because its list is empty or no row is selected (it would look like a
/// dead key).
fn view_key(v: &mut dyn View, k: KeyEvent, sh: &Shared) -> (Act, bool, Option<&'static str>) {
    let advertised = v.hints().iter().flat_map(|(h, _)| h.split(['/', ' '])).filter_map(hint_key).any(|c| c == k.code) || v.chips().iter().any(|c| c.button && c.key == k.code);
    // an on/off toggle changes what is shown even with nothing selected; a button doesn't
    let toggle = v.chips().iter().any(|c| c.key == k.code && !c.button);
    let (empty, unselected) = v.table().map_or((false, false), |t| (t.len() == 0, t.selected().is_none()));
    let a = v.key(k, sh);
    let idle = matches!(a, Act::None) && advertised && !toggle && (empty || unselected);
    (a, !empty && !unselected, idle.then_some(if empty { "nothing to act on: the list is empty" } else { "select a row first" }))
}

/// The key a hint names, for a click on it: a single character, or Enter, Esc, Tab, space or
/// Backspace; for alternatives ("n/Esc") the first. Arrows, ranges and chords give none.
fn hint_key(k: &str) -> Option<KeyCode> {
    match k.split(['/', ' ']).next().unwrap_or("") {
        "Enter" => Some(KeyCode::Enter),
        "Esc" => Some(KeyCode::Esc),
        "Tab" => Some(KeyCode::Tab),
        "space" | "Space" => Some(KeyCode::Char(' ')),
        "Backspace" => Some(KeyCode::Backspace),
        "F2" => Some(KeyCode::F(2)),
        "F12" => Some(KeyCode::F(12)),
        "←" => Some(KeyCode::Left),
        "→" => Some(KeyCode::Right),
        "↑↓" => Some(KeyCode::Down),
        // a click can't send Ctrl: the editor's Ctrl-S hint sends F3, which saves too
        "F3" | "Ctrl-S" => Some(KeyCode::F(3)),
        s if s.chars().count() == 1 => s.chars().next().filter(|c| !c.is_control()).map(KeyCode::Char),
        _ => None,
    }
}

/// Every key a hint names, for telling whether a button repeats one: "[ ]" is two.
fn hint_keys(k: &str) -> Vec<KeyCode> {
    k.split(['/', ' ']).filter_map(hint_key).collect()
}

/// The scroll position after a key in the preview and rollback dialogs: by 1 or by 10, from 0 on.
/// Drawing it stops it at the end, which only the wrapped text says.
fn scroll_code(scroll: u16, code: KeyCode) -> u16 {
    match code {
        KeyCode::Down | KeyCode::Char('j') => scroll.saturating_add(1),
        KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
        KeyCode::PageDown => scroll.saturating_add(10),
        KeyCode::PageUp => scroll.saturating_sub(10),
        KeyCode::Home => 0,
        KeyCode::End => u16::MAX,
        _ => scroll,
    }
}

/// What a rollback will do, from the record's undo list and the files as they are now.
/// Newest first, the order they run in, then the `after` commands. A line that starts with ! is a warning.
pub fn undo_lines(engine: &crate::engine::Engine, rec: &Record) -> Vec<String> {
    use crate::engine::Since;
    let edited = engine.edited_since(rec);
    let mut v: Vec<String> = rec
        .undo
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, u)| !rec.made_itself(u))
        .map(|(n, u)| match u {
            Undo::File { path, .. } if edited.get(&n) == Some(&Since::Stays) => format!("{path}: take this change's own lines back; what was edited since stays"),
            Undo::File { path, .. } if edited.get(&n) == Some(&Since::Again) => format!("! {path}: what this change did is taken back, though a later change had set or removed the same: look whether it is as you want it then. What else was edited since stays"),
            Undo::File { path, .. } if edited.get(&n) == Some(&Since::Nearly) => format!("! {path}: lines of this change are gone already: what was edited since stays, and what they had replaced comes back"),
            Undo::File { path, .. } if edited.get(&n) == Some(&Since::Undone) => format!("{path}: nothing of this change is left there, so it stays as it is"),
            Undo::File { path, .. } if edited.get(&n) == Some(&Since::Removed) => format!("! {path} was removed since: it comes back as it was before this change"),
            Undo::File { path, existed, .. } if matches!(edited.get(&n), Some(Since::Lost | Since::Unknown)) => {
                let end = if *existed { "it is restored from the backup" } else { "it is removed, as it didn't exist before" };
                if edited.get(&n) == Some(&Since::Unknown) {
                    return format!("! {path}: this record doesn't say what the change left there (an older version made it, or it was cut off), so edits made since go with it: {end}, and the file as it is now is kept in /var/lib/ctrlpanel/changes/{}", rec.id);
                }
                let later = engine.later_changes(rec, path);
                let by = if later.is_empty() { String::new() } else { format!(", also by: {}", crate::util::sanitize(&later.iter().take(3).map(String::as_str).collect::<Vec<_>>().join("; "))) };
                format!("! {path} was edited since{by}. Those edits can't be told from this change's: {end}, and the edited version is kept in /var/lib/ctrlpanel/changes/{}", rec.id)
            }
            Undo::File { path, existed: true, exact: true, .. } => format!("restore {path} from the backup, if it is still as this change left it"),
            Undo::File { path, exact: true, .. } => format!("remove {path} (it didn't exist before), if it is still as this change left it"),
            Undo::File { path, existed: true, .. } => format!("restore {path} from the backup"),
            Undo::File { path, .. } => format!("remove {path} (it didn't exist before)"),
            Undo::Lines { path, name, .. } if crate::sys::manage::has_lines(path) => format!("{path}: take this change to {name} back; what was changed since, and everybody else's lines, stay"),
            Undo::Lines { path, .. } => format!("restore {path} from the backup, if nothing changed in it since"),
            Undo::Mode { path, mode } => format!("chmod {mode:04o} {path}"),
            Undo::Owner { path, uid, gid } => format!("chown {uid}:{gid} {path}"),
            Undo::Privileges { path, of } => format!("chmod {:04o} {path}{}, while its content is the same", of.mode, if of.caps.is_empty() { "" } else { " and its capabilities" }),
            Undo::Sysctl { key, value, .. } => format!("sysctl -w {key}={value}"),
            Undo::Run { argv } => format!("$ {}", crate::engine::shell_quote(argv)),
            Undo::Rmdir { path } => format!("rmdir {path} (if empty)"),
            Undo::Unsymlink { path, .. } => format!("remove the link {path}"),
            Undo::Resymlink { path, target } => format!("ln -s {target} {path}"),
            Undo::Rename { from, to } => format!("mv {from} {to}"),
            Undo::Irreversible { what } => format!("! can't undo: {what}"),
            Undo::Socket { path, send } => format!("send \"{send}\" to {path}"),
        })
        .collect();
    for a in &rec.after {
        v.push(format!("$ {}   (afterwards)", crate::engine::shell_quote(a)));
    }
    v
}

/// The local time of day for the header, from localtime_r(3), which follows TZ and
/// /etc/localtime.
fn local_time() -> String {
    let now = crate::util::now_epoch() as libc::time_t;
    // SAFETY: localtime_r writes into the provided tm; both pointers are valid.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&now, &mut tm) }.is_null() {
        return String::new();
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

#[cfg(test)]
mod standard_tests;
#[cfg(test)]
mod box_tests;

#[cfg(test)]
thread_local! {
    /// The connections that `views::with_connections` shows from the next frame on.
    pub static NEXT_LIST: std::cell::Cell<Option<crate::sys::conns::Snapshot>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A section with nested tabs, like Security (Controls, then auditd, fail2ban, AIDE under it).
    struct Nested(&'static [&'static str], &'static [u8]);

    impl View for Nested {
        fn name(&self) -> &'static str {
            "nested"
        }
        fn activate(&mut self, _sh: &Shared) {}
        fn poll(&mut self, _sh: &Shared) {}
        fn draw(&mut self, _f: &mut Frame, _area: Rect, _sh: &Shared) {}
        fn key(&mut self, _k: KeyEvent, _sh: &Shared) -> Act {
            Act::None
        }
        fn hints(&self) -> Vec<(&'static str, &'static str)> {
            Vec::new()
        }
        fn tabs(&self) -> &'static [&'static str] {
            self.0
        }
        fn tab_depth(&self, i: usize) -> u8 {
            self.1.get(i).copied().unwrap_or(0)
        }
    }

    /// The sidebar tree: the last tab of a level ends with └; a nested tab carries its parent's
    /// line down while tabs of the parent's level follow, and doesn't after the last one.
    #[test]
    fn tree_branches() {
        let sec = Nested(&["Checks", "Change history", "Certificates", "Controls", "auditd", "AppArmor", "SELinux", "fail2ban", "AIDE"], &[0, 0, 0, 0, 1, 1, 1, 1, 1]);
        let b: Vec<String> = (0..9).map(|t| tree_branch(&sec, t)).collect();
        assert_eq!(b, ["  ├ ", "  ├ ", "  ├ ", "  └ ", "    ├ ", "    ├ ", "    ├ ", "    ├ ", "    └ "]);
        // a nested group in the middle keeps its parent's line
        let mid = Nested(&["A", "a1", "a2", "B"], &[0, 1, 1, 0]);
        let b: Vec<String> = (0..4).map(|t| tree_branch(&mid, t)).collect();
        assert_eq!(b, ["  ├ ", "  │ ├ ", "  │ └ ", "  └ "]);
        // no depths: the plain tree
        let flat = Nested(&["x", "y"], &[]);
        assert_eq!((tree_branch(&flat, 0), tree_branch(&flat, 1)), ("  ├ ".to_string(), "  └ ".to_string()));
    }

    /// Auto theme: the day theme between day and night start, also across midnight; the
    /// settings round-trip through the config file.
    /// Refusals that say root is needed are recognised; others aren't; long ones wrap.
    #[test]
    fn root_needed_refusals() {
        assert!(says_root_needed("fixes need root, previews too (...): run ctrlpanel with sudo"));
        assert!(says_root_needed("ctrlpanel sshkey add needs root (try --dry-run to preview)"));
        assert!(says_root_needed("sssd.conf is root's only: run as root"));
        assert!(!says_root_needed("nothing to act on: the list is empty"));
        assert!(!says_root_needed("the rootfs is full"));
        assert_eq!((root_reason("Making changes"), root_reason("collecting evidence needs root")), ("Making changes needs root.".into(), "collecting evidence needs root".into()), "said once");
        let w = wrap_words("one two three four five six", 9);
        assert_eq!(w, vec!["one two", "three", "four five", "six"]);
        assert!(w.iter().all(|l| l.chars().count() <= 9));
    }

    #[test]
    fn auto_theme_follows_the_clock() {
        let c = Config::parse("theme=auto\nday_theme=Day\nnight_theme=Ocean\nday_start=07:30\nnight_start=19:00\n");
        assert!(c.auto);
        assert_eq!((c.day_start, c.night_start), (450, 1140));
        assert_eq!(theme_for(&c, 8 * 60), "Day");
        assert_eq!(theme_for(&c, 7 * 60), "Ocean");
        assert_eq!(theme_for(&c, 23 * 60), "Ocean");
        // a "day" that runs across midnight (night shift)
        let n = Config { day_start: 22 * 60, night_start: 6 * 60, ..c.clone() };
        assert_eq!(theme_for(&n, 23 * 60), "Day");
        assert_eq!(theme_for(&n, 12 * 60), "Ocean");
        assert_eq!(Config::parse(&c.render()), c);
        assert!(clock_minutes("24:00").is_none() && clock_minutes("6:05") == Some(365));
    }

    #[test]
    fn config_parses_and_round_trips() {
        let c = Config::parse("# note\ntheme=amber\nmotion=off\nstart=security\nbogus=1\n");
        assert_eq!(c, Config { theme: "Amber".into(), motion: false, start: "Security".into(), ..Config::default() });
        assert_eq!(Config::parse(&c.render()), c);
        assert_eq!(c.start_index(), crate::views::SECURITY);
        // bad values keep the defaults
        assert_eq!(Config::parse("theme=Plaid\nmotion=maybe\nstart=Nowhere"), Config::default());
        assert_eq!(Config::default().start_index(), 0);
    }

    /// A read started before a change doesn't stand in for the one after it: the view asks again,
    /// and only the new answer arrives.
    #[test]
    fn a_change_makes_a_running_read_stale() {
        let mut l: Loader<&str> = Loader::default();
        assert!(!l.fresh());
        l.start(|| {
            thread::sleep(Duration::from_millis(300));
            "before"
        });
        assert!(l.busy() && l.fresh());
        note_change();
        assert!(l.busy() && !l.fresh());
        l.start(|| "after");
        assert!(l.fresh());
        thread::sleep(Duration::from_millis(500));
        assert_eq!(l.poll(), Some("after"));
        assert_eq!(l.poll(), None);
    }

    #[test]
    fn start_sections_match_the_section_list() {
        let sh = Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
        let views = crate::views::all(&sh);
        for (name, i) in START_AT {
            assert_eq!(views[i].name(), name);
        }
    }

    #[test]
    fn back_and_close_shorten_before_the_title() {
        // the iSCSI targets form on top of the Network disks list: 72 columns, a 70-column band
        let t = "iSCSI targets at 127.0.0.1:3260";
        let n = t.chars().count() as u16;
        let (b, c) = nav_labels(70, n);
        assert_eq!((b, c), (" ‹ Back ", " ✕ Close all "));
        assert!(8 + n + nav_width(b, c) <= 70);
        assert_eq!(nav_labels(200, n), NAV_LABELS[0]);
        assert_eq!(nav_labels(30, n), NAV_LABELS[2]);
        // a stacked form grows to fit its title and the full buttons; a lone one stays 72
        let area = Rect::new(0, 0, 200, 50);
        STACKED.with(|s| s.set(true));
        let w = box_width(area, t);
        assert_eq!(nav_labels(w - 2, n), NAV_LABELS[0]);
        assert_eq!(box_width(Rect::new(0, 0, 60, 50), t), 56);
        STACKED.with(|s| s.set(false));
        assert_eq!(box_width(area, t), 72);
    }

    fn bar_keys(main: &[(&str, &str)]) -> Vec<BarItem> {
        let mut items = vec![BarItem::Selected("containerd.service".into())];
        items.extend(main.iter().map(|(k, d)| BarItem::Key { cap: k.to_string(), text: d.to_string(), code: hint_key(k), quiet: false }));
        for (k, d) in [("y", "copy"), ("F12", "terminal"), ("?", "help"), ("q", "quit")] {
            items.push(BarItem::Key { cap: k.into(), text: d.into(), code: hint_key(k), quiet: true });
        }
        items
    }

    fn texts(rows: &[Vec<BarItem>]) -> Vec<String> {
        rows.iter().flatten().filter_map(|i| if let BarItem::Key { text, .. } = i { Some(text.clone()) } else { None }).collect()
    }

    // Startup › At boot's keys
    const STARTUP: [(&str, &str); 10] = [("←", "sidebar"), ("e", "boot on"), ("d", "off"), ("E", "…and start"), ("D", "stop now"), ("m", "mask"), ("M", "unmask"), ("a", "all units"), ("l", "logs"), ("Enter", "details")];

    #[test]
    fn key_bar_says_when_keys_do_not_fit() {
        // 80 columns, two rows: what fits, then "?  more keys" last; copy, terminal, help and
        // quit give way first (the help lists them)
        let (name, rows) = bar_plan(bar_keys(&STARTUP), 80, 2, true);
        assert_eq!(name.as_deref(), Some("containerd.service"));
        assert_eq!(rows.len(), 2);
        let t = texts(&rows);
        assert_eq!(t.last().map(String::as_str), Some("more keys"));
        assert!(t.starts_with(&["sidebar".to_string(), "boot on".into(), "off".into()]));
        assert!(!t.iter().any(|x| x == "quit" || x == "help"));
        // the first row leaves a third for the name, the second has the full width
        let inner = 78usize;
        let w = |r: &Vec<BarItem>| 1 + r.iter().map(BarItem::width).sum::<usize>();
        assert!(w(&rows[0]) <= inner - 2 - inner / 3);
        assert!(w(&rows[1]) <= inner - 2 && w(&rows[1]) > inner - 2 - inner / 3);
        // a third row where the terminal has it: every key, help and quit included
        let (_, rows) = bar_plan(bar_keys(&STARTUP), 100, 3, true);
        let t = texts(&rows);
        assert!(rows.len() <= 3 && t.len() == 14 && t.last().map(String::as_str) == Some("quit"));
        // wide: every key on two rows
        let (_, rows) = bar_plan(bar_keys(&STARTUP), 180, 2, true);
        assert_eq!((rows.len(), texts(&rows).len()), (2, 14));
        // the narrowest terminal still has the way to the rest
        let (_, rows) = bar_plan(bar_keys(&STARTUP), 60, 2, true);
        assert_eq!(texts(&rows).last().map(String::as_str), Some("more keys"));
    }

    #[test]
    fn a_box_keeps_every_key() {
        // the editor's keys at 60 columns: no "?" (it would be typed), Esc last and shown
        let ed = [("Ctrl-S", "save and preview"), ("Shift+arrows", "select"), ("Ctrl-C/X/V", "copy, cut, paste"), ("Ctrl-Z", "undo"), ("F2", "external editor"), ("Esc", "close")];
        let items: Vec<BarItem> = ed.iter().map(|(k, d)| BarItem::Key { cap: k.to_string(), text: d.to_string(), code: hint_key(k), quiet: false }).collect();
        let (name, rows) = bar_plan(items, 60, 2, false);
        let t = texts(&rows);
        assert!(name.is_none());
        assert_eq!(t.len(), 6);
        assert_eq!(t.last().map(String::as_str), Some("close"));
        assert!(rows.iter().all(|r| r.iter().map(BarItem::width).sum::<usize>() < 56 || r.len() == 1));
    }

    /// Every key a section offers does something you can see, also while its list is empty or hasn't
    /// been read: it opens something, changes the screen, or says why not. A toolbar button that
    /// isn't in the key bar, and the keys of Flatpak and Automount where neither is installed, did
    /// nothing.
    #[test]
    fn every_key_on_offer_reacts_with_nothing_selected() {
        let mut distro = crate::distro::detect();
        distro.family = crate::distro::Family::Other;
        let sh = Shared { distro, is_root: true, dry_run: true, summary: Default::default(), notice: None };
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(160, 45)).unwrap();
        let mut look = |v: &mut Box<dyn View>| {
            term.draw(|f| v.draw(f, f.area(), &sh)).unwrap();
            let chips: Vec<String> = v.chips().iter().map(|c| format!("{} {}", c.label, c.on)).collect();
            // a spinner turns by itself
            let screen: String = term.backend().buffer().content().iter().map(|c| c.symbol()).filter(|s| !"⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏".contains(*s)).collect();
            (screen, chips, v.tab())
        };
        let (mut dead, mut tried) = (Vec::new(), 0);
        let count = crate::views::all(&sh).len();
        for n in 0..count {
            let fresh = |i: usize, page: Option<KeyCode>| {
                let mut v = crate::views::all(&sh).swap_remove(n);
                if !v.tabs().is_empty() {
                    v.set_tab(i, &sh);
                }
                if let Some(k) = page {
                    v.key(k.into(), &sh);
                }
                v
            };
            for i in 0..fresh(0, None).tabs().len().max(1) {
                let v = fresh(i, None);
                let pages: Vec<KeyCode> = v.chips().iter().filter(|c| c.tab > 0).map(|c| c.key).collect();
                for page in std::iter::once(None).chain(pages.into_iter().map(Some)) {
                    let v = fresh(i, page);
                    let mut keys: Vec<(KeyCode, String)> = v.chips().iter().filter(|c| c.tab == 0).map(|c| (c.key, c.label.clone())).collect();
                    for (h, what) in v.hints() {
                        for k in h.split([' ', '/']) {
                            match k {
                                "Enter" => keys.push((KeyCode::Enter, what.into())),
                                "space" => keys.push((KeyCode::Char(' '), what.into())),
                                k if k.chars().count() == 1 && !"↑↓←→".contains(k) => keys.push((KeyCode::Char(k.chars().next().unwrap()), what.into())),
                                _ => {}
                            }
                        }
                    }
                    for (k, what) in keys {
                        let mut v = fresh(i, page);
                        let before = look(&mut v);
                        // these send packets, or are the shell's own keys
                        let tab = v.tabs().get(i).copied().unwrap_or("");
                        if ["Diagnose", "Path", "Compare"].contains(&tab) || [KeyCode::Char('R'), KeyCode::Char('T'), KeyCode::Char('W')].contains(&k) {
                            continue;
                        }
                        let shown = v.chips().iter().any(|c| c.tab > 0 && c.on && c.key == k);
                        let (a, _, idle) = view_key(v.as_mut(), k.into(), &sh);
                        tried += 1;
                        // the key of the page shown changes nothing, which is what its cap says
                        if matches!(a, Act::None) && idle.is_none() && !shown && look(&mut v) == before {
                            dead.push(format!("{} › {} {page:?}: {k:?}, {what}", v.name(), v.tabs().get(i).unwrap_or(&"")));
                        }
                    }
                }
            }
        }
        dead.sort();
        dead.dedup();
        assert!(dead.is_empty(), "these keys do nothing you can see:\n  {}", dead.join("\n  "));
        assert!(tried > 200, "only {tried} keys tried");
    }

    /// A hang-up (the SSH session dropped, the window closed) asks the panel to leave, as SIGTERM does: it
    /// ended the panel on the spot, and half an archive stayed behind. So does SIGINT, which left the terminal raw. One
    /// that is ignored stays so.
    #[test]
    fn a_hang_up_leaves_the_ordinary_way() {
        for (sig, ignored) in [(libc::SIGHUP, false), (libc::SIGTERM, false), (libc::SIGINT, false), (libc::SIGHUP, true)] {
            // SAFETY: the child calls only what is async-signal-safe (signal, sigaction, raise, _exit).
            let status = unsafe {
                match libc::fork() {
                    0 => {
                        libc::signal(sig, if ignored { libc::SIG_IGN } else { libc::SIG_DFL });
                        leave_on_signals();
                        libc::raise(sig);
                        libc::_exit(if TERMINATE.load(std::sync::atomic::Ordering::SeqCst) { 7 } else { 8 })
                    }
                    pid => {
                        let mut s = 0;
                        assert_eq!(libc::waitpid(pid, &mut s, 0), pid);
                        s
                    }
                }
            };
            assert!(libc::WIFEXITED(status), "signal {sig} ended it: {status}");
            assert_eq!(libc::WEXITSTATUS(status), if ignored { 8 } else { 7 }, "signal {sig}, ignored: {ignored}");
        }
    }

    /// Keys that share a cap ("l L m f s", the auditd lists) are clicked one by one: the whole cap was
    /// the first key's, so a click on m or s opened the list that was shown already.
    #[test]
    fn each_key_of_a_shared_cap_is_clicked() {
        let hits = |cap: &str| {
            let it = BarItem::Key { cap: cap.into(), text: "what they do".into(), code: hint_key(cap), quiet: false };
            it.spans().into_iter().map(|(s, h)| (s.content.to_string(), h)).collect::<Vec<_>>()
        };
        let key = |c| Some(Hit::Key(KeyCode::Char(c)));
        assert_eq!(hits("w l"), [(" w".to_string(), key('w')), (" l ".into(), key('l')), (" what they do   ".into(), key('w'))]);
        assert_eq!(hits("[ ]")[..2], [(" [".to_string(), key('[')), (" ] ".into(), key(']'))]);
        assert_eq!(hits("Enter")[0], (" Enter ".to_string(), Some(Hit::Key(KeyCode::Enter))));
        assert_eq!(hits("Tab ↑↓").len(), 2, "a key and arrows stay one cap");
    }

    #[test]
    fn button_text() {
        assert_eq!(chip_text("⇄ TCP buffers… (b)"), "tcp buffers…");
        assert_eq!(chip_text("+ Install (i)"), "install");
        assert_eq!(chip_text("▶ Preview"), "preview");
    }

    // ----------------------------------------------------------------------- lists that move by themselves

    /// A panel at this section, the keyboard in it, nothing loaded and nothing that can be changed.
    fn at_section(i: usize) -> App {
        let mut app = App::new(Shared { distro: crate::distro::detect(), is_root: true, dry_run: true, summary: Default::default(), notice: None });
        (app.cur, app.side_focus) = (i, false);
        app.activated[i] = true;
        app
    }

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    /// Draw a frame, its rows as text.
    fn frame(app: &mut App) -> Vec<String> {
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        let b = t.backend().buffer().clone();
        (0..40).map(|y| (0..120).map(|x| b[(x, y)].symbol().to_string()).collect()).collect()
    }

    /// What the toolbar has no room for of a page's note goes at a word, and shows that it does; a word or two
    /// of it would say nothing.
    #[test]
    fn a_note_is_cut_at_a_word() {
        let note = "UDP's bytes: s on Connections counts them";
        assert_eq!(toolbar_note(note, 41), note);
        assert_eq!(toolbar_note(note, 40), "UDP's bytes: s on Connections counts…");
        assert_eq!((toolbar_note(note, 12).as_str(), toolbar_note(note, 11).as_str(), toolbar_note("read-only", 9).as_str()), ("UDP's…", "", "read-only"));
        // on the screen: a filter that can't be read leaves no room for the whole reason
        let mut app = at_section(5);
        app.toolbar_note = "nothing:here: not a word known here. Known: process: pid: unit: user: container:".into();
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(150, 3)).unwrap();
        t.draw(|f| app.draw_toolbar(f, f.area(), Vec::new())).unwrap();
        let row: String = (0..150).map(|x| t.backend().buffer()[(x, 1)].symbol().to_string()).collect();
        assert!(row.contains("   nothing:here: not a word known") && row.trim_end_matches(['│', ' ']).ends_with('…'), "{row}");
    }

    /// The box on top: its title.
    fn title(app: &App) -> &str {
        match &app.dialog {
            Some(Dialog::Detail { title, .. } | Dialog::Preparing { title, .. } | Dialog::Form { title, .. }) => title,
            Some(_) => "another box",
            None => "none",
        }
    }

    /// Connections with those of these programs (their PIDs) open, the first one on top: each to 10.0.0.PID.
    fn connections(pids: &[u32]) -> crate::sys::conns::Snapshot {
        let mut s = crate::sys::conns::sample();
        let one = (*s.rows[1]).clone();
        let row = |pid: &u32| {
            let mut c = one.clone();
            (c.id, c.remote) = (u64::from(*pid), format!("10.0.0.{pid}:443").parse().unwrap());
            (c.who.pid, c.who.name) = (Some(*pid), format!("prog{pid}"));
            std::sync::Arc::new(c)
        };
        s.rows = pids.iter().map(row).collect();
        s.seq = pids.len() as u64;
        s
    }

    fn live(pids: &[u32]) -> App {
        let mut app = at_section(crate::views::NETWORK);
        app.views[app.cur] = crate::views::with_connections(connections(pids));
        app.views[app.cur].set_tab(2, &app.sh);
        frame(&mut app);
        app
    }

    fn moves(app: &mut App, pids: &[u32]) {
        NEXT_LIST.set(Some(connections(pids)));
        frame(app);
    }

    /// The buttons of an open box act on the connection it shows, wherever the list has it by now. The
    /// first row isn't followed when new ones come above it: w asked for the owner of another address, and
    /// p opened another program's process, with the keys that end it.
    #[test]
    fn a_box_keeps_to_its_row() {
        let _alone = crate::progress::alone();
        let (w, p) = (KeyCode::Char('w'), KeyCode::Char('p'));
        let mut app = live(&[21, 22]);
        press(&mut app, KeyCode::Enter);
        assert_eq!(title(&app), "prog21 to 10.0.0.21:443");
        moves(&mut app, &[24, 23, 21, 22]);
        assert_eq!(app.views[app.cur].table().unwrap().selected().unwrap().key, "24", "the newest stay in view");
        press(&mut app, w);
        assert!(title(&app).contains("10.0.0.21"), "{}", title(&app));
        // back in the box, and the list has moved once more
        press(&mut app, KeyCode::Esc);
        moves(&mut app, &[25, 24, 23, 22, 21]);
        press(&mut app, w);
        assert!(title(&app).contains("10.0.0.21"), "{}", title(&app));
        app.close_all();
        // its process: this one
        let me = std::process::id();
        let mut app = live(&[21, 22]);
        press(&mut app, KeyCode::Enter);
        let mut s = connections(&[1, 21, 22]);
        std::sync::Arc::make_mut(&mut s.rows[1]).who.pid = Some(me);
        NEXT_LIST.set(Some(s));
        frame(&mut app);
        press(&mut app, p);
        assert!(matches!(&app.dialog, Some(Dialog::Detail { proc: Some(r), .. }) if r.pid as u32 == me), "{}", title(&app));
        // the keys of a process's box are that process's, whatever the list does
        moves(&mut app, &[1]);
        press(&mut app, p);
        assert!(app.proc_target.as_ref().is_some_and(|(r, _)| r.pid as u32 == me), "{}", title(&app));
    }

    /// A box that was looked up in the background offers what its own row has, though the list has moved
    /// meanwhile: here the program, which nobody knows of the connection above it.
    #[test]
    fn a_box_that_comes_later_is_about_its_row() {
        let mut app = live(&[21, 22]);
        press(&mut app, KeyCode::Enter);
        app.close_all();
        let mut s = connections(&[23, 21, 22]);
        std::sync::Arc::make_mut(&mut s.rows[0]).who = Default::default();
        NEXT_LIST.set(Some(s));
        frame(&mut app);
        assert_eq!(app.views[app.cur].table().unwrap().selected().unwrap().key, "23");
        app.handle(Act::Detail("WHOIS 10.0.0.21".into(), vec![Line::from("text")]));
        let Some(Dialog::Detail { actions, .. }) = &app.dialog else { panic!("{}", title(&app)) };
        assert!(actions.iter().any(|(_, c)| *c == KeyCode::Char('p')), "{actions:?}");
        assert_eq!(app.views[app.cur].table().unwrap().selected().unwrap().key, "21");
    }

    /// When the connection has left the page the box still speaks of it, and never of the row that is there
    /// now.
    #[test]
    fn a_box_whose_row_is_gone() {
        let _alone = crate::progress::alone();
        for tail in [&[31, 33][..], &[]] {
            let mut app = live(&[31, 32, 33]);
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Enter);
            assert_eq!(title(&app), "prog32 to 10.0.0.32:443");
            moves(&mut app, tail);
            press(&mut app, KeyCode::Char('w'));
            assert!(title(&app).contains("10.0.0.32") && !title(&app).contains("prog"), "{}", title(&app));
        }
    }

    /// The keys a view got, with the row it had selected.
    #[derive(Default)]
    struct List {
        table: TableView,
        got: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl View for List {
        fn name(&self) -> &'static str {
            "list"
        }
        fn activate(&mut self, _sh: &Shared) {}
        fn poll(&mut self, _sh: &Shared) {}
        fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
            self.table.render(f, area, "List", &["NAME"], &[Constraint::Min(8)], true);
        }
        fn key(&mut self, k: KeyEvent, _sh: &Shared) -> Act {
            if self.table.nav(k.code) {
                return Act::None;
            }
            let row = self.table.selected().map_or("-".to_string(), |r| r.cells[0].clone());
            self.got.borrow_mut().push(format!("{} {row}", key_name(k.code)));
            Act::Detail(row, vec![Line::from("text")])
        }
        fn hints(&self) -> Vec<(&'static str, &'static str)> {
            vec![("Enter", "open"), ("s", "stop"), ("l", "its log")]
        }
        fn table(&mut self) -> Option<&mut TableView> {
            Some(&mut self.table)
        }
    }

    /// Rows with these keys and names.
    fn list(rows: &[(&str, &str)]) -> (App, std::rc::Rc<std::cell::RefCell<Vec<String>>>) {
        let v = List::default();
        let got = v.got.clone();
        let mut app = at_section(0);
        app.views[0] = Box::new(v);
        set(&mut app, rows);
        frame(&mut app);
        (app, got)
    }

    fn set(app: &mut App, rows: &[(&str, &str)]) {
        app.views[0].table().unwrap().set_rows(rows.iter().map(|(k, n)| TRow::new(*k, vec![n.to_string()])).collect());
    }

    /// The same in every section: a box acts on its own row, or says that it is gone, and stays. Rows
    /// that share a key, or have none, are what they were: the selected one counts.
    #[test]
    fn every_box_keeps_to_its_row() {
        let (s, l) = (KeyCode::Char('s'), KeyCode::Char('l'));
        let (mut app, got) = list(&[("a", "A"), ("b", "B"), ("c", "C")]);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        set(&mut app, &[("b", "B2"), ("c", "C")]);
        app.views[0].table().unwrap().select_pos(1);
        press(&mut app, s);
        // a box from a box: both are about the same row
        app.views[0].table().unwrap().select_pos(1);
        press(&mut app, l);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Esc);
        assert_eq!((title(&app), got.borrow().join(", ").as_str()), ("B", "Enter B, s B2, l B2"));
        // it is gone, and another has its place
        set(&mut app, &[("a", "A"), ("c", "C")]);
        press(&mut app, s);
        assert_eq!((title(&app), got.borrow().len(), app.status.as_ref().unwrap().0.as_str()), ("B", 3, "what this box is about isn't in the list any more"));
        set(&mut app, &[("a", "A"), ("b", "B3")]);
        press(&mut app, s);
        assert_eq!(got.borrow().last().unwrap(), "s B3", "back again");
        // the same key twice, and none: nothing moves
        for key in ["x", ""] {
            let (mut app, got) = list(&[(key, "A"), (key, "B"), (key, "C")]);
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Enter);
            press(&mut app, s);
            assert_eq!(got.borrow().join(", "), "Enter B, s B", "{key:?}");
        }
        let (mut app, got) = list(&[("", "A"), ("", "B")]);
        press(&mut app, KeyCode::Enter);
        set(&mut app, &[("k", "K")]);
        press(&mut app, s);
        assert_eq!(got.borrow().join(", "), "Enter A, s K", "without a key nobody can tell: as before");
        // what the box is about ends with it: a page opened next has nothing to do with that row
        app.close_all();
        press(&mut app, KeyCode::F(5));
        assert!(app.about_key.is_none());
    }

    /// Services, one of the sections that load anew under an open box: the log is that of the unit in the
    /// box's title, not of the unit that stands where it stood.
    #[test]
    fn a_unit_s_box_keeps_to_its_unit() {
        let _alone = crate::progress::alone();
        let mut app = at_section(crate::views::SERVICES);
        let units = |app: &mut App, names: &[&str]| app.views[app.cur].table().unwrap().set_rows(names.iter().map(|n| TRow::new(*n, vec![n.to_string(); 6])).collect());
        let wait = |app: &mut App| {
            let until = Instant::now() + Duration::from_secs(60);
            while matches!(app.dialog, Some(Dialog::Preparing { .. })) && Instant::now() < until {
                thread::sleep(Duration::from_millis(20));
                app.poll_dialog();
            }
        };
        units(&mut app, &["one.service", "two.service"]);
        press(&mut app, KeyCode::Enter);
        wait(&mut app);
        assert_eq!(title(&app), "one.service");
        // a unit above it, then its own row gone
        units(&mut app, &["new.service", "one.service", "two.service"]);
        app.views[app.cur].table().unwrap().select_pos(0);
        press(&mut app, KeyCode::Char('l'));
        wait(&mut app);
        assert!(title(&app).contains("one") || app.status.as_ref().is_some_and(|s| s.0.contains("one")), "{} {:?}", title(&app), app.status.as_ref().map(|s| &s.0));
        let mut app = at_section(crate::views::SERVICES);
        units(&mut app, &["one.service", "two.service"]);
        press(&mut app, KeyCode::Enter);
        wait(&mut app);
        units(&mut app, &["two.service"]);
        press(&mut app, KeyCode::Char('x'));
        assert_eq!((title(&app), app.status.as_ref().unwrap().0.as_str()), ("one.service", "what this box is about isn't in the list any more"));
    }

    /// Copy takes the row it was opened on, not the one that stands there when the form is answered.
    #[test]
    fn copy_takes_the_row_it_was_opened_on() {
        let mut app = live(&[41, 42]);
        press(&mut app, KeyCode::Char('y'));
        moves(&mut app, &[43, 41, 42]);
        press(&mut app, KeyCode::Enter);
        assert!(app.clipboard.contains("10.0.0.41:443") && !app.clipboard.contains("10.0.0.43"), "{}", app.clipboard);
    }

    /// The two clicks of a double click are on the row of the first, though the list has moved between them;
    /// a turn of the wheel or a key between them makes it two single clicks.
    #[test]
    fn a_double_click_in_a_moving_list() {
        let line = |app: &mut App, text: &str| frame(app).iter().position(|r| r.contains(text)).unwrap() as u16;
        let mut app = live(&[51, 52, 53, 54]);
        let y = line(&mut app, "10.0.0.53:443");
        app.click(50, y);
        moves(&mut app, &[56, 55, 51, 52, 53, 54]);
        assert_eq!(line(&mut app, "10.0.0.51:443"), y, "another row stands there now");
        app.click(50, y);
        assert_eq!(title(&app), "prog53 to 10.0.0.53:443");
        // the first row, which isn't followed
        app.close_all();
        moves(&mut app, &[51, 52, 53, 54]);
        let y = line(&mut app, "10.0.0.51:443");
        app.click(50, y);
        moves(&mut app, &[57, 51, 52, 53, 54]);
        app.click(50, y);
        assert_eq!(title(&app), "prog51 to 10.0.0.51:443");
        app.close_all();
        // the row of the first click has left: a first click on the one that is there
        app.click(50, y);
        moves(&mut app, &[58, 52]);
        app.click(50, y);
        assert_eq!(title(&app), "none");
        app.click(50, y);
        assert_eq!(title(&app), "prog58 to 10.0.0.58:443");
        app.close_all();
        // the wheel, a key, another place in between: no double click
        for between in [|app: &mut App, _y: u16| app.scroll(true), |app: &mut App, _y: u16| press(app, KeyCode::Down), |app: &mut App, y: u16| app.click(50, y + 1)] {
            app.click(50, y);
            between(&mut app, y);
            frame(&mut app);
            app.click(50, y);
            assert_eq!(title(&app), "none");
            app.last_click = None;
        }
    }

    /// A filter that can't be read says why in the status line once it is kept, by Enter or by a click
    /// elsewhere, not while it is typed; half a word counts from then on.
    #[test]
    fn a_kept_filter_that_is_wrong_says_why() {
        let typed = |text: &str| {
            let mut app = live(&[61, 62]);
            press(&mut app, KeyCode::Char('/'));
            text.chars().for_each(|c| press(&mut app, KeyCode::Char(c)));
            app
        };
        let rows = |app: &mut App| app.views[app.cur].table().unwrap().len();
        let said = |app: &App| app.status.as_ref().map(|s| s.0.clone()).unwrap_or_default();
        let why = "port:abc: a port (443), a list (80,443) or a range (8000-8100), from 1 to 65535; service names aren't looked up";
        let mut app = typed("port:abc");
        assert_eq!((said(&app).as_str(), app.filtering), ("", true));
        press(&mut app, KeyCode::Enter);
        assert_eq!((said(&app).as_str(), app.filtering, rows(&mut app)), (why, false, 2));
        let mut app = typed("port:abc");
        let y = frame(&mut app).iter().position(|r| r.contains("10.0.0.62:443")).unwrap() as u16;
        app.click(50, y);
        assert_eq!((said(&app).as_str(), app.filtering), (why, false));
        // it goes with the filter: with a right one, with Esc, and with Esc while one is typed
        let again = |app: &mut App, keys: &str| keys.chars().for_each(|c| press(app, match c { '^' => KeyCode::Esc, '$' => KeyCode::Enter, c => KeyCode::Char(c) }));
        for keys in ["^/port:443$", "^", "/^"] {
            let mut app = typed("port:abc");
            press(&mut app, KeyCode::Enter);
            again(&mut app, keys);
            assert_eq!(said(&app), "", "{keys}");
        }
        // and nothing else goes with it
        let mut app = typed("port:abc");
        press(&mut app, KeyCode::Enter);
        app.set_status("something else", Level::Info);
        again(&mut app, "^/port:443$^");
        assert_eq!(said(&app), "something else");
        // half a word: left out until it is kept, whichever way
        let mut app = typed("por");
        assert_eq!(rows(&mut app), 2);
        press(&mut app, KeyCode::Enter);
        assert_eq!((said(&app).as_str(), rows(&mut app)), ("", 0));
        let mut app = typed("por");
        app.switch(0);
        app.cur = crate::views::NETWORK;
        assert_eq!((said(&app).as_str(), rows(&mut app)), ("", 0));
    }

    /// A button clicked while half a word stands in the filter: the whole of it counts then, and may leave out
    /// the row the button was offered for. It does nothing to the row that is there instead.
    #[test]
    fn a_button_is_for_the_row_it_was_offered_for() {
        let _alone = crate::progress::alone();
        let start = || {
            let mut app = live(&[71, 72]);
            press(&mut app, KeyCode::Char('/'));
            // "w" is the start of where: and no text of the first row
            press(&mut app, KeyCode::Char('w'));
            app
        };
        let mut s = connections(&[71, 72]);
        std::sync::Arc::make_mut(&mut s.rows[1]).who.name = "www".into();
        let place = |rows: &[String], text: &str| rows.iter().enumerate().find_map(|(y, r)| r.find(text).map(|at| (y as u16, r[..at].chars().count() as u16 + 1))).unwrap_or_else(|| panic!("no {text} on the screen"));
        let mut app = start();
        NEXT_LIST.set(Some(s.clone()));
        let rows = frame(&mut app);
        assert_eq!(app.views[app.cur].table().unwrap().len(), 2, "half a word is left out");
        let (y, x) = place(&rows, " w  WHOIS");
        app.click(x, y);
        assert_eq!((title(&app), app.filtering, app.status.as_ref().unwrap().0.as_str()), ("none", false, "the row this was for doesn't pass the filter"));
        // a button of the page has nothing to do with the row, and one whose row passes does what it says
        for (at, want) in [(" G  GeoIP", "GeoIP"), (" w  WHOIS", "WHOIS 10.0.0.72")] {
            let mut app = start();
            NEXT_LIST.set(Some(s.clone()));
            frame(&mut app);
            app.views[app.cur].table().unwrap().select_pos(usize::from(want.starts_with("WHOIS")));
            let rows = frame(&mut app);
            let (y, x) = place(&rows, at);
            app.click(x, y);
            assert!(title(&app).contains(want), "{at}: {} {:?}", title(&app), app.status.as_ref().map(|s| &s.0));
        }
    }
}
