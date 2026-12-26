// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Connections, the live list, and Network › Traffic, the same added up by program
//! (sys::conns). The Network section hands its draw, keys and chips to [`Live`] whenever one of the two
//! is shown. The list is made on threads of its own, from the first visit on; a new one is taken in as
//! the page is drawn, so nothing here waits.
//!
//! A cell says what is known. What isn't is "-", and the row's box says why.

use std::sync::Arc;

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use crate::app::{Act, Shared};
use crate::connections_cmd::Bases;
use crate::sys::connfilter::{Filter, WORDS};
use crate::sys::conns::{self, Conn, End, Engine, Program, Snapshot, State, Status, Want};
use crate::sys::sockdiag::UDP;
use crate::sys::who::How;
use crate::ui::*;
use crate::util::{ellipsize, fmt_bytes, fmt_duration, fmt_short, sanitize, short_addr};

/// Rows in the table at most while it isn't sorted: the newest of those that pass the filter.
const ROWS: usize = 5_000;

/// The two pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Connections,
    Traffic,
}

/// The state of the two pages.
pub struct Live {
    page: Page,
    table: TableView,
    engine: Option<Engine>,
    /// The list shown, and its number.
    snap: Option<Arc<Snapshot>>,
    seen: u64,
    /// The connections added up, for Traffic.
    programs: Vec<Program>,
    /// The filter in use: the last text that could be read, which is another one than the box holds while
    /// `wrong` says what is wrong with that.
    filter: Filter,
    text: String,
    wrong: Option<String>,
    /// That text is kept as it is: nobody is typing on it.
    kept: bool,
    /// Closed connections are shown, and those between this machine's own programs.
    closed: bool,
    local: bool,
    /// How many of the latter there are.
    locals: usize,
    /// How many the filter leaves out only because nobody knows what it asks for.
    unsure: usize,
    /// How many have a program that can't be looked into from here.
    unseen: usize,
    /// Only the newest [`ROWS`] go into the table: it isn't sorted.
    cut: bool,
    /// The sort the rows were made for, and whether the first row was the selected one when they were drawn
    /// last: nobody has picked one then.
    sort: Option<(usize, bool)>,
    top: bool,
    /// The connection a key was pressed on last: its box can outlive its row.
    last: Option<Arc<Conn>>,
    /// Whether the IN column is there: one of the rows is in a container.
    inside: bool,
    /// GeoIP labels for the remote ends.
    labels: crate::sys::geo::Labels,
    /// A test's list: no engine replaces it.
    #[cfg(test)]
    held: bool,
}

impl Default for Live {
    fn default() -> Live {
        Live {
            page: Page::Connections,
            table: TableView::default(),
            engine: None,
            snap: None,
            seen: u64::MAX,
            programs: Vec::new(),
            filter: Filter::default(),
            text: String::new(),
            wrong: None,
            kept: false,
            closed: true,
            local: true,
            locals: 0,
            unsure: 0,
            unseen: 0,
            cut: true,
            sort: None,
            top: true,
            last: None,
            inside: false,
            labels: Default::default(),
            #[cfg(test)]
            held: false,
        }
    }
}

// ------------------------------------------------------------------------------- what a row says

/// The program's short name, "" when it isn't known.
fn program(c: &Conn) -> String {
    let n = if c.who.name.is_empty() { c.who.program.rsplit('/').next().unwrap_or("") } else { &c.who.name };
    sanitize(n)
}

/// What the connection is, in a few words: "curl to 93.184.216.34:443", "nginx from 198.51.100.7:51234".
fn name(c: &Conn) -> String {
    let who = program(c);
    let who = if who.is_empty() { "Connection" } else { &who };
    format!("{who} {} {}", match c.out { Some(true) => "to", Some(false) => "from", None => "with" }, c.remote_text())
}

/// Why the program isn't known, or how it is. `unseen`: why some can't be looked into ([`Status::unseen`]).
fn known_by(c: &Conn, unseen: Option<&str>) -> String {
    match c.who.how {
        How::Holder if c.state.over() => "it held the socket".into(),
        How::Holder => "it holds the socket".into(),
        How::Listener if c.state.over() => format!("it listens on port {}, where this came in; the connection was over before a look could see which process had it", c.local.port()),
        How::Listener if c.state == State::Ending && c.kernel_state != "CLOSE-WAIT" => format!("it listens on port {}, where this came in; the program had closed the connection before a look could see which process had it, and the kernel does the rest", c.local.port()),
        How::Listener => format!("it listens on port {}, where this came in; no process has taken the connection from the queue yet", c.local.port()),
        How::Gone => "not known: the connection was closed before its program could be looked up".into(),
        How::NeedsRoot if c.who.uid == Some(crate::util::euid()) => "not known: no process of this user that can be looked into has it; root may see which one does".into(),
        How::NeedsRoot => "not known: it belongs to another user, whose processes only root can look into".into(),
        How::NotYet => "not known yet: it is being looked up".into(),
        How::Nobody => "none: no process seen here has the socket open. The kernel holds some itself (NFS, iSCSI, WireGuard), as root; one on its way between two programs (SCM_RIGHTS in unix(7)) or a hidden process looks the same".into(),
        How::Unseen => format!("not known: {}", unseen.unwrap_or("its process can't be looked into from here")),
    }
}

/// Why `where:` in the filter finds none, or not all.
fn unplaced(bases: Bases, filter: &Filter) -> Option<Lack> {
    let why = bases.lack(filter, "")?;
    Some(Lack { long: "a GeoIP database is missing".into(), short: "no GeoIP".into(), why: format!("P{}. G gets one.", why.strip_prefix('p')?) })
}

/// The container a connection is in, "" for this machine itself.
fn container(c: &Conn) -> String {
    let p = &c.who.place;
    if p.engine.is_empty() { String::new() } else { sanitize(if p.name.is_empty() { p.engine } else { &p.name }) }
}

/// A round trip time in milliseconds.
fn rtt(us: u32) -> String {
    let ms = f64::from(us) / 1000.0;
    // on loopback it is a few microseconds
    if ms < 0.1 { format!("{ms:.3}") } else { format!("{ms:.1}") }
}

/// A moment (wall clock milliseconds) as local date and time, with seconds.
fn when(ms: i64) -> String {
    crate::util::fmt_stamp(ms.div_euclid(1000)).split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

/// A row of Connections; `place`: the GeoIP label of the remote end; `inside`: with the IN column.
fn row(c: &Conn, place: &str, at: i64, inside: bool) -> TRow {
    let dash = || "-".to_string();
    let rate = |r: Option<f64>| r.map_or_else(dash, fmt_short);
    let who = program(c);
    let mut cells = vec![
        match c.who.how {
            // the kernel's own are root's
            How::Nobody => c.who.uid.filter(|u| *u != 0).map_or(conns::NO_PROCESS.into(), |u| format!("{} (user {u})", conns::NO_PROCESS)),
            // nothing more will be known of it than whose it is
            How::Unseen if who.is_empty() => c.who.uid.map_or_else(dash, |u| format!("- (user {u})")),
            _ if who.is_empty() => dash(),
            _ => who,
        },
        c.remote_text(),
        c.state.word().to_string(),
        rate(c.rx_rate),
        rate(c.tx_rate),
        c.out.map_or_else(dash, |out| if out { "out" } else { "in" }.into()),
        c.proto().to_string(),
        c.rtt_us.map_or_else(dash, rtt),
        c.resent.map_or_else(dash, |n| n.to_string()),
        c.age(at).map_or_else(dash, fmt_duration),
    ];
    if inside {
        cells.push(container(c));
    }
    let wher = cells.len();
    cells.extend([if place.is_empty() { dash() } else { place.to_string() }, c.who.pid.map_or_else(dash, |p| p.to_string()), c.local_text(), c.rx.map_or_else(dash, fmt_bytes), c.tx.map_or_else(dash, fmt_bytes)]);
    let over = c.state.over();
    let mut r = TRow::new(c.id.to_string(), cells).named(name(c));
    if over {
        r.style = fg(DIM);
    } else {
        let moving = |x: Option<f64>, col| if x.is_some_and(|x| x >= 1.0) { col } else { MUTED };
        r = r.color(3, moving(c.rx_rate, GREEN)).color(4, moving(c.tx_rate, YELLOW)).color(6, MUTED);
        if c.out.is_none() {
            r = r.color(5, MUTED);
        }
        for col in wher..wher + 5 {
            r = r.color(col, MUTED);
        }
    }
    match c.state {
        State::New => r = r.color(2, CYAN),
        State::Open => r = r.color(2, GREEN),
        State::Ending => r = r.color(2, YELLOW),
        State::Closed => {}
        State::Failed => r = r.color(2, RED),
    }
    if c.resent.is_some_and(|n| n > 0) {
        r = r.color(8, YELLOW);
    }
    if c.who.how == How::Nobody {
        r = r.color(0, YELLOW);
    }
    r
}

/// The column of IN, where it is there: on Connections, and on Traffic.
const IN: usize = 10;
const IN_TRAFFIC: usize = 8;

/// The columns of Connections for this much room, each with its width. The first stays, the others scroll:
/// the most telling ones come first, whole on 80 columns up to the rates and on 120 up to the age. WHERE
/// takes what the ones before it leave.
fn columns(room: usize, inside: bool) -> Vec<(&'static str, usize)> {
    let wide = room >= 91;
    let rate = if wide { 6 } else { 5 };
    let mut v = vec![("PROGRAM", if wide { 15 } else { 13 }), ("REMOTE", 21), ("STATE", 6), ("↓/S", rate), ("↑/S", rate), ("DIR", 3), ("PROTO", 5), ("RTT MS", 6), ("RESENT", 6), ("AGE", 7)];
    if inside {
        v.push(("IN", 12));
    }
    let rest = [("PID", 7), ("LOCAL", 21), ("RECEIVED", 10), ("SENT", 10)];
    let sum = |v: &[(&str, usize)]| v.iter().map(|c| c.1 + 1).sum::<usize>();
    let left = room.saturating_sub(sum(&v));
    let wher = match left.saturating_sub(sum(&rest)) {
        w @ 12.. => w.min(60),
        _ if left >= 12 => left.min(40),
        _ => 22,
    };
    v.push(("WHERE", wher));
    v.extend(rest);
    v
}

/// As many whole words of `s` as fit in `w` columns; a first word that doesn't is cut, and shows it.
fn short_words(s: &str, w: usize) -> String {
    let mut out = String::new();
    for word in s.split_whitespace() {
        if !out.is_empty() && out.chars().count() + 1 + word.chars().count() > w {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    ellipsize(&out, w)
}

/// The same for a sentence, which shows that it goes on.
fn short_text(s: &str, w: usize) -> String {
    if s.chars().count() <= w { s.to_string() } else { format!("{}…", short_words(s, w.saturating_sub(1))) }
}

/// How a cell that is wider than its column is shortened.
fn fit(head: &str, text: &str, w: usize) -> String {
    match head {
        _ if w == 0 => String::new(),
        "REMOTE" | "LOCAL" => short_addr(text, w),
        // "- (user 65534)": whole or not at all
        "PROGRAM" if text.starts_with("- (") => "-".into(),
        // "ADDRESS (+3 more)"
        "TALKS TO MOST" => {
            let (a, more) = text.split_once(' ').map_or((text, ""), |(a, m)| (a, m));
            let n = more.chars().count();
            if more.is_empty() || n + 8 > w { short_addr(a, w) } else { format!("{} {more}", short_addr(a, w - n - 1)) }
        }
        _ => short_words(text, w),
    }
}

// ------------------------------------------------------------------------------- the box

/// A total in words: the bytes, how sure they are and how fast they grow, or why they aren't known.
fn total(c: &Conn, bytes: Option<u64>, rate: Option<f64>, st: &Status) -> String {
    let Some(n) = bytes else {
        return match c.end {
            _ if c.l4 == UDP => "not known: the kernel counts no bytes for a UDP socket".into(),
            End::Reset => "not known: its program reset the connection, and the kernel clears the counters before it tells".into(),
            _ if st.no_diag.is_some() => "not known: /proc/net has no byte counts".into(),
            _ => "not known: the kernel gave no count".into(),
        };
    };
    let t = if n < 1024 { some(n as usize, "byte") } else { format!("{} ({n} bytes)", fmt_bytes(n)) };
    match (c.end, rate) {
        (End::Told, _) => t,
        (End::Reset, _) => format!("{t} at the last look; the reset cleared the final count"),
        (End::Missed, _) => format!("{t} at the last look; what came after it isn't known"),
        (End::Not, Some(r)) if r >= 1.0 => format!("{t}, {} a second now", fmt_bytes(r as u64)),
        (End::Not, Some(_)) => format!("{t}, none in the last look"),
        (End::Not, None) => format!("{t}; how fast shows at the next look"),
    }
}

/// Everything about a connection, in words: the box's title and lines. `place`: its GeoIP label; `user`: the
/// name of its user; `lacks`: what the list lacks.
fn about(c: &Conn, s: &Snapshot, place: &str, user: &str, lacks: Vec<Lack>) -> (String, Vec<Line<'static>>) {
    let w = &c.who;
    let line = |k: &str, v: String| kv(k, v, FG);
    let mut v = Vec::new();
    let who = program(c);
    if who.is_empty() {
        v.push(kv("Program", known_by(c, s.status.unseen), YELLOW));
    } else {
        v.push(kv("Program", if w.program.is_empty() { who.clone() } else { sanitize(&w.program) }, CYAN));
        if let Some(p) = w.pid {
            v.push(line("Process", format!("{p} ({who})")));
        }
    }
    let p = &w.place;
    v.push(line("Runs in", match p.engine {
        // a container can use this machine's network: only the process tells
        "" if w.how == How::Nobody => "this machine's own network".into(),
        "" if w.pid.is_none() => "this machine's own network; whether in a container isn't known, as its program isn't".into(),
        "" => "this machine itself, not in a container on it".into(),
        // its number is all that is known: it can be the host's, seen from a container
        "namespace" if p.ns == 0 => format!("another network namespace{}: the kernel told of the close, and of nothing more", if p.name.is_empty() { String::new() } else { format!(" ({})", sanitize(&p.name)) }),
        "namespace" => format!("a network namespace of its own{}, made by no container engine known here", if p.name.is_empty() { String::new() } else { format!(" ({})", sanitize(&p.name)) }),
        e => format!("the container {}{}", container(c), if p.id.is_empty() { format!(" ({e})") } else { format!(" ({e} {})", sanitize(&p.id).chars().take(12).collect::<String>()) }),
    }));
    v.push(line("Remote", if c.port_known() { c.remote.to_string() } else { format!("{}: its port isn't known, the kernel forgot it before it told", c.remote.ip()) }));
    v.push(line("Where", if place.is_empty() { "not known: no GeoIP database places it (G gets one)".into() } else { place.to_string() }));
    let kernel = if c.kernel_state.is_empty() { String::new() } else { format!(" ({})", c.kernel_state) };
    v.push(match c.state {
        State::New => kv("State", format!("new: asked for, not answered yet{kernel}"), CYAN),
        State::Open if c.l4 == UDP => kv("State", format!("open: a UDP socket set to this one address{kernel}"), GREEN),
        State::Open => kv("State", format!("open{kernel}"), GREEN),
        State::Ending => kv("State", format!("ending: one side is done, the other isn't yet{kernel}"), YELLOW),
        State::Closed => line("State", "closed".into()),
        State::Failed => kv("State", "failed: it never opened, as it was refused or nobody answered", RED),
    });
    let age = c.age(s.at);
    // told by the kernel alone, out of a namespace that wasn't read, or left out of a full list
    let late = !p.engine.is_empty() && (p.ns == 0 || (c.state.over() && w.how != How::Holder)) || s.status.left_out > 0;
    v.push(line(if matches!(c.state, State::New | State::Failed) { "Asked for" } else { "Opened" }, match (c.opened, age) {
        (Some(o), Some(a)) if !c.state.over() => format!("{}, {} ago", when(o), fmt_duration(a)),
        (Some(o), _) => when(o),
        (None, _) if late => "not known: its start wasn't seen".into(),
        (None, _) => format!("before the list started ({}), so its age isn't known", when(s.status.since)),
    }));
    if let Some(t) = c.closed {
        let how = match c.end {
            End::Told => ": the kernel said so",
            End::Reset => ": its program reset it (SO_LINGER 0)",
            End::Missed => ": it was gone at the next look, without a message",
            End::Not => "",
        };
        let after = age.map(|a| format!(", after {}", if a == 0 { "less than a second".into() } else { fmt_duration(a) })).unwrap_or_default();
        v.push(line("Closed", format!("{}{after}{how}", when(t))));
    }
    v.push(line("Received", total(c, c.rx, c.rx_rate, &s.status)));
    v.push(line("Sent", total(c, c.tx, c.tx_rate, &s.status)));
    let why = || match c.end {
        _ if c.l4 == UDP => "none: UDP doesn't measure it",
        _ if s.status.no_diag.is_some() => "not known: /proc/net doesn't say",
        End::Reset => "not known: the reset cleared it",
        _ if c.state == State::Failed => "none: it never opened",
        _ if c.state == State::New => "not measured yet: nothing has come back",
        _ => "not known: the kernel didn't say",
    };
    v.push(line("Round trip", c.rtt_us.map_or_else(|| why().into(), |us| format!("{} ms", rtt(us)))));
    v.push(match c.resent {
        Some(0) => line("Sent again", "nothing".into()),
        Some(n) if matches!(c.state, State::New | State::Failed) => kv("Sent again", format!("{}: nobody answered", some(n as usize, "segment")), YELLOW),
        Some(n) => kv("Sent again", format!("{}: lost on the way, or answered too late", some(n as usize, "segment")), YELLOW),
        None => line("Sent again", if c.l4 == UDP { "none: UDP doesn't send again".into() } else { why().into() }),
    });
    v.push(line("Protocol", c.proto().into()));
    v.push(line("Local", if c.local.ip().is_unspecified() { format!("port {}: its address isn't known, the kernel forgot it before it told", c.local.port()) } else { c.local.to_string() }));
    v.push(line("Started by", match c.out {
        Some(true) => "this machine".into(),
        Some(false) => format!("the other end: it came in on port {}", c.local.port()),
        None => "not known: neither end says so".into(),
    }));
    if !who.is_empty() {
        v.push(line("Known because", known_by(c, s.status.unseen)));
    }
    if !w.unit.is_empty() {
        v.push(line("Unit", sanitize(&w.unit)));
    }
    v.push(line("User", match w.uid {
        Some(u) if user.is_empty() => format!("{u}"),
        Some(u) => format!("{} ({u})", sanitize(user)),
        None => "not known: the message of a close doesn't say".into(),
    }));
    // where it is written down
    let mut more = vec![if c.l4 == UDP { "udp(7)" } else { "tcp(7)" }];
    match w.how {
        How::NeedsRoot => more.push("proc_pid_fd(5)"),
        How::Listener => more.push("accept(2)"),
        _ => {}
    }
    if c.end == End::Reset {
        more.push("socket(7)");
    }
    if c.state == State::Failed {
        more.push("connect(2)");
    }
    if !p.engine.is_empty() {
        more.push("network_namespaces(7)");
    }
    more.push("sock_diag(7)");
    v.push(kv("More", more.join(", "), MUTED));
    if !lacks.is_empty() {
        v.push(Line::from(""));
        v.push(heading("What the list lacks"));
        v.extend(lacks.into_iter().map(|l| Line::from(Span::styled(format!("  • {}", l.why), fg(FG)))));
    }
    (name(c), v)
}

// ------------------------------------------------------------------------------- titles

/// Something the list lacks: for a title with room, for a narrow one, and in whole sentences.
struct Lack {
    long: String,
    short: String,
    why: String,
}

/// "container" or "containers".
fn some(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// What the list lacks, the gravest first. `unseen`: how many of its rows have a program that can't be looked
/// into from here.
fn lacking(s: &Status, at: i64, unseen: usize) -> Vec<Lack> {
    let mut v = Vec::new();
    let mut add = |long: String, short: String, why: String| v.push(Lack { long, short, why });
    if let Some(e) = &s.no_diag {
        add("no byte counts".into(), "no byte counts".into(), format!("The kernel couldn't be asked for its counters ({}): the list comes from /proc/net, which has no bytes, round trips or segments sent again.", sanitize(e)));
    }
    if s.left_out > 0 {
        add(format!("{} open ones left out", s.left_out), format!("{} left out", s.left_out), format!("{} more connections are open than the list holds: {} at most.", s.left_out, conns::ROWS_MAX));
    }
    // a close that was missed is no loss any more once it would have left the list
    if let Some(t) = s.lost_at.filter(|t| at - t < conns::CLOSED_FOR.as_millis() as i64) {
        let (day, clock) = when(t).split_once(' ').map(|(d, c)| (d.to_string(), c.to_string())).unwrap_or_default();
        add(format!("some closes missed at {clock}"), format!("closes missed {}", clock.get(..5).unwrap_or("")), format!("The kernel dropped messages on {day} at {clock}: some closed connections, and some shorter than a look, are missing."));
    }
    if let Some(e) = &s.no_closes {
        add("short ones can be missed".into(), "short ones missed".into(), format!("The kernel doesn't tell when a socket is closed: {}. A close shows at the next look, and a connection shorter than a look isn't seen.", sanitize(e)));
    }
    if s.spaces_missed > 0 {
        add(format!("{} not read", some(s.spaces_missed, "container")), format!("{} unread", some(s.spaces_missed, "container")), format!("{} couldn't be entered: what is connected in there isn't shown.{}", if s.spaces_missed == 1 { "1 other network namespace (a container's)".to_string() } else { format!("{} other network namespaces (containers')", s.spaces_missed) }, if s.not_root { " That needs root." } else { "" }));
    }
    if s.refused > 0 {
        let n = if s.refused == 1 { "1 process".to_string() } else { format!("{} processes", s.refused) };
        add(format!("{n} can't be looked into"), format!("{n} unread"), format!("{n} may not be looked into: connections of other network namespaces may be missing."));
    }
    if s.no_udp {
        add("no UDP of containers".into(), "no container UDP".into(), "UDP inside containers: this kernel's udp_diag isn't there.".into());
    }
    // (where no close at all is reported, that is said already)
    if s.deaf > 0 && s.no_closes.is_none() {
        add(format!("short ones in {} can be missed", some(s.deaf, "container")), "short ones missed".into(), format!("What opens and closes between two looks in {} (containers): the kernel doesn't report closed sockets from there.", some(s.deaf, "network namespace")));
    }
    if let Some(why) = s.unseen.filter(|_| unseen > 0) {
        // (several of them can be one program's)
        add(format!("the program of {unseen} can't be seen"), format!("{unseen} unseen"), format!("The program of {}: {why}.", some(unseen, "connection")));
    }
    if s.not_root {
        add("other users' programs need root".into(), "not root".into(), "Without root, the programs of other users aren't named.".into());
    }
    if s.naming {
        add("container names still to come".into(), "names to come".into(), "The names of containers: their engine hasn't answered yet.".into());
    }
    v
}

/// The part of a filter being typed that can be used already: without a last word that may become one with a
/// colon, or `not`. Taken as a text to look for, the "port" of "port:443" would empty the list.
fn begun(text: &str) -> &str {
    let at = text.char_indices().rev().find(|(_, c)| c.is_whitespace()).map_or(0, |(i, c)| i + c.len_utf8());
    let last = text[at..].trim_start_matches(['-', '!']).to_ascii_lowercase();
    if !last.is_empty() && WORDS.iter().chain(&["not"]).any(|w| w.starts_with(&last)) { &text[..at] } else { text }
}

/// A title of at most `room` columns: its name, the numbers, and what is missing, whole where there is room
/// for it. Where there isn't, first the notes are short, then the name goes (the sidebar says it), then the
/// numbers are the short ones, and last notes are counted rather than said.
fn title(room: usize, page: &str, numbers: &str, few: &str, notes: &[(String, String)]) -> String {
    let long: Vec<&str> = notes.iter().map(|n| n.0.as_str()).collect();
    let short: Vec<&str> = notes.iter().map(|n| n.1.as_str()).collect();
    let with = |head: String, notes: &[&str]| if notes.is_empty() { head } else { format!("{head} · {}", notes.join(", ")) };
    let full = if page.is_empty() { numbers.to_string() } else { format!("{page} · {numbers}") };
    let mut tries = vec![with(full.clone(), &long), with(full, &short), with(numbers.into(), &short), with(few.into(), &short)];
    for n in (0..short.len()).rev() {
        let more = if n > 0 { format!("+{} more", short.len() - n) } else { "incomplete".into() };
        tries.push(with(few.into(), &[&short[..n], &[more.as_str()]].concat()));
    }
    tries.push(few.into());
    let last = tries.len() - 1;
    let at = tries.iter().position(|t| t.chars().count() <= room).unwrap_or(last);
    short_words(&tries.swap_remove(at), room.max(1))
}

impl Live {
    /// The tab of Network the page shown is.
    pub fn page(&self) -> Page {
        self.page
    }

    /// Show a page, from the top and without a filter, and see to it that the list is being made.
    pub fn set_page(&mut self, p: Page) {
        self.page = p;
        self.table = TableView::default();
        self.table.fit = Some(fit);
        (self.filter, self.text, self.wrong) = Default::default();
        (self.sort, self.top) = (None, true);
        self.start();
        self.rebuild();
    }

    /// Start the threads that make the list, or say that somebody looks at it. A list nobody looked at for
    /// long has stopped, and begins anew: what it said then isn't how things are, and is shown no more.
    pub fn start(&mut self) {
        #[cfg(test)]
        if self.held {
            return;
        }
        let Some(e) = &self.engine else {
            self.engine = Some(Engine::start(Want { grace: Some(conns::GRACE), changes: None, once: false }));
            return;
        };
        let last = e.snapshot(u64::MAX).map(|s| s.seq);
        if e.touch() {
            self.seen = last.unwrap_or(self.seen);
            (self.snap, self.last) = (None, None);
            self.programs.clear();
            self.rebuild();
        }
    }

    /// Take over a new list, if there is one.
    fn poll(&mut self) {
        #[cfg(test)]
        if let Some(s) = crate::app::NEXT_LIST.take().filter(|_| self.held) {
            self.show(Arc::new(s));
        }
        if let Some(s) = self.engine.as_ref().and_then(|e| e.snapshot(self.seen)) {
            self.seen = s.seq;
            self.show(s);
        }
    }

    fn show(&mut self, s: Arc<Snapshot>) {
        self.programs = if self.page == Page::Traffic { conns::by_program(&s) } else { Vec::new() };
        self.snap = Some(s);
        self.rebuild();
    }

    fn rebuild(&mut self) {
        self.unseen = self.snap.as_ref().map_or(0, |s| s.rows.iter().filter(|c| c.who.how == How::Unseen).count());
        match self.page {
            Page::Connections => self.connections(),
            Page::Traffic => {
                if let Some(s) = self.snap.as_ref().filter(|_| self.programs.is_empty()) {
                    self.programs = conns::by_program(s);
                }
                self.traffic();
            }
        }
    }

    /// The rows of Connections: those the two toggles and the filter leave, the newest first.
    fn connections(&mut self) {
        let Some(s) = self.snap.clone() else {
            self.table.own = Some((0, 0));
            self.table.set_rows(Vec::new());
            return;
        };
        let (mut of, mut pass, mut locals, mut unsure) = (0, 0, 0, 0);
        let mut shown: Vec<(&Conn, String)> = Vec::new();
        // the busiest, and the oldest, may be among those that a cut leaves out
        self.cut = self.table.sort.is_none();
        let most = if self.cut { ROWS } else { usize::MAX };
        for c in &s.rows {
            let local = c.local_only();
            locals += usize::from(local && (self.closed || !c.state.over()));
            if (c.state.over() && !self.closed) || (local && !self.local) {
                continue;
            }
            of += 1;
            // the place costs a look into two databases: only where something asks for it
            let asked = !self.filter.is_empty();
            if !asked && shown.len() >= most {
                pass += 1;
                continue;
            }
            let place = self.labels.of(&c.remote.ip().to_string());
            if asked && !self.filter.matches(c, &place) {
                unsure += usize::from(self.filter.unsure(c, &place));
                continue;
            }
            pass += 1;
            if shown.len() < most {
                shown.push((c.as_ref(), place));
            }
        }
        (self.locals, self.unsure) = (locals, unsure);
        let inside = shown.iter().any(|(c, _)| !c.who.place.engine.is_empty());
        self.set_inside(inside, IN);
        let rows = shown.iter().map(|(c, place)| row(c, place, s.at, inside)).collect();
        // at the top the newest stay in view as they come; a row that was picked is followed
        let top = self.table.state.selected().is_none_or(|i| i == 0);
        self.table.own = Some((pass, of));
        self.table.set_rows(rows);
        if top {
            self.table.select_pos(0);
        }
    }

    /// The IN column comes or goes, as column `at`: those after it move, and the sort stays with its own.
    fn set_inside(&mut self, inside: bool, at: usize) {
        if inside != self.inside {
            self.inside = inside;
            let sort = match self.table.sort {
                Some((c, d)) if inside && c >= at => Some((c + 1, d)),
                Some((c, _)) if c == at => None,
                Some((c, d)) if c > at => Some((c - 1, d)),
                same => same,
            };
            // nobody has asked for another sort: on_filter() has nothing to do
            if self.sort == self.table.sort {
                self.sort = sort;
            }
            self.table.sort = sort;
        }
    }

    /// The rows of Traffic: one for each program, the busiest first.
    fn traffic(&mut self) {
        let dash = || "-".to_string();
        self.set_inside(self.programs.iter().any(|p| !p.place.is_empty()), IN_TRAFFIC);
        let rows = self
            .programs
            .iter()
            .map(|p| {
                let (name, place) = (sanitize(&p.name), sanitize(&p.place));
                let far = sanitize(&p.top_remote);
                let far = if p.remotes > 1 { format!("{far} (+{} more)", p.remotes - 1) } else { far };
                let rate = |r: f64| if r < 1.0 { String::new() } else { fmt_short(r) };
                let known = !name.is_empty();
                let mut cells = vec![if known { name.clone() } else { dash() }, p.pid.map_or_else(dash, |x| x.to_string()), rate(p.rx_rate), rate(p.tx_rate), if p.counted { fmt_bytes(p.rx) } else { dash() }, if p.counted { fmt_bytes(p.tx) } else { dash() }, p.tcp.to_string(), if p.udp > 0 { p.udp.to_string() } else { String::new() }];
                if self.inside {
                    cells.push(place.clone());
                }
                cells.push(far);
                // a process can take another name, and its container's can come later: its number stays
                TRow::new(p.pid.map_or_else(|| format!(":{name}:{place}"), |x| x.to_string()), cells)
                    .named(if known { name } else { "Programs not known".into() })
                    .color(0, if p.rx_rate + p.tx_rate >= 1.0 { CYAN } else { FG })
                    .color(1, MUTED)
                    .color(2, GREEN)
                    .color(3, YELLOW)
                    .color(4, MUTED)
                    .color(5, MUTED)
            })
            .collect();
        self.table.set_rows(rows);
    }

    /// What the list shown lacks, and first how many the filter can't tell.
    fn lacks(&self, s: &Snapshot) -> Vec<Lack> {
        let mut v = lacking(&s.status, s.at, self.unseen);
        if self.page == Page::Connections && self.unsure > 0 {
            let n = format!("{} unsure", self.unsure);
            v.insert(0, Lack { long: n.clone(), short: n, why: format!("{} more whose program, user, port or direction isn't known: leave that word out to see them.", self.unsure) });
        }
        if self.page == Page::Connections {
            v.extend(unplaced(Bases::here(&self.filter), &self.filter));
        }
        v
    }

    /// The title of the page shown, for a pane of `width` columns; `scrolls`: its columns don't all fit, and
    /// the table adds which are shown.
    fn title(&self, width: usize, scrolls: bool) -> String {
        let Some(s) = &self.snap else { return String::new() };
        // the frame's corners and the title's own spaces, then "· 2-5/14 ▸", or "· ◂ 11-14/15 ▸"
        let room = width.saturating_sub(4 + if !scrolls { 0 } else if self.table.hscroll > 0 { 15 } else { 11 });
        let st = &s.status;
        let mut notes: Vec<(String, String)> = self.lacks(s).into_iter().map(|l| (l.long, l.short)).collect();
        if self.page == Page::Traffic {
            // a close, or a short connection, isn't missed here: these are the ones open now
            notes.retain(|n| !n.0.contains("missed"));
            // the table adds how many there are
            let (n, of) = self.table.counts();
            let count = if self.table.filter.is_empty() { format!(" · {of}") } else { format!(" · {n} of {of}") };
            return title(room.saturating_sub(count.chars().count()), "", "Traffic by program", "Traffic", &notes);
        }
        let (pass, of) = self.table.counts();
        let all = format!("{} open, {} closed", st.open, st.closed);
        let filtered = !self.filter.is_empty();
        let (numbers, few) = if filtered { (format!("{all} · {pass} of {of}"), format!("{pass} of {of} ({} closed)", st.closed)) } else { (all.clone(), all) };
        if let Some(e) = &self.wrong {
            // what is wrong with the filter comes before everything else: the rows aren't those it asks for
            return short_text(&sanitize(e), room);
        }
        if self.cut && pass > ROWS {
            notes.insert(0, (format!("the newest {ROWS} shown"), format!("newest {ROWS} shown")));
        }
        if !self.closed && st.closed > 0 {
            notes.push(("closed ones hidden".into(), "closed hidden".into()));
        }
        if !self.local && self.locals > 0 {
            notes.push((format!("{} local hidden", self.locals), format!("{} local hidden", self.locals)));
        }
        title(room, "Connections", &numbers, &few, &notes)
    }

    /// Why the page has no row, and what to do.
    fn empty(&self) -> String {
        let Some(s) = &self.snap else { return format!("{} reading the connections", spinner()) };
        if let Some(e) = &self.wrong {
            return format!("{}. The rows are those of the last text that could be read, and none passes that.", sanitize(e));
        }
        let st = &s.status;
        let mut t = if self.page == Page::Traffic {
            if self.table.filter.is_empty() { "No program has a connection open now. One that does appears by itself.".to_string() } else { format!("No program passes the filter ({} have a connection). Esc clears it.", self.programs.len()) }
        } else {
            let hidden = [(!self.closed && st.closed > 0).then(|| format!("c shows the {} closed", st.closed)), (!self.local && self.locals > 0).then(|| format!("a shows the {} between programs of this machine", self.locals))];
            let hidden = hidden.into_iter().flatten().collect::<Vec<_>>().join(", ");
            match (self.filter.is_empty(), hidden.is_empty()) {
                (true, true) => "No connection now. New ones appear by themselves.".into(),
                (true, false) => format!("No connection to show: {hidden}."),
                (false, none) => format!("No connection passes the filter ({} looked at). Esc clears it, / changes it.{}", some(self.table.counts().1, "connection"), if none { String::new() } else { format!(" Hidden ones aren't looked at: {hidden}.") }),
            }
        };
        let mut lacks = self.lacks(s).into_iter().map(|l| l.why);
        // these may be the ones that are looked for
        if self.page == Page::Connections && self.unsure > 0 {
            t = format!("{t} {}", lacks.next().unwrap_or_default());
        }
        let lacks = lacks.collect::<Vec<_>>().join(" ");
        if !lacks.is_empty() {
            t = format!("{t} What the list lacks: {lacks}");
        }
        t
    }

    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        self.start();
        self.poll();
        let page = if self.page == Page::Traffic { "Traffic" } else { "Connections" };
        if self.table.len() == 0 {
            let t = self.title(area.width as usize, false);
            placeholder(f, area, if t.is_empty() { page } else { &t }, &self.empty(), MUTED);
            return;
        }
        // the borders, and the mark of the selected row
        let room = area.width.saturating_sub(3) as usize;
        let cols = match self.page {
            Page::Connections => columns(room, self.inside),
            Page::Traffic => {
                let mut v = vec![("PROGRAM", 15), ("PID", 7), ("↓/S", 6), ("↑/S", 6), ("RECEIVED", 10), ("SENT", 10), ("TCP", 5), ("UDP", 5)];
                if self.inside {
                    v.push(("IN", 12));
                }
                v.push(("TALKS TO MOST", 16));
                v
            }
        };
        let mut area = area;
        let title = self.title(area.width as usize, wide() || cols.iter().map(|c| c.1 + 1).sum::<usize>() > room + 1);
        let last = cols.len() - 1;
        let widths: Vec<Constraint> = cols.iter().enumerate().map(|(i, c)| if self.page == Page::Traffic && i == last { Constraint::Min(c.1 as u16) } else { Constraint::Length(c.1 as u16) }).collect();
        let heads: Vec<&str> = cols.iter().map(|c| c.0).collect();
        // a filter that was kept though it can't be read: the whole reason, where the title has no room for it
        if let Some(e) = self.wrong.as_deref().map(sanitize).filter(|e| self.kept && *e != title) {
            let why: Vec<Line> = crate::app::wrap_words(&e, area.width.saturating_sub(2) as usize).into_iter().map(|l| Line::from(Span::styled(format!(" {l}"), fg(YELLOW)))).collect();
            let [note, rest] = Layout::vertical([Constraint::Length(why.len() as u16), Constraint::Min(5)]).areas(area);
            f.render_widget(Paragraph::new(why), note);
            area = rest;
        }
        self.table.render(f, area, &title, &heads, &widths, true);
        self.top = self.table.state.selected().is_none_or(|i| i == 0);
    }

    /// The filter's text or the sort may have changed.
    pub fn on_filter(&mut self) {
        if self.page != Page::Connections {
            return;
        }
        if self.table.filter != self.text {
            self.read_filter(false);
        }
        if self.table.sort != self.sort {
            self.sort = self.table.sort;
            // sorted now: all of them count; or not any more: the newest do
            if self.cut != self.sort.is_none() {
                self.connections();
            }
            // the table goes on with the selected row; where none was picked it is the first ones that count
            if self.top {
                self.table.select_pos(0);
            }
        }
    }

    /// Nobody types on the filter any more: its last word counts too. What is wrong with it, if anything.
    pub fn filter_done(&mut self) -> Option<String> {
        if self.page != Page::Connections {
            return None;
        }
        self.read_filter(true);
        self.wrong.as_deref().map(sanitize)
    }

    /// Read the filter's text, and leave the rows that pass. A text that can't be read changes nothing but the
    /// title, which says why. `whole`: it is as it was meant; else its last word may be half of one.
    fn read_filter(&mut self, whole: bool) {
        self.text = self.table.filter.clone();
        self.kept = whole;
        match Filter::parse(if whole { &self.text } else { begun(&self.text) }) {
            Ok(f) => {
                (self.filter, self.wrong) = (f, None);
                self.connections();
            }
            Err(e) => self.wrong = Some(e),
        }
    }

    /// The selected connection, from the list the rows were made of.
    fn selected(&self) -> Option<Arc<Conn>> {
        let id: u64 = self.table.selected()?.key.parse().ok()?;
        self.snap.as_ref()?.rows.iter().find(|c| c.id == id).cloned()
    }

    /// Whether the selected row's program can be opened: a box offers only what its row has.
    fn has_program(&self) -> bool {
        self.table.selected().is_none_or(|r| r.cells.get(IN + 1 + usize::from(self.inside)).is_some_and(|pid| pid != "-"))
    }

    /// The process box of a connection's program, or why there is none.
    fn process(c: &Conn, unseen: Option<&str>) -> Act {
        let Some(pid) = c.who.pid.and_then(|p| i32::try_from(p).ok()) else { return Act::info(format!("its program is {}", known_by(c, unseen))) };
        // it may be gone, and its number another's by now: when it started tells. Its name doesn't, as a process
        // changes that as it likes, so it is asked only where the start isn't known.
        let same = match c.who.start {
            0 => !c.state.over() || crate::sys::proc::text(format!("/proc/{pid}/comm")).is_ok_and(|n| sanitize(n.trim_end()) == sanitize(&c.who.name)),
            start => crate::views::procpop::ProcRef::now(pid).is_some_and(|p| p.start == start),
        };
        if same { Act::Process(pid) } else { Act::info(format!("process {pid} ({}) has ended", program(c))) }
    }

    /// Enter, p or w on a connection.
    fn open(&mut self, code: KeyCode, c: &Conn, s: &Snapshot) -> Act {
        let ip = c.remote.ip().to_string();
        match code {
            KeyCode::Char('p') => Self::process(c, s.status.unseen),
            KeyCode::Char('w') => crate::views::whois(&ip),
            _ => {
                let user = c.who.uid.and_then(|u| crate::sys::proc::user_names().remove(&u)).unwrap_or_default();
                let place = self.labels.of(&ip);
                let (title, lines) = about(c, s, &place, &user, self.lacks(s));
                Act::Detail(title, lines)
            }
        }
    }

    /// A button of a connection's box, when the connection has no row any more (it closed, and the filter or
    /// `c` leaves those out): from the list all the same, or, when it has left that too, as it was last.
    pub fn gone(&mut self, code: KeyCode, key: &str) -> Option<Act> {
        let id: u64 = key.parse().ok().filter(|_| self.page == Page::Connections && matches!(code, KeyCode::Enter | KeyCode::Char('p' | 'w')))?;
        let s = self.snap.clone()?;
        let there = s.rows.iter().find(|c| c.id == id).cloned();
        let c = there.or_else(|| self.last.clone().filter(|c| c.id == id && code != KeyCode::Enter))?;
        Some(self.open(code, &c, &s))
    }

    /// A key on Connections.
    fn connection_key(&mut self, k: KeyEvent) -> Act {
        match k.code {
            KeyCode::Char('c') => {
                self.closed = !self.closed;
                self.connections();
                return Act::info(if self.closed { "closed connections are shown, for five minutes each" } else { "closed connections are hidden" });
            }
            KeyCode::Char('a') => {
                self.local = !self.local;
                self.connections();
                return Act::info(if self.local { "connections between programs of this machine are shown, last in the list" } else { "connections between programs of this machine are hidden" });
            }
            KeyCode::Enter | KeyCode::Char('p' | 'w') => {}
            code => {
                self.table.nav(code);
                return Act::None;
            }
        }
        let (Some(c), Some(s)) = (self.selected(), self.snap.clone()) else { return Act::None };
        self.last = Some(c.clone());
        self.open(k.code, &c, &s)
    }

    /// A key on Traffic: the process box, its actions, and the way to a program's connections.
    fn traffic_key(&mut self, k: KeyEvent) -> Act {
        let pid = self.table.selected().map(|r| r.key.split(':').next().and_then(|p| p.parse::<i32>().ok()));
        match (k.code, pid) {
            (KeyCode::Enter | KeyCode::Char('o'), None) => Act::info("no program has a connection open now"),
            (KeyCode::Enter | KeyCode::Char('o'), Some(None)) => {
                let root = self.snap.as_ref().is_some_and(|s| s.status.not_root);
                Act::info(match self.table.selected().map_or("-", |r| r.cells[0].as_str()) {
                    "-" if root => "whose connections these are isn't known: other users' programs need root",
                    "-" => "whose connections these are isn't known; in Connections, each row's box says why",
                    _ => "no process seen here has these sockets open: the kernel does, or a process that is hidden",
                })
            }
            (KeyCode::Enter, Some(Some(p))) => Act::Process(p),
            (KeyCode::Char('o'), Some(Some(p))) => {
                self.set_page(Page::Connections);
                self.table.set_filter(format!("pid:{p}"));
                self.on_filter();
                Act::None
            }
            (code, pid) if crate::views::procpop::is_action(code) => crate::views::procpop::key(code, pid.flatten().and_then(crate::views::procpop::ProcRef::now)).unwrap_or(Act::None),
            (code, _) => {
                self.table.nav(code);
                Act::None
            }
        }
    }

    pub fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        match self.page {
            Page::Connections if k.code == KeyCode::Char('G') => crate::views::geo_form(sh.is_root),
            Page::Connections => self.connection_key(k),
            Page::Traffic => self.traffic_key(k),
        }
    }

    pub fn chips(&self) -> Vec<Chip> {
        match self.page {
            Page::Connections => {
                let mut v = vec![Chip::new("Closed ones", KeyCode::Char('c'), self.closed), Chip::new("Local ones", KeyCode::Char('a'), self.local), Chip::button("ⓘ Details (Enter)", KeyCode::Enter)];
                if self.has_program() {
                    v.push(Chip::button("⚙ Its program (p)", KeyCode::Char('p')));
                }
                v.extend([Chip::button("🔎 WHOIS (w)", KeyCode::Char('w')), Chip::button("🌐 GeoIP databases… (G)", KeyCode::Char('G'))]);
                v
            }
            Page::Traffic => vec![Chip::button("ⓘ Process (Enter)", KeyCode::Enter), Chip::button("⤵ Connections (o)", KeyCode::Char('o'))],
        }
    }

    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.page {
            Page::Connections => {
                let mut h = vec![("Enter", "details"), ("p", "its program"), ("w", "WHOIS of the remote end"), ("c", "closed ones"), ("a", "local ones"), ("G", "GeoIP databases")];
                h.retain(|(k, _)| *k != "p" || self.has_program());
                h
            }
            Page::Traffic => {
                let mut h = vec![("Enter", "everything about it"), ("o", "its connections")];
                h.extend(crate::views::procpop::hints());
                h
            }
        }
    }

    pub fn note(&self) -> String {
        match (self.page, &self.wrong) {
            (Page::Connections, Some(e)) => sanitize(e),
            (Page::Connections, None) => String::new(),
            (Page::Traffic, _) => "The kernel doesn't count the bytes of UDP".into(),
        }
    }

    pub fn table(&mut self) -> &mut TableView {
        &mut self.table
    }
}

/// Pages that show this list, and no other.
#[cfg(test)]
pub fn showing(s: Snapshot) -> Live {
    Live { held: true, snap: Some(Arc::new(s)), ..Default::default() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::conns::sample;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    /// The page's pane in the four usual terminals: 80x24, 100x30, 120x40 and 150x45, less the sidebar and
    /// the bars.
    const PANES: [(u16, u16); 4] = [(57, 14), (77, 18), (94, 28), (124, 33)];

    fn on(p: Page, s: Snapshot) -> Live {
        let mut l = showing(s);
        l.set_page(p);
        l
    }

    /// The pane as drawn, a row of text each.
    fn screen(l: &mut Live, (w, h): (u16, u16)) -> Vec<String> {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| l.draw(f, f.area())).unwrap();
        let b = t.backend().buffer().clone();
        (0..h).map(|y| (0..w).map(|x| b[(x, y)].symbol().to_string()).collect()).collect()
    }

    fn sh(root: bool) -> Shared {
        Shared { distro: crate::distro::detect(), is_root: root, dry_run: true, summary: Default::default(), notice: None }
    }

    fn press(l: &mut Live, c: char) -> Act {
        l.key(KeyEvent::from(if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) }), &sh(true))
    }

    /// The columns on screen, each with where it starts and how wide it is.
    fn heads(l: &Live, rows: &[String]) -> Vec<(usize, usize, usize)> {
        let head: Vec<char> = rows[1].chars().collect();
        let mut from = 0;
        let mut v: Vec<(usize, usize)> = Vec::new();
        for (i, h) in l.table.headers.iter().enumerate() {
            let h: Vec<char> = h.chars().collect();
            // a whole word: STATE isn't in ESTATE
            let at = (from..head.len().saturating_sub(h.len())).find(|&x| head[x..x + h.len()] == h[..] && !head[x + h.len()].is_alphanumeric() && !head[x - 1].is_alphanumeric());
            if let Some(x) = at {
                v.push((i, x));
                from = x + h.len();
            }
        }
        let ends: Vec<usize> = v.iter().skip(1).map(|c| c.1 - 1).chain([head.len() - 1]).collect();
        v.into_iter().zip(ends).map(|((i, x), e)| (i, x, e - x)).collect()
    }

    /// On each of the usual screens: the columns asked for are there, one after the other with the arrow
    /// keys, and no cell is cut inside a word without saying so.
    #[test]
    fn every_column_is_whole_on_every_screen() {
        for (pane, first) in PANES.into_iter().zip([
            "PROGRAM REMOTE STATE ↓/S ↑/S",
            "PROGRAM REMOTE STATE ↓/S ↑/S DIR PROTO RTT MS",
            "PROGRAM REMOTE STATE ↓/S ↑/S DIR PROTO RTT MS RESENT AGE",
            "PROGRAM REMOTE STATE ↓/S ↑/S DIR PROTO RTT MS RESENT AGE IN WHERE",
        ]) {
            let mut l = on(Page::Connections, sample());
            let mut seen = std::collections::BTreeSet::new();
            loop {
                let rows = screen(&mut l, pane);
                let cols = heads(&l, &rows);
                let names: Vec<&str> = cols.iter().map(|c| l.table.headers[c.0].as_str()).collect();
                if seen.is_empty() {
                    assert_eq!(names.join(" "), first, "{pane:?}\n{}", rows.join("\n"));
                }
                assert_eq!(names[0], "PROGRAM", "the first column stays");
                seen.extend(cols.iter().map(|c| c.0));
                for (y, r) in l.table.rows.iter().enumerate().take(pane.1 as usize - 3) {
                    let line: Vec<char> = rows[y + 2].chars().collect();
                    for &(i, x, w) in &cols {
                        let shown: String = line[x..x + w].iter().collect::<String>().trim_end().to_string();
                        let whole = &r.cells[i];
                        let cut = shown.contains('…') || whole.strip_prefix(shown.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with(' '));
                        assert!(cut && (shown.is_empty() == whole.is_empty()), "{pane:?}: {:?} is {shown:?} on screen, and {whole:?}", l.table.headers[i]);
                    }
                }
                if !l.table.hstep(true) {
                    break;
                }
            }
            assert_eq!(seen.len(), 16, "{pane:?}: {:?}", l.table.headers);
        }
    }

    /// Where nothing is in a container, the column that says which is not there, and a sort stays with its
    /// column when it comes and goes.
    #[test]
    fn the_container_column_comes_and_goes() {
        let mut l = on(Page::Connections, sample());
        screen(&mut l, PANES[3]);
        assert_eq!((l.table.headers.len(), l.table.headers[IN].as_str(), l.table.rows[2].cells[IN].as_str()), (16, "IN", "web"));
        let pid = l.table.headers.iter().position(|h| h == "PID").unwrap();
        l.table.sort_by(pid);
        let mut s = sample();
        s.rows.retain(|c| c.who.place.engine.is_empty());
        l.show(Arc::new(s));
        screen(&mut l, PANES[3]);
        assert_eq!((l.table.headers.len(), l.table.headers.iter().any(|h| h == "IN")), (15, false));
        assert_eq!(l.table.sort_label(), "PID ▼");
        l.show(Arc::new(sample()));
        screen(&mut l, PANES[3]);
        assert_eq!(l.table.sort_label(), "PID ▼");
        l.table.sort = Some((IN, false));
        let mut s = sample();
        s.rows.truncate(2);
        l.show(Arc::new(s));
        assert_eq!(l.table.sort, None, "its column is gone");
    }

    /// What the cells say: rates short, "-" for what isn't known, totals and the program too.
    #[test]
    fn cells_say_what_is_known() {
        let s = sample();
        let cells = |i: usize| row(&s.rows[i], "US AS15133", s.at, true).cells.join("|");
        assert_eq!(cells(0), "python3|198.51.100.77:4444|new|-|-|out|TCP|-|0|1s||US AS15133|5001|10.0.0.5:54330|0 B|0 B");
        assert_eq!(cells(1), "curl|93.184.216.34:443|open|84.1M|1.2K|out|TCP|11.2|0|14s||US AS15133|4121|10.0.0.5:54321|1.1 GiB|1.8 KiB");
        assert_eq!(cells(2), "nginx|198.51.100.7:51234|open|2.1K|98K|in|TCP|38.0|12|3m|web|US AS15133|3300|172.17.0.2:80|20.0 KiB|9.5 MiB");
        assert_eq!(cells(3), "wget|203.0.113.9:443|closed|-|-|out|TCP|1.0|0|2s||US AS15133|4100|10.0.0.5:54300|52.3 KiB|420 B");
        assert_eq!(cells(4), "-|203.0.113.10:22|failed|-|-|out|TCP|-|0|0s||US AS15133|-|10.0.0.5:54299|0 B|0 B");
        assert_eq!(cells(5), "-|203.0.113.11:8443|closed|-|-|out|TCP|-|-|1s||US AS15133|-|10.0.0.5:54298|-|-");
        assert_eq!(cells(7).split('|').nth(9), Some("-"), "there before the list: no age");
        assert_eq!(cells(9), "systemd-resolve|9.9.9.9:53|open|-|-|out|UDP|-|-|-||US AS15133|601|10.0.0.5:41000|-|-");
        assert_eq!(cells(10).split('|').next(), Some("-"));
        assert_eq!(row(&s.rows[1], "", s.at, true).cells[11], "-", "no database places it: the box says so");
        let l = on(Page::Connections, sample());
        assert_eq!((l.table.rows[0].cells[11].as_str(), l.table.rows[7].cells[11].as_str()), ("documentation", "private"), "the place of the remote end");
        assert_eq!([3, 47, 99, 100, 600, 11_200, 250_000].map(rtt).join(" "), "0.003 0.047 0.099 0.1 0.6 11.2 250.0");
        // closed ones are dim, a failure is marked, segments sent again are yellow
        let r = |i: usize| &l.table.rows[i];
        assert_eq!((r(3).style.fg, r(3).colors.len(), r(4).colors[2], r(1).style.fg), (Some(DIM), 0, Some(RED), None));
        assert_eq!((r(2).colors[8], r(1).colors.get(8).copied().flatten()), (Some(YELLOW), None));
        // what no process has is somebody's: the kernel's own are root's
        let nobody = |uid| row(&Conn { who: crate::sys::who::Who { how: How::Nobody, uid: Some(uid), ..Default::default() }, ..(*sample().rows[1]).clone() }, "", 0, true).cells[0].clone();
        assert_eq!((nobody(0).as_str(), nobody(1000).as_str()), ("no process", "no process (user 1000)"));
        // which side began it can be open: then the row says so nowhere else either
        let open = row(&Conn { out: None, ..(*sample().rows[1]).clone() }, "", 0, true);
        assert_eq!((open.cells[5].as_str(), open.colors[5], open.name.as_str(), r(1).colors.get(5).copied().flatten()), ("-", Some(MUTED), "curl with 93.184.216.34:443", None));
        assert_eq!(row(&Conn { local: "0.0.0.0:33280".parse().unwrap(), ..(*sample().rows[4]).clone() }, "", 0, false).cells[12], "-:33280");
        // a program that has no name of its own is known by its file, and control characters stay out
        let mut c = (*sample().rows[1]).clone();
        c.who.name = String::new();
        assert_eq!(program(&c), "curl");
        c.who.name = "a\x1b[31mb".into();
        assert!(!row(&c, "", 0, false).cells[0].contains('\x1b'));
    }

    /// By age: the shortest and the longest first, and those of no known age last either way.
    #[test]
    fn age_sorts_by_time() {
        let mut s = sample();
        let mut v: Vec<Conn> = s.rows.iter().map(|c| (**c).clone()).collect();
        for (c, secs) in v.iter_mut().zip([7860, 180, 12, 5 * 86400 + 3 * 3600, 600]) {
            (c.opened, c.closed, c.state) = (Some(s.at - secs * 1000), None, State::Open);
        }
        v.truncate(5);
        v.push((*s.rows[7]).clone());
        s.rows = v.into_iter().map(Arc::new).collect();
        let mut l = on(Page::Connections, s);
        screen(&mut l, PANES[2]);
        let ages = |l: &Live| l.table.text(false).lines().skip(1).map(|r| r.split('\t').nth(9).unwrap().to_string()).collect::<Vec<_>>().join(", ");
        l.table.sort_by(9);
        assert_eq!(ages(&l), "5d 3h, 2h 11m, 10m, 3m, 12s, -");
        l.table.sort_by(9);
        assert_eq!(ages(&l), "12s, 3m, 10m, 2h 11m, 5d 3h, -");
    }

    /// IPv6 addresses lose whole groups from their middle, and never the port.
    #[test]
    fn addresses_are_shortened_in_the_middle() {
        for (a, w, want) in [
            ("[2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443", 21, "[2606:…:8b2c]:443"),
            ("[2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443", 30, "[2606:2800:21f:…:8b2c]:443"),
            ("[2001:db8:0:1::5]:43210", 21, "[2001:db8:…:5]:43210"),
            ("[fe80::1234:5678:9abc:def0]:443", 21, "[fe80:…:def0]:443"),
            ("[::1]:443", 21, "[::1]:443"),
            ("255.255.255.255:65535", 21, "255.255.255.255:65535"),
            ("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", 21, "[ffff:…:ffff]:65535"),
            ("2606:2800:21f:cb07:6820:80da:af6b:8b2c", 16, "2606:2800:…:8b2c"),
            ("[2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443", 5, "[260…"),
            ("", 0, ""),
        ] {
            let t = short_addr(a, w);
            assert_eq!(t, want, "{a} in {w}");
            assert!(t.chars().count() <= w);
        }
        assert_eq!(fit("WHERE", "US AS15169 Google LLC", 16), "US AS15169");
        assert_eq!(fit("PROGRAM", "systemd-resolve", 13), "systemd-reso…");
        assert_eq!(fit("AGE", "100d 23h", 7), "100d");
        assert_eq!(fit("TALKS TO MOST", "2606:2800:21f:cb07:6820:80da:af6b:8b2c (+3 more)", 27), "2606:2800:…:8b2c (+3 more)");
        for w in 0..60 {
            for t in ["2606:2800:21f:cb07:6820:80da:af6b:8b2c (+3 more)", "", "é", "::", "[:]:", "a b c"] {
                assert!(["REMOTE", "WHERE", "TALKS TO MOST"].iter().all(|h| fit(h, t, w).chars().count() <= w), "{t:?} in {w}");
            }
        }
    }

    /// Every key of the bar does something or says why not, on each of the twelve.
    #[test]
    fn every_key_answers() {
        for i in 0..12 {
            let mut l = on(Page::Connections, sample());
            l.table.select_pos(i);
            let c = l.selected().unwrap();
            assert_eq!((l.hints().iter().any(|h| h.0 == "p"), l.chips().iter().any(|h| h.key == KeyCode::Char('p'))), (c.who.pid.is_some(), c.who.pid.is_some()), "offered where there is a program");
            for k in ["Enter", "p", "w", "c", "a", "G"] {
                let k = if k == "Enter" { '\n' } else { k.chars().next().unwrap() };
                l.table.select_key(&c.id.to_string());
                let a = press(&mut l, k);
                let ok = match k {
                    '\n' => matches!(&a, Act::Detail(t, _) if *t == name(&c)),
                    'w' => matches!(&a, Act::Lookup { title, .. } if title.contains(&c.remote.ip().to_string())),
                    // closed ones whose process is gone say so, and so do those whose program isn't known
                    'p' if c.state.over() || c.who.pid.is_none() => matches!(a, Act::Status(..)),
                    'p' => matches!(a, Act::Process(p) if Some(p as u32) == c.who.pid),
                    'G' => matches!(a, Act::Form { .. }),
                    _ => matches!(a, Act::Status(..)),
                };
                assert!(ok, "{k:?} on {}", name(&c));
            }
            assert_eq!((l.closed, l.local), (false, false), "c and a switched");
        }
        // a program that still runs has its box, whatever it calls itself by now, unless the number is
        // another's: that one started at another time, though it may have the same name
        let me = std::process::id();
        let start = crate::views::procpop::ProcRef::now(me as i32).unwrap().start;
        let name = crate::sys::proc::text(format!("/proc/{me}/comm")).unwrap().trim().to_string();
        for i in [1, 3] {
            let mut c = (*sample().rows[i]).clone();
            (c.who.pid, c.who.start) = (Some(me), start);
            assert!(start > 0 && matches!(Live::process(&c, None), Act::Process(p) if p as u32 == me));
            (c.who.start, c.who.name) = (start + 1, name.clone());
            assert!(matches!(Live::process(&c, None), Act::Status(t, _) if t == format!("process {me} ({name}) has ended")));
        }
        // when that isn't known, its name has to do for one that is over
        let mut c = (*sample().rows[3]).clone();
        c.who.pid = Some(me);
        assert!(matches!(Live::process(&c, None), Act::Status(..)));
        c.who.name = name;
        assert!(matches!(Live::process(&c, None), Act::Process(p) if p as u32 == me));
        // with nothing selected, the panel says so itself
        let mut l = on(Page::Connections, Snapshot::default());
        assert!(['\n', 'p', 'w'].into_iter().all(|k| matches!(press(&mut l, k), Act::None)));
        assert!(matches!(l.key(KeyEvent::from(KeyCode::Char('G')), &sh(false)), Act::Status(..)), "a download needs root");
    }

    /// c and a hide the closed ones and those of this machine, and bring them back.
    #[test]
    fn closed_and_local_ones_can_be_hidden() {
        let mut l = on(Page::Connections, sample());
        let ids = |l: &Live| l.table.rows.iter().map(|r| r.key.clone()).collect::<Vec<_>>().join(" ");
        press(&mut l, 'c');
        assert_eq!(ids(&l), "1 2 3 8 9 10 11 12");
        press(&mut l, 'a');
        assert_eq!(ids(&l), "1 2 3 8 9 10 11");
        assert_eq!(l.title(200, false), "Connections · 8 open, 4 closed · closed ones hidden, 1 local hidden");
        press(&mut l, 'c');
        assert_eq!(ids(&l), "1 2 3 4 5 6 7 8 9 10 11");
        press(&mut l, 'a');
        assert_eq!(l.table.rows.len(), 12);
        // nothing left: the page says which key shows what
        let mut s = sample();
        s.rows.retain(|c| c.state.over() || c.local_only());
        let mut l = on(Page::Connections, s);
        press(&mut l, 'c');
        press(&mut l, 'a');
        let t = screen(&mut l, PANES[3]).join("");
        assert!(t.contains("No connection to show: c shows the 4 closed, a shows the 1 between programs of this machine."), "{t}");
    }

    /// The box of a connection as text, a "key  value" line each.
    fn boxed(c: &Conn, s: &Snapshot, place: &str, user: &str) -> String {
        let unseen = s.rows.iter().filter(|c| c.who.how == How::Unseen).count();
        about(c, s, place, user, lacking(&s.status, s.at, unseen)).1.iter().map(|l| l.spans.iter().map(|x| x.content.trim_end()).collect::<Vec<_>>().join(": ") + "\n").collect()
    }

    /// The box of each of the twelve says everything about it in words, and why something isn't known.
    #[test]
    fn a_box_says_it_all_in_words() {
        let s = sample();
        let of = |i: usize| boxed(&s.rows[i], &s, "", if i == 1 { "ada" } else { "root" });
        let has = |i: usize, want: &[&str]| {
            let t = of(i);
            for w in want {
                assert!(t.contains(w), "{}: {w:?} isn't in\n{t}", name(&s.rows[i]));
            }
            assert!(!t.contains(": -") && !t.contains(": \n") && !t.contains("None"), "a value is left empty\n{t}");
            assert!(!crate::refs::find(&t, true).is_empty(), "no reference\n{t}");
        };
        assert_eq!(s.rows.iter().map(|c| about(c, &s, "", "", Vec::new()).0).collect::<Vec<_>>(), [
            "python3 to 198.51.100.77:4444", "curl to 93.184.216.34:443", "nginx from 198.51.100.7:51234", "wget to 203.0.113.9:443", "Connection to 203.0.113.10:22", "Connection to 203.0.113.11:8443", "sshd from 192.0.2.200:40000", "sshd from 192.168.1.23:50022", "firefox to [2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443", "systemd-resolve to 9.9.9.9:53", "Connection to 192.0.2.80:5432", "node_exporter from 127.0.0.1:52000",
        ]);
        has(0, &["Program: /usr/bin/python3 /tmp/x.py", "Process: 5001 (python3)", "State: new: asked for, not answered yet (SYN-SENT)", "Asked for: 20", ", 1s ago", "Received: 0 bytes; how fast shows at the next look", "Round trip: not measured yet: nothing has come back", "Unit: session-4.scope"]);
        has(1, &["Known because: it holds the socket", "Opened: 20", "User: ada (1000)", "Runs in: this machine itself, not in a container on it", "Remote: 93.184.216.34:443", "Local: 10.0.0.5:54321", "Started by: this machine", "Received: 1.1 GiB (1234567890 bytes), 84.1 MiB a second now", "Sent: 1.8 KiB (1830 bytes), 1.2 KiB a second now", "Round trip: 11.2 ms", "Sent again: nothing", "tcp(7)"]);
        has(2, &["Runs in: the container web (docker 3f2a91c04b7e)", "Started by: the other end: it came in on port 80", "Sent again: 12 segments: lost on the way, or answered too late", "network_namespaces(7)"]);
        has(3, &["Known because: it held the socket", "State: closed\n", "Opened: 20", ", after 2s: the kernel said so", "Received: 52.3 KiB (53555 bytes)\n"]);
        has(4, &["Program: not known: the connection was closed before its program could be looked up", "Runs in: this machine's own network; whether in a container isn't known, as its program isn't", "State: failed: it never opened, as it was refused or nobody answered", "Asked for: 20", "after less than a second", "Round trip: none: it never opened", "connect(2)"]);
        has(5, &["Received: not known: its program reset the connection, and the kernel clears the counters before it tells", ": its program reset it (SO_LINGER 0)", "Round trip: not known: the reset cleared it", "Sent again: not known: the reset cleared it", "socket(7)"]);
        has(6, &["Program: /usr/sbin/sshd", "Known because: it listens on port 22, where this came in; the connection was over before a look could see which process had it"]);
        let asked = boxed(&Conn { resent: Some(4), ..(*s.rows[0]).clone() }, &s, "", "");
        assert!(asked.contains("Sent again: 4 segments: nobody answered"), "{asked}");
        // one that waits to be accepted, and one of this user's own that refuses
        let known = |who, state| known_by(&Conn { who, state, ..(*sample().rows[6]).clone() }, None);
        assert_eq!(known(sample().rows[6].who.clone(), State::Open), "it listens on port 22, where this came in; no process has taken the connection from the queue yet");
        let ending = |kernel_state| known_by(&Conn { state: State::Ending, kernel_state, ..(*sample().rows[6]).clone() }, None);
        assert!(ending("FIN-WAIT-1").contains("the program had closed the connection") && ending("LAST-ACK") == ending("FIN-WAIT-1") && ending("CLOSE-WAIT").contains("no process has taken"));
        assert_eq!(known(crate::sys::who::Who { how: How::NeedsRoot, uid: Some(crate::util::euid()), ..Default::default() }, State::Open), "not known: no process of this user that can be looked into has it; root may see which one does");
        has(7, &["Opened: before the list started (", "so its age isn't known", "Received: 117.2 KiB (120000 bytes), 120 B a second now"]);
        has(8, &["Remote: [2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443", "Received: 488.3 KiB (500000 bytes), none in the last look"]);
        has(9, &["Protocol: UDP", "State: open: a UDP socket set to this one address (ESTAB)", "Received: not known: the kernel counts no bytes for a UDP socket", "Round trip: none: UDP doesn't measure it", "Sent again: none: UDP doesn't send again", "udp(7)"]);
        has(10, &["Program: not known: it belongs to another user, whose processes only root can look into", "User: root (33)", "State: ending: one side is done, the other isn't yet (CLOSE-WAIT)", "proc_pid_fd(5)"]);
        has(11, &["Remote: 127.0.0.1:52000"]);
        assert!(!of(0).contains("Opened") && !of(4).contains("Opened") && !of(1).contains("Asked for"));
        // one byte is one
        let mut c = (*s.rows[3]).clone();
        (c.rx, c.tx) = (Some(1), Some(2));
        assert!(boxed(&c, &s, "", "").contains("Received: 1 byte\nSent: 2 bytes\n"), "{}", boxed(&c, &s, "", ""));
        // the message of a close names no user, and one that was missed has the totals of the last look
        let mut c = (*s.rows[3]).clone();
        c.who.uid = None;
        c.end = End::Missed;
        let t = boxed(&c, &s, "US AS15133", "");
        assert!(t.contains("User: not known") && t.contains("Where: US AS15133") && t.contains("Received: 52.3 KiB (53555 bytes) at the last look; what came after it isn't known") && t.contains("it was gone at the next look, without a message"), "{t}");
        for (how, want) in [(How::NotYet, "Program: not known yet: it is being looked up"), (How::Nobody, "Program: none: no process seen here has the socket open")] {
            c.who = crate::sys::who::Who { how, ..Default::default() };
            assert!(boxed(&c, &s, "", "").contains(want));
            // no process has it: nothing to know of a container either
            let own = "Runs in: this machine's own network";
            assert!(boxed(&c, &s, "", "").contains(&if how == How::Nobody { format!("{own}\n") } else { format!("{own}; whether in a container isn't known, as its program isn't\n") }));
        }
        c.who.place = crate::sys::who::Place { ns: 5, engine: "namespace", ..Default::default() };
        assert!(boxed(&c, &s, "", "").contains("Runs in: a network namespace of its own, made by no container engine known here"));
        // a program that can't be looked into from here: why, and whose it is
        let mut t = s.clone();
        c.who = crate::sys::who::Who { how: How::Unseen, uid: Some(33), ..Default::default() };
        t.status.unseen = Some("its process may be outside this PID namespace (container)");
        let b = boxed(&c, &t, "", "www-data");
        assert!(b.contains("Program: not known: its process may be outside this PID namespace (container)\n") && b.contains("User: www-data (33)\n"), "{b}");
        assert!(!b.contains("What the list lacks"), "no row of the list is one: {b}");
        // when it started: the kernel's message alone told of it, or it was left out of the list
        let start = |c: &Conn, s: &Snapshot| boxed(c, s, "", "").lines().find_map(|l| l.strip_prefix("Opened: ").map(str::to_string)).unwrap();
        let unknown = "not known: its start wasn't seen";
        let mut c = (*s.rows[7]).clone();
        assert!(start(&c, &s).starts_with("before the list started"));
        c.who = crate::sys::who::Who { how: How::Gone, place: crate::sys::who::Place { ns: 0, engine: "namespace", name: "nsid 4".into(), ..Default::default() }, ..Default::default() };
        (c.state, c.closed, c.end) = (State::Closed, Some(s.at), End::Told);
        assert_eq!(start(&c, &s), unknown);
        assert!(boxed(&c, &s, "", "").contains("Runs in: another network namespace (nsid 4): the kernel told of the close, and of nothing more\n"));
        (c.who.place.ns, c.who.place.engine) = (9, "docker");
        assert_eq!(start(&c, &s), unknown, "in a container that couldn't be entered");
        c.who.how = How::Holder;
        assert!(start(&c, &s).starts_with("before the list started"), "a look had seen it");
        let mut t = s.clone();
        t.status.left_out = 5;
        assert_eq!(start(&s.rows[7], &t), unknown);
        // what the list lacks is there in whole sentences
        let mut s = s.clone();
        (s.status.not_root, s.status.no_diag) = (true, Some("EPERM".into()));
        let t = boxed(&c, &s, "", "");
        assert!(t.contains("What the list lacks\n") && t.contains("• Without root, the programs of other users aren't named.") && t.contains("couldn't be asked for its counters (EPERM)"), "{t}");
    }

    /// Each thing that can be missing, with what a narrow title and a wide one say of it.
    fn lacks() -> Vec<(Status, String, String)> {
        let at = sample().at;
        let base = sample().status;
        let lost = at - 60_000;
        let clock = when(lost).split_once(' ').unwrap().1.to_string();
        vec![
            (Status { no_diag: Some("why".into()), ..base.clone() }, "no byte counts".into(), "no byte counts".into()),
            (Status { left_out: 1200, ..base.clone() }, "1200 open ones left out".into(), "1200 left out".into()),
            (Status { lost_at: Some(lost), ..base.clone() }, format!("some closes missed at {clock}"), format!("closes missed {}", &clock[..5])),
            (Status { no_closes: Some("why".into()), ..base.clone() }, "short ones can be missed".into(), "short ones missed".into()),
            (Status { spaces_missed: 2, ..base.clone() }, "2 containers not read".into(), "2 containers unread".into()),
            (Status { not_root: true, ..base.clone() }, "other users' programs need root".into(), "not root".into()),
            (Status { refused: 3, ..base.clone() }, "3 processes can't be looked into".into(), "3 processes unread".into()),
            (Status { no_udp: true, ..base.clone() }, "no UDP of containers".into(), "no container UDP".into()),
            (Status { deaf: 2, ..base.clone() }, "short ones in 2 containers can be missed".into(), "short ones missed".into()),
            (Status { unseen: Some("why"), ..base.clone() }, "the program of 1 can't be seen".into(), "1 unseen".into()),
            (Status { naming: true, ..base }, "container names still to come".into(), "names to come".into()),
        ]
    }

    /// The title says how many there are, how many are closed and what is missing, whole on 80 columns too:
    /// whatever the status, nothing of it is cut.
    /// A filter with `where:` says which database it would need.
    #[test]
    fn a_missing_database_is_said() {
        let of = |bases, words: &str| unplaced(bases, &Filter::parse(words).unwrap()).map(|l| l.why);
        assert_eq!(of(Bases::None, "where:de").as_deref(), Some("Places: no GeoIP database here, so where: knows only private, loopback and the like. G gets one."));
        assert_eq!(of(Bases::Networks, "where:de").as_deref(), Some("Places: no GeoIP database of countries here, so where: finds none by its two letters. G gets one."));
        assert_eq!(of(Bases::Countries, "where:google").as_deref(), Some("Places: no GeoIP database of networks here, so where: finds none by its name or AS number. G gets one."));
        for (bases, words) in [(Bases::Both, "where:de"), (Bases::Countries, "where:de"), (Bases::Networks, "where:google"), (Bases::None, "port:443")] {
            assert_eq!(of(bases, words), None, "{words}");
        }
    }

    #[test]
    fn titles_say_what_is_missing() {
        let mut l = on(Page::Connections, sample());
        assert!(screen(&mut l, PANES[0])[0].starts_with("╭ Connections · 8 open, 4 closed · 2-5/16 ▸ ─"), "{}", screen(&mut l, PANES[0])[0]);
        for (st, long, short) in lacks() {
            let mut s = sample();
            s.status = st;
            if s.status.unseen.is_some() {
                // only where a row has such a program
                assert_eq!(on(Page::Connections, s.clone()).title(200, false), "Connections · 8 open, 4 closed");
                Arc::make_mut(&mut s.rows[10]).who.how = How::Unseen;
            }
            let mut l = on(Page::Connections, s.clone());
            let wide = screen(&mut l, PANES[3])[0].clone();
            assert!(wide.contains(&format!(" Connections · 8 open, 4 closed · {long} · ")), "{wide}");
            let narrow = screen(&mut l, PANES[0])[0].clone();
            assert!(narrow.contains("8 open, 4 closed · ") && narrow.contains(&short) && narrow.contains(" ▸ ─"), "{narrow}");
            // big numbers, and the columns scrolled
            (s.status.open, s.status.closed) = (12_345, 2_000);
            let mut l = on(Page::Connections, s);
            screen(&mut l, PANES[0]);
            while l.table.hstep(true) {
                let t = screen(&mut l, PANES[0])[0].clone();
                assert!(t.contains("12345 open, 2000 closed") && t.contains("/16") && (t.contains(&short) || t.contains("incomplete")), "{t}");
            }
        }
        // all at once: the gravest is said, the others are counted
        let mut s = sample();
        s.status = Status { no_diag: Some("a".into()), left_out: 5, lost_at: Some(s.at), no_closes: Some("b".into()), spaces_missed: 1, not_root: true, ..s.status };
        let mut l = on(Page::Connections, s.clone());
        assert!(screen(&mut l, PANES[0])[0].contains("8 open, 4 closed · no byte counts, +5 more · 2-5/16 ▸ "), "{}", screen(&mut l, PANES[0])[0]);
        // the loss of messages is over once what was lost would have left the list
        s.status = Status { lost_at: Some(s.at - 301_000), ..sample().status };
        assert_eq!(on(Page::Connections, s).title(200, false), "Connections · 8 open, 4 closed");
    }

    /// The box and the empty page say the same in whole sentences, the words of the command.
    #[test]
    fn what_is_missing_in_whole_sentences() {
        let mut s = sample();
        for i in [3, 10] {
            Arc::make_mut(&mut s.rows[i]).who.how = How::Unseen;
        }
        s.status = Status { deaf: 1, no_udp: true, naming: true, refused: 1, unseen: Some("its process can't be looked into from here (that takes CAP_SYS_PTRACE)"), ..s.status };
        let mut l = on(Page::Connections, s.clone());
        l.unsure = 3;
        let all = [
            "3 more whose program, user, port or direction isn't known: leave that word out to see them.",
            "1 process may not be looked into: connections of other network namespaces may be missing.",
            "UDP inside containers: this kernel's udp_diag isn't there.",
            "What opens and closes between two looks in 1 network namespace (containers): the kernel doesn't report closed sockets from there.",
            "The program of 2 connections: its process can't be looked into from here (that takes CAP_SYS_PTRACE).",
            "The names of containers: their engine hasn't answered yet.",
        ];
        let Act::Detail(_, lines) = press(&mut l, '\n') else { panic!("no box") };
        let text = lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>() + "\n").collect::<String>();
        assert!(text.ends_with(&format!("What the list lacks\n{}", all.map(|t| format!("  • {t}\n")).concat())), "{text}");
        // both in the plural, and closes that are reported from nowhere: said once
        s.status = Status { deaf: 2, refused: 2, no_closes: Some("why".into()), ..s.status };
        let v: Vec<String> = lacking(&s.status, s.at, 0).into_iter().map(|l| l.why).collect();
        assert!(v.len() == 4 && v[1] == "2 processes may not be looked into: connections of other network namespaces may be missing.", "{v:?}");
        s.status.no_closes = None;
        assert!(lacking(&s.status, s.at, 0)[2].why.contains(" in 2 network namespaces (containers): "));
        // the empty page: first those that may be the ones looked for
        let mut l = on(Page::Connections, s);
        l.table.set_filter("process:nosuch".into());
        l.on_filter();
        l.unsure = 3;
        assert!(l.empty().starts_with(&format!("No connection passes the filter (12 connections looked at). Esc clears it, / changes it. {} What the list lacks: 2 processes may not", all[0])), "{}", l.empty());
        assert!(l.title(200, false).starts_with("Connections · 8 open, 4 closed · 0 of 12 · 3 unsure, "), "{}", l.title(200, false));
        // on Traffic there is no such filter
        l.set_page(Page::Traffic);
        assert!(!l.title(200, false).contains("unsure") && !l.title(200, false).contains("missed") && l.title(200, false).contains("no UDP of containers"), "{}", l.title(200, false));
    }

    /// Those that a filter leaves out only because nobody knows are counted, those that it looks at.
    #[test]
    fn unsure_ones_are_counted() {
        for text in ["process:curl", "is:in", "user:33", "not port:443", "proto:udp"] {
            let mut l = on(Page::Connections, sample());
            press(&mut l, 'c');
            l.table.set_filter(text.into());
            l.on_filter();
            let f = Filter::parse(text).unwrap();
            let want = sample().rows.iter().filter(|c| !c.state.over() && !f.matches(c, "") && f.unsure(c, "")).count();
            assert_eq!(l.unsure, want, "{text}");
            l.table.set_filter(String::new());
            l.on_filter();
            assert_eq!(l.unsure, 0);
        }
    }

    /// A program that can't be looked into from here is "-" with its user, whole or not at all.
    #[test]
    fn an_unseen_program_has_its_user() {
        let mut c = (*sample().rows[10]).clone();
        assert_eq!(row(&c, "", 0, false).cells[0], "-", "without root the box says it");
        c.who.how = How::Unseen;
        assert_eq!(row(&c, "", 0, false).cells[0], "- (user 33)");
        assert_eq!((fit("PROGRAM", "- (user 65534)", 13).as_str(), fit("PROGRAM", "a - (b) and more", 8).as_str()), ("-", "a - (b)"));
        c.who.uid = None;
        assert_eq!(row(&c, "", 0, false).cells[0], "-");
    }

    /// A list longer than the page draws: the newest, and the title says so. Sorted, all of them count: the
    /// busiest may be the oldest.
    #[test]
    fn the_newest_five_thousand_are_drawn() {
        let mut s = sample();
        let one = (*s.rows[7]).clone();
        s.rows = (0..12_000u64).map(|i| Arc::new(Conn { id: i, ..one.clone() })).collect();
        (s.status.open, s.status.closed) = (12_000, 0);
        Arc::make_mut(&mut s.rows[11_990]).rx_rate = Some(5_000_000.0);
        let mut l = on(Page::Connections, s.clone());
        assert_eq!((l.table.rows.len(), l.table.counts(), l.table.rows[0].key.as_str(), l.table.rows[4_999].key.as_str()), (ROWS, (12_000, 12_000), "0", "4999"));
        assert_eq!(l.title(200, false), "Connections · 12000 open, 0 closed · the newest 5000 shown");
        // as a click on the head of the column, or > and <, do it
        screen(&mut l, PANES[3]);
        l.table.sort_by(3);
        l.on_filter();
        assert_eq!((l.table.headers[3].as_str(), l.table.rows.len(), l.table.sort_label().as_str()), ("↓/S", 12_000, "↓/S ▼"));
        // nobody had picked a row: the first ones are in view, not the row that was the first before
        assert_eq!((l.table.selected().unwrap().key.as_str(), l.title(200, false).as_str()), ("11990", "Connections · 12000 open, 0 closed"));
        l.show(Arc::new(s));
        assert_eq!(l.table.selected().unwrap().key, "11990", "in the next list too");
        // one that was picked is followed
        l.table.select_pos(10);
        screen(&mut l, PANES[3]);
        l.table.sort_by(3);
        l.on_filter();
        assert_eq!((l.table.sort_label().as_str(), l.table.selected().unwrap().key.as_str(), l.table.state.selected()), ("↓/S ▲", "9", Some(9)));
        // as listed again: the newest
        l.table.sort = None;
        l.on_filter();
        assert_eq!((l.table.rows.len(), l.title(200, false).ends_with("the newest 5000 shown")), (ROWS, true));
    }

    /// A sort shows its first rows, not the row that was the first before; one that was picked is followed.
    #[test]
    fn a_sort_shows_its_first_rows() {
        let mut l = on(Page::Connections, sample());
        let sort = |l: &mut Live, col: usize| {
            screen(l, PANES[3]);
            l.table.sort_by(col);
            l.on_filter();
            (l.table.selected().unwrap().key.clone(), l.table.state.selected())
        };
        assert_eq!(sort(&mut l, 0), ("2".into(), Some(0)), "curl, by name");
        assert_eq!(sort(&mut l, 0), ("4".into(), Some(0)), "wget, the other way round");
        assert_eq!(sort(&mut l, 3), ("2".into(), Some(0)), "curl, by its rate");
        l.table.select_key("8");
        let (key, at) = sort(&mut l, 0);
        assert_eq!((key.as_str(), at == Some(0)), ("8", false));
    }

    /// When IN comes or goes the sort moves with its column, and that is no new sort: a click on a row after
    /// it picks that row, and not the first one.
    #[test]
    fn a_row_is_picked_after_the_container_column_went() {
        let mut host = sample();
        host.rows.retain(|c| c.who.place.engine.is_empty());
        let click = |l: &mut Live, at: usize| {
            screen(l, PANES[3]);
            l.table.click_row(at);
            l.on_filter();
            let there = l.table.state.selected();
            l.table.select_pos(0);
            there
        };
        // by the column after IN, then by IN itself, whose sort ends with it
        for col in [IN + 2, IN] {
            let mut l = on(Page::Connections, sample());
            screen(&mut l, PANES[3]);
            l.table.sort_by(col);
            l.on_filter();
            assert_eq!(click(&mut l, 3), Some(3));
            l.show(Arc::new(host.clone()));
            assert_eq!(click(&mut l, 3), Some(3), "IN went, sorted by {col}");
            l.show(Arc::new(sample()));
            assert_eq!(click(&mut l, 3), Some(3), "IN came, sorted by {col}");
        }
    }

    /// Until somebody goes down the list its newest rows stay in view; a row that was picked is followed.
    #[test]
    fn the_newest_stay_in_view() {
        let mut l = on(Page::Connections, sample());
        assert_eq!(l.table.selected().unwrap().key, "1");
        let newer = |n: u64| {
            let mut s = sample();
            s.rows.insert(0, Arc::new(Conn { id: n, ..(*s.rows[1]).clone() }));
            Arc::new(s)
        };
        l.show(newer(100));
        assert_eq!(l.table.selected().unwrap().key, "100");
        l.key(KeyEvent::from(KeyCode::Down), &sh(true));
        assert_eq!(l.table.selected().unwrap().key, "1");
        l.show(newer(101));
        l.show(Arc::new(sample()));
        assert_eq!(l.table.selected().unwrap().key, "1");
    }

    /// The words of the filter pick the rows, the title says how many are left, and a word that is wrong
    /// changes nothing but the title. (Only where the filter reads words: see sys::connfilter.)
    #[test]
    fn the_filter_picks_the_rows() {
        if !Filter::parse("pid:4121").is_ok_and(|f| !f.is_empty()) {
            return;
        }
        let mut l = on(Page::Connections, sample());
        let ids = |l: &Live| l.table.rows.iter().map(|r| r.key.clone()).collect::<Vec<_>>().join(" ");
        let say = |l: &mut Live, t: &str| {
            l.table.set_filter(t.into());
            l.on_filter();
            // (how many of the others nobody can tell is another test's)
            l.unsure = 0;
            ids(l)
        };
        assert_eq!(say(&mut l, "process:sshd"), "7 8");
        assert_eq!((l.table.counts(), l.title(200, false).as_str(), l.title(57, true).as_str()), ((2, 12), "Connections · 8 open, 4 closed · 2 of 12", "Connections · 8 open, 4 closed · 2 of 12"));
        assert_eq!(l.title(40, true), "2 of 12 (4 closed)");
        assert_eq!(say(&mut l, "pid:4121"), "2");
        // the next word, letter by letter: what was picked stays
        for n in 1..=" not port:".len() {
            assert_eq!(say(&mut l, &format!("pid:4121{}", &" not port:"[..n])), "2", "{n}");
        }
        assert_eq!(say(&mut l, "pid:4121 port:"), "2");
        let wrong = l.wrong.clone().expect("a port without a number is no filter");
        assert_eq!(l.note(), wrong);
        // the title has it instead of the numbers, as much of it as there is room for
        assert_eq!((l.title(300, false), l.title(57, true).as_str()), (wrong, "port:: needs a value: port:443,…"));
        assert_eq!(say(&mut l, "pid:4121 port:443"), "2");
        assert_eq!((l.wrong.is_none(), l.note().as_str()), (true, ""));
        // nothing passes: the page says so
        assert_eq!(say(&mut l, "process:nosuch"), "");
        assert!(screen(&mut l, PANES[0]).join("").contains("No connection passes the filter"));
        assert_eq!(l.empty(), "No connection passes the filter (12 connections looked at). Esc clears it, / changes it.");
        press(&mut l, 'a');
        l.unsure = 0;
        assert!(l.empty().ends_with("Hidden ones aren't looked at: a shows the 1 between programs of this machine."), "{}", l.empty());
        press(&mut l, 'a');
        assert_eq!(say(&mut l, "").split(' ').count(), 12);
        assert_eq!(l.title(200, false), "Connections · 8 open, 4 closed");
    }

    /// While a filter is typed, a last word that may become one with a colon, or `not`, is left out: as a text
    /// to look for it would empty the list. When it stays, it is what it says.
    #[test]
    fn half_a_word_is_left_out() {
        for (typed, used) in [("p", ""), ("curl por", "curl "), ("curl -por", "curl "), ("no", ""), ("NOT", ""), ("curl Dst", "curl "), ("port ", "port "), ("curlp", "curlp"), ("ports", "ports"), ("port:4", "port:4"), ("curl", "curl"), ("a\u{3000}w", "a\u{3000}"), ("", ""), ("-", "-"), ("\"p", "\"p")] {
            assert_eq!(begun(typed), used, "{typed:?}");
        }
        let mut l = on(Page::Connections, sample());
        l.table.set_filter("dst:9.9.9.9 port".into());
        l.on_filter();
        assert_eq!((l.table.rows.len(), l.table.rows[0].key.as_str(), l.wrong.is_none()), (1, "10", true));
        // Enter: no column of that row has the text
        assert_eq!((l.filter_done(), l.table.rows.len()), (None, 0));
        l.table.set_filter("dst:9.9.9.9 por".into());
        l.on_filter();
        assert_eq!(l.table.rows.len(), 1, "typed on");
    }

    /// A filter that can't be read says why in full, on 80 columns too: on the empty page, and over the rows
    /// once it was kept with Enter.
    #[test]
    fn a_wrong_filter_says_why_in_full() {
        let flat = |rows: Vec<String>| rows.concat().split(|c: char| c.is_whitespace() || "│╭╮╰╯─".contains(c)).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
        for (text, rows) in [("state:opne", true), ("is:i", true), ("process:nosuch port:abc", false)] {
            let mut l = on(Page::Connections, sample());
            for i in 1..=text.len() {
                l.table.set_filter(text[..i].into());
                l.on_filter();
            }
            let why = l.wrong.clone().unwrap();
            assert!(why.chars().count() > 60 && l.table.rows.is_empty() != rows, "{why}");
            if rows {
                let t = screen(&mut l, PANES[0]);
                assert!(t[0].contains(&format!("╭ {}", &why[..20])) && t[0].contains('…') && !t[0].contains(" 4 closed"), "{}", t[0]);
                assert!(t[1].contains("PROGRAM") && !flat(t).contains(&why), "typing goes on: nothing jumps");
            }
            assert_eq!(l.filter_done().as_deref(), Some(why.as_str()));
            for pane in PANES {
                let t = flat(screen(&mut l, pane));
                assert!(t.contains(&why), "{pane:?}: {why}\n{t}");
                if rows {
                    assert!(t.contains("PROGRAM") && t.contains("nginx"), "the rows stay\n{t}");
                } else {
                    assert!(t.contains(&format!("{why}. The rows are those of the last text that could be read, and none passes that.")) && !t.contains("No connection passes"), "{t}");
                }
            }
        }
        // one that can be read again, or none: nothing of it stays
        let mut l = on(Page::Connections, sample());
        l.table.set_filter("is:i".into());
        assert!(l.filter_done().is_some());
        l.table.set_filter("is:in".into());
        l.on_filter();
        assert!(l.filter_done().is_none() && !flat(screen(&mut l, PANES[0])).contains("is: takes"));
    }

    /// A box outlives its row: p and w are about the connection it shows, from the list where it is still
    /// known though the page leaves it out, else as it was; never about another.
    #[test]
    fn a_box_outlives_its_row() {
        let k = |c| KeyCode::Char(c);
        let mut l = on(Page::Connections, sample());
        l.table.select_key("4");
        press(&mut l, '\n');
        press(&mut l, 'c');
        assert!(!l.table.rows.iter().any(|r| r.key == "4"));
        assert!(matches!(l.gone(k('w'), "4"), Some(Act::Lookup { title, .. }) if title.contains("203.0.113.9")));
        assert!(matches!(l.gone(k('p'), "4"), Some(Act::Status(t, _)) if t == "process 4100 (wget) has ended"));
        assert!(matches!(l.gone(KeyCode::Enter, "4"), Some(Act::Detail(t, _)) if t == "wget to 203.0.113.9:443"));
        assert!(l.gone(k('c'), "4").is_none() && l.gone(k('p'), "77").is_none() && l.gone(k('p'), "").is_none());
        // it has left the list too: its owner and its program can still be asked for, how it is can't
        l.show(Arc::new(Snapshot { rows: Vec::new(), ..sample() }));
        assert!(matches!(l.gone(k('w'), "4"), Some(Act::Lookup { .. })) && matches!(l.gone(k('p'), "4"), Some(Act::Status(..))));
        assert!(l.gone(KeyCode::Enter, "4").is_none() && l.gone(k('w'), "3").is_none());
        l.set_page(Page::Traffic);
        assert!(l.gone(k('w'), "4").is_none());
    }

    /// The sort of Traffic stays with its column as well when IN comes and goes.
    #[test]
    fn traffic_keeps_its_sort() {
        let mut l = on(Page::Traffic, sample());
        let mut host = sample();
        host.rows.retain(|c| c.who.place.engine.is_empty());
        for (s, label) in [(sample(), "TALKS TO MOST ▲"), (host.clone(), "TALKS TO MOST ▲"), (sample(), "TALKS TO MOST ▲")] {
            l.show(Arc::new(s));
            screen(&mut l, PANES[3]);
            if l.table.sort.is_none() {
                l.table.sort_by(l.table.headers.len() - 1);
            }
            assert_eq!(l.table.sort_label(), label);
        }
        // the column it was sorted by is gone; those before it stay where they are
        l.table.sort = Some((IN_TRAFFIC, false));
        l.show(Arc::new(host.clone()));
        assert_eq!(l.table.sort, None);
        l.table.sort = Some((2, true));
        l.show(Arc::new(sample()));
        assert_eq!(l.table.sort, Some((2, true)));
    }

    /// On Traffic the keys that end a program act on the row picked: it stays the same process when that takes
    /// another name, or its container gets one, while others overtake it.
    #[test]
    fn a_picked_program_is_followed_by_its_number() {
        let mut l = on(Page::Traffic, sample());
        let at = l.table.rows.iter().position(|r| r.key.starts_with("3300")).expect("nginx");
        l.table.select_pos(at);
        let mut s = sample();
        for c in &mut s.rows {
            let c = Arc::make_mut(c);
            if c.who.pid == Some(3300) {
                (c.who.name, c.who.place.name) = ("nginx: worker".into(), "shop".into());
                (c.rx_rate, c.tx_rate) = (Some(1.0), Some(0.0));
            }
        }
        l.show(Arc::new(s));
        let r = l.table.selected().unwrap();
        assert_eq!((r.cells[0].as_str(), r.cells[1].as_str()), ("nginx: worker", "3300"));
        assert!(l.table.state.selected() != Some(at), "it has another place now");
    }

    fn programs() -> Vec<Program> {
        vec![
            Program { pid: Some(4121), name: "curl".into(), tcp: 3, udp: 1, rx_rate: 88_187_310.0, tx_rate: 0.0, rx: 1_234_567_890, tx: 1_830, counted: true, top_remote: "2606:2800:21f:cb07:6820:80da:af6b:8b2c".into(), remotes: 4, ..Default::default() },
            Program { pid: Some(3300), name: "nginx".into(), place: "web".into(), tcp: 1, rx: 20_480, tx: 9_961_472, counted: true, top_remote: "198.51.100.7".into(), remotes: 1, ..Default::default() },
            Program { tcp: 2, top_remote: "192.0.2.80".into(), remotes: 1, ..Default::default() },
            Program { name: conns::NO_PROCESS.into(), tcp: 1, top_remote: "192.0.2.49".into(), remotes: 1, ..Default::default() },
        ]
    }

    /// Traffic adds the connections up by program; one that isn't known is "-", and says why when asked.
    #[test]
    fn traffic_by_program() {
        let mut l = on(Page::Traffic, sample());
        l.programs = programs();
        l.traffic();
        let cells = |l: &Live, i: usize| l.table.rows[i].cells.join("|");
        assert_eq!(cells(&l, 0), "curl|4121|84.1M||1.1 GiB|1.8 KiB|3|1||2606:2800:21f:cb07:6820:80da:af6b:8b2c (+3 more)");
        assert_eq!(cells(&l, 1), "nginx|3300|||20.0 KiB|9.5 MiB|1||web|198.51.100.7");
        assert_eq!(cells(&l, 2), "-|-|||-|-|2|||192.0.2.80");
        assert_eq!(cells(&l, 3), "no process|-|||-|-|1|||192.0.2.49");
        for (pane, heads) in [(PANES[0], "PROGRAM         PID     ↓/S    ↑/S    RECEIVED"), (PANES[3], "PROGRAM         PID     ↓/S    ↑/S    RECEIVED   SENT       TCP   UDP   IN           TALKS TO MOST")] {
            let t = screen(&mut l, pane);
            assert!(t[0].starts_with("╭ Traffic by program · 4 ") && t[1].contains(heads), "{}", t.join("\n"));
        }
        assert!(screen(&mut l, PANES[3])[2].contains("2606:2800:21f:cb07:…:8b2c (+3 more)"), "{}", screen(&mut l, PANES[3])[2]);
        assert!(l.note().contains("UDP"));
        // Enter: the process; o: its connections, with the filter that picks them
        assert!(matches!(press(&mut l, '\n'), Act::Process(4121)));
        for (i, want) in [(2, "whose connections these are isn't known"), (3, "no process seen here has these sockets open")] {
            l.table.select_pos(i);
            for k in ['\n', 'o'] {
                assert!(matches!(press(&mut l, k), Act::Status(t, _) if t.contains(want)), "{want}");
            }
        }
        assert_eq!(l.page, Page::Traffic);
        l.table.select_pos(0);
        assert!(matches!(press(&mut l, 'o'), Act::None));
        assert_eq!((l.page, l.table.filter.as_str(), l.wrong.is_none()), (Page::Connections, "pid:4121", true));
        assert!(l.table.own.is_some(), "the page reads the filter itself");
        l.set_page(Page::Traffic);
        assert!(l.table.filter.is_empty() && l.table.own.is_none());
        // what is missing is said here too, but for what only closed connections suffer from
        let mut s = sample();
        s.status = Status { not_root: true, spaces_missed: 2, lost_at: Some(s.at), no_closes: Some("why".into()), ..s.status };
        l.show(Arc::new(s));
        assert_eq!(l.title(200, false), "Traffic by program · 2 containers not read, other users' programs need root");
        l.programs = programs();
        l.traffic();
        assert!(screen(&mut l, PANES[0])[0].starts_with("╭ Traffic · 2 containers unread, +1 more · 4 · 2-5/10 ▸ "), "{}", screen(&mut l, PANES[0])[0]);
        // nothing there, and what the list lacks said with it
        let mut s = Snapshot::default();
        s.status.not_root = true;
        let mut l = on(Page::Traffic, s);
        assert!(screen(&mut l, PANES[3]).join(" ").contains("No program has a connection open now."));
        assert!(matches!((press(&mut l, '\n'), press(&mut l, 'o')), (Act::Status(..), Act::Status(..))));
    }

    /// Before there is a list the page says that it is being read. A list nobody has looked at for so long that
    /// it stopped isn't shown as if it were new: neither what the page had nor what the threads made last.
    #[test]
    fn an_old_list_isnt_shown() {
        let mut l = on(Page::Connections, sample());
        assert_eq!(l.table.rows.len(), 12);
        l.held = false;
        // it stops at once when nobody looks
        l.engine = Some(Engine::start(Want { grace: Some(std::time::Duration::ZERO), changes: None, once: false }));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut last = 0;
        while l.snap.is_some() {
            assert!(std::time::Instant::now() < until, "it never stopped");
            std::thread::sleep(std::time::Duration::from_millis(20));
            last = l.engine.as_ref().unwrap().snapshot(u64::MAX).map_or(0, |s| s.seq);
            l.start();
        }
        assert!(l.table.rows.is_empty() && l.empty().ends_with("reading the connections"), "{}", l.empty());
        l.poll();
        assert!(l.snap.as_ref().is_none_or(|s| s.seq > last), "the list of before came back");
        // the page asks for it by itself, whichever way it is come back to
        (l.snap, l.engine) = (Some(Arc::new(sample())), None);
        screen(&mut l, PANES[0]);
        assert!(l.engine.is_some());
    }
}
