// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Connections, the live list, and Network › Traffic, the same added up by program
//! (sys::conns). The Network section hands its draw, keys and chips to [`Live`] whenever one of the two
//! is shown. The list is made on threads of its own, from the first visit on; a new one is taken in as
//! the page is drawn, so nothing here waits.
//!
//! A cell says what is known. What isn't is "-", and the row's box says why. What only the port says of a
//! protocol has a question mark ("QUIC?").
//!
//! By itself the list only asks the kernel. `s` has it look closer: read packets, and have the kernel note
//! who makes each socket ([`Look`]). That goes on while somebody looks at the list, and never begins by
//! itself.

use std::sync::Arc;

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use crate::app::{Act, Field, Shared};
use crate::connections_cmd::{Bases, asks_names, asks_packets, by_packets, in_the_clear, label, self_given, unheard, unsure};
use crate::sys::connfilter::{Filter, WORDS};
use crate::sys::conns::{self, Conn, End, Engine, Look, Looking, Program, Snapshot, State, Status, Try, Want};
use crate::sys::decode::NameBy;
use crate::sys::sockdiag::UDP;
use crate::sys::who::How;
use crate::ui::*;
use crate::util::{ellipsize, fmt_bytes, fmt_duration, fmt_short, sanitize, short_addr};

/// Rows in the table at most while it isn't sorted: the newest of those that pass the filter.
const ROWS: usize = 5_000;
/// An address that tried so many ports here is in the title; fewer are what every address on the Internet gets.
const MANY_PORTS: u32 = 10;
/// Those listed in the box about them.
const TRIES: usize = 50;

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
    /// The columns that aren't always there.
    cols: Cols,
    /// What `s` was told and the list doesn't show yet: look closer (true), or no longer.
    wish: Option<bool>,
    /// What to look closer at: offered again the next time.
    look: Look,
    /// When the page was drawn last (wall clock milliseconds), and when a closer look ended because it wasn't
    /// for so long.
    seen_at: i64,
    ended: Option<i64>,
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
            cols: Cols::default(),
            wish: None,
            look: Look { packets: true, iface: None, makers: true },
            seen_at: 0,
            ended: None,
            labels: Default::default(),
            #[cfg(test)]
            held: false,
        }
    }
}

// ------------------------------------------------------------------------------- what a row says

/// The program's short name, "" when it isn't known; in quotes when it is only what a process that was gone
/// before anybody could look had called itself.
fn program(c: &Conn) -> String {
    let n = if c.who.name.is_empty() { c.who.program.rsplit('/').next().unwrap_or("") } else { &c.who.name };
    if self_named(c) { self_given(&sanitize(n)) } else { sanitize(n) }
}

/// The kernel had noted which process made the socket, and that was gone before it could be looked into: a
/// process calls itself what it likes.
fn self_named(c: &Conn) -> bool {
    c.who.how == How::Maker && c.who.program.is_empty() && !c.who.name.is_empty()
}

/// The protocol: what its packets said, with a question mark when only its port says so, and a "!" after a login
/// in the clear; else TCP or UDP.
fn protocol(c: &Conn) -> String {
    let said = crate::connections_cmd::protocol(c);
    match c.seen.as_deref() {
        _ if said.is_empty() => c.proto().into(),
        Some(s) if in_the_clear(&s.note) => format!("{said}!"),
        _ => said,
    }
}

/// The site or host, "" when it isn't known.
fn site(c: &Conn) -> String {
    c.seen.as_deref().map(|s| sanitize(&s.name)).unwrap_or_default()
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
        How::Holder if unheard(c) => "the process that had the socket then".into(),
        How::Holder if c.state.over() => "the process that held the socket".into(),
        How::Holder => "the process that holds the socket".into(),
        How::Maker if c.who.program.is_empty() => "the kernel, which noted the process as it made the socket; that had ended before it could be looked into, or had become another program, so its name is only what it called itself".into(),
        How::Maker => "the kernel, which noted the process as it made the socket".into(),
        How::Listener if c.state.over() => format!("port {}, where this came in: this program listens there; the connection was over before a look could see which process had it", c.local.port()),
        How::Listener if c.state == State::Ending && c.kernel_state != "CLOSE-WAIT" => format!("port {}, where this came in: this program listens there; it had closed the connection before a look could see which process had it, and the kernel does the rest", c.local.port()),
        How::Listener => format!("port {}, where this came in: this program listens there; no process has taken the connection from the queue yet", c.local.port()),
        How::Gone if c.who.place.is_one_of_several() => "not known: a container or a virtual machine sent it in another one's name".into(),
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

/// The time of day without seconds, with its date where that isn't the day of `now`.
fn clock(ms: i64, now: i64) -> String {
    let (t, now) = (when(ms), when(now));
    let t = t.get(..16).unwrap_or(&t);
    match t.split_once(' ') {
        Some((day, clock)) if now.starts_with(day) => clock.into(),
        _ => t.into(),
    }
}

/// The time of a second moment: with its date only where that is another one.
fn later(ms: i64, first: i64) -> String {
    let (t, first) = (when(ms), when(first));
    match t.split_once(' ') {
        Some((day, clock)) if first.starts_with(day) => clock.into(),
        _ => t,
    }
}

/// A row of Connections; `place`: the GeoIP label of the remote end.
fn row(c: &Conn, place: &str, at: i64, cols: Cols) -> TRow {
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
        protocol(c),
    ];
    if cols.names {
        cells.push(site(c));
    }
    let resent = cells.len() + 1;
    cells.extend([c.rtt_us.map_or_else(dash, rtt), c.resent.map_or_else(dash, |n| n.to_string()), c.age(at).map_or_else(dash, fmt_duration)]);
    if cols.inside {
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
        r = r.color(3, moving(c.rx_rate, GREEN)).color(4, moving(c.tx_rate, YELLOW));
        // only a word that the bytes said stands out
        if !c.seen.as_deref().is_some_and(|s| s.sure && !s.app.is_empty()) {
            r = r.color(PROTO, MUTED);
        }
        if cols.names {
            r = r.color(NAME, CYAN);
        }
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
        State::Idle => r = r.color(2, MUTED),
        State::Ending => r = r.color(2, YELLOW),
        State::Closed => {}
        State::Failed => r = r.color(2, RED),
    }
    if c.resent.is_some_and(|n| n > 0) {
        r = r.color(resent, YELLOW);
    }
    if c.who.how == How::Nobody {
        r = r.color(0, YELLOW);
    }
    // a password that anybody on the way can read
    if c.seen.as_deref().is_some_and(|s| in_the_clear(&s.note)) {
        r = r.color(PROTO, YELLOW);
    }
    r
}

/// The columns that are there only when they have something to say.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Cols {
    /// NAME: packets are read, or a row has a name.
    names: bool,
    /// IN: one of the rows is in a container.
    inside: bool,
}

const PROTO: usize = 6;
const NAME: usize = 7;
/// The column of IN, where it is there: on Connections without NAME, and on Traffic.
const IN: usize = 10;
const IN_TRAFFIC: usize = 8;

/// The columns of Connections for this much room, each with its width. The first stays, the others scroll:
/// the most telling ones come first, whole on 80 columns up to the rates and on 120 up to the age, or up to
/// the name. WHERE takes what the ones before it leave; where it finds no room, the name does, and what is over its
/// usual 22 columns goes to PROTO and the name first.
fn columns(room: usize, cols: Cols) -> Vec<(&'static str, usize)> {
    let wide = room >= 91;
    let rate = if wide { 6 } else { 5 };
    let mut v = vec![("PROGRAM", if wide { 15 } else { 13 }), ("REMOTE", 21), ("STATE", 6), ("↓/S", rate), ("↑/S", rate), ("DIR", 3), ("PROTO", if cols.names { 7 } else { 5 })];
    if cols.names {
        v.push(("NAME", 20));
    }
    v.extend([("RTT MS", 6), ("RESENT", 6), ("AGE", 7)]);
    if cols.inside {
        v.push(("IN", 12));
    }
    let rest = [("PID", 7), ("LOCAL", 21), ("RECEIVED", 10), ("SENT", 10)];
    let sum = |v: &[(&str, usize)]| v.iter().map(|c| c.1 + 1).sum::<usize>();
    if cols.names && sum(&v) + 12 > room {
        // what the last column that fits leaves: first the longest words of PROTO ("PostgreSQL?"), then the name
        let fits = (1..=v.len()).rev().map(|n| sum(&v[..n]) - 1).find(|w| *w <= room).unwrap_or(room);
        let word = (room - fits).min(4);
        v[PROTO].1 += word;
        v[NAME].1 += (room - fits - word).min(20);
    } else if cols.names {
        let left = room.saturating_sub(sum(&v) + 23);
        let over = left.checked_sub(sum(&rest)).unwrap_or(left);
        let word = over.min(4);
        v[PROTO].1 += word;
        v[NAME].1 += (over - word).min(20);
    }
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

/// The form of a closer look, for [`Live::form`].
const LOOK_TAG: &str = "cx-look";
/// The records that this machine's own audit rules make of it: a filter on a socket, an eBPF program.
const KEYS: &str = "cp_c2_sockfilter, cp_rootkit_bpf and cpb_rootkit_bpf";
/// What it takes where no cgroup v2 is mounted (RHEL 8).
const V1: &str = " This machine has cgroup v1 alone: v2 is mounted for a moment, where nobody else sees it (audit keys cpb_escape_ns and cpb_escape_mount), and from then until a restart /proc/PID/cgroup has a line 0::/.";

/// Whether cgroup v2 is mounted here, alone or beside v1.
fn group2_mounted() -> bool {
    crate::util::read("/proc/self/mounts").lines().any(|l| l.split(' ').nth(2) == Some("cgroup2"))
}

/// The wall clock in milliseconds.
fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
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
pub fn short_text(s: &str, w: usize) -> String {
    if s.chars().count() <= w { s.to_string() } else { format!("{}…", short_words(s, w.saturating_sub(1))) }
}

/// How a cell that is wider than its column is shortened.
fn fit(head: &str, text: &str, w: usize) -> String {
    match head {
        _ if w == 0 => String::new(),
        "REMOTE" | "LOCAL" => short_addr(text, w),
        // "- (user 65534)": whole or not at all
        "PROGRAM" if text.starts_with("- (") => "-".into(),
        // a guess stays one, and a login in the clear
        "PROTO" if w > 2 && text.ends_with(['?', '!']) => format!("{}{}", ellipsize(&text[..text.len() - 1], w - 1), &text[text.len() - 1..]),
        // whose a site is stands at its end: "accounts.example.com.elsewhere.test"
        "NAME" => format!("…{}", text.chars().skip(text.chars().count().saturating_sub(w - 1)).collect::<String>()),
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
    let reading = st.closer.as_ref().filter(|l| reads(l));
    let Some(n) = bytes else {
        return match c.end {
            _ if c.l4 == UDP && reading.is_some() => "not known: the kernel counts no bytes for a UDP socket, and none of its packets was read".into(),
            _ if c.l4 == UDP => "not known: the kernel counts no bytes for a UDP socket (s counts them from its packets)".into(),
            End::Reset => "not known: its program reset the connection, and the kernel clears the counters before it tells".into(),
            _ if st.no_diag.is_some() => "not known: /proc/net has no byte counts".into(),
            _ => "not known: the kernel gave no count".into(),
        };
    };
    let t = if n < 1024 { some(n as usize, "byte") } else { format!("{} ({n} bytes)", fmt_bytes(n)) };
    if c.l4 == UDP {
        // the kernel has no count of its own: these are what was read
        let least = if st.closer.as_ref().is_some_and(|l| l.dropped > 0) { "at least " } else { "" };
        // (one of an earlier look was over before this one began)
        let since = reading.filter(|l| c.opened.is_none_or(|o| o < l.since) && c.closed.is_none_or(|t| t >= l.since)).map(|l| format!(" since {}", when(l.since))).unwrap_or_default();
        let now = match rate {
            Some(r) if r >= 1.0 && !c.state.over() => format!(", {} a second now", fmt_bytes(r as u64)),
            _ => String::new(),
        };
        return format!("{least}{t}, counted from its packets{since}{now}");
    }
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
        v.push(match self_named(c) {
            true => kv("Program", format!("{who}, as it called itself: its file wasn't seen"), YELLOW),
            false => kv("Program", if w.program.is_empty() { who.clone() } else { sanitize(&w.program) }, CYAN),
        });
        if let Some(p) = w.pid {
            v.push(line("Process", if self_named(c) { format!("{p}, which has ended since or runs another program") } else { format!("{p} ({who})") }));
        }
    }
    let p = &w.place;
    v.push(line("Runs in", match p.engine {
        // a container can use this machine's network: only the process tells
        "" if w.how == How::Nobody => "this machine's own network".into(),
        "" if w.pid.is_none() => "this machine's own network; whether in a container isn't known, as its program isn't".into(),
        "" => "this machine itself, not in a container on it".into(),
        "namespace" if p.is_one_of_several() => "a container or a virtual machine with a part of this network card, or on the same bridge: it was sent in the name of this machine or of another container, with a link address that is none of this machine's. Which of them it was, nothing tells".into(),
        // its number is all that is known: it can be the host's, seen from a container
        "namespace" if p.ns == 0 => format!("another network namespace{}: the kernel told of the close, and of nothing more", if p.name.is_empty() { String::new() } else { format!(" ({})", sanitize(&p.name)) }),
        "namespace" => format!("a network namespace of its own{}, made by no container engine known here", if p.name.is_empty() { String::new() } else { format!(" ({})", sanitize(&p.name)) }),
        e => format!("the container {}{}", container(c), if p.id.is_empty() { format!(" ({e})") } else { format!(" ({e} {})", sanitize(&p.id).chars().take(12).collect::<String>()) }),
    }));
    v.push(line("Remote", if c.port_known() { c.remote.to_string() } else { format!("{}: its port isn't known, the kernel forgot it before it told", c.remote.ip()) }));
    v.push(line("Where", if place.is_empty() { "not known: no GeoIP database places it (G gets one)".into() } else { place.to_string() }));
    let seen = c.seen.as_deref();
    if let Some(s) = seen.filter(|s| !s.name.is_empty()) {
        v.push(kv("Name", format!("{}, {}", sanitize(&s.name), named_by(s)), CYAN));
    } else if seen.is_some_and(|s| s.sure && matches!(s.app, "tls" | "quic" | "http")) {
        // most connections that were open when `s` was pressed: an empty NAME looks like a fault
        let from_the_start = s.status.closer.as_ref().is_some_and(|l| c.opened.is_some_and(|o| o >= l.since));
        let why = if from_the_start { "the client gave none, or it was cut" } else { "the client says it at the start, and that was before packets were read" };
        v.push(kv("Name", format!("not known: {why}"), MUTED));
    }
    v.push(spoken(c, s.status.closer.as_ref()));
    let kernel = if c.kernel_state.is_empty() { String::new() } else { format!(" ({})", c.kernel_state) };
    v.push(match c.state {
        State::New => kv("State", format!("new: asked for, not answered yet{kernel}"), CYAN),
        State::Open if by_packets(c) => kv("State", format!("open: its socket isn't set to one address, and packets go to this one{kernel}"), GREEN),
        State::Open if c.l4 == UDP => kv("State", format!("open: a UDP socket set to this one address{kernel}"), GREEN),
        State::Open => kv("State", format!("open{kernel}"), GREEN),
        State::Idle => line("State", "idle: no packet for half a minute".into()),
        State::Ending => kv("State", format!("ending: one side is done, the other isn't yet{kernel}"), YELLOW),
        State::Closed if unheard(c) => line("State", "closed, as far as packets tell: none came for a minute, there was no room for it, or none are read any more. Its socket can still be open".into()),
        State::Closed => line("State", "closed".into()),
        State::Failed => kv("State", "failed: it never opened, as it was refused or nobody answered", RED),
    });
    let age = c.age(s.at);
    // told by the kernel alone, out of a namespace that wasn't read, or left out of a full list
    let late = !p.engine.is_empty() && (p.ns == 0 || (c.state.over() && w.how != How::Holder)) || s.status.left_out > 0;
    v.push(line(if matches!(c.state, State::New | State::Failed) { "Asked for" } else { "Opened" }, match (c.opened, age) {
        (Some(o), Some(a)) if !c.state.over() => format!("{}, {} ago", when(o), fmt_duration(a)),
        (Some(o), _) => when(o),
        // the kernel has no such connection: the list can have been there long before
        (None, _) if by_packets(c) => "when packets began to be read, or before: its age isn't known".into(),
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
        v.push(if unheard(c) { line("Last packet", format!("{}{after}", when(t))) } else { line("Closed", format!("{}{after}{how}", when(t))) });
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
    v.push(line("Local", if c.local.ip().is_unspecified() { format!("port {}: its address isn't known, the kernel forgot it before it told", c.local.port()) } else { c.local.to_string() }));
    v.push(line("Started by", match c.out {
        Some(true) => "this machine".into(),
        Some(false) => format!("the other end: it came in on port {}", c.local.port()),
        None => "not known: neither end says so".into(),
    }));
    if !who.is_empty() {
        let by = s.status.closer.as_ref().and_then(|l| l.program).filter(|_| w.how == How::Maker).map(|n| format!(" (eBPF program {n})")).unwrap_or_default();
        v.push(line("Program by", known_by(c, s.status.unseen) + &by));
    }
    if let Some(t) = seen_in(c, s.status.closer.as_ref()) {
        v.push(line("Seen in", t));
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
        How::Maker => more.push("bpf(2)"),
        _ => {}
    }
    if let Some(s) = seen {
        more.push("packet(7)");
        more.extend(document(s.app));
        if in_the_clear(&s.note) {
            more.push("T1040");
        }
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

/// Whether packets are read.
fn reads(l: &Looking) -> bool {
    l.look.packets && l.no_packets.is_none()
}

/// Who said what a connection's other end is called.
fn named_by(s: &conns::Seen) -> &'static str {
    match s.name_by {
        Some(NameBy::Tls) => "as the client asked for it (TLS)",
        Some(NameBy::Quic) => "as the client asked for it (QUIC)",
        Some(NameBy::Http) => "as the request named it (HTTP)",
        // in a DNS connection it is the question
        Some(NameBy::Dns) if asks_names(s.app) => "the name it asks for (DNS)",
        Some(NameBy::Dns) => "the name whose address this was, as looked up here just before (DNS)",
        None => "as its packets said",
    }
}

/// The box's line on the protocol. What only the port says is no proof, and mustn't read like one.
fn spoken(c: &Conn, looking: Option<&Looking>) -> Line<'static> {
    let l4 = c.proto();
    let Some(s) = c.seen.as_deref().filter(|s| !s.app.is_empty()) else {
        let why = match (&c.seen, looking) {
            (Some(_), _) => ": what it carries isn't known, nothing in its packets was recognised",
            (None, Some(l)) if reads(l) => ": what it carries isn't known, none of its packets was read",
            _ => "",
        };
        return kv("Protocol", format!("{l4}{why}"), FG);
    };
    let l = label(s.app);
    if !s.sure {
        let its = crate::sys::proto::APPS.iter().find(|a| a.word == s.app).map_or(&[][..], |a| if c.l4 == UDP { a.udp } else { a.tcp });
        let port = [c.remote.port(), c.local.port()].into_iter().find(|p| its.contains(p)).map_or("its port".into(), |p| format!("port {p}"));
        return kv("Protocol", format!("{l4}: {port} is used for {l}, but nothing in its packets says that this is {l}"), FG);
    }
    let note = if s.note.is_empty() { String::new() } else { format!(": {}", sanitize(&s.note)) };
    kv("Protocol", format!("{l} over {l4}{note}"), if in_the_clear(&s.note) { YELLOW } else { FG })
}

/// Where a protocol is written down.
fn document(app: &str) -> Option<&'static str> {
    Some(match app {
        "dns" => "RFC 1035",
        "mdns" => "RFC 6762",
        "llmnr" => "RFC 4795",
        "tls" => "RFC 8446",
        "http" => "RFC 9112",
        "ssh" => "RFC 4253",
        "dhcp" => "RFC 2131",
        "ntp" => "RFC 5905",
        "quic" => "RFC 9000",
        "ftp" => "RFC 959",
        "snmp" => "RFC 3412",
        "stun" => "RFC 8489",
        "netbios" => "RFC 1001",
        _ => return None,
    })
}

/// What tells of a connection; None while the list only asks the kernel, as then that goes without saying.
fn seen_in(c: &Conn, looking: Option<&Looking>) -> Option<String> {
    let Some(s) = c.seen.as_deref() else {
        return looking.filter(|l| reads(l)).map(|_| "the kernel's tables; none of its packets was read".into());
    };
    let on = match (s.iface.is_empty(), s.vlan) {
        (true, None) => String::new(),
        (true, Some(v)) => format!(" on VLAN {v}"),
        (false, None) => format!(" on {}", sanitize(&s.iface)),
        (false, Some(v)) => format!(" on {}, VLAN {v}", sanitize(&s.iface)),
    };
    // the kernel counts TCP's bytes, so the bulk of them is left out, and a count would say little
    if c.l4 != UDP {
        return Some(format!("the kernel's tables and its packets{on} (large ones aren't read)"));
    }
    let n = s.packets[0].saturating_add(s.packets[1]);
    let packets = format!("{n} packet{}{on}", if n == 1 { "" } else { "s" });
    Some(if by_packets(c) { format!("{packets}; the kernel's tables have its socket, and no other end for it") } else { format!("the kernel's tables and {packets}") })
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
    if let Some(l) = &s.closer {
        if let Some(e) = l.no_packets.as_ref().filter(|_| l.look.packets) {
            add("no packets are read".into(), "no packets".into(), format!("Protocols, names and the bytes of UDP: no packets are read: {}.", sanitize(e).trim_end_matches('.')));
        }
        if let Some(e) = l.no_makers.as_ref().filter(|_| l.look.makers) {
            add("short-lived programs aren't named".into(), "short ones unnamed".into(), format!("The programs of connections soon over: the kernel doesn't note who makes each socket: {}.", sanitize(e).trim_end_matches('.')));
        }
        // as a missed close: over once those it concerns would have left the list
        if let Some(t) = l.forgot_at.filter(|t| at - t < conns::CLOSED_FOR.as_millis() as i64) {
            let (long, short) = (clock(t, at), when(t));
            add(format!("makers forgotten at {long}"), "makers forgotten".into(), format!("On {} so many sockets were opened at once that the kernel forgot who had made others: some programs of connections soon over aren't known. Any user can bring that about.", short.replacen(' ', " at ", 1)));
        }
        if let Some(e) = &l.no_tracks {
            add("translated addresses aren't told apart".into(), "no translation".into(), format!("Which addresses are translated: {}. A connection to a container's published port can stand here twice, before and after its translation.", sanitize(e).trim_end_matches('.')));
        }
        if l.dropped > 0 {
            let n = some(usize::try_from(l.dropped).unwrap_or(usize::MAX), "packet");
            add(format!("the kernel dropped {n}"), format!("{} dropped", l.dropped), format!("The kernel dropped {n} before they were read: the bytes of UDP are at least what stands here, and names and protocols can be missing."));
        }
        if l.left_out > 0 {
            let n = some(usize::try_from(l.left_out).unwrap_or(usize::MAX), "connection");
            add(format!("{} seen in packets left out", l.left_out), format!("{} had no room", l.left_out), format!("{n} seen in packets had no room in the list."));
        }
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
/// `doing`: what the list does besides, the longest way to say it first: only where nothing else has to go
/// for it.
fn title(room: usize, page: &str, numbers: &str, few: &str, doing: &[String], notes: &[(String, String)]) -> String {
    let long: Vec<&str> = notes.iter().map(|n| n.0.as_str()).collect();
    let short: Vec<&str> = notes.iter().map(|n| n.1.as_str()).collect();
    let with = |head: String, notes: &[&str]| if notes.is_empty() { head } else { format!("{head} · {}", notes.join(", ")) };
    let full = if page.is_empty() { numbers.to_string() } else { format!("{page} · {numbers}") };
    for head in [&full, numbers] {
        for d in doing {
            if let Some(t) = [&long, &short].into_iter().map(|n| with(format!("{head} · {d}"), n)).find(|t| t.chars().count() <= room) {
                return t;
            }
        }
    }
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
            self.engine = Some(Engine::start(Want { grace: Some(conns::GRACE), changes: None, once: false, look: None }));
            return;
        };
        let last = e.snapshot(u64::MAX).map(|s| s.seq);
        let anew = e.touch();
        let was = std::mem::replace(&mut self.seen_at, now_ms());
        if anew {
            // a closer look has ended with the list, and doesn't begin again by itself
            self.ended = self.looks().then(|| was + conns::GRACE.as_millis() as i64);
            self.wish = None;
            self.seen = last.unwrap_or(self.seen);
            (self.snap, self.last) = (None, None);
            self.programs.clear();
            self.rebuild();
        }
    }

    /// How the closer look goes, as the list says.
    fn looking(&self) -> Option<&Looking> {
        self.snap.as_ref()?.status.closer.as_ref()
    }

    /// Whether the list looks closer, or was told to.
    fn looks(&self) -> bool {
        self.wish.unwrap_or_else(|| self.looking().is_some())
    }

    /// `s`: the form for a closer look, or its end.
    fn look_key(&mut self, sh: &Shared) -> Act {
        if self.looks() {
            let program = self.looking().and_then(|l| l.program);
            self.wish = Some(false);
            if let Some(e) = &self.engine {
                e.look_closer(None);
            }
            return Act::info(match program {
                Some(n) => format!("not looking closer any more: no packets are read, and eBPF program {n} goes"),
                None => "not looking closer any more: only the kernel is asked".into(),
            });
        }
        if !sh.is_root {
            return Act::warn("looking closer needs root: it reads packets, and loads a small eBPF program");
        }
        let mut ifs = vec!["any".to_string()];
        ifs.extend(crate::sys::pktsock::links().unwrap_or_default().into_iter().map(|l| sanitize(&l.name)));
        let opts: Vec<&str> = ifs.iter().map(String::as_str).collect();
        let cur = self.look.iface.as_deref().filter(|i| opts.contains(i)).unwrap_or("any");
        Act::Form {
            title: " Look closer ".into(),
            tag: LOOK_TAG,
            fields: vec![
                Field::check("Read packets", self.look.packets, "Names the protocol and the site, and counts the bytes of UDP. It opens a packet socket; a process without any rights reads it, nothing is saved. A busy DNS or voice server feels it."),
                Field::choice("Interface", cur, &opts, "any: every interface").when(0, "yes"),
                Field::check("Ask the kernel who", self.look.makers, &format!("A small eBPF program (24 instructions) notes which process makes each socket, so one that lives a millisecond still has its program. Each new socket takes half a microsecond longer.{}\nTraces: the system log has start and end, the audit log the keys {KEYS}. A detection agent may report both.\ns stops it; so does leaving the page for two minutes.", if group2_mounted() { "" } else { V1 })),
            ],
        }
    }

    /// The answers to that form.
    pub fn form(&mut self, tag: &str, v: &[String], sh: &Shared) -> Result<Act, String> {
        if tag != LOOK_TAG {
            return Ok(Act::None);
        }
        let get = |i: usize| v.get(i).map(String::as_str).unwrap_or("");
        let packets = get(0) == "yes";
        let mut look = Look { packets, iface: Some(get(1).to_string()).filter(|i| packets && !i.is_empty() && i != "any"), makers: get(2) == "yes" };
        if !look.packets && !look.makers {
            return Err("Nothing to do: read packets, ask the kernel, or both".into());
        }
        // with many interfaces the name is typed
        if let (Some(i), Ok(links)) = (&look.iface, crate::sys::pktsock::links()) {
            let Some(l) = links.into_iter().find(|l| sanitize(&l.name) == *i) else { return Err(format!("{}: no interface here has that name", sanitize(i))) };
            look.iface = Some(l.name);
        }
        let what = [
            look.packets.then(|| format!("reading packets on {}", look.iface.as_deref().unwrap_or("every interface"))),
            look.makers.then(|| "having the kernel note who makes each socket".into()),
        ];
        let what = what.into_iter().flatten().collect::<Vec<String>>().join(", ");
        if sh.dry_run {
            return Ok(Act::info(format!("dry run: the list would look closer, {what}")));
        }
        (self.look, self.wish, self.ended) = (look.clone(), Some(true), None);
        if let Some(e) = &self.engine {
            e.look_closer(Some(look));
        }
        // (this stays on the status line, also when a part of it doesn't work or it has ended: it says what was done now)
        Ok(Act::info(format!("the closer look begins, s stops it: {what}")))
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
        // the list does what it was told
        self.wish = self.wish.filter(|w| *w != s.status.closer.is_some());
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
        let names = s.status.closer.as_ref().is_some_and(reads) || shown.iter().any(|(c, _)| c.seen.as_deref().is_some_and(|s| !s.name.is_empty()));
        let inside = shown.iter().any(|(c, _)| !c.who.place.engine.is_empty());
        self.set_cols(Cols { names, inside }, IN);
        let cols = self.cols;
        let rows = shown.iter().map(|(c, place)| row(c, place, s.at, cols)).collect();
        // at the top the newest stay in view as they come; a row that was picked is followed
        let top = self.table.state.selected().is_none_or(|i| i == 0);
        self.table.own = Some((pass, of));
        self.table.set_rows(rows);
        if top {
            self.table.select_pos(0);
        }
    }

    /// The columns NAME and IN come or go, IN as column `at` where there is no NAME before it: those after
    /// them move, and the sort stays with its own.
    fn set_cols(&mut self, cols: Cols, at: usize) {
        let was = std::mem::replace(&mut self.cols, cols);
        for (there, now, at) in [(was.names, cols.names, NAME), (was.inside, cols.inside, at + usize::from(cols.names))] {
            if there == now {
                continue;
            }
            let sort = match self.table.sort {
                Some((c, d)) if now && c >= at => Some((c + 1, d)),
                Some((c, _)) if !now && c == at => None,
                Some((c, d)) if !now && c > at => Some((c - 1, d)),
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
        let inside = self.programs.iter().any(|p| !p.place.is_empty());
        self.set_cols(Cols { names: false, inside }, IN_TRAFFIC);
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
                if inside {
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
            let reading = asks_packets(&self.text).then(|| s.status.closer.as_ref().is_some_and(reads));
            let why = unsure(self.unsure, reading).unwrap_or_default();
            v.insert(0, Lack { long: n.clone(), short: n, why: if reading == Some(false) { format!("{why}: s looks closer.") } else { format!("{why}.") } });
        }
        if self.page == Page::Connections {
            v.extend(unplaced(Bases::here(&self.filter), &self.filter));
        }
        if let Some(t) = self.ended.filter(|_| !self.looks()) {
            let clock = clock(t, s.at);
            v.insert(0, Lack { long: format!("the closer look ended at {clock}"), short: format!("closer till {clock}"), why: format!("What packets tell: the closer look ended at {clock}, as nobody had looked at the list for two minutes. s begins it again.") });
        }
        v
    }

    /// What the list does besides asking the kernel for its sockets, for the title: the longest first.
    fn doing(&self, s: &Snapshot) -> Vec<String> {
        let Some(l) = s.status.closer.as_ref().filter(|_| self.looks()) else {
            return if self.looks() { vec!["beginning to look closer".into(), "beginning".into()] } else { Vec::new() };
        };
        // nothing of what was asked for works: the notes say so
        let (packets, makers) = ((l.look.packets, &l.no_packets), (l.look.makers, &l.no_makers));
        if [packets, makers].iter().all(|(asked, no)| !asked || no.is_some()) && (packets.0 || makers.0) {
            return Vec::new();
        }
        let since = clock(l.since, s.at);
        if self.page == Page::Traffic {
            return if reads(l) { vec![format!("UDP counted since {since}"), "UDP counted".into()] } else { Vec::new() };
        }
        let short = format!("looking closer since {since}");
        let on = if reads(l) { format!("{short} on {}", l.look.iface.as_deref().map_or("every interface".into(), sanitize)) } else { short.clone() };
        let program = l.program.map(|n| format!("{on}, eBPF program {n}"));
        program.into_iter().chain([on, short, "looking closer".into()]).collect()
    }

    /// Packets were asked for and none are read, as when the process that reads them was killed, and the title has
    /// no room for that: a list that looks like before says it above itself.
    fn unread(&self, title: &str) -> Option<String> {
        let e = self.looking().filter(|l| l.look.packets)?.no_packets.as_ref()?;
        (!title.contains("no packets")).then(|| format!("no packets are read: {}", sanitize(e)))
    }

    /// Who tried ports here without being taken up: as a note, when one tried many.
    fn tried(&self) -> Option<(String, String)> {
        let t = self.tries().iter().max_by_key(|t| t.ports).filter(|t| t.ports >= MANY_PORTS)?;
        Some((format!("{} tried {} ports here", t.from, t.ports), format!("{} ports tried", t.ports)))
    }

    fn tries(&self) -> &[Try] {
        self.looking().map_or(&[], |l| &l.tries)
    }

    /// `t`: the box about them.
    fn who_tried(&mut self) -> Act {
        let Some(since) = self.looking().map(|l| when(l.since)) else { return Act::info("nobody is known to have tried ports here: s looks closer") };
        let tries = self.tries().to_vec();
        if tries.is_empty() {
            return Act::info(format!("nobody has tried a port here in vain since {since}"));
        }
        let mut v: Vec<Line> = tries
            .iter()
            .take(TRIES)
            .map(|t| {
                let place = self.labels.of(&t.from.to_string());
                let place = if place.is_empty() { String::new() } else { format!("; {place}") };
                let n = some(usize::try_from(t.packets).unwrap_or(usize::MAX), "packet");
                kv(&t.from.to_string(), format!("{} in {n}, {} to {}{place}", some(t.ports as usize, "port"), when(t.first), later(t.last, t.first)), if t.ports >= MANY_PORTS { YELLOW } else { FG })
            })
            .collect();
        let others = tries.len().saturating_sub(TRIES) + self.looking().map_or(0, |l| l.more_tries);
        if others > 0 {
            v.push(kv("Others", format!("{others} more, which tried no more ports than these"), MUTED));
        }
        v.push(Line::from(""));
        v.push(Line::from(Span::styled(format!("They asked for connections that nothing here took: a scan, or somebody at a closed port. These are no connections, so they aren't in the list. Counted since {since}, from packets; a sender's address can be forged."), fg(FG))));
        v.push(kv("More", "T1046, T1595.001", MUTED));
        Act::Detail("Who tried ports here".into(), v)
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
            notes.retain(|n| !n.0.contains("missed") && !n.0.contains("short-lived"));
            // the table adds how many there are
            let (n, of) = self.table.counts();
            let count = if self.table.filter.is_empty() { format!(" · {of}") } else { format!(" · {n} of {of}") };
            return title(room.saturating_sub(count.chars().count()), "", "Traffic by program", "Traffic", &self.doing(s), &notes);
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
        notes.extend(self.tried());
        title(room, "Connections", &numbers, &few, &self.doing(s), &notes)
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
            Page::Connections => columns(room, self.cols),
            Page::Traffic => {
                let mut v = vec![("PROGRAM", 15), ("PID", 7), ("↓/S", 6), ("↑/S", 6), ("RECEIVED", 10), ("SENT", 10), ("TCP", 5), ("UDP", 5)];
                if self.cols.inside {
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
        if let Some(e) = self.wrong.as_deref().map(sanitize).filter(|e| self.kept && *e != title).or_else(|| self.unread(&title)) {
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
        self.selected().is_none_or(|c| c.who.pid.is_some() && !self_named(&c))
    }

    /// The process box of a connection's program, or why there is none.
    fn process(c: &Conn, unseen: Option<&str>) -> Act {
        let Some(pid) = c.who.pid.and_then(|p| i32::try_from(p).ok()) else { return Act::info(format!("its program is {}", known_by(c, unseen))) };
        // gone before it could be looked into: whoever has its number now is another
        if self_named(c) {
            return Act::info(format!("process {pid} ({}) has ended, or runs another program by now", program(c)));
        }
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
    fn connection_key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        match k.code {
            KeyCode::Char('s') => return self.look_key(sh),
            KeyCode::Char('t') => return self.who_tried(),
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
            Page::Connections => self.connection_key(k, sh),
            Page::Traffic => self.traffic_key(k),
        }
    }

    pub fn chips(&self) -> Vec<Chip> {
        match self.page {
            Page::Connections => {
                let mut v = vec![Chip::new("Closed ones", KeyCode::Char('c'), self.closed), Chip::new("Local ones", KeyCode::Char('a'), self.local), Chip::new("Look closer", KeyCode::Char('s'), self.looks()), Chip::button("ⓘ Details (Enter)", KeyCode::Enter)];
                if self.has_program() {
                    v.push(Chip::button("⚙ Its program (p)", KeyCode::Char('p')));
                }
                v.push(Chip::button("🔎 WHOIS (w)", KeyCode::Char('w')));
                if !self.tries().is_empty() {
                    v.push(Chip::button("⌖ Who tried ports (t)", KeyCode::Char('t')));
                }
                v.push(Chip::button("🌐 GeoIP databases… (G)", KeyCode::Char('G')));
                v
            }
            Page::Traffic => vec![Chip::button("ⓘ Process (Enter)", KeyCode::Enter), Chip::button("⤵ Connections (o)", KeyCode::Char('o'))],
        }
    }

    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.page {
            Page::Connections => {
                let mut h = vec![("Enter", "details"), ("p", "its program"), ("s", if self.looks() { "stop looking closer" } else { "look closer" }), ("w", "WHOIS of the remote end"), ("t", "who tried ports"), ("c", "closed ones"), ("a", "local ones"), ("G", "GeoIP databases")];
                h.retain(|(k, _)| match *k {
                    "p" => self.has_program(),
                    "t" => !self.tries().is_empty(),
                    _ => true,
                });
                h
            }
            Page::Traffic => {
                let mut h = vec![("Enter", "everything about it"), ("o", "its connections")];
                h.extend(crate::views::procpop::hints());
                h
            }
        }
    }

    pub fn note(&self, root: bool) -> String {
        match (self.page, &self.wrong) {
            (Page::Connections, Some(e)) => sanitize(e),
            (Page::Connections, None) if self.looks() => String::new(),
            (Page::Connections, None) if root => "s: protocols, sites, the bytes of UDP, short-lived programs".into(),
            (Page::Connections, None) => "s needs root: it reads packets".into(),
            (Page::Traffic, _) if self.looking().is_some_and(reads) => "UDP's bytes are counted from its packets".into(),
            (Page::Traffic, _) => "UDP's bytes: s on Connections counts them".into(),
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
    use crate::sys::conns::{sample, sample_closer};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    /// The page's pane in the four usual terminals: 80x24, 100x30, 120x40 and 150x45, less the sidebar and
    /// the bars.
    const PANES: [(u16, u16); 4] = [(57, 14), (77, 18), (94, 28), (124, 33)];

    const PLAIN: Cols = Cols { names: false, inside: false };
    const INSIDE: Cols = Cols { names: false, inside: true };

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
        let cells = |i: usize| row(&s.rows[i], "US AS15133", s.at, INSIDE).cells.join("|");
        assert_eq!(cells(0), "python3|198.51.100.77:4444|new|-|-|out|TCP|-|0|1s||US AS15133|5001|10.0.0.5:54330|0 B|0 B");
        assert_eq!(cells(1), "curl|93.184.216.34:443|open|84.1M|1.2K|out|TCP|11.2|0|14s||US AS15133|4121|10.0.0.5:54321|1.1 GiB|1.8 KiB");
        assert_eq!(cells(2), "nginx|198.51.100.7:51234|open|2.1K|98K|in|TCP|38.0|12|3m|web|US AS15133|3300|172.17.0.2:80|20.0 KiB|9.5 MiB");
        assert_eq!(cells(3), "wget|203.0.113.9:443|closed|-|-|out|TCP|1.0|0|2s||US AS15133|4100|10.0.0.5:54300|52.3 KiB|420 B");
        assert_eq!(cells(4), "-|203.0.113.10:22|failed|-|-|out|TCP|-|0|0s||US AS15133|-|10.0.0.5:54299|0 B|0 B");
        assert_eq!(cells(5), "-|203.0.113.11:8443|closed|-|-|out|TCP|-|-|1s||US AS15133|-|10.0.0.5:54298|-|-");
        assert_eq!(cells(7).split('|').nth(9), Some("-"), "there before the list: no age");
        assert_eq!(cells(9), "systemd-resolve|9.9.9.9:53|open|-|-|out|UDP|-|-|-||US AS15133|601|10.0.0.5:41000|-|-");
        assert_eq!(cells(10).split('|').next(), Some("-"));
        assert_eq!(row(&s.rows[1], "", s.at, INSIDE).cells[11], "-", "no database places it: the box says so");
        let l = on(Page::Connections, sample());
        assert_eq!((l.table.rows[0].cells[11].as_str(), l.table.rows[7].cells[11].as_str()), ("documentation", "private"), "the place of the remote end");
        assert_eq!([3, 47, 99, 100, 600, 11_200, 250_000].map(rtt).join(" "), "0.003 0.047 0.099 0.1 0.6 11.2 250.0");
        // closed ones are dim, a failure is marked, segments sent again are yellow
        let r = |i: usize| &l.table.rows[i];
        assert_eq!((r(3).style.fg, r(3).colors.len(), r(4).colors[2], r(1).style.fg), (Some(DIM), 0, Some(RED), None));
        assert_eq!((r(2).colors[8], r(1).colors.get(8).copied().flatten()), (Some(YELLOW), None));
        // what no process has is somebody's: the kernel's own are root's
        let nobody = |uid| row(&Conn { who: crate::sys::who::Who { how: How::Nobody, uid: Some(uid), ..Default::default() }, ..(*sample().rows[1]).clone() }, "", 0, INSIDE).cells[0].clone();
        assert_eq!((nobody(0).as_str(), nobody(1000).as_str()), ("no process", "no process (user 1000)"));
        // which side began it can be open: then the row says so nowhere else either
        let open = row(&Conn { out: None, ..(*sample().rows[1]).clone() }, "", 0, INSIDE);
        assert_eq!((open.cells[5].as_str(), open.colors[5], open.name.as_str(), r(1).colors.get(5).copied().flatten()), ("-", Some(MUTED), "curl with 93.184.216.34:443", None));
        assert_eq!(row(&Conn { local: "0.0.0.0:33280".parse().unwrap(), ..(*sample().rows[4]).clone() }, "", 0, PLAIN).cells[12], "-:33280");
        // a program that has no name of its own is known by its file, and control characters stay out
        let mut c = (*sample().rows[1]).clone();
        c.who.name = String::new();
        assert_eq!(program(&c), "curl");
        c.who.name = "a\x1b[31mb".into();
        assert!(!row(&c, "", 0, PLAIN).cells[0].contains('\x1b'));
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
        has(1, &["Program by: the process that holds the socket", "Opened: 20", "User: ada (1000)", "Runs in: this machine itself, not in a container on it", "Remote: 93.184.216.34:443", "Local: 10.0.0.5:54321", "Started by: this machine", "Received: 1.1 GiB (1234567890 bytes), 84.1 MiB a second now", "Sent: 1.8 KiB (1830 bytes), 1.2 KiB a second now", "Round trip: 11.2 ms", "Sent again: nothing", "tcp(7)"]);
        has(2, &["Runs in: the container web (docker 3f2a91c04b7e)", "Started by: the other end: it came in on port 80", "Sent again: 12 segments: lost on the way, or answered too late", "network_namespaces(7)"]);
        has(3, &["Program by: the process that held the socket", "State: closed\n", "Opened: 20", ", after 2s: the kernel said so", "Received: 52.3 KiB (53555 bytes)\n"]);
        has(4, &["Program: not known: the connection was closed before its program could be looked up", "Runs in: this machine's own network; whether in a container isn't known, as its program isn't", "State: failed: it never opened, as it was refused or nobody answered", "Asked for: 20", "after less than a second", "Round trip: none: it never opened", "connect(2)"]);
        has(5, &["Received: not known: its program reset the connection, and the kernel clears the counters before it tells", ": its program reset it (SO_LINGER 0)", "Round trip: not known: the reset cleared it", "Sent again: not known: the reset cleared it", "socket(7)"]);
        has(6, &["Program: /usr/sbin/sshd", "Program by: port 22, where this came in: this program listens there; the connection was over before a look could see which process had it"]);
        let asked = boxed(&Conn { resent: Some(4), ..(*s.rows[0]).clone() }, &s, "", "");
        assert!(asked.contains("Sent again: 4 segments: nobody answered"), "{asked}");
        // one that waits to be accepted, and one of this user's own that refuses
        let known = |who, state| known_by(&Conn { who, state, ..(*sample().rows[6]).clone() }, None);
        assert_eq!(known(sample().rows[6].who.clone(), State::Open), "port 22, where this came in: this program listens there; no process has taken the connection from the queue yet");
        let ending = |kernel_state| known_by(&Conn { state: State::Ending, kernel_state, ..(*sample().rows[6]).clone() }, None);
        assert!(ending("FIN-WAIT-1").contains("it had closed the connection") && ending("LAST-ACK") == ending("FIN-WAIT-1") && ending("CLOSE-WAIT").contains("no process has taken"));
        assert_eq!(known(crate::sys::who::Who { how: How::NeedsRoot, uid: Some(crate::util::euid()), ..Default::default() }, State::Open), "not known: no process of this user that can be looked into has it; root may see which one does");
        has(7, &["Opened: before the list started (", "so its age isn't known", "Received: 117.2 KiB (120000 bytes), 120 B a second now"]);
        has(8, &["Remote: [2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443", "Received: 488.3 KiB (500000 bytes), none in the last look"]);
        has(9, &["Protocol: UDP\n", "State: open: a UDP socket set to this one address (ESTAB)", "Received: not known: the kernel counts no bytes for a UDP socket (s counts them from its packets)\n", "Round trip: none: UDP doesn't measure it", "Sent again: none: UDP doesn't send again", "udp(7)"]);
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

    /// A filter for what only packets tell says how to have them read.
    #[test]
    fn a_filter_for_packets_says_that_none_are_read() {
        for (s, words, want) in [(sample(), "app:tls", "3 more whose protocol, name and interface aren't known, as only packets tell them and none are read: s looks closer."), (sample_closer(), "app:tls", "3 more whose protocol, name, program, user, port or direction isn't known: leave that word out to see them."), (sample(), "port:443", "3 more whose program, user, port or direction isn't known: leave that word out to see them.")] {
            let mut l = on(Page::Connections, s.clone());
            (l.text, l.unsure) = (words.into(), 3);
            assert_eq!(l.lacks(&s)[0].why, want);
        }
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
        assert_eq!(row(&c, "", 0, PLAIN).cells[0], "-", "without root the box says it");
        c.who.how = How::Unseen;
        assert_eq!(row(&c, "", 0, PLAIN).cells[0], "- (user 33)");
        assert_eq!((fit("PROGRAM", "- (user 65534)", 13).as_str(), fit("PROGRAM", "a - (b) and more", 8).as_str()), ("-", "a - (b)"));
        c.who.uid = None;
        assert_eq!(row(&c, "", 0, PLAIN).cells[0], "-");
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
        assert_eq!(l.note(true), wrong);
        // the title has it instead of the numbers, as much of it as there is room for
        assert_eq!((l.title(300, false), l.title(57, true).as_str()), (wrong, "port:: needs a value: port:443,…"));
        assert_eq!(say(&mut l, "pid:4121 port:443"), "2");
        assert_eq!((l.wrong.is_none(), l.note(true).starts_with("s: protocols")), (true, true));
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

    // -------------------------------------------------------------- the closer look

    /// The list looked at closer, with these changes to what it says of the look.
    fn closer(with: impl FnOnce(&mut Looking)) -> Snapshot {
        let mut s = sample_closer();
        with(s.status.closer.as_mut().unwrap());
        s
    }

    /// The seventh and eighth column have what the packets said: a word that only the port says has a question
    /// mark, also where the column has no room for all of it.
    #[test]
    fn a_guess_never_looks_like_proof() {
        let l = on(Page::Connections, sample_closer());
        let cells = |i: usize| l.table.rows[i].cells[PROTO..=NAME].join("|");
        assert_eq!([0, 1, 2, 6, 8, 9].map(cells), ["TCP|", "TLS|www.example.com", "HTTP|shop.example", "SSH|", "QUIC?|", "DNS|nope.example"]);
        assert_eq!((l.table.rows[1].colors.get(PROTO).copied().flatten(), l.table.rows[8].colors[PROTO], l.table.rows[0].colors[PROTO]), (None, Some(MUTED), Some(MUTED)));
        for (t, w, want) in [("PostgreSQL?", 7, "Postg…?"), ("PostgreSQL?", 11, "PostgreSQL?"), ("BitTorrent", 7, "BitTor…"), ("QUIC?", 5, "QUIC?"), ("QUIC?", 3, "Q…?")] {
            assert_eq!(if t.len() > w { fit("PROTO", t, w) } else { t.into() }, want);
        }
        assert!((0..12).all(|w| fit("PROTO", "PostgreSQL?", w).chars().count() <= w && fit("NAME", "www.example.com", w).chars().count() <= w));
        // whose a site is stands at its end
        assert_eq!(fit("NAME", "accounts.example.com.elsewhere.test", 20), "….com.elsewhere.test");
        // a password that anybody on the way can read
        let mut s = sample_closer();
        let c = Arc::make_mut(&mut s.rows[2]);
        c.seen = Some(Arc::new(conns::Seen { note: "GET, login in the clear".into(), ..(**c.seen.as_ref().unwrap()).clone() }));
        // (never by its colour alone)
        let l = on(Page::Connections, s.clone());
        assert_eq!((l.table.rows[2].colors[PROTO], l.table.rows[2].cells[PROTO].as_str(), fit("PROTO", "PostgreSQL!", 7).as_str()), (Some(YELLOW), "HTTP!", "Postg…!"));
        assert!(Filter::parse("\"in the clear\"").unwrap().matches(&s.rows[2], ""));
        let b = boxed(&s.rows[2], &s, "", "");
        assert!(b.contains("Protocol: HTTP over TCP: GET, login in the clear\n") && b.contains("T1040"), "{b}");
        // every word there is has a label that is a reference's or none
        for a in crate::sys::proto::APPS {
            assert!(!label(a.word).is_empty() && document(a.word).is_none_or(|d| !crate::refs::find(d, true).is_empty()), "{}", a.word);
        }
        assert_eq!(label("nosuch"), "");
    }

    /// With NAME there every column is whole on each of the usual screens as well, and none is cut without
    /// saying so; where WHERE finds no room the name has it.
    #[test]
    fn names_have_their_column() {
        for (pane, first) in PANES.into_iter().zip([
            "PROGRAM REMOTE STATE ↓/S ↑/S",
            "PROGRAM REMOTE STATE ↓/S ↑/S DIR PROTO",
            "PROGRAM REMOTE STATE ↓/S ↑/S DIR PROTO NAME",
            "PROGRAM REMOTE STATE ↓/S ↑/S DIR PROTO NAME RTT MS RESENT AGE",
        ]) {
            let mut l = on(Page::Connections, sample_closer());
            let mut seen = std::collections::BTreeSet::new();
            loop {
                let rows = screen(&mut l, pane);
                let cols = heads(&l, &rows);
                if seen.is_empty() {
                    assert_eq!(cols.iter().map(|c| l.table.headers[c.0].as_str()).collect::<Vec<_>>().join(" "), first, "{pane:?}\n{}", rows.join("\n"));
                }
                seen.extend(cols.iter().map(|c| c.0));
                for (y, r) in l.table.rows.iter().enumerate().take(pane.1 as usize - 3) {
                    let line: Vec<char> = rows[y + 2].chars().collect();
                    for &(i, x, w) in &cols {
                        let shown: String = line[x..x + w].iter().collect::<String>().trim_end().to_string();
                        assert!(shown == r.cells[i] || shown.contains('…') || r.cells[i].starts_with(&format!("{shown} ")), "{pane:?}: {:?} is {shown:?} on screen, and {:?}", l.table.headers[i], r.cells[i]);
                    }
                }
                if !l.table.hstep(true) {
                    break;
                }
            }
            assert_eq!(seen.len(), 17, "{pane:?}: {:?}", l.table.headers);
        }
        // terminals of 150, 200 and 300 columns: the name isn't cut beside a WHERE that is twice as wide as it needs
        let name = |room| columns(room, Cols { names: true, inside: true })[NAME].1;
        assert_eq!([121, 171, 271].map(name), [24, 37, 40]);
        for room in 20..400 {
            for cols in [Cols { names: true, inside: true }, Cols { names: true, inside: false }, INSIDE, PLAIN] {
                let v = columns(room, cols);
                assert_eq!((v[PROTO].0, v.iter().any(|c| c.0 == "NAME"), v.iter().any(|c| c.0 == "IN")), ("PROTO", cols.names, cols.inside));
                // what is widened still fits
                let shown = (1..=v.len()).rev().map(|n| v[..n].iter().map(|c| c.1 + 1).sum::<usize>() - 1).find(|w| *w <= room);
                assert!(room < 60 || shown.is_some_and(|w| w <= room && (!cols.names || w + 12 + 21 > room || v.iter().map(|c| c.1 + 1).sum::<usize>() <= room + 1)), "{room} {cols:?} {shown:?}");
            }
        }
    }

    /// NAME comes with the packets, or with a name, and goes with both: the sort stays with its column, also
    /// when IN comes or goes at the same time.
    #[test]
    fn the_name_column_comes_and_goes() {
        let mut l = on(Page::Connections, sample());
        screen(&mut l, PANES[3]);
        let pid = l.table.headers.iter().position(|h| h == "PID").unwrap();
        l.table.sort_by(pid);
        l.on_filter();
        let mut host = sample_closer();
        host.rows.retain(|c| c.who.place.engine.is_empty());
        // a name that is left when no packets are read any more
        let mut left = sample_closer();
        left.status.closer = None;
        for (s, n) in [(sample_closer(), 17), (host, 16), (sample(), 16), (left, 17), (closer(|l| l.no_packets = Some("why".into())), 17), (sample(), 16)] {
            l.show(Arc::new(s));
            screen(&mut l, PANES[3]);
            assert_eq!((l.table.headers.len(), l.table.sort_label().as_str()), (n, "PID ▼"), "{:?}", l.table.headers);
        }
        // both go at once, sorted by the column before IN
        l.show(Arc::new(sample_closer()));
        l.table.sort = Some((10, true));
        let mut plain = sample();
        plain.rows.retain(|c| c.who.place.engine.is_empty());
        l.show(Arc::new(plain));
        screen(&mut l, PANES[3]);
        assert_eq!(l.table.sort_label(), "AGE ▼");
        // sorted by the name itself, the sort ends with it
        l.show(Arc::new(sample_closer()));
        l.table.sort = Some((NAME, false));
        l.show(Arc::new(sample()));
        assert_eq!(l.table.sort, None);
    }

    /// The boxes say what the packets told and who made the socket, and what they can't tell.
    #[test]
    fn a_box_says_what_the_closer_look_brought() {
        let s = sample_closer();
        let has = |c: &Conn, s: &Snapshot, want: &[&str], not: &[&str]| {
            let t = boxed(c, s, "", "");
            assert!(want.iter().all(|w| t.contains(w)) && !not.iter().any(|w| t.contains(w)), "{want:?}, not {not:?}\n{t}");
        };
        has(&s.rows[1], &s, &["Name: www.example.com, as the client asked for it (TLS)\n", "Protocol: TLS over TCP: 1.3 offered\n", "Program by: the process that holds the socket\n", "Seen in: the kernel's tables and its packets on eth0 (large ones aren't read)\n", "packet(7), RFC 8446"], &[]);
        has(&s.rows[2], &s, &["Name: shop.example, as the request named it (HTTP)\n"], &[]);
        has(&s.rows[9], &s, &["Name: nope.example, the name it asks for (DNS)\n", "Protocol: DNS over UDP: A\n", "Received: at least 1.2 KiB (1204 bytes), counted from its packets since 20", "Seen in: the kernel's tables and 16 packets on eth0\n"], &["(large ones"]);
        // made by a process that is gone: its name in quotes, no proof
        has(&s.rows[4], &s, &["Program: \"sh\", as it called itself: its file wasn't seen\n", "Process: 5002, which has ended since or runs another program\n", "Program by: the kernel, which noted the process as it made the socket; that had ended before it could be looked into, or had become another program, so its name is only what it called itself (eBPF program 1111)\n", "bpf(2)", "Protocol: TCP: what it carries isn't known, none of its packets was read\n", "Seen in: the kernel's tables; none of its packets was read\n"], &["Name:"]);
        assert_eq!(name(&s.rows[4]), "\"sh\" to 203.0.113.10:22");
        assert_eq!((self_given("tokio-runtime-w (thread)").as_str(), self_given("a \"b\"").as_str()), ("\"tokio-runtime-w\" (thread)", "\"a \"b\"\""));
        let mut c = (*s.rows[4]).clone();
        c.who.program = "/usr/bin/dash".into();
        has(&c, &s, &["Program: /usr/bin/dash\n", "Process: 5002 (sh)\n", "Program by: the kernel, which noted the process as it made the socket (eBPF program 1111)\n"], &["called itself"]);
        // only its port
        let of = |app: &'static str, sure| Some(Arc::new(conns::Seen { app, sure, iface: "wg\x1b0".into(), vlan: Some(12), packets: [1, 0], ..Default::default() }));
        let mut c = Conn { remote: "192.0.2.9:443".parse().unwrap(), seen: of("quic", false), ..(*s.rows[9]).clone() };
        has(&c, &s, &["Protocol: UDP: port 443 is used for QUIC, but nothing in its packets says that this is QUIC\n", "1 packet on wg\u{fffd}0, VLAN 12\n"], &["Name:", "QUIC over"]);
        c.remote.set_port(4433);
        has(&c, &s, &["Protocol: UDP: its port is used for QUIC, but"], &[]);
        c.seen = of("", false);
        has(&c, &s, &["Protocol: UDP: what it carries isn't known, nothing in its packets was recognised\n"], &[]);
        assert_eq!(protocol(&c), "UDP");
        // one that only packets tell of, as its socket is open for any, and one that has gone silent
        c.kernel_state = "UNCONN";
        has(&c, &s, &["State: open: its socket isn't set to one address, and packets go to this one (UNCONN)\n", "Seen in: 1 packet on wg\u{fffd}0, VLAN 12; the kernel's tables have its socket, and no other end for it\n"], &["set to this one address"]);
        c.state = State::Idle;
        has(&c, &s, &["State: idle: no packet for half a minute\n"], &[]);
        assert_eq!(row(&c, "", 0, PLAIN).colors[2], Some(MUTED));
        // it goes silent, or `s` stops the reading: nobody said that it closed, and the look after that didn't count it
        let since = s.status.closer.as_ref().unwrap().since;
        (c.opened, c.state, c.end, c.closed) = (None, State::Closed, End::Missed, Some(since - 5_000));
        has(&c, &s, &["State: closed, as far as packets tell: none came for a minute, there was no room for it, or none are read any more. Its socket can still be open\n", &format!("Last packet: {}\n", when(since - 5_000)), "Opened: when packets began to be read, or before: its age isn't known\n", "Program by: the process that had the socket then\n", "counted from its packets\n"], &["Closed:", "gone at the next look", "since 20", "before the list started", "held the socket"]);
        c.closed = Some(since + 5_000);
        has(&c, &s, &["counted from its packets since 20"], &[]);
        // the kernel says it of the socket itself
        c.end = End::Told;
        has(&c, &s, &["State: closed\n", ": the kernel said so\n"], &["can still be open"]);
        // a site that wasn't told, or was told before anybody read it
        let nameless = |opened, s: &Snapshot| {
            let mut c = (*s.rows[1]).clone();
            c.opened = opened;
            c.seen = Some(Arc::new(conns::Seen { name: String::new(), name_by: None, ..(**c.seen.as_ref().unwrap()).clone() }));
            c
        };
        has(&nameless(None, &s), &s, &["Name: not known: the client says it at the start, and that was before packets were read\n"], &[]);
        has(&nameless(Some(s.at), &s), &s, &["Name: not known: the client gave none, or it was cut\n"], &[]);
        // a name learned from an answer that had this address
        let mut c = (*s.rows[1]).clone();
        c.seen = Some(Arc::new(conns::Seen { name_by: Some(NameBy::Dns), ..(**c.seen.as_ref().unwrap()).clone() }));
        has(&c, &s, &["Name: www.example.com, the name whose address this was, as looked up here just before (DNS)\n"], &[]);
        // UDP's bytes: all of them when it began under the look and nothing was dropped
        let clean = closer(|l| l.dropped = 0);
        let mut c = (*clean.rows[9]).clone();
        c.opened = Some(clean.at);
        c.rx_rate = Some(2048.0);
        has(&c, &clean, &["Received: 1.2 KiB (1204 bytes), counted from its packets, 2.0 KiB a second now\n", "Sent: 310 bytes, counted from its packets\n"], &["at least"]);
        (c.rx, c.tx) = (None, None);
        has(&c, &clean, &["Received: not known: the kernel counts no bytes for a UDP socket, and none of its packets was read\n"], &[]);
        // while only the kernel is asked nothing of all this stands there
        let s = sample();
        has(&s.rows[1], &s, &["Protocol: TCP\n"], &["Seen in", "Name:", "packet(7)"]);
    }

    /// Its number can be another's by now: a process that was gone before it could be looked into isn't opened.
    #[test]
    fn a_program_that_is_gone_is_not_opened() {
        let mut s = sample_closer();
        let c = Arc::make_mut(&mut s.rows[4]);
        (c.who.pid, c.state) = (Some(std::process::id()), State::Open);
        let mut l = on(Page::Connections, s);
        l.table.select_key("5");
        assert!(!l.hints().iter().any(|h| h.0 == "p") && !l.chips().iter().any(|h| h.key == KeyCode::Char('p')));
        assert!(matches!(press(&mut l, 'p'), Act::Status(t, _) if t == format!("process {} (\"sh\") has ended, or runs another program by now", std::process::id())));
    }

    /// The title says since when and where the list looks closer, as far as there is room beside what is
    /// missing; and what the look lacks, only when it lacks something.
    #[test]
    fn titles_say_that_it_looks_closer() {
        let clean = || closer(|l| (l.dropped, l.tries) = (0, Vec::new()));
        let since = clock(clean().status.closer.unwrap().since, clean().at);
        let mut l = on(Page::Connections, clean());
        let head = "Connections · 8 open, 4 closed · looking closer";
        assert_eq!(l.title(200, false), format!("{head} since {since} on every interface, eBPF program 1111"));
        assert_eq!([110, 90, 70, 60].map(|w| l.title(w, false)), [format!("{head} since {since} on every interface, eBPF program 1111"), format!("{head} since {since} on every interface"), format!("{head} since {since}"), head.into()]);
        assert_eq!((l.title(57, true).as_str(), l.title(40, true).as_str()), ("8 open, 4 closed · looking closer", "8 open, 4 closed"));
        l.show(Arc::new(closer(|l| (l.dropped, l.tries, l.look.iface, l.program) = (0, Vec::new(), Some("eth0".into()), None))));
        assert_eq!(l.title(200, false), format!("{head} since {since} on eth0"));
        let forgot = format!("makers forgotten at {}", clock(sample().at - 60_000, sample().at));
        for (with, long, short, why) in [
            ((|l: &mut Looking| l.dropped = 12) as fn(&mut Looking), "the kernel dropped 12 packets", "12 dropped", "The kernel dropped 12 packets before they were read: the bytes of UDP are at least what stands here"),
            (|l| l.no_packets = Some("a sandbox forbids it.".into()), "no packets are read", "no packets", "Protocols, names and the bytes of UDP: no packets are read: a sandbox forbids it."),
            (|l| l.no_makers = Some("Linux 5.8 is needed\x1b".into()), "short-lived programs aren't named", "short ones unnamed", "doesn't note who makes each socket: Linux 5.8 is needed\u{fffd}."),
            (|l| l.forgot_at = Some(sample().at - 60_000), &forgot, "makers forgotten", "so many sockets were opened at once that the kernel forgot who had made others"),
            (|l| l.no_tracks = Some("nf_conntrack_netlink isn't loaded".into()), "translated addresses aren't told apart", "no translation", "Which addresses are translated: nf_conntrack_netlink isn't loaded. A connection to a container's"),
            (|l| l.left_out = 7, "7 seen in packets left out", "7 had no room", "7 connections seen in packets had no room in the list."),
            (|l| l.tries = vec![Try { from: "203.0.113.77".parse().unwrap(), ports: 4211, packets: 4300, first: 0, last: 0 }], "203.0.113.77 tried 4211 ports here", "4211 ports tried", ""),
        ] {
            let mut s = clean();
            with(s.status.closer.as_mut().unwrap());
            let mut l = on(Page::Connections, s.clone());
            assert!(l.title(200, false).ends_with(&format!(" · {long}")) && l.title(200, false).contains("looking closer since"), "{}", l.title(200, false));
            assert!(l.title(57, true).contains(short) && l.title(57, true).starts_with("8 open, 4 closed · "), "{}", l.title(57, true));
            let t = boxed(&s.rows[0], &s, "", "");
            assert!(t.contains(why) && t.contains("What the list lacks") != why.is_empty(), "{t}");
            // Traffic lacks what it is about
            l.set_page(Page::Traffic);
            assert_eq!((l.title(200, false).contains(long), l.title(200, false).contains("UDP counted since")), (!long.contains("short-lived") && !long.contains("tried"), !long.contains("no packets")), "{}", l.title(200, false));
        }
        // nothing of it works: it doesn't look closer
        let s = closer(|l| (l.dropped, l.tries, l.no_packets, l.no_makers, l.program) = (0, Vec::new(), Some("x".into()), Some("y".into()), None));
        assert_eq!(on(Page::Connections, s).title(200, false), "Connections · 8 open, 4 closed · no packets are read, short-lived programs aren't named");
        // over once those it concerns have left the list
        assert!(!on(Page::Connections, closer(|l| l.forgot_at = Some(sample().at - 301_000))).title(200, false).contains("forgotten"));
        // what wasn't asked for isn't missing
        let s = closer(|l| (l.dropped, l.tries, l.look.packets, l.look.makers, l.no_packets, l.no_makers, l.program) = (0, Vec::new(), false, false, Some("x".into()), Some("y".into()), None));
        assert_eq!(on(Page::Connections, s).title(200, false), format!("{head} since {since}"));
        // one knock on a closed port is no news
        let s = closer(|l| (l.dropped, l.tries) = (0, l.tries[1..].to_vec()));
        assert!(!on(Page::Connections, s).title(200, false).contains("tried"));
        assert_eq!([(0, 0), (0, 3 * 86_400_000)].map(|(a, b)| clock(a, b).len()), [5, 16], "another day has its date");
    }

    /// The process that reads packets is killed: on the narrowest terminal, whose title only says "incomplete", the
    /// page says it above the list, on both pages; where the title does, that is enough.
    #[test]
    fn packets_no_longer_read_are_said() {
        let mut s = sample_closer();
        let text = |l: &mut Live, size| screen(l, size).iter().map(|r| r.trim()).collect::<Vec<_>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
        for page in [Page::Connections, Page::Traffic] {
            assert!(!text(&mut on(page, s.clone()), (57, 16)).contains("no packets"), "{page:?}");
        }
        s.status.closer.as_mut().unwrap().no_packets = Some("the process that reads packets was killed (short of memory, or by hand)".into());
        s.status.left_out = 12;
        for page in [Page::Connections, Page::Traffic] {
            let narrow = text(&mut on(page, s.clone()), (57, 16));
            assert!(narrow.starts_with("no packets are read: the process that reads packets was killed (short of memory, or by hand) ╭"), "{page:?}: {narrow}");
            let wide = text(&mut on(page, s.clone()), (177, 16));
            assert!(wide.starts_with('╭') && wide.contains(", no packets") && !wide.contains("was killed"), "{page:?}: {wide}");
        }
    }

    /// `s` opens the form, starts what is ticked, and stops it: the same key all the time. Without root, and in
    /// a dry run, nothing begins.
    #[test]
    fn s_looks_closer_and_stops() {
        let real = Shared { dry_run: false, ..sh(true) };
        let key = |l: &mut Live, sh: &Shared| l.key(KeyEvent::from(KeyCode::Char('s')), sh);
        let hint = |l: &Live| (l.hints().iter().find(|h| h.0 == "s").unwrap().1, l.chips().iter().find(|c| c.key == KeyCode::Char('s')).unwrap().on);
        let mut l = on(Page::Connections, sample());
        assert_eq!((hint(&l), l.note(true).starts_with("s: protocols, sites"), l.note(false).as_str()), (("look closer", false), true, "s needs root: it reads packets"));
        assert!(matches!(key(&mut l, &sh(false)), Act::Status(t, crate::app::Level::Warn) if t.contains("needs root") && t.contains("eBPF")));
        let Act::Form { fields, tag, .. } = key(&mut l, &real) else { panic!("no form") };
        assert_eq!((tag, fields.iter().map(|f| (f.label.as_str(), f.value.as_str())).collect::<Vec<_>>()), ("cx-look", vec![("Read packets", "yes"), ("Interface", "any"), ("Ask the kernel who", "yes")]));
        // what it does to the machine, and what it leaves there, is said before it begins
        let hints: String = fields.iter().map(|f| f.hint.as_str()).collect();
        for w in ["packet socket", "without any rights", "nothing is saved", "24 instructions", "half a microsecond", "cp_rootkit_bpf", "cpb_rootkit_bpf", "system log", "detection agent", "s stops it"] {
            assert!(hints.contains(w), "{w:?} isn't said: {hints}");
        }
        assert_eq!(hints.contains("0::/") && hints.contains("cpb_escape_ns and cpb_escape_mount"), !group2_mounted());
        let answers = |a: [&str; 3]| a.map(String::from).to_vec();
        assert!(l.form("cx-look", &answers(["no", "", "no"]), &real).is_err_and(|e| e.contains("read packets")));
        assert!(matches!(l.form("cx-look", &answers(["yes", "lo", "yes"]), &sh(true)), Ok(Act::Status(t, _)) if t == "dry run: the list would look closer, reading packets on lo, having the kernel note who makes each socket"));
        assert_eq!((hint(&l), l.look.iface.clone()), (("look closer", false), None));
        // typed, and not there: nothing begins
        assert!(l.form("cx-look", &answers(["yes", "nosuch0", "yes"]), &real).is_err_and(|e| e == "nosuch0: no interface here has that name") && !l.looks());
        assert!(matches!(l.form("cx-look", &answers(["yes", "lo", "no"]), &real), Ok(Act::Status(t, _)) if t == "the closer look begins, s stops it: reading packets on lo"));
        // the list doesn't show it yet
        assert_eq!((hint(&l), l.title(200, false).as_str()), (("stop looking closer", true), "Connections · 8 open, 4 closed · beginning to look closer"));
        l.show(Arc::new(sample()));
        assert!(l.looks(), "a list that was made before");
        l.show(Arc::new(sample_closer()));
        assert_eq!((hint(&l), l.wish), (("stop looking closer", true), None));
        assert!(matches!(key(&mut l, &sh(false)), Act::Status(t, _) if t == "not looking closer any more: no packets are read, and eBPF program 1111 goes"));
        assert!(hint(&l) == ("look closer", false) && !l.title(200, false).contains("looking closer"), "{}", l.title(200, false));
        l.show(Arc::new(sample()));
        assert_eq!((l.wish, l.looks()), (None, false));
        // the next form begins with the last answers, as far as the interface is still there
        let Act::Form { fields, .. } = key(&mut l, &real) else { panic!("no form") };
        assert_eq!((fields[0].value.as_str(), fields[2].value.as_str(), &l.look), ("yes", "no", &Look { packets: true, iface: Some("lo".into()), makers: false }));
        // an interface without packets to read there means nothing
        l.form("cx-look", &answers(["no", "lo", "yes"]), &real).unwrap();
        assert_eq!(l.look, Look { packets: false, iface: None, makers: true });
        assert!(l.form("other", &[], &real).is_ok_and(|a| matches!(a, Act::None)));
    }

    /// A closer look ends with the list when nobody looks at that for two minutes, and doesn't begin again by
    /// itself: the page says when it ended, until the next one.
    #[test]
    fn a_closer_look_that_ended_is_said() {
        let mut l = on(Page::Connections, sample_closer());
        (l.held, l.seen_at) = (false, sample().at - 600_000);
        l.engine = Some(Engine::start(Want { grace: Some(std::time::Duration::ZERO), changes: None, once: false, look: None }));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut was = l.seen_at;
        while l.snap.is_some() {
            assert!(std::time::Instant::now() < until, "it never stopped");
            std::thread::sleep(std::time::Duration::from_millis(20));
            was = l.seen_at;
            l.start();
        }
        assert_eq!(l.ended, Some(was + 120_000), "two minutes after it was drawn last");
        // a list without one that stops as well has nothing to say of it
        (l.snap, l.engine) = (Some(Arc::new(sample())), Some(Engine::start(Want { grace: Some(std::time::Duration::ZERO), changes: None, once: false, look: None })));
        while l.snap.is_some() {
            assert!(std::time::Instant::now() < until, "it never stopped");
            std::thread::sleep(std::time::Duration::from_millis(20));
            l.start();
        }
        assert_eq!(l.ended, None);
        (l.held, l.engine) = (true, None);
        let s = sample();
        l.ended = Some(s.at - 60_000);
        l.show(Arc::new(s.clone()));
        let at = clock(s.at - 60_000, s.at);
        assert!(!l.looks() && l.title(200, false).ends_with(&format!("4 closed · the closer look ended at {at}")) && l.title(57, true).contains(&format!("closer till {at}")), "{}", l.title(200, false));
        let Act::Detail(_, lines) = press(&mut l, '\n') else { panic!("no box") };
        assert!(lines.iter().any(|x| x.spans.iter().any(|x| x.content.contains("as nobody had looked at the list for two minutes. s begins it again."))));
        // beside what else is missing it comes first
        let mut more = s.clone();
        (more.status.refused, more.status.deaf) = (1, 2);
        l.show(Arc::new(more));
        assert!(l.title(75, true).contains(&format!(" · closer till {at}, +2 more")), "{}", l.title(75, true));
        l.form("cx-look", &["yes".into(), "any".into(), "yes".into()], &Shared { dry_run: false, ..sh(true) }).unwrap();
        assert!(l.ended.is_none() && !l.title(200, false).contains("ended"));
    }

    /// `t` lists who tried ports here, where somebody did: they are no connections, and the box says so.
    #[test]
    fn who_tried_ports_has_a_box() {
        let mut l = on(Page::Connections, sample());
        assert!(!l.hints().iter().any(|h| h.0 == "t") && matches!(press(&mut l, 't'), Act::Status(..)));
        l.show(Arc::new(closer(|l| l.tries.clear())));
        assert!(!l.hints().iter().any(|h| h.0 == "t") && matches!(press(&mut l, 't'), Act::Status(t, _) if t.starts_with("nobody has tried a port here in vain since 20")));
        l.show(Arc::new(closer(|l| {
            let one = l.tries[1].clone();
            l.tries.extend((0..60).map(|i| Try { from: [198, 51, 100, i].into(), ..one.clone() }));
        })));
        assert!(l.hints().contains(&("t", "who tried ports")) && l.chips().iter().any(|c| c.label.ends_with("(t)")));
        let Act::Detail(title, lines) = press(&mut l, 't') else { panic!("no box") };
        let text: Vec<String> = lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect()).collect();
        assert_eq!((title.as_str(), lines.len()), ("Who tried ports here", TRIES + 4));
        assert!(text[0].starts_with("203.0.113.77 ") && text[0].contains("4211 ports in 4300 packets, 20") && text[1].contains("1 port in 3 packets, ") && text[TRIES].contains("12 more, which"), "{text:?}");
        assert!(text.concat().contains("they aren't in the list") && text.concat().contains("can be forged"));
        // more than the list keeps are counted all the same
        l.show(Arc::new(closer(|l| l.more_tries = 1_700)));
        let Act::Detail(_, lines) = press(&mut l, 't') else { panic!("no box") };
        assert!(lines[2].spans.iter().any(|s| s.content.contains("1700 more, which")), "{lines:?}");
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
        assert!(l.note(true).contains("UDP"));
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
        l.engine = Some(Engine::start(Want { grace: Some(std::time::Duration::ZERO), changes: None, once: false, look: None }));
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
